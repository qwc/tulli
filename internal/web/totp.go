package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"rsc.io/qr"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/totp"
)

// TOTP second factor for password accounts (spec §5.5).

const (
	pendingCookieName = "tulli_2fa"
	pendingTTL        = 5 * time.Minute
	pendingPath       = "/login"
)

// WithTOTP enables TOTP with the box that seals the secrets. Without it no
// one can set TOTP up; an account that already has TOTP still needs the
// second step, and only its recovery codes then work (fail closed).
func (s *Server) WithTOTP(b *totp.Box) *Server {
	s.totpBox = b
	return s
}

// WithClock sets the clock TOTP codes are checked against (tests step
// through code windows with it). Returns the server for chaining.
func (s *Server) WithClock(now func() time.Time) *Server {
	s.now = now
	return s
}

func (s *Server) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// pendingSecret derives the key of the pending second-step cookie from the
// session secret, so a pending cookie never verifies as a session cookie.
func pendingSecret(sessionSecret []byte) []byte {
	m := hmac.New(sha256.New, sessionSecret)
	m.Write([]byte("tulli-totp-pending"))
	return m.Sum(nil)
}

// uidLimitKey is the limiter key for second-factor attempts on an account.
func uidLimitKey(uid int64) string { return "uid:" + strconv.FormatInt(uid, 10) }

// passwordAccount: TOTP applies to accounts whose password tulli checks
// (local with a password, LDAP); OIDC accounts get MFA from their IdP.
func passwordAccount(a auth.Account) bool {
	return a.Kind == auth.KindHuman && (a.Source == auth.SourceLocal && a.PasswordHash != "" || a.Source == auth.SourceLDAP)
}

func (s *Server) setPending(w http.ResponseWriter, uid, epoch int64) {
	value, expiry := s.pending.issue(uid, epoch)
	http.SetCookie(w, &http.Cookie{Name: pendingCookieName, Value: value, Path: pendingPath, Expires: expiry,
		HttpOnly: true, Secure: s.secureCookies, SameSite: http.SameSiteLaxMode})
}

func (s *Server) clearPending(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: pendingCookieName, Value: "", Path: pendingPath, MaxAge: -1,
		HttpOnly: true, Secure: s.secureCookies, SameSite: http.SameSiteLaxMode})
}

// pendingAccount is the account a valid pending cookie names: signed,
// unexpired, at the account's current epoch, enabled, with TOTP still on.
func (s *Server) pendingAccount(r *http.Request) (auth.Account, bool) {
	c, err := r.Cookie(pendingCookieName)
	if err != nil {
		return auth.Account{}, false
	}
	uid, epoch, ok := s.pending.verify(c.Value)
	if !ok || uid <= 0 {
		return auth.Account{}, false
	}
	a, ok, err := s.store.AccountByID(r.Context(), uid)
	if err != nil || !ok || a.SessionEpoch != epoch || a.Disabled != "" || a.Kind != auth.KindHuman {
		return auth.Account{}, false
	}
	if _, on, err := s.store.TOTPByUser(r.Context(), uid); err != nil || !on {
		return auth.Account{}, false
	}
	return a, true
}

// needsSecondStep reports whether a sign-in of a must continue to the code
// form.
func (s *Server) needsSecondStep(ctx context.Context, a auth.Account) (bool, error) {
	_, on, err := s.store.TOTPByUser(ctx, a.UserID)
	return on, err
}

// secondFactor checks a TOTP code or a recovery code for uid and uses it up.
// recovery says which kind it was; left is the number of recovery codes left
// after a recovery code was used.
func (s *Server) secondFactor(ctx context.Context, uid int64, input string) (ok, recovery bool, left int, err error) {
	rec, on, err := s.store.TOTPByUser(ctx, uid)
	if err != nil || !on {
		return false, false, 0, err
	}
	now := s.clock()
	if totp.IsCodeShape(input) {
		if s.totpBox == nil {
			return false, false, 0, nil
		}
		secret, err := s.totpBox.Open(uid, rec.SecretEnc)
		if err != nil {
			// A lost or replaced totp.key: recovery codes still work.
			s.log.Error("totp secret does not decrypt (totp.key changed?)", "user.id", uid)
			return false, false, 0, nil
		}
		step, ok := totp.Match(secret, input, now, rec.LastStep)
		if !ok {
			return false, false, 0, nil
		}
		used, err := s.store.UseTOTPStep(ctx, uid, step)
		return used, false, 0, err
	}
	if input == "" {
		return false, false, 0, nil
	}
	used, left, err := s.store.UseRecoveryCode(ctx, uid, totp.HashRecoveryCode(input), now)
	return used, used, left, err
}

// checkCode is secondFactor behind the per-account limiter, with audit; for
// actions of a signed-in person (setup, new codes, turning off). It reports
// a message for the page when the code is refused.
func (s *Server) checkCode(r *http.Request, me auth.Identity, input, action string) (msg string, ok bool) {
	ip := s.clientIP(r)
	key := uidLimitKey(me.UserID)
	if !s.limiter.allowed(key, ip) {
		return "Too many wrong codes. Wait 15 minutes and try again.", false
	}
	good, recovery, left, err := s.secondFactor(r.Context(), me.UserID, input)
	if err != nil {
		s.log.Error("totp check failed", "err", err)
		return "Checking the code failed.", false
	}
	if !good {
		s.limiter.fail(key, ip)
		s.audit(r, action, "failure", me.Login, me.UserID, "reason", "wrong-code")
		return "That code is wrong or was already used.", false
	}
	s.limiter.succeed(key)
	if recovery {
		s.audit(r, "recovery-code-used", "success", me.Login, me.UserID, "left", left)
	}
	return "", true
}

// --- sign-in: the code step ---

type totpLoginView struct{ Error string }

func (s *Server) getLoginTOTP(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.pendingAccount(r); !ok {
		s.clearPending(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "totp", auth.Anonymous, "Sign in", totpLoginView{})
}

func (s *Server) postLoginTOTP(w http.ResponseWriter, r *http.Request) {
	if crossSite(r) {
		http.Error(w, "cross-site login refused", http.StatusForbidden)
		return
	}
	a, ok := s.pendingAccount(r)
	if !ok {
		s.clearPending(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	ip := s.clientIP(r)
	key := uidLimitKey(a.UserID)
	if !s.limiter.allowed(key, ip) {
		s.audit(r, "login", "failure", a.Login, a.UserID, "step", "totp", "reason", "rate-limited")
		s.render(w, r, http.StatusTooManyRequests, "totp", auth.Anonymous, "Sign in",
			totpLoginView{Error: "Too many wrong codes. Wait 15 minutes and sign in again."})
		return
	}
	good, recovery, left, err := s.secondFactor(r.Context(), a.UserID, r.FormValue("code"))
	if err != nil {
		s.log.Error("totp check failed", "err", err)
		s.render(w, r, http.StatusServiceUnavailable, "totp", auth.Anonymous, "Sign in",
			totpLoginView{Error: "Signing in is not possible right now. Try again later."})
		return
	}
	if !good {
		s.limiter.fail(key, ip)
		s.audit(r, "login", "failure", a.Login, a.UserID, "step", "totp")
		s.render(w, r, http.StatusUnauthorized, "totp", auth.Anonymous, "Sign in",
			totpLoginView{Error: "That code is wrong or was already used."})
		return
	}
	s.limiter.succeed(key)
	method := "totp"
	if recovery {
		method = "recovery-code"
		s.audit(r, "recovery-code-used", "success", a.Login, a.UserID, "left", left)
	}
	s.audit(r, "login", "success", a.Login, a.UserID, "step", "totp", "method", method)
	s.clearPending(w)
	s.setSession(w, a.UserID, a.SessionEpoch)
	if has, err := s.store.HasLiveCredentials(r.Context(), a.UserID); err == nil && !has {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// --- account: setup, recovery codes, turning off ---

type totpAccountView struct {
	Enabled   bool
	Since     time.Time
	CodesLeft int
}

func (s *Server) totpAccount(ctx context.Context, a auth.Account) *totpAccountView {
	if !passwordAccount(a) {
		return nil
	}
	v := &totpAccountView{}
	rec, on, err := s.store.TOTPByUser(ctx, a.UserID)
	if err != nil {
		return nil
	}
	if on {
		v.Enabled, v.Since = true, rec.EnabledAt
		v.CodesLeft, _ = s.store.RecoveryCodesLeft(ctx, a.UserID)
	} else if s.totpBox == nil {
		return nil // nothing to offer
	}
	return v
}

type totpSetupView struct {
	Error    string
	Token    string       // the sealed secret being set up
	Secret   string       // base32, to type in by hand
	QR       template.URL // data: URL of the PNG (built here, so trusted)
	Replaces bool         // TOTP is on already: confirming replaces it
}

type totpCodesView struct {
	Codes []string
	Left  int // after a regeneration: all of them
}

// totpSetupAccount is the signed-in person's account if TOTP can be set up
// for it.
func (s *Server) totpSetupAccount(w http.ResponseWriter, r *http.Request, me auth.Identity) (auth.Account, bool) {
	a, ok, err := s.store.AccountByID(r.Context(), me.UserID)
	if err != nil || !ok || !passwordAccount(a) || s.totpBox == nil {
		s.renderAccount(w, r, me, http.StatusBadRequest, accountView{Error: "Two-factor sign-in is for accounts that sign in with a password."})
		return auth.Account{}, false
	}
	return a, true
}

func (s *Server) totpSetupPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.totpSetupAccount(w, r, me)
	if !ok {
		return
	}
	s.renderTOTPSetup(w, r, me, a, http.StatusOK, totp.NewSecret(), "")
}

func (s *Server) renderTOTPSetup(w http.ResponseWriter, r *http.Request, me auth.Identity, a auth.Account, status int, secret []byte, msg string) {
	v := totpSetupView{Error: msg, Token: s.totpBox.SetupToken(a.UserID, secret, s.clock()), Secret: totp.EncodeSecret(secret)}
	if code, err := qr.Encode(totp.URI(a.Email, secret), qr.M); err == nil {
		code.Scale = 6
		v.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())) //nolint:gosec // our own PNG bytes
	}
	_, v.Replaces, _ = s.store.TOTPByUser(r.Context(), a.UserID)
	s.render(w, r, status, "totpsetup", me, "Two-factor sign-in", v)
}

func (s *Server) totpSetupConfirm(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.totpSetupAccount(w, r, me)
	if !ok {
		return
	}
	ctx := r.Context()
	secret, err := s.totpBox.OpenSetupToken(a.UserID, r.FormValue("token"), s.clock())
	if err != nil {
		s.renderTOTPSetup(w, r, me, a, http.StatusBadRequest, totp.NewSecret(),
			"This setup expired (15 minutes). Scan the new code below.")
		return
	}
	// Replacing a second factor needs the current one: a stolen session
	// alone must not swap it.
	_, on, err := s.store.TOTPByUser(ctx, a.UserID)
	if err != nil {
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	if on {
		if msg, ok := s.checkCode(r, me, r.FormValue("current"), "totp-enabled"); !ok {
			s.renderTOTPSetup(w, r, me, a, http.StatusBadRequest, secret, "Current code: "+msg)
			return
		}
	}
	step, ok := totp.Match(secret, r.FormValue("code"), s.clock(), 0)
	if !ok {
		s.renderTOTPSetup(w, r, me, a, http.StatusBadRequest, secret,
			"That code does not match. Check the app's clock and enter the code it shows now.")
		return
	}
	codes, hashes := totp.NewRecoveryCodes(totp.RecoveryCodes)
	if err := s.store.EnableTOTP(ctx, a.UserID, s.totpBox.Seal(a.UserID, secret), step, hashes, s.clock()); err != nil {
		s.log.Error("enable totp failed", "err", err)
		s.renderTOTPSetup(w, r, me, a, http.StatusInternalServerError, secret, "Saving failed.")
		return
	}
	s.audit(r, "totp-enabled", "success", me.Login, me.UserID, "replaced", on)
	// Other sessions were signed in without the second factor: end them.
	if err := s.store.BumpSessionEpoch(ctx, a.UserID); err != nil {
		s.log.Error("bump epoch failed", "err", err)
	}
	if err := s.renewSession(ctx, w, a.UserID); err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "totpcodes", me, "Recovery codes", totpCodesView{Codes: codes})
}

func (s *Server) totpNewCodes(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if msg, ok := s.checkCode(r, me, r.FormValue("code"), "recovery-codes-regenerated"); !ok {
		s.renderAccount(w, r, me, http.StatusBadRequest, accountView{Error: "No new recovery codes. " + msg})
		return
	}
	codes, hashes := totp.NewRecoveryCodes(totp.RecoveryCodes)
	if err := s.store.ReplaceRecoveryCodes(r.Context(), me.UserID, hashes); err != nil {
		s.log.Error("replace recovery codes failed", "err", err)
		s.renderAccount(w, r, me, http.StatusInternalServerError, accountView{Error: "Saving failed."})
		return
	}
	s.audit(r, "recovery-codes-regenerated", "success", me.Login, me.UserID)
	s.render(w, r, http.StatusOK, "totpcodes", me, "Recovery codes", totpCodesView{Codes: codes, Left: len(codes)})
}

func (s *Server) totpDisable(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if msg, ok := s.checkCode(r, me, r.FormValue("code"), "totp-disabled"); !ok {
		s.renderAccount(w, r, me, http.StatusBadRequest, accountView{Error: "Two-factor sign-in is still on. " + msg})
		return
	}
	if _, err := s.store.DeleteTOTP(r.Context(), me.UserID); err != nil {
		s.log.Error("delete totp failed", "err", err)
		s.renderAccount(w, r, me, http.StatusInternalServerError, accountView{Error: "Turning it off failed."})
		return
	}
	s.audit(r, "totp-disabled", "success", me.Login, me.UserID)
	http.Redirect(w, r, "/account?done=totp-off", http.StatusSeeOther)
}

// --- admin reset ---

var (
	errTOTPSelf    = accountErr("use your own recovery codes, or ask another admin")
	errTOTPNoUser  = errors.New("no such user")
	errTOTPStorage = errors.New("store error")
)

// resetTOTP removes another user's TOTP and signs them out everywhere.
// Idempotent: resetting a user without TOTP changes nothing.
func (s *Server) resetTOTP(r *http.Request, me auth.Identity, uid int64) error {
	if uid == me.UserID {
		return errTOTPSelf
	}
	ctx := r.Context()
	a, ok, err := s.store.AccountByID(ctx, uid)
	if err != nil {
		return errTOTPStorage
	}
	if !ok {
		return errTOTPNoUser
	}
	removed, err := s.store.DeleteTOTP(ctx, uid)
	if err != nil {
		return errTOTPStorage
	}
	if !removed {
		return nil
	}
	if err := s.store.BumpSessionEpoch(ctx, uid); err != nil {
		return errTOTPStorage
	}
	s.audit(r, "totp-reset", "success", a.Login, uid, "by", me.Login)
	return nil
}

func (s *Server) usersResetTOTP(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := s.resetTOTP(r, me, uid); err != nil {
		s.renderUsers(w, r, me, usersView{Error: "Two-factor sign-in not reset: " + err.Error()})
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

type totpJSON struct {
	UserID            int64      `json:"user_id"`
	Enabled           bool       `json:"enabled"`
	EnabledAt         *time.Time `json:"enabled_at,omitempty"`
	RecoveryCodesLeft int        `json:"recovery_codes_left"`
}

func (s *Server) apiGetTOTP(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	uid, ok := pathID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if _, ok, err := s.store.AccountByID(ctx, uid); err != nil || !ok {
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "store error")
		} else {
			writeErr(w, http.StatusNotFound, "no such user")
		}
		return
	}
	rec, on, err := s.store.TOTPByUser(ctx, uid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "store error")
		return
	}
	out := totpJSON{UserID: uid, Enabled: on}
	if on {
		t := rec.EnabledAt.UTC()
		out.EnabledAt = &t
		out.RecoveryCodesLeft, _ = s.store.RecoveryCodesLeft(ctx, uid)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiDeleteTOTP(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathID(w, r)
	if !ok {
		return
	}
	switch err := s.resetTOTP(r, me, uid); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, errTOTPSelf):
		writeErr(w, http.StatusForbidden, "an admin cannot reset their own two-factor sign-in: "+err.Error())
	case errors.Is(err, errTOTPNoUser):
		writeErr(w, http.StatusNotFound, "no such user")
	default:
		writeErr(w, http.StatusInternalServerError, "reset failed")
	}
}
