package web

import (
	"context"

	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/mail"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/oidc"
)

// Accounts (spec §5.1): passwords for people, one-time set-password links,
// "sign out everywhere", and the admin's user management.

// linkTTL is how long a set-password link stays valid.
const linkTTL = 24 * time.Hour

// clientIP is the request's source address; behind a trusted reverse proxy,
// the last X-Forwarded-For entry (the one the proxy appended).
func (s *Server) clientIP(r *http.Request) string {
	if s.trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// audit logs one security-relevant event (internal/logging: ECS shape,
// event.dataset=tulli.audit, source.ip from the request context).
func (s *Server) audit(r *http.Request, action, outcome, user string, userID int64, kv ...any) {
	logging.Audit(r.Context(), s.log, action, outcome, append([]any{"user.name", user, "user.id", userID}, kv...)...)
}

// --- account page ---

type accountView struct {
	Error, Message string
	Account        auth.Account
	CanPassword    bool // local account (change password here)
	Bootstrap      bool
	TOTP           *totpAccountView // nil = not offered (no password, or TOTP not configured)
	Sessions       []sessionRow     // live browser sessions, newest first (§5.1)
	// Fetch records (§5.9): what tulli keeps, and the person's own.
	Privacy     *privacyNote
	Fetches     []fetchJSON
	MoreFetches bool
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, v accountView) {
	if me.UserID == 0 {
		v.Bootstrap = true
	} else if a, ok, err := s.store.AccountByID(r.Context(), me.UserID); err == nil && ok {
		v.Account = a
		v.CanPassword = a.Source == auth.SourceLocal && a.PasswordHash != ""
		v.TOTP = s.totpAccount(r.Context(), a)
		var err error
		if v.Sessions, err = s.sessionRows(r, a.UserID); err != nil {
			s.log.Error("list sessions failed", "user.id", a.UserID, "err", err)
		}
		if v.Privacy = s.fetchPrivacy(); v.Privacy != nil {
			if v.Fetches, err = s.ownFetches(r.Context(), me); err != nil {
				s.log.Error("own fetches failed", "user.id", a.UserID, "err", err)
			}
			// Newest first on the page; the API lists oldest first.
			slices.Reverse(v.Fetches)
			if len(v.Fetches) > maxLookupRows {
				v.Fetches, v.MoreFetches = v.Fetches[:maxLookupRows], true
			}
		}
	}
	s.render(w, r, status, "account", me, "Account", v)
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	v := accountView{}
	switch r.URL.Query().Get("done") {
	case "password":
		v.Message = "Password changed. Your other sessions are signed out."
	case "totp-off":
		v.Message = "Two-factor sign-in is off. Your recovery codes no longer work."
	case "session":
		v.Message = "Session ended."
	}
	s.renderAccount(w, r, me, http.StatusOK, v)
}

func (s *Server) accountChangePassword(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	ctx := r.Context()
	a, ok, err := s.store.AccountByID(ctx, me.UserID)
	if err != nil || !ok || a.Source != auth.SourceLocal || a.PasswordHash == "" {
		s.renderAccount(w, r, me, http.StatusForbidden, accountView{Error: "This account's password is not managed by tulli."})
		return
	}
	if !auth.VerifyPassword(a.PasswordHash, r.FormValue("current")) {
		s.audit(r, "password-change", "failure", me.Login, me.UserID, "reason", "wrong-current")
		s.renderAccount(w, r, me, http.StatusBadRequest, accountView{Error: "The current password is wrong."})
		return
	}
	newPw := r.FormValue("new")
	if msg := newPasswordProblem(newPw, r.FormValue("confirm")); msg != "" {
		s.renderAccount(w, r, me, http.StatusBadRequest, accountView{Error: msg})
		return
	}
	if err := s.storePassword(ctx, a.UserID, newPw); err != nil {
		s.log.Error("set password failed", "err", err)
		s.renderAccount(w, r, me, http.StatusInternalServerError, accountView{Error: "Saving the password failed."})
		return
	}
	s.audit(r, "password-change", "success", me.Login, me.UserID)
	// The new epoch ended every session; keep this one.
	if err := s.renewSession(w, r, a.UserID); err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	// Redirect: this page's forms must carry the new session's CSRF token.
	http.Redirect(w, r, "/account?done=password", http.StatusSeeOther)
}

func (s *Server) accountSignOutAll(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if me.UserID == 0 {
		s.renderAccount(w, r, me, http.StatusForbidden, accountView{Error: "The bootstrap admin has no stored account."})
		return
	}
	if err := s.store.BumpSessionEpoch(r.Context(), me.UserID); err != nil {
		s.renderAccount(w, r, me, http.StatusInternalServerError, accountView{Error: "Signing out failed."})
		return
	}
	s.audit(r, "signout-all", "success", me.Login, me.UserID)
	if _, err := s.store.DeleteWebSessions(r.Context(), me.UserID); err != nil {
		s.log.Warn("deleting sessions after sign out everywhere failed", "err", err) // the epoch bump already ended them
	}
	s.clearSession(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func newPasswordProblem(pw, confirm string) string {
	if err := auth.CheckPasswordPolicy(pw); err != nil {
		return "Password too weak: " + err.Error() + "."
	}
	if pw != confirm {
		return "The two passwords differ."
	}
	return ""
}

func (s *Server) storePassword(ctx context.Context, uid int64, pw string) error {
	h, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	return s.store.SetPasswordHash(ctx, uid, h)
}

// renewSession starts a new session for this browser at the user's current
// epoch (after a password change, which ended the old one).
func (s *Server) renewSession(w http.ResponseWriter, r *http.Request, uid int64) error {
	a, ok, err := s.store.AccountByID(r.Context(), uid)
	if err != nil || !ok {
		return errNoAccount
	}
	return s.setSession(w, r, uid, a.SessionEpoch)
}

type accountErr string

func (e accountErr) Error() string { return string(e) }

const errNoAccount = accountErr("account not found")

// --- set-password links ---

type setPasswordView struct {
	Token, Email, Error string
	Valid               bool
}

// linkHeaders keep the link's token out of caches and Referer headers.
func linkHeaders(w http.ResponseWriter) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}

func (s *Server) getSetPassword(w http.ResponseWriter, r *http.Request) {
	linkHeaders(w)
	tok := r.URL.Query().Get("t")
	v := setPasswordView{Token: tok}
	if uid, ok, err := s.store.AccountLinkUser(r.Context(), auth.HashToken(tok), time.Now()); err == nil && ok && tok != "" {
		if a, ok, _ := s.store.AccountByID(r.Context(), uid); ok {
			v.Valid, v.Email = true, a.Email
		}
	}
	status := http.StatusOK
	if !v.Valid {
		status = http.StatusNotFound
	}
	s.render(w, r, status, "setpassword", auth.Anonymous, "Set your password", v)
}

func (s *Server) postSetPassword(w http.ResponseWriter, r *http.Request) {
	linkHeaders(w)
	if crossSite(r) {
		http.Error(w, "cross-site request refused", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	tok := r.FormValue("t")
	hash := auth.HashToken(tok)
	uid, ok, err := s.store.AccountLinkUser(ctx, hash, time.Now())
	if err != nil || !ok || tok == "" {
		s.render(w, r, http.StatusNotFound, "setpassword", auth.Anonymous, "Set your password", setPasswordView{})
		return
	}
	a, _, _ := s.store.AccountByID(ctx, uid)
	// An account that moved to LDAP or SSO after the link was issued gets no
	// tulli password: that would bypass the IdP and its sign-in window.
	if a.Source != auth.SourceLocal {
		s.render(w, r, http.StatusNotFound, "setpassword", auth.Anonymous, "Set your password", setPasswordView{})
		return
	}
	pw := r.FormValue("new")
	if msg := newPasswordProblem(pw, r.FormValue("confirm")); msg != "" {
		s.render(w, r, http.StatusBadRequest, "setpassword", auth.Anonymous, "Set your password",
			setPasswordView{Token: tok, Email: a.Email, Valid: true, Error: msg})
		return
	}
	// Consume first: a link sets one password, even under concurrent posts.
	if uid2, ok, err := s.store.ConsumeAccountLink(ctx, hash, time.Now()); err != nil || !ok || uid2 != uid {
		s.render(w, r, http.StatusNotFound, "setpassword", auth.Anonymous, "Set your password", setPasswordView{})
		return
	}
	if err := s.storePassword(ctx, uid, pw); err != nil {
		s.log.Error("set password failed", "err", err)
		http.Error(w, "saving the password failed; ask an admin for a new link", http.StatusInternalServerError)
		return
	}
	s.audit(r, "password-set", "success", a.Login, uid, "via", "link")
	// A reset link is not a way around the second factor (§5.5): with TOTP
	// on, or required, it continues to that step (at the new epoch).
	a2, ok, err := s.store.AccountByID(ctx, uid)
	if err != nil || !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	step, err := s.nextStep(ctx, a2)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if step != stepNone {
		s.startPending(w, r, a2, step)
		return
	}
	if err := s.renewSession(w, r, uid); err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/setup", http.StatusSeeOther)
}

// issueLink creates a set-password link for a local human account and
// returns its URL. by is the admin issuing it (0 = bootstrap admin).
func (s *Server) issueLink(r *http.Request, uid int64, by auth.Identity) (linkResult, error) {
	ctx := r.Context()
	a, ok, err := s.store.AccountByID(ctx, uid)
	if err != nil {
		return linkResult{}, err
	}
	if !ok {
		return linkResult{}, errNoAccount
	}
	if a.Kind != auth.KindHuman || a.Source != auth.SourceLocal || a.Email == "" {
		return linkResult{}, accountErr("set-password links are for local human accounts with an email")
	}
	raw, err := newToken()
	if err != nil {
		return linkResult{}, err
	}
	exp := time.Now().Add(linkTTL)
	if err := s.store.InsertAccountLink(ctx, uid, auth.HashToken(raw), exp, by.UserID); err != nil {
		return linkResult{}, err
	}
	s.audit(r, "password-link-issued", "success", by.Login, by.UserID, "target.user.id", uid, "target.user.email", a.Email)
	res := linkResult{URL: s.webBase(r) + "/set-password?t=" + url.QueryEscape(raw), Expires: exp, For: a.Email}
	if s.mailer != nil {
		if err := s.mailer.Send(ctx, linkMail(a, res.URL, exp)); err != nil {
			s.log.Error("mailing the set-password link failed", "user.id", uid, "err", err)
			res.MailErr = err.Error()
		} else {
			res.Mailed = true
		}
	}
	return res, nil
}

// linkResult is an issued set-password link and whether it was mailed.
type linkResult struct {
	URL     string
	Expires time.Time
	For     string // the account's email
	Mailed  bool
	MailErr string // mail configured but sending failed
}

// linkMail is the set-password mail.
func linkMail(a auth.Account, link string, exp time.Time) mail.Message {
	greet := "Hello,"
	if a.Name != "" {
		greet = "Hello " + a.Name + ","
	}
	return mail.Message{To: []string{a.Email}, Subject: "Set your tulli password",
		Text: greet + "\n\nan admin created a tulli account for you, or asked for a new password.\n" +
			"Set your password here (the link works once, until " + exp.UTC().Format("2006-01-02 15:04 UTC") + "):\n\n" +
			link + "\n\nIf you did not expect this mail, ignore it; nothing changes.\n"}
}

// webBase is the web UI's public URL: TULLI_PUBLIC_WEB_URL, or the address
// the admin's browser used.
func (s *Server) webBase(r *http.Request) string {
	if s.settings != nil {
		if u := s.settings.PublicWebURL(); u != "" {
			return u
		}
	}
	scheme := "http"
	if r.TLS != nil || (s.trustProxy && r.Header.Get("X-Forwarded-Proto") == "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// --- admin: users ---

type userRow struct {
	auth.Account
	State string       // "password set", "no password yet", "directory", "robot", "disabled ..."
	Self  bool         // the signed-in admin (cannot disable themselves)
	TOTP  bool         // two-factor sign-in is on (§5.5)
	SSO   *ssoLinkJSON // pending conversion to single sign-on (§5.4)
	// Sessions counts live browser sessions (§5.1).
	Sessions int
}

type usersView struct {
	Users []userRow
	Error string
	Link  linkResult // set-password link, shown once
	// Providers a local account can be marked for (SSO conversion, §5.4).
	Providers []oidc.Provider
}

func (s *Server) usersPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	s.renderUsers(w, r, me, usersView{})
}

func (s *Server) renderUsers(w http.ResponseWriter, r *http.Request, me auth.Identity, v usersView) {
	ctx := r.Context()
	ids, err := s.store.ListUsers(ctx)
	if err != nil {
		s.log.Error("list users failed", "err", err)
		http.Error(w, "list users failed", http.StatusInternalServerError)
		return
	}
	if v.Providers, err = s.store.ListOIDCProviders(ctx); err != nil {
		s.log.Error("list sign-in providers failed", "err", err)
	}
	for _, id := range ids {
		a, ok, err := s.store.AccountByID(ctx, id.UserID)
		if err != nil || !ok {
			continue
		}
		row := userRow{Account: a, Self: a.UserID == me.UserID}
		if a.Kind == auth.KindHuman {
			if ss, err := s.store.ListWebSessions(ctx, a.UserID, s.clock()); err == nil {
				row.Sessions = len(ss)
			}
		}
		_, row.TOTP, _ = s.store.TOTPByUser(ctx, a.UserID)
		if a.Source == auth.SourceLocal {
			if m, ok, err := s.store.SSOMarkByUser(ctx, a.UserID); err == nil && ok {
				sv := s.ssoLinkView(r, m)
				row.SSO = &sv
			}
		}
		switch {
		case a.Disabled == auth.DisabledByDirectory:
			row.State = "disabled (gone from the directory or its allowed group)"
		case a.Disabled == auth.DisabledByAdmin:
			row.State = "disabled by an admin"
		case a.Disabled == auth.DisabledStale:
			row.State = "disabled: no sign-in within the provider's window (signing in restores it)"
		case a.Kind == auth.KindRobot:
			row.State = "robot (tokens and keys only)"
		case a.Source == auth.SourceLDAP:
			row.State = "directory (LDAP)"
		case a.Source == auth.SourceOIDC:
			row.State = "single sign-on"
		case a.Email == "":
			row.State = "needs an email"
		case a.PasswordHash == "":
			row.State = "no password yet"
		default:
			row.State = "password set"
		}
		v.Users = append(v.Users, row)
	}
	status := http.StatusOK
	if v.Error != "" {
		status = http.StatusBadRequest
	}
	s.render(w, r, status, "users", me, "Users", v)
}

// newUserFromForm validates a create-user request (HTML form or JSON).
func newUserFromForm(name, email string, role auth.Role, kind auth.Kind) (auth.NewUser, string) {
	return newUser(name, email, "", role, kind, false)
}

// newUser validates a new user. A robot follows the robot rules (spec
// §5.6): viewer when no role is given, admin only with confirmAdmin.
func newUser(name, email, description string, role auth.Role, kind auth.Kind, confirmAdmin bool) (auth.NewUser, string) {
	name = strings.TrimSpace(name)
	if kind == auth.KindRobot {
		sp, err := auth.NormalizeRobot(auth.RobotSpec{Name: name, Description: description, Role: role, ConfirmAdmin: confirmAdmin})
		if err != nil {
			return auth.NewUser{}, "Robot: " + err.Error() + "."
		}
		return auth.NewUser{Name: sp.Name, Description: sp.Description, Role: sp.Role, Kind: kind}, ""
	}
	if roleRank(role) == 0 || !validKind(kind) {
		return auth.NewUser{}, "A valid role (viewer|reviewer|admin) and kind (human|robot) are required."
	}
	u := auth.NewUser{Name: name, Role: role, Kind: kind}
	e, err := auth.NormaliseEmail(email)
	if err != nil {
		return auth.NewUser{}, "A person needs a valid email address."
	}
	u.Email = e
	return u, ""
}

func (s *Server) usersCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	u, msg := newUser(r.FormValue("name"), r.FormValue("email"), "", auth.Role(r.FormValue("role")), auth.Kind(r.FormValue("kind")), r.FormValue("confirm_admin") != "")
	if msg != "" {
		s.renderUsers(w, r, me, usersView{Error: msg})
		return
	}
	uid, err := s.store.CreateUser(r.Context(), u)
	if err != nil {
		s.renderUsers(w, r, me, usersView{Error: "Creating the user failed (is the email or robot name already in use?)."})
		return
	}
	s.audit(r, "user-create", "success", me.Login, me.UserID, "target.user.id", uid, "target.user.email", u.Email, "target.user.roles", string(u.Role))
	if u.Kind != auth.KindHuman {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	// A new person needs a password: hand out the link right away.
	res, err := s.issueLink(r, uid, me)
	if err != nil {
		s.renderUsers(w, r, me, usersView{Error: "User created, but the set-password link failed: " + err.Error()})
		return
	}
	s.renderUsers(w, r, me, usersView{Link: res})
}

func (s *Server) usersPasswordLink(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	res, err := s.issueLink(r, uid, me)
	if err != nil {
		s.renderUsers(w, r, me, usersView{Error: "No link: " + err.Error()})
		return
	}
	s.renderUsers(w, r, me, usersView{Link: res})
}

func (s *Server) usersUpdateProfile(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	a, ok, err := s.store.AccountByID(ctx, uid)
	if err != nil || !ok {
		http.NotFound(w, r)
		return
	}
	if a.Kind == auth.KindRobot {
		s.renderUsers(w, r, me, usersView{Error: "Robots are edited on their robot page (/robots/" + strconv.FormatInt(uid, 10) + ")."})
		return
	}
	u, msg := newUserFromForm(r.FormValue("name"), r.FormValue("email"), auth.Role(r.FormValue("role")), a.Kind)
	if msg != "" {
		s.renderUsers(w, r, me, usersView{Error: msg})
		return
	}
	if err := s.store.UpdateUserProfile(ctx, uid, u.Name, u.Email, u.Role); err != nil {
		s.renderUsers(w, r, me, usersView{Error: "Saving failed (is the email already in use?)."})
		return
	}
	s.audit(r, "user-update", "success", me.Login, me.UserID, "target.user.id", uid, "target.user.email", u.Email, "target.user.roles", string(u.Role))
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (s *Server) apiPasswordLink(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathID(w, r)
	if !ok {
		return
	}
	res, err := s.issueLink(r, uid, me)
	if err != nil {
		if _, isAcct := err.(accountErr); isAcct {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeErr(w, http.StatusInternalServerError, "issuing the link failed")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"link": res.URL, "expires": res.Expires.UTC(), "mailed": res.Mailed,
		"mail_error": optStr(res.MailErr)})
}

// setDisabled disables (offboarding) or enables an account. An admin cannot
// disable themselves (no lockout by accident).
func (s *Server) setDisabled(r *http.Request, me auth.Identity, uid int64, disable bool) error {
	ctx := r.Context()
	a, ok, err := s.store.AccountByID(ctx, uid)
	if err != nil {
		return err
	}
	if !ok {
		return errNoAccount
	}
	if disable {
		if uid == me.UserID {
			return accountErr("you cannot disable your own account")
		}
		if err := s.store.DisableUser(ctx, uid, auth.DisabledByAdmin, time.Now()); err != nil {
			return err
		}
		s.audit(r, "user-disable", "success", me.Login, me.UserID, "target.user.id", uid, "target.user.email", a.Email)
		return nil
	}
	if a.Disabled == auth.DisabledStale {
		// The next sweep would disable it again: the person's own sign-in
		// through the provider is what restores it (spec §5.4).
		return accountErr("this account was disabled because its owner has not signed in through their provider for too long; it comes back when they sign in")
	}
	if err := s.store.EnableUser(ctx, uid); err != nil {
		return err
	}
	s.audit(r, "user-enable", "success", me.Login, me.UserID, "target.user.id", uid, "target.user.email", a.Email)
	return nil
}

func (s *Server) usersSetDisabled(disable bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		uid, ok := pathIDVal(r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if err := s.setDisabled(r, me, uid, disable); err != nil {
			s.renderUsers(w, r, me, usersView{Error: "Not changed: " + err.Error()})
			return
		}
		http.Redirect(w, r, "/users", http.StatusSeeOther)
	}
}

func (s *Server) apiSetDisabled(disable bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		uid, ok := pathID(w, r)
		if !ok {
			return
		}
		if err := s.setDisabled(r, me, uid, disable); err != nil {
			if _, isAcct := err.(accountErr); isAcct {
				writeError(w, http.StatusBadRequest, err)
				return
			}
			writeErr(w, http.StatusInternalServerError, "update failed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": uid, "disabled": disable})
	}
}

// accountTestMail sends the signed-in admin a test mail: the quickest check of
// the SMTP settings on a new instance.
func (s *Server) accountTestMail(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	switch {
	case s.mailer == nil:
		s.renderAccount(w, r, me, http.StatusBadRequest, accountView{Error: "Mail is not configured (TULLI_SMTP_URL, TULLI_MAIL_FROM)."})
		return
	case me.Email == "":
		s.renderAccount(w, r, me, http.StatusBadRequest, accountView{Error: "Your account has no email address to send to."})
		return
	}
	err := s.mailer.Send(r.Context(), mail.Message{To: []string{me.Email}, Subject: "tulli test mail",
		Text: "This is a test mail from tulli at " + s.webBase(r) + ".\nIf you can read it, mail works.\n"})
	if err != nil {
		s.log.Error("test mail failed", "err", err)
		s.renderAccount(w, r, me, http.StatusBadGateway, accountView{Error: "Sending failed: " + err.Error()})
		return
	}
	s.renderAccount(w, r, me, http.StatusOK, accountView{Message: "Test mail sent to " + me.Email + "."})
}

// setSecurityOfficer sets or clears the flag that allows fetch lookups
// (spec §5.9) and audits it as user.security_officer.
func (s *Server) setSecurityOfficer(r *http.Request, me auth.Identity, uid int64, on bool) error {
	ok, err := s.store.SetSecurityOfficer(r.Context(), uid, on)
	if err != nil {
		s.audit(r, "user.security_officer", "failure", me.Login, me.UserID, "target.user.id", uid, "security_officer", on)
		return err
	}
	if !ok {
		return accountErr("no such person")
	}
	s.audit(r, "user.security_officer", "success", me.Login, me.UserID, "target.user.id", uid, "security_officer", on)
	return nil
}

func (s *Server) usersSecurityOfficer(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err := s.setSecurityOfficer(r, me, uid, r.FormValue("on") == "1"); err != nil {
		s.renderUsers(w, r, me, usersView{Error: "Not changed: " + err.Error()})
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}
