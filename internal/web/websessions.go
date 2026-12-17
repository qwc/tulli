package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
)

// Server-side browser sessions (spec §5.1, #7). The cookie holds a random
// secret; the store keeps its SHA-256 hash with the user, epoch, times, IP
// and user agent. Signing out deletes the row, so a copied cookie dies with
// it. The pending second-step cookie (§5.5) stays a short signed cookie.

// touchEvery bounds how often a page view writes last_seen_at.
const touchEvery = time.Minute

// maxUserAgent bounds the stored user agent.
const maxUserAgent = 200

func hashSession(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// setSession starts a session for uid (bootstrapAdminUID for the bootstrap
// admin) at the given epoch and sets its cookie. On a store error nothing is
// written; see sessionFailed.
func (s *Server) setSession(w http.ResponseWriter, r *http.Request, uid, epoch int64) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic("session secret: " + err.Error()) // crypto/rand never fails on supported platforms
	}
	value := base64.RawURLEncoding.EncodeToString(raw)
	now := s.clock()
	stored := uid
	if uid == bootstrapAdminUID {
		stored = 0
	}
	ua := r.UserAgent()
	if len(ua) > maxUserAgent {
		ua = ua[:maxUserAgent]
	}
	if _, err := s.store.CreateWebSession(r.Context(), auth.NewWebSession{UserID: stored, Epoch: epoch,
		TokenHash: hashSession(value), IP: s.clientIP(r), UserAgent: ua, CreatedAt: now, ExpiresAt: now.Add(sessionTTL)}); err != nil {
		s.log.Error("storing the session failed", "user.id", stored, "err", err)
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    value,
		Path:     "/",
		Expires:  now.Add(sessionTTL),
		HttpOnly: true,
		Secure:   s.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// sessionFailed answers a sign-in whose session could not be stored.
func sessionFailed(w http.ResponseWriter) {
	http.Error(w, "signing in failed: the session could not be stored", http.StatusInternalServerError)
}

// clearSession ends the request's session, if any, and deletes its cookie.
func (s *Server) clearSession(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if err := s.store.DeleteWebSessionByHash(r.Context(), hashSession(c.Value)); err != nil {
			s.log.Error("deleting the session failed", "err", err)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.secureCookies,
		SameSite: http.SameSiteLaxMode,
	})
}

// sessionOf returns the live session row for a cookie value: present, not
// expired. Epoch and user checks are identityFromSession's.
func (s *Server) sessionOf(ctx context.Context, value string) (auth.WebSession, bool) {
	if value == "" {
		return auth.WebSession{}, false
	}
	ws, ok, err := s.store.WebSessionByHash(ctx, hashSession(value), s.clock())
	if err != nil {
		s.log.Error("session lookup failed", "err", err)
		return auth.WebSession{}, false
	}
	return ws, ok
}

// currentSession is the request's session row, if it has a live one.
func (s *Server) currentSession(r *http.Request) (auth.WebSession, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return auth.WebSession{}, false
	}
	return s.sessionOf(r.Context(), c.Value)
}

// identityFromSession resolves a session cookie. The bootstrap-admin session
// (no user) is honoured only while the bootstrap token is configured; a real
// user's row is re-read every request, so disable, demotion and an epoch bump
// end access at once.
func (s *Server) identityFromSession(ctx context.Context, value string) (auth.Identity, bool) {
	ws, ok := s.sessionOf(ctx, value)
	if !ok {
		return auth.Anonymous, false
	}
	if now := s.clock(); now.Sub(ws.LastSeenAt) >= touchEvery {
		if err := s.store.TouchWebSession(ctx, ws.ID, now); err != nil {
			s.log.Warn("recording session use failed", "err", err)
		}
	}
	if ws.UserID == 0 {
		if s.adminToken == "" {
			return auth.Anonymous, false // bootstrap disabled → its sessions are void
		}
		return bootstrapAdminIdentity(), true
	}
	a, ok, err := s.store.AccountByID(ctx, ws.UserID)
	if err != nil {
		s.log.Error("web session user lookup failed", "err", err)
		return auth.Anonymous, false
	}
	// A bumped epoch (password changed, "sign out everywhere") voids the
	// session; robots never hold sessions.
	if !ok || a.SessionEpoch != ws.Epoch || a.Kind != auth.KindHuman || a.Disabled != "" {
		return auth.Anonymous, false
	}
	return a.Identity, true
}

// --- views ---

type sessionRow struct {
	auth.WebSession
	Current bool
}

func (s *Server) sessionRows(r *http.Request, uid int64) ([]sessionRow, error) {
	list, err := s.store.ListWebSessions(r.Context(), uid, s.clock())
	if err != nil {
		return nil, err
	}
	cur, _ := s.currentSession(r)
	out := make([]sessionRow, 0, len(list))
	for _, ws := range list {
		out = append(out, sessionRow{WebSession: ws, Current: ws.ID == cur.ID})
	}
	return out, nil
}

// accountSessionRevoke ends one of the signed-in user's sessions. Ending the
// current one signs this browser out.
func (s *Server) accountSessionRevoke(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	sid, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil || me.UserID == 0 {
		http.NotFound(w, r)
		return
	}
	cur, _ := s.currentSession(r)
	ok, err := s.store.DeleteWebSession(r.Context(), me.UserID, sid)
	if err != nil {
		http.Error(w, "ending the session failed", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.audit(r, "session.revoke", "success", me.Login, me.UserID, "target.user.id", me.UserID, "tulli.session.id", sid)
	if sid == cur.ID {
		s.clearSession(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/account?done=session#sessions", http.StatusSeeOther)
}

// usersSessionsRevoke lets an admin end all of a person's sessions.
func (s *Server) usersSessionsRevoke(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	n, err := s.store.DeleteWebSessions(r.Context(), uid)
	if err != nil {
		s.renderUsers(w, r, me, usersView{Error: "Ending the sessions failed."})
		return
	}
	s.audit(r, "session.revoke", "success", me.Login, me.UserID, "target.user.id", uid, "tulli.session.count", n)
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

// --- API ---

type sessionJSON struct {
	ID         int64     `json:"id"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	IP         string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
	Current    bool      `json:"current"`
}

func toSessionJSON(rows []sessionRow) []sessionJSON {
	out := make([]sessionJSON, 0, len(rows))
	for _, r := range rows {
		out = append(out, sessionJSON{ID: r.ID, CreatedAt: r.CreatedAt, LastSeenAt: r.LastSeenAt, ExpiresAt: r.ExpiresAt,
			IP: r.IP, UserAgent: r.UserAgent, Current: r.Current})
	}
	return out
}

// apiSessions lists the caller's own sessions (admin=false) or user {id}'s.
func (s *Server) apiSessions(admin bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		uid := me.UserID
		if admin {
			var ok bool
			if uid, ok = pathIDVal(r); !ok {
				writeErr(w, http.StatusNotFound, "no such user")
				return
			}
		}
		rows, err := s.sessionRows(r, uid)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "listing sessions failed")
			return
		}
		writeJSON(w, http.StatusOK, toSessionJSON(rows))
	}
}

// apiSessionDelete ends one session of the caller (admin=false) or of user
// {id}. Another user's session id answers 404, like one that is gone.
func (s *Server) apiSessionDelete(admin bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		uid := me.UserID
		if admin {
			var ok bool
			if uid, ok = pathIDVal(r); !ok {
				writeErr(w, http.StatusNotFound, "no such user")
				return
			}
		}
		sid, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
		if err != nil {
			writeErr(w, http.StatusNotFound, "no such session")
			return
		}
		ok, err := s.store.DeleteWebSession(r.Context(), uid, sid)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "ending the session failed")
			return
		}
		if !ok {
			writeErr(w, http.StatusNotFound, "no such session")
			return
		}
		s.audit(r, "session.revoke", "success", me.Login, me.UserID, "target.user.id", uid, "tulli.session.id", sid)
		w.WriteHeader(http.StatusNoContent)
	}
}

// apiSessionsDeleteAll ends all of user {id}'s sessions (admin).
func (s *Server) apiSessionsDeleteAll(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathIDVal(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "no such user")
		return
	}
	n, err := s.store.DeleteWebSessions(r.Context(), uid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ending the sessions failed")
		return
	}
	s.audit(r, "session.revoke", "success", me.Login, me.UserID, "target.user.id", uid, "tulli.session.count", n)
	writeJSON(w, http.StatusOK, map[string]int{"ended": n})
}
