package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/oidc"
)

// Converting a local account to SSO is an admin action only (spec §5.4): the
// admin marks the account for one provider; the person's next sign-in there
// with a matching verified email links it and removes the password.

type ssoLinkJSON struct {
	UserID       int64     `json:"user_id"`
	ProviderID   int64     `json:"provider_id"`
	ProviderSlug string    `json:"provider_slug,omitempty"`
	CreatedBy    int64     `json:"created_by,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
	Expired      bool      `json:"expired"`
}

func (s *Server) ssoLinkView(r *http.Request, m oidc.SSOMark) ssoLinkJSON {
	v := ssoLinkJSON{UserID: m.UserID, ProviderID: m.ProviderID, CreatedBy: m.CreatedBy, ExpiresAt: m.ExpiresAt.UTC(),
		Expired: !time.Now().Before(m.ExpiresAt)}
	if p, ok, err := s.store.OIDCProviderByID(r.Context(), m.ProviderID); err == nil && ok {
		v.ProviderSlug = p.Slug
	}
	return v
}

// markSSO validates and stores the mark; the int is the HTTP status on error.
func (s *Server) markSSO(r *http.Request, me auth.Identity, uid, providerID int64) (oidc.SSOMark, int, error) {
	ctx := r.Context()
	a, ok, err := s.store.AccountByID(ctx, uid)
	if err != nil {
		return oidc.SSOMark{}, http.StatusInternalServerError, errors.New("reading the account failed")
	}
	if !ok {
		return oidc.SSOMark{}, http.StatusNotFound, errNoAccount
	}
	if a.Kind != auth.KindHuman || a.Source != auth.SourceLocal || a.Email == "" {
		return oidc.SSOMark{}, http.StatusBadRequest, errors.New("only a local person's account with an email can be converted to single sign-on")
	}
	p, ok, err := s.store.OIDCProviderByID(ctx, providerID)
	if err != nil {
		return oidc.SSOMark{}, http.StatusInternalServerError, errors.New("reading the provider failed")
	}
	if !ok {
		return oidc.SSOMark{}, http.StatusBadRequest, errors.New("no such provider")
	}
	m := oidc.SSOMark{UserID: uid, ProviderID: p.ID, ExpiresAt: time.Now().Add(oidc.SSOMarkTTL)}
	if me.UserID > 0 {
		m.CreatedBy = me.UserID
	}
	if err := s.store.PutSSOMark(ctx, m); err != nil {
		s.log.Error("put sso mark failed", "err", err)
		return oidc.SSOMark{}, http.StatusInternalServerError, errors.New("saving the mark failed")
	}
	s.audit(r, "user-sso-link", "success", a.Login, a.UserID, "tulli.oidc.slug", p.Slug,
		"tulli.oidc.expires", m.ExpiresAt.UTC().Format(time.RFC3339))
	return m, http.StatusOK, nil
}

func (s *Server) unmarkSSO(r *http.Request, uid int64) (bool, error) {
	gone, err := s.store.DeleteSSOMark(r.Context(), uid)
	if err == nil && gone {
		login := strconv.FormatInt(uid, 10)
		if a, ok, _ := s.store.AccountByID(r.Context(), uid); ok {
			login = a.Login
		}
		s.audit(r, "user-sso-link-cancel", "success", login, uid)
	}
	return gone, err
}

// GET /api/v1/users/{id}/sso-link
func (s *Server) apiGetSSOLink(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	uid, ok := pathID(w, r)
	if !ok {
		return
	}
	m, found, err := s.store.SSOMarkByUser(r.Context(), uid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "reading the mark failed")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no single sign-on mark for this account")
		return
	}
	writeJSON(w, http.StatusOK, s.ssoLinkView(r, m))
}

// PUT /api/v1/users/{id}/sso-link {"provider_id": N}
func (s *Server) apiPutSSOLink(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathID(w, r)
	if !ok {
		return
	}
	var in struct {
		ProviderID int64 `json:"provider_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil || in.ProviderID == 0 {
		writeErr(w, http.StatusBadRequest, `body must be {"provider_id": <id>}`)
		return
	}
	m, code, err := s.markSSO(r, me, uid, in.ProviderID)
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.ssoLinkView(r, m))
}

// DELETE /api/v1/users/{id}/sso-link
func (s *Server) apiDeleteSSOLink(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	uid, ok := pathID(w, r)
	if !ok {
		return
	}
	gone, err := s.unmarkSSO(r, uid)
	switch {
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "deleting the mark failed")
	case !gone:
		writeErr(w, http.StatusNotFound, "no single sign-on mark for this account")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// POST /users/{id}/sso-link (provider_id) and /users/{id}/sso-link/cancel
func (s *Server) usersSSOLink(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	pid, _ := strconv.ParseInt(r.FormValue("provider_id"), 10, 64)
	if _, _, err := s.markSSO(r, me, uid, pid); err != nil {
		s.renderUsers(w, r, me, usersView{Error: "No mark: " + err.Error()})
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (s *Server) usersSSOLinkCancel(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if _, err := s.unmarkSSO(r, uid); err != nil {
		s.renderUsers(w, r, me, usersView{Error: "Cancelling failed."})
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}
