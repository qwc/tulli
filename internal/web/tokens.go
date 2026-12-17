package web

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/fielderr"
)

// Scoped tokens (spec §5.1): people manage their own on /account/tokens; an
// admin manages anyone's (robots have no other way) on /users/{id}/tokens.
// A new token's secret is shown once; only its hash is stored.

// tokenRequest is a token to create, from a form or JSON.
type tokenRequest struct {
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays int      `json:"expires_in_days"` // 0 = never
}

const maxTokenName = 100

func (t tokenRequest) validate(owner auth.Account) (auth.NewToken, error) {
	name := strings.TrimSpace(t.Name)
	if name == "" {
		return auth.NewToken{}, fielderr.New("name", "give the token a name, e.g. the machine it is for")
	}
	if len(name) > maxTokenName {
		return auth.NewToken{}, fielderr.New("name", "the name is too long")
	}
	scopes, err := auth.ParseScopes(t.Scopes)
	if err != nil {
		return auth.NewToken{}, fielderr.Errorf("scopes", "%w", err)
	}
	days := t.ExpiresInDays
	if owner.Kind == auth.KindRobot {
		// A robot token always expires (spec §5.6): 0 means the default.
		if days, err = auth.RobotTokenDays(days); err != nil {
			return auth.NewToken{}, err
		}
	} else if days < 0 || days > 3650 {
		return auth.NewToken{}, fielderr.New("expires_in_days", "expiry must be between 0 (never) and 3650 days")
	}
	nt := auth.NewToken{UserID: owner.UserID, Name: name, Scopes: scopes, LifetimeDays: days}
	if days > 0 {
		nt.ExpiresAt = time.Now().Add(time.Duration(days) * 24 * time.Hour)
	}
	return nt, nil
}

// mintToken creates a token and returns its secret (shown once).
func (s *Server) mintToken(r *http.Request, by auth.Identity, owner auth.Account, req tokenRequest) (string, int64, auth.NewToken, error) {
	nt, err := req.validate(owner)
	if err != nil {
		return "", 0, nt, err
	}
	raw, err := newToken()
	if err != nil {
		return "", 0, nt, err
	}
	nt.Hash = auth.HashToken(raw)
	id, err := s.store.CreateToken(r.Context(), nt)
	if err != nil {
		return "", 0, nt, err
	}
	scopes := make([]string, len(nt.Scopes))
	for i, sc := range nt.Scopes {
		scopes[i] = string(sc)
	}
	s.audit(r, "token-create", "success", by.Login, by.UserID, "target.user.id", owner.UserID,
		"token.id", id, "token.name", nt.Name, "token.scopes", strings.Join(scopes, ","))
	return raw, id, nt, nil
}

func formTokenRequest(r *http.Request) tokenRequest {
	days, _ := strconv.Atoi(r.FormValue("expires_in_days"))
	return tokenRequest{Name: r.FormValue("name"), Scopes: r.Form["scope"], ExpiresInDays: days}
}

// --- HTML ---

type tokensView struct {
	Owner     auth.Account
	Self      bool   // the owner is the viewer
	Base      string // /account/tokens or /users/{id}/tokens
	Tokens    []tokenRow
	NewSecret string // shown once
	NewName   string
	Error     string
	Scopes    []auth.Scope
}

type tokenRow struct {
	auth.TokenInfo
	State string // live, expired, revoked
}

func (s *Server) renderTokens(w http.ResponseWriter, r *http.Request, me auth.Identity, owner auth.Account, status int, v tokensView) {
	v.Owner, v.Self, v.Scopes = owner, owner.UserID == me.UserID, auth.AllScopes
	v.Base = "/account/tokens"
	if !v.Self {
		v.Base = "/users/" + strconv.FormatInt(owner.UserID, 10) + "/tokens"
	}
	list, err := s.store.ListTokens(r.Context(), owner.UserID)
	if err != nil {
		s.log.Error("list tokens failed", "err", err)
		http.Error(w, "list tokens failed", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	for i := len(list) - 1; i >= 0; i-- { // newest first
		t := list[i]
		row := tokenRow{TokenInfo: t, State: "live"}
		switch {
		case !t.RevokedAt.IsZero():
			row.State = "revoked"
		case !t.Live(now):
			row.State = "expired"
		}
		v.Tokens = append(v.Tokens, row)
	}
	s.render(w, r, status, "tokens", me, "Tokens", v)
}

// tokenOwner resolves whose tokens a request manages: the viewer on
// /account/tokens, the path user on /users/{id}/tokens (admin-guarded).
func (s *Server) tokenOwner(w http.ResponseWriter, r *http.Request, me auth.Identity, ofPath bool) (auth.Account, bool) {
	uid := me.UserID
	if ofPath {
		var ok bool
		if uid, ok = pathIDVal(r); !ok {
			http.NotFound(w, r)
			return auth.Account{}, false
		}
	}
	if uid == 0 {
		s.render(w, r, http.StatusForbidden, "account", me, "Account",
			accountView{Bootstrap: true, Error: "The bootstrap admin has no stored account, so no tokens. Create a real user."})
		return auth.Account{}, false
	}
	a, ok, err := s.store.AccountByID(r.Context(), uid)
	if err != nil || !ok {
		http.NotFound(w, r)
		return auth.Account{}, false
	}
	return a, true
}

func (s *Server) tokensPage(ofPath bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		if owner, ok := s.tokenOwner(w, r, me, ofPath); ok {
			s.renderTokens(w, r, me, owner, http.StatusOK, tokensView{})
		}
	}
}

func (s *Server) tokensCreate(ofPath bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		owner, ok := s.tokenOwner(w, r, me, ofPath)
		if !ok {
			return
		}
		raw, _, nt, err := s.mintToken(r, me, owner, formTokenRequest(r))
		if err != nil {
			s.renderTokens(w, r, me, owner, http.StatusBadRequest, tokensView{Error: err.Error()})
			return
		}
		s.renderTokens(w, r, me, owner, http.StatusOK, tokensView{NewSecret: raw, NewName: nt.Name})
	}
}

func (s *Server) tokensRevoke(ofPath bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		owner, ok := s.tokenOwner(w, r, me, ofPath)
		if !ok {
			return
		}
		tid, err := strconv.ParseInt(r.PathValue("tid"), 10, 64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		// Scoped to the owner: a token id of someone else revokes nothing.
		done, err := s.store.RevokeToken(r.Context(), owner.UserID, tid, time.Now())
		if err != nil || !done {
			s.renderTokens(w, r, me, owner, http.StatusNotFound, tokensView{Error: "No such live token."})
			return
		}
		s.audit(r, "token-revoke", "success", me.Login, me.UserID, "target.user.id", owner.UserID, "token.id", tid)
		base := "/account/tokens"
		if ofPath {
			base = "/users/" + strconv.FormatInt(owner.UserID, 10) + "/tokens"
		}
		http.Redirect(w, r, base, http.StatusSeeOther)
	}
}

// --- JSON API ---

type tokenJSON struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	// Robots (spec §5.6): the lifetime it was created with, and the token
	// that replaced it (it lives on until expires_at, the grace period).
	LifetimeDays *int   `json:"lifetime_days"`
	RotatedTo    *int64 `json:"rotated_to"`
}

func tokenJSONOf(t auth.TokenInfo) tokenJSON {
	sc := make([]string, len(t.Scopes))
	for k, x := range t.Scopes {
		sc[k] = string(x)
	}
	return tokenJSON{ID: t.ID, Name: t.Name, Scopes: sc, CreatedAt: t.CreatedAt.UTC(),
		LastUsedAt: optTime(t.LastUsedAt), ExpiresAt: optTime(t.ExpiresAt), RevokedAt: optTime(t.RevokedAt),
		LifetimeDays: optNum(t.LifetimeDays), RotatedTo: optNum(t.RotatedTo)}
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func (s *Server) apiTokensList(ofPath bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		uid, ok := s.apiTokenOwner(w, r, me, ofPath)
		if !ok {
			return
		}
		list, err := s.store.ListTokens(r.Context(), uid)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "list tokens failed")
			return
		}
		out := make([]tokenJSON, len(list))
		for i, t := range list {
			out[i] = tokenJSONOf(t)
		}
		writeList(w, out)
	}
}

func (s *Server) apiTokenOwner(w http.ResponseWriter, r *http.Request, me auth.Identity, ofPath bool) (int64, bool) {
	uid := me.UserID
	if ofPath {
		var ok bool
		if uid, ok = pathID(w, r); !ok {
			return 0, false
		}
	}
	if uid == 0 {
		writeErr(w, http.StatusBadRequest, "the bootstrap admin has no stored account")
		return 0, false
	}
	return uid, true
}

func (s *Server) apiTokensCreate(ofPath bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		uid, ok := s.apiTokenOwner(w, r, me, ofPath)
		if !ok {
			return
		}
		owner, ok, err := s.store.AccountByID(r.Context(), uid)
		if err != nil || !ok {
			writeErr(w, http.StatusNotFound, "no such user")
			return
		}
		// An empty body keeps the pre-§5.1 behaviour of this endpoint for
		// admins: an unnamed git+api token.
		req := tokenRequest{Name: "token", Scopes: []string{"git", "api"}}
		if r.ContentLength != 0 {
			req = tokenRequest{}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
				writeErr(w, http.StatusBadRequest, "bad JSON body")
				return
			}
		}
		raw, tid, _, err := s.mintToken(r, me, owner, req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		// The token object, and the secret this once.
		out := struct {
			tokenJSON
			Token string `json:"token"`
		}{Token: raw}
		if t, ok := s.tokenOf(r, uid, tid); ok {
			out.tokenJSON = t
		} else {
			out.ID = tid
		}
		w.Header().Set("Location", strings.TrimSuffix(r.URL.Path, "/")+"/"+strconv.FormatInt(tid, 10))
		writeJSON(w, http.StatusCreated, out)
	}
}

func (s *Server) apiTokensRevoke(ofPath bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		uid, ok := s.apiTokenOwner(w, r, me, ofPath)
		if !ok {
			return
		}
		tid, err := strconv.ParseInt(r.PathValue("tid"), 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "bad token id")
			return
		}
		done, err := s.store.RevokeToken(r.Context(), uid, tid, time.Now())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "revoke failed")
			return
		}
		if !done {
			writeErr(w, http.StatusNotFound, "no such live token")
			return
		}
		s.audit(r, "token-revoke", "success", me.Login, me.UserID, "target.user.id", uid, "token.id", tid)
		writeJSON(w, http.StatusOK, map[string]any{"revoked": tid})
	}
}

// tokenOf finds one of uid's tokens by id (live, expired or revoked).
func (s *Server) tokenOf(r *http.Request, uid, tid int64) (tokenJSON, bool) {
	list, err := s.store.ListTokens(r.Context(), uid)
	if err != nil {
		return tokenJSON{}, false
	}
	for _, t := range list {
		if t.ID == tid {
			return tokenJSONOf(t), true
		}
	}
	return tokenJSON{}, false
}

func (s *Server) apiTokenGet(ofPath bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		uid, ok := s.apiTokenOwner(w, r, me, ofPath)
		if !ok {
			return
		}
		tid, err := strconv.ParseInt(r.PathValue("tid"), 10, 64)
		if err != nil {
			writeErr(w, http.StatusNotFound, "no such token")
			return
		}
		// Scoped to the owner: someone else's token id is 404.
		t, found := s.tokenOf(r, uid, tid)
		if !found {
			writeErr(w, http.StatusNotFound, "no such token")
			return
		}
		writeJSON(w, http.StatusOK, t)
	}
}
