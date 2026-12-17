package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/oidc"
)

// Signing in through a provider (spec §5.4): the authorization code flow with
// PKCE (S256), state and nonce, as a confidential client.

const (
	oidcFlowCookie = "tulli_oidc"
	oidcFlowTTL    = 10 * time.Minute
)

// oidcSigningAlgs are the ID token algorithms accepted: asymmetric only, so
// "none" and HS256 signed with a public key are refused.
var oidcSigningAlgs = []string{gooidc.RS256, gooidc.RS384, gooidc.RS512, gooidc.ES256, gooidc.ES384, gooidc.ES512,
	gooidc.PS256, gooidc.PS384, gooidc.PS512, gooidc.EdDSA}

// oidcFlow is the short-lived state of one sign-in attempt, kept in a signed
// cookie between the redirect to the IdP and the callback.
type oidcFlow struct {
	Slug     string `json:"s"`
	State    string `json:"st"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Return   string `json:"r,omitempty"`
	Expires  int64  `json:"e"`
}

// flowMAC signs the flow cookie with the session secret, domain-separated
// from session cookies so one can never pass for the other.
func (s *Server) flowMAC(payload string) string {
	m := hmac.New(sha256.New, s.sessions.secret)
	m.Write([]byte("tulli oidc flow\x00"))
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *Server) setFlowCookie(w http.ResponseWriter, f oidcFlow) {
	b, _ := json.Marshal(f)
	payload := base64.RawURLEncoding.EncodeToString(b)
	http.SetCookie(w, &http.Cookie{
		Name: oidcFlowCookie, Value: payload + "." + s.flowMAC(payload), Path: "/login/oidc/",
		MaxAge: int(oidcFlowTTL / time.Second), HttpOnly: true, Secure: s.secureCookies,
		SameSite: http.SameSiteLaxMode, // the IdP's redirect back is a top-level GET
	})
}

func (s *Server) clearFlowCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: oidcFlowCookie, Value: "", Path: "/login/oidc/", MaxAge: -1,
		HttpOnly: true, Secure: s.secureCookies, SameSite: http.SameSiteLaxMode})
}

func (s *Server) readFlowCookie(r *http.Request) (oidcFlow, bool) {
	c, err := r.Cookie(oidcFlowCookie)
	if err != nil {
		return oidcFlow{}, false
	}
	payload, sig, ok := strings.Cut(c.Value, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(s.flowMAC(payload))) {
		return oidcFlow{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return oidcFlow{}, false
	}
	var f oidcFlow
	if json.Unmarshal(b, &f) != nil || time.Now().Unix() >= f.Expires {
		return oidcFlow{}, false
	}
	return f, true
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("random: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// oidcRP caches discovery per issuer (go-oidc refreshes the JWKS itself).
type oidcRP struct {
	mu     sync.Mutex
	byIss  map[string]*gooidc.Provider
	client *http.Client
}

func (rp *oidcRP) discover(ctx context.Context, issuer string) (*gooidc.Provider, error) {
	rp.mu.Lock()
	defer rp.mu.Unlock()
	if p, ok := rp.byIss[issuer]; ok {
		return p, nil
	}
	p, err := gooidc.NewProvider(gooidc.ClientContext(ctx, rp.client), issuer)
	if err != nil {
		return nil, err
	}
	if rp.byIss == nil {
		rp.byIss = map[string]*gooidc.Provider{}
	}
	rp.byIss[issuer] = p
	return p, nil
}

// WithOIDCHTTPClient sets the client used for discovery, JWKS and the code
// exchange (tests; the default has a 15 s timeout).
func (s *Server) WithOIDCHTTPClient(c *http.Client) *Server {
	s.oidcRP.client = c
	return s
}

// WithProduction tells the server it runs in production (TULLI_ENV): a
// provider then needs public_web_url for its redirect URI (§5.4).
func (s *Server) WithProduction(on bool) *Server {
	s.production = on
	return s
}

// signInProviders are the providers shown as buttons on the sign-in page.
func (s *Server) signInProviders(ctx context.Context) []oidc.Provider {
	list, err := s.store.ListOIDCProviders(ctx)
	if err != nil {
		s.log.Error("list sign-in providers failed", "err", err)
		return nil
	}
	out := list[:0]
	for _, p := range list {
		if p.Enabled {
			out = append(out, p)
		}
	}
	return out
}

// oauthConfig is the client configuration for p; it resolves the secret and,
// for OIDC types, discovers the endpoints (rp is nil for github).
func (s *Server) oauthConfig(r *http.Request, p oidc.Provider) (*oauth2.Config, *gooidc.Provider, error) {
	var (
		endpoint oauth2.Endpoint
		scopes   []string
		rp       *gooidc.Provider
	)
	if p.Type == oidc.TypeGitHub {
		authURL, tokenURL := oidc.GitHubEndpoints(p.Issuer)
		endpoint = oauth2.Endpoint{AuthURL: authURL, TokenURL: tokenURL, AuthStyle: oauth2.AuthStyleInParams}
		scopes = append(slices.Clone(oidc.GitHubScopes), p.Scopes...)
	} else {
		var err error
		if rp, err = s.oidcRP.discover(r.Context(), p.Issuer); err != nil {
			return nil, nil, fmt.Errorf("discovery: %w", err)
		}
		endpoint = rp.Endpoint()
		scopes = append([]string{gooidc.ScopeOpenID, "email", "profile"}, p.Scopes...)
	}
	secret, err := s.oidcSecrets.Resolve(p.SecretRef)
	if err != nil {
		return nil, nil, fmt.Errorf("client secret: %w", err)
	}
	return &oauth2.Config{ClientID: p.ClientID, ClientSecret: string(secret), Endpoint: endpoint,
		RedirectURL: s.webBase(r) + p.CallbackPath(), Scopes: scopes}, rp, nil
}

// usableProvider looks up an enabled provider.
func (s *Server) usableProvider(r *http.Request) (oidc.Provider, error) {
	p, ok, err := s.store.OIDCProviderBySlug(r.Context(), r.PathValue("slug"))
	switch {
	case err != nil:
		return p, err
	case !ok || !p.Enabled:
		return p, &oidc.Refusal{Reason: "unknown or disabled provider"}
	case s.production && s.publicWebURL() == "":
		return p, errors.New("public_web_url is not set (needed for the redirect URI in production)")
	}
	return p, nil
}

func (s *Server) publicWebURL() string {
	if s.settings == nil {
		return ""
	}
	return s.settings.PublicWebURL()
}

// getOIDCStart: GET /login/oidc/{slug}?return=/path.
func (s *Server) getOIDCStart(w http.ResponseWriter, r *http.Request) {
	p, err := s.usableProvider(r)
	if err != nil {
		s.oidcFailed(w, r, p, err)
		return
	}
	cfg, _, err := s.oauthConfig(r, p)
	if err != nil {
		s.oidcFailed(w, r, p, err)
		return
	}
	f := oidcFlow{Slug: p.Slug, State: randomToken(), Verifier: oauth2.GenerateVerifier(),
		Return: safeReturn(r.URL.Query().Get("return"), ""), Expires: time.Now().Add(oidcFlowTTL).Unix()}
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(f.Verifier)}
	if p.Type != oidc.TypeGitHub { // no ID token, so no nonce; state and PKCE protect the flow
		f.Nonce = randomToken()
		opts = append(opts, gooidc.Nonce(f.Nonce))
	}
	s.setFlowCookie(w, f)
	http.Redirect(w, r, cfg.AuthCodeURL(f.State, opts...), http.StatusFound)
}

// getOIDCCallback: GET /login/oidc/{slug}/callback.
func (s *Server) getOIDCCallback(w http.ResponseWriter, r *http.Request) {
	f, ok := s.readFlowCookie(r)
	s.clearFlowCookie(w) // one attempt per flow, whatever happens
	p, err := s.usableProvider(r)
	if err != nil {
		s.oidcFailed(w, r, p, err)
		return
	}
	q := r.URL.Query()
	switch {
	case !ok:
		s.oidcFailed(w, r, p, &oidc.Refusal{Reason: "no or expired sign-in state (cookie)"})
		return
	case f.Slug != p.Slug || q.Get("state") == "" || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(f.State)) != 1:
		s.oidcFailed(w, r, p, &oidc.Refusal{Reason: "state mismatch"})
		return
	case q.Get("error") != "":
		s.oidcFailed(w, r, p, &oidc.Refusal{Reason: "the provider returned an error: " + truncate(q.Get("error"), 64)})
		return
	}
	claims, err := s.oidcExchange(r, p, f, q.Get("code"))
	if err != nil {
		s.oidcFailed(w, r, p, err)
		return
	}
	res, err := oidc.SignIn(r.Context(), s.store, p, claims, time.Now())
	if err != nil {
		s.oidcFailed(w, r, p, err)
		return
	}
	a := res.Account
	kv := []any{"provider", p.IdentityProvider(), "method", "oidc"}
	switch {
	case res.Converted:
		s.audit(r, "user-sso-linked", "success", a.Login, a.UserID, "tulli.oidc.slug", p.Slug)
		kv = append(kv, "tulli.oidc.linked", "converted")
	case res.Created:
		kv = append(kv, "tulli.oidc.linked", "created")
	case res.Linked:
		kv = append(kv, "tulli.oidc.linked", "linked")
	}
	if res.Reenabled {
		s.audit(r, "user-enable", "success", a.Login, a.UserID, "target.user.id", a.UserID,
			"reason", "signed in through "+p.Slug+" after the sign-in window closed")
	}
	if len(res.TeamsAdded)+len(res.TeamsRemoved) > 0 {
		s.audit(r, "team-membership-sync", "success", a.Login, a.UserID, "target.user.id", a.UserID,
			"tulli.team.source", p.IdentityProvider(), "tulli.team.added", res.TeamsAdded, "tulli.team.removed", res.TeamsRemoved)
	}
	s.audit(r, "login", "success", a.Login, a.UserID, kv...)
	if err := s.setSession(w, r, a.UserID, a.SessionEpoch); err != nil {
		sessionFailed(w)
		return
	}
	if f.Return != "" {
		http.Redirect(w, r, f.Return, http.StatusSeeOther)
		return
	}
	if has, err := s.store.HasLiveCredentials(r.Context(), a.UserID); err == nil && !has {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// oidcExchange trades the code for tokens and verifies the ID token:
// signature (JWKS, asymmetric only), iss, aud, exp, nonce; entra: tid.
// github has no ID token: the access token reads the person from the API.
func (s *Server) oidcExchange(r *http.Request, p oidc.Provider, f oidcFlow, code string) (oidc.Claims, error) {
	if code == "" {
		return oidc.Claims{}, &oidc.Refusal{Reason: "no authorization code"}
	}
	ctx := gooidc.ClientContext(r.Context(), s.oidcRP.client)
	cfg, rp, err := s.oauthConfig(r.WithContext(ctx), p)
	if err != nil {
		return oidc.Claims{}, err
	}
	tok, err := cfg.Exchange(context.WithValue(ctx, oauth2.HTTPClient, s.oidcRP.client), code, oauth2.VerifierOption(f.Verifier))
	if err != nil {
		return oidc.Claims{}, &oidc.Refusal{Reason: "code exchange failed: " + truncate(err.Error(), 200)}
	}
	if p.Type == oidc.TypeGitHub {
		if tok.AccessToken == "" {
			return oidc.Claims{}, &oidc.Refusal{Reason: "no access token in the token response"}
		}
		teams, err := s.store.ListTeams(ctx)
		if err != nil {
			return oidc.Claims{}, err
		}
		return oidc.GitHubClaims(ctx, s.oidcRP.client, p, tok.AccessToken, access.TeamNamesOIDCTeam(teams, p.Slug))
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return oidc.Claims{}, &oidc.Refusal{Reason: "no ID token in the token response"}
	}
	idt, err := rp.Verifier(&gooidc.Config{ClientID: p.ClientID, SupportedSigningAlgs: oidcSigningAlgs}).Verify(ctx, raw)
	if err != nil {
		return oidc.Claims{}, &oidc.Refusal{Reason: "ID token rejected: " + truncate(err.Error(), 200)}
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(f.Nonce)) != 1 {
		return oidc.Claims{}, &oidc.Refusal{Reason: "nonce mismatch"}
	}
	var m map[string]any
	if err := idt.Claims(&m); err != nil {
		return oidc.Claims{}, &oidc.Refusal{Reason: "unreadable claims"}
	}
	return claimsFrom(p, idt.Subject, m)
}

// claimsFrom normalizes the ID token's claims for p's type.
func claimsFrom(p oidc.Provider, sub string, m map[string]any) (oidc.Claims, error) {
	c := oidc.Claims{Subject: sub, Email: strings.TrimSpace(claimString(m, "email")), Name: claimString(m, "name"),
		AMR: claimStrings(m, "amr")}
	switch v := m["email_verified"].(type) {
	case bool:
		c.EmailVerified = v
	case string:
		c.EmailVerified = v == "true"
	}
	switch p.Type {
	case oidc.TypeEntra:
		if !strings.EqualFold(claimString(m, "tid"), p.TenantID) {
			return c, &oidc.Refusal{Reason: "tenant (tid) mismatch"}
		}
		c.Subject = claimString(m, "oid") // stable across app registrations
		if c.Subject == "" {
			return c, &oidc.Refusal{Reason: "no oid claim"}
		}
		c.EmailVerified = false // Entra does not verify email; trusted domains decide
	case oidc.TypeGoogle:
		if hd := claimString(m, "hd"); hd != "" {
			c.Groups = []string{hd}
		}
	}
	if p.GroupsClaim != "" && p.Type != oidc.TypeGoogle {
		c.Groups = claimStrings(m, p.GroupsClaim)
	}
	return c, nil
}

func claimString(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

// claimStrings reads a claim that is a list of strings, or one string.
func claimStrings(m map[string]any, k string) []string {
	switch v := m[k].(type) {
	case string:
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// oidcFailed audits the reason and shows the person one generic message.
func (s *Server) oidcFailed(w http.ResponseWriter, r *http.Request, p oidc.Provider, err error) {
	slug := p.Slug
	if slug == "" {
		slug = r.PathValue("slug")
	}
	status := http.StatusForbidden
	reason := err.Error()
	if !oidc.IsRefusal(err) {
		status = http.StatusServiceUnavailable
		s.log.Error("oidc sign-in failed", "provider", slug, "err", err)
	} else {
		reason = strings.TrimPrefix(reason, "sign-in refused: ")
	}
	s.audit(r, "login", "failure", "", 0, "provider", "oidc:"+slug, "method", "oidc", "reason", reason)
	s.renderLogin(w, r, status, "", "Signing in through that provider did not work. Try again, or ask an admin if it keeps happening.")
}
