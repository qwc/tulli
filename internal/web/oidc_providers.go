package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/secretref"
)

// Sign-in providers (spec §5.4): admins manage them through the JSON API,
// which the /oidc-providers pages use the same way. Each provider is an
// addressable object with full CRUD (#50). secret_ref is a reference, so it is
// returned like any other field; the secret itself never is: the API only
// says whether it resolves.

// WithOIDCSecrets sets where provider secrets are looked up (file: references
// in dir, TULLI_OIDC_SECRETS_DIR). Returns the server for chaining.
func (s *Server) WithOIDCSecrets(dir string) *Server {
	s.oidcSecrets = secretref.Resolver{EnvPrefix: oidc.SecretEnvPrefix, Dir: dir}
	return s
}

// oidcProviderJSON is a provider as the API reads and writes it.
type oidcProviderJSON struct {
	ID                  int64               `json:"id"`
	Slug                string              `json:"slug"`
	Name                string              `json:"name"`
	Type                string              `json:"type"`
	Issuer              string              `json:"issuer"`
	TenantID            string              `json:"tenant_id"`
	ClientID            string              `json:"client_id"`
	SecretRef           string              `json:"secret_ref"`
	Scopes              []string            `json:"scopes"`
	GroupsClaim         string              `json:"groups_claim"`
	Allowed             []string            `json:"allowed"`
	RoleMap             map[string][]string `json:"role_map"`
	TrustedEmailDomains []string            `json:"trusted_email_domains"`
	RequireMFA          bool                `json:"require_mfa"`
	MaxSignInAge        string              `json:"max_signin_age"` // Go duration; omitted on write = 720h
	Enabled             *bool               `json:"enabled"`        // omitted on write = true

	// Read only.
	CallbackURL    string    `json:"callback_url"`  // register this as the redirect URI
	SecretStatus   string    `json:"secret_status"` // "ok", or why the secret does not resolve
	LinkedAccounts int       `json:"linked_accounts"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`

	// ManagedBy (spec §5.10): on write, omitted keeps it and "" releases.
	ManagedBy *string `json:"managed_by"`
}

func (j *oidcProviderJSON) managedKey() string     { return idKey(j.ID) }
func (j *oidcProviderJSON) setManagedBy(by string) { j.ManagedBy = &by }

func (s *Server) toOIDCJSON(r *http.Request, p oidc.Provider) oidcProviderJSON {
	on := p.Enabled
	j := oidcProviderJSON{ID: p.ID, Slug: p.Slug, Name: p.Name, Type: string(p.Type), Issuer: p.Issuer,
		TenantID: p.TenantID, ClientID: p.ClientID, SecretRef: p.SecretRef, Scopes: p.Scopes, GroupsClaim: p.GroupsClaim,
		Allowed: p.Allowed, RoleMap: p.RoleMap, TrustedEmailDomains: p.TrustedEmailDomains, RequireMFA: p.RequireMFA,
		MaxSignInAge: p.MaxSignInAge.String(), Enabled: &on, CreatedAt: p.CreatedAt.UTC(), UpdatedAt: p.UpdatedAt.UTC(),
		CallbackURL: s.webBase(r) + p.CallbackPath(), SecretStatus: "ok"}
	if _, err := s.oidcSecrets.Resolve(p.SecretRef); err != nil {
		j.SecretStatus = err.Error()
	}
	if linked, err := s.store.ListExternalUsers(r.Context(), p.IdentityProvider()); err == nil {
		j.LinkedAccounts = len(linked)
	}
	return j
}

func (j oidcProviderJSON) provider(id int64) (oidc.Provider, error) {
	age := oidc.DefaultMaxSignInAge
	if strings.TrimSpace(j.MaxSignInAge) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(j.MaxSignInAge))
		if err != nil {
			return oidc.Provider{}, errors.New(`max_signin_age: want a duration such as "720h" (0 turns the window off)`)
		}
		age = d
	}
	return oidc.Provider{ID: id, Slug: j.Slug, Name: j.Name, Type: oidc.Type(j.Type), Issuer: j.Issuer,
		TenantID: j.TenantID, ClientID: j.ClientID, SecretRef: j.SecretRef, Scopes: j.Scopes, GroupsClaim: j.GroupsClaim,
		Allowed: j.Allowed, RoleMap: j.RoleMap, TrustedEmailDomains: j.TrustedEmailDomains, RequireMFA: j.RequireMFA,
		MaxSignInAge: age, Enabled: j.Enabled == nil || *j.Enabled}, nil
}

// saveOIDCProvider validates and stores p (create when p.ID == 0). On update
// slug and type must stay as they are (an empty value keeps them). status is
// the HTTP status for the error.
func (s *Server) saveOIDCProvider(r *http.Request, me auth.Identity, p oidc.Provider) (oidc.Provider, int, error) {
	ctx := r.Context()
	action := "oidc-provider-create"
	if p.ID != 0 {
		action = "oidc-provider-update"
		cur, found, err := s.store.OIDCProviderByID(ctx, p.ID)
		if err != nil {
			return p, http.StatusInternalServerError, errors.New("reading the provider failed")
		}
		if !found {
			return p, http.StatusNotFound, errors.New("no such provider")
		}
		if p.Slug == "" {
			p.Slug = cur.Slug
		}
		if p.Type == "" {
			p.Type = cur.Type
		}
		if p.Slug != cur.Slug || p.Type != cur.Type {
			return p, http.StatusBadRequest, errors.New("slug and type cannot change (accounts are linked by slug); create a new provider instead")
		}
	}
	p, err := oidc.Normalize(p)
	if err != nil {
		return p, http.StatusBadRequest, err
	}
	if p.Enabled && s.production && s.publicWebURL() == "" {
		return p, http.StatusBadRequest, errors.New("set public_web_url (Settings) before enabling a provider: it is the base of the redirect URI")
	}
	var saved oidc.Provider
	if p.ID == 0 {
		saved, err = s.store.CreateOIDCProvider(ctx, p)
	} else {
		var found bool
		saved, found, err = s.store.UpdateOIDCProvider(ctx, p)
		if err == nil && !found {
			return p, http.StatusNotFound, errors.New("no such provider")
		}
	}
	switch {
	case errors.Is(err, oidc.ErrSlugTaken):
		return p, http.StatusConflict, err
	case err != nil:
		s.log.Error("save oidc provider failed", "err", err)
		return p, http.StatusInternalServerError, errors.New("saving the provider failed")
	}
	s.audit(r, action, "success", me.Login, me.UserID, "tulli.oidc.id", saved.ID, "tulli.oidc.slug", saved.Slug,
		"tulli.oidc.type", string(saved.Type), "tulli.oidc.issuer", saved.Issuer, "tulli.oidc.enabled", saved.Enabled)
	return saved, http.StatusOK, nil
}

func (s *Server) deleteOIDCProvider(r *http.Request, me auth.Identity, id int64) (int, error) {
	ok, err := s.store.DeleteOIDCProvider(r.Context(), id)
	switch {
	case errors.Is(err, oidc.ErrInUse):
		return http.StatusConflict, err
	case err != nil:
		s.log.Error("delete oidc provider failed", "err", err)
		return http.StatusInternalServerError, errors.New("deleting the provider failed")
	case !ok:
		return http.StatusNotFound, errors.New("no such provider")
	}
	s.forgetManaged(r.Context(), kindOIDCProvider, idKey(id))
	s.audit(r, "oidc-provider-delete", "success", me.Login, me.UserID, "tulli.oidc.id", id)
	return http.StatusNoContent, nil
}

// --- JSON API ---

func (s *Server) apiOIDCProvidersList(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	list, err := s.store.ListOIDCProviders(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list providers failed")
		return
	}
	out := make([]oidcProviderJSON, len(list))
	for i, p := range list {
		out[i] = s.toOIDCJSON(r, p)
	}
	if err := markList(r.Context(), s, kindOIDCProvider, out); err != nil {
		writeErr(w, http.StatusInternalServerError, "list providers failed")
		return
	}
	writeList(w, out)
}

func (s *Server) apiOIDCProviderGet(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	p, found, err := s.store.OIDCProviderByID(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read provider failed")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no such provider")
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindOIDCProvider, nil, ptr(s.toOIDCJSON(r, p)))
}

func (s *Server) apiOIDCProviderCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	var req oidcProviderJSON
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	p, err := req.provider(0)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	saved, code, err := s.saveOIDCProvider(r, me, p)
	if err != nil {
		writeError(w, code, err)
		return
	}
	w.Header().Set("Location", "/api/v1/oidc-providers/"+strconv.FormatInt(saved.ID, 10))
	s.writeManaged(w, r, http.StatusCreated, kindOIDCProvider, req.ManagedBy, ptr(s.toOIDCJSON(r, saved)))
}

// apiOIDCProviderPut replaces a provider: every field comes from the body
// (omitted enabled = true, omitted max_signin_age = 720h, as on create).
func (s *Server) apiOIDCProviderPut(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req oidcProviderJSON
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	if req.ID != 0 && req.ID != id {
		writeProblem(w, http.StatusBadRequest, "the id in the body does not match the path", fieldError{Field: "id", Message: "does not match the path"})
		return
	}
	p, err := req.provider(id)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	saved, code, err := s.saveOIDCProvider(r, me, p)
	if err != nil {
		writeError(w, code, err)
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindOIDCProvider, req.ManagedBy, ptr(s.toOIDCJSON(r, saved)))
}

func (s *Server) apiOIDCProviderDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	code, err := s.deleteOIDCProvider(r, me, id)
	if err != nil {
		writeError(w, code, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- HTML ---

type oidcProvidersView struct {
	Providers []oidcProviderJSON
	Form      oidcForm
	Error     string
	Types     []oidc.Type
}

type oidcProviderView struct {
	Provider oidcProviderJSON
	Form     oidcForm
	Error    string
	Message  string
	Types    []oidc.Type
}

// oidcForm is the create/edit form: lists as one entry per line.
type oidcForm struct {
	ID                                                            int64
	Slug, Name, Type, Issuer, TenantID, ClientID, SecretRef       string
	Scopes, GroupsClaim, Allowed, Admins, Reviewers, TrustedEmail string
	MaxSignInAge                                                  string
	RequireMFA, Enabled                                           bool
}

func lines(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' })
}

func (f oidcForm) json() oidcProviderJSON {
	on := f.Enabled
	return oidcProviderJSON{Slug: f.Slug, Name: f.Name, Type: f.Type, Issuer: f.Issuer, TenantID: f.TenantID,
		ClientID: f.ClientID, SecretRef: f.SecretRef, Scopes: strings.Fields(f.Scopes), GroupsClaim: f.GroupsClaim,
		Allowed:             lines(f.Allowed),
		RoleMap:             map[string][]string{oidc.RoleAdmin: lines(f.Admins), oidc.RoleReviewer: lines(f.Reviewers)},
		TrustedEmailDomains: lines(f.TrustedEmail), RequireMFA: f.RequireMFA, MaxSignInAge: f.MaxSignInAge, Enabled: &on}
}

func formFromJSON(j oidcProviderJSON) oidcForm {
	on := j.Enabled == nil || *j.Enabled
	return oidcForm{ID: j.ID, Slug: j.Slug, Name: j.Name, Type: j.Type, Issuer: j.Issuer, TenantID: j.TenantID,
		ClientID: j.ClientID, SecretRef: j.SecretRef, Scopes: strings.Join(j.Scopes, " "), GroupsClaim: j.GroupsClaim,
		Allowed: strings.Join(j.Allowed, "\n"), Admins: strings.Join(j.RoleMap[oidc.RoleAdmin], "\n"),
		Reviewers: strings.Join(j.RoleMap[oidc.RoleReviewer], "\n"), TrustedEmail: strings.Join(j.TrustedEmailDomains, "\n"),
		MaxSignInAge: j.MaxSignInAge, RequireMFA: j.RequireMFA, Enabled: on}
}

func readOIDCForm(r *http.Request, id int64) oidcForm {
	return oidcForm{ID: id, Slug: r.FormValue("slug"), Name: r.FormValue("name"), Type: r.FormValue("type"),
		Issuer: r.FormValue("issuer"), TenantID: r.FormValue("tenant_id"), ClientID: r.FormValue("client_id"),
		SecretRef: r.FormValue("secret_ref"), Scopes: r.FormValue("scopes"), GroupsClaim: r.FormValue("groups_claim"),
		Allowed: r.FormValue("allowed"), Admins: r.FormValue("admins"), Reviewers: r.FormValue("reviewers"),
		TrustedEmail: r.FormValue("trusted_email_domains"), MaxSignInAge: r.FormValue("max_signin_age"),
		RequireMFA: r.FormValue("require_mfa") == "on", Enabled: r.FormValue("enabled") == "on"}
}

var oidcMessages = map[string]string{"saved": "Saved."}

func (s *Server) renderOIDCProviders(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, v oidcProvidersView) {
	list, err := s.store.ListOIDCProviders(r.Context())
	if err != nil {
		http.Error(w, "list providers failed", http.StatusInternalServerError)
		return
	}
	for _, p := range list {
		v.Providers = append(v.Providers, s.toOIDCJSON(r, p))
	}
	v.Types = oidc.Types
	if v.Form.Type == "" {
		v.Form = oidcForm{Type: string(oidc.TypeOIDC), MaxSignInAge: oidc.DefaultMaxSignInAge.String(), Enabled: true}
	}
	s.render(w, r, status, "oidcproviders", me, "Sign-in providers", v)
}

func (s *Server) renderOIDCProvider(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, id int64, v oidcProviderView) {
	p, found, err := s.store.OIDCProviderByID(r.Context(), id)
	if err != nil || !found {
		http.NotFound(w, r)
		return
	}
	v.Provider = s.toOIDCJSON(r, p)
	if v.Form.ID == 0 {
		v.Form = formFromJSON(v.Provider)
	}
	v.Types = oidc.Types
	s.render(w, r, status, "oidcprovider", me, "Sign-in provider "+p.Name, v)
}

func (s *Server) oidcProvidersPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	s.renderOIDCProviders(w, r, me, http.StatusOK, oidcProvidersView{})
}

func (s *Server) oidcProvidersCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	f := readOIDCForm(r, 0)
	p, err := f.json().provider(0)
	if err == nil {
		var code int
		var saved oidc.Provider
		if saved, code, err = s.saveOIDCProvider(r, me, p); err == nil {
			http.Redirect(w, r, "/oidc-providers/"+strconv.FormatInt(saved.ID, 10)+"?msg=saved", http.StatusSeeOther)
			return
		}
		s.renderOIDCProviders(w, r, me, code, oidcProvidersView{Form: f, Error: err.Error()})
		return
	}
	s.renderOIDCProviders(w, r, me, http.StatusBadRequest, oidcProvidersView{Form: f, Error: err.Error()})
}

func (s *Server) oidcProviderPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.renderOIDCProvider(w, r, me, http.StatusOK, id, oidcProviderView{Message: oidcMessages[r.URL.Query().Get("msg")]})
}

func (s *Server) oidcProviderUpdate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	f := readOIDCForm(r, id)
	p, err := f.json().provider(id)
	code := http.StatusBadRequest
	if err == nil {
		if _, code, err = s.saveOIDCProvider(r, me, p); err == nil {
			http.Redirect(w, r, "/oidc-providers/"+strconv.FormatInt(id, 10)+"?msg=saved", http.StatusSeeOther)
			return
		}
	}
	s.renderOIDCProvider(w, r, me, code, id, oidcProviderView{Form: f, Error: err.Error()})
}

func (s *Server) oidcProviderDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if code, err := s.deleteOIDCProvider(r, me, id); err != nil {
		s.renderOIDCProvider(w, r, me, code, id, oidcProviderView{Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/oidc-providers", http.StatusSeeOther)
}
