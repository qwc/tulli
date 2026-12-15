package oidc

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

const tenant = "11111111-2222-3333-4444-555555555555"

func base(t Type) Provider {
	p := Provider{Slug: "idp", Name: "IdP", Type: t, ClientID: "client", SecretRef: "env:TULLI_OIDC_SECRET_IDP",
		MaxSignInAge: DefaultMaxSignInAge, Enabled: true}
	switch t {
	case TypeOIDC:
		p.Issuer = "https://git.example.org"
	case TypeEntra:
		p.TenantID = tenant
	case TypeGoogle:
		p.Allowed = []string{"example.com"}
	case TypeGitHub:
		p.Allowed = []string{"acme"}
	}
	return p
}

func TestNormalize_Defaults(t *testing.T) {
	for typ, want := range map[Type]struct{ issuer, claim string }{
		TypeOIDC:   {"https://git.example.org", "groups"},
		TypeEntra:  {"https://login.microsoftonline.com/" + tenant + "/v2.0", "roles"},
		TypeGoogle: {"https://accounts.google.com", ""},
		TypeGitHub: {"https://api.github.com", ""},
	} {
		p, err := Normalize(base(typ))
		if err != nil {
			t.Errorf("%s: %v", typ, err)
			continue
		}
		if p.Issuer != want.issuer || p.GroupsClaim != want.claim {
			t.Errorf("%s: issuer %q claim %q, want %q %q", typ, p.Issuer, p.GroupsClaim, want.issuer, want.claim)
		}
		if p.Scopes == nil || p.Allowed == nil || p.TrustedEmailDomains == nil || p.RoleMap == nil {
			t.Errorf("%s: nil lists after Normalize: %+v", typ, p)
		}
	}
}

func TestNormalize_ListsAreCleaned(t *testing.T) {
	p := base(TypeGitHub)
	p.Allowed = []string{" Acme/Reviewers ", "acme", "", "acme"}
	p.RoleMap = map[string][]string{"admin": {"Acme/Admins"}, "reviewer": {}}
	p.TrustedEmailDomains = []string{"@Example.COM", "example.com"}
	p.Scopes = []string{"read:org", "read:org"}
	got, err := Normalize(p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Allowed, []string{"acme", "acme/reviewers"}) ||
		!reflect.DeepEqual(got.RoleMap, map[string][]string{"admin": {"acme/admins"}}) ||
		!reflect.DeepEqual(got.TrustedEmailDomains, []string{"example.com"}) ||
		!reflect.DeepEqual(got.Scopes, []string{"read:org"}) {
		t.Errorf("cleaned = %+v", got)
	}
	again, _ := Normalize(got)
	if !reflect.DeepEqual(again, got) {
		t.Error("Normalize is not idempotent")
	}
}

// The public providers must be restricted: anyone has an account there.
func TestNormalize_PublicProvidersNeedRestriction(t *testing.T) {
	for _, typ := range []Type{TypeGoogle, TypeGitHub} {
		p := base(typ)
		p.Allowed = nil
		if _, err := Normalize(p); err == nil || !strings.Contains(err.Error(), "every") {
			t.Errorf("%s without allowed: err = %v", typ, err)
		}
	}
	for _, typ := range []Type{TypeOIDC, TypeEntra} {
		if _, err := Normalize(base(typ)); err != nil {
			t.Errorf("%s may rely on the IdP's assignment: %v", typ, err)
		}
	}
}

func TestNormalize_Refusals(t *testing.T) {
	cases := map[string]func(*Provider){
		"bad slug":             func(p *Provider) { p.Slug = "Bad Slug" },
		"slug too long":        func(p *Provider) { p.Slug = strings.Repeat("a", 33) },
		"no name":              func(p *Provider) { p.Name = " " },
		"unknown type":         func(p *Provider) { p.Type = "saml" },
		"no client id":         func(p *Provider) { p.ClientID = "" },
		"no secret":            func(p *Provider) { p.SecretRef = "" },
		"foreign env secret":   func(p *Provider) { p.SecretRef = "env:TULLI_SESSION_SECRET" },
		"webhook env secret":   func(p *Provider) { p.SecretRef = "env:TULLI_WEBHOOK_SECRET_X" },
		"secret file path":     func(p *Provider) { p.SecretRef = "file:../etc/passwd" },
		"plain secret":         func(p *Provider) { p.SecretRef = "hunter2" },
		"negative window":      func(p *Provider) { p.MaxSignInAge = -time.Hour },
		"http issuer":          func(p *Provider) { p.Issuer = "http://idp.example.org" },
		"issuer with query":    func(p *Provider) { p.Issuer = "https://idp.example.org/?x=1" },
		"issuer with user":     func(p *Provider) { p.Issuer = "https://u:p@idp.example.org" },
		"no issuer":            func(p *Provider) { p.Issuer = "" },
		"tenant on oidc":       func(p *Provider) { p.TenantID = tenant },
		"unknown role":         func(p *Provider) { p.RoleMap = map[string][]string{"owner": {"x"}} },
		"bad claim":            func(p *Provider) { p.GroupsClaim = "has space" },
		"bad scope":            func(p *Provider) { p.Scopes = []string{"two words"} },
		"bad trusted domain":   func(p *Provider) { p.TrustedEmailDomains = []string{"not a domain"} },
		"too many allowed":     func(p *Provider) { p.Allowed = make100() },
		"spaces in role value": func(p *Provider) { p.RoleMap = map[string][]string{"admin": {"  "}} }, // dropped, not an error
	}
	for name, mut := range cases {
		p := base(TypeOIDC)
		mut(&p)
		_, err := Normalize(p)
		if name == "spaces in role value" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func make100() []string {
	out := make([]string, 101)
	for i := range out {
		out[i] = strings.Repeat("g", i+1)
	}
	return out
}

func TestNormalize_Entra(t *testing.T) {
	for _, bad := range []string{"common", "organizations", "consumers", "contoso.onmicrosoft.com", ""} {
		p := base(TypeEntra)
		p.TenantID = bad
		if _, err := Normalize(p); err == nil {
			t.Errorf("tenant %q accepted", bad)
		}
	}
	p := base(TypeEntra)
	p.Issuer = "https://login.microsoftonline.com/common/v2.0"
	if _, err := Normalize(p); err == nil {
		t.Error("an issuer other than the tenant's was accepted")
	}
	p = base(TypeEntra)
	p.TenantID = strings.ToUpper(tenant)
	if got, err := Normalize(p); err != nil || got.TenantID != tenant {
		t.Errorf("upper-case tenant: %q %v", got.TenantID, err)
	}
}

func TestNormalize_GoogleAndGitHubRules(t *testing.T) {
	g := base(TypeGoogle)
	g.RoleMap = map[string][]string{"admin": {"example.com"}}
	if _, err := Normalize(g); err == nil {
		t.Error("google with a role_map accepted")
	}
	g = base(TypeGoogle)
	g.GroupsClaim = "groups"
	if _, err := Normalize(g); err == nil {
		t.Error("google with a groups_claim accepted")
	}
	g = base(TypeGoogle)
	g.Issuer = "https://evil.example"
	if _, err := Normalize(g); err == nil {
		t.Error("google with a foreign issuer accepted")
	}
	g = base(TypeGoogle)
	g.Allowed = []string{"not a domain"}
	if _, err := Normalize(g); err == nil {
		t.Error("google allowed must be domains")
	}

	h := base(TypeGitHub)
	h.Allowed = []string{"acme/team/extra"}
	if _, err := Normalize(h); err == nil {
		t.Error("github allowed must be org or org/team")
	}
	h = base(TypeGitHub)
	h.Issuer = "https://github.example.com/api/v3"
	if got, err := Normalize(h); err != nil || got.Issuer != "https://github.example.com/api/v3" {
		t.Errorf("GHES API base: %q %v", got.Issuer, err)
	}
	h = base(TypeGitHub)
	h.RequireMFA = true
	if _, err := Normalize(h); err == nil {
		t.Error("github with require_mfa accepted (GitHub sends no amr: it would refuse everyone)")
	}
}

func TestGitHubEndpoints(t *testing.T) {
	for api, web := range map[string]string{
		"https://api.github.com":            "https://github.com",
		"https://github.example.com/api/v3": "https://github.example.com",
		"http://127.0.0.1:9999":             "http://127.0.0.1:9999",
	} {
		a, tok := GitHubEndpoints(api)
		if a != web+"/login/oauth/authorize" || tok != web+"/login/oauth/access_token" {
			t.Errorf("%s → %s %s", api, a, tok)
		}
	}
}

func TestNormalize_LoopbackIssuerForTests(t *testing.T) {
	for _, iss := range []string{"http://127.0.0.1:5556", "http://localhost:8080/realms/x", "http://[::1]:9000"} {
		p := base(TypeOIDC)
		p.Issuer = iss
		if _, err := Normalize(p); err != nil {
			t.Errorf("%s: %v", iss, err)
		}
	}
}
