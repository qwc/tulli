// Package oidc holds the identity providers people sign in through (spec
// §5.4): generic OIDC (Forgejo, Keycloak, Authentik), Microsoft Entra ID,
// Google, and GitHub (OAuth2). A provider is a stored object managed through
// the API; its client secret is only referenced (internal/secretref).
package oidc

import (
	"codeberg.org/qwc/tulli/internal/fielderr"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/secretref"
)

// Type is the kind of provider. It sets the defaults and the rules below.
type Type string

const (
	TypeOIDC   Type = "oidc"   // generic OIDC with discovery (Forgejo, Keycloak, Authentik)
	TypeEntra  Type = "entra"  // Microsoft Entra ID, single tenant
	TypeGoogle Type = "google" // Google, restricted to hosted domains
	TypeGitHub Type = "github" // GitHub OAuth2 (no ID token), restricted to orgs/teams
)

// Types lists the valid types.
var Types = []Type{TypeOIDC, TypeEntra, TypeGoogle, TypeGitHub}

// Roles a role_map can grant; everyone else who may sign in is a viewer.
const (
	RoleAdmin    = "admin"
	RoleReviewer = "reviewer"
)

// SecretEnvPrefix is the only env: prefix a provider's secret_ref may use.
const SecretEnvPrefix = "TULLI_OIDC_SECRET_"

// DefaultMaxSignInAge is the offboarding window (§5.4).
const DefaultMaxSignInAge = 30 * 24 * time.Hour

const (
	googleIssuer = "https://accounts.google.com"
	githubAPI    = "https://api.github.com"
)

// Provider is one configured identity provider (an oidc_providers row).
type Provider struct {
	ID                  int64
	Slug                string // URL part and identity namespace; immutable
	Name                string // sign-in button label
	Type                Type   // immutable
	Issuer              string // OIDC issuer; github: API base
	TenantID            string // entra only
	ClientID            string
	SecretRef           string
	Scopes              []string // extra scopes, sorted
	GroupsClaim         string   // claim the access rules read ("" for google, github)
	Allowed             []string // values that may sign in, sorted; google: hosted domains; github: org or org/team
	RoleMap             map[string][]string
	TrustedEmailDomains []string
	RequireMFA          bool
	MaxSignInAge        time.Duration
	Enabled             bool
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// IdentityProvider is the user_identities namespace of p's accounts.
func (p Provider) IdentityProvider() string { return "oidc:" + p.Slug }

// CallbackPath is where the IdP sends the browser back (register
// public_web_url + this as the redirect URI).
func (p Provider) CallbackPath() string { return "/login/oidc/" + p.Slug + "/callback" }

var (
	ErrSlugTaken = errors.New("a provider with this slug already exists")
	// ErrInUse: accounts are still linked; disable the provider instead.
	ErrInUse = errors.New("accounts are still linked to this provider; disable it instead of deleting it")
)

// Store persists providers.
type Store interface {
	ListOIDCProviders(ctx context.Context) ([]Provider, error)
	OIDCProviderByID(ctx context.Context, id int64) (Provider, bool, error)
	OIDCProviderBySlug(ctx context.Context, slug string) (Provider, bool, error)
	// CreateOIDCProvider returns ErrSlugTaken for a duplicate slug.
	CreateOIDCProvider(ctx context.Context, p Provider) (Provider, error)
	// UpdateOIDCProvider replaces everything but ID, slug, type and
	// created_at; false if there is no such provider.
	UpdateOIDCProvider(ctx context.Context, p Provider) (Provider, bool, error)
	// DeleteOIDCProvider returns ErrInUse while accounts are linked to the
	// provider, and false if there is no such provider.
	DeleteOIDCProvider(ctx context.Context, id int64) (bool, error)
}

const (
	maxName  = 100
	maxURL   = 500
	maxField = 255
	maxList  = 100
)

var (
	slugRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	guidRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	claimRe  = regexp.MustCompile(`^[A-Za-z0-9_:./-]{1,64}$`)
	scopeRe  = regexp.MustCompile(`^[!#-\[\]-~]{1,100}$`) // RFC 6749 scope-token: no space, quote or backslash
	domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	ghOrgRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38})(/[a-z0-9_.-]{1,100})?$`)
)

// Normalize validates p and fills in the type's defaults. The error is for the
// admin who entered the values.
func Normalize(p Provider) (Provider, error) {
	p.Slug = strings.TrimSpace(p.Slug)
	p.Name = strings.TrimSpace(p.Name)
	p.Issuer = strings.TrimRight(strings.TrimSpace(p.Issuer), "/")
	p.TenantID = strings.ToLower(strings.TrimSpace(p.TenantID))
	p.ClientID = strings.TrimSpace(p.ClientID)
	p.SecretRef = strings.TrimSpace(p.SecretRef)
	p.GroupsClaim = strings.TrimSpace(p.GroupsClaim)

	if !slugRe.MatchString(p.Slug) {
		return p, fielderr.New("slug", "the slug is the URL part: lower case letters, digits and -, at most 32, starting with a letter or digit")
	}
	if p.Name == "" || len(p.Name) > maxName {
		return p, fielderr.New("name", "give the provider a name (the sign-in button label), at most 100 characters")
	}
	if !slices.Contains(Types, p.Type) {
		return p, fielderr.New("type", "type must be one of oidc, entra, google, github")
	}
	if p.ClientID == "" || len(p.ClientID) > maxField {
		return p, fielderr.New("client_id", "give the client ID of the app registration")
	}
	if p.SecretRef == "" {
		return p, fielderr.Errorf("secret_ref", "give secret_ref: env:%s<NAME> or file:<name>", SecretEnvPrefix)
	}
	if _, _, err := secretref.Parse(p.SecretRef, SecretEnvPrefix); err != nil {
		return p, fielderr.Errorf("secret_ref", "%w", err)
	}
	if p.MaxSignInAge < 0 {
		return p, fielderr.New("max_signin_age", "max_signin_age must not be negative (0 turns the window off)")
	}

	var err error
	if p.Scopes, err = normList(p.Scopes, func(s string) (string, error) {
		if !scopeRe.MatchString(s) {
			return "", fmt.Errorf("scope %q: one word, no spaces or quotes", s)
		}
		return s, nil
	}); err != nil {
		return p, fielderr.Errorf("scopes", "%w", err)
	}
	if p.TrustedEmailDomains, err = normList(p.TrustedEmailDomains, normDomain); err != nil {
		return p, fielderr.Errorf("trusted_email_domains", "%w", err)
	}

	// Per type: issuer, claim and what allowed/role_map values look like.
	value := func(s string) (string, error) { return s, nil }
	switch p.Type {
	case TypeOIDC:
		if err := checkIssuer(p.Issuer); err != nil {
			return p, fielderr.Errorf("issuer", "%w", err)
		}
		if p.TenantID != "" {
			return p, fielderr.New("tenant_id", "tenant_id is for entra providers only")
		}
		if p.GroupsClaim == "" {
			p.GroupsClaim = "groups"
		}
	case TypeEntra:
		if !guidRe.MatchString(p.TenantID) {
			return p, fielderr.New("tenant_id", "tenant_id must be the directory (tenant) ID, a GUID; common, organizations and consumers are not allowed")
		}
		want := "https://login.microsoftonline.com/" + p.TenantID + "/v2.0"
		if p.Issuer != "" && p.Issuer != want {
			return p, fielderr.Errorf("issuer", "the issuer of this tenant is %s; leave it empty", want)
		}
		p.Issuer = want
		if p.GroupsClaim == "" {
			p.GroupsClaim = "roles"
		}
	case TypeGoogle:
		if p.Issuer != "" && p.Issuer != googleIssuer {
			return p, fielderr.Errorf("issuer", "the Google issuer is %s; leave it empty", googleIssuer)
		}
		p.Issuer = googleIssuer
		if p.TenantID != "" || p.GroupsClaim != "" {
			return p, fielderr.New("tenant_id", "google providers have no tenant_id or groups_claim; allowed lists hosted domains")
		}
		value = normDomain
	case TypeGitHub:
		if p.Issuer == "" {
			p.Issuer = githubAPI
		}
		if err := checkIssuer(p.Issuer); err != nil {
			return p, fielderr.Errorf("issuer", "github: the API base (https://api.github.com, or https://<host>/api/v3 for GitHub Enterprise Server): %w", err)
		}
		if p.TenantID != "" || p.GroupsClaim != "" {
			return p, fielderr.New("tenant_id", "github providers have no tenant_id or groups_claim; allowed lists orgs or org/team")
		}
		if p.RequireMFA {
			return p, fielderr.New("require_mfa", "github sends no amr claim, so require_mfa would refuse everyone; require two-factor authentication in the org's settings instead")
		}
		value = func(s string) (string, error) {
			s = strings.ToLower(s)
			if !ghOrgRe.MatchString(s) {
				return "", fmt.Errorf("%q: want an org (acme) or a team (acme/reviewers)", s)
			}
			return s, nil
		}
	}
	if p.GroupsClaim != "" && !claimRe.MatchString(p.GroupsClaim) {
		return p, fielderr.New("groups_claim", "groups_claim must be a claim name (letters, digits, _ : . / -)")
	}

	if p.Allowed, err = normList(p.Allowed, value); err != nil {
		return p, fielderr.Errorf("allowed", "allowed: %w", err)
	}
	// Anyone has a Google or GitHub account: those must be restricted.
	if len(p.Allowed) == 0 {
		switch p.Type {
		case TypeGoogle:
			return p, fielderr.New("allowed", "google: allowed must list at least one hosted domain (example.com); otherwise every Google account could sign in")
		case TypeGitHub:
			return p, fielderr.New("allowed", "github: allowed must list at least one org or team; otherwise every GitHub account could sign in")
		}
	}

	roles := map[string][]string{}
	for role, vals := range p.RoleMap {
		if role != RoleAdmin && role != RoleReviewer {
			return p, fielderr.Errorf("role_map", "role_map: unknown role %q (admin or reviewer; everyone else is a viewer)", role)
		}
		if p.Type == TypeGoogle && len(vals) > 0 {
			return p, fielderr.New("role_map", "google has no groups to map: leave role_map empty and manage roles on the Users page")
		}
		n, err := normList(vals, value)
		if err != nil {
			return p, fielderr.Errorf("role_map."+role, "role_map.%s: %w", role, err)
		}
		if len(n) > 0 {
			roles[role] = n
		}
	}
	p.RoleMap = roles
	return p, nil
}

// checkIssuer: https with a host, no user info, query or fragment. Plain http
// only for loopback addresses (a local test IdP).
func checkIssuer(s string) error {
	if s == "" || len(s) > maxURL {
		return errors.New("give the issuer URL")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("issuer %q: want https://host[/path]", s)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if ip := net.ParseIP(u.Hostname()); (ip != nil && ip.IsLoopback()) || u.Hostname() == "localhost" {
			return nil
		}
	}
	return fmt.Errorf("issuer %q: must be https (plain http only for localhost)", s)
}

func normDomain(s string) (string, error) {
	s = strings.ToLower(strings.TrimPrefix(s, "@"))
	if !domainRe.MatchString(s) {
		return "", fmt.Errorf("%q is not a domain name such as example.com", s)
	}
	return s, nil
}

// normList trims, drops empties, normalises each entry, dedupes and sorts.
func normList(in []string, norm func(string) (string, error)) ([]string, error) {
	out := []string{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		v, err := norm(s)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) > maxList {
		return nil, fmt.Errorf("at most %d entries", maxList)
	}
	slices.Sort(out)
	return out, nil
}
