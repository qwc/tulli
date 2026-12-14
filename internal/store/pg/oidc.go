package pg

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// OIDC providers (spec §5.4).

var _ oidc.Store = (*Store)(nil)

func oidcRow(r sqlc.OidcProvider) oidc.Provider {
	roles := map[string][]string{}
	_ = json.Unmarshal(r.RoleMap, &roles)
	return oidc.Provider{
		ID: r.ID, Slug: r.Slug, Name: r.Name, Type: oidc.Type(r.Type), Issuer: r.Issuer, TenantID: r.TenantID,
		ClientID: r.ClientID, SecretRef: r.SecretRef, Scopes: nonNil(r.Scopes), GroupsClaim: r.GroupsClaim,
		Allowed: nonNil(r.Allowed), RoleMap: roles, TrustedEmailDomains: nonNil(r.TrustedEmailDomains),
		RequireMFA: r.RequireMfa, MaxSignInAge: time.Duration(r.MaxSigninAgeS) * time.Second, Enabled: r.Enabled,
		CreatedAt: ts(r.CreatedAt), UpdatedAt: ts(r.UpdatedAt),
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func roleMapJSON(m map[string][]string) []byte {
	if m == nil {
		m = map[string][]string{}
	}
	b, _ := json.Marshal(m)
	return b
}

func (s *Store) ListOIDCProviders(ctx context.Context) ([]oidc.Provider, error) {
	rows, err := s.q.ListOIDCProviders(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]oidc.Provider, len(rows))
	for i, r := range rows {
		out[i] = oidcRow(r)
	}
	return out, nil
}

func (s *Store) OIDCProviderByID(ctx context.Context, id int64) (oidc.Provider, bool, error) {
	r, err := s.q.OIDCProviderByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return oidc.Provider{}, false, nil
	}
	if err != nil {
		return oidc.Provider{}, false, err
	}
	return oidcRow(r), true, nil
}

func (s *Store) OIDCProviderBySlug(ctx context.Context, slug string) (oidc.Provider, bool, error) {
	r, err := s.q.OIDCProviderBySlug(ctx, slug)
	if errors.Is(err, pgx.ErrNoRows) {
		return oidc.Provider{}, false, nil
	}
	if err != nil {
		return oidc.Provider{}, false, err
	}
	return oidcRow(r), true, nil
}

func (s *Store) CreateOIDCProvider(ctx context.Context, p oidc.Provider) (oidc.Provider, error) {
	r, err := s.q.CreateOIDCProvider(ctx, sqlc.CreateOIDCProviderParams{
		Slug: p.Slug, Name: p.Name, Type: string(p.Type), Issuer: p.Issuer, TenantID: p.TenantID, ClientID: p.ClientID,
		SecretRef: p.SecretRef, Scopes: nonNil(p.Scopes), GroupsClaim: p.GroupsClaim, Allowed: nonNil(p.Allowed),
		RoleMap: roleMapJSON(p.RoleMap), TrustedEmailDomains: nonNil(p.TrustedEmailDomains), RequireMfa: p.RequireMFA,
		MaxSigninAgeS: int64(p.MaxSignInAge / time.Second), Enabled: p.Enabled,
	})
	if isUniqueViolation(err) {
		return oidc.Provider{}, oidc.ErrSlugTaken
	}
	if err != nil {
		return oidc.Provider{}, err
	}
	return oidcRow(r), nil
}

func (s *Store) UpdateOIDCProvider(ctx context.Context, p oidc.Provider) (oidc.Provider, bool, error) {
	r, err := s.q.UpdateOIDCProvider(ctx, sqlc.UpdateOIDCProviderParams{
		ID: p.ID, Name: p.Name, Issuer: p.Issuer, TenantID: p.TenantID, ClientID: p.ClientID, SecretRef: p.SecretRef,
		Scopes: nonNil(p.Scopes), GroupsClaim: p.GroupsClaim, Allowed: nonNil(p.Allowed), RoleMap: roleMapJSON(p.RoleMap),
		TrustedEmailDomains: nonNil(p.TrustedEmailDomains), RequireMfa: p.RequireMFA,
		MaxSigninAgeS: int64(p.MaxSignInAge / time.Second), Enabled: p.Enabled,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return oidc.Provider{}, false, nil
	}
	if err != nil {
		return oidc.Provider{}, false, err
	}
	return oidcRow(r), true, nil
}

func (s *Store) DeleteOIDCProvider(ctx context.Context, id int64) (bool, error) {
	n, err := s.q.DeleteUnusedOIDCProvider(ctx, id)
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	if _, found, err := s.OIDCProviderByID(ctx, id); err != nil || !found {
		return false, err
	}
	return false, oidc.ErrInUse
}
