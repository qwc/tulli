package store

import (
	"context"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/oidc"
)

// OIDC providers (spec §5.4), in memory. Same contract as the Postgres store
// (storetest.OIDCProviders).

var _ oidc.Store = (*Mem)(nil)

func cloneProvider(p oidc.Provider) oidc.Provider {
	p.Scopes = nonNilClone(p.Scopes)
	p.Allowed = nonNilClone(p.Allowed)
	p.TrustedEmailDomains = nonNilClone(p.TrustedEmailDomains)
	roles := map[string][]string{}
	for k, v := range p.RoleMap {
		roles[k] = slices.Clone(v)
	}
	p.RoleMap = roles
	return p
}

func nonNilClone(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

func (m *Mem) ListOIDCProviders(context.Context) ([]oidc.Provider, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]oidc.Provider, 0, len(m.oidc))
	for _, p := range m.oidc {
		out = append(out, cloneProvider(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) OIDCProviderByID(_ context.Context, id int64) (oidc.Provider, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.oidc[id]
	return cloneProvider(p), ok, nil
}

func (m *Mem) OIDCProviderBySlug(_ context.Context, slug string) (oidc.Provider, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.oidc {
		if p.Slug == slug {
			return cloneProvider(p), true, nil
		}
	}
	return oidc.Provider{}, false, nil
}

func (m *Mem) CreateOIDCProvider(_ context.Context, p oidc.Provider) (oidc.Provider, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, q := range m.oidc {
		if q.Slug == p.Slug {
			return oidc.Provider{}, oidc.ErrSlugTaken
		}
	}
	if m.oidc == nil {
		m.oidc = map[int64]oidc.Provider{}
	}
	m.nextOIDC++
	now := time.Now().UTC()
	p = cloneProvider(p)
	p.ID, p.CreatedAt, p.UpdatedAt = m.nextOIDC, now, now
	m.oidc[p.ID] = p
	return cloneProvider(p), nil
}

func (m *Mem) UpdateOIDCProvider(_ context.Context, p oidc.Provider) (oidc.Provider, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.oidc[p.ID]
	if !ok {
		return oidc.Provider{}, false, nil
	}
	p = cloneProvider(p)
	p.Slug, p.Type, p.CreatedAt, p.UpdatedAt = cur.Slug, cur.Type, cur.CreatedAt, time.Now().UTC()
	m.oidc[p.ID] = p
	return cloneProvider(p), true, nil
}

func (m *Mem) DeleteOIDCProvider(_ context.Context, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.oidc[id]
	if !ok {
		return false, nil
	}
	prefix := p.IdentityProvider() + "\x00"
	for k := range maps.Keys(m.extIDs) {
		if strings.HasPrefix(k, prefix) {
			return false, oidc.ErrInUse
		}
	}
	delete(m.oidc, id)
	return true, nil
}
