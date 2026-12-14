package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/oidc"
)

// OIDCStore is the provider surface (spec §5.4) plus what linking needs.
type OIDCStore interface {
	oidc.Store
	InsertUser(ctx context.Context, name string, role auth.Role, kind auth.Kind) (int64, error)
	LinkExternalID(ctx context.Context, userID int64, provider, subject string) error
}

// OIDCProviders: CRUD by stable ID, unique slug, slug and type never change,
// delete refused while accounts are linked.
func OIDCProviders(t *testing.T, s OIDCStore) {
	ctx := context.Background()
	entra := oidc.Provider{
		Slug: "contoso", Name: "Contoso", Type: oidc.TypeEntra,
		Issuer:   "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
		TenantID: "11111111-2222-3333-4444-555555555555", ClientID: "app-1", SecretRef: "env:TULLI_OIDC_SECRET_CONTOSO",
		Scopes: []string{}, GroupsClaim: "roles", Allowed: []string{"tulli.user"},
		RoleMap:             map[string][]string{"admin": {"tulli.admin"}, "reviewer": {"tulli.reviewer"}},
		TrustedEmailDomains: []string{"contoso.com"}, RequireMFA: true, MaxSignInAge: 720 * time.Hour, Enabled: true,
	}
	created, err := s.CreateOIDCProvider(ctx, entra)
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == 0 || created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() {
		t.Fatalf("created = %+v, want an ID and times", created)
	}
	got, ok, err := s.OIDCProviderByID(ctx, created.ID)
	if err != nil || !ok {
		t.Fatalf("OIDCProviderByID = %v %v", ok, err)
	}
	want := entra
	want.ID, want.CreatedAt, want.UpdatedAt = created.ID, got.CreatedAt, got.UpdatedAt
	if !reflect.DeepEqual(got, want) {
		t.Errorf("read back\n got %+v\nwant %+v", got, want)
	}
	if bySlug, ok, _ := s.OIDCProviderBySlug(ctx, "contoso"); !ok || bySlug.ID != created.ID {
		t.Errorf("OIDCProviderBySlug = %+v %v", bySlug, ok)
	}
	if _, ok, _ := s.OIDCProviderBySlug(ctx, "nope"); ok {
		t.Error("unknown slug found")
	}
	if _, ok, _ := s.OIDCProviderByID(ctx, 999999); ok {
		t.Error("unknown id found")
	}

	dup := entra
	dup.Name = "Other"
	if _, err := s.CreateOIDCProvider(ctx, dup); !errors.Is(err, oidc.ErrSlugTaken) {
		t.Errorf("duplicate slug: err = %v, want ErrSlugTaken", err)
	}
	gh, err := s.CreateOIDCProvider(ctx, oidc.Provider{Slug: "github", Name: "GitHub", Type: oidc.TypeGitHub,
		Issuer: "https://api.github.com", ClientID: "gh", SecretRef: "file:github", Allowed: []string{"acme"},
		MaxSignInAge: 0, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if gh.MaxSignInAge != 0 || gh.Enabled || len(gh.RoleMap) != 0 || gh.Scopes == nil {
		t.Errorf("github provider = %+v", gh)
	}
	if list, _ := s.ListOIDCProviders(ctx); len(list) != 2 || list[0].ID != created.ID || list[1].ID != gh.ID {
		t.Errorf("ListOIDCProviders = %d, want 2 in ID order", len(list))
	}

	// Update replaces fields, never slug or type.
	upd := got
	upd.Slug, upd.Type = "renamed", oidc.TypeOIDC
	upd.Name, upd.Allowed, upd.RoleMap, upd.Enabled = "Contoso SSO", []string{"a", "b"}, map[string][]string{}, false
	u, found, err := s.UpdateOIDCProvider(ctx, upd)
	if err != nil || !found {
		t.Fatalf("UpdateOIDCProvider = %v %v", found, err)
	}
	if u.Slug != "contoso" || u.Type != oidc.TypeEntra || u.Name != "Contoso SSO" || len(u.Allowed) != 2 ||
		len(u.RoleMap) != 0 || u.Enabled || !u.CreatedAt.Equal(created.CreatedAt) {
		t.Errorf("updated = %+v", u)
	}
	if _, found, _ := s.UpdateOIDCProvider(ctx, oidc.Provider{ID: 999999, Name: "x"}); found {
		t.Error("update of an unknown provider found something")
	}

	// Delete: refused while an account is linked, 404 after.
	uid, err := s.InsertUser(ctx, "linked-person", auth.RoleViewer, auth.KindHuman)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LinkExternalID(ctx, uid, "oidc:contoso", "oid-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteOIDCProvider(ctx, created.ID); !errors.Is(err, oidc.ErrInUse) {
		t.Errorf("delete with a linked account: err = %v, want ErrInUse", err)
	}
	if ok, err := s.DeleteOIDCProvider(ctx, gh.ID); err != nil || !ok {
		t.Errorf("delete unused = %v %v", ok, err)
	}
	if ok, err := s.DeleteOIDCProvider(ctx, gh.ID); err != nil || ok {
		t.Errorf("delete again = %v %v, want false", ok, err)
	}
	if _, ok, _ := s.OIDCProviderByID(ctx, gh.ID); ok {
		t.Error("deleted provider still readable")
	}
}
