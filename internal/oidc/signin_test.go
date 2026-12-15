package oidc_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/store"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func provider(t *testing.T, mem *store.Mem, p oidc.Provider) oidc.Provider {
	t.Helper()
	if p.SecretRef == "" {
		p.SecretRef = "file:x"
	}
	if p.ClientID == "" {
		p.ClientID = "tulli"
	}
	if p.Name == "" {
		p.Name = p.Slug
	}
	n, err := oidc.Normalize(p)
	if err != nil {
		t.Fatal(err)
	}
	created, err := mem.CreateOIDCProvider(context.Background(), n)
	if err != nil {
		t.Fatal(err)
	}
	return created
}

func forgejo(t *testing.T, mem *store.Mem) oidc.Provider {
	return provider(t, mem, oidc.Provider{Slug: "forgejo", Type: oidc.TypeOIDC, Issuer: "https://git.example.org"})
}

func local(t *testing.T, mem *store.Mem, email, password string) int64 {
	t.Helper()
	ctx := context.Background()
	uid, err := mem.CreateUser(ctx, auth.NewUser{Name: email, Email: email, Role: auth.RoleViewer, Kind: auth.KindHuman})
	if err != nil {
		t.Fatal(err)
	}
	if password != "" {
		if err := mem.SetPasswordHash(ctx, uid, password); err != nil {
			t.Fatal(err)
		}
	}
	return uid
}

func mustRefuse(t *testing.T, name string, err error) {
	t.Helper()
	if !oidc.IsRefusal(err) {
		t.Errorf("%s: err = %v, want a refusal", name, err)
	}
}

func TestSignIn_CreatesThenFindsBySubject(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	p := forgejo(t, mem)
	r, err := oidc.SignIn(ctx, mem, p, oidc.Claims{Subject: "42", Email: "pat@example.org", Name: "Pat"}, now)
	if err != nil || !r.Created || r.Account.Source != auth.SourceOIDC || r.Account.Role != auth.RoleViewer {
		t.Fatalf("first sign-in = %+v, %v", r, err)
	}
	// Same subject, new name and (unverified) email: the name syncs, the
	// email stays, nothing new is created.
	r2, err := oidc.SignIn(ctx, mem, p, oidc.Claims{Subject: "42", Email: "other@example.org", Name: "Pat Q"}, now)
	if err != nil || r2.Created || r2.Linked || r2.Account.UserID != r.Account.UserID {
		t.Fatalf("second sign-in = %+v, %v", r2, err)
	}
	if r2.Account.Name != "Pat Q" || r2.Account.Email != "pat@example.org" {
		t.Errorf("profile = %q %q", r2.Account.Name, r2.Account.Email)
	}
	// A verified email replaces it.
	r3, _ := oidc.SignIn(ctx, mem, p, oidc.Claims{Subject: "42", Email: "pat.q@example.org", EmailVerified: true}, now)
	if r3.Account.Email != "pat.q@example.org" {
		t.Errorf("verified email not synced: %q", r3.Account.Email)
	}
}

func TestSignIn_LinkingNeedsAVouchedEmail(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	p := forgejo(t, mem)
	uid := local(t, mem, "pat@example.org", "") // pre-created, no password

	_, err := oidc.SignIn(ctx, mem, p, oidc.Claims{Subject: "1", Email: "pat@example.org"}, now)
	mustRefuse(t, "unverified email", err)
	r, err := oidc.SignIn(ctx, mem, p, oidc.Claims{Subject: "1", Email: "PAT@example.org", EmailVerified: true}, now)
	if err != nil || !r.Linked || r.Account.UserID != uid || r.Account.Source != auth.SourceOIDC {
		t.Fatalf("verified email = %+v, %v", r, err)
	}
}

// Entra sends no email_verified: only trusted domains allow linking.
func TestSignIn_EntraLinksOnlyThroughTrustedDomains(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	tenant := "11111111-2222-3333-4444-555555555555"
	plain := provider(t, mem, oidc.Provider{Slug: "e1", Type: oidc.TypeEntra, TenantID: tenant})
	trusting := provider(t, mem, oidc.Provider{Slug: "e2", Type: oidc.TypeEntra, TenantID: tenant, TrustedEmailDomains: []string{"contoso.com"}})
	uid := local(t, mem, "kim@contoso.com", "")

	_, err := oidc.SignIn(ctx, mem, plain, oidc.Claims{Subject: "oid-1", Email: "kim@contoso.com"}, now)
	mustRefuse(t, "entra without trusted domains", err)
	r, err := oidc.SignIn(ctx, mem, trusting, oidc.Claims{Subject: "oid-1", Email: "kim@contoso.com"}, now)
	if err != nil || r.Account.UserID != uid {
		t.Fatalf("trusted domain = %+v, %v", r, err)
	}
	_, err = oidc.SignIn(ctx, mem, trusting, oidc.Claims{Subject: "oid-2", Email: "x@fabrikam.com"}, now)
	if err != nil { // no collision: a new account is fine
		t.Errorf("untrusted domain without a collision: %v", err)
	}
}

func TestSignIn_NeverTakesOver(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	p := forgejo(t, mem)
	verified := func(sub, email string) oidc.Claims {
		return oidc.Claims{Subject: sub, Email: email, EmailVerified: true}
	}

	local(t, mem, "pw@example.org", "$argon2id$hash")
	_, err := oidc.SignIn(ctx, mem, p, verified("1", "pw@example.org"), now)
	mustRefuse(t, "local account with a password", err)

	ldapUID := local(t, mem, "dir@example.org", "")
	_ = mem.SetAuthSource(ctx, ldapUID, auth.SourceLDAP)
	_, err = oidc.SignIn(ctx, mem, p, verified("2", "dir@example.org"), now)
	mustRefuse(t, "LDAP account", err)

	other := provider(t, mem, oidc.Provider{Slug: "other", Type: oidc.TypeOIDC, Issuer: "https://idp.example.org"})
	if _, err := oidc.SignIn(ctx, mem, other, verified("x", "sso@example.org"), now); err != nil {
		t.Fatal(err)
	}
	_, err = oidc.SignIn(ctx, mem, p, verified("3", "sso@example.org"), now)
	mustRefuse(t, "account of another provider", err)

	robot, _ := mem.CreateUser(ctx, auth.NewUser{Name: "ci", Email: "ci@example.org", Role: auth.RoleViewer, Kind: auth.KindRobot})
	_ = robot
	_, err = oidc.SignIn(ctx, mem, p, verified("4", "ci@example.org"), now)
	mustRefuse(t, "robot", err)

	_, err = oidc.SignIn(ctx, mem, p, oidc.Claims{Subject: "5"}, now)
	mustRefuse(t, "no email", err)

	// An admin's disable sticks.
	r, _ := oidc.SignIn(ctx, mem, p, verified("6", "gone@example.org"), now)
	_ = mem.DisableUser(ctx, r.Account.UserID, auth.DisabledByAdmin, now)
	_, err = oidc.SignIn(ctx, mem, p, verified("6", "gone@example.org"), now)
	mustRefuse(t, "disabled by an admin", err)
}

// Converting a local account: only with an admin's mark, for that provider,
// with a matching verified email, within the mark's lifetime; afterwards the
// password is gone and older sessions are void.
func TestSignIn_SSOConversion(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	p := forgejo(t, mem)
	other := provider(t, mem, oidc.Provider{Slug: "other", Type: oidc.TypeOIDC, Issuer: "https://idp.example.org"})
	uid := local(t, mem, "pat@example.org", "$argon2id$hash")
	claims := oidc.Claims{Subject: "42", Email: "pat@example.org", EmailVerified: true}

	_ = mem.PutSSOMark(ctx, oidc.SSOMark{UserID: uid, ProviderID: other.ID, ExpiresAt: now.Add(oidc.SSOMarkTTL)})
	_, err := oidc.SignIn(ctx, mem, p, claims, now)
	mustRefuse(t, "mark for another provider", err)

	_ = mem.PutSSOMark(ctx, oidc.SSOMark{UserID: uid, ProviderID: p.ID, ExpiresAt: now.Add(-time.Second)})
	_, err = oidc.SignIn(ctx, mem, p, claims, now)
	mustRefuse(t, "expired mark", err)

	_ = mem.PutSSOMark(ctx, oidc.SSOMark{UserID: uid, ProviderID: p.ID, ExpiresAt: now.Add(oidc.SSOMarkTTL)})
	_, err = oidc.SignIn(ctx, mem, p, oidc.Claims{Subject: "42", Email: "pat@example.org"}, now)
	mustRefuse(t, "unverified email with a mark", err)

	// TOTP from the password days goes too: the IdP owns MFA now (§5.5).
	if err := mem.EnableTOTP(ctx, uid, []byte("sealed"), 0, [][]byte{[]byte("h")}, now); err != nil {
		t.Fatal(err)
	}
	before, _, _ := mem.AccountByID(ctx, uid)
	r, err := oidc.SignIn(ctx, mem, p, claims, now)
	if err != nil || !r.Converted || r.Account.UserID != uid {
		t.Fatalf("conversion = %+v, %v", r, err)
	}
	if r.Account.PasswordHash != "" || r.Account.Source != auth.SourceOIDC || r.Account.SessionEpoch <= before.SessionEpoch {
		t.Errorf("after conversion: %+v", r.Account)
	}
	if _, ok, _ := mem.SSOMarkByUser(ctx, uid); ok {
		t.Error("the mark is still there")
	}
	if _, ok, _ := mem.TOTPByUser(ctx, uid); ok {
		t.Error("TOTP survived the conversion to SSO")
	}
	if _, out, _ := (auth.Local{Store: mem}).CheckPassword(ctx, "pat@example.org", "anything"); out == auth.Granted {
		t.Error("the local password still signs in")
	}
}

func TestAdmit(t *testing.T) {
	mem := store.NewMem()
	p := provider(t, mem, oidc.Provider{Slug: "f", Type: oidc.TypeOIDC, Issuer: "https://git.example.org",
		Allowed: []string{"acme"}, RequireMFA: true,
		RoleMap: map[string][]string{"admin": {"acme:owners"}, "reviewer": {"acme:sec"}}})
	if _, _, err := p.Admit(oidc.Claims{Subject: "1", Groups: []string{"other"}, AMR: []string{"mfa"}}); !oidc.IsRefusal(err) {
		t.Error("outside allowed groups admitted")
	}
	if _, _, err := p.Admit(oidc.Claims{Subject: "1", Groups: []string{"acme"}, AMR: []string{"pwd"}}); !oidc.IsRefusal(err) {
		t.Error("admitted without mfa")
	}
	for groups, want := range map[string]auth.Role{"": auth.RoleViewer, "acme:sec": auth.RoleReviewer, "acme:sec acme:owners": auth.RoleAdmin} {
		role, managed, err := p.Admit(oidc.Claims{Subject: "1", Groups: append([]string{"acme"}, strings.Fields(groups)...), AMR: []string{"mfa"}})
		if err != nil || role != want || !managed {
			t.Errorf("groups %q: %s %v %v", groups, role, managed, err)
		}
	}
	g := provider(t, mem, oidc.Provider{Slug: "g", Type: oidc.TypeGoogle, Allowed: []string{"example.com"}})
	if _, _, err := g.Admit(oidc.Claims{Subject: "1", Groups: []string{"EXAMPLE.com"}}); err != nil {
		t.Errorf("google hd case: %v", err)
	}
	if _, _, err := g.Admit(oidc.Claims{Subject: "1"}); !oidc.IsRefusal(err) {
		t.Error("google without hd admitted")
	}
}

// A role_map makes the IdP decide on every sign-in; without one an admin's
// change sticks.
func TestSignIn_RoleSync(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	mapped := provider(t, mem, oidc.Provider{Slug: "m", Type: oidc.TypeOIDC, Issuer: "https://a.example.org",
		RoleMap: map[string][]string{"reviewer": {"sec"}}})
	plain := forgejo(t, mem)

	r, _ := oidc.SignIn(ctx, mem, mapped, oidc.Claims{Subject: "1", Email: "a@x.org", Groups: []string{"sec"}}, now)
	if r.Account.Role != auth.RoleReviewer {
		t.Fatalf("mapped role = %s", r.Account.Role)
	}
	r, _ = oidc.SignIn(ctx, mem, mapped, oidc.Claims{Subject: "1", Email: "a@x.org"}, now)
	if r.Account.Role != auth.RoleViewer {
		t.Errorf("role not re-synced: %s", r.Account.Role)
	}

	r, _ = oidc.SignIn(ctx, mem, plain, oidc.Claims{Subject: "2", Email: "b@x.org", Groups: []string{"sec"}}, now)
	_ = mem.UpdateUserProfile(ctx, r.Account.UserID, r.Account.Name, r.Account.Email, auth.RoleAdmin)
	r, _ = oidc.SignIn(ctx, mem, plain, oidc.Claims{Subject: "2", Email: "b@x.org"}, now)
	if r.Account.Role != auth.RoleAdmin {
		t.Errorf("admin's role change overwritten without a role_map: %s", r.Account.Role)
	}
}
