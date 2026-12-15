package storetest

import (
	"context"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/oidc"
)

// OIDCWindowStore is the sign-in window surface (spec §5.4) plus setup.
type OIDCWindowStore interface {
	oidc.WindowStore
	auth.TokenStore
	InsertSSHKey(ctx context.Context, userID int64, fingerprint, pubkey string) error
	LinkExternalID(ctx context.Context, userID int64, provider, subject string) error
	TouchExternalLogin(ctx context.Context, provider, subject string, at time.Time) error
}

// OIDCWindow: identities of a user with last sign-in and notice time; the
// stale lookups find only live credentials of stale-disabled accounts.
func OIDCWindow(t *testing.T, s OIDCWindowStore) {
	ctx := context.Background()
	at := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	uid, err := s.CreateUser(ctx, auth.NewUser{Name: "Win", Email: "win@example.org", Role: auth.RoleViewer,
		Kind: auth.KindHuman, Source: auth.SourceOIDC})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LinkExternalID(ctx, uid, "oidc:win", "sub-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchExternalLogin(ctx, "oidc:win", "sub-1", at); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkWindowNotice(ctx, "oidc:win", "sub-1", at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	ids, err := s.IdentitiesOfUser(ctx, uid)
	if err != nil || len(ids) != 1 {
		t.Fatalf("IdentitiesOfUser = %+v %v", ids, err)
	}
	if id := ids[0]; id.Provider != "oidc:win" || id.Subject != "sub-1" || id.UserID != uid ||
		!id.LastLoginAt.Equal(at) || !id.WindowNoticeAt.Equal(at.Add(time.Hour)) {
		t.Errorf("identity = %+v", id)
	}
	list, _ := s.ListExternalUsers(ctx, "oidc:win")
	if len(list) != 1 || !list[0].WindowNoticeAt.Equal(at.Add(time.Hour)) {
		t.Errorf("ListExternalUsers = %+v", list)
	}
	if ids, _ := s.IdentitiesOfUser(ctx, uid+1000); len(ids) != 0 {
		t.Errorf("another user's identities: %+v", ids)
	}

	live, err := s.CreateToken(ctx, auth.NewToken{UserID: uid, Hash: "h-win-live", Name: "a", Scopes: []auth.Scope{auth.ScopeGit}})
	if err != nil {
		t.Fatal(err)
	}
	gone, err := s.CreateToken(ctx, auth.NewToken{UserID: uid, Hash: "h-win-revoked", Name: "b", Scopes: []auth.Scope{auth.ScopeGit}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeToken(ctx, uid, gone, time.Now()); err != nil {
		t.Fatal(err)
	}
	_ = live
	if err := s.InsertSSHKey(ctx, uid, "SHA256:win", "ssh-ed25519 AAAA"); err != nil {
		t.Fatal(err)
	}

	check := func(state string, wantStale bool) {
		t.Helper()
		if got, ok, err := s.StaleUserByTokenHash(ctx, "h-win-live"); err != nil || ok != wantStale || (ok && got != uid) {
			t.Errorf("%s: StaleUserByTokenHash = %d %v %v, want %v", state, got, ok, err, wantStale)
		}
		if got, ok, err := s.StaleUserByFingerprint(ctx, "SHA256:win"); err != nil || ok != wantStale || (ok && got != uid) {
			t.Errorf("%s: StaleUserByFingerprint = %d %v %v, want %v", state, got, ok, err, wantStale)
		}
		if _, ok, _ := s.StaleUserByTokenHash(ctx, "h-win-revoked"); ok {
			t.Errorf("%s: a revoked token counts as stale", state)
		}
	}
	check("active", false)
	if err := s.DisableUser(ctx, uid, auth.DisabledByAdmin, time.Now()); err != nil {
		t.Fatal(err)
	}
	check("admin-disabled", false)
	if err := s.DisableUser(ctx, uid, auth.DisabledStale, time.Now()); err != nil {
		t.Fatal(err)
	}
	if a, _, _ := s.AccountByID(ctx, uid); a.Disabled != auth.DisabledStale {
		t.Errorf("disabled = %q, want stale", a.Disabled)
	}
	check("stale", true)
	if _, ok, _ := s.StaleUserByTokenHash(ctx, "h-unknown"); ok {
		t.Error("unknown token counts as stale")
	}
	if err := s.EnableUser(ctx, uid); err != nil {
		t.Fatal(err)
	}
	check("enabled again", false)
}
