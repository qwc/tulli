package storetest

import (
	"context"
	"reflect"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
)

// TokenStore is the scoped-token surface (spec §5.1).
type TokenStore interface {
	auth.TokenStore
	CreateUser(ctx context.Context, u auth.NewUser) (int64, error)
	InsertToken(ctx context.Context, userID int64, tokenHash string) error
	InsertSSHKey(ctx context.Context, userID int64, fingerprint, pubkey string) error
	UserByTokenHash(ctx context.Context, tokenHash string) (auth.Identity, bool, error)
}

// Tokens checks scopes, expiry, revocation (owner only), last use and the
// "has credentials" check.
func Tokens(t *testing.T, s TokenStore) {
	ctx := context.Background()
	now := time.Now()
	ann, err := s.CreateUser(ctx, auth.NewUser{Email: "ann-tokens@example.org", Role: auth.RoleReviewer, Kind: auth.KindHuman})
	if err != nil {
		t.Fatal(err)
	}
	ben, _ := s.CreateUser(ctx, auth.NewUser{Email: "ben-tokens@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})

	if ok, err := s.HasLiveCredentials(ctx, ann); err != nil || ok {
		t.Errorf("new user HasLiveCredentials = %v %v, want false", ok, err)
	}

	gitTok, err := s.CreateToken(ctx, auth.NewToken{UserID: ann, Hash: "h-git", Name: "laptop", Scopes: []auth.Scope{auth.ScopeGit}})
	if err != nil {
		t.Fatal(err)
	}
	id, ok, err := s.UserByTokenHash(ctx, "h-git")
	if err != nil || !ok || id.UserID != ann || id.TokenID != gitTok || !reflect.DeepEqual(id.Scopes, []auth.Scope{auth.ScopeGit}) {
		t.Fatalf("UserByTokenHash(git token) = %+v %v %v", id, ok, err)
	}
	if !id.Allows(auth.ScopeGit) || id.Allows(auth.ScopeAPIRead) || id.Allows(auth.ScopeAPI) {
		t.Errorf("git-only token allows: git %v api:read %v api %v", id.Allows(auth.ScopeGit), id.Allows(auth.ScopeAPIRead), id.Allows(auth.ScopeAPI))
	}
	if ok, _ := s.HasLiveCredentials(ctx, ann); !ok {
		t.Error("HasLiveCredentials false with a live token")
	}

	// Pre-§5.1 tokens keep git + api.
	if err := s.InsertToken(ctx, ann, "h-legacy"); err != nil {
		t.Fatal(err)
	}
	if id, _, _ := s.UserByTokenHash(ctx, "h-legacy"); !reflect.DeepEqual(id.Scopes, []auth.Scope{auth.ScopeGit, auth.ScopeAPI}) || !id.Allows(auth.ScopeAPIRead) {
		t.Errorf("legacy token scopes = %v", id.Scopes)
	}

	// Expired tokens do not resolve.
	if _, err := s.CreateToken(ctx, auth.NewToken{UserID: ann, Hash: "h-old", Name: "old", Scopes: []auth.Scope{auth.ScopeAPIRead},
		ExpiresAt: now.Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.UserByTokenHash(ctx, "h-old"); ok {
		t.Error("expired token resolves")
	}

	// Revoke: only the owner's token, only once.
	if ok, _ := s.RevokeToken(ctx, ben, gitTok, now); ok {
		t.Error("another user revoked ann's token")
	}
	if _, ok, _ := s.UserByTokenHash(ctx, "h-git"); !ok {
		t.Error("token dead after a foreign revoke attempt")
	}
	if ok, err := s.RevokeToken(ctx, ann, gitTok, now); err != nil || !ok {
		t.Fatalf("RevokeToken = %v %v", ok, err)
	}
	if ok, _ := s.RevokeToken(ctx, ann, gitTok, now); ok {
		t.Error("token revoked twice")
	}
	if _, ok, _ := s.UserByTokenHash(ctx, "h-git"); ok {
		t.Error("revoked token resolves")
	}

	if err := s.TouchToken(ctx, gitTok, now); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListTokens(ctx, ann)
	if err != nil || len(list) != 3 {
		t.Fatalf("ListTokens = %d %v, want 3", len(list), err)
	}
	g := list[0]
	if g.ID != gitTok || g.Name != "laptop" || g.RevokedAt.IsZero() || g.LastUsedAt.IsZero() || g.CreatedAt.IsZero() || g.Live(now) {
		t.Errorf("listed git token = %+v", g)
	}
	if list[2].ExpiresAt.IsZero() || list[2].Live(now) {
		t.Errorf("listed expired token = %+v", list[2])
	}
	if l, _ := s.ListTokens(ctx, ben); len(l) != 0 {
		t.Errorf("ben sees %d tokens", len(l))
	}

	// An SSH key counts as a credential too.
	if err := s.InsertSSHKey(ctx, ben, "SHA256:ben-tokens", "ssh-ed25519 AAAA"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.HasLiveCredentials(ctx, ben); !ok {
		t.Error("HasLiveCredentials false with an SSH key")
	}
}
