package storetest

import (
	"context"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
)

// AccountStore is the accounts surface (spec §5.1) plus the identity lookups
// the contract checks alongside it.
type AccountStore interface {
	auth.AccountStore
	auth.ExternalIdentityStore
	InsertUser(ctx context.Context, name string, role auth.Role, kind auth.Kind) (int64, error)
	UserByID(ctx context.Context, userID int64) (auth.Identity, bool, error)
	ListUsers(ctx context.Context) ([]auth.Identity, error)
	InsertToken(ctx context.Context, userID int64, tokenHash string) error
	InsertSSHKey(ctx context.Context, userID int64, fingerprint, pubkey string) error
	UserByTokenHash(ctx context.Context, tokenHash string) (auth.Identity, bool, error)
	UserByFingerprint(ctx context.Context, fingerprint string) (auth.Identity, bool, error)
}

// Accounts checks users, passwords, session epochs and set-password links.
// The store must be empty of users.
func Accounts(t *testing.T, s AccountStore) {
	ctx := context.Background()

	alice, err := s.CreateUser(ctx, auth.NewUser{Email: "Alice@Example.org", Role: auth.RoleReviewer, Kind: auth.KindHuman})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, auth.NewUser{Email: "alice@example.ORG", Role: auth.RoleViewer, Kind: auth.KindHuman}); err == nil {
		t.Error("second account with the same email (other case) created")
	}
	// Display names need not be unique among people...
	if _, err := s.CreateUser(ctx, auth.NewUser{Name: "Sam", Email: "sam1@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateUser(ctx, auth.NewUser{Name: "Sam", Email: "sam2@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman}); err != nil {
		t.Errorf("two people named Sam: %v", err)
	}
	// ...but robot names are.
	if _, err := s.InsertUser(ctx, "ci", auth.RoleViewer, auth.KindRobot); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertUser(ctx, "ci", auth.RoleViewer, auth.KindRobot); err == nil {
		t.Error("two robots named ci")
	}

	a, ok, err := s.AccountByEmail(ctx, "ALICE@example.org")
	if err != nil || !ok || a.UserID != alice {
		t.Fatalf("AccountByEmail (case-insensitive) = %+v %v %v", a, ok, err)
	}
	if a.Login != "Alice@Example.org" || a.Email != "Alice@Example.org" || a.Source != auth.SourceLocal ||
		a.PasswordHash != "" || a.SessionEpoch != 0 || a.Role != auth.RoleReviewer {
		t.Errorf("new account = %+v", a)
	}
	if _, ok, _ := s.AccountByEmail(ctx, ""); ok {
		t.Error("AccountByEmail(\"\") matched (robots have no email)")
	}

	if err := s.SetPasswordHash(ctx, alice, "$argon2id$x"); err != nil {
		t.Fatal(err)
	}
	if err := s.BumpSessionEpoch(ctx, alice); err != nil {
		t.Fatal(err)
	}
	a, _, _ = s.AccountByID(ctx, alice)
	if a.PasswordHash != "$argon2id$x" || a.SessionEpoch != 2 {
		t.Errorf("after password + bump: hash %q epoch %d, want epoch 2", a.PasswordHash, a.SessionEpoch)
	}

	if err := s.UpdateUserProfile(ctx, alice, "Alice A.", "alice@new.example", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	id, _, _ := s.UserByID(ctx, alice)
	if id.Login != "Alice A." || id.Email != "alice@new.example" || id.Role != auth.RoleAdmin {
		t.Errorf("after profile update: %+v", id)
	}
	if err := s.UpdateUserProfile(ctx, alice, "", "SAM1@example.org", auth.RoleAdmin); err == nil {
		t.Error("profile update took another account's email")
	}

	// Links: valid until used or expired; a new link voids the old one.
	now := time.Now()
	if err := s.InsertAccountLink(ctx, alice, "h1", now.Add(time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	if uid, ok, err := s.AccountLinkUser(ctx, "h1", now); err != nil || !ok || uid != alice {
		t.Errorf("AccountLinkUser(h1) = %d %v %v", uid, ok, err)
	}
	if err := s.InsertAccountLink(ctx, alice, "h2", now.Add(time.Hour), alice); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.AccountLinkUser(ctx, "h1", now); ok {
		t.Error("old link still valid after a new one was issued")
	}
	if _, ok, _ := s.AccountLinkUser(ctx, "h2", now.Add(2*time.Hour)); ok {
		t.Error("link valid after expiry")
	}
	if _, ok, _ := s.ConsumeAccountLink(ctx, "h2", now.Add(2*time.Hour)); ok {
		t.Error("expired link consumed")
	}
	if uid, ok, err := s.ConsumeAccountLink(ctx, "h2", now); err != nil || !ok || uid != alice {
		t.Errorf("ConsumeAccountLink(h2) = %d %v %v", uid, ok, err)
	}
	if _, ok, _ := s.ConsumeAccountLink(ctx, "h2", now); ok {
		t.Error("link consumed twice")
	}
	if _, ok, _ := s.AccountLinkUser(ctx, "h2", now); ok {
		t.Error("used link still valid")
	}

	// External identities: one subject maps to one user.
	if _, ok, _ := s.UserByExternalID(ctx, "ldap", "guid-1"); ok {
		t.Error("unknown subject resolved")
	}
	if err := s.LinkExternalID(ctx, alice, "ldap", "guid-1"); err != nil {
		t.Fatal(err)
	}
	if uid, ok, err := s.UserByExternalID(ctx, "ldap", "guid-1"); err != nil || !ok || uid != alice {
		t.Errorf("UserByExternalID = %d %v %v", uid, ok, err)
	}
	if _, ok, _ := s.UserByExternalID(ctx, "oidc", "guid-1"); ok {
		t.Error("subject matched under another provider")
	}
	if err := s.LinkExternalID(ctx, alice, "ldap", "guid-1"); err == nil {
		t.Error("same subject linked twice")
	}
	if err := s.SetAuthSource(ctx, alice, auth.SourceLDAP); err != nil {
		t.Fatal(err)
	}
	if a, _, _ := s.AccountByID(ctx, alice); a.Source != auth.SourceLDAP {
		t.Errorf("source = %s, want ldap", a.Source)
	}

	// Disabled: no credential of theirs resolves, sessions end; enabling
	// restores the credentials (nothing was deleted).
	if err := s.InsertToken(ctx, alice, "tok-hash-alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.InsertSSHKey(ctx, alice, "SHA256:alice", "ssh-ed25519 AAAA"); err != nil {
		t.Fatal(err)
	}
	before, _, _ := s.AccountByID(ctx, alice)
	if err := s.DisableUser(ctx, alice, auth.DisabledByDirectory, time.Now()); err != nil {
		t.Fatal(err)
	}
	a, _, _ = s.AccountByID(ctx, alice)
	if a.Disabled != auth.DisabledByDirectory || a.SessionEpoch != before.SessionEpoch+1 {
		t.Errorf("after disable: reason %q epoch %d (was %d)", a.Disabled, a.SessionEpoch, before.SessionEpoch)
	}
	if _, ok, _ := s.UserByTokenHash(ctx, "tok-hash-alice"); ok {
		t.Error("disabled user's token still resolves")
	}
	if _, ok, _ := s.UserByFingerprint(ctx, "SHA256:alice"); ok {
		t.Error("disabled user's SSH key still resolves")
	}
	if _, ok, _ := s.UserByID(ctx, alice); !ok {
		t.Error("disabled user vanished from UserByID (display needs it)")
	}
	if err := s.EnableUser(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if a, _, _ = s.AccountByID(ctx, alice); a.Disabled != "" {
		t.Errorf("after enable: reason %q", a.Disabled)
	}
	if _, ok, _ := s.UserByTokenHash(ctx, "tok-hash-alice"); !ok {
		t.Error("re-enabled user's token does not resolve")
	}
	if _, ok, _ := s.UserByFingerprint(ctx, "SHA256:alice"); !ok {
		t.Error("re-enabled user's SSH key does not resolve")
	}
	ext, err := s.ListExternalUsers(ctx, "ldap")
	if err != nil || len(ext) != 1 || ext[0].UserID != alice || ext[0].Subject != "guid-1" {
		t.Errorf("ListExternalUsers = %+v %v", ext, err)
	}
	if ext, _ := s.ListExternalUsers(ctx, "oidc"); len(ext) != 0 {
		t.Errorf("ListExternalUsers(oidc) = %+v", ext)
	}

	users, err := s.ListUsers(ctx)
	if err != nil || len(users) != 4 {
		t.Errorf("ListUsers = %d users, %v; want 4", len(users), err)
	}
}
