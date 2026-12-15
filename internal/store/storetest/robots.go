package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
)

// RobotStore is the robot surface (spec §5.6) with the account and token
// calls it builds on.
type RobotStore interface {
	auth.RobotStore
	auth.TokenStore
	CreateUser(ctx context.Context, u auth.NewUser) (int64, error)
	DisableUser(ctx context.Context, userID int64, reason auth.DisabledReason, at time.Time) error
	EnableUser(ctx context.Context, userID int64) error
	InsertSSHKey(ctx context.Context, userID int64, fingerprint, pubkey string) error
	UserByTokenHash(ctx context.Context, tokenHash string) (auth.Identity, bool, error)
	UserByFingerprint(ctx context.Context, fingerprint string) (auth.Identity, bool, error)
}

// Robots checks robot CRUD (humans never reachable), SSH key list/delete
// (owner only), rotation (atomic, grace, once) and the delete cascade.
func Robots(t *testing.T, s RobotStore) {
	ctx := context.Background()
	human, err := s.CreateUser(ctx, auth.NewUser{Email: "hu-robots@example.org", Role: auth.RoleAdmin, Kind: auth.KindHuman})
	if err != nil {
		t.Fatal(err)
	}
	ci, err := s.CreateUser(ctx, auth.NewUser{Name: "ci-robots", Description: "the CI, owned by ops", Role: auth.RoleViewer, Kind: auth.KindRobot})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := s.CreateUser(ctx, auth.NewUser{Name: "other-robots", Role: auth.RoleReviewer, Kind: auth.KindRobot})

	// Read and list: robots only.
	r, ok, err := s.RobotByID(ctx, ci)
	if err != nil || !ok || r.Name != "ci-robots" || r.Description != "the CI, owned by ops" || r.Role != auth.RoleViewer || r.CreatedAt.IsZero() {
		t.Fatalf("RobotByID = %+v %v %v", r, ok, err)
	}
	if _, ok, _ := s.RobotByID(ctx, human); ok {
		t.Fatal("a human must not be readable as a robot")
	}
	list, _ := s.ListRobots(ctx)
	for _, x := range list {
		if x.ID == human {
			t.Fatal("ListRobots lists a human")
		}
	}
	if len(list) < 2 {
		t.Fatalf("ListRobots = %+v", list)
	}

	// Update: replace, name unique among robots, humans untouched.
	if err := s.UpdateRobot(ctx, ci, "ci-robots2", "new owner", auth.RoleReviewer); err != nil {
		t.Fatal(err)
	}
	r, _, _ = s.RobotByID(ctx, ci)
	if r.Name != "ci-robots2" || r.Description != "new owner" || r.Role != auth.RoleReviewer {
		t.Fatalf("after update %+v", r)
	}
	if err := s.UpdateRobot(ctx, ci, "other-robots", "", auth.RoleViewer); !errors.Is(err, auth.ErrNameTaken) {
		t.Fatalf("duplicate name: %v, want ErrNameTaken", err)
	}
	if err := s.UpdateRobot(ctx, human, "pwned", "", auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.RobotByID(ctx, human); ok {
		t.Fatal("UpdateRobot turned a human into a robot")
	}

	// Tokens: counts, last use.
	now := time.Now()
	tid, err := s.CreateToken(ctx, auth.NewToken{UserID: ci, Hash: "h-robot-1", Name: "ci", Scopes: []auth.Scope{auth.ScopeGit},
		ExpiresAt: now.Add(30 * 24 * time.Hour), LifetimeDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.TouchToken(ctx, tid, now); err != nil {
		t.Fatal(err)
	}
	r, _, _ = s.RobotByID(ctx, ci)
	if r.LiveTokens != 1 || r.LastUsedAt.IsZero() {
		t.Fatalf("token count/last use: %+v", r)
	}
	toks, _ := s.ListTokens(ctx, ci)
	if len(toks) != 1 || toks[0].LifetimeDays != 30 {
		t.Fatalf("lifetime not recorded: %+v", toks)
	}

	// Rotation: new token works, old one lives until the grace, once only.
	grace := now.Add(time.Hour)
	nid, err := s.RotateToken(ctx, ci, tid, auth.NewToken{Hash: "h-robot-2", Name: "ci", Scopes: []auth.Scope{auth.ScopeGit},
		ExpiresAt: now.Add(30 * 24 * time.Hour), LifetimeDays: 30}, grace)
	if err != nil || nid == 0 || nid == tid {
		t.Fatalf("RotateToken = %d %v", nid, err)
	}
	toks, _ = s.ListTokens(ctx, ci)
	var oldT, newT auth.TokenInfo
	for _, x := range toks {
		switch x.ID {
		case tid:
			oldT = x
		case nid:
			newT = x
		}
	}
	if oldT.RotatedTo != nid || oldT.ExpiresAt.Sub(grace).Abs() > time.Second || !oldT.Live(now) || oldT.Live(grace.Add(time.Second)) {
		t.Fatalf("old token after rotation: %+v", oldT)
	}
	if newT.Name != "ci" || newT.LifetimeDays != 30 || newT.RotatedTo != 0 {
		t.Fatalf("new token: %+v", newT)
	}
	if id, ok, _ := s.UserByTokenHash(ctx, "h-robot-2"); !ok || id.UserID != ci {
		t.Fatal("the new token does not authenticate")
	}
	if _, ok, _ := s.UserByTokenHash(ctx, "h-robot-1"); !ok {
		t.Fatal("the old token must work within the grace period")
	}
	if _, err := s.RotateToken(ctx, ci, tid, auth.NewToken{Hash: "h-robot-3", Name: "x", Scopes: []auth.Scope{auth.ScopeGit}}, grace); !errors.Is(err, auth.ErrNotRotatable) {
		t.Fatalf("second rotation: %v, want ErrNotRotatable", err)
	}
	if _, err := s.RotateToken(ctx, other, nid, auth.NewToken{Hash: "h-robot-4", Name: "x", Scopes: []auth.Scope{auth.ScopeGit}}, grace); !errors.Is(err, auth.ErrNotRotatable) {
		t.Fatalf("someone else's token: %v, want ErrNotRotatable", err)
	}
	// A failed rotation creates nothing.
	if _, ok, _ := s.UserByTokenHash(ctx, "h-robot-3"); ok {
		t.Fatal("a refused rotation left a token behind")
	}
	// Grace 0 (now): the old one stops at once; the grace never extends.
	t2, _ := s.CreateToken(ctx, auth.NewToken{UserID: ci, Hash: "h-robot-5", Name: "short", Scopes: []auth.Scope{auth.ScopeGit},
		ExpiresAt: now.Add(10 * time.Minute)})
	if _, err := s.RotateToken(ctx, ci, t2, auth.NewToken{Hash: "h-robot-6", Name: "short", Scopes: []auth.Scope{auth.ScopeGit},
		ExpiresAt: now.Add(24 * time.Hour)}, now.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	toks, _ = s.ListTokens(ctx, ci)
	for _, x := range toks {
		if x.ID == t2 && x.ExpiresAt.After(now.Add(11*time.Minute)) {
			t.Fatalf("the grace extended a token's life: %+v", x)
		}
	}
	t3, _ := s.CreateToken(ctx, auth.NewToken{UserID: ci, Hash: "h-robot-7", Name: "cut", Scopes: []auth.Scope{auth.ScopeGit},
		ExpiresAt: now.Add(24 * time.Hour)})
	if _, err := s.RotateToken(ctx, ci, t3, auth.NewToken{Hash: "h-robot-8", Name: "cut", Scopes: []auth.Scope{auth.ScopeGit},
		ExpiresAt: now.Add(24 * time.Hour)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.UserByTokenHash(ctx, "h-robot-7"); ok {
		t.Fatal("grace 0 must cut the old token off at once")
	}
	// A revoked token is not rotatable.
	t4, _ := s.CreateToken(ctx, auth.NewToken{UserID: ci, Hash: "h-robot-9", Name: "rev", Scopes: []auth.Scope{auth.ScopeGit}})
	_, _ = s.RevokeToken(ctx, ci, t4, now)
	if _, err := s.RotateToken(ctx, ci, t4, auth.NewToken{Hash: "h-robot-10", Name: "rev", Scopes: []auth.Scope{auth.ScopeGit}}, grace); !errors.Is(err, auth.ErrNotRotatable) {
		t.Fatalf("revoked: %v", err)
	}

	// SSH keys: list, delete only one's own.
	if err := s.InsertSSHKey(ctx, ci, "SHA256:robot-key-1", "ssh-ed25519 AAAA ci"); err != nil {
		t.Fatal(err)
	}
	keys, _ := s.ListSSHKeys(ctx, ci)
	if len(keys) != 1 || keys[0].Fingerprint != "SHA256:robot-key-1" || keys[0].PublicKey != "ssh-ed25519 AAAA ci" || keys[0].AddedAt.IsZero() {
		t.Fatalf("ListSSHKeys = %+v", keys)
	}
	if done, _ := s.DeleteSSHKey(ctx, other, keys[0].ID); done {
		t.Fatal("deleted someone else's key")
	}
	if done, err := s.DeleteSSHKey(ctx, ci, keys[0].ID); !done || err != nil {
		t.Fatalf("DeleteSSHKey = %v %v", done, err)
	}
	if _, ok, _ := s.UserByFingerprint(ctx, "SHA256:robot-key-1"); ok {
		t.Fatal("a deleted key still authenticates")
	}

	// Disable stops tokens and keys, enable restores them.
	_ = s.InsertSSHKey(ctx, ci, "SHA256:robot-key-2", "ssh-ed25519 BBBB ci")
	if err := s.DisableUser(ctx, ci, auth.DisabledByAdmin, now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.UserByTokenHash(ctx, "h-robot-2"); ok {
		t.Fatal("a disabled robot's token works")
	}
	if _, ok, _ := s.UserByFingerprint(ctx, "SHA256:robot-key-2"); ok {
		t.Fatal("a disabled robot's key works")
	}
	if r, _, _ := s.RobotByID(ctx, ci); r.Disabled != auth.DisabledByAdmin {
		t.Fatalf("disabled = %q", r.Disabled)
	}
	_ = s.EnableUser(ctx, ci)
	if _, ok, _ := s.UserByTokenHash(ctx, "h-robot-2"); !ok {
		t.Fatal("enable did not restore the token")
	}

	// Delete: cascades, humans never, gone after.
	if done, _ := s.DeleteRobot(ctx, human); done {
		t.Fatal("DeleteRobot deleted a human")
	}
	if done, err := s.DeleteRobot(ctx, ci); !done || err != nil {
		t.Fatalf("DeleteRobot = %v %v", done, err)
	}
	if _, ok, _ := s.RobotByID(ctx, ci); ok {
		t.Fatal("robot still there")
	}
	if done, _ := s.DeleteRobot(ctx, ci); done {
		t.Fatal("second delete reported success")
	}
	if _, ok, _ := s.UserByTokenHash(ctx, "h-robot-2"); ok {
		t.Fatal("a deleted robot's token works")
	}
	if _, ok, _ := s.UserByFingerprint(ctx, "SHA256:robot-key-2"); ok {
		t.Fatal("a deleted robot's key works")
	}
	// The name is free again.
	if _, err := s.CreateUser(ctx, auth.NewUser{Name: "ci-robots2", Role: auth.RoleViewer, Kind: auth.KindRobot}); err != nil {
		t.Fatalf("name not freed: %v", err)
	}
}
