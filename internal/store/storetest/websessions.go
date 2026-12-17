package storetest

import (
	"context"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
)

// WebSessionStore is the browser-session surface (spec §5.1, #7) plus setup.
type WebSessionStore interface {
	auth.WebSessionStore
	CreateUser(ctx context.Context, u auth.NewUser) (int64, error)
	AccountByID(ctx context.Context, userID int64) (auth.Account, bool, error)
	BumpSessionEpoch(ctx context.Context, userID int64) error
}

// WebSessions: lookup by hash, expiry, touch, per-user listing, an epoch
// bump hides older sessions, deletes are scoped to their user, bootstrap
// sessions have no user, expired rows go away on the next sign-in.
func WebSessions(t *testing.T, s WebSessionStore) {
	ctx := context.Background()
	at := time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)
	ws1, err := s.CreateUser(ctx, auth.NewUser{Name: "Sam", Email: "sam@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := s.CreateUser(ctx, auth.NewUser{Name: "Oli", Email: "oli@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})

	mk := func(uid int64, hash string, created time.Time) int64 {
		t.Helper()
		epoch := int64(0)
		if uid != 0 {
			a, _, _ := s.AccountByID(ctx, uid)
			epoch = a.SessionEpoch
		}
		id, err := s.CreateWebSession(ctx, auth.NewWebSession{UserID: uid, Epoch: epoch, TokenHash: hash, IP: "192.0.2.7",
			UserAgent: "Firefox", CreatedAt: created, ExpiresAt: created.Add(12 * time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a := mk(ws1, "hash-a", at)
	b := mk(ws1, "hash-b", at.Add(time.Minute))
	o := mk(other, "hash-o", at)
	boot := mk(0, "hash-boot", at)

	got, ok, err := s.WebSessionByHash(ctx, "hash-a", at.Add(time.Hour))
	if err != nil || !ok || got.ID != a || got.UserID != ws1 || got.IP != "192.0.2.7" || got.UserAgent != "Firefox" {
		t.Fatalf("by hash = %+v %v %v", got, ok, err)
	}
	if _, ok, _ := s.WebSessionByHash(ctx, "hash-a", at.Add(12*time.Hour)); ok {
		t.Error("an expired session was found")
	}
	if _, ok, _ := s.WebSessionByHash(ctx, "nope", at); ok {
		t.Error("an unknown hash was found")
	}
	if g, ok, _ := s.WebSessionByHash(ctx, "hash-boot", at); !ok || g.ID != boot || g.UserID != 0 {
		t.Errorf("bootstrap session = %+v %v", g, ok)
	}

	if err := s.TouchWebSession(ctx, a, at.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListWebSessions(ctx, ws1, at.Add(time.Hour))
	if err != nil || len(list) != 2 || list[0].ID != b || list[1].ID != a {
		t.Fatalf("list = %+v %v, want [b a]", list, err)
	}
	if !list[1].LastSeenAt.Equal(at.Add(30 * time.Minute)) {
		t.Errorf("last seen = %v", list[1].LastSeenAt)
	}

	// Deleting is scoped to the owner.
	if ok, _ := s.DeleteWebSession(ctx, other, a); ok {
		t.Error("another user deleted a session that is not theirs")
	}
	if ok, _ := s.DeleteWebSession(ctx, ws1, a); !ok {
		t.Error("the owner could not delete their session")
	}
	if ok, _ := s.DeleteWebSession(ctx, ws1, a); ok {
		t.Error("a deleted session was deleted again")
	}
	if _, ok, _ := s.WebSessionByHash(ctx, "hash-a", at); ok {
		t.Error("a deleted session was still found")
	}

	// Sign out by hash.
	if err := s.DeleteWebSessionByHash(ctx, "hash-boot"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.WebSessionByHash(ctx, "hash-boot", at); ok {
		t.Error("a signed-out session was still found")
	}

	// An epoch bump hides older sessions from the list; the next sign-in
	// deletes them.
	if err := s.BumpSessionEpoch(ctx, ws1); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.ListWebSessions(ctx, ws1, at.Add(time.Hour)); len(list) != 0 {
		t.Errorf("sessions from an older epoch are listed: %+v", list)
	}
	c := mk(ws1, "hash-c", at.Add(2*time.Hour))
	if _, ok, _ := s.WebSessionByHash(ctx, "hash-b", at.Add(2*time.Hour)); ok {
		t.Error("a session from an older epoch survived the next sign-in")
	}
	if list, _ := s.ListWebSessions(ctx, ws1, at.Add(2*time.Hour)); len(list) != 1 || list[0].ID != c {
		t.Errorf("list after bump = %+v, want [c]", list)
	}

	// Expired rows go away on the next sign-in, anyone's.
	mk(ws1, "hash-d", at.Add(13*time.Hour))
	if _, ok, _ := s.WebSessionByHash(ctx, "hash-o", at); ok {
		t.Error("an expired session survived the next sign-in")
	}
	_ = o

	if n, err := s.DeleteWebSessions(ctx, ws1); err != nil || n != 2 {
		t.Errorf("delete all = %d %v, want 2", n, err)
	}
	if list, _ := s.ListWebSessions(ctx, ws1, at.Add(13*time.Hour)); len(list) != 0 {
		t.Errorf("sessions left after delete all: %+v", list)
	}
}
