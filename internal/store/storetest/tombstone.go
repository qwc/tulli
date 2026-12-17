package storetest

import (
	"context"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/totp"
)

// TombstoneStore is what deleting a person touches.
type TombstoneStore interface {
	AccountStore
	auth.WebSessionStore
	totp.Store
	access.Store
}

// UserTombstone: deleting a person (spec §5.8) takes them out of every
// lookup, removes everything that signs in or names them as a member, frees
// the email, and leaves robots and other people alone.
func UserTombstone(t *testing.T, s TombstoneStore) {
	ctx := context.Background()
	at := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	gone, err := s.CreateUser(ctx, auth.NewUser{Name: "Gus", Email: "gus-tomb@example.org", Role: auth.RoleAdmin, Kind: auth.KindHuman})
	if err != nil {
		t.Fatal(err)
	}
	stay, _ := s.CreateUser(ctx, auth.NewUser{Name: "Sue", Email: "sue-tomb@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	bot, _ := s.CreateUser(ctx, auth.NewUser{Name: "bot-tomb", Role: auth.RoleViewer, Kind: auth.KindRobot})

	for _, uid := range []int64{gone, stay} {
		suffix := "-" + string(rune('a'+uid%26))
		if err := s.InsertToken(ctx, uid, "tomb-tok"+suffix); err != nil {
			t.Fatal(err)
		}
		if err := s.InsertSSHKey(ctx, uid, "SHA256:tomb"+suffix, "ssh-ed25519 AAAA"+suffix); err != nil {
			t.Fatal(err)
		}
		if err := s.LinkExternalID(ctx, uid, "ldap", "tomb"+suffix); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CreateWebSession(ctx, auth.NewWebSession{UserID: uid, TokenHash: "tomb-ws" + suffix,
			CreatedAt: at, ExpiresAt: at.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := s.EnableTOTP(ctx, uid, []byte("sealed"), 1, [][]byte{[]byte("code" + suffix)}, at); err != nil {
			t.Fatal(err)
		}
	}
	tm0, err := s.CreateTeam(ctx, access.Team{Name: "tomb-team", Members: []int64{gone, stay}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InsertAccountLink(ctx, gone, "tomb-link", at.Add(time.Hour), 0); err != nil {
		t.Fatal(err)
	}

	if done, err := s.DeleteUser(ctx, bot, at); done || err != nil {
		t.Errorf("DeleteUser(robot) = %v %v, want false: robots go through DeleteRobot", done, err)
	}
	if done, err := s.DeleteUser(ctx, gone, at); !done || err != nil {
		t.Fatalf("DeleteUser = %v %v", done, err)
	}
	if done, _ := s.DeleteUser(ctx, gone, at); done {
		t.Error("deleted twice")
	}

	// Gone from every lookup.
	if _, ok, _ := s.AccountByID(ctx, gone); ok {
		t.Error("AccountByID finds the deleted person")
	}
	if _, ok, _ := s.UserByID(ctx, gone); ok {
		t.Error("UserByID finds the deleted person")
	}
	if _, ok, _ := s.AccountByEmail(ctx, "gus-tomb@example.org"); ok {
		t.Error("AccountByEmail finds the deleted person")
	}
	users, _ := s.ListUsers(ctx)
	for _, u := range users {
		if u.UserID == gone {
			t.Error("ListUsers lists the deleted person")
		}
	}
	// Nothing of theirs signs in.
	if _, ok, _ := s.UserByTokenHash(ctx, "tomb-tok-"+string(rune('a'+gone%26))); ok {
		t.Error("the deleted person's token still authenticates")
	}
	if _, ok, _ := s.UserByFingerprint(ctx, "SHA256:tomb-"+string(rune('a'+gone%26))); ok {
		t.Error("the deleted person's SSH key still authenticates")
	}
	if _, ok, _ := s.UserByExternalID(ctx, "ldap", "tomb-"+string(rune('a'+gone%26))); ok {
		t.Error("the deleted person's directory link survives: their next sign-in would revive the account")
	}
	if _, ok, _ := s.WebSessionByHash(ctx, "tomb-ws-"+string(rune('a'+gone%26)), at); ok {
		t.Error("the deleted person's browser session survives")
	}
	if _, ok, _ := s.TOTPByUser(ctx, gone); ok {
		t.Error("the deleted person's TOTP survives")
	}
	if _, ok, _ := s.AccountLinkUser(ctx, "tomb-link", at); ok {
		t.Error("the deleted person's set-password link survives")
	}
	if tm, _, _ := s.TeamByID(ctx, tm0.ID); len(tm.Members) != 1 || tm.Members[0] != stay {
		t.Errorf("team members = %v, want only %d", tm.Members, stay)
	}

	// The email is free again: a new account, a new id.
	again, err := s.CreateUser(ctx, auth.NewUser{Email: "gus-tomb@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	if err != nil || again == gone {
		t.Errorf("re-create with the freed email = %d %v", again, err)
	}

	// The others are untouched.
	if _, ok, _ := s.UserByTokenHash(ctx, "tomb-tok-"+string(rune('a'+stay%26))); !ok {
		t.Error("another person's token went too")
	}
	if _, ok, _ := s.TOTPByUser(ctx, stay); !ok {
		t.Error("another person's TOTP went too")
	}
	if _, ok, _ := s.AccountByID(ctx, bot); !ok {
		t.Error("the robot went too")
	}
}
