package ldapauth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
)

func (f *fixture) sync(t *testing.T) SyncResult {
	t.Helper()
	res, err := f.p.Sync(context.Background(), time.Now())
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	return res
}

func (f *fixture) account(t *testing.T, uid int64) auth.Account {
	t.Helper()
	a, ok, err := f.st.AccountByID(context.Background(), uid)
	if err != nil || !ok {
		t.Fatalf("AccountByID(%d): %v %v", uid, ok, err)
	}
	return a
}

func TestSync_OffboardingAndReturn(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	alice, _ := f.login(t, "alice", "alice password")
	bob, _ := f.login(t, "bob", "bob password")
	carol, _ := f.login(t, "carol", "carol password")
	if err := f.st.InsertToken(ctx, carol.UserID, "carol-token-hash"); err != nil {
		t.Fatal(err)
	}

	if res := f.sync(t); res != (SyncResult{Checked: 3}) {
		t.Errorf("no-change sync = %+v, want only Checked 3", res)
	}

	// Carol leaves tulli-users: disabled, token dead, sessions ended.
	f.dir.setAttr(f.carol, "memberOf")
	if res := f.sync(t); res.Disabled != 1 {
		t.Fatalf("after leaving the group: %+v, want 1 disabled", res)
	}
	c := f.account(t, carol.UserID)
	if c.Disabled != auth.DisabledByDirectory || c.SessionEpoch <= carol.SessionEpoch {
		t.Errorf("carol: disabled %q, epoch %d (was %d)", c.Disabled, c.SessionEpoch, carol.SessionEpoch)
	}
	if _, ok, _ := f.st.UserByTokenHash(ctx, "carol-token-hash"); ok {
		t.Error("disabled user's token still works")
	}
	if res := f.sync(t); res.Disabled != 0 {
		t.Errorf("second sync disabled again: %+v", res)
	}

	// Back in the group: enabled by the next sync, token works again.
	f.dir.setAttr(f.carol, "memberOf", gUsers)
	if res := f.sync(t); res.Enabled != 1 {
		t.Errorf("after rejoining: %+v, want 1 enabled", res)
	}
	if _, ok, _ := f.st.UserByTokenHash(ctx, "carol-token-hash"); !ok {
		t.Error("re-enabled user's token does not work")
	}

	// Alice is demoted in the directory: the role follows without a sign-in.
	f.dir.setAttr(f.alice, "memberOf", gUsers)
	if res := f.sync(t); res.Updated != 1 {
		t.Errorf("after demotion: %+v, want 1 updated", res)
	}
	if a := f.account(t, alice.UserID); a.Role != auth.RoleViewer {
		t.Errorf("alice role after sync = %s, want viewer", a.Role)
	}

	// Bob is deleted from AD; Carol's account is disabled in AD.
	f.dir.removeUser("CN=Bob Reviewer," + fakeUsers)
	f.dir.setAttr(f.carol, "userAccountControl", "514")
	if res := f.sync(t); res.Disabled != 2 {
		t.Errorf("after deletion + AD-disable: %+v, want 2 disabled", res)
	}
	if b := f.account(t, bob.UserID); b.Disabled != auth.DisabledByDirectory {
		t.Errorf("deleted bob: disabled %q", b.Disabled)
	}
}

func TestSync_AdminDisableSticks(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	carol, _ := f.login(t, "carol", "carol password")
	if err := f.st.DisableUser(ctx, carol.UserID, auth.DisabledByAdmin, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.sync(t)
	if c := f.account(t, carol.UserID); c.Disabled != auth.DisabledByAdmin {
		t.Errorf("after sync: disabled %q, want admin", c.Disabled)
	}
	if _, out := f.login(t, "carol", "carol password"); out != auth.Denied {
		t.Errorf("admin-disabled sign-in: %v, want Denied", out)
	}
}

func TestSync_SignInReenablesDirectoryDisable(t *testing.T) {
	f := newFixture(t)
	carol, _ := f.login(t, "carol", "carol password")
	f.dir.setAttr(f.carol, "memberOf")
	f.sync(t)
	f.dir.setAttr(f.carol, "memberOf", gUsers)
	if a, out := f.login(t, "carol", "carol password"); out != auth.Granted || a.Disabled != "" || a.UserID != carol.UserID {
		t.Errorf("sign-in after rejoining: %v disabled %q", out, a.Disabled)
	}
}

func TestSync_GuardRefusesMassDisable(t *testing.T) {
	f := newFixture(t)
	var dns []string
	for i := 0; i < 8; i++ {
		sam := fmt.Sprintf("p%d", i)
		dns = append(dns, f.dir.addUser("Person "+sam, sam, sam+"@corp.example", "pw "+sam, byte(100+i), gUsers))
		if _, out := f.login(t, sam, "pw "+sam); out != auth.Granted {
			t.Fatalf("sign-in %s: %v", sam, out)
		}
	}
	// A broken change empties the allowed group for 6 of 8 people.
	for _, dn := range dns[:6] {
		f.dir.setAttr(dn, "memberOf")
	}
	res := f.sync(t)
	if !res.Refused || res.Disabled != 0 {
		t.Fatalf("mass disable: %+v, want refused with nothing disabled", res)
	}
	users, _ := f.st.ListUsers(context.Background())
	for _, u := range users {
		if a := f.account(t, u.UserID); a.Disabled != "" {
			t.Errorf("user %d disabled despite the guard", u.UserID)
		}
	}
	// Losing 2 of 8 is normal turnover.
	for _, dn := range dns[2:6] {
		f.dir.setAttr(dn, "memberOf", gUsers)
	}
	if res := f.sync(t); res.Refused || res.Disabled != 2 {
		t.Errorf("normal turnover: %+v, want 2 disabled", res)
	}
}

func TestSync_DirectoryProblemsChangeNothing(t *testing.T) {
	f := newFixture(t)
	carol, _ := f.login(t, "carol", "carol password")
	f.dir.setAttr(f.carol, "memberOf") // would be disabled...

	broken := *f.p
	broken.cfg.BindPassword = "wrong" // ...but the service account cannot bind
	if _, err := broken.Sync(context.Background(), time.Now()); err == nil {
		t.Error("sync with a broken service account: no error")
	}
	f.dir.srv.Stop() // ...or the directory is down
	if _, err := f.p.Sync(context.Background(), time.Now()); err == nil {
		t.Error("sync with the directory down: no error")
	}
	if c := f.account(t, carol.UserID); c.Disabled != "" {
		t.Errorf("a failed sync disabled carol (%q)", c.Disabled)
	}
}

func TestSubjectFilterEscapesBinaryGUID(t *testing.T) {
	p := &Provider{cfg: Config{IDAttr: "objectGUID"}}
	got, err := p.subjectFilter("00ff2a28295c")
	if err != nil || got != `(objectGUID=\00\ff\2a\28\29\5c)` {
		t.Errorf("subjectFilter = %q, %v", got, err)
	}
	p.cfg.IDAttr = "entryUUID"
	if got, _ := p.subjectFilter("a*b"); got != `(entryUUID=a\2ab)` {
		t.Errorf("subjectFilter(entryUUID) = %q", got)
	}
}
