package ldapauth

import (
	"context"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store"
)

const (
	gUsers     = "CN=tulli-users,OU=Groups," + fakeBase
	gAdmins    = "CN=tulli-admins,OU=Groups," + fakeBase
	gReviewers = "CN=tulli-reviewers,OU=Groups," + fakeBase
	gSecTeam   = "CN=team-security,OU=Groups," + fakeBase
)

type fixture struct {
	dir   *fakeDir
	st    *store.Mem
	p     *Provider
	alice string // DNs
	carol string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	d := startFakeDir(t)
	// Groups: admins ⊂ users; security team ⊂ reviewers ⊂ users.
	d.nest(gAdmins, gUsers)
	d.nest(gReviewers, gUsers)
	d.nest(gSecTeam, gReviewers)

	f := &fixture{dir: d, st: store.NewMem()}
	f.alice = d.addUser("Alice Admin", "alice", "alice@corp.example", "alice password", 1, gAdmins)
	d.addUser("Bob Reviewer", "bob", "bob@corp.example", "bob password", 2, gSecTeam) // nested twice
	f.carol = d.addUser("Carol Viewer", "carol", "carol@corp.example", "carol password", 3, gUsers)
	d.addUser("Dave Outsider", "dave", "dave@corp.example", "dave password", 4)
	erin := d.addUser("Erin Disabled", "erin", "erin@corp.example", "erin password", 5, gUsers)
	d.setAttr(erin, "userAccountControl", "514") // ACCOUNTDISABLE
	d.addUser("Frank Nomail", "frank", "", "frank password", 6, gUsers)
	d.addUser("Dup One", "dup1", "dup@corp.example", "dup password", 7, gUsers)
	d.addUser("Dup Two", "dup2", "dup@corp.example", "dup password", 8, gUsers)

	p, err := New(Config{
		URLs: []string{d.url()}, CAFile: d.caFile, BindDN: svcDN, BindPassword: svcPW,
		UserBase: fakeUsers, AllowedGroup: gUsers, AdminGroup: gAdmins, ReviewerGroup: gReviewers,
	}, f.st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	f.p = p
	return f
}

func (f *fixture) login(t *testing.T, login, pw string) (auth.Account, auth.Outcome) {
	t.Helper()
	a, out, err := f.p.CheckPassword(context.Background(), login, pw)
	if err != nil {
		t.Fatalf("CheckPassword(%q): %v", login, err)
	}
	return a, out
}

func TestLDAP_SignInByEmailUsernameOrUPN(t *testing.T) {
	f := newFixture(t)
	var uid int64
	for _, login := range []string{"alice", "alice@corp.example", "ALICE@corp.example", "alice@corp.example "} {
		a, out := f.login(t, login, "alice password")
		if out != auth.Granted {
			t.Fatalf("%q: outcome %v, want Granted", login, out)
		}
		if uid == 0 {
			uid = a.UserID
		}
		if a.UserID != uid {
			t.Errorf("%q signed in as user %d, want %d (one account)", login, a.UserID, uid)
		}
		if a.Email != "alice@corp.example" || a.Login != "Alice Admin" || a.Role != auth.RoleAdmin ||
			a.Source != auth.SourceLDAP || a.Kind != auth.KindHuman || a.PasswordHash != "" {
			t.Errorf("%q: account %+v", login, a)
		}
	}
	// Keyed by objectGUID (hex), not by email.
	if got, ok, _ := f.st.UserByExternalID(context.Background(), ProviderName, hex.EncodeToString([]byte(guid(1)))); !ok || got != uid {
		t.Errorf("external id → %d %v, want %d", got, ok, uid)
	}
}

func TestLDAP_Denials(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name, login, pw string
		want            auth.Outcome
	}{
		{"wrong password", "alice", "not alice's", auth.Denied},
		{"empty password", "alice", "", auth.Denied},
		{"not in the allowed group", "dave", "dave password", auth.Denied},
		{"no email in the directory", "frank", "frank password", auth.Denied},
		{"login matches two entries", "dup@corp.example", "dup password", auth.Denied},
		{"disabled account", "erin", "erin password", auth.NotMine}, // filtered out
		{"unknown", "nobody", "whatever", auth.NotMine},
		{"filter injection: wildcard", "*", "alice password", auth.NotMine},
		{"filter injection: or", "alice)(|(sAMAccountName=*", "alice password", auth.NotMine},
		{"filter injection: NUL", "alice\x00", "alice password", auth.NotMine},
	}
	for _, c := range cases {
		if _, out := f.login(t, c.login, c.pw); out != c.want {
			t.Errorf("%s: outcome %v, want %v", c.name, out, c.want)
		}
	}
	for _, b := range f.dir.bindLog() {
		if strings.HasSuffix(b, "|unauth") {
			t.Errorf("tulli sent an unauthenticated bind (empty password): %s", b)
		}
	}
	if users, _ := f.st.ListUsers(context.Background()); len(users) != 0 {
		t.Errorf("denied sign-ins created %d accounts", len(users))
	}
}

func TestLDAP_RolesFollowNestedGroupsAndResync(t *testing.T) {
	f := newFixture(t)
	if a, out := f.login(t, "bob", "bob password"); out != auth.Granted || a.Role != auth.RoleReviewer {
		t.Errorf("bob (security team ⊂ reviewers ⊂ users): %v role %s, want reviewer", out, a.Role)
	}
	a, _ := f.login(t, "carol", "carol password")
	if a.Role != auth.RoleViewer {
		t.Fatalf("carol role %s, want viewer", a.Role)
	}
	f.dir.setAttr(f.carol, "memberOf", gUsers, gAdmins)
	if a2, _ := f.login(t, "carol", "carol password"); a2.Role != auth.RoleAdmin || a2.UserID != a.UserID {
		t.Errorf("after joining admins: role %s (user %d), want admin (user %d)", a2.Role, a2.UserID, a.UserID)
	}
	f.dir.setAttr(f.carol, "memberOf", gUsers)
	if a3, _ := f.login(t, "carol", "carol password"); a3.Role != auth.RoleViewer {
		t.Errorf("after leaving admins: role %s, want viewer", a3.Role)
	}
	// Leaving the allowed group ends sign-in.
	f.dir.setAttr(f.carol, "memberOf")
	if _, out := f.login(t, "carol", "carol password"); out != auth.Denied {
		t.Errorf("after leaving tulli-users: %v, want Denied", out)
	}
}

func TestLDAP_EmailChangeKeepsTheAccount(t *testing.T) {
	f := newFixture(t)
	a, _ := f.login(t, "alice", "alice password")
	f.dir.setAttr(f.alice, "mail", "alice.admin@corp.example")
	b, out := f.login(t, "alice", "alice password")
	if out != auth.Granted || b.UserID != a.UserID || b.Email != "alice.admin@corp.example" {
		t.Errorf("after email change: %v user %d email %s; want same user %d, new email", out, b.UserID, b.Email, a.UserID)
	}
}

func TestLDAP_CollisionWithLocalAccounts(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	// A local account WITH a tulli password: never taken over.
	local, _ := f.st.CreateUser(ctx, auth.NewUser{Email: "alice@corp.example", Role: auth.RoleViewer, Kind: auth.KindHuman})
	h, _ := auth.HashPassword("local password!")
	_ = f.st.SetPasswordHash(ctx, local, h)
	if _, out := f.login(t, "alice", "alice password"); out != auth.Denied {
		t.Errorf("directory sign-in onto a local account with a password: %v, want Denied", out)
	}
	if a, _, _ := f.st.AccountByID(ctx, local); a.Source != auth.SourceLocal || a.PasswordHash != h {
		t.Errorf("local account changed: %+v", a)
	}

	// A pre-created account WITHOUT a password: linked.
	pre, _ := f.st.CreateUser(ctx, auth.NewUser{Email: "Carol@corp.example", Role: auth.RoleViewer, Kind: auth.KindHuman})
	a, out := f.login(t, "carol", "carol password")
	if out != auth.Granted || a.UserID != pre || a.Source != auth.SourceLDAP {
		t.Errorf("pre-created account: %v user %d source %s; want user %d, ldap", out, a.UserID, a.Source, pre)
	}
}

func TestLDAP_ChainWithLocal(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	uid, _ := f.st.CreateUser(ctx, auth.NewUser{Email: "breakglass@example.org", Role: auth.RoleAdmin, Kind: auth.KindHuman})
	h, _ := auth.HashPassword("break glass password")
	_ = f.st.SetPasswordHash(ctx, uid, h)
	chain := auth.Chain{auth.Local{Store: f.st}, f.p}

	if a, out, prov, err := chain.CheckPassword(ctx, "breakglass@example.org", "break glass password"); err != nil || out != auth.Granted || prov != "local" || a.UserID != uid {
		t.Errorf("local account via chain: %v %s %v", out, prov, err)
	}
	if _, out, prov, _ := chain.CheckPassword(ctx, "bob", "bob password"); out != auth.Granted || prov != "ldap" {
		t.Errorf("directory account via chain: %v %s", out, prov)
	}
	if _, out, _, _ := chain.CheckPassword(ctx, "nobody", "x"); out != auth.Denied {
		t.Errorf("unknown via chain: %v, want Denied", out)
	}
}

func TestLDAP_TLSAndFailover(t *testing.T) {
	f := newFixture(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Without our CA, the server certificate is not trusted: an error, not a
	// silent fallback.
	p, err := New(Config{URLs: []string{f.dir.url()}, BindDN: svcDN, BindPassword: svcPW, UserBase: fakeUsers}, f.st, log)
	if err != nil {
		t.Fatal(err)
	}
	if _, out, err := p.CheckPassword(context.Background(), "alice", "alice password"); err == nil || out == auth.Granted {
		t.Errorf("untrusted certificate: outcome %v err %v, want an error", out, err)
	}

	// The first server is down: the next one answers.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := "ldaps://" + ln.Addr().String()
	ln.Close()
	p, err = New(Config{URLs: []string{dead, f.dir.url()}, CAFile: f.dir.caFile, BindDN: svcDN, BindPassword: svcPW, UserBase: fakeUsers}, f.st, log)
	if err != nil {
		t.Fatal(err)
	}
	if _, out, err := p.CheckPassword(context.Background(), "carol", "carol password"); err != nil || out != auth.Granted {
		t.Errorf("failover: %v %v", out, err)
	}

	// A wrong service password is an error (an outage for the operator), not
	// a wrong password for the user.
	p, _ = New(Config{URLs: []string{f.dir.url()}, CAFile: f.dir.caFile, BindDN: svcDN, BindPassword: "wrong", UserBase: fakeUsers}, f.st, log)
	if _, _, err := p.CheckPassword(context.Background(), "carol", "carol password"); err == nil {
		t.Error("wrong service account password: no error")
	}
}

func TestLDAP_ConfigValidation(t *testing.T) {
	st := store.NewMem()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	bad := []Config{
		{},                             // no URL
		{URLs: []string{"ldaps://dc"}}, // no base
		{URLs: []string{"ldap://dc"}, UserBase: "DC=x"}, // unencrypted
		{URLs: []string{"https://dc"}, UserBase: "DC=x"},
		{URLs: []string{"ldaps://dc"}, UserBase: "DC=x", UserFilter: "(mail=alice)"},         // no {login}
		{URLs: []string{"ldaps://dc"}, UserBase: "DC=x", UserFilter: "(mail={login}"},        // unbalanced
		{URLs: []string{"ldaps://dc"}, UserBase: "DC=x", GroupFilter: "(memberOf=CN=fixed)"}, // no {group}
		{URLs: []string{"ldaps://dc"}, UserBase: "DC=x", CAFile: "/nonexistent/ca.pem"},
	}
	for i, c := range bad {
		if _, err := New(c, st, log); err == nil {
			t.Errorf("config %d accepted: %+v", i, c)
		}
	}
	for _, c := range []Config{
		{URLs: []string{"ldaps://dc.corp:636"}, UserBase: "DC=x"},
		{URLs: []string{"ldap://dc.corp"}, StartTLS: true, UserBase: "DC=x"},
		{URLs: []string{"ldap://dc.corp"}, AllowInsecure: true, UserBase: "DC=x"},
	} {
		if _, err := New(c, st, log); err != nil {
			t.Errorf("config rejected: %+v: %v", c, err)
		}
	}
}
