package auth_test

import (
	"context"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store"
)

func TestHashAndVerifyPassword(t *testing.T) {
	defer auth.SetKDFForTesting(auth.DefaultKDF)() // the production cost
	h, err := auth.HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Errorf("hash = %s, want argon2id PHC", h)
	}
	if !auth.VerifyPassword(h, "correct horse battery") {
		t.Error("right password rejected")
	}
	for _, bad := range []string{"", "correct horse batter", "correct horse battery "} {
		if auth.VerifyPassword(h, bad) {
			t.Errorf("wrong password %q accepted", bad)
		}
	}
	h2, _ := auth.HashPassword("correct horse battery")
	if h == h2 {
		t.Error("two hashes of one password are equal (no salt?)")
	}
	for _, malformed := range []string{"", "plain", "$argon2i$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=999999999,t=3,p=2$c2FsdA$aGFzaA", "$argon2id$v=19$m=65536,t=3,p=2$!!$aGFzaA"} {
		if auth.VerifyPassword(malformed, "") || auth.VerifyPassword(malformed, "x") {
			t.Errorf("malformed hash %q matched", malformed)
		}
	}
}

func TestPasswordPolicy(t *testing.T) {
	if auth.CheckPasswordPolicy("short") == nil {
		t.Error("short password accepted")
	}
	if auth.CheckPasswordPolicy("twelve chars") != nil {
		t.Error("12-character password rejected")
	}
	if auth.CheckPasswordPolicy(strings.Repeat("x", 300)) == nil {
		t.Error("300-byte password accepted")
	}
}

func TestNormaliseEmail(t *testing.T) {
	for in, ok := range map[string]bool{
		"a@b.example": true, " Alice@Example.org ": true, "no-at": false, "@x": false, "x@": false,
		"a b@c": false, "<a@b>": false,
	} {
		if _, err := auth.NormaliseEmail(in); (err == nil) != ok {
			t.Errorf("NormaliseEmail(%q) err = %v, want ok=%v", in, err, ok)
		}
	}
}

func TestLocalProvider(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	uid, err := st.CreateUser(ctx, auth.NewUser{Email: "Alice@Example.org", Role: auth.RoleReviewer, Kind: auth.KindHuman})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := auth.HashPassword("a long enough password")
	if err := st.SetPasswordHash(ctx, uid, h); err != nil {
		t.Fatal(err)
	}
	nopw, _ := st.CreateUser(ctx, auth.NewUser{Email: "bob@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	_ = nopw
	ldapUser, _ := st.CreateUser(ctx, auth.NewUser{Email: "carol@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman, Source: auth.SourceLDAP})
	_ = st.SetPasswordHash(ctx, ldapUser, h) // a stray hash must not make it local

	l := auth.Local{Store: st}
	cases := []struct {
		login, pw string
		want      auth.Outcome
	}{
		{"alice@example.org", "a long enough password", auth.Granted}, // case-insensitive email
		{"Alice@Example.org", "wrong password here", auth.Denied},
		{"alice@example.org", "", auth.Denied},
		{"bob@example.org", "anything at all", auth.NotMine},          // no password yet
		{"carol@example.org", "a long enough password", auth.NotMine}, // the directory's
		{"nobody@example.org", "a long enough password", auth.NotMine},
	}
	for _, c := range cases {
		a, out, err := l.CheckPassword(ctx, c.login, c.pw)
		if err != nil || out != c.want {
			t.Errorf("%s/%q: outcome %v err %v, want %v", c.login, c.pw, out, err, c.want)
		}
		if out == auth.Granted && (a.UserID != uid || a.Login != "Alice@Example.org" || a.SessionEpoch != 1) {
			t.Errorf("granted account = %+v", a)
		}
	}

	// The chain: nobody claims an unknown login → Denied.
	if _, out, _, _ := (auth.Chain{l}).CheckPassword(ctx, "nobody@example.org", "x"); out != auth.Denied {
		t.Errorf("chain outcome for unknown login = %v, want Denied", out)
	}
}

func TestRobotsNeverSignIn(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	uid, _ := st.CreateUser(ctx, auth.NewUser{Name: "ci", Email: "ci@example.org", Role: auth.RoleAdmin, Kind: auth.KindRobot})
	h, _ := auth.HashPassword("a long enough password")
	_ = st.SetPasswordHash(ctx, uid, h)
	if _, out, _ := (auth.Local{Store: st}).CheckPassword(ctx, "ci@example.org", "a long enough password"); out == auth.Granted {
		t.Error("a robot signed in with a password")
	}
}

// A hash made at one cost verifies after the cost changes: parameters come
// from the stored hash, so raising DefaultKDF later keeps old passwords valid.
func TestVerifyUsesStoredParameters(t *testing.T) {
	restore := auth.SetKDFForTesting(auth.KDFParams{Time: 1, MemoryKiB: 32, Threads: 1})
	h, _ := auth.HashPassword("an old cheap hash")
	restore()
	if !strings.Contains(h, "m=32,t=1,p=1") {
		t.Fatalf("hash %s does not carry its parameters", h)
	}
	if !auth.VerifyPassword(h, "an old cheap hash") {
		t.Error("hash made at another cost no longer verifies")
	}
}
