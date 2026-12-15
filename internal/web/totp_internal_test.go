package web

import (
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/store"
)

// TOTP is for accounts whose password tulli checks: local with a password
// and LDAP. OIDC accounts get MFA from the IdP; robots never sign in.
func TestPasswordAccount(t *testing.T) {
	human := auth.Identity{Kind: auth.KindHuman}
	for _, c := range []struct {
		name string
		a    auth.Account
		want bool
	}{
		{"local with password", auth.Account{Identity: human, Source: auth.SourceLocal, PasswordHash: "$argon2id$x"}, true},
		{"local, no password yet", auth.Account{Identity: human, Source: auth.SourceLocal}, false},
		{"ldap", auth.Account{Identity: human, Source: auth.SourceLDAP}, true},
		{"oidc", auth.Account{Identity: human, Source: auth.SourceOIDC}, false},
		{"robot", auth.Account{Identity: auth.Identity{Kind: auth.KindRobot}, Source: auth.SourceLocal, PasswordHash: "$x"}, false},
	} {
		if got := passwordAccount(c.a); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// The pending cookie's key differs from the session key.
func TestPendingSecretIsSeparate(t *testing.T) {
	s := New(nil, nil, "", []byte("k"), false, nil)
	v, _ := s.pending.issue(7, 0)
	if _, _, ok := s.sessions.verify(v); ok {
		t.Fatal("a pending cookie verifies as a session")
	}
	v, _ = s.sessions.issue(7, 0)
	if _, _, ok := s.pending.verify(v); ok {
		t.Fatal("a session cookie verifies as a pending cookie")
	}
}

// The policy covers password accounts only, whatever it says.
func TestTOTPRequired_PasswordAccountsOnly(t *testing.T) {
	l, err := settings.NewLayered(store.NewMem(), settings.Start{settings.KeyTOTPRequired: "everyone"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := New(nil, nil, "", []byte("k"), false, nil).WithSettings(l)
	human := auth.Identity{Kind: auth.KindHuman, Role: auth.RoleAdmin}
	if !s.totpRequired(auth.Account{Identity: human, Source: auth.SourceLDAP}) {
		t.Error("LDAP admin not covered by everyone")
	}
	for name, a := range map[string]auth.Account{
		"oidc":                   {Identity: human, Source: auth.SourceOIDC},
		"robot":                  {Identity: auth.Identity{Kind: auth.KindRobot, Role: auth.RoleAdmin}, Source: auth.SourceLocal, PasswordHash: "$x"},
		"local without password": {Identity: human, Source: auth.SourceLocal},
	} {
		if s.totpRequired(a) {
			t.Errorf("%s covered by the policy", name)
		}
	}
}
