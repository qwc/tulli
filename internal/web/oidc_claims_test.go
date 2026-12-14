package web

import (
	"testing"

	"codeberg.org/qwc/tulli/internal/oidc"
)

func TestClaimsFrom(t *testing.T) {
	const tenant = "11111111-2222-3333-4444-555555555555"
	entra := oidc.Provider{Type: oidc.TypeEntra, TenantID: tenant, GroupsClaim: "roles"}
	c, err := claimsFrom(entra, "pairwise-sub", map[string]any{"tid": tenant, "oid": "oid-1", "email": "kim@contoso.com",
		"email_verified": true, "roles": []any{"tulli.admin"}})
	if err != nil || c.Subject != "oid-1" || c.EmailVerified || len(c.Groups) != 1 || c.Groups[0] != "tulli.admin" {
		t.Errorf("entra = %+v, %v (want subject oid, email never verified, roles as groups)", c, err)
	}
	if _, err := claimsFrom(entra, "s", map[string]any{"tid": "99999999-2222-3333-4444-555555555555", "oid": "o"}); !oidc.IsRefusal(err) {
		t.Error("foreign tenant accepted")
	}
	if _, err := claimsFrom(entra, "s", map[string]any{"tid": tenant}); !oidc.IsRefusal(err) {
		t.Error("entra token without oid accepted")
	}
	if c, _ := claimsFrom(entra, "s", map[string]any{"tid": tenant, "oid": "o", "preferred_username": "kim@contoso.com"}); c.Email != "" {
		t.Error("preferred_username used as the email")
	}

	google := oidc.Provider{Type: oidc.TypeGoogle}
	c, _ = claimsFrom(google, "g-1", map[string]any{"hd": "example.com", "email_verified": "true"})
	if c.Subject != "g-1" || !c.EmailVerified || len(c.Groups) != 1 || c.Groups[0] != "example.com" {
		t.Errorf("google = %+v", c)
	}

	generic := oidc.Provider{Type: oidc.TypeOIDC, GroupsClaim: "groups"}
	c, _ = claimsFrom(generic, "s", map[string]any{"groups": "single", "amr": []any{"pwd", "mfa"}})
	if len(c.Groups) != 1 || c.Groups[0] != "single" || len(c.AMR) != 2 {
		t.Errorf("generic = %+v", c)
	}
}
