package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLDAPConfigFromEnv(t *testing.T) {
	if _, ok, err := ldapConfigFromEnv(envMap(nil)); ok || err != nil {
		t.Fatalf("unset: ok=%v err=%v, want disabled", ok, err)
	}
	pwFile := filepath.Join(t.TempDir(), "pw")
	_ = os.WriteFile(pwFile, []byte("from file\n"), 0o600)
	cfg, ok, err := ldapConfigFromEnv(envMap(map[string]string{
		"TULLI_LDAP_URL":                "ldaps://dc1.corp:636, ldaps://dc2.corp",
		"TULLI_LDAP_BIND_DN":            "CN=svc,DC=corp",
		"TULLI_LDAP_BIND_PASSWORD":      "ignored",
		"TULLI_LDAP_BIND_PASSWORD_FILE": pwFile,
		"TULLI_LDAP_USER_BASE":          "OU=People,DC=corp",
		"TULLI_LDAP_ADMIN_GROUP":        "CN=admins,DC=corp",
		"TULLI_LDAP_TIMEOUT":            "3s",
	}))
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if strings.Join(cfg.URLs, "|") != "ldaps://dc1.corp:636|ldaps://dc2.corp" || cfg.BindPassword != "from file" ||
		cfg.AdminGroup != "CN=admins,DC=corp" || cfg.Timeout != 3*time.Second {
		t.Errorf("cfg = %+v", cfg)
	}
	if _, _, err := ldapConfigFromEnv(envMap(map[string]string{"TULLI_LDAP_URL": "ldaps://x", "TULLI_LDAP_TIMEOUT": "soon"})); err == nil {
		t.Error("bad timeout accepted")
	}
}
