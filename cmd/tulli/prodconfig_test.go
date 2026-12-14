package main

import (
	"strings"
	"testing"
)

func TestCheckProductionConfig(t *testing.T) {
	good := map[string]string{
		"TULLI_ENV":                   "production",
		"TULLI_DATABASE_URL":          "postgres://tulli@db/tulli",
		"TULLI_WEB_ADDR":              ":8081",
		"TULLI_SESSION_SECRET":        strings.Repeat("s", 64),
		"TULLI_WEB_SECURE_COOKIES":    "true",
		"TULLI_BOOTSTRAP_ADMIN_TOKEN": strings.Repeat("t", 32),
		"TULLI_UPSTREAM_HOSTS":        "github.com,codeberg.org",
	}
	with := func(k, v string) func(string) string {
		return func(key string) string {
			if key == k {
				return v
			}
			return good[key]
		}
	}
	cases := []struct {
		name, key, val, wantErr string
	}{
		{"complete production config", "", "", ""},
		{"not production: anything goes", "TULLI_ENV", "", ""},
		{"no database", "TULLI_DATABASE_URL", "", "TULLI_DATABASE_URL"},
		{"no session secret", "TULLI_SESSION_SECRET", "", "TULLI_SESSION_SECRET"},
		{"short session secret", "TULLI_SESSION_SECRET", "hunter2", "TULLI_SESSION_SECRET"},
		{"insecure cookies", "TULLI_WEB_SECURE_COOKIES", "false", "TULLI_WEB_SECURE_COOKIES"},
		{"demo bootstrap token", "TULLI_BOOTSTRAP_ADMIN_TOKEN", "demo-admin", "TULLI_BOOTSTRAP_ADMIN_TOKEN"},
		{"short bootstrap token", "TULLI_BOOTSTRAP_ADMIN_TOKEN", "admin123", "TULLI_BOOTSTRAP_ADMIN_TOKEN"},
		{"bootstrap token unset is fine", "TULLI_BOOTSTRAP_ADMIN_TOKEN", "", ""},
		{"web disabled: no secret needed", "TULLI_WEB_ADDR", "", ""},
		{"case-insensitive switch", "TULLI_ENV", "Production", ""},
		{"no upstream host list: starts, fails closed (§5.3)", "TULLI_UPSTREAM_HOSTS", "", ""},
		{"explicitly any host", "TULLI_UPSTREAM_HOSTS", "*", ""},
		{"plain-text LDAP", "TULLI_LDAP_INSECURE", "true", "TULLI_LDAP_INSECURE"},
	}
	for _, tc := range cases {
		getenv := func(k string) string { return good[k] }
		if tc.key != "" {
			getenv = with(tc.key, tc.val)
		}
		// "web disabled" must also tolerate a missing secret.
		if tc.name == "web disabled: no secret needed" {
			getenv = func(k string) string {
				if k == "TULLI_WEB_ADDR" || k == "TULLI_SESSION_SECRET" || k == "TULLI_WEB_SECURE_COOKIES" {
					return ""
				}
				return good[k]
			}
		}
		err := checkProductionConfig(getenv)
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: err = %v, want mention of %s", tc.name, err, tc.wantErr)
		}
	}
}
