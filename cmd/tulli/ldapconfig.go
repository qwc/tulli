package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth/ldapauth"
)

// ldapConfigFromEnv reads the TULLI_LDAP_* settings. ok is false when LDAP is
// not configured (TULLI_LDAP_URL unset). Defaults fit Active Directory; see
// docs/running.md for OpenLDAP.
func ldapConfigFromEnv(getenv func(string) string) (cfg ldapauth.Config, ok bool, err error) {
	urls := strings.FieldsFunc(getenv("TULLI_LDAP_URL"), func(r rune) bool { return r == ',' || r == ' ' })
	if len(urls) == 0 {
		return cfg, false, nil
	}
	pw := getenv("TULLI_LDAP_BIND_PASSWORD")
	if f := getenv("TULLI_LDAP_BIND_PASSWORD_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return cfg, true, fmt.Errorf("TULLI_LDAP_BIND_PASSWORD_FILE: %w", err)
		}
		pw = strings.TrimRight(string(b), "\r\n")
	}
	timeout := ldapauth.DefaultTimeout
	if v := getenv("TULLI_LDAP_TIMEOUT"); v != "" {
		if timeout, err = time.ParseDuration(v); err != nil || timeout <= 0 {
			return cfg, true, fmt.Errorf("TULLI_LDAP_TIMEOUT %q: want a duration such as 10s", v)
		}
	}
	return ldapauth.Config{
		URLs:          urls,
		StartTLS:      getenv("TULLI_LDAP_STARTTLS") == "true",
		CAFile:        getenv("TULLI_LDAP_CA_FILE"),
		BindDN:        getenv("TULLI_LDAP_BIND_DN"),
		BindPassword:  pw,
		UserBase:      getenv("TULLI_LDAP_USER_BASE"),
		UserFilter:    getenv("TULLI_LDAP_USER_FILTER"),
		GroupFilter:   getenv("TULLI_LDAP_GROUP_FILTER"),
		IDAttr:        getenv("TULLI_LDAP_ATTR_ID"),
		EmailAttr:     getenv("TULLI_LDAP_ATTR_EMAIL"),
		NameAttr:      getenv("TULLI_LDAP_ATTR_NAME"),
		AllowedGroup:  getenv("TULLI_LDAP_ALLOWED_GROUP"),
		AdminGroup:    getenv("TULLI_LDAP_ADMIN_GROUP"),
		ReviewerGroup: getenv("TULLI_LDAP_REVIEWER_GROUP"),
		Timeout:       timeout,
		AllowInsecure: getenv("TULLI_LDAP_INSECURE") == "true",
	}, true, nil
}
