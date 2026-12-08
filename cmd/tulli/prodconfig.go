package main

import (
	"errors"
	"fmt"
	"strings"
)

// Production mode (#7, #33). TULLI_ENV=production turns the development
// conveniences into startup errors, so an unattended instance can't come up
// half-configured. Outside production mode nothing changes (warnings only).
//
// In production mode:
//   - TULLI_DATABASE_URL is required (the in-memory store loses every verdict,
//     waiver and staged update on restart).
//   - With the web UI enabled (TULLI_WEB_ADDR): TULLI_SESSION_SECRET of at
//     least 32 bytes (else sessions die on every restart and are guessable if
//     short), and TULLI_WEB_SECURE_COOKIES=true (TLS terminates in front).
//   - TULLI_LDAP_INSECURE (plain ldap:// without StartTLS) is refused.
//   - TULLI_BOOTSTRAP_ADMIN_TOKEN, if set, is at least 24 characters and not
//     the compose demo value.
//   - TULLI_UPSTREAM_HOSTS is set: an instance that mirrors from any host lets
//     every client make it clone from internal services. "*" opts out
//     explicitly.
const (
	minSessionSecret  = 32
	minBootstrapToken = 24
	demoAdminToken    = "demo-admin"
)

func checkProductionConfig(getenv func(string) string) error {
	if !strings.EqualFold(getenv("TULLI_ENV"), "production") {
		return nil
	}
	var errs []error
	if getenv("TULLI_DATABASE_URL") == "" {
		errs = append(errs, errors.New("TULLI_DATABASE_URL is required in production (the in-memory store is not persistent)"))
	}
	if getenv("TULLI_WEB_ADDR") != "" {
		if n := len(getenv("TULLI_SESSION_SECRET")); n < minSessionSecret {
			errs = append(errs, fmt.Errorf("TULLI_SESSION_SECRET must be at least %d bytes in production (have %d); e.g. openssl rand -hex 32", minSessionSecret, n))
		}
		if getenv("TULLI_WEB_SECURE_COOKIES") != "true" {
			errs = append(errs, errors.New("TULLI_WEB_SECURE_COOKIES=true is required in production (serve the web UI behind TLS)"))
		}
	}
	if strings.TrimSpace(getenv("TULLI_UPSTREAM_HOSTS")) == "" {
		errs = append(errs, errors.New("TULLI_UPSTREAM_HOSTS is required in production (e.g. github.com,gitlab.com,codeberg.org; * allows any host)"))
	}
	if getenv("TULLI_LDAP_INSECURE") == "true" {
		errs = append(errs, errors.New("TULLI_LDAP_INSECURE is not allowed in production (use ldaps:// or TULLI_LDAP_STARTTLS=true): directory passwords would cross the network in clear text"))
	}
	if tok := getenv("TULLI_BOOTSTRAP_ADMIN_TOKEN"); tok != "" {
		if tok == demoAdminToken || len(tok) < minBootstrapToken {
			errs = append(errs, fmt.Errorf("TULLI_BOOTSTRAP_ADMIN_TOKEN must be at least %d characters and not the demo value in production (or unset it once real admins exist)", minBootstrapToken))
		}
	}
	return errors.Join(errs...)
}
