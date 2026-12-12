package webhook

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Secrets stay out of the database (spec §5.2): a webhook stores where its
// secret lives, and the worker reads it at send time.
//
//   - env:TULLI_WEBHOOK_SECRET_<NAME> names an environment variable. Only that
//     prefix is accepted, so a webhook cannot be pointed at the session
//     secret or the SMTP password and send it to a URL of the admin's choice.
//   - file:<name> names a file directly inside the secrets directory
//     (TULLI_WEBHOOK_SECRETS_DIR, default /run/secrets).

// SecretEnvPrefix is the prefix every env: secret reference must carry.
const SecretEnvPrefix = "TULLI_WEBHOOK_SECRET_"

// DefaultSecretsDir is where file: references are looked up by default.
const DefaultSecretsDir = "/run/secrets"

var (
	secretEnvRe  = regexp.MustCompile(`^` + SecretEnvPrefix + `[A-Z0-9_]+$`)
	secretFileRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
)

// ParseSecretRef splits a reference into its kind ("env" or "file") and name,
// or explains what is wrong with it.
func ParseSecretRef(ref string) (kind, name string, err error) {
	kind, name, ok := strings.Cut(ref, ":")
	switch {
	case !ok:
	case kind == "env" && secretEnvRe.MatchString(name):
		return kind, name, nil
	case kind == "env":
		return "", "", fmt.Errorf("secret_ref env: names an environment variable starting with %s (upper case, digits, _)", SecretEnvPrefix)
	case kind == "file" && secretFileRe.MatchString(name):
		return kind, name, nil
	case kind == "file":
		return "", "", errors.New("secret_ref file: names a file directly inside the secrets directory (letters, digits, . _ -; no paths)")
	}
	return "", "", fmt.Errorf("secret_ref must be env:%s<NAME> or file:<name>", SecretEnvPrefix)
}

// SecretResolver reads secrets by reference.
type SecretResolver struct {
	Getenv func(string) string // os.Getenv when nil
	Dir    string              // DefaultSecretsDir when empty
}

// Resolve returns the secret ref points to, trimmed of surrounding
// whitespace. An empty ref resolves to nil (no secret).
func (s SecretResolver) Resolve(ref string) ([]byte, error) {
	if ref == "" {
		return nil, nil
	}
	kind, name, err := ParseSecretRef(ref)
	if err != nil {
		return nil, err
	}
	var v string
	switch kind {
	case "env":
		getenv := s.Getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		v = getenv(name)
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("secret %s: the environment variable is not set", ref)
		}
	case "file":
		dir := s.Dir
		if dir == "" {
			dir = DefaultSecretsDir
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", ref, err)
		}
		v = string(b)
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("secret %s: the file is empty", ref)
		}
	}
	return []byte(strings.TrimSpace(v)), nil
}
