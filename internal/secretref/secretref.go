// Package secretref reads secrets by reference, so stored objects (webhooks,
// OIDC providers) never hold the secret itself (spec §5.2, §5.4).
//
//   - env:<PREFIX><NAME> names an environment variable. Only the resolver's
//     prefix is accepted, so a stored object cannot be pointed at the session
//     secret or the SMTP password and leak it to a URL of the admin's choice.
//   - file:<name> names a file directly inside the resolver's directory.
package secretref

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DefaultDir is where file: references are looked up by default.
const DefaultDir = "/run/secrets"

var (
	envNameRe = regexp.MustCompile(`^[A-Z0-9_]+$`)
	fileRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
)

// Parse splits ref into its kind ("env" or "file") and name, or explains what
// is wrong with it. envPrefix is the only env prefix accepted.
func Parse(ref, envPrefix string) (kind, name string, err error) {
	kind, name, ok := strings.Cut(ref, ":")
	switch {
	case !ok:
	case kind == "env" && envPrefix == "":
		// A resolver without a prefix would read any variable, the session
		// secret included: refuse rather than default open.
		return "", "", errors.New("secret_ref env: is not available here")
	case kind == "env" && strings.HasPrefix(name, envPrefix) && len(name) > len(envPrefix) && envNameRe.MatchString(name):
		return kind, name, nil
	case kind == "env":
		return "", "", fmt.Errorf("secret_ref env: names an environment variable starting with %s (upper case, digits, _)", envPrefix)
	case kind == "file" && fileRe.MatchString(name):
		return kind, name, nil
	case kind == "file":
		return "", "", errors.New("secret_ref file: names a file directly inside the secrets directory (letters, digits, . _ -; no paths)")
	}
	return "", "", fmt.Errorf("secret_ref must be env:%s<NAME> or file:<name>", envPrefix)
}

// Resolver reads secrets by reference.
type Resolver struct {
	EnvPrefix string              // the only accepted env: prefix
	Getenv    func(string) string // os.Getenv when nil
	Dir       string              // DefaultDir when empty
}

// Resolve returns the secret ref points to, trimmed of surrounding
// whitespace. An empty ref resolves to nil (no secret).
func (r Resolver) Resolve(ref string) ([]byte, error) {
	if ref == "" {
		return nil, nil
	}
	kind, name, err := Parse(ref, r.EnvPrefix)
	if err != nil {
		return nil, err
	}
	var v string
	switch kind {
	case "env":
		getenv := r.Getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		v = getenv(name)
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("secret %s: the environment variable is not set", ref)
		}
	case "file":
		dir := r.Dir
		if dir == "" {
			dir = DefaultDir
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
