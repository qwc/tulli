package webhook

import "codeberg.org/qwc/tulli/internal/secretref"

// Secrets stay out of the database (spec §5.2): a webhook stores where its
// secret lives (see internal/secretref), and the worker reads it at send time.
//
//   - env:TULLI_WEBHOOK_SECRET_<NAME> names an environment variable. Only that
//     prefix is accepted, so a webhook cannot be pointed at the session
//     secret or the SMTP password and send it to a URL of the admin's choice.
//   - file:<name> names a file directly inside the secrets directory
//     (TULLI_WEBHOOK_SECRETS_DIR, default /run/secrets).

// SecretEnvPrefix is the prefix every env: secret reference must carry.
const SecretEnvPrefix = "TULLI_WEBHOOK_SECRET_"

// DefaultSecretsDir is where file: references are looked up by default.
const DefaultSecretsDir = secretref.DefaultDir

// ParseSecretRef splits a reference into its kind ("env" or "file") and name,
// or explains what is wrong with it.
func ParseSecretRef(ref string) (kind, name string, err error) {
	return secretref.Parse(ref, SecretEnvPrefix)
}

// SecretResolver reads secrets by reference.
type SecretResolver struct {
	Getenv func(string) string // os.Getenv when nil
	Dir    string              // DefaultSecretsDir when empty
}

// Resolve returns the secret ref points to, trimmed of surrounding
// whitespace. An empty ref resolves to nil (no secret).
func (s SecretResolver) Resolve(ref string) ([]byte, error) {
	return secretref.Resolver{EnvPrefix: SecretEnvPrefix, Getenv: s.Getenv, Dir: s.Dir}.Resolve(ref)
}
