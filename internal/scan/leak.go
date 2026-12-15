package scan

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"

	"codeberg.org/qwc/tulli/internal/keyfile"
)

// Leak IDs (spec §6.6): the same secret in many commits and refs is one leak.
// The ID is a keyed hash, so the database never holds the secret nor anything
// a guessable secret could be confirmed against without the key.

const leakKeyLen = 32

// LeakID returns the leak ID of secret under key, or "" without a key or a
// secret.
func LeakID(key []byte, secret string) string {
	if len(key) == 0 || secret == "" {
		return ""
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(secret))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

// LoadOrCreateLeakKey reads the key file, or creates it with a random key
// (mode 0600) when it does not exist. A file that exists but is too short is
// an error, never silently replaced: replacing it would split every leak.
func LoadOrCreateLeakKey(path string) ([]byte, error) {
	return keyfile.LoadOrCreate(path, leakKeyLen, "leak key")
}
