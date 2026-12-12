package scan

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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
	b, err := os.ReadFile(path)
	if err == nil {
		if len(b) < leakKeyLen {
			return nil, fmt.Errorf("leak key %s: %d bytes, want at least %d", path, len(b), leakKeyLen)
		}
		return b, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("leak key: %w", err)
	}
	key := make([]byte, leakKeyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("leak key: %w", err)
	}
	// O_EXCL: two processes starting at once must not each write a key.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return LoadOrCreateLeakKey(path)
	}
	if err != nil {
		return nil, fmt.Errorf("leak key: %w", err)
	}
	if _, err := f.Write(key); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("leak key: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("leak key: %w", err)
	}
	return key, nil
}
