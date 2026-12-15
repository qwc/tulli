// Package keyfile keeps a random key in a file in the data directory, created
// on first use (leak IDs, spec §6.6; TOTP secrets, spec §5.5).
package keyfile

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// LoadOrCreate reads the key file, or creates it with n random bytes (mode
// 0600) when it does not exist. A file that exists but is shorter than n is an
// error, never silently replaced: replacing a key orphans everything made with
// it. what names the key in errors.
func LoadOrCreate(path string, n int, what string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		if len(b) < n {
			return nil, fmt.Errorf("%s %s: %d bytes, want at least %d", what, path, len(b), n)
		}
		return b, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	key := make([]byte, n)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	// O_EXCL: two processes starting at once must not each write a key.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return LoadOrCreate(path, n, what)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if _, err := f.Write(key); err != nil {
		f.Close()
		os.Remove(path)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return key, nil
}
