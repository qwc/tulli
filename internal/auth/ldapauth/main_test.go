package ldapauth

import (
	"os"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
)

// Cheap password hashes for tests: every LDAP sign-in first passes the local
// provider, which burns one KDF run (64 MiB at the real cost).
func TestMain(m *testing.M) {
	auth.SetKDFForTesting(auth.KDFParams{Time: 1, MemoryKiB: 64, Threads: 1})
	os.Exit(m.Run())
}
