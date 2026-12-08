package auth_test

import (
	"os"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
)

// Cheap hashes for tests (64 KiB instead of 64 MiB): CI runners are small and
// -race multiplies memory. TestHashAndVerifyPassword checks the real cost.
func TestMain(m *testing.M) {
	auth.SetKDFForTesting(auth.KDFParams{Time: 1, MemoryKiB: 64, Threads: 1})
	os.Exit(m.Run())
}
