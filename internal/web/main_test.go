package web_test

import (
	"os"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
)

// Cheap password hashes for tests: the real cost (64 MiB each) under -race got
// the test binary OOM-killed on the CI runner.
func TestMain(m *testing.M) {
	auth.SetKDFForTesting(auth.KDFParams{Time: 1, MemoryKiB: 64, Threads: 1})
	code := m.Run()
	if os.Getenv("TULLI_OPENAPI_COVERAGE") != "" {
		reportOpenAPICoverage()
	}
	os.Exit(code)
}
