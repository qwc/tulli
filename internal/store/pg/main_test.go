package pg

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"os"
	"sync/atomic"
	"testing"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
)

// One embedded Postgres serves the whole package; each test gets its own
// fresh, empty database (startPG). Starting the server costs ~27s under
// -race (unpacking the binary), a database plus migrations under a second.

// pgPort differs from the e2e package's (54331): test binaries may run at once.
const pgPort = 54330

var (
	pgAdminDSN string // "" when the server is not running
	pgStartErr error
	pgSeq      atomic.Int64
)

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	os.Exit(runWithPG(m))
}

func runWithPG(m *testing.M) int {
	// embedded-postgres caches its download under $HOME; point it at a writable dir.
	if err := os.Setenv("HOME", "/tmp/epghome"); err != nil {
		pgStartErr = err
		return m.Run()
	}
	dir, err := os.MkdirTemp("", "tulli-pg-test-")
	if err != nil {
		pgStartErr = err
		return m.Run()
	}
	defer os.RemoveAll(dir)
	db := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().
		Port(pgPort).
		RuntimePath(dir + "/runtime").
		DataPath(dir + "/data"))
	if err := db.Start(); err != nil {
		pgStartErr = err
		return m.Run() // the Postgres tests skip, the rest run
	}
	defer func() { _ = db.Stop() }()
	pgAdminDSN = dsnFor("postgres")
	return m.Run()
}

func dsnFor(name string) string {
	return fmt.Sprintf("postgres://postgres:postgres@localhost:%d/%s?sslmode=disable", pgPort, name)
}

// startPG gives the test a fresh, empty database on the shared server and
// returns its DSN; dropped when the test ends. Skipped in -short; skipped (not
// failed) if the server could not be fetched or started.
func startPG(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping postgres integration test in -short")
	}
	if pgAdminDSN == "" {
		t.Skipf("embedded postgres unavailable: %v", pgStartErr)
	}
	name := fmt.Sprintf("t%d", pgSeq.Add(1))
	admin, err := sql.Open("pgx", pgAdminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.ExecContext(context.Background(), "CREATE DATABASE "+name); err != nil {
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() {
		a, err := sql.Open("pgx", pgAdminDSN)
		if err != nil {
			return
		}
		defer a.Close()
		_, _ = a.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	return dsnFor(name)
}
