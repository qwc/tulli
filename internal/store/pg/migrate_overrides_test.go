package pg

import (
	"context"
	"database/sql"
	"testing"

	"github.com/pressly/goose/v3"

	"codeberg.org/qwc/tulli/migrations"
)

// Migration 00015 merges duplicate waivers (same repo, scope, key) into the
// newest one before enforcing uniqueness, so an existing install upgrades.
func TestPG_MigrateOverrideDuplicates(t *testing.T) {
	dsn := startPG(t)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	goose.SetBaseFS(migrations.FS)
	goose.SetLogger(goose.NopLogger())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpTo(db, ".", 14); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO repos (id, upstream_url, mirror_path) VALUES (1, 'https://h/o/r', '/m/r.git')`,
		`INSERT INTO overrides (repo_id, ref, fingerprint, reason, actor, created_at) VALUES
		   (1, NULL, 'fp', 'old', 'ann', NOW() - interval '2 days'),
		   (1, NULL, 'fp', 'new', 'bob', NOW() - interval '1 day'),
		   (1, 'refs/heads/dev', 'fp', 'dev', 'ann', NOW() - interval '3 days'),
		   (1, NULL, 'other', 'keep', 'ann', NOW())`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := Migrate(dsn); err != nil {
		t.Fatal(err)
	}
	s, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ovs, _ := s.OverridesForRepo(context.Background(), 1)
	got := map[string]string{}
	for _, o := range ovs {
		got[o.Ref+"|"+o.Fingerprint] = o.Reason
	}
	want := map[string]string{"|fp": "new", "refs/heads/dev|fp": "dev", "|other": "keep"}
	if len(got) != len(want) || len(ovs) != len(want) {
		t.Fatalf("after migration %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}
