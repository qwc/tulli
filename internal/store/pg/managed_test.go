package pg

import (
	"context"
	"testing"
)

// Managed objects (spec §5.10): set, read one, read a kind, take over,
// release; kinds and keys do not mix.
func TestPG_ManagedObjects(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if by, err := s.ManagedBy(ctx, "team", "1"); err != nil || by != "" {
		t.Fatalf("unmarked = %q, %v", by, err)
	}
	for _, m := range [][3]string{{"team", "1", "terraform"}, {"team", "2", "terraform"}, {"webhook", "1", "tofu"}, {"setting", "refresh_cooldown", "terraform"}} {
		if err := s.SetManagedBy(ctx, m[0], m[1], m[2]); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetManagedBy(ctx, "team", "2", "ansible"); err != nil { // taken over
		t.Fatal(err)
	}
	teams, err := s.ManagedOfKind(ctx, "team")
	if err != nil || len(teams) != 2 || teams["1"] != "terraform" || teams["2"] != "ansible" {
		t.Errorf("teams = %v, %v", teams, err)
	}
	if by, _ := s.ManagedBy(ctx, "webhook", "1"); by != "tofu" {
		t.Errorf("webhook 1 = %q", by)
	}
	if by, _ := s.ManagedBy(ctx, "setting", "refresh_cooldown"); by != "terraform" {
		t.Errorf("setting = %q", by)
	}
	if err := s.SetManagedBy(ctx, "team", "1", ""); err != nil {
		t.Fatal(err)
	}
	if by, _ := s.ManagedBy(ctx, "team", "1"); by != "" {
		t.Errorf("released = %q", by)
	}
	if err := s.SetManagedBy(ctx, "team", "99", ""); err != nil { // releasing nothing is fine
		t.Error(err)
	}
	if by, _ := s.ManagedBy(ctx, "webhook", "1"); by != "tofu" {
		t.Errorf("another kind changed: %q", by)
	}
}
