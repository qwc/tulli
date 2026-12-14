package storetest

import (
	"context"
	"encoding/json"
	"testing"

	"codeberg.org/qwc/tulli/internal/settings"
)

// SettingStore is the runtime-settings surface (spec §5.3).
type SettingStore interface {
	settings.Store
}

// Settings: upsert by key, list in key order, delete reports whether a row
// was there.
func Settings(t *testing.T, s SettingStore) {
	ctx := context.Background()
	if list, err := s.ListSettings(ctx); err != nil || len(list) != 0 {
		t.Fatalf("ListSettings on an empty store = %v, %v", list, err)
	}
	r, err := s.PutSetting(ctx, "upstream_hosts", json.RawMessage(`["github.com","gitlab.com"]`), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if r.Key != "upstream_hosts" || r.UpdatedBy != "alice" || r.UpdatedAt.IsZero() || !jsonEq(t, r.Value, `["github.com","gitlab.com"]`) {
		t.Errorf("PutSetting = %+v", r)
	}
	if _, err := s.PutSetting(ctx, "refresh_cooldown", json.RawMessage(`"24h"`), "bob"); err != nil {
		t.Fatal(err)
	}
	r2, err := s.PutSetting(ctx, "upstream_hosts", json.RawMessage(`["*"]`), "bob")
	if err != nil || r2.UpdatedBy != "bob" || !jsonEq(t, r2.Value, `["*"]`) || r2.UpdatedAt.Before(r.UpdatedAt) {
		t.Errorf("PutSetting (replace) = %+v, %v", r2, err)
	}
	list, err := s.ListSettings(ctx)
	if err != nil || len(list) != 2 || list[0].Key != "refresh_cooldown" || list[1].Key != "upstream_hosts" ||
		!jsonEq(t, list[1].Value, `["*"]`) {
		t.Fatalf("ListSettings = %+v, %v; want 2 rows in key order", list, err)
	}
	if ok, err := s.DeleteSetting(ctx, "upstream_hosts"); err != nil || !ok {
		t.Errorf("DeleteSetting = %v, %v; want true", ok, err)
	}
	if ok, err := s.DeleteSetting(ctx, "upstream_hosts"); err != nil || ok {
		t.Errorf("DeleteSetting again = %v, %v; want false", ok, err)
	}
	if list, _ := s.ListSettings(ctx); len(list) != 1 {
		t.Errorf("after delete: %d rows, want 1", len(list))
	}
	_, _ = s.DeleteSetting(ctx, "refresh_cooldown") // leave the store empty
}

func jsonEq(t *testing.T, got json.RawMessage, want string) bool {
	t.Helper()
	var a, b any
	if json.Unmarshal(got, &a) != nil || json.Unmarshal([]byte(want), &b) != nil {
		return false
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
