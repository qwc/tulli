package store

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/settings"
)

// Runtime settings (spec §5.3), lost on restart like everything in Mem.

func (m *Mem) ListSettings(_ context.Context) ([]settings.Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]settings.Row, 0, len(m.settings))
	for _, r := range m.settings {
		r.Value = slices.Clone(r.Value)
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b settings.Row) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}

func (m *Mem) PutSetting(_ context.Context, key string, value json.RawMessage, actor string) (settings.Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.settings == nil {
		m.settings = map[string]settings.Row{}
	}
	r := settings.Row{Key: key, Value: slices.Clone(value), UpdatedBy: actor, UpdatedAt: time.Now()}
	m.settings[key] = r
	r.Value = slices.Clone(r.Value)
	return r, nil
}

func (m *Mem) DeleteSetting(_ context.Context, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.settings[key]
	delete(m.settings, key)
	return ok, nil
}
