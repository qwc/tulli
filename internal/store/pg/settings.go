package pg

import (
	"context"
	"encoding/json"

	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// Runtime settings (spec §5.3).

func settingRow(r sqlc.Setting) settings.Row {
	return settings.Row{Key: r.Key, Value: json.RawMessage(r.Value), UpdatedBy: r.UpdatedBy, UpdatedAt: ts(r.UpdatedAt)}
}

func (s *Store) ListSettings(ctx context.Context) ([]settings.Row, error) {
	rows, err := s.q.ListSettings(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]settings.Row, len(rows))
	for i, r := range rows {
		out[i] = settingRow(r)
	}
	return out, nil
}

func (s *Store) PutSetting(ctx context.Context, key string, value json.RawMessage, actor string) (settings.Row, error) {
	r, err := s.q.PutSetting(ctx, sqlc.PutSettingParams{Key: key, Value: []byte(value), UpdatedBy: actor})
	if err != nil {
		return settings.Row{}, err
	}
	return settingRow(r), nil
}

func (s *Store) DeleteSetting(ctx context.Context, key string) (bool, error) {
	n, err := s.q.DeleteSetting(ctx, key)
	return n > 0, err
}
