package pg

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// Managed objects (spec §5.10).

// ManagedBy returns who manages the object; "" when nobody does.
func (s *Store) ManagedBy(ctx context.Context, kind, key string) (string, error) {
	by, err := s.q.ManagedBy(ctx, sqlc.ManagedByParams{Kind: kind, ObjectKey: key})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return by, err
}

// ManagedOfKind returns every managed object of a kind, by key.
func (s *Store) ManagedOfKind(ctx context.Context, kind string) (map[string]string, error) {
	rows, err := s.q.ManagedOfKind(ctx, kind)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[r.ObjectKey] = r.ManagedBy
	}
	return out, nil
}

// SetManagedBy marks the object as managed by by; "" releases it.
func (s *Store) SetManagedBy(ctx context.Context, kind, key, by string) error {
	if by == "" {
		_, err := s.q.ClearManagedBy(ctx, sqlc.ClearManagedByParams{Kind: kind, ObjectKey: key})
		return err
	}
	return s.q.SetManagedBy(ctx, sqlc.SetManagedByParams{Kind: kind, ObjectKey: key, ManagedBy: by})
}
