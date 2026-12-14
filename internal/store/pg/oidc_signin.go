package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// OIDC sign-in (spec §5.4).

var _ oidc.AccountStore = (*Store)(nil)

func (s *Store) TouchExternalLogin(ctx context.Context, provider, subject string, at time.Time) error {
	return s.q.TouchExternalLogin(ctx, sqlc.TouchExternalLoginParams{Provider: provider, Subject: subject, LastLoginAt: pgTime(at)})
}

func (s *Store) PutSSOMark(ctx context.Context, m oidc.SSOMark) error {
	var by *int64
	if m.CreatedBy > 0 {
		by = &m.CreatedBy
	}
	return s.q.PutSSOMark(ctx, sqlc.PutSSOMarkParams{UserID: m.UserID, ProviderID: m.ProviderID, CreatedBy: by, ExpiresAt: pgTime(m.ExpiresAt)})
}

func (s *Store) SSOMarkByUser(ctx context.Context, userID int64) (oidc.SSOMark, bool, error) {
	r, err := s.q.SSOMarkByUser(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return oidc.SSOMark{}, false, nil
	}
	if err != nil {
		return oidc.SSOMark{}, false, err
	}
	m := oidc.SSOMark{UserID: r.UserID, ProviderID: r.ProviderID, ExpiresAt: ts(r.ExpiresAt)}
	if r.CreatedBy != nil {
		m.CreatedBy = *r.CreatedBy
	}
	return m, true, nil
}

func (s *Store) DeleteSSOMark(ctx context.Context, userID int64) (bool, error) {
	n, err := s.q.DeleteSSOMark(ctx, userID)
	return n > 0, err
}
