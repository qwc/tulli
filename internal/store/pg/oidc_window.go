package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// The OIDC sign-in window (spec §5.4).

var _ oidc.WindowStore = (*Store)(nil)

func (s *Store) IdentitiesOfUser(ctx context.Context, userID int64) ([]auth.UserIdentity, error) {
	rows, err := s.q.IdentitiesOfUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]auth.UserIdentity, len(rows))
	for i, r := range rows {
		out[i] = auth.UserIdentity{Provider: r.Provider, ExternalUser: auth.ExternalUser{UserID: userID, Subject: r.Subject,
			LastLoginAt: ts(r.LastLoginAt), WindowNoticeAt: ts(r.WindowNoticeAt)}}
	}
	return out, nil
}

func (s *Store) MarkWindowNotice(ctx context.Context, provider, subject string, at time.Time) error {
	return s.q.MarkWindowNotice(ctx, sqlc.MarkWindowNoticeParams{Provider: provider, Subject: subject, WindowNoticeAt: pgTime(at)})
}

func (s *Store) StaleUserByTokenHash(ctx context.Context, tokenHash string) (int64, bool, error) {
	return noRowsOK(s.q.StaleUserByTokenHash(ctx, tokenHash))
}

func (s *Store) StaleUserByFingerprint(ctx context.Context, fingerprint string) (int64, bool, error) {
	return noRowsOK(s.q.StaleUserByFingerprint(ctx, fingerprint))
}

func noRowsOK(id int64, err error) (int64, bool, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}
