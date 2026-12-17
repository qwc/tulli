package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// Browser sessions (spec §5.1, #7).

var _ auth.WebSessionStore = (*Store)(nil)

// userRef maps a user id to the nullable column: 0 (bootstrap admin) is NULL.
func userRef(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}

func webSession(id int64, uid *int64, epoch int64, ip, ua string, created, seen, expires pgtype.Timestamptz) auth.WebSession {
	ws := auth.WebSession{ID: id, Epoch: epoch, IP: ip, UserAgent: ua,
		CreatedAt: ts(created), LastSeenAt: ts(seen), ExpiresAt: ts(expires)}
	if uid != nil {
		ws.UserID = *uid
	}
	return ws
}

func (s *Store) CreateWebSession(ctx context.Context, n auth.NewWebSession) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit
	q := s.q.WithTx(tx)
	if err := q.DeleteExpiredWebSessions(ctx, pgTime(n.CreatedAt)); err != nil {
		return 0, err
	}
	if n.UserID != 0 {
		if err := q.DeleteStaleWebSessions(ctx, userRef(n.UserID)); err != nil {
			return 0, err
		}
	}
	id, err := q.CreateWebSession(ctx, sqlc.CreateWebSessionParams{UserID: userRef(n.UserID), TokenHash: n.TokenHash,
		Epoch: n.Epoch, Ip: n.IP, UserAgent: n.UserAgent, CreatedAt: pgTime(n.CreatedAt), ExpiresAt: pgTime(n.ExpiresAt)})
	if err != nil {
		return 0, err
	}
	return id, tx.Commit(ctx)
}

func (s *Store) WebSessionByHash(ctx context.Context, tokenHash string, now time.Time) (auth.WebSession, bool, error) {
	r, err := s.q.WebSessionByHash(ctx, sqlc.WebSessionByHashParams{TokenHash: tokenHash, ExpiresAt: pgTime(now)})
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.WebSession{}, false, nil
	}
	if err != nil {
		return auth.WebSession{}, false, err
	}
	return webSession(r.ID, r.UserID, r.Epoch, r.Ip, r.UserAgent, r.CreatedAt, r.LastSeenAt, r.ExpiresAt), true, nil
}

func (s *Store) TouchWebSession(ctx context.Context, id int64, at time.Time) error {
	return s.q.TouchWebSession(ctx, sqlc.TouchWebSessionParams{ID: id, LastSeenAt: pgTime(at)})
}

func (s *Store) ListWebSessions(ctx context.Context, userID int64, now time.Time) ([]auth.WebSession, error) {
	rows, err := s.q.ListWebSessions(ctx, sqlc.ListWebSessionsParams{UserID: userRef(userID), ExpiresAt: pgTime(now)})
	if err != nil {
		return nil, err
	}
	out := make([]auth.WebSession, 0, len(rows))
	for _, r := range rows {
		out = append(out, webSession(r.ID, r.UserID, r.Epoch, r.Ip, r.UserAgent, r.CreatedAt, r.LastSeenAt, r.ExpiresAt))
	}
	return out, nil
}

func (s *Store) DeleteWebSessionByHash(ctx context.Context, tokenHash string) error {
	return s.q.DeleteWebSessionByHash(ctx, tokenHash)
}

func (s *Store) DeleteWebSession(ctx context.Context, userID, id int64) (bool, error) {
	if userID == 0 {
		return false, nil
	}
	n, err := s.q.DeleteWebSession(ctx, sqlc.DeleteWebSessionParams{ID: id, UserID: userRef(userID)})
	return n == 1, err
}

func (s *Store) DeleteWebSessions(ctx context.Context, userID int64) (int, error) {
	if userID == 0 {
		return 0, nil
	}
	n, err := s.q.DeleteWebSessions(ctx, userRef(userID))
	return int(n), err
}
