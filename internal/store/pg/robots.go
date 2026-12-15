package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// Robot users (spec §5.6).

var _ auth.RobotStore = (*Store)(nil)

func lifetime(days int) *int32 {
	if days <= 0 {
		return nil
	}
	d := int32(days)
	return &d
}

func robotOf(id int64, name, desc, role string, disabled *string, created, lastUsed pgtype.Timestamptz, tokens, keys int64) auth.Robot {
	return auth.Robot{ID: id, Name: name, Description: desc, Role: auth.Role(role),
		Disabled: auth.DisabledReason(str(disabled)), CreatedAt: ts(created), LastUsedAt: ts(lastUsed),
		LiveTokens: int(tokens), Keys: int(keys)}
}

func (s *Store) ListRobots(ctx context.Context) ([]auth.Robot, error) {
	rows, err := s.q.ListRobots(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]auth.Robot, len(rows))
	for i, r := range rows {
		out[i] = robotOf(r.ID, r.Name, r.Description, r.Role, r.DisabledReason, r.CreatedAt, r.LastUsedAt, r.LiveTokens, r.Keys)
	}
	return out, nil
}

func (s *Store) RobotByID(ctx context.Context, id int64) (auth.Robot, bool, error) {
	r, err := s.q.RobotByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Robot{}, false, nil
	}
	if err != nil {
		return auth.Robot{}, false, err
	}
	return robotOf(r.ID, r.Name, r.Description, r.Role, r.DisabledReason, r.CreatedAt, r.LastUsedAt, r.LiveTokens, r.Keys), true, nil
}

func (s *Store) UpdateRobot(ctx context.Context, id int64, name, description string, role auth.Role) error {
	_, err := s.q.UpdateRobot(ctx, sqlc.UpdateRobotParams{ID: id, Name: name, Description: description, Role: string(role)})
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return auth.ErrNameTaken
	}
	return err
}

func (s *Store) DeleteRobot(ctx context.Context, id int64) (bool, error) {
	n, err := s.q.DeleteRobot(ctx, id)
	return n == 1, err
}

func (s *Store) ListSSHKeys(ctx context.Context, userID int64) ([]auth.SSHKeyInfo, error) {
	rows, err := s.q.ListSSHKeys(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]auth.SSHKeyInfo, len(rows))
	for i, r := range rows {
		out[i] = auth.SSHKeyInfo{ID: r.ID, Fingerprint: r.Fingerprint, PublicKey: r.Pubkey, AddedAt: ts(r.AddedAt)}
	}
	return out, nil
}

func (s *Store) DeleteSSHKey(ctx context.Context, userID, keyID int64) (bool, error) {
	n, err := s.q.DeleteSSHKey(ctx, sqlc.DeleteSSHKeyParams{ID: keyID, UserID: userID})
	return n == 1, err
}

func (s *Store) RotateToken(ctx context.Context, userID, oldID int64, nt auth.NewToken, graceUntil time.Time) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	old, err := q.LockRotatableToken(ctx, sqlc.LockRotatableTokenParams{ID: oldID, UserID: userID})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, auth.ErrNotRotatable
	}
	if err != nil {
		return 0, err
	}
	scopes := make([]string, len(nt.Scopes))
	for i, sc := range nt.Scopes {
		scopes[i] = string(sc)
	}
	newID, err := q.CreateToken(ctx, sqlc.CreateTokenParams{UserID: userID, TokenHash: nt.Hash, Name: nt.Name,
		Scopes: scopes, ExpiresAt: pgTime(nt.ExpiresAt), LifetimeDays: lifetime(nt.LifetimeDays)})
	if err != nil {
		return 0, err
	}
	until := graceUntil
	if e := ts(old.ExpiresAt); !e.IsZero() && e.Before(until) {
		until = e
	}
	if err := q.MarkTokenRotated(ctx, sqlc.MarkTokenRotatedParams{ID: oldID, RotatedTo: &newID, ExpiresAt: pgTime(until)}); err != nil {
		return 0, err
	}
	return newID, tx.Commit(ctx)
}

var _ auth.TokenNoticeStore = (*Store)(nil)

func (s *Store) ExpiringRobotTokens(ctx context.Context, now, before time.Time) ([]auth.ExpiringToken, error) {
	rows, err := s.q.ExpiringRobotTokens(ctx, sqlc.ExpiringRobotTokensParams{ExpiresAt: pgTime(now), ExpiresAt_2: pgTime(before)})
	if err != nil {
		return nil, err
	}
	out := make([]auth.ExpiringToken, len(rows))
	for i, r := range rows {
		out[i] = auth.ExpiringToken{TokenID: r.ID, TokenName: r.Name, RobotID: r.RobotID, Robot: r.Robot, ExpiresAt: ts(r.ExpiresAt)}
	}
	return out, nil
}

func (s *Store) MarkTokenExpiryNotice(ctx context.Context, tokenID int64, at time.Time) error {
	return s.q.MarkTokenExpiryNotice(ctx, sqlc.MarkTokenExpiryNoticeParams{ID: tokenID, ExpiryNoticeAt: pgTime(at)})
}
