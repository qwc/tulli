package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
	"codeberg.org/qwc/tulli/internal/totp"
)

// TOTP (spec §5.5).

var _ totp.Store = (*Store)(nil)

func (s *Store) TOTPByUser(ctx context.Context, userID int64) (totp.Record, bool, error) {
	r, err := s.q.TOTPByUser(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return totp.Record{}, false, nil
	}
	if err != nil {
		return totp.Record{}, false, err
	}
	return totp.Record{SecretEnc: r.SecretEnc, EnabledAt: ts(r.EnabledAt), LastStep: r.LastStep}, true, nil
}

func (s *Store) EnableTOTP(ctx context.Context, userID int64, secretEnc []byte, step int64, codeHashes [][]byte, at time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit
	q := s.q.WithTx(tx)
	if err := q.UpsertTOTP(ctx, sqlc.UpsertTOTPParams{UserID: userID, SecretEnc: secretEnc, EnabledAt: pgTime(at), LastStep: step}); err != nil {
		return err
	}
	if err := replaceCodes(ctx, q, userID, codeHashes); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func replaceCodes(ctx context.Context, q *sqlc.Queries, userID int64, hashes [][]byte) error {
	if err := q.DeleteRecoveryCodes(ctx, userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if err := q.InsertRecoveryCode(ctx, sqlc.InsertRecoveryCodeParams{UserID: userID, CodeHash: h}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UseTOTPStep(ctx context.Context, userID int64, step int64) (bool, error) {
	n, err := s.q.UseTOTPStep(ctx, sqlc.UseTOTPStepParams{UserID: userID, LastStep: step})
	return n == 1, err
}

func (s *Store) UseRecoveryCode(ctx context.Context, userID int64, hash []byte, at time.Time) (bool, int, error) {
	n, err := s.q.UseRecoveryCode(ctx, sqlc.UseRecoveryCodeParams{UserID: userID, CodeHash: hash, UsedAt: pgTime(at)})
	if err != nil {
		return false, 0, err
	}
	left, err := s.RecoveryCodesLeft(ctx, userID)
	return n > 0, left, err
}

func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID int64, hashes [][]byte) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit
	if err := replaceCodes(ctx, s.q.WithTx(tx), userID, hashes); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) RecoveryCodesLeft(ctx context.Context, userID int64) (int, error) {
	n, err := s.q.RecoveryCodesLeft(ctx, userID)
	return int(n), err
}

func (s *Store) DeleteTOTP(ctx context.Context, userID int64) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit
	q := s.q.WithTx(tx)
	n, err := q.DeleteTOTP(ctx, userID)
	if err != nil {
		return false, err
	}
	if err := q.DeleteRecoveryCodes(ctx, userID); err != nil {
		return false, err
	}
	return n > 0, tx.Commit(ctx)
}
