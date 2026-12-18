package pg

import (
	"context"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// ReplaceOwnCVEChecks stores what the last own-CVE check of a repo looked at
// (spec §8.10), replacing the previous run's rows in one transaction.
func (s *Store) ReplaceOwnCVEChecks(ctx context.Context, repoID int64, checks []core.OwnCheck) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit
	q := s.q.WithTx(tx)
	if err := q.DeleteOwnCVEChecks(ctx, repoID); err != nil {
		return err
	}
	now := time.Now()
	for i, c := range checks {
		at := c.CheckedAt
		if at.IsZero() {
			at = now
		}
		if err := q.InsertOwnCVECheck(ctx, sqlc.InsertOwnCVECheckParams{
			RepoID: repoID, Pos: int32(i), Ref: c.Ref, TipSha: c.Tip, Manifest: c.Manifest,
			Purl: c.PURL, VersionFrom: c.VersionFrom, Note: c.Note, CheckedAt: pgTime(at),
		}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// OwnCVEChecks is the repo's last own-CVE check, in display order.
func (s *Store) OwnCVEChecks(ctx context.Context, repoID int64) ([]core.OwnCheck, error) {
	rows, err := s.q.OwnCVEChecks(ctx, repoID)
	if err != nil {
		return nil, err
	}
	out := make([]core.OwnCheck, len(rows))
	for i, r := range rows {
		out[i] = core.OwnCheck{Ref: r.Ref, Tip: r.TipSha, Manifest: r.Manifest, PURL: r.Purl,
			VersionFrom: r.VersionFrom, Note: r.Note, CheckedAt: ts(r.CheckedAt)}
	}
	return out, nil
}

// ReposWithoutOwnCheck are live repos never checked for own CVEs.
func (s *Store) ReposWithoutOwnCheck(ctx context.Context) ([]int64, error) {
	return s.q.ReposWithoutOwnCheck(ctx)
}
