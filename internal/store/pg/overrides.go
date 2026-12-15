package pg

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

func overrideRow(r sqlc.OverridesForRepoRow) core.Override {
	o := core.Override{ID: r.ID, RepoID: r.RepoID, Ref: str(r.Ref), Fingerprint: r.Fingerprint,
		Reason: r.Reason, Actor: r.Actor, CreatedAt: ts(r.CreatedAt)}
	if r.AutoWaiverID != nil {
		o.AutoWaiverID = *r.AutoWaiverID
	}
	return o
}

// OverridesForRepo returns every recorded waiver for a repo (all refs), with the
// human reason and actor, so the UI can annotate findings as waived (#21).
func (s *Store) OverridesForRepo(ctx context.Context, repoID int64) ([]core.Override, error) {
	rows, err := s.q.OverridesForRepo(ctx, repoID)
	if err != nil {
		return nil, err
	}
	out := make([]core.Override, len(rows))
	for i, r := range rows {
		out[i] = overrideRow(r)
	}
	return out, nil
}

// PutOverride records a waiver, or updates the reason of the existing one for
// the same repo, scope and key (keeping its ID).
func (s *Store) PutOverride(ctx context.Context, repoID int64, ref, fingerprint, reason, actor string) (core.Override, error) {
	r, err := s.q.UpsertOverride(ctx, sqlc.UpsertOverrideParams{
		RepoID: repoID, Ref: ptr(ref), Fingerprint: fingerprint, Reason: reason, Actor: actor,
	})
	if err != nil {
		return core.Override{}, err
	}
	return overrideRow(sqlc.OverridesForRepoRow(r)), nil
}

func (s *Store) InsertOverride(ctx context.Context, repoID int64, ref, fingerprint, reason, actor string) error {
	_, err := s.PutOverride(ctx, repoID, ref, fingerprint, reason, actor)
	return err
}

func (s *Store) OverrideByID(ctx context.Context, repoID, id int64) (core.Override, bool, error) {
	r, err := s.q.OverrideByID(ctx, sqlc.OverrideByIDParams{RepoID: repoID, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return core.Override{}, false, nil
	}
	if err != nil {
		return core.Override{}, false, err
	}
	return overrideRow(sqlc.OverridesForRepoRow(r)), true, nil
}

// DeleteOverride deletes a waiver and, in the same transaction, remembers
// its key in ai_waive_blocks: a human un-waived it, so the AI never waives
// that key again (spec §6.8 stage 2b).
func (s *Store) DeleteOverride(ctx context.Context, repoID, id int64) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	key, err := q.DeleteOverrideReturning(ctx, sqlc.DeleteOverrideReturningParams{RepoID: repoID, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := q.InsertAIWaiveBlock(ctx, sqlc.InsertAIWaiveBlockParams{RepoID: repoID, Key: key}); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}
