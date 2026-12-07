package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// Staged refresh, cooldown & promotion (spec §8.9).

func ts(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time
}

func pgTime(t time.Time) pgtype.Timestamptz { return pgtype.Timestamptz{Time: t, Valid: !t.IsZero()} }

func actorPtr(id int64) *int64 {
	if id == 0 {
		return nil
	}
	return &id
}

func refUpdate(r sqlc.RefUpdate) core.RefUpdate {
	u := core.RefUpdate{
		ID: r.ID, RepoID: r.RepoID, Ref: r.Ref, OldSHA: str(r.OldSha), NewSHA: str(r.NewSha),
		Kind: r.Kind, FirstSeenAt: ts(r.FirstSeenAt), ScanState: r.ScanState, State: r.State,
		PromoteNow: r.PromoteNow, DecidedAt: ts(r.DecidedAt), Reason: str(r.Reason),
	}
	if r.DecidedBy != nil {
		u.DecidedBy = *r.DecidedBy
	}
	return u
}

func refUpdates(rows []sqlc.RefUpdate) []core.RefUpdate {
	out := make([]core.RefUpdate, len(rows))
	for i, r := range rows {
		out[i] = refUpdate(r)
	}
	return out
}

func (s *Store) RefreshCandidates(ctx context.Context) ([]core.RefreshCandidate, error) {
	rows, err := s.q.RefreshCandidates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]core.RefreshCandidate, len(rows))
	for i, r := range rows {
		out[i] = refreshCandidate(sqlc.RepoRefreshInfoRow(r))
	}
	return out, nil
}

// RepoRefreshInfo is one live repo's refresh bookkeeping (for display).
func (s *Store) RepoRefreshInfo(ctx context.Context, repoID int64) (core.RefreshCandidate, bool, error) {
	r, err := s.q.RepoRefreshInfo(ctx, repoID)
	if errors.Is(err, pgx.ErrNoRows) {
		return core.RefreshCandidate{}, false, nil
	}
	if err != nil {
		return core.RefreshCandidate{}, false, err
	}
	return refreshCandidate(r), true, nil
}

func refreshCandidate(r sqlc.RepoRefreshInfoRow) core.RefreshCandidate {
	c := core.RefreshCandidate{
		RepoInfo:         core.RepoInfo{ID: r.ID, UpstreamURL: r.UpstreamUrl, MirrorPath: r.MirrorPath},
		FirstSeen:        ts(r.FirstSeen),
		LastRefreshed:    ts(r.LastSynced),
		LastPulled:       ts(r.LastPulled),
		RefreshRequested: ts(r.RefreshRequestedAt),
	}
	if r.RefreshCooldownS != nil {
		d := time.Duration(*r.RefreshCooldownS) * time.Second
		c.Cooldown = &d
	}
	return c
}

// ListHeldRefUpdates lists updates waiting for a human (moved tags) across all
// live repos, oldest first.
func (s *Store) ListHeldRefUpdates(ctx context.Context) ([]core.RefUpdate, error) {
	rows, err := s.q.ListHeldRefUpdates(ctx)
	if err != nil {
		return nil, err
	}
	return refUpdates(rows), nil
}

func (s *Store) MarkRefreshed(ctx context.Context, repoID int64, startedAt time.Time) error {
	return s.q.MarkRefreshed(ctx, sqlc.MarkRefreshedParams{ID: repoID, StartedAt: pgTime(startedAt)})
}

func (s *Store) RequestRefresh(ctx context.Context, repoID int64, at time.Time) (bool, error) {
	n, err := s.q.RequestRefresh(ctx, sqlc.RequestRefreshParams{ID: repoID, At: pgTime(at)})
	return n > 0, err
}

// SetRepoCooldown overrides the global cooldown for one repo (nil = default).
func (s *Store) SetRepoCooldown(ctx context.Context, repoID int64, cooldown *time.Duration) (bool, error) {
	var secs *int32
	if cooldown != nil {
		v := int32(cooldown.Seconds())
		secs = &v
	}
	n, err := s.q.SetRepoCooldown(ctx, sqlc.SetRepoCooldownParams{ID: repoID, Seconds: secs})
	return n > 0, err
}

// StageRefUpdate records an upstream ref movement seen by a refresh (§8.9). If
// the ref already has an open update with the same new value, or a human
// rejected exactly this movement before, it is a no-op returning that row with
// created == false. Otherwise a still-open older update is superseded (its
// cooldown is not inherited) and a new row is inserted: HELD for a TAG_MOVE,
// STAGED otherwise, with no scan needed for a deletion. seenAt stamps
// first_seen_at: the refresher passes its own clock, the same one it measures the
// cooldown with.
func (s *Store) StageRefUpdate(ctx context.Context, repoID int64, ref, oldSHA, newSHA, kind string, seenAt time.Time) (core.RefUpdate, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return core.RefUpdate{}, false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit
	q := s.q.WithTx(tx)

	open, err := q.OpenRefUpdateForRef(ctx, sqlc.OpenRefUpdateForRefParams{RepoID: repoID, Ref: ref})
	hasOpen := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return core.RefUpdate{}, false, err
	}
	if hasOpen && str(open.NewSha) == newSHA {
		return refUpdate(open), false, nil
	}
	if !hasOpen {
		last, err := q.LatestClosedRefUpdate(ctx, sqlc.LatestClosedRefUpdateParams{RepoID: repoID, Ref: ref})
		if err == nil && last.State == core.UpdateRejected && str(last.NewSha) == newSHA && str(last.OldSha) == oldSHA {
			return refUpdate(last), false, nil
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return core.RefUpdate{}, false, err
		}
	}
	if hasOpen {
		if err := q.SupersedeRefUpdate(ctx, open.ID); err != nil {
			return core.RefUpdate{}, false, err
		}
	}
	state, scan := core.InitialRefUpdateState(kind, newSHA)
	id, err := q.InsertRefUpdate(ctx, sqlc.InsertRefUpdateParams{
		RepoID: repoID, Ref: ref, OldSha: ptr(oldSHA), NewSha: ptr(newSHA),
		Kind: kind, ScanState: scan, State: state, FirstSeenAt: pgTime(seenAt),
	})
	if err != nil {
		return core.RefUpdate{}, false, err
	}
	row, err := q.RefUpdateByID(ctx, id)
	if err != nil {
		return core.RefUpdate{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return core.RefUpdate{}, false, err
	}
	return refUpdate(row), true, nil
}

func (s *Store) SupersedeOpenRefUpdatesExcept(ctx context.Context, repoID int64, keep []string) (int64, error) {
	if keep == nil {
		keep = []string{}
	}
	return s.q.SupersedeOpenRefUpdatesExcept(ctx, sqlc.SupersedeOpenRefUpdatesExceptParams{RepoID: repoID, Keep: keep})
}

func (s *Store) OpenRefUpdates(ctx context.Context, repoID int64) ([]core.RefUpdate, error) {
	rows, err := s.q.OpenRefUpdates(ctx, repoID)
	if err != nil {
		return nil, err
	}
	return refUpdates(rows), nil
}

func (s *Store) SetRefUpdateScanState(ctx context.Context, id int64, state string) error {
	return s.q.SetRefUpdateScanState(ctx, sqlc.SetRefUpdateScanStateParams{ID: id, ScanState: state})
}

// ResolveRefUpdate closes an open update. ok == false if it was not open.
func (s *Store) ResolveRefUpdate(ctx context.Context, id int64, state string, actor int64, reason string) (bool, error) {
	n, err := s.q.ResolveRefUpdate(ctx, sqlc.ResolveRefUpdateParams{
		ID: id, State: state, DecidedBy: actorPtr(actor), Reason: ptr(reason),
	})
	return n > 0, err
}

// ApproveRefUpdate releases an open update (HELD → STAGED), optionally skipping
// the cooldown. ok == false if it was not open.
func (s *Store) ApproveRefUpdate(ctx context.Context, id int64, promoteNow bool, actor int64, reason string) (bool, error) {
	n, err := s.q.ApproveRefUpdate(ctx, sqlc.ApproveRefUpdateParams{
		ID: id, PromoteNow: promoteNow, DecidedBy: actorPtr(actor), Reason: ptr(reason),
	})
	return n > 0, err
}

func (s *Store) RefUpdateByID(ctx context.Context, id int64) (core.RefUpdate, bool, error) {
	r, err := s.q.RefUpdateByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return core.RefUpdate{}, false, nil
	}
	if err != nil {
		return core.RefUpdate{}, false, err
	}
	return refUpdate(r), true, nil
}

func (s *Store) ListRefUpdates(ctx context.Context, repoID int64, limit int) ([]core.RefUpdate, error) {
	rows, err := s.q.ListRefUpdates(ctx, sqlc.ListRefUpdatesParams{RepoID: repoID, Limit: int32(limit)})
	if err != nil {
		return nil, err
	}
	return refUpdates(rows), nil
}
