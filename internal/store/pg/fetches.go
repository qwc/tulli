package pg

import (
	"context"
	"net/netip"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// RecordFetch upserts what one fetch took (spec §5.9) in one statement.
func (s *Store) RecordFetch(ctx context.Context, f core.Fetch) error {
	p := sqlc.UpsertFetchedCommitsParams{RepoID: f.RepoID, Fetcher: core.FetcherKey(f.UserID, f.SourceIP)}
	if f.UserID != 0 {
		uid := f.UserID
		p.UserID = &uid
	} else {
		addr, err := netip.ParseAddr(f.SourceIP)
		if err != nil {
			return err
		}
		p.SourceIp = &addr
	}
	for _, it := range f.Items {
		p.Refs = append(p.Refs, it.Ref)
		p.Commits = append(p.Commits, it.Commit)
	}
	return s.q.UpsertFetchedCommits(ctx, p)
}

// DeleteFetchedCommitsBefore deletes rows last fetched before t (the
// retention sweep).
func (s *Store) DeleteFetchedCommitsBefore(ctx context.Context, t time.Time) (int64, error) {
	return s.q.DeleteFetchedCommitsBefore(ctx, pgTime(t))
}

// FetchedCommitsForRepo lists a repo's fetched_commits rows, oldest first.
func (s *Store) FetchedCommitsForRepo(ctx context.Context, repoID int64) ([]core.FetchedCommit, error) {
	rows, err := s.q.FetchedCommitsForRepo(ctx, repoID)
	if err != nil {
		return nil, err
	}
	out := make([]core.FetchedCommit, 0, len(rows))
	for _, r := range rows {
		fc := core.FetchedCommit{Ref: r.Ref, Commit: r.CommitSha, FirstAt: r.FirstAt.Time, LastAt: r.LastAt.Time, Count: r.Count}
		if r.UserID != nil {
			fc.UserID = *r.UserID
		}
		if r.SourceIp != nil {
			fc.SourceIP = r.SourceIp.String()
		}
		out = append(out, fc)
	}
	return out, nil
}
