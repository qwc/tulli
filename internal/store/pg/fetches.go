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
		out = append(out, fetchedCommit(r.ID, r.RepoID, r.UserID, r.SourceIp, r.Ref, r.CommitSha, r.FirstAt.Time, r.LastAt.Time, r.Count))
	}
	return out, nil
}

// LookupFetches lists rows by repo and/or person, oldest first (spec §5.9).
// A zero filter field matches all; the caller insists on one.
func (s *Store) LookupFetches(ctx context.Context, q core.FetchQuery) ([]core.FetchedCommit, error) {
	var p sqlc.LookupFetchedCommitsParams
	if q.RepoID != 0 {
		p.RepoID = &q.RepoID
	}
	if q.UserID != 0 {
		p.UserID = &q.UserID
	}
	rows, err := s.q.LookupFetchedCommits(ctx, p)
	if err != nil {
		return nil, err
	}
	out := make([]core.FetchedCommit, 0, len(rows))
	for _, r := range rows {
		out = append(out, fetchedCommit(r.ID, r.RepoID, r.UserID, r.SourceIp, r.Ref, r.CommitSha, r.FirstAt.Time, r.LastAt.Time, r.Count))
	}
	return out, nil
}

func fetchedCommit(id, repoID int64, userID *int64, ip *netip.Addr, ref, commit string, first, last time.Time, count int64) core.FetchedCommit {
	fc := core.FetchedCommit{ID: id, RepoID: repoID, Ref: ref, Commit: commit, FirstAt: first, LastAt: last, Count: count}
	if userID != nil {
		fc.UserID = *userID
	}
	if ip != nil {
		fc.SourceIP = ip.String()
	}
	return fc
}
