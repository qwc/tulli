package store

import (
	"context"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
)

type memFetchKey struct {
	repo                 int64
	fetcher, ref, commit string
}

// RecordFetch upserts what one fetch took (spec §5.9).
func (m *Mem) RecordFetch(_ context.Context, f core.Fetch) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fetched == nil {
		m.fetched = map[memFetchKey]*core.FetchedCommit{}
	}
	now := time.Now()
	for _, it := range f.Items {
		k := memFetchKey{f.RepoID, core.FetcherKey(f.UserID, f.SourceIP), it.Ref, it.Commit}
		if fc, ok := m.fetched[k]; ok {
			fc.LastAt, fc.Count = now, fc.Count+1
			continue
		}
		m.fetchSeq++
		fc := &core.FetchedCommit{ID: m.fetchSeq, RepoID: f.RepoID, UserID: f.UserID, Ref: it.Ref, Commit: it.Commit, FirstAt: now, LastAt: now, Count: 1}
		if f.UserID == 0 {
			fc.SourceIP = f.SourceIP
		}
		m.fetched[k] = fc
		m.fetchOrder = append(m.fetchOrder, k)
	}
	return nil
}

// DeleteFetchedCommitsBefore deletes rows last fetched before t.
func (m *Mem) DeleteFetchedCommitsBefore(_ context.Context, t time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	keep := m.fetchOrder[:0]
	for _, k := range m.fetchOrder {
		if m.fetched[k].LastAt.Before(t) {
			delete(m.fetched, k)
			n++
			continue
		}
		keep = append(keep, k)
	}
	m.fetchOrder = keep
	return n, nil
}

// FetchedCommitsForRepo lists a repo's rows, oldest first.
func (m *Mem) FetchedCommitsForRepo(_ context.Context, repoID int64) ([]core.FetchedCommit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []core.FetchedCommit{}
	for _, k := range m.fetchOrder {
		if k.repo == repoID {
			out = append(out, *m.fetched[k])
		}
	}
	return out, nil
}

// dropUserFetchesLocked deletes a deleted person's fetch records (spec §5.9).
func (m *Mem) dropUserFetchesLocked(userID int64) {
	keep := m.fetchOrder[:0]
	for _, k := range m.fetchOrder {
		if m.fetched[k].UserID == userID {
			delete(m.fetched, k)
			continue
		}
		keep = append(keep, k)
	}
	m.fetchOrder = keep
}

// LookupFetches lists rows by repo and/or person, oldest first (spec §5.9).
func (m *Mem) LookupFetches(_ context.Context, q core.FetchQuery) ([]core.FetchedCommit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []core.FetchedCommit{}
	for _, k := range m.fetchOrder {
		fc := m.fetched[k]
		if (q.RepoID == 0 || fc.RepoID == q.RepoID) && (q.UserID == 0 || fc.UserID == q.UserID) {
			out = append(out, *fc)
		}
	}
	return out, nil
}
