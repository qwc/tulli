package store

import (
	"context"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
)

// PutOverride records a waiver, or updates the reason of the existing one for
// the same repo, scope and key (keeping its ID), like the PG unique index.
func (m *Mem) PutOverride(_ context.Context, repoID int64, ref, fingerprint, reason, actor string) (core.Override, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, o := range m.overrides[repoID] {
		if o.Ref == ref && o.Fingerprint == fingerprint {
			o.Reason, o.Actor, o.CreatedAt = reason, actor, time.Now()
			m.overrides[repoID][i] = o
			return o, nil
		}
	}
	m.nextOvr++
	o := core.Override{ID: m.nextOvr, RepoID: repoID, Ref: ref, Fingerprint: fingerprint, Reason: reason, Actor: actor, CreatedAt: time.Now()}
	m.overrides[repoID] = append(m.overrides[repoID], o)
	return o, nil
}

func (m *Mem) InsertOverride(ctx context.Context, repoID int64, ref, fingerprint, reason, actor string) error {
	_, err := m.PutOverride(ctx, repoID, ref, fingerprint, reason, actor)
	return err
}

// OverridesForRepo returns every recorded waiver for a repo (all refs), with the
// human reason and actor, so the UI can annotate findings as waived (#21).
func (m *Mem) OverridesForRepo(_ context.Context, repoID int64) ([]core.Override, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]core.Override{}, m.overrides[repoID]...), nil
}

func (m *Mem) OverrideByID(_ context.Context, repoID, id int64) (core.Override, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, o := range m.overrides[repoID] {
		if o.ID == id {
			return o, true, nil
		}
	}
	return core.Override{}, false, nil
}

func (m *Mem) DeleteOverride(_ context.Context, repoID, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, o := range m.overrides[repoID] {
		if o.ID == id {
			m.overrides[repoID] = append(m.overrides[repoID][:i], m.overrides[repoID][i+1:]...)
			return true, nil
		}
	}
	return false, nil
}
