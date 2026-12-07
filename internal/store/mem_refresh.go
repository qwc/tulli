package store

import (
	"context"
	"sort"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
)

// Staged refresh, cooldown & promotion (spec §8.9) — the in-memory twin of
// internal/store/pg/refresh.go. Same semantics; the contract test in
// internal/store/storetest runs against both.

// memRepoRefresh is the per-repo refresh bookkeeping (repos columns in PG).
type memRepoRefresh struct {
	firstSeen        time.Time
	lastRefreshed    time.Time
	lastPulled       time.Time
	refreshRequested time.Time
	cooldown         *time.Duration
}

func (m *Mem) refreshOf(repoID int64) *memRepoRefresh {
	r, ok := m.refresh[repoID]
	if !ok {
		r = &memRepoRefresh{firstSeen: time.Now()}
		m.refresh[repoID] = r
	}
	return r
}

func (m *Mem) RefreshCandidates(_ context.Context) ([]core.RefreshCandidate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.RefreshCandidate
	for url, id := range m.repos {
		if m.deleted[id] {
			continue
		}
		r := m.refreshOf(id)
		out = append(out, core.RefreshCandidate{
			RepoInfo:  core.RepoInfo{ID: id, UpstreamURL: url, MirrorPath: m.paths[id]},
			FirstSeen: r.firstSeen, LastRefreshed: r.lastRefreshed, LastPulled: r.lastPulled,
			RefreshRequested: r.refreshRequested, Cooldown: r.cooldown,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) RepoRefreshInfo(ctx context.Context, repoID int64) (core.RefreshCandidate, bool, error) {
	cs, err := m.RefreshCandidates(ctx)
	if err != nil {
		return core.RefreshCandidate{}, false, err
	}
	for _, c := range cs {
		if c.ID == repoID {
			return c, true, nil
		}
	}
	return core.RefreshCandidate{}, false, nil
}

func (m *Mem) ListHeldRefUpdates(_ context.Context) ([]core.RefUpdate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.RefUpdate
	for _, u := range m.refUpdates {
		if u.State == core.UpdateHeld && !m.deleted[u.RepoID] {
			out = append(out, u)
		}
	}
	return out, nil
}

func (m *Mem) MarkRefreshed(_ context.Context, repoID int64, startedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.paths[repoID]; !ok {
		return nil
	}
	r := m.refreshOf(repoID)
	r.lastRefreshed = startedAt
	if !r.refreshRequested.IsZero() && !r.refreshRequested.After(startedAt) {
		r.refreshRequested = time.Time{}
	}
	return nil
}

func (m *Mem) RequestRefresh(_ context.Context, repoID int64, at time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.paths[repoID]; !ok || m.deleted[repoID] {
		return false, nil
	}
	m.refreshOf(repoID).refreshRequested = at
	return true, nil
}

func (m *Mem) SetRepoCooldown(_ context.Context, repoID int64, cooldown *time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.paths[repoID]; !ok {
		return false, nil
	}
	if cooldown != nil {
		d := cooldown.Truncate(time.Second) // PG stores whole seconds
		cooldown = &d
	}
	m.refreshOf(repoID).cooldown = cooldown
	return true, nil
}

// StageRefUpdate: see pg.Store.StageRefUpdate.
func (m *Mem) StageRefUpdate(_ context.Context, repoID int64, ref, oldSHA, newSHA, kind string, seenAt time.Time) (core.RefUpdate, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var open, lastClosed *core.RefUpdate
	for i := range m.refUpdates {
		u := &m.refUpdates[i]
		if u.RepoID != repoID || u.Ref != ref {
			continue
		}
		if u.Open() {
			open = u
		} else {
			lastClosed = u // ascending ids: the last one wins
		}
	}
	if open != nil && open.NewSHA == newSHA {
		return *open, false, nil
	}
	if open == nil && lastClosed != nil && lastClosed.State == core.UpdateRejected &&
		lastClosed.NewSHA == newSHA && lastClosed.OldSHA == oldSHA {
		return *lastClosed, false, nil
	}
	now := time.Now()
	if open != nil {
		open.State, open.DecidedAt = core.UpdateSuperseded, now
	}
	state, scan := core.InitialRefUpdateState(kind, newSHA)
	m.nextRefUpdate++
	u := core.RefUpdate{
		ID: m.nextRefUpdate, RepoID: repoID, Ref: ref, OldSHA: oldSHA, NewSHA: newSHA,
		Kind: kind, FirstSeenAt: seenAt, ScanState: scan, State: state,
	}
	m.refUpdates = append(m.refUpdates, u)
	return u, true, nil
}

func (m *Mem) SupersedeOpenRefUpdatesExcept(_ context.Context, repoID int64, keep []string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := make(map[string]bool, len(keep))
	for _, r := range keep {
		kept[r] = true
	}
	var n int64
	now := time.Now()
	for i := range m.refUpdates {
		u := &m.refUpdates[i]
		if u.RepoID == repoID && u.Open() && !kept[u.Ref] {
			u.State, u.DecidedAt = core.UpdateSuperseded, now
			n++
		}
	}
	return n, nil
}

func (m *Mem) OpenRefUpdates(_ context.Context, repoID int64) ([]core.RefUpdate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.RefUpdate
	for _, u := range m.refUpdates {
		if u.RepoID == repoID && u.Open() {
			out = append(out, u)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref < out[j].Ref })
	return out, nil
}

func (m *Mem) SetRefUpdateScanState(_ context.Context, id int64, state string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u := m.refUpdate(id); u != nil {
		u.ScanState = state
	}
	return nil
}

func (m *Mem) ResolveRefUpdate(_ context.Context, id int64, state string, actor int64, reason string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.refUpdate(id)
	if u == nil || !u.Open() {
		return false, nil
	}
	u.State, u.DecidedAt = state, time.Now()
	if actor != 0 {
		u.DecidedBy = actor
	}
	if reason != "" {
		u.Reason = reason
	}
	return true, nil
}

func (m *Mem) ApproveRefUpdate(_ context.Context, id int64, promoteNow bool, actor int64, reason string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := m.refUpdate(id)
	if u == nil || !u.Open() {
		return false, nil
	}
	u.State = core.UpdateStaged
	u.PromoteNow = u.PromoteNow || promoteNow
	u.DecidedBy, u.DecidedAt, u.Reason = actor, time.Now(), reason
	return true, nil
}

func (m *Mem) RefUpdateByID(_ context.Context, id int64) (core.RefUpdate, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u := m.refUpdate(id); u != nil {
		return *u, true, nil
	}
	return core.RefUpdate{}, false, nil
}

func (m *Mem) ListRefUpdates(_ context.Context, repoID int64, limit int) ([]core.RefUpdate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.RefUpdate
	for i := len(m.refUpdates) - 1; i >= 0 && len(out) < limit; i-- {
		if m.refUpdates[i].RepoID == repoID {
			out = append(out, m.refUpdates[i])
		}
	}
	return out, nil
}

// refUpdate returns the row by id (caller holds m.mu).
func (m *Mem) refUpdate(id int64) *core.RefUpdate {
	for i := range m.refUpdates {
		if m.refUpdates[i].ID == id {
			return &m.refUpdates[i]
		}
	}
	return nil
}
