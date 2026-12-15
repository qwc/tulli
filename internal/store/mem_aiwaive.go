package store

import (
	"context"
	"slices"
	"time"

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/core"
)

// AI auto-waive rules (spec §6.8 stage 2b), in memory. Same contract as the
// Postgres store (storetest.AIAutoWaive).

var _ aireview.WaiveStore = (*Mem)(nil)

type memAIWaive struct {
	rules    map[int64]aireview.WaiveRule
	nextRule int64
	waivers  []aireview.AutoWaiver
	nextWv   int64
	blocks   map[int64]map[string]bool // repo → keys whose waiver was deleted
}

// waiveTables returns the tables, creating them on first use. Callers hold m.mu.
func (m *Mem) waiveTables() *memAIWaive {
	if m.aiw == nil {
		m.aiw = &memAIWaive{rules: map[int64]aireview.WaiveRule{}, blocks: map[int64]map[string]bool{}}
	}
	return m.aiw
}

func cloneRule(r aireview.WaiveRule) aireview.WaiveRule {
	r.RuleIDs, r.PathClasses = slices.Clone(r.RuleIDs), slices.Clone(r.PathClasses)
	return r
}

func (m *Mem) ListAIWaiveRules(context.Context) ([]aireview.WaiveRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []aireview.WaiveRule{}
	for _, r := range m.waiveTables().rules {
		out = append(out, cloneRule(r))
	}
	slices.SortFunc(out, func(a, b aireview.WaiveRule) int { return int(a.ID - b.ID) })
	return out, nil
}

func (m *Mem) AIWaiveRuleByID(_ context.Context, id int64) (aireview.WaiveRule, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.waiveTables().rules[id]
	return cloneRule(r), ok, nil
}

func (a *memAIWaive) nameTaken(r aireview.WaiveRule) bool {
	for _, o := range a.rules {
		if o.ID != r.ID && o.Name == r.Name {
			return true
		}
	}
	return false
}

func (m *Mem) CreateAIWaiveRule(_ context.Context, r aireview.WaiveRule) (aireview.WaiveRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.waiveTables()
	r.ID = 0
	if a.nameTaken(r) {
		return aireview.WaiveRule{}, aireview.ErrNameTaken
	}
	a.nextRule++
	r.ID = a.nextRule
	r.CreatedAt = time.Now().UTC()
	r.UpdatedAt = r.CreatedAt
	a.rules[r.ID] = cloneRule(r)
	return r, nil
}

func (m *Mem) UpdateAIWaiveRule(_ context.Context, r aireview.WaiveRule) (aireview.WaiveRule, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.waiveTables()
	old, ok := a.rules[r.ID]
	if !ok {
		return aireview.WaiveRule{}, false, nil
	}
	if a.nameTaken(r) {
		return aireview.WaiveRule{}, true, aireview.ErrNameTaken
	}
	r.CreatedAt, r.UpdatedAt = old.CreatedAt, time.Now().UTC()
	a.rules[r.ID] = cloneRule(r)
	return r, true, nil
}

func (m *Mem) DeleteAIWaiveRule(_ context.Context, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.waiveTables()
	if _, ok := a.rules[id]; !ok {
		return false, nil
	}
	delete(a.rules, id)
	for i := range a.waivers {
		if a.waivers[i].RuleID == id {
			a.waivers[i].RuleID = 0 // ON DELETE SET NULL
		}
	}
	return true, nil
}

func (m *Mem) AIAutoWaiversSince(_ context.Context, ruleID int64, since time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, w := range m.waiveTables().waivers {
		if w.RuleID == ruleID && w.At.After(since) {
			n++
		}
	}
	return n, nil
}

func (m *Mem) ListAIAutoWaivers(_ context.Context, repoID int64, limit int) ([]aireview.AutoWaiver, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []aireview.AutoWaiver{}
	ws := m.waiveTables().waivers
	for i := len(ws) - 1; i >= 0 && len(out) < limit; i-- {
		if repoID == 0 || ws[i].RepoID == repoID {
			w := ws[i]
			w.Refs = slices.Clone(w.Refs)
			out = append(out, w)
		}
	}
	return out, nil
}

func (m *Mem) AIWaiveBlocked(_ context.Context, repoID int64, key string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.waiveTables().blocks[repoID][key], nil
}

// blockAIWaiveLocked remembers that a waiver of key was deleted. Callers
// hold m.mu.
func (m *Mem) blockAIWaiveLocked(repoID int64, key string) {
	a := m.waiveTables()
	if a.blocks[repoID] == nil {
		a.blocks[repoID] = map[string]bool{}
	}
	a.blocks[repoID][key] = true
}

func (m *Mem) AutoWaive(_ context.Context, w aireview.AutoWaiver, actor, reason string) (aireview.AutoWaiver, []core.Override, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.waiveTables()
	if a.blocks[w.RepoID][w.Key] {
		return aireview.AutoWaiver{}, nil, aireview.ErrBlocked
	}
	a.nextWv++
	w.ID = a.nextWv
	w.Refs = slices.Clone(w.Refs)
	a.waivers = append(a.waivers, w)
	var out []core.Override
	for _, ref := range w.Refs {
		exists := false
		for _, o := range m.overrides[w.RepoID] {
			if o.Ref == ref && o.Fingerprint == w.Key {
				exists = true
				break
			}
		}
		if exists {
			continue // never over an existing waiver
		}
		m.nextOvr++
		o := core.Override{ID: m.nextOvr, RepoID: w.RepoID, Ref: ref, Fingerprint: w.Key, Reason: reason, Actor: actor,
			CreatedAt: time.Now(), AutoWaiverID: w.ID}
		m.overrides[w.RepoID] = append(m.overrides[w.RepoID], o)
		out = append(out, o)
	}
	return w, out, nil
}
