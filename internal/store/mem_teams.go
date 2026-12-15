package store

import (
	"context"
	"slices"
	"sort"
	"time"

	"codeberg.org/qwc/tulli/internal/access"
)

// Teams and repo rules (spec §5.7).

type memMember struct {
	team, user int64
	source     string
}

type memTeams struct {
	teams    map[int64]access.Team // without members
	members  []memMember
	rules    map[int64]access.Rule
	nextTeam int64
	nextRule int64
}

var _ access.Store = (*Mem)(nil)

func (m *Mem) teamsLocked() *memTeams {
	if m.tm == nil {
		m.tm = &memTeams{teams: map[int64]access.Team{}, rules: map[int64]access.Rule{}}
	}
	return m.tm
}

func (m *Mem) teamWithMembersLocked(t access.Team) access.Team {
	t.Members, t.Synced = nil, nil
	for _, mm := range m.teamsLocked().members {
		if mm.team != t.ID {
			continue
		}
		if mm.source == access.SourceManual {
			t.Members = append(t.Members, mm.user)
		} else {
			t.Synced = append(t.Synced, access.SyncedMember{UserID: mm.user, Source: mm.source})
		}
	}
	sort.Slice(t.Members, func(i, j int) bool { return t.Members[i] < t.Members[j] })
	sort.Slice(t.Synced, func(i, j int) bool {
		if t.Synced[i].UserID != t.Synced[j].UserID {
			return t.Synced[i].UserID < t.Synced[j].UserID
		}
		return t.Synced[i].Source < t.Synced[j].Source
	})
	return t
}

func (m *Mem) ListTeams(_ context.Context) ([]access.Team, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tm := m.teamsLocked()
	out := make([]access.Team, 0, len(tm.teams))
	for _, t := range tm.teams {
		out = append(out, m.teamWithMembersLocked(t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) TeamByID(_ context.Context, id int64) (access.Team, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.teamsLocked().teams[id]
	if !ok {
		return access.Team{}, false, nil
	}
	return m.teamWithMembersLocked(t), true, nil
}

func (m *Mem) checkTeamLocked(t access.Team) error {
	for id, o := range m.teamsLocked().teams {
		if id != t.ID && o.Name == t.Name {
			return access.ErrNameTaken
		}
	}
	for _, uid := range t.Members {
		if _, ok := m.users[uid]; !ok {
			return access.ErrNoUser
		}
	}
	return nil
}

// dropMembersLocked removes the members matching drop.
func (m *Mem) dropMembersLocked(drop func(memMember) bool) {
	tm := m.teamsLocked()
	kept := tm.members[:0]
	for _, mm := range tm.members {
		if !drop(mm) {
			kept = append(kept, mm)
		}
	}
	tm.members = kept
}

func (m *Mem) setManualLocked(team int64, members []int64) {
	tm := m.teamsLocked()
	m.dropMembersLocked(func(mm memMember) bool { return mm.team == team && mm.source == access.SourceManual })
	for _, uid := range members {
		tm.members = append(tm.members, memMember{team, uid, access.SourceManual})
	}
}

func (m *Mem) CreateTeam(_ context.Context, t access.Team) (access.Team, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t.ID = 0
	if err := m.checkTeamLocked(t); err != nil {
		return access.Team{}, err
	}
	tm := m.teamsLocked()
	tm.nextTeam++
	now := time.Now()
	row := access.Team{ID: tm.nextTeam, Name: t.Name, Description: t.Description,
		LDAPGroups: t.LDAPGroups, OIDCGroups: t.OIDCGroups, CreatedAt: now, UpdatedAt: now}
	tm.teams[row.ID] = row
	m.setManualLocked(row.ID, t.Members)
	return m.teamWithMembersLocked(row), nil
}

func (m *Mem) UpdateTeam(_ context.Context, t access.Team) (access.Team, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tm := m.teamsLocked()
	cur, ok := tm.teams[t.ID]
	if !ok {
		return access.Team{}, false, nil
	}
	if err := m.checkTeamLocked(t); err != nil {
		return access.Team{}, false, err
	}
	for _, src := range access.DroppedSources(cur, t) {
		m.dropMembersLocked(func(mm memMember) bool { return mm.team == t.ID && mm.source == src })
	}
	cur.Name, cur.Description, cur.UpdatedAt = t.Name, t.Description, time.Now()
	cur.LDAPGroups, cur.OIDCGroups = t.LDAPGroups, t.OIDCGroups
	tm.teams[t.ID] = cur
	m.setManualLocked(t.ID, t.Members)
	return m.teamWithMembersLocked(cur), true, nil
}

func (m *Mem) DeleteTeam(_ context.Context, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tm := m.teamsLocked()
	if _, ok := tm.teams[id]; !ok {
		return false, nil
	}
	delete(tm.teams, id)
	kept := tm.members[:0]
	for _, mm := range tm.members {
		if mm.team != id {
			kept = append(kept, mm)
		}
	}
	tm.members = kept
	for rid, r := range tm.rules { // FK cascade
		if r.TeamID == id {
			delete(tm.rules, rid)
		}
	}
	return true, nil
}

// dropUserFromTeamsLocked mirrors the users FK cascade.
func (m *Mem) dropUserFromTeamsLocked(uid int64) {
	if m.tm == nil {
		return
	}
	kept := m.tm.members[:0]
	for _, mm := range m.tm.members {
		if mm.user != uid {
			kept = append(kept, mm)
		}
	}
	m.tm.members = kept
}

func (m *Mem) ListRepoRules(_ context.Context) ([]access.Rule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tm := m.teamsLocked()
	out := make([]access.Rule, 0, len(tm.rules))
	for _, r := range tm.rules {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) RepoRuleByID(_ context.Context, id int64) (access.Rule, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.teamsLocked().rules[id]
	return r, ok, nil
}

func (m *Mem) checkRuleLocked(r access.Rule) error {
	tm := m.teamsLocked()
	if _, ok := tm.teams[r.TeamID]; !ok {
		return access.ErrNoTeam
	}
	for id, o := range tm.rules {
		if id != r.ID && o.TeamID == r.TeamID && o.Pattern == r.Pattern {
			return access.ErrRuleExists
		}
	}
	return nil
}

func (m *Mem) CreateRepoRule(_ context.Context, r access.Rule) (access.Rule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r.ID = 0
	if err := m.checkRuleLocked(r); err != nil {
		return access.Rule{}, err
	}
	tm := m.teamsLocked()
	tm.nextRule++
	now := time.Now()
	r.ID, r.CreatedAt, r.UpdatedAt = tm.nextRule, now, now
	tm.rules[r.ID] = r
	return r, nil
}

func (m *Mem) UpdateRepoRule(_ context.Context, r access.Rule) (access.Rule, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tm := m.teamsLocked()
	cur, ok := tm.rules[r.ID]
	if !ok {
		return access.Rule{}, false, nil
	}
	if err := m.checkRuleLocked(r); err != nil {
		return access.Rule{}, false, err
	}
	cur.TeamID, cur.Pattern, cur.Role, cur.UpdatedAt = r.TeamID, r.Pattern, r.Role, time.Now()
	tm.rules[r.ID] = cur
	return cur, true, nil
}

func (m *Mem) DeleteRepoRule(_ context.Context, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tm := m.teamsLocked()
	if _, ok := tm.rules[id]; !ok {
		return false, nil
	}
	delete(tm.rules, id)
	return true, nil
}

func (m *Mem) TeamsOfUser(_ context.Context, userID int64) ([]int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[int64]bool{}
	var out []int64
	for _, mm := range m.teamsLocked().members {
		if mm.user == userID && !seen[mm.team] {
			seen[mm.team] = true
			out = append(out, mm.team)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func (m *Mem) SetSyncedTeams(_ context.Context, userID int64, source string, teamIDs []int64) ([]int64, []int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tm := m.teamsLocked()
	var have, want []int64
	for _, mm := range tm.members {
		if mm.user == userID && mm.source == source {
			have = append(have, mm.team)
		}
	}
	for _, id := range teamIDs {
		if _, ok := tm.teams[id]; ok {
			want = append(want, id)
		}
	}
	if _, ok := m.users[userID]; !ok {
		want = nil
	}
	added, removed := access.DiffIDs(have, want)
	m.dropMembersLocked(func(mm memMember) bool {
		return mm.user == userID && mm.source == source && slices.Contains(removed, mm.team)
	})
	for _, id := range added {
		tm.members = append(tm.members, memMember{id, userID, source})
	}
	return added, removed, nil
}
