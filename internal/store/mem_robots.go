package store

import (
	"context"
	"sort"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
)

// Robot users (spec §5.6).

type memUserMeta struct {
	description string
	created     time.Time
}

type memSSHKey struct {
	id     int64
	pubkey string
	added  time.Time
}

var _ auth.RobotStore = (*Mem)(nil)

func (m *Mem) robotLocked(a auth.Account) auth.Robot {
	meta := m.userMeta[a.UserID]
	r := auth.Robot{ID: a.UserID, Name: a.Name, Description: meta.description, Role: a.Role,
		Disabled: a.Disabled, CreatedAt: meta.created}
	now := time.Now()
	for _, t := range m.tokens {
		if t.userID != a.UserID {
			continue
		}
		if t.info.LastUsedAt.After(r.LastUsedAt) {
			r.LastUsedAt = t.info.LastUsedAt
		}
		if t.info.Live(now) {
			r.LiveTokens++
		}
	}
	for _, uid := range m.sshKeys {
		if uid == a.UserID {
			r.Keys++
		}
	}
	return r
}

func (m *Mem) ListRobots(_ context.Context) ([]auth.Robot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []auth.Robot
	for _, a := range m.users {
		if a.Kind == auth.KindRobot {
			out = append(out, m.robotLocked(a))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) RobotByID(_ context.Context, id int64) (auth.Robot, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[id]
	if !ok || a.Kind != auth.KindRobot {
		return auth.Robot{}, false, nil
	}
	return m.robotLocked(a), true, nil
}

func (m *Mem) UpdateRobot(_ context.Context, id int64, name, description string, role auth.Role) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[id]
	if !ok || a.Kind != auth.KindRobot {
		return nil // like the SQL: no row, no change
	}
	for oid, o := range m.users {
		if oid != id && o.Kind == auth.KindRobot && o.Name == name {
			return auth.ErrNameTaken
		}
	}
	a.Name, a.Login, a.Role = name, name, role
	m.users[id] = a
	meta := m.userMeta[id]
	meta.description = description
	m.userMeta[id] = meta
	return nil
}

func (m *Mem) DeleteRobot(_ context.Context, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[id]
	if !ok || a.Kind != auth.KindRobot {
		return false, nil
	}
	delete(m.users, id)
	delete(m.userMeta, id)
	m.dropUserFromTeamsLocked(id)
	for h, t := range m.tokens { // FK cascade
		if t.userID == id {
			delete(m.tokens, h)
		}
	}
	for fp, uid := range m.sshKeys {
		if uid == id {
			delete(m.sshKeys, fp)
			delete(m.keyMeta, fp)
		}
	}
	return true, nil
}

func (m *Mem) ListSSHKeys(_ context.Context, userID int64) ([]auth.SSHKeyInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []auth.SSHKeyInfo
	for fp, uid := range m.sshKeys {
		if uid == userID {
			k := m.keyMeta[fp]
			out = append(out, auth.SSHKeyInfo{ID: k.id, Fingerprint: fp, PublicKey: k.pubkey, AddedAt: k.added})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) DeleteSSHKey(_ context.Context, userID, keyID int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for fp, uid := range m.sshKeys {
		if uid == userID && m.keyMeta[fp].id == keyID {
			delete(m.sshKeys, fp)
			delete(m.keyMeta, fp)
			return true, nil
		}
	}
	return false, nil
}

func (m *Mem) RotateToken(_ context.Context, userID, oldID int64, nt auth.NewToken, graceUntil time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var old *memToken
	for _, t := range m.tokens {
		if t.info.ID == oldID && t.userID == userID {
			old = t
		}
	}
	if old == nil || old.info.RotatedTo != 0 || !old.info.Live(time.Now()) {
		return 0, auth.ErrNotRotatable
	}
	if _, dup := m.tokens[nt.Hash]; dup || len(nt.Scopes) == 0 {
		return 0, auth.ErrNotRotatable
	}
	nt.UserID = userID
	m.insertTokenLocked(nt)
	if old.info.ExpiresAt.IsZero() || graceUntil.Before(old.info.ExpiresAt) {
		old.info.ExpiresAt = graceUntil
	}
	old.info.RotatedTo = m.nextTok
	return m.nextTok, nil
}

var _ auth.TokenNoticeStore = (*Mem)(nil)

func (m *Mem) ExpiringRobotTokens(_ context.Context, now, before time.Time) ([]auth.ExpiringToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []auth.ExpiringToken
	for _, t := range m.tokens {
		a, ok := m.users[t.userID]
		if !ok || a.Kind != auth.KindRobot || a.Disabled != "" {
			continue
		}
		i := t.info
		if !i.RevokedAt.IsZero() || i.RotatedTo != 0 || !t.noticeAt.IsZero() || i.ExpiresAt.IsZero() ||
			!i.ExpiresAt.After(now) || i.ExpiresAt.After(before) {
			continue
		}
		out = append(out, auth.ExpiringToken{TokenID: i.ID, TokenName: i.Name, RobotID: a.UserID, Robot: a.Name, ExpiresAt: i.ExpiresAt})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].ExpiresAt.Equal(out[j].ExpiresAt) {
			return out[i].ExpiresAt.Before(out[j].ExpiresAt)
		}
		return out[i].TokenID < out[j].TokenID
	})
	return out, nil
}

func (m *Mem) MarkTokenExpiryNotice(_ context.Context, tokenID int64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tokens {
		if t.info.ID == tokenID {
			t.noticeAt = at
		}
	}
	return nil
}
