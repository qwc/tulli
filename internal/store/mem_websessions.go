package store

import (
	"context"
	"sort"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
)

// Browser sessions (spec §5.1, #7).

var _ auth.WebSessionStore = (*Mem)(nil)

type memWebSession struct {
	auth.WebSession
	hash string
}

// liveFor reports whether ws is a live session at now for its user: not
// expired and, for a real user, from the user's current epoch.
func (m *Mem) liveFor(ws memWebSession, now time.Time) bool {
	if !now.Before(ws.ExpiresAt) {
		return false
	}
	if ws.UserID == 0 {
		return true
	}
	a, ok := m.users[ws.UserID]
	return ok && a.SessionEpoch == ws.Epoch
}

func (m *Mem) CreateWebSession(_ context.Context, n auth.NewWebSession) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.webSessions == nil {
		m.webSessions = make(map[int64]memWebSession)
	}
	for id, ws := range m.webSessions {
		if !n.CreatedAt.Before(ws.ExpiresAt) || (n.UserID != 0 && ws.UserID == n.UserID && !m.liveFor(ws, n.CreatedAt)) {
			delete(m.webSessions, id)
		}
	}
	m.nextWebSession++
	id := m.nextWebSession
	m.webSessions[id] = memWebSession{hash: n.TokenHash, WebSession: auth.WebSession{ID: id, UserID: n.UserID, Epoch: n.Epoch,
		IP: n.IP, UserAgent: n.UserAgent, CreatedAt: n.CreatedAt, LastSeenAt: n.CreatedAt, ExpiresAt: n.ExpiresAt}}
	return id, nil
}

func (m *Mem) WebSessionByHash(_ context.Context, tokenHash string, now time.Time) (auth.WebSession, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ws := range m.webSessions {
		if ws.hash == tokenHash && now.Before(ws.ExpiresAt) {
			return ws.WebSession, true, nil
		}
	}
	return auth.WebSession{}, false, nil
}

func (m *Mem) TouchWebSession(_ context.Context, id int64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ws, ok := m.webSessions[id]; ok {
		ws.LastSeenAt = at
		m.webSessions[id] = ws
	}
	return nil
}

func (m *Mem) ListWebSessions(_ context.Context, userID int64, now time.Time) ([]auth.WebSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []auth.WebSession
	for _, ws := range m.webSessions {
		if userID != 0 && ws.UserID == userID && m.liveFor(ws, now) {
			out = append(out, ws.WebSession)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}

func (m *Mem) DeleteWebSessionByHash(_ context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, ws := range m.webSessions {
		if ws.hash == tokenHash {
			delete(m.webSessions, id)
		}
	}
	return nil
}

func (m *Mem) DeleteWebSession(_ context.Context, userID, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ws, ok := m.webSessions[id]
	if !ok || userID == 0 || ws.UserID != userID {
		return false, nil
	}
	delete(m.webSessions, id)
	return true, nil
}

func (m *Mem) DeleteWebSessions(_ context.Context, userID int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, ws := range m.webSessions {
		if userID != 0 && ws.UserID == userID {
			delete(m.webSessions, id)
			n++
		}
	}
	return n, nil
}
