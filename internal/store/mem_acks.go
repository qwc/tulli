package store

import (
	"context"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
)

// PutAck records (or re-records, with the new reason) a confirmed secret.
func (m *Mem) PutAck(_ context.Context, repoID int64, key, reason, actor string) (core.Ack, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, a := range m.acks {
		if a.RepoID == repoID && a.Key == key {
			m.acks[i].Reason, m.acks[i].Actor, m.acks[i].CreatedAt = reason, actor, time.Now()
			return m.acks[i], nil
		}
	}
	m.nextAck++
	a := core.Ack{ID: m.nextAck, RepoID: repoID, Key: key, Reason: reason, Actor: actor, CreatedAt: time.Now()}
	m.acks = append(m.acks, a)
	return a, nil
}

func (m *Mem) ListAcks(_ context.Context, repoID int64) ([]core.Ack, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.Ack
	for _, a := range m.acks {
		if a.RepoID == repoID {
			out = append(out, a)
		}
	}
	return out, nil
}

func (m *Mem) AckByID(_ context.Context, repoID, id int64) (core.Ack, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.acks {
		if a.RepoID == repoID && a.ID == id {
			return a, true, nil
		}
	}
	return core.Ack{}, false, nil
}

func (m *Mem) DeleteAck(_ context.Context, repoID, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, a := range m.acks {
		if a.RepoID == repoID && a.ID == id {
			m.acks = append(m.acks[:i], m.acks[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

// ConfirmedKeys lists the repo's acknowledgement keys (verdict.Store, #57).
func (m *Mem) ConfirmedKeys(ctx context.Context, repoID int64) ([]string, error) {
	acks, _ := m.ListAcks(ctx, repoID)
	out := make([]string, len(acks))
	for i, a := range acks {
		out[i] = a.Key
	}
	return out, nil
}
