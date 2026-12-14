package store

import (
	"context"
	"time"

	"codeberg.org/qwc/tulli/internal/oidc"
)

var _ oidc.AccountStore = (*Mem)(nil)

func (m *Mem) TouchExternalLogin(_ context.Context, provider, subject string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := provider + "\x00" + subject
	if _, ok := m.extIDs[k]; ok {
		m.extLogin[k] = at
	}
	return nil
}

func (m *Mem) PutSSOMark(_ context.Context, mk oidc.SSOMark) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ssoMarks[mk.UserID] = mk
	return nil
}

func (m *Mem) SSOMarkByUser(_ context.Context, userID int64) (oidc.SSOMark, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mk, ok := m.ssoMarks[userID]
	if ok {
		if _, live := m.oidc[mk.ProviderID]; !live { // ON DELETE CASCADE
			delete(m.ssoMarks, userID)
			return oidc.SSOMark{}, false, nil
		}
	}
	return mk, ok, nil
}

func (m *Mem) DeleteSSOMark(_ context.Context, userID int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.ssoMarks[userID]
	delete(m.ssoMarks, userID)
	return ok, nil
}
