package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
)

// Accounts (spec §5.1) on the in-memory store.

type memLink struct {
	userID  int64
	expires time.Time
	used    bool
}

var _ auth.AccountStore = (*Mem)(nil)

func (m *Mem) AccountByEmail(_ context.Context, email string) (auth.Account, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if email == "" {
		return auth.Account{}, false, nil
	}
	for _, a := range m.users {
		if strings.EqualFold(a.Email, email) {
			return a, true, nil
		}
	}
	return auth.Account{}, false, nil
}

func (m *Mem) AccountByID(_ context.Context, userID int64) (auth.Account, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[userID]
	return a, ok, nil
}

func (m *Mem) SetPasswordHash(_ context.Context, userID int64, hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[userID]
	if !ok {
		return fmt.Errorf("user %d not found", userID)
	}
	a.PasswordHash = hash
	a.SessionEpoch++
	m.users[userID] = a
	return nil
}

func (m *Mem) BumpSessionEpoch(_ context.Context, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[userID]
	if !ok {
		return fmt.Errorf("user %d not found", userID)
	}
	a.SessionEpoch++
	m.users[userID] = a
	return nil
}

func (m *Mem) UpdateUserProfile(_ context.Context, userID int64, name, email string, role auth.Role) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[userID]
	if !ok {
		return fmt.Errorf("user %d not found", userID)
	}
	for id, o := range m.users {
		if id != userID && email != "" && strings.EqualFold(o.Email, email) {
			return fmt.Errorf("email %q already in use", email)
		}
	}
	a.Name, a.Email, a.Role = name, email, role
	a.Identity.Email = email
	a.Login = auth.DisplayName(name, email)
	m.users[userID] = a
	return nil
}

func (m *Mem) InsertAccountLink(_ context.Context, userID int64, tokenHash string, expires time.Time, _ int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for h, l := range m.links {
		if l.userID == userID && !l.used {
			delete(m.links, h)
		}
	}
	m.links[tokenHash] = memLink{userID: userID, expires: expires}
	return nil
}

func (m *Mem) AccountLinkUser(_ context.Context, tokenHash string, now time.Time) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.links[tokenHash]
	if !ok || l.used || !now.Before(l.expires) {
		return 0, false, nil
	}
	return l.userID, true, nil
}

func (m *Mem) ConsumeAccountLink(_ context.Context, tokenHash string, now time.Time) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.links[tokenHash]
	if !ok || l.used || !now.Before(l.expires) {
		return 0, false, nil
	}
	l.used = true
	m.links[tokenHash] = l
	return l.userID, true, nil
}

var _ auth.ExternalIdentityStore = (*Mem)(nil)

func (m *Mem) UserByExternalID(_ context.Context, provider, subject string) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uid, ok := m.extIDs[provider+"\x00"+subject]
	return uid, ok, nil
}

func (m *Mem) LinkExternalID(_ context.Context, userID int64, provider, subject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := provider + "\x00" + subject
	if _, dup := m.extIDs[k]; dup {
		return fmt.Errorf("%s identity %q already linked", provider, subject)
	}
	if _, ok := m.users[userID]; !ok {
		return fmt.Errorf("user %d not found", userID)
	}
	m.extIDs[k] = userID
	return nil
}

func (m *Mem) SetAuthSource(_ context.Context, userID int64, src auth.Source) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[userID]
	if !ok {
		return fmt.Errorf("user %d not found", userID)
	}
	a.Source = src
	m.users[userID] = a
	return nil
}

func (m *Mem) DisableUser(_ context.Context, userID int64, reason auth.DisabledReason, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[userID]
	if !ok {
		return fmt.Errorf("user %d not found", userID)
	}
	a.Disabled = reason
	a.SessionEpoch++
	m.users[userID] = a
	return nil
}

func (m *Mem) EnableUser(_ context.Context, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[userID]
	if !ok {
		return fmt.Errorf("user %d not found", userID)
	}
	a.Disabled = ""
	m.users[userID] = a
	return nil
}

func (m *Mem) ListExternalUsers(_ context.Context, provider string) ([]auth.ExternalUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []auth.ExternalUser
	for k, uid := range m.extIDs {
		p, subj, _ := strings.Cut(k, "\x00")
		if p == provider {
			out = append(out, auth.ExternalUser{UserID: uid, Subject: subj})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out, nil
}
