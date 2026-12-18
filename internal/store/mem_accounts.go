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
			out = append(out, auth.ExternalUser{UserID: uid, Subject: subj, LastLoginAt: m.extLogin[k], WindowNoticeAt: m.extNotice[k]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out, nil
}

// Scoped tokens (§5.1).

type memToken struct {
	userID   int64
	info     auth.TokenInfo
	noticeAt time.Time // expiry notice sent (§5.6)
}

var _ auth.TokenStore = (*Mem)(nil)

func (m *Mem) CreateToken(_ context.Context, t auth.NewToken) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.tokens[t.Hash]; dup {
		return 0, fmt.Errorf("token hash already exists")
	}
	if len(t.Scopes) == 0 {
		return 0, fmt.Errorf("a token needs at least one scope")
	}
	m.insertTokenLocked(t)
	return m.nextTok, nil
}

func (m *Mem) insertTokenLocked(t auth.NewToken) {
	m.nextTok++
	m.tokens[t.Hash] = &memToken{userID: t.UserID, info: auth.TokenInfo{ID: m.nextTok, Name: t.Name,
		Scopes: append([]auth.Scope(nil), t.Scopes...), CreatedAt: time.Now(), ExpiresAt: t.ExpiresAt,
		LifetimeDays: max(t.LifetimeDays, 0)}}
}

func (m *Mem) ListTokens(_ context.Context, userID int64) ([]auth.TokenInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []auth.TokenInfo
	for _, t := range m.tokens {
		if t.userID == userID {
			out = append(out, t.info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) RevokeToken(_ context.Context, userID, tokenID int64, at time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tokens {
		if t.info.ID == tokenID && t.userID == userID && t.info.RevokedAt.IsZero() {
			t.info.RevokedAt = at
			return true, nil
		}
	}
	return false, nil
}

func (m *Mem) TouchToken(_ context.Context, tokenID int64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tokens {
		if t.info.ID == tokenID {
			t.info.LastUsedAt = at
		}
	}
	return nil
}

func (m *Mem) HasLiveCredentials(_ context.Context, userID int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tokens {
		if t.userID == userID && t.info.Live(time.Now()) {
			return true, nil
		}
	}
	for _, uid := range m.sshKeys {
		if uid == userID {
			return true, nil
		}
	}
	return false, nil
}

// DeleteUser removes a person. Mem keeps no history rows that name users,
// so the tombstone is simply gone from every lookup, as in Postgres.
func (m *Mem) DeleteUser(_ context.Context, userID int64, _ time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[userID]
	if !ok || a.Kind != auth.KindHuman {
		return false, nil
	}
	delete(m.users, userID)
	delete(m.userMeta, userID)
	delete(m.totp, userID)
	delete(m.recovery, userID)
	delete(m.ssoMarks, userID)
	m.dropUserFromTeamsLocked(userID)
	m.dropUserFetchesLocked(userID)
	for h, t := range m.tokens {
		if t.userID == userID {
			delete(m.tokens, h)
		}
	}
	for fp, uid := range m.sshKeys {
		if uid == userID {
			delete(m.sshKeys, fp)
			delete(m.keyMeta, fp)
		}
	}
	for id, ws := range m.webSessions {
		if ws.UserID == userID {
			delete(m.webSessions, id)
		}
	}
	for h, l := range m.links {
		if l.userID == userID {
			delete(m.links, h)
		}
	}
	for k, uid := range m.extIDs {
		if uid == userID {
			delete(m.extIDs, k)
			delete(m.extLogin, k)
			delete(m.extNotice, k)
		}
	}
	return true, nil
}

// SetSecurityOfficer sets or clears the security officer flag (spec §5.9);
// false when there is no such person.
func (m *Mem) SetSecurityOfficer(_ context.Context, userID int64, on bool) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[userID]
	if !ok || a.Kind != auth.KindHuman {
		return false, nil
	}
	a.SecurityOfficer = on
	m.users[userID] = a
	return true, nil
}
