package store

import (
	"context"
	"sort"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/oidc"
)

// The OIDC sign-in window (spec §5.4).

var _ oidc.WindowStore = (*Mem)(nil)

func (m *Mem) IdentitiesOfUser(_ context.Context, userID int64) ([]auth.UserIdentity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []auth.UserIdentity
	for k, uid := range m.extIDs {
		if uid != userID {
			continue
		}
		p, subj, _ := strings.Cut(k, "\x00")
		out = append(out, auth.UserIdentity{Provider: p, ExternalUser: auth.ExternalUser{UserID: uid, Subject: subj,
			LastLoginAt: m.extLogin[k], WindowNoticeAt: m.extNotice[k]}})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Provider < out[j].Provider })
	return out, nil
}

func (m *Mem) MarkWindowNotice(_ context.Context, provider, subject string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := provider + "\x00" + subject
	if _, ok := m.extIDs[k]; ok {
		m.extNotice[k] = at
	}
	return nil
}

func (m *Mem) StaleUserByTokenHash(_ context.Context, tokenHash string) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[tokenHash]
	if !ok || !t.info.Live(time.Now()) {
		return 0, false, nil
	}
	if a, ok := m.users[t.userID]; ok && a.Disabled == auth.DisabledStale {
		return t.userID, true, nil
	}
	return 0, false, nil
}

func (m *Mem) StaleUserByFingerprint(_ context.Context, fingerprint string) (int64, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uid, ok := m.sshKeys[fingerprint]
	if !ok {
		return 0, false, nil
	}
	if a, ok := m.users[uid]; ok && a.Disabled == auth.DisabledStale {
		return uid, true, nil
	}
	return 0, false, nil
}
