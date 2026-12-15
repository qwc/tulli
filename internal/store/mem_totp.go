package store

import (
	"bytes"
	"context"
	"time"

	"codeberg.org/qwc/tulli/internal/totp"
)

// TOTP (spec §5.5).

var _ totp.Store = (*Mem)(nil)

type memRecovery struct {
	hash []byte
	used bool
}

func (m *Mem) TOTPByUser(_ context.Context, userID int64) (totp.Record, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.totp[userID]
	if ok {
		r.SecretEnc = bytes.Clone(r.SecretEnc)
	}
	return r, ok, nil
}

func (m *Mem) EnableTOTP(_ context.Context, userID int64, secretEnc []byte, step int64, codeHashes [][]byte, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.totp[userID] = totp.Record{SecretEnc: bytes.Clone(secretEnc), EnabledAt: at, LastStep: step}
	m.setCodes(userID, codeHashes)
	return nil
}

func (m *Mem) setCodes(userID int64, hashes [][]byte) {
	codes := make([]memRecovery, len(hashes))
	for i, h := range hashes {
		codes[i] = memRecovery{hash: bytes.Clone(h)}
	}
	m.recovery[userID] = codes
}

func (m *Mem) UseTOTPStep(_ context.Context, userID int64, step int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.totp[userID]
	if !ok || step <= r.LastStep {
		return false, nil
	}
	r.LastStep = step
	m.totp[userID] = r
	return true, nil
}

func (m *Mem) UseRecoveryCode(_ context.Context, userID int64, hash []byte, _ time.Time) (bool, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	used := false
	codes := m.recovery[userID]
	for i := range codes {
		if !codes[i].used && bytes.Equal(codes[i].hash, hash) {
			codes[i].used, used = true, true
			break
		}
	}
	return used, m.codesLeft(userID), nil
}

func (m *Mem) codesLeft(userID int64) int {
	n := 0
	for _, c := range m.recovery[userID] {
		if !c.used {
			n++
		}
	}
	return n
}

func (m *Mem) ReplaceRecoveryCodes(_ context.Context, userID int64, hashes [][]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setCodes(userID, hashes)
	return nil
}

func (m *Mem) RecoveryCodesLeft(_ context.Context, userID int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.codesLeft(userID), nil
}

func (m *Mem) DeleteTOTP(_ context.Context, userID int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.totp[userID]
	delete(m.totp, userID)
	delete(m.recovery, userID)
	return ok, nil
}
