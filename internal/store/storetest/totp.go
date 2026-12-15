package storetest

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/totp"
)

// TOTPStore is the TOTP surface (spec §5.5) plus setup.
type TOTPStore interface {
	totp.Store
	CreateUser(ctx context.Context, u auth.NewUser) (int64, error)
}

// TOTP: enable/replace, steps only move forward (also under concurrent use),
// recovery codes work once and are replaced, delete removes both.
func TOTP(t *testing.T, s TOTPStore) {
	ctx := context.Background()
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	uid, err := s.CreateUser(ctx, auth.NewUser{Name: "Tia", Email: "tia@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := s.CreateUser(ctx, auth.NewUser{Name: "Ola", Email: "ola@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})

	if _, ok, err := s.TOTPByUser(ctx, uid); err != nil || ok {
		t.Fatalf("TOTP before setup: ok=%v err=%v", ok, err)
	}
	if ok, _ := s.UseTOTPStep(ctx, uid, 5); ok {
		t.Error("a step was used with TOTP off")
	}
	_, hashes := totp.NewRecoveryCodes(3)
	if err := s.EnableTOTP(ctx, uid, []byte("sealed-1"), 100, hashes, at); err != nil {
		t.Fatal(err)
	}
	r, ok, err := s.TOTPByUser(ctx, uid)
	if err != nil || !ok || !bytes.Equal(r.SecretEnc, []byte("sealed-1")) || r.LastStep != 100 || !r.EnabledAt.Equal(at) {
		t.Fatalf("TOTPByUser = %+v ok=%v err=%v", r, ok, err)
	}
	if _, ok, _ := s.TOTPByUser(ctx, other); ok {
		t.Error("another user has TOTP")
	}

	// Steps only move forward.
	for _, c := range []struct {
		step int64
		ok   bool
	}{{100, false}, {99, false}, {101, true}, {101, false}, {105, true}, {103, false}} {
		if ok, err := s.UseTOTPStep(ctx, uid, c.step); err != nil || ok != c.ok {
			t.Errorf("UseTOTPStep(%d) = %v, %v; want %v", c.step, ok, err, c.ok)
		}
	}
	// Two requests with the same new step: exactly one wins.
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := s.UseTOTPStep(ctx, uid, 200); err == nil && ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Errorf("concurrent use of one step: %d wins, want 1", wins)
	}

	// Recovery codes: each works once, not for another user.
	if n, _ := s.RecoveryCodesLeft(ctx, uid); n != 3 {
		t.Errorf("codes left = %d, want 3", n)
	}
	if ok, _, _ := s.UseRecoveryCode(ctx, other, hashes[0], at); ok {
		t.Error("another user's recovery code worked")
	}
	if ok, left, err := s.UseRecoveryCode(ctx, uid, hashes[0], at); err != nil || !ok || left != 2 {
		t.Errorf("first use = %v, %d, %v", ok, left, err)
	}
	if ok, left, _ := s.UseRecoveryCode(ctx, uid, hashes[0], at); ok || left != 2 {
		t.Errorf("second use = %v, %d", ok, left)
	}
	if ok, _, _ := s.UseRecoveryCode(ctx, uid, []byte("nope"), at); ok {
		t.Error("an unknown code worked")
	}
	// Replacing voids the old codes.
	_, fresh := totp.NewRecoveryCodes(2)
	if err := s.ReplaceRecoveryCodes(ctx, uid, fresh); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := s.UseRecoveryCode(ctx, uid, hashes[1], at); ok {
		t.Error("a replaced code still worked")
	}
	if n, _ := s.RecoveryCodesLeft(ctx, uid); n != 2 {
		t.Errorf("codes left after replace = %d, want 2", n)
	}

	// Enabling again (a new secret) replaces secret, step and codes.
	_, again := totp.NewRecoveryCodes(1)
	if err := s.EnableTOTP(ctx, uid, []byte("sealed-2"), 7, again, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r, _, _ := s.TOTPByUser(ctx, uid); !bytes.Equal(r.SecretEnc, []byte("sealed-2")) || r.LastStep != 7 {
		t.Errorf("after re-enable: %+v", r)
	}
	if ok, _, _ := s.UseRecoveryCode(ctx, uid, fresh[0], at); ok {
		t.Error("a code from before re-enabling still worked")
	}

	// Delete: TOTP and codes gone; idempotent.
	if removed, err := s.DeleteTOTP(ctx, uid); err != nil || !removed {
		t.Fatalf("DeleteTOTP = %v, %v", removed, err)
	}
	if _, ok, _ := s.TOTPByUser(ctx, uid); ok {
		t.Error("TOTP still on after delete")
	}
	if n, _ := s.RecoveryCodesLeft(ctx, uid); n != 0 {
		t.Errorf("codes left after delete = %d", n)
	}
	if removed, err := s.DeleteTOTP(ctx, uid); err != nil || removed {
		t.Errorf("second DeleteTOTP = %v, %v", removed, err)
	}
}
