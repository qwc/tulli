// Package totp is the second factor for password accounts (spec §5.5):
// RFC 6238 codes, the encrypted secret, recovery codes, and the store seam.
package totp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238's HMAC-SHA1: what every authenticator app supports
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// Step is the RFC 6238 time step.
	Step = 30 * time.Second
	// Digits per code.
	Digits = 6
	// Skew is how many steps before and after the current one are accepted.
	Skew = 1
	// SecretLen is the secret's length in bytes (160 bits, RFC 4226's
	// recommendation).
	SecretLen = 20
	// RecoveryCodes is how many recovery codes a person gets.
	RecoveryCodes = 10
	// Issuer names tulli in the authenticator app.
	Issuer = "tulli"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a fresh random secret.
func NewSecret() []byte {
	s := make([]byte, SecretLen)
	if _, err := rand.Read(s); err != nil {
		panic("totp secret: " + err.Error()) // crypto/rand never fails on supported platforms
	}
	return s
}

// EncodeSecret is the secret as the base32 text people can type into an app.
func EncodeSecret(secret []byte) string { return b32.EncodeToString(secret) }

// URI is the otpauth:// URI for the QR code (Key Uri Format).
func URI(account string, secret []byte) string {
	label := url.PathEscape(Issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", EncodeSecret(secret))
	q.Set("issuer", Issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(Digits))
	q.Set("period", fmt.Sprint(int(Step/time.Second)))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// StepAt is the time step t falls in.
func StepAt(t time.Time) int64 { return t.Unix() / int64(Step/time.Second) }

// Code is the code for one time step (RFC 4226 HOTP with the step as the
// counter).
func Code(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, v%1_000_000)
}

// IsCodeShape reports whether s looks like a TOTP code (6 digits, spaces
// ignored) rather than a recovery code.
func IsCodeShape(s string) bool {
	s = strings.ReplaceAll(strings.TrimSpace(s), " ", "")
	if len(s) != Digits {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Match returns the step whose code is code, searching the steps within
// Skew of now that are later than lastStep. ok is false when none matches:
// a wrong code, or one whose step was already used (replay).
func Match(secret []byte, code string, now time.Time, lastStep int64) (step int64, ok bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if !IsCodeShape(code) {
		return 0, false
	}
	cur := StepAt(now)
	found := false
	// Check every candidate (no early exit) so timing says nothing about
	// which step matched.
	for s := cur - Skew; s <= cur+Skew; s++ {
		if s <= lastStep {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(Code(secret, s)), []byte(code)) == 1 && !found {
			step, found = s, true
		}
	}
	return step, found
}

// --- recovery codes ---

// NewRecoveryCodes returns n codes of 16 base32 characters (80 bits) in
// groups of four, for showing once, and their hashes, for storing.
func NewRecoveryCodes(n int) (codes []string, hashes [][]byte) {
	for range n {
		raw := make([]byte, 10)
		if _, err := rand.Read(raw); err != nil {
			panic("recovery code: " + err.Error())
		}
		c := strings.ToLower(b32.EncodeToString(raw)) // 16 chars
		codes = append(codes, c[0:4]+"-"+c[4:8]+"-"+c[8:12]+"-"+c[12:16])
		hashes = append(hashes, HashRecoveryCode(c))
	}
	return codes, hashes
}

// HashRecoveryCode hashes a recovery code as typed: case, dashes and spaces
// do not matter. SHA-256 suffices; each code has 80 random bits.
func HashRecoveryCode(code string) []byte {
	c := strings.ToLower(code)
	c = strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(c))
	h := sha256.Sum256([]byte("tulli-recovery:" + c))
	return h[:]
}

// --- store seam ---

// Record is a person's TOTP as stored.
type Record struct {
	SecretEnc []byte // sealed with Box under the user ID
	EnabledAt time.Time
	LastStep  int64 // the last step used; it and earlier steps are refused
}

// Store is the persistence seam (internal/store.Mem and internal/store/pg).
type Store interface {
	// TOTPByUser returns the user's TOTP; ok is false when it is off.
	TOTPByUser(ctx context.Context, userID int64) (Record, bool, error)
	// EnableTOTP turns TOTP on with this secret (replacing any earlier one),
	// records step as used, and replaces the recovery codes, atomically.
	EnableTOTP(ctx context.Context, userID int64, secretEnc []byte, step int64, codeHashes [][]byte, at time.Time) error
	// UseTOTPStep records step as used if it is later than the last one;
	// ok is false otherwise (a replay, or TOTP is off). Atomic: two
	// requests with the same code cannot both succeed.
	UseTOTPStep(ctx context.Context, userID int64, step int64) (ok bool, err error)
	// UseRecoveryCode marks an unused code with this hash used; ok is false
	// when there is none. left is how many unused codes remain.
	UseRecoveryCode(ctx context.Context, userID int64, hash []byte, at time.Time) (ok bool, left int, err error)
	// ReplaceRecoveryCodes voids the user's codes and stores new ones.
	ReplaceRecoveryCodes(ctx context.Context, userID int64, hashes [][]byte) error
	// RecoveryCodesLeft counts the unused codes.
	RecoveryCodesLeft(ctx context.Context, userID int64) (int, error)
	// DeleteTOTP turns TOTP off and deletes the recovery codes; removed is
	// false when it was already off.
	DeleteTOTP(ctx context.Context, userID int64) (removed bool, err error)
}
