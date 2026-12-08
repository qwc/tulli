package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Accounts (spec §5.1): people sign in to the web UI with an email and a
// password (or LDAP/OIDC later); tokens and SSH keys are for git and the API.

// Source is where an account's password is checked.
type Source string

const (
	SourceLocal Source = "local" // password hash in tulli's database
	SourceLDAP  Source = "ldap"  // the directory; tulli stores no password
)

// Account is a user as the login flow sees it.
type Account struct {
	Identity
	Name         string // raw display name (Identity.Login falls back to Email)
	Email        string // empty for robots
	PasswordHash string // argon2id PHC string; empty = no local password
	SessionEpoch int64  // must match the session cookie's epoch
	Source       Source
}

// NewUser is what creating a user needs.
type NewUser struct {
	Name   string // display name (robots: required, unique)
	Email  string // humans: required, unique case-insensitively
	Role   Role
	Kind   Kind
	Source Source // "" = local
}

// AccountStore is the persistence seam for accounts (internal/store.Mem and
// internal/store/pg).
type AccountStore interface {
	CreateUser(ctx context.Context, u NewUser) (int64, error)
	AccountByEmail(ctx context.Context, email string) (Account, bool, error)
	AccountByID(ctx context.Context, userID int64) (Account, bool, error)
	// SetPasswordHash stores a new hash and bumps the session epoch (every
	// other session of the user ends).
	SetPasswordHash(ctx context.Context, userID int64, hash string) error
	BumpSessionEpoch(ctx context.Context, userID int64) error
	// UpdateUserProfile sets the display name, email and role (admin edits,
	// directory re-sync).
	UpdateUserProfile(ctx context.Context, userID int64, name, email string, role Role) error
	// InsertAccountLink stores a one-time set-password link (hashed) and
	// deletes the user's other unused links. createdBy 0 = the bootstrap admin.
	InsertAccountLink(ctx context.Context, userID int64, tokenHash string, expires time.Time, createdBy int64) error
	// AccountLinkUser reports whose valid (unused, unexpired) link this is.
	AccountLinkUser(ctx context.Context, tokenHash string, now time.Time) (userID int64, ok bool, err error)
	// ConsumeAccountLink marks a valid link used, atomically; ok is false when
	// it was not valid (already used, expired, unknown).
	ConsumeAccountLink(ctx context.Context, tokenHash string, now time.Time) (userID int64, ok bool, err error)
}

// DisplayName is what the UI shows for a user: the display name if set,
// otherwise the email.
func DisplayName(name, email string) string {
	if strings.TrimSpace(name) != "" {
		return name
	}
	return email
}

// NormaliseEmail trims an email address and checks its rough shape. Case is
// kept (the database compares case-insensitively).
func NormaliseEmail(s string) (string, error) {
	s = strings.TrimSpace(s)
	at := strings.LastIndex(s, "@")
	if at < 1 || at == len(s)-1 || strings.ContainsAny(s, " \t\r\n<>\"(),;:") || len(s) > 254 {
		return "", errors.New("not an email address")
	}
	return s, nil
}

// MinPasswordLength is the shortest password accepted (NIST SP 800-63B-style:
// length, no character-class rules).
const MinPasswordLength = 12

// maxPasswordLength bounds the work an attacker can make the KDF do.
const maxPasswordLength = 256

// CheckPasswordPolicy reports why a new password is unacceptable, or nil.
func CheckPasswordPolicy(pw string) error {
	n := utf8.RuneCountInString(pw)
	if n < MinPasswordLength {
		return fmt.Errorf("use at least %d characters", MinPasswordLength)
	}
	if len(pw) > maxPasswordLength {
		return fmt.Errorf("use at most %d bytes", maxPasswordLength)
	}
	return nil
}

// argon2id parameters (RFC 9106 second recommendation, 64 MiB).
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
)

// HashPassword returns an argon2id hash in PHC string format:
// $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// dummyHash is verified against when an account does not exist, so a login
// costs the same time whether or not the email is known.
var dummyHash = func() string {
	h, err := HashPassword("tulli-no-such-account")
	if err != nil {
		panic("auth: " + err.Error()) // crypto/rand failed at startup
	}
	return h
}()

// VerifyPassword reports whether pw matches the PHC hash. An empty or
// malformed hash never matches, but still costs one KDF run.
func VerifyPassword(hash, pw string) bool {
	if hash == "" {
		hash = dummyHash
		pw += "\x00" // never matches the dummy
	}
	var version, m, t, p int
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return VerifyPassword("", pw)
	}
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return VerifyPassword("", pw)
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil ||
		m <= 0 || m > 1<<20 || t <= 0 || t > 10 || p <= 0 || p > 16 {
		return VerifyPassword("", pw)
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return VerifyPassword("", pw)
	}
	got := argon2.IDKey([]byte(pw), salt, uint32(t), uint32(m), uint8(p), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}
