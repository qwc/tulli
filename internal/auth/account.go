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
	SourceOIDC  Source = "oidc"  // a sign-in provider (spec §5.4); no password
)

// Account is a user as the login flow sees it.
type Account struct {
	Identity
	Name         string // raw display name (Identity.Login falls back to Email)
	Email        string // empty for robots
	PasswordHash string // argon2id PHC string; empty = no local password
	SessionEpoch int64  // must match the session cookie's epoch
	Source       Source
	Disabled     DisabledReason // "" = active
	// SecurityOfficer may look up fetch records with fetch_records =
	// investigate (spec §5.9), whatever the role. People only.
	SecurityOfficer bool
}

// DisabledReason says why an account is disabled; "" means it is active.
type DisabledReason string

const (
	// DisabledByDirectory: the LDAP sync found the person gone, disabled or
	// outside the allowed group. Undone when they reappear.
	DisabledByDirectory DisabledReason = "directory"
	// DisabledByAdmin: by hand. Only an admin undoes it.
	DisabledByAdmin DisabledReason = "admin"
	// DisabledStale: no sign-in through the account's provider within its
	// max_signin_age (spec §5.4). The person's next successful sign-in
	// undoes it.
	DisabledStale DisabledReason = "stale"
)

// NewUser is what creating a user needs.
type NewUser struct {
	Name   string // display name (robots: required, unique)
	Email  string // humans: required, unique case-insensitively
	Role   Role
	Kind   Kind
	Source Source // "" = local
	// Description says who owns a robot and what it is for (spec §5.6).
	Description string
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
	// DisableUser disables an account (nothing of theirs authenticates any
	// more) and ends its sessions. EnableUser undoes it.
	DisableUser(ctx context.Context, userID int64, reason DisabledReason, at time.Time) error
	EnableUser(ctx context.Context, userID int64) error
	// DeleteUser deletes a person, leaving a tombstone (spec §5.8): the row
	// stays for history, but no lookup finds it any more. Their tokens, SSH
	// keys, sessions, TOTP, external identity links, team memberships and
	// pending links go, and the email is freed. false: no such live person
	// (robots are deleted through DeleteRobot).
	DeleteUser(ctx context.Context, userID int64, at time.Time) (bool, error)
	// InsertAccountLink stores a one-time set-password link (hashed) and
	// deletes the user's other unused links. createdBy 0 = the bootstrap admin.
	InsertAccountLink(ctx context.Context, userID int64, tokenHash string, expires time.Time, createdBy int64) error
	// AccountLinkUser reports whose valid (unused, unexpired) link this is.
	AccountLinkUser(ctx context.Context, tokenHash string, now time.Time) (userID int64, ok bool, err error)
	// ConsumeAccountLink marks a valid link used, atomically; ok is false when
	// it was not valid (already used, expired, unknown).
	ConsumeAccountLink(ctx context.Context, tokenHash string, now time.Time) (userID int64, ok bool, err error)
}

// ExternalIdentityStore maps directory accounts (LDAP, later OIDC) to users
// by the provider's stable subject.
type ExternalIdentityStore interface {
	UserByExternalID(ctx context.Context, provider, subject string) (userID int64, ok bool, err error)
	LinkExternalID(ctx context.Context, userID int64, provider, subject string) error
	SetAuthSource(ctx context.Context, userID int64, src Source) error
	// ListExternalUsers lists every account linked to provider (the sync).
	ListExternalUsers(ctx context.Context, provider string) ([]ExternalUser, error)
}

// ExternalUser is one account linked to a directory identity.
type ExternalUser struct {
	UserID  int64
	Subject string
	// LastLoginAt is the last successful sign-in through the provider (OIDC,
	// spec §5.4); zero if never recorded.
	LastLoginAt time.Time
	// WindowNoticeAt is when the "your access ends soon" mail went out; it
	// counts only if it is after LastLoginAt.
	WindowNoticeAt time.Time
}

// UserIdentity is one external identity of a user, with its provider
// namespace ("ldap", "oidc:<slug>").
type UserIdentity struct {
	Provider string
	ExternalUser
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

// KDFParams are the argon2id cost parameters for new hashes. Verification
// always uses the parameters stored in the hash itself.
type KDFParams struct {
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
}

// DefaultKDF is RFC 9106's second recommendation (64 MiB).
var DefaultKDF = KDFParams{Time: 3, MemoryKiB: 64 * 1024, Threads: 2}

const (
	argonKeyLen  = 32
	argonSaltLen = 16
	// maxConcurrentKDF bounds the memory password checks can take at once
	// (4 × 64 MiB): a burst of sign-ins waits instead of exhausting memory.
	maxConcurrentKDF = 4
)

var (
	kdf      = DefaultKDF
	kdfSlots = make(chan struct{}, maxConcurrentKDF)
)

// SetKDFForTesting lowers the cost of new hashes (tests would otherwise spend
// 64 MiB per hash). It returns a function that restores the previous value.
// Never call it outside tests.
func SetKDFForTesting(p KDFParams) (restore func()) {
	old := kdf
	kdf = p
	return func() { kdf = old }
}

func argonKey(pw, salt []byte, t, m uint32, p uint8, n uint32) []byte {
	kdfSlots <- struct{}{}
	defer func() { <-kdfSlots }()
	return argon2.IDKey(pw, salt, t, m, p, n)
}

// HashPassword returns an argon2id hash in PHC string format:
// $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	c := kdf
	key := argonKey([]byte(pw), salt, c.Time, c.MemoryKiB, c.Threads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, c.MemoryKiB, c.Time, c.Threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// burnKDF spends one KDF run at the current cost and reports false: a login
// for an unknown account, or against a malformed hash, costs the same time.
func burnKDF(pw string) bool {
	c := kdf
	argonKey([]byte(pw), []byte("tulli-no-account"), c.Time, c.MemoryKiB, c.Threads, argonKeyLen)
	return false
}

// VerifyPassword reports whether pw matches the PHC hash. An empty or
// malformed hash never matches, but still costs one KDF run.
func VerifyPassword(hash, pw string) bool {
	var version, m, t, p int
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return burnKDF(pw)
	}
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return burnKDF(pw)
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil ||
		m <= 0 || m > 1<<20 || t <= 0 || t > 10 || p <= 0 || p > 16 {
		return burnKDF(pw)
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 || len(want) > 64 {
		return burnKDF(pw)
	}
	got := argonKey([]byte(pw), salt, uint32(t), uint32(m), uint8(p), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}
