package auth

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// Scoped tokens (spec §5.1). A token is a machine credential: one per machine
// or job, limited to scopes, optionally expiring, revocable by its owner.

// Scope is what a token may be used for.
type Scope string

const (
	ScopeGit     Scope = "git"      // fetch through tulli
	ScopeAPIRead Scope = "api:read" // read the API
	ScopeAPI     Scope = "api"      // the API with the owner's full role (implies api:read)
)

// AllScopes in display order.
var AllScopes = []Scope{ScopeGit, ScopeAPIRead, ScopeAPI}

// ParseScopes validates scope names, deduplicating them in AllScopes order.
func ParseScopes(in []string) ([]Scope, error) {
	seen := map[Scope]bool{}
	for _, s := range in {
		sc := Scope(s)
		if !slices.Contains(AllScopes, sc) {
			return nil, errors.New("unknown scope " + s + " (want git, api:read or api)")
		}
		seen[sc] = true
	}
	var out []Scope
	for _, sc := range AllScopes {
		if seen[sc] {
			out = append(out, sc)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("a token needs at least one scope")
	}
	return out, nil
}

// Allows reports whether the request's credential permits scope. Only tokens
// carry scopes: a web session, an SSH key (git only by nature) or the
// bootstrap admin token is not limited here.
func (i Identity) Allows(scope Scope) bool {
	if i.TokenID == 0 {
		return true
	}
	for _, s := range i.Scopes {
		if s == scope || (scope == ScopeAPIRead && s == ScopeAPI) {
			return true
		}
	}
	return false
}

// TokenInfo is a token as its owner sees it (never the secret).
type TokenInfo struct {
	ID         int64
	Name       string
	Scopes     []Scope
	CreatedAt  time.Time
	LastUsedAt time.Time // zero = never
	ExpiresAt  time.Time // zero = never
	RevokedAt  time.Time // zero = live
	// LifetimeDays is the lifetime the token was created with (0 = never
	// expires, or not recorded); rotation gives the new token the same.
	LifetimeDays int
	// RotatedTo is the token that replaced this one (0 = not rotated); a
	// rotated token lives on until its (shortened) expiry, the grace period.
	RotatedTo int64
}

// Live reports whether the token still authenticates at now.
func (t TokenInfo) Live(now time.Time) bool {
	return t.RevokedAt.IsZero() && (t.ExpiresAt.IsZero() || now.Before(t.ExpiresAt))
}

// NewToken is what creating a token needs; Hash is HashToken(secret).
type NewToken struct {
	UserID    int64
	Hash      string
	Name      string
	Scopes    []Scope
	ExpiresAt time.Time // zero = never
	// LifetimeDays is recorded for rotation (0 = none).
	LifetimeDays int
}

// TokenStore manages tokens (internal/store.Mem, internal/store/pg).
type TokenStore interface {
	CreateToken(ctx context.Context, t NewToken) (int64, error)
	ListTokens(ctx context.Context, userID int64) ([]TokenInfo, error)
	// RevokeToken revokes one of userID's tokens; false when there is no such
	// live token of that user.
	RevokeToken(ctx context.Context, userID, tokenID int64, at time.Time) (bool, error)
	TouchToken(ctx context.Context, tokenID int64, at time.Time) error
	// HasLiveCredentials reports whether the user has a live token or an SSH
	// key (the setup page greets people who have neither).
	HasLiveCredentials(ctx context.Context, userID int64) (bool, error)
}

// touchEvery bounds last-used writes: at most one per token per minute.
const touchEvery = time.Minute

// tokenToucher records last use, throttled.
type tokenToucher struct {
	mu   sync.Mutex
	last map[int64]time.Time
}

func (t *tokenToucher) due(id int64, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.last == nil {
		t.last = map[int64]time.Time{}
	}
	if prev, ok := t.last[id]; ok && now.Sub(prev) < touchEvery {
		return false
	}
	t.last[id] = now
	return true
}
