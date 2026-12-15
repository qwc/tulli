package oidc

import (
	"context"
	"time"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
)

// SSOMark is an admin's go-ahead to convert a local account to SSO through
// one provider (spec §5.4): the person's next sign-in there links the account
// and removes its password. Valid until ExpiresAt.
type SSOMark struct {
	UserID     int64
	ProviderID int64
	CreatedBy  int64 // 0 = the bootstrap admin
	ExpiresAt  time.Time
}

// SSOMarkTTL is how long an admin's mark stays valid.
const SSOMarkTTL = 7 * 24 * time.Hour

// AccountStore is what signing in through a provider needs.
type AccountStore interface {
	auth.AccountStore
	auth.ExternalIdentityStore
	// TouchExternalLogin records a successful IdP sign-in (the window, §5.4).
	TouchExternalLogin(ctx context.Context, provider, subject string, at time.Time) error
	PutSSOMark(ctx context.Context, m SSOMark) error
	SSOMarkByUser(ctx context.Context, userID int64) (SSOMark, bool, error)
	DeleteSSOMark(ctx context.Context, userID int64) (bool, error)
	// DeleteTOTP removes tulli's second factor when an account converts to
	// SSO: the IdP owns MFA from then on (spec §5.5).
	DeleteTOTP(ctx context.Context, userID int64) (bool, error)
	// Team membership from the provider's groups (spec §5.7).
	access.SyncStore
}
