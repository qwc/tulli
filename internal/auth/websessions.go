package auth

import (
	"context"
	"time"
)

// Browser sessions (spec §5.1, server-side sessions, #7). The cookie holds a
// random secret; the store keeps only its SHA-256 hash, so a database dump
// does not hand out sessions. Signing out deletes the row, which ends the
// session wherever a copy of the cookie is.

// WebSession is one browser session. ID names it in the UI and the API; it
// is not a credential.
type WebSession struct {
	ID int64
	// UserID is 0 for a bootstrap-admin session (no user row).
	UserID int64
	// Epoch is the user's session_epoch when the session began: a session
	// from an older epoch is dead (password change, sign out everywhere, …).
	Epoch      int64
	IP         string
	UserAgent  string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
}

// NewWebSession is what sign-in stores.
type NewWebSession struct {
	UserID    int64 // 0 = bootstrap admin
	Epoch     int64
	TokenHash string // hex SHA-256 of the cookie secret
	IP        string
	UserAgent string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// WebSessionStore is the persistence seam for browser sessions
// (internal/store.Mem and internal/store/pg).
type WebSessionStore interface {
	// CreateWebSession stores s and returns its id. It also deletes expired
	// sessions (at s.CreatedAt) and s.UserID's sessions from older epochs.
	CreateWebSession(ctx context.Context, s NewWebSession) (int64, error)
	// WebSessionByHash finds the session for a cookie; ok is false when
	// there is none or it expired at now. The caller checks the epoch.
	WebSessionByHash(ctx context.Context, tokenHash string, now time.Time) (WebSession, bool, error)
	// TouchWebSession records that the session was used at at.
	TouchWebSession(ctx context.Context, id int64, at time.Time) error
	// ListWebSessions lists userID's live sessions at now (not expired, from
	// the user's current epoch), newest first.
	ListWebSessions(ctx context.Context, userID int64, now time.Time) ([]WebSession, error)
	// DeleteWebSessionByHash ends the session for a cookie (sign out).
	DeleteWebSessionByHash(ctx context.Context, tokenHash string) error
	// DeleteWebSession ends userID's session id; false when userID has no
	// such session (another user's id included).
	DeleteWebSession(ctx context.Context, userID, id int64) (bool, error)
	// DeleteWebSessions ends all of userID's sessions and returns how many.
	DeleteWebSessions(ctx context.Context, userID int64) (int, error)
}
