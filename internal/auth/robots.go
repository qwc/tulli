package auth

import (
	"codeberg.org/qwc/tulli/internal/fielderr"
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
)

// Robot users (spec §5.6, #2): machine accounts with a name, no email, no
// password and never a web session. They authenticate with tokens and SSH
// keys only; their tokens must expire.

// Robot token lifetime, in days.
const (
	RobotTokenDefaultDays = 90
	RobotTokenMaxDays     = 365
	// MaxRotateGraceHours bounds how long a rotated token keeps working.
	MaxRotateGraceHours     = 168
	DefaultRotateGraceHours = 24
	maxRobotName            = 100
	MaxRobotDescription     = 500
)

var (
	// ErrNameTaken: another robot has that name.
	ErrNameTaken = errors.New("a robot with that name exists")
	// ErrNotRotatable: the token is revoked, expired or already rotated.
	ErrNotRotatable = errors.New("only a live token that was not rotated yet can be rotated")
	// ErrAdminNotConfirmed: an admin robot needs confirm_admin.
	ErrAdminNotConfirmed = errors.New("an admin robot needs an explicit confirmation (confirm_admin)")
)

// Robot is a robot account as the admin pages and /api/v1/robots show it.
type Robot struct {
	ID          int64
	Name        string
	Description string
	Role        Role
	Disabled    DisabledReason
	CreatedAt   time.Time
	LastUsedAt  time.Time // newest use of its tokens; zero = never
	LiveTokens  int
	Keys        int
}

// RobotSpec is what an admin sets on a robot (create and replace).
type RobotSpec struct {
	Name         string
	Description  string
	Role         Role
	Disabled     bool
	ConfirmAdmin bool
}

// NormalizeRobot validates a robot spec: a name without control
// characters, a known role (viewer when empty), admin only when confirmed.
func NormalizeRobot(sp RobotSpec) (RobotSpec, error) {
	sp.Name = strings.TrimSpace(sp.Name)
	sp.Description = strings.TrimSpace(sp.Description)
	switch {
	case sp.Name == "":
		return sp, fielderr.New("name", "a robot needs a name")
	case len(sp.Name) > maxRobotName:
		return sp, fielderr.New("name", "the name is too long")
	case strings.ContainsFunc(sp.Name, unicode.IsControl):
		return sp, fielderr.New("name", "the name has control characters")
	case len(sp.Description) > MaxRobotDescription:
		return sp, fielderr.New("description", "the description is too long")
	case strings.ContainsFunc(sp.Description, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' }):
		return sp, fielderr.New("description", "the description has control characters")
	}
	if sp.Role == "" {
		sp.Role = RoleViewer
	}
	switch sp.Role {
	case RoleViewer, RoleReviewer:
	case RoleAdmin:
		if !sp.ConfirmAdmin {
			return sp, ErrAdminNotConfirmed
		}
	default:
		return sp, fielderr.New("role", "role must be viewer, reviewer or admin")
	}
	return sp, nil
}

// RobotTokenDays applies the robot token rule: 0 means the default (90),
// anything outside 1..365 is refused. A robot token never lives forever.
func RobotTokenDays(days int) (int, error) {
	if days == 0 {
		return RobotTokenDefaultDays, nil
	}
	if days < 1 || days > RobotTokenMaxDays {
		return 0, fielderr.New("expires_in_days", "a robot token must expire within 1 to 365 days")
	}
	return days, nil
}

// SSHKeyInfo is one registered SSH public key.
type SSHKeyInfo struct {
	ID          int64
	Fingerprint string
	PublicKey   string
	AddedAt     time.Time
}

// RobotStore is the persistence seam for robots (internal/store.Mem and
// internal/store/pg). Robots are created with AccountStore.CreateUser
// (kind robot); disabling uses DisableUser/EnableUser.
type RobotStore interface {
	ListRobots(ctx context.Context) ([]Robot, error)
	// RobotByID: ok is false for an unknown id and for a human.
	RobotByID(ctx context.Context, id int64) (Robot, bool, error)
	// UpdateRobot replaces name, description and role (ErrNameTaken).
	UpdateRobot(ctx context.Context, id int64, name, description string, role Role) error
	// DeleteRobot deletes a robot with its tokens and keys; false when there
	// is no such robot (humans are never deleted here).
	DeleteRobot(ctx context.Context, id int64) (bool, error)
	ListSSHKeys(ctx context.Context, userID int64) ([]SSHKeyInfo, error)
	// DeleteSSHKey deletes one of userID's keys; false when there is none.
	DeleteSSHKey(ctx context.Context, userID, keyID int64) (bool, error)
	// RotateToken issues nt in place of userID's token oldID, atomically:
	// the old token must be live and not rotated (else ErrNotRotatable); its
	// expiry becomes the earlier of its own and graceUntil, and it records
	// the new token.
	RotateToken(ctx context.Context, userID, oldID int64, nt NewToken, graceUntil time.Time) (int64, error)
}

// ExpiryNoticeLead is how long before a robot token expires the admins are
// told (once).
const ExpiryNoticeLead = 14 * 24 * time.Hour

// ExpiringToken is a robot token the expiry notice is about.
type ExpiringToken struct {
	TokenID   int64
	TokenName string
	RobotID   int64
	Robot     string
	ExpiresAt time.Time
}

// TokenNoticeStore backs the expiry notice (spec §5.6).
type TokenNoticeStore interface {
	// ExpiringRobotTokens lists live robot tokens expiring in (now, before]
	// without a notice yet; rotated and revoked tokens and disabled robots
	// are left out.
	ExpiringRobotTokens(ctx context.Context, now, before time.Time) ([]ExpiringToken, error)
	MarkTokenExpiryNotice(ctx context.Context, tokenID int64, at time.Time) error
}
