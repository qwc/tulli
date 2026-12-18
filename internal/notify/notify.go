// Package notify is tulli's notification seam (spec §6d): when a repo/ref is
// quarantined, the people who pulled it are told. The Notifier interface is the
// delivery seam — the prototype ships a LogNotifier (logs the notice), and SMTP
// or webhook sinks drop in behind the same interface later. The reconciler
// decides *when* to notify (once per verdict, idempotent); this package only
// says *how* a notice is delivered.
package notify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"strings"

	"codeberg.org/qwc/tulli/internal/core"
)

// Notice is one quarantine notification. Recipients are resolved from the audit
// trail (who pulled the repo). Ref is "" for a repo-wide block; Refs lists the
// hidden refs for a ref-level block. The notice is repo-precise, not ref-precise,
// about *who* pulled (we know the repo, not the ref they fetched — §6d).
type Notice struct {
	RepoID     int64
	Repo       string // mirror path (display)
	RepoWide   bool
	Refs       []string
	Reason     string
	Recipients []core.Recipient
	// MayHave: people whose fetches of the repo predate the record of what a
	// fetch took (spec §5.9); told they may have fetched it.
	MayHave []core.Recipient
	// Owners: members of the repo's owning teams who did not fetch it
	// (spec §5.7); mailed too, never listed as having fetched.
	Owners []OwnerRecipient
	// EventID identifies the notice everywhere it goes: the notifications row
	// records it (PayloadDescriptor) and webhooks send it as the event ID, so
	// a receiver can match the two (spec §5.2). "" = none assigned.
	EventID string
}

// Notifier delivers a Notice. Implementations must be safe for concurrent use.
type Notifier interface {
	Deliver(ctx context.Context, n Notice) error
}

// LogNotifier is the prototype sink: it logs the notice at WARN. The
// notifications table row is recorded by the reconciler (idempotency); this is
// the human-visible delivery.
type LogNotifier struct{ log *slog.Logger }

func NewLogNotifier(log *slog.Logger) *LogNotifier { return &LogNotifier{log: log} }

func (n *LogNotifier) Deliver(_ context.Context, notice Notice) error {
	scope := "repo-wide"
	if !notice.RepoWide {
		scope = strings.Join(notice.Refs, ",")
	}
	// Who fetched is personal data (spec §5.9): counts at warn, names only at debug.
	n.log.Warn("QUARANTINE NOTICE",
		"repo", notice.Repo,
		"scope", scope,
		"reason", notice.Reason,
		"fetched_count", len(notice.Recipients),
		"may_have_count", len(notice.MayHave),
		"owner_count", len(notice.Owners),
	)
	if n.log.Enabled(context.Background(), slog.LevelDebug) {
		logins := func(rs []core.Recipient) string {
			out := make([]string, 0, len(rs))
			for _, r := range rs {
				out = append(out, r.Login)
			}
			return strings.Join(out, ",")
		}
		n.log.Debug("quarantine notice recipients", "repo", notice.Repo, "scope", scope,
			"fetched", logins(notice.Recipients), "may_have", logins(notice.MayHave))
	}
	return nil
}

// PayloadDescriptor is what the notifications row stores in payload_path:
// "event:<uuid>", the ID webhooks deliver the notice under (spec §5.2). A
// notice without an event ID falls back to the old log descriptor.
func PayloadDescriptor(n Notice) string {
	if n.EventID != "" {
		return "event:" + n.EventID
	}
	if n.RepoWide {
		return "log:quarantine/" + n.Repo + "/(repo-wide)"
	}
	return "log:quarantine/" + n.Repo + "/" + strings.Join(n.Refs, ",")
}

// NewEventID returns a random (version 4) UUID for Notice.EventID and other
// events.
func NewEventID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand panics instead)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
