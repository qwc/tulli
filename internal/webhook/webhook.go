// Package webhook pushes tulli events to other systems (spec §5.2, #5): signed
// JSON for anything that takes it, a Matrix room, or an ntfy topic.
//
// A webhook is a stored object managed through the API. When an event fires,
// the Dispatcher writes one delivery row per subscribed webhook (a durable
// outbox), and its worker sends the rows, retrying for up to a day. Delivery is
// at least once; every event carries a stable ID receivers can deduplicate on.
package webhook

import (
	"codeberg.org/qwc/tulli/internal/fielderr"
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
)

// Format says how a delivery is rendered and sent.
type Format string

const (
	FormatJSON   Format = "json"   // signed JSON envelope (Standard Webhooks)
	FormatMatrix Format = "matrix" // m.notice into a Matrix room, as a bot
	FormatNtfy   Format = "ntfy"   // plain-text message to an ntfy topic
	FormatTeams  Format = "teams"  // Adaptive Card to a Microsoft Teams Workflows URL
)

// Formats lists the valid formats.
var Formats = []Format{FormatJSON, FormatMatrix, FormatNtfy, FormatTeams}

// Event types a webhook can subscribe to. TypeTest is sent only by the test
// endpoint and cannot be subscribed to.
const (
	TypeQuarantine    = "quarantine"
	TypeTriagePending = "triage.pending"
	TypeAudit         = "audit"
	TypeTokenExpiring = "token.expiring" // a robot token expires soon (§5.6)
	TypeTest          = "test"
)

// EventTypes lists the subscribable event types.
var EventTypes = []string{TypeQuarantine, TypeTriagePending, TypeTokenExpiring, TypeAudit}

// DefaultEventTypes is what a new webhook form preselects: audit is opt-in,
// since it is noisy in a chat room.
var DefaultEventTypes = []string{TypeQuarantine, TypeTriagePending, TypeTokenExpiring}

// Webhook is one configured sink (a webhooks row).
type Webhook struct {
	ID        int64
	Name      string
	Format    Format
	URL       string   // json: the endpoint; matrix: homeserver base; ntfy: server base; teams: empty
	Target    string   // matrix: room ID; ntfy: topic; json, teams: empty
	Events    []string // subscribed event types, sorted, non-empty
	SecretRef string   // "", "env:TULLI_WEBHOOK_SECRET_…" or "file:<name>"
	Enabled   bool
	// Teams filters events about a repo (quarantine, triage.pending) to
	// repos one of these teams owns (spec §5.7); empty = every repo. Sorted.
	Teams     []int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// maxTeams bounds a webhook's team filter.
const maxTeams = 100

// RepoScoped reports whether events of type t are about one repo, so a
// webhook's team filter applies to them.
func RepoScoped(t string) bool { return t == TypeQuarantine || t == TypeTriagePending }

// Audience is who an event goes to: one webhook (Only > 0, a test event,
// whatever it subscribes to), or every enabled subscriber. Repo events
// carry their repo's owner teams for the team filter.
type Audience struct {
	Only       int64
	Repo       bool    // the event is about one repo: team filters apply
	OwnerTeams []int64 // the repo's owner teams
}

// Receives reports whether h gets an event of type t for aud (the
// in-memory twin of the store's enqueue query).
func (h Webhook) Receives(t string, aud Audience) bool {
	if aud.Only > 0 {
		return h.ID == aud.Only
	}
	if !h.Enabled || !h.Subscribes(t) {
		return false
	}
	if !aud.Repo || len(h.Teams) == 0 {
		return true
	}
	for _, id := range aud.OwnerTeams {
		if slices.Contains(h.Teams, id) {
			return true
		}
	}
	return false
}

// Subscribes reports whether the webhook receives events of type t.
func (h Webhook) Subscribes(t string) bool { return slices.Contains(h.Events, t) }

// Delivery states.
const (
	StatePending   = "pending"
	StateDelivered = "delivered"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
)

// Delivery is one event on its way to one webhook (a webhook_deliveries row).
type Delivery struct {
	ID            int64
	WebhookID     int64
	EventID       string
	EventType     string
	Payload       []byte // the stored Event, JSON
	State         string
	Attempts      int
	NextAttemptAt time.Time
	LastStatus    int // HTTP status of the last attempt; 0 = none (network error, not tried)
	LastError     string
	CreatedAt     time.Time
	DeliveredAt   time.Time // zero = not delivered
}

// Result is the outcome of one attempt, written back by the worker.
type Result struct {
	State         string // StateDelivered, StatePending (retry) or StateFailed
	NextAttemptAt time.Time
	Status        int
	Error         string
	At            time.Time
}

// ErrNameTaken is returned by CreateWebhook / UpdateWebhook for a duplicate name.
var ErrNameTaken = errors.New("a webhook with this name exists")

// Store is the persistence the webhooks need. internal/store.Mem and
// internal/store/pg implement it.
type Store interface {
	ListWebhooks(ctx context.Context) ([]Webhook, error)
	WebhookByID(ctx context.Context, id int64) (Webhook, bool, error)
	// CreateWebhook stores h (its ID and times are ignored) and returns the row.
	CreateWebhook(ctx context.Context, h Webhook) (Webhook, error)
	// UpdateWebhook replaces the row with h.ID. Disabling cancels the
	// webhook's pending deliveries. found is false if no such row exists.
	UpdateWebhook(ctx context.Context, h Webhook) (w Webhook, found bool, err error)
	// DeleteWebhook removes the row and its deliveries.
	DeleteWebhook(ctx context.Context, id int64) (bool, error)

	// EnqueueEvent writes one pending delivery of the event per enabled
	// webhook subscribed to eventType, or, with only > 0, to that one webhook
	// whatever its subscriptions and state (the test endpoint). Enqueueing the
	// same event twice for a webhook is a no-op. It returns the number written.
	EnqueueEvent(ctx context.Context, eventID, eventType string, payload []byte, aud Audience, now time.Time) (int, error)
	// ClaimDueDeliveries returns up to limit pending deliveries due at now and
	// pushes their next attempt to leaseUntil, so a concurrent claimer (or this
	// one after a crash) does not take them before then.
	ClaimDueDeliveries(ctx context.Context, now, leaseUntil time.Time, limit int) ([]Delivery, error)
	// FinishAttempt records one attempt's outcome and counts it.
	FinishAttempt(ctx context.Context, deliveryID int64, r Result) error
	// ListDeliveries lists a webhook's deliveries, newest first.
	ListDeliveries(ctx context.Context, webhookID int64, limit int) ([]Delivery, error)
	// Redeliver makes a delivery of webhookID pending again, due now.
	Redeliver(ctx context.Context, webhookID, deliveryID int64, now time.Time) (bool, error)
	// PruneDeliveries deletes delivered, failed and cancelled rows created
	// before the cutoff.
	PruneDeliveries(ctx context.Context, before time.Time) (int, error)

	// RepoByID names a repo in event texts.
	RepoByID(ctx context.Context, id int64) (core.RepoInfo, bool, error)
}

// Limits.
const (
	maxName   = 100
	maxURL    = 2000
	maxTarget = 255
)

var (
	matrixRoomRe = regexp.MustCompile(`^![A-Za-z0-9._=\-/+]+:[A-Za-z0-9.\-:\[\]]+$`)
	ntfyTopicRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// Normalize validates h and returns it cleaned up: names and URLs trimmed, a
// trailing slash dropped from base URLs, events sorted and deduplicated. The
// error message is meant for the person who entered the values.
func Normalize(h Webhook) (Webhook, error) {
	h.Name = strings.TrimSpace(h.Name)
	h.URL = strings.TrimSpace(h.URL)
	h.Target = strings.TrimSpace(h.Target)
	h.SecretRef = strings.TrimSpace(h.SecretRef)

	if h.Name == "" {
		return h, fielderr.New("name", "give the webhook a name")
	}
	if len(h.Name) > maxName {
		return h, fielderr.New("name", "the name is too long")
	}
	if !slices.Contains(Formats, h.Format) {
		return h, fielderr.Errorf("format", "format must be one of json, matrix, ntfy, teams")
	}
	if len(h.URL) > maxURL || len(h.Target) > maxTarget {
		return h, fielderr.New("url", "the URL or target is too long")
	}
	var u *url.URL
	if h.Format == FormatTeams {
		// The Workflows URL carries its own signature (sig=…): whoever has
		// it can post into the channel. It is the secret, not configuration.
		if h.URL != "" || h.Target != "" {
			return h, fielderr.New("url", "a teams webhook has no URL or target here: the Workflows URL is a secret, so put it behind secret_ref")
		}
		if h.SecretRef == "" {
			return h, fielderr.New("secret_ref", "a teams webhook needs secret_ref: where the Workflows URL is kept (env:TULLI_WEBHOOK_SECRET_… or file:…)")
		}
	} else {
		var err error
		u, err = url.Parse(h.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
			return h, fielderr.New("url", "the URL must be http(s)://host/…, without user info or #fragment")
		}
	}

	switch h.Format {
	case FormatJSON:
		if h.Target != "" {
			return h, fielderr.New("target", "a json webhook has no target; put everything into the URL")
		}
	case FormatMatrix, FormatNtfy:
		if u.RawQuery != "" {
			return h, fielderr.New("url", "the URL is the server's base URL, without a query")
		}
		h.URL = strings.TrimRight(h.URL, "/")
		if h.Format == FormatMatrix && !matrixRoomRe.MatchString(h.Target) {
			return h, fielderr.New("target", "the target must be a Matrix room ID such as !abc123:example.org (find it in the room's settings; aliases like #room:server are not accepted)")
		}
		if h.Format == FormatNtfy && !ntfyTopicRe.MatchString(h.Target) {
			return h, fielderr.New("target", "the target must be an ntfy topic: letters, digits, - and _, at most 64")
		}
	}

	if len(h.Events) == 0 {
		return h, fielderr.New("events", "choose at least one event")
	}
	events := make([]string, 0, len(h.Events))
	for i, e := range h.Events {
		e = strings.TrimSpace(e)
		if !slices.Contains(EventTypes, e) {
			return h, fielderr.Errorf(fmt.Sprintf("events[%d]", i), "unknown event %q (known: %s)", e, strings.Join(EventTypes, ", "))
		}
		if !slices.Contains(events, e) {
			events = append(events, e)
		}
	}
	slices.Sort(events)
	h.Events = events

	if len(h.Teams) > maxTeams {
		return h, fielderr.New("teams", "too many teams in the filter")
	}
	var teams []int64
	for i, t := range h.Teams {
		if t <= 0 {
			return h, fielderr.New(fmt.Sprintf("teams[%d]", i), "teams: not a team ID")
		}
		if !slices.Contains(teams, t) {
			teams = append(teams, t)
		}
	}
	slices.Sort(teams)
	h.Teams = teams

	if h.SecretRef != "" {
		if _, _, err := ParseSecretRef(h.SecretRef); err != nil {
			return h, fielderr.Errorf("secret_ref", "%w", err)
		}
	} else if h.Format == FormatMatrix {
		return h, fielderr.New("secret_ref", "a matrix webhook needs secret_ref: the bot account's access token")
	}
	return h, nil
}
