package webhook

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"codeberg.org/qwc/tulli/internal/notify"
)

// Event is what a delivery carries. Type, ID, Time and Data form the JSON
// envelope; Title, Text, Link, Tags and Priority are the human rendering the
// Matrix and ntfy formats send. All of it is stored in the delivery row, so a
// retry sends exactly what the first attempt did.
type Event struct {
	ID       string          `json:"id"`
	Type     string          `json:"type"`
	Time     time.Time       `json:"timestamp"`
	Data     json.RawMessage `json:"data"`
	Title    string          `json:"title"`
	Text     string          `json:"text"`
	Link     string          `json:"link,omitempty"`
	Tags     []string        `json:"tags,omitempty"`
	Priority string          `json:"priority"` // ntfy: high, default or low
}

// Recipient is a person who fetched a quarantined repo. No email address: a
// webhook hands data to another system, and the people are mailed anyway.
type Recipient struct {
	UserID int64  `json:"user_id"`
	Login  string `json:"login"`
}

// QuarantineData is the data of a quarantine event.
type QuarantineData struct {
	RepoID     int64       `json:"repo_id"`
	Repo       string      `json:"repo"`
	RepoWide   bool        `json:"repo_wide"`
	Refs       []string    `json:"refs"`
	Reason     string      `json:"reason"`
	Recipients []Recipient `json:"recipients"`
}

// Triage kinds.
const (
	TriageFindings = "findings" // a scan added findings to the review queue
	TriageHeldRef  = "held_ref" // upstream moved a tag; tulli holds it (§8.9)
)

// TriageData is the data of a triage.pending event.
type TriageData struct {
	Kind   string `json:"kind"`
	RepoID int64  `json:"repo_id"`
	Repo   string `json:"repo"`
	Ref    string `json:"ref"`
	// findings
	NewFindings int            `json:"new_findings,omitempty"`
	BySeverity  map[string]int `json:"by_severity,omitempty"`
	// held_ref
	UpdateID int64  `json:"update_id,omitempty"`
	OldSHA   string `json:"old_sha,omitempty"`
	NewSHA   string `json:"new_sha,omitempty"`
}

// TokenExpiringData is the data of a token.expiring event: which robot
// token runs out when. Never the secret (tulli does not have it).
type TokenExpiringData struct {
	RobotID   int64     `json:"robot_id"`
	Robot     string    `json:"robot"`
	TokenID   int64     `json:"token_id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	DaysLeft  int       `json:"days_left"`
}

// TestData is the data of a test event.
type TestData struct {
	WebhookID int64  `json:"webhook_id"`
	Webhook   string `json:"webhook"`
}

// oneLine makes s safe for a single line of text and for an HTTP header
// value: control characters (newlines included) become spaces. Ref names,
// repo names and reasons can come from upstream.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

func link(webBase, path string) string {
	if webBase == "" {
		return ""
	}
	return webBase + path
}

func newEvent(id, typ string, now time.Time, data any) Event {
	raw, err := json.Marshal(data)
	if err != nil {
		panic(err) // only plain structs are passed in
	}
	if id == "" {
		id = notify.NewEventID()
	}
	return Event{ID: id, Type: typ, Time: now.UTC().Truncate(time.Second), Data: raw}
}

// QuarantineEvent builds a quarantine event. id is the event ID the
// notifications row already records ("" = a new one).
func QuarantineEvent(id string, d QuarantineData, webBase string, now time.Time) Event {
	if d.Refs == nil {
		d.Refs = []string{}
	}
	if d.Recipients == nil {
		d.Recipients = []Recipient{}
	}
	ev := newEvent(id, TypeQuarantine, now, d)
	what := "the whole repository"
	if !d.RepoWide {
		what = strings.Join(d.Refs, ", ")
	}
	ev.Title = oneLine("tulli quarantined " + d.Repo)
	text := "tulli no longer serves " + what + " of " + d.Repo + "."
	if d.Reason != "" {
		text += " Reason: " + d.Reason + "."
	}
	switch n := len(d.Recipients); n {
	case 0:
		text += " Nobody fetched it through tulli."
	case 1:
		text += " 1 person fetched it and was told by mail."
	default:
		text += " " + strconv.Itoa(n) + " people fetched it and were told by mail."
	}
	ev.Text = oneLine(text)
	ev.Link = link(webBase, "/repos/"+strconv.FormatInt(d.RepoID, 10))
	ev.Tags = []string{"rotating_light", "tulli"}
	ev.Priority = "high"
	return ev
}

// severityOrder sorts severities for the summary, worst first.
var severityOrder = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

func severitySummary(by map[string]int) string {
	keys := slices.Collect(maps.Keys(by))
	rank := func(s string) int {
		if i := slices.Index(severityOrder, strings.ToUpper(s)); i >= 0 {
			return i
		}
		return len(severityOrder)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", by[k], strings.ToLower(k)))
	}
	return strings.Join(parts, ", ")
}

// TriageEvent builds a triage.pending event.
func TriageEvent(d TriageData, webBase string, now time.Time) Event {
	ev := newEvent("", TypeTriagePending, now, d)
	switch d.Kind {
	case TriageHeldRef:
		ev.Title = oneLine("tulli: tag moved in " + d.Repo)
		ev.Text = oneLine(fmt.Sprintf("Upstream moved %s of %s from %s to %s. tulli keeps serving the old commit until a reviewer decides.",
			d.Ref, d.Repo, short(d.OldSHA), short(d.NewSHA)))
	default:
		noun := "findings"
		if d.NewFindings == 1 {
			noun = "finding"
		}
		ev.Title = oneLine(fmt.Sprintf("tulli: %d new %s to review in %s", d.NewFindings, noun, d.Repo))
		text := fmt.Sprintf("A scan of %s in %s added %d %s to the review queue", d.Ref, d.Repo, d.NewFindings, noun)
		if s := severitySummary(d.BySeverity); s != "" {
			text += " (" + s + ")"
		}
		ev.Text = oneLine(text + ".")
	}
	ev.Link = link(webBase, "/triage")
	ev.Tags = []string{"mag", "tulli"}
	ev.Priority = "default"
	return ev
}

// TokenExpiringEvent builds a token.expiring event.
func TokenExpiringEvent(d TokenExpiringData, webBase string, now time.Time) Event {
	d.ExpiresAt = d.ExpiresAt.UTC().Truncate(time.Second)
	ev := newEvent("", TypeTokenExpiring, now, d)
	ev.Title = oneLine("tulli: token of robot " + d.Robot + " expires " + d.ExpiresAt.Format("2006-01-02"))
	ev.Text = oneLine(fmt.Sprintf("The token %q of the robot %q expires on %s (in %d days). Rotate it on the robot's page and update the job that uses it.",
		d.Token, d.Robot, d.ExpiresAt.Format("2006-01-02"), d.DaysLeft))
	ev.Link = link(webBase, "/robots/"+strconv.FormatInt(d.RobotID, 10))
	ev.Tags = []string{"hourglass", "tulli"}
	ev.Priority = "default"
	return ev
}

// TestEvent builds a test event for one webhook.
func TestEvent(h Webhook, webBase string, now time.Time) Event {
	ev := newEvent("", TypeTest, now, TestData{WebhookID: h.ID, Webhook: h.Name})
	ev.Title = "tulli test message"
	ev.Text = oneLine("This is a test of the tulli webhook " + strconv.Quote(h.Name) + ". It works.")
	ev.Link = link(webBase, "/webhooks/"+strconv.FormatInt(h.ID, 10))
	ev.Tags = []string{"white_check_mark", "tulli"}
	ev.Priority = "low"
	return ev
}

// auditSkip are fields every audit record has, left out of the text summary.
var auditSkip = map[string]bool{
	"@timestamp": true, "message": true, "ecs.version": true, "service.name": true, "log.level": true,
	"event.dataset": true, "event.kind": true, "event.category": true, "event.action": true, "event.outcome": true,
}

// maxAuditText bounds the one-line summary of an audit event.
const maxAuditText = 500

// AuditEvent builds an audit event from an audit record's ECS fields
// (logging.AuditSink). data is the record as is.
func AuditEvent(fields map[string]any, webBase string, now time.Time) Event {
	ev := newEvent("", TypeAudit, now, fields)
	action, _ := fields["event.action"].(string)
	outcome, _ := fields["event.outcome"].(string)
	user, _ := fields["user.name"].(string)
	ev.Title = oneLine("tulli audit: " + action + " " + outcome)
	keys := slices.Sorted(maps.Keys(fields))
	parts := []string{}
	if user != "" {
		parts = append(parts, "by "+user)
	}
	for _, k := range keys {
		if auditSkip[k] || k == "user.name" {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s=%v", k, fields[k]))
	}
	text := oneLine(action + " " + outcome + " " + strings.Join(parts, " "))
	if len(text) > maxAuditText {
		text = text[:maxAuditText] + "…"
	}
	ev.Text = text
	ev.Link = link(webBase, "/")
	ev.Tags = []string{"memo", "tulli"}
	ev.Priority = "low"
	return ev
}

func short(sha string) string {
	if sha == "" {
		return "(none)"
	}
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}
