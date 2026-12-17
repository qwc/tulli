// Package aireview lets a model pre-review open secret findings (spec §6.8,
// #55): it suggests likely_false_positive, likely_real or needs_human with
// a confidence and a rationale. A suggestion changes nothing by itself: no
// verdict, waiver or acknowledgement; a human decides.
//
// A Reviewer is a stored object (provider, model, prompt, budget) managed
// through the API. After a fast-lane scan, Queue.EnqueueRepo queues each
// open MEDIUM or HIGH finding group without a review; the Worker sends them
// to the enabled reviewer within its daily budget. The secret never leaves
// tulli: the model sees the rule, the path, the masked snippet and the
// secret's Shape.
package aireview

import (
	"codeberg.org/qwc/tulli/internal/fielderr"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/secretref"
)

// Providers.
const (
	ProviderAnthropic = "anthropic" // the Claude API, official Anthropic Go SDK
	ProviderOpenAI    = "openai"    // any OpenAI-compatible /chat/completions endpoint
)

// Providers lists the valid providers.
var Providers = []string{ProviderAnthropic, ProviderOpenAI}

// DefaultAnthropicModel is the model an anthropic reviewer uses when none is given.
const DefaultAnthropicModel = "claude-opus-5-5"

// SecretEnvPrefix is the only env: prefix a reviewer's secret_ref may use.
const SecretEnvPrefix = "TULLI_AI_SECRET_"

// DefaultDailyBudget is a new reviewer's budget (reviews per 24 hours).
const DefaultDailyBudget = 200

// Suggestions.
const (
	LikelyFalsePositive = "likely_false_positive"
	LikelyReal          = "likely_real"
	NeedsHuman          = "needs_human"
)

// Suggestions lists the valid suggestions.
var Suggestions = []string{LikelyFalsePositive, LikelyReal, NeedsHuman}

// Review states.
const (
	StatePending = "pending"
	StateDone    = "done"
	StateFailed  = "failed"
)

// Reviewer is one configured model (an ai_reviewers row).
type Reviewer struct {
	ID          int64
	Name        string
	Provider    string
	Model       string
	BaseURL     string // openai: required; anthropic: optional override
	SecretRef   string // "", "env:TULLI_AI_SECRET_…" or "file:<name>"
	Prompt      string // "" = the built-in prompt
	DailyBudget int
	Enabled     bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// Label names the reviewer on a suggestion: "ai:<provider>/<model>".
func (r Reviewer) Label() string { return "ai:" + r.Provider + "/" + r.Model }

// PromptVersion is "builtin:<n>" for the built-in prompt, else "custom:"
// and the first 12 hex digits of the prompt's SHA-256: a changed prompt
// shows on every suggestion without a counter to keep.
func (r Reviewer) PromptVersion() string { return PromptVersion(r.Prompt) }

// PromptVersion of a prompt text ("" = built-in).
func PromptVersion(prompt string) string {
	if strings.TrimSpace(prompt) == "" {
		return BuiltinPromptVersion
	}
	sum := sha256.Sum256([]byte(prompt))
	return "custom:" + hex.EncodeToString(sum[:])[:12]
}

// Review is the latest review of one finding group (an ai_reviews row).
type Review struct {
	ID            int64
	RepoID        int64
	Key           string // "leak:<id>" or a fingerprint, like acknowledgements
	ReviewerID    int64  // 0 = deleted or none yet
	Reviewer      string // the label, kept when the reviewer is deleted
	PromptVersion string
	State         string
	Suggestion    string
	Confidence    float64
	Rationale     string
	Attempts      int
	NextAttemptAt time.Time
	LastError     string
	CreatedAt     time.Time
	// QueuedAt is when the current request was queued (a fresh review
	// restarts it): the 24-hour retry window counts from here.
	QueuedAt   time.Time
	FinishedAt time.Time // zero = not finished
}

// Result is the outcome of one attempt.
type Result struct {
	State         string // StateDone, StatePending (retry) or StateFailed
	NextAttemptAt time.Time
	ReviewerID    int64
	Reviewer      string
	PromptVersion string
	Answer        Answer
	Error         string
	At            time.Time
}

// Answer is what a model returns, validated.
type Answer struct {
	Suggestion string  `json:"suggestion"`
	Confidence float64 `json:"confidence"`
	Rationale  string  `json:"rationale"`
}

// ErrNameTaken is returned for a duplicate reviewer name.
var ErrNameTaken = errors.New("an AI reviewer with this name exists")

// ErrOtherEnabled is returned when enabling a reviewer while another is enabled.
var ErrOtherEnabled = errors.New("another AI reviewer is enabled; disable it first (at most one is enabled)")

// Limits.
const (
	maxName       = 100
	maxModel      = 200
	maxURL        = 2000
	maxPrompt     = 20000
	maxRationale  = 500
	maxBudget     = 100000
	defaultLease  = 5 * time.Minute
	retryWindow   = 24 * time.Hour
	firstBackoff  = time.Minute
	maxBackoffAI  = time.Hour
	requestTimout = 120 * time.Second
)

// Normalize validates r and returns it cleaned up; the message is for the
// person who entered the values.
func Normalize(r Reviewer) (Reviewer, error) {
	r.Name = strings.TrimSpace(r.Name)
	r.Provider = strings.ToLower(strings.TrimSpace(r.Provider))
	r.Model = strings.TrimSpace(r.Model)
	r.BaseURL = strings.TrimRight(strings.TrimSpace(r.BaseURL), "/")
	r.SecretRef = strings.TrimSpace(r.SecretRef)
	if r.Name == "" || len(r.Name) > maxName {
		return r, fielderr.New("name", "give the reviewer a name (at most 100 characters)")
	}
	if !slices.Contains(Providers, r.Provider) {
		return r, fielderr.New("provider", "provider must be anthropic or openai")
	}
	if r.Model == "" && r.Provider == ProviderAnthropic {
		r.Model = DefaultAnthropicModel
	}
	if r.Model == "" || len(r.Model) > maxModel || strings.ContainsAny(r.Model, " \t\r\n") {
		return r, fielderr.New("model", "give the model ID, such as claude-opus-5-5 or llama3.1:8b")
	}
	if r.BaseURL != "" {
		u, err := url.Parse(r.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
			u.RawQuery != "" || u.Fragment != "" || len(r.BaseURL) > maxURL {
			return r, fielderr.New("base_url", "base_url must be http(s)://host[/path], without user info, query or fragment")
		}
	} else if r.Provider == ProviderOpenAI {
		return r, fielderr.New("base_url", "an openai reviewer needs base_url, such as http://ollama:11434/v1")
	}
	if r.SecretRef != "" {
		if _, _, err := secretref.Parse(r.SecretRef, SecretEnvPrefix); err != nil {
			return r, err
		}
	} else if r.Provider == ProviderAnthropic {
		return r, fielderr.Errorf("secret_ref", "an anthropic reviewer needs secret_ref: env:%s<NAME> or file:<name> (the API key)", SecretEnvPrefix)
	}
	if len(r.Prompt) > maxPrompt {
		return r, fielderr.New("prompt", "the prompt is too long (at most 20000 characters)")
	}
	if r.DailyBudget == 0 {
		r.DailyBudget = DefaultDailyBudget
	}
	if r.DailyBudget < 1 || r.DailyBudget > maxBudget {
		return r, fielderr.New("daily_budget", "daily_budget must be between 1 and 100000")
	}
	return r, nil
}

// Store is the persistence the reviews need. internal/store.Mem and
// internal/store/pg implement it.
type Store interface {
	ListAIReviewers(ctx context.Context) ([]Reviewer, error)
	AIReviewerByID(ctx context.Context, id int64) (Reviewer, bool, error)
	// EnabledAIReviewer returns the enabled reviewer, if any.
	EnabledAIReviewer(ctx context.Context) (Reviewer, bool, error)
	// CreateAIReviewer stores r (ID and times ignored); ErrNameTaken,
	// ErrOtherEnabled.
	CreateAIReviewer(ctx context.Context, r Reviewer) (Reviewer, error)
	// UpdateAIReviewer replaces the row with r.ID; found is false if none.
	UpdateAIReviewer(ctx context.Context, r Reviewer) (Reviewer, bool, error)
	DeleteAIReviewer(ctx context.Context, id int64) (bool, error)

	// EnqueueAIReview queues a review of (repo, key). Without force it does
	// nothing when the group has a review in any state; with force it makes
	// the existing one pending again, due now (its last result stays until
	// the new one replaces it). It reports whether a review is now queued.
	EnqueueAIReview(ctx context.Context, repoID int64, key string, force bool, now time.Time) (bool, error)
	// ClaimDueAIReviews returns up to limit pending reviews due at now and
	// pushes their next attempt to leaseUntil.
	ClaimDueAIReviews(ctx context.Context, now, leaseUntil time.Time, limit int) ([]Review, error)
	// FinishAIReview records one attempt and counts it.
	FinishAIReview(ctx context.Context, id int64, r Result) error
	// AIReviewsFinishedSince counts reviews the reviewer finished (done or
	// failed; every run, also repeated ones of a group) since t: the daily
	// budget.
	AIReviewsFinishedSince(ctx context.Context, reviewerID int64, since time.Time) (int, error)
	// RecordAIRun counts one model call that is not a review (a bulk
	// summary) against the reviewer's daily budget.
	RecordAIRun(ctx context.Context, reviewerID int64, at time.Time) error
	ListAIReviews(ctx context.Context, repoID int64) ([]Review, error)
}
