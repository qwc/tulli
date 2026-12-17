package aireview

import (
	"codeberg.org/qwc/tulli/internal/fielderr"
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/pathclass"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// Stage 2b (spec §6.8): an admin may let the AI waive within auto-waive
// rules. A rule is evaluated only when a review finishes. The AI never
// waives repo-wide (one waiver per open ref), never a confirmed secret,
// never a key whose waiver was deleted (ai_waive_blocks, written by the
// store whenever an override is deleted), never on a ref with an active
// manual block, and at most daily_limit groups per rule per 24 hours.

// Defaults and bounds of a rule.
const (
	DefaultMinConfidence = 0.95
	MinMinConfidence     = 0.80
	DefaultDailyLimit    = 20
	MaxDailyLimit        = 1000
)

// WaiveRule is a stored auto-waive rule.
type WaiveRule struct {
	ID            int64
	Name          string
	RuleIDs       []string
	PathClasses   []string
	MinConfidence float64
	DailyLimit    int
	Enabled       bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// AutoWaiver records one finding group the AI waived.
type AutoWaiver struct {
	ID            int64
	RuleID        int64 // 0 once the rule is deleted
	RuleName      string
	RepoID        int64
	Key           string
	Refs          []string
	Reviewer      string
	PromptVersion string
	Confidence    float64
	Rationale     string
	At            time.Time
}

// ErrBlocked: the key's waiver was deleted before; the AI does not waive it.
var ErrBlocked = errors.New("a waiver of this finding was deleted before; the AI does not waive it again")

// WaiveStore holds the rules and the automatic waivers.
type WaiveStore interface {
	ListAIWaiveRules(ctx context.Context) ([]WaiveRule, error)
	AIWaiveRuleByID(ctx context.Context, id int64) (WaiveRule, bool, error)
	CreateAIWaiveRule(ctx context.Context, r WaiveRule) (WaiveRule, error) // ErrNameTaken
	UpdateAIWaiveRule(ctx context.Context, r WaiveRule) (WaiveRule, bool, error)
	DeleteAIWaiveRule(ctx context.Context, id int64) (bool, error)
	// AIAutoWaiversSince counts the rule's automatic waivers after t.
	AIAutoWaiversSince(ctx context.Context, ruleID int64, since time.Time) (int, error)
	// ListAIAutoWaivers lists the newest automatic waivers, of one repo or
	// (repoID 0) of all.
	ListAIAutoWaivers(ctx context.Context, repoID int64, limit int) ([]AutoWaiver, error)
	// AIWaiveBlocked reports whether a waiver of the key was ever deleted.
	AIWaiveBlocked(ctx context.Context, repoID int64, key string) (bool, error)
	// AutoWaive writes one override per ref (actor, reason) and the record,
	// in one transaction; ErrBlocked if the key is blocked by then. Existing
	// overrides are left as they are.
	AutoWaive(ctx context.Context, w AutoWaiver, actor, reason string) (AutoWaiver, []core.Override, error)
	// ActiveManualBlock: a human blocked the ref ("" = repo-wide).
	ActiveManualBlock(ctx context.Context, repoID int64, ref string) (bool, string, error)
}

var ruleIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// PathClasses are the classes a rule may name.
var PathClasses = []string{pathclass.Code, pathclass.Test, pathclass.Docs, pathclass.Example, pathclass.Vendor}

// NormalizeRule validates a rule and fills defaults (0 = default).
func NormalizeRule(r WaiveRule) (WaiveRule, error) {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len(r.Name) > 100 {
		return r, fielderr.New("name", "name: 1 to 100 characters")
	}
	ids := []string{}
	for _, id := range r.RuleIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if !ruleIDPattern.MatchString(id) {
			return r, fielderr.Errorf("rule_ids", "rule id %q: a gitleaks rule ID such as generic-api-key; no wildcards", id)
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return r, fielderr.New("rule_ids", "rule_ids: name at least one gitleaks rule ID")
	}
	classes := []string{}
	for _, c := range r.PathClasses {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" {
			continue
		}
		if !slices.Contains(PathClasses, c) {
			return r, fielderr.Errorf("path_classes", "path class %q: one of %s", c, strings.Join(PathClasses, ", "))
		}
		if !slices.Contains(classes, c) {
			classes = append(classes, c)
		}
	}
	if len(classes) == 0 {
		return r, fielderr.New("path_classes", "path_classes: name at least one path class (code only if you mean it)")
	}
	r.RuleIDs, r.PathClasses = ids, classes
	if r.MinConfidence == 0 {
		r.MinConfidence = DefaultMinConfidence
	}
	if math.IsNaN(r.MinConfidence) || r.MinConfidence < MinMinConfidence || r.MinConfidence > 1 {
		return r, fielderr.Errorf("min_confidence", "min_confidence: between %.2f and 1.00", MinMinConfidence)
	}
	if r.DailyLimit == 0 {
		r.DailyLimit = DefaultDailyLimit
	}
	if r.DailyLimit < 1 || r.DailyLimit > MaxDailyLimit {
		return r, fielderr.Errorf("daily_limit", "daily_limit: 1 to %d", MaxDailyLimit)
	}
	return r, nil
}

// covers reports whether the rule covers every occurrence of the group.
func (r WaiveRule) covers(g *group) bool {
	for _, f := range g.findings {
		if !slices.Contains(r.RuleIDs, f.RuleID) || !slices.Contains(r.PathClasses, pathclass.Of(f.FilePath)) {
			return false
		}
	}
	return len(g.findings) > 0
}

// WithAutoWaive enables stage 2b: rules are evaluated when a review
// finishes. Without it the AI only suggests.
func (w *Worker) WithAutoWaive(s WaiveStore) *Worker { w.waive = s; return w }

// autoWaive applies the first enabled rule with room that covers a
// finished review, if any. It runs right after the review is stored.
func (w *Worker) autoWaive(ctx context.Context, r Reviewer, rv Review, ans Answer) {
	if w.waive == nil || ans.Suggestion != LikelyFalsePositive {
		return
	}
	rules, err := w.waive.ListAIWaiveRules(ctx)
	if err != nil {
		w.log.Error("ai auto-waive: read rules", "err", err)
		return
	}
	var candidates []WaiveRule
	for _, rule := range rules {
		if rule.Enabled && ans.Confidence >= rule.MinConfidence {
			candidates = append(candidates, rule)
		}
	}
	if len(candidates) == 0 {
		return
	}
	// The group as it is now: still open, not confirmed.
	groups, err := openGroups(ctx, w.findings, rv.RepoID)
	if err != nil {
		w.log.Error("ai auto-waive: read findings", "err", err)
		return
	}
	g := groups[rv.Key]
	if g == nil {
		return
	}
	// An early out; AutoWaive checks again in its transaction, and that
	// check is the one that counts.
	if blocked, err := w.waive.AIWaiveBlocked(ctx, rv.RepoID, rv.Key); err != nil || blocked {
		return
	}
	if on, _, err := w.waive.ActiveManualBlock(ctx, rv.RepoID, ""); err != nil || on {
		return // a human blocked the whole repo: stay away
	}
	var refs []string
	for _, ref := range g.refs {
		if on, _, err := w.waive.ActiveManualBlock(ctx, rv.RepoID, ref); err != nil || on {
			continue
		}
		refs = append(refs, ref)
	}
	if len(refs) == 0 {
		return
	}
	now := w.now()
	for _, rule := range candidates {
		if !rule.covers(g) {
			continue
		}
		used, err := w.waive.AIAutoWaiversSince(ctx, rule.ID, now.Add(-24*time.Hour))
		if err != nil {
			w.log.Error("ai auto-waive: read limit", "err", err)
			return
		}
		if used >= rule.DailyLimit {
			logging.Audit(ctx, w.log, "ai-auto-waive-limit", logging.Failure, "user.name", r.Label(),
				"tulli.ai.rule", rule.Name, "tulli.ai.rule.id", rule.ID, "tulli.repo.id", rv.RepoID,
				"tulli.override.key", rv.Key, "tulli.ai.daily_limit", rule.DailyLimit)
			continue
		}
		reason := fmt.Sprintf("AI auto-waive (rule %q, %s, %s, confidence %.2f): %s",
			rule.Name, r.Label(), r.PromptVersion(), ans.Confidence, ans.Rationale)
		rec, ovs, err := w.waive.AutoWaive(ctx, AutoWaiver{RuleID: rule.ID, RuleName: rule.Name, RepoID: rv.RepoID,
			Key: rv.Key, Refs: refs, Reviewer: r.Label(), PromptVersion: r.PromptVersion(),
			Confidence: ans.Confidence, Rationale: ans.Rationale, At: now}, r.Label(), reason)
		if errors.Is(err, ErrBlocked) {
			return
		}
		if err != nil {
			w.log.Error("ai auto-waive: write", "err", err)
			return
		}
		attr, val := "tulli.finding.fingerprint", rv.Key
		if leak, ok := strings.CutPrefix(rv.Key, verdict.LeakOverridePrefix); ok {
			attr, val = "tulli.leak.id", leak
		}
		for _, o := range ovs {
			logging.Audit(ctx, w.log, "finding-waive", logging.Success, "user.name", r.Label(),
				"tulli.repo.id", rv.RepoID, "tulli.ref", o.Ref, "tulli.override.id", o.ID,
				attr, val, "tulli.ai.rule", rule.Name, "tulli.ai.rule.id", rule.ID,
				"tulli.ai.auto_waiver.id", rec.ID, "event.reason", reason)
		}
		return
	}
}
