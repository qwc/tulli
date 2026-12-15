package aireview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"time"

	"codeberg.org/qwc/tulli/internal/pathclass"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// Findings is the read side of the findings the queue and the worker need
// (verdict.Store satisfies it).
type Findings interface {
	AffectedRefs(ctx context.Context, repoID int64) ([]string, error)
	FindingsForRef(ctx context.Context, repoID int64, ref string) ([]verdict.Finding, error)
	OverriddenFingerprints(ctx context.Context, repoID int64, ref string) ([]string, error)
	ConfirmedKeys(ctx context.Context, repoID int64) ([]string, error)
}

// SecretResolver turns a secret_ref into the API key (secretref.Resolver).
type SecretResolver interface {
	Resolve(ref string) ([]byte, error)
}

// GroupKey is the key a secret finding's review is stored under: its leak
// ("leak:<id>") or, for a finding without one, its fingerprint; the same
// keys acknowledgements use.
func GroupKey(f verdict.Finding) string {
	if f.LeakID != "" {
		return verdict.LeakOverrideKey(f.LeakID)
	}
	return f.Fingerprint
}

// reviewable: an open gitleaks finding at MEDIUM or HIGH (LOW placeholders
// are not reviewed, spec §6.8).
func reviewable(f verdict.Finding, waived, confirmed map[string]bool) bool {
	return f.Scanner == "gitleaks" &&
		(f.Severity == verdict.SeverityMedium || f.Severity == verdict.SeverityHigh) &&
		!verdict.Waived(f, waived) && !verdict.Confirmed(f, confirmed)
}

// group is one finding group: its occurrences and the refs they are on.
type group struct {
	findings []verdict.Finding
	refs     []string
}

// openGroups returns the repo's open, reviewable finding groups by key.
func openGroups(ctx context.Context, fs Findings, repoID int64) (map[string]*group, error) {
	keys, err := fs.ConfirmedKeys(ctx, repoID)
	if err != nil {
		return nil, err
	}
	confirmed := map[string]bool{}
	for _, k := range keys {
		confirmed[k] = true
	}
	refs, err := fs.AffectedRefs(ctx, repoID)
	if err != nil {
		return nil, err
	}
	out := map[string]*group{}
	for _, ref := range refs {
		ov, err := fs.OverriddenFingerprints(ctx, repoID, ref)
		if err != nil {
			return nil, err
		}
		waived := map[string]bool{}
		for _, o := range ov {
			waived[o] = true
		}
		found, err := fs.FindingsForRef(ctx, repoID, ref)
		if err != nil {
			return nil, err
		}
		for _, f := range found {
			if !reviewable(f, waived, confirmed) {
				continue
			}
			k := GroupKey(f)
			g := out[k]
			if g == nil {
				g = &group{}
				out[k] = g
			}
			g.findings = append(g.findings, f)
			if !slices.Contains(g.refs, ref) {
				g.refs = append(g.refs, ref)
			}
		}
	}
	return out, nil
}

// input builds what the model sees about a group: the worst occurrence
// (HIGH before MEDIUM, code before docs) stands for it. Never the secret,
// never the repo or upstream name.
func (g *group) input(defaultBranch string) Input {
	fs := slices.Clone(g.findings)
	sort.SliceStable(fs, func(i, j int) bool {
		if (fs[i].Severity == verdict.SeverityHigh) != (fs[j].Severity == verdict.SeverityHigh) {
			return fs[i].Severity == verdict.SeverityHigh
		}
		return pathclass.Of(fs[i].FilePath) == pathclass.Code && pathclass.Of(fs[j].FilePath) != pathclass.Code
	})
	f := fs[0]
	in := Input{
		RuleID: f.RuleID, Description: f.Description, Path: f.FilePath,
		PathClass: pathclass.Of(f.FilePath), Noise: f.Noise, Severity: f.Severity,
		Snippet: f.Snippet, Occurrences: len(g.findings),
	}
	if f.Shape != "" {
		var s Shape
		if json.Unmarshal([]byte(f.Shape), &s) == nil {
			in.Shape = &s
		}
	}
	for _, ref := range g.refs {
		c := pathclass.RefClass(ref, defaultBranch)
		if !slices.Contains(in.RefClasses, c) {
			in.RefClasses = append(in.RefClasses, c)
		}
	}
	sort.Strings(in.RefClasses)
	return in
}

// Worker queues and runs reviews.
type Worker struct {
	store    Store
	findings Findings
	secrets  SecretResolver
	log      *slog.Logger
	now      func() time.Time
	http     *http.Client
	waive    WaiveStore // nil = suggestions only (stage 2b off)
	// newClient is NewClient; tests replace it with a fake model.
	newClient     func(r Reviewer, key string, hc *http.Client) (Client, error)
	defaultBranch func(repoID int64) string
	every         time.Duration
	wake          chan struct{}
}

// NewWorker returns a worker; Run starts it.
func NewWorker(store Store, findings Findings, secrets SecretResolver, log *slog.Logger) *Worker {
	if log == nil {
		log = slog.Default()
	}
	return &Worker{
		store: store, findings: findings, secrets: secrets, log: log,
		now: time.Now, newClient: NewClient, every: 30 * time.Second,
		defaultBranch: func(int64) string { return "" },
		wake:          make(chan struct{}, 1),
	}
}

// WithClock sets the clock (tests).
func (w *Worker) WithClock(now func() time.Time) *Worker { w.now = now; return w }

// WithClientFactory replaces how a reviewer's client is built (tests: a
// fake model).
func (w *Worker) WithClientFactory(f func(Reviewer, string, *http.Client) (Client, error)) *Worker {
	w.newClient = f
	return w
}

// WithHTTPClient sets the HTTP client the providers use.
func (w *Worker) WithHTTPClient(c *http.Client) *Worker { w.http = c; return w }

// WithDefaultBranch tells the worker a repo's default branch, for ref classes.
func (w *Worker) WithDefaultBranch(f func(repoID int64) string) *Worker {
	w.defaultBranch = f
	return w
}

// WithInterval sets how often the queue is polled.
func (w *Worker) WithInterval(d time.Duration) *Worker {
	if d > 0 {
		w.every = d
	}
	return w
}

// EnqueueRepo queues a review of every open MEDIUM or HIGH secret group of
// the repo without one, if a reviewer is enabled; the scan worker calls it
// after each scan. It returns how many it queued.
func (w *Worker) EnqueueRepo(ctx context.Context, repoID int64) (int, error) {
	if _, ok, err := w.store.EnabledAIReviewer(ctx); err != nil || !ok {
		return 0, err
	}
	groups, err := openGroups(ctx, w.findings, repoID)
	if err != nil {
		return 0, err
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	n := 0
	for _, k := range keys {
		queued, err := w.store.EnqueueAIReview(ctx, repoID, k, false, w.now())
		if err != nil {
			return n, err
		}
		if queued {
			n++
		}
	}
	if n > 0 {
		w.poke()
	}
	return n, nil
}

// ErrNoReviewer is returned for a review request without an enabled reviewer.
var ErrNoReviewer = errors.New("no AI reviewer is enabled")

// ErrNotOpen is returned for a review request of a group that is not an
// open MEDIUM or HIGH secret.
var ErrNotOpen = errors.New("no open MEDIUM or HIGH secret finding with this key")

// Request queues a review of one group now, or a fresh one (a person asked).
func (w *Worker) Request(ctx context.Context, repoID int64, key string) error {
	if _, ok, err := w.store.EnabledAIReviewer(ctx); err != nil {
		return err
	} else if !ok {
		return ErrNoReviewer
	}
	groups, err := openGroups(ctx, w.findings, repoID)
	if err != nil {
		return err
	}
	if groups[key] == nil {
		return ErrNotOpen
	}
	if _, err := w.store.EnqueueAIReview(ctx, repoID, key, true, w.now()); err != nil {
		return err
	}
	w.poke()
	return nil
}

func (w *Worker) poke() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Run polls the queue until ctx ends.
func (w *Worker) Run(ctx context.Context) {
	t := time.NewTicker(w.every)
	defer t.Stop()
	for {
		w.RunOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-w.wake:
		}
	}
}

const claimBatch = 10

// RunOnce reviews what is due, within the enabled reviewer's daily budget.
func (w *Worker) RunOnce(ctx context.Context) {
	for ctx.Err() == nil {
		r, ok, err := w.store.EnabledAIReviewer(ctx)
		if err != nil {
			w.log.Error("ai review: read reviewer", "err", err)
			return
		}
		if !ok {
			return // the queue waits for a reviewer
		}
		now := w.now()
		used, err := w.store.AIReviewsFinishedSince(ctx, r.ID, now.Add(-24*time.Hour))
		if err != nil {
			w.log.Error("ai review: read budget", "err", err)
			return
		}
		room := min(r.DailyBudget-used, claimBatch)
		if room <= 0 {
			return // held back, not dropped
		}
		batch, err := w.store.ClaimDueAIReviews(ctx, now, now.Add(defaultLease), room)
		if err != nil {
			w.log.Error("ai review: claim", "err", err)
			return
		}
		for _, rv := range batch {
			w.attempt(ctx, r, rv)
		}
		if len(batch) < room {
			return
		}
	}
}

// attempt runs one review and records the outcome.
func (w *Worker) attempt(ctx context.Context, r Reviewer, rv Review) {
	res := w.review(ctx, r, rv)
	res.At = w.now()
	if res.State == StatePending {
		next := res.At.Add(backoff(rv.Attempts + 1))
		if next.Sub(rv.QueuedAt) > retryWindow {
			res.State = StateFailed
			res.Error = "gave up after 24h: " + res.Error
		} else {
			res.NextAttemptAt = next
		}
	}
	if err := w.store.FinishAIReview(ctx, rv.ID, res); err != nil {
		w.log.Error("ai review: record result", "review_id", rv.ID, "err", err)
		return
	}
	if res.State == StateDone {
		w.autoWaive(ctx, r, rv, res.Answer)
	}
	attrs := []any{"repo_id", rv.RepoID, "key", rv.Key, "reviewer", res.Reviewer, "state", res.State}
	if res.State == StateDone {
		attrs = append(attrs, "suggestion", res.Answer.Suggestion, "confidence", res.Answer.Confidence)
	} else {
		attrs = append(attrs, "err", res.Error)
	}
	w.log.Info("ai review", attrs...)
}

func backoff(n int) time.Duration {
	d := firstBackoff
	for i := 1; i < n && d < maxBackoffAI; i++ {
		d *= 2
	}
	return min(d, maxBackoffAI)
}

// review asks the model about one group.
func (w *Worker) review(ctx context.Context, r Reviewer, rv Review) Result {
	res := Result{ReviewerID: r.ID, Reviewer: r.Label(), PromptVersion: r.PromptVersion()}
	groups, err := openGroups(ctx, w.findings, rv.RepoID)
	if err != nil {
		res.State, res.Error = StatePending, "read findings failed"
		return res
	}
	g := groups[rv.Key]
	if g == nil {
		// Waived, confirmed or gone since it was queued: nothing to suggest,
		// nothing spent from the budget, the last suggestion (if any) kept.
		return Result{State: StateFailed, Error: "the finding is no longer open"}
	}
	ans, err := w.ask(ctx, r, g.input(w.defaultBranch(rv.RepoID)))
	switch {
	case err == nil:
		res.State, res.Answer = StateDone, ans
	case errors.Is(err, ErrPermanent) || errors.Is(err, ErrBadAnswer):
		res.State, res.Error = StateFailed, err.Error()
	default:
		res.State, res.Error = StatePending, err.Error()
	}
	return res
}

// ask sends one input to the reviewer's model and validates the answer.
func (w *Worker) ask(ctx context.Context, r Reviewer, in Input) (Answer, error) {
	c, err := w.client(r)
	if err != nil {
		return Answer{}, err
	}
	msg, err := userMessage(in)
	if err != nil {
		return Answer{}, fmt.Errorf("%w: %v", ErrPermanent, err)
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimout)
	defer cancel()
	text, err := c.Complete(ctx, systemPrompt(r), msg, answerSchema)
	if err != nil {
		return Answer{}, err
	}
	return parseAnswer(text)
}

// client builds the reviewer's model client with its key.
func (w *Worker) client(r Reviewer) (Client, error) {
	var key string
	if r.SecretRef != "" {
		b, err := w.secrets.Resolve(r.SecretRef)
		if err != nil {
			return nil, fmt.Errorf("%w: the API key: %v", ErrPermanent, err)
		}
		key = string(b)
	}
	return w.newClient(r, key, w.http)
}

// SampleInput is the made-up finding a reviewer's test reviews.
var SampleInput = Input{
	RuleID: "generic-api-key", Description: "Detected a Generic API Key",
	Path: "docs/setup.md", PathClass: pathclass.Docs, Severity: verdict.SeverityMedium,
	Noise:       "path:docs",
	Snippet:     "Set your key in the config:\n\n    api_key = \"exam••••••••\"\n",
	Shape:       &Shape{Length: 24, Lower: true, Entropy: 2.9},
	Occurrences: 1, RefClasses: []string{"default"},
}

// Test reviews SampleInput with r and stores nothing.
func (w *Worker) Test(ctx context.Context, r Reviewer) (Answer, error) {
	return w.ask(ctx, r, SampleInput)
}
