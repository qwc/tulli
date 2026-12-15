package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/notify"
)

// Delivery tuning.
const (
	// RetryWindow is how long a delivery is retried before it fails.
	RetryWindow = 24 * time.Hour
	// Retention is how long finished deliveries are kept.
	Retention = 30 * 24 * time.Hour

	requestTimeout = 10 * time.Second
	maxResponse    = 64 << 10
	claimLease     = 2 * time.Minute
	claimBatch     = 20
	pollEvery      = 5 * time.Second
	pruneEvery     = time.Hour
	maxBackoff     = 6 * time.Hour
)

// Dispatcher turns tulli's events into deliveries and sends them.
type Dispatcher struct {
	store   Store
	secrets SecretResolver
	webBase string
	baseFn  func() string // when set, read on every event instead of webBase (§5.3)
	client  *http.Client
	log     *slog.Logger
	now     func() time.Time
	wake    chan struct{}
	audit   chan map[string]any // audit records waiting for the outbox
	dropped atomic.Int64        // audit records dropped because audit was full
	owners  OwnerTeams          // nil = no team filters apply (every subscriber)
}

// OwnerTeams lists the teams owning a repo (spec §5.7), for webhook team
// filters.
type OwnerTeams func(ctx context.Context, repoID int64) ([]int64, error)

// WithOwners enables webhook team filters.
func (d *Dispatcher) WithOwners(fn OwnerTeams) *Dispatcher {
	d.owners = fn
	return d
}

// auditQueue bounds the audit records waiting to be written to the outbox.
const auditQueue = 1000

// WithWebBase makes the dispatcher read the public web URL on every event, so
// a runtime change (spec §5.3) applies without a restart.
func (d *Dispatcher) WithWebBase(fn func() string) *Dispatcher {
	d.baseFn = fn
	return d
}

func (d *Dispatcher) base() string {
	if d.baseFn != nil {
		return strings.TrimRight(d.baseFn(), "/")
	}
	return d.webBase
}

// NewDispatcher builds a dispatcher. webBase is the public web UI URL for
// links in messages ("" = no links).
func NewDispatcher(store Store, secrets SecretResolver, webBase string, log *slog.Logger) *Dispatcher {
	return &Dispatcher{
		store:   store,
		secrets: secrets,
		webBase: strings.TrimRight(webBase, "/"),
		client: &http.Client{
			Timeout: requestTimeout,
			// Redirects are not followed (§5.2): a 3xx is a failed attempt.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log:   log,
		now:   time.Now,
		wake:  make(chan struct{}, 1),
		audit: make(chan map[string]any, auditQueue),
	}
}

// AuditRecord implements logging.AuditSink. It never blocks the caller: the
// record is queued for the outbox, and dropped (with a warning) when the queue
// is full. stdout and the audit file get every record regardless.
func (d *Dispatcher) AuditRecord(_ context.Context, fields map[string]any) {
	select {
	case d.audit <- fields:
	default:
		if d.dropped.Add(1) == 1 {
			d.log.Warn("webhook: audit queue full; dropping audit events for webhooks (stdout and the audit file still have them)")
		}
	}
}

// drainAudit writes queued audit records to the outbox. A record no webhook
// subscribes to costs one query and writes nothing.
func (d *Dispatcher) drainAudit(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-d.audit:
			if _, err := d.Emit(ctx, AuditEvent(f, d.base(), d.now()), 0); err != nil {
				d.log.Error("webhook: audit event not queued", "err", err)
			}
			if n := d.dropped.Swap(0); n > 0 {
				d.log.Warn("webhook: audit events were dropped", "count", n)
			}
		}
	}
}

// WithClient replaces the HTTP client (tests). Redirects stay off.
func (d *Dispatcher) WithClient(c *http.Client) *Dispatcher {
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	d.client = c
	return d
}

// WithClock replaces the clock (tests).
func (d *Dispatcher) WithClock(now func() time.Time) *Dispatcher {
	d.now = now
	return d
}

// Emit enqueues ev for every subscribed, enabled webhook (only > 0: for that
// one webhook) and wakes the worker.
func (d *Dispatcher) Emit(ctx context.Context, ev Event, only int64) (int, error) {
	payload, err := json.Marshal(ev)
	if err != nil {
		return 0, err
	}
	return d.enqueue(ctx, ev, payload, Audience{Only: only})
}

// emitRepo is Emit for an event about one repo: webhooks with a team
// filter get it only for repos their teams own. If the owners cannot be
// read, the event goes to every subscriber: an alert in one channel too
// many beats one lost.
func (d *Dispatcher) emitRepo(ctx context.Context, ev Event, repoID int64) (int, error) {
	payload, err := json.Marshal(ev)
	if err != nil {
		return 0, err
	}
	aud := Audience{Repo: d.owners != nil}
	if d.owners != nil {
		owners, err := d.owners(ctx, repoID)
		if err != nil {
			d.log.Warn("webhook: owner lookup failed; sending to every subscriber", "repo_id", repoID, "err", err)
			aud.Repo = false
		}
		aud.OwnerTeams = owners
	}
	return d.enqueue(ctx, ev, payload, aud)
}

func (d *Dispatcher) enqueue(ctx context.Context, ev Event, payload []byte, aud Audience) (int, error) {
	n, err := d.store.EnqueueEvent(ctx, ev.ID, ev.Type, payload, aud, d.now())
	if err != nil {
		return 0, fmt.Errorf("enqueue %s event: %w", ev.Type, err)
	}
	if n > 0 {
		select {
		case d.wake <- struct{}{}:
		default:
		}
	}
	return n, nil
}

// repoName names a repo for messages: its upstream URL without the scheme.
func (d *Dispatcher) repoName(ctx context.Context, id int64, fallback string) string {
	if r, ok, err := d.store.RepoByID(ctx, id); err == nil && ok && r.UpstreamURL != "" {
		u := r.UpstreamURL
		if _, rest, found := strings.Cut(u, "://"); found {
			u = rest
		}
		return strings.TrimSuffix(u, ".git")
	}
	return fallback
}

// Deliver implements notify.Notifier: a quarantine notice becomes a
// quarantine event, with the event ID the notifications row records.
func (d *Dispatcher) Deliver(ctx context.Context, n notify.Notice) error {
	rec := make([]Recipient, len(n.Recipients))
	for i, r := range n.Recipients {
		rec[i] = Recipient{UserID: r.UserID, Login: r.Login}
	}
	refs := n.Refs
	if n.RepoWide {
		refs = nil
	}
	ev := QuarantineEvent(n.EventID, QuarantineData{
		RepoID: n.RepoID, Repo: d.repoName(ctx, n.RepoID, n.Repo), RepoWide: n.RepoWide,
		Refs: refs, Reason: n.Reason, Recipients: rec,
	}, d.base(), d.now())
	_, err := d.emitRepo(ctx, ev, n.RepoID)
	return err
}

// TriageFindings emits triage.pending for a scan that added findings to the
// review queue (scan.TriageNotifier).
func (d *Dispatcher) TriageFindings(ctx context.Context, repoID int64, ref string, bySeverity map[string]int) error {
	total := 0
	for _, n := range bySeverity {
		total += n
	}
	if total == 0 {
		return nil
	}
	_, err := d.emitRepo(ctx, TriageEvent(TriageData{
		Kind: TriageFindings, RepoID: repoID, Repo: d.repoName(ctx, repoID, "repo "+strconv.FormatInt(repoID, 10)),
		Ref: ref, NewFindings: total, BySeverity: bySeverity,
	}, d.base(), d.now()), repoID)
	return err
}

// TriageHeld emits triage.pending for a moved tag tulli holds (§8.9;
// mirror.HeldNotifier).
func (d *Dispatcher) TriageHeld(ctx context.Context, u core.RefUpdate) error {
	_, err := d.emitRepo(ctx, TriageEvent(TriageData{
		Kind: TriageHeldRef, RepoID: u.RepoID, Repo: d.repoName(ctx, u.RepoID, "repo "+strconv.FormatInt(u.RepoID, 10)),
		Ref: u.Ref, UpdateID: u.ID, OldSHA: u.OldSHA, NewSHA: u.NewSHA,
	}, d.base(), d.now()), u.RepoID)
	return err
}

// TokenExpiring emits token.expiring for a robot token that runs out soon
// (spec §5.6; tokennotice.Emitter).
func (d *Dispatcher) TokenExpiring(ctx context.Context, data TokenExpiringData) error {
	_, err := d.Emit(ctx, TokenExpiringEvent(data, d.base(), d.now()), 0)
	return err
}

// SendTest enqueues a test event for one webhook, whether or not it is
// enabled, and returns the event ID.
func (d *Dispatcher) SendTest(ctx context.Context, h Webhook) (string, error) {
	ev := TestEvent(h, d.base(), d.now())
	if _, err := d.Emit(ctx, ev, h.ID); err != nil {
		return "", err
	}
	return ev.ID, nil
}

// Run sends due deliveries until ctx ends: on every Emit, and every few
// seconds for retries and for rows another process wrote.
func (d *Dispatcher) Run(ctx context.Context) {
	go d.drainAudit(ctx)
	t := time.NewTicker(pollEvery)
	defer t.Stop()
	lastPrune := time.Time{}
	for {
		if d.now().Sub(lastPrune) >= pruneEvery {
			lastPrune = d.now()
			if n, err := d.store.PruneDeliveries(ctx, lastPrune.Add(-Retention)); err != nil {
				d.log.Error("webhook: prune failed", "err", err)
			} else if n > 0 {
				d.log.Info("webhook: pruned old deliveries", "count", n)
			}
		}
		d.RunOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-d.wake:
		}
	}
}

// RunOnce claims and sends every delivery due now, batch by batch.
func (d *Dispatcher) RunOnce(ctx context.Context) {
	for ctx.Err() == nil {
		now := d.now()
		batch, err := d.store.ClaimDueDeliveries(ctx, now, now.Add(claimLease), claimBatch)
		if err != nil {
			d.log.Error("webhook: claim failed", "err", err)
			return
		}
		for _, dl := range batch {
			d.attempt(ctx, dl)
		}
		if len(batch) < claimBatch {
			return
		}
	}
}

// attempt sends one delivery and records the outcome.
func (d *Dispatcher) attempt(ctx context.Context, dl Delivery) {
	res := d.send(ctx, dl)
	res.At = d.now()
	if res.State == StatePending {
		next := res.NextAttemptAt
		if next.IsZero() {
			next = res.At.Add(Backoff(dl.Attempts + 1))
		}
		if next.Sub(dl.CreatedAt) > RetryWindow {
			res.State, next = StateFailed, time.Time{}
			res.Error = "gave up after " + RetryWindow.String() + ": " + res.Error
		}
		res.NextAttemptAt = next
	}
	if err := d.store.FinishAttempt(ctx, dl.ID, res); err != nil {
		d.log.Error("webhook: recording attempt failed", "delivery_id", dl.ID, "err", err)
		return
	}
	switch res.State {
	case StateDelivered:
		d.log.Debug("webhook: delivered", "webhook_id", dl.WebhookID, "event_id", dl.EventID, "event_type", dl.EventType)
	case StateFailed:
		d.log.Warn("webhook: delivery failed", "webhook_id", dl.WebhookID, "event_id", dl.EventID,
			"event_type", dl.EventType, "http_status", res.Status, "err", res.Error)
	default:
		d.log.Info("webhook: delivery will be retried", "webhook_id", dl.WebhookID, "event_id", dl.EventID,
			"http_status", res.Status, "err", res.Error, "next_attempt", res.NextAttemptAt)
	}
}

// send performs the HTTP request and classifies the outcome (§5.2): 2xx is
// delivered; network errors, 5xx, 408 and 429 are retried; anything else
// fails at once, since a bad token or a missing room won't fix itself.
func (d *Dispatcher) send(ctx context.Context, dl Delivery) Result {
	h, ok, err := d.store.WebhookByID(ctx, dl.WebhookID)
	if err != nil {
		return Result{State: StatePending, Error: "load webhook: " + err.Error()}
	}
	if !ok {
		return Result{State: StateCancelled, Error: "the webhook was deleted"}
	}
	if !h.Enabled && dl.EventType != TypeTest {
		return Result{State: StateCancelled, Error: "the webhook is disabled"}
	}
	var ev Event
	if err := json.Unmarshal(dl.Payload, &ev); err != nil {
		return Result{State: StateFailed, Error: "stored payload unreadable: " + err.Error()}
	}
	// A missing secret may be mounted later (a file) or set on restart (env),
	// so it is retried like a network error.
	secret, err := d.secrets.Resolve(h.SecretRef)
	if err != nil {
		return Result{State: StatePending, Error: err.Error()}
	}
	rctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := BuildRequest(rctx, h, ev, secret, d.now())
	if err != nil {
		return Result{State: StateFailed, Error: "build request: " + err.Error()}
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return Result{State: StatePending, Error: scrub(requestError(err), secret)}
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))

	code := resp.StatusCode
	switch {
	case code >= 200 && code < 300:
		return Result{State: StateDelivered, Status: code}
	case code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500:
		r := Result{State: StatePending, Status: code, Error: describe(resp, snippet, secret)}
		if wait, ok := retryAfter(resp.Header.Get("Retry-After"), d.now()); ok {
			r.NextAttemptAt = d.now().Add(wait)
		}
		return r
	default:
		return Result{State: StateFailed, Status: code, Error: describe(resp, snippet, secret)}
	}
}

// Backoff is the wait before attempt n+1 after n failed ones: 30 s doubling
// to at most 6 h. Within the 24 h retry window that is about a dozen tries.
func Backoff(n int) time.Duration {
	if n < 1 {
		n = 1
	}
	d := 30 * time.Second
	for i := 1; i < n && d < maxBackoff; i++ {
		d *= 2
	}
	return min(d, maxBackoff)
}

// retryAfter parses a Retry-After header (seconds or an HTTP date), bounded
// to [1 s, 6 h].
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	var d time.Duration
	if secs, err := strconv.Atoi(v); err == nil {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	} else {
		return 0, false
	}
	return min(max(d, time.Second), maxBackoff), true
}

// describe summarises a failed response for last_error: the status and the
// start of the body (Matrix and ntfy explain errors there).
func describe(resp *http.Response, body []byte, secret []byte) string {
	s := resp.Status
	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		s += " (redirect to " + loc + " not followed)"
	}
	if b := strings.TrimSpace(oneLine(string(body))); b != "" {
		if len(b) > 300 {
			b = b[:300] + "…"
		}
		s += ": " + b
	}
	return scrub(s, secret)
}

// scrub removes the secret from a message, in case a receiver echoes it.
// When the secret is a URL (a Teams Workflows URL), a receiver may echo just
// its path and query, or the sig= value encoded differently, so those parts
// are removed too.
func scrub(s string, secret []byte) string {
	for _, f := range secretForms(secret) {
		s = strings.ReplaceAll(s, f, "[secret]")
	}
	return s
}

// secretForms lists the strings scrub removes, longest first, each at least
// 4 bytes long.
func secretForms(secret []byte) []string {
	whole := strings.TrimSpace(string(secret))
	forms := []string{string(secret), whole}
	if u, err := url.Parse(whole); err == nil && u.Host != "" {
		forms = append(forms, u.EscapedPath(), u.RawQuery)
		for _, vs := range u.Query() {
			for _, v := range vs {
				forms = append(forms, v, url.QueryEscape(v), url.PathEscape(v))
			}
		}
	}
	forms = slices.DeleteFunc(forms, func(f string) bool { return len(f) < 4 })
	slices.SortFunc(forms, func(a, b string) int { return len(b) - len(a) })
	return slices.Compact(forms)
}

// requestError describes a failed request without its URL's path and query:
// a Teams Workflows URL is a secret (its sig= parameter), and the error's
// copy of it may be encoded differently from the secret scrub looks for.
func requestError(err error) string {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err.Error()
	}
	where := "the webhook URL"
	if u, perr := url.Parse(ue.URL); perr == nil && u.Host != "" {
		where = u.Scheme + "://" + u.Host + "/…"
	}
	return ue.Op + " " + where + ": " + ue.Err.Error()
}
