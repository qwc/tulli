package mirror

import (
	"context"
	"errors"
	"hash/fnv"
	"log/slog"
	"strings"
	"sync"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/git"
)

// Staged refresh, cooldown & promotion (spec §8.9; #12, #26). The refresher is
// the only writer of staging refs and the only mover of served refs after the
// first clone. It runs in the mirror-owning process, next to the reconciler.
//
//	refresh:  upstream ──fetch──▶ refs/tulli/incoming/*  (hidden)
//	          diff vs served → ref_updates rows → fast-lane scan of the new commits
//	promote:  STAGED + scanned + no unwaived finding + cooldown elapsed
//	          → update-ref (compare-and-swap) → PROMOTED

// RefreshStore is what the refresher reads and writes. Both internal/store.Mem
// and internal/store/pg satisfy it.
type RefreshStore interface {
	ResolveVerdict(ctx context.Context, repoID int64) (core.Verdict, error)
	RefreshCandidates(ctx context.Context) ([]core.RefreshCandidate, error)
	MarkRefreshed(ctx context.Context, repoID int64, startedAt time.Time) error
	StageRefUpdate(ctx context.Context, repoID int64, ref, oldSHA, newSHA, kind string, seenAt time.Time) (core.RefUpdate, bool, error)
	SupersedeOpenRefUpdatesExcept(ctx context.Context, repoID int64, keep []string) (int64, error)
	OpenRefUpdates(ctx context.Context, repoID int64) ([]core.RefUpdate, error)
	ResolveRefUpdate(ctx context.Context, id int64, state string, actor int64, reason string) (bool, error)
}

// RefreshConfig tunes the refresher. Zero values take the defaults.
type RefreshConfig struct {
	// Interval between refreshes of one repo (default 24h). Each repo gets a
	// stable jitter of up to 10% on top, so repos mirrored together don't all
	// hit upstream at the same moment.
	Interval time.Duration
	// Cooldown is how long a staged update waits, counted from when tulli first
	// saw it, before it may be promoted (default 72h; per-repo override in the
	// store). §8.9 rule 1.
	Cooldown time.Duration
	// CooldownFunc, when set, is asked for the instance cooldown on every
	// promotion pass instead of Cooldown, so an admin's change applies without
	// a restart (spec §5.3).
	CooldownFunc func() time.Duration
	// AgeOut stops refreshing repos nobody pulled for this long (default 90
	// days, §8.3). A new pull re-activates the repo.
	AgeOut time.Duration
	// Tick is how often the loop looks for due refreshes and promotable updates
	// (default 1m).
	Tick time.Duration
}

func (c RefreshConfig) withDefaults() RefreshConfig {
	if c.Interval <= 0 {
		c.Interval = 24 * time.Hour
	}
	if c.Cooldown < 0 {
		c.Cooldown = 0
	}
	if c.AgeOut <= 0 {
		c.AgeOut = 90 * 24 * time.Hour
	}
	if c.Tick <= 0 {
		c.Tick = time.Minute
	}
	return c
}

// DefaultRefreshConfig is the §8.9 default: daily refresh, 72h cooldown, 90-day
// age-out, checked every minute.
func DefaultRefreshConfig() RefreshConfig {
	return RefreshConfig{Cooldown: 72 * time.Hour}.withDefaults()
}

// Refresher fetches upstream changes into staging and promotes them once they
// are scanned, clean and cooled down.
type Refresher struct {
	store RefreshStore
	scans core.Enqueuer // fast lane (gitleaks): gates promotion
	deep  core.Enqueuer // deep lane (trivy): informational, after promotion; may be nil
	own   core.Enqueuer // own-CVE check (§8.10): after a tag is promoted; may be nil
	recon interface {
		ReconcileRepo(ctx context.Context, repoID int64, repoPath string) error
	}
	cfg  RefreshConfig
	now  func() time.Time
	log  *slog.Logger
	held HeldNotifier // nil = nobody to tell

	mu      sync.Mutex
	backoff map[int64]failure // repo_id -> last refresh failure
}

type failure struct {
	at    time.Time
	count int
}

// NewRefresher wires the refresher. scans must be the fast-lane worker (its
// result gates promotion); deep and rec may be nil.
func NewRefresher(st RefreshStore, scans, deep core.Enqueuer, rec *Reconciler, cfg RefreshConfig, log *slog.Logger) *Refresher {
	r := &Refresher{store: st, scans: scans, deep: deep, cfg: cfg.withDefaults(), now: time.Now, log: log,
		backoff: make(map[int64]failure)}
	if rec != nil {
		r.recon = rec
	}
	return r
}

// HeldNotifier is told when a refresh holds a moved tag for a human (§8.9
// rule 3; the triage.pending webhook event, §5.2). Implemented by
// *webhook.Dispatcher.
type HeldNotifier interface {
	TriageHeld(ctx context.Context, u core.RefUpdate) error
}

// WithOwnCheck sets the own-CVE check (§8.10) told about promoted tags.
func (r *Refresher) WithOwnCheck(own core.Enqueuer) *Refresher {
	r.own = own
	return r
}

// WithHeldNotifier sets who hears about held tag moves.
func (r *Refresher) WithHeldNotifier(n HeldNotifier) *Refresher {
	r.held = n
	return r
}

// Run refreshes and promotes every Tick until ctx is cancelled.
func (r *Refresher) Run(ctx context.Context) {
	t := time.NewTicker(r.cfg.Tick)
	defer t.Stop()
	for {
		r.Sweep(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Sweep is one pass: refresh every due repo, then promote what is eligible.
func (r *Refresher) Sweep(ctx context.Context) {
	cands, err := r.store.RefreshCandidates(ctx)
	if err != nil {
		r.log.Error("refresh: list candidates failed", "err", err)
		return
	}
	now := r.now()
	for _, c := range cands {
		if ctx.Err() != nil {
			return
		}
		if r.Due(c, now) {
			if err := r.RefreshRepo(ctx, c); err != nil {
				r.log.Error("refresh failed", "repo_id", c.ID, "upstream", c.UpstreamURL, "err", err)
			}
		}
	}
	for _, c := range cands {
		if ctx.Err() != nil {
			return
		}
		if err := r.PromoteRepo(ctx, c); err != nil {
			r.log.Error("promotion failed", "repo_id", c.ID, "err", err)
		}
	}
}

// Due reports whether a repo should be refreshed now. An "update now" request
// (#22) always is (subject to failure backoff). Otherwise a repo is due one
// Interval (+ its jitter) after its last refresh, or after its first clone, as
// long as somebody pulled it within AgeOut (§8.9 scheduling).
func (r *Refresher) Due(c core.RefreshCandidate, now time.Time) bool {
	if r.backingOff(c.ID, now) {
		return false
	}
	if !c.RefreshRequested.IsZero() {
		return true
	}
	active := c.FirstSeen
	if c.LastPulled.After(active) {
		active = c.LastPulled
	}
	if now.Sub(active) > r.cfg.AgeOut {
		return false
	}
	last := c.LastRefreshed
	if last.IsZero() {
		last = c.FirstSeen // the first clone is the first refresh
	}
	return !now.Before(last.Add(r.cfg.Interval + r.jitter(c.ID)))
}

func (r *Refresher) jitter(repoID int64) time.Duration {
	h := fnv.New64a()
	var b [8]byte
	for i := range b {
		b[i] = byte(repoID >> (8 * i))
	}
	h.Write(b[:])
	span := r.cfg.Interval / 10
	if span <= 0 {
		return 0
	}
	return time.Duration(h.Sum64() % uint64(span))
}

// backingOff: after a failed refresh, wait 5m, 10m, 20m, … capped at Interval
// before trying again, so a dead upstream isn't hammered every Tick.
func (r *Refresher) backingOff(repoID int64, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.backoff[repoID]
	if !ok {
		return false
	}
	wait := 5 * time.Minute << min(f.count-1, 16)
	if wait > r.cfg.Interval || wait <= 0 {
		wait = r.cfg.Interval
	}
	return now.Before(f.at.Add(wait))
}

func (r *Refresher) recordFailure(repoID int64, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.backoff[repoID]
	r.backoff[repoID] = failure{at: at, count: f.count + 1}
}

func (r *Refresher) clearFailure(repoID int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.backoff, repoID)
}

// RefreshRepo fetches one repo into staging, records every difference to the
// served refs as a ref update, and enqueues one fast-lane scan over the new
// commits of all updates still waiting for a scan. Served refs never move here.
func (r *Refresher) RefreshRepo(ctx context.Context, c core.RefreshCandidate) error {
	started := r.now()
	if err := git.FetchIncoming(ctx, c.MirrorPath, c.UpstreamURL); err != nil {
		r.recordFailure(c.ID, started)
		return err
	}
	changes, err := git.DiffIncoming(ctx, c.MirrorPath)
	if err != nil {
		r.recordFailure(c.ID, started)
		return err
	}
	keep := make([]string, 0, len(changes))
	staged := 0
	for _, ch := range changes {
		keep = append(keep, ch.Ref)
		u, created, err := r.store.StageRefUpdate(ctx, c.ID, ch.Ref, ch.OldSHA, ch.NewSHA, string(ch.Kind), started)
		if err != nil {
			return err
		}
		if created {
			staged++
			if u.State == core.UpdateHeld && r.held != nil {
				if err := r.held.TriageHeld(ctx, u); err != nil {
					r.log.Error("held-tag notification failed", "repo_id", c.ID, "ref", ch.Ref, "err", err)
				}
			}
		}
	}
	// Refs that no longer differ (upstream went back to what is served) close.
	if _, err := r.store.SupersedeOpenRefUpdatesExcept(ctx, c.ID, keep); err != nil {
		return err
	}
	if err := r.enqueuePendingScans(ctx, c); err != nil {
		return err
	}
	if err := r.store.MarkRefreshed(ctx, c.ID, started); err != nil {
		return err
	}
	r.clearFailure(c.ID)
	r.log.Info("refreshed", "repo_id", c.ID, "upstream", c.UpstreamURL, "changes", len(changes), "new", staged)
	return nil
}

// enqueuePendingScans hands every open, not-yet-scanned update with new commits
// to the fast lane as ONE scan: the staging refs, minus everything already
// served (which was scanned before). Re-enqueuing on every refresh also retries
// scans lost to a restart or a scanner failure.
func (r *Refresher) enqueuePendingScans(ctx context.Context, c core.RefreshCandidate) error {
	if r.scans == nil {
		return nil
	}
	open, err := r.store.OpenRefUpdates(ctx, c.ID)
	if err != nil {
		return err
	}
	var updates []core.StagedRef
	var tips []string
	for _, u := range open {
		if u.ScanState != core.ScanPending || u.NewSHA == "" {
			continue
		}
		staging := git.IncomingRef(u.Ref)
		updates = append(updates, core.StagedRef{ID: u.ID, StagingRef: staging})
		tips = append(tips, staging)
	}
	if len(updates) == 0 {
		return nil
	}
	r.scans.Enqueue(core.ScanRequest{
		RepoID:   c.ID,
		RepoPath: c.MirrorPath,
		Range:    strings.Join(tips, " ") + " --not --branches --tags",
		Updates:  updates,
	})
	return nil
}

// Eligible reports whether an open update may be promoted now (§8.9 rules 1–3):
// it is STAGED (a HELD tag move needs a human first), its scan finished, no
// unwaived finding holds its staging ref back, and its cooldown, counted from
// tulli's first sighting, has elapsed, unless an admin asked to promote it now.
func Eligible(u core.RefUpdate, v core.Verdict, cooldown time.Duration, now time.Time) bool {
	if u.State != core.UpdateStaged || u.ScanState == core.ScanPending {
		return false
	}
	for _, h := range v.HiddenRefs {
		if h == git.IncomingRef(u.Ref) {
			return false // unwaived finding on the update's new commits
		}
	}
	return u.PromoteNow || !now.Before(u.FirstSeenAt.Add(cooldown))
}

// PromoteRepo promotes every eligible update of one repo. A repo-wide block
// stops promotion entirely: promotion never lifts or works around a block.
func (r *Refresher) PromoteRepo(ctx context.Context, c core.RefreshCandidate) error {
	open, err := r.store.OpenRefUpdates(ctx, c.ID)
	if err != nil || len(open) == 0 {
		return err
	}
	v, err := r.store.ResolveVerdict(ctx, c.ID)
	if err != nil {
		return err
	}
	if v.RepoBlocked {
		return nil
	}
	cooldown := r.cfg.Cooldown
	if r.cfg.CooldownFunc != nil {
		cooldown = max(r.cfg.CooldownFunc(), 0)
	}
	if c.Cooldown != nil {
		cooldown = *c.Cooldown
	}
	now := r.now()
	promoted, branches, tags := 0, false, false
	for _, u := range open {
		if !Eligible(u, v, cooldown, now) {
			continue
		}
		err := git.PromoteRef(ctx, c.MirrorPath, git.RefChange{Ref: u.Ref, OldSHA: u.OldSHA, NewSHA: u.NewSHA})
		if errors.Is(err, git.ErrRefMoved) {
			// The served ref is not where this update expected it. Drop the
			// update; the next refresh diffs again from the actual state.
			r.log.Warn("promotion skipped: served ref moved", "repo_id", c.ID, "ref", u.Ref, "err", err)
			if _, err := r.store.ResolveRefUpdate(ctx, u.ID, core.UpdateSuperseded, 0, "served ref moved before promotion"); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if _, err := r.store.ResolveRefUpdate(ctx, u.ID, core.UpdatePromoted, 0, ""); err != nil {
			return err
		}
		promoted++
		branches = branches || strings.HasPrefix(u.Ref, "refs/heads/")
		tags = tags || strings.HasPrefix(u.Ref, "refs/tags/")
		r.log.Info("promoted", "repo_id", c.ID, "ref", u.Ref, "kind", u.Kind, "new", u.NewSHA)
	}
	if promoted == 0 {
		return nil
	}
	// Re-apply quarantine and HEAD safety for the new served state.
	if r.recon != nil {
		if err := r.recon.ReconcileRepo(ctx, c.ID, c.MirrorPath); err != nil {
			return err
		}
	}
	// The default branch may have moved: refresh the SBOM/CVE picture. The deep
	// lane never gates (§6.6), so it runs after promotion, not before.
	if branches && r.deep != nil {
		r.deep.Enqueue(core.ScanRequest{RepoID: c.ID, RepoPath: c.MirrorPath})
	}
	// A new, moved or deleted tag changes which releases the own-CVE check
	// looks at (§8.10). A moved branch reaches it through the deep lane.
	if tags && r.own != nil {
		r.own.Enqueue(core.ScanRequest{RepoID: c.ID, RepoPath: c.MirrorPath})
	}
	return nil
}
