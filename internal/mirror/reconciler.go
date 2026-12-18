// Package mirror owns the reconciler (spec §4, IMPLEMENTATION §4): it makes the
// on-disk uploadpack.hideRefs of each bare mirror match the DB's current
// verdicts. The DB is desired state; only this mirror-owning process may write
// the git config, so every intent (scan worker, future web API) flows to disk
// through here. (The refresh scheduler, §8.8, will also live here later.)
package mirror

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/git"
	"codeberg.org/qwc/tulli/internal/notify"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// Store is what the reconciler reads. It is verdict.Store (so the sweep can
// recompute verdicts from findings+overrides written out of process, e.g. by the
// future web API or the demo scaffold) plus repo enumeration, verdict resolution,
// and — for notify (§6d) — recipient lookup and idempotent notification
// recording. Both internal/store.Mem and internal/store/pg satisfy it.
type Store interface {
	verdict.Store
	ListRepos(ctx context.Context) ([]core.RepoInfo, error)
	ResolveVerdict(ctx context.Context, repoID int64) (core.Verdict, error)
	RecipientsForRepo(ctx context.Context, repoID int64) ([]core.Recipient, error)
	// What fetches took (spec §5.9), who the user is, and whether a
	// quarantine still waits for its notification.
	FetchedCommitsForRepo(ctx context.Context, repoID int64) ([]core.FetchedCommit, error)
	AccountByID(ctx context.Context, id int64) (auth.Account, bool, error)
	NotificationPending(ctx context.Context, repoID int64, ref string) (bool, error)
	RecordNotificationForLatestVerdict(ctx context.Context, repoID int64, ref string, recipients []int64, payloadPath string) (bool, error)
	// #24 repo removal: tombstoned repos to prune, and the finalizing hard-delete.
	DeletedRepos(ctx context.Context) ([]core.RepoInfo, error)
	DeleteRepo(ctx context.Context, repoID int64) error
}

// Remover deletes a bare mirror from disk (implemented by *git.Mirror). It is the
// mirror-owning half of repo removal (#24): the reconciler prunes the dir here,
// then finalizes the DB row. A nil remover disables pruning (removal never runs).
type Remover interface {
	Remove(ctx context.Context, path string) (removed bool, err error)
}

type Reconciler struct {
	store    Store
	notifier notify.Notifier // nil = notifications disabled
	remover  Remover         // nil = repo pruning disabled (#24)
	owners   OwnerDirectory  // nil = no owner routing (§5.7)
	log      *slog.Logger
	// fetchRecords is the fetch_records setting (§5.9); nil = notify.
	fetchRecords func() string
}

// WithFetchRecords: with fetch_records = off (§5.9) fetch records are not
// used, so only owners are told of a quarantine.
func (r *Reconciler) WithFetchRecords(f func() string) *Reconciler {
	r.fetchRecords = f
	return r
}

// OwnerDirectory resolves the members of a repo's owning teams
// (notify.Owners).
type OwnerDirectory interface {
	Recipients(ctx context.Context, repoID int64) (string, []notify.OwnerRecipient, error)
}

// WithOwners also notifies the members of a repo's owning teams (§5.7).
func (r *Reconciler) WithOwners(o OwnerDirectory) *Reconciler {
	r.owners = o
	return r
}

func NewReconciler(store Store, log *slog.Logger) *Reconciler {
	return &Reconciler{store: store, log: log}
}

// WithNotifier enables quarantine notifications (spec §6d). Returns the
// reconciler for chaining.
func (r *Reconciler) WithNotifier(n notify.Notifier) *Reconciler {
	r.notifier = n
	return r
}

// WithRemover enables tombstoned-repo pruning (#24). Returns the reconciler for
// chaining.
func (r *Reconciler) WithRemover(m Remover) *Reconciler {
	r.remover = m
	return r
}

// ReconcileRepo applies the repo's current verdicts to its mirror: it hides
// exactly the ref-level QUARANTINED refs (spec §6.4). Called by the scan worker
// after it writes verdicts (event-driven). A repo-wide block needs no hideRefs
// (it is enforced at the gate by the ERR pkt-line), so only HiddenRefs matter.
// After applying, it notifies whoever pulled a newly-quarantined repo/ref (once
// per verdict; the notifications table makes the periodic sweep idempotent).
func (r *Reconciler) ReconcileRepo(ctx context.Context, repoID int64, repoPath string) error {
	v, err := r.store.ResolveVerdict(ctx, repoID)
	if err != nil {
		return err
	}
	if err := git.SetHiddenRefs(ctx, repoPath, v.HiddenRefs); err != nil { // empty slice clears
		return err
	}
	// hideRefs does not cover the HEAD pseudo-ref: if HEAD still points at a
	// quarantined branch, a clone follows HEAD and clones the hidden content into
	// a detached HEAD, bypassing the ref-hide. Move HEAD off any hidden branch.
	if err := git.EnsureServableHead(ctx, repoPath, v.HiddenRefs); err != nil {
		return err
	}
	r.notifyQuarantine(ctx, repoID, repoPath, v)
	return nil
}

// notifyQuarantine records + delivers a notification for each currently-active
// quarantine (repo-wide and per hidden ref) that hasn't been notified yet.
// Best-effort: a notify failure never blocks reconciliation.
func (r *Reconciler) notifyQuarantine(ctx context.Context, repoID int64, repoPath string, v core.Verdict) {
	if r.notifier == nil || (!v.RepoBlocked && len(servedRefs(v.HiddenRefs)) == 0) {
		return
	}
	deliver := func(ref string, repoWide bool, refs []string, reason string) {
		// Working out who fetched costs git calls: only for a quarantine
		// that still waits for its notification.
		pending, err := r.store.NotificationPending(ctx, repoID, ref)
		if err != nil {
			r.log.Error("notify: pending check failed", "repo_id", repoID, "ref", ref, "err", err)
			return
		}
		if !pending {
			return
		}
		fetched, mayHave := r.fetchers(ctx, repoID, repoPath, ref, repoWide)
		var ids []int64
		told := map[int64]bool{}
		for _, rc := range append(slices.Clone(fetched), mayHave...) {
			ids = append(ids, rc.UserID)
			told[rc.UserID] = true
		}
		// Owners who are not told as fetchers are told as owners; a failed
		// lookup only costs the owner mail, never the fetchers'.
		var owners []notify.OwnerRecipient
		if r.owners != nil {
			_, all, err := r.owners.Recipients(ctx, repoID)
			if err != nil {
				r.log.Error("notify: owner lookup failed", "repo_id", repoID, "err", err)
			}
			for _, o := range all {
				if !told[o.UserID] {
					owners = append(owners, o)
					ids = append(ids, o.UserID)
				}
			}
		}
		notice := notify.Notice{
			RepoID: repoID, Repo: repoPath, RepoWide: repoWide, Refs: refs,
			Reason: reason, Recipients: fetched, MayHave: mayHave, Owners: owners, EventID: notify.NewEventID(),
		}
		inserted, err := r.store.RecordNotificationForLatestVerdict(ctx, repoID, ref, ids, notify.PayloadDescriptor(notice))
		if err != nil {
			r.log.Error("notify: record failed", "repo_id", repoID, "ref", ref, "err", err)
			return
		}
		if !inserted {
			return // already notified for this verdict
		}
		if err := r.notifier.Deliver(ctx, notice); err != nil {
			r.log.Error("notify: deliver failed", "repo_id", repoID, "err", err)
		}
	}

	if v.RepoBlocked {
		deliver("", true, nil, v.Reason)
	}
	for _, ref := range v.HiddenRefs {
		// A held-back staged update (§8.9) was never served, so nobody pulled it:
		// there is no one to warn. Its finding shows in the UI as usual.
		if strings.HasPrefix(ref, git.StagingNamespace) {
			continue
		}
		deliver(ref, false, []string{ref}, "ref quarantined")
	}
}

// fetchers are the people to tell as having fetched a quarantine (spec §5.9):
//
//   - repo-wide: everyone with a fetch of the repo on record;
//   - a ref with findings: whoever fetched a commit that contains a
//     finding's commit, through any ref;
//   - a ref without findings (a manual block): whoever fetched that ref.
//
// mayHave are people with fetches of the repo from before tulli recorded
// what a fetch took (access events only): they may have fetched it. With
// fetch_records = off, nobody.
func (r *Reconciler) fetchers(ctx context.Context, repoID int64, repoPath, ref string, repoWide bool) (fetched, mayHave []core.Recipient) {
	if r.fetchRecords != nil && r.fetchRecords() == settings.FetchRecordsOff {
		return nil, nil
	}
	legacy, err := r.store.RecipientsForRepo(ctx, repoID)
	if err != nil {
		r.log.Error("notify: recipient lookup failed", "repo_id", repoID, "err", err)
	}
	rows, err := r.store.FetchedCommitsForRepo(ctx, repoID)
	if err != nil {
		// Without the records, everyone who fetched the repo may have.
		r.log.Error("notify: fetched commits unreadable", "repo_id", repoID, "err", err)
		return nil, legacy
	}
	recorded, hit := map[int64]bool{}, map[int64]bool{}
	byCommit := map[string][]int64{}
	for _, fc := range rows {
		if fc.UserID == 0 {
			continue // anonymous: nobody to tell
		}
		recorded[fc.UserID] = true
		byCommit[fc.Commit] = append(byCommit[fc.Commit], fc.UserID)
		if repoWide {
			hit[fc.UserID] = true
		}
	}
	if !repoWide {
		bad := r.findingCommits(ctx, repoID, ref)
		if len(bad) == 0 {
			for _, fc := range rows {
				if fc.UserID != 0 && fc.Ref == ref {
					hit[fc.UserID] = true
				}
			}
		}
		for commit, users := range byCommit {
			if slices.ContainsFunc(users, func(u int64) bool { return !hit[u] }) && r.containsAny(ctx, repoPath, commit, bad) {
				for _, u := range users {
					hit[u] = true
				}
			}
		}
	}
	ids := make([]int64, 0, len(hit))
	for u := range hit {
		ids = append(ids, u)
	}
	slices.Sort(ids)
	for _, u := range ids {
		a, ok, err := r.store.AccountByID(ctx, u)
		if err != nil {
			r.log.Error("notify: account lookup failed", "user_id", u, "err", err)
			continue
		}
		if ok {
			fetched = append(fetched, core.Recipient{UserID: a.UserID, Login: a.Login, Email: a.Email})
		}
	}
	for _, rc := range legacy {
		if !recorded[rc.UserID] && !hit[rc.UserID] {
			mayHave = append(mayHave, rc)
		}
	}
	return fetched, mayHave
}

// findingCommits are the distinct commits of the findings on ref.
func (r *Reconciler) findingCommits(ctx context.Context, repoID int64, ref string) []string {
	fs, err := r.store.FindingsForRef(ctx, repoID, ref)
	if err != nil {
		r.log.Error("notify: findings unreadable", "repo_id", repoID, "ref", ref, "err", err)
		return nil
	}
	var out []string
	for _, f := range fs {
		if f.Commit != "" && !slices.Contains(out, f.Commit) {
			out = append(out, f.Commit)
		}
	}
	return out
}

// containsAny: fetched contains one of the bad commits.
func (r *Reconciler) containsAny(ctx context.Context, repoPath, fetched string, bad []string) bool {
	for _, b := range bad {
		ok, err := git.IsAncestor(ctx, repoPath, b, fetched)
		if err != nil {
			r.log.Warn("notify: ancestry check failed", "commit", fetched, "err", err)
			continue
		}
		if ok {
			return true
		}
	}
	return false
}

// Sweep is the periodic safety pass (+ boot): for every mirror it recomputes
// verdicts from stored findings+overrides — catching writes made out of process,
// which is how the web API (and the stage-4 demo's override scaffold) actuate —
// then reconciles hideRefs. writeIfChanged keeps this idempotent.
func (r *Reconciler) Sweep(ctx context.Context) error {
	// Prune tombstoned repos first (#24): a removed repo has no verdicts to
	// reconcile, and doing it up front means a re-mirror later in the same sweep
	// window starts clean.
	r.PruneDeleted(ctx)

	repos, err := r.store.ListRepos(ctx)
	if err != nil {
		return err
	}
	for _, repo := range repos {
		if err := verdict.RecomputeRepo(ctx, r.store, repo.ID); err != nil {
			r.log.Error("sweep recompute failed", "repo_id", repo.ID, "err", err)
			continue
		}
		if err := r.ReconcileRepo(ctx, repo.ID, repo.MirrorPath); err != nil {
			r.log.Error("sweep reconcile failed", "repo_id", repo.ID, "err", err)
		}
	}
	return nil
}

// PruneDeleted removes tombstoned repos (#24), dir-first: it deletes the on-disk
// bare mirror and, only on a successful remove, hard-deletes the DB row (cascade
// drops the children). The order is load-bearing — a row must never outlive its
// dir being present, or the next fetch would re-upsert, find the existing mirror
// (created == false), skip the scan, and serve unscanned. A skipped prune (clone
// in-flight) leaves the row tombstoned and inert; the next sweep retries. No-op
// if no remover was wired.
func (r *Reconciler) PruneDeleted(ctx context.Context) {
	if r.remover == nil {
		return
	}
	repos, err := r.store.DeletedRepos(ctx)
	if err != nil {
		r.log.Error("prune: list deleted repos failed", "err", err)
		return
	}
	for _, repo := range repos {
		removed, err := r.remover.Remove(ctx, repo.MirrorPath)
		if err != nil {
			r.log.Error("prune: remove mirror failed", "repo_id", repo.ID, "path", repo.MirrorPath, "err", err)
			continue
		}
		if !removed {
			r.log.Info("prune: mirror busy, will retry", "repo_id", repo.ID, "path", repo.MirrorPath)
			continue
		}
		if err := r.store.DeleteRepo(ctx, repo.ID); err != nil {
			r.log.Error("prune: delete repo row failed", "repo_id", repo.ID, "err", err)
			continue
		}
		r.log.Info("repo removed", "repo_id", repo.ID, "upstream", repo.UpstreamURL)
	}
}

// Run does a boot sweep, then sweeps every interval until ctx is cancelled.
func (r *Reconciler) Run(ctx context.Context, interval time.Duration) {
	if err := r.Sweep(ctx); err != nil {
		r.log.Error("boot reconcile sweep failed", "err", err)
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = r.Sweep(ctx)
		}
	}
}

// servedRefs drops staging refs (§8.9) from a hidden-ref list.
func servedRefs(refs []string) []string {
	var out []string
	for _, r := range refs {
		if !strings.HasPrefix(r, git.StagingNamespace) {
			out = append(out, r)
		}
	}
	return out
}
