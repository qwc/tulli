// Package core is the transport-agnostic hallway (spec §2): identity → resolve →
// ensure → gate → serve → audit. Both the HTTP and SSH adapters make one call
// into it. The gate (verdict resolver + hideRefs reconcile) and audit trail run
// here behind the Store/Mirror seams; identity and the scanners that write
// verdicts arrive in later stages behind those same seams.
package core

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/git"
	"codeberg.org/qwc/tulli/internal/settings"
)

// Admission is the hallway's decision. The transport serves from RepoPath (CGI
// for HTTP, exec for SSH) when Allowed, then reports the outcome via FinishAudit.
type Admission struct {
	Allowed  bool
	RepoPath string // bare mirror path the transport serves from
	RepoID   int64  // audit handle for the resolved repo (0 = not recorded)
	UserID   int64  // resolved principal for the audit trail (0 = anonymous)
	Verb     string
	BlockMsg string // remote: message when !Allowed (spec §3.3)
	// Scan is the fail-open-once scan owed for a just-created mirror (nil
	// otherwise). The transport hands it back through Access.Scan so it is
	// enqueued only AFTER the fetch was served — otherwise a fast scan could
	// retro-quarantine a ref before this very fetch's advertisement is built,
	// breaking the "first fetch is served" contract (spec §7).
	Scan *ScanRequest
	// Notices are lines git shows with the fetch (spec §5.9): that refs of
	// this repo are held back. They name no ref and no person.
	Notices []string
}

// RepoInfo identifies a mirrored repo for the reconcile sweep (id + on-disk path)
// and the web list (upstream URL is the human-facing identity, not the surrogate id).
type RepoInfo struct {
	ID          int64
	UpstreamURL string
	MirrorPath  string
}

// Access is one recorded fetch (spec §9 access_events). Ref/commit are left for
// a later stage — they require reading the upload-pack negotiation, which we
// don't yet parse.
type Access struct {
	RepoID   int64
	UserID   int64 // resolved principal (0 = anonymous)
	SourceIP string
	Status   int
	Bytes    int64
	Scan     *ScanRequest // Admission.Scan, passed through: enqueued once served
	// Wants is what the client asked for, set only when the response carried a
	// pack (spec §5.9); nil = nothing to attribute. RepoPath is where to read
	// the served refs.
	Wants    *git.Wants
	RepoPath string
}

// FetchedItem is one commit a fetch took, with the served ref that pointed
// at it ("" = none: the client asked for the object itself).
type FetchedItem struct {
	Ref    string
	Commit string
}

// Fetch is what one fetch took, for fetched_commits (spec §5.9): by a user,
// or by a source IP when anonymous.
type Fetch struct {
	RepoID   int64
	UserID   int64
	SourceIP string
	Items    []FetchedItem
}

// FetchedCommit is one row of fetched_commits (spec §5.9).
type FetchedCommit struct {
	ID, RepoID      int64
	UserID          int64  // 0 = anonymous
	SourceIP        string // only when anonymous
	Ref, Commit     string
	FirstAt, LastAt time.Time
	Count           int64
}

// FetchQuery filters a lookup of fetch records (spec §5.9); zero = any.
type FetchQuery struct{ RepoID, UserID int64 }

// fetcherKey identifies who fetched: the user, or the source IP when
// anonymous.
func FetcherKey(userID int64, sourceIP string) string {
	if userID != 0 {
		return "u:" + strconv.FormatInt(userID, 10)
	}
	return "ip:" + sourceIP
}

// FetchStore records fetches (spec §5.9).
type FetchStore interface {
	RecordFetch(ctx context.Context, f Fetch) error
}

// Component scopes (spec §8.10): whose package a CVE is in. Own is the
// mirrored project itself; the rest are its dependencies, named by the project
// (direct), pulled in by them (indirect) or not told apart by the lockfile
// (unknown, also every match scanned before §8.10).
const (
	ScopeOwn      = "own"
	ScopeDirect   = "direct"
	ScopeIndirect = "indirect"
	ScopeUnknown  = "unknown"
)

// OwnCVEScanner names the scans and matches of the own-CVE check (§8.10).
const OwnCVEScanner = "trivy-own"

// InTriage reports whether a CVE match of the given scope reaches the triage
// queue under the dependency_cve_triage setting (off, direct or all, §8.10).
// Own CVEs always do; an unknown scope counts as direct, so a lockfile that
// cannot tell keeps its CVEs visible. An unrecognised setting acts as "all".
func InTriage(scope, depTriage string) bool {
	switch scope {
	case ScopeOwn:
		return true
	case ScopeIndirect:
		return depTriage != "off" && depTriage != "direct"
	default: // direct, unknown, ""
		return depTriage != "off"
	}
}

// OwnCheck is one row of a repo's last own-CVE check (spec §8.10): a ref
// checked, a root manifest found there, and the package identity checked
// (PURL with version), or why none was (Note). Manifest "" with a Note: the
// ref has no manifest at the root, or could not be read.
type OwnCheck struct {
	Ref         string
	Tip         string
	Manifest    string
	PURL        string
	VersionFrom string // manifest, tag; "" when not checked
	Note        string
	CheckedAt   time.Time
}

// VulnMatch is the read model for a CVE match on a repo (spec §8.5): a package
// (PURL) affected by an advisory, with its current triage status. Purely
// informational — CVE matches never gate (§6.6). TriageID is the triage row to
// act on (§6d).
type VulnMatch struct {
	TriageID     int64
	Ref          string
	PURL         string
	Source       string
	SourceID     string
	Severity     string
	Summary      string
	ToolSeverity string
	FixedVersion string
	TriageStatus string
	Scope        string // own, direct, indirect, unknown (§8.10)
	Scanner      string // trivy (deep lane) or trivy-own (own-CVE check)
}

// Override is the read model for a recorded finding waiver (VEX, spec §6.7): a
// fingerprint that has been overridden repo-wide (Ref == "") or for a specific
// ref, with the human reason and actor. Used to annotate findings as waived.
type Override struct {
	ID          int64
	RepoID      int64
	Ref         string // "" = repo-wide
	Fingerprint string
	Reason      string
	Actor       string
	CreatedAt   time.Time
	// AutoWaiverID: the AI wrote it under an auto-waive rule (spec §6.8
	// stage 2b); 0 for a human's. A human waiving the scope again clears it.
	AutoWaiverID int64
}

// Ack is a reviewer's confirmation that a secret finding is real (spec §6.6,
// triage): it takes the finding out of the queue and changes no verdict.
// Key is "leak:<id>" or a finding fingerprint, like an override.
type Ack struct {
	ID        int64
	RepoID    int64
	Key       string
	Reason    string
	Actor     string
	CreatedAt time.Time
}

// TriageItem is one PENDING triage row for the queue view (§6d): a CVE match
// awaiting a human decision, with enough context to act on and to block.
type TriageItem struct {
	TriageID int64
	RepoID   int64
	Repo     string // mirror path (display)
	Ref      string
	PURL     string
	SourceID string
	Severity string
	Scope    string // own, direct, indirect, unknown (§8.10)
}

// Recipient is a user to notify, resolved from the audit trail (§6d).
type Recipient struct {
	UserID int64
	Login  string
	Email  string // empty for robots: no mail
}

// Mirror is the seam onto lazy mirroring (implemented by internal/git.Mirror).
type Mirror interface {
	// EnsurePresent returns the mirror path and whether it was just created
	// (created == true only on the first fetch — the fail-open-once scan trigger).
	EnsurePresent(ctx context.Context, ref git.RepoRef) (path string, created bool, err error)
	UpstreamURL(ref git.RepoRef) string
	// SetHiddenRefs reconciles the mirror's ref-level quarantine so upload-pack
	// hides exactly refs (spec §6.4).
	SetHiddenRefs(ctx context.Context, repoPath string, refs []string) error
}

// ScanRequest is a fail-open-once scan enqueued after a first fetch (spec §7).
// Range is a git revision range to scan; "" means the whole in-window history.
type ScanRequest struct {
	RepoID   int64
	RepoPath string
	Range    string
	// Updates are the staged ref updates this scan covers (refresh, spec §8.9).
	// After scanning, the worker records each one's scan state: FINDINGS if a
	// finding was attributed to its StagingRef, else CLEAN. Empty for the
	// fail-open-once first scan.
	Updates []StagedRef
	// Rescan replaces the repo's findings of this scanner with the result of a
	// whole-history scan (#59), instead of adding to them.
	Rescan bool
}

// StagedRef names one staged ref update for the scan worker: the ref_updates id
// and the staging ref it lives on (refs/tulli/incoming/…), which is what
// findings in the update's new commits are attributed to.
type StagedRef struct {
	ID         int64
	StagingRef string
}

// Enqueuer hands a scan to the async worker. Non-blocking from the request path
// (implemented by internal/scan.Worker). A nil Enqueuer disables scanning.
type Enqueuer interface {
	Enqueue(req ScanRequest)
}

// Verdict is the gate's enforcement view of a repo, resolved most-specific-wins
// (spec §6.3): a repo-wide QUARANTINED row blocks the whole repo; specific-ref
// QUARANTINED rows are enforced by hiding those refs. RepoBlocked takes
// precedence — a repo-wide quarantine can't be lifted by a per-ref waiver
// (spec §6.7 guardrail).
type Verdict struct {
	RepoBlocked bool     // repo-wide QUARANTINED — refuse the whole fetch
	Reason      string   // operator message for the repo-wide block
	HiddenRefs  []string // ref-level QUARANTINED refs to hide (spec §6.4)
}

// Store is the persistence seam. It is deliberately dialect-agnostic so a local
// SQLite backend and a production Postgres backend can both satisfy it (see
// docs/IMPLEMENTATION.md). The consumer (core) defines it; implementations live in
// internal/store.
type Store interface {
	UpsertRepo(ctx context.Context, upstreamURL, mirrorPath string) (int64, error)
	InsertAccessEvent(ctx context.Context, a Access) error
	// ResolveVerdict returns the current enforcement verdict for a repo
	// (most-specific-wins over the verdicts table, spec §6.3).
	ResolveVerdict(ctx context.Context, repoID int64) (Verdict, error)
	// LookupRepo resolves a repo by upstream URL and whether it is tombstoned
	// (#24, removal requested), for the gate's pre-ensure inert check. found ==
	// false means the repo is not mirrored yet.
	LookupRepo(ctx context.Context, upstreamURL string) (id int64, deleted bool, found bool, err error)
}

// Gatekeeper runs the policy pipeline: resolve → ensure → gate → (enqueue scan).
type Gatekeeper struct {
	mirror   Mirror
	store    Store
	enqueuer Enqueuer // may be nil (scanning disabled)
	settings settings.Provider
	log      *slog.Logger
	// fetchRecords is the fetch_records setting (§5.9); nil = notify.
	fetchRecords func() string
	fetches      FetchStore // nil = what a fetch took is not recorded
	tips         func(ctx context.Context, repoPath string) (map[string][]git.Tip, error)
}

// WithFetchRecorder records what each fetch took (spec §5.9): the wants,
// matched to the served refs that tips reads (git.ServedTips).
func (g *Gatekeeper) WithFetchRecorder(st FetchStore, tips func(ctx context.Context, repoPath string) (map[string][]git.Tip, error)) *Gatekeeper {
	g.fetches, g.tips = st, tips
	return g
}

// fetchedItems matches wants to served refs: each wanted object to every
// ref pointing at it (or to no ref), each want-ref to its ref.
func fetchedItems(w git.Wants, tips map[string][]git.Tip) []FetchedItem {
	var out []FetchedItem
	seen := map[FetchedItem]bool{}
	add := func(it FetchedItem) {
		if !seen[it] {
			seen[it] = true
			out = append(out, it)
		}
	}
	for _, oid := range w.OIDs {
		ts := tips[oid]
		if len(ts) == 0 {
			add(FetchedItem{Commit: oid})
		}
		for _, t := range ts {
			add(FetchedItem{Ref: t.Ref, Commit: t.Commit})
		}
	}
	if len(w.Refs) > 0 {
		byRef := map[string]string{}
		for _, ts := range tips {
			for _, t := range ts {
				byRef[t.Ref] = t.Commit
			}
		}
		for _, ref := range w.Refs {
			if c, ok := byRef[ref]; ok {
				add(FetchedItem{Ref: ref, Commit: c})
			}
		}
	}
	return out
}

// WithFetchRecords sets what the audit keeps about the person who fetched
// (spec §5.9): with "off", neither user nor source IP.
func (g *Gatekeeper) WithFetchRecords(f func() string) *Gatekeeper {
	g.fetchRecords = f
	return g
}

func New(m Mirror, s Store, enq Enqueuer, log *slog.Logger) *Gatekeeper {
	return &Gatekeeper{mirror: m, store: s, enqueuer: enq, log: log}
}

// WithSettings sets the operator settings the gate enforces (the upstream host
// allowlist). Without them, any upstream host is mirrored.
func (g *Gatekeeper) WithSettings(p settings.Provider) *Gatekeeper {
	g.settings = p
	return g
}

// Admit runs resolve(done by the adapter) → ensure-mirrored → record-repo → gate.
// The identity was resolved by the transport adapter (SSH pubkey / HTTP token)
// and is stamped onto the returned Admission for the audit trail; the git-serving
// path does not yet authorize by role (public FOSS is anonymously fetchable), but
// this is the seam a later identity-aware gate (private repos, per-user policy)
// hooks into.
func (g *Gatekeeper) Admit(ctx context.Context, ref git.RepoRef, verb string, id auth.Identity) (adm Admission, err error) {
	// Every admission (allow or block) is attributed to the resolved principal.
	defer func() { adm.UserID = id.UserID }()

	// Read-only invariant (docs/IMPLEMENTATION.md §1): never serve push.
	if verb == git.VerbReceivePack {
		return Admission{
			Allowed:  false,
			Verb:     verb,
			BlockMsg: "tulli is a read-only proxy; push (git-receive-pack) is not supported",
		}, nil
	}

	// Upstream host allowlist: an unlisted host is refused before anything
	// touches the store or the network, so a client can't make tulli clone from
	// arbitrary hosts (internal services, or just filling the disk).
	if !settings.AllowsHost(g.settings, ref.Host) {
		return Admission{Allowed: false, Verb: verb,
			BlockMsg: "tulli: " + ref.Host + " is not an upstream this proxy mirrors"}, nil
	}

	// Tombstone check (#24): if this repo has a pending removal, go inert BEFORE
	// ensuring the mirror — do not serve the about-to-be-deleted content and do
	// not re-mirror it. This closes the removal window by state (not by prune
	// speed): a fetch that arrives while the reconciler hasn't pruned yet is
	// blocked here. A lookup error fails open (availability), like the gate below.
	if id, deleted, found, lerr := g.store.LookupRepo(ctx, g.mirror.UpstreamURL(ref)); lerr != nil {
		g.log.Error("repo tombstone lookup failed; proceeding", "ref", ref.String(), "err", lerr)
	} else if found && deleted {
		return Admission{Allowed: false, RepoID: id, Verb: verb,
			BlockMsg: "tulli: repository is being removed"}, nil
	}

	dir, created, err := g.mirror.EnsurePresent(ctx, ref)
	if err != nil {
		return Admission{}, err
	}

	// Record/lookup the repo for audit. A store failure must NOT fail the fetch
	// (availability over audit-completeness); we log and serve without a repo id.
	// It also means we have no repo handle to resolve a verdict against, so the
	// gate is skipped — a DB outage fails open (documented prototype limitation;
	// repo-wide quarantine relies on DB availability, ref-level blocks persist on
	// disk via hideRefs).
	repoID, err := g.store.UpsertRepo(ctx, g.mirror.UpstreamURL(ref), dir)
	if err != nil {
		g.log.Error("repo upsert failed; serving without audit id or gate", "ref", ref.String(), "err", err)
		return Admission{Allowed: true, RepoPath: dir, RepoID: 0, Verb: verb}, nil
	}

	// Gate (spec §6.3): resolve the enforcement verdict for this repo.
	v, err := g.store.ResolveVerdict(ctx, repoID)
	if err != nil {
		// A transient verdict-query failure fails open (serve) rather than taking
		// down every fetch; ref-level blocks already reconciled on disk still
		// hold. Logged loudly so it is not silent.
		g.log.Error("verdict resolve failed; serving without gate", "ref", ref.String(), "repo_id", repoID, "err", err)
		return Admission{Allowed: true, RepoPath: dir, RepoID: repoID, Verb: verb}, nil
	}

	if v.RepoBlocked {
		return Admission{Allowed: false, RepoID: repoID, Verb: verb, BlockMsg: blockMsg(v.Reason)}, nil
	}

	// Ref-level quarantine: make the mirror hide exactly the bad refs (spec §6.4).
	// If we cannot enforce a known ref-level block, we must not serve — an
	// unhidden quarantined ref would leak — so this fails CLOSED for the repo.
	if len(v.HiddenRefs) > 0 {
		if err := g.mirror.SetHiddenRefs(ctx, dir, v.HiddenRefs); err != nil {
			g.log.Error("hideRefs reconcile failed; blocking repo to avoid leak", "ref", ref.String(), "repo_id", repoID, "err", err)
			return Admission{Allowed: false, RepoID: repoID, Verb: verb,
				BlockMsg: "tulli: enforcement temporarily unavailable, try again shortly"}, nil
		}
	}

	// Fail-open-once (spec §7): the first fetch of a freshly-mirrored repo is
	// served now and scanned asynchronously; a HIGH secret retro-quarantines it
	// for the next fetch. Only on creation, so a warm cache never re-scans here.
	// The scan is handed back, not enqueued: FinishAudit enqueues it once served.
	adm = Admission{Allowed: true, RepoPath: dir, RepoID: repoID, Verb: verb}
	if line := g.heldBackNotice(repoID, v.HiddenRefs); line != "" {
		adm.Notices = []string{line}
	}
	if created && g.enqueuer != nil {
		adm.Scan = &ScanRequest{RepoID: repoID, RepoPath: dir}
	}
	return adm, nil
}

// heldBackNotice is the line telling a fetcher that refs of the repo are
// quarantined (spec §5.9). It counts them and names none: a hidden ref's
// name may itself be the leak. Staged updates (§8.9) were never served and
// do not count.
func (g *Gatekeeper) heldBackNotice(repoID int64, hidden []string) string {
	n := 0
	for _, ref := range hidden {
		if !strings.HasPrefix(ref, git.StagingNamespace) {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	what := fmt.Sprintf("%d refs of this repo are", n)
	if n == 1 {
		what = "1 ref of this repo is"
	}
	where := "; the repo's page in tulli lists why"
	if g.settings != nil {
		if base := g.settings.PublicWebURL(); base != "" {
			where = fmt.Sprintf(": %s/repos/%d", strings.TrimRight(base, "/"), repoID)
		}
	}
	return "tulli: " + what + " held back (quarantined)" + where
}

// blockMsg composes the operator message git shows for a repo-wide quarantine.
func blockMsg(reason string) string {
	if reason == "" {
		return "tulli: repo QUARANTINED"
	}
	return "tulli: repo QUARANTINED — " + reason
}

// FinishAudit runs after a fetch was served: it enqueues the fail-open-once scan
// the admission owed (if any) and records the access. Best-effort: audit-store
// errors are logged, never surfaced to the client.
func (g *Gatekeeper) FinishAudit(ctx context.Context, a Access) {
	if a.Scan != nil && g.enqueuer != nil {
		g.enqueuer.Enqueue(*a.Scan)
	}
	if a.RepoID == 0 {
		return // repo wasn't recorded; nothing to attribute the event to
	}
	// fetch_records = off (§5.9): nothing about the person is kept.
	if g.fetchRecords != nil && g.fetchRecords() == settings.FetchRecordsOff {
		a.UserID, a.SourceIP = 0, ""
	}
	if err := g.store.InsertAccessEvent(ctx, a); err != nil {
		g.log.Error("audit insert failed", "repo_id", a.RepoID, "err", err)
	}
	g.recordFetch(ctx, a)
}

// recordFetch stores what the fetch took. Best-effort like the audit: a
// failure costs attribution, never the fetch.
func (g *Gatekeeper) recordFetch(ctx context.Context, a Access) {
	if g.fetches == nil || a.Wants == nil || (a.UserID == 0 && a.SourceIP == "") {
		return // nothing to record, or nobody to record it for
	}
	if g.fetchRecords != nil && g.fetchRecords() == settings.FetchRecordsOff {
		return
	}
	tips, err := g.tips(ctx, a.RepoPath)
	if err != nil {
		g.log.Warn("fetch record: served refs unreadable", "repo_id", a.RepoID, "err", err)
		return
	}
	items := fetchedItems(*a.Wants, tips)
	if len(items) == 0 {
		return
	}
	f := Fetch{RepoID: a.RepoID, UserID: a.UserID, Items: items}
	if a.UserID == 0 {
		f.SourceIP = a.SourceIP
	}
	if err := g.fetches.RecordFetch(ctx, f); err != nil {
		g.log.Error("fetch record failed", "repo_id", a.RepoID, "err", err)
	}
}
