// Package store holds persistence backends behind the core.Store seam. Mem is an
// in-memory backend used as the default until a persistent one is wired, and as
// a test double. SQLite (local) and Postgres (production "extension") backends
// live alongside it and satisfy the same interface.
package store

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/totp"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// Mem is a thread-safe, non-persistent core.Store. Audit data is lost on restart.
type Mem struct {
	ownChecks  map[int64][]core.OwnCheck // own-CVE checks by repo (§8.10)
	mu         sync.Mutex
	managed    map[string]map[string]string // kind -> key -> managed_by (§5.10)
	repos      map[string]int64             // upstream_url -> id
	paths      map[int64]string             // repo_id -> mirror_path
	deleted    map[int64]bool               // repo_id -> tombstoned (#24, removal requested)
	next       int64
	nextScan   int64
	scans      []memScan // completed scans, oldest first (#37 backfill)
	events     []core.Access
	eventAt    []time.Time // when each of events was recorded
	fetched    map[memFetchKey]*core.FetchedCommit
	fetchOrder []memFetchKey
	fetchSeq   int64
	verdicts   map[int64][]memVerdict     // repo_id -> verdicts, newest last
	findings   map[int64][]memFinding     // repo_id -> findings
	overrides  map[int64][]core.Override  // repo_id -> overrides (one per ref+key)
	blocks     map[int64][]memManualBlock // repo_id -> manual blocks, newest last

	users     map[int64]auth.Account // user_id -> account (identity, email, password)
	links     map[string]memLink     // account link token_hash -> link
	extIDs    map[string]int64       // provider+NUL+subject -> user_id
	extLogin  map[string]time.Time   // provider+NUL+subject -> last IdP sign-in (§5.4)
	extNotice map[string]time.Time   // provider+NUL+subject -> window notice mailed (§5.4)
	ssoMarks  map[int64]oidc.SSOMark // user_id -> admin's SSO conversion mark
	sshKeys   map[string]int64       // fingerprint -> user_id
	keyMeta   map[string]memSSHKey   // fingerprint -> id, pubkey, added (§5.6)
	userMeta  map[int64]memUserMeta  // user_id -> description, created (§5.6)
	nextKey   int64
	tokens    map[string]*memToken // token_hash -> token
	nextTok   int64
	nextUser  int64
	totp      map[int64]totp.Record   // user_id -> TOTP (§5.5)
	recovery  map[int64][]memRecovery // user_id -> recovery codes

	webSessions    map[int64]memWebSession // browser sessions (§5.1, #7), see mem_websessions.go
	nextWebSession int64

	// Deep lane (SBOM / CVE) — spec §8.5, triage/notify §6d.
	vulns         map[string]int64 // "source|source_id" -> vuln id
	vulnByID      map[int64]memVuln
	comps         map[string]int64 // "repo|tip|purl" -> component id
	compByID      map[int64]memComp
	matches       map[string]int64 // "comp|vuln" -> match id
	matchByID     map[int64]memMatch
	triageByMatch map[int64]int64     // match id -> triage id
	triageByID    map[int64]memTriage // triage id -> row
	notified      map[int64]bool      // verdict id -> already notified
	nextVuln      int64
	nextComp      int64
	nextMatch     int64
	nextTriage    int64
	nextVerdict   int64

	// Staged refresh (spec §8.9), see mem_refresh.go.
	refresh       map[int64]*memRepoRefresh // repo_id -> refresh bookkeeping
	refUpdates    []core.RefUpdate          // ascending id
	nextRefUpdate int64

	// Webhooks (spec §5.2), see mem_webhooks.go.
	webhooks *memWebhooks
	ai       *memAI
	aiw      *memAIWaive
	tm       *memTeams  // teams and repo rules (§5.7), see mem_teams.go
	acks     []core.Ack // secret acknowledgements (triage)
	nextAck  int64
	nextOvr  int64

	settings map[string]settings.Row // runtime settings (§5.3), see mem_settings.go

	oidc     map[int64]oidc.Provider // sign-in providers (§5.4), see mem_oidc.go
	nextOIDC int64
}

// memScan is a completed scan: a RANGE scan has expr (empty = whole history),
// a TREE scan has the tip it covered.
type memScan struct {
	id                  int64
	repoID              int64
	scanner, kind, expr string
	tip                 string
}

type memVuln struct{ source, sourceID, severity, summary string }
type memComp struct {
	repoID    int64
	ref, purl string
	scope     string // "" = scanned before §8.10
}
type memMatch struct {
	compID, vulnID         int64
	toolSeverity, fixedVer string
	scanner                string
}
type memTriage struct {
	repoID         int64
	ref, status    string
	matchID        int64
	reviewer, note string
}

// memVerdict mirrors a row of the verdicts table (spec §9). ref == "" is a
// repo-wide verdict (SQL NULL).
type memVerdict struct {
	id       int64
	ref      string
	decision string
	reason   string
}

type memFinding struct {
	ref string
	f   verdict.Finding
}

// memManualBlock mirrors a manual_blocks row (verdict-provenance Option B). ref
// "" is a repo-wide block; newest row per ref is the current state.
type memManualBlock struct {
	ref    string
	active bool
	reason string
}

func NewMem() *Mem {
	return &Mem{
		repos:         make(map[string]int64),
		paths:         make(map[int64]string),
		deleted:       make(map[int64]bool),
		verdicts:      make(map[int64][]memVerdict),
		findings:      make(map[int64][]memFinding),
		overrides:     make(map[int64][]core.Override),
		blocks:        make(map[int64][]memManualBlock),
		users:         make(map[int64]auth.Account),
		links:         make(map[string]memLink),
		extIDs:        make(map[string]int64),
		extLogin:      make(map[string]time.Time),
		extNotice:     make(map[string]time.Time),
		ssoMarks:      make(map[int64]oidc.SSOMark),
		sshKeys:       make(map[string]int64),
		keyMeta:       make(map[string]memSSHKey),
		userMeta:      make(map[int64]memUserMeta),
		tokens:        make(map[string]*memToken),
		totp:          make(map[int64]totp.Record),
		recovery:      make(map[int64][]memRecovery),
		vulns:         make(map[string]int64),
		vulnByID:      make(map[int64]memVuln),
		comps:         make(map[string]int64),
		compByID:      make(map[int64]memComp),
		matches:       make(map[string]int64),
		matchByID:     make(map[int64]memMatch),
		triageByMatch: make(map[int64]int64),
		triageByID:    make(map[int64]memTriage),
		notified:      make(map[int64]bool),
		refresh:       make(map[int64]*memRepoRefresh),
	}
}

func (m *Mem) UpsertRepo(_ context.Context, upstreamURL, mirrorPath string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, ok := m.repos[upstreamURL]; ok {
		m.paths[id] = mirrorPath
		return id, nil
	}
	m.next++
	m.repos[upstreamURL] = m.next
	m.paths[m.next] = mirrorPath
	m.refreshOf(m.next) // first_seen
	return m.next, nil
}

func (m *Mem) InsertAccessEvent(_ context.Context, a core.Access) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, a)
	m.eventAt = append(m.eventAt, time.Now())
	if _, ok := m.paths[a.RepoID]; ok {
		m.refreshOf(a.RepoID).lastPulled = time.Now()
	}
	return nil
}

// SetVerdict records a verdict, most-recent-wins (appends). A repo-wide verdict
// uses ref == "". Test/seed helper — the real writer is the scan pipeline.
func (m *Mem) SetVerdict(repoID int64, ref, decision, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextVerdict++
	m.verdicts[repoID] = append(m.verdicts[repoID], memVerdict{id: m.nextVerdict, ref: ref, decision: decision, reason: reason})
}

// ResolveVerdict applies the most-specific-wins resolver (spec §6.3) over the
// recorded verdicts: the newest row per ref is current; a current repo-wide
// (ref "") QUARANTINED blocks the whole repo, and each current per-ref
// QUARANTINED is a hidden ref.
func (m *Mem) ResolveVerdict(_ context.Context, repoID int64) (core.Verdict, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// Newest row per ref wins (iterate newest-first, keep first seen per ref).
	current := make(map[string]memVerdict)
	rows := m.verdicts[repoID]
	for i := len(rows) - 1; i >= 0; i-- {
		if _, seen := current[rows[i].ref]; !seen {
			current[rows[i].ref] = rows[i]
		}
	}

	var v core.Verdict
	for ref, row := range current {
		if row.decision != "QUARANTINED" {
			continue
		}
		if ref == "" {
			v.RepoBlocked = true
			v.Reason = row.reason
		} else {
			v.HiddenRefs = append(v.HiddenRefs, ref)
		}
	}
	sort.Strings(v.HiddenRefs) // deterministic for tests/reconcile
	return v, nil
}

// InsertVerdict is the real writer (scan worker / recompute); appends most-recent.
func (m *Mem) InsertVerdict(_ context.Context, repoID int64, ref, decision, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextVerdict++
	m.verdicts[repoID] = append(m.verdicts[repoID], memVerdict{id: m.nextVerdict, ref: ref, decision: decision, reason: reason})
	return nil
}

// CurrentDecision returns the newest verdict decision for (repo, ref), or "".
func (m *Mem) CurrentDecision(_ context.Context, repoID int64, ref string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := m.verdicts[repoID]
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].ref == ref {
			return rows[i].decision, nil
		}
	}
	return "", nil
}

// --- Stage 4: scan results, verdict recompute inputs, reconcile inputs ---

func (m *Mem) ListRepos(_ context.Context) ([]core.RepoInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	upstream := make(map[int64]string, len(m.repos))
	for url, id := range m.repos {
		upstream[id] = url
	}
	out := make([]core.RepoInfo, 0, len(m.paths))
	for id, path := range m.paths {
		if m.deleted[id] { // tombstoned repos (#24) drop from the list immediately
			continue
		}
		out = append(out, core.RepoInfo{ID: id, UpstreamURL: upstream[id], MirrorPath: path})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// --- #24: repo removal (transient tombstone) ---

// LookupRepo resolves a repo by URL for the gate's pre-ensure tombstone check.
func (m *Mem) LookupRepo(_ context.Context, upstreamURL string) (id int64, deleted bool, found bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, found = m.repos[upstreamURL]
	if !found {
		return 0, false, false, nil
	}
	return id, m.deleted[id], true, nil
}

// MarkRepoDeleted records removal intent (web writes; reconciler prunes).
func (m *Mem) MarkRepoDeleted(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.paths[id]; ok {
		m.deleted[id] = true
	}
	return nil
}

// DeletedRepos lists tombstoned repos awaiting prune by the reconciler.
func (m *Mem) DeletedRepos(_ context.Context) ([]core.RepoInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	upstream := make(map[int64]string, len(m.repos))
	for url, id := range m.repos {
		upstream[id] = url
	}
	var out []core.RepoInfo
	for id := range m.deleted {
		if path, ok := m.paths[id]; ok {
			out = append(out, core.RepoInfo{ID: id, UpstreamURL: upstream[id], MirrorPath: path})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// DeleteRepo hard-deletes a repo and its children (mem cascade mirrors the FK).
func (m *Mem) DeleteRepo(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for url, rid := range m.repos {
		if rid == id {
			delete(m.repos, url)
			break
		}
	}
	delete(m.paths, id)
	delete(m.deleted, id)
	delete(m.verdicts, id)
	delete(m.findings, id)
	delete(m.overrides, id)
	delete(m.blocks, id)
	delete(m.refresh, id)
	if m.aiw != nil {
		delete(m.aiw.blocks, id)
		kept := m.aiw.waivers[:0]
		for _, w := range m.aiw.waivers {
			if w.RepoID != id {
				kept = append(kept, w)
			}
		}
		m.aiw.waivers = kept
	}
	if m.ai != nil {
		for rid, r := range m.ai.reviews {
			if r.RepoID == id {
				delete(m.ai.reviews, rid)
			}
		}
	}
	kept := m.refUpdates[:0]
	for _, u := range m.refUpdates {
		if u.RepoID != id {
			kept = append(kept, u)
		}
	}
	m.refUpdates = kept
	return nil
}

func (m *Mem) RepoByID(_ context.Context, id int64) (core.RepoInfo, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	path, ok := m.paths[id]
	if !ok {
		return core.RepoInfo{}, false, nil
	}
	var upstream string
	for url, rid := range m.repos {
		if rid == id {
			upstream = url
			break
		}
	}
	return core.RepoInfo{ID: id, UpstreamURL: upstream, MirrorPath: path}, true, nil
}

func (m *Mem) InsertScan(_ context.Context, repoID int64, scanner, scopeKind, scopeExpr string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextScan++
	m.scans = append(m.scans, memScan{id: m.nextScan, repoID: repoID, scanner: scanner, kind: scopeKind, expr: scopeExpr})
	return m.nextScan, nil
}

func (m *Mem) InsertFinding(_ context.Context, _, repoID int64, ref string, f verdict.Finding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.findings[repoID] = append(m.findings[repoID], memFinding{ref: ref, f: f})
	return nil
}

// ReplaceFindings swaps the repo's findings of scanner under one lock (#59).
func (m *Mem) ReplaceFindings(_ context.Context, repoID, _ int64, scanner string, fs []verdict.RefFinding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.findings[repoID][:0:0]
	for _, mf := range m.findings[repoID] {
		if mf.f.Scanner != scanner {
			kept = append(kept, mf)
		}
	}
	for _, rf := range fs {
		kept = append(kept, memFinding{ref: rf.Ref, f: rf.Finding})
	}
	m.findings[repoID] = kept
	return nil
}

func (m *Mem) FindingsForRef(_ context.Context, repoID int64, ref string) ([]verdict.Finding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []verdict.Finding
	for _, mf := range m.findings[repoID] {
		if mf.ref == ref {
			out = append(out, mf.f)
		}
	}
	return out, nil
}

func (m *Mem) AffectedRefs(_ context.Context, repoID int64) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, mf := range m.findings[repoID] {
		if mf.ref != "" && !seen[mf.ref] {
			seen[mf.ref] = true
			out = append(out, mf.ref)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (m *Mem) OverriddenFingerprints(_ context.Context, repoID int64, ref string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, o := range m.overrides[repoID] {
		if o.Ref == "" || o.Ref == ref { // repo-wide or ref-scoped (spec §6.7)
			out = append(out, o.Fingerprint)
		}
	}
	return out, nil
}

// InsertManualBlock records a human block/lift (verdict-provenance Option B),
// most-recent-wins (appends). ref "" is repo-wide. The real writer is the future
// web API; this is also the test seam.
func (m *Mem) InsertManualBlock(_ context.Context, repoID int64, ref string, active bool, reason, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.blocks[repoID] = append(m.blocks[repoID], memManualBlock{ref: ref, active: active, reason: reason})
	return nil
}

// ActiveManualBlock returns the newest manual-block state for (repo, ref).
func (m *Mem) ActiveManualBlock(_ context.Context, repoID int64, ref string) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := m.blocks[repoID]
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].ref == ref {
			return rows[i].active, rows[i].reason, nil
		}
	}
	return false, "", nil
}

// ManualBlockRefs returns every ref (incl. "" for repo-wide) that has any
// manual-block row, so recompute revisits a lifted ref to clear its verdict.
func (m *Mem) ManualBlockRefs(_ context.Context, repoID int64) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, b := range m.blocks[repoID] {
		if !seen[b.ref] {
			seen[b.ref] = true
			out = append(out, b.ref)
		}
	}
	sort.Strings(out)
	return out, nil
}

// --- Stage 6a: identity & access (auth.Store) ---

// InsertUser creates a user and returns its id (seed/web writer).
func (m *Mem) InsertUser(ctx context.Context, name string, role auth.Role, kind auth.Kind) (int64, error) {
	return m.CreateUser(ctx, auth.NewUser{Name: name, Role: role, Kind: kind})
}

// CreateUser creates a user, enforcing the same uniqueness as the schema:
// email case-insensitively, name among robots.
func (m *Mem) CreateUser(_ context.Context, u auth.NewUser) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.users {
		if u.Email != "" && strings.EqualFold(a.Email, u.Email) {
			return 0, fmt.Errorf("email %q already in use", u.Email)
		}
		if u.Kind == auth.KindRobot && a.Kind == auth.KindRobot && a.Login == u.Name {
			return 0, fmt.Errorf("robot name %q already in use", u.Name)
		}
	}
	src := u.Source
	if src == "" {
		src = auth.SourceLocal
	}
	m.nextUser++
	m.userMeta[m.nextUser] = memUserMeta{description: u.Description, created: time.Now()}
	m.users[m.nextUser] = auth.Account{
		Identity: auth.Identity{UserID: m.nextUser, Login: auth.DisplayName(u.Name, u.Email), Email: u.Email, Role: u.Role, Kind: u.Kind},
		Name:     u.Name, Email: u.Email, Source: src,
	}
	return m.nextUser, nil
}

// InsertSSHKey registers an SSH public key (by fingerprint) for a user.
func (m *Mem) InsertSSHKey(_ context.Context, userID int64, fingerprint, pubkey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.sshKeys[fingerprint]; dup {
		return fmt.Errorf("key %s already registered", fingerprint)
	}
	m.nextKey++
	m.keyMeta[fingerprint] = memSSHKey{id: m.nextKey, pubkey: pubkey, added: time.Now()}
	m.sshKeys[fingerprint] = userID
	return nil
}

// InsertToken registers a hashed HTTP token for a user (scopes git+api, the
// pre-§5.1 default).
func (m *Mem) InsertToken(ctx context.Context, userID int64, tokenHash string) error {
	_, err := m.CreateToken(ctx, auth.NewToken{UserID: userID, Hash: tokenHash, Scopes: []auth.Scope{auth.ScopeGit, auth.ScopeAPI}})
	return err
}

func (m *Mem) UserByFingerprint(_ context.Context, fingerprint string) (auth.Identity, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uid, ok := m.sshKeys[fingerprint]
	if !ok {
		return auth.Identity{}, false, nil
	}
	a, ok := m.users[uid]
	if a.Disabled != "" {
		return auth.Identity{}, false, nil
	}
	return a.Identity, ok, nil
}

func (m *Mem) UserByTokenHash(_ context.Context, tokenHash string) (auth.Identity, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[tokenHash]
	if !ok || !t.info.Live(time.Now()) {
		return auth.Identity{}, false, nil
	}
	a, ok := m.users[t.userID]
	if !ok || a.Disabled != "" {
		return auth.Identity{}, false, nil
	}
	id := a.Identity
	id.TokenID, id.Scopes = t.info.ID, append([]auth.Scope(nil), t.info.Scopes...)
	return id, true, nil
}

// UserByID resolves a user id to its current identity (session re-resolve).
func (m *Mem) UserByID(_ context.Context, userID int64) (auth.Identity, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.users[userID]
	return a.Identity, ok, nil
}

// ListUsers returns all users, id-ordered (admin views).
func (m *Mem) ListUsers(_ context.Context) ([]auth.Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]auth.Identity, 0, len(m.users))
	for _, a := range m.users {
		out = append(out, a.Identity)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out, nil
}

// --- Stage 6c: deep lane (SBOM / CVE) ---

func (m *Mem) InsertTreeScan(_ context.Context, repoID int64, scanner, _, tip string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextScan++
	m.scans = append(m.scans, memScan{id: m.nextScan, repoID: repoID, scanner: scanner, kind: "TREE", tip: tip})
	return m.nextScan, nil
}

// ReposMissingFullScan: see the pg store (#37).
func (m *Mem) ReposMissingFullScan(ctx context.Context, scanner string) ([]core.RepoInfo, error) {
	repos, _ := m.ListRepos(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	full := map[int64]bool{}
	for _, sc := range m.scans {
		if sc.scanner == scanner && sc.kind == "RANGE" && sc.expr == "" {
			full[sc.repoID] = true
		}
	}
	out := repos[:0]
	for _, r := range repos {
		if !full[r.ID] {
			out = append(out, r)
		}
	}
	return out, nil
}

// LatestTreeScanTips: see the pg store (#37).
func (m *Mem) LatestTreeScanTips(ctx context.Context, scanner string) (map[int64]string, error) {
	repos, _ := m.ListRepos(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	live := map[int64]bool{}
	for _, r := range repos {
		live[r.ID] = true
	}
	out := map[int64]string{}
	for _, sc := range m.scans { // oldest first: the newest wins
		if live[sc.repoID] && sc.scanner == scanner && sc.kind == "TREE" {
			out[sc.repoID] = sc.tip
		}
	}
	return out, nil
}

func (m *Mem) UpsertVulnerability(_ context.Context, source, sourceID string, _ []string, _, severity, _, summary string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := source + "|" + sourceID
	id, ok := m.vulns[key]
	if !ok {
		m.nextVuln++
		id = m.nextVuln
		m.vulns[key] = id
	}
	m.vulnByID[id] = memVuln{source: source, sourceID: sourceID, severity: severity, summary: summary}
	return id, nil
}

func (m *Mem) UpsertComponent(_ context.Context, repoID int64, ref, tip, purl, scope string, _ int64) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := fmt.Sprintf("%d|%s|%s", repoID, tip, purl)
	id, ok := m.comps[key]
	if !ok {
		m.nextComp++
		id = m.nextComp
		m.comps[key] = id
	}
	m.compByID[id] = memComp{repoID: repoID, ref: ref, purl: purl, scope: scope}
	return id, nil
}

// SettleComponentScopes marks the repo's unclassified components unknown (§8.10).
func (m *Mem) SettleComponentScopes(_ context.Context, repoID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, c := range m.compByID {
		if c.repoID == repoID && c.scope == "" {
			c.scope = core.ScopeUnknown
			m.compByID[id] = c
		}
	}
	return nil
}

// ReposWithUnscopedComponents are live repos with components from before §8.10.
func (m *Mem) ReposWithUnscopedComponents(ctx context.Context) ([]int64, error) {
	repos, _ := m.ListRepos(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []int64
	for _, r := range repos {
		for _, c := range m.compByID {
			if c.repoID == r.ID && c.scope == "" {
				out = append(out, r.ID)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// scopeOr is a component's scope, unknown when it has none (§8.10).
func scopeOr(c memComp) string {
	if c.scope == "" {
		return core.ScopeUnknown
	}
	return c.scope
}

func (m *Mem) UpsertVulnMatch(_ context.Context, componentID, vulnID, _ int64, scanner, toolSeverity, fixedVersion string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := fmt.Sprintf("%d|%d", componentID, vulnID)
	id, ok := m.matches[key]
	if !ok {
		m.nextMatch++
		id = m.nextMatch
		m.matches[key] = id
	}
	m.matchByID[id] = memMatch{compID: componentID, vulnID: vulnID, toolSeverity: toolSeverity, fixedVer: fixedVersion, scanner: scanner}
	return id, nil
}

func (m *Mem) OpenTriage(_ context.Context, repoID int64, ref string, matchID int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.triageByMatch[matchID]; ok {
		return false, nil // already opened
	}
	m.nextTriage++
	m.triageByMatch[matchID] = m.nextTriage
	m.triageByID[m.nextTriage] = memTriage{repoID: repoID, ref: ref, status: "PENDING", matchID: matchID}
	return true, nil
}

func (m *Mem) VulnMatchesForRepo(_ context.Context, repoID int64) ([]core.VulnMatch, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.VulnMatch
	for mid, mm := range m.matchByID {
		comp, ok := m.compByID[mm.compID]
		if !ok || comp.repoID != repoID {
			continue
		}
		v := m.vulnByID[mm.vulnID]
		status := "PENDING"
		var triageID int64
		if tid, ok := m.triageByMatch[mid]; ok {
			triageID = tid
			status = m.triageByID[tid].status
		}
		out = append(out, core.VulnMatch{
			TriageID: triageID, Ref: comp.ref, PURL: comp.purl, Source: v.source, SourceID: v.sourceID,
			Severity: v.severity, Summary: v.summary,
			ToolSeverity: mm.toolSeverity, FixedVersion: mm.fixedVer, TriageStatus: status, Scope: scopeOr(comp),
			Scanner: mm.scanner,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SourceID < out[j].SourceID })
	return out, nil
}

// --- Stage 6d: triage + notify ---

func (m *Mem) ListPendingTriage(_ context.Context) ([]core.TriageItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []core.TriageItem
	for tid, tr := range m.triageByID {
		if tr.status != "PENDING" {
			continue
		}
		mm := m.matchByID[tr.matchID]
		v := m.vulnByID[mm.vulnID]
		out = append(out, core.TriageItem{
			TriageID: tid, RepoID: tr.repoID, Repo: m.paths[tr.repoID],
			Ref: tr.ref, PURL: m.compByID[mm.compID].purl, SourceID: v.sourceID, Severity: v.severity,
			Scope: scopeOr(m.compByID[mm.compID]),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TriageID > out[j].TriageID })
	return out, nil
}

func (m *Mem) TriageByID(_ context.Context, triageID int64) (int64, string, string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tr, ok := m.triageByID[triageID]
	if !ok {
		return 0, "", "", false, nil
	}
	sourceID := m.vulnByID[m.matchByID[tr.matchID].vulnID].sourceID
	return tr.repoID, tr.ref, sourceID, true, nil
}

func (m *Mem) SetTriageStatus(_ context.Context, triageID int64, status, reviewer, note string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tr, ok := m.triageByID[triageID]; ok {
		tr.status = status
		tr.reviewer = reviewer
		tr.note = note
		m.triageByID[triageID] = tr
	}
	return nil
}

func (m *Mem) RecipientsForRepo(_ context.Context, repoID int64) ([]core.Recipient, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[int64]bool{}
	var out []core.Recipient
	for _, e := range m.events {
		if e.RepoID != repoID || e.UserID == 0 || seen[e.UserID] {
			continue
		}
		seen[e.UserID] = true
		out = append(out, core.Recipient{UserID: e.UserID, Login: m.users[e.UserID].Login, Email: m.users[e.UserID].Email})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out, nil
}

// NotificationPending: the newest quarantine of (repo, ref) is not notified yet.
func (m *Mem) NotificationPending(_ context.Context, repoID int64, ref string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rows := m.verdicts[repoID]
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].ref == ref && rows[i].decision == "QUARANTINED" {
			return !m.notified[rows[i].id], nil
		}
	}
	return false, nil
}

func (m *Mem) RecordNotificationForLatestVerdict(_ context.Context, repoID int64, ref string, _ []int64, _ string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Newest QUARANTINED verdict row for (repo, ref) — mirrors the SQL subquery.
	var vid int64
	rows := m.verdicts[repoID]
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].ref == ref && rows[i].decision == "QUARANTINED" {
			vid = rows[i].id
			break
		}
	}
	if vid == 0 || m.notified[vid] {
		return false, nil
	}
	m.notified[vid] = true
	return true, nil
}

// DeleteAccessEventsBefore deletes access events recorded before t (the
// retention sweep, spec §5.9).
func (m *Mem) DeleteAccessEventsBefore(_ context.Context, t time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	keep, keepAt := m.events[:0], m.eventAt[:0]
	for i, e := range m.events {
		if m.eventAt[i].Before(t) {
			n++
			continue
		}
		keep, keepAt = append(keep, e), append(keepAt, m.eventAt[i])
	}
	m.events, m.eventAt = keep, keepAt
	return n, nil
}

// Events returns a copy of the recorded access events (for tests/inspection).
func (m *Mem) Events() []core.Access {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]core.Access(nil), m.events...)
}

// RepoID returns the id assigned to an upstream URL, if recorded (for tests).
func (m *Mem) RepoID(upstreamURL string) (int64, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.repos[upstreamURL]
	return id, ok
}

// RepoCount returns how many distinct repos have been recorded.
func (m *Mem) RepoCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.repos)
}

// Ping always succeeds: the in-memory store has nothing to reach.
func (m *Mem) Ping(context.Context) error { return nil }

// ReplaceOwnCVEChecks stores the repo's last own-CVE check (§8.10).
func (m *Mem) ReplaceOwnCVEChecks(_ context.Context, repoID int64, checks []core.OwnCheck) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ownChecks == nil {
		m.ownChecks = map[int64][]core.OwnCheck{}
	}
	now := time.Now()
	out := make([]core.OwnCheck, len(checks))
	for i, c := range checks {
		if c.CheckedAt.IsZero() {
			c.CheckedAt = now
		}
		out[i] = c
	}
	m.ownChecks[repoID] = out
	return nil
}

// OwnCVEChecks is the repo's last own-CVE check, in display order.
func (m *Mem) OwnCVEChecks(_ context.Context, repoID int64) ([]core.OwnCheck, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.ownChecks[repoID]), nil
}

// ReposWithoutOwnCheck are live repos never checked for own CVEs.
func (m *Mem) ReposWithoutOwnCheck(ctx context.Context) ([]int64, error) {
	repos, _ := m.ListRepos(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []int64
	for _, r := range repos {
		if len(m.ownChecks[r.ID]) == 0 {
			out = append(out, r.ID)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}
