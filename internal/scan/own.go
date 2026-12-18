package scan

import (
	"cmp"
	"context"
	"log/slog"
	"strings"
	"sync"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/ownpkg"
)

// OwnScannerName names the scans the own-CVE check records. It differs from
// the deep lane's, so the deep backfill (which follows the default-branch
// tip of "trivy" scans) does not see them.
const OwnScannerName = core.OwnCVEScanner

// maxManifestSize caps a manifest read from git: a real one is far smaller.
const maxManifestSize = 1 << 20

// OwnStore is what the own-CVE check persists through: the deep lane's
// tables plus the record of what it checked.
type OwnStore interface {
	InsertTreeScan(ctx context.Context, repoID int64, scanner, ref, tip string) (int64, error)
	UpsertVulnerability(ctx context.Context, source, sourceID string, aliases []string, kind, severity, cvssVector, summary string) (int64, error)
	UpsertComponent(ctx context.Context, repoID int64, ref, tip, purl, scope string, scanID int64) (int64, error)
	UpsertVulnMatch(ctx context.Context, componentID, vulnID, scanID int64, scanner, toolSeverity, fixedVersion string) (int64, error)
	OpenTriage(ctx context.Context, repoID int64, ref string, matchID int64) (bool, error)
	ReplaceOwnCVEChecks(ctx context.Context, repoID int64, checks []core.OwnCheck) error
}

// PackageScanner matches packages against the vulnerability DB without a
// tree (*Trivy.ScanPackages).
type PackageScanner interface {
	ScanPackages(ctx context.Context, pkgs []Package) (DeepResult, error)
}

// TagLister lists a mirror's served tags (internal/git.ListTags).
type TagLister func(ctx context.Context, repoPath string) ([]ownpkg.Tag, error)

// FileReader reads root files at a commit; a missing file is left out
// (internal/git.ReadFiles).
type FileReader func(ctx context.Context, repoPath, commit string, paths []string, maxSize int64) (map[string][]byte, error)

// OwnChecker finds the CVEs of the mirrored project itself (spec §8.10): it
// reads the project's package identity from the root manifests at the
// default branch and the latest release tags, and matches those packages
// against the vulnerability DB. It needs no tree export, so it is cheap
// enough to repeat after every DB refresh.
type OwnChecker struct {
	scanner PackageScanner
	store   OwnStore
	branch  DefaultBrancher
	tags    TagLister
	read    FileReader
	nTags   func() int // own_cve_tags
	triage  TriageNotifier
	log     *slog.Logger
	jobs    chan core.ScanRequest

	mu   sync.Mutex
	busy map[int64]bool
}

func NewOwnChecker(scanner PackageScanner, store OwnStore, branch DefaultBrancher, tags TagLister, read FileReader, nTags func() int, log *slog.Logger) *OwnChecker {
	return &OwnChecker{scanner: scanner, store: store, branch: branch, tags: tags, read: read, nTags: nTags,
		log: log, jobs: make(chan core.ScanRequest, 1024), busy: map[int64]bool{}}
}

// WithTriageNotifier sets who hears about new own CVEs in the queue.
func (c *OwnChecker) WithTriageNotifier(n TriageNotifier) *OwnChecker {
	c.triage = n
	return c
}

// Enqueue implements core.Enqueuer; a repo already queued or running is
// not queued twice. Never blocks.
func (c *OwnChecker) Enqueue(req core.ScanRequest) {
	c.mu.Lock()
	dup := c.busy[req.RepoID]
	c.busy[req.RepoID] = true
	c.mu.Unlock()
	if dup {
		return
	}
	select {
	case c.jobs <- req:
	default:
		go func() { c.jobs <- req }()
	}
}

func (c *OwnChecker) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case req := <-c.jobs:
			// Free the slot first: a trigger during the check asks again.
			c.mu.Lock()
			delete(c.busy, req.RepoID)
			c.mu.Unlock()
			if err := c.Check(ctx, req); err != nil {
				c.log.Error("own CVE check failed", "repo_id", req.RepoID, "err", err)
			}
		}
	}
}

// checkedRef is one ref the check looks at.
type checkedRef struct {
	ref, tip, tag string // tag = short tag name, "" for the branch
}

// Check runs the own-CVE check of one repo now.
func (c *OwnChecker) Check(ctx context.Context, req core.ScanRequest) error {
	ref, tip, err := c.branch(ctx, req.RepoPath)
	if err != nil {
		// An empty upstream: record that, so the backfill does not ask again.
		return c.store.ReplaceOwnCVEChecks(ctx, req.RepoID, []core.OwnCheck{{Note: "empty repository: no default branch"}})
	}
	refs := []checkedRef{{ref: ref, tip: tip}}
	n := 0
	if c.nTags != nil {
		n = c.nTags()
	}
	if n > 0 {
		all, err := c.tags(ctx, req.RepoPath)
		if err != nil {
			return err
		}
		for _, t := range ownpkg.LatestReleases(all, n) {
			refs = append(refs, checkedRef{ref: "refs/tags/" + t.Name, tip: t.Commit, tag: t.Name})
		}
	}

	var checks []core.OwnCheck
	var pkgs []Package
	seen := map[string]bool{}
	for _, r := range refs {
		files, err := c.read(ctx, req.RepoPath, r.tip, ownpkg.Manifests, maxManifestSize)
		if err != nil {
			checks = append(checks, core.OwnCheck{Ref: r.ref, Tip: r.tip, Note: "could not read the manifests: " + err.Error()})
			continue
		}
		ids := ownpkg.Identities(files, r.tag)
		if len(ids) == 0 {
			checks = append(checks, core.OwnCheck{Ref: r.ref, Tip: r.tip, Note: "no package manifest at the root"})
			continue
		}
		for _, id := range ids {
			checks = append(checks, core.OwnCheck{Ref: r.ref, Tip: r.tip, Manifest: id.Manifest,
				PURL: id.PURL, VersionFrom: id.VersionFrom, Note: id.Note})
			if id.PURL != "" && !seen[id.PURL] {
				seen[id.PURL] = true
				pkgs = append(pkgs, Package{PURL: id.PURL, Name: id.Name, Version: id.Version, Scope: core.ScopeOwn})
			}
		}
	}

	res, err := c.scanner.ScanPackages(ctx, pkgs)
	if err != nil {
		return err
	}
	if len(res.Matches) > 0 {
		if err := c.record(ctx, req.RepoID, ref, tip, checks, res); err != nil {
			return err
		}
	}
	if err := c.store.ReplaceOwnCVEChecks(ctx, req.RepoID, checks); err != nil {
		return err
	}
	c.log.Info("own CVE check complete", "repo_id", req.RepoID, "refs", len(refs), "packages", len(pkgs), "matches", len(res.Matches))
	return nil
}

// record stores each match on every checked ref whose identity it hit, and
// opens a triage item per match: own CVEs always reach the queue.
func (c *OwnChecker) record(ctx context.Context, repoID int64, ref, tip string, checks []core.OwnCheck, res DeepResult) error {
	scanID, err := c.store.InsertTreeScan(ctx, repoID, OwnScannerName, ref, tip)
	if err != nil {
		return err
	}
	opened := map[string]map[string]int{} // ref -> severity -> new items
	for _, m := range res.Matches {
		vulnID, err := c.store.UpsertVulnerability(ctx, m.Vuln.Source, m.Vuln.SourceID, m.Vuln.Aliases,
			m.Vuln.Kind, m.Vuln.Severity, m.Vuln.CVSSVector, m.Vuln.Summary)
		if err != nil {
			return err
		}
		for _, ch := range checks {
			if ch.PURL != m.Package.PURL {
				continue
			}
			compID, err := c.store.UpsertComponent(ctx, repoID, ch.Ref, ch.Tip, ch.PURL, core.ScopeOwn, scanID)
			if err != nil {
				return err
			}
			matchID, err := c.store.UpsertVulnMatch(ctx, compID, vulnID, scanID, OwnScannerName, m.ToolSeverity, m.FixedVersion)
			if err != nil {
				return err
			}
			isNew, err := c.store.OpenTriage(ctx, repoID, ch.Ref, matchID)
			if err != nil {
				return err
			}
			if isNew {
				if opened[ch.Ref] == nil {
					opened[ch.Ref] = map[string]int{}
				}
				opened[ch.Ref][strings.ToUpper(cmp.Or(m.Vuln.Severity, m.ToolSeverity, "UNKNOWN"))]++
			}
		}
	}
	if c.triage != nil {
		for r, by := range opened {
			if err := c.triage.TriageFindings(ctx, repoID, r, by); err != nil {
				c.log.Error("triage notification failed", "repo_id", repoID, "err", err)
			}
		}
	}
	return nil
}
