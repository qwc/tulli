package scan

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
)

// Trivy is the deep-lane SBOM/CVE scanner (spec §8.5–8.6). It scans a
// materialised tree (a worktree exported from a ref tip) and reports each
// vulnerability matched to a package. These findings NEVER gate — they populate
// the vuln tables and the triage queue (§6.6). Every hit is a triage item, so
// severity here is informational, not a block trigger.
type Trivy struct {
	// runFn executes trivy over a worktree and returns its JSON report.
	// Injectable so the parser and worker are tested without the binary.
	runFn func(ctx context.Context, worktree string) ([]byte, error)
	// sbomFn runs `trivy sbom` over a CycloneDX file (own CVEs, §8.10).
	sbomFn func(ctx context.Context, sbomPath string) ([]byte, error)
	// dbFn downloads a fresh vulnerability DB into the cache (RefreshDB).
	dbFn func(ctx context.Context) error

	// Scans always run offline (--skip-db-update) against the cached DB; the
	// refresh replaces that DB. Scans share the read lock, a refresh takes the
	// write lock, so no scan ever sees a half-written DB.
	dbMu sync.RWMutex
	// afterDB runs after every successful DB refresh: new advisories may
	// hit packages already known (the own-CVE re-check, §8.10).
	afterDB func(ctx context.Context)
}

// OnDBRefreshed sets what runs after every successful DB refresh.
func (t *Trivy) OnDBRefreshed(f func(ctx context.Context)) *Trivy {
	t.afterDB = f
	return t
}

func NewTrivy() *Trivy {
	return &Trivy{runFn: runTrivy, sbomFn: runTrivySBOM, dbFn: runTrivyDBDownload}
}

func (t *Trivy) Name() string { return "trivy" }

func (t *Trivy) Descriptor() Descriptor {
	return Descriptor{Attribution: Component, Lane: Deep, Triggers: []Trigger{OnUpdate, OnTimer, Manual}}
}

func (t *Trivy) ScanTree(ctx context.Context, scope ScanScope) (DeepResult, error) {
	if scope.Worktree == "" {
		return DeepResult{}, fmt.Errorf("trivy: empty worktree scope")
	}
	t.dbMu.RLock()
	out, err := t.runFn(ctx, scope.Worktree)
	t.dbMu.RUnlock()
	if err != nil {
		return DeepResult{}, err
	}
	return parseTrivy(out)
}

// RefreshDB downloads the current vulnerability DB (#9, #33). The image ships a
// DB pre-warmed at build time; a long-running instance must refresh it, or new
// advisories never match. A failed download keeps the old DB (trivy only
// replaces it after a complete download), so scanning goes on.
func (t *Trivy) RefreshDB(ctx context.Context) error {
	t.dbMu.Lock()
	defer t.dbMu.Unlock()
	return t.dbFn(ctx)
}

// RunDBRefresh refreshes the DB once right away, then every interval, until ctx
// is cancelled. Failures are logged and retried on the next tick.
func (t *Trivy) RunDBRefresh(ctx context.Context, interval time.Duration, log *slog.Logger) {
	refresh := func() {
		start := time.Now()
		if err := t.RefreshDB(ctx); err != nil {
			if ctx.Err() == nil {
				log.Warn("trivy DB refresh failed; scanning continues with the previous DB", "err", err)
			}
			return
		}
		log.Info("trivy DB refreshed", "dur", time.Since(start).Round(time.Second).String())
		if t.afterDB != nil {
			t.afterDB(ctx)
		}
	}
	refresh()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			refresh()
		}
	}
}

// runTrivyDBDownload fetches the vulnerability DB into trivy's cache dir
// (TRIVY_CACHE_DIR; the DB source can be overridden with TRIVY_DB_REPOSITORY).
func runTrivyDBDownload(ctx context.Context) error {
	if _, err := exec.LookPath("trivy"); err != nil {
		return fmt.Errorf("trivy not installed: %w", err)
	}
	cmd := exec.CommandContext(ctx, "trivy", "image", "--download-db-only", "--quiet")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("trivy --download-db-only: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// trivyReport is the subset of `trivy fs --format json` we consume.
type trivyReport struct {
	Results []struct {
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
			DataSource       *struct {
				ID   string `json:"ID"`
				Name string `json:"Name"`
			} `json:"DataSource"`
			CVSS map[string]struct {
				V3Vector string `json:"V3Vector"`
			} `json:"CVSS"`
			References    []string `json:"References"`
			PkgID         string   `json:"PkgID"`
			PkgIdentifier struct {
				PURL   string `json:"PURL"`
				UID    string `json:"UID"`
				BOMRef string `json:"BOMRef"` // set when the input was an SBOM
			} `json:"PkgIdentifier"`
		} `json:"Vulnerabilities"`
		// Packages is the full package list (--list-all-pkgs); it carries the
		// relationship the vulnerabilities lack (§8.10).
		Packages []struct {
			ID           string `json:"ID"`
			Relationship string `json:"Relationship"`
			Identifier   struct {
				UID string `json:"UID"`
			} `json:"Identifier"`
		} `json:"Packages"`
	} `json:"Results"`
}

func parseTrivy(data []byte) (DeepResult, error) {
	if len(data) == 0 {
		return DeepResult{}, nil
	}
	var rep trivyReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return DeepResult{}, fmt.Errorf("parse trivy report: %w", err)
	}
	var out DeepResult
	for _, r := range rep.Results {
		// A vulnerability names its package by UID (and ID); the package
		// list tells whether the project names it itself.
		rel := map[string]string{}
		for _, p := range r.Packages {
			if p.Identifier.UID != "" {
				rel["uid:"+p.Identifier.UID] = p.Relationship
			}
			if p.ID != "" {
				rel["id:"+p.ID] = p.Relationship
			}
		}
		for _, v := range r.Vulnerabilities {
			relation, ok := rel["uid:"+v.PkgIdentifier.UID]
			if !ok || v.PkgIdentifier.UID == "" {
				relation = rel["id:"+v.PkgID]
			}
			purl := v.PkgIdentifier.PURL
			if purl == "" { // fall back to a synthetic purl so components are still keyable
				purl = "pkg:generic/" + v.PkgName + "@" + v.InstalledVersion
			}
			out.Matches = append(out.Matches, Match{
				Package: Package{PURL: purl, Name: v.PkgName, Version: v.InstalledVersion, Scope: trivyScope(relation),
					bomRef: v.PkgIdentifier.BOMRef},
				Vuln: Vulnerability{
					Source:     trivySource(v.VulnerabilityID),
					SourceID:   v.VulnerabilityID,
					Kind:       "CVE",
					Severity:   mapTrivySeverity(v.Severity),
					CVSSVector: trivyVector(v.CVSS),
					Summary:    v.Title,
				},
				ToolSeverity: v.Severity,
				FixedVersion: v.FixedVersion,
			})
		}
	}
	return out, nil
}

// trivyScope maps trivy's package relationship to a component scope (§8.10).
// The root and workspace packages are the project's own code.
func trivyScope(relationship string) string {
	switch relationship {
	case "direct":
		return core.ScopeDirect
	case "indirect":
		return core.ScopeIndirect
	case "root", "workspace":
		return core.ScopeOwn
	default:
		return core.ScopeUnknown
	}
}

// mapTrivySeverity folds trivy's five levels into our LOW/MEDIUM/HIGH (§8.6).
func mapTrivySeverity(s string) string {
	switch strings.ToUpper(s) {
	case "CRITICAL", "HIGH":
		return "HIGH"
	case "MEDIUM":
		return "MEDIUM"
	default: // LOW, UNKNOWN, ""
		return "LOW"
	}
}

// trivySource derives an advisory database key from the vuln id prefix (OSV
// identity, §8.6): GHSA-/RUSTSEC-/etc. keep their prefix; CVE-* come via NVD.
func trivySource(id string) string {
	switch {
	case strings.HasPrefix(id, "GHSA-"):
		return "ghsa"
	case strings.HasPrefix(id, "RUSTSEC-"):
		return "rustsec"
	case strings.HasPrefix(id, "CVE-"):
		return "nvd"
	default:
		if i := strings.IndexByte(id, '-'); i > 0 {
			return strings.ToLower(id[:i])
		}
		return "unknown"
	}
}

// trivyVector picks a CVSS v3 vector from trivy's per-source CVSS map, if any.
func trivyVector(m map[string]struct {
	V3Vector string `json:"V3Vector"`
}) string {
	for _, c := range m {
		if c.V3Vector != "" {
			return c.V3Vector
		}
	}
	return ""
}

// runTrivy is the production runner: an offline (pre-warmed DB) filesystem scan
// for vulnerabilities, emitting JSON to stdout.
func runTrivy(ctx context.Context, worktree string) ([]byte, error) {
	if _, err := exec.LookPath("trivy"); err != nil {
		return nil, fmt.Errorf("trivy not installed: %w", err)
	}
	cmd := exec.CommandContext(ctx, "trivy", "fs",
		"--quiet", "--format", "json", "--scanners", "vuln", "--list-all-pkgs", "--skip-db-update", worktree)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("trivy fs: %w", err)
	}
	return out, nil
}

// ScanPackages matches the given packages against the vulnerability DB
// (own CVEs, spec §8.10): it writes them into a CycloneDX SBOM and runs
// `trivy sbom` on it, offline like every scan. Each match carries the
// package as given (PURL and scope), whatever form trivy reports it in.
func (t *Trivy) ScanPackages(ctx context.Context, pkgs []Package) (DeepResult, error) {
	if len(pkgs) == 0 {
		return DeepResult{}, nil
	}
	type component struct {
		Type    string `json:"type"`
		BOMRef  string `json:"bom-ref"`
		Group   string `json:"group,omitempty"`
		Name    string `json:"name"`
		Version string `json:"version,omitempty"`
		PURL    string `json:"purl"`
	}
	byRef := map[string]Package{}
	comps := make([]component, 0, len(pkgs))
	for i, p := range pkgs {
		ref := "c" + strconv.Itoa(i)
		byRef[ref] = p
		// trivy matches on the name (checked with 0.72.0: a Go package
		// named by its PURL matches nothing); Maven keeps group apart.
		c := component{Type: "library", BOMRef: ref, Name: cmp.Or(p.Name, p.PURL), Version: p.Version, PURL: p.PURL}
		if group, artifact, ok := strings.Cut(c.Name, ":"); ok && strings.HasPrefix(p.PURL, "pkg:maven/") {
			c.Group, c.Name = group, artifact
		}
		comps = append(comps, c)
	}
	doc, err := json.Marshal(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
		"metadata":   map[string]any{"component": map[string]any{"type": "application", "name": "tulli-own-cve-check", "bom-ref": "root"}},
		"components": comps,
	})
	if err != nil {
		return DeepResult{}, err
	}
	f, err := os.CreateTemp("", "tulli-own-*.cdx.json")
	if err != nil {
		return DeepResult{}, err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(doc); err != nil {
		f.Close()
		return DeepResult{}, err
	}
	if err := f.Close(); err != nil {
		return DeepResult{}, err
	}
	t.dbMu.RLock()
	out, err := t.sbomFn(ctx, f.Name())
	t.dbMu.RUnlock()
	if err != nil {
		return DeepResult{}, err
	}
	res, err := parseTrivy(out)
	if err != nil {
		return DeepResult{}, err
	}
	kept := res.Matches[:0]
	for _, m := range res.Matches {
		p, ok := byRef[m.Package.bomRef]
		if !ok {
			continue // not one of ours
		}
		m.Package = p
		kept = append(kept, m)
	}
	res.Matches = kept
	return res, nil
}

// runTrivySBOM runs `trivy sbom` over a CycloneDX file.
func runTrivySBOM(ctx context.Context, sbomPath string) ([]byte, error) {
	if _, err := exec.LookPath("trivy"); err != nil {
		return nil, fmt.Errorf("trivy not installed: %w", err)
	}
	cmd := exec.CommandContext(ctx, "trivy", "sbom",
		"--quiet", "--format", "json", "--scanners", "vuln", "--skip-db-update", sbomPath)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("trivy sbom: %w", err)
	}
	return out, nil
}
