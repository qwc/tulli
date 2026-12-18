package scan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/ownpkg"
	"codeberg.org/qwc/tulli/internal/store"
)

// fakePackages is a PackageScanner with fixed advisories per PURL; it
// records what it was asked.
type fakePackages struct {
	mu    sync.Mutex
	hits  map[string]string // purl -> advisory id
	asked [][]string
}

func (f *fakePackages) ScanPackages(_ context.Context, pkgs []Package) (DeepResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var purls []string
	var res DeepResult
	for _, p := range pkgs {
		purls = append(purls, p.PURL)
		if id, ok := f.hits[p.PURL]; ok {
			res.Matches = append(res.Matches, Match{Package: p,
				Vuln: Vulnerability{Source: "ghsa", SourceID: id, Kind: "CVE", Severity: "HIGH", Summary: id}, FixedVersion: "9.9.9"})
		}
	}
	f.asked = append(f.asked, purls)
	return res, nil
}

// ownRepo is a fake mirror: commits with their root files, and tags.
type ownRepo struct {
	files map[string]map[string][]byte // commit -> file -> content
	tags  []ownpkg.Tag
}

func (r *ownRepo) read(_ context.Context, _, commit string, paths []string, _ int64) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, p := range paths {
		if b, ok := r.files[commit][p]; ok {
			out[p] = b
		}
	}
	return out, nil
}

func (r *ownRepo) listTags(context.Context, string) ([]ownpkg.Tag, error) { return r.tags, nil }

func goMod(module string) map[string][]byte {
	return map[string][]byte{"go.mod": []byte("module " + module + "\n")}
}

func TestOwnChecker_FindsCVEsOfTheProjectOnBranchAndTags(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	repoID, _ := mem.UpsertRepo(ctx, "https://github.com/gin-gonic/gin", "/m/gin.git")
	repo := &ownRepo{
		files: map[string]map[string][]byte{
			"tip": goMod("github.com/gin-gonic/gin"), "c190": goMod("github.com/gin-gonic/gin"),
			"c191": goMod("github.com/gin-gonic/gin"), "c180": goMod("github.com/gin-gonic/gin"),
		},
		tags: []ownpkg.Tag{
			{Name: "v1.9.1", Commit: "c191", Created: 3}, {Name: "v1.9.0", Commit: "c190", Created: 2},
			{Name: "v1.8.0", Commit: "c180", Created: 1}, {Name: "v2.0.0-rc.1", Commit: "tip", Created: 4},
		},
	}
	scanner := &fakePackages{hits: map[string]string{"pkg:golang/github.com/gin-gonic/gin@v1.9.0": "GHSA-gin"}}
	branch := func(context.Context, string) (string, string, error) { return "refs/heads/master", "tip", nil }
	told := &triageRecorder{}
	nTags := 2
	c := NewOwnChecker(scanner, mem, branch, repo.listTags, repo.read, func() int { return nTags }, discardLogger()).
		WithTriageNotifier(told)
	req := core.ScanRequest{RepoID: repoID, RepoPath: "/m/gin.git"}
	if err := c.Check(ctx, req); err != nil {
		t.Fatal(err)
	}

	// The two newest releases were checked; the default branch has no version.
	if got := scanner.asked[0]; !slices.Equal(got, []string{
		"pkg:golang/github.com/gin-gonic/gin@v1.9.1", "pkg:golang/github.com/gin-gonic/gin@v1.9.0"}) {
		t.Fatalf("checked %v", got)
	}
	checks, _ := mem.OwnCVEChecks(ctx, repoID)
	if len(checks) != 3 || checks[0].Ref != "refs/heads/master" || checks[0].PURL != "" || !strings.Contains(checks[0].Note, "newest tag") ||
		checks[1].Ref != "refs/tags/v1.9.1" || checks[1].VersionFrom != ownpkg.FromTag || checks[2].Tip != "c190" {
		t.Fatalf("checks = %+v", checks)
	}

	// The hit is an own CVE on v1.9.0, in the queue and announced.
	ms, _ := mem.VulnMatchesForRepo(ctx, repoID)
	if len(ms) != 1 || ms[0].Scope != core.ScopeOwn || ms[0].Ref != "refs/tags/v1.9.0" || ms[0].SourceID != "GHSA-gin" || ms[0].TriageStatus != "PENDING" {
		t.Fatalf("matches = %+v", ms)
	}
	if items, _ := mem.ListPendingTriage(ctx); len(items) != 1 || items[0].Scope != core.ScopeOwn {
		t.Fatalf("pending = %+v", items)
	}
	if len(told.calls) != 1 || told.calls[0].ref != "refs/tags/v1.9.0" || told.calls[0].by["HIGH"] != 1 {
		t.Fatalf("announced %+v", told.calls)
	}

	// Again (as after a DB refresh): nothing new, nothing announced twice.
	if err := c.Check(ctx, req); err != nil {
		t.Fatal(err)
	}
	if ms, _ := mem.VulnMatchesForRepo(ctx, repoID); len(ms) != 1 || len(told.calls) != 1 {
		t.Fatalf("re-check duplicated: %d matches, %d announcements", len(ms), len(told.calls))
	}

	// own_cve_tags = 0: the default branch only.
	nTags = 0
	if err := c.Check(ctx, req); err != nil {
		t.Fatal(err)
	}
	if checks, _ := mem.OwnCVEChecks(ctx, repoID); len(checks) != 1 {
		t.Fatalf("with no tags, checks = %+v", checks)
	}
}

// A repo with no manifest, an empty repo and a private npm package are
// recorded as checked with the reason, so the backfill does not ask again,
// and nothing is matched.
func TestOwnChecker_RecordsWhyNothingWasChecked(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	scanner := &fakePackages{}
	for _, c := range []struct {
		name   string
		files  map[string][]byte
		branch error
		note   string
	}{
		{"no manifest", map[string][]byte{}, nil, "no package manifest at the root"},
		{"empty", nil, errors.New("no HEAD"), "empty repository"},
		{"private npm", map[string][]byte{"package.json": []byte(`{"name":"app","version":"1.0.0","private":true}`)}, nil, "private package"},
	} {
		id, _ := mem.UpsertRepo(ctx, "https://h/"+c.name, "/m/"+c.name)
		repo := &ownRepo{files: map[string]map[string][]byte{"tip": c.files}}
		branch := func(context.Context, string) (string, string, error) { return "refs/heads/main", "tip", c.branch }
		ch := NewOwnChecker(scanner, mem, branch, repo.listTags, repo.read, func() int { return 5 }, discardLogger())
		if err := ch.Check(ctx, core.ScanRequest{RepoID: id, RepoPath: "/m/" + c.name}); err != nil {
			t.Fatal(err)
		}
		checks, _ := mem.OwnCVEChecks(ctx, id)
		if len(checks) != 1 || checks[0].PURL != "" || !strings.Contains(checks[0].Note, c.note) {
			t.Errorf("%s: checks = %+v", c.name, checks)
		}
	}
	for _, a := range scanner.asked {
		if len(a) != 0 {
			t.Errorf("packages checked: %v", a)
		}
	}
	if never, _ := mem.ReposWithoutOwnCheck(ctx); len(never) != 0 {
		t.Errorf("still never checked: %v", never)
	}
}

// The deep lane hands every finished scan to the own-CVE check, and the
// backfill asks for repos never checked.
func TestOwnChecker_Triggers(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	repoID, _ := st.UpsertRepo(ctx, "https://h/o/r", "/m/r.git")
	_, _ = st.InsertScan(ctx, repoID, "gitleaks", "RANGE", "")
	own := &recordEnqueuer{}

	branch := func(context.Context, string) (string, string, error) { return "refs/heads/main", "tip", nil }
	export := func(context.Context, string, string, string) error { return nil }
	tempDir := func(string) (string, func(), error) { return "/tmp/x", func() {}, nil }
	deep := NewDeepWorker(fakeDeep{}, st, export, branch, tempDir, discardLogger()).WithAfterScan(own)
	if err := deep.process(ctx, core.ScanRequest{RepoID: repoID, RepoPath: "/m/r.git"}); err != nil {
		t.Fatal(err)
	}
	if len(own.reqs) != 1 || own.reqs[0].RepoID != repoID {
		t.Fatalf("after a deep scan, own checks asked: %+v", own.reqs)
	}

	own.reqs = nil
	b := NewBackfill(st, NewWorker(stubScanner{}, st, nil, nil, discardLogger()), nil, branch, discardLogger()).WithOwnCheck(own)
	if _, _, err := b.Sweep(ctx); err != nil || len(own.reqs) != 1 || own.reqs[0].RepoPath != "/m/r.git" {
		t.Fatalf("backfill asked %+v, %v; want the never-checked repo", own.reqs, err)
	}
	_ = st.ReplaceOwnCVEChecks(ctx, repoID, []core.OwnCheck{{Ref: "refs/heads/main", Note: "no package manifest at the root"}})
	own.reqs = nil
	if _, _, _ = b.Sweep(ctx); len(own.reqs) != 0 {
		t.Fatalf("backfill asked again for a checked repo: %+v", own.reqs)
	}
}

type recordEnqueuer struct{ reqs []core.ScanRequest }

func (r *recordEnqueuer) Enqueue(req core.ScanRequest) { r.reqs = append(r.reqs, req) }

// ScanPackages writes the packages into a CycloneDX SBOM and maps trivy's
// answer back to them by bom-ref, whatever PURL form trivy reports.
func TestTrivy_ScanPackagesMapsByBOMRef(t *testing.T) {
	var sbom map[string]any
	tr := &Trivy{sbomFn: func(_ context.Context, path string) ([]byte, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &sbom); err != nil {
			return nil, err
		}
		return []byte(`{"Results":[{"Vulnerabilities":[
		  {"VulnerabilityID":"GHSA-1","PkgName":"Django","InstalledVersion":"3.2.0","Severity":"HIGH",
		   "PkgIdentifier":{"PURL":"pkg:pypi/Django@3.2.0","BOMRef":"c1"}},
		  {"VulnerabilityID":"GHSA-2","PkgName":"x","InstalledVersion":"1","Severity":"LOW",
		   "PkgIdentifier":{"PURL":"pkg:npm/x@1","BOMRef":"elsewhere"}}]}]}`), nil
	}}
	res, err := tr.ScanPackages(context.Background(), []Package{
		{PURL: "pkg:npm/%40babel/traverse@7.22.0", Scope: core.ScopeOwn},
		{PURL: "pkg:pypi/django@3.2.0", Scope: core.ScopeOwn},
	})
	if err != nil {
		t.Fatal(err)
	}
	comps, _ := sbom["components"].([]any)
	if sbom["bomFormat"] != "CycloneDX" || len(comps) != 2 ||
		comps[1].(map[string]any)["purl"] != "pkg:pypi/django@3.2.0" || comps[1].(map[string]any)["bom-ref"] != "c1" {
		t.Fatalf("sbom = %v", sbom)
	}
	if len(res.Matches) != 1 || res.Matches[0].Package.PURL != "pkg:pypi/django@3.2.0" ||
		res.Matches[0].Package.Scope != core.ScopeOwn || res.Matches[0].Vuln.SourceID != "GHSA-1" {
		t.Fatalf("matches = %+v", res.Matches)
	}
	if res, _ := tr.ScanPackages(context.Background(), nil); len(res.Matches) != 0 {
		t.Fatal("no packages, yet matches")
	}
}

// With a real trivy and its DB (TRIVY_CACHE_DIR), the project's own packages
// are matched: gin v1.9.0, log4j-core 2.14.1 (Log4Shell) and @babel/traverse
// 7.22.0 all have published advisories.
func TestTrivy_ScanPackagesReal(t *testing.T) {
	if testing.Short() {
		t.Skip("needs trivy and its DB")
	}
	if _, err := exec.LookPath("trivy"); err != nil {
		t.Skip("trivy not installed")
	}
	res, err := NewTrivy().ScanPackages(context.Background(), []Package{
		{PURL: "pkg:golang/github.com/gin-gonic/gin@v1.9.0", Name: "github.com/gin-gonic/gin", Version: "v1.9.0", Scope: core.ScopeOwn},
		{PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", Scope: core.ScopeOwn},
		{PURL: "pkg:npm/%40babel/traverse@7.22.0", Name: "@babel/traverse", Version: "7.22.0", Scope: core.ScopeOwn},
	})
	if err != nil {
		t.Skipf("trivy sbom failed (no DB?): %v", err)
	}
	hit := map[string]int{}
	for _, m := range res.Matches {
		hit[m.Package.Name]++
		if m.Package.Scope != core.ScopeOwn {
			t.Errorf("match package = %+v", m.Package)
		}
	}
	for _, name := range []string{"github.com/gin-gonic/gin", "org.apache.logging.log4j:log4j-core", "@babel/traverse"} {
		if hit[name] == 0 {
			t.Errorf("%s: no advisories matched (got %v)", name, hit)
		}
	}
}
