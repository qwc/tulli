package scan

import (
	"context"
	"testing"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store"
)

// A trimmed `trivy fs --list-all-pkgs` report (trivy 0.72.0, go.mod): the
// vulnerabilities carry no relationship, the package list does (§8.10).
const trivyScopeFixture = `{
  "Results": [{
    "Target": "go.mod",
    "Packages": [
      {"ID": "example.org/app", "Relationship": "root", "Identifier": {"UID": "u-root"}},
      {"ID": "golang.org/x/net@v0.7.0", "Relationship": "direct", "Identifier": {"UID": "u-net"}},
      {"ID": "golang.org/x/text@v0.3.0", "Relationship": "indirect", "Identifier": {"UID": "u-text"}},
      {"ID": "golang.org/x/crypto@v0.1.0", "Relationship": "indirect"}
    ],
    "Vulnerabilities": [
      {"VulnerabilityID": "CVE-1", "PkgID": "golang.org/x/net@v0.7.0", "PkgName": "golang.org/x/net", "InstalledVersion": "v0.7.0",
       "Severity": "HIGH", "PkgIdentifier": {"PURL": "pkg:golang/golang.org/x/net@v0.7.0", "UID": "u-net"}},
      {"VulnerabilityID": "CVE-2", "PkgID": "golang.org/x/text@v0.3.0", "PkgName": "golang.org/x/text", "InstalledVersion": "v0.3.0",
       "Severity": "HIGH", "PkgIdentifier": {"PURL": "pkg:golang/golang.org/x/text@v0.3.0", "UID": "u-text"}},
      {"VulnerabilityID": "CVE-3", "PkgID": "golang.org/x/crypto@v0.1.0", "PkgName": "golang.org/x/crypto", "InstalledVersion": "v0.1.0",
       "Severity": "HIGH", "PkgIdentifier": {"PURL": "pkg:golang/golang.org/x/crypto@v0.1.0"}},
      {"VulnerabilityID": "CVE-4", "PkgID": "x@1", "PkgName": "x", "InstalledVersion": "1",
       "Severity": "HIGH", "PkgIdentifier": {"PURL": "pkg:golang/x@1", "UID": "u-unlisted"}}
    ]
  }]
}`

func TestParseTrivy_Scope(t *testing.T) {
	res, err := parseTrivy([]byte(trivyScopeFixture))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"CVE-1": core.ScopeDirect,
		"CVE-2": core.ScopeIndirect,
		"CVE-3": core.ScopeIndirect, // no UID: joined by PkgID
		"CVE-4": core.ScopeUnknown,  // not in the package list
	}
	if len(res.Matches) != len(want) {
		t.Fatalf("got %d matches, want %d", len(res.Matches), len(want))
	}
	for _, m := range res.Matches {
		if got := m.Package.Scope; got != want[m.Vuln.SourceID] {
			t.Errorf("%s scope = %q, want %q", m.Vuln.SourceID, got, want[m.Vuln.SourceID])
		}
	}
	// The old report without a package list leaves every match unknown.
	old, _ := parseTrivy([]byte(trivyFixture))
	for _, m := range old.Matches {
		if m.Package.Scope != core.ScopeUnknown {
			t.Errorf("%s scope = %q, want unknown", m.Vuln.SourceID, m.Package.Scope)
		}
	}
}

func TestInTriage(t *testing.T) {
	for _, c := range []struct {
		scope, setting string
		want           bool
	}{
		{core.ScopeOwn, "off", true}, {core.ScopeOwn, "direct", true}, {core.ScopeOwn, "all", true},
		{core.ScopeDirect, "off", false}, {core.ScopeDirect, "direct", true}, {core.ScopeDirect, "all", true},
		{core.ScopeUnknown, "off", false}, {core.ScopeUnknown, "direct", true}, {core.ScopeUnknown, "all", true},
		{core.ScopeIndirect, "off", false}, {core.ScopeIndirect, "direct", false}, {core.ScopeIndirect, "all", true},
	} {
		if got := core.InTriage(c.scope, c.setting); got != c.want {
			t.Errorf("InTriage(%s, %s) = %v, want %v", c.scope, c.setting, got, c.want)
		}
	}
}

// Every match is recorded with its scope, but only the matches the setting
// lets into the queue are announced (§8.10).
func TestDeepWorker_AnnouncesOnlyWhatTheSettingQueues(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	repoID, _ := mem.UpsertRepo(ctx, "https://h/o/r", "/m/r.git")
	scanner := fakeDeep{res: DeepResult{Matches: []Match{
		{Package: Package{PURL: "pkg:npm/a@1", Scope: core.ScopeDirect}, Vuln: Vulnerability{Source: "nvd", SourceID: "CVE-A", Severity: "HIGH"}},
		{Package: Package{PURL: "pkg:npm/b@1", Scope: core.ScopeIndirect}, Vuln: Vulnerability{Source: "nvd", SourceID: "CVE-B", Severity: "MEDIUM"}},
		{Package: Package{PURL: "pkg:npm/c@1"}, Vuln: Vulnerability{Source: "nvd", SourceID: "CVE-C", Severity: "LOW"}},
	}}}
	branch := func(context.Context, string) (string, string, error) { return "refs/heads/main", "tip", nil }
	export := func(context.Context, string, string, string) error { return nil }
	tempDir := func(string) (string, func(), error) { return "/tmp/x", func() {}, nil }
	told := &triageRecorder{}
	w := NewDeepWorker(scanner, mem, export, branch, tempDir, discardLogger()).
		WithTriageNotifier(told).WithDependencyTriage(func() string { return "direct" })
	if err := w.process(ctx, core.ScanRequest{RepoID: repoID, RepoPath: "/m/r.git"}); err != nil {
		t.Fatal(err)
	}
	if len(told.calls) != 1 || told.calls[0].by["HIGH"] != 1 || told.calls[0].by["LOW"] != 1 || len(told.calls[0].by) != 2 {
		t.Fatalf("announced %+v, want HIGH (direct) and LOW (unknown) only", told.calls)
	}
	ms, _ := mem.VulnMatchesForRepo(ctx, repoID)
	scopes := map[string]string{}
	for _, m := range ms {
		scopes[m.SourceID] = m.Scope
	}
	if len(ms) != 3 || scopes["CVE-A"] != core.ScopeDirect || scopes["CVE-B"] != core.ScopeIndirect || scopes["CVE-C"] != core.ScopeUnknown {
		t.Fatalf("recorded scopes = %v, want all three with their scope", scopes)
	}
}

// Matches recorded before §8.10 have no scope: the backfill asks for one deep
// scan of such a repo even though its tip did not move, and once that scan
// ran, nothing is owed any more.
func TestBackfill_RescansUnscopedOnce(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	repo, _ := st.UpsertRepo(ctx, "https://h/o/r", "/m/r.git")
	_, _ = st.InsertScan(ctx, repo, "gitleaks", "RANGE", "")
	scanID, _ := st.InsertTreeScan(ctx, repo, "trivy", "refs/heads/main", "tip")
	// An old match on a tip the new scan will not see again.
	_, _ = st.UpsertComponent(ctx, repo, "refs/heads/main", "old-tip", "pkg:npm/old@1", "", scanID)

	branch := func(context.Context, string) (string, string, error) { return "refs/heads/main", "tip", nil }
	export := func(context.Context, string, string, string) error { return nil }
	tempDir := func(string) (string, func(), error) { return "/tmp/x", func() {}, nil }
	deep := NewDeepWorker(fakeDeep{}, st, export, branch, tempDir, discardLogger())
	b := NewBackfill(st, NewWorker(stubScanner{}, st, nil, nil, discardLogger()), deep, branch, discardLogger())

	if _, d, err := b.Sweep(ctx); err != nil || d != 1 {
		t.Fatalf("sweep = (deep %d, %v), want the unscoped repo rescanned", d, err)
	}
	for _, r := range queued(deep.jobs) {
		if err := deep.process(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	deep.busy = map[int64]bool{}
	if _, d, err := b.Sweep(ctx); err != nil || d != 0 {
		t.Fatalf("sweep after the rescan = (deep %d, %v), want nothing owed", d, err)
	}
}
