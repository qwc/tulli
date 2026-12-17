package web

import (
	"slices"
	"testing"
)

func TestRefClass(t *testing.T) {
	for _, c := range []struct{ ref, def, want string }{
		{"refs/heads/main", "", refDefault},
		{"refs/heads/master", "", refDefault},
		{"refs/heads/main", "refs/heads/trunk", refBranch}, // HEAD known: main is just a branch
		{"refs/heads/trunk", "refs/heads/trunk", refDefault},
		{"refs/tulli/incoming/heads/trunk", "refs/heads/trunk", refDefault}, // staged counts as served
		{"refs/heads/dev", "", refBranch},
		{"refs/tags/v1.2", "", refRelease},
		{"refs/tags/1.2.3", "", refRelease},
		{"refs/tags/v2.0.0-rc1", "", refRelease},
		{"refs/tulli/incoming/tags/v3.1", "", refRelease},
		{"refs/tags/v1", "", refTag}, // a single number is not a version
		{"refs/tags/nightly", "", refTag},
		{"refs/tags/v1.2-evil/x", "", refTag},
		{"refs/pull/1/head", "", refOther},
	} {
		if got := refClass(c.ref, c.def); got != c.want {
			t.Errorf("refClass(%q, %q) = %q, want %q", c.ref, c.def, got, c.want)
		}
	}
}

func TestPathClass(t *testing.T) {
	for p, want := range map[string]string{
		"src/config.go":                   pathCode,
		"cmd/server/main.go":              pathCode,
		"contest/app.go":                  pathCode, // "test" only as a whole directory name
		"latest.py":                       pathCode,
		".env":                            pathCode,
		"vendor/github.com/x/y/key.go":    pathVendor,
		"web/node_modules/a/index.js":     pathVendor,
		"internal/auth/auth_test.go":      pathTest,
		"src/app.test.ts":                 pathTest,
		"src/app.spec.js":                 pathTest,
		"test_settings.py":                pathTest,
		"Tests/Fixture.cs":                pathTest,
		"pkg/testdata/key.pem":            pathTest,
		"e2e/login.js":                    pathTest,
		"examples/client/main.go":         pathExample,
		".env.example":                    pathExample,
		"config.sample.yml":               pathExample,
		"settings.py.dist":                pathExample,
		"docs/setup.md":                   pathDocs,
		"README":                          pathDocs,
		"guide.rst":                       pathDocs,
		"documentation/api/v1/index.html": pathDocs,
		"docs/examples/run.sh":            pathExample, // example before docs
		"vendor/x/testdata/key.pem":       pathVendor,  // vendor first
		"/abs/leading/slash/config.yml":   pathCode,
	} {
		if got := pathClass(p); got != want {
			t.Errorf("pathClass(%q) = %q, want %q", p, got, want)
		}
	}
}

// A group is code when any occurrence is in code; open groups sort code first,
// then by the most important ref, then severity.
func TestClassifyAndSort(t *testing.T) {
	fs := []findingView{
		{Ref: "refs/heads/dev", Scanner: "gitleaks", Severity: "CRITICAL", RuleID: "r", FilePath: "docs/a.md", Commit: sha, Fingerprint: "f1", LeakID: "a"},
		{Ref: "refs/heads/dev", Scanner: "gitleaks", Severity: "HIGH", RuleID: "r", FilePath: "src/b.go", Commit: sha, Fingerprint: "f2", LeakID: "b"},
		{Ref: "refs/heads/main", Scanner: "gitleaks", Severity: "MEDIUM", RuleID: "r", FilePath: "src/c.go", Commit: sha, Fingerprint: "f3", LeakID: "c"},
		{Ref: "refs/tags/v1.0", Scanner: "gitleaks", Severity: "LOW", RuleID: "r", FilePath: "test/d.txt", Commit: sha, Fingerprint: "f4", LeakID: "d"},
		{Ref: "refs/heads/dev", Scanner: "gitleaks", Severity: "LOW", RuleID: "r", FilePath: "test/d.txt", Commit: sha, Fingerprint: "f5", LeakID: "e"},
		{Ref: "refs/heads/dev", Scanner: "gitleaks", Severity: "LOW", RuleID: "r", FilePath: "lib/e.go", Commit: sha, Fingerprint: "f6", LeakID: "e"},
	}
	gs := groupFindings(fs, "", "")
	var order []string
	for _, g := range gs {
		order = append(order, g.LeakID+":"+g.PathClass)
	}
	// c: code on default; b: code on a branch; e: code (lib/e.go wins over test);
	// then the likely examples: d on a release tag, a on a branch.
	want := []string{"c:code", "b:code", "e:code", "d:test", "a:docs"}
	if !slices.Equal(order, want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
	if !gs[3].LikelyExample() || gs[0].LikelyExample() {
		t.Error("LikelyExample wrong")
	}
	if !slices.Equal(gs[3].RefClasses, []string{refRelease}) || gs[3].Refs[0].Class != refRelease {
		t.Errorf("d ref classes = %v / %+v", gs[3].RefClasses, gs[3].Refs)
	}
}
