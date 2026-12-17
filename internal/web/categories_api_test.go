package web_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
	"codeberg.org/qwc/tulli/internal/web"
)

// seedCategories: a repo whose default branch is trunk, with a secret in code
// on trunk and one in docs/ on a feature branch.
func seedCategories(t *testing.T) (*httptest.Server, *store.Mem, int64) {
	t.Helper()
	mem := store.NewMem()
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, discardLogger()).
		WithDefaultBranch(func(_ context.Context, mirrorPath string) (string, error) {
			if mirrorPath != "/m/cats.git" {
				t.Errorf("default branch asked for %q", mirrorPath)
			}
			return "refs/heads/trunk", nil
		})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	ctx := context.Background()
	id, _ := mem.UpsertRepo(ctx, "https://github.com/acme/cats.git", "/m/cats.git")
	for _, f := range []struct{ ref, path, leak string }{
		{"refs/heads/trunk", "src/db.go", "000000000000000000000000000000c0"},
		{"refs/heads/feature", "docs/setup.md", "000000000000000000000000000000d0"},
	} {
		scanID, _ := mem.InsertScan(ctx, id, "gitleaks", f.ref, "")
		if err := mem.InsertFinding(ctx, scanID, id, f.ref, verdict.Finding{Scanner: "gitleaks", Severity: "HIGH",
			RuleID: "generic-api-key", FilePath: f.path, Line: 1, Commit: "c", Fingerprint: "fp-" + f.leak, LeakID: f.leak}); err != nil {
			t.Fatal(err)
		}
	}
	if err := verdict.RecomputeRepo(ctx, mem, id); err != nil {
		t.Fatal(err)
	}
	return ts, mem, id
}

func TestAPI_TriageCategories(t *testing.T) {
	ts, mem, id := seedCategories(t)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	get := func(q string) string {
		t.Helper()
		code, body := req(t, ts, "GET", "/api/v1/triage"+q, rev, nil)
		if code != 200 {
			t.Fatalf("%s: %d %s", q, code, body)
		}
		return string(body)
	}
	all := get("")
	if !strings.Contains(all, `"path_class":"code"`) || !strings.Contains(all, `"path_class":"docs"`) ||
		!strings.Contains(all, `"ref_classes":["default"]`) || !strings.Contains(all, `"class":"branch"`) {
		t.Errorf("categories missing from the API: %s", all)
	}
	// Code before the likely example.
	if strings.Index(all, "src/db.go") > strings.Index(all, "docs/setup.md") {
		t.Error("the likely example sorts before the secret in code")
	}
	for q, want := range map[string][]string{
		"?ref=default":            {"src/db.go"},
		"?ref=branch":             {"docs/setup.md"},
		"?path=code":              {"src/db.go"},
		"?path=docs":              {"docs/setup.md"},
		"?path=docs&ref=default":  {},
		"?ref=bogus&path=nothing": {"src/db.go", "docs/setup.md"}, // unknown = no filter
	} {
		body := get(q)
		for _, p := range []string{"src/db.go", "docs/setup.md"} {
			if strings.Contains(body, p) != contains(want, p) {
				t.Errorf("%s: shows %s = %v, want %v", q, p, strings.Contains(body, p), contains(want, p))
			}
		}
	}

	// View-only: the likely example still blocks its ref.
	v, _ := mem.ResolveVerdict(context.Background(), id)
	if !contains(v.HiddenRefs, "refs/heads/feature") || !contains(v.HiddenRefs, "refs/heads/trunk") {
		t.Errorf("hidden = %v: a category must never unblock", v.HiddenRefs)
	}
}

// A path filter selects secrets only: CVEs and held tags have no path.
func TestAPI_TriagePathFilterHidesCVEs(t *testing.T) {
	ts, mem := newAPI(t)
	seedTriageItem(t, mem)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	if _, body := req(t, ts, "GET", "/api/v1/triage", rev, nil); !strings.Contains(string(body), "requests") {
		t.Fatal("seed CVE not in the queue")
	}
	if _, body := req(t, ts, "GET", "/api/v1/triage?path=code", rev, nil); strings.Contains(string(body), "requests") {
		t.Error("path filter still shows a CVE")
	}
	if _, body := req(t, ts, "GET", "/api/v1/triage?ref=default", rev, nil); !strings.Contains(string(body), "requests") {
		t.Error("ref=default hides the CVE on main")
	}
	if _, body := req(t, ts, "GET", "/api/v1/triage?ref=release", rev, nil); strings.Contains(string(body), "requests") {
		t.Error("ref=release shows the CVE on main")
	}
}

func TestUI_CategoryBadges(t *testing.T) {
	ts, _, id := seedCategories(t)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	c := browserLogin(t, ts, rev)
	for _, u := range []string{"/repos/" + itoa(id), "/triage"} {
		_, body := getBody(t, c, ts.URL+u)
		if !strings.Contains(body, "likely example: docs") || !strings.Contains(body, `<span class="badge ref"`) {
			t.Errorf("%s: category badges missing", u)
		}
		if strings.Count(body, "likely example:") != 1 {
			t.Errorf("%s: want exactly one likely-example badge", u)
		}
	}
	_, body := getBody(t, c, ts.URL+"/triage?ref=branch&path=docs")
	if !strings.Contains(body, `<option value="branch" selected>`) || !strings.Contains(body, `<option value="docs" selected>`) {
		t.Error("category filters not pre-selected")
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
