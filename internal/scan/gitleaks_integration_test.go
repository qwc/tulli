package scan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/git"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// TestGitleaks_ScanBareMirror exercises the *production* runGitleaks path (the
// injected runner is bypassed) against a real bare mirror — the exact shape
// tulli scans (`git clone --mirror`, then `gitleaks detect --source <bare.git>
// --log-opts --all`). This closes the long-standing "gitleaks on a bare mirror
// is unvalidated" gap: `detect` drives `git log`, which works on a bare repo, so
// no `--git-dir`/checkout is needed. Skips when git or gitleaks is absent (the
// binary is not vendored; installed ad hoc in the dev sandbox), mirroring the
// embedded-postgres/real-git integration tests.
func TestGitleaks_ScanBareMirror(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test (real gitleaks); skipped under -short")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed")
	}

	// A pattern-valid AWS access key that is NOT AWS's well-known documentation
	// example (AKIAIOSFODNN7EXAMPLE), which gitleaks' default ruleset allowlists.
	// The aws-access-token rule matches AKIA[0-9A-Z]{16}. Fixed (not random) so
	// the test is deterministic.
	const awsKey = "AKIAZ7X4QF2NLW8RTV3D"
	bare := buildTaintedBareMirror(t, awsKey)

	// Production runner (no injected runFn) over the bare mirror, full history —
	// empty Range is the worker's full-scan scope (runGitleaks → --log-opts --all).
	res, err := NewGitleaks().Scan(context.Background(), ScanScope{RepoPath: bare})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.Scanner != "gitleaks" || f.Severity != verdict.SeverityHigh {
		t.Errorf("scanner/severity = %q/%q, want gitleaks/HIGH", f.Scanner, f.Severity)
	}
	if f.RuleID != "aws-access-token" {
		t.Errorf("rule = %q, want aws-access-token", f.RuleID)
	}
	// The worker keys overrides on the fingerprint and attributes via the commit;
	// both must be populated for the quarantine→override arc to work end to end.
	if f.Fingerprint == "" {
		t.Error("fingerprint is empty (overrides key on it)")
	}
	// The masked snippet (spec §6.6) shows the line, never the key.
	if !strings.Contains(f.Snippet, "AWS_ACCESS_KEY_ID") || strings.Contains(f.Snippet, awsKey) {
		t.Errorf("snippet = %q: want the masked line, never the key", f.Snippet)
	}
	if f.Commit == "" {
		t.Error("commit is empty (worker attributes findings to reaching refs by commit)")
	}
	if f.FilePath != "src/config.py" {
		t.Errorf("file = %q, want src/config.py", f.FilePath)
	}
}

// TestGitleaks_ScanCleanBareMirror is the negative case: a clean bare mirror
// yields no findings (and gitleaks' exit 0 is not mistaken for an error).
func TestGitleaks_ScanCleanBareMirror(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test (real gitleaks); skipped under -short")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed")
	}
	bare := buildCleanBareMirror(t)
	res, err := NewGitleaks().Scan(context.Background(), ScanScope{RepoPath: bare})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("findings = %d, want 0: %+v", len(res.Findings), res.Findings)
	}
}

// buildTaintedBareMirror builds a bare mirror whose tag v1-leak points at a
// commit leaking awsKey in src/config.py (main stays clean) — the demo's
// bare_tainted fixture shape.
func buildTaintedBareMirror(t *testing.T, awsKey string) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "src")
	git := func(args ...string) {
		t.Helper()
		full := append([]string{"-C", src,
			"-c", "user.email=demo@tulli", "-c", "user.name=demo"}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mustInit(t, src)
	writeFile(t, filepath.Join(src, "README.md"), "clean main\n")
	git("add", "-A")
	git("commit", "-qm", "init")
	git("checkout", "-q", "-b", "leak")
	writeFile(t, filepath.Join(src, "src", "config.py"), "AWS_ACCESS_KEY_ID = \""+awsKey+"\"\n")
	git("add", "-A")
	git("commit", "-qm", "add deploy config")
	git("tag", "v1-leak")
	git("checkout", "-q", "main")
	git("branch", "-D", "leak") // the leaky commit lives only under the tag

	bare := filepath.Join(t.TempDir(), "widget.git")
	if out, err := exec.Command("git", "clone", "-q", "--mirror", src, bare).CombinedOutput(); err != nil {
		t.Fatalf("git clone --mirror: %v\n%s", err, out)
	}
	return bare
}

// buildCleanBareMirror builds a bare mirror with a single clean commit on main.
func buildCleanBareMirror(t *testing.T) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "src")
	mustInit(t, src)
	writeFile(t, filepath.Join(src, "README.md"), "hello from tulli demo\n")
	for _, args := range [][]string{{"add", "-A"}, {"commit", "-qm", "init"}} {
		full := append([]string{"-C", src,
			"-c", "user.email=demo@tulli", "-c", "user.name=demo"}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	bare := filepath.Join(t.TempDir(), "clean.git")
	if out, err := exec.Command("git", "clone", "-q", "--mirror", src, bare).CombinedOutput(); err != nil {
		t.Fatalf("git clone --mirror: %v\n%s", err, out)
	}
	return bare
}

func mustInit(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "init", "-q", "-b", "main", dir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// #59 end to end with the real gitleaks and git: a finding recorded before
// snippets and leak IDs existed gets both from a rescan, the key never lands
// in the store, and the ref stays quarantined throughout.
func TestRescan_RealGitleaks(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test (real gitleaks); skipped under -short")
	}
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed")
	}
	const awsKey = "AKIAZ7X4QF2NLW8RTV3D"
	bare := buildTaintedBareMirror(t, awsKey)
	ctx := context.Background()
	st := store.NewMem()
	id, _ := st.UpsertRepo(ctx, "https://h/o/widget", bare)

	// The old state: what a scan before #60/#61 stored.
	old := NewWorker(&Gitleaks{runFn: runGitleaks}, st, git.RefsContaining, nil, discardLogger())
	if err := old.process(ctx, core.ScanRequest{RepoID: id, RepoPath: bare}); err != nil {
		t.Fatal(err)
	}
	before, _ := st.FindingsForRef(ctx, id, "refs/tags/v1-leak")
	if len(before) != 1 || before[0].Snippet != "" || before[0].LeakID != "" {
		t.Fatalf("old findings = %+v", before)
	}

	w := NewWorker(NewGitleaks().WithLeakKey([]byte(strings.Repeat("k", 32))), st, git.RefsContaining, nil, discardLogger())
	if err := w.process(ctx, core.ScanRequest{RepoID: id, RepoPath: bare, Rescan: true}); err != nil {
		t.Fatal(err)
	}
	after, _ := st.FindingsForRef(ctx, id, "refs/tags/v1-leak")
	if len(after) != 1 || after[0].LeakID == "" || !strings.Contains(after[0].Snippet, "AWS_ACCESS_KEY_ID") ||
		after[0].Fingerprint != before[0].Fingerprint {
		t.Fatalf("after rescan = %+v (want snippet + leak ID, same fingerprint so waivers keep matching)", after)
	}
	for _, f := range after {
		if strings.Contains(f.Snippet+f.Description+f.LeakID, awsKey) {
			t.Fatal("the key reached the store")
		}
	}
	if v, _ := st.ResolveVerdict(ctx, id); len(v.HiddenRefs) != 1 {
		t.Errorf("hidden = %v, want the tag still hidden", v.HiddenRefs)
	}
}

// Upstream cannot hide a secret from tulli (#57): neither an inline
// "gitleaks:allow" comment nor a .gitleaks.toml allowlist in the repo
// suppresses a finding. Only tulli's own waivers do.
func TestGitleaks_UpstreamCannotSuppress(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test (real gitleaks); skipped under -short")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed")
	}
	src := filepath.Join(t.TempDir(), "src")
	mustInit(t, src)
	writeFile(t, filepath.Join(src, "inline.py"), `KEY = "AKIAQ3W8RT5YU2IO7PLK"  # gitleaks:allow`+"\n")
	writeFile(t, filepath.Join(src, "listed.py"), `KEY = "AKIAM9N8B7V6C5X4Z3LQ"`+"\n")
	writeFile(t, filepath.Join(src, ".gitleaks.toml"), "[allowlist]\npaths = ['''listed\\.py''']\n")
	for _, args := range [][]string{{"add", "-A"}, {"commit", "-qm", "suppressed?"}} {
		full := append([]string{"-C", src, "-c", "user.email=demo@tulli", "-c", "user.name=demo"}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	bare := filepath.Join(t.TempDir(), "s.git")
	if out, err := exec.Command("git", "clone", "-q", "--mirror", src, bare).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	res, err := NewGitleaks().Scan(context.Background(), ScanScope{RepoPath: bare})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, f := range res.Findings {
		files[f.FilePath] = true
	}
	if !files["inline.py"] {
		t.Error("an inline gitleaks:allow comment hid a secret from tulli")
	}
	if !files["listed.py"] {
		t.Error("an upstream .gitleaks.toml allowlist hid a secret from tulli")
	}
}

// The fixture of #57 through real gitleaks with the default noise rules: a
// placeholder in a README and a key in docs/ do not quarantine (LOW and
// MEDIUM), a key in src/ does (HIGH), and neither a hostile .gitleaks.toml
// nor an inline gitleaks:allow hides the src/ key.
func TestGitleaks_NoiseRulesOnFixture(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test (real gitleaks); skipped under -short")
	}
	for _, bin := range []string{"git", "gitleaks"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skip(bin + " not installed")
		}
	}
	src := filepath.Join(t.TempDir(), "src")
	mustInit(t, src)
	// gitleaks reports this one (it drops AWS's own example key itself).
	writeFile(t, filepath.Join(src, "README.md"), "Set it up:\n\n    export GITHUB_TOKEN=ghp_yourtokenhere0yourtokenhere0yourto12\n")
	writeFile(t, filepath.Join(src, "docs", "setup.md"), "aws_access_key_id = AKIAZ7X4QF2NLW8RTV3D\n")
	writeFile(t, filepath.Join(src, "src", "main.py"), `KEY = "AKIAQ3W8RT5YU2IO7PLK"  # gitleaks:allow`+"\n")
	writeFile(t, filepath.Join(src, ".gitleaks.toml"), "[allowlist]\npaths = ['''.*''']\n")
	for _, args := range [][]string{{"add", "-A"}, {"commit", "-qm", "fixture"}} {
		full := append([]string{"-C", src, "-c", "user.email=demo@tulli", "-c", "user.name=demo"}, args...)
		if out, err := exec.Command("git", full...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	bare := filepath.Join(t.TempDir(), "s.git")
	if out, err := exec.Command("git", "clone", "-q", "--mirror", src, bare).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	rules := NoiseRules{Placeholders: []string{"example", "your"}, DowngradePaths: []string{"docs", "example", "test"}}
	res, err := NewGitleaks().WithNoiseRules(func() NoiseRules { return rules }).Scan(context.Background(), ScanScope{RepoPath: bare})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range res.Findings {
		got[f.FilePath] = f.Severity + " " + f.Noise
		// The shape for the AI pre-review (spec §6.8): stored, never the secret.
		if f.FilePath == "src/main.py" && (!strings.Contains(f.Shape, `"length":20`) || strings.Contains(f.Shape, "Q3W8")) {
			t.Errorf("shape = %q", f.Shape)
		}
	}
	if got["src/main.py"] != "HIGH " {
		t.Errorf("src/ key = %q, want HIGH (hostile config and inline allow must not hide it)", got["src/main.py"])
	}
	if got["docs/setup.md"] != "MEDIUM path:docs" {
		t.Errorf("docs/ key = %q, want MEDIUM path:docs", got["docs/setup.md"])
	}
	// The placeholder wins over the docs path (README.md is docs).
	if got["README.md"] != "LOW placeholder:your" {
		t.Errorf("README placeholder = %q, want LOW placeholder:your", got["README.md"])
	}
	t.Logf("findings: %v", got)
}
