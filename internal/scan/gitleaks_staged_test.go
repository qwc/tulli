package scan

import (
	"context"
	"os/exec"
	"path/filepath"
	"testing"

	"codeberg.org/qwc/tulli/internal/git"
)

// TestGitleaks_ScanStagedRange runs the production gitleaks runner over the
// range the refresher hands the worker for a staged update (spec §8.9): the
// staging refs minus everything already served. It checks that gitleaks accepts
// the multi-word --log-opts, finds a secret in a staged commit, and skips
// history that is already served (and therefore already scanned).
func TestGitleaks_ScanStagedRange(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test (real gitleaks); skipped under -short")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed")
	}
	const awsKey = "AKIAZ7X4QF2NLW8RTV3D" // see TestGitleaks_ScanBareMirror
	src := filepath.Join(t.TempDir(), "src")
	run := func(args ...string) string {
		t.Helper()
		full := append([]string{"-C", src, "-c", "user.email=demo@tulli", "-c", "user.name=demo"}, args...)
		out, err := exec.Command("git", full...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	mustInit(t, src)
	writeFile(t, filepath.Join(src, "README.md"), "clean main\n")
	run("add", "-A")
	run("commit", "-qm", "init")
	bare := filepath.Join(t.TempDir(), "widget.git")
	if out, err := exec.Command("git", "clone", "-q", "--bare", src, bare).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}

	// Upstream gains a leaky commit; the refresh stages it.
	writeFile(t, filepath.Join(src, "src", "config.py"), "AWS_ACCESS_KEY_ID = \""+awsKey+"\"\n")
	run("add", "-A")
	run("commit", "-qm", "add deploy config")
	ctx := context.Background()
	if err := git.FetchIncoming(ctx, bare, src); err != nil {
		t.Fatal(err)
	}

	staged := git.IncomingRef("refs/heads/main") + " --not --branches --tags"
	res, err := NewGitleaks().Scan(ctx, ScanScope{RepoPath: bare, Range: staged})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "aws-access-token" {
		t.Fatalf("findings = %+v, want the staged aws-access-token", res.Findings)
	}
	refs, err := git.RefsContaining(ctx, bare, res.Findings[0].Commit)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0] != git.IncomingRef("refs/heads/main") {
		t.Fatalf("finding attributed to %v, want only the staging ref", refs)
	}

	// Once that history is served, the same range no longer covers it.
	changes, err := git.DiffIncoming(ctx, bare)
	if err != nil || len(changes) != 1 {
		t.Fatalf("diff = %+v (err %v)", changes, err)
	}
	if err := git.PromoteRef(ctx, bare, changes[0]); err != nil {
		t.Fatal(err)
	}
	res, err = NewGitleaks().Scan(ctx, ScanScope{RepoPath: bare, Range: staged})
	if err != nil {
		t.Fatalf("Scan after promotion: %v", err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("served history rescanned: %+v", res.Findings)
	}
}
