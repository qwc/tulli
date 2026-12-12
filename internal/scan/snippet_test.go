package scan

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func blobs(files map[string]string) BlobReader {
	return func(_ context.Context, _, commit, file string) ([]byte, error) {
		b, ok := files[commit+":"+file]
		if !ok {
			return nil, errors.New("no such blob")
		}
		return []byte(b), nil
	}
}

const tok = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// The secret never reaches the snippet (spec §6.6), wherever it occurs in the
// window, also more than once on a line.
func TestSnippet_MasksTheSecret(t *testing.T) {
	file := "line1\nline2\n// example: token = \"" + tok + "\"\nuse(" + tok + ")\nline5\nline6\nline7\n"
	got := buildSnippet(context.Background(), blobs(map[string]string{"c1:README.md": file}), "",
		gitleaksReport{Commit: "c1", File: "README.md", StartLine: 3, EndLine: 3, Secret: tok})
	if strings.Contains(got, tok) || strings.Contains(got, tok[4:]) {
		t.Fatalf("snippet leaks the secret:\n%s", got)
	}
	want := " 1  line1\n 2  line2\n>3  // example: token = \"ghp_•••••••• (masked)\"\n 4  use(ghp_•••••••• (masked))\n 5  line5"
	if got != want {
		t.Errorf("snippet =\n%s", got)
	}
}

func TestSnippet_MultiLineSecret(t *testing.T) {
	key := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nAAAABBBBCCCCDDDD\n-----END PRIVATE KEY-----"
	file := "# deploy key\nkey: |\n" + key + "\nother: 1\n"
	got := buildSnippet(context.Background(), blobs(map[string]string{"c:k.yml": file}), "",
		gitleaksReport{Commit: "c", File: "k.yml", StartLine: 3, EndLine: 6, Secret: key})
	for _, part := range strings.Split(key, "\n")[1:] {
		if strings.Contains(got, part) {
			t.Fatalf("snippet leaks part of a multi-line secret (%q):\n%s", part, got)
		}
	}
	if !strings.Contains(got, ">3  ----•••••••• (masked)") || !strings.Contains(got, "other: 1") {
		t.Errorf("snippet =\n%s", got)
	}
}

func TestSnippet_NothingToShow(t *testing.T) {
	read := blobs(map[string]string{"c:bin": "a\x00b " + tok, "c:short": "x = " + tok + "\n", "c:latin1": "x = \xff" + tok})
	for name, r := range map[string]gitleaksReport{
		"no secret to mask": {Commit: "c", File: "short", StartLine: 1},
		"binary":            {Commit: "c", File: "bin", StartLine: 1, Secret: tok},
		"not utf-8":         {Commit: "c", File: "latin1", StartLine: 1, Secret: tok},
		"missing blob":      {Commit: "c", File: "gone", StartLine: 1, Secret: tok},
		"line out of range": {Commit: "c", File: "short", StartLine: 40, Secret: tok},
	} {
		if got := buildSnippet(context.Background(), read, "", r); got != "" {
			t.Errorf("%s: snippet = %q, want none", name, got)
		}
	}
}

func TestSnippet_Bounds(t *testing.T) {
	long := strings.Repeat("x", 500) + tok
	file := strings.Repeat("filler\n", 30) + long + "\n"
	got := buildSnippet(context.Background(), blobs(map[string]string{"c:f": file}), "",
		gitleaksReport{Commit: "c", File: "f", StartLine: 31, EndLine: 31, Secret: tok})
	for _, l := range strings.Split(got, "\n") {
		if len([]rune(l)) > snippetMaxLine+10 {
			t.Errorf("line not cut: %d runes", len([]rune(l)))
		}
	}
	many := buildSnippet(context.Background(), blobs(map[string]string{"c:f": strings.Repeat("y\n", 40) + tok}), "",
		gitleaksReport{Commit: "c", File: "f", StartLine: 1, EndLine: 41, Secret: tok})
	if n := strings.Count(many, "\n") + 1; n > snippetMaxLines {
		t.Errorf("%d lines, want at most %d", n, snippetMaxLines)
	}
}

func TestMaskSecret_ShortSecrets(t *testing.T) {
	for _, s := range []string{"abc", "abcdefgh", tok} {
		m := maskSecret(s)
		keep := strings.TrimSuffix(m, "•••••••• (masked)")
		if len([]rune(keep)) > len([]rune(s))/4 || len([]rune(keep)) > 4 {
			t.Errorf("maskSecret(%q) keeps %q", s, keep)
		}
	}
}

// Scan attaches the snippet and the finding carries no secret.
func TestGitleaksScan_AttachesMaskedSnippet(t *testing.T) {
	report := `[{"Description":"GitHub token","StartLine":2,"EndLine":2,"File":"a.txt","Commit":"c1","RuleID":"github-pat","Fingerprint":"c1:a.txt:github-pat:2","Secret":"` + tok + `","Match":"t=` + tok + `"}]`
	g := &Gitleaks{
		runFn:  func(context.Context, ScanScope) ([]byte, error) { return []byte(report), nil },
		blobFn: blobs(map[string]string{"c1:a.txt": "hello\nt=" + tok + "\n"}),
	}
	res, err := g.Scan(context.Background(), ScanScope{RepoPath: "/r"})
	if err != nil || len(res.Findings) != 1 {
		t.Fatalf("scan = %+v, %v", res, err)
	}
	f := res.Findings[0]
	if f.Snippet == "" || strings.Contains(f.Snippet, tok) || strings.Contains(f.Description+f.RuleID+f.FilePath, tok) {
		t.Errorf("finding = %+v", f)
	}
}

// gitBlob reads from a real bare mirror (git, no gitleaks needed).
func TestGitBlob(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	bare := buildTaintedBareMirror(t, "AKIAZ7X4QF2NLW8RTV3D")
	out, err := exec.Command("git", "-C", bare, "rev-parse", "v1-leak").Output()
	if err != nil {
		t.Fatal(err)
	}
	commit := strings.TrimSpace(string(out))
	b, err := gitBlob(context.Background(), bare, commit, "src/config.py")
	if err != nil || !strings.Contains(string(b), "AWS_ACCESS_KEY_ID") {
		t.Fatalf("gitBlob = %q, %v", b, err)
	}
	if _, err := gitBlob(context.Background(), bare, commit, "nope"); err == nil {
		t.Error("missing file: no error")
	}
}
