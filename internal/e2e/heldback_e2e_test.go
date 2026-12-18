package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// Held-back refs (spec §5.9) with real git: once a ref is quarantined, a
// fetch shows one line counting the held-back refs and naming none, over
// HTTP (protocol v2, band 2) and SSH (stderr).

// Over HTTP git shows band 2 as "remote: …"; over SSH it passes the
// server's stderr through as is.
const heldBackLine = "tulli: 1 ref of this repo is held back (quarantined): " + windowWebURL + "/repos/1"

func quarantineFeature(t *testing.T, st interface {
	SetVerdict(repoID int64, ref, decision, reason string)
}) {
	t.Helper()
	st.SetVerdict(1, "refs/heads/leak-feature", verdict.DecisionQuarantined, "secret")
}

func noRefNamed(t *testing.T, out string) {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "tulli:") && strings.Contains(l, "leak-feature") {
			t.Errorf("a remote line names the hidden ref: %q", l)
		}
	}
}

func TestE2E_HTTP_HeldBackNotice(t *testing.T) {
	up := t.TempDir()
	upstream := filepath.Join(up, "example.com/acme/widget")
	makeUpstream(t, upstream, "held\n")
	makeUpstreamBranch(t, upstream, "leak-feature", "secret\n")
	s := newStackWith(t, "file://"+up, noopScanner{}, settings.Static{WebURL: windowWebURL})
	repoURL := s.ts.URL + "/repos/example.com/acme/widget"
	clone := func(proto string) string {
		t.Helper()
		cmd := exec.Command("git", "-c", "protocol.version="+proto, "clone", repoURL, filepath.Join(t.TempDir(), "c"))
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("clone: %v\n%s", err, out)
		}
		return string(out)
	}
	if out := clone("2"); strings.Contains(out, "tulli:") {
		t.Fatalf("a clean repo got a notice:\n%s", out)
	}
	quarantineFeature(t, s.st)
	out := clone("2")
	if !strings.Contains(out, "remote: "+heldBackLine) {
		t.Errorf("v2 clone lacks %q:\n%s", heldBackLine, out)
	}
	noRefNamed(t, out)
	// Protocol v0 over HTTP has no place for the line: passed through as is.
	if out := clone("0"); strings.Contains(out, "tulli:") {
		t.Errorf("v0 clone carries a notice:\n%s", out)
	}
}

func TestE2E_SSH_HeldBackNotice(t *testing.T) {
	up := t.TempDir()
	upstream := filepath.Join(up, "example.com/acme/widget")
	makeUpstream(t, upstream, "held\n")
	makeUpstreamBranch(t, upstream, "leak-feature", "secret\n")
	s := newSSHStackWith(t, "file://"+up, settings.Static{WebURL: windowWebURL})
	key, _ := registerClientKey(t, s)
	if out, err := sshGit(t, s, key, "clone", s.url("example.com/acme/widget"), filepath.Join(t.TempDir(), "a")); err != nil {
		t.Fatalf("first clone: %v\n%s", err, out)
	}
	quarantineFeature(t, s.st)
	out, err := sshGit(t, s, key, "clone", s.url("example.com/acme/widget"), filepath.Join(t.TempDir(), "b"))
	if err != nil || !strings.Contains(out, heldBackLine) {
		t.Errorf("ssh clone: %v, lacks %q:\n%s", err, heldBackLine, out)
	}
	noRefNamed(t, out)
}
