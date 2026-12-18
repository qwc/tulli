package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/httpsrv"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/store"
)

// anonPolicy is changed by the test while the server reads it.
type anonPolicy struct {
	mu   sync.Mutex
	mode string
	from time.Time
}

func (p *anonPolicy) AnonymousFetch() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.mode
}
func (p *anonPolicy) AnonymousFetchRefuseFrom() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.from
}
func (p *anonPolicy) PublicWebURL() string { return windowWebURL }

// anonymous_fetch with real git (spec §5.9): warn shows a remote: line and
// the clone is intact; refuse makes git fail without a token, and a git
// token still works.
func TestE2E_HTTP_AnonymousFetch(t *testing.T) {
	up := t.TempDir()
	upstream := filepath.Join(up, "example.com/acme/widget")
	makeUpstream(t, upstream, "anon\n")
	pol := &anonPolicy{mode: settings.AnonymousFetchWarn, from: time.Date(2099, 1, 31, 0, 0, 0, 0, time.UTC)}
	s := newStackWith(t, "file://"+up, noopScanner{}, nil, func(srv *httpsrv.Server, _ *store.Mem) { srv.WithAnonymousPolicy(pol) })
	windowPerson(t, s.st, time.Hour, "tok")
	repoURL := s.ts.URL + "/repos/example.com/acme/widget"

	git := func(tok string, args ...string) (string, error) {
		pre := []string{"-c", "credential.helper="}
		if tok != "" {
			pre = append(pre, "-c", "http.extraHeader=Authorization: Bearer "+tok)
		}
		cmd := exec.Command("git", append(pre, args...)...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS=")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	dst := filepath.Join(t.TempDir(), "warn")
	out, err := git("", "clone", repoURL, dst)
	if err != nil || !strings.Contains(out, "remote: tulli: anonymous fetching stops on 2099-01-31. Get a git token: "+windowWebURL+"/setup") {
		t.Fatalf("warn clone: err %v, output:\n%s", err, out)
	}
	checkClone(t, dst, upstream)
	if out, err := git("tok", "clone", repoURL, filepath.Join(t.TempDir(), "tok")); err != nil || strings.Contains(out, "tulli:") {
		t.Errorf("clone with a token under warn: err %v\n%s", err, out)
	}

	pol.mu.Lock()
	pol.mode = settings.AnonymousFetchRefuse
	pol.mu.Unlock()
	out, err = git("", "clone", repoURL, filepath.Join(t.TempDir(), "refused"))
	t.Logf("refused clone output:\n%s", out)
	if err == nil || !strings.Contains(out, "Authentication failed") && !strings.Contains(out, "could not read Username") {
		t.Errorf("refused clone: err %v, output:\n%s", err, out)
	}
	tokDst := filepath.Join(t.TempDir(), "tok2")
	if out, err := git("tok", "clone", repoURL, tokDst); err != nil {
		t.Fatalf("clone with a token under refuse: %v\n%s", err, out)
	}
	checkClone(t, tokDst, upstream)
}
