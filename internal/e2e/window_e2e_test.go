package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/httpsrv"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/sshsrv"
	"codeberg.org/qwc/tulli/internal/store"
)

// The sign-in window in git's own output (spec §5.4), with real git.

const windowWebURL = "https://tulli.example"

func windowNotices(st *store.Mem) *oidc.Notices {
	return oidc.NewNotices(st, func() string { return windowWebURL }, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// windowPerson is an OIDC account of a provider with a 30-day window whose
// last sign-in was ago, with an SSH key (returned as a key file) and a git
// token.
func windowPerson(t *testing.T, st *store.Mem, ago time.Duration, token string) (uid int64, keyPath string) {
	t.Helper()
	ctx := context.Background()
	p, ok, _ := st.OIDCProviderBySlug(ctx, "contoso")
	if !ok {
		n, err := oidc.Normalize(oidc.Provider{Slug: "contoso", Name: "Contoso", Type: oidc.TypeOIDC,
			Issuer: "https://idp.example.org", ClientID: "c", SecretRef: "file:c", MaxSignInAge: 30 * 24 * time.Hour, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		if p, err = st.CreateOIDCProvider(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	uid, err := st.CreateUser(ctx, auth.NewUser{Name: "Pat " + token, Email: token + "@example.org", Role: auth.RoleViewer,
		Kind: auth.KindHuman, Source: auth.SourceOIDC})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.LinkExternalID(ctx, uid, p.IdentityProvider(), "sub-"+token); err != nil {
		t.Fatal(err)
	}
	if err := st.TouchExternalLogin(ctx, p.IdentityProvider(), "sub-"+token, time.Now().Add(-ago)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateToken(ctx, auth.NewToken{UserID: uid, Hash: auth.HashToken(token), Name: "laptop",
		Scopes: []auth.Scope{auth.ScopeGit}}); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "")
	keyPath = filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)
	if err := st.InsertSSHKey(ctx, uid, ssh.FingerprintSHA256(sshPub), string(ssh.MarshalAuthorizedKey(sshPub))); err != nil {
		t.Fatal(err)
	}
	return uid, keyPath
}

// checkClone verifies the clone against the upstream: same HEAD commit, and
// git fsck accepts every object.
func checkClone(t *testing.T, dst, upstream string) {
	t.Helper()
	revs := func(dir string) string {
		out, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
		if err != nil {
			t.Fatalf("rev-parse in %s: %v", dir, err)
		}
		return strings.TrimSpace(string(out))
	}
	if a, b := revs(dst), revs(upstream); a != b {
		t.Errorf("clone HEAD %s, upstream %s", a, b)
	}
	if out, err := exec.Command("git", "-C", dst, "fsck", "--full", "--strict").CombinedOutput(); err != nil {
		t.Errorf("fsck: %v\n%s", err, out)
	}
}

func TestE2E_SSH_WindowWarningAndStaleRefusal(t *testing.T) {
	up := t.TempDir()
	upstream := filepath.Join(up, "example.com/acme/widget")
	makeUpstream(t, upstream, "window\n")
	s := newSSHStackWith(t, "file://"+up, nil, func(srv *sshsrv.Server, st *store.Mem) { srv.WithNotices(windowNotices(st)) })
	ctx := context.Background()

	_, soonKey := windowPerson(t, s.st, 25*24*time.Hour, "soon")
	dst := filepath.Join(t.TempDir(), "soon")
	out, err := sshGit(t, s, soonKey, "clone", s.url("example.com/acme/widget"), dst)
	if err != nil {
		t.Fatalf("clone in the last week of the window failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "tulli: your access ends on") || !strings.Contains(out, "(no sign-in for 25 days)") ||
		!strings.Contains(out, "sign in at "+windowWebURL+"/login to keep git working") {
		t.Errorf("no window warning in git's output:\n%s", out)
	}
	checkClone(t, dst, upstream)

	_, freshKey := windowPerson(t, s.st, 24*time.Hour, "fresh")
	out, err = sshGit(t, s, freshKey, "clone", s.url("example.com/acme/widget"), filepath.Join(t.TempDir(), "fresh"))
	if err != nil || strings.Contains(out, "tulli:") {
		t.Errorf("fresh account: err %v, output:\n%s", err, out)
	}
	robotKey, _ := registerClientKey(t, s) // a robot (no window)
	if out, err := sshGit(t, s, robotKey, "clone", s.url("example.com/acme/widget"), filepath.Join(t.TempDir(), "robot")); err != nil || strings.Contains(out, "tulli:") {
		t.Errorf("robot: err %v, output:\n%s", err, out)
	}

	// After the window: the explanation and a failed clone.
	staleUID, staleKey := windowPerson(t, s.st, 31*24*time.Hour, "stale")
	if err := s.st.DisableUser(ctx, staleUID, auth.DisabledStale, time.Now()); err != nil {
		t.Fatal(err)
	}
	out, err = sshGit(t, s, staleKey, "clone", s.url("example.com/acme/widget"), filepath.Join(t.TempDir(), "stale"))
	if err == nil || !strings.Contains(out, "tulli: your access ended on") || !strings.Contains(out, "signed in for 30 days") {
		t.Errorf("stale key: err %v, output:\n%s", err, out)
	}
	// An admin disable gets the generic refusal.
	if err := s.st.DisableUser(ctx, staleUID, auth.DisabledByAdmin, time.Now()); err != nil {
		t.Fatal(err)
	}
	out, err = sshGit(t, s, staleKey, "clone", s.url("example.com/acme/widget"), filepath.Join(t.TempDir(), "admin"))
	if err == nil || strings.Contains(out, "your access") || !strings.Contains(out, "Permission denied") {
		t.Errorf("admin-disabled key: err %v, output:\n%s", err, out)
	}
}

func TestE2E_HTTP_StaleTokenExplained(t *testing.T) {
	up := t.TempDir()
	upstream := filepath.Join(up, "example.com/acme/widget")
	makeUpstream(t, upstream, "window\n")
	s := newStackWith(t, "file://"+up, noopScanner{}, nil, func(srv *httpsrv.Server, st *store.Mem) { srv.WithNotices(windowNotices(st)) })
	ctx := context.Background()

	clone := func(tok string) (string, error) {
		cmd := exec.Command("git", "-c", "http.extraHeader=Authorization: Bearer "+tok, "clone",
			s.ts.URL+"/repos/example.com/acme/widget", filepath.Join(t.TempDir(), "c"))
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	windowPerson(t, s.st, 25*24*time.Hour, "soon")
	if out, err := clone("soon"); err != nil {
		t.Fatalf("token in the last week: %v\n%s", err, out)
	}

	uid, _ := windowPerson(t, s.st, 31*24*time.Hour, "stale")
	if err := s.st.DisableUser(ctx, uid, auth.DisabledStale, time.Now()); err != nil {
		t.Fatal(err)
	}
	out, err := clone("stale")
	if err == nil || !strings.Contains(out, "tulli: your access ended on") || !strings.Contains(out, windowWebURL+"/login") {
		t.Errorf("stale token: err %v, output:\n%s", err, out)
	}
	if err := s.st.DisableUser(ctx, uid, auth.DisabledByAdmin, time.Now()); err != nil {
		t.Fatal(err)
	}
	out, err = clone("stale")
	if err == nil || strings.Contains(out, "your access") {
		t.Errorf("admin-disabled token: err %v, output:\n%s", err, out)
	}
}

// Over HTTP the warning rides a band-2 packet in the response of a protocol
// v2 fetch (git.NoticeWriter). Real git shows it as remote: lines, and the
// clone is the same as one without it.
func TestE2E_HTTP_WindowWarning(t *testing.T) {
	up := t.TempDir()
	upstream := filepath.Join(up, "example.com/acme/widget")
	makeUpstream(t, upstream, "window\n")
	makeUpstreamBranch(t, upstream, "feature", "second\n")
	s := newStackWith(t, "file://"+up, noopScanner{}, nil, func(srv *httpsrv.Server, st *store.Mem) { srv.WithNotices(windowNotices(st)) })
	windowPerson(t, s.st, 25*24*time.Hour, "soon")
	windowPerson(t, s.st, 24*time.Hour, "fresh")
	repoURL := s.ts.URL + "/repos/example.com/acme/widget"

	git := func(tok string, args ...string) (string, error) {
		pre := []string{}
		if tok != "" {
			pre = append(pre, "-c", "http.extraHeader=Authorization: Bearer "+tok)
		}
		cmd := exec.Command("git", append(pre, args...)...)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	warned := func(out string) bool {
		return strings.Contains(out, "remote: tulli: your access ends on") &&
			strings.Contains(out, "(no sign-in for 25 days).") &&
			strings.Contains(out, "remote: tulli: sign in at "+windowWebURL+"/login to keep git working.")
	}
	objects := func(dir string) string {
		out, err := exec.Command("git", "-C", dir, "rev-list", "--objects", "--all").Output()
		if err != nil {
			t.Fatalf("rev-list in %s: %v", dir, err)
		}
		return string(out)
	}

	// The reference: a clone by someone without a warning.
	ref := filepath.Join(t.TempDir(), "ref")
	if out, err := git("fresh", "clone", repoURL, ref); err != nil || strings.Contains(out, "tulli:") {
		t.Fatalf("fresh clone: %v\n%s", err, out)
	}
	checkClone(t, ref, upstream)

	// Protocol v2 (git's default): the warning, and the same objects.
	dst := filepath.Join(t.TempDir(), "v2")
	out, err := git("soon", "-c", "protocol.version=2", "clone", repoURL, dst)
	if err != nil || !warned(out) {
		t.Fatalf("v2 clone: err %v, output:\n%s", err, out)
	}
	checkClone(t, dst, upstream)
	if objects(dst) != objects(ref) {
		t.Error("the clone with the warning has different objects")
	}

	// A quiet clone still shows it (git prints band 2 regardless).
	if out, err := git("soon", "clone", "-q", repoURL, filepath.Join(t.TempDir(), "quiet")); err != nil || !warned(out) {
		t.Errorf("quiet clone: err %v, output:\n%s", err, out)
	}

	// Protocol v0 and v1 have no place for it: clone works, no warning.
	for _, v := range []string{"0", "1"} {
		d := filepath.Join(t.TempDir(), "v"+v)
		out, err := git("soon", "-c", "protocol.version="+v, "clone", repoURL, d)
		if err != nil || strings.Contains(out, "tulli:") {
			t.Errorf("protocol v%s clone: err %v, output:\n%s", v, err, out)
		}
		checkClone(t, d, upstream)
		if objects(d) != objects(ref) {
			t.Errorf("protocol v%s clone has different objects", v)
		}
	}

	// Shallow clone: the response has a shallow-info section.
	shallow := filepath.Join(t.TempDir(), "shallow")
	if out, err := git("soon", "clone", "--depth", "1", "--no-single-branch", repoURL, shallow); err != nil || !warned(out) {
		t.Errorf("shallow clone: err %v, output:\n%s", err, out)
	}
	checkClone(t, shallow, upstream)

	// Partial clone: the checkout fetches the blobs in a second v2 fetch.
	run(t, "", "git", "-C", filepath.Join(s.mirrors, "example.com/acme/widget.git"), "config", "uploadpack.allowFilter", "true")
	partial := filepath.Join(t.TempDir(), "partial")
	out, err = git("soon", "clone", "--filter=blob:none", repoURL, partial)
	if err != nil || !warned(out) {
		t.Errorf("partial clone: err %v, output:\n%s", err, out)
	}
	if p, _ := exec.Command("git", "-C", partial, "config", "remote.origin.promisor").Output(); strings.TrimSpace(string(p)) != "true" {
		t.Error("the partial clone is not partial (filter not allowed on the mirror?)")
	}
	if strings.Count(out, "remote: tulli: your access ends on") < 2 {
		t.Errorf("the lazy blob fetch should also warn:\n%s", out)
	}
	checkClone(t, partial, upstream)

	// ls-remote has no pack and no side-band: nothing added, still works.
	out, err = git("soon", "ls-remote", repoURL)
	if err != nil || strings.Contains(out, "tulli:") || !strings.Contains(out, "refs/heads/feature") {
		t.Errorf("ls-remote: err %v, output:\n%s", err, out)
	}

	// A fetch with nothing new sends no fetch command (only ls-refs), so its
	// response has no side-band to carry the warning.
	if out, err := git("soon", "-C", dst, "fetch", "origin"); err != nil || strings.Contains(out, "tulli:") {
		t.Errorf("no-op fetch: err %v, output:\n%s", err, out)
	}

	// Anonymous: never.
	if out, err := git("", "clone", repoURL, filepath.Join(t.TempDir(), "anon")); err != nil || strings.Contains(out, "tulli:") {
		t.Errorf("anonymous clone: err %v, output:\n%s", err, out)
	}
}
