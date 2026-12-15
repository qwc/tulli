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
