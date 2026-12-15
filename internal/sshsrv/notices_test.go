package sshsrv

import (
	"bytes"
	"context"
	"net"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
)

type fakeNotices struct {
	warn  map[int64][]string
	stale map[string]string // fingerprint → message
}

func (f fakeNotices) GitWarning(_ context.Context, uid int64) []string { return f.warn[uid] }
func (f fakeNotices) StaleByKey(_ context.Context, fp string) (string, bool) {
	m, ok := f.stale[fp]
	return m, ok
}

func dialWith(t *testing.T, gate Gate, authr auth.Authenticator, n Notices, key ssh.Signer) (*ssh.Client, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv := New(gate, authr, testSigner(t), discardLogger()).WithNotices(n)
	go func() { _ = srv.Serve(ctx, ln) }()
	c, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "git",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err == nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	return c, err
}

func bareRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	if out, err := exec.Command("git", "init", "-q", "--bare", dir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	return dir
}

// The warning goes to stderr before upload-pack; stdout is the untouched
// protocol stream.
func TestSSH_WindowWarningOnStderrOnly(t *testing.T) {
	key := testSigner(t)
	fp := ssh.FingerprintSHA256(key.PublicKey())
	gate := &fakeGate{adm: core.Admission{Allowed: true, RepoPath: bareRepo(t)}}
	authr := fakeAuth{keys: map[string]auth.Identity{fp: {UserID: 3, Login: "dev", Kind: auth.KindHuman}}}
	lines := []string{"tulli: your access ends on 2027-01-13 (no sign-in for 23 days).", "tulli: sign in at https://t.example/login to keep git working."}
	client, err := dialWith(t, gate, authr, fakeNotices{warn: map[int64][]string{3: lines}}, key)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	sess.Stdout, sess.Stderr = &stdout, &stderr
	sess.Stdin = strings.NewReader("0000") // flush: end the conversation after the advertisement
	_ = sess.Run("git-upload-pack '/github.com/acme/widget'")
	if want := strings.Join(lines, "\n") + "\n"; stderr.String() != want {
		t.Errorf("stderr = %q, want %q", stderr.String(), want)
	}
	if strings.Contains(stdout.String(), "tulli:") {
		t.Errorf("the warning leaked into the protocol stream: %q", stdout.String())
	}
	if out := stdout.String(); len(out) < 4 || !isHex(out[:4]) {
		t.Errorf("stdout is not a pkt-line stream: %q", out)
	}

	// Another user gets nothing.
	other := testSigner(t)
	authr.keys[ssh.FingerprintSHA256(other.PublicKey())] = auth.Identity{UserID: 4, Login: "else", Kind: auth.KindHuman}
	client2, err := dialWith(t, gate, authr, fakeNotices{warn: map[int64][]string{3: lines}}, other)
	if err != nil {
		t.Fatal(err)
	}
	if stderr, _ := runExecStdin(t, client2, "git-upload-pack '/github.com/acme/widget'"); stderr != "" {
		t.Errorf("another user's fetch got %q", stderr)
	}
}

func runExecStdin(t *testing.T, client *ssh.Client, command string) (string, int) {
	t.Helper()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	var stderr bytes.Buffer
	sess.Stderr, sess.Stdin = &stderr, strings.NewReader("0000")
	if err := sess.Run(command); err != nil {
		if ee, ok := err.(*ssh.ExitError); ok {
			return stderr.String(), ee.ExitStatus()
		}
		return stderr.String(), -1
	}
	return stderr.String(), 0
}

func isHex(s string) bool {
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

// A stale-disabled key is told why and exits 1; the gate is never asked,
// on any session of the connection. Other unknown keys still fail the
// handshake.
func TestSSH_StaleKeyGetsExplanationNeverAdmitted(t *testing.T) {
	key := testSigner(t)
	fp := ssh.FingerprintSHA256(key.PublicKey())
	msg := "tulli: your access ended on 2027-01-13 because you have not signed in for 30 days. Sign in at https://t.example/login to restore it."
	gate := &fakeGate{adm: core.Admission{Allowed: true, RepoPath: "/nonexistent"}}
	n := fakeNotices{stale: map[string]string{fp: msg}}
	client, err := dialWith(t, gate, fakeAuth{}, n, key)
	if err != nil {
		t.Fatalf("a stale key must pass the handshake to be told why: %v", err)
	}
	for i, cmd := range []string{"git-upload-pack '/github.com/acme/widget'", "git-upload-pack '/github.com/acme/other'", "bash -i"} {
		stderr, code := runExecStdin(t, client, cmd)
		if code != 1 || strings.TrimSpace(stderr) != msg {
			t.Errorf("session %d: exit %d stderr %q", i, code, stderr)
		}
	}
	if gate.admitted {
		t.Error("a stale key reached the gate")
	}

	if _, err := dialWith(t, gate, fakeAuth{}, n, testSigner(t)); err == nil {
		t.Error("an unknown, non-stale key passed the handshake")
	}
}
