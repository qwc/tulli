package git

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// cutWriter keeps what the backend writes and sends all but the last cut
// bytes once the backend is done: a response that ends early.
type cutWriter struct {
	http.ResponseWriter
	buf bytes.Buffer
	cut int
}

func (c *cutWriter) Write(b []byte) (int, error) { return c.buf.Write(b) }

func (c *cutWriter) done() {
	b := c.buf.Bytes()
	_, _ = c.ResponseWriter.Write(b[:max(0, len(b)-c.cut)])
}

// With real git: a response that ends early gets nothing inserted, and git
// fails as it would without the writer; a whole one gets the notice.
func TestNoticeWriter_RealGitTruncated(t *testing.T) {
	bare := makeBareRepoWithFile(t, "README.md", strings.Repeat("some content\n", 200))
	backend, err := NewBackend()
	if err != nil {
		t.Skipf("git http-backend unavailable: %v", err)
	}
	cut := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verb := VerbInfoRefs
		if strings.HasSuffix(r.URL.Path, "/"+VerbUploadPack) {
			verb = VerbUploadPack
		}
		nw := NewNoticeWriter(w, r, noticeLines)
		if verb == VerbUploadPack && IsV2UploadPack(r) && cut > 0 {
			cw := &cutWriter{ResponseWriter: nw, cut: cut}
			backend.Serve(cw, r, bare, verb)
			cw.done()
		} else {
			backend.Serve(nw, r, bare, verb)
		}
		_, _ = nw.Finish()
	})
	ts := httptest.NewServer(h)
	defer ts.Close()

	clone := func() (string, error) {
		cmd := exec.Command("git", "-c", "protocol.version=2", "clone", ts.URL+"/m.git", filepath.Join(t.TempDir(), "c"))
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := clone()
	if err != nil || !strings.Contains(out, "remote: "+noticeLines[0]) {
		t.Fatalf("whole response: err %v, output:\n%s", err, out)
	}
	// Cut inside the final flush, just before it, inside the pack.
	for _, n := range []int{2, 4, 40} {
		cut = n
		out, err := clone()
		if err == nil || strings.Contains(out, "tulli:") {
			t.Errorf("cut %d bytes: err %v, output:\n%s", n, err, out)
		}
	}
}
