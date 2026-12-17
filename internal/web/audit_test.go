package web_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func auditLines(t *testing.T, out string) []map[string]any {
	t.Helper()
	var res []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["event.dataset"] == logging.AuditDataset {
			res = append(res, m)
		}
	}
	return res
}

// The web surface writes ECS audit records for sign-ins and reviewer actions,
// with the client address (behind a trusted proxy: X-Forwarded-For).
func TestAudit_SignInAndReviewerActions(t *testing.T) {
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	if _, err := mem.UpsertRepo(t.Context(), "https://github.com/acme/lib", "/m/acme/lib.git"); err != nil {
		t.Fatal(err)
	}
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("k"), false, log).WithTrustProxy(true)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	// A failed sign-in from 203.0.113.9 (via the proxy).
	r, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(url.Values{"login": {"eve@x.example"}, "password": {"guess guess guess"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// A block through the API.
	if code, body := req(t, ts, "POST", "/api/v1/repos/1/block", adminTok, map[string]any{"ref": "refs/heads/main", "reason": "malware"}); code >= 300 {
		t.Fatalf("block: %d %s", code, body)
	}

	lines := auditLines(t, buf.String())
	byAction := map[string]map[string]any{}
	for _, l := range lines {
		byAction[l["event.action"].(string)] = l
	}
	login := byAction["login"]
	if login == nil || login["event.outcome"] != "failure" || login["event.category"] != "authentication" ||
		login["source.ip"] != "203.0.113.9" || login["user.name"] != "eve@x.example" {
		t.Errorf("login audit = %v", login)
	}
	block := byAction["repo-block"]
	if block == nil || block["event.outcome"] != "success" || block["event.category"] != "configuration" ||
		block["user.name"] != "bootstrap-admin" || block["tulli.ref"] != "refs/heads/main" || block["event.reason"] != "malware" {
		t.Errorf("block audit = %v (all: %v)", block, lines)
	}
	if strings.Contains(buf.String(), "guess guess guess") {
		t.Error("a password reached the log")
	}
}
