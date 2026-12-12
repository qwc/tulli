package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func lines(t *testing.T, b []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		if len(l) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(l, &m); err != nil {
			t.Fatalf("not JSON: %s", l)
		}
		out = append(out, m)
	}
	return out
}

func TestJSON_IsECSShaped(t *testing.T) {
	var buf bytes.Buffer
	log, _, err := New(&buf, Config{Format: "json"})
	if err != nil {
		t.Fatal(err)
	}
	log.Warn("mirror refresh failed", "repo", "github.com/a/b", "err", errors.New("timeout"))
	log.Debug("hidden at info")
	got := lines(t, buf.Bytes())
	if len(got) != 1 {
		t.Fatalf("lines = %d, want 1 (debug filtered)", len(got))
	}
	m := got[0]
	ts, _ := m["@timestamp"].(string)
	if _, err := time.Parse(time.RFC3339Nano, ts); err != nil || !strings.HasSuffix(ts, "Z") {
		t.Errorf("@timestamp = %q", ts)
	}
	want := map[string]any{"log.level": "warn", "message": "mirror refresh failed", "ecs.version": ECSVersion,
		"service.name": "tulli", "error.message": "timeout", "repo": "github.com/a/b"}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %v", k, m[k], v)
		}
	}
	for _, k := range []string{"time", "level", "msg", "err"} {
		if _, ok := m[k]; ok {
			t.Errorf("slog key %q not renamed", k)
		}
	}
}

func TestAudit_ShapeAndSourceIP(t *testing.T) {
	var buf bytes.Buffer
	log, _, _ := New(&buf, Config{Format: "json"})
	ctx := WithSourceIP(context.Background(), "10.1.2.3")
	Audit(ctx, log, "login", Failure, "user.name", "ann@corp.example")
	Audit(ctx, log, "token-revoke", Success, "user.id", 4)
	Audit(context.Background(), log, "repo-block", Success)
	got := lines(t, buf.Bytes())
	if len(got) != 3 {
		t.Fatalf("lines = %d", len(got))
	}
	for i, want := range []struct{ cat, action, outcome string }{
		{"authentication", "login", "failure"}, {"iam", "token-revoke", "success"}, {"configuration", "repo-block", "success"},
	} {
		m := got[i]
		if m["event.dataset"] != AuditDataset || m["event.kind"] != "event" || m["event.category"] != want.cat ||
			m["event.action"] != want.action || m["event.outcome"] != want.outcome {
			t.Errorf("audit line %d = %v", i, m)
		}
	}
	if got[0]["source.ip"] != "10.1.2.3" || got[0]["user.name"] != "ann@corp.example" {
		t.Errorf("attrs = %v", got[0])
	}
	if _, ok := got[2]["source.ip"]; ok {
		t.Error("source.ip without one in the context")
	}
}

func TestAuditFile_OnlyAuditRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	var buf bytes.Buffer
	log, closeFn, err := New(&buf, Config{Format: "text", AuditFile: path})
	if err != nil {
		t.Fatal(err)
	}
	log.Info("serve", "repo", "x")
	Audit(context.Background(), log, "user-disable", Success, "target.user.id", 9)
	log.With("event.dataset", AuditDataset).Info("audit via With")
	if err := closeFn(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	got := lines(t, b)
	if len(got) != 2 || got[0]["event.action"] != "user-disable" {
		t.Errorf("audit file = %s", b)
	}
	if !strings.Contains(buf.String(), "serve") || !strings.Contains(buf.String(), "user-disable") {
		t.Errorf("main log lost records: %s", buf.String())
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("audit file mode %v, want 0600", fi.Mode().Perm())
	}
}

func TestConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if c := FromEnv(env(nil)); c.Format != "text" {
		t.Errorf("default format %q", c.Format)
	}
	if c := FromEnv(env(map[string]string{"TULLI_ENV": "production"})); c.Format != "json" {
		t.Errorf("production default %q", c.Format)
	}
	if c := FromEnv(env(map[string]string{"TULLI_ENV": "production", "TULLI_LOG_FORMAT": "text"})); c.Format != "text" {
		t.Errorf("explicit format overridden: %q", c.Format)
	}
	for _, bad := range []Config{{Format: "xml"}, {Level: "loud"}} {
		if _, _, err := New(&bytes.Buffer{}, bad); err == nil {
			t.Errorf("config %+v accepted", bad)
		}
	}
}

type recSink struct{ got []map[string]any }

func (r *recSink) AuditRecord(_ context.Context, f map[string]any) { r.got = append(r.got, f) }

// The audit sink (webhooks, spec §5.2) gets every audit record, also through
// derived loggers, and nothing else; stdout keeps getting everything.
func TestWithAuditSink(t *testing.T) {
	var buf bytes.Buffer
	base, _, err := New(&buf, Config{Format: "json"})
	if err != nil {
		t.Fatal(err)
	}
	sink := &recSink{}
	log := WithAuditSink(base, sink).With("component", "web")

	log.Info("ordinary line", "x", 1)
	Audit(WithSourceIP(context.Background(), "203.0.113.7"), log, "token-revoke", Success,
		"user.name", "ann", "token.id", int64(4), "err", errors.New("none"))
	log.With("event.dataset", AuditDataset).Info("audit via With", "event.action", "custom")

	if len(sink.got) != 2 {
		t.Fatalf("sink got %d records, want 2 (audit only): %v", len(sink.got), sink.got)
	}
	f := sink.got[0]
	for k, want := range map[string]any{
		"event.action": "token-revoke", "event.outcome": "success", "event.category": "iam",
		"event.dataset": AuditDataset, "user.name": "ann", "token.id": int64(4),
		"source.ip": "203.0.113.7", "component": "web", "error.message": "none",
	} {
		if got := f[k]; got != want {
			t.Errorf("%s = %#v, want %#v", k, f[k], want)
		}
	}
	if f["@timestamp"] == "" || f["message"] != "audit: token-revoke success" {
		t.Errorf("record = %v", f)
	}
	if sink.got[1]["event.action"] != "custom" {
		t.Errorf("audit via With: %v", sink.got[1])
	}
	if n := len(lines(t, buf.Bytes())); n != 3 {
		t.Errorf("stdout got %d lines, want all 3", n)
	}
}
