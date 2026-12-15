package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func valid() Webhook {
	return Webhook{Name: "room", Format: FormatMatrix, URL: "https://matrix.example.org/",
		Target: "!abc:example.org", Events: []string{TypeTriagePending, TypeQuarantine, TypeQuarantine},
		SecretRef: "env:TULLI_WEBHOOK_SECRET_ROOM", Enabled: true}
}

func TestNormalize(t *testing.T) {
	h, err := Normalize(valid())
	if err != nil {
		t.Fatal(err)
	}
	if h.URL != "https://matrix.example.org" || strings.Join(h.Events, ",") != "quarantine,triage.pending" {
		t.Errorf("normalized = %+v", h)
	}

	bad := map[string]func(*Webhook){
		"no name":             func(h *Webhook) { h.Name = " " },
		"bad format":          func(h *Webhook) { h.Format = "slack" },
		"ftp url":             func(h *Webhook) { h.URL = "ftp://x.example" },
		"user info":           func(h *Webhook) { h.URL = "https://u:p@x.example" },
		"no events":           func(h *Webhook) { h.Events = nil },
		"unknown event":       func(h *Webhook) { h.Events = []string{"push"} },
		"test not subscribed": func(h *Webhook) { h.Events = []string{TypeTest} },
		"room alias":          func(h *Webhook) { h.Target = "#room:example.org" },
		"matrix no secret":    func(h *Webhook) { h.SecretRef = "" },
		"matrix query":        func(h *Webhook) { h.URL = "https://matrix.example.org/?x=1" },
		"bad secret ref":      func(h *Webhook) { h.SecretRef = "env:TULLI_SESSION_SECRET" },
		"ntfy topic":          func(h *Webhook) { h.Format, h.Target = FormatNtfy, "a/b" },
		"json with target":    func(h *Webhook) { h.Format, h.Target = FormatJSON, "x" },
	}
	for name, mutate := range bad {
		h := valid()
		mutate(&h)
		if _, err := Normalize(h); err == nil {
			t.Errorf("%s: accepted %+v", name, h)
		}
	}

	j := Webhook{Name: "ci", Format: FormatJSON, URL: "https://hooks.example.org/in?key=1", Events: []string{TypeQuarantine}}
	if _, err := Normalize(j); err != nil {
		t.Errorf("json with query rejected: %v", err)
	}
	n := Webhook{Name: "phone", Format: FormatNtfy, URL: "http://10.0.0.5:8080", Target: "tulli_alerts", Events: []string{TypeQuarantine}}
	if _, err := Normalize(n); err != nil {
		t.Errorf("ntfy on a private address without secret rejected: %v", err)
	}
}

// A webhook must not be able to name a secret outside its own namespace:
// with an admin-chosen URL, that would send e.g. the session secret away.
func TestSecretRefStaysInItsLane(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "matrix_token"), []byte("syt_abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"TULLI_WEBHOOK_SECRET_NTFY": " tk_123 ", "TULLI_SESSION_SECRET": "do-not-send"}
	r := SecretResolver{Getenv: func(k string) string { return env[k] }, Dir: dir}

	for ref, want := range map[string]string{"env:TULLI_WEBHOOK_SECRET_NTFY": "tk_123", "file:matrix_token": "syt_abc", "": ""} {
		got, err := r.Resolve(ref)
		if err != nil || string(got) != want {
			t.Errorf("Resolve(%q) = %q %v, want %q", ref, got, err, want)
		}
	}
	for _, ref := range []string{
		"env:TULLI_SESSION_SECRET", "env:TULLI_SMTP_URL", "env:HOME", "env:TULLI_WEBHOOK_SECRET_",
		"file:../etc/passwd", "file:/etc/passwd", "file:..", "file:.hidden", "file:a/b", "plain-secret",
		"env:TULLI_WEBHOOK_SECRET_UNSET", "file:missing",
	} {
		if got, err := r.Resolve(ref); err == nil {
			t.Errorf("Resolve(%q) = %q, want an error", ref, got)
		}
	}
}

// The test vector from the Standard Webhooks specification.
func TestSign_StandardWebhooksVector(t *testing.T) {
	got := Sign([]byte("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"), "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330,
		[]byte(`{"test": 2432232314}`))
	if want := "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="; got != want {
		t.Errorf("Sign = %s, want %s", got, want)
	}
}

func hostileQuarantine() Event {
	return QuarantineEvent("6f1c2e1a-0000-4000-8000-000000000001", QuarantineData{
		RepoID: 7, Repo: "github.com/acme/lib", Refs: []string{"refs/heads/<script>alert(1)</script>\nX-Evil: 1"},
		Reason: "secret found", Recipients: []Recipient{{UserID: 1, Login: "ann"}},
	}, "https://tulli.example", time.Unix(1700000000, 0))
}

func TestBuildRequest_JSON(t *testing.T) {
	h := Webhook{ID: 3, Format: FormatJSON, URL: "https://hooks.example.org/in"}
	ev := hostileQuarantine()
	now := time.Unix(1700000100, 0)
	req, err := BuildRequest(context.Background(), h, ev, []byte("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"), now)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(req.Body)
	if req.Method != "POST" || req.URL.String() != h.URL || req.Header.Get("webhook-id") != ev.ID || req.Header.Get("webhook-timestamp") != "1700000100" {
		t.Errorf("request = %s %s %v", req.Method, req.URL, req.Header)
	}
	if sig := req.Header.Get("webhook-signature"); sig != Sign([]byte("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"), ev.ID, 1700000100, body) {
		t.Errorf("signature %q does not verify", sig)
	}
	var env struct {
		Type, ID  string
		Timestamp time.Time
		Data      QuarantineData
		Title     *string
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	if env.Type != TypeQuarantine || env.ID != ev.ID || env.Data.RepoID != 7 || env.Data.Recipients[0].Login != "ann" || env.Title != nil {
		t.Errorf("envelope = %+v (title must not leak into the envelope)", env)
	}
	// Unsigned without a secret.
	req, _ = BuildRequest(context.Background(), h, ev, nil, now)
	if req.Header.Get("webhook-signature") != "" {
		t.Error("signed without a secret")
	}
}

func TestBuildRequest_Matrix(t *testing.T) {
	h := Webhook{ID: 4, Format: FormatMatrix, URL: "https://matrix.example.org", Target: "!room:example.org"}
	ev := hostileQuarantine()
	req, err := BuildRequest(context.Background(), h, ev, []byte("syt_token"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wantPath := "/_matrix/client/v3/rooms/%21room:example.org/send/m.room.message/" + MatrixTxnID(ev.ID, 4)
	if req.Method != "PUT" || req.URL.EscapedPath() != wantPath {
		t.Errorf("request = %s %s, want PUT %s", req.Method, req.URL.EscapedPath(), wantPath)
	}
	if req.Header.Get("Authorization") != "Bearer syt_token" {
		t.Errorf("auth header = %q", req.Header.Get("Authorization"))
	}
	var msg matrixMessage
	_ = json.NewDecoder(req.Body).Decode(&msg)
	if msg.MsgType != "m.notice" || msg.Format != "org.matrix.custom.html" {
		t.Errorf("message = %+v", msg)
	}
	if strings.Contains(msg.FormattedBody, "<script>") || !strings.Contains(msg.FormattedBody, "&lt;script&gt;") {
		t.Errorf("upstream ref name not escaped in HTML: %s", msg.FormattedBody)
	}
	if !strings.Contains(msg.Body, "https://tulli.example/repos/7") {
		t.Errorf("plain body lacks the link: %s", msg.Body)
	}
	// Retries reuse the transaction ID, so the homeserver drops duplicates.
	again, _ := BuildRequest(context.Background(), h, ev, []byte("syt_token"), time.Now().Add(time.Hour))
	if again.URL.String() != req.URL.String() {
		t.Error("transaction ID changed between attempts")
	}
}

func TestBuildRequest_Ntfy(t *testing.T) {
	h := Webhook{ID: 5, Format: FormatNtfy, URL: "https://ntfy.example.org", Target: "tulli"}
	ev := hostileQuarantine()
	ev.Title = "tulli quarantined github.com/acme/lib ✓"
	req, err := BuildRequest(context.Background(), h, ev, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(req.Body)
	if req.Method != "POST" || req.URL.String() != "https://ntfy.example.org/tulli" {
		t.Errorf("request = %s %s", req.Method, req.URL)
	}
	if req.Header.Get("Priority") != "high" || req.Header.Get("Click") != "https://tulli.example/repos/7" ||
		req.Header.Get("Tags") != "rotating_light,tulli" || req.Header.Get("Authorization") != "" {
		t.Errorf("headers = %v", req.Header)
	}
	if req.Header.Get("Markdown") != "" {
		t.Error("ntfy message marked as Markdown")
	}
	if title := req.Header.Get("Title"); !strings.HasPrefix(title, "=?utf-8?b?") {
		t.Errorf("non-ASCII title not RFC 2047 encoded: %q", title)
	}
	if strings.ContainsAny(string(body), "\r\n") {
		t.Errorf("body not one line: %q", body)
	}
	req, _ = BuildRequest(context.Background(), h, ev, []byte("tk_abc"), time.Now())
	if req.Header.Get("Authorization") != "Bearer tk_abc" {
		t.Error("ntfy token not sent")
	}
}

func TestEvents(t *testing.T) {
	ev := hostileQuarantine()
	if strings.ContainsAny(ev.Text+ev.Title, "\r\n") {
		t.Errorf("event text has line breaks: %q", ev.Text)
	}
	if strings.Contains(string(ev.Data), "@") || strings.Contains(string(ev.Data), "email") {
		t.Errorf("quarantine data carries email: %s", ev.Data)
	}
	if !strings.Contains(ev.Text, "1 person fetched it") || ev.Priority != "high" {
		t.Errorf("quarantine text = %q", ev.Text)
	}
	wide := QuarantineEvent("", QuarantineData{RepoID: 1, Repo: "r", RepoWide: true}, "", time.Now())
	if wide.ID == "" || wide.Link != "" || !strings.Contains(wide.Text, "the whole repository") || !strings.Contains(string(wide.Data), `"refs":[]`) {
		t.Errorf("repo-wide event = %+v %s", wide, wide.Data)
	}

	tr := TriageEvent(TriageData{Kind: TriageFindings, RepoID: 2, Repo: "r", Ref: "refs/heads/main", NewFindings: 4,
		BySeverity: map[string]int{"LOW": 1, "CRITICAL": 2, "HIGH": 1}}, "https://t.example", time.Now())
	if !strings.Contains(tr.Text, "(2 critical, 1 high, 1 low)") || tr.Link != "https://t.example/triage" || tr.Type != TypeTriagePending {
		t.Errorf("triage event = %+v", tr)
	}
	held := TriageEvent(TriageData{Kind: TriageHeldRef, RepoID: 2, Repo: "r", Ref: "refs/tags/v1",
		OldSHA: "aaaaaaaaaaaaaaaaaaaa", NewSHA: "bbbbbbbbbbbbbbbbbbbb"}, "", time.Now())
	if !strings.Contains(held.Text, "refs/tags/v1") || !strings.Contains(held.Text, "aaaaaaaaaaaa to bbbbbbbbbbbb") {
		t.Errorf("held event text = %q", held.Text)
	}
}

func TestBackoffAndRetryAfter(t *testing.T) {
	if Backoff(1) != 30*time.Second || Backoff(2) != time.Minute || Backoff(30) != 6*time.Hour {
		t.Errorf("Backoff = %v %v %v", Backoff(1), Backoff(2), Backoff(30))
	}
	now := time.Now()
	if d, ok := retryAfter("120", now); !ok || d != 2*time.Minute {
		t.Errorf("retryAfter(120) = %v %v", d, ok)
	}
	if d, ok := retryAfter(now.Add(time.Hour).UTC().Format(http.TimeFormat), now); !ok || d < 59*time.Minute {
		t.Errorf("retryAfter(date) = %v %v", d, ok)
	}
	if d, _ := retryAfter("999999", now); d != 6*time.Hour {
		t.Errorf("retryAfter not capped: %v", d)
	}
	if _, ok := retryAfter("soon", now); ok {
		t.Error("garbage Retry-After accepted")
	}
}

func TestAuditEvent(t *testing.T) {
	ev := AuditEvent(map[string]any{
		"@timestamp": "2026-12-12T12:00:00Z", "message": "audit: login failure", "event.dataset": "tulli.audit",
		"event.action": "login", "event.outcome": "failure", "event.category": "authentication",
		"user.name": "eve@x.example", "source.ip": "203.0.113.9", "event.reason": "bad\npassword",
	}, "https://t.example", time.Now())
	if ev.Type != TypeAudit || ev.Priority != "low" || ev.Title != "tulli audit: login failure" {
		t.Errorf("event = %+v", ev)
	}
	if ev.Text != "login failure by eve@x.example event.reason=bad password source.ip=203.0.113.9" {
		t.Errorf("text = %q", ev.Text)
	}
	var data map[string]any
	if err := json.Unmarshal(ev.Data, &data); err != nil || data["source.ip"] != "203.0.113.9" || data["event.action"] != "login" {
		t.Errorf("data = %s %v", ev.Data, err)
	}
	long := AuditEvent(map[string]any{"event.action": "x", "event.reason": strings.Repeat("a", 2000)}, "", time.Now())
	if len(long.Text) > maxAuditText+len("…") {
		t.Errorf("text not bounded: %d bytes", len(long.Text))
	}
	if _, err := Normalize(Webhook{Name: "siem", Format: FormatJSON, URL: "https://siem.example/in", Events: []string{TypeAudit}}); err != nil {
		t.Errorf("audit subscription rejected: %v", err)
	}
}

// A teams webhook keeps its Workflows URL (which carries sig=…) behind
// secret_ref: url and target stay empty, so the API, the UI and Terraform
// state never show it.
func TestNormalize_Teams(t *testing.T) {
	ok := Webhook{Name: "channel", Format: FormatTeams, SecretRef: "file:teams_url", Events: []string{TypeQuarantine}}
	if _, err := Normalize(ok); err != nil {
		t.Fatalf("teams rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Webhook){
		"url given":    func(h *Webhook) { h.URL = "https://prod.westeurope.logic.azure.com/workflows/x?sig=abc" },
		"target given": func(h *Webhook) { h.Target = "general" },
		"no secret":    func(h *Webhook) { h.SecretRef = "" },
	} {
		h := ok
		mutate(&h)
		if _, err := Normalize(h); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBuildRequest_Teams(t *testing.T) {
	h := Webhook{ID: 6, Format: FormatTeams}
	ev := hostileQuarantine()
	ev.Text = "[click me](https://evil.example) " + ev.Text
	secret := []byte(" https://prod.westeurope.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?api-version=1&sig=SECRETSIG \n")
	req, err := BuildRequest(context.Background(), h, ev, secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "POST" || req.URL.Host != "prod.westeurope.logic.azure.com" || req.URL.Query().Get("sig") != "SECRETSIG" ||
		req.Header.Get("Content-Type") != "application/json" || req.Header.Get("Authorization") != "" {
		t.Errorf("request = %s %s %v", req.Method, req.URL, req.Header)
	}
	var msg struct {
		Type        string
		Attachments []struct {
			ContentType string
			Content     struct {
				Type, Version string
				Body          []struct {
					Type    string
					Inlines []struct{ Type, Text, Color string }
				}
				Actions []struct{ Type, Title, URL string }
			}
		}
	}
	if err := json.NewDecoder(req.Body).Decode(&msg); err != nil {
		t.Fatal(err)
	}
	if msg.Type != "message" || len(msg.Attachments) != 1 || msg.Attachments[0].ContentType != "application/vnd.microsoft.card.adaptive" {
		t.Fatalf("message = %+v", msg)
	}
	card := msg.Attachments[0].Content
	if card.Type != "AdaptiveCard" || len(card.Body) != 2 {
		t.Fatalf("card = %+v", card)
	}
	// Upstream text only in TextRuns: Teams does not render Markdown there.
	for _, b := range card.Body {
		if b.Type != "RichTextBlock" {
			t.Errorf("block %q may render Markdown", b.Type)
		}
		for _, in := range b.Inlines {
			if in.Type != "TextRun" {
				t.Errorf("inline %q", in.Type)
			}
		}
	}
	title := card.Body[0].Inlines[0]
	if title.Text != ev.Title || title.Color != "Attention" || strings.ContainsAny(title.Text, "\r\n") {
		t.Errorf("title = %+v", title)
	}
	if card.Body[1].Inlines[0].Text != ev.Text {
		t.Errorf("text = %q", card.Body[1].Inlines[0].Text)
	}
	if len(card.Actions) != 1 || card.Actions[0].Type != "Action.OpenUrl" || card.Actions[0].URL != "https://tulli.example/repos/7" {
		t.Errorf("actions = %+v", card.Actions)
	}

	// Not an https URL: refused, and the error does not repeat it.
	for _, bad := range []string{"http://prod.example/workflows?sig=SECRETSIG", "SECRETSIG", "", "https://u:SECRETSIG@x.example/"} {
		_, err := BuildRequest(context.Background(), h, ev, []byte(bad), time.Now())
		if err == nil || strings.Contains(err.Error(), "SECRETSIG") {
			t.Errorf("secret %q: err %v", bad, err)
		}
	}
	// No link: no action. Lower priority: no colour.
	ev.Link, ev.Priority = "", "default"
	req, _ = BuildRequest(context.Background(), h, ev, secret, time.Now())
	b, _ := io.ReadAll(req.Body)
	if strings.Contains(string(b), "Action.OpenUrl") || strings.Contains(string(b), "Attention") {
		t.Errorf("body = %s", b)
	}
}

// A URL secret comes out as one marker however much of it is echoed, and
// a request error names only the host.
func TestScrubURLSecretAndRequestError(t *testing.T) {
	secret := []byte("https://h.example/workflows/abc?api-version=1&sig=S3CRET%2Fx\n")
	for in, want := range map[string]string{
		"to https://h.example/workflows/abc?api-version=1&sig=S3CRET%2Fx": "to [secret]",
		"to /workflows/abc?api-version=1&sig=S3CRET%2Fx":                  "to [secret]?[secret]",
		"sig S3CRET/x":     "sig [secret]",
		"sig S3CRET%2Fx":   "sig [secret]",
		"nothing secret":   "nothing secret",
		"api-version=1 ok": "api-version=1 ok",
	} {
		if got := scrub(in, secret); got != want {
			t.Errorf("scrub(%q) = %q, want %q", in, got, want)
		}
	}
	err := &url.Error{Op: "Post", URL: "https://h.example/workflows/abc?sig=x", Err: errors.New("connection refused")}
	if got := requestError(err); got != "Post https://h.example/…: connection refused" {
		t.Errorf("requestError = %q", got)
	}
	if got := requestError(errors.New("plain")); got != "plain" {
		t.Errorf("requestError(plain) = %q", got)
	}
}
