package web_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
	"codeberg.org/qwc/tulli/internal/webhook"
)

// fakeTester records test sends and enqueues them like the dispatcher does.
type fakeTester struct {
	mem  *store.Mem
	sent []int64
}

func (f *fakeTester) SendTest(ctx context.Context, h webhook.Webhook) (string, error) {
	f.sent = append(f.sent, h.ID)
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", len(f.sent))
	_, err := f.mem.EnqueueEvent(ctx, id, webhook.TypeTest, []byte(`{"type":"test"}`), webhook.Audience{Only: h.ID}, time.Now())
	return id, err
}

func newWebhookAPI(t *testing.T, withTester bool) (*httptest.Server, *store.Mem, *fakeTester, *syncBuf) {
	t.Helper()
	buf := &syncBuf{}
	log, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("k"), false, log)
	ft := &fakeTester{mem: mem}
	if withTester {
		srv.WithWebhooks(ft)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, mem, ft, buf
}

type hookJSON struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Format    string    `json:"format"`
	URL       string    `json:"url"`
	Target    string    `json:"target"`
	Events    []string  `json:"events"`
	SecretRef string    `json:"secret_ref"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

var roomBody = map[string]any{
	"name": "reviewers", "format": "matrix", "url": "https://matrix.example.org/",
	"target": "!abc:example.org", "events": []string{"triage.pending", "quarantine"},
	"secret_ref": "env:TULLI_WEBHOOK_SECRET_ROOM",
}

// Full CRUD with stable IDs (the IaC guardrail, #50): create returns the
// object, read by ID returns what was accepted, update replaces in place,
// delete makes it 404.
func TestAPI_WebhooksCRUD(t *testing.T) {
	ts, _, _, buf := newWebhookAPI(t, true)

	code, body := req(t, ts, "POST", "/api/v1/webhooks", adminTok, roomBody)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	var h hookJSON
	mustJSON(t, body, &h)
	if h.ID == 0 || h.URL != "https://matrix.example.org" || strings.Join(h.Events, ",") != "quarantine,triage.pending" ||
		!h.Enabled || h.SecretRef != "env:TULLI_WEBHOOK_SECRET_ROOM" || h.CreatedAt.IsZero() {
		t.Errorf("created = %+v", h)
	}
	path := fmt.Sprintf("/api/v1/webhooks/%d", h.ID)

	code, body = req(t, ts, "GET", path, adminTok, nil)
	var got hookJSON
	mustJSON(t, body, &got)
	if code != http.StatusOK || got.ID != h.ID || got.Name != h.Name || got.Target != h.Target || strings.Join(got.Events, ",") != strings.Join(h.Events, ",") {
		t.Errorf("read back: %d %+v", code, got)
	}
	code, body = req(t, ts, "GET", "/api/v1/webhooks", adminTok, nil)
	var list []hookJSON
	mustJSON(t, items(t, body), &list)
	if code != http.StatusOK || len(list) != 1 || list[0].ID != h.ID {
		t.Errorf("list: %d %+v", code, list)
	}

	// Replace in place; idempotent.
	upd := map[string]any{"name": "reviewers", "format": "ntfy", "url": "https://ntfy.example.org",
		"target": "tulli", "events": []string{"quarantine"}, "secret_ref": "", "enabled": false}
	for range 2 {
		code, body = req(t, ts, "PUT", path, adminTok, upd)
		mustJSON(t, body, &got)
		if code != http.StatusOK || got.ID != h.ID || got.Format != "ntfy" || got.Enabled || got.Target != "tulli" || !got.CreatedAt.Equal(h.CreatedAt) {
			t.Fatalf("put: %d %+v", code, got)
		}
	}

	if code, _ := req(t, ts, "PUT", "/api/v1/webhooks/9999", adminTok, upd); code != http.StatusNotFound {
		t.Errorf("put unknown = %d, want 404", code)
	}
	if code, _ := req(t, ts, "POST", "/api/v1/webhooks", adminTok, upd); code != http.StatusConflict {
		t.Errorf("duplicate name = %d, want 409", code)
	}
	bad := map[string]any{"name": "x", "format": "matrix", "url": "https://m.example", "target": "!r:m.example",
		"events": []string{"quarantine"}, "secret_ref": "env:TULLI_SESSION_SECRET"}
	if code, body := req(t, ts, "POST", "/api/v1/webhooks", adminTok, bad); code != http.StatusBadRequest || !strings.Contains(string(body), "TULLI_WEBHOOK_SECRET_") {
		t.Errorf("secret_ref outside the prefix = %d %s, want 400 explaining the prefix", code, body)
	}
	if code, _ := req(t, ts, "POST", "/api/v1/webhooks", adminTok, map[string]any{"name": "x", "bogus": 1}); code != http.StatusBadRequest {
		t.Errorf("unknown field = %d, want 400", code)
	}

	if code, _ := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusNoContent {
		t.Errorf("delete = %d, want 204", code)
	}
	for _, m := range []string{"GET", "DELETE"} {
		if code, _ := req(t, ts, m, path, adminTok, nil); code != http.StatusNotFound {
			t.Errorf("%s after delete = %d, want 404", m, code)
		}
	}

	actions := map[string]bool{}
	for _, l := range auditLines(t, buf.String()) {
		actions[l["event.action"].(string)] = true
	}
	for _, a := range []string{"webhook-create", "webhook-update", "webhook-delete"} {
		if !actions[a] {
			t.Errorf("no %s audit record (got %v)", a, actions)
		}
	}
}

func TestAPI_WebhooksAdminOnly(t *testing.T) {
	ts, _, _, _ := newWebhookAPI(t, true)
	_, reviewer := mkUser(t, ts, "rev", "reviewer", "robot")
	for _, c := range []struct{ m, p string }{{"GET", "/api/v1/webhooks"}, {"POST", "/api/v1/webhooks"}, {"GET", "/api/v1/webhooks/1"}} {
		if code, _ := req(t, ts, c.m, c.p, reviewer, roomBody); code != http.StatusForbidden {
			t.Errorf("reviewer %s %s = %d, want 403", c.m, c.p, code)
		}
	}
}

func TestAPI_WebhookTestAndDeliveries(t *testing.T) {
	ts, _, ft, _ := newWebhookAPI(t, true)
	_, body := req(t, ts, "POST", "/api/v1/webhooks", adminTok, roomBody)
	var h hookJSON
	mustJSON(t, body, &h)
	base := fmt.Sprintf("/api/v1/webhooks/%d", h.ID)

	code, body := req(t, ts, "POST", base+"/test", adminTok, nil)
	if code != http.StatusAccepted || !strings.Contains(string(body), "event_id") || len(ft.sent) != 1 {
		t.Fatalf("test: %d %s", code, body)
	}
	code, body = req(t, ts, "GET", base+"/deliveries", adminTok, nil)
	var ds []map[string]any
	mustJSON(t, items(t, body), &ds)
	if code != http.StatusOK || len(ds) != 1 || ds[0]["event_type"] != "test" || ds[0]["state"] != "pending" {
		t.Fatalf("deliveries: %d %s", code, body)
	}
	did := int64(ds[0]["id"].(float64))
	if code, _ := req(t, ts, "POST", fmt.Sprintf("%s/deliveries/%d/redeliver", base, did), adminTok, nil); code != http.StatusAccepted {
		t.Errorf("redeliver = %d, want 202", code)
	}
	if code, _ := req(t, ts, "POST", base+"/deliveries/9999/redeliver", adminTok, nil); code != http.StatusNotFound {
		t.Errorf("redeliver unknown = %d, want 404", code)
	}
	if code, _ := req(t, ts, "GET", "/api/v1/webhooks/9999/deliveries", adminTok, nil); code != http.StatusNotFound {
		t.Errorf("deliveries of unknown webhook = %d, want 404", code)
	}

	// Without a running dispatcher the test endpoint says so.
	ts2, _, _, _ := newWebhookAPI(t, false)
	_, body = req(t, ts2, "POST", "/api/v1/webhooks", adminTok, roomBody)
	mustJSON(t, body, &h)
	if code, _ := req(t, ts2, "POST", fmt.Sprintf("/api/v1/webhooks/%d/test", h.ID), adminTok, nil); code != http.StatusServiceUnavailable {
		t.Errorf("test without dispatcher = %d, want 503", code)
	}
}

func TestUI_Webhooks(t *testing.T) {
	ts, mem, ft, _ := newWebhookAPI(t, true)
	c := browserLogin(t, ts, adminTok)

	// A bad form keeps the values and explains.
	form := url.Values{"name": {"phone"}, "format": {"ntfy"}, "url": {"https://ntfy.example.org"},
		"target": {"bad/topic"}, "event": {"quarantine"}, "enabled": {"on"}}
	resp, err := postForm(t, c, ts, "/webhooks", form)
	if err != nil {
		t.Fatal(err)
	}
	page := readAll(resp)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(page, "ntfy topic") || !strings.Contains(page, `value="phone"`) {
		t.Fatalf("bad form: %d", resp.StatusCode)
	}

	form.Set("target", "tulli")
	resp, err = postForm(t, c, ts, "/webhooks", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/webhooks/") {
		t.Fatalf("create: %d %s", resp.StatusCode, loc)
	}
	hooks, _ := mem.ListWebhooks(context.Background())
	if len(hooks) != 1 || hooks[0].Target != "tulli" || !hooks[0].Enabled {
		t.Fatalf("stored = %+v", hooks)
	}

	resp, _ = postForm(t, c, ts, loc+"/test", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || len(ft.sent) != 1 {
		t.Fatalf("test button: %d, sent %v", resp.StatusCode, ft.sent)
	}
	code, body := getBody(t, c, ts.URL+resp.Header.Get("Location"))
	if code != http.StatusOK || !strings.Contains(body, "Test event queued") || !strings.Contains(body, "<code>test</code>") {
		t.Errorf("detail page after test: %d", code)
	}
	// Only the fixed confirmations are shown; a crafted link shows nothing.
	if _, body := getBody(t, c, ts.URL+loc+"?msg=Your+account+is+locked"); strings.Contains(body, "Your account is locked") {
		t.Error("the page shows text from the URL")
	}

	// Disable through the edit form (enabled unchecked).
	edit := url.Values{"name": {"phone"}, "format": {"ntfy"}, "url": {"https://ntfy.example.org"}, "target": {"tulli"}, "event": {"quarantine", "triage.pending"}}
	resp, _ = postForm(t, c, ts, loc, edit)
	resp.Body.Close()
	if h, _, _ := mem.WebhookByID(context.Background(), hooks[0].ID); h.Enabled || len(h.Events) != 2 {
		t.Errorf("after edit = %+v", h)
	}

	resp, _ = postForm(t, c, ts, loc+"/delete", nil)
	resp.Body.Close()
	if hooks, _ := mem.ListWebhooks(context.Background()); len(hooks) != 0 {
		t.Error("delete button did not delete")
	}
}

func readAll(resp *http.Response) string {
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// An admin action through the API ends up as an audit webhook event, through
// the same logger the audit stream uses (spec §5.2).
func TestAudit_ReachesAuditWebhook(t *testing.T) {
	buf := &syncBuf{}
	base, _, _ := logging.New(buf, logging.Config{Format: "json"})
	mem := store.NewMem()
	d := webhook.NewDispatcher(mem, webhook.SecretResolver{}, "", base)
	siem, err := mem.CreateWebhook(t.Context(), webhook.Webhook{Name: "siem", Format: webhook.FormatJSON,
		URL: "http://127.0.0.1:1/unused", Events: []string{webhook.TypeAudit}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go d.Run(ctx)

	log := logging.WithAuditSink(base, d)
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("k"), false, log).WithWebhooks(d)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	if code, body := req(t, ts, "POST", "/api/v1/webhooks", adminTok, map[string]any{"name": "phone", "format": "ntfy",
		"url": "https://ntfy.example.org", "target": "t", "events": []string{"quarantine"}}); code != http.StatusCreated {
		t.Fatalf("create webhook: %d %s", code, body)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		ds, _ := mem.ListDeliveries(t.Context(), siem.ID, 10)
		for _, dl := range ds {
			if dl.EventType == webhook.TypeAudit && strings.Contains(string(dl.Payload), `"event.action":"webhook-create"`) &&
				strings.Contains(string(dl.Payload), `"user.name":"bootstrap-admin"`) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no webhook-create audit delivery; deliveries: %+v", ds)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A teams webhook: created through the API and the form with no URL (the
// Workflows URL is a secret), and refused if someone puts the URL in.
func TestWebhooks_Teams(t *testing.T) {
	ts, mem, _, _ := newWebhookAPI(t, true)
	teams := map[string]any{"name": "channel", "format": "teams", "events": []string{"quarantine"},
		"secret_ref": "file:teams_url", "enabled": true}
	code, body := req(t, ts, "POST", "/api/v1/webhooks", adminTok, teams)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	var h hookJSON
	mustJSON(t, body, &h)
	if h.Format != "teams" || h.URL != "" || h.SecretRef != "file:teams_url" {
		t.Errorf("created = %+v", h)
	}
	teams["name"], teams["url"] = "leaky", "https://prod.westeurope.logic.azure.com/workflows/x?sig=abc"
	if code, body := req(t, ts, "POST", "/api/v1/webhooks", adminTok, teams); code != http.StatusBadRequest || !strings.Contains(string(body), "secret_ref") {
		t.Errorf("URL in the clear: %d %s", code, body)
	}

	c := browserLogin(t, ts, adminTok)
	resp, err := postForm(t, c, ts, "/webhooks", url.Values{"name": {"form channel"}, "format": {"teams"}, "url": {""},
		"target": {""}, "secret_ref": {"env:TULLI_WEBHOOK_SECRET_TEAMS"}, "event": {"quarantine"}, "enabled": {"on"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("form create: %d", resp.StatusCode)
	}
	_, page := getBody(t, c, ts.URL+"/webhooks")
	if !strings.Contains(page, "URL in <code>env:TULLI_WEBHOOK_SECRET_TEAMS</code>") {
		t.Error("list does not say where the URL is")
	}
	if hooks, _ := mem.ListWebhooks(context.Background()); len(hooks) != 2 {
		t.Errorf("%d webhooks", len(hooks))
	}
}
