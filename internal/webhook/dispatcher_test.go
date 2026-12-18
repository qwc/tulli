package webhook_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/notify"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/webhook"
)

// receiver is a fake webhook endpoint that answers with scripted responses.
type receiver struct {
	mu      sync.Mutex
	reqs    []*http.Request
	bodies  []string
	replies []func(w http.ResponseWriter)
	srv     *httptest.Server
}

func newReceiver(t *testing.T, replies ...func(w http.ResponseWriter)) *receiver {
	r := &receiver{replies: replies}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.reqs = append(r.reqs, req)
		r.bodies = append(r.bodies, string(b))
		reply := func(w http.ResponseWriter) { w.WriteHeader(http.StatusOK) }
		if len(r.replies) > 0 {
			reply, r.replies = r.replies[0], r.replies[1:]
		}
		r.mu.Unlock()
		reply(w)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

func status(code int) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) { w.WriteHeader(code) }
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func setup(t *testing.T, h webhook.Webhook, env map[string]string) (*store.Mem, *webhook.Dispatcher, *clock, webhook.Webhook) {
	t.Helper()
	mem := store.NewMem()
	h, err := webhook.Normalize(h)
	if err != nil {
		t.Fatal(err)
	}
	h, err = mem.CreateWebhook(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)}
	d := webhook.NewDispatcher(mem, webhook.SecretResolver{Getenv: func(k string) string { return env[k] }},
		"https://tulli.example", slog.New(slog.DiscardHandler)).WithClock(c.now)
	return mem, d, c, h
}

func only(t *testing.T, mem *store.Mem, id int64) webhook.Delivery {
	t.Helper()
	ds, _ := mem.ListDeliveries(context.Background(), id, 10)
	if len(ds) != 1 {
		t.Fatalf("%d deliveries, want 1", len(ds))
	}
	return ds[0]
}

func notice(repoID int64) notify.Notice {
	return notify.Notice{RepoID: repoID, Repo: "/data/mirrors/github.com/acme/lib.git", Refs: []string{"refs/heads/main"},
		Reason: "ref quarantined", EventID: notify.NewEventID(),
		Recipients: []core.Recipient{{UserID: 1, Login: "ann", Email: "ann@corp.example"}}}
}

func TestDispatcher_JSONQuarantineSignedAndDelivered(t *testing.T) {
	rcv := newReceiver(t)
	mem, d, _, h := setup(t, webhook.Webhook{Name: "ci", Format: webhook.FormatJSON, URL: "http://placeholder",
		Events: []string{webhook.TypeQuarantine}, SecretRef: "env:TULLI_WEBHOOK_SECRET_CI", Enabled: true},
		map[string]string{"TULLI_WEBHOOK_SECRET_CI": "s3cret"})
	h.URL = rcv.srv.URL
	_, _, _ = mem.UpdateWebhook(context.Background(), h)
	repoID, _ := mem.UpsertRepo(context.Background(), "https://github.com/acme/lib", "/data/mirrors/github.com/acme/lib.git")

	n := notice(repoID)
	if err := d.Deliver(context.Background(), n); err != nil {
		t.Fatal(err)
	}
	d.RunOnce(context.Background())

	if rcv.count() != 1 {
		t.Fatalf("receiver got %d requests, want 1", rcv.count())
	}
	req, body := rcv.reqs[0], rcv.bodies[0]
	ts, _ := strconv.ParseInt(req.Header.Get("webhook-timestamp"), 10, 64)
	if req.Header.Get("webhook-id") != n.EventID {
		t.Errorf("webhook-id = %q, want the notice's event ID %q", req.Header.Get("webhook-id"), n.EventID)
	}
	if req.Header.Get("webhook-signature") != webhook.Sign([]byte("s3cret"), n.EventID, ts, []byte(body)) {
		t.Error("signature does not verify")
	}
	if !strings.Contains(body, `"repo":"github.com/acme/lib"`) {
		t.Errorf("repo not named by its upstream: %s", body)
	}
	// Who fetched stays in tulli (spec §5.9): a count, no name, id or address.
	if strings.Contains(body, "ann") || strings.Contains(body, `"user_id"`) || !strings.Contains(body, `"recipient_count":1`) {
		t.Errorf("fetchers named in the webhook payload: %s", body)
	}
	if dl := only(t, mem, h.ID); dl.State != webhook.StateDelivered || dl.Attempts != 1 || dl.LastStatus != 200 {
		t.Errorf("delivery = %+v", dl)
	}
	if got := notify.PayloadDescriptor(n); got != "event:"+n.EventID {
		t.Errorf("payload descriptor = %q", got)
	}
}

func TestDispatcher_RetriesThenDelivers(t *testing.T) {
	rcv := newReceiver(t, status(503), func(w http.ResponseWriter) {
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(429)
	})
	mem, d, c, h := setup(t, webhook.Webhook{Name: "phone", Format: webhook.FormatNtfy, URL: "http://x",
		Target: "tulli", Events: []string{webhook.TypeQuarantine}, Enabled: true}, nil)
	h.URL = rcv.srv.URL
	_, _, _ = mem.UpdateWebhook(context.Background(), h)
	_ = d.Deliver(context.Background(), notice(1))

	d.RunOnce(context.Background())
	dl := only(t, mem, h.ID)
	if dl.State != webhook.StatePending || dl.LastStatus != 503 || !dl.NextAttemptAt.Equal(c.now().Add(30*time.Second)) {
		t.Fatalf("after a 503: %+v", dl)
	}
	d.RunOnce(context.Background()) // not due yet
	if rcv.count() != 1 {
		t.Fatalf("retried before the backoff: %d requests", rcv.count())
	}

	c.advance(30 * time.Second)
	d.RunOnce(context.Background())
	if dl := only(t, mem, h.ID); dl.LastStatus != 429 || !dl.NextAttemptAt.Equal(c.now().Add(2*time.Minute)) {
		t.Fatalf("after a 429 with Retry-After 120: %+v", dl)
	}
	c.advance(2 * time.Minute)
	d.RunOnce(context.Background())
	if dl := only(t, mem, h.ID); dl.State != webhook.StateDelivered || dl.Attempts != 3 {
		t.Fatalf("after the third attempt: %+v", dl)
	}
}

func TestDispatcher_PermanentFailures(t *testing.T) {
	redirected := newReceiver(t)
	for name, reply := range map[string]func(w http.ResponseWriter){
		"401": status(401),
		"404": status(404),
		"redirect": func(w http.ResponseWriter) {
			w.Header().Set("Location", redirected.srv.URL)
			w.WriteHeader(http.StatusFound)
		},
	} {
		t.Run(name, func(t *testing.T) {
			rcv := newReceiver(t, reply)
			mem, d, _, h := setup(t, webhook.Webhook{Name: "j", Format: webhook.FormatJSON, URL: "http://x",
				Events: []string{webhook.TypeQuarantine}, Enabled: true}, nil)
			h.URL = rcv.srv.URL
			_, _, _ = mem.UpdateWebhook(context.Background(), h)
			_ = d.Deliver(context.Background(), notice(1))
			d.RunOnce(context.Background())
			if dl := only(t, mem, h.ID); dl.State != webhook.StateFailed || dl.Attempts != 1 {
				t.Errorf("delivery = %+v, want failed after one attempt", dl)
			}
		})
	}
	if redirected.count() != 0 {
		t.Errorf("a redirect was followed (%d requests at its target)", redirected.count())
	}
}

func TestDispatcher_GivesUpAfterTheRetryWindow(t *testing.T) {
	rcv := newReceiver(t)
	rcv.replies = nil
	var replies []func(w http.ResponseWriter)
	for range 50 {
		replies = append(replies, status(502))
	}
	rcv.replies = replies
	mem, d, c, h := setup(t, webhook.Webhook{Name: "j", Format: webhook.FormatJSON, URL: "http://x",
		Events: []string{webhook.TypeQuarantine}, Enabled: true}, nil)
	h.URL = rcv.srv.URL
	_, _, _ = mem.UpdateWebhook(context.Background(), h)
	_ = d.Deliver(context.Background(), notice(1))

	for range 50 {
		d.RunOnce(context.Background())
		c.advance(time.Hour)
	}
	dl := only(t, mem, h.ID)
	if dl.State != webhook.StateFailed || !strings.Contains(dl.LastError, "gave up") {
		t.Fatalf("delivery = %+v, want failed after the retry window", dl)
	}
	if dl.Attempts < 8 || dl.Attempts > 20 {
		t.Errorf("%d attempts in 24 h, want roughly a dozen", dl.Attempts)
	}
}

func TestDispatcher_DisabledAndDeleted(t *testing.T) {
	rcv := newReceiver(t)
	mem, d, _, h := setup(t, webhook.Webhook{Name: "j", Format: webhook.FormatJSON, URL: "http://x",
		Events: []string{webhook.TypeQuarantine}, Enabled: true}, nil)
	h.URL = rcv.srv.URL
	_, _, _ = mem.UpdateWebhook(context.Background(), h)
	ctx := context.Background()

	_ = d.Deliver(ctx, notice(1)) // queued while enabled
	h.Enabled = false
	_, _, _ = mem.UpdateWebhook(ctx, h)
	_ = d.Deliver(ctx, notice(1)) // fired while disabled
	d.RunOnce(ctx)
	if rcv.count() != 0 {
		t.Errorf("a disabled webhook received %d requests", rcv.count())
	}
	ds, _ := mem.ListDeliveries(ctx, h.ID, 10)
	if len(ds) != 1 || ds[0].State != webhook.StateCancelled {
		t.Errorf("deliveries of the disabled webhook = %+v, want the queued one cancelled and no new one", ds)
	}

	// The test event still goes out, so a webhook can be tried before it is on.
	if _, err := d.SendTest(ctx, h); err != nil {
		t.Fatal(err)
	}
	d.RunOnce(ctx)
	if rcv.count() != 1 || !strings.Contains(rcv.bodies[0], `"type":"test"`) {
		t.Errorf("test event to a disabled webhook: %d requests %v", rcv.count(), rcv.bodies)
	}

	if ok, _ := mem.DeleteWebhook(ctx, h.ID); !ok {
		t.Fatal("delete failed")
	}
	_ = d.Deliver(ctx, notice(1))
	d.RunOnce(ctx)
	if rcv.count() != 1 {
		t.Error("a deleted webhook received a request")
	}
}

func TestDispatcher_SecretProblemsAndEchoes(t *testing.T) {
	// The receiver echoes the token back, as a confused proxy might.
	rcv := newReceiver(t, func(w http.ResponseWriter) {
		w.WriteHeader(403)
		_, _ = w.Write([]byte(`{"errcode":"M_FORBIDDEN","error":"token syt_supersecret not in room"}`))
	})
	mem, d, c, h := setup(t, webhook.Webhook{Name: "room", Format: webhook.FormatMatrix, URL: "http://x",
		Target: "!r:example.org", Events: []string{webhook.TypeQuarantine},
		SecretRef: "env:TULLI_WEBHOOK_SECRET_ROOM", Enabled: true}, map[string]string{})
	h.URL = rcv.srv.URL
	_, _, _ = mem.UpdateWebhook(context.Background(), h)
	_ = d.Deliver(context.Background(), notice(1))

	// Secret not set: retried, nothing sent.
	d.RunOnce(context.Background())
	if dl := only(t, mem, h.ID); dl.State != webhook.StatePending || !strings.Contains(dl.LastError, "not set") || rcv.count() != 0 {
		t.Fatalf("missing secret: %+v, %d requests", dl, rcv.count())
	}

	// Set it (a restart would), and the receiver's echo is scrubbed.
	d2 := webhook.NewDispatcher(mem, webhook.SecretResolver{Getenv: func(string) string { return "syt_supersecret" }},
		"", slog.New(slog.DiscardHandler)).WithClock(c.now)
	c.advance(time.Minute)
	d2.RunOnce(context.Background())
	dl := only(t, mem, h.ID)
	if dl.State != webhook.StateFailed || dl.LastStatus != 403 || !strings.Contains(dl.LastError, "M_FORBIDDEN") {
		t.Fatalf("delivery = %+v", dl)
	}
	if strings.Contains(dl.LastError, "syt_supersecret") {
		t.Errorf("secret stored in last_error: %q", dl.LastError)
	}
	if rcv.reqs[0].Header.Get("Authorization") != "Bearer syt_supersecret" {
		t.Error("matrix token not sent")
	}
}

func TestDispatcher_Triage(t *testing.T) {
	rcv := newReceiver(t)
	mem, d, _, h := setup(t, webhook.Webhook{Name: "j", Format: webhook.FormatJSON, URL: "http://x",
		Events: []string{webhook.TypeTriagePending}, Enabled: true}, nil)
	h.URL = rcv.srv.URL
	_, _, _ = mem.UpdateWebhook(context.Background(), h)
	ctx := context.Background()

	_ = d.Deliver(ctx, notice(1)) // quarantine: not subscribed
	_ = d.TriageFindings(ctx, 1, "refs/heads/main", map[string]int{})
	_ = d.TriageFindings(ctx, 1, "refs/heads/main", map[string]int{"HIGH": 2})
	_ = d.TriageHeld(ctx, core.RefUpdate{ID: 9, RepoID: 1, Ref: "refs/tags/v1", OldSHA: "a", NewSHA: "b", State: core.UpdateHeld})
	d.RunOnce(ctx)
	if rcv.count() != 2 {
		t.Fatalf("got %d requests, want 2 (findings + held; no quarantine, no empty triage)", rcv.count())
	}
	if !strings.Contains(rcv.bodies[0], `"new_findings":2`) || !strings.Contains(rcv.bodies[1], `"kind":"held_ref"`) {
		t.Errorf("bodies = %v", rcv.bodies)
	}
}

// Audit records reach webhooks subscribed to audit (and only those), without
// ever blocking the logging path.
func TestDispatcher_AuditRecords(t *testing.T) {
	siem := newReceiver(t)
	mem, d, _, h := setup(t, webhook.Webhook{Name: "siem", Format: webhook.FormatJSON, URL: "http://x",
		Events: []string{webhook.TypeAudit}, Enabled: true}, nil)
	h.URL = siem.srv.URL
	_, _, _ = mem.UpdateWebhook(context.Background(), h)
	room, _ := mem.CreateWebhook(context.Background(), webhook.Webhook{Name: "room", Format: webhook.FormatJSON,
		URL: siem.srv.URL, Events: []string{webhook.TypeQuarantine}, Enabled: true})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.Run(ctx)
	d.AuditRecord(ctx, map[string]any{"event.action": "repo-block", "event.outcome": "success", "user.name": "ann"})

	deadline := time.Now().Add(5 * time.Second)
	for siem.count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if siem.count() != 1 || !strings.Contains(siem.bodies[0], `"type":"audit"`) || !strings.Contains(siem.bodies[0], `"event.action":"repo-block"`) {
		t.Fatalf("siem got %d requests: %v", siem.count(), siem.bodies)
	}
	if ds, _ := mem.ListDeliveries(context.Background(), room.ID, 10); len(ds) != 0 {
		t.Errorf("a webhook without the audit subscription got %d deliveries", len(ds))
	}
}

func TestDispatcher_AuditNeverBlocks(t *testing.T) {
	_, d, _, _ := setup(t, webhook.Webhook{Name: "j", Format: webhook.FormatJSON, URL: "http://x",
		Events: []string{webhook.TypeAudit}, Enabled: true}, nil)
	// Nobody drains (Run not started): far more records than the queue holds.
	done := make(chan struct{})
	go func() {
		for range 5000 {
			d.AuditRecord(context.Background(), map[string]any{"event.action": "login"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("AuditRecord blocked with a full queue")
	}
}

// Teams: the Workflows URL comes from the secret at send time, and neither a
// network error nor an echoing receiver puts it into last_error.
func TestDispatcher_TeamsURLStaysSecret(t *testing.T) {
	rcv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad request to " + r.URL.String() + " sig " + r.URL.Query().Get("sig")))
	}))
	t.Cleanup(rcv.Close)
	teamsURL := rcv.URL + "/workflows/abc/triggers/manual/paths/invoke?api-version=1&sig=S3CRETsig%2Fx"
	env := map[string]string{"TULLI_WEBHOOK_SECRET_TEAMS": teamsURL}
	mem, d, c, h := setup(t, webhook.Webhook{Name: "channel", Format: webhook.FormatTeams,
		Events: []string{webhook.TypeQuarantine}, SecretRef: "env:TULLI_WEBHOOK_SECRET_TEAMS", Enabled: true}, env)
	d = d.WithClient(rcv.Client())
	if h.URL != "" {
		t.Fatalf("stored url = %q", h.URL)
	}
	_ = d.Deliver(context.Background(), notice(1))
	d.RunOnce(context.Background())
	dl := only(t, mem, h.ID)
	if dl.State != webhook.StateFailed || dl.LastStatus != 400 {
		t.Fatalf("delivery = %+v", dl)
	}
	if strings.Contains(dl.LastError, "S3CRET") {
		t.Errorf("Workflows URL in last_error: %q", dl.LastError)
	}

	// A network error names the host, not the path and query.
	rcv.Close()
	_, _ = mem.Redeliver(context.Background(), h.ID, dl.ID, c.now())
	d.RunOnce(context.Background())
	dl = only(t, mem, h.ID)
	if dl.State != webhook.StatePending || dl.LastError == "" || strings.Contains(dl.LastError, "S3CRET") || strings.Contains(dl.LastError, "workflows") {
		t.Errorf("network error = %+v", dl)
	}
}

// The team filter (spec §5.7): repo events reach a filtered webhook only
// for repos its teams own; other events and unfiltered webhooks are
// unaffected; an owner lookup failure sends to every subscriber.
func TestDispatcher_TeamFilter(t *testing.T) {
	ev := []string{webhook.TypeQuarantine, webhook.TypeTriagePending, webhook.TypeTokenExpiring}
	mem, d, _, all := setup(t, webhook.Webhook{Name: "all", Format: webhook.FormatNtfy, URL: "https://ntfy.example",
		Target: "all", Events: ev, Enabled: true}, nil)
	ctx := context.Background()
	plat, err := mem.CreateWebhook(ctx, webhook.Webhook{Name: "plat", Format: webhook.FormatNtfy, URL: "https://ntfy.example",
		Target: "plat", Events: ev, Enabled: true, Teams: []int64{7}})
	if err != nil {
		t.Fatal(err)
	}
	owners := map[int64][]int64{1: {7}, 2: {8}}
	fail := false
	d.WithOwners(func(_ context.Context, repo int64) ([]int64, error) {
		if fail {
			return nil, errors.New("db down")
		}
		return owners[repo], nil
	})
	count := func(h webhook.Webhook) int {
		ds, _ := mem.ListDeliveries(ctx, h.ID, 100)
		return len(ds)
	}
	_ = d.Deliver(ctx, notice(1))                                                // owned by 7: both
	_ = d.TriageFindings(ctx, 2, "refs/heads/main", map[string]int{"HIGH": 1})   // owned by 8: all only
	_ = d.TriageHeld(ctx, core.RefUpdate{ID: 1, RepoID: 3, Ref: "refs/tags/v1"}) // no owners: all only
	_ = d.TokenExpiring(ctx, webhook.TokenExpiringData{TokenID: 1})              // not a repo event: both
	_ = d.Deliver(ctx, notice(2))                                                // a quarantine owned by 8: all only
	if count(all) != 5 || count(plat) != 2 {
		t.Errorf("deliveries all=%d plat=%d, want 5 and 2", count(all), count(plat))
	}
	fail = true
	_ = d.TriageFindings(ctx, 2, "refs/heads/main", map[string]int{"HIGH": 1})
	if count(plat) != 3 {
		t.Errorf("owner lookup failure: plat=%d, want the event sent to every subscriber", count(plat))
	}
}
