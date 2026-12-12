package pg

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/notify"
	"codeberg.org/qwc/tulli/internal/webhook"
)

// The outbox survives a restart (spec §5.2): a delivery that failed before
// the process stopped, and one a crashed worker had claimed but never
// finished, are both sent by the next process against the same database.
func TestPG_WebhookDeliverySurvivesRestart(t *testing.T) {
	dsn := startPG(t)
	ctx := context.Background()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable) // the first attempt fails
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	log := slog.New(slog.DiscardHandler)

	// --- first process ---
	s1, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	h, err := webhook.Normalize(webhook.Webhook{Name: "restart", Format: webhook.FormatJSON, URL: srv.URL,
		Events: []string{webhook.TypeQuarantine}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if h, err = s1.CreateWebhook(ctx, h); err != nil {
		t.Fatal(err)
	}
	d1 := webhook.NewDispatcher(s1, webhook.SecretResolver{}, "", log).WithClock(clock)
	retried := notify.Notice{RepoID: 1, Repo: "r", RepoWide: true, EventID: notify.NewEventID()}
	if err := d1.Deliver(ctx, retried); err != nil {
		t.Fatal(err)
	}
	d1.RunOnce(ctx) // 503: stays pending, due in 30 s

	crashed := notify.Notice{RepoID: 1, Repo: "r", RepoWide: true, EventID: notify.NewEventID()}
	if err := d1.Deliver(ctx, crashed); err != nil {
		t.Fatal(err)
	}
	// A worker claims it and dies before sending.
	if got, err := s1.ClaimDueDeliveries(ctx, now, now.Add(2*time.Minute), 10); err != nil || len(got) != 1 {
		t.Fatalf("claim = %d %v, want the second delivery", len(got), err)
	}
	s1.Close()

	// --- second process, three minutes later (backoff and lease both over) ---
	now = now.Add(3 * time.Minute)
	s2, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	webhook.NewDispatcher(s2, webhook.SecretResolver{}, "", log).WithClock(clock).RunOnce(ctx)

	ds, err := s2.ListDeliveries(ctx, h.ID, 10)
	if err != nil || len(ds) != 2 {
		t.Fatalf("deliveries = %d %v, want 2", len(ds), err)
	}
	for _, d := range ds {
		if d.State != webhook.StateDelivered || d.LastStatus != http.StatusNoContent {
			t.Errorf("delivery %s = %s/%d, want delivered/204", d.EventID, d.State, d.LastStatus)
		}
	}
	if byID := map[string]int{ds[0].EventID: ds[0].Attempts, ds[1].EventID: ds[1].Attempts}; byID[retried.EventID] != 2 || byID[crashed.EventID] != 1 {
		t.Errorf("attempts = %v, want 2 for the retried event and 1 for the crashed claim", byID)
	}
	if hits.Load() != 3 {
		t.Errorf("receiver saw %d requests, want 3", hits.Load())
	}
}
