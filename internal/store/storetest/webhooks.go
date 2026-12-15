package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/webhook"
)

// WebhookStore is the webhook surface (spec §5.2).
type WebhookStore interface {
	webhook.Store
	UpsertRepo(ctx context.Context, upstreamURL, mirrorPath string) (int64, error)
}

const (
	evA = "11111111-1111-4111-8111-111111111111"
	evB = "22222222-2222-4222-8222-222222222222"
	evC = "33333333-3333-4333-8333-333333333333"
	evD = "44444444-4444-4444-8444-444444444444"
)

// Webhooks checks CRUD, fan-out by subscription, leasing, retries, the
// disable/delete rules, redelivery and pruning.
func Webhooks(t *testing.T, s WebhookStore) {
	t.Run("TeamFilter", func(t *testing.T) { webhookTeamFilter(t, s) })
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	// --- CRUD ---
	room, err := s.CreateWebhook(ctx, webhook.Webhook{
		Name: "reviewers-room", Format: webhook.FormatMatrix, URL: "https://matrix.example.org",
		Target: "!abc:example.org", Events: []string{webhook.TypeQuarantine, webhook.TypeTriagePending},
		SecretRef: "env:TULLI_WEBHOOK_SECRET_MATRIX", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if room.ID == 0 || room.CreatedAt.IsZero() || room.UpdatedAt.IsZero() {
		t.Fatalf("created = %+v, want an ID and times", room)
	}
	phone, _ := s.CreateWebhook(ctx, webhook.Webhook{
		Name: "phone", Format: webhook.FormatNtfy, URL: "https://ntfy.example.org", Target: "tulli",
		Events: []string{webhook.TypeQuarantine}, Enabled: true,
	})
	off, _ := s.CreateWebhook(ctx, webhook.Webhook{
		Name: "off", Format: webhook.FormatJSON, URL: "https://hooks.example.org/x",
		Events: []string{webhook.TypeQuarantine}, Enabled: false,
	})
	if _, err := s.CreateWebhook(ctx, webhook.Webhook{Name: "phone", Format: webhook.FormatJSON,
		URL: "https://x.example", Events: []string{webhook.TypeQuarantine}}); !errors.Is(err, webhook.ErrNameTaken) {
		t.Errorf("duplicate name: err = %v, want ErrNameTaken", err)
	}

	// teams (migration 00021): no URL, the Workflows URL sits behind secret_ref.
	teams, err := s.CreateWebhook(ctx, webhook.Webhook{Name: "channel", Format: webhook.FormatTeams,
		SecretRef: "file:teams_url", Events: []string{webhook.TypeAudit}, Enabled: true})
	if err != nil {
		t.Fatalf("create teams webhook: %v", err)
	}
	if g, ok, _ := s.WebhookByID(ctx, teams.ID); !ok || g.Format != webhook.FormatTeams || g.URL != "" || g.SecretRef != "file:teams_url" {
		t.Errorf("teams webhook read back = %+v", g)
	}
	if ok, err := s.DeleteWebhook(ctx, teams.ID); !ok || err != nil {
		t.Fatalf("delete teams webhook: %v %v", ok, err)
	}

	got, ok, err := s.WebhookByID(ctx, room.ID)
	if err != nil || !ok {
		t.Fatalf("WebhookByID = %v %v", ok, err)
	}
	room.CreatedAt, room.UpdatedAt = got.CreatedAt, got.UpdatedAt
	if !reflect.DeepEqual(got, room) {
		t.Errorf("read back\n got %+v\nwant %+v", got, room)
	}
	if _, ok, _ := s.WebhookByID(ctx, 999999); ok {
		t.Error("WebhookByID(unknown) found something")
	}
	list, _ := s.ListWebhooks(ctx)
	if len(list) != 3 || list[0].ID != room.ID || list[2].ID != off.ID {
		t.Errorf("ListWebhooks = %d rows, want 3 in ID order", len(list))
	}

	upd := phone
	upd.Target, upd.Events = "tulli-alerts", []string{webhook.TypeQuarantine, webhook.TypeTriagePending}
	up, found, err := s.UpdateWebhook(ctx, upd)
	if err != nil || !found || up.Target != "tulli-alerts" || len(up.Events) != 2 || !up.CreatedAt.Equal(phone.CreatedAt) {
		t.Fatalf("UpdateWebhook = %+v %v %v", up, found, err)
	}
	upd.Name = "reviewers-room"
	if _, _, err := s.UpdateWebhook(ctx, upd); !errors.Is(err, webhook.ErrNameTaken) {
		t.Errorf("rename onto another name: err = %v, want ErrNameTaken", err)
	}
	if _, found, _ := s.UpdateWebhook(ctx, webhook.Webhook{ID: 999999, Name: "x", Format: webhook.FormatJSON,
		URL: "https://x.example", Events: []string{webhook.TypeQuarantine}}); found {
		t.Error("UpdateWebhook(unknown) found something")
	}

	// --- Fan-out: enabled + subscribed only, once per event ---
	n, err := s.EnqueueEvent(ctx, evA, webhook.TypeQuarantine, []byte(`{"id":"a"}`), webhook.Audience{}, now)
	if err != nil || n != 2 {
		t.Fatalf("enqueue quarantine = %d %v, want 2 (room + phone; 'off' is disabled)", n, err)
	}
	if n, _ := s.EnqueueEvent(ctx, evA, webhook.TypeQuarantine, []byte(`{"id":"a"}`), webhook.Audience{}, now); n != 0 {
		t.Errorf("re-enqueue of the same event wrote %d rows, want 0", n)
	}
	if n, _ := s.EnqueueEvent(ctx, evB, webhook.TypeTriagePending, []byte(`{"id":"b"}`), webhook.Audience{}, now); n != 2 {
		t.Errorf("enqueue triage.pending = %d, want 2 (room + phone after its update)", n)
	}
	// The test event goes to exactly one webhook, even a disabled one.
	if n, _ := s.EnqueueEvent(ctx, evC, webhook.TypeTest, []byte(`{"id":"c"}`), webhook.Audience{Only: off.ID}, now); n != 1 {
		t.Errorf("enqueue test for the disabled webhook = %d, want 1", n)
	}

	// --- Claim + lease ---
	claimed, err := s.ClaimDueDeliveries(ctx, now, now.Add(2*time.Minute), 10)
	if err != nil || len(claimed) != 5 {
		t.Fatalf("claim = %d %v, want 5", len(claimed), err)
	}
	if string(claimed[0].Payload) == "" || claimed[0].EventID != evA || claimed[0].State != webhook.StatePending {
		t.Errorf("claimed[0] = %+v", claimed[0])
	}
	if again, _ := s.ClaimDueDeliveries(ctx, now.Add(time.Minute), now.Add(3*time.Minute), 10); len(again) != 0 {
		t.Errorf("claimed %d leased rows again before the lease ended", len(again))
	}
	// After the lease ends (the worker crashed), they are due again.
	if again, _ := s.ClaimDueDeliveries(ctx, now.Add(3*time.Minute), now.Add(5*time.Minute), 2); len(again) != 2 {
		t.Errorf("after the lease: claimed %d, want 2 (limit)", len(again))
	}

	byHook := map[int64][]webhook.Delivery{}
	for _, d := range claimed {
		byHook[d.WebhookID] = append(byHook[d.WebhookID], d)
	}

	// --- Results ---
	delivered := byHook[room.ID][0]
	if err := s.FinishAttempt(ctx, delivered.ID, webhook.Result{State: webhook.StateDelivered, Status: 200, At: now}); err != nil {
		t.Fatal(err)
	}
	retry := byHook[room.ID][1]
	later := now.Add(10 * time.Minute)
	_ = s.FinishAttempt(ctx, retry.ID, webhook.Result{State: webhook.StatePending, Status: 503, Error: "busy", NextAttemptAt: later, At: now})
	failed := byHook[phone.ID][0]
	_ = s.FinishAttempt(ctx, failed.ID, webhook.Result{State: webhook.StateFailed, Status: 401, Error: "bad token", At: now})

	ds, _ := s.ListDeliveries(ctx, room.ID, 10)
	if len(ds) != 2 || ds[0].ID < ds[1].ID {
		t.Fatalf("ListDeliveries(room) = %d rows, want 2 newest first", len(ds))
	}
	find := func(id int64, in []webhook.Delivery) webhook.Delivery {
		for _, d := range in {
			if d.ID == id {
				return d
			}
		}
		t.Fatalf("delivery %d not listed", id)
		return webhook.Delivery{}
	}
	if d := find(delivered.ID, ds); d.State != webhook.StateDelivered || d.Attempts != 1 || d.LastStatus != 200 || d.DeliveredAt.IsZero() {
		t.Errorf("delivered row = %+v", d)
	}
	if d := find(retry.ID, ds); d.State != webhook.StatePending || d.Attempts != 1 || d.LastError != "busy" || !d.NextAttemptAt.Equal(later) {
		t.Errorf("retry row = %+v", d)
	}
	if due, _ := s.ClaimDueDeliveries(ctx, later, later.Add(time.Minute), 10); len(due) == 0 || find(retry.ID, due).ID != retry.ID {
		t.Error("the retry is not due at its next attempt time")
	}

	// --- Disabling cancels pending (not test) deliveries ---
	_, _ = s.EnqueueEvent(ctx, evD, webhook.TypeQuarantine, []byte(`{"id":"d"}`), webhook.Audience{}, now)
	_, _ = s.EnqueueEvent(ctx, evD, webhook.TypeTest, []byte(`{"id":"d"}`), webhook.Audience{Only: phone.ID}, now) // same event ID: no-op for phone
	ph := up
	ph.Enabled = false
	if _, _, err := s.UpdateWebhook(ctx, ph); err != nil {
		t.Fatal(err)
	}
	for _, d := range mustList(t, s, phone.ID) {
		if d.State == webhook.StatePending && d.EventType != webhook.TypeTest {
			t.Errorf("disabled webhook still has pending delivery %+v", d)
		}
	}
	if n, _ := s.EnqueueEvent(ctx, "55555555-5555-4555-8555-555555555555", webhook.TypeQuarantine, []byte(`{}`), webhook.Audience{}, now); n != 1 {
		t.Errorf("after disabling phone: fan-out = %d, want 1 (room)", n)
	}

	// --- Redeliver ---
	if ok, _ := s.Redeliver(ctx, room.ID, failed.ID, now); ok {
		t.Error("redelivered a delivery of another webhook")
	}
	again := now.Add(time.Hour)
	if ok, err := s.Redeliver(ctx, phone.ID, failed.ID, again); err != nil || !ok {
		t.Fatalf("Redeliver = %v %v", ok, err)
	}
	if d := find(failed.ID, mustList(t, s, phone.ID)); d.State != webhook.StatePending || !d.NextAttemptAt.Equal(again) || d.LastError != "" {
		t.Errorf("redelivered row = %+v", d)
	}

	// --- Prune: only finished rows older than the cutoff ---
	pruned, err := s.PruneDeliveries(ctx, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if pruned < 1 {
		t.Errorf("pruned %d rows, want at least the delivered one", pruned)
	}
	for _, d := range mustList(t, s, room.ID) {
		if d.ID == delivered.ID {
			t.Error("the old delivered row survived pruning")
		}
	}
	if d := find(retry.ID, mustList(t, s, room.ID)); d.State != webhook.StatePending {
		t.Error("pruning touched a pending row")
	}

	// --- Delete: the row and its deliveries go; 404 afterwards ---
	if ok, err := s.DeleteWebhook(ctx, room.ID); err != nil || !ok {
		t.Fatalf("DeleteWebhook = %v %v", ok, err)
	}
	if ok, _ := s.DeleteWebhook(ctx, room.ID); ok {
		t.Error("deleted the same webhook twice")
	}
	if _, ok, _ := s.WebhookByID(ctx, room.ID); ok {
		t.Error("deleted webhook still readable")
	}
	if ds := mustList(t, s, room.ID); len(ds) != 0 {
		t.Errorf("deleted webhook kept %d deliveries", len(ds))
	}

	// RepoByID backs event texts.
	rid, _ := s.UpsertRepo(ctx, "https://github.com/acme/webhooked", "/m/webhooked.git")
	if r, ok, err := s.RepoByID(ctx, rid); err != nil || !ok || r.UpstreamURL != "https://github.com/acme/webhooked" {
		t.Errorf("RepoByID = %+v %v %v", r, ok, err)
	}
}

func mustList(t *testing.T, s WebhookStore, id int64) []webhook.Delivery {
	t.Helper()
	ds, err := s.ListDeliveries(context.Background(), id, 100)
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// webhookTeamFilter: teams round-trip; a repo event reaches a filtered
// webhook only if an owner team is in its filter; other events, unfiltered
// webhooks and test events ignore the filter (spec §5.7).
func webhookTeamFilter(t *testing.T, s WebhookStore) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	mk := func(name string, teams []int64) webhook.Webhook {
		h, err := s.CreateWebhook(ctx, webhook.Webhook{Name: name, Format: webhook.FormatNtfy, URL: "https://ntfy.example.org",
			Target: "t-" + name, Events: []string{webhook.TypeAudit, webhook.TypeQuarantine, webhook.TypeTriagePending}, Enabled: true, Teams: teams})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	all := mk("tf-all", nil)
	plat := mk("tf-plat", []int64{7, 3})
	if !reflect.DeepEqual(plat.Teams, []int64{7, 3}) && !reflect.DeepEqual(plat.Teams, []int64{3, 7}) {
		t.Fatalf("teams = %v", plat.Teams)
	}
	if got, _, _ := s.WebhookByID(ctx, all.ID); got.Teams != nil {
		t.Errorf("no filter read back as %v, want nil", got.Teams)
	}
	plat.Teams = []int64{3, 9}
	if up, _, _ := s.UpdateWebhook(ctx, plat); !reflect.DeepEqual(up.Teams, []int64{3, 9}) {
		t.Errorf("updated teams = %v", up.Teams)
	}
	ids := func(ev string) []int64 {
		var out []int64
		for _, h := range []webhook.Webhook{all, plat} {
			for _, d := range mustList(t, s, h.ID) {
				if d.EventID == ev {
					out = append(out, h.ID)
				}
			}
		}
		return out
	}
	cases := []struct {
		ev, typ string
		aud     webhook.Audience
		want    []int64
	}{
		{"a1111111-0000-4000-8000-000000000001", webhook.TypeQuarantine, webhook.Audience{Repo: true, OwnerTeams: []int64{9}}, []int64{all.ID, plat.ID}},
		{"a1111111-0000-4000-8000-000000000002", webhook.TypeTriagePending, webhook.Audience{Repo: true, OwnerTeams: []int64{5}}, []int64{all.ID}},
		{"a1111111-0000-4000-8000-000000000003", webhook.TypeQuarantine, webhook.Audience{Repo: true}, []int64{all.ID}},
		{"a1111111-0000-4000-8000-000000000004", webhook.TypeAudit, webhook.Audience{}, []int64{all.ID, plat.ID}},
		{"a1111111-0000-4000-8000-000000000005", webhook.TypeTest, webhook.Audience{Only: plat.ID}, []int64{plat.ID}},
	}
	for _, c := range cases {
		if _, err := s.EnqueueEvent(ctx, c.ev, c.typ, []byte(`{}`), c.aud, now); err != nil {
			t.Fatal(err)
		}
		if got := ids(c.ev); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %+v reached %v, want %v", c.typ, c.aud, got, c.want)
		}
	}
	_, _ = s.DeleteWebhook(ctx, all.ID)
	_, _ = s.DeleteWebhook(ctx, plat.ID)
}
