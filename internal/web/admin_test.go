package web_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
	"codeberg.org/qwc/tulli/internal/webhook"
)

// The top bar keeps only the daily pages; the admin pages sit behind one
// "Admin" entry and share a sidebar; the username links to the account page.
func TestUI_NavLayout(t *testing.T) {
	mem := store.NewMem()
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("k"), false, discardLogger()).
		WithAIReview(mem, nil).WithAIAutoWaive(mem)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	admin := browserLogin(t, ts, adminTok)

	_, body := getBody(t, admin, ts.URL+"/")
	for _, want := range []string{`href="/" class="active">Repos</a>`, `href="/admin">Admin</a>`, `class="me" href="/account"`} {
		if !strings.Contains(body, want) {
			t.Errorf("/ lacks %q", want)
		}
	}
	for _, gone := range []string{`>Account</a>`, `href="/webhooks"`, `class="adminnav"`} {
		if strings.Contains(body, gone) {
			t.Errorf("/ still has %q in the top bar", gone)
		}
	}

	// Every admin page renders with the sidebar and its own entry active.
	paths := []string{"/admin", "/users", "/teams", "/robots", "/oidc-providers", "/ai-reviewers", "/ai-waive-rules", "/webhooks", "/settings"}
	for _, p := range paths {
		code, body := getBody(t, admin, ts.URL+p)
		if code != http.StatusOK {
			t.Errorf("GET %s = %d", p, code)
			continue
		}
		if !strings.Contains(body, `class="adminnav"`) {
			t.Errorf("%s lacks the admin sidebar", p)
		}
		if !strings.Contains(body, `href="/admin" class="active">Admin</a>`) {
			t.Errorf("%s does not mark Admin active in the top bar", p)
		}
		active := `href="` + p + `" class="active">`
		if !strings.Contains(body, active) {
			t.Errorf("%s lacks the active sidebar entry %q", p, active)
		}
		// Every sidebar entry is a page that exists.
		for _, q := range paths[1:] {
			if !strings.Contains(body, `href="`+q+`"`) {
				t.Errorf("%s sidebar lacks %s", p, q)
			}
		}
	}

	// The account page marks the username active.
	if _, body := getBody(t, admin, ts.URL+"/account"); !strings.Contains(body, `class="me active" href="/account"`) {
		t.Errorf("/account does not mark the username active")
	}
}

func TestUI_AdminOverviewAdminOnly(t *testing.T) {
	ts, _ := newAPI(t)
	_, tok := mkUser(t, ts, "rev", "reviewer", "human")
	rev := browserLogin(t, ts, tok)
	code, body := getBody(t, rev, ts.URL+"/admin")
	if code != http.StatusForbidden {
		t.Fatalf("reviewer /admin = %d, want 403", code)
	}
	if strings.Contains(body, `class="adminnav"`) || strings.Contains(body, `href="/admin"`) {
		t.Errorf("reviewer sees admin navigation")
	}
	if _, body := getBody(t, rev, ts.URL+"/"); strings.Contains(body, `href="/admin"`) {
		t.Errorf("reviewer's top bar links to /admin")
	}
}

func TestUI_AdminOverviewStatus(t *testing.T) {
	ts, mem := newAPI(t)
	ctx := context.Background()
	mkUser(t, ts, "ana", "admin", "human")
	mkUser(t, ts, "ci", "viewer", "robot")

	h, err := mem.CreateWebhook(ctx, webhook.Webhook{Name: "ops-hook", Format: webhook.FormatJSON,
		URL: "https://hooks.example/x", Events: []string{webhook.TypeAudit}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mem.CreateWebhook(ctx, webhook.Webhook{Name: "quiet-hook", Format: webhook.FormatJSON,
		URL: "https://hooks.example/y", Events: []string{webhook.TypeAudit}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := mem.EnqueueEvent(ctx, "00000000-0000-4000-8000-000000000001", webhook.TypeTest, []byte(`{}`), webhook.Audience{Only: h.ID}, now); err != nil {
		t.Fatal(err)
	}
	ds, err := mem.ClaimDueDeliveries(ctx, now, now.Add(time.Minute), 10)
	if err != nil || len(ds) != 1 {
		t.Fatalf("claim = %v, %v", ds, err)
	}
	if err := mem.FinishAttempt(ctx, ds[0].ID, webhook.Result{State: webhook.StateFailed, Status: 500, Error: "boom", At: now}); err != nil {
		t.Fatal(err)
	}

	admin := browserLogin(t, ts, adminTok)
	code, body := getBody(t, admin, ts.URL+"/admin")
	if code != http.StatusOK {
		t.Fatalf("/admin = %d", code)
	}
	for _, want := range []string{
		"People &amp; access", "Review", "Notifications", "System",
		"1 person, 1 active admin", // the robot is not a person
		"1 robot",
		"none: password sign-in only",
		"2 webhooks, 2 enabled",
		`<span class="status bad">last delivery failed: ops-hook</span>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/admin lacks %q", want)
		}
	}
	if strings.Contains(body, "quiet-hook</span>") {
		t.Errorf("a webhook with no failed delivery is listed as failing")
	}
}
