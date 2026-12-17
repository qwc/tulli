package web_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/store"
)

// linkWindow links uid to a provider with a 30-day window, last sign-in ago.
func linkWindow(t *testing.T, mem *store.Mem, uid int64, ago time.Duration) {
	t.Helper()
	ctx := context.Background()
	p, ok, _ := mem.OIDCProviderBySlug(ctx, "contoso")
	if !ok {
		n, err := oidc.Normalize(oidc.Provider{Slug: "contoso", Name: "Contoso", Type: oidc.TypeOIDC,
			Issuer: "https://idp.example.org", ClientID: "c", SecretRef: "file:c", MaxSignInAge: 30 * 24 * time.Hour, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		if p, err = mem.CreateOIDCProvider(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	sub := fmt.Sprintf("sub-%d", uid)
	if err := mem.LinkExternalID(ctx, uid, p.IdentityProvider(), sub); err != nil {
		t.Fatal(err)
	}
	if err := mem.TouchExternalLogin(ctx, p.IdentityProvider(), sub, time.Now().Add(-ago)); err != nil {
		t.Fatal(err)
	}
}

func TestWindow_PagesStateTheRule(t *testing.T) {
	ts, mem := newAPI(t)
	fresh, freshTok := mkUser(t, ts, "fresh", "viewer", "human")
	soon, soonTok := mkUser(t, ts, "soon", "viewer", "human")
	_, localTok := mkUser(t, ts, "local", "viewer", "human")
	linkWindow(t, mem, fresh, 2*24*time.Hour)
	linkWindow(t, mem, soon, 25*24*time.Hour)

	freshEnd := time.Now().Add(28 * 24 * time.Hour).UTC().Format("2006-01-02")
	c := browserLogin(t, ts, freshTok)
	for _, page := range []string{"/account", "/account/tokens"} {
		_, body := getBody(t, c, ts.URL+page)
		if !strings.Contains(body, "Your access through Contoso lasts until "+freshEnd) {
			t.Errorf("%s: no window rule for a fresh account", page)
		}
	}
	if _, body := getBody(t, c, ts.URL+"/"); strings.Contains(body, "ends on") {
		t.Error("a fresh account got the warning banner")
	}

	soonEnd := time.Now().Add(5 * 24 * time.Hour).UTC().Format("2006-01-02")
	c = browserLogin(t, ts, soonTok)
	for _, page := range []string{"/", "/account", "/account/tokens", "/setup"} {
		_, body := getBody(t, c, ts.URL+page)
		if !strings.Contains(body, "Your access through Contoso ends on "+soonEnd) || !strings.Contains(body, `href="/login/oidc/contoso"`) {
			t.Errorf("%s: no warning banner in the last week", page)
		}
	}

	c = browserLogin(t, ts, localTok)
	if _, body := getBody(t, c, ts.URL+"/account"); strings.Contains(body, "Your access through") {
		t.Error("a local account was told about a window")
	}
}

// An admin cannot enable a stale account (the next sweep would disable it
// again); the person's sign-in does. An admin can still disable it for good.
func TestWindow_AdminEnableRefusedForStale(t *testing.T) {
	ts, mem := newAPI(t)
	uid, _ := mkUser(t, ts, "gone", "viewer", "human")
	if err := mem.DisableUser(context.Background(), uid, auth.DisabledStale, time.Now()); err != nil {
		t.Fatal(err)
	}
	code, body := req(t, ts, "POST", fmt.Sprintf("/api/v1/users/%d/enable", uid), adminTok, nil)
	if code != http.StatusBadRequest || !strings.Contains(string(body), "comes back when they sign in") {
		t.Errorf("enable stale = %d %s, want 400", code, body)
	}
	c := browserLogin(t, ts, adminTok)
	if _, page := getBody(t, c, ts.URL+"/users"); !strings.Contains(page, "no sign-in within the provider") {
		t.Error("the Users page does not say why the account is disabled")
	}
	if code, _ := req(t, ts, "POST", fmt.Sprintf("/api/v1/users/%d/disable", uid), adminTok, nil); code != http.StatusOK {
		t.Errorf("admin disable of a stale account = %d", code)
	}
	if a, _, _ := mem.AccountByID(context.Background(), uid); a.Disabled != auth.DisabledByAdmin {
		t.Errorf("disabled = %q, want admin", a.Disabled)
	}
}

func TestWindow_SignInReenablesStale(t *testing.T) {
	ts, mem, idp, _, buf := newOIDCLogin(t)
	if resp := newSignin(t, ts, idp).run(nil); !hasSession(resp) {
		t.Fatal("first sign-in failed")
	}
	a, _, _ := mem.AccountByEmail(context.Background(), "pat@example.org")
	if err := mem.DisableUser(context.Background(), a.UserID, auth.DisabledStale, time.Now()); err != nil {
		t.Fatal(err)
	}
	if resp := newSignin(t, ts, idp).run(nil); !hasSession(resp) {
		t.Fatalf("sign-in after the window: %d", resp.StatusCode)
	}
	if a, _, _ := mem.AccountByID(context.Background(), a.UserID); a.Disabled != "" {
		t.Errorf("still disabled: %q", a.Disabled)
	}
	found := false
	for _, l := range auditLines(t, buf.String()) {
		found = found || (l["event.action"] == "user-enable" && strings.Contains(fmt.Sprint(l["reason"]), "sign-in window"))
	}
	if !found {
		t.Error("no user-enable audit for the re-enable")
	}

	if err := mem.DisableUser(context.Background(), a.UserID, auth.DisabledByAdmin, time.Now()); err != nil {
		t.Fatal(err)
	}
	if resp := newSignin(t, ts, idp).run(nil); hasSession(resp) || resp.StatusCode != http.StatusForbidden {
		t.Errorf("admin-disabled sign-in = %d", resp.StatusCode)
	}
}
