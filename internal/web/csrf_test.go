package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/webhook"
)

// blockAttempt posts the block form for refs/heads/evil with the given extra
// fields and headers and reports the status and whether the block landed.
func blockAttempt(t *testing.T, c *http.Client, tsURL string, mem *store.Mem, repo int64, form url.Values, hdr map[string]string) (int, bool) {
	t.Helper()
	form.Set("ref", "refs/heads/evil")
	form.Set("reason", "csrf test")
	r, err := http.NewRequest("POST", tsURL+"/repos/1/block", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	resp, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	active, _, _ := mem.ActiveManualBlock(context.Background(), repo, "refs/heads/evil")
	return resp.StatusCode, active
}

func TestCSRF_FormWrites(t *testing.T) {
	cases := []struct {
		name  string
		token func(own, other string) string
		hdr   map[string]string
		want  int
	}{
		{"no token", func(string, string) string { return "" }, nil, http.StatusForbidden},
		{"forged token", func(string, string) string { return "AAAA" }, nil, http.StatusForbidden},
		{"another session's token", func(_, other string) string { return other }, nil, http.StatusForbidden},
		{"valid token but cross-site", func(own, _ string) string { return own }, map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"valid token, same origin", func(own, _ string) string { return own }, map[string]string{"Sec-Fetch-Site": "same-origin"}, http.StatusSeeOther},
		{"valid token, old browser (no Sec-Fetch-Site)", func(own, _ string) string { return own }, nil, http.StatusSeeOther},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts, mem := newAPI(t)
			repo, _ := mem.UpsertRepo(context.Background(), "https://h/o/r", "/m/r.git")
			_, tok := mkUser(t, ts, "rev", "reviewer", "human")
			_, tok2 := mkUser(t, ts, "rev2", "reviewer", "human")
			victim := browserLogin(t, ts, tok)
			other := browserLogin(t, ts, tok2)

			form := url.Values{}
			if v := tc.token(csrfOf(t, victim, ts), csrfOf(t, other, ts)); v != "" {
				form.Set("csrf", v)
			}
			code, landed := blockAttempt(t, victim, ts.URL, mem, repo, form, tc.hdr)
			if code != tc.want {
				t.Fatalf("status = %d, want %d", code, tc.want)
			}
			if landed != (tc.want == http.StatusSeeOther) {
				t.Fatalf("block landed = %v with status %d", landed, code)
			}
		})
	}
}

// The token is bound to the session: it changes on a new login.
func TestCSRF_TokenRotatesWithSession(t *testing.T) {
	ts, _ := newAPI(t)
	_, tok := mkUser(t, ts, "rev", "reviewer", "human")
	a := csrfOf(t, browserLogin(t, ts, tok), ts)
	b := csrfOf(t, browserLogin(t, ts, tok), ts)
	if a == "" || a == b {
		t.Fatalf("tokens of two logins: %q / %q, want distinct", a, b)
	}
}

func TestCSRF_APIWrites(t *testing.T) {
	ts, mem := newAPI(t)
	repo, _ := mem.UpsertRepo(context.Background(), "https://h/o/r", "/m/r.git")
	_, tok := mkUser(t, ts, "rev", "reviewer", "human")
	browser := browserLogin(t, ts, tok)
	body, _ := json.Marshal(map[string]string{"ref": "refs/heads/evil", "reason": "api csrf test"})

	post := func(c *http.Client, hdr map[string]string) int {
		t.Helper()
		r, _ := http.NewRequest("POST", ts.URL+"/api/v1/repos/1/block", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		resp, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if code := post(browser, nil); code != http.StatusForbidden {
		t.Fatalf("cookie-authenticated API write without token = %d, want 403", code)
	}
	if active, _, _ := mem.ActiveManualBlock(context.Background(), repo, "refs/heads/evil"); active {
		t.Fatal("the forged API write landed")
	}
	if code := post(browser, map[string]string{"X-CSRF-Token": csrfOf(t, browser, ts)}); code != http.StatusAccepted {
		t.Fatalf("cookie-authenticated API write with token = %d, want 202", code)
	}
	// Bearer clients (tullictl) need no token: browsers never add that header.
	if code := post(http.DefaultClient, map[string]string{"Authorization": "Bearer " + tok}); code != http.StatusAccepted {
		t.Fatalf("bearer API write = %d, want 202", code)
	}
	// Reads are unaffected.
	if code, _ := getBody(t, browser, ts.URL+"/api/v1/repos"); code != http.StatusOK {
		t.Fatalf("cookie-authenticated API read = %d", code)
	}
}

func TestCSRF_LoginAndLogout(t *testing.T) {
	ts, _ := newAPI(t)
	_, tok := mkUser(t, ts, "rev", "reviewer", "human")

	r, _ := http.NewRequest("POST", ts.URL+"/login", strings.NewReader(url.Values{"token": {tok}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := noRedirect(nil).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site login = %d, want 403", resp.StatusCode)
	}

	c := browserLogin(t, ts, tok)
	resp, err = c.PostForm(ts.URL+"/logout", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("logout without token = %d, want 403", resp.StatusCode)
	}
}

// Every POST form the UI renders carries the token; a new form without it
// would silently be broken (403) — or, worse, someone would "fix" that by
// weakening the check.
func TestCSRF_EveryFormCarriesToken(t *testing.T) {
	ts, mem := newAPI(t)
	seedUpdates(t, mem)
	seedTriageItem(t, mem)
	if _, err := mem.CreateWebhook(t.Context(), webhook.Webhook{Name: "room", Format: webhook.FormatNtfy,
		URL: "https://ntfy.example.org", Target: "t", Events: []string{webhook.TypeQuarantine}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	c := browserLogin(t, ts, adminTok)
	tok := csrfOf(t, c, ts)

	formTag := regexp.MustCompile(`(?s)<form\b[^>]*method="post"[^>]*>\s*<input type="hidden" name="csrf" value="([^"]*)">`)
	anyPost := regexp.MustCompile(`(?s)<form\b[^>]*method="post"`)
	for _, page := range []string{"/", "/repos/1", "/triage", "/users", "/account", "/webhooks", "/webhooks/1"} {
		code, body := getBody(t, c, ts.URL+page)
		if code != http.StatusOK {
			t.Fatalf("GET %s = %d", page, code)
		}
		forms := len(anyPost.FindAllString(body, -1))
		with := formTag.FindAllStringSubmatch(body, -1)
		if forms == 0 || len(with) != forms {
			t.Errorf("%s: %d POST forms, %d with a csrf field", page, forms, len(with))
		}
		for _, m := range with {
			if m[1] != tok {
				t.Errorf("%s: form token %q, want the session token", page, m[1])
			}
		}
	}
}
