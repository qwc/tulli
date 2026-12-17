package web_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/mail"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

type mailbox struct {
	mu   sync.Mutex
	msgs []mail.Message
	fail bool
}

func (m *mailbox) Send(_ context.Context, msg mail.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("relay refused")
	}
	m.msgs = append(m.msgs, msg)
	return nil
}

func newMailAPI(t *testing.T, mb *mailbox) *httptest.Server {
	t.Helper()
	mem := store.NewMem()
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, discardLogger()).
		WithMailer(mb).WithSettings(settings.Static{WebURL: "https://tulli.corp.example"})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func TestMail_SetPasswordLinkIsMailed(t *testing.T) {
	mb := &mailbox{}
	ts := newMailAPI(t, mb)
	admin := browserLogin(t, ts, adminTok)
	v := url.Values{"csrf": {csrfOn(t, admin, ts.URL+"/users")}, "email": {"nia@corp.example"}, "name": {"Nia"}, "role": {"viewer"}, "kind": {"human"}}
	code, page := postFormBody(t, admin, ts.URL+"/users", v)
	if code != http.StatusOK || !strings.Contains(page, "Mailed a set-password link to") {
		t.Fatalf("create person with mail: %d", code)
	}
	if len(mb.msgs) != 1 {
		t.Fatalf("mails = %d, want 1", len(mb.msgs))
	}
	m := mb.msgs[0]
	if m.To[0] != "nia@corp.example" || m.Subject != "Set your tulli password" ||
		!strings.Contains(m.Text, "Hello Nia,") || !strings.Contains(m.Text, "https://tulli.corp.example/set-password?t=") {
		t.Errorf("mail = %+v", m)
	}
	// The mailed link is the one shown, and it works.
	i := strings.Index(m.Text, "https://")
	link := strings.Fields(m.Text[i:])[0]
	if !strings.Contains(page, link) {
		t.Error("the page shows a different link than the mail")
	}
	u, _ := url.Parse(link)
	if code, _ := getBody(t, newJar(), ts.URL+"/set-password?t="+url.QueryEscape(u.Query().Get("t"))); code != http.StatusOK {
		t.Errorf("mailed link = %d", code)
	}
}

func TestMail_FailureStillShowsTheLink(t *testing.T) {
	mb := &mailbox{fail: true}
	ts := newMailAPI(t, mb)
	code, body := req(t, ts, "POST", "/api/v1/users", adminTok, map[string]any{"email": "oz@corp.example", "role": "viewer", "kind": "human"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	code, body = req(t, ts, "POST", "/api/v1/users/1/password-link", adminTok, nil)
	if code != http.StatusCreated || !strings.Contains(string(body), `"mailed":false`) || !strings.Contains(string(body), "relay refused") ||
		!strings.Contains(string(body), "/set-password?t=") {
		t.Errorf("link with failing mail: %d %s", code, body)
	}
}

func TestMail_AdminTestMail(t *testing.T) {
	mb := &mailbox{}
	ts := newMailAPI(t, mb)
	_, adminUserTok := mkUser(t, ts, "pia", "admin", "human")
	_, viewerTok := mkUser(t, ts, "quin", "viewer", "human")
	mb.msgs = nil // mkUser's links

	a := browserLogin(t, ts, adminUserTok)
	code, page := postFormBody(t, a, ts.URL+"/account/test-mail", url.Values{"csrf": {csrfOn(t, a, ts.URL+"/account")}})
	if code != http.StatusOK || !strings.Contains(page, "Test mail sent to pia@test.example") || len(mb.msgs) != 1 || mb.msgs[0].To[0] != "pia@test.example" {
		t.Errorf("test mail: %d, mails %d", code, len(mb.msgs))
	}
	v := browserLogin(t, ts, viewerTok)
	if code, _ := postFormBody(t, v, ts.URL+"/account/test-mail", url.Values{"csrf": {csrfOn(t, v, ts.URL+"/account")}}); code != http.StatusForbidden {
		t.Errorf("viewer test mail = %d, want 403", code)
	}
}
