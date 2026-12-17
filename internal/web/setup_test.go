package web_test

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

func newSetupAPI(t *testing.T, p settings.Provider) *httptest.Server {
	t.Helper()
	mem := store.NewMem()
	srv := web.New(mem, auth.NewDBProvider(mem), adminTok, []byte("test-secret"), false, discardLogger()).
		WithSettings(p)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func TestSetup_RequiresLogin(t *testing.T) {
	ts := newSetupAPI(t, settings.Static{})
	for _, p := range []string{"/setup", "/setup/tulli.gitconfig"} {
		if code, _ := getBody(t, noRedirect(nil), ts.URL+p); code != http.StatusSeeOther {
			t.Errorf("GET %s unauthenticated = %d, want 303 to /login", p, code)
		}
	}
}

func TestSetup_HTTPSPage(t *testing.T) {
	ts := newSetupAPI(t, settings.Static{
		Hosts:  []string{"github.com"},
		GitURL: "https://git.tulli.example",
		SSHURL: "ssh://git@git.tulli.example:2222",
	})
	c := browserLogin(t, ts, adminTok)
	code, body := getBody(t, c, ts.URL+"/setup")
	if code != http.StatusOK {
		t.Fatalf("GET /setup = %d", code)
	}
	body = html.UnescapeString(body)
	for _, want := range []string{
		`[url "https://git.tulli.example/repos/github.com/"]`,
		"insteadOf = git@github.com:",
		`[url "https://github.com/"]` + "\n\tpushInsteadOf = https://github.com/",
		"proactiveAuth = basic",
		"git credential approve",
		"host=git.tulli.example\n",
		"password=YOUR-TOKEN",
		`href="/setup" class="active">Setup</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/setup lacks %q", want)
		}
	}
	if strings.Contains(body, "not configured") {
		t.Errorf("configured instance shows the placeholder warning")
	}
	if strings.Contains(body, adminTok) {
		t.Errorf("/setup leaks the login token")
	}
}

func TestSetup_SSHAndBypass(t *testing.T) {
	ts := newSetupAPI(t, settings.Static{
		Hosts:  []string{"github.com"},
		GitURL: "https://git.tulli.example",
		SSHURL: "ssh://git@git.tulli.example:2222",
	})
	c := browserLogin(t, ts, adminTok)
	q := url.Values{"transport": {"ssh"}, "bypass": {"github.com/myorg\nexample.org/x"}}
	_, body := getBody(t, c, ts.URL+"/setup?"+q.Encode())
	body = html.UnescapeString(body)
	for _, want := range []string{
		`[url "ssh://git@git.tulli.example:2222/github.com/"]`,
		`[url "https://github.com/myorg/"]` + "\n\tinsteadOf = https://github.com/myorg/",
		"example.org is not routed through tulli",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/setup (ssh, bypass) lacks %q", want)
		}
	}
	for _, unwanted := range []string{"proactiveAuth", "git credential approve"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("SSH setup shows HTTPS-only %q", unwanted)
		}
	}

	// The download is the same fragment, as a file.
	resp, err := c.Get(ts.URL + "/setup/tulli.gitconfig?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, `filename="tulli.gitconfig"`) {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("Content-Type = %q", ct)
	}
	_, dl := getBody(t, c, ts.URL+"/setup/tulli.gitconfig?"+q.Encode())
	if !strings.Contains(dl, `[url "ssh://git@git.tulli.example:2222/github.com/"]`) || !strings.Contains(dl, "github.com/myorg/") {
		t.Errorf("download differs from the page:\n%s", dl)
	}
	if strings.Contains(dl, "<") {
		t.Errorf("download contains markup:\n%s", dl)
	}
}

func TestSetup_UnconfiguredShowsPlaceholderAndCommonHosts(t *testing.T) {
	ts := newSetupAPI(t, settings.Static{}) // any host, no public URLs
	c := browserLogin(t, ts, adminTok)
	_, body := getBody(t, c, ts.URL+"/setup")
	body = html.UnescapeString(body)
	for _, want := range []string{
		"https://tulli-git.example/repos/github.com/",
		"https://tulli-git.example/repos/codeberg.org/",
		"/settings#public_git_url", // admin gets told which knob
		"mirrors from any host",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("unconfigured /setup lacks %q", want)
		}
	}
}
