package httpsrv

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/settings"
)

type fakeAnon struct {
	mode string
	from time.Time
	web  string
}

func (f *fakeAnon) AnonymousFetch() string              { return f.mode }
func (f *fakeAnon) AnonymousFetchRefuseFrom() time.Time { return f.from }
func (f *fakeAnon) PublicWebURL() string                { return f.web }

// anonymous_fetch (spec §5.9): open serves as before, warn serves with a
// band-2 line in a v2 fetch, refuse answers 401 so git asks for credentials;
// warn turns into refuse at anonymous_fetch_refuse_from. A token is never
// affected.
func TestServeRepos_AnonymousFetch(t *testing.T) {
	now := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	pol := &fakeAnon{mode: settings.AnonymousFetchOpen, web: "https://tulli.example/"}
	authr := fakeAuth{tokens: map[string]auth.Identity{
		"pat": {UserID: 7, Login: "pat", Kind: auth.KindHuman, Scopes: []auth.Scope{auth.ScopeGit}},
	}}
	g := &fakeGate{admitFn: allow("/m/x.git")}
	srv := New(g, authr, &v2Handoff{}, discardLogger()).WithAnonymousPolicy(pol)
	srv.now = func() time.Time { return now }

	const up = "/repos/github.com/o/r/git-upload-pack"
	const refs = "/repos/github.com/o/r/info/refs?service=git-upload-pack"
	do := func(method, path, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader("0014command=fetch\n0000"))
		req.Header.Set("Git-Protocol", "version=2")
		if tok != "" {
			req.SetBasicAuth("x", tok)
		}
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}
	withLine := func(line string) string {
		notice := "\x02" + line + "\n"
		return "000dpackfile\n" + "0009\x01PACK" + fmt.Sprintf("%04x", len(notice)+4) + notice + "0000"
	}

	// open: untouched.
	if rr := do("POST", up, ""); rr.Code != http.StatusOK || rr.Body.String() != v2Resp {
		t.Errorf("open: %d %q", rr.Code, rr.Body.String())
	}

	// warn without a date.
	pol.mode = settings.AnonymousFetchWarn
	want := withLine("tulli: please fetch with a token; anonymous fetching will stop. Get a git token: https://tulli.example/setup")
	if rr := do("POST", up, ""); rr.Body.String() != want {
		t.Errorf("warn:\n got %q\nwant %q", rr.Body.String(), want)
	}
	if rr := do("POST", up, "pat"); rr.Body.String() != v2Resp {
		t.Errorf("warn changed a fetch with a token: %q", rr.Body.String())
	}

	// warn with a date ahead: the date is named; no web URL → the setup page.
	pol.from, pol.web = time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC), ""
	want = withLine("tulli: anonymous fetching stops on 2027-02-01. Get a git token on tulli's setup page.")
	if rr := do("POST", up, ""); rr.Body.String() != want {
		t.Errorf("warn with date:\n got %q\nwant %q", rr.Body.String(), want)
	}
	pol.from = time.Date(2027, 2, 1, 7, 30, 0, 0, time.UTC)
	if rr := do("POST", up, ""); !strings.Contains(rr.Body.String(), "stops on 2027-02-01 07:30 UTC.") {
		t.Errorf("warn with a time: %q", rr.Body.String())
	}

	// The date has passed: refused, at info/refs and at the POST.
	admits := g.admitCalls
	pol.from = now
	for _, c := range []struct{ method, path string }{{"GET", refs}, {"POST", up}} {
		rr := do(c.method, c.path, "")
		if rr.Code != http.StatusUnauthorized || !strings.HasPrefix(rr.Header().Get("WWW-Authenticate"), "Basic") {
			t.Errorf("after the date, %s %s = %d %q", c.method, c.path, rr.Code, rr.Header().Get("WWW-Authenticate"))
		}
	}
	if g.admitCalls != admits {
		t.Error("a refused anonymous fetch reached the gate")
	}
	if rr := do("POST", up, "pat"); rr.Code != http.StatusOK || rr.Body.String() != v2Resp {
		t.Errorf("refuse affected a fetch with a token: %d %q", rr.Code, rr.Body.String())
	}

	// refuse outright.
	pol.mode, pol.from = settings.AnonymousFetchRefuse, time.Time{}
	if rr := do("GET", refs, ""); rr.Code != http.StatusUnauthorized {
		t.Errorf("refuse: %d", rr.Code)
	}
	if rr := httptest.NewRecorder(); true {
		srv.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/healthz", nil))
		if rr.Code == http.StatusUnauthorized {
			t.Error("refuse also closed /healthz")
		}
	}
}
