package web

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/oidc"
)

// sessionCookieName is the browser session cookie. It carries only a signed
// {uid, exp}; see session.go.
const sessionCookieName = "tulli_session"

//go:embed templates/*.html
var templateFS embed.FS

// parseTemplates builds one template set per page: the shared base layout plus
// that page's content, so each page can define its own {{"content"}} block
// without name collisions. html/template auto-escapes — findings carry
// untrusted upstream data (paths, rule text), so this is load-bearing.
func parseTemplates() map[string]*template.Template {
	funcs := template.FuncMap{
		"advisoryURL": advisoryURL,
		"canReview":   func(r auth.Role) bool { return roleRank(r) >= roleRank(auth.RoleReviewer) },
		"canAdmin":    func(r auth.Role) bool { return roleRank(r) >= roleRank(auth.RoleAdmin) },
		"when": func(t any) string { // timestamps for display, UTC to the minute
			switch v := t.(type) {
			case time.Time:
				if v.IsZero() {
					return "—"
				}
				return v.UTC().Format("2006-01-02 15:04 UTC")
			case *time.Time:
				if v == nil || v.IsZero() {
					return "—"
				}
				return v.UTC().Format("2006-01-02 15:04 UTC")
			}
			return "—"
		},
		"has":   slices.Contains[[]string],
		"hasID": slices.Contains[[]int64],
		"percent": func(v any) string { // a confidence 0..1 as "93%"
			var f float64
			switch x := v.(type) {
			case *float64:
				if x == nil {
					return ""
				}
				f = *x
			case float64:
				f = x
			default:
				return ""
			}
			return strconv.Itoa(int(f*100+0.5)) + "%"
		},
		"list": func(xs ...string) []string { return xs },
		"dict": func(kv ...any) map[string]any { // named arguments for sub-templates
			m := make(map[string]any, len(kv)/2)
			for i := 0; i+1 < len(kv); i += 2 {
				m[kv[i].(string)] = kv[i+1]
			}
			return m
		},
		"adminNav": func() []adminGroup { return adminNav },
		"short": func(s string) string { // short commit sha for display
			if len(s) > 10 {
				return s[:10]
			}
			return s
		},
	}
	pages := []string{"login", "repos", "repo", "account", "setup", "setpassword", "tokens", "users", "triage", "webhooks", "webhook", "settings", "oidcproviders", "oidcprovider", "forbidden", "totp", "totpsetup", "totpcodes", "aireviewers", "aireviewer", "aiwaiverules", "aiwaiverule", "robots", "robot", "teams", "team", "admin", "fetches"}
	out := make(map[string]*template.Template, len(pages))
	for _, p := range pages {
		files := []string{"templates/base.html", "templates/" + p + ".html"}
		if p == "webhooks" || p == "webhook" {
			files = append(files, "templates/webhookform.html") // the shared create/edit fields
		}
		if p == "aiwaiverules" || p == "aiwaiverule" {
			files = append(files, "templates/aiwaiveruleform.html")
		}
		if p == "robots" || p == "robot" {
			files = append(files, "templates/robotform.html")
		}
		if p == "aireviewers" || p == "aireviewer" {
			files = append(files, "templates/aireviewerform.html")
		}
		if p == "oidcproviders" || p == "oidcprovider" {
			files = append(files, "templates/oidcform.html")
		}
		if p == "repo" || p == "triage" {
			files = append(files, "templates/categories.html", "templates/aireview.html") // category and AI badges
		}
		out[p] = template.Must(template.New(p).Funcs(funcs).ParseFS(templateFS, files...))
	}
	return out
}

// page is the wrapper handed to every template: the current principal (for the
// nav) plus the page-specific view in Data.
type page struct {
	Me    auth.Identity
	Title string
	Data  any
	// CSRF is the session's form token; every POST form carries it as a hidden
	// "csrf" field (see csrf.go). Empty before login.
	CSRF string
	// NoHosts: no upstream host is allowed at all (production with nothing
	// configured fails closed, §5.3). Admins see a banner.
	NoHosts bool
	// Window is the viewer's sign-in window (§5.4); nil if they have none.
	Window *windowView
	// Triage: the viewer may open the triage queue (a global reviewer, or a
	// team reviewer grant, §5.7).
	Triage bool
	// Nav marks the active top-bar entry (repos, triage, setup, account);
	// Admin is the active admin sidebar entry, "" outside the admin area
	// (no sidebar). Both come from the request path.
	Nav, Admin string
	// Managed reads which objects a tool manages (spec §5.10), for labels,
	// disabled forms and the release banner.
	Managed *managedMarks
}

// navSection is the top-bar entry a URL path belongs to.
func navSection(path string) string {
	switch {
	case path == "/" || strings.HasPrefix(path, "/repos/"):
		return "repos"
	case path == "/triage":
		return "triage"
	case path == "/setup":
		return "setup"
	case path == "/account" || strings.HasPrefix(path, "/account/"):
		return "account"
	}
	return ""
}

// windowView is the sign-in window as the pages state it.
type windowView struct {
	Provider, Slug, EndDate string
	DaysLeft                int
	Soon                    bool // within oidc.NoticeLead: a banner on every page
}

func (s *Server) windowView(r *http.Request, me auth.Identity) *windowView {
	if me.IsAnonymous() {
		return nil
	}
	w, ok, err := oidc.WindowOf(r.Context(), s.store, me.UserID)
	if err != nil {
		s.log.Warn("sign-in window lookup failed", "user.id", me.UserID, "err", err)
		return nil
	}
	if !ok {
		return nil
	}
	now := time.Now()
	return &windowView{Provider: w.Provider, Slug: w.Slug, EndDate: w.EndDate(),
		DaysLeft: max(0, int(w.Ends.Sub(now)/(24*time.Hour))), Soon: w.Soon(now)}
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, me auth.Identity, title string, data any) {
	t, ok := s.tmpl[name]
	if !ok {
		s.log.Error("unknown template", "name", name)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	// Render into a buffer first so a template error yields a clean 500 rather
	// than a half-written 200.
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "base.html", page{Me: me, Title: title, Data: data, CSRF: s.csrfToken(r), NoHosts: s.hostsUnset(), Window: s.windowView(r, me), Triage: me.UserID != 0 && s.mayTriage(r.Context(), me) || isGlobalReviewer(me),
		Nav: navSection(r.URL.Path), Admin: adminSectionFor(me, r.URL.Path),
		Managed: &managedMarks{ctx: r.Context(), st: s.store, csrf: s.csrfToken(r), path: r.URL.Path, admin: me.Role == auth.RoleAdmin}}); err != nil {
		s.log.Error("template render failed", "name", name, "err", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// --- HTML auth guard (redirect to login instead of a JSON 401) ---

// guardHTML authenticates via cookie/bearer and enforces a minimum role,
// redirecting unauthenticated browsers to /login and rendering a 403 page when
// the role is insufficient. Writes must also pass the CSRF check (csrf.go).
func (s *Server) guardHTML(min auth.Role, h handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.authenticate(r)
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if roleRank(id.Role) < roleRank(min) {
			s.render(w, r, http.StatusForbidden, "forbidden", id, "Forbidden", min)
			return
		}
		if sc := apiScope(r); !id.Allows(sc) {
			http.Error(w, "this token lacks the "+string(sc)+" scope", http.StatusForbidden)
			return
		}
		if !s.csrfOK(r) {
			s.log.Warn("csrf check failed", "path", r.URL.Path, "actor", id.Login, "sec_fetch_site", r.Header.Get("Sec-Fetch-Site"))
			http.Error(w, "This form has expired or came from another site. Go back, reload the page and try again.", http.StatusForbidden)
			return
		}
		h(w, r, id)
	}
}

// --- login / logout ---

type loginView struct {
	Error     string
	Login     string // echoed back after a failure
	Bootstrap bool   // show the bootstrap admin token field
	Providers []loginProvider
	Return    string // carried into the provider buttons
}

type loginProvider struct{ Slug, Name string }

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, status int, login, msg string) {
	v := loginView{Error: msg, Login: login, Bootstrap: s.adminToken != "", Return: safeReturn(r.URL.Query().Get("return"), "")}
	for _, p := range s.signInProviders(r.Context()) {
		v.Providers = append(v.Providers, loginProvider{Slug: p.Slug, Name: p.Name})
	}
	s.render(w, r, status, "login", auth.Anonymous, "Sign in", v)
}

func (s *Server) getLogin(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticate(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.renderLogin(w, r, http.StatusOK, "", "")
}

func (s *Server) postLogin(w http.ResponseWriter, r *http.Request) {
	// Login CSRF (planting the attacker's session in the victim's browser):
	// there is no session to bind a token to yet, so refuse cross-site posts.
	if crossSite(r) {
		http.Error(w, "cross-site login refused", http.StatusForbidden)
		return
	}
	ip := s.clientIP(r)

	// The bootstrap admin token (from the environment) signs in on its own
	// field. Per-user tokens are for git and the API only (§5.1).
	if tok := strings.TrimSpace(r.FormValue("token")); tok != "" {
		if s.adminToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.adminToken)) == 1 {
			s.audit(r, "login", "success", "bootstrap-admin", 0, "method", "bootstrap-token")
			if err := s.setSession(w, r, bootstrapAdminUID, 0); err != nil {
				sessionFailed(w)
				return
			}
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		s.audit(r, "login", "failure", "bootstrap-admin", 0, "method", "bootstrap-token")
		s.renderLogin(w, r, http.StatusUnauthorized, "", "That is not the bootstrap admin token. Personal tokens are for git and the API; sign in with your email and password.")
		return
	}

	login := strings.TrimSpace(r.FormValue("login"))
	pw := r.FormValue("password")
	const generic = "Wrong email/username or password."
	if login == "" || pw == "" {
		s.renderLogin(w, r, http.StatusUnauthorized, login, generic)
		return
	}
	if !s.limiter.allowed(login, ip) {
		s.audit(r, "login", "failure", login, 0, "reason", "rate-limited")
		s.renderLogin(w, r, http.StatusTooManyRequests, login, "Too many failed attempts. Wait 15 minutes and try again.")
		return
	}
	a, out, provider, err := s.passwords.CheckPassword(r.Context(), login, pw)
	if err != nil {
		s.log.Error("sign-in provider failed", "provider", provider, "err", err)
		s.audit(r, "login", "failure", login, 0, "provider", provider, "reason", "provider-error")
		s.renderLogin(w, r, http.StatusServiceUnavailable, login, "Signing in is not possible right now. Try again later or ask an admin.")
		return
	}
	if out != auth.Granted {
		s.limiter.fail(login, ip)
		s.audit(r, "login", "failure", login, 0, "provider", provider)
		s.renderLogin(w, r, http.StatusUnauthorized, login, generic)
		return
	}
	s.limiter.succeed(login)
	// TOTP (§5.5): with TOTP on, or required by the policy, the password
	// alone issues no session, only the pending cookie for the next step.
	step, err := s.nextStep(r.Context(), a)
	if err != nil {
		s.log.Error("totp lookup failed", "err", err)
		s.renderLogin(w, r, http.StatusServiceUnavailable, login, "Signing in is not possible right now. Try again later or ask an admin.")
		return
	}
	if step != stepNone {
		if !s.limiter.allowed(uidLimitKey(a.UserID), ip) {
			s.audit(r, "login", "failure", a.Login, a.UserID, "step", "totp", "reason", "rate-limited")
			s.renderLogin(w, r, http.StatusTooManyRequests, login, "Too many wrong codes. Wait 15 minutes and try again.")
			return
		}
		s.audit(r, "login", "pending", a.Login, a.UserID, "provider", provider, "step", "password")
		s.startPending(w, r, a, step)
		return
	}
	s.audit(r, "login", "success", a.Login, a.UserID, "provider", provider)
	if err := s.setSession(w, r, a.UserID, a.SessionEpoch); err != nil {
		sessionFailed(w)
		return
	}
	// Someone with no token and no SSH key can't fetch yet: start at setup.
	if has, err := s.store.HasLiveCredentials(r.Context(), a.UserID); err == nil && !has {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) postLogout(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie(sessionCookieName); err == nil && !s.csrfOK(r) {
		http.Error(w, "This form has expired or came from another site. Go back, reload the page and try again.", http.StatusForbidden)
		return
	}
	if me, ok := s.authenticate(r); ok {
		s.audit(r, "logout", "success", me.Login, me.UserID)
	}
	s.clearSession(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- repo list / detail ---

type reposView struct{ Repos []repoView }

func (s *Server) reposPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	repos, err := s.store.ListRepos(r.Context())
	if err != nil {
		s.render(w, r, http.StatusInternalServerError, "repos", me, "Repos", reposView{})
		return
	}
	out := make([]repoView, 0, len(repos))
	for _, rp := range repos {
		v, err := s.store.ResolveVerdict(r.Context(), rp.ID)
		if err != nil {
			s.log.Error("resolve verdict failed", "repo", rp.ID, "err", err)
			continue
		}
		out = append(out, repoView{
			ID: rp.ID, UpstreamURL: rp.UpstreamURL, MirrorPath: rp.MirrorPath,
			Blocked: v.RepoBlocked, Reason: v.Reason, HiddenRefs: v.HiddenRefs,
		})
	}
	s.render(w, r, http.StatusOK, "repos", me, "Repos", reposView{Repos: out})
}

// repoPageView is the detail page: the repo verdict + findings, flattened (no
// embedding) for straightforward template field access, plus an optional form
// error to re-render after a rejected block/override.
type repoPageView struct {
	Owners      []ownerJSON // teams with a matching repo rule (§5.7)
	ID          int64
	UpstreamURL string
	Blocked     bool
	Reason      string
	HiddenRefs  []string
	Findings    []findingView
	Groups      []findingGroup
	Overrides   []overrideJSON
	// AIWaiversOnly: the "Waived by AI" filter (?waivers=ai) is on;
	// HasAIWaivers: there is something to filter for.
	AIWaiversOnly bool
	HasAIWaivers  bool
	ByPath        []pathGroup // set when the page groups by path (?group=path)
	Hidden        []hiddenRef
	Vulns         []vulnView
	// CVEs split by whose package they are in (§8.10): the project itself,
	// and its dependencies (direct first). DepDirect counts the advisories
	// in direct dependencies (unknown counts as direct, as in triage).
	Own           []vulnPackage
	OwnChecks     []ownCheckJSON // what the last own-CVE check looked at
	OwnSummary    []severityCount
	OwnAdvisories int
	Deps          []vulnPackage
	DepSummary    []severityCount
	DepAdvisories int
	DepDirect     int
	DepTriage     string // the dependency_cve_triage setting
	Refresh       refreshView
	Error         string
	CanEdit       bool // reviewer+ sees the action forms
	// Rescan: the button is offered (CanRescan) and a rescan is running.
	CanRescan bool
	// AIOn: an AI reviewer is enabled; groups offer "Ask AI" (spec §6.8).
	AIOn          bool
	RescanPending bool
}

func (s *Server) repoPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.renderRepo(w, r, me, id, "", http.StatusOK)
}

// renderRepo builds and renders the detail page (shared by GET and by the form
// handlers that re-render on error).
func (s *Server) renderRepo(w http.ResponseWriter, r *http.Request, me auth.Identity, id int64, formErr string, status int) {
	ctx := r.Context()
	canDecide, _, _, _ := s.decideOn(ctx, me, id)
	detail, err := s.buildRepoDetail(ctx, id)
	if err != nil {
		s.log.Error("repo detail failed", "repo", id, "err", err)
		http.Error(w, "repo lookup failed", http.StatusInternalServerError)
		return
	}
	ovs, aiOnly, hasAI := detail.Overrides, r.URL.Query().Get("waivers") == "ai", false
	for _, o := range detail.Overrides {
		hasAI = hasAI || o.AI
	}
	if aiOnly {
		ovs = nil
		for _, o := range detail.Overrides {
			if o.AI {
				ovs = append(ovs, o)
			}
		}
	}
	depTriage := s.dependencyTriage()
	ownVulns, depVulns := splitVulns(detail.Vulns)
	own, ownSum := groupVulns(ownVulns)
	deps, depSum := groupVulns(depVulns)
	markInTriage(own, depTriage)
	markInTriage(deps, depTriage)
	depDirect := 0
	for _, p := range deps {
		if p.Scope != core.ScopeIndirect {
			depDirect += len(p.Advisories)
		}
	}
	var byPath []pathGroup
	if r.URL.Query().Get("group") == "path" {
		byPath = groupByPath(detail.FindingGroups)
	}
	s.render(w, r, status, "repo", me, "Repo", repoPageView{
		ID:            detail.ID,
		UpstreamURL:   detail.UpstreamURL,
		Blocked:       detail.Blocked,
		Reason:        detail.Reason,
		HiddenRefs:    detail.HiddenRefs,
		Findings:      detail.Findings,
		Groups:        detail.FindingGroups,
		Overrides:     ovs,
		AIWaiversOnly: aiOnly,
		HasAIWaivers:  hasAI,
		ByPath:        byPath,
		Hidden:        hiddenRefReasons(detail.HiddenRefs, detail.FindingGroups),
		Vulns:         detail.Vulns,
		Own:           own,
		OwnChecks:     detail.OwnChecks,
		OwnSummary:    ownSum,
		OwnAdvisories: countAdvisories(ownSum),
		Deps:          deps,
		DepSummary:    depSum,
		DepAdvisories: countAdvisories(depSum),
		DepDirect:     depDirect,
		DepTriage:     depTriage,
		Refresh:       detail.Refresh,
		Error:         formErr,
		CanEdit:       canDecide,
		Owners:        s.ownersOf(ctx, detail.UpstreamURL),
		CanRescan:     s.rescanner != nil,
		AIOn:          s.aiEnabled(ctx),
		RescanPending: detail.RescanPending,
	})
}

func (s *Server) htmlBlock(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	s.htmlSetBlock(w, r, me, true)
}
func (s *Server) htmlUnblock(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	s.htmlSetBlock(w, r, me, false)
}

func (s *Server) htmlSetBlock(w http.ResponseWriter, r *http.Request, me auth.Identity, active bool) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ref := strings.TrimSpace(r.FormValue("ref"))
	reason := strings.TrimSpace(r.FormValue("reason"))
	if ie := s.applyBlock(r.Context(), id, ref, active, reason, me.Login); ie != nil {
		s.renderRepo(w, r, me, id, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, repoPath(id), http.StatusSeeOther)
}

func (s *Server) htmlOverride(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ref := strings.TrimSpace(r.FormValue("ref"))
	fingerprint := strings.TrimSpace(r.FormValue("fingerprint"))
	leakID := strings.TrimSpace(r.FormValue("leak_id"))
	reason := strings.TrimSpace(r.FormValue("reason"))
	if _, ie := s.applyOverride(r.Context(), id, ref, fingerprint, leakID, reason, me.Login); ie != nil {
		s.renderRepo(w, r, me, id, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, safeReturn(r.FormValue("return"), repoPath(id)), http.StatusSeeOther)
}

// htmlDelete requests removal of a repo (#24, admin-only). On success the repo is
// tombstoned and disappears from the list, so redirect there rather than to the
// (now-inert) detail page.
func (s *Server) htmlDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if ie := s.applyDelete(r.Context(), id, me.Login); ie != nil {
		s.renderRepo(w, r, me, id, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// --- account (self-service key upload) ---

func (s *Server) accountAddKey(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if me.UserID == 0 {
		s.render(w, r, http.StatusForbidden, "account", me, "Account",
			accountView{Error: "The bootstrap admin has no stored account; create a real user to upload keys."})
		return
	}
	raw := strings.TrimSpace(r.FormValue("public_key"))
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil {
		s.render(w, r, http.StatusBadRequest, "account", me, "Account",
			accountView{Error: "That does not look like a valid SSH public key."})
		return
	}
	fp := ssh.FingerprintSHA256(pub)
	if err := s.store.InsertSSHKey(r.Context(), me.UserID, fp, raw); err != nil {
		s.render(w, r, http.StatusInternalServerError, "account", me, "Account",
			accountView{Error: "Storing the key failed."})
		return
	}
	s.render(w, r, http.StatusOK, "account", me, "Account",
		accountView{Message: "Key registered: " + fp})
}

// --- triage (§6d) ---

type triageView struct {
	triageResult
	Return string // this page with its filters, where decisions come back to
	Error  string
	// AISummary: "Prepare bulk waive" ran; the page shows it with a waive
	// form (spec §6.8 stage 2a).
	AISummary *aiSummaryView
}

func (s *Server) triagePage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	res, err := s.buildTriage(r.Context(), parseTriageFilter(r.URL.Query()), me)
	if err != nil {
		s.log.Error("triage failed", "err", err)
		s.render(w, r, http.StatusInternalServerError, "triage", me, "Triage", triageView{Error: "building the triage queue failed"})
		return
	}
	s.render(w, r, http.StatusOK, "triage", me, "Triage", triageView{triageResult: res, Return: safeReturn(r.URL.RequestURI(), "/triage")})
}

// triageDecide records a CVE triage decision from a form (see
// applyTriageDecision) and returns to where it came from.
func (s *Server) triageDecide(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if _, ie := s.applyTriageDecision(r.Context(), r, id, r.FormValue("decision"), strings.TrimSpace(r.FormValue("note")), me); ie != nil {
		http.Error(w, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, safeReturn(r.FormValue("return"), "/triage"), http.StatusSeeOther)
}

// --- admin: users ---

func (s *Server) usersAddKey(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	raw := strings.TrimSpace(r.FormValue("public_key"))
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(raw))
	if err != nil {
		s.renderUsers(w, r, me, usersView{Error: "That does not look like a valid SSH public key."})
		return
	}
	if err := s.store.InsertSSHKey(r.Context(), uid, ssh.FingerprintSHA256(pub), raw); err != nil {
		s.renderUsers(w, r, me, usersView{Error: "Storing the key failed."})
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

// --- small helpers ---

func repoPath(id int64) string { return "/repos/" + strconv.FormatInt(id, 10) }

// countAdvisories sums the per-severity counts of the vulnerability summary.
func countAdvisories(sum []severityCount) int {
	n := 0
	for _, c := range sum {
		n += c.Count
	}
	return n
}
