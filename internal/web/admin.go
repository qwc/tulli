package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/webhook"
)

// The admin area: one "Admin" entry in the top bar leads to an overview
// (/admin) with a status line per section, and every admin page carries the
// same grouped sidebar. Only the layout lives here; each section keeps its
// own URL and API.

// adminLink is one entry of the admin sidebar.
type adminLink struct {
	Label string
	Path  string // also the URL prefix that marks the entry active
}

// adminGroup is a heading in the sidebar and on the overview.
type adminGroup struct {
	Name  string
	Links []adminLink
}

// adminNav is the admin sidebar, in order. Add a new admin page here.
var adminNav = []adminGroup{
	{"People & access", []adminLink{
		{"Users", "/users"},
		{"Teams", "/teams"},
		{"Robots", "/robots"},
		{"Sign-in providers", "/oidc-providers"},
	}},
	{"Review", []adminLink{
		{"AI reviewers", "/ai-reviewers"},
		{"Auto-waive rules", "/ai-waive-rules"},
	}},
	{"Privacy", []adminLink{
		{"Fetch lookup", "/fetches"},
	}},
	{"Notifications", []adminLink{
		{"Webhooks", "/webhooks"},
	}},
	{"System", []adminLink{
		{"Settings", "/settings"},
	}},
}

// adminSection names the admin page a URL path belongs to: "/admin" for the
// overview, an adminNav path for a section, "" for a page outside the admin
// area (it then gets no sidebar).
func adminSection(path string) string {
	if path == "/admin" {
		return path
	}
	for _, g := range adminNav {
		for _, l := range g.Links {
			if path == l.Path || strings.HasPrefix(path, l.Path+"/") {
				return l.Path
			}
		}
	}
	return ""
}

// adminSectionFor is adminSection for admins only: anyone else reaching an
// admin path sees the forbidden page, without the sidebar.
func adminSectionFor(me auth.Identity, path string) string {
	if roleRank(me.Role) < roleRank(auth.RoleAdmin) {
		return ""
	}
	return adminSection(path)
}

// statusLine is one line of a section's status on the overview. Bad lines
// want an admin's attention.
type statusLine struct {
	Text string
	Bad  bool
}

type adminCard struct {
	adminLink
	Lines []statusLine
}

type adminCardGroup struct {
	Name  string
	Cards []adminCard
}

type adminView struct{ Groups []adminCardGroup }

func (s *Server) adminPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	ctx := r.Context()
	status := map[string]func(context.Context) []statusLine{
		"/users":          s.usersStatus,
		"/teams":          s.teamsStatus,
		"/robots":         s.robotsStatus,
		"/oidc-providers": s.providersStatus,
		"/ai-reviewers":   s.aiReviewersStatus,
		"/ai-waive-rules": s.aiWaiveStatus,
		"/webhooks":       s.webhooksStatus,
		"/settings":       s.settingsStatus,
	}
	var v adminView
	for _, g := range adminNav {
		cg := adminCardGroup{Name: g.Name}
		for _, l := range g.Links {
			c := adminCard{adminLink: l}
			if f := status[l.Path]; f != nil {
				c.Lines = f(ctx)
			}
			cg.Cards = append(cg.Cards, c)
		}
		v.Groups = append(v.Groups, cg)
	}
	s.render(w, r, http.StatusOK, "admin", me, "Admin", v)
}

// readFailed is the status line of a section whose data could not be read;
// the overview still renders.
func (s *Server) readFailed(what string, err error) []statusLine {
	s.log.Warn("admin overview: read failed", "section", what, "err", err)
	return []statusLine{{Text: "could not read " + what, Bad: true}}
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func (s *Server) usersStatus(ctx context.Context) []statusLine {
	ids, err := s.store.ListUsers(ctx)
	if err != nil {
		return s.readFailed("users", err)
	}
	var people, admins, disabled, stale, noLogin int
	for _, id := range ids {
		a, ok, err := s.store.AccountByID(ctx, id.UserID)
		if err != nil || !ok || a.Kind == auth.KindRobot {
			continue
		}
		people++
		switch {
		case a.Disabled == auth.DisabledStale:
			stale++
		case a.Disabled != "":
			disabled++
		case a.Role == auth.RoleAdmin:
			admins++
		}
		if a.Disabled == "" && a.Source == auth.SourceLocal && a.PasswordHash == "" {
			noLogin++
		}
	}
	out := []statusLine{{Text: count(people, "person", "people") + ", " + count(admins, "active admin", "active admins")}}
	if disabled > 0 {
		out = append(out, statusLine{Text: count(disabled, "disabled", "disabled")})
	}
	if stale > 0 {
		out = append(out, statusLine{Text: count(stale, "disabled for no recent sign-in", "disabled for no recent sign-in")})
	}
	if noLogin > 0 {
		out = append(out, statusLine{Text: count(noLogin, "has no password yet", "have no password yet")})
	}
	return out
}

func (s *Server) teamsStatus(ctx context.Context) []statusLine {
	teams, err := s.store.ListTeams(ctx)
	if err != nil {
		return s.readFailed("teams", err)
	}
	rules, err := s.store.ListRepoRules(ctx)
	if err != nil {
		return s.readFailed("repo rules", err)
	}
	empty := 0
	for _, t := range teams {
		if len(t.Members) == 0 && len(t.Synced) == 0 && len(t.LDAPGroups) == 0 && len(t.OIDCGroups) == 0 {
			empty++
		}
	}
	out := []statusLine{{Text: count(len(teams), "team", "teams") + ", " + count(len(rules), "repo rule", "repo rules")}}
	if empty > 0 {
		out = append(out, statusLine{Text: count(empty, "team has no members", "teams have no members"), Bad: true})
	}
	return out
}

func (s *Server) robotsStatus(ctx context.Context) []statusLine {
	robots, err := s.store.ListRobots(ctx)
	if err != nil {
		return s.readFailed("robots", err)
	}
	now := time.Now()
	var disabled, expiring int
	for _, rb := range robots {
		if rb.Disabled != "" {
			disabled++
			continue
		}
		toks, err := s.store.ListTokens(ctx, rb.ID)
		if err != nil {
			return s.readFailed("robot tokens", err)
		}
		for _, t := range toks {
			if t.Live(now) && t.RotatedTo == 0 && !t.ExpiresAt.IsZero() && t.ExpiresAt.Sub(now) < expiringSoon {
				expiring++
			}
		}
	}
	out := []statusLine{{Text: count(len(robots), "robot", "robots")}}
	if disabled > 0 {
		out = append(out, statusLine{Text: count(disabled, "disabled", "disabled")})
	}
	if expiring > 0 {
		out = append(out, statusLine{Text: count(expiring, "token expires", "tokens expire") + " within 14 days", Bad: true})
	}
	return out
}

func (s *Server) providersStatus(ctx context.Context) []statusLine {
	ps, err := s.store.ListOIDCProviders(ctx)
	if err != nil {
		return s.readFailed("sign-in providers", err)
	}
	var on []string
	for _, p := range ps {
		if p.Enabled {
			on = append(on, p.Name)
		}
	}
	if len(on) == 0 {
		if len(ps) == 0 {
			return []statusLine{{Text: "none: password sign-in only"}}
		}
		return []statusLine{{Text: count(len(ps), "provider", "providers") + ", none enabled"}}
	}
	return []statusLine{{Text: count(len(on), "enabled", "enabled") + ": " + strings.Join(on, ", ")}}
}

func (s *Server) aiReviewersStatus(ctx context.Context) []statusLine {
	if s.aiStore == nil {
		return []statusLine{{Text: "AI pre-review is not running in this process"}}
	}
	list, err := s.aiStore.ListAIReviewers(ctx)
	if err != nil {
		return s.readFailed("AI reviewers", err)
	}
	on := 0
	for _, rv := range list {
		if rv.Enabled {
			on++
		}
	}
	if len(list) == 0 {
		return []statusLine{{Text: "none: findings get no AI suggestion"}}
	}
	return []statusLine{{Text: count(len(list), "reviewer", "reviewers") + ", " + strconv.Itoa(on) + " enabled"}}
}

func (s *Server) aiWaiveStatus(ctx context.Context) []statusLine {
	if s.aiWaive == nil {
		return []statusLine{{Text: "not available in this process"}}
	}
	list, err := s.aiWaive.ListAIWaiveRules(ctx)
	if err != nil {
		return s.readFailed("auto-waive rules", err)
	}
	on := 0
	for _, rule := range list {
		if rule.Enabled {
			on++
		}
	}
	if on == 0 {
		return []statusLine{{Text: "off: the AI only suggests (" + count(len(list), "rule", "rules") + ")"}}
	}
	return []statusLine{{Text: strconv.Itoa(on) + " of " + count(len(list), "rule", "rules") + " enabled: the AI may waive"}}
}

func (s *Server) webhooksStatus(ctx context.Context) []statusLine {
	hooks, err := s.store.ListWebhooks(ctx)
	if err != nil {
		return s.readFailed("webhooks", err)
	}
	on := 0
	var failing []string
	for _, h := range hooks {
		if !h.Enabled {
			continue
		}
		on++
		last, err := s.store.ListDeliveries(ctx, h.ID, 1)
		if err != nil {
			return s.readFailed("webhook deliveries", err)
		}
		if len(last) == 1 && (last[0].State == webhook.StateFailed ||
			last[0].State == webhook.StatePending && last[0].Attempts > 0) {
			failing = append(failing, h.Name)
		}
	}
	out := []statusLine{{Text: count(len(hooks), "webhook", "webhooks") + ", " + strconv.Itoa(on) + " enabled"}}
	if len(failing) > 0 {
		out = append(out, statusLine{Text: "last delivery failed: " + strings.Join(failing, ", "), Bad: true})
	}
	return out
}

func (s *Server) settingsStatus(context.Context) []statusLine {
	var out []statusLine
	if s.hostsUnset() {
		out = append(out, statusLine{Text: "no upstream host allowed: tulli mirrors nothing", Bad: true})
	}
	a, ok := s.settingsAdmin()
	if !ok {
		return append(out, statusLine{Text: "runtime settings are not enabled in this process"})
	}
	stored := 0
	for _, v := range a.Views() {
		if v.Source == settings.SourceStored {
			stored++
		}
		if v.Invalid != "" {
			out = append(out, statusLine{Text: v.Key + ": stored value is invalid and ignored", Bad: true})
		}
		if v.Key == settings.KeyTOTPRequired {
			out = append(out, statusLine{Text: "two-factor sign-in required: " + settingText(v.Value)})
		}
	}
	return append(out, statusLine{Text: count(stored, "setting changed here", "settings changed here") + " (stored values win over the environment)"})
}
