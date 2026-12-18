package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/git"
	"codeberg.org/qwc/tulli/internal/mail"
	"codeberg.org/qwc/tulli/internal/settings"
)

// Fetch lookup (spec §5.9): who fetched what is personal data. With
// fetch_records = investigate, an admin or a security officer looks it up
// case by case, naming a reason. Every lookup is audited (fetches.read:
// reader, reason, filter; never the data) and mailed to fetch_read_notify.
// A lookup is by person or repo; there are no overviews, totals or exports.

// FetchLookup configures the lookup: both read the stored settings.
type FetchLookup struct {
	Records   func() string        // fetch_records
	Notify    func() []string      // fetch_read_notify
	Retention func() time.Duration // fetch_retention; nil = not stated
}

// privacyNote is what the setup and account pages say about fetch records
// (spec §5.9 transparency), from the current settings.
type privacyNote struct {
	Records       string
	RetentionDays int
	Notified      int // addresses told of each lookup
}

func (s *Server) fetchPrivacy() *privacyNote {
	if s.fetchLookup == nil {
		return nil
	}
	n := &privacyNote{Records: s.fetchLookup.Records(), Notified: len(s.fetchLookup.Notify())}
	if s.fetchLookup.Retention != nil {
		n.RetentionDays = int(s.fetchLookup.Retention() / (24 * time.Hour))
	}
	return n
}

// ownFetches are the caller's own fetch records (spec §5.9, GDPR access
// right): never anyone else's, not audited as a lookup. Shown whatever
// fetch_records is now: what is stored is shown until retention removes it.
func (s *Server) ownFetches(ctx context.Context, me auth.Identity) ([]fetchJSON, error) {
	if me.UserID == 0 {
		return []fetchJSON{}, nil // the bootstrap admin, or anonymous: no records; never "all"
	}
	return s.lookUpFetches(ctx, fetchQuery{UserID: me.UserID})
}

// apiAccountFetches is GET /api/v1/account/fetches.
func (s *Server) apiAccountFetches(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	p, ok := parsePage(w, r)
	if !ok {
		return
	}
	items, err := s.ownFetches(r.Context(), me)
	if err != nil {
		s.log.Error("own fetches failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "reading your fetch records failed")
		return
	}
	writePage(w, p, items, func(f fetchJSON) int64 { return f.ID }, false)
}

// WithFetchLookup enables /fetches and GET /api/v1/fetches.
func (s *Server) WithFetchLookup(c FetchLookup) *Server {
	s.fetchLookup = &c
	return s
}

const (
	minLookupReason = 10
	maxLookupReason = 500
)

// fetchQuery is a parsed lookup.
type fetchQuery struct {
	Reason   string
	UserID   int64
	RepoID   int64
	Contains string // a commit; needs RepoID
}

// fetchJSON is one fetch record in a lookup (and, later, on /account).
type fetchJSON struct {
	ID       int64     `json:"id"`
	RepoID   int64     `json:"repo_id"`
	Repo     string    `json:"repo"`
	UserID   *int64    `json:"user_id"`
	User     string    `json:"user"`
	SourceIP *string   `json:"source_ip"`
	Ref      string    `json:"ref"`
	Commit   string    `json:"commit_sha"`
	FirstAt  time.Time `json:"first_at"`
	LastAt   time.Time `json:"last_at"`
	Count    int64     `json:"count"`
}

// mayLookUpFetches: nil, or why not (always 403).
func (s *Server) mayLookUpFetches(ctx context.Context, me auth.Identity) error {
	if s.fetchLookup == nil || s.fetchLookup.Records() != settings.FetchRecordsInvestigate {
		return errors.New("fetch records can be looked up only with fetch_records = investigate")
	}
	if me.Kind == auth.KindRobot {
		return errors.New("a lookup is a person's decision; robots cannot look up fetch records")
	}
	if me.Role == auth.RoleAdmin {
		return nil
	}
	if me.UserID != 0 {
		a, ok, err := s.store.AccountByID(ctx, me.UserID)
		if err != nil {
			return errors.New("could not check whether you are a security officer")
		}
		if ok && a.SecurityOfficer {
			return nil
		}
	}
	return errors.New("only admins and security officers can look up fetch records")
}

// parseFetchQuery checks a lookup's reason and filter.
func parseFetchQuery(v url.Values) (fetchQuery, []fieldError) {
	var q fetchQuery
	var errs []fieldError
	q.Reason = strings.TrimSpace(v.Get("reason"))
	if n := utf8.RuneCountInString(q.Reason); n < minLookupReason || n > maxLookupReason {
		errs = append(errs, fieldError{Field: "reason",
			Message: fmt.Sprintf("say why you look this up, %d to %d characters (e.g. \"leak in repo X, ticket 123\")", minLookupReason, maxLookupReason)})
	}
	id := func(field string) int64 {
		s := strings.TrimSpace(v.Get(field))
		if s == "" {
			return 0
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 1 {
			errs = append(errs, fieldError{Field: field, Message: "must be a positive id"})
		}
		return n
	}
	q.UserID, q.RepoID = id("user_id"), id("repo_id")
	if c := strings.ToLower(strings.TrimSpace(v.Get("contains"))); c != "" {
		q.Contains = c
		switch {
		case !isCommitID(c):
			errs = append(errs, fieldError{Field: "contains", Message: "must be a full commit id (40 or 64 hex digits)"})
		case q.RepoID == 0:
			errs = append(errs, fieldError{Field: "contains", Message: "needs repo_id"})
		}
	}
	if q.UserID == 0 && q.RepoID == 0 && !hasField(errs, "user_id") && !hasField(errs, "repo_id") {
		errs = append(errs, fieldError{Field: "user_id", Message: "name a person (user_id) or a repo (repo_id): a lookup is never of everything"})
	}
	return q, errs
}

func hasField(errs []fieldError, f string) bool {
	for _, e := range errs {
		if e.Field == f {
			return true
		}
	}
	return false
}

func isCommitID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// lookUpFetches runs the query: rows by person and/or repo, and with
// contains only fetches of a commit that contains it.
func (s *Server) lookUpFetches(ctx context.Context, q fetchQuery) ([]fetchJSON, error) {
	if q.UserID == 0 && q.RepoID == 0 {
		return nil, errors.New("a fetch lookup needs a person or a repo")
	}
	rows, err := s.store.LookupFetches(ctx, core.FetchQuery{RepoID: q.RepoID, UserID: q.UserID})
	if err != nil {
		return nil, err
	}
	repos := map[int64]string{}
	repoName := func(id int64) (core.RepoInfo, error) {
		ri, _, err := s.store.RepoByID(ctx, id)
		return ri, err
	}
	if q.Contains != "" {
		ri, err := repoName(q.RepoID)
		if err != nil {
			return nil, err
		}
		contains := map[string]bool{}
		kept := rows[:0]
		for _, fc := range rows {
			ok, seen := contains[fc.Commit]
			if !seen {
				if ok, err = git.IsAncestor(ctx, ri.MirrorPath, q.Contains, fc.Commit); err != nil {
					return nil, err
				}
				contains[fc.Commit] = ok
			}
			if ok {
				kept = append(kept, fc)
			}
		}
		rows = kept
	}
	users := map[int64]string{}
	out := make([]fetchJSON, 0, len(rows))
	for _, fc := range rows {
		repo, ok := repos[fc.RepoID]
		if !ok {
			ri, err := repoName(fc.RepoID)
			if err != nil {
				return nil, err
			}
			repo = ri.UpstreamURL
			repos[fc.RepoID] = repo
		}
		item := fetchJSON{ID: fc.ID, RepoID: fc.RepoID, Repo: repo, Ref: fc.Ref, Commit: fc.Commit,
			FirstAt: fc.FirstAt.UTC(), LastAt: fc.LastAt.UTC(), Count: fc.Count}
		if fc.UserID != 0 {
			uid := fc.UserID
			item.UserID = &uid
			name, ok := users[uid]
			if !ok {
				if a, found, err := s.store.AccountByID(ctx, uid); err != nil {
					return nil, err
				} else if found {
					name = a.Login
				}
				users[uid] = name
			}
			item.User = name
		} else {
			ip := fc.SourceIP
			item.SourceIP = &ip
		}
		out = append(out, item)
	}
	return out, nil
}

// describeFetchQuery is the filter in words, for the audit record and the
// notice mail.
func (s *Server) describeFetchQuery(ctx context.Context, q fetchQuery) string {
	var parts []string
	if q.UserID != 0 {
		p := fmt.Sprintf("person #%d", q.UserID)
		if a, ok, err := s.store.AccountByID(ctx, q.UserID); err == nil && ok {
			p += " (" + a.Login + ")"
		}
		parts = append(parts, p)
	}
	if q.RepoID != 0 {
		p := fmt.Sprintf("repo #%d", q.RepoID)
		if ri, ok, err := s.store.RepoByID(ctx, q.RepoID); err == nil && ok {
			p += " (" + ri.UpstreamURL + ")"
		}
		parts = append(parts, p)
	}
	if q.Contains != "" {
		parts = append(parts, "fetches containing commit "+q.Contains)
	}
	return strings.Join(parts, ", ")
}

// recordLookup audits a lookup and, on its first page, tells
// fetch_read_notify. A failed mail does not block the lookup.
func (s *Server) recordLookup(r *http.Request, me auth.Identity, q fetchQuery, outcome string, firstPage bool) {
	ctx := r.Context()
	filter := s.describeFetchQuery(ctx, q)
	s.audit(r, "fetches.read", outcome, me.Login, me.UserID, "event.reason", q.Reason, "tulli.fetches.filter", filter)
	if !firstPage || outcome != "success" {
		return
	}
	to := s.fetchLookup.Notify()
	if len(to) == 0 {
		return
	}
	if s.mailer == nil {
		s.log.Warn("fetch_read_notify is set but mail is not configured: lookup not mailed", "user.id", me.UserID)
		return
	}
	who := me.Login
	if me.Email != "" && me.Email != who {
		who += " <" + me.Email + ">"
	}
	body := fmt.Sprintf("%s looked up fetch records in tulli on %s.\n\n"+
		"Reason: %s\nFilter: %s\n\n"+
		"This mail does not contain the results. tulli's audit log has the lookup as fetches.read.\n",
		who, time.Now().UTC().Format("2006-01-02 15:04 MST"), oneLine(q.Reason), filter)
	mctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := s.mailer.Send(mctx, mail.Message{To: to, Subject: "[tulli] fetch records looked up", Text: body}); err != nil {
		s.log.Error("fetch lookup notice mail failed", "err", err)
	}
}

func oneLine(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }

// apiFetches is GET /api/v1/fetches.
func (s *Server) apiFetches(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if err := s.mayLookUpFetches(r.Context(), me); err != nil {
		writeProblem(w, http.StatusForbidden, err.Error())
		return
	}
	q, errs := parseFetchQuery(r.URL.Query())
	if len(errs) > 0 {
		writeProblem(w, http.StatusUnprocessableEntity, errs[0].Message, errs...)
		return
	}
	p, ok := parsePage(w, r)
	if !ok {
		return
	}
	if q.RepoID != 0 {
		if _, found, err := s.store.RepoByID(r.Context(), q.RepoID); err == nil && !found {
			writeProblem(w, http.StatusUnprocessableEntity, "no such repo", fieldError{Field: "repo_id", Message: "no such repo"})
			return
		}
	}
	items, err := s.lookUpFetches(r.Context(), q)
	if err != nil {
		s.log.Error("fetch lookup failed", "err", err)
		s.recordLookup(r, me, q, "failure", p.after == 0)
		writeErr(w, http.StatusInternalServerError, "lookup failed")
		return
	}
	s.recordLookup(r, me, q, "success", p.after == 0)
	writePage(w, p, items, func(f fetchJSON) int64 { return f.ID }, false)
}

// --- the page ---

// maxLookupRows is how many rows the page shows; the API pages.
const maxLookupRows = 500

type fetchesView struct {
	Repos   []core.RepoInfo
	Query   fetchQuery
	Person  string // as typed: an email or a user id
	Errors  []fieldError
	Ran     bool
	Items   []fetchJSON
	More    bool
	Records string // fetch_records
}

func (s *Server) fetchesPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if err := s.mayLookUpFetches(r.Context(), me); err != nil {
		s.render(w, r, http.StatusForbidden, "forbidden", me, "Forbidden", err.Error())
		return
	}
	s.renderFetches(w, r, me, http.StatusOK, fetchesView{})
}

func (s *Server) renderFetches(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, v fetchesView) {
	var err error
	if v.Repos, err = s.store.ListRepos(r.Context()); err != nil {
		s.log.Error("list repos failed", "err", err)
	}
	s.render(w, r, status, "fetches", me, "Fetch lookup", v)
}

// fetchesLookup is POST /fetches: the form posts, so the reason stays out
// of URLs, browser history and access logs.
func (s *Server) fetchesLookup(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	ctx := r.Context()
	if err := s.mayLookUpFetches(ctx, me); err != nil {
		s.render(w, r, http.StatusForbidden, "forbidden", me, "Forbidden", err.Error())
		return
	}
	form := url.Values{"reason": {r.FormValue("reason")}, "repo_id": {r.FormValue("repo_id")}, "contains": {r.FormValue("contains")}}
	person := strings.TrimSpace(r.FormValue("person"))
	v := fetchesView{Person: person}
	if person != "" {
		if strings.Contains(person, "@") {
			a, ok, err := s.store.AccountByEmail(ctx, person)
			if err != nil || !ok {
				v.Errors = append(v.Errors, fieldError{Field: "person", Message: "no person with that email"})
			} else {
				form.Set("user_id", strconv.FormatInt(a.UserID, 10))
			}
		} else {
			form.Set("user_id", person)
		}
	}
	q, errs := parseFetchQuery(form)
	v.Query = q
	if len(v.Errors) > 0 {
		errs = slicesDropField(errs, "user_id")
	}
	if v.Errors = append(v.Errors, errs...); len(v.Errors) > 0 {
		s.renderFetches(w, r, me, http.StatusUnprocessableEntity, v)
		return
	}
	items, err := s.lookUpFetches(ctx, q)
	if err != nil {
		s.log.Error("fetch lookup failed", "err", err)
		s.recordLookup(r, me, q, "failure", true)
		v.Errors = []fieldError{{Field: "", Message: "the lookup failed"}}
		s.renderFetches(w, r, me, http.StatusInternalServerError, v)
		return
	}
	s.recordLookup(r, me, q, "success", true)
	v.Ran = true
	if len(items) > maxLookupRows {
		items, v.More = items[:maxLookupRows], true
	}
	v.Items = items
	s.renderFetches(w, r, me, http.StatusOK, v)
}

func slicesDropField(errs []fieldError, f string) []fieldError {
	out := errs[:0]
	for _, e := range errs {
		if e.Field != f {
			out = append(out, e)
		}
	}
	return out
}
