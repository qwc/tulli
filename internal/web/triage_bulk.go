package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
)

// Bulk decisions (spec §6.6, Stage 2): one decision with one reason for an
// explicit selection of open items. The server never re-runs a filter, so
// nothing that arrived after the reviewer looked is decided by accident.
// Validation is all or nothing; each item is then recorded and audited as if
// decided singly, plus one triage-bulk audit event.

const maxBulkItems = 500

type bulkItem struct {
	Kind        string `json:"kind"` // secret, cve
	RepoID      int64  `json:"repo_id"`
	LeakID      string `json:"leak_id"`
	Fingerprint string `json:"fingerprint"`
	ID          int64  `json:"id"` // CVE triage item
}

type bulkReq struct {
	Decision string     `json:"decision"`
	Reason   string     `json:"reason"`
	Items    []bulkItem `json:"items"`
	// AISummary: the waive follows an AI summary (spec §6.8 stage 2a), as
	// POST /api/v1/triage/ai-summary returned it. It must be genuine, fresh and
	// cover every item; the bulk audit event records it.
	AISummary *aiSummaryRef `json:"ai_summary"`
}

type bulkInvalid struct {
	Index int    `json:"index"`
	Error string `json:"error"`
}

type bulkCVE struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
}

type bulkResult struct {
	Decision  string         `json:"decision"`
	Count     int            `json:"count"`
	Overrides []overrideJSON `json:"overrides"`
	Acks      []ackJSON      `json:"acks"`
	CVEs      []bulkCVE      `json:"cves"`
}

type bulkError struct {
	code    int
	msg     string
	invalid []bulkInvalid
}

// writeBulkErr answers a refused or stopped bulk request as problem+json:
// each invalid item is a field error ("items[3]"), and what was already
// decided before a stop is the "done" member.
func writeBulkErr(w http.ResponseWriter, be *bulkError, done *bulkResult) {
	out := struct {
		problem
		Done *bulkResult `json:"done,omitempty"`
	}{problem: problem{Type: "about:blank", Title: http.StatusText(be.code), Status: be.code, Detail: be.msg}, Done: done}
	for _, iv := range be.invalid {
		out.Errors = append(out.Errors, fieldError{Field: fmt.Sprintf("items[%d]", iv.Index), Message: iv.Error})
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(be.code)
	_ = json.NewEncoder(w).Encode(out)
}

func (e *bulkError) text() string {
	if len(e.invalid) == 0 {
		return e.msg
	}
	parts := make([]string, 0, len(e.invalid))
	for _, iv := range e.invalid {
		parts = append(parts, fmt.Sprintf("item %d: %s", iv.Index+1, iv.Error))
	}
	return e.msg + ": " + strings.Join(parts, "; ")
}

func (s *Server) applyBulk(r *http.Request, req bulkReq, me auth.Identity) (bulkResult, *bulkError) {
	ctx := r.Context()
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	reason := strings.TrimSpace(req.Reason)
	var kind string
	switch decision {
	case "waive", "confirm":
		kind = "secret"
		if reason == "" {
			return bulkResult{}, &bulkError{code: http.StatusBadRequest, msg: decision + " needs a reason"}
		}
	case "accept", "dismiss", "quarantine":
		kind = "cve"
	default:
		return bulkResult{}, &bulkError{code: http.StatusBadRequest, msg: "decision must be waive or confirm (secrets), or accept, dismiss or quarantine (CVEs)"}
	}
	if len(req.Items) == 0 {
		return bulkResult{}, &bulkError{code: http.StatusBadRequest, msg: "nothing selected"}
	}
	if len(req.Items) > maxBulkItems {
		return bulkResult{}, &bulkError{code: http.StatusBadRequest, msg: fmt.Sprintf("at most %d items per request", maxBulkItems)}
	}
	if req.AISummary != nil {
		if decision != "waive" {
			return bulkResult{}, &bulkError{code: http.StatusBadRequest, msg: "an AI summary goes with waive only"}
		}
		if err := s.checkAISummary(*req.AISummary, req.Items, time.Now()); err != nil {
			return bulkResult{}, &bulkError{code: http.StatusBadRequest, msg: "nothing was decided: " + err.Error()}
		}
	}

	// Validate everything before writing anything.
	var invalid []bulkInvalid
	bad := func(i int, msg string) { invalid = append(invalid, bulkInvalid{i, msg}) }
	openKeys := map[int64]map[string]bool{} // repo → open secret keys, loaded once per repo
	var pending map[int64]bool
	type secretItem struct {
		repo                int64
		leakID, fingerprint string
	}
	var secrets []secretItem
	var cves []int64
	seen := map[string]bool{}
	// Every item must be in the caller's scope (spec §5.7); one that is not
	// refuses the whole request with 403.
	forbidden := false
	allowed := map[int64]bool{}
	inScope := func(i int, repoID int64) bool {
		ok, seenRepo := allowed[repoID]
		if !seenRepo {
			ie := s.mayDecide(ctx, me, repoID)
			ok = ie == nil
			allowed[repoID] = ok
			if ie != nil && ie.code != http.StatusForbidden {
				bad(i, ie.msg)
				return false
			}
		}
		if !ok {
			forbidden = true
			bad(i, "not in your scope: repo "+strconv.FormatInt(repoID, 10))
		}
		return ok
	}
	for i, it := range req.Items {
		if strings.ToLower(it.Kind) != kind {
			bad(i, fmt.Sprintf("a %s item cannot be decided with %q", it.Kind, decision))
			continue
		}
		switch kind {
		case "secret":
			key, ie := ackKey(strings.TrimSpace(it.LeakID), strings.TrimSpace(it.Fingerprint))
			if ie != nil {
				bad(i, ie.msg)
				continue
			}
			if !inScope(i, it.RepoID) {
				continue
			}
			keys, ok := openKeys[it.RepoID]
			if !ok {
				rp, found, err := s.store.RepoByID(ctx, it.RepoID)
				if err != nil {
					return bulkResult{}, &bulkError{code: http.StatusInternalServerError, msg: "repo lookup failed"}
				}
				keys = map[string]bool{}
				if found {
					_, groups, err := s.findingGroups(ctx, rp, s.defaultRef(ctx, rp.MirrorPath))
					if err != nil {
						return bulkResult{}, &bulkError{code: http.StatusInternalServerError, msg: "reading findings failed"}
					}
					for _, g := range groups {
						if g.Open() {
							keys[g.AckKey()] = true
						}
					}
				}
				openKeys[it.RepoID] = keys
			}
			if !keys[key] {
				bad(i, "not an open secret of repo "+strconv.FormatInt(it.RepoID, 10)+" (already decided, or gone)")
				continue
			}
			if d := fmt.Sprintf("s%d\x00%s", it.RepoID, key); !seen[d] {
				seen[d] = true
				secrets = append(secrets, secretItem{it.RepoID, strings.TrimSpace(it.LeakID), strings.TrimSpace(it.Fingerprint)})
			}
		case "cve":
			if pending == nil {
				items, err := s.store.ListPendingTriage(ctx)
				if err != nil {
					return bulkResult{}, &bulkError{code: http.StatusInternalServerError, msg: "triage lookup failed"}
				}
				pending = map[int64]bool{}
				for _, p := range items {
					pending[p.TriageID] = true
				}
			}
			if !pending[it.ID] {
				bad(i, "not a pending CVE match (already decided, or gone)")
				continue
			}
			repoID, _, _, found, err := s.store.TriageByID(ctx, it.ID)
			if err != nil || !found {
				bad(i, "not a pending CVE match (already decided, or gone)")
				continue
			}
			if !inScope(i, repoID) {
				continue
			}
			if d := fmt.Sprintf("c%d", it.ID); !seen[d] {
				seen[d] = true
				cves = append(cves, it.ID)
			}
		}
	}
	if len(invalid) > 0 {
		code := http.StatusBadRequest
		if forbidden {
			code = http.StatusForbidden
		}
		return bulkResult{}, &bulkError{code: code, msg: "nothing was decided", invalid: invalid}
	}

	res := bulkResult{Decision: decision, Overrides: []overrideJSON{}, Acks: []ackJSON{}, CVEs: []bulkCVE{}}
	for _, it := range secrets {
		switch decision {
		case "waive":
			o, ie := s.applyOverride(ctx, it.repo, "", it.fingerprint, it.leakID, reason, me.Login)
			if ie != nil {
				return res, s.bulkStopped(r, me, reason, res, len(secrets)+len(cves), ie)
			}
			res.Overrides = append(res.Overrides, toOverrideJSON(o))
		case "confirm":
			a, ie := s.applyAck(ctx, it.repo, ackReq{LeakID: it.leakID, Fingerprint: it.fingerprint, Reason: reason}, me.Login)
			if ie != nil {
				return res, s.bulkStopped(r, me, reason, res, len(secrets)+len(cves), ie)
			}
			res.Acks = append(res.Acks, toAckJSON(a))
		}
		res.Count++
	}
	for _, id := range cves {
		status, ie := s.applyTriageDecision(ctx, r, id, decision, reason, me)
		if ie != nil {
			return res, s.bulkStopped(r, me, reason, res, len(secrets)+len(cves), ie)
		}
		res.CVEs = append(res.CVEs, bulkCVE{id, status})
		res.Count++
	}
	attrs := []any{"tulli.bulk.decision", decision, "tulli.bulk.count", res.Count, "event.reason", reason}
	if a := req.AISummary; a != nil {
		attrs = append(attrs, "tulli.ai.summary", a.Summary, "tulli.ai.reviewer", a.Reviewer,
			"tulli.ai.prompt_version", a.PromptVersion, "tulli.ai.summary_items", len(a.Covered))
	}
	s.audit(r, "triage-bulk", "success", me.Login, me.UserID, attrs...)
	return res, nil
}

// bulkStopped: a write failed after validation passed. What was written
// stays (each item is complete and audited on its own); the bulk event
// records the failure and how far it got.
func (s *Server) bulkStopped(r *http.Request, me auth.Identity, reason string, res bulkResult, total int, ie *intentError) *bulkError {
	s.audit(r, "triage-bulk", "failure", me.Login, me.UserID, "tulli.bulk.decision", res.Decision,
		"tulli.bulk.count", res.Count, "tulli.bulk.total", total, "event.reason", reason, "error.message", ie.msg)
	return &bulkError{code: ie.code, msg: fmt.Sprintf("stopped after %d of %d: %s", res.Count, total, ie.msg)}
}

func (s *Server) apiTriageBulk(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	var req bulkReq
	if !decode(w, r, &req) {
		return
	}
	res, be := s.applyBulk(r, req, me)
	if be != nil {
		var done *bulkResult
		if res.Count > 0 {
			done = &res
		}
		writeBulkErr(w, be, done)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// parseBulkItem reads a checkbox value: "s:<repoID>:leak:<id>",
// "s:<repoID>:<fingerprint>" or "c:<triageID>".
func parseBulkItem(v string) (bulkItem, bool) {
	kind, rest, _ := strings.Cut(v, ":")
	switch kind {
	case "s":
		repo, key, ok := strings.Cut(rest, ":")
		id, err := strconv.ParseInt(repo, 10, 64)
		if !ok || err != nil || key == "" {
			return bulkItem{}, false
		}
		if leak, isLeak := strings.CutPrefix(key, "leak:"); isLeak {
			return bulkItem{Kind: "secret", RepoID: id, LeakID: leak}, true
		}
		return bulkItem{Kind: "secret", RepoID: id, Fingerprint: key}, true
	case "c":
		id, err := strconv.ParseInt(rest, 10, 64)
		return bulkItem{Kind: "cve", ID: id}, err == nil
	}
	return bulkItem{}, false
}

func (s *Server) htmlTriageBulk(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	req := bulkReq{Decision: r.FormValue("decision"), Reason: r.FormValue("reason")}
	if tok := r.FormValue("ai_token"); tok != "" {
		exp, _ := strconv.ParseInt(r.FormValue("ai_expires"), 10, 64)
		req.AISummary = &aiSummaryRef{Summary: r.FormValue("ai_summary"), Reviewer: r.FormValue("ai_reviewer"),
			PromptVersion: r.FormValue("ai_prompt_version"), Covered: r.Form["ai_covered"], Expires: exp, Token: tok}
	}
	for _, v := range slices.Compact(slices.Sorted(slices.Values(r.Form["item"]))) {
		it, ok := parseBulkItem(v)
		if !ok {
			http.Error(w, "bad item", http.StatusBadRequest)
			return
		}
		req.Items = append(req.Items, it)
	}
	ret := safeReturn(r.FormValue("return"), "/triage")
	if _, be := s.applyBulk(r, req, me); be != nil {
		// Show the queue as the reviewer saw it, with the reason.
		res, err := s.buildTriage(r.Context(), parseTriageFilter(queryOf(ret)), me)
		if err != nil {
			http.Error(w, be.text(), be.code)
			return
		}
		s.render(w, r, be.code, "triage", me, "Triage", triageView{triageResult: res, Return: ret, Error: be.text()})
		return
	}
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

// queryOf returns the query parameters of a local return path.
func queryOf(ret string) url.Values {
	_, q, _ := strings.Cut(ret, "?")
	v, _ := url.ParseQuery(q)
	return v
}
