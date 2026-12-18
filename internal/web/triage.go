package web

import (
	"cmp"
	"codeberg.org/qwc/tulli/internal/aireview"
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
)

// The triage queue (spec §6.6): everything waiting for a human, across all
// repos, grouped by repo: open secrets (neither waived nor confirmed),
// pending CVE matches and held tag moves. Same model for the page and
// GET /api/v1/triage.

type triageFilter struct {
	Q         string `json:"q"`
	Kind      string `json:"kind"`     // secret, cve, held; "" = all
	Severity  string `json:"severity"` // minimum; "" = all
	Repo      int64  `json:"repo"`
	RefClass  string `json:"ref"`  // default, release, tag, branch (spec §6.6 categories)
	PathClass string `json:"path"` // code, test, docs, example, vendor; secrets only
	// AI is the AI suggestion (spec §6.8): likely_false_positive,
	// likely_real, needs_human, or "none" (no suggestion yet); secrets only.
	AI string `json:"ai"`
	// Scope narrows CVEs to own, direct, indirect or unknown (§8.10),
	// within what dependency_cve_triage lets through; CVEs only.
	Scope string `json:"scope"`
	// Mine: only repos where the caller holds a team grant, watcher
	// included (spec §5.7).
	Mine bool `json:"mine"`
}

// cveScopes are the accepted values of the scope= filter (§8.10).
var cveScopes = []string{core.ScopeOwn, core.ScopeDirect, core.ScopeIndirect, core.ScopeUnknown}

// aiFilterValues are the accepted values of the ai= filter.
var aiFilterValues = append(slices.Clone(aireview.Suggestions), "none")

func parseTriageFilter(q url.Values) triageFilter {
	f := triageFilter{
		Q:        strings.TrimSpace(q.Get("q")),
		Kind:     strings.ToLower(strings.TrimSpace(q.Get("kind"))),
		Severity: strings.ToUpper(strings.TrimSpace(q.Get("severity"))),
	}
	if !slices.Contains([]string{"", "secret", "cve", "held"}, f.Kind) {
		f.Kind = ""
	}
	if !slices.Contains([]string{"", "CRITICAL", "HIGH", "MEDIUM", "LOW"}, f.Severity) {
		f.Severity = ""
	}
	f.Repo, _ = strconv.ParseInt(q.Get("repo"), 10, 64)
	if c := strings.ToLower(strings.TrimSpace(q.Get("ref"))); slices.Contains(refClasses, c) {
		f.RefClass = c
	}
	if c := strings.ToLower(strings.TrimSpace(q.Get("path"))); slices.Contains(pathClasses, c) {
		f.PathClass = c
	}
	if c := strings.ToLower(strings.TrimSpace(q.Get("ai"))); slices.Contains(aiFilterValues, c) {
		f.AI = c
	}
	if c := strings.ToLower(strings.TrimSpace(q.Get("scope"))); slices.Contains(cveScopes, c) {
		f.Scope = c
	}
	f.Mine = q.Get("mine") == "1" || q.Get("mine") == "on" || q.Get("mine") == "true"
	return f
}

// aiOK reports whether a secret group passes the ai= filter.
func (f triageFilter) aiOK(g findingGroup) bool {
	switch f.AI {
	case "":
		return true
	case "none":
		return g.AISuggestion() == ""
	}
	return g.AISuggestion() == f.AI
}

// Active reports whether any filter is set (the page offers a reset).
func (f triageFilter) Active() bool { return f != triageFilter{} }

// wants: the kind is selected; a path or AI filter selects secrets only
// (CVEs and held tags have neither), a scope filter CVEs only.
func (f triageFilter) wants(kind string) bool {
	return (f.Kind == "" || f.Kind == kind) && ((f.PathClass == "" && f.AI == "") || kind == "secret") &&
		(f.Scope == "" || kind == "cve")
}

func (f triageFilter) refOK(ref, defaultRef string) bool {
	return f.RefClass == "" || refClass(ref, defaultRef) == f.RefClass
}

func (f triageFilter) sevOK(sev string) bool {
	return f.Severity == "" || sevRank(sev) >= sevRank(f.Severity)
}

// match: every word of q occurs somewhere in the texts (case-insensitive).
func (f triageFilter) match(texts ...string) bool {
	if f.Q == "" {
		return true
	}
	hay := strings.ToLower(strings.Join(texts, "\x00"))
	for _, w := range strings.Fields(strings.ToLower(f.Q)) {
		if !strings.Contains(hay, w) {
			return false
		}
	}
	return true
}

type triageRepo struct {
	RepoID  int64           `json:"repo_id"`
	Repo    string          `json:"repo"`
	Worst   string          `json:"worst_severity"`
	Secrets []findingGroup  `json:"secrets"`
	CVEs    []vulnPackage   `json:"cves"`
	Held    []refUpdateView `json:"held"`
	// PendingCVEs counts the pending matches (one per ref) in CVEs.
	PendingCVEs int `json:"pending_cves"`
}

type triageCounts struct {
	Secrets int `json:"secrets"`
	CVEs    int `json:"cves"`
	Held    int `json:"held"`
}

type triageResult struct {
	Filter triageFilter `json:"filter"`
	Counts triageCounts `json:"counts"`
	Repos  []triageRepo `json:"repos"`
	All    []repoOption `json:"-"` // every repo, for the page's repo filter
	// AIAvailable: AI pre-review runs here (the ai= filter is offered);
	// AIOn: a reviewer is enabled (review buttons are offered).
	AIAvailable bool `json:"-"`
	AIOn        bool `json:"-"`
	// MineOffered: the caller decides everywhere, so "mine" narrows.
	MineOffered bool `json:"-"`
}

type repoOption struct {
	ID   int64
	Name string
}

func (s *Server) buildTriage(ctx context.Context, f triageFilter, me auth.Identity) (triageResult, error) {
	res := triageResult{Filter: f, AIAvailable: s.aiStore != nil, AIOn: s.aiEnabled(ctx)}
	scope, err := s.triageScopeOf(ctx, me)
	if err != nil {
		return res, err
	}
	all, err := s.store.ListRepos(ctx)
	if err != nil {
		return res, err
	}
	// Without a global reviewer role, only the repos the caller's teams
	// decide on (spec §5.7).
	// mine=1: only repos where the caller holds any grant.
	var mine access.Scope
	if f.Mine {
		if mine, err = s.resolver().ScopeOf(ctx, me.UserID); err != nil {
			return res, err
		}
	}
	res.MineOffered = scope.all
	var repos []core.RepoInfo
	for _, rp := range all {
		if scope.decides(rp.UpstreamURL) && (!f.Mine || mine.Watches(access.RepoName(rp.UpstreamURL))) {
			repos = append(repos, rp)
		}
	}
	pending, err := s.store.ListPendingTriage(ctx)
	if err != nil {
		return res, err
	}
	// The queue lists the CVEs dependency_cve_triage lets through (§8.10);
	// the rest stay pending on the repo page.
	depTriage := s.dependencyTriage()
	cveOK := func(scope string) bool {
		return core.InTriage(scope, depTriage) && (f.Scope == "" || scope == f.Scope)
	}
	hasPending := map[int64]bool{}
	for _, it := range pending {
		if cveOK(cmp.Or(it.Scope, core.ScopeUnknown)) {
			hasPending[it.RepoID] = true
		}
	}
	held, err := s.heldUpdates(ctx)
	if err != nil {
		return res, err
	}
	heldBy := map[int64][]refUpdateView{}
	for _, h := range held {
		heldBy[h.RepoID] = append(heldBy[h.RepoID], h)
	}

	for _, rp := range repos {
		name := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(rp.UpstreamURL, "https://"), "http://"), ".git")
		res.All = append(res.All, repoOption{rp.ID, name})
		if f.Repo != 0 && f.Repo != rp.ID {
			continue
		}
		tr := triageRepo{RepoID: rp.ID, Repo: rp.UpstreamURL, Secrets: []findingGroup{}, CVEs: []vulnPackage{}, Held: []refUpdateView{}}
		defaultRef := s.defaultRef(ctx, rp.MirrorPath)
		if f.wants("secret") {
			_, groups, err := s.findingGroups(ctx, rp, defaultRef)
			if err != nil {
				return res, err
			}
			for _, g := range groups {
				refs := make([]string, 0, len(g.Refs))
				for _, r := range g.Refs {
					refs = append(refs, r.Ref)
				}
				if g.Open() && !g.Placeholder() && f.sevOK(g.Severity) &&
					(f.PathClass == "" || g.PathClass == f.PathClass) &&
					(f.RefClass == "" || slices.Contains(g.RefClasses, f.RefClass)) && f.aiOK(g) &&
					f.match(append([]string{name, g.RuleID, g.Description, g.Scanner}, append(g.Paths, refs...)...)...) {
					tr.Secrets = append(tr.Secrets, g)
				}
			}
		}
		if f.wants("cve") && hasPending[rp.ID] {
			vms, err := s.store.VulnMatchesForRepo(ctx, rp.ID)
			if err != nil {
				return res, err
			}
			var open []vulnView
			for _, v := range toVulnViews(vms) {
				if v.TriageStatus == "PENDING" && v.TriageID != 0 && cveOK(v.Scope) && f.sevOK(v.Severity) && f.refOK(v.Ref, defaultRef) &&
					f.match(name, v.Ref, v.PURL, v.SourceID, v.Summary) {
					open = append(open, v)
				}
			}
			tr.PendingCVEs = len(open)
			tr.CVEs, _ = groupVulns(open)
			markInTriage(tr.CVEs, depTriage)
		}
		if f.wants("held") && f.sevOK("HIGH") { // a moved release tag ranks as HIGH
			for _, h := range heldBy[rp.ID] {
				if f.refOK(h.Ref, defaultRef) && f.match(name, h.Ref, h.Kind) {
					tr.Held = append(tr.Held, h)
				}
			}
		}
		if len(tr.Secrets)+len(tr.CVEs)+len(tr.Held) == 0 {
			continue
		}
		for _, g := range tr.Secrets {
			tr.Worst = worse(tr.Worst, g.Severity)
		}
		for _, p := range tr.CVEs {
			tr.Worst = worse(tr.Worst, p.Worst)
		}
		if len(tr.Held) > 0 {
			tr.Worst = worse(tr.Worst, "HIGH")
		}
		res.Counts.Secrets += len(tr.Secrets)
		res.Counts.CVEs += tr.PendingCVEs
		res.Counts.Held += len(tr.Held)
		res.Repos = append(res.Repos, tr)
	}
	slices.SortStableFunc(res.Repos, func(a, b triageRepo) int {
		return cmp.Or(cmp.Compare(sevRank(b.Worst), sevRank(a.Worst)),
			cmp.Compare(len(b.Secrets)+b.PendingCVEs+len(b.Held), len(a.Secrets)+a.PendingCVEs+len(a.Held)),
			cmp.Compare(a.Repo, b.Repo))
	})
	slices.SortFunc(res.All, func(a, b repoOption) int { return cmp.Compare(a.Name, b.Name) })
	return res, nil
}

func worse(a, b string) string {
	if a == "" || sevRank(b) > sevRank(a) {
		return b
	}
	return a
}

func (s *Server) apiTriage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	res, err := s.buildTriage(r.Context(), parseTriageFilter(r.URL.Query()), me)
	if err != nil {
		s.log.Error("triage failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "triage failed")
		return
	}
	if res.Repos == nil {
		res.Repos = []triageRepo{}
	}
	// The v1 list shape (§5.8): items are the repo groups, with the filter
	// and counts beside them. The queue is filtered, not paged.
	writeJSON(w, http.StatusOK, struct {
		Items      []triageRepo `json:"items"`
		NextCursor *string      `json:"next_cursor"`
		Filter     triageFilter `json:"filter"`
		Counts     triageCounts `json:"counts"`
	}{Items: res.Repos, Filter: res.Filter, Counts: res.Counts})
}

type triageDecisionReq struct {
	Decision string `json:"decision"` // accept, dismiss, quarantine
	Note     string `json:"note"`
}

// applyTriageDecision records a CVE triage decision. QUARANTINE also writes a
// manual block on the ref (the human escalates a CVE into a real gate block);
// ACCEPT and DISMISS only record the status. Shared by the page and the API.
func (s *Server) applyTriageDecision(ctx context.Context, r *http.Request, id int64, decision, note string, me auth.Identity) (string, *intentError) {
	var status string
	decision = strings.ToLower(strings.TrimSpace(decision))
	switch strings.ToUpper(decision) {
	case "ACCEPT":
		status = "ACCEPTED"
	case "DISMISS":
		status = "DISMISSED"
	case "QUARANTINE":
		status = "QUARANTINED"
	default:
		return "", &intentError{code: http.StatusBadRequest, msg: "decision must be accept, dismiss or quarantine", field: "decision"}
	}
	repoID, ref, sourceID, found, err := s.store.TriageByID(ctx, id)
	if err != nil {
		return "", &intentError{code: http.StatusInternalServerError, msg: "triage lookup failed"}
	}
	if !found {
		return "", &intentError{code: http.StatusNotFound, msg: "no such triage item"}
	}
	if ie := s.mayDecide(ctx, me, repoID); ie != nil {
		return "", ie
	}
	if err := s.store.SetTriageStatus(ctx, id, status, me.Login, note); err != nil {
		return "", &intentError{code: http.StatusInternalServerError, msg: "record decision failed"}
	}
	s.audit(r, "triage-"+decision, "success", me.Login, me.UserID,
		"tulli.triage.id", id, "event.reason", note)
	if status == "QUARANTINED" {
		if err := s.store.InsertManualBlock(ctx, repoID, ref, true, "quarantined via CVE triage: "+sourceID, me.Login); err != nil {
			return "", &intentError{code: http.StatusInternalServerError, msg: "block failed"}
		}
	}
	return status, nil
}

func (s *Server) apiTriageDecide(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req triageDecisionReq
	if !decode(w, r, &req) {
		return
	}
	status, ie := s.applyTriageDecision(r.Context(), r, id, req.Decision, strings.TrimSpace(req.Note), me)
	if ie != nil {
		writeIntentErr(w, ie)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": status})
}
