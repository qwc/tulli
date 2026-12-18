package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/auth"
)

// Auto-waive rules (spec §6.8 stage 2b): admin CRUD at /api/v1/ai-waive-rules,
// what the AI waived at /api/v1/ai-auto-waivers, and the admin pages.

const maxAutoWaiversListed = 100

// maxAutoWaiversPaged bounds what the API pages through (newest first).
const maxAutoWaiversPaged = 10000

// WithAIAutoWaive enables the rule endpoints. Without it they answer 503.
func (s *Server) WithAIAutoWaive(st aireview.WaiveStore) *Server {
	s.aiWaive = st
	return s
}

type aiWaiveRuleJSON struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	RuleIDs       []string  `json:"rule_ids"`
	PathClasses   []string  `json:"path_classes"`
	MinConfidence float64   `json:"min_confidence"`
	DailyLimit    int       `json:"daily_limit"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	// ManagedBy (spec §5.10): on write, omitted keeps it and "" releases.
	ManagedBy *string `json:"managed_by"`
}

func (j *aiWaiveRuleJSON) managedKey() string     { return idKey(j.ID) }
func (j *aiWaiveRuleJSON) setManagedBy(by string) { j.ManagedBy = &by }

func toAIWaiveRuleJSON(r aireview.WaiveRule) aiWaiveRuleJSON {
	return aiWaiveRuleJSON{ID: r.ID, Name: r.Name, RuleIDs: r.RuleIDs, PathClasses: r.PathClasses,
		MinConfidence: r.MinConfidence, DailyLimit: r.DailyLimit, Enabled: r.Enabled, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt}
}

func (j aiWaiveRuleJSON) rule(id int64) aireview.WaiveRule {
	return aireview.WaiveRule{ID: id, Name: j.Name, RuleIDs: j.RuleIDs, PathClasses: j.PathClasses,
		MinConfidence: j.MinConfidence, DailyLimit: j.DailyLimit, Enabled: j.Enabled}
}

type aiAutoWaiverJSON struct {
	ID            int64     `json:"id"`
	RuleID        *int64    `json:"rule_id"` // absent once the rule is deleted
	RuleName      string    `json:"rule_name"`
	RepoID        int64     `json:"repo_id"`
	LeakID        string    `json:"leak_id"`
	Fingerprint   string    `json:"fingerprint"`
	Refs          []string  `json:"refs"`
	Reviewer      string    `json:"reviewer"`
	PromptVersion string    `json:"prompt_version"`
	Confidence    float64   `json:"confidence"`
	Rationale     string    `json:"rationale"`
	At            time.Time `json:"at"`
}

func toAIAutoWaiverJSON(w aireview.AutoWaiver) aiAutoWaiverJSON {
	j := aiAutoWaiverJSON{ID: w.ID, RuleID: optNum(w.RuleID), RuleName: w.RuleName, RepoID: w.RepoID, Refs: w.Refs,
		Reviewer: w.Reviewer, PromptVersion: w.PromptVersion, Confidence: roundConfidence(w.Confidence),
		Rationale: w.Rationale, At: w.At}
	if leak, ok := strings.CutPrefix(w.Key, "leak:"); ok {
		j.LeakID = leak
	} else {
		j.Fingerprint = w.Key
	}
	return j
}

func (s *Server) aiWaiveReady(w http.ResponseWriter) bool {
	if s.aiWaive == nil {
		writeErr(w, http.StatusServiceUnavailable, "AI auto-waive is not available in this process")
		return false
	}
	return true
}

// saveAIWaiveRule validates and stores a rule (create when ID == 0).
func (s *Server) saveAIWaiveRule(r *http.Request, me auth.Identity, rule aireview.WaiveRule) (aireview.WaiveRule, int, error) {
	rule, err := aireview.NormalizeRule(rule)
	if err != nil {
		return rule, http.StatusBadRequest, err
	}
	ctx := r.Context()
	action := "ai-waive-rule-create"
	var saved aireview.WaiveRule
	if rule.ID == 0 {
		saved, err = s.aiWaive.CreateAIWaiveRule(ctx, rule)
	} else {
		action = "ai-waive-rule-update"
		var found bool
		saved, found, err = s.aiWaive.UpdateAIWaiveRule(ctx, rule)
		if err == nil && !found {
			return rule, http.StatusNotFound, errors.New("no such auto-waive rule")
		}
	}
	switch {
	case errors.Is(err, aireview.ErrNameTaken):
		return rule, http.StatusConflict, errors.New("an auto-waive rule with that name exists")
	case err != nil:
		s.log.Error("save auto-waive rule failed", "err", err)
		return rule, http.StatusInternalServerError, errors.New("saving the auto-waive rule failed")
	}
	s.audit(r, action, "success", me.Login, me.UserID, "tulli.ai.rule.id", saved.ID, "tulli.ai.rule", saved.Name,
		"tulli.ai.rule.rule_ids", strings.Join(saved.RuleIDs, ","), "tulli.ai.rule.path_classes", strings.Join(saved.PathClasses, ","),
		"tulli.ai.rule.min_confidence", saved.MinConfidence, "tulli.ai.daily_limit", saved.DailyLimit, "tulli.ai.enabled", saved.Enabled)
	return saved, http.StatusOK, nil
}

func (s *Server) deleteAIWaiveRule(r *http.Request, me auth.Identity, id int64) (bool, error) {
	done, err := s.aiWaive.DeleteAIWaiveRule(r.Context(), id)
	if err == nil && done {
		s.forgetManaged(r.Context(), kindAIWaiveRule, idKey(id))
		s.audit(r, "ai-waive-rule-delete", "success", me.Login, me.UserID, "tulli.ai.rule.id", id)
	}
	return done, err
}

func (s *Server) apiAIWaiveRulesList(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	if !s.aiWaiveReady(w) {
		return
	}
	list, err := s.aiWaive.ListAIWaiveRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list auto-waive rules failed")
		return
	}
	out := make([]aiWaiveRuleJSON, len(list))
	for i, rule := range list {
		out[i] = toAIWaiveRuleJSON(rule)
	}
	if err := markList(r.Context(), s, kindAIWaiveRule, out); err != nil {
		writeErr(w, http.StatusInternalServerError, "list auto-waive rules failed")
		return
	}
	writeList(w, out)
}

func (s *Server) apiAIWaiveRuleGet(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	if !s.aiWaiveReady(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	rule, found, err := s.aiWaive.AIWaiveRuleByID(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read auto-waive rule failed")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no such auto-waive rule")
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindAIWaiveRule, nil, ptr(toAIWaiveRuleJSON(rule)))
}

func (s *Server) apiAIWaiveRuleCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if !s.aiWaiveReady(w) {
		return
	}
	var req aiWaiveRuleJSON
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	saved, code, err := s.saveAIWaiveRule(r, me, req.rule(0))
	if err != nil {
		writeError(w, code, err)
		return
	}
	w.Header().Set("Location", "/api/v1/ai-waive-rules/"+strconv.FormatInt(saved.ID, 10))
	s.writeManaged(w, r, http.StatusCreated, kindAIWaiveRule, req.ManagedBy, ptr(toAIWaiveRuleJSON(saved)))
}

// apiAIWaiveRulePut replaces a rule: every field is taken from the body.
func (s *Server) apiAIWaiveRulePut(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if !s.aiWaiveReady(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req aiWaiveRuleJSON
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	if req.ID != 0 && req.ID != id {
		writeProblem(w, http.StatusBadRequest, "the id in the body does not match the path", fieldError{Field: "id", Message: "does not match the path"})
		return
	}
	saved, code, err := s.saveAIWaiveRule(r, me, req.rule(id))
	if err != nil {
		writeError(w, code, err)
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindAIWaiveRule, req.ManagedBy, ptr(toAIWaiveRuleJSON(saved)))
}

func (s *Server) apiAIWaiveRuleDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if !s.aiWaiveReady(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	done, err := s.deleteAIWaiveRule(r, me, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "delete auto-waive rule failed")
		return
	}
	if !done {
		writeErr(w, http.StatusNotFound, "no such auto-waive rule")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// apiAIAutoWaivers lists what the AI waived, newest first: ?repo=<id>
// narrows to one repo.
func (s *Server) apiAIAutoWaivers(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	if !s.aiWaiveReady(w) {
		return
	}
	var repo int64
	if v := r.URL.Query().Get("repo"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, "repo must be a repo id")
			return
		}
		repo = id
	}
	p, ok := parsePage(w, r)
	if !ok {
		return
	}
	list, err := s.aiWaive.ListAIAutoWaivers(r.Context(), repo, maxAutoWaiversPaged)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list automatic waivers failed")
		return
	}
	out := make([]aiAutoWaiverJSON, len(list))
	for i, a := range list {
		out[i] = toAIAutoWaiverJSON(a)
	}
	writePage(w, p, out, func(a aiAutoWaiverJSON) int64 { return a.ID }, true)
}

// --- HTML ---

type aiAutoWaiverRow struct {
	aiAutoWaiverJSON
	Repo string
}

type aiWaiveRulesView struct {
	Rules       []aireview.WaiveRule
	Form        aireview.WaiveRule
	Error       string
	Recent      []aiAutoWaiverRow
	PathClasses []string
}

type aiWaiveRuleView struct {
	Rule        aireview.WaiveRule
	Error       string
	Message     string
	PathClasses []string
}

func formAIWaiveRule(r *http.Request, id int64) aireview.WaiveRule {
	conf, _ := strconv.ParseFloat(strings.TrimSpace(r.FormValue("min_confidence")), 64)
	limit, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("daily_limit")))
	ids := strings.FieldsFunc(r.FormValue("rule_ids"), func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == '\t' })
	return aireview.WaiveRule{ID: id, Name: r.FormValue("name"), RuleIDs: ids, PathClasses: r.Form["path_class"],
		MinConfidence: conf, DailyLimit: limit, Enabled: r.FormValue("enabled") == "on"}
}

func (s *Server) renderAIWaiveRules(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, v aiWaiveRulesView) {
	if s.aiWaive == nil {
		http.Error(w, "AI auto-waive is not available in this process", http.StatusServiceUnavailable)
		return
	}
	ctx := r.Context()
	list, err := s.aiWaive.ListAIWaiveRules(ctx)
	if err != nil {
		http.Error(w, "list auto-waive rules failed", http.StatusInternalServerError)
		return
	}
	v.Rules, v.PathClasses = list, aireview.PathClasses
	if v.Form.Name == "" && v.Form.MinConfidence == 0 {
		v.Form = aireview.WaiveRule{MinConfidence: aireview.DefaultMinConfidence, DailyLimit: aireview.DefaultDailyLimit,
			PathClasses: []string{"test"}}
	}
	recent, _ := s.aiWaive.ListAIAutoWaivers(ctx, 0, maxAutoWaiversListed)
	names := map[int64]string{}
	for _, a := range recent {
		if _, ok := names[a.RepoID]; !ok {
			if rp, found, err := s.store.RepoByID(ctx, a.RepoID); err == nil && found {
				names[a.RepoID] = rp.UpstreamURL
			}
		}
		v.Recent = append(v.Recent, aiAutoWaiverRow{toAIAutoWaiverJSON(a), names[a.RepoID]})
	}
	s.render(w, r, status, "aiwaiverules", me, "AI auto-waive", v)
}

func (s *Server) renderAIWaiveRule(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, id int64, v aiWaiveRuleView) {
	if s.aiWaive == nil {
		http.Error(w, "AI auto-waive is not available in this process", http.StatusServiceUnavailable)
		return
	}
	rule, found, err := s.aiWaive.AIWaiveRuleByID(r.Context(), id)
	if err != nil || !found {
		http.NotFound(w, r)
		return
	}
	if v.Rule.ID == 0 {
		v.Rule = rule
	}
	v.Rule.CreatedAt, v.Rule.UpdatedAt = rule.CreatedAt, rule.UpdatedAt
	v.PathClasses = aireview.PathClasses
	s.render(w, r, status, "aiwaiverule", me, "Auto-waive rule "+rule.Name, v)
}

func (s *Server) aiWaiveRulesPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	s.renderAIWaiveRules(w, r, me, http.StatusOK, aiWaiveRulesView{})
}

func (s *Server) aiWaiveRulesCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if s.aiWaive == nil {
		http.Error(w, "AI auto-waive is not available in this process", http.StatusServiceUnavailable)
		return
	}
	rule := formAIWaiveRule(r, 0)
	saved, code, err := s.saveAIWaiveRule(r, me, rule)
	if err != nil {
		s.renderAIWaiveRules(w, r, me, code, aiWaiveRulesView{Form: rule, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/ai-waive-rules/"+strconv.FormatInt(saved.ID, 10), http.StatusSeeOther)
}

func (s *Server) aiWaiveRulePage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	msg := ""
	if r.URL.Query().Get("msg") == "saved" {
		msg = "Saved."
	}
	s.renderAIWaiveRule(w, r, me, http.StatusOK, id, aiWaiveRuleView{Message: msg})
}

func (s *Server) aiWaiveRuleUpdate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok || s.aiWaive == nil {
		http.NotFound(w, r)
		return
	}
	rule := formAIWaiveRule(r, id)
	if _, code, err := s.saveAIWaiveRule(r, me, rule); err != nil {
		if code == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		s.renderAIWaiveRule(w, r, me, code, id, aiWaiveRuleView{Rule: rule, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/ai-waive-rules/"+strconv.FormatInt(id, 10)+"?msg=saved", http.StatusSeeOther)
}

func (s *Server) aiWaiveRuleDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok || s.aiWaive == nil {
		http.NotFound(w, r)
		return
	}
	if _, err := s.deleteAIWaiveRule(r, me, id); err != nil {
		http.Error(w, "delete auto-waive rule failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/ai-waive-rules", http.StatusSeeOther)
}
