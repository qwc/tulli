package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
)

// AI pre-review (spec §6.8, #55). Reviewers are addressable objects with
// full CRUD (#50), managed by admins; secret_ref is a reference, not a
// secret, so it is returned like every other field. A suggestion changes
// nothing: these endpoints never touch verdicts, waivers or acknowledgements.

// AIReviewer runs reviews (*aireview.Worker).
type AIReviewer interface {
	Request(ctx context.Context, repoID int64, key string) error
	Test(ctx context.Context, r aireview.Reviewer) (aireview.Answer, error)
	Summarize(ctx context.Context, items []aireview.SummaryItem) (aireview.Summary, error)
}

// WithAIReview enables the AI pre-review endpoints. Without it they answer
// 503: the feature is not running in this process.
func (s *Server) WithAIReview(st aireview.Store, w AIReviewer) *Server {
	s.aiStore, s.aiWorker = st, w
	return s
}

type aiReviewerJSON struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Provider      string    `json:"provider"`
	Model         string    `json:"model"`
	BaseURL       string    `json:"base_url"`
	SecretRef     string    `json:"secret_ref"`
	Prompt        string    `json:"prompt"`
	PromptVersion string    `json:"prompt_version"` // read-only
	DailyBudget   int       `json:"daily_budget"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	// ManagedBy (spec §5.10): on write, omitted keeps it and "" releases.
	ManagedBy *string `json:"managed_by"`
}

func (j *aiReviewerJSON) managedKey() string     { return idKey(j.ID) }
func (j *aiReviewerJSON) setManagedBy(by string) { j.ManagedBy = &by }

func toAIReviewerJSON(r aireview.Reviewer) aiReviewerJSON {
	return aiReviewerJSON{ID: r.ID, Name: r.Name, Provider: r.Provider, Model: r.Model, BaseURL: r.BaseURL,
		SecretRef: r.SecretRef, Prompt: r.Prompt, PromptVersion: r.PromptVersion(), DailyBudget: r.DailyBudget,
		Enabled: r.Enabled, CreatedAt: r.CreatedAt.UTC(), UpdatedAt: r.UpdatedAt.UTC()}
}

func (j aiReviewerJSON) reviewer(id int64) aireview.Reviewer {
	return aireview.Reviewer{ID: id, Name: j.Name, Provider: j.Provider, Model: j.Model, BaseURL: j.BaseURL,
		SecretRef: j.SecretRef, Prompt: j.Prompt, DailyBudget: j.DailyBudget, Enabled: j.Enabled}
}

type aiReviewJSON struct {
	ID            int64      `json:"id"`
	Key           string     `json:"key"`
	State         string     `json:"state"`
	Suggestion    string     `json:"suggestion"`
	Confidence    *float64   `json:"confidence"`
	Rationale     string     `json:"rationale"`
	Reviewer      string     `json:"reviewer"`
	ReviewerID    *int64     `json:"reviewer_id"`
	PromptVersion string     `json:"prompt_version"`
	Attempts      int        `json:"attempts"`
	LastError     string     `json:"last_error"`
	QueuedAt      time.Time  `json:"queued_at"`
	FinishedAt    *time.Time `json:"finished_at"`
}

func toAIReviewJSON(r aireview.Review) aiReviewJSON {
	out := aiReviewJSON{ID: r.ID, Key: r.Key, State: r.State, Suggestion: r.Suggestion, Rationale: r.Rationale,
		Reviewer: r.Reviewer, ReviewerID: optNum(r.ReviewerID), PromptVersion: r.PromptVersion, Attempts: r.Attempts,
		LastError: r.LastError, QueuedAt: r.QueuedAt.UTC(), FinishedAt: optTime(r.FinishedAt)}
	if r.Suggestion != "" {
		c := float64(int(r.Confidence*100+0.5)) / 100
		out.Confidence = &c
	}
	return out
}

// aiEnabled reports whether a reviewer is enabled, so review buttons make
// sense.
func (s *Server) aiEnabled(ctx context.Context) bool {
	if s.aiStore == nil || s.aiWorker == nil {
		return false
	}
	_, ok, err := s.aiStore.EnabledAIReviewer(ctx)
	return err == nil && ok
}

func (s *Server) aiReady(w http.ResponseWriter) bool {
	if s.aiStore == nil || s.aiWorker == nil {
		writeErr(w, http.StatusServiceUnavailable, "AI pre-review is not running in this process")
		return false
	}
	return true
}

// saveAIReviewer validates and stores r (create when r.ID == 0).
func (s *Server) saveAIReviewer(r *http.Request, me auth.Identity, rv aireview.Reviewer) (aireview.Reviewer, int, error) {
	rv, err := aireview.Normalize(rv)
	if err != nil {
		return rv, http.StatusBadRequest, err
	}
	ctx := r.Context()
	action := "ai-reviewer-create"
	var saved aireview.Reviewer
	if rv.ID == 0 {
		saved, err = s.aiStore.CreateAIReviewer(ctx, rv)
	} else {
		action = "ai-reviewer-update"
		var found bool
		saved, found, err = s.aiStore.UpdateAIReviewer(ctx, rv)
		if err == nil && !found {
			return rv, http.StatusNotFound, errors.New("no such AI reviewer")
		}
	}
	switch {
	case errors.Is(err, aireview.ErrNameTaken), errors.Is(err, aireview.ErrOtherEnabled):
		return rv, http.StatusConflict, err
	case err != nil:
		s.log.Error("save AI reviewer failed", "err", err)
		return rv, http.StatusInternalServerError, errors.New("saving the AI reviewer failed")
	}
	s.audit(r, action, "success", me.Login, me.UserID, "tulli.ai.reviewer.id", saved.ID,
		"tulli.ai.reviewer.name", saved.Name, "tulli.ai.reviewer", saved.Label(),
		"tulli.ai.prompt_version", saved.PromptVersion(), "tulli.ai.daily_budget", saved.DailyBudget,
		"tulli.ai.enabled", saved.Enabled)
	return saved, http.StatusOK, nil
}

func (s *Server) apiAIReviewersList(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	if !s.aiReady(w) {
		return
	}
	list, err := s.aiStore.ListAIReviewers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list AI reviewers failed")
		return
	}
	out := make([]aiReviewerJSON, len(list))
	for i, rv := range list {
		out[i] = toAIReviewerJSON(rv)
	}
	if err := markList(r.Context(), s, kindAIReviewer, out); err != nil {
		writeErr(w, http.StatusInternalServerError, "list AI reviewers failed")
		return
	}
	writeList(w, out)
}

func (s *Server) aiReviewerFromPath(w http.ResponseWriter, r *http.Request) (aireview.Reviewer, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return aireview.Reviewer{}, false
	}
	rv, found, err := s.aiStore.AIReviewerByID(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read AI reviewer failed")
		return rv, false
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no such AI reviewer")
		return rv, false
	}
	return rv, true
}

func (s *Server) apiAIReviewerGet(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	if !s.aiReady(w) {
		return
	}
	if rv, ok := s.aiReviewerFromPath(w, r); ok {
		s.writeManaged(w, r, http.StatusOK, kindAIReviewer, nil, ptr(toAIReviewerJSON(rv)))
	}
}

func (s *Server) apiAIReviewerCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if !s.aiReady(w) {
		return
	}
	var req aiReviewerJSON
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	saved, code, err := s.saveAIReviewer(r, me, req.reviewer(0))
	if err != nil {
		writeError(w, code, err)
		return
	}
	w.Header().Set("Location", "/api/v1/ai-reviewers/"+strconv.FormatInt(saved.ID, 10))
	s.writeManaged(w, r, http.StatusCreated, kindAIReviewer, req.ManagedBy, ptr(toAIReviewerJSON(saved)))
}

// apiAIReviewerPut replaces a reviewer: every field is taken from the body.
func (s *Server) apiAIReviewerPut(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if !s.aiReady(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req aiReviewerJSON
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	if req.ID != 0 && req.ID != id {
		writeProblem(w, http.StatusBadRequest, "the id in the body does not match the path", fieldError{Field: "id", Message: "does not match the path"})
		return
	}
	saved, code, err := s.saveAIReviewer(r, me, req.reviewer(id))
	if err != nil {
		writeError(w, code, err)
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindAIReviewer, req.ManagedBy, ptr(toAIReviewerJSON(saved)))
}

func (s *Server) apiAIReviewerDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if !s.aiReady(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	done, err := s.aiStore.DeleteAIReviewer(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "delete AI reviewer failed")
		return
	}
	if !done {
		writeErr(w, http.StatusNotFound, "no such AI reviewer")
		return
	}
	s.forgetManaged(r.Context(), kindAIReviewer, idKey(id))
	s.audit(r, "ai-reviewer-delete", "success", me.Login, me.UserID, "tulli.ai.reviewer.id", id)
	w.WriteHeader(http.StatusNoContent)
}

// apiAIReviewerTest reviews a built-in sample finding; nothing is stored.
func (s *Server) apiAIReviewerTest(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if !s.aiReady(w) {
		return
	}
	rv, ok := s.aiReviewerFromPath(w, r)
	if !ok {
		return
	}
	a, err := s.aiWorker.Test(r.Context(), rv)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "the test review failed: "+err.Error())
		return
	}
	s.audit(r, "ai-reviewer-test", "success", me.Login, me.UserID, "tulli.ai.reviewer.id", rv.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"sample": aireview.SampleInput, "suggestion": a.Suggestion, "confidence": a.Confidence,
		"rationale": a.Rationale, "reviewer": rv.Label(), "prompt_version": rv.PromptVersion(),
	})
}

func (s *Server) apiAIReviewsList(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	if !s.aiReady(w) {
		return
	}
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	if _, found, err := s.store.RepoByID(r.Context(), repoID); err != nil || !found {
		writeErr(w, http.StatusNotFound, "no such repo")
		return
	}
	p, ok := parsePage(w, r)
	if !ok {
		return
	}
	list, err := s.aiStore.ListAIReviews(r.Context(), repoID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list AI reviews failed")
		return
	}
	out := make([]aiReviewJSON, len(list))
	for i, rv := range list {
		out[i] = toAIReviewJSON(rv)
	}
	writePage(w, p, out, func(a aiReviewJSON) int64 { return a.ID }, false)
}

// applyAIReviewRequest queues a review of one finding group now, or a
// fresh one (shared by the API and the pages).
func (s *Server) applyAIReviewRequest(ctx context.Context, repoID int64, leakID, fingerprint, actor string) (string, *intentError) {
	if s.aiStore == nil || s.aiWorker == nil {
		return "", &intentError{code: http.StatusServiceUnavailable, msg: "AI pre-review is not running in this process"}
	}
	key, ie := ackKey(strings.TrimSpace(leakID), strings.TrimSpace(fingerprint))
	if ie != nil {
		return "", &intentError{code: http.StatusBadRequest, msg: "a review request needs either a leak_id or a fingerprint", field: "leak_id"}
	}
	if _, found, err := s.store.RepoByID(ctx, repoID); err != nil {
		return "", &intentError{code: http.StatusInternalServerError, msg: "repo lookup failed"}
	} else if !found {
		return "", &intentError{code: http.StatusNotFound, msg: "no such repo"}
	}
	switch err := s.aiWorker.Request(ctx, repoID, key); {
	case errors.Is(err, aireview.ErrNoReviewer):
		return "", &intentError{code: http.StatusConflict, msg: err.Error()}
	case errors.Is(err, aireview.ErrNotOpen):
		return "", &intentError{code: http.StatusNotFound, msg: err.Error()}
	case err != nil:
		return "", &intentError{code: http.StatusInternalServerError, msg: "queueing the review failed"}
	}
	logging.Audit(ctx, s.log, "ai-review-request", logging.Success, "user.name", actor,
		"tulli.repo.id", repoID, "tulli.ai.key", key)
	return key, nil
}

// apiAIReviewRequest queues a review: body {"leak_id": "…"} or
// {"fingerprint": "…"}.
func (s *Server) apiAIReviewRequest(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	var req ackReq
	if !decode(w, r, &req) {
		return
	}
	key, ie := s.applyAIReviewRequest(r.Context(), repoID, req.LeakID, req.Fingerprint, me.Login)
	if ie != nil {
		writeIntentErr(w, ie)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"key": key, "state": aireview.StatePending})
}

// htmlAIReviewRequest is the page's "Ask AI" button.
func (s *Server) htmlAIReviewRequest(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if _, ie := s.applyAIReviewRequest(r.Context(), id, r.FormValue("leak_id"), r.FormValue("fingerprint"), me.Login); ie != nil {
		s.renderRepo(w, r, me, id, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, safeReturn(r.FormValue("return"), repoPath(id)), http.StatusSeeOther)
}

// --- HTML: the reviewer admin pages ---

type aiReviewersView struct {
	Reviewers []aireview.Reviewer
	Form      aireview.Reviewer // the create form's values (kept on error)
	Error     string
	Running   bool // the worker runs in this process
	Providers []string
	Default   string // the built-in prompt, shown for reference
}

type aiReviewerView struct {
	Reviewer  aireview.Reviewer
	Error     string
	Message   string
	Test      *aireview.Answer // the last test's answer, shown once
	Providers []string
	Default   string
}

// aiReviewerMessages are the fixed confirmations a redirect can ask for.
var aiReviewerMessages = map[string]string{"saved": "Saved."}

func formAIReviewer(r *http.Request, id int64) aireview.Reviewer {
	budget, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("daily_budget")))
	return aireview.Reviewer{ID: id, Name: r.FormValue("name"), Provider: r.FormValue("provider"),
		Model: r.FormValue("model"), BaseURL: r.FormValue("base_url"), SecretRef: r.FormValue("secret_ref"),
		Prompt: r.FormValue("prompt"), DailyBudget: budget, Enabled: r.FormValue("enabled") == "on"}
}

var aiProviders = []string{aireview.ProviderAnthropic, aireview.ProviderOpenAI}

func (s *Server) renderAIReviewers(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, v aiReviewersView) {
	if s.aiStore == nil {
		http.Error(w, "AI pre-review is not running in this process", http.StatusServiceUnavailable)
		return
	}
	list, err := s.aiStore.ListAIReviewers(r.Context())
	if err != nil {
		http.Error(w, "list AI reviewers failed", http.StatusInternalServerError)
		return
	}
	v.Reviewers, v.Running, v.Providers, v.Default = list, s.aiWorker != nil, aiProviders, aireview.BuiltinPrompt
	if v.Form.Provider == "" {
		v.Form = aireview.Reviewer{Provider: aireview.ProviderAnthropic, Model: aireview.DefaultAnthropicModel,
			DailyBudget: aireview.DefaultDailyBudget}
	}
	s.render(w, r, status, "aireviewers", me, "AI reviewers", v)
}

func (s *Server) renderAIReviewer(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, id int64, v aiReviewerView) {
	if s.aiStore == nil {
		http.Error(w, "AI pre-review is not running in this process", http.StatusServiceUnavailable)
		return
	}
	rv, found, err := s.aiStore.AIReviewerByID(r.Context(), id)
	if err != nil || !found {
		http.NotFound(w, r)
		return
	}
	if v.Reviewer.ID == 0 {
		v.Reviewer = rv
	}
	v.Reviewer.CreatedAt, v.Reviewer.UpdatedAt = rv.CreatedAt, rv.UpdatedAt
	v.Providers, v.Default = aiProviders, aireview.BuiltinPrompt
	s.render(w, r, status, "aireviewer", me, "AI reviewer "+rv.Name, v)
}

func (s *Server) aiReviewersPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	s.renderAIReviewers(w, r, me, http.StatusOK, aiReviewersView{})
}

func (s *Server) aiReviewersCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if s.aiStore == nil {
		http.Error(w, "AI pre-review is not running in this process", http.StatusServiceUnavailable)
		return
	}
	rv := formAIReviewer(r, 0)
	saved, code, err := s.saveAIReviewer(r, me, rv)
	if err != nil {
		s.renderAIReviewers(w, r, me, code, aiReviewersView{Form: rv, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/ai-reviewers/"+strconv.FormatInt(saved.ID, 10), http.StatusSeeOther)
}

func (s *Server) aiReviewerPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.renderAIReviewer(w, r, me, http.StatusOK, id, aiReviewerView{Message: aiReviewerMessages[r.URL.Query().Get("msg")]})
}

func (s *Server) aiReviewerUpdate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok || s.aiStore == nil {
		http.NotFound(w, r)
		return
	}
	rv := formAIReviewer(r, id)
	if _, code, err := s.saveAIReviewer(r, me, rv); err != nil {
		if code == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		s.renderAIReviewer(w, r, me, code, id, aiReviewerView{Reviewer: rv, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/ai-reviewers/"+strconv.FormatInt(id, 10)+"?msg=saved", http.StatusSeeOther)
}

func (s *Server) aiReviewerDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok || s.aiStore == nil {
		http.NotFound(w, r)
		return
	}
	done, err := s.aiStore.DeleteAIReviewer(r.Context(), id)
	if err != nil {
		http.Error(w, "delete AI reviewer failed", http.StatusInternalServerError)
		return
	}
	if done {
		s.forgetManaged(r.Context(), kindAIReviewer, idKey(id))
		s.audit(r, "ai-reviewer-delete", "success", me.Login, me.UserID, "tulli.ai.reviewer.id", id)
	}
	http.Redirect(w, r, "/ai-reviewers", http.StatusSeeOther)
}

// aiReviewerTest reviews the built-in sample and shows the answer on the
// page; nothing is stored.
func (s *Server) aiReviewerTest(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok || s.aiStore == nil {
		http.NotFound(w, r)
		return
	}
	rv, found, err := s.aiStore.AIReviewerByID(r.Context(), id)
	if err != nil || !found {
		http.NotFound(w, r)
		return
	}
	if s.aiWorker == nil {
		s.renderAIReviewer(w, r, me, http.StatusServiceUnavailable, id, aiReviewerView{Error: "AI pre-review is not running in this process"})
		return
	}
	a, err := s.aiWorker.Test(r.Context(), rv)
	if err != nil {
		s.renderAIReviewer(w, r, me, http.StatusBadGateway, id, aiReviewerView{Error: "the test review failed: " + err.Error()})
		return
	}
	s.audit(r, "ai-reviewer-test", "success", me.Login, me.UserID, "tulli.ai.reviewer.id", rv.ID)
	s.renderAIReviewer(w, r, me, http.StatusOK, id, aiReviewerView{Test: &a})
}
