package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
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
}

// WithAIReview enables the AI pre-review endpoints. Without it they answer
// 503: the feature is not running in this process.
func (s *Server) WithAIReview(st aireview.Store, w AIReviewer) *Server {
	s.aiStore, s.aiWorker = st, w
	return s
}

type aiReviewerJSON struct {
	ID            int64     `json:"id,omitempty"`
	Name          string    `json:"name"`
	Provider      string    `json:"provider"`
	Model         string    `json:"model"`
	BaseURL       string    `json:"base_url"`
	SecretRef     string    `json:"secret_ref"`
	Prompt        string    `json:"prompt"`
	PromptVersion string    `json:"prompt_version,omitempty"` // read-only
	DailyBudget   int       `json:"daily_budget"`
	Enabled       bool      `json:"enabled"`
	CreatedAt     time.Time `json:"created_at,omitzero"`
	UpdatedAt     time.Time `json:"updated_at,omitzero"`
}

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
	Key           string     `json:"key"`
	State         string     `json:"state"`
	Suggestion    string     `json:"suggestion,omitempty"`
	Confidence    *float64   `json:"confidence,omitempty"`
	Rationale     string     `json:"rationale,omitempty"`
	Reviewer      string     `json:"reviewer,omitempty"`
	ReviewerID    int64      `json:"reviewer_id,omitempty"`
	PromptVersion string     `json:"prompt_version,omitempty"`
	Attempts      int        `json:"attempts"`
	LastError     string     `json:"last_error,omitempty"`
	QueuedAt      time.Time  `json:"queued_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

func toAIReviewJSON(r aireview.Review) aiReviewJSON {
	out := aiReviewJSON{Key: r.Key, State: r.State, Suggestion: r.Suggestion, Rationale: r.Rationale,
		Reviewer: r.Reviewer, ReviewerID: r.ReviewerID, PromptVersion: r.PromptVersion, Attempts: r.Attempts,
		LastError: r.LastError, QueuedAt: r.QueuedAt.UTC(), FinishedAt: optTime(r.FinishedAt)}
	if r.Suggestion != "" {
		c := float64(int(r.Confidence*100+0.5)) / 100
		out.Confidence = &c
	}
	return out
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
	writeJSON(w, http.StatusOK, out)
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
		writeJSON(w, http.StatusOK, toAIReviewerJSON(rv))
	}
}

func (s *Server) apiAIReviewerCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if !s.aiReady(w) {
		return
	}
	var req aiReviewerJSON
	if !decode(w, r, &req) {
		return
	}
	saved, code, err := s.saveAIReviewer(r, me, req.reviewer(0))
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	w.Header().Set("Location", "/api/ai-reviewers/"+strconv.FormatInt(saved.ID, 10))
	writeJSON(w, http.StatusCreated, toAIReviewerJSON(saved))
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
	if !decode(w, r, &req) {
		return
	}
	if req.ID != 0 && req.ID != id {
		writeErr(w, http.StatusBadRequest, "the id in the body does not match the path")
		return
	}
	saved, code, err := s.saveAIReviewer(r, me, req.reviewer(id))
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, toAIReviewerJSON(saved))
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
	list, err := s.aiStore.ListAIReviews(r.Context(), repoID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list AI reviews failed")
		return
	}
	out := make([]aiReviewJSON, len(list))
	for i, rv := range list {
		out[i] = toAIReviewJSON(rv)
	}
	writeJSON(w, http.StatusOK, out)
}

// apiAIReviewRequest queues a review of one finding group now, or a fresh
// one: body {"leak_id": "…"} or {"fingerprint": "…"}.
func (s *Server) apiAIReviewRequest(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if !s.aiReady(w) {
		return
	}
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	var req ackReq
	if !decode(w, r, &req) {
		return
	}
	key, ie := ackKey(req.LeakID, req.Fingerprint)
	if ie != nil {
		writeErr(w, ie.code, ie.msg)
		return
	}
	if _, found, err := s.store.RepoByID(r.Context(), repoID); err != nil || !found {
		writeErr(w, http.StatusNotFound, "no such repo")
		return
	}
	switch err := s.aiWorker.Request(r.Context(), repoID, key); {
	case errors.Is(err, aireview.ErrNoReviewer):
		writeErr(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, aireview.ErrNotOpen):
		writeErr(w, http.StatusNotFound, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "queueing the review failed")
		return
	}
	logging.Audit(r.Context(), s.log, "ai-review-request", logging.Success, "user.name", me.Login,
		"tulli.repo.id", repoID, "tulli.ai.key", key)
	writeJSON(w, http.StatusAccepted, map[string]string{"key": key, "state": aireview.StatePending})
}
