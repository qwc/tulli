package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/aireview"
)

// AIReviewStore is the AI pre-review surface (spec §6.8).
type AIReviewStore interface {
	aireview.Store
	UpsertRepo(ctx context.Context, upstreamURL, mirrorPath string) (int64, error)
	DeleteRepo(ctx context.Context, id int64) error
}

// AIReviews checks reviewer CRUD with the name and one-enabled rules, the
// queue (no duplicates, forced requeue keeps the last result), leasing,
// the three outcomes, the budget count and the repo cascade.
func AIReviews(t *testing.T, s AIReviewStore) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	// --- reviewers ---
	a, err := s.CreateAIReviewer(ctx, aireview.Reviewer{Name: "claude", Provider: "anthropic",
		Model: "claude-opus-5-5", SecretRef: "env:TULLI_AI_SECRET_CLAUDE", DailyBudget: 3, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == 0 || a.CreatedAt.IsZero() || !a.Enabled || a.DailyBudget != 3 {
		t.Fatalf("created = %+v", a)
	}
	if _, err := s.CreateAIReviewer(ctx, aireview.Reviewer{Name: "claude", Provider: "openai", Model: "m", DailyBudget: 1}); !errors.Is(err, aireview.ErrNameTaken) {
		t.Errorf("duplicate name: err = %v, want ErrNameTaken", err)
	}
	if _, err := s.CreateAIReviewer(ctx, aireview.Reviewer{Name: "local", Provider: "openai", Model: "llama", BaseURL: "http://x/v1", DailyBudget: 1, Enabled: true}); !errors.Is(err, aireview.ErrOtherEnabled) {
		t.Errorf("second enabled: err = %v, want ErrOtherEnabled", err)
	}
	b, err := s.CreateAIReviewer(ctx, aireview.Reviewer{Name: "local", Provider: "openai", Model: "llama", BaseURL: "http://x/v1", DailyBudget: 1})
	if err != nil {
		t.Fatal(err)
	}
	b.Enabled = true
	if _, found, err := s.UpdateAIReviewer(ctx, b); !found || !errors.Is(err, aireview.ErrOtherEnabled) {
		t.Errorf("enable second: found=%v err=%v, want ErrOtherEnabled", found, err)
	}
	b.Enabled, b.Prompt = false, "be careful"
	if got, found, err := s.UpdateAIReviewer(ctx, b); err != nil || !found || got.Prompt != "be careful" {
		t.Errorf("update: %+v %v %v", got, found, err)
	}
	if _, found, _ := s.UpdateAIReviewer(ctx, aireview.Reviewer{ID: 99999, Name: "x", Provider: "openai", Model: "m", DailyBudget: 1}); found {
		t.Error("update of a missing reviewer found")
	}
	if en, ok, _ := s.EnabledAIReviewer(ctx); !ok || en.ID != a.ID {
		t.Errorf("enabled = %+v %v, want claude", en, ok)
	}
	if all, _ := s.ListAIReviewers(ctx); len(all) != 2 || all[0].ID != a.ID {
		t.Errorf("list = %+v", all)
	}

	// --- queue ---
	repo, _ := s.UpsertRepo(ctx, "https://example.org/ai.git", "/m/ai.git")
	if q, err := s.EnqueueAIReview(ctx, repo, "leak:aa", false, now); err != nil || !q {
		t.Fatalf("enqueue: %v %v", q, err)
	}
	if q, _ := s.EnqueueAIReview(ctx, repo, "leak:aa", false, now); q {
		t.Error("second enqueue queued a duplicate")
	}
	_, _ = s.EnqueueAIReview(ctx, repo, "fp-b", false, now.Add(time.Second))
	_, _ = s.EnqueueAIReview(ctx, repo, "fp-c", false, now.Add(2*time.Second))

	// Not due yet.
	if got, _ := s.ClaimDueAIReviews(ctx, now.Add(-time.Minute), now.Add(time.Hour), 10); len(got) != 0 {
		t.Errorf("claimed before due: %+v", got)
	}
	claimed, err := s.ClaimDueAIReviews(ctx, now.Add(5*time.Second), now.Add(5*time.Minute), 2)
	if err != nil || len(claimed) != 2 || claimed[0].Key != "leak:aa" || claimed[1].Key != "fp-b" {
		t.Fatalf("claim = %+v %v", claimed, err)
	}
	if again, _ := s.ClaimDueAIReviews(ctx, now.Add(5*time.Second), now.Add(5*time.Minute), 10); len(again) != 1 || again[0].Key != "fp-c" {
		t.Errorf("leased rows claimed again: %+v", again)
	}

	at := now.Add(10 * time.Second)
	done := aireview.Result{State: aireview.StateDone, ReviewerID: a.ID, Reviewer: a.Label(),
		PromptVersion: "builtin:1", At: at,
		Answer: aireview.Answer{Suggestion: aireview.LikelyFalsePositive, Confidence: 0.9, Rationale: "a placeholder"}}
	if err := s.FinishAIReview(ctx, claimed[0].ID, done); err != nil {
		t.Fatal(err)
	}
	retry := aireview.Result{State: aireview.StatePending, NextAttemptAt: at.Add(time.Minute), Error: "claude api: 529", At: at}
	if err := s.FinishAIReview(ctx, claimed[1].ID, retry); err != nil {
		t.Fatal(err)
	}
	byKey := func() map[string]aireview.Review {
		rs, err := s.ListAIReviews(ctx, repo)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]aireview.Review{}
		for _, r := range rs {
			m[r.Key] = r
		}
		return m
	}
	got := byKey()
	if r := got["leak:aa"]; r.State != aireview.StateDone || r.Suggestion != aireview.LikelyFalsePositive ||
		r.Confidence < 0.89 || r.Confidence > 0.91 || r.Rationale != "a placeholder" || r.ReviewerID != a.ID ||
		r.Reviewer != "ai:anthropic/claude-opus-5-5" || r.PromptVersion != "builtin:1" || r.Attempts != 1 || r.FinishedAt.IsZero() {
		t.Errorf("done review = %+v", r)
	}
	if r := got["fp-b"]; r.State != aireview.StatePending || r.Attempts != 1 || r.LastError != "claude api: 529" ||
		!r.NextAttemptAt.Equal(at.Add(time.Minute)) {
		t.Errorf("retried review = %+v", r)
	}

	// A forced fresh review: pending again, due now, the last result kept.
	later := now.Add(time.Hour)
	if q, err := s.EnqueueAIReview(ctx, repo, "leak:aa", true, later); err != nil || !q {
		t.Fatalf("force: %v %v", q, err)
	}
	r := byKey()["leak:aa"]
	if r.State != aireview.StatePending || r.Suggestion != aireview.LikelyFalsePositive || r.Attempts != 0 ||
		!r.QueuedAt.Equal(later) || !r.NextAttemptAt.Equal(later) {
		t.Errorf("requeued = %+v", r)
	}
	again, _ := s.ClaimDueAIReviews(ctx, later, later.Add(time.Minute), 10)
	var aa aireview.Review
	for _, c := range again {
		if c.Key == "leak:aa" {
			aa = c
		}
	}
	// A failure without a reviewer (the finding is gone) keeps the last result.
	if err := s.FinishAIReview(ctx, aa.ID, aireview.Result{State: aireview.StateFailed, Error: "the finding is no longer open", At: later}); err != nil {
		t.Fatal(err)
	}
	if r := byKey()["leak:aa"]; r.State != aireview.StateFailed || r.Suggestion != aireview.LikelyFalsePositive ||
		r.ReviewerID != a.ID || r.LastError != "the finding is no longer open" {
		t.Errorf("failed without reviewer = %+v", r)
	}

	// Budget: the done review counts; the reviewer-less failure and the
	// retry do not. A second done run of the same group counts again.
	if n, _ := s.AIReviewsFinishedSince(ctx, a.ID, now); n != 1 {
		t.Errorf("finished since = %d, want 1", n)
	}
	_, _ = s.EnqueueAIReview(ctx, repo, "leak:aa", true, later)
	again, _ = s.ClaimDueAIReviews(ctx, later, later.Add(time.Minute), 10)
	for _, c := range again {
		if c.Key == "leak:aa" {
			done.At = later
			_ = s.FinishAIReview(ctx, c.ID, done)
		}
	}
	if n, _ := s.AIReviewsFinishedSince(ctx, a.ID, now); n != 2 {
		t.Errorf("finished since = %d after a second run, want 2", n)
	}
	if n, _ := s.AIReviewsFinishedSince(ctx, a.ID, later); n != 0 {
		t.Errorf("finished since later = %d, want 0 (strictly after)", n)
	}
	// A run without a review (a bulk summary, §6.8 stage 2a) counts too.
	if err := s.RecordAIRun(ctx, a.ID, later.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.AIReviewsFinishedSince(ctx, a.ID, later); n != 1 {
		t.Errorf("finished since later = %d after a recorded run, want 1", n)
	}
	if n, _ := s.AIReviewsFinishedSince(ctx, a.ID, now); n != 3 {
		t.Errorf("finished since = %d after a recorded run, want 3", n)
	}

	// --- delete ---
	if ok, _ := s.DeleteAIReviewer(ctx, a.ID); !ok {
		t.Fatal("delete")
	}
	if ok, _ := s.DeleteAIReviewer(ctx, a.ID); ok {
		t.Error("deleted twice")
	}
	if _, ok, _ := s.AIReviewerByID(ctx, a.ID); ok {
		t.Error("deleted reviewer still found")
	}
	if r := byKey()["leak:aa"]; r.ReviewerID != 0 || r.Reviewer != "ai:anthropic/claude-opus-5-5" {
		t.Errorf("after reviewer delete = %+v, want reviewer_id 0 and the label kept", r)
	}
	if err := s.DeleteRepo(ctx, repo); err != nil {
		t.Fatal(err)
	}
	if rs, _ := s.ListAIReviews(ctx, repo); len(rs) != 0 {
		t.Errorf("reviews after repo delete = %+v", rs)
	}
	_, _ = s.DeleteAIReviewer(ctx, b.ID)
}
