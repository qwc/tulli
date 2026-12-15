package store

import (
	"context"
	"sort"
	"time"

	"codeberg.org/qwc/tulli/internal/aireview"
)

// AI pre-review (spec §6.8), in memory. Same contract as the Postgres store
// (storetest.AIReviews).

var _ aireview.Store = (*Mem)(nil)

type memAI struct {
	reviewers  map[int64]aireview.Reviewer
	reviews    map[int64]*aireview.Review
	nextRev    int64
	nextReview int64
	runs       []memAIRun // finished reviews, for the daily budget
}

type memAIRun struct {
	reviewerID int64
	at         time.Time
}

// aiTables returns the AI tables, creating them on first use. Callers hold m.mu.
func (m *Mem) aiTables() *memAI {
	if m.ai == nil {
		m.ai = &memAI{reviewers: map[int64]aireview.Reviewer{}, reviews: map[int64]*aireview.Review{}}
	}
	return m.ai
}

func (m *Mem) ListAIReviewers(context.Context) ([]aireview.Reviewer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.aiTables()
	out := make([]aireview.Reviewer, 0, len(a.reviewers))
	for _, r := range a.reviewers {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) AIReviewerByID(_ context.Context, id int64) (aireview.Reviewer, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.aiTables().reviewers[id]
	return r, ok, nil
}

func (m *Mem) EnabledAIReviewer(context.Context) (aireview.Reviewer, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.aiTables().reviewers {
		if r.Enabled {
			return r, true, nil
		}
	}
	return aireview.Reviewer{}, false, nil
}

// conflict checks the unique name and the single enabled reviewer.
func (a *memAI) conflict(r aireview.Reviewer) error {
	for id, o := range a.reviewers {
		if id == r.ID {
			continue
		}
		if o.Name == r.Name {
			return aireview.ErrNameTaken
		}
		if r.Enabled && o.Enabled {
			return aireview.ErrOtherEnabled
		}
	}
	return nil
}

func (m *Mem) CreateAIReviewer(_ context.Context, r aireview.Reviewer) (aireview.Reviewer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.aiTables()
	r.ID = 0
	if err := a.conflict(r); err != nil {
		return aireview.Reviewer{}, err
	}
	a.nextRev++
	r.ID = a.nextRev
	r.CreatedAt = time.Now().UTC()
	r.UpdatedAt = r.CreatedAt
	a.reviewers[r.ID] = r
	return r, nil
}

func (m *Mem) UpdateAIReviewer(_ context.Context, r aireview.Reviewer) (aireview.Reviewer, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.aiTables()
	old, ok := a.reviewers[r.ID]
	if !ok {
		return aireview.Reviewer{}, false, nil
	}
	if err := a.conflict(r); err != nil {
		return aireview.Reviewer{}, true, err
	}
	r.CreatedAt = old.CreatedAt
	r.UpdatedAt = time.Now().UTC()
	a.reviewers[r.ID] = r
	return r, true, nil
}

func (m *Mem) DeleteAIReviewer(_ context.Context, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.aiTables()
	if _, ok := a.reviewers[id]; !ok {
		return false, nil
	}
	delete(a.reviewers, id)
	for _, rv := range a.reviews {
		if rv.ReviewerID == id {
			rv.ReviewerID = 0 // ON DELETE SET NULL
		}
	}
	return true, nil
}

func (m *Mem) EnqueueAIReview(_ context.Context, repoID int64, key string, force bool, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := m.aiTables()
	for _, rv := range a.reviews {
		if rv.RepoID != repoID || rv.Key != key {
			continue
		}
		if !force {
			return false, nil
		}
		rv.State, rv.Attempts, rv.NextAttemptAt, rv.QueuedAt, rv.LastError = aireview.StatePending, 0, now, now, ""
		return true, nil
	}
	a.nextReview++
	a.reviews[a.nextReview] = &aireview.Review{
		ID: a.nextReview, RepoID: repoID, Key: key, State: aireview.StatePending,
		NextAttemptAt: now, CreatedAt: now, QueuedAt: now,
	}
	return true, nil
}

func (m *Mem) ClaimDueAIReviews(_ context.Context, now, leaseUntil time.Time, limit int) ([]aireview.Review, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var due []*aireview.Review
	for _, rv := range m.aiTables().reviews {
		if rv.State == aireview.StatePending && !rv.NextAttemptAt.After(now) {
			due = append(due, rv)
		}
	}
	sort.Slice(due, func(i, j int) bool {
		if !due[i].NextAttemptAt.Equal(due[j].NextAttemptAt) {
			return due[i].NextAttemptAt.Before(due[j].NextAttemptAt)
		}
		return due[i].ID < due[j].ID
	})
	if len(due) > limit {
		due = due[:limit]
	}
	out := make([]aireview.Review, len(due))
	for i, rv := range due {
		rv.NextAttemptAt = leaseUntil
		out[i] = *rv
	}
	return out, nil
}

func (m *Mem) FinishAIReview(_ context.Context, id int64, r aireview.Result) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rv, ok := m.aiTables().reviews[id]
	if !ok {
		return nil
	}
	rv.Attempts++
	rv.State = r.State
	if r.State != aireview.StatePending && r.ReviewerID != 0 {
		m.addAIRunLocked(r.ReviewerID, r.At)
	}
	rv.LastError = r.Error
	switch r.State {
	case aireview.StatePending:
		rv.NextAttemptAt = r.NextAttemptAt
	case aireview.StateDone:
		rv.ReviewerID, rv.Reviewer, rv.PromptVersion = r.ReviewerID, r.Reviewer, r.PromptVersion
		rv.Suggestion, rv.Confidence, rv.Rationale = r.Answer.Suggestion, r.Answer.Confidence, r.Answer.Rationale
		rv.FinishedAt = r.At
	case aireview.StateFailed:
		// A failure keeps the last suggestion (if any) and records who failed.
		if r.Reviewer != "" {
			rv.ReviewerID, rv.Reviewer, rv.PromptVersion = r.ReviewerID, r.Reviewer, r.PromptVersion
		}
		rv.FinishedAt = r.At
	}
	return nil
}

// addAIRunLocked records a run and prunes those older than 48h.
func (m *Mem) addAIRunLocked(reviewerID int64, at time.Time) {
	a := m.aiTables()
	kept := a.runs[:0]
	for _, run := range a.runs {
		if at.Sub(run.at) < 48*time.Hour {
			kept = append(kept, run)
		}
	}
	a.runs = append(kept, memAIRun{reviewerID, at})
}

func (m *Mem) RecordAIRun(_ context.Context, reviewerID int64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addAIRunLocked(reviewerID, at)
	return nil
}

func (m *Mem) AIReviewsFinishedSince(_ context.Context, reviewerID int64, since time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, run := range m.aiTables().runs {
		if run.reviewerID == reviewerID && run.at.After(since) {
			n++
		}
	}
	return n, nil
}

func (m *Mem) ListAIReviews(_ context.Context, repoID int64) ([]aireview.Review, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []aireview.Review
	for _, rv := range m.aiTables().reviews {
		if rv.RepoID == repoID {
			out = append(out, *rv)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
