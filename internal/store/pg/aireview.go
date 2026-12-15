package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// AI pre-review (spec §6.8, #55).

var _ aireview.Store = (*Store)(nil)

func reviewerRow(r sqlc.AiReviewer) aireview.Reviewer {
	return aireview.Reviewer{
		ID: r.ID, Name: r.Name, Provider: r.Provider, Model: r.Model, BaseURL: r.BaseUrl,
		SecretRef: r.SecretRef, Prompt: r.Prompt, DailyBudget: int(r.DailyBudget), Enabled: r.Enabled,
		CreatedAt: r.CreatedAt.Time, UpdatedAt: r.UpdatedAt.Time,
	}
}

func reviewRow(r sqlc.AiReview) aireview.Review {
	out := aireview.Review{
		ID: r.ID, RepoID: r.RepoID, Key: r.Key, Reviewer: r.Reviewer, PromptVersion: r.PromptVersion,
		State: r.State, Suggestion: str(r.Suggestion), Rationale: str(r.Rationale),
		Attempts: int(r.Attempts), NextAttemptAt: r.NextAttemptAt.Time, LastError: str(r.LastError),
		CreatedAt: r.CreatedAt.Time, QueuedAt: r.QueuedAt.Time, FinishedAt: r.FinishedAt.Time,
	}
	if r.ReviewerID != nil {
		out.ReviewerID = *r.ReviewerID
	}
	if r.Confidence != nil {
		out.Confidence = float64(*r.Confidence)
	}
	return out
}

// reviewerConflict maps a unique violation to the name or the one-enabled rule.
func reviewerConflict(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		if pe.ConstraintName == "ai_reviewers_one_enabled" {
			return aireview.ErrOtherEnabled
		}
		return aireview.ErrNameTaken
	}
	return err
}

func (s *Store) ListAIReviewers(ctx context.Context) ([]aireview.Reviewer, error) {
	rows, err := s.q.ListAIReviewers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]aireview.Reviewer, len(rows))
	for i, r := range rows {
		out[i] = reviewerRow(r)
	}
	return out, nil
}

func (s *Store) AIReviewerByID(ctx context.Context, id int64) (aireview.Reviewer, bool, error) {
	r, err := s.q.AIReviewerByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return aireview.Reviewer{}, false, nil
	}
	if err != nil {
		return aireview.Reviewer{}, false, err
	}
	return reviewerRow(r), true, nil
}

func (s *Store) EnabledAIReviewer(ctx context.Context) (aireview.Reviewer, bool, error) {
	r, err := s.q.EnabledAIReviewer(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return aireview.Reviewer{}, false, nil
	}
	if err != nil {
		return aireview.Reviewer{}, false, err
	}
	return reviewerRow(r), true, nil
}

func (s *Store) CreateAIReviewer(ctx context.Context, r aireview.Reviewer) (aireview.Reviewer, error) {
	row, err := s.q.InsertAIReviewer(ctx, sqlc.InsertAIReviewerParams{
		Name: r.Name, Provider: r.Provider, Model: r.Model, BaseUrl: r.BaseURL, SecretRef: r.SecretRef,
		Prompt: r.Prompt, DailyBudget: int32(r.DailyBudget), Enabled: r.Enabled,
	})
	if err != nil {
		return aireview.Reviewer{}, reviewerConflict(err)
	}
	return reviewerRow(row), nil
}

func (s *Store) UpdateAIReviewer(ctx context.Context, r aireview.Reviewer) (aireview.Reviewer, bool, error) {
	row, err := s.q.UpdateAIReviewer(ctx, sqlc.UpdateAIReviewerParams{
		ID: r.ID, Name: r.Name, Provider: r.Provider, Model: r.Model, BaseUrl: r.BaseURL, SecretRef: r.SecretRef,
		Prompt: r.Prompt, DailyBudget: int32(r.DailyBudget), Enabled: r.Enabled,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return aireview.Reviewer{}, false, nil
	}
	if err != nil {
		return aireview.Reviewer{}, true, reviewerConflict(err)
	}
	return reviewerRow(row), true, nil
}

func (s *Store) DeleteAIReviewer(ctx context.Context, id int64) (bool, error) {
	n, err := s.q.DeleteAIReviewer(ctx, id)
	return n > 0, err
}

func (s *Store) EnqueueAIReview(ctx context.Context, repoID int64, key string, force bool, now time.Time) (bool, error) {
	n, err := s.q.InsertAIReview(ctx, sqlc.InsertAIReviewParams{RepoID: repoID, Key: key, Now: pgTime(now)})
	if err != nil || n > 0 {
		return n > 0, err
	}
	if !force {
		return false, nil
	}
	return true, s.q.RequeueAIReview(ctx, sqlc.RequeueAIReviewParams{RepoID: repoID, Key: key, Now: pgTime(now)})
}

func (s *Store) ClaimDueAIReviews(ctx context.Context, now, leaseUntil time.Time, limit int) ([]aireview.Review, error) {
	rows, err := s.q.ClaimDueAIReviews(ctx, sqlc.ClaimDueAIReviewsParams{
		Now: pgTime(now), LeaseUntil: pgTime(leaseUntil), Lim: int32(limit),
	})
	if err != nil {
		return nil, err
	}
	out := make([]aireview.Review, len(rows))
	for i, r := range rows {
		out[i] = reviewRow(r)
	}
	return out, nil
}

func (s *Store) FinishAIReview(ctx context.Context, id int64, r aireview.Result) error {
	var reviewerID *int64
	if r.ReviewerID != 0 {
		v := r.ReviewerID
		reviewerID = &v
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	switch r.State {
	case aireview.StatePending:
		err = q.FinishAIReviewPending(ctx, sqlc.FinishAIReviewPendingParams{
			ID: id, LastError: ptr(r.Error), NextAttemptAt: pgTime(r.NextAttemptAt),
		})
	case aireview.StateDone:
		c := float32(r.Answer.Confidence)
		err = q.FinishAIReviewDone(ctx, sqlc.FinishAIReviewDoneParams{
			ID: id, ReviewerID: reviewerID, Reviewer: r.Reviewer, PromptVersion: r.PromptVersion,
			Suggestion: ptr(r.Answer.Suggestion), Confidence: &c, Rationale: ptr(r.Answer.Rationale),
			At: pgTime(r.At),
		})
	default:
		err = q.FinishAIReviewFailed(ctx, sqlc.FinishAIReviewFailedParams{
			ID: id, ReviewerID: reviewerID, Reviewer: r.Reviewer, PromptVersion: r.PromptVersion,
			LastError: ptr(r.Error), At: pgTime(r.At),
		})
	}
	if err != nil {
		return err
	}
	if r.State != aireview.StatePending && reviewerID != nil {
		if err := q.PruneAIReviewRuns(ctx, pgTime(r.At.Add(-48*time.Hour))); err != nil {
			return err
		}
		if err := q.InsertAIReviewRun(ctx, sqlc.InsertAIReviewRunParams{ReviewerID: *reviewerID, At: pgTime(r.At)}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) RecordAIRun(ctx context.Context, reviewerID int64, at time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	if err := q.PruneAIReviewRuns(ctx, pgTime(at.Add(-48*time.Hour))); err != nil {
		return err
	}
	if err := q.InsertAIReviewRun(ctx, sqlc.InsertAIReviewRunParams{ReviewerID: reviewerID, At: pgTime(at)}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) AIReviewsFinishedSince(ctx context.Context, reviewerID int64, since time.Time) (int, error) {
	n, err := s.q.CountAIReviewRuns(ctx, sqlc.CountAIReviewRunsParams{ReviewerID: reviewerID, At: pgTime(since)})
	return int(n), err
}

func (s *Store) ListAIReviews(ctx context.Context, repoID int64) ([]aireview.Review, error) {
	rows, err := s.q.ListAIReviews(ctx, repoID)
	if err != nil {
		return nil, err
	}
	out := make([]aireview.Review, len(rows))
	for i, r := range rows {
		out[i] = reviewRow(r)
	}
	return out, nil
}
