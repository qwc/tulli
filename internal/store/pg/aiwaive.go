package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// AI auto-waive rules (spec §6.8 stage 2b).

var _ aireview.WaiveStore = (*Store)(nil)

func waiveRuleRow(r sqlc.AiWaiveRule) aireview.WaiveRule {
	return aireview.WaiveRule{ID: r.ID, Name: r.Name, RuleIDs: r.RuleIds, PathClasses: r.PathClasses,
		MinConfidence: r.MinConfidence, DailyLimit: int(r.DailyLimit), Enabled: r.Enabled,
		CreatedAt: ts(r.CreatedAt), UpdatedAt: ts(r.UpdatedAt)}
}

func autoWaiverRow(r sqlc.AiAutoWaiver) aireview.AutoWaiver {
	w := aireview.AutoWaiver{ID: r.ID, RuleName: r.RuleName, RepoID: r.RepoID, Key: r.Key, Refs: r.Refs,
		Reviewer: r.Reviewer, PromptVersion: r.PromptVersion, Confidence: r.Confidence, Rationale: r.Rationale, At: ts(r.At)}
	if r.RuleID != nil {
		w.RuleID = *r.RuleID
	}
	return w
}

func (s *Store) ListAIWaiveRules(ctx context.Context) ([]aireview.WaiveRule, error) {
	rows, err := s.q.ListAIWaiveRules(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]aireview.WaiveRule, len(rows))
	for i, r := range rows {
		out[i] = waiveRuleRow(r)
	}
	return out, nil
}

func (s *Store) AIWaiveRuleByID(ctx context.Context, id int64) (aireview.WaiveRule, bool, error) {
	r, err := s.q.AIWaiveRuleByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return aireview.WaiveRule{}, false, nil
	}
	if err != nil {
		return aireview.WaiveRule{}, false, err
	}
	return waiveRuleRow(r), true, nil
}

func (s *Store) CreateAIWaiveRule(ctx context.Context, r aireview.WaiveRule) (aireview.WaiveRule, error) {
	row, err := s.q.CreateAIWaiveRule(ctx, sqlc.CreateAIWaiveRuleParams{Name: r.Name, RuleIds: r.RuleIDs,
		PathClasses: r.PathClasses, MinConfidence: r.MinConfidence, DailyLimit: int32(r.DailyLimit), Enabled: r.Enabled})
	if err != nil {
		return aireview.WaiveRule{}, reviewerConflict(err)
	}
	return waiveRuleRow(row), nil
}

func (s *Store) UpdateAIWaiveRule(ctx context.Context, r aireview.WaiveRule) (aireview.WaiveRule, bool, error) {
	row, err := s.q.UpdateAIWaiveRule(ctx, sqlc.UpdateAIWaiveRuleParams{ID: r.ID, Name: r.Name, RuleIds: r.RuleIDs,
		PathClasses: r.PathClasses, MinConfidence: r.MinConfidence, DailyLimit: int32(r.DailyLimit), Enabled: r.Enabled})
	if errors.Is(err, pgx.ErrNoRows) {
		return aireview.WaiveRule{}, false, nil
	}
	if err != nil {
		return aireview.WaiveRule{}, true, reviewerConflict(err)
	}
	return waiveRuleRow(row), true, nil
}

func (s *Store) DeleteAIWaiveRule(ctx context.Context, id int64) (bool, error) {
	n, err := s.q.DeleteAIWaiveRule(ctx, id)
	return n > 0, err
}

func (s *Store) AIAutoWaiversSince(ctx context.Context, ruleID int64, since time.Time) (int, error) {
	n, err := s.q.CountAIAutoWaivers(ctx, sqlc.CountAIAutoWaiversParams{RuleID: &ruleID, At: pgTime(since)})
	return int(n), err
}

func (s *Store) ListAIAutoWaivers(ctx context.Context, repoID int64, limit int) ([]aireview.AutoWaiver, error) {
	rows, err := s.q.ListAIAutoWaivers(ctx, sqlc.ListAIAutoWaiversParams{RepoID: repoID, Lim: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]aireview.AutoWaiver, len(rows))
	for i, r := range rows {
		out[i] = autoWaiverRow(r)
	}
	return out, nil
}

func (s *Store) AIWaiveBlocked(ctx context.Context, repoID int64, key string) (bool, error) {
	return s.q.AIWaiveBlocked(ctx, sqlc.AIWaiveBlockedParams{RepoID: repoID, Key: key})
}

func (s *Store) AutoWaive(ctx context.Context, w aireview.AutoWaiver, actor, reason string) (aireview.AutoWaiver, []core.Override, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return aireview.AutoWaiver{}, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	blocked, err := q.AIWaiveBlocked(ctx, sqlc.AIWaiveBlockedParams{RepoID: w.RepoID, Key: w.Key})
	if err != nil {
		return aireview.AutoWaiver{}, nil, err
	}
	if blocked {
		return aireview.AutoWaiver{}, nil, aireview.ErrBlocked
	}
	var ruleID *int64
	if w.RuleID != 0 {
		ruleID = &w.RuleID
	}
	row, err := q.InsertAIAutoWaiver(ctx, sqlc.InsertAIAutoWaiverParams{RuleID: ruleID, RuleName: w.RuleName, RepoID: w.RepoID,
		Key: w.Key, Refs: w.Refs, Reviewer: w.Reviewer, PromptVersion: w.PromptVersion, Confidence: w.Confidence,
		Rationale: w.Rationale, At: pgTime(w.At)})
	if err != nil {
		return aireview.AutoWaiver{}, nil, err
	}
	var out []core.Override
	for _, ref := range w.Refs {
		r, err := q.InsertOverrideIfAbsent(ctx, sqlc.InsertOverrideIfAbsentParams{RepoID: w.RepoID, Ref: ptr(ref),
			Fingerprint: w.Key, Reason: reason, Actor: actor, AutoWaiverID: &row.ID})
		if errors.Is(err, pgx.ErrNoRows) {
			continue // never over an existing waiver
		}
		if err != nil {
			return aireview.AutoWaiver{}, nil, err
		}
		out = append(out, overrideRow(sqlc.OverridesForRepoRow(r)))
	}
	if err := tx.Commit(ctx); err != nil {
		return aireview.AutoWaiver{}, nil, err
	}
	return autoWaiverRow(row), out, nil
}
