package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/core"
)

// AIWaiveStore is the auto-waive surface (spec §6.8 stage 2b) with the
// overrides it writes.
type AIWaiveStore interface {
	aireview.WaiveStore
	UpsertRepo(ctx context.Context, upstreamURL, mirrorPath string) (int64, error)
	DeleteRepo(ctx context.Context, id int64) error
	PutOverride(ctx context.Context, repoID int64, ref, fingerprint, reason, actor string) (core.Override, error)
	OverridesForRepo(ctx context.Context, repoID int64) ([]core.Override, error)
	DeleteOverride(ctx context.Context, repoID, id int64) (bool, error)
	InsertManualBlock(ctx context.Context, repoID int64, ref string, active bool, reason, actor string) error
}

// AIAutoWaive checks rule CRUD, the automatic waiver (one override per
// ref, never over an existing one, the record), the daily count, the
// block a deleted waiver leaves (also a human's), and the repo cascade.
func AIAutoWaive(t *testing.T, s AIWaiveStore) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	repo, err := s.UpsertRepo(ctx, "https://example.org/aiw.git", "/m/aiw.git")
	if err != nil {
		t.Fatal(err)
	}

	// --- rules ---
	r, err := s.CreateAIWaiveRule(ctx, aireview.WaiveRule{Name: "fixtures", RuleIDs: []string{"generic-api-key"},
		PathClasses: []string{"test", "docs"}, MinConfidence: 0.95, DailyLimit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if r.ID == 0 || r.Enabled || r.CreatedAt.IsZero() || len(r.PathClasses) != 2 || r.DailyLimit != 2 {
		t.Fatalf("created = %+v", r)
	}
	if _, err := s.CreateAIWaiveRule(ctx, aireview.WaiveRule{Name: "fixtures", RuleIDs: []string{"x"}, PathClasses: []string{"test"},
		MinConfidence: 0.9, DailyLimit: 1}); !errors.Is(err, aireview.ErrNameTaken) {
		t.Errorf("duplicate name: %v", err)
	}
	r.Enabled, r.RuleIDs = true, []string{"generic-api-key", "github-pat"}
	up, found, err := s.UpdateAIWaiveRule(ctx, r)
	if err != nil || !found || !up.Enabled || len(up.RuleIDs) != 2 || up.ID != r.ID {
		t.Fatalf("update = %+v %v %v", up, found, err)
	}
	if got, ok, _ := s.AIWaiveRuleByID(ctx, r.ID); !ok || !got.Enabled || got.RuleIDs[1] != "github-pat" {
		t.Errorf("by id = %+v", got)
	}
	if _, found, _ := s.UpdateAIWaiveRule(ctx, aireview.WaiveRule{ID: 999, Name: "n", RuleIDs: []string{"x"}, PathClasses: []string{"test"}, MinConfidence: 0.9, DailyLimit: 1}); found {
		t.Error("update of a missing rule found it")
	}

	// --- auto waiver ---
	human, _ := s.PutOverride(ctx, repo, "refs/heads/dev", "leak:aa", "human reason", "rita")
	w, ovs, err := s.AutoWaive(ctx, aireview.AutoWaiver{RuleID: r.ID, RuleName: r.Name, RepoID: repo, Key: "leak:aa",
		Refs: []string{"refs/heads/main", "refs/heads/dev"}, Reviewer: "ai:openai/m", PromptVersion: "builtin:1",
		Confidence: 0.97, Rationale: "a placeholder", At: now}, "ai:openai/m", "AI auto-waive")
	if err != nil {
		t.Fatal(err)
	}
	if w.ID == 0 || len(w.Refs) != 2 || len(ovs) != 1 || ovs[0].Ref != "refs/heads/main" || ovs[0].Actor != "ai:openai/m" {
		t.Fatalf("auto waive = %+v %+v", w, ovs)
	}
	if ovs[0].AutoWaiverID != w.ID {
		t.Errorf("the override is not linked to its record: %+v", ovs[0])
	}
	all, _ := s.OverridesForRepo(ctx, repo)
	for _, o := range all {
		if o.ID == human.ID && (o.Actor != "rita" || o.Reason != "human reason" || o.AutoWaiverID != 0) {
			t.Errorf("the human's waiver was touched: %+v", o)
		}
		if o.ID == ovs[0].ID && o.AutoWaiverID != w.ID {
			t.Errorf("listed without its link: %+v", o)
		}
	}
	// A human waiving the same scope takes the waiver over.
	took, _ := s.PutOverride(ctx, repo, "refs/heads/main", "leak:aa", "checked, a placeholder", "ann")
	if took.ID != ovs[0].ID || took.AutoWaiverID != 0 || took.Actor != "ann" {
		t.Errorf("takeover = %+v", took)
	}
	if n, _ := s.AIAutoWaiversSince(ctx, r.ID, now.Add(-time.Hour)); n != 1 {
		t.Errorf("count = %d", n)
	}
	if n, _ := s.AIAutoWaiversSince(ctx, r.ID, now); n != 0 {
		t.Errorf("count strictly after = %d", n)
	}
	list, _ := s.ListAIAutoWaivers(ctx, repo, 10)
	if len(list) != 1 || list[0].RuleName != "fixtures" || list[0].Confidence != 0.97 || list[0].Key != "leak:aa" {
		t.Errorf("list = %+v", list)
	}
	if l, _ := s.ListAIAutoWaivers(ctx, 0, 10); len(l) != 1 {
		t.Errorf("list all = %+v", l)
	}

	// --- a deleted waiver blocks the key, an AI one or a human one ---
	if b, _ := s.AIWaiveBlocked(ctx, repo, "leak:aa"); b {
		t.Error("blocked before any delete")
	}
	if ok, _ := s.DeleteOverride(ctx, repo, ovs[0].ID); !ok {
		t.Fatal("delete")
	}
	if b, _ := s.AIWaiveBlocked(ctx, repo, "leak:aa"); !b {
		t.Error("deleting an AI waiver did not block the key")
	}
	if _, _, err := s.AutoWaive(ctx, aireview.AutoWaiver{RuleID: r.ID, RuleName: r.Name, RepoID: repo, Key: "leak:aa",
		Refs: []string{"refs/heads/main"}, Reviewer: "ai:openai/m", At: now}, "ai:openai/m", "again"); !errors.Is(err, aireview.ErrBlocked) {
		t.Errorf("auto waive of a blocked key: %v", err)
	}
	hb, _ := s.PutOverride(ctx, repo, "", "fp-human", "x", "rita")
	_, _ = s.DeleteOverride(ctx, repo, hb.ID)
	if b, _ := s.AIWaiveBlocked(ctx, repo, "fp-human"); !b {
		t.Error("deleting a human waiver did not block the key")
	}
	if ok, _ := s.DeleteOverride(ctx, repo, 99999); ok {
		t.Error("deleted a missing override")
	}

	// --- manual blocks are readable here ---
	_ = s.InsertManualBlock(ctx, repo, "refs/heads/main", true, "hold", "rita")
	if on, _, _ := s.ActiveManualBlock(ctx, repo, "refs/heads/main"); !on {
		t.Error("manual block not seen")
	}

	// --- deleting the rule keeps the record ---
	if ok, _ := s.DeleteAIWaiveRule(ctx, r.ID); !ok {
		t.Fatal("delete rule")
	}
	if ok, _ := s.DeleteAIWaiveRule(ctx, r.ID); ok {
		t.Error("deleted twice")
	}
	if l, _ := s.ListAIAutoWaivers(ctx, repo, 10); len(l) != 1 || l[0].RuleID != 0 || l[0].RuleName != "fixtures" {
		t.Errorf("record after rule delete = %+v", l)
	}

	// --- repo cascade ---
	if err := s.DeleteRepo(ctx, repo); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.ListAIAutoWaivers(ctx, 0, 10); len(l) != 0 {
		t.Errorf("records survive the repo: %+v", l)
	}
	if b, _ := s.AIWaiveBlocked(ctx, repo, "leak:aa"); b {
		t.Error("blocks survive the repo")
	}
}
