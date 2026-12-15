package aireview_test

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/verdict"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// newWaiveEnv: newEnv with auto-waive on, an audit log, and one enabled
// rule for github-pat in test paths.
func newWaiveEnv(t *testing.T, limit int) (*env, *lockedBuf, aireview.WaiveRule) {
	t.Helper()
	e := newEnv(t, 1000)
	buf := &lockedBuf{}
	e.w = aireview.NewWorker(e.mem, e.mem, secrets{"env:TULLI_AI_SECRET_CLAUDE": "sk-test"}, slog.New(slog.NewJSONHandler(buf, nil))).
		WithClock(func() time.Time { return *e.clock }).
		WithClientFactory(e.model.factory).
		WithAutoWaive(e.mem)
	rule, err := e.mem.CreateAIWaiveRule(e.ctx, aireview.WaiveRule{Name: "fixtures", RuleIDs: []string{"github-pat"},
		PathClasses: []string{"test"}, MinConfidence: 0.95, DailyLimit: limit, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	return e, buf, rule
}

// review queues a fresh review of key and runs it with the given answer.
func (e *env) review(t *testing.T, key, suggestion string, conf float64) {
	t.Helper()
	e.model.reply = answer(suggestion, conf)
	if err := e.w.Request(e.ctx, e.repo, key); err != nil {
		t.Fatal(err)
	}
	e.w.RunOnce(e.ctx)
}

func (e *env) overrides(t *testing.T, key string) []core.Override {
	t.Helper()
	all, err := e.mem.OverridesForRepo(e.ctx, e.repo)
	if err != nil {
		t.Fatal(err)
	}
	var out []core.Override
	for _, o := range all {
		if o.Fingerprint == key {
			out = append(out, o)
		}
	}
	return out
}

// Within an enabled rule: one waiver per open ref, by the AI, audited.
func TestAutoWaive_WithinRule(t *testing.T) {
	e, buf, rule := newWaiveEnv(t, 20)
	e.add(t, "refs/heads/main", secretFinding("fp1", "l1", verdict.SeverityHigh, "test/a_test.go", "x"))
	e.add(t, "refs/heads/dev", secretFinding("fp2", "l1", verdict.SeverityHigh, "test/b_test.go", "x"))
	e.review(t, "leak:l1", aireview.LikelyFalsePositive, 0.97)

	ovs := e.overrides(t, "leak:l1")
	if len(ovs) != 2 {
		t.Fatalf("overrides = %+v", ovs)
	}
	for _, o := range ovs {
		if o.Ref == "" {
			t.Error("a repo-wide automatic waiver")
		}
		if o.Actor != "ai:anthropic/claude-opus-5-5" || !strings.Contains(o.Reason, `rule "fixtures"`) ||
			!strings.Contains(o.Reason, "builtin:1") || !strings.Contains(o.Reason, "because") {
			t.Errorf("override = %+v", o)
		}
	}
	if n, _ := e.mem.AIAutoWaiversSince(e.ctx, rule.ID, e.clock.Add(-time.Hour)); n != 1 {
		t.Errorf("records = %d", n)
	}
	log := buf.String()
	if strings.Count(log, `"event.action":"finding-waive"`) != 2 || !strings.Contains(log, `"tulli.ai.rule":"fixtures"`) ||
		!strings.Contains(log, `"user.name":"ai:anthropic/claude-opus-5-5"`) || !strings.Contains(log, `"tulli.leak.id":"l1"`) {
		t.Errorf("audit:\n%s", log)
	}
}

// Outside a rule the review stays a suggestion.
func TestAutoWaive_OnlyWhatTheRuleCovers(t *testing.T) {
	cases := map[string]struct {
		paths      []string
		rule       string
		suggestion string
		conf       float64
		disable    bool
	}{
		"below confidence":       {[]string{"test/a_test.go"}, "github-pat", aireview.LikelyFalsePositive, 0.94, false},
		"likely real":            {[]string{"test/a_test.go"}, "github-pat", aireview.LikelyReal, 0.99, false},
		"needs human":            {[]string{"test/a_test.go"}, "github-pat", aireview.NeedsHuman, 0.99, false},
		"other rule id":          {[]string{"test/a_test.go"}, "aws-access-token", aireview.LikelyFalsePositive, 0.99, false},
		"one occurrence in code": {[]string{"test/a_test.go", "cmd/main.go"}, "github-pat", aireview.LikelyFalsePositive, 0.99, false},
		"rule disabled":          {[]string{"test/a_test.go"}, "github-pat", aireview.LikelyFalsePositive, 0.99, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e, _, rule := newWaiveEnv(t, 20)
			if tc.disable {
				rule.Enabled = false
				_, _, _ = e.mem.UpdateAIWaiveRule(e.ctx, rule)
			}
			for i, p := range tc.paths {
				f := secretFinding("fp"+p, "l1", verdict.SeverityHigh, p, "x")
				f.RuleID = tc.rule
				f.Commit = "c" + string(rune('1'+i))
				e.add(t, "refs/heads/main", f)
			}
			e.review(t, "leak:l1", tc.suggestion, tc.conf)
			if r := e.reviews(t)["leak:l1"]; r.State != aireview.StateDone {
				t.Fatalf("review = %+v", r)
			}
			if ovs := e.overrides(t, "leak:l1"); len(ovs) != 0 {
				t.Errorf("waived: %+v", ovs)
			}
		})
	}
}

// A ref a human blocked is left alone; a repo-wide block stops it all.
func TestAutoWaive_NeverOnManualBlocks(t *testing.T) {
	e, _, _ := newWaiveEnv(t, 20)
	e.add(t, "refs/heads/main", secretFinding("fp1", "l1", verdict.SeverityHigh, "test/a_test.go", "x"))
	e.add(t, "refs/heads/dev", secretFinding("fp2", "l1", verdict.SeverityHigh, "test/a_test.go", "x"))
	_ = e.mem.InsertManualBlock(e.ctx, e.repo, "refs/heads/dev", true, "hold", "rita")
	e.review(t, "leak:l1", aireview.LikelyFalsePositive, 0.99)
	if ovs := e.overrides(t, "leak:l1"); len(ovs) != 1 || ovs[0].Ref != "refs/heads/main" {
		t.Errorf("overrides = %+v", ovs)
	}

	e.add(t, "refs/heads/main", secretFinding("fp3", "l2", verdict.SeverityHigh, "test/c_test.go", "x"))
	_ = e.mem.InsertManualBlock(e.ctx, e.repo, "", true, "toxic", "rita")
	e.review(t, "leak:l2", aireview.LikelyFalsePositive, 0.99)
	if ovs := e.overrides(t, "leak:l2"); len(ovs) != 0 {
		t.Errorf("waived under a repo-wide block: %+v", ovs)
	}
}

// The daily limit holds; the rest stay suggestions, audited; a day later
// the rule waives again.
func TestAutoWaive_DailyLimit(t *testing.T) {
	e, buf, _ := newWaiveEnv(t, 1)
	e.add(t, "refs/heads/main", secretFinding("fp1", "l1", verdict.SeverityHigh, "test/a_test.go", "x"))
	e.add(t, "refs/heads/main", secretFinding("fp2", "l2", verdict.SeverityHigh, "test/b_test.go", "x"))
	e.review(t, "leak:l1", aireview.LikelyFalsePositive, 0.99)
	e.review(t, "leak:l2", aireview.LikelyFalsePositive, 0.99)
	if len(e.overrides(t, "leak:l1")) != 1 || len(e.overrides(t, "leak:l2")) != 0 {
		t.Fatal("the limit did not hold")
	}
	if !strings.Contains(buf.String(), `"event.action":"ai-auto-waive-limit"`) {
		t.Error("no audit record for the limit")
	}
	*e.clock = e.clock.Add(25 * time.Hour)
	e.review(t, "leak:l2", aireview.LikelyFalsePositive, 0.99)
	if len(e.overrides(t, "leak:l2")) != 1 {
		t.Error("the limit did not release after a day")
	}
}

// Rules apply when a review finishes: enabling one waives nothing already
// reviewed.
func TestAutoWaive_NotRetroactive(t *testing.T) {
	e, _, rule := newWaiveEnv(t, 20)
	rule.Enabled = false
	_, _, _ = e.mem.UpdateAIWaiveRule(e.ctx, rule)
	e.add(t, "refs/heads/main", secretFinding("fp1", "l1", verdict.SeverityHigh, "test/a_test.go", "x"))
	e.review(t, "leak:l1", aireview.LikelyFalsePositive, 0.99)
	rule.Enabled = true
	_, _, _ = e.mem.UpdateAIWaiveRule(e.ctx, rule)
	e.w.RunOnce(e.ctx)
	if ovs := e.overrides(t, "leak:l1"); len(ovs) != 0 {
		t.Errorf("enabling a rule waived a reviewed finding: %+v", ovs)
	}
}

// Deleting an automatic waiver brings the finding back for good: a later
// review does not waive it again. The same after a human un-waived it.
func TestAutoWaive_UndoneForGood(t *testing.T) {
	e, _, _ := newWaiveEnv(t, 20)
	e.add(t, "refs/heads/main", secretFinding("fp1", "l1", verdict.SeverityHigh, "test/a_test.go", "x"))
	e.review(t, "leak:l1", aireview.LikelyFalsePositive, 0.99)
	ovs := e.overrides(t, "leak:l1")
	if len(ovs) != 1 {
		t.Fatalf("overrides = %+v", ovs)
	}
	if ok, _ := e.mem.DeleteOverride(e.ctx, e.repo, ovs[0].ID); !ok {
		t.Fatal("delete")
	}
	e.review(t, "leak:l1", aireview.LikelyFalsePositive, 0.99)
	if ovs := e.overrides(t, "leak:l1"); len(ovs) != 0 {
		t.Errorf("waived again after a human un-waived it: %+v", ovs)
	}

	e.add(t, "refs/heads/main", secretFinding("fp2", "l2", verdict.SeverityHigh, "test/b_test.go", "x"))
	h, _ := e.mem.PutOverride(e.ctx, e.repo, "", "leak:l2", "human", "rita")
	_, _ = e.mem.DeleteOverride(e.ctx, e.repo, h.ID)
	e.review(t, "leak:l2", aireview.LikelyFalsePositive, 0.99)
	if ovs := e.overrides(t, "leak:l2"); len(ovs) != 0 {
		t.Errorf("waived a leak a human un-waived: %+v", ovs)
	}
}

// A confirmed secret is never reviewed, so never waived.
func TestAutoWaive_NeverConfirmed(t *testing.T) {
	e, _, _ := newWaiveEnv(t, 20)
	e.add(t, "refs/heads/main", secretFinding("fp1", "l1", verdict.SeverityHigh, "test/a_test.go", "x"))
	if err := e.w.Request(e.ctx, e.repo, "leak:l1"); err != nil {
		t.Fatal(err)
	}
	_, _ = e.mem.PutAck(e.ctx, e.repo, "leak:l1", "real", "rita")
	e.model.reply = answer(aireview.LikelyFalsePositive, 0.99)
	e.w.RunOnce(e.ctx)
	if ovs := e.overrides(t, "leak:l1"); len(ovs) != 0 {
		t.Errorf("waived a confirmed secret: %+v", ovs)
	}
	if err := e.w.Request(e.ctx, e.repo, "leak:l1"); !errors.Is(err, aireview.ErrNotOpen) {
		t.Errorf("request for a confirmed secret: %v", err)
	}
}

func TestNormalizeRule(t *testing.T) {
	ok, err := aireview.NormalizeRule(aireview.WaiveRule{Name: " f ", RuleIDs: []string{"generic-api-key", " generic-api-key", ""},
		PathClasses: []string{"Test", "docs"}})
	if err != nil || ok.Name != "f" || len(ok.RuleIDs) != 1 || ok.PathClasses[0] != "test" ||
		ok.MinConfidence != aireview.DefaultMinConfidence || ok.DailyLimit != aireview.DefaultDailyLimit || ok.Enabled {
		t.Fatalf("normalized = %+v %v", ok, err)
	}
	for name, r := range map[string]aireview.WaiveRule{
		"no name":         {RuleIDs: []string{"x"}, PathClasses: []string{"test"}},
		"no rule ids":     {Name: "n", PathClasses: []string{"test"}},
		"wildcard":        {Name: "n", RuleIDs: []string{"*"}, PathClasses: []string{"test"}},
		"glob":            {Name: "n", RuleIDs: []string{"generic-*"}, PathClasses: []string{"test"}},
		"no path classes": {Name: "n", RuleIDs: []string{"x"}},
		"bad path class":  {Name: "n", RuleIDs: []string{"x"}, PathClasses: []string{"all"}},
		"confidence low":  {Name: "n", RuleIDs: []string{"x"}, PathClasses: []string{"test"}, MinConfidence: 0.79},
		"confidence high": {Name: "n", RuleIDs: []string{"x"}, PathClasses: []string{"test"}, MinConfidence: 1.01},
		"limit negative":  {Name: "n", RuleIDs: []string{"x"}, PathClasses: []string{"test"}, DailyLimit: -1},
		"limit huge":      {Name: "n", RuleIDs: []string{"x"}, PathClasses: []string{"test"}, DailyLimit: 1001},
	} {
		if _, err := aireview.NormalizeRule(r); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
