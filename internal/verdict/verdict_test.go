package verdict

import (
	"context"
	"testing"
)

func TestResolve(t *testing.T) {
	high := Finding{Scanner: "gitleaks", Severity: SeverityHigh, Fingerprint: "fp1"}
	high2 := Finding{Scanner: "gitleaks", Severity: SeverityHigh, Fingerprint: "fp2"}
	low := Finding{Scanner: "gitleaks", Severity: SeverityLow, Fingerprint: "fp3"}

	tests := []struct {
		name       string
		findings   []Finding
		overridden map[string]bool
		want       string
	}{
		{"no findings", nil, nil, DecisionClean},
		{"only low", []Finding{low}, nil, DecisionClean},
		{"one high", []Finding{high}, nil, DecisionQuarantined},
		{"high overridden", []Finding{high}, map[string]bool{"fp1": true}, DecisionClean},
		{"two high one overridden", []Finding{high, high2}, map[string]bool{"fp1": true}, DecisionQuarantined},
		{"two high both overridden", []Finding{high, high2}, map[string]bool{"fp1": true, "fp2": true}, DecisionClean},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, reason := Resolve(tt.findings, tt.overridden, ManualBlock{})
			if got != tt.want {
				t.Errorf("decision = %q, want %q", got, tt.want)
			}
			if got == DecisionQuarantined && reason == "" {
				t.Error("a block must carry a reason")
			}
		})
	}
}

func TestResolveReason(t *testing.T) {
	if _, r := Resolve([]Finding{{Severity: SeverityHigh, Scanner: "gitleaks"}}, nil, ManualBlock{}); r != "1 HIGH secret (gitleaks)" {
		t.Errorf("reason = %q", r)
	}
	two := []Finding{{Severity: SeverityHigh, Scanner: "gitleaks"}, {Severity: SeverityHigh, Scanner: "gitleaks"}}
	if _, r := Resolve(two, nil, ManualBlock{}); r != "2 HIGH secrets (gitleaks)" {
		t.Errorf("reason = %q", r)
	}
}

// A manual block quarantines with the human's reason, even with no findings, and
// even when a fingerprint override would clear all findings (§11.4 guardrail).
func TestResolveManualBlock(t *testing.T) {
	if d, r := Resolve(nil, nil, ManualBlock{Active: true, Reason: "toxic package"}); d != DecisionQuarantined || r != "toxic package" {
		t.Errorf("manual block: decision=%q reason=%q, want QUARANTINED/toxic package", d, r)
	}
	// An override waives the finding, but the manual block still blocks.
	high := Finding{Scanner: "gitleaks", Severity: SeverityHigh, Fingerprint: "fp1"}
	if d, _ := Resolve([]Finding{high}, map[string]bool{"fp1": true}, ManualBlock{Active: true, Reason: "hold"}); d != DecisionQuarantined {
		t.Errorf("override must not lift a manual block; got %q", d)
	}
	// A lifted (inactive) block falls back to the findings-based decision.
	if d, _ := Resolve(nil, nil, ManualBlock{Active: false, Reason: "was blocked"}); d != DecisionClean {
		t.Errorf("lifted block with no findings should be CLEAN; got %q", d)
	}
}

// fakeStore is an in-memory verdict.Store for the recompute tests.
type fakeStore struct {
	findings   map[string][]Finding   // ref -> findings
	overridden map[string][]string    // ref -> fingerprints
	blocks     map[string]ManualBlock // ref -> latest manual-block state
	confirmed  []string               // acknowledgement keys of the repo
	written    []written
}
type written struct {
	ref, decision, reason string
}

func (f *fakeStore) FindingsForRef(_ context.Context, _ int64, ref string) ([]Finding, error) {
	return f.findings[ref], nil
}
func (f *fakeStore) OverriddenFingerprints(_ context.Context, _ int64, ref string) ([]string, error) {
	return f.overridden[ref], nil
}
func (f *fakeStore) ConfirmedKeys(context.Context, int64) ([]string, error) {
	return f.confirmed, nil
}
func (f *fakeStore) AffectedRefs(_ context.Context, _ int64) ([]string, error) {
	refs := make([]string, 0, len(f.findings))
	for r := range f.findings {
		refs = append(refs, r)
	}
	return refs, nil
}
func (f *fakeStore) ActiveManualBlock(_ context.Context, _ int64, ref string) (bool, string, error) {
	b := f.blocks[ref]
	return b.Active, b.Reason, nil
}
func (f *fakeStore) ManualBlockRefs(_ context.Context, _ int64) ([]string, error) {
	refs := make([]string, 0, len(f.blocks))
	for r := range f.blocks {
		refs = append(refs, r)
	}
	return refs, nil
}
func (f *fakeStore) InsertVerdict(_ context.Context, _ int64, ref, decision, reason string) error {
	f.written = append(f.written, written{ref, decision, reason})
	return nil
}
func (f *fakeStore) CurrentDecision(_ context.Context, _ int64, ref string) (string, error) {
	for i := len(f.written) - 1; i >= 0; i-- {
		if f.written[i].ref == ref {
			return f.written[i].decision, nil
		}
	}
	return "", nil
}

func TestRecomputeRef_QuarantineThenOverrideClears(t *testing.T) {
	fs := &fakeStore{
		findings: map[string][]Finding{
			"refs/tags/evil": {{Severity: SeverityHigh, Scanner: "gitleaks", Fingerprint: "fp1"}},
		},
		overridden: map[string][]string{},
	}
	ctx := context.Background()

	// First pass: HIGH secret, no override → QUARANTINED.
	if d, err := RecomputeRef(ctx, fs, 1, "refs/tags/evil"); err != nil || d != DecisionQuarantined {
		t.Fatalf("decision = %q err %v, want QUARANTINED", d, err)
	}

	// Override the fingerprint → recompute → CLEAN (spec §12 step 4).
	fs.overridden["refs/tags/evil"] = []string{"fp1"}
	if d, err := RecomputeRef(ctx, fs, 1, "refs/tags/evil"); err != nil || d != DecisionClean {
		t.Fatalf("after override decision = %q err %v, want CLEAN", d, err)
	}
}

func TestRecomputeRepo_CleanBaselineWhenNoFindings(t *testing.T) {
	fs := &fakeStore{findings: map[string][]Finding{}}
	if err := RecomputeRepo(context.Background(), fs, 1); err != nil {
		t.Fatal(err)
	}
	if len(fs.written) != 1 || fs.written[0].ref != "" || fs.written[0].decision != DecisionClean {
		t.Fatalf("want one repo-wide CLEAN verdict, got %+v", fs.written)
	}
}

// TestRecomputeRepo_ManualBlockSurvivesSweep is the provenance regression: a
// repo-wide human block has NO backing finding, so before Option B the sweep's
// recompute would derive CLEAN and clobber it. It must instead materialise (and
// keep) a repo-wide QUARANTINED with the human reason across repeated sweeps.
func TestRecomputeRepo_ManualBlockSurvivesSweep(t *testing.T) {
	ctx := context.Background()
	fs := &fakeStore{
		findings: map[string][]Finding{}, // no findings at all
		blocks:   map[string]ManualBlock{"": {Active: true, Reason: "toxic — do not use"}},
	}
	// Two sweeps (the second is the one that used to clobber).
	for i := 0; i < 2; i++ {
		if err := RecomputeRepo(ctx, fs, 1); err != nil {
			t.Fatal(err)
		}
	}
	cur, _ := fs.CurrentDecision(ctx, 1, "")
	if cur != DecisionQuarantined {
		t.Fatalf("repo-wide verdict = %q after sweeps, want QUARANTINED (manual block clobbered)", cur)
	}
	// writeIfChanged means exactly one row despite two sweeps, carrying the reason.
	if len(fs.written) != 1 || fs.written[0].reason != "toxic — do not use" {
		t.Fatalf("want one QUARANTINED write with the human reason, got %+v", fs.written)
	}

	// The human lifts the block → next sweep clears it to CLEAN.
	fs.blocks[""] = ManualBlock{Active: false, Reason: "cleared"}
	if err := RecomputeRepo(ctx, fs, 1); err != nil {
		t.Fatal(err)
	}
	if cur, _ := fs.CurrentDecision(ctx, 1, ""); cur != DecisionClean {
		t.Fatalf("after lift, repo-wide verdict = %q, want CLEAN", cur)
	}
}

// A leak waiver (spec §6.6) clears every copy of that secret, under any
// fingerprint, and nothing else: a different secret on the same line blocks.
func TestResolve_LeakWaiver(t *testing.T) {
	copy1 := Finding{Scanner: "gitleaks", Severity: SeverityHigh, Fingerprint: "c1:a.py:aws:3", LeakID: "aaaa"}
	copy2 := Finding{Scanner: "gitleaks", Severity: SeverityHigh, Fingerprint: "c2:b.py:aws:9", LeakID: "aaaa"}
	other := Finding{Scanner: "gitleaks", Severity: SeverityHigh, Fingerprint: "c1:a.py:aws:3x", LeakID: "bbbb"}
	noLeak := Finding{Scanner: "gitleaks", Severity: SeverityHigh, Fingerprint: "c3:c.py:aws:1"}
	ov := map[string]bool{LeakOverrideKey("aaaa"): true}

	if d, _ := Resolve([]Finding{copy1, copy2}, ov, ManualBlock{}); d != DecisionClean {
		t.Errorf("both copies of a waived leak: %q, want CLEAN", d)
	}
	if d, _ := Resolve([]Finding{copy1, other}, ov, ManualBlock{}); d != DecisionQuarantined {
		t.Errorf("a different secret: %q, want QUARANTINED", d)
	}
	if d, _ := Resolve([]Finding{noLeak}, map[string]bool{LeakOverrideKey(""): true}, ManualBlock{}); d != DecisionQuarantined {
		t.Errorf(`an override for leak "" must not clear findings without a leak ID: %q`, d)
	}
	if d, _ := Resolve([]Finding{copy1}, map[string]bool{"aaaa": true}, ManualBlock{}); d != DecisionQuarantined {
		t.Errorf("a fingerprint override equal to the bare leak ID must not clear it: %q", d)
	}
	if d, _ := Resolve([]Finding{copy1}, ov, ManualBlock{Active: true}); d != DecisionQuarantined {
		t.Errorf("a manual block wins over a leak waiver: %q", d)
	}
}

func TestRecomputeRef_LeakWaiverClearsNewCopy(t *testing.T) {
	fs := &fakeStore{
		findings: map[string][]Finding{"refs/heads/b": {
			{Severity: SeverityHigh, Scanner: "gitleaks", Fingerprint: "new-commit:fp", LeakID: "aaaa"},
		}},
		overridden: map[string][]string{"refs/heads/b": {LeakOverrideKey("aaaa")}},
	}
	if d, err := RecomputeRef(context.Background(), fs, 1, "refs/heads/b"); err != nil || d != DecisionClean {
		t.Fatalf("decision = %q %v, want CLEAN (the secret was judged before)", d, err)
	}
}

// Below HIGH (a placeholder, a hit in docs or tests: spec §6.6, #57), a
// secret does not block until a reviewer confirms it, by fingerprint or by
// leak; a waiver still wins.
func TestResolveConfirmed(t *testing.T) {
	med := Finding{Scanner: "gitleaks", Severity: SeverityMedium, Fingerprint: "fpM", LeakID: "leakM", Noise: "path:docs"}
	low := Finding{Scanner: "gitleaks", Severity: SeverityLow, Fingerprint: "fpL", Noise: "placeholder:example"}
	high := Finding{Scanner: "gitleaks", Severity: SeverityHigh, Fingerprint: "fpH"}
	if d, _ := ResolveConfirmed([]Finding{med, low}, nil, nil, ManualBlock{}); d != DecisionClean {
		t.Errorf("unconfirmed MEDIUM/LOW blocked: %s", d)
	}
	for name, conf := range map[string]map[string]bool{
		"by fingerprint": {"fpM": true},
		"by leak":        {LeakOverrideKey("leakM"): true},
	} {
		d, r := ResolveConfirmed([]Finding{med, low}, nil, conf, ManualBlock{})
		if d != DecisionQuarantined || r != "1 confirmed secret (gitleaks)" {
			t.Errorf("%s: %s %q", name, d, r)
		}
	}
	if d, _ := ResolveConfirmed([]Finding{low}, nil, map[string]bool{"fpL": true}, ManualBlock{}); d != DecisionQuarantined {
		t.Error("confirmed placeholder does not block")
	}
	if d, _ := ResolveConfirmed([]Finding{med}, map[string]bool{"fpM": true}, map[string]bool{"fpM": true}, ManualBlock{}); d != DecisionClean {
		t.Error("waiver does not win over a confirmation")
	}
	if _, r := ResolveConfirmed([]Finding{high, med}, nil, map[string]bool{"fpM": true}, ManualBlock{}); r != "1 HIGH secret, 1 confirmed secret (gitleaks)" {
		t.Errorf("mixed reason = %q", r)
	}
	// RecomputeRef reads the confirmations.
	fs := &fakeStore{findings: map[string][]Finding{"refs/heads/main": {med}}, confirmed: []string{"fpM"}}
	if d, err := RecomputeRef(context.Background(), fs, 1, "refs/heads/main"); err != nil || d != DecisionQuarantined {
		t.Errorf("RecomputeRef with a confirmation = %s %v", d, err)
	}
}
