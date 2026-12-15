// Package verdict holds the blocking-set rule (spec §6.7/§11.4) and the recompute
// that turns raw findings + overrides into a per-(repo,ref) decision. The rule is
// pure; Recompute wires it to the store. This is the single source of the
// enforcement logic — the scan worker and (later) the web API both call it, so
// there is one place the rules live regardless of who writes the DB.
package verdict

import (
	"context"
	"sort"
)

// Decisions written to the verdicts table (spec §9 CHECK).
const (
	DecisionClean       = "CLEAN"
	DecisionQuarantined = "QUARANTINED"
	DecisionOverridden  = "OVERRIDDEN"
)

// Severity levels (spec §9 CHECK). Only HIGH actuates an auto-quarantine (§6.6).
const (
	SeverityLow    = "LOW"
	SeverityMedium = "MEDIUM"
	SeverityHigh   = "HIGH"
)

// Finding is one scanner hit, attributed to a commit and (post-attribution) a ref.
type Finding struct {
	Scanner     string
	Severity    string
	RuleID      string
	FilePath    string
	Line        int
	Commit      string
	Fingerprint string
	Description string
	// Snippet is a few lines around a secret finding with the secret masked
	// (built at scan time; the secret itself is never stored). "" = none.
	Snippet string
	// LeakID identifies the secret itself across commits and refs: a keyed
	// hash, never the secret (spec §6.6). "" = unknown.
	LeakID string
	// Noise says why a secret finding is below HIGH (spec §6.6, #57):
	// "placeholder:<word>" (LOW) or "path:<class>" (MEDIUM). "" = no rule.
	Noise string
	// Shape describes the secret without revealing it (length, character
	// classes, entropy; JSON, spec §6.8). "" = unknown.
	Shape string
}

// RefFinding is a finding attributed to a ref, as written by a full rescan.
type RefFinding struct {
	Ref string
	Finding
}

// LeakOverridePrefix marks an override keyed by a leak instead of a finding
// fingerprint (spec §6.6). gitleaks fingerprints start with a commit SHA, so
// the namespaces cannot collide.
const LeakOverridePrefix = "leak:"

// LeakOverrideKey is the override key that waives every finding of a leak.
func LeakOverrideKey(leakID string) string { return LeakOverridePrefix + leakID }

// Waived reports whether f is covered by the overridden keys: its own
// fingerprint, or its leak.
func Waived(f Finding, overridden map[string]bool) bool {
	return overridden[f.Fingerprint] || (f.LeakID != "" && overridden[LeakOverrideKey(f.LeakID)])
}

// ManualBlock is a human quarantine decision that is not derived from any
// finding (spec §6.6 / verdict-provenance Option B): the repo-wide "toxic" block
// or a human blocking a ref the scanners deem clean. It is an INPUT to Resolve,
// stored in the manual_blocks table, and joins the blocking set as an element no
// fingerprint override can clear (§11.4). Active is the latest recorded state
// (a lift sets it false); Reason is the human's rationale.
type ManualBlock struct {
	Active bool
	Reason string
}

// Resolve applies the blocking set (spec §6.7): a ref is QUARANTINED iff some
// HIGH finding on it is still applicable AND not waived by an override, OR a
// human has manually blocked it; otherwise CLEAN. Overrides are keyed by the
// stable gitleaks Fingerprint (§8.1). Returns the decision and a short human
// reason for the block message.
func Resolve(findings []Finding, overridden map[string]bool, block ManualBlock) (decision, reason string) {
	return ResolveConfirmed(findings, overridden, nil, block)
}

// Confirmed reports whether a reviewer confirmed f as a real secret, by its
// fingerprint or its leak (an acknowledgement, keyed like an override).
func Confirmed(f Finding, confirmed map[string]bool) bool {
	return confirmed[f.Fingerprint] || (f.LeakID != "" && confirmed[LeakOverrideKey(f.LeakID)])
}

// ResolveConfirmed is Resolve with the reviewers' confirmations (#57): a
// secret below HIGH (a placeholder or a hit in docs/tests, spec §6.6) blocks
// like a HIGH one once a reviewer confirmed it is real. A waiver still wins.
func ResolveConfirmed(findings []Finding, overridden, confirmed map[string]bool, block ManualBlock) (decision, reason string) {
	// A manual block is an element of the blocking set that no fingerprint
	// override can clear; the human's reason leads the message.
	if block.Active {
		if block.Reason != "" {
			return DecisionQuarantined, block.Reason
		}
		return DecisionQuarantined, "manually quarantined"
	}

	high, confirmedN := 0, 0
	for _, f := range findings {
		if Waived(f, overridden) {
			continue // waived by an override (VEX, §8.6), by fingerprint or by leak
		}
		switch {
		case f.Severity == SeverityHigh:
			high++
		case Confirmed(f, confirmed):
			confirmedN++ // below HIGH (§6.6, #57), blocks once a reviewer confirmed it
		}
	}
	if high+confirmedN == 0 {
		return DecisionClean, ""
	}
	if confirmedN == 0 {
		return DecisionQuarantined, secretsReason(high, findings)
	}
	reason = plural(confirmedN, "confirmed secret")
	if high > 0 {
		reason = plural(high, "HIGH secret") + ", " + reason
	}
	return DecisionQuarantined, reason + " (" + scannerOf(findings) + ")"
}

func secretsReason(n int, findings []Finding) string {
	return plural(n, "HIGH secret") + " (" + scannerOf(findings) + ")"
}

func scannerOf(findings []Finding) string {
	for _, f := range findings {
		if f.Scanner != "" {
			return f.Scanner
		}
	}
	return "scanner"
}

func plural(n int, unit string) string {
	s := itoa(n) + " " + unit
	if n != 1 {
		s += "s"
	}
	return s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// Store is the narrow persistence seam Recompute needs. Both internal/store.Mem
// and internal/store/pg satisfy it. Findings/overrides are pre-attributed to the
// ref (migration 00002), so these are plain reads.
type Store interface {
	FindingsForRef(ctx context.Context, repoID int64, ref string) ([]Finding, error)
	OverriddenFingerprints(ctx context.Context, repoID int64, ref string) ([]string, error)
	// ConfirmedKeys lists the repo's acknowledgement keys (a fingerprint or
	// "leak:<id>"): secrets a reviewer confirmed as real.
	ConfirmedKeys(ctx context.Context, repoID int64) ([]string, error)
	AffectedRefs(ctx context.Context, repoID int64) ([]string, error)
	// ActiveManualBlock reports the latest human block state for (repo, ref) —
	// ref "" is the repo-wide block. (false, "") when none.
	ActiveManualBlock(ctx context.Context, repoID int64, ref string) (active bool, reason string, err error)
	// ManualBlockRefs lists every ref (incl. "" for repo-wide) that has any
	// manual-block row, so recompute revisits a just-lifted ref to clear its
	// stale verdict — the mirror of AffectedRefs for the human-intent input.
	ManualBlockRefs(ctx context.Context, repoID int64) ([]string, error)
	CurrentDecision(ctx context.Context, repoID int64, ref string) (string, error)
	InsertVerdict(ctx context.Context, repoID int64, ref, decision, reason string) error
}

// RecomputeRef re-derives the current verdict for one (repo, ref) from its stored
// findings and overrides, and writes it **only if it changed** — so it is safe to
// call repeatedly from the scan worker and the periodic reconcile sweep without
// growing the append-only verdicts table. Returns the current decision.
func RecomputeRef(ctx context.Context, s Store, repoID int64, ref string) (string, error) {
	findings, err := s.FindingsForRef(ctx, repoID, ref)
	if err != nil {
		return "", err
	}
	ov, err := s.OverriddenFingerprints(ctx, repoID, ref)
	if err != nil {
		return "", err
	}
	set := make(map[string]bool, len(ov))
	for _, fp := range ov {
		set[fp] = true
	}
	keys, err := s.ConfirmedKeys(ctx, repoID)
	if err != nil {
		return "", err
	}
	confirmed := make(map[string]bool, len(keys))
	for _, k := range keys {
		confirmed[k] = true
	}
	active, breason, err := s.ActiveManualBlock(ctx, repoID, ref)
	if err != nil {
		return "", err
	}
	decision, reason := ResolveConfirmed(findings, set, confirmed, ManualBlock{Active: active, Reason: breason})
	return decision, writeIfChanged(ctx, s, repoID, ref, decision, reason)
}

// RecomputeRepo recomputes the verdict for every ref that could be blocked: those
// with findings (the demand set the scan produced) and those with a manual block,
// plus the repo-wide "" baseline (so a repo-wide block materialises and a
// scanned-clean repo reads as CLEAN, spec §12 step 1). Revisiting manual-block
// refs even after a lift is what clears a stale QUARANTINED when a human unblocks.
func RecomputeRepo(ctx context.Context, s Store, repoID int64) error {
	refSet := map[string]struct{}{"": {}} // always compute the repo-wide baseline
	findingRefs, err := s.AffectedRefs(ctx, repoID)
	if err != nil {
		return err
	}
	for _, r := range findingRefs {
		refSet[r] = struct{}{}
	}
	blockRefs, err := s.ManualBlockRefs(ctx, repoID)
	if err != nil {
		return err
	}
	for _, r := range blockRefs {
		refSet[r] = struct{}{}
	}

	refs := make([]string, 0, len(refSet))
	for r := range refSet {
		refs = append(refs, r)
	}
	sort.Strings(refs) // deterministic order for tests/reconcile
	for _, ref := range refs {
		if _, err := RecomputeRef(ctx, s, repoID, ref); err != nil {
			return err
		}
	}
	return nil
}

// writeIfChanged inserts a verdict row only when the decision differs from the
// current one, keeping the periodic sweep from bloating the verdicts table.
func writeIfChanged(ctx context.Context, s Store, repoID int64, ref, decision, reason string) error {
	cur, err := s.CurrentDecision(ctx, repoID, ref)
	if err != nil {
		return err
	}
	if cur == decision {
		return nil
	}
	return s.InsertVerdict(ctx, repoID, ref, decision, reason)
}
