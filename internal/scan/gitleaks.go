package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/pathclass"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// Gitleaks is the secret scanner (spec §8.1): it walks git history and reports a
// finding per leaked secret, each stamped with the Commit it lives on and a
// stable Fingerprint (used to key overrides, §8.1). A hit is HIGH and
// auto-quarantines (§6.6), unless tulli's noise rules (#57) make it a LOW
// placeholder or a MEDIUM hit in docs, examples or tests.
type Gitleaks struct {
	// runFn executes gitleaks over scope and returns its JSON report. Injectable
	// so the parser and worker are tested without the binary (absent in dev).
	runFn func(ctx context.Context, scope ScanScope) ([]byte, error)
	// blobFn reads a file at a commit, for the masked snippet. nil = no
	// snippets (tests that don't care).
	blobFn BlobReader
	// leakKey keys the leak ID (spec §6.6). nil = no leak IDs.
	leakKey []byte
	// rules returns the noise rules in force (#57), read at each scan. nil =
	// none: every hit is HIGH.
	rules func() NoiseRules
}

// NoiseRules are tulli's own rules over gitleaks' report (spec §6.6, #57).
type NoiseRules struct {
	// Placeholders: a secret containing one of these words (lower case) is
	// a placeholder: LOW, never blocks, not in the triage queue.
	Placeholders []string
	// DowngradePaths: path classes (internal/pathclass) whose hits are
	// MEDIUM: no auto-quarantine, but triage.
	DowngradePaths []string
}

// Classify decides a secret hit's severity and why (verdict.Finding.Noise).
// The placeholder rule goes first: it judges the secret itself, which
// upstream cannot change without changing the key.
func (r NoiseRules) Classify(secret, file string) (severity, noise string) {
	low := strings.ToLower(secret)
	for _, w := range r.Placeholders {
		if w != "" && strings.Contains(low, w) {
			return verdict.SeverityLow, "placeholder:" + w
		}
	}
	if c := pathclass.Of(file); c != pathclass.Code && slices.Contains(r.DowngradePaths, c) {
		return verdict.SeverityMedium, "path:" + c
	}
	return verdict.SeverityHigh, ""
}

// WithNoiseRules sets where the noise rules come from (the runtime
// settings, read at each scan so a change applies to the next one).
func (g *Gitleaks) WithNoiseRules(rules func() NoiseRules) *Gitleaks {
	g.rules = rules
	return g
}

// WithLeakKey sets the key for leak IDs (LoadOrCreateLeakKey).
func (g *Gitleaks) WithLeakKey(key []byte) *Gitleaks {
	g.leakKey = key
	return g
}

func NewGitleaks() *Gitleaks { return &Gitleaks{runFn: runGitleaks, blobFn: gitBlob} }

func (g *Gitleaks) Name() string { return "gitleaks" }

func (g *Gitleaks) Descriptor() Descriptor {
	return Descriptor{Attribution: Commit, Lane: Fast, Triggers: []Trigger{OnUpdate, Manual}}
}

func (g *Gitleaks) Scan(ctx context.Context, scope ScanScope) (ScanResult, error) {
	out, err := g.runFn(ctx, scope)
	if err != nil {
		return ScanResult{}, err
	}
	rows, err := parseGitleaksRows(out)
	if err != nil {
		return ScanResult{}, err
	}
	res := findingsOf(rows)
	var rules NoiseRules
	if g.rules != nil {
		rules = g.rules()
	}
	// The masked snippet is built here, while the report (which holds the
	// secret) is in memory; only the masked text is kept (spec §6.6). The
	// noise rules look at the secret too, for the same reason.
	for i, r := range rows {
		res.Findings[i].Severity, res.Findings[i].Noise = rules.Classify(r.Secret, r.File)
		res.Findings[i].Shape = aireview.ShapeJSON(r.Secret)
		if g.blobFn != nil {
			res.Findings[i].Snippet = buildSnippet(ctx, g.blobFn, scope.RepoPath, r)
		}
		res.Findings[i].LeakID = LeakID(g.leakKey, r.Secret)
	}
	return res, nil
}

// gitleaksReport is the subset of gitleaks' JSON report we consume.
type gitleaksReport struct {
	Description string `json:"Description"`
	StartLine   int    `json:"StartLine"`
	File        string `json:"File"`
	Commit      string `json:"Commit"`
	RuleID      string `json:"RuleID"`
	Fingerprint string `json:"Fingerprint"`
	EndLine     int    `json:"EndLine"`
	Secret      string `json:"Secret"` // never stored; only used to mask the snippet
	Match       string `json:"Match"`
}

func parseGitleaks(data []byte) (ScanResult, error) {
	rows, err := parseGitleaksRows(data)
	if err != nil {
		return ScanResult{}, err
	}
	return findingsOf(rows), nil
}

func parseGitleaksRows(data []byte) ([]gitleaksReport, error) {
	if len(data) == 0 {
		return nil, nil // no report file / empty = no leaks
	}
	var rows []gitleaksReport
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("parse gitleaks report: %w", err)
	}
	return rows, nil
}

func findingsOf(rows []gitleaksReport) ScanResult {
	res := ScanResult{Findings: make([]verdict.Finding, 0, len(rows))}
	for _, r := range rows {
		res.Findings = append(res.Findings, verdict.Finding{
			Scanner:     "gitleaks",
			Severity:    verdict.SeverityHigh, // every secret is HIGH (§6.6)
			RuleID:      r.RuleID,
			FilePath:    r.File,
			Line:        r.StartLine,
			Commit:      r.Commit,
			Fingerprint: r.Fingerprint,
			Description: r.Description,
		})
	}
	return res
}

// runGitleaks is the production runner. gitleaks exits 1 when it finds leaks
// (expected, not an error); any other non-zero is a real failure. The report is
// written to a temp file and read back.
func runGitleaks(ctx context.Context, scope ScanScope) ([]byte, error) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		return nil, fmt.Errorf("gitleaks not installed: %w", err)
	}
	report, err := os.CreateTemp("", "gitleaks-*.json")
	if err != nil {
		return nil, err
	}
	report.Close()
	defer os.Remove(report.Name())

	// --ignore-gitleaks-allow: an inline "gitleaks:allow" comment is written
	// by whoever commits the secret, i.e. upstream; it must not hide a secret
	// from tulli (#57). Waivers are tulli's, made by a reviewer. (An upstream
	// .gitleaks.toml is not read: a bare mirror has no worktree.)
	args := []string{"detect", "--source", scope.RepoPath, "--no-banner", "--ignore-gitleaks-allow",
		"--report-format", "json", "--report-path", report.Name()}
	if scope.Range != "" {
		args = append(args, "--log-opts", scope.Range)
	} else {
		args = append(args, "--log-opts", "--all") // whole in-window history (§8.3 floor deferred)
	}
	cmd := exec.CommandContext(ctx, "gitleaks", args...)
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 { // 1 = leaks found (fine)
			return nil, fmt.Errorf("gitleaks: %w", err)
		}
	}
	return os.ReadFile(report.Name())
}
