package scan

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/verdict"
)

// A representative gitleaks JSON report (the fields we consume).
const gitleaksJSON = `[
  {
    "Description": "AWS Access Key",
    "StartLine": 3,
    "EndLine": 3,
    "File": "config/prod.yml",
    "Commit": "deadbeefcafe0000000000000000000000000000",
    "RuleID": "aws-access-token",
    "Fingerprint": "deadbeef:config/prod.yml:aws-access-token:3"
  }
]`

func TestParseGitleaks(t *testing.T) {
	res, err := parseGitleaks([]byte(gitleaksJSON))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(res.Findings))
	}
	f := res.Findings[0]
	if f.Scanner != "gitleaks" || f.Severity != verdict.SeverityHigh {
		t.Errorf("scanner/severity = %q/%q, want gitleaks/HIGH", f.Scanner, f.Severity)
	}
	if f.RuleID != "aws-access-token" || f.Commit != "deadbeefcafe0000000000000000000000000000" {
		t.Errorf("rule/commit = %q/%q", f.RuleID, f.Commit)
	}
	if f.Fingerprint == "" || f.FilePath != "config/prod.yml" || f.Line != 3 {
		t.Errorf("fingerprint/file/line = %q/%q/%d", f.Fingerprint, f.FilePath, f.Line)
	}
}

func TestParseGitleaks_EmptyIsClean(t *testing.T) {
	for _, in := range [][]byte{nil, []byte(""), []byte("[]")} {
		res, err := parseGitleaks(in)
		if err != nil || len(res.Findings) != 0 {
			t.Errorf("parseGitleaks(%q) = %+v, %v; want no findings", in, res, err)
		}
	}
}

func TestGitleaks_ScanUsesInjectedRunner(t *testing.T) {
	g := &Gitleaks{runFn: func(_ context.Context, sc ScanScope) ([]byte, error) {
		if sc.RepoPath != "/m/x.git" {
			t.Errorf("scope repo = %q", sc.RepoPath)
		}
		return []byte(gitleaksJSON), nil
	}}
	res, err := g.Scan(context.Background(), ScanScope{RepoPath: "/m/x.git"})
	if err != nil || len(res.Findings) != 1 {
		t.Fatalf("scan = %+v, %v", res, err)
	}
	if g.Name() != "gitleaks" || g.Descriptor().Lane != Fast {
		t.Errorf("descriptor: name=%q lane=%v", g.Name(), g.Descriptor().Lane)
	}
}

// The noise rules (spec §6.6, #57): placeholder words make a hit LOW
// (judged first, on the secret itself), configured path classes MEDIUM,
// code never; no rules leave every hit HIGH.
func TestNoiseRules_Classify(t *testing.T) {
	r := NoiseRules{Placeholders: []string{"example", "${"}, DowngradePaths: []string{"docs", "test"}}
	for _, tc := range []struct{ secret, file, sev, noise string }{
		{"AKIAIOSFODNN7EXAMPLE", "src/aws.go", "LOW", "placeholder:example"},
		{"${API_TOKEN}", "deploy.yml", "LOW", "placeholder:${"},
		{"sk_live_ExAmPlE123", "docs/x.md", "LOW", "placeholder:example"}, // placeholder beats path
		{"AKIAZ7X4QF2NLW8RTV3D", "docs/setup.md", "MEDIUM", "path:docs"},
		{"AKIAZ7X4QF2NLW8RTV3D", "pkg/auth_test.go", "MEDIUM", "path:test"},
		{"AKIAZ7X4QF2NLW8RTV3D", "examples/main.go", "HIGH", ""}, // example not configured
		{"AKIAZ7X4QF2NLW8RTV3D", "src/main.go", "HIGH", ""},
		{"AKIAZ7X4QF2NLW8RTV3D", "vendor/x/docs/a.md", "HIGH", ""}, // vendor wins, not configured
	} {
		sev, noise := r.Classify(tc.secret, tc.file)
		if sev != tc.sev || noise != tc.noise {
			t.Errorf("Classify(%q, %q) = %s %q, want %s %q", tc.secret, tc.file, sev, noise, tc.sev, tc.noise)
		}
	}
	if sev, noise := (NoiseRules{}).Classify("AKIAIOSFODNN7EXAMPLE", "docs/a.md"); sev != "HIGH" || noise != "" {
		t.Errorf("no rules = %s %q, want HIGH", sev, noise)
	}
	// Code cannot be downgraded, even if someone smuggles it into the list.
	if sev, _ := (NoiseRules{DowngradePaths: []string{"code"}}).Classify("k", "src/a.go"); sev != "HIGH" {
		t.Errorf("code downgraded: %s", sev)
	}
}

// Scan applies the rules read at scan time, and never stores the secret.
func TestGitleaks_ScanAppliesNoiseRules(t *testing.T) {
	report := `[
	 {"RuleID":"generic-api-key","File":"README.md","Commit":"c1","Fingerprint":"c1:README.md:generic-api-key:3","Secret":"your-api-key-here","StartLine":3},
	 {"RuleID":"aws-access-token","File":"docs/setup.md","Commit":"c2","Fingerprint":"c2:docs/setup.md:aws-access-token:1","Secret":"AKIAZ7X4QF2NLW8RTV3D","StartLine":1},
	 {"RuleID":"aws-access-token","File":"src/main.go","Commit":"c3","Fingerprint":"c3:src/main.go:aws-access-token:9","Secret":"AKIAQ3W8RT5YU2IO7PLK","StartLine":9}]`
	rules := NoiseRules{Placeholders: []string{"your"}, DowngradePaths: []string{"docs"}}
	g := (&Gitleaks{runFn: func(context.Context, ScanScope) ([]byte, error) { return []byte(report), nil }}).
		WithNoiseRules(func() NoiseRules { return rules })
	res, err := g.Scan(context.Background(), ScanScope{RepoPath: "/m/x.git"})
	if err != nil || len(res.Findings) != 3 {
		t.Fatalf("scan = %+v %v", res, err)
	}
	want := [][2]string{{"LOW", "placeholder:your"}, {"MEDIUM", "path:docs"}, {"HIGH", ""}}
	for i, f := range res.Findings {
		if f.Severity != want[i][0] || f.Noise != want[i][1] {
			t.Errorf("%s: %s %q, want %v", f.FilePath, f.Severity, f.Noise, want[i])
		}
		if strings.Contains(fmt.Sprintf("%+v", f), "AKIA") {
			t.Errorf("secret stored in %+v", f)
		}
	}
	// A change of the settings applies to the next scan.
	rules = NoiseRules{}
	res, _ = g.Scan(context.Background(), ScanScope{RepoPath: "/m/x.git"})
	if res.Findings[0].Severity != "HIGH" || res.Findings[1].Severity != "HIGH" {
		t.Errorf("rules read once, not per scan: %+v", res.Findings)
	}
}
