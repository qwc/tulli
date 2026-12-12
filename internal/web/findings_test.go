package web

import (
	"reflect"
	"testing"
)

const sha = "0123456789abcdef0123456789abcdef01234567"

func TestSourceURL(t *testing.T) {
	for _, c := range []struct {
		up, file string
		line     int
		want     string
	}{
		{"https://github.com/acme/widget.git", "src/a b.py", 7, "https://github.com/acme/widget/blob/" + sha + "/src/a%20b.py#L7"},
		{"https://github.com/acme/widget", "x", 0, "https://github.com/acme/widget/blob/" + sha + "/x"},
		{"https://gitlab.com/g/sub/proj.git", "a.go", 3, "https://gitlab.com/g/sub/proj/-/blob/" + sha + "/a.go#L3"},
		{"https://codeberg.org/o/r", "a.go", 3, "https://codeberg.org/o/r/src/commit/" + sha + "/a.go#L3"},
		{"https://git.mmo.to/o/r.git", "a.go", 3, "https://git.mmo.to/o/r/src/commit/" + sha + "/a.go#L3"},
		{"https://bitbucket.org/o/r", "a.go", 3, "https://bitbucket.org/o/r/src/" + sha + "/a.go#lines-3"},
		{"https://unknown.example/o/r", "a.go", 3, ""},
		{"file:///fixtures/r", "a.go", 3, ""},
		{"ssh://git@github.com/o/r", "a.go", 3, ""},
		{"https://user:pw@github.com/o/r", "a.go", 3, ""},
		{"https://github.com/onlyowner", "a.go", 3, ""},
		{"https://github.com/o/r", "../../evil", 3, ""},
		{"https://github.com/o/r", "a//b", 3, ""},
		{"https://github.com/o/r", "a?b#c", 1, "https://github.com/o/r/blob/" + sha + "/a%3Fb%23c#L1"},
	} {
		if got := sourceURL(c.up, sha, c.file, c.line); got != c.want {
			t.Errorf("sourceURL(%q, %q) = %q, want %q", c.up, c.file, got, c.want)
		}
	}
	if got := sourceURL("https://github.com/o/r", "main", "a", 1); got != "" {
		t.Errorf("non-SHA commit linked: %q", got)
	}
}

// A secret reachable from several refs is one group; the waived state and
// the order (open, worst first) follow.
func TestGroupFindings(t *testing.T) {
	fs := []findingView{
		{Ref: "refs/heads/main", Scanner: "gitleaks", Severity: "HIGH", RuleID: "aws", FilePath: "b.py", Line: 2, Fingerprint: "fp1", Snippet: "s1"},
		{Ref: "refs/tags/v1", Scanner: "gitleaks", Severity: "HIGH", RuleID: "aws", FilePath: "b.py", Line: 2, Fingerprint: "fp1", Snippet: "s1"},
		{Ref: "refs/heads/dev", Scanner: "gitleaks", Severity: "HIGH", RuleID: "aws", FilePath: "b.py", Line: 2, Fingerprint: "fp1", Waived: true, WaiverReason: "dev only"},
		{Ref: "refs/heads/main", Scanner: "gitleaks", Severity: "HIGH", RuleID: "gh", FilePath: "a.md", Line: 9, Fingerprint: "fp2", Waived: true, WaiverRepoWide: true, WaiverReason: "doc example", WaivedBy: "ann"},
		{Ref: "refs/heads/main", Scanner: "other", Severity: "LOW", RuleID: "r", FilePath: "c", Fingerprint: "fp3"},
	}
	gs := groupFindings(fs, "https://github.com/o/r", "")
	if len(gs) != 3 {
		t.Fatalf("%d groups, want 3: %+v", len(gs), gs)
	}
	if gs[0].Fingerprint != "fp1" || gs[1].Fingerprint != "fp3" || gs[2].Fingerprint != "fp2" {
		t.Errorf("order = %s %s %s, want fp1 (open HIGH), fp3 (open LOW), fp2 (waived)", gs[0].Fingerprint, gs[1].Fingerprint, gs[2].Fingerprint)
	}
	g := gs[0]
	if len(g.Refs) != 3 || g.Waived || g.Refs[0].Ref != "refs/heads/dev" || !g.Refs[0].Waived {
		t.Errorf("fp1 = %+v", g)
	}
	if got := g.OpenRefs(); !reflect.DeepEqual(got, []string{"refs/heads/main", "refs/tags/v1"}) {
		t.Errorf("open refs = %v", got)
	}
	if !gs[2].Waived || gs[2].RepoWaiver == nil || gs[2].RepoWaiver.WaiverReason != "doc example" {
		t.Errorf("fp2 = %+v", gs[2])
	}
}

func TestPurlPackage(t *testing.T) {
	for in, want := range map[string][2]string{
		"pkg:npm/lodash@4.17.20":              {"pkg:npm/lodash", "4.17.20"},
		"pkg:npm/%40babel/core@7.0.0":         {"pkg:npm/%40babel/core", "7.0.0"},
		"pkg:npm/@babel/core@7.0.0":           {"pkg:npm/@babel/core", "7.0.0"},
		"pkg:maven/org.x/y@1.2?type=jar":      {"pkg:maven/org.x/y", "1.2"},
		"pkg:golang/golang.org/x/net":         {"pkg:golang/golang.org/x/net", ""},
		"pkg:deb/debian/openssl@3.0.11-1#sub": {"pkg:deb/debian/openssl", "3.0.11-1"},
	} {
		p, v := purlPackage(in)
		if p != want[0] || v != want[1] {
			t.Errorf("purlPackage(%q) = %q, %q; want %q", in, p, v, want)
		}
	}
}

func TestGroupVulns(t *testing.T) {
	vs := []vulnView{
		{Ref: "refs/heads/main", PURL: "pkg:npm/lodash@4.17.20", SourceID: "CVE-2021-23337", Severity: "HIGH", FixedVersion: "4.17.21", TriageStatus: "PENDING", TriageID: 1},
		{Ref: "refs/tags/v1", PURL: "pkg:npm/lodash@4.17.19", SourceID: "CVE-2021-23337", Severity: "HIGH", FixedVersion: "4.17.21", TriageStatus: "ACCEPTED", TriageID: 2},
		{Ref: "refs/heads/main", PURL: "pkg:npm/lodash@4.17.20", SourceID: "CVE-2020-28500", Severity: "MEDIUM", FixedVersion: "4.17.21", TriageStatus: "PENDING", TriageID: 3},
		{Ref: "refs/heads/main", PURL: "pkg:npm/minimist@1.2.0", SourceID: "CVE-2021-44906", Severity: "CRITICAL", FixedVersion: "1.2.6", TriageStatus: "PENDING", TriageID: 4},
		{Ref: "refs/heads/main", PURL: "pkg:npm/x@1", SourceID: "GHSA-aaaa", Severity: "", TriageStatus: "PENDING", TriageID: 5},
	}
	pkgs, summary := groupVulns(vs)
	if len(pkgs) != 3 || pkgs[0].Package != "pkg:npm/minimist" || pkgs[1].Package != "pkg:npm/lodash" || pkgs[2].Package != "pkg:npm/x" {
		t.Fatalf("packages = %+v", pkgs)
	}
	l := pkgs[1]
	if l.Worst != "HIGH" || !reflect.DeepEqual(l.Versions, []string{"4.17.19", "4.17.20"}) || !reflect.DeepEqual(l.Fixed, []string{"4.17.21"}) || l.Pending != 2 {
		t.Errorf("lodash = %+v", l)
	}
	if len(l.Advisories) != 2 || l.Advisories[0].SourceID != "CVE-2021-23337" || len(l.Advisories[0].Refs) != 2 {
		t.Errorf("lodash advisories = %+v", l.Advisories)
	}
	want := []severityCount{{"CRITICAL", 1}, {"HIGH", 1}, {"MEDIUM", 1}, {"UNKNOWN", 1}}
	if !reflect.DeepEqual(summary, want) {
		t.Errorf("summary = %v, want %v", summary, want)
	}
}

// One secret copied into two commits/files and reachable from several refs
// is one group; the by-path view lists it under both files.
func TestGroupFindings_ByLeak(t *testing.T) {
	leak := "0123456789abcdef0123456789abcdef"
	fs := []findingView{
		{Ref: "refs/heads/main", Scanner: "gitleaks", Severity: "HIGH", RuleID: "aws", FilePath: "a.py", Line: 3, Commit: sha, Fingerprint: "c1:a", LeakID: leak, Snippet: "s"},
		{Ref: "refs/heads/dev", Scanner: "gitleaks", Severity: "HIGH", RuleID: "aws", FilePath: "a.py", Line: 3, Commit: sha, Fingerprint: "c1:a", LeakID: leak},
		{Ref: "refs/heads/dev", Scanner: "gitleaks", Severity: "HIGH", RuleID: "aws", FilePath: "docs/b.md", Line: 9, Commit: sha, Fingerprint: "c2:b", LeakID: leak},
		{Ref: "refs/heads/main", Scanner: "gitleaks", Severity: "HIGH", RuleID: "gh", FilePath: "a.py", Line: 7, Commit: sha, Fingerprint: "c1:a7", LeakID: "ffffffffffffffffffffffffffffffff"},
	}
	gs := groupFindings(fs, "https://github.com/o/r", "")
	if len(gs) != 2 {
		t.Fatalf("%d groups, want 2 (two secrets): %+v", len(gs), gs)
	}
	g := gs[0]
	if g.LeakID != leak || len(g.Occurrences) != 2 || len(g.Refs) != 2 || g.Fingerprint != "" ||
		!reflect.DeepEqual(g.Paths, []string{"a.py", "docs/b.md"}) || g.Occurrences[1].SourceURL == "" {
		t.Errorf("leak group = %+v", g)
	}
	if !reflect.DeepEqual(g.Occurrences[0].Refs, []string{"refs/heads/dev", "refs/heads/main"}) {
		t.Errorf("occurrence refs = %v", g.Occurrences[0].Refs)
	}
	ps := groupByPath(gs)
	if len(ps) != 2 || ps[0].Path != "a.py" || len(ps[0].Groups) != 2 || ps[1].Path != "docs/b.md" || len(ps[1].Groups) != 1 {
		t.Errorf("by path = %+v", ps)
	}
	hr := hiddenRefReasons([]string{"refs/heads/dev", "refs/heads/main", "refs/heads/manual"}, gs)
	want := []hiddenRef{{"refs/heads/main", 2}, {"refs/heads/dev", 1}, {"refs/heads/manual", 0}}
	if !reflect.DeepEqual(hr, want) {
		t.Errorf("hidden = %+v, want %+v", hr, want)
	}
}

// A ref is waived for a leak only when every finding of it on that ref is.
func TestGroupFindings_PartialWaiverOnRef(t *testing.T) {
	leak := "0123456789abcdef0123456789abcdef"
	gs := groupFindings([]findingView{
		{Ref: "refs/heads/main", Fingerprint: "c1", LeakID: leak, Waived: true, WaiverReason: "x"},
		{Ref: "refs/heads/main", Fingerprint: "c2", LeakID: leak},
	}, "", "")
	if gs[0].Waived || gs[0].Refs[0].Waived {
		t.Errorf("half-waived ref shown as waived: %+v", gs[0])
	}
}
