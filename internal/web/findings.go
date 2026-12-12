package web

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Grouped views of the repo page's lists (findings by secret, CVEs by
// package). The flat lists stay in the API; the groups are added next to them.

// findingGroup is one finding (one fingerprint) and every ref that reaches it.
// A secret reachable from 20 branches is one row, not 20.
type findingGroup struct {
	Fingerprint string     `json:"fingerprint"`
	Scanner     string     `json:"scanner"`
	Severity    string     `json:"severity"`
	RuleID      string     `json:"rule_id"`
	Description string     `json:"description,omitempty"`
	FilePath    string     `json:"file_path"`
	Line        int        `json:"line,omitempty"`
	Commit      string     `json:"commit"`
	Snippet     string     `json:"snippet,omitempty"`
	SourceURL   string     `json:"source_url,omitempty"`
	Refs        []groupRef `json:"refs"`
	// Waived is true when every ref is covered by a waiver.
	Waived bool `json:"waived"`
	// RepoWaiver is set when a repo-wide waiver covers the finding.
	RepoWaiver *groupRef `json:"repo_waiver,omitempty"`
}

type groupRef struct {
	Ref          string `json:"ref"`
	Waived       bool   `json:"waived"`
	WaiverReason string `json:"waiver_reason,omitempty"`
	WaivedBy     string `json:"waived_by,omitempty"`
}

// OpenRefs are the refs not yet waived (the per-ref waiver choices).
func (g findingGroup) OpenRefs() []string {
	var out []string
	for _, r := range g.Refs {
		if !r.Waived {
			out = append(out, r.Ref)
		}
	}
	return out
}

// groupFindings folds the per-ref findings into one group per fingerprint.
// Open groups come first, then by severity, file and line.
func groupFindings(fs []findingView, upstream string) []findingGroup {
	idx := map[string]int{}
	var out []findingGroup
	for _, f := range fs {
		key := f.Scanner + "\x00" + f.Fingerprint
		if f.Fingerprint == "" { // nothing to group on
			key += "\x00" + f.Ref + f.RuleID + f.FilePath + f.Commit
		}
		i, ok := idx[key]
		if !ok {
			i = len(out)
			idx[key] = i
			out = append(out, findingGroup{
				Fingerprint: f.Fingerprint, Scanner: f.Scanner, Severity: f.Severity, RuleID: f.RuleID,
				Description: f.Description, FilePath: f.FilePath, Line: f.Line, Commit: f.Commit,
				Snippet: f.Snippet, SourceURL: sourceURL(upstream, f.Commit, f.FilePath, f.Line),
			})
		}
		g := &out[i]
		g.Refs = append(g.Refs, groupRef{Ref: f.Ref, Waived: f.Waived, WaiverReason: f.WaiverReason, WaivedBy: f.WaivedBy})
		if f.Waived && f.WaiverRepoWide && g.RepoWaiver == nil {
			g.RepoWaiver = &groupRef{Waived: true, WaiverReason: f.WaiverReason, WaivedBy: f.WaivedBy}
		}
	}
	for i := range out {
		g := &out[i]
		slices.SortFunc(g.Refs, func(a, b groupRef) int { return cmp.Compare(a.Ref, b.Ref) })
		g.Waived = !slices.ContainsFunc(g.Refs, func(r groupRef) bool { return !r.Waived })
	}
	slices.SortStableFunc(out, func(a, b findingGroup) int {
		if a.Waived != b.Waived {
			if a.Waived {
				return 1
			}
			return -1
		}
		return cmp.Or(
			cmp.Compare(sevRank(b.Severity), sevRank(a.Severity)),
			cmp.Compare(a.FilePath, b.FilePath),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Fingerprint, b.Fingerprint),
		)
	})
	return out
}

// sevRank orders severities, worst highest. Unknown values rank lowest.
func sevRank(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 5
	case "HIGH":
		return 4
	case "MEDIUM", "MODERATE":
		return 3
	case "LOW":
		return 2
	case "UNKNOWN", "":
		return 0
	}
	return 1
}

// sourceURL links a file line at a commit on the upstream forge, for the
// forges whose URL scheme we know; "" otherwise. Only http(s) upstreams.
func sourceURL(upstream, commit, file string, line int) string {
	if commit == "" || file == "" || !isHexSHA(commit) {
		return ""
	}
	u, err := url.Parse(upstream)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return ""
	}
	repoPath := strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git")
	if strings.Count(repoPath, "/") < 1 {
		return ""
	}
	segs := strings.Split(file, "/")
	for i, s := range segs {
		if s == "" || s == "." || s == ".." { // never a link that walks out of the repo
			return ""
		}
		segs[i] = url.PathEscape(s)
	}
	f := strings.Join(segs, "/")
	base := u.Scheme + "://" + u.Host + "/" + repoPath
	host := strings.ToLower(u.Hostname())
	anchor := ""
	switch {
	case host == "github.com":
		if line > 0 {
			anchor = "#L" + strconv.Itoa(line)
		}
		return base + "/blob/" + commit + "/" + f + anchor
	case host == "gitlab.com" || strings.HasPrefix(host, "gitlab."):
		if line > 0 {
			anchor = "#L" + strconv.Itoa(line)
		}
		return base + "/-/blob/" + commit + "/" + f + anchor
	case host == "codeberg.org" || strings.HasPrefix(host, "gitea.") || strings.HasPrefix(host, "forgejo.") ||
		strings.HasPrefix(host, "git."):
		if line > 0 {
			anchor = "#L" + strconv.Itoa(line)
		}
		return base + "/src/commit/" + commit + "/" + f + anchor
	case host == "bitbucket.org":
		if line > 0 {
			anchor = "#lines-" + strconv.Itoa(line)
		}
		return base + "/src/" + commit + "/" + f + anchor
	}
	return ""
}

func isHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// vulnPackage is one package (without version) and its advisories.
type vulnPackage struct {
	Package    string         `json:"package"`
	Versions   []string       `json:"versions"`
	Worst      string         `json:"worst_severity"`
	Fixed      []string       `json:"fixed_versions,omitempty"`
	Advisories []vulnAdvisory `json:"advisories"`
	Pending    int            `json:"pending"`
}

// vulnAdvisory is one advisory in a package, with every ref it was found on.
type vulnAdvisory struct {
	SourceID     string     `json:"source_id"`
	AdvisoryURL  string     `json:"advisory_url,omitempty"`
	Severity     string     `json:"severity"`
	Summary      string     `json:"summary,omitempty"`
	FixedVersion string     `json:"fixed_version,omitempty"`
	Refs         []vulnView `json:"refs"`
}

// severityCount is one entry of the summary line ("3 CRITICAL, 12 HIGH").
type severityCount struct {
	Severity string `json:"severity"`
	Count    int    `json:"count"`
}

// purlPackage splits a purl into the package (without version, qualifiers
// and subpath) and its version.
func purlPackage(purl string) (pkg, version string) {
	p := purl
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	// The version follows the last '@' after the last '/' (a scope like
	// @babel sits before a '/').
	slash := strings.LastIndex(p, "/")
	if at := strings.LastIndex(p, "@"); at > slash {
		return p[:at], p[at+1:]
	}
	return p, ""
}

// groupVulns folds matches into packages → advisories → refs, worst package
// first, and counts distinct advisories per package by severity for the
// summary line.
func groupVulns(vs []vulnView) ([]vulnPackage, []severityCount) {
	pkgIdx := map[string]int{}
	var out []vulnPackage
	for _, v := range vs {
		pkg, ver := purlPackage(v.PURL)
		i, ok := pkgIdx[pkg]
		if !ok {
			i = len(out)
			pkgIdx[pkg] = i
			out = append(out, vulnPackage{Package: pkg})
		}
		p := &out[i]
		if ver != "" && !slices.Contains(p.Versions, ver) {
			p.Versions = append(p.Versions, ver)
		}
		if v.FixedVersion != "" && !slices.Contains(p.Fixed, v.FixedVersion) {
			p.Fixed = append(p.Fixed, v.FixedVersion)
		}
		if v.TriageStatus == "PENDING" {
			p.Pending++
		}
		j := slices.IndexFunc(p.Advisories, func(a vulnAdvisory) bool { return a.SourceID == v.SourceID })
		if j < 0 {
			p.Advisories = append(p.Advisories, vulnAdvisory{SourceID: v.SourceID, AdvisoryURL: v.AdvisoryURL,
				Severity: v.Severity, Summary: v.Summary, FixedVersion: v.FixedVersion})
			j = len(p.Advisories) - 1
		}
		a := &p.Advisories[j]
		if sevRank(v.Severity) > sevRank(a.Severity) {
			a.Severity = v.Severity
		}
		a.Refs = append(a.Refs, v)
	}
	counts := map[string]int{}
	for i := range out {
		p := &out[i]
		slices.Sort(p.Versions)
		slices.Sort(p.Fixed)
		for k := range p.Advisories {
			a := &p.Advisories[k]
			slices.SortFunc(a.Refs, func(x, y vulnView) int { return cmp.Compare(x.Ref, y.Ref) })
			counts[strings.ToUpper(cmp.Or(a.Severity, "UNKNOWN"))]++
			if sevRank(a.Severity) > sevRank(p.Worst) || p.Worst == "" {
				p.Worst = a.Severity
			}
		}
		slices.SortFunc(p.Advisories, func(x, y vulnAdvisory) int {
			return cmp.Or(cmp.Compare(sevRank(y.Severity), sevRank(x.Severity)), cmp.Compare(x.SourceID, y.SourceID))
		})
	}
	slices.SortFunc(out, func(x, y vulnPackage) int {
		return cmp.Or(cmp.Compare(sevRank(y.Worst), sevRank(x.Worst)),
			cmp.Compare(len(y.Advisories), len(x.Advisories)), cmp.Compare(x.Package, y.Package))
	})
	var summary []severityCount
	for sev, n := range counts {
		summary = append(summary, severityCount{sev, n})
	}
	slices.SortFunc(summary, func(x, y severityCount) int {
		return cmp.Or(cmp.Compare(sevRank(y.Severity), sevRank(x.Severity)), cmp.Compare(x.Severity, y.Severity))
	})
	return out, summary
}
