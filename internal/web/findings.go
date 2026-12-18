package web

import (
	"cmp"
	"codeberg.org/qwc/tulli/internal/aireview"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// Grouped views of the repo page's lists (findings by secret, CVEs by
// package). The flat lists stay in the API; the groups are added next to them.

// findingGroup is one leak (one secret, by leak ID) or, without a leak ID,
// one finding (one fingerprint), with every place and ref it occurs on. A
// secret reachable from 20 branches and copied into 5 commits is one row.
type findingGroup struct {
	// Key identifies the group on the page; LeakID is set for a leak.
	Key         string `json:"key"`
	LeakID      string `json:"leak_id"`
	Fingerprint string `json:"fingerprint"` // the one finding, when there is no leak ID
	Scanner     string `json:"scanner"`
	Severity    string `json:"severity"`
	// Noise is why the group's worst finding is below HIGH (#57):
	// "placeholder:<word>" (LOW) or "path:<class>" (MEDIUM); "" = HIGH.
	Noise       string `json:"noise"`
	RuleID      string `json:"rule_id"`
	Description string `json:"description"`
	// FilePath, Line, Commit and SourceURL are the first occurrence (for the
	// row); Occurrences lists them all.
	FilePath    string       `json:"file_path"`
	Line        int          `json:"line"`
	Commit      string       `json:"commit"`
	SourceURL   string       `json:"source_url"`
	Snippet     string       `json:"snippet"`
	Occurrences []occurrence `json:"occurrences"`
	Paths       []string     `json:"paths"`
	Refs        []groupRef   `json:"refs"`
	// Waived is true when every ref is covered by a waiver.
	Waived bool `json:"waived"`
	// RepoWaiver is set when a repo-wide waiver covers the group.
	RepoWaiver *groupRef `json:"repo_waiver"`
	// Ack is set when a reviewer confirmed the secret as real: it leaves the
	// triage queue and blocks, also when it is below HIGH (spec §6.6, #57).
	Ack *ackJSON `json:"ack"`
	// PathClass and RefClasses are the categories (spec §6.6): view-only.
	PathClass  string   `json:"path_class"`
	RefClasses []string `json:"ref_classes"`
	// AI is the latest AI pre-review of the group (spec §6.8): a suggestion
	// only, it changes nothing. nil = none.
	AI *aiReviewJSON `json:"ai_review"`
}

// AckKey is what a waiver or acknowledgement of the group is keyed by.
func (g findingGroup) AckKey() string {
	if g.LeakID != "" {
		return verdict.LeakOverrideKey(g.LeakID)
	}
	return g.Fingerprint
}

// Open reports whether the group still needs a decision: not waived on
// every ref and not confirmed.
func (g findingGroup) Open() bool { return !g.Waived && g.Ack == nil }

// Placeholder reports a group the noise rules judged a placeholder (#57):
// LOW, never blocks unless confirmed, kept out of the triage queue.
func (g findingGroup) Placeholder() bool { return strings.HasPrefix(g.Noise, "placeholder:") }

// NoiseWord and NoisePath split Noise for the badges.
func (g findingGroup) NoiseWord() string {
	w, _ := strings.CutPrefix(g.Noise, "placeholder:")
	return w
}
func (g findingGroup) NoisePath() string {
	if c, ok := strings.CutPrefix(g.Noise, "path:"); ok {
		return c
	}
	return ""
}

func attachAcks(gs []findingGroup, acks []core.Ack) {
	by := make(map[string]core.Ack, len(acks))
	for _, a := range acks {
		by[a.Key] = a
	}
	for i := range gs {
		if a, ok := by[gs[i].AckKey()]; ok && gs[i].AckKey() != "" {
			j := toAckJSON(a)
			gs[i].Ack = &j
		}
	}
}

// attachAIReviews puts each group's latest AI review on it.
func attachAIReviews(gs []findingGroup, rs []aireview.Review) {
	by := make(map[string]aireview.Review, len(rs))
	for _, r := range rs {
		by[r.Key] = r
	}
	for i := range gs {
		if r, ok := by[gs[i].AckKey()]; ok && gs[i].AckKey() != "" {
			j := toAIReviewJSON(r)
			gs[i].AI = &j
		}
	}
}

// AISuggestion is the group's AI suggestion, "" when there is none (yet).
func (g findingGroup) AISuggestion() string {
	if g.AI == nil {
		return ""
	}
	return g.AI.Suggestion
}

// occurrence is one finding of a group: a place (commit, file, line).
type occurrence struct {
	Fingerprint string   `json:"fingerprint"`
	FilePath    string   `json:"file_path"`
	Line        int      `json:"line"`
	Commit      string   `json:"commit"`
	SourceURL   string   `json:"source_url"`
	Refs        []string `json:"refs"`
}

type groupRef struct {
	Ref          string `json:"ref"`
	Class        string `json:"class"` // ref class (spec §6.6)
	Waived       bool   `json:"waived"`
	WaiverReason string `json:"waiver_reason"`
	WaivedBy     string `json:"waived_by"`
	WaivedByAI   bool   `json:"waived_by_ai"` // an auto-waive rule wrote it (§6.8 stage 2b)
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

// groupFindings folds the per-ref findings into one group per leak (or per
// fingerprint without a leak ID). Open groups come first, then by severity,
// file and line.
func groupFindings(fs []findingView, upstream, defaultRef string) []findingGroup {
	idx := map[string]int{}
	var out []findingGroup
	refIdx := map[string]map[string]int{} // group key → ref → index in Refs
	for _, f := range fs {
		key := "leak:" + f.LeakID
		if f.LeakID == "" {
			key = "fp:" + f.Scanner + "\x00" + f.Fingerprint
			if f.Fingerprint == "" { // nothing to group on
				key += "\x00" + f.Ref + f.RuleID + f.FilePath + f.Commit
			}
		}
		i, ok := idx[key]
		if !ok {
			i = len(out)
			idx[key] = i
			g := findingGroup{
				Key: key, LeakID: f.LeakID, Scanner: f.Scanner, Severity: f.Severity, Noise: f.Noise, RuleID: f.RuleID,
				Description: f.Description, Snippet: f.Snippet,
			}
			if f.LeakID == "" {
				g.Fingerprint = f.Fingerprint
			}
			out = append(out, g)
			refIdx[key] = map[string]int{}
		}
		g := &out[i]
		if g.Snippet == "" {
			g.Snippet = f.Snippet
		}
		if sevRank(f.Severity) > sevRank(g.Severity) {
			g.Severity, g.Noise = f.Severity, f.Noise
		}
		// The occurrence (one fingerprint), with the refs it is on.
		j := slices.IndexFunc(g.Occurrences, func(o occurrence) bool { return o.Fingerprint == f.Fingerprint })
		if j < 0 || f.Fingerprint == "" {
			g.Occurrences = append(g.Occurrences, occurrence{Fingerprint: f.Fingerprint, FilePath: f.FilePath,
				Line: f.Line, Commit: f.Commit, SourceURL: sourceURL(upstream, f.Commit, f.FilePath, f.Line)})
			j = len(g.Occurrences) - 1
		}
		g.Occurrences[j].Refs = append(g.Occurrences[j].Refs, f.Ref)
		// A ref is waived for the group when every finding of it there is.
		k, ok := refIdx[key][f.Ref]
		if !ok {
			k = len(g.Refs)
			refIdx[key][f.Ref] = k
			g.Refs = append(g.Refs, groupRef{Ref: f.Ref, Waived: true})
		}
		r := &g.Refs[k]
		if !f.Waived {
			r.Waived, r.WaiverReason, r.WaivedBy, r.WaivedByAI = false, "", "", false
		} else if r.Waived && r.WaiverReason == "" {
			r.WaiverReason, r.WaivedBy, r.WaivedByAI = f.WaiverReason, f.WaivedBy, f.WaivedByAI
		}
		if f.Waived && f.WaiverRepoWide && g.RepoWaiver == nil {
			g.RepoWaiver = &groupRef{Waived: true, WaiverReason: f.WaiverReason, WaivedBy: f.WaivedBy, WaivedByAI: f.WaivedByAI}
		}
	}
	for i := range out {
		g := &out[i]
		slices.SortFunc(g.Refs, func(a, b groupRef) int { return cmp.Compare(a.Ref, b.Ref) })
		slices.SortFunc(g.Occurrences, func(a, b occurrence) int {
			return cmp.Or(cmp.Compare(a.FilePath, b.FilePath), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Commit, b.Commit))
		})
		for k := range g.Occurrences {
			slices.Sort(g.Occurrences[k].Refs)
			if p := g.Occurrences[k].FilePath; !slices.Contains(g.Paths, p) {
				g.Paths = append(g.Paths, p)
			}
		}
		first := g.Occurrences[0]
		g.FilePath, g.Line, g.Commit, g.SourceURL = first.FilePath, first.Line, first.Commit, first.SourceURL
		g.Waived = !slices.ContainsFunc(g.Refs, func(r groupRef) bool { return !r.Waived })
	}
	classify(out, defaultRef)
	// Open first; then code before likely examples, important refs first,
	// then severity (spec §6.6 categories).
	slices.SortStableFunc(out, func(a, b findingGroup) int {
		if a.Waived != b.Waived {
			if a.Waived {
				return 1
			}
			return -1
		}
		if a.LikelyExample() != b.LikelyExample() {
			if a.LikelyExample() {
				return 1
			}
			return -1
		}
		return cmp.Or(
			cmp.Compare(b.topRef(), a.topRef()),
			cmp.Compare(sevRank(b.Severity), sevRank(a.Severity)),
			cmp.Compare(a.FilePath, b.FilePath),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Key, b.Key),
		)
	})
	return out
}

// pathGroup is one file and the groups occurring in it (the "by path" view).
// A leak in three files is listed under each.
type pathGroup struct {
	Path   string         `json:"path"`
	Open   int            `json:"open"`
	Groups []findingGroup `json:"groups"`
}

func groupByPath(gs []findingGroup) []pathGroup {
	idx := map[string]int{}
	var out []pathGroup
	for _, g := range gs {
		for _, p := range g.Paths {
			i, ok := idx[p]
			if !ok {
				i = len(out)
				idx[p] = i
				out = append(out, pathGroup{Path: p})
			}
			out[i].Groups = append(out[i].Groups, g)
			if !g.Waived {
				out[i].Open++
			}
		}
	}
	slices.SortFunc(out, func(a, b pathGroup) int {
		return cmp.Or(cmp.Compare(b.Open, a.Open), cmp.Compare(a.Path, b.Path))
	})
	return out
}

// hiddenRef is a hidden ref and why: open leaks/findings on it, or (none) a
// manual block.
type hiddenRef struct {
	Ref  string `json:"ref"`
	Open int    `json:"open"`
}

func hiddenRefReasons(hidden []string, gs []findingGroup) []hiddenRef {
	open := map[string]int{}
	for _, g := range gs {
		if g.Noise != "" && g.Ack == nil {
			continue // below HIGH and unconfirmed: it hides no ref (#57)
		}
		for _, r := range g.Refs {
			if !r.Waived {
				open[r.Ref]++
			}
		}
	}
	out := make([]hiddenRef, 0, len(hidden))
	for _, h := range hidden {
		out = append(out, hiddenRef{Ref: h, Open: open[h]})
	}
	slices.SortFunc(out, func(a, b hiddenRef) int { return cmp.Or(cmp.Compare(b.Open, a.Open), cmp.Compare(a.Ref, b.Ref)) })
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
	Fixed      []string       `json:"fixed_versions"`
	Advisories []vulnAdvisory `json:"advisories"`
	Pending    int            `json:"pending"`
	// Scope is whose package it is (§8.10): own, direct, indirect or
	// unknown; the most direct of its matches.
	Scope string `json:"scope"`
	// InTriage: its pending matches are in the triage queue; false when the
	// dependency_cve_triage setting leaves them out (§8.10).
	InTriage bool `json:"in_triage"`
}

// scopeRank orders scopes from the project itself outwards (§8.10).
func scopeRank(scope string) int {
	switch scope {
	case core.ScopeOwn:
		return 0
	case core.ScopeDirect:
		return 1
	case core.ScopeUnknown, "":
		return 2
	default: // indirect
		return 3
	}
}

// scopeGroup is the sort group of a package: own, then direct (unknown
// counts as direct, as in triage), then indirect (§8.10).
func scopeGroup(scope string) int {
	switch scope {
	case core.ScopeOwn:
		return 0
	case core.ScopeIndirect:
		return 2
	default:
		return 1
	}
}

// dependencyTriage is the dependency_cve_triage setting (§8.10); without
// runtime settings, its default.
func (s *Server) dependencyTriage() string {
	if p, ok := s.settings.(interface{ DependencyCVETriage() string }); ok {
		return p.DependencyCVETriage()
	}
	return settings.DependencyCVETriageDirect
}

// markInTriage sets InTriage on each package from the dependency_cve_triage
// setting (§8.10).
func markInTriage(pkgs []vulnPackage, depTriage string) {
	for i := range pkgs {
		pkgs[i].InTriage = core.InTriage(pkgs[i].Scope, depTriage)
	}
}

// splitVulns separates the CVEs of the project itself from those of its
// dependencies (§8.10).
func splitVulns(vs []vulnView) (own, deps []vulnView) {
	for _, v := range vs {
		if v.Scope == core.ScopeOwn {
			own = append(own, v)
		} else {
			deps = append(deps, v)
		}
	}
	return own, deps
}

// vulnAdvisory is one advisory in a package, with every ref it was found on.
type vulnAdvisory struct {
	SourceID     string     `json:"source_id"`
	AdvisoryURL  string     `json:"advisory_url"`
	Severity     string     `json:"severity"`
	Summary      string     `json:"summary"`
	FixedVersion string     `json:"fixed_version"`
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
			out = append(out, vulnPackage{Package: pkg, Scope: v.Scope, Versions: []string{}, Fixed: []string{}})
		}
		p := &out[i]
		if scopeRank(v.Scope) < scopeRank(p.Scope) {
			p.Scope = v.Scope
		}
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
		return cmp.Or(cmp.Compare(scopeGroup(x.Scope), scopeGroup(y.Scope)), cmp.Compare(sevRank(y.Worst), sevRank(x.Worst)),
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
