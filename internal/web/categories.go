package web

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"codeberg.org/qwc/tulli/internal/git"
)

// Categories (spec §6.6, Stage 1 facets): automatic ref and path classes that
// sort, filter and badge findings. View-only: nothing here reaches the verdict.

const (
	refDefault = "default"
	refRelease = "release"
	refTag     = "tag"
	refBranch  = "branch"
	refOther   = "other"

	pathCode    = "code"
	pathVendor  = "vendor"
	pathTest    = "test"
	pathExample = "example"
	pathDocs    = "docs"
)

var (
	refClasses  = []string{refDefault, refRelease, refTag, refBranch}
	pathClasses = []string{pathCode, pathTest, pathDocs, pathExample, pathVendor}
	releaseTag  = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)+([-+.][0-9A-Za-z.+-]*)?$`)
)

// refClass classifies a ref; defaultRef is the mirror's HEAD branch ("" =
// unknown: main and master count as default). A staged ref counts as the ref
// it stages.
func refClass(ref, defaultRef string) string {
	if served := git.ServedRef(ref); served != "" {
		ref = served
	}
	switch {
	case defaultRef != "" && ref == defaultRef,
		defaultRef == "" && (ref == "refs/heads/main" || ref == "refs/heads/master"):
		return refDefault
	case strings.HasPrefix(ref, "refs/tags/"):
		if releaseTag.MatchString(strings.TrimPrefix(ref, "refs/tags/")) {
			return refRelease
		}
		return refTag
	case strings.HasPrefix(ref, "refs/heads/"):
		return refBranch
	}
	return refOther
}

// refRank orders ref classes by how much a finding there matters.
func refRank(c string) int {
	switch c {
	case refDefault:
		return 4
	case refRelease:
		return 3
	case refBranch:
		return 2
	case refTag:
		return 1
	}
	return 0
}

var pathDirs = []struct {
	class string
	dirs  []string
}{
	{pathVendor, []string{"vendor", "node_modules", "third_party", "third-party"}},
	{pathTest, []string{"test", "tests", "__tests__", "testdata", "test-data", "fixture", "fixtures", "__fixtures__", "spec", "specs", "mock", "mocks", "__mocks__", "e2e"}},
	{pathExample, []string{"example", "examples", "sample", "samples", "demo", "demos", "template", "templates"}},
	{pathDocs, []string{"doc", "docs", "documentation"}},
}

// pathClass classifies a file path by its directories and file name. The
// first matching class (vendor, test, example, docs) wins; else code.
func pathClass(p string) string {
	p = strings.ToLower(strings.TrimPrefix(p, "/"))
	dirs := strings.Split(path.Dir(p), "/")
	base := path.Base(p)
	byName := func(class string) bool {
		switch class {
		case pathTest:
			stem := strings.TrimSuffix(base, path.Ext(base))
			return strings.HasSuffix(stem, "_test") || strings.HasSuffix(stem, ".test") ||
				strings.HasSuffix(stem, ".spec") || strings.HasPrefix(base, "test_")
		case pathExample:
			for _, s := range []string{".example", ".sample", ".template", ".dist"} {
				if strings.HasSuffix(base, s) || strings.Contains(base, s+".") {
					return true
				}
			}
		case pathDocs:
			return slices.Contains([]string{".md", ".rst", ".adoc"}, path.Ext(base)) || strings.HasPrefix(base, "readme")
		}
		return false
	}
	for _, c := range pathDirs {
		if byName(c.class) || slices.ContainsFunc(dirs, func(d string) bool { return slices.Contains(c.dirs, d) }) {
			return c.class
		}
	}
	return pathCode
}

// classify sets the categories of each group: the path class (code if any
// occurrence is in code, else the first path's) and the ref classes.
func classify(gs []findingGroup, defaultRef string) {
	for i := range gs {
		g := &gs[i]
		g.PathClass = ""
		for _, p := range g.Paths {
			c := pathClass(p)
			if g.PathClass == "" || c == pathCode {
				g.PathClass = c
			}
		}
		if g.PathClass == "" {
			g.PathClass = pathCode
		}
		g.RefClasses = nil
		for k := range g.Refs {
			c := refClass(g.Refs[k].Ref, defaultRef)
			g.Refs[k].Class = c
			if !slices.Contains(g.RefClasses, c) {
				g.RefClasses = append(g.RefClasses, c)
			}
		}
		slices.SortFunc(g.RefClasses, func(a, b string) int { return refRank(b) - refRank(a) })
	}
}

// LikelyExample: the secret only occurs outside code (test, docs, example or
// vendored paths). A hint for the reviewer, never a waiver.
func (g findingGroup) LikelyExample() bool { return g.PathClass != "" && g.PathClass != pathCode }

// topRef is the most important ref class of the group.
func (g findingGroup) topRef() int {
	if len(g.RefClasses) == 0 {
		return 0
	}
	return refRank(g.RefClasses[0])
}
