// Package pathclass sorts a file path into a class (spec §6.6): code,
// vendor, test, example or docs. The web UI uses it to badge and filter
// findings; the secret scanner uses it to downgrade hits in docs, examples
// and tests (#57).
package pathclass

import (
	"path"
	"slices"
	"strings"
)

// The classes.
const (
	Code    = "code"
	Vendor  = "vendor"
	Test    = "test"
	Example = "example"
	Docs    = "docs"
)

// Classes lists them, code first.
var Classes = []string{Code, Test, Docs, Example, Vendor}

var classDirs = []struct {
	class string
	dirs  []string
}{
	{Vendor, []string{"vendor", "node_modules", "third_party", "third-party"}},
	{Test, []string{"test", "tests", "__tests__", "testdata", "test-data", "fixture", "fixtures", "__fixtures__", "spec", "specs", "mock", "mocks", "__mocks__", "e2e"}},
	{Example, []string{"example", "examples", "sample", "samples", "demo", "demos", "template", "templates"}},
	{Docs, []string{"doc", "docs", "documentation"}},
}

// Of classifies a file path by its directories and file name. The
// first matching class (vendor, test, example, docs) wins; else code.
func Of(p string) string {
	p = strings.ToLower(strings.TrimPrefix(p, "/"))
	dirs := strings.Split(path.Dir(p), "/")
	base := path.Base(p)
	byName := func(class string) bool {
		switch class {
		case Test:
			stem := strings.TrimSuffix(base, path.Ext(base))
			return strings.HasSuffix(stem, "_test") || strings.HasSuffix(stem, ".test") ||
				strings.HasSuffix(stem, ".spec") || strings.HasPrefix(base, "test_")
		case Example:
			for _, s := range []string{".example", ".sample", ".template", ".dist"} {
				if strings.HasSuffix(base, s) || strings.Contains(base, s+".") {
					return true
				}
			}
		case Docs:
			return slices.Contains([]string{".md", ".rst", ".adoc"}, path.Ext(base)) || strings.HasPrefix(base, "readme")
		}
		return false
	}
	for _, c := range classDirs {
		if byName(c.class) || slices.ContainsFunc(dirs, func(d string) bool { return slices.Contains(c.dirs, d) }) {
			return c.class
		}
	}
	return Code
}
