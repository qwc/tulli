package ownpkg

import (
	"cmp"
	"slices"
	"strings"
)

// Tag is a served tag: its short name, the commit it points at and when it
// was made (unix seconds; git's creatordate).
type Tag struct {
	Name    string
	Commit  string
	Created int64
}

// LatestReleases picks the n tags to check (spec §8.10): newest by the
// trailing semver of the name, pre-releases left out; when no tag names a
// release version, the newest by date. Tags with a "/" in the name (Go
// submodules, monorepo packages) are not checked yet.
func LatestReleases(tags []Tag, n int) []Tag {
	if n <= 0 {
		return nil
	}
	type ranked struct {
		Tag
		v Semver
	}
	var releases []ranked
	var plain []Tag
	for _, t := range tags {
		if strings.Contains(t.Name, "/") {
			continue
		}
		plain = append(plain, t)
		if v, ok := ParseTagVersion(t.Name); ok && v.Pre == "" {
			releases = append(releases, ranked{t, v})
		}
	}
	if len(releases) == 0 {
		slices.SortStableFunc(plain, func(a, b Tag) int {
			return cmp.Or(cmp.Compare(b.Created, a.Created), cmp.Compare(a.Name, b.Name))
		})
		return plain[:min(n, len(plain))]
	}
	slices.SortStableFunc(releases, func(a, b ranked) int {
		return cmp.Or(cmp.Compare(b.v.Major, a.v.Major), cmp.Compare(b.v.Minor, a.v.Minor),
			cmp.Compare(b.v.Patch, a.v.Patch), cmp.Compare(b.Created, a.Created), cmp.Compare(a.Name, b.Name))
	})
	out := make([]Tag, 0, min(n, len(releases)))
	for _, r := range releases[:min(n, len(releases))] {
		out = append(out, r.Tag)
	}
	return out
}
