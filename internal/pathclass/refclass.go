package pathclass

import (
	"regexp"
	"strings"

	"codeberg.org/qwc/tulli/internal/git"
)

// Ref classes (spec §6.6, Stage 1 facets).
const (
	RefDefault = "default"
	RefRelease = "release"
	RefTag     = "tag"
	RefBranch  = "branch"
	RefOther   = "other"
)

var releaseTag = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)+([-+.][0-9A-Za-z.+-]*)?$`)

// RefClass classifies a ref; defaultRef is the mirror's HEAD branch ("" =
// unknown: main and master count as default). A staged ref counts as the ref
// it stages.
func RefClass(ref, defaultRef string) string {
	if served := git.ServedRef(ref); served != "" {
		ref = served
	}
	switch {
	case defaultRef != "" && ref == defaultRef,
		defaultRef == "" && (ref == "refs/heads/main" || ref == "refs/heads/master"):
		return RefDefault
	case strings.HasPrefix(ref, "refs/tags/"):
		if releaseTag.MatchString(strings.TrimPrefix(ref, "refs/tags/")) {
			return RefRelease
		}
		return RefTag
	case strings.HasPrefix(ref, "refs/heads/"):
		return RefBranch
	}
	return RefOther
}
