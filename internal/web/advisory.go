package web

import (
	"net/url"
	"strings"
)

// advisoryURL returns a public page describing the advisory with the given ID,
// or "" when the ID is empty. The link is derived from the ID alone, so it works
// for every stored match and every scanner: CVE IDs go to NVD, GHSA IDs to the
// GitHub Advisory Database, and anything else (RUSTSEC, GO, PYSEC, OSV, …) to
// osv.dev, which indexes all of those.
func advisoryURL(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	esc := url.PathEscape(id)
	upper := strings.ToUpper(id)
	switch {
	case strings.HasPrefix(upper, "CVE-"):
		return "https://nvd.nist.gov/vuln/detail/" + url.PathEscape(upper)
	case strings.HasPrefix(upper, "GHSA-"):
		return "https://github.com/advisories/" + esc
	default:
		return "https://osv.dev/vulnerability/" + esc
	}
}
