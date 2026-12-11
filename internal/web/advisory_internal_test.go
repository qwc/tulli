package web

import "testing"

func TestAdvisoryURL(t *testing.T) {
	cases := []struct{ id, want string }{
		{"", ""},
		{"  ", ""},
		{"CVE-2021-44228", "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"},
		{"cve-2021-44228", "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"},
		{"GHSA-jfh8-c2jp-5v3q", "https://github.com/advisories/GHSA-jfh8-c2jp-5v3q"},
		{"RUSTSEC-2023-0001", "https://osv.dev/vulnerability/RUSTSEC-2023-0001"},
		{"GO-2024-2687", "https://osv.dev/vulnerability/GO-2024-2687"},
		// A hostile ID stays inside the path segment.
		{"x/../../evil?a=b#c", "https://osv.dev/vulnerability/x%2F..%2F..%2Fevil%3Fa=b%23c"},
	}
	for _, c := range cases {
		if got := advisoryURL(c.id); got != c.want {
			t.Errorf("advisoryURL(%q) = %q, want %q", c.id, got, c.want)
		}
	}
}
