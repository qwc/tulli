package web_test

import (
	"encoding/json"
	"strings"
	"testing"
)

// The advisory ID links to its public description on the triage queue, the
// repo page and in the repo API.
func TestUI_AdvisoryLinks(t *testing.T) {
	ts, mem := newAPI(t)
	repoID, _ := seedTriageItem(t, mem)
	_, tok := mkUser(t, ts, "rev", "reviewer", "human")
	c := browserLogin(t, ts, tok)

	link := `<a href="https://nvd.nist.gov/vuln/detail/CVE-2023-1111" target="_blank" rel="noopener noreferrer">CVE-2023-1111</a>`
	for _, page := range []string{"/triage", "/repos/" + itoa(repoID)} {
		code, body := getBody(t, c, ts.URL+page)
		if code != 200 || !strings.Contains(body, link) {
			t.Errorf("%s = %d, missing advisory link\n%s", page, code, body)
		}
	}

	code, raw := req(t, ts, "GET", "/api/v1/repos/"+itoa(repoID), tok, nil)
	var got struct {
		Vulns []struct {
			SourceID    string `json:"source_id"`
			AdvisoryURL string `json:"advisory_url"`
		} `json:"vulnerabilities"`
	}
	if code != 200 || json.Unmarshal(raw, &got) != nil || len(got.Vulns) != 1 {
		t.Fatalf("GET repo = %d\n%s", code, raw)
	}
	if want := "https://nvd.nist.gov/vuln/detail/CVE-2023-1111"; got.Vulns[0].AdvisoryURL != want {
		t.Errorf("advisory_url = %q, want %q", got.Vulns[0].AdvisoryURL, want)
	}
}
