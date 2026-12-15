package web

import (
	"strings"
	"testing"
	"time"
)

// The token binds the summary to its text, reviewer, prompt version,
// expiry and items; an expired or altered one is refused.
func TestCheckAISummary(t *testing.T) {
	const aa = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	s := &Server{sessions: newSessions([]byte("secret"), time.Hour)}
	now := time.Unix(1_800_000_000, 0)
	ref := aiSummaryRef{Summary: "fixtures", Reviewer: "ai:openai/m", PromptVersion: "summary:1",
		Covered: []string{"1:leak:" + aa, "1:fp"}, Expires: now.Add(time.Hour).Unix()}
	ref.Token = s.aiSummaryMAC(ref)
	items := []bulkItem{{Kind: "secret", RepoID: 1, LeakID: aa}, {Kind: "secret", RepoID: 1, Fingerprint: "fp"}}
	if err := s.checkAISummary(ref, items, now); err != nil {
		t.Fatalf("genuine: %v", err)
	}
	// Covered order does not matter.
	re := ref
	re.Covered = []string{"1:fp", "1:leak:" + aa}
	if err := s.checkAISummary(re, items, now); err != nil {
		t.Errorf("reordered: %v", err)
	}
	if err := s.checkAISummary(ref, items, now.Add(2*time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired: %v", err)
	}
	for name, alter := range map[string]func(*aiSummaryRef){
		"summary":  func(r *aiSummaryRef) { r.Summary += "!" },
		"reviewer": func(r *aiSummaryRef) { r.Reviewer = "ai:openai/other" },
		"version":  func(r *aiSummaryRef) { r.PromptVersion = "summary:2" },
		"expiry":   func(r *aiSummaryRef) { r.Expires += 3600 },
		"covered":  func(r *aiSummaryRef) { r.Covered = append(r.Covered, "2:leak:"+aa) },
		// Field boundaries are length-prefixed: moving text between fields fails.
		"shift": func(r *aiSummaryRef) { r.Summary, r.Reviewer = "fixturesai:openai/m", "" },
	} {
		r := ref
		r.Covered = append([]string(nil), ref.Covered...)
		alter(&r)
		if err := s.checkAISummary(r, items, now); err == nil {
			t.Errorf("altered %s accepted", name)
		}
	}
	// Its own key, not the session cookie's or the second factor's.
	if k := string(s.aiSummaryKey()); k == "secret" || k == string(pendingSecret([]byte("secret"))) {
		t.Error("the summary token shares a key with another MAC")
	}
	other := &Server{sessions: newSessions([]byte("other"), time.Hour)}
	if err := other.checkAISummary(ref, items, now); err == nil {
		t.Error("a token from another key accepted")
	}
	if err := s.checkAISummary(ref, append(items, bulkItem{Kind: "secret", RepoID: 2, LeakID: aa}), now); err == nil {
		t.Error("an item from another repo accepted")
	}
}
