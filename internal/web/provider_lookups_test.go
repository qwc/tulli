package web_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Reads and lookups the Terraform provider needs (spec §5.10, #50).

// A robot's token and key are read by id under the robot; another account's
// id is 404, the secret never comes back, and a revoked token stays readable
// so the provider sees the revocation.
func TestAPI_RobotTokenAndKeyByID(t *testing.T) {
	ts, _, _ := newRobotAPI(t)
	r := mkRobot(t, ts, map[string]any{"name": "terraform", "role": "viewer"})
	other := mkRobot(t, ts, map[string]any{"name": "other"})
	humanID, humanTok := mkUser(t, ts, "hilda", "reviewer", "human")
	tok := mkRobotToken(t, ts, r.ID, map[string]any{"name": "tf", "scopes": []string{"api"}, "expires_in_days": 30})

	tp := fmt.Sprintf("/api/v1/robots/%d/tokens/%d", r.ID, tok.ID)
	code, raw := req(t, ts, "GET", tp, adminTok, nil)
	var got struct {
		ID           int64      `json:"id"`
		Name         string     `json:"name"`
		RevokedAt    *time.Time `json:"revoked_at"`
		LifetimeDays *int       `json:"lifetime_days"`
	}
	mustJSON(t, raw, &got)
	if code != http.StatusOK || got.ID != tok.ID || got.Name != "tf" || got.LifetimeDays == nil || *got.LifetimeDays != 30 {
		t.Fatalf("get token: %d %s", code, raw)
	}
	if strings.Contains(string(raw), tok.Token) {
		t.Fatal("the token secret came back")
	}
	if code, _ := req(t, ts, "GET", tp, humanTok, nil); code != http.StatusForbidden {
		t.Errorf("reviewer read: %d", code)
	}
	for name, path := range map[string]string{
		"through another robot": fmt.Sprintf("/api/v1/robots/%d/tokens/%d", other.ID, tok.ID),
		"a person as the robot": fmt.Sprintf("/api/v1/robots/%d/tokens/%d", humanID, tok.ID),
		"no such token":         fmt.Sprintf("/api/v1/robots/%d/tokens/%d", r.ID, tok.ID+1000),
		"not a number":          fmt.Sprintf("/api/v1/robots/%d/tokens/x", r.ID),
	} {
		if code, _ := req(t, ts, "GET", path, adminTok, nil); code != http.StatusNotFound {
			t.Errorf("%s: %d", name, code)
		}
	}
	// A person's token is not readable through any robot.
	code, raw = req(t, ts, "POST", fmt.Sprintf("/api/v1/users/%d/tokens", humanID), adminTok, map[string]any{"name": "laptop", "scopes": []string{"git"}})
	var ht tokenOut
	mustJSON(t, raw, &ht)
	if code != http.StatusCreated {
		t.Fatalf("person token: %d %s", code, raw)
	}
	if code, _ := req(t, ts, "GET", fmt.Sprintf("/api/v1/robots/%d/tokens/%d", r.ID, ht.ID), adminTok, nil); code != http.StatusNotFound {
		t.Errorf("a person's token through a robot: %d", code)
	}
	if code, _ := req(t, ts, "DELETE", tp, adminTok, nil); code != http.StatusOK {
		t.Fatalf("revoke: %d", code)
	}
	code, raw = req(t, ts, "GET", tp, adminTok, nil)
	got.RevokedAt = nil
	mustJSON(t, raw, &got)
	if code != http.StatusOK || got.RevokedAt == nil {
		t.Errorf("revoked token: %d %s (want it readable with revoked_at)", code, raw)
	}

	kp := fmt.Sprintf("/api/v1/robots/%d/keys", r.ID)
	code, raw = req(t, ts, "POST", kp, adminTok, map[string]any{"public_key": robotKey})
	var k struct {
		ID          int64  `json:"id"`
		Fingerprint string `json:"fingerprint"`
		PublicKey   string `json:"public_key"`
	}
	mustJSON(t, raw, &k)
	if code != http.StatusCreated {
		t.Fatalf("add key: %d %s", code, raw)
	}
	added := k
	code, raw = req(t, ts, "GET", fmt.Sprintf("%s/%d", kp, k.ID), adminTok, nil)
	mustJSON(t, raw, &k)
	if code != http.StatusOK || k != added {
		t.Errorf("get key: %d %s, want %+v", code, raw, added)
	}
	if code, _ := req(t, ts, "GET", fmt.Sprintf("%s/%d", kp, k.ID), humanTok, nil); code != http.StatusForbidden {
		t.Errorf("reviewer key read: %d", code)
	}
	if code, _ := req(t, ts, "GET", fmt.Sprintf("/api/v1/robots/%d/keys/%d", other.ID, k.ID), adminTok, nil); code != http.StatusNotFound {
		t.Errorf("key through another robot: %d", code)
	}
	if code, _ := req(t, ts, "DELETE", fmt.Sprintf("%s/%d", kp, k.ID), adminTok, nil); code != http.StatusNoContent {
		t.Fatalf("delete key: %d", code)
	}
	if code, _ := req(t, ts, "GET", fmt.Sprintf("%s/%d", kp, k.ID), adminTok, nil); code != http.StatusNotFound {
		t.Errorf("deleted key: %d", code)
	}
}

// ?upstream_url= and ?email= find exactly one object, or none.
func TestAPI_LookupFilters(t *testing.T) {
	ts, mem, _ := newRobotAPI(t)
	ctx := t.Context()
	for _, u := range []string{"https://example.org/r.git", "https://example.org/r2.git", "https://example.org/r"} {
		if _, err := mem.UpsertRepo(ctx, u, "/m/"+url.PathEscape(u)); err != nil {
			t.Fatal(err)
		}
	}
	type item struct {
		ID          int64  `json:"id"`
		UpstreamURL string `json:"upstream_url"`
		Email       string `json:"email"`
	}
	list := func(path string) []item {
		t.Helper()
		code, raw := req(t, ts, "GET", path, adminTok, nil)
		var out struct {
			Items []item `json:"items"`
		}
		if code != http.StatusOK || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("%s: %d %s", path, code, raw)
		}
		return out.Items
	}
	if got := list("/api/v1/repos?upstream_url=" + url.QueryEscape("https://example.org/r.git")); len(got) != 1 || got[0].UpstreamURL != "https://example.org/r.git" {
		t.Errorf("upstream_url filter: %+v", got)
	}
	if got := list("/api/v1/repos?upstream_url=" + url.QueryEscape("https://example.org/none.git")); len(got) != 0 {
		t.Errorf("unknown upstream_url: %+v", got)
	}
	if got := list("/api/v1/repos"); len(got) != 3 {
		t.Errorf("unfiltered: %d repos", len(got))
	}

	mkUser(t, ts, "dora", "viewer", "human")
	mkUser(t, ts, "dorian", "viewer", "human")
	mkUser(t, ts, "dora-bot", "viewer", "robot")
	if got := list("/api/v1/users?email=" + url.QueryEscape("DORA@test.example")); len(got) != 1 || got[0].Email != "dora@test.example" {
		t.Errorf("email filter: %+v", got)
	}
	if got := list("/api/v1/users?email=" + url.QueryEscape("nobody@test.example")); len(got) != 0 {
		t.Errorf("unknown email: %+v", got)
	}
	if got := list("/api/v1/users"); len(got) != 2 {
		t.Errorf("unfiltered people: %+v", got)
	}
}
