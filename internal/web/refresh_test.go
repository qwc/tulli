package web_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store"
)

const (
	shaA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	shaB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// seedUpdates creates a repo with a HELD tag move and a STAGED branch update.
func seedUpdates(t *testing.T, mem *store.Mem) (repo int64, held, staged core.RefUpdate) {
	t.Helper()
	ctx := context.Background()
	repo, _ = mem.UpsertRepo(ctx, "https://github.com/o/r", "/m/r.git")
	seen := time.Now()
	held, _, _ = mem.StageRefUpdate(ctx, repo, "refs/tags/v1", shaA, shaB, core.RefTagMove, seen)
	staged, _, _ = mem.StageRefUpdate(ctx, repo, "refs/heads/main", shaA, shaB, core.RefFastForward, seen)
	return repo, held, staged
}

func decide(repo, update int64, action string) string {
	return fmt.Sprintf("/api/v1/repos/%d/updates/%d/%s", repo, update, action)
}

func TestAPI_UpdateNow(t *testing.T) {
	ts, mem := newAPI(t)
	repo, _ := mem.UpsertRepo(context.Background(), "https://github.com/o/r", "/m/r.git")
	_, viewer := mkUser(t, ts, "vera", "viewer", "human")
	_, reviewer := mkUser(t, ts, "rita", "reviewer", "human")

	path := fmt.Sprintf("/api/v1/repos/%d/refresh", repo)
	if code, _ := req(t, ts, "POST", path, viewer, nil); code != http.StatusForbidden {
		t.Fatalf("viewer update-now = %d, want 403", code)
	}
	if code, body := req(t, ts, "POST", path, reviewer, nil); code != http.StatusAccepted {
		t.Fatalf("reviewer update-now = %d %s, want 202", code, body)
	}
	info, _, _ := mem.RepoRefreshInfo(context.Background(), repo)
	if info.RefreshRequested.IsZero() {
		t.Fatal("update-now did not record the request")
	}
	if code, _ := req(t, ts, "POST", "/api/v1/repos/999/refresh", reviewer, nil); code != http.StatusNotFound {
		t.Fatalf("update-now on a missing repo = %d, want 404", code)
	}
}

func TestAPI_UpdateDecisions(t *testing.T) {
	ts, mem := newAPI(t)
	ctx := context.Background()
	repo, held, staged := seedUpdates(t, mem)
	other, _ := mem.UpsertRepo(ctx, "https://github.com/o/other", "/m/other.git")
	_, reviewer := mkUser(t, ts, "rita", "reviewer", "human")
	reason := map[string]any{"reason": "checked with maintainers"}

	cases := []struct {
		name   string
		repo   int64
		update int64
		action string
		token  string
		body   any
		want   int
	}{
		{"reason required", repo, held.ID, "approve", reviewer, map[string]any{"reason": ""}, http.StatusBadRequest},
		{"update of another repo", other, held.ID, "approve", reviewer, reason, http.StatusNotFound},
		{"approve needs a held update", repo, staged.ID, "approve", reviewer, reason, http.StatusConflict},
		{"promote-now is admin-only", repo, staged.ID, "promote-now", reviewer, reason, http.StatusForbidden},
		{"unknown action", repo, staged.ID, "merge", reviewer, reason, http.StatusBadRequest},
		{"reviewer approves held", repo, held.ID, "approve", reviewer, reason, http.StatusAccepted},
		{"admin promotes now", repo, staged.ID, "promote-now", adminTok, reason, http.StatusAccepted},
	}
	for _, tc := range cases {
		if code, body := req(t, ts, "POST", decide(tc.repo, tc.update, tc.action), tc.token, tc.body); code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, code, body, tc.want)
		}
	}

	if u, _, _ := mem.RefUpdateByID(ctx, held.ID); u.State != core.UpdateStaged || u.Reason != "checked with maintainers" || u.DecidedBy == 0 {
		t.Fatalf("approved = %+v, want STAGED with the reviewer + reason", u)
	}
	if u, _, _ := mem.RefUpdateByID(ctx, staged.ID); !u.PromoteNow {
		t.Fatalf("promote-now not recorded: %+v", u)
	}

	// Reject closes it; a second decision conflicts.
	if code, _ := req(t, ts, "POST", decide(repo, staged.ID, "reject"), reviewer, reason); code != http.StatusAccepted {
		t.Fatalf("reject = %d", code)
	}
	if code, _ := req(t, ts, "POST", decide(repo, staged.ID, "reject"), reviewer, reason); code != http.StatusConflict {
		t.Fatalf("second decision = %d, want 409", code)
	}
}

func TestAPI_RepoDetailShowsRefreshAndCooldown(t *testing.T) {
	ts, mem := newAPI(t)
	repo, held, staged := seedUpdates(t, mem)
	_, reviewer := mkUser(t, ts, "rita", "reviewer", "human")

	type detail struct {
		Refresh struct {
			Cooldown        string `json:"cooldown"`
			CooldownDefault bool   `json:"cooldown_default"`
			Open            []struct {
				ID         int64      `json:"id"`
				State      string     `json:"state"`
				EligibleAt *time.Time `json:"eligible_at"`
			} `json:"open_updates"`
		} `json:"refresh"`
	}
	get := func() detail {
		t.Helper()
		code, body := req(t, ts, "GET", fmt.Sprintf("/api/v1/repos/%d", repo), reviewer, nil)
		if code != http.StatusOK {
			t.Fatalf("GET repo = %d %s", code, body)
		}
		var d detail
		mustJSON(t, body, &d)
		return d
	}

	d := get()
	if d.Refresh.Cooldown != "72h0m0s" || !d.Refresh.CooldownDefault || len(d.Refresh.Open) != 2 {
		t.Fatalf("refresh = %+v", d.Refresh)
	}
	for _, u := range d.Refresh.Open {
		switch u.ID {
		case staged.ID:
			if u.EligibleAt == nil || time.Until(*u.EligibleAt) < 71*time.Hour {
				t.Errorf("staged eligible_at = %v, want ~72h out", u.EligibleAt)
			}
		case held.ID:
			if u.EligibleAt != nil {
				t.Errorf("a held update has no eligible_at, got %v", u.EligibleAt)
			}
		}
	}

	path := fmt.Sprintf("/api/v1/repos/%d/cooldown", repo)
	if code, _ := req(t, ts, "PUT", path, reviewer, map[string]any{"cooldown": "1h"}); code != http.StatusForbidden {
		t.Fatalf("reviewer cooldown = %d, want 403", code)
	}
	if code, _ := req(t, ts, "PUT", path, adminTok, map[string]any{"cooldown": "soon"}); code != http.StatusBadRequest {
		t.Fatalf("invalid cooldown = %d, want 400", code)
	}
	if code, body := req(t, ts, "PUT", path, adminTok, map[string]any{"cooldown": "24h"}); code != http.StatusOK {
		t.Fatalf("set cooldown = %d %s", code, body)
	}
	if d := get(); d.Refresh.Cooldown != "24h0m0s" || d.Refresh.CooldownDefault {
		t.Fatalf("after override: %+v", d.Refresh)
	}
	if code, _ := req(t, ts, "PUT", path, adminTok, map[string]any{"cooldown": "default"}); code != http.StatusOK {
		t.Fatalf("reset cooldown = %d", code)
	}
	if d := get(); !d.Refresh.CooldownDefault {
		t.Fatalf("after reset: %+v", d.Refresh)
	}
}

func TestUI_StagedUpdatesAndHeldTriage(t *testing.T) {
	ts, mem := newAPI(t)
	repo, held, _ := seedUpdates(t, mem)
	_, reviewer := mkUser(t, ts, "rita", "reviewer", "human")
	c := browserLogin(t, ts, reviewer)

	// The repo list offers "Update now" to reviewers (#22).
	if code, body := getBody(t, c, ts.URL+"/"); code != http.StatusOK || !strings.Contains(body, fmt.Sprintf("/repos/%d/refresh", repo)) {
		t.Fatalf("repo list: %d, update-now button missing", code)
	}
	code, body := getBody(t, c, ts.URL+fmt.Sprintf("/repos/%d", repo))
	if code != http.StatusOK || !strings.Contains(body, "Upstream updates") || !strings.Contains(body, "TAG_MOVE") ||
		!strings.Contains(body, "refs/heads/main") {
		t.Fatalf("repo page: %d, staged updates missing", code)
	}
	if strings.Contains(body, "/promote-now") {
		t.Fatal("a reviewer must not see promote-now")
	}
	// Held tags show up in the triage queue.
	if code, body := getBody(t, c, ts.URL+"/triage"); code != http.StatusOK || !strings.Contains(body, "refs/tags/v1") {
		t.Fatalf("triage: %d, held tag missing", code)
	}

	// Approving from the triage page returns there; a hostile return is ignored.
	resp, err := postForm(t, c, ts, fmt.Sprintf("/repos/%d/updates/%d/approve", repo, held.ID),
		url.Values{"reason": {"re-tag confirmed"}, "return": {"/triage"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/triage" {
		t.Fatalf("approve: %d -> %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if u, _, _ := mem.RefUpdateByID(context.Background(), held.ID); u.State != core.UpdateStaged {
		t.Fatalf("approve via form: state %s", u.State)
	}
	resp, err = postForm(t, c, ts, fmt.Sprintf("/repos/%d/refresh", repo), url.Values{"return": {"//evil.example"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != fmt.Sprintf("/repos/%d", repo) {
		t.Fatalf("open redirect: Location = %q", loc)
	}
}
