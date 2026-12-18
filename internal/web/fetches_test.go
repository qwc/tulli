package web_test

import (
	"context"
	"net/http"
	"testing"

	"codeberg.org/qwc/tulli/internal/core"
)

// POST /api/v1/fetches/purge runs the retention sweep (spec §5.9): admins
// only; recent records stay.
func TestFetchPurge(t *testing.T) {
	ts, mem := newFullAPI(t)
	repo, _ := mem.UpsertRepo(context.Background(), "https://h/o/r", "/m/r.git")
	_ = mem.InsertAccessEvent(context.Background(), core.Access{RepoID: repo, UserID: 1, SourceIP: "192.0.2.1"})

	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	if code, _ := req(t, ts, "POST", "/api/v1/fetches/purge", rev, nil); code != http.StatusForbidden {
		t.Errorf("reviewer purge = %d, want 403", code)
	}
	code, body := req(t, ts, "POST", "/api/v1/fetches/purge", adminTok, nil)
	if code != http.StatusOK {
		t.Fatalf("purge = %d %s", code, body)
	}
	var res struct {
		AccessEvents   int64 `json:"access_events"`
		FetchedCommits int64 `json:"fetched_commits"`
	}
	mustJSON(t, body, &res)
	if res.AccessEvents != 0 || len(mem.Events()) != 1 {
		t.Errorf("purge deleted a fresh record: %+v, %d left", res, len(mem.Events()))
	}
}
