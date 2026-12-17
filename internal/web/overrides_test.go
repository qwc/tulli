package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/verdict"
)

type overrideOut struct {
	ID          int64  `json:"id"`
	Ref         string `json:"ref"`
	LeakID      string `json:"leak_id"`
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason"`
	Actor       string `json:"actor"`
}

// Waivers are addressable (#50): create-or-update keeps the ID, list, read,
// delete (404 once gone). Removing a waiver re-blocks the ref (security
// property) and puts the leak back into the triage queue.
func TestAPI_OverridesCRUD(t *testing.T) {
	ts, mem := newAPI(t)
	ctx := context.Background()
	id := seedSecrets(t, mem) // leakWaive already waived repo-wide
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	_, viewer := mkUser(t, ts, "vic", "viewer", "human")
	base := "/api/v1/repos/" + itoa(id) + "/overrides"

	code, body := req(t, ts, "GET", base, viewer, nil)
	var list []overrideOut
	mustJSON(t, items(t, body), &list)
	if code != http.StatusOK || len(list) != 1 || list[0].LeakID != leakWaive || list[0].Ref != "" || list[0].Reason != "fixture" {
		t.Fatalf("list = %d %s", code, body)
	}
	waiver := list[0]

	// Waive the open leak; posting again updates the reason in place.
	code, body = req(t, ts, "POST", base, rev, map[string]any{"leak_id": leakOpen, "reason": "doc example"})
	var o overrideOut
	mustJSON(t, body, &o)
	if code != http.StatusAccepted || o.ID == 0 || o.LeakID != leakOpen || o.Actor != "rae" {
		t.Fatalf("create = %d %s", code, body)
	}
	_, body = req(t, ts, "POST", base, rev, map[string]any{"leak_id": leakOpen, "reason": "doc example, checked"})
	var again overrideOut
	mustJSON(t, body, &again)
	if again.ID != o.ID || again.Reason != "doc example, checked" {
		t.Errorf("second POST = %s, want the same ID %d with the new reason", body, o.ID)
	}
	if code, _ := req(t, ts, "POST", "/api/v1/repos/999/overrides", rev, map[string]any{"leak_id": leakOpen, "reason": "x"}); code != http.StatusNotFound {
		t.Errorf("unknown repo = %d, want 404", code)
	}
	if code, body := req(t, ts, "GET", base+"/"+itoa(o.ID), viewer, nil); code != http.StatusOK || !strings.Contains(string(body), "doc example, checked") {
		t.Errorf("GET = %d %s", code, body)
	}
	if code, _ := req(t, ts, "GET", "/api/v1/repos/999/overrides/"+itoa(o.ID), viewer, nil); code != http.StatusNotFound {
		t.Errorf("GET through another repo = %d, want 404", code)
	}

	// Removing the old waiver: viewers may not; reviewers may, once.
	path := base + "/" + itoa(waiver.ID)
	if code, _ := req(t, ts, "DELETE", path, viewer, nil); code != http.StatusForbidden {
		t.Errorf("viewer delete = %d, want 403", code)
	}
	if code, _ := req(t, ts, "DELETE", "/api/v1/repos/999/overrides/"+itoa(waiver.ID), rev, nil); code != http.StatusNotFound {
		t.Errorf("delete through another repo = %d, want 404", code)
	}
	// Waive the confirmed leak too: now every leak is waived and main serves.
	if code, _ := req(t, ts, "POST", base, rev, map[string]any{"leak_id": leakAcked, "reason": "test key"}); code != http.StatusAccepted {
		t.Fatal(code)
	}
	if err := verdict.RecomputeRepo(ctx, mem, id); err != nil {
		t.Fatal(err)
	}
	if v, _ := mem.ResolveVerdict(ctx, id); len(v.HiddenRefs) != 0 {
		t.Fatalf("hidden with every leak waived = %v, want none", v.HiddenRefs)
	}
	if code, _ := req(t, ts, "DELETE", path, rev, nil); code != http.StatusNoContent {
		t.Fatalf("delete = %d, want 204", code)
	}
	if code, _ := req(t, ts, "DELETE", path, rev, nil); code != http.StatusNotFound {
		t.Errorf("delete again = %d, want 404", code)
	}
	if code, _ := req(t, ts, "GET", path, rev, nil); code != http.StatusNotFound {
		t.Errorf("GET deleted = %d, want 404", code)
	}
	if fps, _ := mem.OverriddenFingerprints(ctx, id, "refs/heads/main"); len(fps) != 2 || strings.Contains(strings.Join(fps, ","), leakWaive) {
		t.Errorf("overridden after delete = %v, want the two other waivers", fps)
	}
	if _, body := req(t, ts, "GET", "/api/v1/triage?kind=secret", rev, nil); !strings.Contains(string(body), leakWaive) {
		t.Error("the unwaived leak is not back in the triage queue")
	}
	// Removing that one waiver blocks main again.
	if err := verdict.RecomputeRepo(ctx, mem, id); err != nil {
		t.Fatal(err)
	}
	if v, _ := mem.ResolveVerdict(ctx, id); len(v.HiddenRefs) != 1 {
		t.Errorf("hidden after removing the waiver = %v: the ref must block again", v.HiddenRefs)
	}
}

func TestUI_WaiversListAndRemove(t *testing.T) {
	ts, mem := newAPI(t)
	id := seedSecrets(t, mem)
	_, rev := mkUser(t, ts, "rae", "reviewer", "human")
	_, viewer := mkUser(t, ts, "vic", "viewer", "human")
	ovs, _ := mem.OverridesForRepo(context.Background(), id)
	action := "/repos/" + itoa(id) + "/overrides/" + itoa(ovs[0].ID) + "/delete"

	vc := browserLogin(t, ts, viewer)
	if _, body := getBody(t, vc, ts.URL+"/repos/"+itoa(id)); !strings.Contains(body, "Waivers") || !strings.Contains(body, "fixture") || strings.Contains(body, action) {
		t.Error("viewer: want the waiver listed without a remove button")
	}
	c := browserLogin(t, ts, rev)
	if _, body := getBody(t, c, ts.URL+"/repos/"+itoa(id)); !strings.Contains(body, `action="`+action+`"`) {
		t.Fatal("reviewer: no remove button")
	}
	// Without the CSRF token: refused, nothing removed.
	resp, err := c.PostForm(ts.URL+action, url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("no csrf = %d, want 403", resp.StatusCode)
	}
	if l, _ := mem.OverridesForRepo(context.Background(), id); len(l) != 1 {
		t.Fatal("waiver removed without CSRF token")
	}
	resp, err = postForm(t, c, ts, action, nil)
	if err != nil || resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/repos/"+itoa(id) {
		t.Fatalf("remove = %v %v", resp, err)
	}
	resp.Body.Close()
	if l, _ := mem.OverridesForRepo(context.Background(), id); len(l) != 0 {
		t.Errorf("waiver still there: %+v", l)
	}
}
