package mirror

import (
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/verdict"
)

// commitGraph builds, in a bare repo:
//
//	c1 ── c2 (main before the merge)
//	  └── e (feature: the secret) ── m = merge of c2 and e (main after it)
func commitGraph(t *testing.T) (repo string, c map[string]string) {
	t.Helper()
	repo = makeBareRepo(t)
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"--git-dir", repo}, args...)...)
		cmd.Env = append(cmd.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	tree := git("hash-object", "-t", "tree", "-w", "--stdin")
	c = map[string]string{}
	c["c1"] = git("commit-tree", "-m", "c1", tree)
	c["c2"] = git("commit-tree", "-m", "c2", "-p", c["c1"], tree)
	c["e"] = git("commit-tree", "-m", "secret", "-p", c["c1"], tree)
	c["m"] = git("commit-tree", "-m", "merge", "-p", c["c2"], "-p", c["e"], tree)
	git("update-ref", "refs/heads/main", c["m"])
	git("update-ref", "refs/heads/feature", c["e"])
	git("update-ref", "refs/heads/other", c["c1"])
	return repo, c
}

func logins(rs []core.Recipient) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Login)
	}
	slices.Sort(out)
	return out
}

// Notify by commit (spec §5.9): a ref quarantined for a finding tells whoever
// fetched a commit containing the finding's commit, through any ref; a
// manual block tells who fetched that ref; repo-wide tells everyone; fetches
// from before the record are "may have".
func TestReconcile_NotifiesWhoGotTheCommit(t *testing.T) {
	repo, c := commitGraph(t)
	st := store.NewMem()
	ctx := context.Background()
	id, _ := st.UpsertRepo(ctx, "https://h/o/r", repo)
	user := func(name string) int64 {
		uid, err := st.CreateUser(ctx, auth.NewUser{Name: name, Email: name + "@x.example", Role: auth.RoleViewer, Kind: auth.KindHuman})
		if err != nil {
			t.Fatal(err)
		}
		return uid
	}
	fetch := func(uid int64, ref, commit string) {
		_ = st.InsertAccessEvent(ctx, core.Access{RepoID: id, UserID: uid, Status: 200})
		_ = st.RecordFetch(ctx, core.Fetch{RepoID: id, UserID: uid, Items: []core.FetchedItem{{Ref: ref, Commit: commit}}})
	}
	alice, bob, carol, dave, erin := user("alice"), user("bob"), user("carol"), user("dave"), user("erin")
	fetch(alice, "refs/heads/main", c["c2"])   // main before the merge: no secret
	fetch(bob, "refs/heads/feature", c["e"])   // the secret itself
	fetch(carol, "refs/heads/main", c["m"])    // the secret, through main
	fetch(dave, "refs/heads/feature", c["c1"]) // feature before the secret
	fetch(dave, "refs/heads/other", c["c1"])
	_ = st.InsertAccessEvent(ctx, core.Access{RepoID: id, UserID: erin, Status: 200}) // before the record
	_ = st.RecordFetch(ctx, core.Fetch{RepoID: id, SourceIP: "192.0.2.9",             // anonymous: nobody to tell
		Items: []core.FetchedItem{{Ref: "refs/heads/feature", Commit: c["e"]}}})
	_ = st.InsertFinding(ctx, 0, id, "refs/heads/feature", verdict.Finding{Scanner: "gitleaks", Severity: "HIGH",
		RuleID: "aws", Commit: c["e"], Fingerprint: "fp-e"})

	cap := &captureNotifier{}
	r := NewReconciler(st, discardLogger()).WithNotifier(cap)
	notice := func(ref string) (fetched, mayHave []string) {
		t.Helper()
		for _, n := range cap.notices {
			if (ref == "" && n.RepoWide) || (len(n.Refs) == 1 && n.Refs[0] == ref) {
				return logins(n.Recipients), logins(n.MayHave)
			}
		}
		t.Fatalf("no notice for %q in %+v", ref, cap.notices)
		return nil, nil
	}

	st.SetVerdict(id, "refs/heads/feature", verdict.DecisionQuarantined, "secret")
	st.SetVerdict(id, "refs/heads/other", verdict.DecisionQuarantined, "blocked by hand")
	if err := r.ReconcileRepo(ctx, id, repo); err != nil {
		t.Fatal(err)
	}
	if f, m := notice("refs/heads/feature"); !slices.Equal(f, []string{"bob", "carol"}) || !slices.Equal(m, []string{"erin"}) {
		t.Errorf("feature: fetched %v, may have %v; want [bob carol], [erin]", f, m)
	}
	if f, _ := notice("refs/heads/other"); !slices.Equal(f, []string{"dave"}) {
		t.Errorf("manual block of other: fetched %v, want [dave]", f)
	}

	st.SetVerdict(id, "", verdict.DecisionQuarantined, "repo blocked")
	if err := r.ReconcileRepo(ctx, id, repo); err != nil {
		t.Fatal(err)
	}
	if f, m := notice(""); !slices.Equal(f, []string{"alice", "bob", "carol", "dave"}) || !slices.Equal(m, []string{"erin"}) {
		t.Errorf("repo-wide: fetched %v, may have %v", f, m)
	}

	// Already notified: a sweep works nothing out again.
	n := len(cap.notices)
	if err := r.ReconcileRepo(ctx, id, repo); err != nil || len(cap.notices) != n {
		t.Errorf("re-notified: %d notices, %v", len(cap.notices), err)
	}
}
