package git

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

func TestListTagsAndReadFiles(t *testing.T) {
	bare := makeBareRepoWithFile(t, "go.mod", "module example.org/x\n")
	ctx := context.Background()
	_, tip, err := DefaultBranch(ctx, bare)
	if err != nil {
		t.Fatal(err)
	}
	g := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"--git-dir", bare,
			"-c", "user.name=t", "-c", "user.email=t@t"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	g("tag", "v1.0.0", tip)
	g("tag", "-a", "-m", "annotated", "v1.1.0", tip)
	tree := strings.TrimSpace(runOut(t, bare, "rev-parse", tip+"^{tree}"))
	g("tag", "tree-tag", tree)                              // not a commit: left out
	g("update-ref", "refs/tulli/incoming/tags/v9.0.0", tip) // staged: left out
	g("update-ref", "refs/tulli/incoming/heads/main", tip)

	tags, err := ListTags(ctx, bare)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, tg := range tags {
		got[tg.Name] = tg.Commit
		if tg.Created == 0 {
			t.Errorf("%s has no creation date", tg.Name)
		}
	}
	if len(got) != 2 || got["v1.0.0"] != tip || got["v1.1.0"] != tip {
		t.Fatalf("ListTags = %+v, want v1.0.0 and v1.1.0 (peeled) at %s", tags, tip)
	}

	files, err := ReadFiles(ctx, bare, tip, []string{"package.json", "go.mod", "nope/x"}, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || string(files["go.mod"]) != "module example.org/x\n" {
		t.Fatalf("ReadFiles = %q", files)
	}
	if files, _ := ReadFiles(ctx, bare, tip, []string{"go.mod"}, 5); len(files) != 0 {
		t.Errorf("a file over maxSize was read: %q", files)
	}
}

func runOut(t *testing.T, bare string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"--git-dir", bare}, args...)...).Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
