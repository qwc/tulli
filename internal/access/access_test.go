package access_test

import (
	"context"
	"reflect"
	"testing"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store"
)

func TestNormalizePattern(t *testing.T) {
	for in, want := range map[string]string{
		"github.com/kubernetes/*":          "github.com/kubernetes/*",
		" GitHub.com/Acme/**/ ":            "github.com/acme/**",
		"https://github.com/acme/tool.git": "github.com/acme/tool",
		"gitlab.com/a/**/c":                "gitlab.com/a/**/c",
	} {
		if got, err := access.NormalizePattern(in); err != nil || got != want {
			t.Errorf("NormalizePattern(%q) = %q %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "github.com", "*/acme/x", "**", "github.*/x", "github.com/ac*me", "github.com//x",
		"github.com/a b", "github.com/../x", "github.com/a?", "*", "github.com/[ab]"} {
		if got, err := access.NormalizePattern(in); err == nil {
			t.Errorf("NormalizePattern(%q) = %q, want an error", in, got)
		}
	}
}

func TestMatch(t *testing.T) {
	cases := []struct {
		pattern, repo string
		want          bool
	}{
		{"github.com/kubernetes/*", "github.com/kubernetes/kubernetes", true},
		{"github.com/kubernetes/*", "github.com/Kubernetes/Kubectl", true},
		{"github.com/kubernetes/*", "github.com/kubernetes", false},
		{"github.com/kubernetes/*", "github.com/kubernetes/a/b", false},
		{"github.com/kubernetes/*", "gitlab.com/kubernetes/kubernetes", false},
		{"github.com/kubernetes/*", "github.com/kubernetes-sigs/kind", false},
		{"gitlab.com/acme/**", "gitlab.com/acme/x", true},
		{"gitlab.com/acme/**", "gitlab.com/acme/group/sub/x", true},
		{"gitlab.com/acme/**", "gitlab.com/acme", true}, // ** includes none
		{"gitlab.com/acme/**", "gitlab.com/acmecorp/x", false},
		{"gitlab.com/**/tool", "gitlab.com/a/b/tool", true},
		{"gitlab.com/**/tool", "gitlab.com/a/b/tools", false},
		{"github.com/torvalds/linux", "github.com/torvalds/linux", true},
		{"github.com/torvalds/linux", "github.com/torvalds/linux2", false},
		{"github.com/*/linux", "github.com.evil.example/torvalds/linux", false},
	}
	for _, c := range cases {
		if got := access.Match(c.pattern, c.repo); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.pattern, c.repo, got, c.want)
		}
	}
}

func TestRepoName(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/Acme/Tool.git":   "github.com/acme/tool",
		"https://github.com/acme/tool":       "github.com/acme/tool",
		"file:///fixtures/github.com/a/b":    "/fixtures/github.com/a/b",
		"https://user@github.com/acme/tool/": "github.com/acme/tool",
	} {
		if got := access.RepoName(in); got != want {
			t.Errorf("RepoName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeTeamAndRule(t *testing.T) {
	tm, err := access.NormalizeTeam(access.Team{Name: " ops ", Members: []int64{3, 1, 3}})
	if err != nil || tm.Name != "ops" || !reflect.DeepEqual(tm.Members, []int64{1, 3}) {
		t.Errorf("NormalizeTeam = %+v %v", tm, err)
	}
	for _, bad := range []access.Team{{Name: ""}, {Name: "a,b"}, {Name: "a\nb"}, {Name: "x", Members: []int64{0}}} {
		if _, err := access.NormalizeTeam(bad); err == nil {
			t.Errorf("NormalizeTeam(%+v) accepted", bad)
		}
	}
	if _, err := access.NormalizeRule(access.Rule{TeamID: 1, Pattern: "github.com/a/b", Role: "admin"}); err == nil {
		t.Error("rule role admin accepted")
	}
	if _, err := access.NormalizeRule(access.Rule{TeamID: 1, Pattern: "github.com/a/b"}); err == nil {
		t.Error("rule without role accepted")
	}
}

// Grants add up across teams; a watcher rule never decides; members of no
// team hold nothing; owners take the strongest role per team.
func TestResolver(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	ann, _ := mem.CreateUser(ctx, auth.NewUser{Email: "ann@x", Role: auth.RoleViewer, Kind: auth.KindHuman})
	bob, _ := mem.CreateUser(ctx, auth.NewUser{Email: "bob@x", Role: auth.RoleViewer, Kind: auth.KindHuman})
	eve, _ := mem.CreateUser(ctx, auth.NewUser{Email: "eve@x", Role: auth.RoleViewer, Kind: auth.KindHuman})
	plat, _ := mem.CreateTeam(ctx, access.Team{Name: "platform", Members: []int64{ann}})
	sec, _ := mem.CreateTeam(ctx, access.Team{Name: "security", Members: []int64{ann, bob}})
	_, _ = mem.CreateRepoRule(ctx, access.Rule{TeamID: plat.ID, Pattern: "github.com/kubernetes/*", Role: access.RoleReviewer})
	_, _ = mem.CreateRepoRule(ctx, access.Rule{TeamID: sec.ID, Pattern: "github.com/**", Role: access.RoleWatcher})
	_, _ = mem.CreateRepoRule(ctx, access.Rule{TeamID: sec.ID, Pattern: "github.com/kubernetes/kubernetes", Role: access.RoleReviewer})
	res := access.NewResolver(mem)

	g, _ := res.GrantOn(ctx, ann, "github.com/kubernetes/kubernetes")
	if !g.Decide || !g.Watch || !reflect.DeepEqual(g.Teams, []string{"platform", "security"}) {
		t.Errorf("ann on k8s = %+v", g)
	}
	g, _ = res.GrantOn(ctx, bob, "github.com/kubernetes/kubectl")
	if g.Decide || !g.Watch {
		t.Errorf("bob (watcher) on kubectl = %+v", g)
	}
	g, _ = res.GrantOn(ctx, eve, "github.com/kubernetes/kubernetes")
	if g.Decide || g.Watch {
		t.Errorf("eve (no team) = %+v", g)
	}
	if g, _ := res.GrantOn(ctx, 0, "github.com/kubernetes/kubernetes"); g.Decide {
		t.Error("the bootstrap admin id holds a team grant")
	}
	owners, _ := res.OwnersOf(ctx, "github.com/kubernetes/kubernetes")
	if !reflect.DeepEqual(owners, []access.Owner{{plat.ID, "platform", access.RoleReviewer}, {sec.ID, "security", access.RoleReviewer}}) {
		t.Errorf("owners = %+v", owners)
	}
	owners, _ = res.OwnersOf(ctx, "github.com/golang/go")
	if !reflect.DeepEqual(owners, []access.Owner{{sec.ID, "security", access.RoleWatcher}}) {
		t.Errorf("owners of go = %+v", owners)
	}
	sc, _ := res.ScopeOf(ctx, bob)
	if !sc.CanDecideAny() || sc.Decides("github.com/kubernetes/kubectl") || !sc.Decides("github.com/kubernetes/kubernetes") || !sc.Watches("github.com/x/y") {
		t.Errorf("bob's scope is wrong")
	}
	if sc, _ := res.ScopeOf(ctx, eve); sc.CanDecideAny() || sc.Watches("github.com/x/y") {
		t.Error("eve's scope is not empty")
	}
}
