package web

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// gitWith runs git with only cfg as its configuration (no system/global
// files from the machine running the tests) inside a scratch repo.
func gitWith(t *testing.T, cfg string) func(args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "tulli.gitconfig")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(dir, "repo")
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+cfgPath, "HOME="+dir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s\nconfig:\n%s", args, err, out, cfg)
		}
		return strings.TrimSpace(string(out))
	}
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	run("init", "-q")
	return run
}

// remoteURLs registers url as a remote and returns where git would fetch
// from and push to — git's own reading of the generated rewrite rules.
func remoteURLs(t *testing.T, git func(...string) string, name, url string) (fetch, push string) {
	t.Helper()
	git("remote", "add", name, url)
	return git("remote", "get-url", name), git("remote", "get-url", "--push", name)
}

func TestGitConfig_HTTPS_FetchViaTulliPushUpstream(t *testing.T) {
	cfg := renderGitConfig(gitConfigOpts{
		Base:   "https://git.tulli.example",
		Hosts:  []string{"github.com", "git.corp.example:8443"},
		Bypass: []string{"github.com/myorg", "github.com/other/proj"},
	})
	git := gitWith(t, cfg)

	cases := []struct{ remote, fetch string }{
		// Every spelling of a routed host fetches through tulli.
		{"https://github.com/octocat/hello.git", "https://git.tulli.example/repos/github.com/octocat/hello.git"},
		{"git@github.com:octocat/hello.git", "https://git.tulli.example/repos/github.com/octocat/hello.git"},
		{"ssh://git@github.com/octocat/hello.git", "https://git.tulli.example/repos/github.com/octocat/hello.git"},
		{"https://git.corp.example:8443/team/lib", "https://git.tulli.example/repos/git.corp.example:8443/team/lib"},
		// Bypassed: an org, and a single repo in its .git spelling.
		{"https://github.com/myorg/app.git", "https://github.com/myorg/app.git"},
		{"git@github.com:myorg/app.git", "git@github.com:myorg/app.git"},
		{"https://github.com/other/proj.git", "https://github.com/other/proj.git"},
		// A sibling whose name merely starts with the bypassed repo's name is
		// NOT bypassed (fails toward scanning).
		{"https://github.com/other/project.git", "https://git.tulli.example/repos/github.com/other/project.git"},
		{"https://github.com/myorg-forks/app.git", "https://git.tulli.example/repos/github.com/myorg-forks/app.git"},
		// Unrouted hosts are untouched.
		{"https://example.org/x/y.git", "https://example.org/x/y.git"},
	}
	for i, c := range cases {
		fetch, push := remoteURLs(t, git, "r"+string(rune('a'+i)), c.remote)
		if fetch != c.fetch {
			t.Errorf("%s: fetch = %s, want %s", c.remote, fetch, c.fetch)
		}
		if push != c.remote {
			t.Errorf("%s: push = %s, want it unchanged (straight upstream)", c.remote, push)
		}
	}

	if got := git("config", "--get-urlmatch", "http.proactiveAuth", "https://git.tulli.example/repos/github.com/a/b"); got != "basic" {
		t.Errorf("proactiveAuth for tulli URLs = %q, want basic", got)
	}
}

func TestGitConfig_SSH(t *testing.T) {
	cfg := renderGitConfig(gitConfigOpts{
		SSH:   true,
		Base:  "ssh://git@git.tulli.example:2222",
		Hosts: []string{"codeberg.org"},
	})
	if strings.Contains(cfg, "proactiveAuth") {
		t.Errorf("SSH fragment carries an HTTP auth setting:\n%s", cfg)
	}
	git := gitWith(t, cfg)
	fetch, push := remoteURLs(t, git, "o", "git@codeberg.org:qwc/tulli.git")
	if want := "ssh://git@git.tulli.example:2222/codeberg.org/qwc/tulli.git"; fetch != want {
		t.Errorf("fetch = %s, want %s", fetch, want)
	}
	if push != "git@codeberg.org:qwc/tulli.git" {
		t.Errorf("push = %s, want upstream", push)
	}
}

func TestGitConfig_Deterministic(t *testing.T) {
	a := renderGitConfig(gitConfigOpts{Base: "https://t", Hosts: []string{"b.org", "a.org"}, Bypass: []string{"b.org/x", "a.org/y"}})
	b := renderGitConfig(gitConfigOpts{Base: "https://t", Hosts: []string{"a.org", "b.org"}, Bypass: []string{"a.org/y", "b.org/x"}})
	if a != b {
		t.Errorf("output depends on input order")
	}
}

func TestParseBypass(t *testing.T) {
	hosts := []string{"github.com", "gitlab.com"}
	got, problems := parseBypass(`
		github.com/myorg
		https://github.com/me/proj.git
		git@gitlab.com:group/sub/repo.git
		ssh://git@github.com/myorg/
		GitHub.com/CaseOrg
		example.org/not-routed
		github.com
		github.com/../etc
		ssh://git@github.com:2222/x
	`, hosts)
	want := []string{"github.com/myorg", "github.com/me/proj", "gitlab.com/group/sub/repo", "github.com/CaseOrg"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("prefixes = %q, want %q", got, want)
	}
	if len(problems) != 4 {
		t.Errorf("problems = %q, want 4 (not routed, no path, dot-dot, ssh port)", problems)
	}
}

func TestCredentialHost(t *testing.T) {
	p, h := credentialHost("https://git.tulli.example:8443/prefix")
	if p != "https" || h != "git.tulli.example:8443" {
		t.Errorf("got %s %s", p, h)
	}
}
