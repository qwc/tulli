package settings

import (
	"reflect"
	"testing"
)

func TestParseHosts(t *testing.T) {
	cases := []struct {
		in      string
		want    []string
		wantErr bool
	}{
		{"", nil, false},
		{"*", nil, false},
		{"github.com", []string{"github.com"}, false},
		{"github.com, GitLab.com  codeberg.org\n", []string{"github.com", "gitlab.com", "codeberg.org"}, false},
		{"https://github.com/,github.com", []string{"github.com"}, false},
		{"git.example.org:8443", []string{"git.example.org:8443"}, false},
		{"github.com/owner", nil, true},
		{"user@github.com", nil, true},
		{"*.github.com", nil, true},
		{"github.com,*", nil, true}, // "*" only on its own
		// A browser's textarea sends one host per line as CRLF.
		{"github.com\r\ngitlab.com\r\n", []string{"github.com", "gitlab.com"}, false},
		{"github.com\rgitlab.com\t\vcodeberg.org", []string{"github.com", "gitlab.com", "codeberg.org"}, false},
		{"git\x00hub.com", nil, true},
	}
	for _, tc := range cases {
		got, err := ParseHosts(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseHosts(%q) err = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseHosts(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestAllowsHost(t *testing.T) {
	p := Static{Hosts: []string{"github.com", "git.example.org:8443"}}
	for host, want := range map[string]bool{
		"github.com":           true,
		"GitHub.com":           true,
		"git.example.org:8443": true,
		"git.example.org":      false, // the port is part of the entry
		"192.168.1.10":         false,
		"localhost:3000":       false,
		"github.com.evil.org":  false,
	} {
		if got := AllowsHost(p, host); got != want {
			t.Errorf("AllowsHost(%q) = %v, want %v", host, got, want)
		}
	}
	if !AllowsHost(Static{}, "anything") || !AllowsHost(nil, "anything") {
		t.Error("an empty list must allow any host")
	}
}

func TestParsePublicGitURL(t *testing.T) {
	ok := map[string]string{
		"":                               "",
		"https://git.tulli.example":      "https://git.tulli.example",
		"https://git.tulli.example/":     "https://git.tulli.example",
		"http://localhost:8080":          "http://localhost:8080",
		" https://proxy.example/tulli/ ": "https://proxy.example/tulli",
	}
	for in, want := range ok {
		got, err := ParsePublicGitURL(in)
		if err != nil || got != want {
			t.Errorf("ParsePublicGitURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"git.tulli.example", "ssh://git@x", "https://", "https://u:p@x", "https://x/?a=b", "https://x/#f"} {
		if _, err := ParsePublicGitURL(in); err == nil {
			t.Errorf("ParsePublicGitURL(%q) accepted", in)
		}
	}
}

func TestParsePublicSSH(t *testing.T) {
	ok := map[string]string{
		"":                            "",
		"ssh://git@git.tulli.example": "ssh://git@git.tulli.example",
		"ssh://git@localhost:2222/":   "ssh://git@localhost:2222",
	}
	for in, want := range ok {
		got, err := ParsePublicSSH(in)
		if err != nil || got != want {
			t.Errorf("ParsePublicSSH(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"git@host:2222", "ssh://host:2222", "ssh://git@host/path", "https://git@host", "ssh://git:pw@host"} {
		if _, err := ParsePublicSSH(in); err == nil {
			t.Errorf("ParsePublicSSH(%q) accepted", in)
		}
	}
}
