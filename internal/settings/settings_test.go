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
