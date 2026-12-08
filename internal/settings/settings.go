// Package settings holds operator settings that more than one component reads
// (the gate, the web UI). Today they come from the environment; an admin page
// will later be able to change them at runtime. Callers read through Provider,
// so that swap does not touch them.
package settings

import (
	"fmt"
	"net/url"
	"strings"
)

// Provider is the read side of the operator settings.
type Provider interface {
	// UpstreamHosts lists the upstream hosts tulli mirrors from (lowercase,
	// host or host:port). Nil means any host.
	UpstreamHosts() []string
	// PublicGitURL is the base URL clients use for git over HTTP(S), such as
	// "https://git.tulli.example" (no trailing slash; repos live under
	// /repos/). Empty means not configured.
	PublicGitURL() string
	// PublicSSH is the base URL clients use for git over SSH, such as
	// "ssh://git@git.tulli.example:2222" (no trailing slash). Empty means
	// not configured.
	PublicSSH() string
	// PublicWebURL is the base URL of the web UI, such as
	// "https://tulli.example" (no trailing slash), used in links tulli hands
	// out (set-password links, mail). Empty means not configured.
	PublicWebURL() string
}

// Static is a Provider with fixed values (from the environment).
type Static struct {
	Hosts  []string
	GitURL string
	SSHURL string
	WebURL string
}

func (s Static) UpstreamHosts() []string { return s.Hosts }
func (s Static) PublicGitURL() string    { return s.GitURL }
func (s Static) PublicSSH() string       { return s.SSHURL }
func (s Static) PublicWebURL() string    { return s.WebURL }

// ParsePublicGitURL validates TULLI_PUBLIC_GIT_URL: an http(s) URL with a host
// and nothing after an optional path prefix (a reverse proxy may mount tulli
// under one). The result has no trailing slash. Empty stays empty.
func ParsePublicGitURL(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("public git URL %q: want http(s)://host[:port][/prefix]", s)
	}
	return strings.TrimRight(s, "/"), nil
}

// ParsePublicSSH validates TULLI_PUBLIC_SSH: an ssh:// URL with a user and a
// host, optionally a port, and no path. The result has no trailing slash.
// Empty stays empty.
func ParsePublicSSH(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "ssh" || u.Host == "" || u.User == nil || u.User.Username() == "" ||
		strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("public SSH URL %q: want ssh://user@host[:port]", s)
	}
	if _, hasPass := u.User.Password(); hasPass {
		return "", fmt.Errorf("public SSH URL %q: no password, please", s)
	}
	return strings.TrimRight(s, "/"), nil
}

// AllowsHost reports whether host may be mirrored under p. A nil provider or
// an empty list allows any host.
func AllowsHost(p Provider, host string) bool {
	if p == nil {
		return true
	}
	hosts := p.UpstreamHosts()
	if len(hosts) == 0 {
		return true
	}
	host = strings.ToLower(host)
	for _, h := range hosts {
		if h == host {
			return true
		}
	}
	return false
}

// ParseHosts parses an upstream host list such as
// "github.com, gitlab.com codeberg.org". Entries are separated by commas or
// whitespace, lowercased and deduplicated; a scheme and a trailing slash are
// tolerated ("https://github.com/" is github.com). An empty string or "*"
// means any host (nil).
func ParseHosts(s string) ([]string, error) {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	if len(fields) == 1 && fields[0] == "*" {
		return nil, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range fields {
		h := strings.ToLower(f)
		if i := strings.Index(h, "://"); i >= 0 {
			h = h[i+3:]
		}
		h = strings.TrimSuffix(h, "/")
		if h == "" || h == "*" || strings.ContainsAny(h, "/@?#*") {
			return nil, fmt.Errorf("upstream host %q: want a host name such as github.com (or host:port)", f)
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}
