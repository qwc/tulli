// Package settings holds operator settings that more than one component reads
// (the gate, the web UI). Today they come from the environment; an admin page
// will later be able to change them at runtime. Callers read through Provider,
// so that swap does not touch them.
package settings

import (
	"fmt"
	"strings"
)

// Provider is the read side of the operator settings.
type Provider interface {
	// UpstreamHosts lists the upstream hosts tulli mirrors from (lowercase,
	// host or host:port). Nil means any host.
	UpstreamHosts() []string
}

// Static is a Provider with fixed values (from the environment).
type Static struct {
	Hosts []string
}

func (s Static) UpstreamHosts() []string { return s.Hosts }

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
