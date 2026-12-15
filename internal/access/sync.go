package access

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
)

// Membership from directories (spec §5.7, PR 3). A source replaces its own
// members of a team at each sign-in or sync; hand-added members stay.

// SourceLDAP is the source of members from LDAP groups.
const SourceLDAP = "ldap"

// OIDCSource is the source of members from an OIDC/GitHub provider; the
// same string as the provider's identity name.
func OIDCSource(slug string) string { return "oidc:" + slug }

const (
	maxGroups     = 50
	maxGroupValue = 500
)

// slugRe matches an OIDC provider slug (internal/oidc keeps the same rule).
var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func cleanValue(v, what string) (string, error) {
	v = strings.TrimSpace(v)
	switch {
	case v == "":
		return "", fmt.Errorf("%s: empty value", what)
	case len(v) > maxGroupValue:
		return "", fmt.Errorf("%s: value too long", what)
	case strings.ContainsFunc(v, unicode.IsControl):
		return "", fmt.Errorf("%s: control characters", what)
	}
	return v, nil
}

// normalizeLDAPGroups trims, checks and deduplicates group DNs (DNs
// compare case-insensitively).
func normalizeLDAPGroups(in []string) ([]string, error) {
	if len(in) > maxGroups {
		return nil, errors.New("ldap_groups: too many groups")
	}
	var out []string
	for _, g := range in {
		v, err := cleanValue(g, "ldap_groups")
		if err != nil {
			return nil, err
		}
		if !strings.Contains(v, "=") {
			return nil, fmt.Errorf("ldap_groups: %q is not a DN (cn=…,ou=…,dc=…)", v)
		}
		if !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, v) }) {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out, nil
}

// normalizeOIDCGroups checks "<slug>:<value>" and deduplicates.
func normalizeOIDCGroups(in []string) ([]string, error) {
	if len(in) > maxGroups {
		return nil, errors.New("oidc_groups: too many groups")
	}
	var out []string
	for _, g := range in {
		v, err := cleanValue(g, "oidc_groups")
		if err != nil {
			return nil, err
		}
		slug, val, ok := strings.Cut(v, ":")
		slug, val = strings.ToLower(strings.TrimSpace(slug)), strings.TrimSpace(val)
		if !ok || !slugRe.MatchString(slug) || val == "" {
			return nil, fmt.Errorf("oidc_groups: %q: want <provider slug>:<value>, e.g. entra:5f1c… or github:acme/platform", v)
		}
		v = slug + ":" + val
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out, nil
}

// OIDCValues are the values t names for the provider slug.
func (t Team) OIDCValues(slug string) []string {
	var out []string
	for _, g := range t.OIDCGroups {
		if s, v, _ := strings.Cut(g, ":"); s == slug {
			out = append(out, v)
		}
	}
	return out
}

// TeamsForOIDC are the teams whose oidc_groups for slug include one of the
// person's group values. fold compares case-insensitively (GitHub and
// Google values are case-insensitive; claim values elsewhere are exact).
func TeamsForOIDC(teams []Team, slug string, groups []string, fold bool) []int64 {
	var out []int64
	for _, t := range teams {
		for _, want := range t.OIDCValues(slug) {
			if slices.ContainsFunc(groups, func(g string) bool {
				return g == want || fold && strings.EqualFold(g, want)
			}) {
				out = append(out, t.ID)
				break
			}
		}
	}
	return out
}

// LDAPGroupsOf is every distinct group DN the teams name.
func LDAPGroupsOf(teams []Team) []string {
	var out []string
	for _, t := range teams {
		for _, g := range t.LDAPGroups {
			if !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, g) }) {
				out = append(out, g)
			}
		}
	}
	return out
}

// TeamsForLDAP are the teams naming one of the DNs the person is in.
func TeamsForLDAP(teams []Team, memberOf []string) []int64 {
	var out []int64
	for _, t := range teams {
		if slices.ContainsFunc(t.LDAPGroups, func(g string) bool {
			return slices.ContainsFunc(memberOf, func(m string) bool { return strings.EqualFold(m, g) })
		}) {
			out = append(out, t.ID)
		}
	}
	return out
}

// TeamNamesOIDCTeam reports whether any team names a GitHub org/team for slug,
// so the provider has to read the person's team list.
func TeamNamesOIDCTeam(teams []Team, slug string) bool {
	for _, t := range teams {
		for _, v := range t.OIDCValues(slug) {
			if strings.Contains(v, "/") {
				return true
			}
		}
	}
	return false
}

// DroppedSources are the sources whose members of the team must go when
// old becomes new: a removed LDAP group drops every LDAP member, a removed
// value of a provider drops that provider's members. They rejoin at the
// next sign-in or sync if another group still qualifies them; until then
// removing a group takes effect at once (fail closed).
func DroppedSources(old, new Team) []string {
	var out []string
	for _, g := range old.LDAPGroups {
		if !slices.ContainsFunc(new.LDAPGroups, func(n string) bool { return strings.EqualFold(n, g) }) {
			out = append(out, SourceLDAP)
			break
		}
	}
	for _, g := range old.OIDCGroups {
		if !slices.Contains(new.OIDCGroups, g) {
			slug, _, _ := strings.Cut(g, ":")
			if src := OIDCSource(slug); !slices.Contains(out, src) {
				out = append(out, src)
			}
		}
	}
	return out
}

// DiffIDs is what replacing have with want adds and removes.
func DiffIDs(have, want []int64) (added, removed []int64) {
	for _, w := range want {
		if !slices.Contains(have, w) && !slices.Contains(added, w) {
			added = append(added, w)
		}
	}
	for _, h := range have {
		if !slices.Contains(want, h) {
			removed = append(removed, h)
		}
	}
	sort.Slice(added, func(i, j int) bool { return added[i] < added[j] })
	sort.Slice(removed, func(i, j int) bool { return removed[i] < removed[j] })
	return added, removed
}
