// Package access is per-repo scoping (spec §5.7, #3): teams, repo rules
// that map upstream patterns to a team as reviewer or watcher, and the
// grants a user has on a repo. Global roles stay global; a grant only adds.
// Scopes govern decisions and routing, never fetching or seeing (upstreams
// are public).
package access

import (
	"codeberg.org/qwc/tulli/internal/fielderr"
	"context"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Role is what a repo rule grants.
type Role string

const (
	// RoleReviewer may decide about the repo (every reviewer-guarded action).
	RoleReviewer Role = "reviewer"
	// RoleWatcher gets the repo's work routed to it, without deciding.
	RoleWatcher Role = "watcher"
)

// SourceManual is a member an admin added by hand.
const SourceManual = "manual"

const (
	maxName        = 100
	maxDescription = 500
	maxPattern     = 300
	// MaxMembers bounds a team's hand-added members.
	MaxMembers = 1000
)

var (
	ErrNameTaken  = errors.New("a team with that name exists")
	ErrRuleExists = errors.New("this team already has a rule with that pattern")
	ErrNoTeam     = errors.New("no such team")
	ErrNoUser     = errors.New("no such user")
)

// Team is a group of users that repo rules point to.
type Team struct {
	ID          int64
	Name        string
	Description string
	Members     []int64 // hand-added, sorted
	// LDAPGroups are group DNs whose members (nested groups count) join at
	// sign-in and in the LDAP sync; OIDCGroups are "<slug>:<value>" (a
	// groups-claim value, or org/team for GitHub), joined at sign-in.
	LDAPGroups []string
	OIDCGroups []string
	// Synced are members from those sources; read-only through the API.
	Synced    []SyncedMember
	CreatedAt time.Time
	UpdatedAt time.Time
}

// SyncedMember is a member a source added.
type SyncedMember struct {
	UserID int64
	Source string
}

// Rule maps an upstream pattern to a team.
type Rule struct {
	ID        int64
	TeamID    int64
	Pattern   string
	Role      Role
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Store persists teams and rules (internal/store.Mem, internal/store/pg).
type Store interface {
	ListTeams(ctx context.Context) ([]Team, error)
	TeamByID(ctx context.Context, id int64) (Team, bool, error)
	// CreateTeam / UpdateTeam store name, description and the hand-added
	// members (replaced); ErrNameTaken, ErrNoUser.
	CreateTeam(ctx context.Context, t Team) (Team, error)
	UpdateTeam(ctx context.Context, t Team) (Team, bool, error)
	DeleteTeam(ctx context.Context, id int64) (bool, error)
	ListRepoRules(ctx context.Context) ([]Rule, error)
	RepoRuleByID(ctx context.Context, id int64) (Rule, bool, error)
	// CreateRepoRule / UpdateRepoRule: ErrNoTeam, ErrRuleExists.
	CreateRepoRule(ctx context.Context, r Rule) (Rule, error)
	UpdateRepoRule(ctx context.Context, r Rule) (Rule, bool, error)
	DeleteRepoRule(ctx context.Context, id int64) (bool, error)
	// TeamsOfUser lists the teams userID is a member of (any source).
	TeamsOfUser(ctx context.Context, userID int64) ([]int64, error)
	SyncStore
}

// SyncStore is what a directory source needs to keep memberships.
type SyncStore interface {
	ListTeams(ctx context.Context) ([]Team, error)
	// SetSyncedTeams replaces userID's memberships from source (SourceLDAP
	// or OIDCSource(slug)) with teamIDs and reports what changed. Teams
	// that no longer exist are skipped.
	SetSyncedTeams(ctx context.Context, userID int64, source string, teamIDs []int64) (added, removed []int64, err error)
}

// NormalizeTeam validates a team's name and description and deduplicates
// its members.
func NormalizeTeam(t Team) (Team, error) {
	t.Name = strings.TrimSpace(t.Name)
	t.Description = strings.TrimSpace(t.Description)
	switch {
	case t.Name == "":
		return t, fielderr.New("name", "a team needs a name")
	case len(t.Name) > maxName:
		return t, fielderr.New("name", "the name is too long")
	case strings.ContainsFunc(t.Name, unicode.IsControl), strings.Contains(t.Name, ","):
		return t, fielderr.New("name", "the name may not contain control characters or commas")
	case len(t.Description) > maxDescription:
		return t, fielderr.New("description", "the description is too long")
	case strings.ContainsFunc(t.Description, unicode.IsControl):
		return t, fielderr.New("description", "the description has control characters")
	case len(t.Members) > MaxMembers:
		return t, fielderr.New("members", "too many members")
	}
	var err error
	if t.LDAPGroups, err = normalizeLDAPGroups(t.LDAPGroups); err != nil {
		return t, err
	}
	if t.OIDCGroups, err = normalizeOIDCGroups(t.OIDCGroups); err != nil {
		return t, err
	}
	seen := map[int64]bool{}
	var members []int64
	for _, m := range t.Members {
		if m <= 0 {
			return t, ErrNoUser
		}
		if !seen[m] {
			seen[m] = true
			members = append(members, m)
		}
	}
	sort.Slice(members, func(i, j int) bool { return members[i] < members[j] })
	t.Members = members
	return t, nil
}

// NormalizeRule validates a rule: a known role and a valid pattern.
func NormalizeRule(r Rule) (Rule, error) {
	if r.TeamID <= 0 {
		return r, ErrNoTeam
	}
	switch r.Role {
	case RoleReviewer, RoleWatcher:
	case "":
		return r, fielderr.New("role", "a rule needs a role: reviewer or watcher")
	default:
		return r, fielderr.New("role", "role must be reviewer or watcher")
	}
	p, err := NormalizePattern(r.Pattern)
	if err != nil {
		return r, err
	}
	r.Pattern = p
	return r, nil
}

// NormalizePattern checks an upstream pattern and lowercases it: a literal
// host, then path segments that are literal, * (one segment) or ** (any
// number, none included). A trailing ".git" or "/" is dropped.
func NormalizePattern(p string) (string, error) {
	p = strings.ToLower(strings.TrimSpace(p))
	p = strings.TrimPrefix(strings.TrimPrefix(p, "https://"), "http://")
	p = strings.TrimSuffix(strings.TrimSuffix(p, "/"), ".git")
	if p == "" {
		return "", fielderr.New("pattern", "a rule needs a pattern, e.g. github.com/kubernetes/*")
	}
	if len(p) > maxPattern {
		return "", fielderr.New("pattern", "the pattern is too long")
	}
	segs := strings.Split(p, "/")
	if len(segs) < 2 {
		return "", fielderr.New("pattern", "the pattern needs a host and a path, e.g. github.com/acme/** or github.com/acme/tool")
	}
	if host := segs[0]; host == "" || strings.ContainsAny(host, "*?[]") {
		return "", fielderr.New("pattern", "the host must be written out (no wildcards); a rule for everything would be a global reviewer")
	}
	for _, s := range segs {
		switch {
		case s == "":
			return "", fielderr.New("pattern", "the pattern has an empty segment")
		case s == "*" || s == "**":
		case strings.ContainsAny(s, "*?[]"):
			return "", fielderr.New("pattern", "a wildcard must be a whole segment: * or **")
		case strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }):
			return "", fielderr.New("pattern", "the pattern has spaces or control characters")
		case s == "." || s == "..":
			return "", fielderr.New("pattern", "the pattern has a . or .. segment")
		}
	}
	return p, nil
}

// RepoName is the name patterns match: host/path of an upstream URL,
// lowercased, without scheme and ".git".
func RepoName(upstreamURL string) string {
	s := strings.ToLower(strings.TrimSpace(upstreamURL))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.Index(s, "@"); i >= 0 && i < strings.Index(s+"/", "/") {
		s = s[i+1:] // never expected (no upstream credentials), but never match on them
	}
	return strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
}

// Match reports whether a normalized pattern matches a repo name.
func Match(pattern, repo string) bool {
	return matchSegs(strings.Split(pattern, "/"), strings.Split(strings.ToLower(repo), "/"))
}

func matchSegs(p, r []string) bool {
	for len(p) > 0 {
		if p[0] == "**" {
			rest := p[1:]
			for i := 0; i <= len(r); i++ {
				if matchSegs(rest, r[i:]) {
					return true
				}
			}
			return false
		}
		if len(r) == 0 || (p[0] != "*" && p[0] != r[0]) {
			return false
		}
		p, r = p[1:], r[1:]
	}
	return len(r) == 0
}

// Grant is what a user holds on one repo through teams.
type Grant struct {
	Decide bool     // a reviewer rule matches
	Watch  bool     // any rule matches (reviewer included)
	Teams  []string // names of the teams whose reviewer rules match, sorted
}

// Owner is a team with a matching rule.
type Owner struct {
	TeamID int64
	Team   string
	Role   Role // the strongest of its matching rules
}

// Resolver answers grant questions from the store.
type Resolver struct{ st Store }

// NewResolver builds a resolver.
func NewResolver(st Store) *Resolver { return &Resolver{st: st} }

// GrantOn is userID's grant on repo (a RepoName).
func (r *Resolver) GrantOn(ctx context.Context, userID int64, repo string) (Grant, error) {
	var g Grant
	if userID == 0 {
		return g, nil
	}
	teams, err := r.st.TeamsOfUser(ctx, userID)
	if err != nil || len(teams) == 0 {
		return g, err
	}
	mine := map[int64]bool{}
	for _, t := range teams {
		mine[t] = true
	}
	rules, err := r.st.ListRepoRules(ctx)
	if err != nil {
		return g, err
	}
	names := map[int64]string{}
	for _, rl := range rules {
		if !mine[rl.TeamID] || !Match(rl.Pattern, repo) {
			continue
		}
		g.Watch = true
		if rl.Role == RoleReviewer {
			g.Decide = true
			names[rl.TeamID] = ""
		}
	}
	if len(names) > 0 {
		all, err := r.st.ListTeams(ctx)
		if err != nil {
			return g, err
		}
		for _, t := range all {
			if _, ok := names[t.ID]; ok {
				g.Teams = append(g.Teams, t.Name)
			}
		}
		sort.Strings(g.Teams)
	}
	return g, nil
}

// Scope is the set of repos a user holds grants on, for filtering lists.
type Scope struct {
	rules []Rule // the user's teams' rules
}

// ScopeOf loads userID's rules once.
func (r *Resolver) ScopeOf(ctx context.Context, userID int64) (Scope, error) {
	var sc Scope
	if userID == 0 {
		return sc, nil
	}
	teams, err := r.st.TeamsOfUser(ctx, userID)
	if err != nil || len(teams) == 0 {
		return sc, err
	}
	mine := map[int64]bool{}
	for _, t := range teams {
		mine[t] = true
	}
	rules, err := r.st.ListRepoRules(ctx)
	if err != nil {
		return sc, err
	}
	for _, rl := range rules {
		if mine[rl.TeamID] {
			sc.rules = append(sc.rules, rl)
		}
	}
	return sc, nil
}

// CanDecideAny reports whether the scope holds any reviewer rule.
func (sc Scope) CanDecideAny() bool {
	for _, rl := range sc.rules {
		if rl.Role == RoleReviewer {
			return true
		}
	}
	return false
}

// Decides reports whether a reviewer rule of the scope matches repo.
func (sc Scope) Decides(repo string) bool {
	for _, rl := range sc.rules {
		if rl.Role == RoleReviewer && Match(rl.Pattern, repo) {
			return true
		}
	}
	return false
}

// Watches reports whether any rule of the scope matches repo.
func (sc Scope) Watches(repo string) bool {
	for _, rl := range sc.rules {
		if Match(rl.Pattern, repo) {
			return true
		}
	}
	return false
}

// OwnersOf lists the teams with a matching rule, by name.
func (r *Resolver) OwnersOf(ctx context.Context, repo string) ([]Owner, error) {
	rules, err := r.st.ListRepoRules(ctx)
	if err != nil {
		return nil, err
	}
	best := map[int64]Role{}
	for _, rl := range rules {
		if Match(rl.Pattern, repo) && best[rl.TeamID] != RoleReviewer {
			best[rl.TeamID] = rl.Role
		}
	}
	if len(best) == 0 {
		return nil, nil
	}
	teams, err := r.st.ListTeams(ctx)
	if err != nil {
		return nil, err
	}
	var out []Owner
	for _, t := range teams {
		if role, ok := best[t.ID]; ok {
			out = append(out, Owner{TeamID: t.ID, Team: t.Name, Role: role})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Team < out[j].Team })
	return out, nil
}

// OwnerMember is a member of one or more of a repo's owning teams.
type OwnerMember struct {
	UserID int64
	Teams  []string // the owning teams they are in, by name
}

// OwnerMembers are the members (hand-added and synced) of the teams owning
// repo, each once, with the owning teams they belong to.
func (r *Resolver) OwnerMembers(ctx context.Context, repo string) ([]OwnerMember, error) {
	owners, err := r.OwnersOf(ctx, repo)
	if err != nil || len(owners) == 0 {
		return nil, err
	}
	owning := map[int64]bool{}
	for _, o := range owners {
		owning[o.TeamID] = true
	}
	teams, err := r.st.ListTeams(ctx)
	if err != nil {
		return nil, err
	}
	by := map[int64][]string{}
	for _, t := range teams {
		if !owning[t.ID] {
			continue
		}
		ids := slices.Clone(t.Members)
		for _, m := range t.Synced {
			ids = append(ids, m.UserID)
		}
		for _, id := range ids {
			if !slices.Contains(by[id], t.Name) {
				by[id] = append(by[id], t.Name)
			}
		}
	}
	out := make([]OwnerMember, 0, len(by))
	for id, names := range by {
		sort.Strings(names)
		out = append(out, OwnerMember{UserID: id, Teams: names})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UserID < out[j].UserID })
	return out, nil
}

// OwnerTeamIDs are the IDs of the teams owning repo.
func (r *Resolver) OwnerTeamIDs(ctx context.Context, repo string) ([]int64, error) {
	owners, err := r.OwnersOf(ctx, repo)
	ids := make([]int64, len(owners))
	for i, o := range owners {
		ids[i] = o.TeamID
	}
	return ids, err
}
