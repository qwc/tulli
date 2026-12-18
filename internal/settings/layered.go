package settings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Runtime settings (spec §5.3). The value an admin stores through the API wins
// over the start value from env or a flag; resetting deletes the stored value,
// so the start value (or the built-in default) applies again. The settings are
// a fixed registry of typed keys, each validated by the same parser its env
// value goes through. Secrets never come here.

// Setting keys: the stable IDs of the API (and of a future Terraform resource).
const (
	KeyUpstreamHosts   = "upstream_hosts"
	KeyPublicGitURL    = "public_git_url"
	KeyPublicSSH       = "public_ssh_url"
	KeyPublicWebURL    = "public_web_url"
	KeyRefreshCooldown = "refresh_cooldown"
	KeyTOTPRequired    = "totp_required"
	// The secret scanner's noise rules (spec §6.6, #57).
	KeySecretPlaceholders   = "secret_placeholders"
	KeySecretDowngradePaths = "secret_downgrade_paths"
	// Which dependency CVEs reach the triage queue (spec §8.10).
	KeyDependencyCVETriage = "dependency_cve_triage"
	// How many release tags the own-CVE check looks at (spec §8.10).
	KeyOwnCVETags = "own_cve_tags"
	// Anonymous HTTP fetching (spec §5.9, #19).
	KeyAnonymousFetch           = "anonymous_fetch"
	KeyAnonymousFetchRefuseFrom = "anonymous_fetch_refuse_from"
	// Fetch records: what tulli keeps about who fetched (spec §5.9, #4).
	KeyFetchRecords    = "fetch_records"
	KeyFetchRetention  = "fetch_retention"
	KeyFetchReadNotify = "fetch_read_notify"
)

// Values of fetch_records (spec §5.9).
const (
	FetchRecordsOff         = "off"
	FetchRecordsNotify      = "notify"
	FetchRecordsInvestigate = "investigate"
)

// Bounds of fetch_retention, in days (spec §5.9).
const (
	DefaultFetchRetention = 365
	MinFetchRetention     = 30
	MaxFetchRetention     = 3650
)

// Values of anonymous_fetch (spec §5.9).
const (
	AnonymousFetchOpen   = "open"
	AnonymousFetchWarn   = "warn"
	AnonymousFetchRefuse = "refuse"
)

// DefaultOwnCVETags and MaxOwnCVETags bound own_cve_tags (spec §8.10).
const (
	DefaultOwnCVETags = 5
	MaxOwnCVETags     = 50
)

// Values of dependency_cve_triage (spec §8.10). A dependency whose scope is
// unknown counts as direct.
const (
	DependencyCVETriageOff    = "off"
	DependencyCVETriageDirect = "direct"
	DependencyCVETriageAll    = "all"
)

// Values of totp_required (spec §5.5): which password accounts must use TOTP.
const (
	TOTPRequiredOff      = "off"
	TOTPRequiredAdmins   = "admins"
	TOTPRequiredEveryone = "everyone"
)

// Where an effective value comes from.
const (
	SourceStored  = "stored"
	SourceEnv     = "env"
	SourceDefault = "default"
)

// DefaultRefreshCooldown is the §8.9 default.
const DefaultRefreshCooldown = 72 * time.Hour

// Row is one stored value. Value is the canonical JSON of the setting.
type Row struct {
	Key       string
	Value     json.RawMessage
	UpdatedBy string
	UpdatedAt time.Time
}

// Store persists the stored values.
type Store interface {
	ListSettings(ctx context.Context) ([]Row, error)
	// PutSetting inserts or replaces the stored value of key.
	PutSetting(ctx context.Context, key string, value json.RawMessage, actor string) (Row, error)
	// DeleteSetting removes the stored value; false if there was none.
	DeleteSetting(ctx context.Context, key string) (bool, error)
}

// ErrUnknownKey is returned for a key that is not in the registry.
var ErrUnknownKey = errors.New("no such setting")

// InvalidError is a value that does not validate. Nothing was stored.
type InvalidError struct {
	Key string
	Err error
}

func (e *InvalidError) Error() string { return e.Key + ": " + e.Err.Error() }
func (e *InvalidError) Unwrap() error { return e.Err }

// def is one registry entry.
type def struct {
	key, env, help string
	// parse reads the text form (env, flag, tullictl); never called with "".
	parse func(text string) (any, error)
	// fromJSON reads an API value.
	fromJSON func(raw json.RawMessage) (any, error)
	// toJSON turns a value into what the API shows.
	toJSON func(v any) any
	// dflt is the value when nothing is stored or set in env.
	dflt func(production bool) any
}

var registry = []def{
	{
		key: KeyUpstreamHosts, env: "TULLI_UPSTREAM_HOSTS",
		help: "Hosts tulli mirrors from (host or host:port); * allows any host. " +
			"Allow the host git talks to: golang.org/x/... is fetched from go.googlesource.com.",
		parse: func(s string) (any, error) { return ParseHostPolicy(s) },
		fromJSON: func(raw json.RawMessage) (any, error) {
			var list []string
			if err := json.Unmarshal(raw, &list); err != nil {
				var s string
				if json.Unmarshal(raw, &s) != nil {
					return nil, errors.New(`want a list of hosts, such as ["github.com", "gitlab.com"], or ["*"]`)
				}
				return ParseHostPolicy(s)
			}
			return ParseHostPolicy(strings.Join(list, ","))
		},
		toJSON: func(v any) any {
			h := v.(HostPolicy)
			if h.Any {
				return []string{"*"}
			}
			if h.Hosts == nil {
				return []string{}
			}
			return h.Hosts
		},
		dflt: func(production bool) any {
			if production {
				return HostPolicy{} // fail closed
			}
			return HostPolicy{Any: true}
		},
	},
	urlDef(KeyPublicGitURL, "TULLI_PUBLIC_GIT_URL",
		"Base URL clients use for git over HTTP(S), such as https://git.tulli.example.", ParsePublicGitURL),
	urlDef(KeyPublicSSH, "TULLI_PUBLIC_SSH",
		"Base URL clients use for git over SSH, such as ssh://git@git.tulli.example:2222.", ParsePublicSSH),
	urlDef(KeyPublicWebURL, "TULLI_PUBLIC_WEB_URL",
		"Base URL of the web UI, used in links tulli hands out (mail, set-password links).", ParsePublicGitURL),
	{
		key: KeyRefreshCooldown, env: "TULLI_REFRESH_COOLDOWN",
		help: "How long a staged upstream change waits, from when tulli first saw it, before it is served " +
			"(Go duration such as 72h; 0 = as soon as scanned). A repo's own cooldown wins over it.",
		parse: func(s string) (any, error) { return parseCooldown(s) },
		fromJSON: func(raw json.RawMessage) (any, error) {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, errors.New(`want a duration such as "72h"`)
			}
			return parseCooldown(s)
		},
		toJSON: func(v any) any { return v.(time.Duration).String() },
		dflt:   func(bool) any { return DefaultRefreshCooldown },
	},
	{
		key: KeyTOTPRequired, env: "TULLI_TOTP_REQUIRED",
		help: "Who must use two-factor sign-in (TOTP) to sign in with a password: off, admins or everyone. " +
			"Someone it covers who has none sets it up right after the password. OIDC accounts are not affected.",
		parse: func(s string) (any, error) { return parseTOTPRequired(s) },
		fromJSON: func(raw json.RawMessage) (any, error) {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, errors.New(`want "off", "admins" or "everyone"`)
			}
			return parseTOTPRequired(s)
		},
		toJSON: func(v any) any { return v.(string) },
		dflt:   func(bool) any { return TOTPRequiredOff },
	},
	listDef(KeySecretPlaceholders, "TULLI_SECRET_PLACEHOLDERS",
		"Words that mark a found secret as a placeholder (case ignored): such a finding is LOW, never blocks "+
			"and stays out of the triage queue. One per line or comma-separated; none = no placeholders. "+
			"Applies to new scans.",
		ParseSecretPlaceholders, DefaultSecretPlaceholders),
	listDef(KeySecretDowngradePaths, "TULLI_SECRET_DOWNGRADE_PATHS",
		"Path classes (docs, example, test, vendor) whose secret findings go to triage as MEDIUM "+
			"instead of quarantining; none = every finding outside placeholders quarantines. Applies to new scans.",
		ParseSecretDowngradePaths, DefaultSecretDowngradePaths),
	enumDef(KeyDependencyCVETriage, "TULLI_DEPENDENCY_CVE_TRIAGE",
		"Which CVEs in dependencies reach the triage queue: off, direct (a dependency the project names itself; "+
			"also when the lockfile cannot tell) or all (transitive ones too). The repo page lists every CVE either way, "+
			"and a change applies at once. CVEs in the project itself always reach the queue.",
		DependencyCVETriageDirect, DependencyCVETriageOff, DependencyCVETriageDirect, DependencyCVETriageAll),
	intDef(KeyOwnCVETags, "TULLI_OWN_CVE_TAGS",
		"How many of the newest release tags are checked for CVEs in the project itself, besides the default branch "+
			"(0 = the default branch only). Applies at the next check: after a deep scan, a new tag or a vulnerability DB refresh.",
		DefaultOwnCVETags, 0, MaxOwnCVETags),
	enumDef(KeyAnonymousFetch, "TULLI_ANONYMOUS_FETCH",
		"Fetching over HTTP without a token: open (allowed), warn (allowed, git shows a line asking for a token; "+
			"from anonymous_fetch_refuse_from on, refused) or refuse (401, git then asks its credential helper). "+
			"git shows no text with a 401, so announce the switch with warn first. SSH is never anonymous.",
		AnonymousFetchOpen, AnonymousFetchOpen, AnonymousFetchWarn, AnonymousFetchRefuse),
	timeDef(KeyAnonymousFetchRefuseFrom, "TULLI_ANONYMOUS_FETCH_REFUSE_FROM",
		"With anonymous_fetch = warn: when anonymous fetching stops (a date such as 2027-01-31, midnight UTC, "+
			"or a time such as 2027-01-31T08:00:00+01:00). The warning names it. none = no date."),
	enumDef(KeyFetchRecords, "TULLI_FETCH_RECORDS",
		"What tulli keeps about who fetched (personal data; settle it with your works council): off (nothing about "+
			"people: no user or IP with a fetch, owners alone are told of a quarantine), notify (used only to tell people "+
			"who fetched a quarantined repo; nobody can read it) or investigate (also looked up by admins and security "+
			"officers, with a reason). Lowering it keeps what is stored until fetch_retention removes it.",
		FetchRecordsNotify, FetchRecordsOff, FetchRecordsNotify, FetchRecordsInvestigate),
	intDef(KeyFetchRetention, "TULLI_FETCH_RETENTION",
		"How many days fetch records (with user and IP) are kept; older ones are deleted daily.",
		DefaultFetchRetention, MinFetchRetention, MaxFetchRetention),
	listDef(KeyFetchReadNotify, "TULLI_FETCH_READ_NOTIFY",
		"Mail addresses (works council, data protection officer) that get one short mail per lookup of fetch "+
			"records: who, when, reason and filter, never the results. none = no mail.",
		ParseMailList, []string{}),
}

// ParseMailList checks a list of plain mail addresses (fetch_read_notify).
func ParseMailList(list []string) ([]string, error) {
	out := []string{}
	for _, a := range list {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		p, err := mail.ParseAddress(a)
		if err != nil || p.Name != "" || p.Address != a {
			return nil, fmt.Errorf("%q: want a plain mail address such as dpo@example.org", a)
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// DefaultSecretPlaceholders are the words that mark a secret as a
// placeholder (spec §6.6, #57). Vendor example keys such as AWS's
// AKIAIOSFODNN7EXAMPLE contain "example".
var DefaultSecretPlaceholders = []string{
	"example", "sample", "placeholder", "changeme", "change_me", "change-me",
	"replaceme", "replace_me", "replace-me", "your", "dummy", "redacted",
	"xxxxx", "*****", "${", "{{",
}

// DefaultSecretDowngradePaths are the path classes whose secret hits go to
// triage as MEDIUM instead of quarantining (spec §6.6, #57).
var DefaultSecretDowngradePaths = []string{"docs", "example", "test"}

const maxPlaceholders = 200

// splitList splits a text list on newlines and commas; "none" is the empty
// list (a form cannot send an empty value that means "nothing").
func splitList(s string) []string {
	if strings.EqualFold(strings.TrimSpace(s), "none") {
		return []string{}
	}
	out := []string{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// ParseSecretPlaceholders validates placeholder words: lower-cased,
// deduplicated, each at least 4 characters, or at least 2 when it holds a
// character a base62 or hex token cannot (such as "${"), at most 100. A
// shorter word would silence nearly every finding.
func ParseSecretPlaceholders(words []string) ([]string, error) {
	out := []string{}
	for _, w := range words {
		w = strings.ToLower(strings.TrimSpace(w))
		if w == "" || slices.Contains(out, w) {
			continue
		}
		alnum := strings.IndexFunc(w, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
		}) < 0
		if len(w) > 100 || len(w) < 2 || (alnum && len(w) < 4) {
			return nil, fmt.Errorf("%q: a placeholder word needs at least 4 characters (2 with a symbol such as ${), at most 100", w)
		}
		out = append(out, w)
	}
	if len(out) > maxPlaceholders {
		return nil, fmt.Errorf("at most %d placeholder words", maxPlaceholders)
	}
	return out, nil
}

// ParseSecretDowngradePaths validates path classes: docs, example, test or
// vendor, in that order, deduplicated. Code cannot be downgraded.
func ParseSecretDowngradePaths(classes []string) ([]string, error) {
	allowed := []string{"docs", "example", "test", "vendor"}
	seen := map[string]bool{}
	for _, c := range classes {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" {
			continue
		}
		if !slices.Contains(allowed, c) {
			return nil, fmt.Errorf("%q: want docs, example, test or vendor (code cannot be downgraded)", c)
		}
		seen[c] = true
	}
	out := []string{}
	for _, c := range allowed {
		if seen[c] {
			out = append(out, c)
		}
	}
	return out, nil
}

// listDef is a setting holding a list of strings: text "a, b" or one per
// line ("none" = empty), JSON an array or such a string.
func listDef(key, env, help string, parse func([]string) ([]string, error), dflt []string) def {
	return def{
		key: key, env: env, help: help,
		parse: func(s string) (any, error) { return parse(splitList(s)) },
		fromJSON: func(raw json.RawMessage) (any, error) {
			var list []string
			if err := json.Unmarshal(raw, &list); err != nil {
				var s string
				if json.Unmarshal(raw, &s) != nil {
					return nil, errors.New(`want a list of strings, such as ["a", "b"]`)
				}
				list = splitList(s)
			}
			return parse(list)
		},
		toJSON: func(v any) any { return v.([]string) },
		dflt:   func(bool) any { return slices.Clone(dflt) },
	}
}

// intDef is a setting holding a whole number in [lo, hi].
func intDef(key, env, help string, dflt, lo, hi int) def {
	check := func(n int) (any, error) {
		if n < lo || n > hi {
			return nil, fmt.Errorf("%d: want a number from %d to %d", n, lo, hi)
		}
		return n, nil
	}
	return def{
		key: key, env: env, help: help,
		parse: func(s string) (any, error) {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil {
				return nil, fmt.Errorf("%q: want a number from %d to %d", s, lo, hi)
			}
			return check(n)
		},
		fromJSON: func(raw json.RawMessage) (any, error) {
			var n int
			if err := json.Unmarshal(raw, &n); err != nil {
				var s string
				if json.Unmarshal(raw, &s) != nil {
					return nil, fmt.Errorf("want a number from %d to %d", lo, hi)
				}
				if n, err = strconv.Atoi(strings.TrimSpace(s)); err != nil {
					return nil, fmt.Errorf("%q: want a number from %d to %d", s, lo, hi)
				}
			}
			return check(n)
		},
		toJSON: func(v any) any { return v.(int) },
		dflt:   func(bool) any { return dflt },
	}
}

// timeDef is an optional point in time: a date (midnight UTC) or an RFC 3339
// time; "" or "none" = not set (the zero time).
func timeDef(key, env, help string) def {
	return def{
		key: key, env: env, help: help,
		parse: func(s string) (any, error) { return ParseOptionalTime(s) },
		fromJSON: func(raw json.RawMessage) (any, error) {
			var s *string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, errors.New(`want a date such as "2027-01-31", a time in RFC 3339, or ""`)
			}
			if s == nil {
				return time.Time{}, nil
			}
			return ParseOptionalTime(*s)
		},
		toJSON: func(v any) any {
			if t := v.(time.Time); !t.IsZero() {
				return t.UTC().Format(time.RFC3339)
			}
			return ""
		},
		dflt: func(bool) any { return time.Time{} },
	}
}

// ParseOptionalTime reads a date (2027-01-31, midnight UTC) or an RFC 3339
// time; "" and "none" are the zero time.
func ParseOptionalTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "none") {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q: want a date such as 2027-01-31, a time such as 2027-01-31T08:00:00+01:00, or none", s)
	}
	return t.UTC(), nil
}

// enumDef is a setting holding one of a fixed set of words.
func enumDef(key, env, help, dflt string, values ...string) def {
	want := strings.Join(values[:len(values)-1], ", ") + " or " + values[len(values)-1]
	parse := func(s string) (any, error) {
		v := strings.ToLower(strings.TrimSpace(s))
		if slices.Contains(values, v) {
			return v, nil
		}
		return nil, fmt.Errorf("%q: want %s", s, want)
	}
	return def{
		key: key, env: env, help: help,
		parse: parse,
		fromJSON: func(raw json.RawMessage) (any, error) {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, errors.New("want " + want)
			}
			return parse(s)
		},
		toJSON: func(v any) any { return v.(string) },
		dflt:   func(bool) any { return dflt },
	}
}

func parseTOTPRequired(s string) (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(s)); v {
	case TOTPRequiredOff, TOTPRequiredAdmins, TOTPRequiredEveryone:
		return v, nil
	}
	return "", fmt.Errorf("%q: want off, admins or everyone", s)
}

func urlDef(key, env, help string, parse func(string) (string, error)) def {
	return def{
		key: key, env: env, help: help,
		parse: func(s string) (any, error) { return parse(s) },
		fromJSON: func(raw json.RawMessage) (any, error) {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, errors.New("want a URL string")
			}
			return parse(s)
		},
		toJSON: func(v any) any { return v.(string) },
		dflt:   func(bool) any { return "" },
	}
}

func lookup(key string) (def, bool) {
	for _, d := range registry {
		if d.key == key {
			return d, true
		}
	}
	return def{}, false
}

// Keys lists the registry keys in display order.
func Keys() []string {
	out := make([]string, len(registry))
	for i, d := range registry {
		out[i] = d.key
	}
	return out
}

// EnvName is the env variable key starts from ("" for an unknown key).
func EnvName(key string) string {
	d, _ := lookup(key)
	return d.env
}

// ParseHostPolicy parses the text form of upstream_hosts: "*" is any host,
// otherwise a list as ParseHosts reads it. An empty list is refused: it would
// allow nothing, which is what an unset value means in production.
func ParseHostPolicy(s string) (HostPolicy, error) {
	if strings.TrimSpace(s) == "*" {
		return HostPolicy{Any: true}, nil
	}
	hosts, err := ParseHosts(s)
	if err != nil {
		return HostPolicy{}, err
	}
	if len(hosts) == 0 {
		return HostPolicy{}, errors.New(`an empty host list allows nothing; give hosts, * for any host, or reset the setting`)
	}
	return HostPolicy{Hosts: hosts}, nil
}

func parseCooldown(s string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return 0, fmt.Errorf("cooldown %q: want a duration such as 72h", s)
	}
	if d < 0 {
		return 0, fmt.Errorf("cooldown %q: must not be negative", s)
	}
	return d, nil
}

// canonical is the JSON a value is stored and compared as.
func canonical(d def, v any) json.RawMessage {
	b, _ := json.Marshal(d.toJSON(v))
	return b
}

// sameJSON compares two JSON documents ignoring insignificant whitespace
// (Postgres returns JSONB with its own spacing).
func sameJSON(a, b []byte) bool {
	var ca, cb bytes.Buffer
	if json.Compact(&ca, a) != nil || json.Compact(&cb, b) != nil {
		return false
	}
	return bytes.Equal(ca.Bytes(), cb.Bytes())
}

// View is one setting as the API shows it.
type View struct {
	Key       string     `json:"key"`
	Value     any        `json:"value"`
	Source    string     `json:"source"`
	EnvValue  any        `json:"env_value"`
	Default   any        `json:"default"`
	Env       string     `json:"env"`
	UpdatedBy string     `json:"updated_by"`
	UpdatedAt *time.Time `json:"updated_at"`
	// Invalid is why a stored value is ignored: it no longer validates (a
	// newer tulli may be stricter than the one that stored it).
	Invalid string `json:"invalid"`
	Help    string `json:"-"`
}

// Change describes a write: whether the effective value changed, and the
// effective values before and after (as the API shows them).
type Change struct {
	Changed  bool
	Old, New any
}

// Start holds the start values from env or flags, in their text form, keyed by
// setting key. A missing or empty entry means not set.
type Start map[string]string

// Layered is the runtime Provider: stored value > start value > default. Reads
// come from an immutable snapshot behind an atomic pointer, so the gate does
// no database read per fetch.
type Layered struct {
	store      Store
	start      map[string]any // parsed start values; missing = not set
	production bool
	log        *slog.Logger

	mu   sync.Mutex // serialises writes and reloads
	snap atomic.Pointer[snapshot]
}

type snapshot struct {
	rows  map[string]Row // stored rows, valid or not
	vals  map[string]any // effective values
	views map[string]View
}

// NewLayered validates the start values (a bad one is an error, as before) and
// serves them until the first Reload reads the store.
func NewLayered(st Store, start Start, production bool, log *slog.Logger) (*Layered, error) {
	if log == nil {
		log = slog.Default()
	}
	l := &Layered{store: st, start: map[string]any{}, production: production, log: log}
	var errs []error
	for key, text := range start {
		d, ok := lookup(key)
		if !ok {
			errs = append(errs, fmt.Errorf("%w: %q", ErrUnknownKey, key))
			continue
		}
		if strings.TrimSpace(text) == "" {
			continue
		}
		v, err := d.parse(text)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", d.env, err))
			continue
		}
		l.start[key] = v
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	l.snap.Store(l.build(nil, nil))
	return l, nil
}

// Production reports whether the instance runs in production mode.
func (l *Layered) Production() bool { return l.production }

// build computes a snapshot from the stored rows. prev (may be nil) only
// decides whether an invalid stored value is logged again.
func (l *Layered) build(rows map[string]Row, prev *snapshot) *snapshot {
	s := &snapshot{rows: rows, vals: map[string]any{}, views: map[string]View{}}
	if s.rows == nil {
		s.rows = map[string]Row{}
	}
	for _, d := range registry {
		dflt := d.dflt(l.production)
		v := View{Key: d.key, Env: d.env, Help: d.help, Default: d.toJSON(dflt), Source: SourceDefault}
		val := dflt
		if sv, ok := l.start[d.key]; ok {
			val, v.Source, v.EnvValue = sv, SourceEnv, d.toJSON(sv)
		}
		if row, ok := s.rows[d.key]; ok {
			stored, err := d.fromJSON(row.Value)
			if err != nil {
				v.Invalid = err.Error()
				if prev == nil || prev.views[d.key].Invalid != v.Invalid {
					l.log.Error("stored setting no longer validates; using the start value", "setting", d.key, "err", err)
				}
			} else {
				val, v.Source = stored, SourceStored
				at := row.UpdatedAt.UTC()
				v.UpdatedBy, v.UpdatedAt = row.UpdatedBy, &at
			}
		}
		v.Value = d.toJSON(val)
		s.vals[d.key], s.views[d.key] = val, v
	}
	return s
}

// Reload reads the stored values. On error the previous values stay.
func (l *Layered) Reload(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reloadLocked(ctx)
}

func (l *Layered) reloadLocked(ctx context.Context) error {
	list, err := l.store.ListSettings(ctx)
	if err != nil {
		return err
	}
	rows := make(map[string]Row, len(list))
	for _, r := range list {
		rows[r.Key] = r
	}
	l.snap.Store(l.build(rows, l.snap.Load()))
	return nil
}

// Run reloads every interval until ctx ends. It picks up changes made by
// another replica or directly in the database; writes through this Layered
// take effect at once without it.
func (l *Layered) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := l.Reload(ctx); err != nil && ctx.Err() == nil {
				l.log.Warn("settings reload failed; keeping the current values", "err", err)
			}
		}
	}
}

// Put validates and stores value for key. Storing the value that is already
// stored writes nothing and reports no change.
func (l *Layered) Put(ctx context.Context, key string, value json.RawMessage, actor string) (View, Change, error) {
	d, ok := lookup(key)
	if !ok {
		return View{}, Change{}, ErrUnknownKey
	}
	v, err := d.fromJSON(value)
	if err != nil {
		return View{}, Change{}, &InvalidError{Key: key, Err: err}
	}
	canon := canonical(d, v)

	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.snap.Load()
	before := cur.views[key]
	if row, ok := cur.rows[key]; ok && before.Invalid == "" && sameJSON(row.Value, canon) {
		return before, Change{Old: before.Value, New: before.Value}, nil
	}
	row, err := l.store.PutSetting(ctx, key, canon, actor)
	if err != nil {
		return View{}, Change{}, err
	}
	rows := maps.Clone(cur.rows)
	rows[key] = row
	next := l.build(rows, cur)
	l.snap.Store(next)
	after := next.views[key]
	return after, Change{Changed: true, Old: before.Value, New: after.Value}, nil
}

// Reset deletes the stored value of key, so the start value (or the default)
// applies again. Resetting a key with no stored value changes nothing.
func (l *Layered) Reset(ctx context.Context, key, actor string) (View, Change, error) {
	if _, ok := lookup(key); !ok {
		return View{}, Change{}, ErrUnknownKey
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.snap.Load()
	before := cur.views[key]
	if _, ok := cur.rows[key]; !ok {
		return before, Change{Old: before.Value, New: before.Value}, nil
	}
	if _, err := l.store.DeleteSetting(ctx, key); err != nil {
		return View{}, Change{}, err
	}
	rows := maps.Clone(cur.rows)
	delete(rows, key)
	next := l.build(rows, cur)
	l.snap.Store(next)
	after := next.views[key]
	return after, Change{Changed: true, Old: before.Value, New: after.Value}, nil
}

// Views lists every setting in registry order.
func (l *Layered) Views() []View {
	s := l.snap.Load()
	out := make([]View, len(registry))
	for i, d := range registry {
		out[i] = s.views[d.key]
	}
	return out
}

// View returns one setting.
func (l *Layered) View(key string) (View, bool) {
	v, ok := l.snap.Load().views[key]
	return v, ok
}

// --- Provider ---

func (l *Layered) UpstreamHosts() HostPolicy {
	return l.snap.Load().vals[KeyUpstreamHosts].(HostPolicy)
}
func (l *Layered) PublicGitURL() string { return l.snap.Load().vals[KeyPublicGitURL].(string) }
func (l *Layered) PublicSSH() string    { return l.snap.Load().vals[KeyPublicSSH].(string) }
func (l *Layered) PublicWebURL() string { return l.snap.Load().vals[KeyPublicWebURL].(string) }

// RefreshCooldown is the instance default cooldown (§8.9).
func (l *Layered) RefreshCooldown() time.Duration {
	return l.snap.Load().vals[KeyRefreshCooldown].(time.Duration)
}

// TOTPRequired is who must use TOTP (§5.5): off, admins or everyone.
func (l *Layered) TOTPRequired() string { return l.snap.Load().vals[KeyTOTPRequired].(string) }

// OwnCVETags is how many release tags the own-CVE check looks at (§8.10).
func (l *Layered) OwnCVETags() int { return l.snap.Load().vals[KeyOwnCVETags].(int) }

// AnonymousFetch is anonymous_fetch (§5.9): open, warn or refuse.
func (l *Layered) AnonymousFetch() string { return l.snap.Load().vals[KeyAnonymousFetch].(string) }

// AnonymousFetchRefuseFrom is when warn turns into refuse (§5.9); zero = never.
func (l *Layered) AnonymousFetchRefuseFrom() time.Time {
	return l.snap.Load().vals[KeyAnonymousFetchRefuseFrom].(time.Time)
}

// FetchRecords is fetch_records (§5.9): off, notify or investigate.
func (l *Layered) FetchRecords() string { return l.snap.Load().vals[KeyFetchRecords].(string) }

// FetchRetention is how long fetch records are kept (§5.9).
func (l *Layered) FetchRetention() time.Duration {
	return time.Duration(l.snap.Load().vals[KeyFetchRetention].(int)) * 24 * time.Hour
}

// FetchReadNotify are the addresses told of every fetch lookup (§5.9).
func (l *Layered) FetchReadNotify() []string {
	return l.snap.Load().vals[KeyFetchReadNotify].([]string)
}

// DependencyCVETriage is which dependency CVEs reach the triage queue
// (§8.10): off, direct or all.
func (l *Layered) DependencyCVETriage() string {
	return l.snap.Load().vals[KeyDependencyCVETriage].(string)
}

// SecretPlaceholders is secret_placeholders (#57).
func (l *Layered) SecretPlaceholders() []string {
	return l.snap.Load().vals[KeySecretPlaceholders].([]string)
}

// SecretDowngradePaths is secret_downgrade_paths (#57).
func (l *Layered) SecretDowngradePaths() []string {
	return l.snap.Load().vals[KeySecretDowngradePaths].([]string)
}
