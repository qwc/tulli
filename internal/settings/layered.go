package settings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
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
	UpdatedBy string     `json:"updated_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	// Invalid is why a stored value is ignored: it no longer validates (a
	// newer tulli may be stricter than the one that stored it).
	Invalid string `json:"invalid,omitempty"`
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
