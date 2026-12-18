package settings_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/store"
)

func newLayered(t *testing.T, st settings.Store, start settings.Start, production bool) *settings.Layered {
	t.Helper()
	l, err := settings.NewLayered(st, start, production, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	return l
}

func view(t *testing.T, l *settings.Layered, key string) settings.View {
	t.Helper()
	v, ok := l.View(key)
	if !ok {
		t.Fatalf("no view for %s", key)
	}
	return v
}

// The rule of §5.3: stored value > start value > default, and a reset falls
// back to the start value.
func TestLayered_StoredWinsOverEnvAndResetFallsBack(t *testing.T) {
	ctx := context.Background()
	l := newLayered(t, store.NewMem(), settings.Start{settings.KeyUpstreamHosts: "github.com"}, false)

	if got := l.UpstreamHosts(); got.Any || !reflect.DeepEqual(got.Hosts, []string{"github.com"}) {
		t.Fatalf("start value: hosts = %+v", got)
	}
	if v := view(t, l, settings.KeyUpstreamHosts); v.Source != settings.SourceEnv {
		t.Errorf("source = %q, want env", v.Source)
	}

	v, ch, err := l.Put(ctx, settings.KeyUpstreamHosts, json.RawMessage(`["GitHub.com","go.googlesource.com"]`), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !ch.Changed || v.Source != settings.SourceStored || v.UpdatedBy != "alice" || v.UpdatedAt == nil {
		t.Errorf("Put = %+v %+v", v, ch)
	}
	if !reflect.DeepEqual(v.Value, []string{"github.com", "go.googlesource.com"}) ||
		!reflect.DeepEqual(v.EnvValue, []string{"github.com"}) {
		t.Errorf("view value = %v, env = %v", v.Value, v.EnvValue)
	}
	if !l.UpstreamHosts().Allows("go.googlesource.com") {
		t.Error("the stored host is not allowed right after Put")
	}

	v, ch, err = l.Reset(ctx, settings.KeyUpstreamHosts, "alice")
	if err != nil || !ch.Changed || v.Source != settings.SourceEnv {
		t.Fatalf("Reset = %+v %+v %v", v, ch, err)
	}
	if l.UpstreamHosts().Allows("go.googlesource.com") {
		t.Error("the stored host is still allowed after Reset")
	}
	if _, ch, _ := l.Reset(ctx, settings.KeyUpstreamHosts, "alice"); ch.Changed {
		t.Error("a second Reset reported a change")
	}
}

func TestLayered_PutSameValueWritesNothing(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	l := newLayered(t, st, nil, false)
	if _, ch, err := l.Put(ctx, settings.KeyRefreshCooldown, json.RawMessage(`"24h"`), "alice"); err != nil || !ch.Changed {
		t.Fatalf("first Put: %+v %v", ch, err)
	}
	v, ch, err := l.Put(ctx, settings.KeyRefreshCooldown, json.RawMessage(`"1440m"`), "bob") // the same duration
	if err != nil || ch.Changed || v.UpdatedBy != "alice" {
		t.Errorf("same value again: %+v %+v %v; want no change, still by alice", v, ch, err)
	}
	if l.RefreshCooldown() != 24*time.Hour {
		t.Errorf("cooldown = %v", l.RefreshCooldown())
	}
}

func TestLayered_InvalidValuesAreRefusedAndNotStored(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	l := newLayered(t, st, nil, false)
	for key, raw := range map[string]string{
		settings.KeyUpstreamHosts:   `[]`,
		settings.KeyPublicGitURL:    `"ftp://x.example"`,
		settings.KeyPublicSSH:       `"ssh://host.example"`,
		settings.KeyPublicWebURL:    `42`,
		settings.KeyRefreshCooldown: `"-1h"`,
	} {
		_, _, err := l.Put(ctx, key, json.RawMessage(raw), "alice")
		var inv *settings.InvalidError
		if !errors.As(err, &inv) {
			t.Errorf("Put(%s, %s) err = %v, want InvalidError", key, raw, err)
		}
	}
	for _, raw := range []string{`["github.com/owner"]`, `["github.com","*"]`} {
		if _, _, err := l.Put(ctx, settings.KeyUpstreamHosts, json.RawMessage(raw), "alice"); err == nil {
			t.Errorf("Put(upstream_hosts, %s) accepted", raw)
		}
	}
	if rows, _ := st.ListSettings(ctx); len(rows) != 0 {
		t.Errorf("invalid values were stored: %+v", rows)
	}
	if _, _, err := l.Put(ctx, "no_such_key", json.RawMessage(`1`), "alice"); !errors.Is(err, settings.ErrUnknownKey) {
		t.Errorf("unknown key: err = %v", err)
	}
	if _, _, err := l.Reset(ctx, "no_such_key", "alice"); !errors.Is(err, settings.ErrUnknownKey) {
		t.Errorf("unknown key reset: err = %v", err)
	}
}

func TestLayered_HostsAcceptStringAndStar(t *testing.T) {
	ctx := context.Background()
	l := newLayered(t, store.NewMem(), nil, true)
	if _, _, err := l.Put(ctx, settings.KeyUpstreamHosts, json.RawMessage(`"github.com, codeberg.org"`), "a"); err != nil {
		t.Fatal(err)
	}
	if !l.UpstreamHosts().Allows("codeberg.org") {
		t.Error("string form not parsed")
	}
	v, _, err := l.Put(ctx, settings.KeyUpstreamHosts, json.RawMessage(`["*"]`), "a")
	if err != nil || !l.UpstreamHosts().Any || !reflect.DeepEqual(v.Value, []string{"*"}) {
		t.Errorf("[*]: %+v %v", v, err)
	}
}

// Production with no value anywhere fails closed (§5.3); outside production
// unset still means any host.
func TestLayered_ProductionUnsetHostsFailClosed(t *testing.T) {
	prod := newLayered(t, store.NewMem(), nil, true)
	if h := prod.UpstreamHosts(); !h.None() || h.Allows("github.com") {
		t.Errorf("production, unset: %+v allows github.com", h)
	}
	if v := view(t, prod, settings.KeyUpstreamHosts); v.Source != settings.SourceDefault || !reflect.DeepEqual(v.Value, []string{}) {
		t.Errorf("production view = %+v", v)
	}
	dev := newLayered(t, store.NewMem(), nil, false)
	if !dev.UpstreamHosts().Any {
		t.Error("outside production, unset must allow any host")
	}
	if settings.AllowsHost(prod, "x") {
		t.Error("AllowsHost disagrees with the policy")
	}
}

// A stored value that no longer validates is skipped and reported, and tulli
// keeps running on the start value.
func TestLayered_InvalidStoredValueFallsBackToStart(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	if _, err := st.PutSetting(ctx, settings.KeyUpstreamHosts, json.RawMessage(`["bad/host"]`), "old-tulli"); err != nil {
		t.Fatal(err)
	}
	l := newLayered(t, st, settings.Start{settings.KeyUpstreamHosts: "github.com"}, true)
	v := view(t, l, settings.KeyUpstreamHosts)
	if v.Invalid == "" || v.Source != settings.SourceEnv || !l.UpstreamHosts().Allows("github.com") {
		t.Errorf("view = %+v, want invalid + env fallback", v)
	}
	// A valid Put replaces it.
	if _, ch, err := l.Put(ctx, settings.KeyUpstreamHosts, json.RawMessage(`["gitlab.com"]`), "a"); err != nil || !ch.Changed {
		t.Fatalf("Put over invalid: %+v %v", ch, err)
	}
	if v := view(t, l, settings.KeyUpstreamHosts); v.Invalid != "" || v.Source != settings.SourceStored {
		t.Errorf("after Put: %+v", v)
	}
}

func TestLayered_BadStartValueIsAnError(t *testing.T) {
	if _, err := settings.NewLayered(store.NewMem(), settings.Start{settings.KeyPublicSSH: "https://nope"}, false, nil); err == nil {
		t.Error("bad TULLI_PUBLIC_SSH accepted")
	}
	if _, err := settings.NewLayered(store.NewMem(), settings.Start{settings.KeyUpstreamHosts: "  "}, true, nil); err != nil {
		t.Errorf("blank start value is 'not set', got %v", err)
	}
}

// Reload picks up a change made elsewhere (another replica, or SQL).
func TestLayered_ReloadSeesOutsideWrites(t *testing.T) {
	ctx := context.Background()
	st := store.NewMem()
	l := newLayered(t, st, nil, false)
	if _, err := st.PutSetting(ctx, settings.KeyPublicGitURL, json.RawMessage(`"https://git.example"`), "sql"); err != nil {
		t.Fatal(err)
	}
	if l.PublicGitURL() != "" {
		t.Fatal("changed before Reload")
	}
	if err := l.Reload(ctx); err != nil || l.PublicGitURL() != "https://git.example" {
		t.Errorf("after Reload: %q %v", l.PublicGitURL(), err)
	}
}

func TestLayered_ViewsInRegistryOrder(t *testing.T) {
	l := newLayered(t, store.NewMem(), nil, false)
	var got []string
	for _, v := range l.Views() {
		got = append(got, v.Key)
	}
	if !reflect.DeepEqual(got, settings.Keys()) {
		t.Errorf("Views order = %v, want %v", got, settings.Keys())
	}
	if v := view(t, l, settings.KeyRefreshCooldown); v.Value != "72h0m0s" || v.Source != settings.SourceDefault {
		t.Errorf("cooldown default view = %+v", v)
	}
}

// totp_required (spec §5.5): off by default, three values, case ignored,
// anything else refused.
func TestLayered_TOTPRequired(t *testing.T) {
	ctx := context.Background()
	l := newLayered(t, store.NewMem(), nil, false)
	if l.TOTPRequired() != settings.TOTPRequiredOff {
		t.Errorf("default = %q, want off", l.TOTPRequired())
	}
	l = newLayered(t, store.NewMem(), settings.Start{settings.KeyTOTPRequired: " Admins "}, false)
	if l.TOTPRequired() != settings.TOTPRequiredAdmins {
		t.Errorf("start value = %q, want admins", l.TOTPRequired())
	}
	if _, _, err := l.Put(ctx, settings.KeyTOTPRequired, json.RawMessage(`"everyone"`), "a"); err != nil || l.TOTPRequired() != settings.TOTPRequiredEveryone {
		t.Errorf("put everyone: %q %v", l.TOTPRequired(), err)
	}
	for _, bad := range []string{`"sometimes"`, `""`, `true`, `["admins"]`} {
		var inv *settings.InvalidError
		if _, _, err := l.Put(ctx, settings.KeyTOTPRequired, json.RawMessage(bad), "a"); !errors.As(err, &inv) {
			t.Errorf("%s: err %v, want InvalidError", bad, err)
		}
	}
	if _, err := settings.NewLayered(store.NewMem(), settings.Start{settings.KeyTOTPRequired: "yes"}, false, nil); err == nil {
		t.Error("bad TULLI_TOTP_REQUIRED accepted")
	}
}

// The noise rules (spec §6.6, #57): defaults, text and JSON forms, "none",
// and refusals of words that would silence everything or of code.
func TestLayered_SecretNoiseRules(t *testing.T) {
	ctx := context.Background()
	l := newLayered(t, store.NewMem(), nil, false)
	if !reflect.DeepEqual(l.SecretPlaceholders(), settings.DefaultSecretPlaceholders) ||
		!reflect.DeepEqual(l.SecretDowngradePaths(), []string{"docs", "example", "test"}) {
		t.Errorf("defaults = %v / %v", l.SecretPlaceholders(), l.SecretDowngradePaths())
	}
	l = newLayered(t, store.NewMem(), settings.Start{
		settings.KeySecretPlaceholders:   "Example, FOO_BAR\n${\nexample",
		settings.KeySecretDowngradePaths: "Test,docs, test",
	}, false)
	if got := l.SecretPlaceholders(); !reflect.DeepEqual(got, []string{"example", "foo_bar", "${"}) {
		t.Errorf("start placeholders = %v", got)
	}
	if got := l.SecretDowngradePaths(); !reflect.DeepEqual(got, []string{"docs", "test"}) {
		t.Errorf("start downgrade paths = %v", got)
	}
	for raw, want := range map[string][]string{`[]`: {}, `"none"`: {}, `["vendor","docs"]`: {"docs", "vendor"}} {
		if _, _, err := l.Put(ctx, settings.KeySecretDowngradePaths, json.RawMessage(raw), "a"); err != nil ||
			!reflect.DeepEqual(l.SecretDowngradePaths(), want) {
			t.Errorf("put %s: %v %v", raw, l.SecretDowngradePaths(), err)
		}
	}
	if _, _, err := l.Put(ctx, settings.KeySecretPlaceholders, json.RawMessage(`"none"`), "a"); err != nil || len(l.SecretPlaceholders()) != 0 {
		t.Errorf("placeholders none: %v %v", l.SecretPlaceholders(), err)
	}
	for key, bads := range map[string][]string{
		settings.KeySecretPlaceholders:   {`["abc"]`, `["a"]`, `["$"]`, `[" "," x "]`, `42`},
		settings.KeySecretDowngradePaths: {`["code"]`, `["src"]`, `"docs, code"`},
	} {
		for _, bad := range bads {
			var inv *settings.InvalidError
			if _, _, err := l.Put(ctx, key, json.RawMessage(bad), "a"); !errors.As(err, &inv) {
				t.Errorf("%s %s: err %v, want InvalidError", key, bad, err)
			}
		}
	}
	many := make([]string, 201)
	for i := range many {
		many[i] = fmt.Sprintf("word%03d", i)
	}
	raw, _ := json.Marshal(many)
	if _, _, err := l.Put(ctx, settings.KeySecretPlaceholders, raw, "a"); err == nil {
		t.Error("201 placeholder words accepted")
	}
}

// anonymous_fetch_refuse_from takes a date (midnight UTC), an RFC 3339 time
// or none (spec §5.9).
func TestParseOptionalTime(t *testing.T) {
	for in, want := range map[string]time.Time{
		"":                          {},
		"none":                      {},
		"2027-01-31":                time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC),
		"2027-01-31T08:00:00+01:00": time.Date(2027, 1, 31, 7, 0, 0, 0, time.UTC),
	} {
		got, err := settings.ParseOptionalTime(in)
		if err != nil || !got.Equal(want) {
			t.Errorf("%q = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"tomorrow", "31.01.2027", "2027-13-01"} {
		if _, err := settings.ParseOptionalTime(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
