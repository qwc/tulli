package oidc_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/mail"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/store"
)

const day = 24 * time.Hour

type fakeMailer struct {
	mu   sync.Mutex
	sent []mail.Message
	fail bool
}

func (f *fakeMailer) Send(_ context.Context, m mail.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("smtp down")
	}
	f.sent = append(f.sent, m)
	return nil
}

func windowed(t *testing.T, mem *store.Mem) oidc.Provider {
	return provider(t, mem, oidc.Provider{Slug: "contoso", Name: "Contoso", Type: oidc.TypeOIDC,
		Issuer: "https://idp.example.org", MaxSignInAge: 30 * day})
}

// person creates an OIDC account linked to p whose last sign-in was ago.
func person(t *testing.T, mem *store.Mem, p oidc.Provider, email string, ago time.Duration) int64 {
	t.Helper()
	ctx := context.Background()
	uid, err := mem.CreateUser(ctx, auth.NewUser{Name: strings.Split(email, "@")[0], Email: email, Role: auth.RoleViewer,
		Kind: auth.KindHuman, Source: auth.SourceOIDC})
	if err != nil {
		t.Fatal(err)
	}
	if err := mem.LinkExternalID(ctx, uid, p.IdentityProvider(), "sub-"+email); err != nil {
		t.Fatal(err)
	}
	if err := mem.TouchExternalLogin(ctx, p.IdentityProvider(), "sub-"+email, now.Add(-ago)); err != nil {
		t.Fatal(err)
	}
	return uid
}

func disabled(t *testing.T, mem *store.Mem, uid int64) auth.DisabledReason {
	t.Helper()
	a, _, _ := mem.AccountByID(context.Background(), uid)
	return a.Disabled
}

func sweeper(mem *store.Mem, m mail.Sender, log *bytes.Buffer) *oidc.Sweeper {
	return oidc.NewSweeper(mem, m, func() string { return "https://tulli.example/" }, slog.New(slog.NewJSONHandler(log, nil)))
}

func TestSweep_DisablesStaleAccountsOnly(t *testing.T) {
	mem := store.NewMem()
	p := windowed(t, mem)
	stale := person(t, mem, p, "stale@example.org", 31*day)
	fresh := person(t, mem, p, "fresh@example.org", 2*day)
	edge := person(t, mem, p, "edge@example.org", 30*day) // exactly at the end: closed
	admin := person(t, mem, p, "admin@example.org", 40*day)
	if err := mem.DisableUser(context.Background(), admin, auth.DisabledByAdmin, now); err != nil {
		t.Fatal(err)
	}
	// A provider with the window off never disables.
	off := provider(t, mem, oidc.Provider{Slug: "off", Type: oidc.TypeOIDC, Issuer: "https://off.example.org"})
	offUser := person(t, mem, off, "off@example.org", 400*day)

	var log bytes.Buffer
	res, err := sweeper(mem, nil, &log).Sweep(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Disabled != 2 || len(res.Refused) != 0 {
		t.Errorf("result = %+v, want 2 disabled", res)
	}
	for uid, want := range map[int64]auth.DisabledReason{stale: auth.DisabledStale, edge: auth.DisabledStale,
		fresh: "", admin: auth.DisabledByAdmin, offUser: ""} {
		if got := disabled(t, mem, uid); got != want {
			t.Errorf("user %d: disabled = %q, want %q", uid, got, want)
		}
	}
	if !strings.Contains(log.String(), `"event.action":"user-disable"`) || !strings.Contains(log.String(), "no sign-in through contoso since") {
		t.Errorf("no audit of the stale disable:\n%s", log.String())
	}
}

func TestSweep_DisabledProviderKeepsOffboarding(t *testing.T) {
	mem := store.NewMem()
	p := windowed(t, mem)
	uid := person(t, mem, p, "pat@example.org", 31*day)
	p.Enabled = false
	if _, _, err := mem.UpdateOIDCProvider(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := sweeper(mem, nil, &bytes.Buffer{}).Sweep(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	if disabled(t, mem, uid) != auth.DisabledStale {
		t.Error("a disabled provider's stale account stayed active")
	}
}

// More than half of more than 5 accounts at once is a misconfiguration (or a
// stopped clock), not an exodus: nobody is disabled.
func TestSweep_GuardRefusesMassDisable(t *testing.T) {
	mem := store.NewMem()
	p := windowed(t, mem)
	var stale []int64
	for i := range 4 {
		stale = append(stale, person(t, mem, p, fmt.Sprintf("s%d@example.org", i), 45*day))
	}
	for i := range 2 {
		person(t, mem, p, fmt.Sprintf("f%d@example.org", i), day)
	}
	var log bytes.Buffer
	res, err := sweeper(mem, nil, &log).Sweep(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Disabled != 0 || len(res.Refused) != 1 || res.Refused[0] != "contoso" {
		t.Errorf("result = %+v, want the guard to refuse", res)
	}
	for _, uid := range stale {
		if disabled(t, mem, uid) != "" {
			t.Errorf("user %d disabled despite the guard", uid)
		}
	}
	if !strings.Contains(log.String(), "sweep refused") {
		t.Error("the refusal is not logged")
	}

	// Exactly half is allowed (4 of 8).
	for i := range 2 {
		person(t, mem, p, fmt.Sprintf("g%d@example.org", i), day)
	}
	if res, _ := sweeper(mem, nil, &log).Sweep(context.Background(), now); res.Disabled != 4 {
		t.Errorf("half: result = %+v, want 4 disabled", res)
	}
}

func TestSweep_MailsOnceBeforeTheEnd(t *testing.T) {
	mem := store.NewMem()
	p := windowed(t, mem)
	soon := person(t, mem, p, "soon@example.org", 24*day) // ends in 6 days
	person(t, mem, p, "later@example.org", 20*day)        // ends in 10 days
	m := &fakeMailer{}
	sw := sweeper(mem, m, &bytes.Buffer{})
	res, err := sw.Sweep(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Notified != 1 || len(m.sent) != 1 {
		t.Fatalf("notified %d, sent %+v", res.Notified, m.sent)
	}
	msg := m.sent[0]
	if msg.To[0] != "soon@example.org" || !strings.Contains(msg.Subject, "2026-12-20") ||
		!strings.Contains(msg.Text, "https://tulli.example/login") || !strings.Contains(msg.Text, "Contoso") ||
		!strings.Contains(msg.Text, "30 days") {
		t.Errorf("mail = %+v", msg)
	}
	if disabled(t, mem, soon) != "" {
		t.Error("a warned account was disabled before its end")
	}

	// Once: the next sweeps send nothing more ...
	if _, err := sw.Sweep(context.Background(), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(m.sent) != 1 {
		t.Errorf("mailed again: %d mails", len(m.sent))
	}
	// ... until the person signs in again and the next window nears its end.
	if err := mem.TouchExternalLogin(context.Background(), p.IdentityProvider(), "sub-soon@example.org", now.Add(2*day)); err != nil {
		t.Fatal(err)
	}
	if _, err := sw.Sweep(context.Background(), now.Add(26*day)); err != nil {
		t.Fatal(err)
	}
	got := 0
	for _, s := range m.sent {
		if s.To[0] == "soon@example.org" {
			got++
		}
	}
	if got != 2 {
		t.Errorf("soon@ got %d mails, want 2 (one per window)", got)
	}
}

func TestSweep_FailedMailIsRetried(t *testing.T) {
	mem := store.NewMem()
	p := windowed(t, mem)
	person(t, mem, p, "soon@example.org", 25*day)
	m := &fakeMailer{fail: true}
	sw := sweeper(mem, m, &bytes.Buffer{})
	if res, err := sw.Sweep(context.Background(), now); err != nil || res.Notified != 0 {
		t.Fatalf("failing SMTP: %+v %v", res, err)
	}
	m.fail = false
	if res, _ := sw.Sweep(context.Background(), now.Add(time.Hour)); res.Notified != 1 {
		t.Errorf("retry: %+v", res)
	}
}

// The sweep's disable stops the account's token at once; signing in through
// the provider enables it again; an admin disable is not undone by signing in.
func TestWindow_StaleTokenStopsAndSignInRestores(t *testing.T) {
	mem := store.NewMem()
	p := windowed(t, mem)
	ctx := context.Background()
	uid := person(t, mem, p, "pat@example.org", 31*day)
	if _, err := mem.CreateToken(ctx, auth.NewToken{UserID: uid, Hash: auth.HashToken("tok"), Name: "laptop",
		Scopes: []auth.Scope{auth.ScopeGit}}); err != nil {
		t.Fatal(err)
	}
	authr := auth.NewDBProvider(mem)
	if _, ok, _ := authr.ByToken(ctx, "tok"); !ok {
		t.Fatal("token does not work before the sweep")
	}
	if _, err := sweeper(mem, nil, &bytes.Buffer{}).Sweep(ctx, now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := authr.ByToken(ctx, "tok"); ok {
		t.Fatal("token still works after the stale disable")
	}

	res, err := oidc.SignIn(ctx, mem, p, oidc.Claims{Subject: "sub-pat@example.org", Email: "pat@example.org", EmailVerified: true}, now)
	if err != nil || !res.Reenabled {
		t.Fatalf("sign-in after the window: %+v %v", res, err)
	}
	if disabled(t, mem, uid) != "" {
		t.Error("still disabled after signing in")
	}
	if _, ok, _ := authr.ByToken(ctx, "tok"); !ok {
		t.Error("token does not work again after signing in")
	}
	w, ok, _ := oidc.WindowOf(ctx, mem, uid)
	if !ok || !w.Ends.Equal(now.Add(30*day)) {
		t.Errorf("window after sign-in = %+v", w)
	}

	if err := mem.DisableUser(ctx, uid, auth.DisabledByAdmin, now); err != nil {
		t.Fatal(err)
	}
	_, err = oidc.SignIn(ctx, mem, p, oidc.Claims{Subject: "sub-pat@example.org", Email: "pat@example.org", EmailVerified: true}, now)
	mustRefuse(t, "admin-disabled", err)
	if disabled(t, mem, uid) != auth.DisabledByAdmin {
		t.Error("signing in undid an admin disable")
	}
}

func TestNotices(t *testing.T) {
	mem := store.NewMem()
	p := windowed(t, mem)
	ctx := context.Background()
	soon := person(t, mem, p, "soon@example.org", 23*day)
	later := person(t, mem, p, "later@example.org", 10*day)
	localUID, _ := mem.CreateUser(ctx, auth.NewUser{Name: "L", Email: "l@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	n := oidc.NewNotices(mem, func() string { return "https://tulli.example" }, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))).
		WithClock(func() time.Time { return now })

	got := n.GitWarning(ctx, soon)
	if len(got) != 2 || got[0] != "tulli: your access ends on 2026-12-21 (no sign-in for 23 days)." ||
		got[1] != "tulli: sign in at https://tulli.example/login to keep git working." {
		t.Errorf("warning = %q", got)
	}
	for name, uid := range map[string]int64{"not soon": later, "local account": localUID, "anonymous": 0} {
		if w := n.GitWarning(ctx, uid); w != nil {
			t.Errorf("%s: warning %q", name, w)
		}
	}

	// Stale credentials get the explanation; others nothing.
	stale := person(t, mem, p, "gone@example.org", 31*day)
	if _, err := mem.CreateToken(ctx, auth.NewToken{UserID: stale, Hash: auth.HashToken("stale-tok"), Name: "x",
		Scopes: []auth.Scope{auth.ScopeGit}}); err != nil {
		t.Fatal(err)
	}
	if err := mem.InsertSSHKey(ctx, stale, "SHA256:gone", "ssh-ed25519 AAAA"); err != nil {
		t.Fatal(err)
	}
	if _, ok := n.StaleByToken(ctx, "stale-tok"); ok {
		t.Error("an active account's token reads as stale")
	}
	if err := mem.DisableUser(ctx, stale, auth.DisabledStale, now); err != nil {
		t.Fatal(err)
	}
	want := "tulli: your access ended on 2026-12-13 because you have not signed in for 30 days. Sign in at https://tulli.example/login to restore it."
	if msg, ok := n.StaleByToken(ctx, "stale-tok"); !ok || msg != want {
		t.Errorf("token: %q %v", msg, ok)
	}
	if msg, ok := n.StaleByKey(ctx, "SHA256:gone"); !ok || msg != want {
		t.Errorf("key: %q %v", msg, ok)
	}
	if _, ok := n.StaleByToken(ctx, "unknown"); ok {
		t.Error("unknown token reads as stale")
	}
	if err := mem.DisableUser(ctx, stale, auth.DisabledByAdmin, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := n.StaleByToken(ctx, "stale-tok"); ok {
		t.Error("an admin disable reads as stale (it must get the generic refusal)")
	}
}
