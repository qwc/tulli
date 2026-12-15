package tokennotice

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/mail"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/webhook"
)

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

type fakeEmit struct {
	events []webhook.TokenExpiringData
	fail   bool
}

func (f *fakeEmit) TokenExpiring(_ context.Context, d webhook.TokenExpiringData) error {
	if f.fail {
		return errors.New("outbox down")
	}
	f.events = append(f.events, d)
	return nil
}

const secret = "s3cr3t-robot-token-value-0123456789abcdef"

func setup(t *testing.T) (*store.Mem, time.Time) {
	t.Helper()
	ctx := context.Background()
	mem := store.NewMem()
	now := time.Now().Truncate(time.Second)
	// Recipients: active human admins with an email only.
	_, _ = mem.CreateUser(ctx, auth.NewUser{Name: "Ada", Email: "ada@example.org", Role: auth.RoleAdmin, Kind: auth.KindHuman})
	_, _ = mem.CreateUser(ctx, auth.NewUser{Email: "rex@example.org", Role: auth.RoleReviewer, Kind: auth.KindHuman})
	gone, _ := mem.CreateUser(ctx, auth.NewUser{Email: "gone@example.org", Role: auth.RoleAdmin, Kind: auth.KindHuman})
	_ = mem.DisableUser(ctx, gone, auth.DisabledByAdmin, now)
	_, _ = mem.CreateUser(ctx, auth.NewUser{Name: "iac", Role: auth.RoleAdmin, Kind: auth.KindRobot})
	ci, _ := mem.CreateUser(ctx, auth.NewUser{Name: "ci-main", Role: auth.RoleViewer, Kind: auth.KindRobot})
	if _, err := mem.CreateToken(ctx, auth.NewToken{UserID: ci, Hash: auth.HashToken(secret), Name: "build",
		Scopes: []auth.Scope{auth.ScopeGit}, ExpiresAt: now.Add(10 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, _ = mem.CreateToken(ctx, auth.NewToken{UserID: ci, Hash: "later", Name: "later",
		Scopes: []auth.Scope{auth.ScopeGit}, ExpiresAt: now.Add(60 * 24 * time.Hour)})
	return mem, now
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// Once, 14 days ahead, to every active human admin by mail and to the
// webhook; never a secret.
func TestSweep_NotifiesAdminsOnce(t *testing.T) {
	mem, now := setup(t)
	m, e := &fakeMailer{}, &fakeEmit{}
	n := New(mem, m, e, func() string { return "https://tulli.example/" }, quiet())
	res, err := n.Sweep(context.Background(), now)
	if err != nil || res.Notified != 1 || res.Mails != 1 {
		t.Fatalf("Sweep = %+v %v, want one token, one mail", res, err)
	}
	if len(m.sent) != 1 || m.sent[0].To[0] != "ada@example.org" {
		t.Fatalf("mails = %+v, want only the active human admin", m.sent)
	}
	msg := m.sent[0]
	for _, want := range []string{"ci-main", "build", now.Add(10 * 24 * time.Hour).UTC().Format("2006-01-02"),
		"https://tulli.example/robots/", "Rotate", "Hello Ada"} {
		if !strings.Contains(msg.Subject+msg.Text, want) {
			t.Errorf("mail misses %q:\n%s\n%s", want, msg.Subject, msg.Text)
		}
	}
	if len(e.events) != 1 || e.events[0].Token != "build" || e.events[0].Robot != "ci-main" || e.events[0].DaysLeft != 9 && e.events[0].DaysLeft != 10 {
		t.Fatalf("events = %+v", e.events)
	}
	raw, _ := json.Marshal(e.events)
	for _, s := range []string{msg.Subject, msg.Text, string(raw)} {
		if strings.Contains(s, secret) || strings.Contains(s, auth.HashToken(secret)) {
			t.Fatal("the notice contains the token secret or its hash")
		}
	}
	// Once: the next runs send nothing.
	for i := 0; i < 2; i++ {
		res, _ = n.Sweep(context.Background(), now.Add(time.Duration(i+1)*time.Hour))
		if res.Notified != 0 {
			t.Fatalf("notice repeated: %+v", res)
		}
	}
	if len(m.sent) != 1 || len(e.events) != 1 {
		t.Fatal("notice repeated")
	}
	// The 60-day token's turn comes 14 days before it expires, not earlier.
	if res, _ := n.Sweep(context.Background(), now.Add(45*24*time.Hour)); res.Notified != 0 {
		t.Errorf("notice 15 days ahead: %+v", res)
	}
	if res, _ := n.Sweep(context.Background(), now.Add(46*24*time.Hour+time.Minute)); res.Notified != 1 {
		t.Errorf("notice 14 days ahead: %+v", res)
	}
}

// A failing webhook enqueue keeps the token for the next run; a failing
// mail does not (the event is out, and the page says "expiring soon").
func TestSweep_Failures(t *testing.T) {
	mem, now := setup(t)
	m, e := &fakeMailer{}, &fakeEmit{fail: true}
	n := New(mem, m, e, nil, quiet())
	if _, err := n.Sweep(context.Background(), now); err == nil {
		t.Fatal("webhook failure not reported")
	}
	e.fail = false
	if res, err := n.Sweep(context.Background(), now); err != nil || res.Notified != 1 {
		t.Fatalf("retry: %+v %v", res, err)
	}
	mem2, now2 := setup(t)
	m2 := &fakeMailer{fail: true}
	n2 := New(mem2, m2, &fakeEmit{}, nil, quiet())
	if res, err := n2.Sweep(context.Background(), now2); err != nil || res.Notified != 1 || res.Mails != 0 {
		t.Fatalf("mail failure: %+v %v", res, err)
	}
	if res, _ := n2.Sweep(context.Background(), now2); res.Notified != 0 {
		t.Error("a mail failure repeats the notice")
	}
	// Without a public URL the mail says where to look.
	n3 := New(store.NewMem(), nil, nil, nil, quiet())
	msg := n3.message(auth.Account{Email: "a@x"}, auth.ExpiringToken{Robot: "r\nBcc: x@evil", TokenName: "t", RobotID: 1, ExpiresAt: now}, 3)
	if !strings.Contains(msg.Text, "on the robot's page in tulli") || strings.Contains(msg.Subject, "\n") {
		t.Errorf("message: %q / %q", msg.Subject, msg.Text)
	}
}

// Without mail and webhooks the sweep still marks tokens (nothing to send).
func TestSweep_NothingConfigured(t *testing.T) {
	mem, now := setup(t)
	n := New(mem, nil, nil, nil, quiet())
	if res, err := n.Sweep(context.Background(), now); err != nil || res.Notified != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}
