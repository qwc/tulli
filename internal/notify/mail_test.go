package notify

import (
	"context"
	"errors"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/mail"
)

type captureSender struct {
	msgs []mail.Message
	fail map[string]bool
}

func (c *captureSender) Send(_ context.Context, m mail.Message) error {
	if c.fail[m.To[0]] {
		return errors.New("mailbox full")
	}
	c.msgs = append(c.msgs, m)
	return nil
}

func TestMailNotifier(t *testing.T) {
	cs := &captureSender{fail: map[string]bool{"bad@corp.example": true}}
	n := NewMailNotifier(cs, "https://tulli.corp.example/")
	err := n.Deliver(context.Background(), Notice{
		RepoID: 7, Repo: "github.com/acme/lib", Refs: []string{"refs/heads/main"}, Reason: "secret found",
		Recipients: []core.Recipient{
			{UserID: 1, Login: "Ann", Email: "ann@corp.example"},
			{UserID: 2, Login: "ci-bot"}, // robot: no mail
			{UserID: 3, Login: "bad@corp.example", Email: "bad@corp.example"},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "bad@corp.example") {
		t.Errorf("err = %v, want the failed recipient named", err)
	}
	if len(cs.msgs) != 1 {
		t.Fatalf("sent %d mails, want 1 (robot skipped, one failed)", len(cs.msgs))
	}
	m := cs.msgs[0]
	if m.To[0] != "ann@corp.example" || m.Subject != "[tulli] quarantined: github.com/acme/lib (refs/heads/main)" {
		t.Errorf("mail = %+v", m)
	}
	for _, want := range []string{"Hello Ann,", "Reason: secret found", "https://tulli.corp.example/repos/7"} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("body lacks %q:\n%s", want, m.Text)
		}
	}
}

func TestMulti_TriesEveryNotifier(t *testing.T) {
	a, b := &captureSender{fail: map[string]bool{"x@y.example": true}}, &captureSender{}
	m := Multi{NewMailNotifier(a, ""), NewMailNotifier(b, "")}
	err := m.Deliver(context.Background(), Notice{Repo: "r", RepoWide: true,
		Recipients: []core.Recipient{{Email: "x@y.example"}}})
	if err == nil || len(b.msgs) != 1 {
		t.Errorf("err %v, second notifier got %d", err, len(b.msgs))
	}
	if strings.Contains(b.msgs[0].Text, "Details:") {
		t.Error("link rendered without a web URL")
	}
}
