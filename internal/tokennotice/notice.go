// Package tokennotice tells admins before a robot token expires (spec §5.6):
// once per token, auth.ExpiryNoticeLead ahead, by mail to every active admin
// with an email and by the webhook event token.expiring. Rotated and revoked
// tokens, and tokens of disabled robots, get no notice. Nothing it sends
// contains a secret: tulli stores only token hashes.
package tokennotice

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/mail"
	"codeberg.org/qwc/tulli/internal/webhook"
)

// Store is what the notice needs.
type Store interface {
	auth.TokenNoticeStore
	ListUsers(ctx context.Context) ([]auth.Identity, error)
	AccountByID(ctx context.Context, userID int64) (auth.Account, bool, error)
}

// Emitter sends the webhook event (webhook.Dispatcher).
type Emitter interface {
	TokenExpiring(ctx context.Context, d webhook.TokenExpiringData) error
}

// Notifier runs the sweep.
type Notifier struct {
	st     Store
	mailer mail.Sender   // nil = no mail
	emit   Emitter       // nil = no webhooks
	webURL func() string // public_web_url, read at use (may be "")
	log    *slog.Logger
}

// New builds a notifier; mailer and emit may be nil.
func New(st Store, mailer mail.Sender, emit Emitter, webURL func() string, log *slog.Logger) *Notifier {
	if webURL == nil {
		webURL = func() string { return "" }
	}
	return &Notifier{st: st, mailer: mailer, emit: emit, webURL: webURL, log: log}
}

// Result counts what one run did.
type Result struct {
	Notified int // tokens
	Mails    int // mails sent
}

// Sweep sends the notices due at now. A token is marked once its notice was
// handed on: the webhook event goes through the durable outbox, and a mail
// that fails is logged, not retried (the robot page shows the token as
// expiring soon anyway). A failing webhook enqueue leaves the token for the
// next run.
func (n *Notifier) Sweep(ctx context.Context, now time.Time) (Result, error) {
	var res Result
	due, err := n.st.ExpiringRobotTokens(ctx, now, now.Add(auth.ExpiryNoticeLead))
	if err != nil || len(due) == 0 {
		return res, err
	}
	admins, err := n.admins(ctx)
	if err != nil {
		return res, err
	}
	for _, t := range due {
		days := int(t.ExpiresAt.Sub(now) / (24 * time.Hour))
		if n.emit != nil {
			if err := n.emit.TokenExpiring(ctx, webhook.TokenExpiringData{RobotID: t.RobotID, Robot: t.Robot,
				TokenID: t.TokenID, Token: t.TokenName, ExpiresAt: t.ExpiresAt, DaysLeft: days}); err != nil {
				return res, fmt.Errorf("token %d: webhook: %w", t.TokenID, err)
			}
		}
		if n.mailer != nil {
			for _, a := range admins {
				if err := n.mailer.Send(ctx, n.message(a, t, days)); err != nil {
					n.log.Warn("token expiry notice: mail failed", "user.id", a.UserID, "token.id", t.TokenID, "err", err)
					continue
				}
				res.Mails++
			}
		}
		if err := n.st.MarkTokenExpiryNotice(ctx, t.TokenID, now); err != nil {
			return res, err
		}
		res.Notified++
		n.log.Info("robot token expires soon: admins notified", "token.id", t.TokenID, "tulli.robot.id", t.RobotID,
			"tulli.token.expires_at", t.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return res, nil
}

// admins are the active human admins with an email.
func (n *Notifier) admins(ctx context.Context) ([]auth.Account, error) {
	users, err := n.st.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	var out []auth.Account
	for _, u := range users {
		if u.Role != auth.RoleAdmin || u.Kind != auth.KindHuman {
			continue
		}
		a, ok, err := n.st.AccountByID(ctx, u.UserID)
		if err != nil {
			return nil, err
		}
		if ok && a.Disabled == "" && a.Email != "" {
			out = append(out, a)
		}
	}
	return out, nil
}

func (n *Notifier) message(a auth.Account, t auth.ExpiringToken, days int) mail.Message {
	hello := "Hello"
	if a.Name != "" {
		hello += " " + a.Name
	}
	where := "on the robot's page in tulli"
	if web := strings.TrimRight(n.webURL(), "/"); web != "" {
		where = "at " + web + "/robots/" + strconv.FormatInt(t.RobotID, 10)
	}
	date := t.ExpiresAt.UTC().Format("2006-01-02")
	return mail.Message{
		To:      []string{a.Email},
		Subject: fmt.Sprintf("tulli: token of robot %s expires on %s", oneLine(t.Robot), date),
		Text: fmt.Sprintf(`%s,

the token %q of the robot %q expires on %s (in %d days). After that the
job that uses it can no longer fetch through tulli.

Rotate it %s: the new token keeps the name and scopes, and the old one
keeps working for a grace period while you update the job's secret.

— tulli
`, hello, oneLine(t.TokenName), oneLine(t.Robot), date, days, where),
	}
}

// oneLine keeps names (admin-entered, but still) from adding lines or
// headers to a mail.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// Run runs Sweep now and then every interval until ctx ends.
func (n *Notifier) Run(ctx context.Context, every time.Duration) {
	run := func() {
		if _, err := n.Sweep(ctx, time.Now()); err != nil {
			n.log.Error("token expiry notice sweep failed", "err", err)
		}
	}
	run()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}
