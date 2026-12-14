package notify

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"codeberg.org/qwc/tulli/internal/mail"
)

// MailNotifier mails a quarantine notice to every recipient with an email
// address, one message each (recipients don't see each other).
type MailNotifier struct {
	sender  mail.Sender
	webBase string        // public web UI URL for the repo link; "" = no link
	baseFn  func() string // when set, read on every notice instead of webBase (§5.3)
}

func NewMailNotifier(s mail.Sender, webBase string) *MailNotifier {
	return &MailNotifier{sender: s, webBase: strings.TrimRight(webBase, "/")}
}

// WithWebBase makes the notifier read the public web URL on every notice, so
// a runtime change (spec §5.3) applies without a restart.
func (n *MailNotifier) WithWebBase(fn func() string) *MailNotifier {
	n.baseFn = fn
	return n
}

func (n *MailNotifier) Deliver(ctx context.Context, notice Notice) error {
	base := n.webBase
	if n.baseFn != nil {
		base = strings.TrimRight(n.baseFn(), "/")
	}
	subject, body := renderNotice(notice, base)
	var errs []error
	for _, r := range notice.Recipients {
		if r.Email == "" {
			continue // robots: the log notice is theirs
		}
		greeting := "Hello,"
		if r.Login != "" && r.Login != r.Email {
			greeting = "Hello " + r.Login + ","
		}
		if err := n.sender.Send(ctx, mail.Message{To: []string{r.Email}, Subject: subject, Text: greeting + "\n\n" + body}); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.Email, err))
		}
	}
	return errors.Join(errs...)
}

func renderNotice(n Notice, webBase string) (subject, body string) {
	what := "the whole repository"
	short := "repo-wide"
	if !n.RepoWide {
		what = strings.Join(n.Refs, ", ")
		short = strings.Join(n.Refs, ", ")
	}
	// Keep the subject one line even if a ref name were odd.
	subject = strings.NewReplacer("\r", " ", "\n", " ").Replace("[tulli] quarantined: " + n.Repo + " (" + short + ")")
	var b strings.Builder
	fmt.Fprintf(&b, "You fetched %s through tulli. tulli has since quarantined %s.\n\n", n.Repo, what)
	if n.Reason != "" {
		fmt.Fprintf(&b, "Reason: %s\n\n", n.Reason)
	}
	b.WriteString("tulli no longer serves it. If you built or ran code from it, check what you\n" +
		"fetched before the quarantine and ask the reviewers how to proceed.\n\n")
	if webBase != "" {
		fmt.Fprintf(&b, "Details: %s/repos/%s\n\n", webBase, strconv.FormatInt(n.RepoID, 10))
	}
	b.WriteString("You get this mail because your account fetched this repository.\n")
	return subject, b.String()
}

// Multi delivers to several notifiers; every one is tried.
type Multi []Notifier

func (m Multi) Deliver(ctx context.Context, n Notice) error {
	var errs []error
	for _, x := range m {
		if err := x.Deliver(ctx, n); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
