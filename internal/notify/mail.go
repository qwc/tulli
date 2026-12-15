package notify

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"codeberg.org/qwc/tulli/internal/core"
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
	subject, fetchedBody := renderNotice(notice, base, true)
	_, ownerBody := renderNotice(notice, base, false)
	var errs []error
	sent := map[string]bool{} // one mail per address
	send := func(r core.Recipient, body string) {
		key := strings.ToLower(r.Email)
		if r.Email == "" || sent[key] {
			return // robots: the log notice is theirs
		}
		sent[key] = true
		if err := n.sender.Send(ctx, mail.Message{To: []string{r.Email}, Subject: subject, Text: greeting(r) + "\n\n" + body}); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.Email, err))
		}
	}
	for _, r := range notice.Recipients {
		send(r, fetchedBody+"You get this mail because your account fetched this repository.\n")
	}
	for _, o := range notice.Owners {
		send(o.Recipient, ownerBody+ownerFooter(o.Teams))
	}
	return errors.Join(errs...)
}

func greeting(r core.Recipient) string {
	if r.Login != "" && r.Login != r.Email {
		return "Hello " + r.Login + ","
	}
	return "Hello,"
}

// ownerFooter says why an owner gets a mail.
func ownerFooter(teams []string) string {
	noun := "team " + teams[0] + ", which owns"
	if len(teams) > 1 {
		noun = "teams " + strings.Join(teams, ", ") + ", which own"
	}
	return "You get this mail because you are in " + noun + " this repository in tulli.\n"
}

// renderNotice: fetched = the reader fetched the repo (else they own it).
// The body ends before the reason footer.
func renderNotice(n Notice, webBase string, fetched bool) (subject, body string) {
	what := "the whole repository"
	short := "repo-wide"
	if !n.RepoWide {
		what = strings.Join(n.Refs, ", ")
		short = strings.Join(n.Refs, ", ")
	}
	// Keep the subject one line even if a ref name were odd.
	subject = strings.NewReplacer("\r", " ", "\n", " ").Replace("[tulli] quarantined: " + n.Repo + " (" + short + ")")
	var b strings.Builder
	if fetched {
		fmt.Fprintf(&b, "You fetched %s through tulli. tulli has since quarantined %s.\n\n", n.Repo, what)
	} else {
		fmt.Fprintf(&b, "tulli has quarantined %s of %s.\n\n", what, n.Repo)
	}
	if n.Reason != "" {
		fmt.Fprintf(&b, "Reason: %s\n\n", n.Reason)
	}
	if fetched {
		b.WriteString("tulli no longer serves it. If you built or ran code from it, check what you\n" +
			"fetched before the quarantine and ask the reviewers how to proceed.\n\n")
	} else {
		b.WriteString("tulli no longer serves it. Your team can review the findings and decide.\n\n")
	}
	if webBase != "" {
		fmt.Fprintf(&b, "Details: %s/repos/%s\n\n", webBase, strconv.FormatInt(n.RepoID, 10))
	}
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
