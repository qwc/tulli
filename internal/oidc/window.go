package oidc

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/mail"
)

// The sign-in window (spec §5.4). OIDC has no directory tulli can read, so
// someone who leaves would keep their git and API tokens. Every successful
// sign-in records last_login_at; an account whose last sign-in through its
// provider is older than the provider's max_signin_age is disabled with reason
// stale (sessions end, tokens and SSH keys stop working). The next successful
// sign-in enables it again (SignIn); an admin disable sticks.
//
// People who only use git are told where they look: a banner and the Account
// and Tokens pages (web), one mail NoticeLead before the end, and lines in
// git's own output on every authenticated fetch in that time (Notices).

// NoticeLead is how long before the end people are warned.
const NoticeLead = 7 * 24 * time.Hour

// The sweep's guard, as for the LDAP sync: a run never newly disables more
// than half of a provider's accounts when it has more than guardMinAccounts.
// That is a misconfiguration (or a long outage), not an exodus.
const (
	guardMinAccounts = 5
	maxDisableShare  = 0.5
	sweepActor       = "oidc-window"
)

// WindowStore is what the window needs.
type WindowStore interface {
	Store
	auth.AccountStore
	ListExternalUsers(ctx context.Context, provider string) ([]auth.ExternalUser, error)
	IdentitiesOfUser(ctx context.Context, userID int64) ([]auth.UserIdentity, error)
	// MarkWindowNotice records that the "access ends soon" mail went out.
	MarkWindowNotice(ctx context.Context, provider, subject string, at time.Time) error
	// StaleUserByTokenHash / StaleUserByFingerprint find the owner of an
	// otherwise valid credential whose account the window disabled.
	StaleUserByTokenHash(ctx context.Context, tokenHash string) (int64, bool, error)
	StaleUserByFingerprint(ctx context.Context, fingerprint string) (int64, bool, error)
}

// Window is one account's sign-in window.
type Window struct {
	Provider   string // the provider's name (the sign-in button label)
	Slug       string
	LastSignIn time.Time
	MaxAge     time.Duration
	Ends       time.Time // LastSignIn + MaxAge
}

// Soon reports whether now is within NoticeLead of the end (or past it).
func (w Window) Soon(now time.Time) bool { return !now.Before(w.Ends.Add(-NoticeLead)) }

// Over reports whether the window has closed.
func (w Window) Over(now time.Time) bool { return !now.Before(w.Ends) }

// DaysSince is the number of whole days since the last sign-in.
func (w Window) DaysSince(now time.Time) int { return int(now.Sub(w.LastSignIn) / (24 * time.Hour)) }

// EndDate is the end as a date (UTC), as people are told it.
func (w Window) EndDate() string { return w.Ends.UTC().Format("2006-01-02") }

// AgeText is MaxAge for people: "30 days", or the duration if it is not a
// whole number of days.
func (w Window) AgeText() string { return ageText(w.MaxAge) }

func ageText(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		if n := int(d / (24 * time.Hour)); n != 1 {
			return fmt.Sprintf("%d days", n)
		}
		return "1 day"
	}
	return d.String()
}

func windowFor(p Provider, last time.Time) (Window, bool) {
	if p.MaxSignInAge <= 0 || last.IsZero() {
		return Window{}, false
	}
	return Window{Provider: p.Name, Slug: p.Slug, LastSignIn: last, MaxAge: p.MaxSignInAge, Ends: last.Add(p.MaxSignInAge)}, true
}

// WindowOf is userID's window; false if the account is not linked to a
// provider with a window (local, LDAP, robots, max_signin_age 0) or has no
// recorded sign-in.
func WindowOf(ctx context.Context, st WindowStore, userID int64) (Window, bool, error) {
	ids, err := st.IdentitiesOfUser(ctx, userID)
	if err != nil {
		return Window{}, false, err
	}
	for _, id := range ids {
		slug, ok := strings.CutPrefix(id.Provider, "oidc:")
		if !ok {
			continue
		}
		p, found, err := st.OIDCProviderBySlug(ctx, slug)
		if err != nil {
			return Window{}, false, err
		}
		if !found {
			continue
		}
		if w, ok := windowFor(p, id.LastLoginAt); ok {
			return w, true, nil
		}
	}
	return Window{}, false, nil
}

// Sweeper disables accounts whose window closed and mails those whose window
// closes soon.
type Sweeper struct {
	st     WindowStore
	mailer mail.Sender   // nil = no mail
	webURL func() string // public_web_url, read at use (may be "")
	log    *slog.Logger
}

// NewSweeper builds a sweeper; mailer may be nil.
func NewSweeper(st WindowStore, mailer mail.Sender, webURL func() string, log *slog.Logger) *Sweeper {
	if webURL == nil {
		webURL = func() string { return "" }
	}
	return &Sweeper{st: st, mailer: mailer, webURL: webURL, log: log}
}

// SweepResult counts what one run did.
type SweepResult struct {
	Checked, Disabled, Notified int
	Refused                     []string // provider slugs the guard stopped
}

// Sweep checks every account of every provider with a window, enabled or
// not: a disabled provider's accounts keep being offboarded.
func (s *Sweeper) Sweep(ctx context.Context, now time.Time) (SweepResult, error) {
	var res SweepResult
	providers, err := s.st.ListOIDCProviders(ctx)
	if err != nil {
		return res, err
	}
	for _, p := range providers {
		if p.MaxSignInAge <= 0 {
			continue
		}
		if err := s.sweepProvider(ctx, p, now, &res); err != nil {
			return res, fmt.Errorf("provider %s: %w", p.Slug, err)
		}
	}
	return res, nil
}

type sweepItem struct {
	a auth.Account
	u auth.ExternalUser
	w Window
}

func (s *Sweeper) sweepProvider(ctx context.Context, p Provider, now time.Time, res *SweepResult) error {
	linked, err := s.st.ListExternalUsers(ctx, p.IdentityProvider())
	if err != nil {
		return err
	}
	var accounts int
	var expire, notify []sweepItem
	for _, u := range linked {
		a, ok, err := s.st.AccountByID(ctx, u.UserID)
		if err != nil {
			return err
		}
		if !ok || a.Kind != auth.KindHuman {
			continue
		}
		accounts++
		w, ok := windowFor(p, u.LastLoginAt)
		if !ok || a.Disabled != "" {
			continue // never signed in through it (cannot happen since PR 2), or already disabled
		}
		switch {
		case w.Over(now):
			expire = append(expire, sweepItem{a, u, w})
		case w.Soon(now) && !u.WindowNoticeAt.After(u.LastLoginAt):
			notify = append(notify, sweepItem{a, u, w})
		}
	}
	res.Checked += accounts

	if accounts > guardMinAccounts && float64(len(expire)) > maxDisableShare*float64(accounts) {
		res.Refused = append(res.Refused, p.Slug)
		s.log.Error("oidc window sweep refused: it would disable more than half of the provider's accounts; check the clock and max_signin_age",
			"provider", p.Slug, "would_disable", len(expire), "accounts", accounts)
		expire = nil
	}
	for _, it := range expire {
		if err := s.st.DisableUser(ctx, it.a.UserID, auth.DisabledStale, now); err != nil {
			return err
		}
		res.Disabled++
		logging.Audit(ctx, s.log, "user-disable", logging.Success,
			"user.name", sweepActor, "target.user.id", it.a.UserID, "target.user.email", it.a.Email,
			"reason", fmt.Sprintf("no sign-in through %s since %s (max_signin_age %s)",
				p.Slug, it.u.LastLoginAt.UTC().Format("2006-01-02"), it.w.AgeText()))
	}
	if s.mailer == nil {
		return nil
	}
	for _, it := range notify {
		if it.a.Email == "" {
			continue
		}
		if err := s.mailer.Send(ctx, s.noticeMail(it.a, it.w)); err != nil {
			s.log.Warn("oidc window: notice mail failed (retried next sweep)", "user.id", it.a.UserID, "err", err)
			continue
		}
		if err := s.st.MarkWindowNotice(ctx, p.IdentityProvider(), it.u.Subject, now); err != nil {
			return err
		}
		res.Notified++
	}
	return nil
}

func (s *Sweeper) noticeMail(a auth.Account, w Window) mail.Message {
	where := "at " + loginURL(s.webURL())
	if s.webURL() == "" {
		where = "to tulli's web interface"
	}
	hello := "Hello"
	if a.Name != "" {
		hello += " " + a.Name
	}
	return mail.Message{
		To:      []string{a.Email},
		Subject: "Your tulli access ends on " + w.EndDate(),
		Text: fmt.Sprintf(`%s,

your access to tulli through %s ends on %s: tulli needs you to sign in
at least once every %s, and your last sign-in was on %s.

Sign in %s before then. After that date your git tokens and SSH keys stop
working; signing in again restores them.

— tulli
`, hello, w.Provider, w.EndDate(), w.AgeText(), w.LastSignIn.UTC().Format("2006-01-02"), where),
	}
}

func loginURL(web string) string {
	if web == "" {
		return ""
	}
	return strings.TrimRight(web, "/") + "/login"
}

// RunSweep runs Sweep now and then every interval until ctx ends.
func (s *Sweeper) RunSweep(ctx context.Context, every time.Duration) {
	run := func() {
		res, err := s.Sweep(ctx, time.Now())
		if err != nil {
			s.log.Error("oidc window sweep failed", "err", err)
			return
		}
		if res.Disabled > 0 || res.Notified > 0 || len(res.Refused) > 0 {
			s.log.Info("oidc window sweep", "checked", res.Checked, "disabled", res.Disabled, "notified", res.Notified)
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

// Notices are the lines git shows (spec §5.4): a warning on fetches in the
// last NoticeLead of a window, and an explanation instead of a generic
// authentication failure once a window closed. Lookup errors are logged and
// mean no notice: a notice never blocks or breaks a fetch.
type Notices struct {
	st     WindowStore
	webURL func() string
	log    *slog.Logger
	now    func() time.Time
}

// NewNotices builds the git notices.
func NewNotices(st WindowStore, webURL func() string, log *slog.Logger) *Notices {
	if webURL == nil {
		webURL = func() string { return "" }
	}
	return &Notices{st: st, webURL: webURL, log: log, now: time.Now}
}

// WithClock sets the clock (tests).
func (n *Notices) WithClock(now func() time.Time) *Notices {
	n.now = now
	return n
}

func (n *Notices) signInWhere() string {
	if u := loginURL(n.webURL()); u != "" {
		return "at " + u
	}
	return "to tulli's web interface"
}

// GitWarning is what to tell userID on a fetch: nil, or two lines (without
// git's "remote: " prefix) when the window closes within NoticeLead.
func (n *Notices) GitWarning(ctx context.Context, userID int64) []string {
	if userID == 0 {
		return nil
	}
	w, ok, err := WindowOf(ctx, n.st, userID)
	if err != nil {
		n.log.Warn("oidc window: warning lookup failed", "user.id", userID, "err", err)
		return nil
	}
	now := n.now()
	if !ok || !w.Soon(now) {
		return nil
	}
	return []string{
		fmt.Sprintf("tulli: your access ends on %s (no sign-in for %d days).", w.EndDate(), w.DaysSince(now)),
		"tulli: sign in " + n.signInWhere() + " to keep git working.",
	}
}

// StaleByToken explains a refused token whose owner the window disabled;
// false for every other token (unknown, revoked, an admin disable, …).
func (n *Notices) StaleByToken(ctx context.Context, token string) (string, bool) {
	uid, ok, err := n.st.StaleUserByTokenHash(ctx, auth.HashToken(token))
	return n.stale(ctx, uid, ok, err)
}

// StaleByKey is StaleByToken for an SSH key fingerprint.
func (n *Notices) StaleByKey(ctx context.Context, fingerprint string) (string, bool) {
	uid, ok, err := n.st.StaleUserByFingerprint(ctx, fingerprint)
	return n.stale(ctx, uid, ok, err)
}

func (n *Notices) stale(ctx context.Context, uid int64, ok bool, err error) (string, bool) {
	if err != nil {
		n.log.Warn("oidc window: stale lookup failed", "err", err)
		return "", false
	}
	if !ok {
		return "", false
	}
	w, found, err := WindowOf(ctx, n.st, uid)
	if err != nil || !found {
		return "tulli: your access ended because you have not signed in for too long. Sign in " +
			n.signInWhere() + " to restore it.", true
	}
	return fmt.Sprintf("tulli: your access ended on %s because you have not signed in for %s. Sign in %s to restore it.",
		w.EndDate(), w.AgeText(), n.signInWhere()), true
}
