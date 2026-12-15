package notify

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/mail"
)

// TriageNotifier hears about new work in the triage queue: a scan that
// added findings, and a moved tag held for a human (the triage.pending
// trigger, spec §5.2). *webhook.Dispatcher and *TriageMailer implement it.
type TriageNotifier interface {
	TriageFindings(ctx context.Context, repoID int64, ref string, bySeverity map[string]int) error
	TriageHeld(ctx context.Context, u core.RefUpdate) error
}

// TriageMulti tells several notifiers; every one is tried.
type TriageMulti []TriageNotifier

func (m TriageMulti) TriageFindings(ctx context.Context, repoID int64, ref string, bySeverity map[string]int) error {
	var errs []error
	for _, n := range m {
		errs = append(errs, n.TriageFindings(ctx, repoID, ref, bySeverity))
	}
	return errors.Join(errs...)
}

func (m TriageMulti) TriageHeld(ctx context.Context, u core.RefUpdate) error {
	var errs []error
	for _, n := range m {
		errs = append(errs, n.TriageHeld(ctx, u))
	}
	return errors.Join(errs...)
}

// TriageMailer mails new triage work to the members of the repo's owning
// teams (spec §5.7): one mail per scan that added findings, one per held
// tag. A repo without owners gets no mail; global reviewers watch the
// queue.
type TriageMailer struct {
	sender mail.Sender
	owners *Owners
	baseFn func() string
}

func NewTriageMailer(s mail.Sender, owners *Owners, webBase func() string) *TriageMailer {
	return &TriageMailer{sender: s, owners: owners, baseFn: webBase}
}

func (m *TriageMailer) base() string {
	if m.baseFn == nil {
		return ""
	}
	return strings.TrimRight(m.baseFn(), "/")
}

// oneLine keeps names from upstream (refs) from adding header or body lines.
func oneLine(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }

func (m *TriageMailer) TriageFindings(ctx context.Context, repoID int64, ref string, bySeverity map[string]int) error {
	total := 0
	sevs := make([]string, 0, len(bySeverity))
	for sev, n := range bySeverity {
		total += n
		if n > 0 {
			sevs = append(sevs, sev)
		}
	}
	if total == 0 {
		return nil
	}
	// Worst first; unknown severities last, by name.
	rank := map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
	sort.Slice(sevs, func(i, j int) bool {
		ri, ok := rank[sevs[i]]
		if !ok {
			ri = len(rank)
		}
		rj, ok := rank[sevs[j]]
		if !ok {
			rj = len(rank)
		}
		if ri != rj {
			return ri < rj
		}
		return sevs[i] < sevs[j]
	})
	parts := make([]string, len(sevs))
	for i, sev := range sevs {
		parts[i] = fmt.Sprintf("%d %s", bySeverity[sev], sev)
	}
	return m.send(ctx, repoID, func(repo string) (string, string) {
		subject := fmt.Sprintf("[tulli] needs a decision: %s (%d new on %s)", repo, total, ref)
		var b strings.Builder
		fmt.Fprintf(&b, "A scan of %s added %d finding(s) on %s to the triage queue: %s.\n\n", repo, total, oneLine(ref), strings.Join(parts, ", "))
		if base := m.base(); base != "" {
			fmt.Fprintf(&b, "Triage: %s/triage?repo=%d\n\n", base, repoID)
		}
		return subject, b.String()
	})
}

func (m *TriageMailer) TriageHeld(ctx context.Context, u core.RefUpdate) error {
	return m.send(ctx, u.RepoID, func(repo string) (string, string) {
		subject := fmt.Sprintf("[tulli] tag moved, held for a decision: %s %s", repo, u.Ref)
		var b strings.Builder
		fmt.Fprintf(&b, "Upstream moved %s of %s from %.12s to %.12s. tulli holds the new\n"+
			"commit until someone approves or rejects it.\n\n", oneLine(u.Ref), repo, u.OldSHA, u.NewSHA)
		if base := m.base(); base != "" {
			fmt.Fprintf(&b, "Decide: %s/repos/%s\n\n", base, strconv.FormatInt(u.RepoID, 10))
		}
		return subject, b.String()
	})
}

func (m *TriageMailer) send(ctx context.Context, repoID int64, render func(repo string) (string, string)) error {
	repo, owners, err := m.owners.Recipients(ctx, repoID)
	if err != nil {
		return fmt.Errorf("triage mail: owners: %w", err)
	}
	if len(owners) == 0 {
		return nil
	}
	subject, body := render(repo)
	subject = oneLine(subject)
	var errs []error
	sent := map[string]bool{}
	for _, o := range owners {
		key := strings.ToLower(o.Email)
		if o.Email == "" || sent[key] {
			continue
		}
		sent[key] = true
		text := greeting(o.Recipient) + "\n\n" + body + ownerFooter(o.Teams)
		if err := m.sender.Send(ctx, mail.Message{To: []string{o.Email}, Subject: subject, Text: text}); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", o.Email, err))
		}
	}
	return errors.Join(errs...)
}
