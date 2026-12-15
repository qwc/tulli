package ldapauth

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
)

// The periodic directory sync (offboarding). Sign-in alone only learns about a
// person when they sign in; someone who left keeps their session, tokens and
// SSH keys. The sync looks up every directory-linked account by its stable id:
//
//   - gone, disabled in AD, or out of the allowed group → the account is
//     disabled (sessions end, tokens and keys stop working; nothing deleted);
//   - otherwise name, email and role are re-synced (a demotion lands within
//     one interval) and a sync-disabled account is enabled again.
//
// An account an admin disabled stays disabled. If the directory cannot be
// read the run changes nothing, and a run that would disable more than half
// of the accounts refuses: that is a broken base DN or filter, not an exodus.

// Guard against a misconfiguration disabling everyone.
const (
	maxDisableShare   = 0.5
	guardMinAccounts  = 5
	syncActor         = "ldap-sync"
	notFoundOrRetired = "not found in the directory (deleted, disabled or no longer matching the user filter)"
)

// SyncResult counts what one run did.
type SyncResult struct {
	Checked, Updated, Disabled, Enabled int
	// Refused is set when the guard stopped the run before it changed anything.
	Refused bool
}

type syncPlan struct {
	userID int64
	du     directoryUser
	why    string // non-empty: should be disabled
}

// Sync checks every directory-linked account once.
func (p *Provider) Sync(ctx context.Context, now time.Time) (SyncResult, error) {
	var res SyncResult
	linked, err := p.store.ListExternalUsers(ctx, ProviderName)
	if err != nil || len(linked) == 0 {
		return res, err
	}
	conn, err := p.connect(ctx)
	if err != nil {
		return res, fmt.Errorf("directory unreachable, nothing changed: %w", err)
	}
	defer conn.Close()

	// The user filter with every {login} as a presence test: "is still a
	// person tulli would let sign in" (enabled, right object class).
	active := strings.ReplaceAll(p.cfg.UserFilter, "{login}", "*")
	if _, err := ldap.CompileFilter(active); err != nil {
		return res, fmt.Errorf("user filter without {login} does not compile: %w", err)
	}

	teams, err := p.store.ListTeams(ctx)
	if err != nil {
		return res, fmt.Errorf("teams: %w", err)
	}

	// Read everything first; a lookup error aborts before any change.
	plans := make([]syncPlan, 0, len(linked))
	for _, u := range linked {
		sf, err := p.subjectFilter(u.Subject)
		if err != nil {
			p.log.Warn("ldap sync: skipping account", "user.id", u.UserID, "err", err)
			continue
		}
		entries, err := p.searchPeople(conn, "(&"+sf+active+")", 2)
		if err != nil {
			return res, fmt.Errorf("lookup of user %d failed, nothing changed: %w", u.UserID, err)
		}
		pl := syncPlan{userID: u.UserID}
		switch len(entries) {
		case 0:
			pl.why = notFoundOrRetired
		case 1:
			pl.du, pl.why, err = p.describe(conn, entries[0], teams)
			if err != nil {
				return res, fmt.Errorf("group check for user %d failed, nothing changed: %w", u.UserID, err)
			}
		default:
			p.log.Warn("ldap sync: stable id matches several entries; skipping", "user.id", u.UserID)
			continue
		}
		plans = append(plans, pl)
	}
	res.Checked = len(plans)

	// The guard counts accounts that would newly be disabled.
	newly := 0
	for _, pl := range plans {
		if pl.why == "" {
			continue
		}
		if a, ok, err := p.store.AccountByID(ctx, pl.userID); err == nil && ok && a.Disabled == "" {
			newly++
		}
	}
	if len(plans) > guardMinAccounts && float64(newly) > maxDisableShare*float64(len(plans)) {
		res.Refused = true
		p.log.Error("ldap sync refused: it would disable more than half of the directory accounts; check TULLI_LDAP_USER_BASE / filters",
			"would_disable", newly, "accounts", len(plans))
		return res, nil
	}

	for _, pl := range plans {
		a, ok, err := p.store.AccountByID(ctx, pl.userID)
		if err != nil {
			return res, err
		}
		if !ok {
			continue
		}
		if pl.why != "" {
			// Out of the directory: out of its teams too.
			if err := access.ApplySync(ctx, p.store, p.log, a.UserID, access.SourceLDAP, nil); err != nil {
				return res, err
			}
			if a.Disabled == "" {
				if err := p.store.DisableUser(ctx, a.UserID, auth.DisabledByDirectory, now); err != nil {
					return res, err
				}
				res.Disabled++
				logging.Audit(ctx, p.log, "user-disable", logging.Success,
					"user.name", syncActor, "target.user.id", a.UserID, "target.user.email", a.Email, "reason", pl.why)
			}
			continue
		}
		if err := access.ApplySync(ctx, p.store, p.log, a.UserID, access.SourceLDAP, pl.du.Teams); err != nil {
			return res, err
		}
		if a.Disabled == auth.DisabledByDirectory {
			if err := p.store.EnableUser(ctx, a.UserID); err != nil {
				return res, err
			}
			res.Enabled++
			logging.Audit(ctx, p.log, "user-enable", logging.Success,
				"user.name", syncActor, "target.user.id", a.UserID, "target.user.email", pl.du.Email)
		}
		if a.Name != pl.du.Name || a.Email != pl.du.Email || a.Role != pl.du.Role {
			if err := p.store.UpdateUserProfile(ctx, a.UserID, pl.du.Name, pl.du.Email, pl.du.Role); err != nil {
				p.log.Warn("ldap sync: profile update failed (email taken by another account?)", "user.id", a.UserID, "err", err)
				continue
			}
			res.Updated++
			if a.Role != pl.du.Role {
				logging.Audit(ctx, p.log, "user-role-sync", logging.Success,
					"user.name", syncActor, "target.user.id", a.UserID, "from", string(a.Role), "to", string(pl.du.Role))
			}
		}
	}
	return res, nil
}

// RunSync runs Sync now and then every interval until ctx ends.
func (p *Provider) RunSync(ctx context.Context, every time.Duration) {
	run := func() {
		res, err := p.Sync(ctx, time.Now())
		switch {
		case err != nil:
			p.log.Error("ldap sync failed", "err", err)
		case res.Refused:
			// logged by Sync
		default:
			p.log.Info("ldap sync", "checked", res.Checked, "updated", res.Updated, "disabled", res.Disabled, "enabled", res.Enabled)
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
