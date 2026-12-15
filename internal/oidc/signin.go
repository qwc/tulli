package oidc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
)

// Claims is what a provider said about the person, normalized across types
// (spec §5.4). The web layer fills it from the verified ID token (or, for
// github, from the API).
type Claims struct {
	Subject       string   // entra: oid; github: numeric id; otherwise sub
	Email         string   // "" when the provider sent none
	EmailVerified bool     // email_verified, or GitHub's primary verified email
	Name          string   // display name (may be empty)
	Groups        []string // values of the provider's groups claim (google: hd; github: orgs and org/team)
	AMR           []string // authentication methods (require_mfa)
}

// Refusal is a sign-in the rules refuse. Reason is for the audit log; the
// person sees one generic message.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return "sign-in refused: " + r.Reason }

func refuse(format string, a ...any) error { return &Refusal{Reason: fmt.Sprintf(format, a...)} }

// IsRefusal reports whether err is a rule refusal (as opposed to a store or
// network failure).
func IsRefusal(err error) bool {
	var r *Refusal
	return errors.As(err, &r)
}

// Admit applies the access rules: allowed, require_mfa, and the role. managed
// is true when the provider has a role_map, so the IdP decides the role on
// every sign-in.
func (p Provider) Admit(c Claims) (role auth.Role, managed bool, err error) {
	if c.Subject == "" {
		return "", false, refuse("the provider sent no subject")
	}
	if len(p.Allowed) > 0 && !intersects(p.Allowed, c.Groups, p.Type == TypeGoogle) {
		return "", false, refuse("not in an allowed %s", p.allowedNoun())
	}
	if p.RequireMFA && !slices.Contains(c.AMR, "mfa") {
		return "", false, refuse("no multi-factor authentication (amr lacks mfa)")
	}
	admins, reviewers := p.RoleMap[RoleAdmin], p.RoleMap[RoleReviewer]
	managed = len(admins) > 0 || len(reviewers) > 0
	switch {
	case intersects(admins, c.Groups, false):
		role = auth.RoleAdmin
	case intersects(reviewers, c.Groups, false):
		role = auth.RoleReviewer
	default:
		role = auth.RoleViewer
	}
	return role, managed, nil
}

func (p Provider) allowedNoun() string {
	switch p.Type {
	case TypeGoogle:
		return "hosted domain"
	case TypeGitHub:
		return "org or team"
	}
	return "group"
}

// intersects reports whether any value is in both lists; fold compares case
// insensitively (domains).
func intersects(want, have []string, fold bool) bool {
	for _, w := range want {
		for _, h := range have {
			if w == h || (fold && strings.EqualFold(w, h)) {
				return true
			}
		}
	}
	return false
}

// EmailTrusted reports whether the provider vouches for the email: the
// provider verified it, or its domain is one the provider is authoritative
// for. Linking to an existing account requires it.
func (p Provider) EmailTrusted(c Claims) bool {
	if c.Email == "" {
		return false
	}
	if c.EmailVerified {
		return true
	}
	at := strings.LastIndexByte(c.Email, '@')
	if at < 0 {
		return false
	}
	domain := c.Email[at+1:]
	return slices.ContainsFunc(p.TrustedEmailDomains, func(d string) bool { return strings.EqualFold(d, domain) })
}

// Result is a successful sign-in.
type Result struct {
	Account   auth.Account
	Created   bool // a new account
	Linked    bool // the identity was linked to an existing account now
	Converted bool // ... by an admin's SSO mark: the password was removed
	Reenabled bool // the account was disabled as stale and is enabled again
	// TeamsAdded / TeamsRemoved: memberships from this provider that
	// changed (teams' oidc_groups, spec §5.7).
	TeamsAdded, TeamsRemoved []int64
}

// FoldGroups reports whether the provider's group values compare
// case-insensitively (GitHub logins and slugs, Google domains).
func (p Provider) FoldGroups() bool { return p.Type == TypeGitHub || p.Type == TypeGoogle }

// SignIn finds, links or creates the tulli account for the person and
// syncs it (spec §5.4, linking rules). It never takes over a robot, an
// account with a tulli password (unless an admin marked it for this
// provider), or an account of another source.
func SignIn(ctx context.Context, st AccountStore, p Provider, c Claims, now time.Time) (Result, error) {
	role, managed, err := p.Admit(c)
	if err != nil {
		return Result{}, err
	}
	idp := p.IdentityProvider()
	trusted := p.EmailTrusted(c)
	var res Result

	uid, known, err := st.UserByExternalID(ctx, idp, c.Subject)
	if err != nil {
		return Result{}, err
	}
	if !known {
		if c.Email == "" {
			return Result{}, refuse("the provider sent no email address")
		}
		a, exists, err := st.AccountByEmail(ctx, c.Email)
		if err != nil {
			return Result{}, err
		}
		convert := false
		switch {
		case exists && !trusted:
			return Result{}, refuse("an account with this email exists, but the provider does not vouch for the email")
		case exists && a.Kind != auth.KindHuman:
			return Result{}, refuse("the email belongs to a robot account")
		case exists && a.Source != auth.SourceLocal:
			return Result{}, refuse("the email belongs to an account of another sign-in source (%s)", a.Source)
		case exists && a.PasswordHash != "":
			mark, ok, err := st.SSOMarkByUser(ctx, a.UserID)
			if err != nil {
				return Result{}, err
			}
			if !ok || mark.ProviderID != p.ID || !now.Before(mark.ExpiresAt) || !strings.EqualFold(a.Email, c.Email) {
				return Result{}, refuse("the email belongs to a local account with a tulli password; an admin must mark it for single sign-on")
			}
			convert = true
			uid = a.UserID
		case exists:
			uid = a.UserID // pre-created by an admin, no password yet
		default:
			if !managed {
				role = auth.RoleViewer
			}
			uid, err = st.CreateUser(ctx, auth.NewUser{Name: c.Name, Email: c.Email, Role: role,
				Kind: auth.KindHuman, Source: auth.SourceOIDC})
			if err != nil {
				return Result{}, fmt.Errorf("create account: %w", err)
			}
			res.Created = true
		}
		if err := st.LinkExternalID(ctx, uid, idp, c.Subject); err != nil {
			return Result{}, fmt.Errorf("link identity: %w", err)
		}
		if err := st.SetAuthSource(ctx, uid, auth.SourceOIDC); err != nil {
			return Result{}, err
		}
		if convert {
			// No password any more; the epoch bump ends every older session.
			if err := st.SetPasswordHash(ctx, uid, ""); err != nil {
				return Result{}, err
			}
			if _, err := st.DeleteSSOMark(ctx, uid); err != nil {
				return Result{}, err
			}
			if _, err := st.DeleteTOTP(ctx, uid); err != nil {
				return Result{}, err
			}
			res.Converted = true
		}
		res.Linked = !res.Created
	}

	a, ok, err := st.AccountByID(ctx, uid)
	if err != nil {
		return Result{}, err
	}
	if !ok || a.Kind != auth.KindHuman {
		return Result{}, refuse("the linked account is gone or not a person")
	}
	switch a.Disabled {
	case "":
	case auth.DisabledStale:
		// The window closed; signing in through the provider is what
		// reopens it (spec §5.4). Any other disable sticks.
		if err := st.EnableUser(ctx, uid); err != nil {
			return Result{}, err
		}
		a.Disabled = ""
		res.Reenabled = true
	default:
		return Result{}, refuse("account disabled (%s)", a.Disabled)
	}

	name, email := a.Name, a.Email
	if c.Name != "" {
		name = c.Name
	}
	if trusted && !strings.EqualFold(c.Email, a.Email) {
		email = c.Email // only an email the provider vouches for replaces the stored one
	}
	if !managed {
		role = a.Role
	}
	if name != a.Name || email != a.Email || role != a.Role {
		if err := st.UpdateUserProfile(ctx, uid, name, email, role); err != nil {
			return Result{}, fmt.Errorf("sync profile (email taken by another account?): %w", err)
		}
		if a, _, err = st.AccountByID(ctx, uid); err != nil {
			return Result{}, err
		}
	}
	// Teams: replaced at every sign-in through this provider. An error
	// fails the sign-in, so a membership that should have gone never
	// survives silently.
	teams, err := st.ListTeams(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("teams: %w", err)
	}
	res.TeamsAdded, res.TeamsRemoved, err = st.SetSyncedTeams(ctx, uid, access.OIDCSource(p.Slug),
		access.TeamsForOIDC(teams, p.Slug, c.Groups, p.FoldGroups()))
	if err != nil {
		return Result{}, fmt.Errorf("team membership: %w", err)
	}
	if err := st.TouchExternalLogin(ctx, idp, c.Subject, now); err != nil {
		return Result{}, err
	}
	res.Account = a
	return res, nil
}
