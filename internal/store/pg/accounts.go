package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// Accounts (spec §5.1).

var _ auth.AccountStore = (*Store)(nil)

func (s *Store) CreateUser(ctx context.Context, u auth.NewUser) (int64, error) {
	src := u.Source
	if src == "" {
		src = auth.SourceLocal
	}
	return s.q.InsertAccount(ctx, sqlc.InsertAccountParams{
		Name: u.Name, Email: ptr(u.Email), Role: string(u.Role), Kind: string(u.Kind), AuthSource: string(src),
		Description: u.Description,
	})
}

func account(id int64, name string, email *string, role, kind string, pwHash *string, epoch int64, src string, disabled *string, officer bool) auth.Account {
	return auth.Account{
		Identity: auth.Identity{
			UserID: id, Login: auth.DisplayName(name, str(email)), Email: str(email),
			Role: auth.Role(role), Kind: auth.Kind(kind),
		},
		Name: name, Email: str(email), PasswordHash: str(pwHash), SessionEpoch: epoch, Source: auth.Source(src),
		Disabled: auth.DisabledReason(str(disabled)), SecurityOfficer: officer,
	}
}

func (s *Store) AccountByEmail(ctx context.Context, email string) (auth.Account, bool, error) {
	if email == "" {
		return auth.Account{}, false, nil
	}
	r, err := s.q.AccountByEmail(ctx, email)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Account{}, false, nil
	}
	if err != nil {
		return auth.Account{}, false, err
	}
	return account(r.ID, r.Name, r.Email, r.Role, r.Kind, r.PasswordHash, r.SessionEpoch, r.AuthSource, r.DisabledReason, r.SecurityOfficer), true, nil
}

func (s *Store) AccountByID(ctx context.Context, userID int64) (auth.Account, bool, error) {
	r, err := s.q.AccountByID(ctx, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Account{}, false, nil
	}
	if err != nil {
		return auth.Account{}, false, err
	}
	return account(r.ID, r.Name, r.Email, r.Role, r.Kind, r.PasswordHash, r.SessionEpoch, r.AuthSource, r.DisabledReason, r.SecurityOfficer), true, nil
}

func (s *Store) SetPasswordHash(ctx context.Context, userID int64, hash string) error {
	return s.q.SetPasswordHash(ctx, sqlc.SetPasswordHashParams{ID: userID, PasswordHash: ptr(hash)})
}

func (s *Store) BumpSessionEpoch(ctx context.Context, userID int64) error {
	return s.q.BumpSessionEpoch(ctx, userID)
}

func (s *Store) UpdateUserProfile(ctx context.Context, userID int64, name, email string, role auth.Role) error {
	return s.q.UpdateUserProfile(ctx, sqlc.UpdateUserProfileParams{ID: userID, Name: name, Email: ptr(email), Role: string(role)})
}

func (s *Store) InsertAccountLink(ctx context.Context, userID int64, tokenHash string, expires time.Time, createdBy int64) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after Commit
	q := s.q.WithTx(tx)
	if err := q.DeleteUnusedAccountLinks(ctx, userID); err != nil {
		return err
	}
	var by *int64
	if createdBy > 0 {
		by = &createdBy
	}
	if err := q.InsertAccountLink(ctx, sqlc.InsertAccountLinkParams{
		UserID: userID, TokenHash: tokenHash, ExpiresAt: pgTime(expires), CreatedBy: by,
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) AccountLinkUser(ctx context.Context, tokenHash string, now time.Time) (int64, bool, error) {
	uid, err := s.q.AccountLinkUser(ctx, sqlc.AccountLinkUserParams{TokenHash: tokenHash, ExpiresAt: pgTime(now)})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return uid, err == nil, err
}

func (s *Store) ConsumeAccountLink(ctx context.Context, tokenHash string, now time.Time) (int64, bool, error) {
	uid, err := s.q.ConsumeAccountLink(ctx, sqlc.ConsumeAccountLinkParams{TokenHash: tokenHash, UsedAt: pgTime(now)})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return uid, err == nil, err
}

var _ auth.ExternalIdentityStore = (*Store)(nil)

func (s *Store) UserByExternalID(ctx context.Context, provider, subject string) (int64, bool, error) {
	uid, err := s.q.UserByExternalID(ctx, sqlc.UserByExternalIDParams{Provider: provider, Subject: subject})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return uid, err == nil, err
}

func (s *Store) LinkExternalID(ctx context.Context, userID int64, provider, subject string) error {
	return s.q.LinkExternalID(ctx, sqlc.LinkExternalIDParams{Provider: provider, Subject: subject, UserID: userID})
}

func (s *Store) SetAuthSource(ctx context.Context, userID int64, src auth.Source) error {
	return s.q.SetAuthSource(ctx, sqlc.SetAuthSourceParams{ID: userID, AuthSource: string(src)})
}

func (s *Store) DisableUser(ctx context.Context, userID int64, reason auth.DisabledReason, at time.Time) error {
	r := string(reason)
	return s.q.DisableUser(ctx, sqlc.DisableUserParams{ID: userID, DisabledAt: pgTime(at), DisabledReason: &r})
}

func (s *Store) EnableUser(ctx context.Context, userID int64) error {
	return s.q.EnableUser(ctx, userID)
}

func (s *Store) ListExternalUsers(ctx context.Context, provider string) ([]auth.ExternalUser, error) {
	rows, err := s.q.ListExternalUsers(ctx, provider)
	if err != nil {
		return nil, err
	}
	out := make([]auth.ExternalUser, len(rows))
	for i, r := range rows {
		out[i] = auth.ExternalUser{UserID: r.UserID, Subject: r.Subject, LastLoginAt: ts(r.LastLoginAt), WindowNoticeAt: ts(r.WindowNoticeAt)}
	}
	return out, nil
}

// Scoped tokens (§5.1).

var _ auth.TokenStore = (*Store)(nil)

func (s *Store) CreateToken(ctx context.Context, t auth.NewToken) (int64, error) {
	scopes := make([]string, len(t.Scopes))
	for i, sc := range t.Scopes {
		scopes[i] = string(sc)
	}
	return s.q.CreateToken(ctx, sqlc.CreateTokenParams{UserID: t.UserID, TokenHash: t.Hash, Name: t.Name,
		Scopes: scopes, ExpiresAt: pgTime(t.ExpiresAt), LifetimeDays: lifetime(t.LifetimeDays)})
}

func (s *Store) ListTokens(ctx context.Context, userID int64) ([]auth.TokenInfo, error) {
	rows, err := s.q.ListTokens(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]auth.TokenInfo, len(rows))
	for i, r := range rows {
		scopes := make([]auth.Scope, len(r.Scopes))
		for k, sc := range r.Scopes {
			scopes[k] = auth.Scope(sc)
		}
		out[i] = auth.TokenInfo{ID: r.ID, Name: r.Name, Scopes: scopes, CreatedAt: ts(r.AddedAt),
			LastUsedAt: ts(r.LastUsedAt), ExpiresAt: ts(r.ExpiresAt), RevokedAt: ts(r.RevokedAt)}
		if r.LifetimeDays != nil {
			out[i].LifetimeDays = int(*r.LifetimeDays)
		}
		if r.RotatedTo != nil {
			out[i].RotatedTo = *r.RotatedTo
		}
	}
	return out, nil
}

func (s *Store) RevokeToken(ctx context.Context, userID, tokenID int64, at time.Time) (bool, error) {
	n, err := s.q.RevokeToken(ctx, sqlc.RevokeTokenParams{ID: tokenID, UserID: userID, RevokedAt: pgTime(at)})
	return n == 1, err
}

func (s *Store) TouchToken(ctx context.Context, tokenID int64, at time.Time) error {
	return s.q.TouchToken(ctx, sqlc.TouchTokenParams{ID: tokenID, LastUsedAt: pgTime(at)})
}

func (s *Store) HasLiveCredentials(ctx context.Context, userID int64) (bool, error) {
	n, err := s.q.CountLiveCredentials(ctx, userID)
	return n > 0, err
}

func (s *Store) DeleteUser(ctx context.Context, userID int64, at time.Time) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	n, err := q.TombstoneUser(ctx, sqlc.TombstoneUserParams{ID: userID, DeletedAt: pgTime(at)})
	if err != nil || n == 0 {
		return false, err
	}
	for _, del := range []func(context.Context, int64) error{
		q.DeleteUserTokens, q.DeleteUserSSHKeys, q.DeleteUserRecoveryCodes,
		q.DeleteUserTOTPRow, q.DeleteUserIdentities, q.DeleteUserTeamMemberships, q.DeleteUserSSOMark,
		q.DeleteUserAccountLinks,
	} {
		if err := del(ctx, userID); err != nil {
			return false, err
		}
	}
	if err := q.DeleteUserWebSessions(ctx, &userID); err != nil {
		return false, err
	}
	if err := q.DeleteUserFetchedCommits(ctx, &userID); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// SetSecurityOfficer sets or clears the security officer flag (spec §5.9);
// false when there is no such person.
func (s *Store) SetSecurityOfficer(ctx context.Context, userID int64, on bool) (bool, error) {
	n, err := s.q.SetSecurityOfficer(ctx, sqlc.SetSecurityOfficerParams{ID: userID, SecurityOfficer: on})
	return n == 1, err
}
