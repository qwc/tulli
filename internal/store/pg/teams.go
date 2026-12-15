package pg

import (
	"context"
	"errors"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

// Teams and repo rules (spec §5.7).

var _ access.Store = (*Store)(nil)

func teamOf(t sqlc.Team, members []sqlc.TeamMembersOfRow) access.Team {
	out := access.Team{ID: t.ID, Name: t.Name, Description: t.Description, LDAPGroups: t.LdapGroups, OIDCGroups: t.OidcGroups,
		CreatedAt: ts(t.CreatedAt), UpdatedAt: ts(t.UpdatedAt)}
	if len(out.LDAPGroups) == 0 {
		out.LDAPGroups = nil
	}
	if len(out.OIDCGroups) == 0 {
		out.OIDCGroups = nil
	}
	for _, m := range members {
		if m.Source == access.SourceManual {
			out.Members = append(out.Members, m.UserID)
		} else {
			out.Synced = append(out.Synced, access.SyncedMember{UserID: m.UserID, Source: m.Source})
		}
	}
	return out
}

func (s *Store) ListTeams(ctx context.Context) ([]access.Team, error) {
	rows, err := s.q.ListTeams(ctx)
	if err != nil {
		return nil, err
	}
	all, err := s.q.ListTeamMembers(ctx)
	if err != nil {
		return nil, err
	}
	by := map[int64][]sqlc.TeamMembersOfRow{}
	for _, m := range all {
		by[m.TeamID] = append(by[m.TeamID], sqlc.TeamMembersOfRow{UserID: m.UserID, Source: m.Source})
	}
	out := make([]access.Team, len(rows))
	for i, t := range rows {
		out[i] = teamOf(t, by[t.ID])
	}
	return out, nil
}

func (s *Store) TeamByID(ctx context.Context, id int64) (access.Team, bool, error) {
	t, err := s.q.TeamByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return access.Team{}, false, nil
	}
	if err != nil {
		return access.Team{}, false, err
	}
	ms, err := s.q.TeamMembersOf(ctx, id)
	if err != nil {
		return access.Team{}, false, err
	}
	return teamOf(t, ms), true, nil
}

func teamErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505":
			return access.ErrNameTaken
		case "23503":
			return access.ErrNoUser
		}
	}
	return err
}

// writeTeam stores the team row and replaces its hand-added members, in tx.
func (s *Store) writeTeam(ctx context.Context, t access.Team, insert bool) (access.Team, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return access.Team{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	var row sqlc.Team
	ldapG, oidcG := orEmpty(t.LDAPGroups), orEmpty(t.OIDCGroups)
	if insert {
		row, err = q.InsertTeam(ctx, sqlc.InsertTeamParams{Name: t.Name, Description: t.Description, LdapGroups: ldapG, OidcGroups: oidcG})
	} else {
		var old sqlc.Team
		old, err = q.TeamByID(ctx, t.ID)
		if err == nil {
			// A removed group drops the members it brought (fail closed).
			for _, src := range access.DroppedSources(teamOf(old, nil), t) {
				if err := q.DeleteTeamMembersBySource(ctx, sqlc.DeleteTeamMembersBySourceParams{TeamID: t.ID, Source: src}); err != nil {
					return access.Team{}, false, err
				}
			}
			row, err = q.UpdateTeam(ctx, sqlc.UpdateTeamParams{ID: t.ID, Name: t.Name, Description: t.Description, LdapGroups: ldapG, OidcGroups: oidcG})
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return access.Team{}, false, nil
	}
	if err != nil {
		return access.Team{}, false, teamErr(err)
	}
	if err := q.DeleteTeamMembersBySource(ctx, sqlc.DeleteTeamMembersBySourceParams{TeamID: row.ID, Source: access.SourceManual}); err != nil {
		return access.Team{}, false, err
	}
	for _, uid := range t.Members {
		if err := q.InsertTeamMember(ctx, sqlc.InsertTeamMemberParams{TeamID: row.ID, UserID: uid, Source: access.SourceManual}); err != nil {
			return access.Team{}, false, teamErr(err)
		}
	}
	ms, err := q.TeamMembersOf(ctx, row.ID)
	if err != nil {
		return access.Team{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return access.Team{}, false, err
	}
	return teamOf(row, ms), true, nil
}

func (s *Store) CreateTeam(ctx context.Context, t access.Team) (access.Team, error) {
	out, _, err := s.writeTeam(ctx, t, true)
	return out, err
}

func (s *Store) UpdateTeam(ctx context.Context, t access.Team) (access.Team, bool, error) {
	return s.writeTeam(ctx, t, false)
}

func (s *Store) DeleteTeam(ctx context.Context, id int64) (bool, error) {
	n, err := s.q.DeleteTeam(ctx, id)
	return n == 1, err
}

func ruleOf(r sqlc.RepoRule) access.Rule {
	return access.Rule{ID: r.ID, TeamID: r.TeamID, Pattern: r.Pattern, Role: access.Role(r.Role),
		CreatedAt: ts(r.CreatedAt), UpdatedAt: ts(r.UpdatedAt)}
}

func ruleErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505":
			return access.ErrRuleExists
		case "23503":
			return access.ErrNoTeam
		}
	}
	return err
}

func (s *Store) ListRepoRules(ctx context.Context) ([]access.Rule, error) {
	rows, err := s.q.ListRepoRules(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]access.Rule, len(rows))
	for i, r := range rows {
		out[i] = ruleOf(r)
	}
	return out, nil
}

func (s *Store) RepoRuleByID(ctx context.Context, id int64) (access.Rule, bool, error) {
	r, err := s.q.RepoRuleByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return access.Rule{}, false, nil
	}
	if err != nil {
		return access.Rule{}, false, err
	}
	return ruleOf(r), true, nil
}

func (s *Store) CreateRepoRule(ctx context.Context, r access.Rule) (access.Rule, error) {
	row, err := s.q.InsertRepoRule(ctx, sqlc.InsertRepoRuleParams{TeamID: r.TeamID, Pattern: r.Pattern, Role: string(r.Role)})
	if err != nil {
		return access.Rule{}, ruleErr(err)
	}
	return ruleOf(row), nil
}

func (s *Store) UpdateRepoRule(ctx context.Context, r access.Rule) (access.Rule, bool, error) {
	row, err := s.q.UpdateRepoRule(ctx, sqlc.UpdateRepoRuleParams{ID: r.ID, TeamID: r.TeamID, Pattern: r.Pattern, Role: string(r.Role)})
	if errors.Is(err, pgx.ErrNoRows) {
		return access.Rule{}, false, nil
	}
	if err != nil {
		return access.Rule{}, false, ruleErr(err)
	}
	return ruleOf(row), true, nil
}

func (s *Store) DeleteRepoRule(ctx context.Context, id int64) (bool, error) {
	n, err := s.q.DeleteRepoRule(ctx, id)
	return n == 1, err
}

func (s *Store) TeamsOfUser(ctx context.Context, userID int64) ([]int64, error) {
	ids, err := s.q.TeamsOfUser(ctx, userID)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, err
}

func orEmpty(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func (s *Store) SetSyncedTeams(ctx context.Context, userID int64, source string, teamIDs []int64) ([]int64, []int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	have, err := q.UserMembershipsBySource(ctx, sqlc.UserMembershipsBySourceParams{UserID: userID, Source: source})
	if err != nil {
		return nil, nil, err
	}
	added, removed := access.DiffIDs(have, teamIDs)
	for _, id := range removed {
		if err := q.DeleteTeamMember(ctx, sqlc.DeleteTeamMemberParams{TeamID: id, UserID: userID, Source: source}); err != nil {
			return nil, nil, err
		}
	}
	var done []int64
	for _, id := range added {
		// A team deleted meanwhile, or a user gone, is skipped.
		n, err := q.InsertSyncedMember(ctx, sqlc.InsertSyncedMemberParams{TeamID: id, UserID: userID, Source: source})
		if err != nil {
			return nil, nil, err
		}
		if n == 1 {
			done = append(done, id)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	return done, removed, nil
}
