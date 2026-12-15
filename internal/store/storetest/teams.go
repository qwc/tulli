package storetest

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
)

// TeamStore is the teams surface (spec §5.7) with the accounts it points to.
type TeamStore interface {
	access.Store
	CreateUser(ctx context.Context, u auth.NewUser) (int64, error)
	DeleteRobot(ctx context.Context, id int64) (bool, error)
}

// Teams checks team and rule CRUD, unique names and patterns, members
// replaced (hand-added only), unknown users and teams refused, and the
// cascades (team → rules and members, user → memberships).
func Teams(t *testing.T, s TeamStore) {
	t.Run("Synced", func(t *testing.T) { teamsSynced(t, s) })
	ctx := context.Background()
	ann, _ := s.CreateUser(ctx, auth.NewUser{Email: "ann-teams@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	bob, _ := s.CreateUser(ctx, auth.NewUser{Email: "bob-teams@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	bot, _ := s.CreateUser(ctx, auth.NewUser{Name: "bot-teams", Role: auth.RoleViewer, Kind: auth.KindRobot})

	plat, err := s.CreateTeam(ctx, access.Team{Name: "platform", Description: "k8s", Members: []int64{ann, bot}})
	if err != nil || plat.ID == 0 || !reflect.DeepEqual(plat.Members, []int64{ann, bot}) || plat.CreatedAt.IsZero() {
		t.Fatalf("CreateTeam = %+v %v", plat, err)
	}
	if _, err := s.CreateTeam(ctx, access.Team{Name: "platform"}); !errors.Is(err, access.ErrNameTaken) {
		t.Errorf("duplicate name: %v", err)
	}
	if _, err := s.CreateTeam(ctx, access.Team{Name: "ghosts", Members: []int64{999999}}); !errors.Is(err, access.ErrNoUser) {
		t.Errorf("unknown member: %v", err)
	}
	if teams, _ := s.ListTeams(ctx); len(teams) != 1 {
		t.Fatalf("a refused create left a team: %+v", teams)
	}
	web, _ := s.CreateTeam(ctx, access.Team{Name: "web"})

	// Update replaces name, description and the hand-added members.
	up, ok, err := s.UpdateTeam(ctx, access.Team{ID: plat.ID, Name: "platform-team", Description: "", Members: []int64{bob}})
	if err != nil || !ok || up.Name != "platform-team" || !reflect.DeepEqual(up.Members, []int64{bob}) {
		t.Fatalf("UpdateTeam = %+v %v %v", up, ok, err)
	}
	if _, _, err := s.UpdateTeam(ctx, access.Team{ID: web.ID, Name: "platform-team"}); !errors.Is(err, access.ErrNameTaken) {
		t.Errorf("rename to a taken name: %v", err)
	}
	if _, ok, _ := s.UpdateTeam(ctx, access.Team{ID: 999999, Name: "x"}); ok {
		t.Error("updated a missing team")
	}
	if ids, _ := s.TeamsOfUser(ctx, bob); !reflect.DeepEqual(ids, []int64{plat.ID}) {
		t.Errorf("TeamsOfUser(bob) = %v", ids)
	}
	if ids, _ := s.TeamsOfUser(ctx, ann); len(ids) != 0 {
		t.Errorf("ann still a member: %v", ids)
	}

	// Rules.
	r, err := s.CreateRepoRule(ctx, access.Rule{TeamID: plat.ID, Pattern: "github.com/kubernetes/*", Role: access.RoleReviewer})
	if err != nil || r.ID == 0 {
		t.Fatalf("CreateRepoRule = %+v %v", r, err)
	}
	if _, err := s.CreateRepoRule(ctx, access.Rule{TeamID: plat.ID, Pattern: "github.com/kubernetes/*", Role: access.RoleWatcher}); !errors.Is(err, access.ErrRuleExists) {
		t.Errorf("duplicate pattern: %v", err)
	}
	if _, err := s.CreateRepoRule(ctx, access.Rule{TeamID: web.ID, Pattern: "github.com/kubernetes/*", Role: access.RoleWatcher}); err != nil {
		t.Errorf("same pattern, other team: %v", err)
	}
	if _, err := s.CreateRepoRule(ctx, access.Rule{TeamID: 999999, Pattern: "github.com/x/y", Role: access.RoleWatcher}); !errors.Is(err, access.ErrNoTeam) {
		t.Errorf("unknown team: %v", err)
	}
	r2, ok, err := s.UpdateRepoRule(ctx, access.Rule{ID: r.ID, TeamID: plat.ID, Pattern: "github.com/kubernetes/**", Role: access.RoleWatcher})
	if err != nil || !ok || r2.Pattern != "github.com/kubernetes/**" || r2.Role != access.RoleWatcher {
		t.Fatalf("UpdateRepoRule = %+v %v %v", r2, ok, err)
	}
	if got, ok, _ := s.RepoRuleByID(ctx, r.ID); !ok || got.Pattern != r2.Pattern {
		t.Errorf("RepoRuleByID = %+v %v", got, ok)
	}

	// Deleting a user drops its memberships; deleting a team its rules.
	if _, _, err := s.UpdateTeam(ctx, access.Team{ID: web.ID, Name: "web", Members: []int64{bot}}); err != nil {
		t.Fatal(err)
	}
	if done, _ := s.DeleteRobot(ctx, bot); !done {
		t.Fatal("robot delete failed")
	}
	if got, _, _ := s.TeamByID(ctx, web.ID); len(got.Members) != 0 {
		t.Errorf("the deleted robot is still a member: %v", got.Members)
	}
	if ids, _ := s.TeamsOfUser(ctx, bot); len(ids) != 0 {
		t.Errorf("TeamsOfUser(deleted robot) = %v", ids)
	}
	_, _, _ = s.UpdateTeam(ctx, access.Team{ID: plat.ID, Name: "platform-team", Members: []int64{bob}})
	if done, err := s.DeleteTeam(ctx, plat.ID); !done || err != nil {
		t.Fatalf("DeleteTeam = %v %v", done, err)
	}
	if _, ok, _ := s.TeamByID(ctx, plat.ID); ok {
		t.Error("team still there")
	}
	if _, ok, _ := s.RepoRuleByID(ctx, r.ID); ok {
		t.Error("the team's rule survived its team")
	}
	if ids, _ := s.TeamsOfUser(ctx, bob); len(ids) != 0 {
		t.Errorf("membership survived the team: %v", ids)
	}
	rules, _ := s.ListRepoRules(ctx)
	if len(rules) != 1 || rules[0].TeamID != web.ID {
		t.Errorf("other team's rule: %+v", rules)
	}
	if done, _ := s.DeleteTeam(ctx, plat.ID); done {
		t.Error("second delete reported success")
	}
	if done, _ := s.DeleteRepoRule(ctx, rules[0].ID); !done {
		t.Error("DeleteRepoRule failed")
	}
}

// teamsSynced: groups round-trip; a source replaces only its own members;
// removing a group drops the members of its source at once.
func teamsSynced(t *testing.T, s TeamStore) {
	ctx := context.Background()
	cid, _ := s.CreateUser(ctx, auth.NewUser{Email: "cid-sync@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	dee, _ := s.CreateUser(ctx, auth.NewUser{Email: "dee-sync@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	a, err := s.CreateTeam(ctx, access.Team{Name: "sync-a", Members: []int64{dee},
		LDAPGroups: []string{"cn=ops,dc=corp"}, OIDCGroups: []string{"entra:g1", "github:acme/ops"}})
	if err != nil || !reflect.DeepEqual(a.LDAPGroups, []string{"cn=ops,dc=corp"}) || !reflect.DeepEqual(a.OIDCGroups, []string{"entra:g1", "github:acme/ops"}) {
		t.Fatalf("CreateTeam with groups = %+v %v", a, err)
	}
	b, _ := s.CreateTeam(ctx, access.Team{Name: "sync-b"})
	if got, _, _ := s.TeamByID(ctx, b.ID); got.LDAPGroups != nil || got.OIDCGroups != nil {
		t.Errorf("no groups read back as %+v / %+v, want nil", got.LDAPGroups, got.OIDCGroups)
	}

	added, removed, err := s.SetSyncedTeams(ctx, cid, access.SourceLDAP, []int64{a.ID, b.ID, 999999})
	if err != nil || !reflect.DeepEqual(added, []int64{a.ID, b.ID}) || len(removed) != 0 {
		t.Fatalf("SetSyncedTeams = %v %v %v (an unknown team is skipped)", added, removed, err)
	}
	_, _, _ = s.SetSyncedTeams(ctx, cid, access.OIDCSource("entra"), []int64{a.ID})
	_, _, _ = s.SetSyncedTeams(ctx, dee, access.SourceLDAP, []int64{a.ID}) // dee also hand-added
	got, _, _ := s.TeamByID(ctx, a.ID)
	want := []access.SyncedMember{{UserID: cid, Source: "ldap"}, {UserID: cid, Source: "oidc:entra"}, {UserID: dee, Source: "ldap"}}
	if !reflect.DeepEqual(got.Members, []int64{dee}) || !reflect.DeepEqual(got.Synced, want) {
		t.Errorf("team a = members %v synced %+v", got.Members, got.Synced)
	}
	if ids, _ := s.TeamsOfUser(ctx, cid); !reflect.DeepEqual(ids, []int64{a.ID, b.ID}) {
		t.Errorf("TeamsOfUser(cid) = %v", ids)
	}

	// The LDAP source leaves a; entra and the hand-added member stay.
	added, removed, _ = s.SetSyncedTeams(ctx, cid, access.SourceLDAP, []int64{b.ID})
	if len(added) != 0 || !reflect.DeepEqual(removed, []int64{a.ID}) {
		t.Errorf("replace = +%v -%v", added, removed)
	}
	_, _, _ = s.SetSyncedTeams(ctx, dee, access.SourceLDAP, nil)
	got, _, _ = s.TeamByID(ctx, a.ID)
	if !reflect.DeepEqual(got.Members, []int64{dee}) || !reflect.DeepEqual(got.Synced, []access.SyncedMember{{UserID: cid, Source: "oidc:entra"}}) {
		t.Errorf("after replace: members %v synced %+v", got.Members, got.Synced)
	}
	if added, removed, _ := s.SetSyncedTeams(ctx, cid, access.SourceLDAP, []int64{b.ID}); len(added)+len(removed) != 0 {
		t.Errorf("an unchanged sync reports +%v -%v", added, removed)
	}

	// Adding a group keeps members; removing an entra value drops entra's.
	_, _, _ = s.SetSyncedTeams(ctx, cid, access.SourceLDAP, []int64{a.ID, b.ID})
	upd := got
	upd.OIDCGroups = []string{"entra:g1", "entra:g2", "github:acme/ops"}
	upd.LDAPGroups = []string{"cn=ops,dc=corp", "cn=sre,dc=corp"}
	got, _, _ = s.UpdateTeam(ctx, upd)
	if len(got.Synced) != 2 {
		t.Errorf("adding groups dropped members: %+v", got.Synced)
	}
	upd.OIDCGroups = []string{"entra:g2", "github:acme/ops"}
	got, _, _ = s.UpdateTeam(ctx, upd)
	if !reflect.DeepEqual(got.Synced, []access.SyncedMember{{UserID: cid, Source: "ldap"}}) || !reflect.DeepEqual(got.Members, []int64{dee}) {
		t.Errorf("removing entra:g1: synced %+v members %v", got.Synced, got.Members)
	}
	upd.LDAPGroups = []string{"CN=OPS,dc=corp"} // same DN, other case: sre removed
	got, _, _ = s.UpdateTeam(ctx, upd)
	if len(got.Synced) != 0 {
		t.Errorf("removing an LDAP group kept %+v", got.Synced)
	}
	_, _ = s.DeleteTeam(ctx, a.ID)
	_, _ = s.DeleteTeam(ctx, b.ID)
}
