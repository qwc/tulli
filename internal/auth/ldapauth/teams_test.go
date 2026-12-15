package ldapauth

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store"
)

// Team membership from LDAP groups (spec §5.7, PR 3): nested groups count,
// sign-in and the sync both replace the LDAP members, hand-added members
// and other sources stay.
func TestLDAP_TeamsFromGroups(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	sec, _ := f.st.CreateTeam(ctx, access.Team{Name: "security", LDAPGroups: []string{gSecTeam}})
	// Named in another case: DNs compare case-insensitively.
	rev, _ := f.st.CreateTeam(ctx, access.Team{Name: "reviewers", LDAPGroups: []string{"cn=TULLI-reviewers,ou=groups," + fakeBase}})
	other, _ := f.st.CreateTeam(ctx, access.Team{Name: "other", LDAPGroups: []string{"CN=nobody,OU=Groups," + fakeBase}})
	// The same DN as security in another case: checked once, counts for both.
	sec2, _ := f.st.CreateTeam(ctx, access.Team{Name: "security-2", LDAPGroups: []string{strings.ToLower(gSecTeam)}})

	bob, out := f.login(t, "bob", "bob password") // security ⊂ reviewers
	if out != auth.Granted {
		t.Fatal(out)
	}
	if ids, _ := f.st.TeamsOfUser(ctx, bob.UserID); !reflect.DeepEqual(ids, []int64{sec.ID, rev.ID, sec2.ID}) {
		t.Errorf("bob's teams = %v, want security, reviewers (nested) and security-2", ids)
	}
	carol, _ := f.login(t, "carol", "carol password")
	if ids, _ := f.st.TeamsOfUser(ctx, carol.UserID); len(ids) != 0 {
		t.Errorf("carol (users only) in %v", ids)
	}

	// Hand-added and other-source members survive LDAP's replacement.
	_, _, _ = f.st.UpdateTeam(ctx, access.Team{ID: other.ID, Name: "other", LDAPGroups: other.LDAPGroups, Members: []int64{carol.UserID}})
	_, _, _ = f.st.SetSyncedTeams(ctx, carol.UserID, access.OIDCSource("entra"), []int64{sec.ID})

	// Carol joins the security team in the directory; the sync picks it up.
	f.dir.setAttr(f.carol, "memberOf", gUsers, gSecTeam)
	if _, err := f.p.Sync(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, _, _ := f.st.TeamByID(ctx, sec.ID)
	want := []access.SyncedMember{{UserID: bob.UserID, Source: "ldap"}, {UserID: carol.UserID, Source: "ldap"}, {UserID: carol.UserID, Source: "oidc:entra"}}
	if !reflect.DeepEqual(got.Synced, want) {
		t.Errorf("security after sync = %+v", got.Synced)
	}

	// Bob leaves the security team: at his next sign-in he keeps reviewers only.
	f.dir.setAttr("CN=Bob Reviewer,"+fakeUsers, "memberOf", gReviewers)
	_, _ = f.login(t, "bob", "bob password")
	if ids, _ := f.st.TeamsOfUser(ctx, bob.UserID); !reflect.DeepEqual(ids, []int64{rev.ID}) {
		t.Errorf("bob after leaving security = %v", ids)
	}

	// Carol leaves the directory: the sync drops her LDAP memberships; the
	// hand-added one and entra's stay.
	f.dir.removeUser(f.carol)
	if _, err := f.p.Sync(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if ids, _ := f.st.TeamsOfUser(ctx, carol.UserID); !reflect.DeepEqual(ids, []int64{sec.ID, other.ID}) {
		t.Errorf("carol after leaving = %v, want security (entra) and other (hand-added)", ids)
	}
	got, _, _ = f.st.TeamByID(ctx, sec.ID)
	for _, m := range got.Synced {
		if m.UserID == carol.UserID && m.Source == "ldap" {
			t.Error("carol's LDAP membership survived her removal")
		}
	}
}

type failingTeams struct{ *store.Mem }

func (failingTeams) SetSyncedTeams(context.Context, int64, string, []int64) ([]int64, []int64, error) {
	return nil, nil, errors.New("db down")
}

// A membership that cannot be written fails the sign-in.
func TestLDAP_TeamWriteFailureFails(t *testing.T) {
	f := newFixture(t)
	p, err := New(f.p.cfg, failingTeams{f.st}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if _, out, err := p.CheckPassword(context.Background(), "carol", "carol password"); out == auth.Granted || err == nil {
		t.Errorf("sign-in = %v %v although team membership could not be written", out, err)
	}
}
