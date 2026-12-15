package oidc_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/store"
)

// Team membership from a groups claim (spec §5.7, PR 3): replaced at each
// sign-in through that provider, exact match for claim values, another
// provider's and hand-added members untouched.
func TestSignIn_TeamsFromGroups(t *testing.T) {
	ctx := context.Background()
	mem := store.NewMem()
	entra := provider(t, mem, oidc.Provider{Slug: "entra", Type: oidc.TypeOIDC, Issuer: "https://a.example.org"})
	plat, _ := mem.CreateTeam(ctx, access.Team{Name: "platform", OIDCGroups: []string{"entra:g-plat", "forgejo:g-plat"}})
	sec, _ := mem.CreateTeam(ctx, access.Team{Name: "security", OIDCGroups: []string{"entra:G-Sec"}})
	foreign, _ := mem.CreateTeam(ctx, access.Team{Name: "foreign", OIDCGroups: []string{"forgejo:g-sec"}})

	r, err := oidc.SignIn(ctx, mem, entra, oidc.Claims{Subject: "1", Email: "a@x.org", Groups: []string{"g-plat", "g-sec"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	uid := r.Account.UserID
	if ids, _ := mem.TeamsOfUser(ctx, uid); slices.Contains(ids, foreign.ID) {
		t.Error("joined a team through another provider's group value")
	}
	// g-sec ≠ G-Sec: claim values are exact.
	if !reflect.DeepEqual(r.TeamsAdded, []int64{plat.ID}) || len(r.TeamsRemoved) != 0 {
		t.Errorf("first sign-in: +%v -%v", r.TeamsAdded, r.TeamsRemoved)
	}
	_, _, _ = mem.SetSyncedTeams(ctx, uid, access.OIDCSource("forgejo"), []int64{plat.ID})
	_, _, _ = mem.UpdateTeam(ctx, access.Team{ID: sec.ID, Name: "security", OIDCGroups: sec.OIDCGroups, Members: []int64{uid}})

	r, _ = oidc.SignIn(ctx, mem, entra, oidc.Claims{Subject: "1", Email: "a@x.org", Groups: []string{"G-Sec"}}, now)
	if !reflect.DeepEqual(r.TeamsAdded, []int64{sec.ID}) || !reflect.DeepEqual(r.TeamsRemoved, []int64{plat.ID}) {
		t.Errorf("second sign-in: +%v -%v", r.TeamsAdded, r.TeamsRemoved)
	}
	got, _, _ := mem.TeamByID(ctx, plat.ID)
	if !reflect.DeepEqual(got.Synced, []access.SyncedMember{{UserID: uid, Source: "oidc:forgejo"}}) {
		t.Errorf("platform = %+v; forgejo's membership must stay", got.Synced)
	}
	got, _, _ = mem.TeamByID(ctx, sec.ID)
	if !reflect.DeepEqual(got.Members, []int64{uid}) || len(got.Synced) != 1 {
		t.Errorf("security = %v / %+v", got.Members, got.Synced)
	}

	r, _ = oidc.SignIn(ctx, mem, entra, oidc.Claims{Subject: "1", Email: "a@x.org"}, now)
	if !reflect.DeepEqual(r.TeamsRemoved, []int64{sec.ID}) {
		t.Errorf("no groups: -%v", r.TeamsRemoved)
	}
	if ids, _ := mem.TeamsOfUser(ctx, uid); !reflect.DeepEqual(ids, []int64{plat.ID, sec.ID}) {
		t.Errorf("left with %v, want forgejo's platform and the hand-added security", ids)
	}
}

type failingTeams struct{ *store.Mem }

func (failingTeams) SetSyncedTeams(context.Context, int64, string, []int64) ([]int64, []int64, error) {
	return nil, nil, errors.New("db down")
}

// A membership that cannot be written fails the sign-in.
func TestSignIn_TeamWriteFailureFails(t *testing.T) {
	mem := store.NewMem()
	p := forgejo(t, mem)
	if _, err := oidc.SignIn(context.Background(), failingTeams{mem}, p, oidc.Claims{Subject: "1", Email: "a@x.org"}, now); err == nil {
		t.Error("sign-in succeeded although team membership could not be written")
	}
}
