package access_test

import (
	"reflect"
	"testing"

	"codeberg.org/qwc/tulli/internal/access"
)

func TestGroupMatching(t *testing.T) {
	teams := []access.Team{
		{ID: 1, LDAPGroups: []string{"CN=Ops,DC=corp"}, OIDCGroups: []string{"entra:G1", "github:acme/ops"}},
		{ID: 2, LDAPGroups: []string{"cn=sec,dc=corp", "cn=ops,dc=corp"}, OIDCGroups: []string{"forgejo:G1"}},
	}
	if got := access.TeamsForLDAP(teams, []string{"cn=OPS,dc=corp"}); !reflect.DeepEqual(got, []int64{1, 2}) {
		t.Errorf("ldap = %v", got)
	}
	if got := access.LDAPGroupsOf(teams); len(got) != 2 {
		t.Errorf("distinct DNs = %v", got)
	}
	if got := access.TeamsForOIDC(teams, "entra", []string{"g1"}, false); len(got) != 0 {
		t.Errorf("exact claim matched another case: %v", got)
	}
	if got := access.TeamsForOIDC(teams, "entra", []string{"G1"}, false); !reflect.DeepEqual(got, []int64{1}) {
		t.Errorf("entra = %v (forgejo's G1 must not count)", got)
	}
	if got := access.TeamsForOIDC(teams, "github", []string{"ACME/OPS"}, true); !reflect.DeepEqual(got, []int64{1}) {
		t.Errorf("github fold = %v", got)
	}
	if !access.TeamNamesOIDCTeam(teams, "github") || access.TeamNamesOIDCTeam(teams, "entra") {
		t.Error("TeamNamesOIDCTeam")
	}
}

func TestDroppedSources(t *testing.T) {
	old := access.Team{LDAPGroups: []string{"cn=a", "cn=b"}, OIDCGroups: []string{"entra:x", "entra:y", "github:o"}}
	for name, c := range map[string]struct {
		new  access.Team
		want []string
	}{
		"same":        {old, nil},
		"added":       {access.Team{LDAPGroups: []string{"cn=a", "cn=b", "cn=c"}, OIDCGroups: append(old.OIDCGroups, "entra:z")}, nil},
		"ldap case":   {access.Team{LDAPGroups: []string{"CN=A", "CN=B"}, OIDCGroups: old.OIDCGroups}, nil},
		"ldap gone":   {access.Team{LDAPGroups: []string{"cn=a"}, OIDCGroups: old.OIDCGroups}, []string{"ldap"}},
		"entra value": {access.Team{LDAPGroups: old.LDAPGroups, OIDCGroups: []string{"entra:x", "github:o"}}, []string{"oidc:entra"}},
		"all":         {access.Team{}, []string{"ldap", "oidc:entra", "oidc:github"}},
	} {
		if got := access.DroppedSources(old, c.new); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestNormalizeTeamGroups(t *testing.T) {
	tm, err := access.NormalizeTeam(access.Team{Name: "t", LDAPGroups: []string{"cn=b,dc=x", " CN=B,DC=X", "cn=a,dc=x"},
		OIDCGroups: []string{"GitHub:acme/ops", " github : acme/ops "}})
	if err != nil || !reflect.DeepEqual(tm.LDAPGroups, []string{"cn=a,dc=x", "cn=b,dc=x"}) || !reflect.DeepEqual(tm.OIDCGroups, []string{"github:acme/ops"}) {
		t.Errorf("NormalizeTeam = %+v %+v %v", tm.LDAPGroups, tm.OIDCGroups, err)
	}
	many := make([]string, 51)
	for i := range many {
		many[i] = "cn=g" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ",dc=x"
	}
	for _, bad := range []access.Team{
		{Name: "t", LDAPGroups: []string{"ops"}},
		{Name: "t", LDAPGroups: []string{""}},
		{Name: "t", LDAPGroups: many},
		{Name: "t", OIDCGroups: []string{"nocolon"}},
		{Name: "t", OIDCGroups: []string{":v"}},
		{Name: "t", OIDCGroups: []string{"s:"}},
		{Name: "t", OIDCGroups: []string{"bad_slug:v"}},
	} {
		if _, err := access.NormalizeTeam(bad); err == nil {
			t.Errorf("accepted %+v / %+v", bad.LDAPGroups, bad.OIDCGroups)
		}
	}
}
