package notify_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/mail"
	"codeberg.org/qwc/tulli/internal/notify"
	"codeberg.org/qwc/tulli/internal/store"
)

type sender struct{ msgs []mail.Message }

func (s *sender) Send(_ context.Context, m mail.Message) error {
	s.msgs = append(s.msgs, m)
	return nil
}

func (s *sender) to(addr string) []mail.Message {
	var out []mail.Message
	for _, m := range s.msgs {
		if m.To[0] == addr {
			out = append(out, m)
		}
	}
	return out
}

type ownerFixture struct {
	mem                *store.Mem
	repo               int64
	ann, bob, cy, gone int64
}

// ann is in platform and security (both own the repo), bob in security
// through a group, cy in nothing, gone is disabled, a robot is a member too.
func newOwnerFixture(t *testing.T) ownerFixture {
	t.Helper()
	ctx := context.Background()
	mem := store.NewMem()
	f := ownerFixture{mem: mem}
	f.repo, _ = mem.UpsertRepo(ctx, "https://github.com/kubernetes/kubernetes.git", "/m/k.git")
	mk := func(email string) int64 {
		id, _ := mem.CreateUser(ctx, auth.NewUser{Email: email, Role: auth.RoleViewer, Kind: auth.KindHuman})
		return id
	}
	f.ann, f.bob, f.cy, f.gone = mk("ann@corp.example"), mk("bob@corp.example"), mk("cy@corp.example"), mk("gone@corp.example")
	_ = mem.DisableUser(ctx, f.gone, auth.DisabledByAdmin, time.Now())
	bot, _ := mem.CreateUser(ctx, auth.NewUser{Name: "ci", Role: auth.RoleViewer, Kind: auth.KindRobot})
	plat, _ := mem.CreateTeam(ctx, access.Team{Name: "platform", Members: []int64{f.ann, bot, f.gone}})
	sec, _ := mem.CreateTeam(ctx, access.Team{Name: "security", Members: []int64{f.ann}})
	other, _ := mem.CreateTeam(ctx, access.Team{Name: "other", Members: []int64{f.cy}})
	_, _, _ = mem.SetSyncedTeams(ctx, f.bob, access.SourceLDAP, []int64{sec.ID})
	_, _ = mem.CreateRepoRule(ctx, access.Rule{TeamID: plat.ID, Pattern: "github.com/kubernetes/*", Role: access.RoleReviewer})
	_, _ = mem.CreateRepoRule(ctx, access.Rule{TeamID: sec.ID, Pattern: "github.com/**", Role: access.RoleWatcher})
	_, _ = mem.CreateRepoRule(ctx, access.Rule{TeamID: other.ID, Pattern: "gitlab.com/**", Role: access.RoleReviewer})
	return f
}

func TestOwners_Recipients(t *testing.T) {
	f := newOwnerFixture(t)
	name, got, err := notify.NewOwners(f.mem).Recipients(context.Background(), f.repo)
	if err != nil || name != "github.com/kubernetes/kubernetes" {
		t.Fatalf("Recipients = %q %v", name, err)
	}
	var lines []string
	for _, r := range got {
		lines = append(lines, r.Email+":"+strings.Join(r.Teams, "+"))
	}
	if strings.Join(lines, " ") != "ann@corp.example:platform+security bob@corp.example:security" {
		t.Errorf("owners = %v (disabled, robot and other teams excluded; synced members included)", lines)
	}
	ids, _ := notify.NewOwners(f.mem).TeamIDs(context.Background(), f.repo)
	if len(ids) != 2 {
		t.Errorf("team ids = %v", ids)
	}
}

// One mail per address: a fetcher who is also an owner gets the fetch mail
// only; owners get a text naming their team.
func TestMailNotifier_Owners(t *testing.T) {
	s := &sender{}
	n := notify.NewMailNotifier(s, "https://tulli.example")
	err := n.Deliver(context.Background(), notify.Notice{RepoID: 1, Repo: "github.com/kubernetes/kubernetes", RepoWide: true,
		Recipients: []core.Recipient{{UserID: 1, Login: "Ann", Email: "ann@corp.example"}},
		Owners: []notify.OwnerRecipient{
			{Recipient: core.Recipient{UserID: 1, Email: "ANN@corp.example"}, Teams: []string{"platform"}},
			{Recipient: core.Recipient{UserID: 2, Email: "bob@corp.example"}, Teams: []string{"platform", "security"}},
		}})
	if err != nil || len(s.msgs) != 2 {
		t.Fatalf("sent %d (%v), want 2", len(s.msgs), err)
	}
	if m := s.to("ann@corp.example"); len(m) != 1 || !strings.Contains(m[0].Text, "You fetched") || strings.Contains(m[0].Text, "team") {
		t.Errorf("ann's mail = %+v", m)
	}
	m := s.to("bob@corp.example")
	if len(m) != 1 || strings.Contains(m[0].Text, "You fetched") ||
		!strings.Contains(m[0].Text, "you are in teams platform, security, which own this repository") {
		t.Errorf("bob's mail = %+v", m)
	}
}

func TestTriageMailer(t *testing.T) {
	f := newOwnerFixture(t)
	s := &sender{}
	tm := notify.NewTriageMailer(s, notify.NewOwners(f.mem), func() string { return "https://tulli.example/" })
	ctx := context.Background()
	if err := tm.TriageFindings(ctx, f.repo, "refs/heads/main\nBcc: x", map[string]int{"HIGH": 2, "MEDIUM": 1}); err != nil {
		t.Fatal(err)
	}
	if len(s.msgs) != 2 {
		t.Fatalf("sent %d, want ann and bob once each", len(s.msgs))
	}
	m := s.to("ann@corp.example")[0]
	if strings.ContainsAny(m.Subject, "\r\n") || !strings.Contains(m.Text, "2 HIGH, 1 MEDIUM") ||
		!strings.Contains(m.Text, "https://tulli.example/triage?repo=") || !strings.Contains(m.Text, "teams platform, security") {
		t.Errorf("findings mail = %q\n%s", m.Subject, m.Text)
	}
	if strings.Contains(m.Text, "\nBcc:") {
		t.Error("a ref name added a line to the body")
	}
	s.msgs = nil
	_ = tm.TriageFindings(ctx, f.repo, "refs/heads/main", map[string]int{})
	if len(s.msgs) != 0 {
		t.Error("mailed for zero findings")
	}
	_ = tm.TriageHeld(ctx, core.RefUpdate{ID: 3, RepoID: f.repo, Ref: "refs/tags/v1", OldSHA: strings.Repeat("a", 40), NewSHA: strings.Repeat("b", 40)})
	if len(s.msgs) != 2 || !strings.Contains(s.msgs[0].Subject, "refs/tags/v1") || !strings.Contains(s.msgs[0].Text, "aaaaaaaaaaaa to bbbbbbbbbbbb") {
		t.Errorf("held mail = %+v", s.msgs)
	}
	s.msgs = nil
	unowned, _ := f.mem.UpsertRepo(ctx, "https://gitlab.example/x/y", "/m/x.git")
	_ = tm.TriageFindings(ctx, unowned, "refs/heads/main", map[string]int{"HIGH": 1})
	if len(s.msgs) != 0 {
		t.Errorf("an unowned repo got triage mail: %+v", s.msgs)
	}
}
