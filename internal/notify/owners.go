package notify

import (
	"context"
	"strings"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
)

// Owner routing (spec §5.7): the members of a repo's owning teams hear
// about its quarantines and its new triage work.

// OwnerRecipient is a member of a repo's owning teams.
type OwnerRecipient struct {
	core.Recipient
	Teams []string // the owning teams they are in
}

// OwnerStore is what the owner directory reads.
type OwnerStore interface {
	access.Store
	RepoByID(ctx context.Context, id int64) (core.RepoInfo, bool, error)
	AccountByID(ctx context.Context, id int64) (auth.Account, bool, error)
}

// Owners resolves a repo's owners to people who can be mailed.
type Owners struct{ st OwnerStore }

func NewOwners(st OwnerStore) *Owners { return &Owners{st: st} }

// RepoName names a repo for messages: its upstream URL without the scheme
// and ".git" ("" if unknown).
func RepoName(upstreamURL string) string {
	u := upstreamURL
	if _, rest, ok := strings.Cut(u, "://"); ok {
		u = rest
	}
	return strings.TrimSuffix(u, ".git")
}

// Recipients are the active people (not robots) in the repo's owning
// teams, each once; name is the repo's display name.
func (o *Owners) Recipients(ctx context.Context, repoID int64) (name string, out []OwnerRecipient, err error) {
	rp, ok, err := o.st.RepoByID(ctx, repoID)
	if err != nil || !ok {
		return "", nil, err
	}
	members, err := access.NewResolver(o.st).OwnerMembers(ctx, access.RepoName(rp.UpstreamURL))
	if err != nil {
		return "", nil, err
	}
	for _, m := range members {
		a, ok, err := o.st.AccountByID(ctx, m.UserID)
		if err != nil {
			return "", nil, err
		}
		if !ok || a.Disabled != "" || a.Kind != auth.KindHuman {
			continue
		}
		out = append(out, OwnerRecipient{Recipient: core.Recipient{UserID: a.UserID, Login: a.Login, Email: a.Email}, Teams: m.Teams})
	}
	return RepoName(rp.UpstreamURL), out, nil
}

// TeamIDs are the IDs of the teams owning the repo (webhook team filters).
func (o *Owners) TeamIDs(ctx context.Context, repoID int64) ([]int64, error) {
	rp, ok, err := o.st.RepoByID(ctx, repoID)
	if err != nil || !ok {
		return nil, err
	}
	return access.NewResolver(o.st).OwnerTeamIDs(ctx, access.RepoName(rp.UpstreamURL))
}
