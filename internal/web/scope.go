package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
)

// Per-repo scopes (spec §5.7): deciding about a repo needs a global
// reviewer role or a team grant on it. Global roles stay global; grants only
// add. Every decision records where its permission came from (tulli.authz).

const viaGlobal = "global"

func (s *Server) resolver() *access.Resolver { return access.NewResolver(s.store) }

func isGlobalReviewer(me auth.Identity) bool { return roleRank(me.Role) >= roleRank(auth.RoleReviewer) }

// decideOn reports whether me may decide about repoID and where that
// permission comes from. found is false for an unknown repo.
func (s *Server) decideOn(ctx context.Context, me auth.Identity, repoID int64) (ok bool, via string, found bool, err error) {
	rp, found, err := s.store.RepoByID(ctx, repoID)
	if err != nil || !found {
		return false, "", found, err
	}
	if isGlobalReviewer(me) {
		return true, viaGlobal, true, nil
	}
	g, err := s.resolver().GrantOn(ctx, me.UserID, access.RepoName(rp.UpstreamURL))
	if err != nil || !g.Decide {
		return false, "", true, err
	}
	return true, "team:" + strings.Join(g.Teams, ","), true, nil
}

// mayDecide is decideOn for the shared intent code: nil when allowed (and
// the permission source recorded for the audit), an intentError otherwise.
func (s *Server) mayDecide(ctx context.Context, me auth.Identity, repoID int64) *intentError {
	ok, via, found, err := s.decideOn(ctx, me, repoID)
	switch {
	case err != nil:
		return &intentError{code: http.StatusInternalServerError, msg: "permission check failed"}
	case !found:
		return &intentError{code: http.StatusNotFound, msg: "no such repo"}
	case !ok:
		return &intentError{code: http.StatusForbidden, msg: "you may not decide about repo " + strconv.FormatInt(repoID, 10) + ": no global reviewer role and no team grant on it"}
	}
	addAuthz(ctx, via)
	return nil
}

// addAuthz records a permission source, joining several (a bulk decision
// across repos) without repeats.
func addAuthz(ctx context.Context, via string) {
	cur := currentAuthz(ctx)
	if cur == "" || cur == via {
		logging.SetAuthz(ctx, via)
		return
	}
	for _, p := range strings.Split(cur, ";") {
		if p == via {
			return
		}
	}
	logging.SetAuthz(ctx, cur+";"+via)
}

func currentAuthz(ctx context.Context) string { return logging.Authz(ctx) }

// guardRepo is guard for the repo's decision endpoints ({id} = repo):
// any signed-in role, then a decision permission on that repo.
func (s *Server) guardRepo(h handlerFunc) http.HandlerFunc {
	return s.guard(auth.RoleViewer, func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		id, ok := pathID(w, r)
		if !ok {
			return
		}
		if ie := s.mayDecide(r.Context(), me, id); ie != nil {
			writeIntentErr(w, ie)
			return
		}
		h(w, r, me)
	})
}

// guardRepoHTML is guardRepo for the pages' forms.
func (s *Server) guardRepoHTML(h handlerFunc) http.HandlerFunc {
	return s.guardHTML(auth.RoleViewer, func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		id, ok := pathIDVal(r)
		if !ok {
			http.NotFound(w, r)
			return
		}
		if ie := s.mayDecide(r.Context(), me, id); ie != nil {
			if ie.code == http.StatusNotFound {
				http.NotFound(w, r)
				return
			}
			s.render(w, r, ie.code, "forbidden", me, "Forbidden", ie.msg)
			return
		}
		h(w, r, me)
	})
}

// triageScope is what a request may see in the triage queue: everything
// for global reviewers (all = true), else the repos the caller's teams
// decide on.
type triageScope struct {
	all   bool
	scope access.Scope
}

func (t triageScope) decides(upstreamURL string) bool {
	return t.all || t.scope.Decides(access.RepoName(upstreamURL))
}

func (s *Server) triageScopeOf(ctx context.Context, me auth.Identity) (triageScope, error) {
	if isGlobalReviewer(me) {
		return triageScope{all: true}, nil
	}
	sc, err := s.resolver().ScopeOf(ctx, me.UserID)
	return triageScope{scope: sc}, err
}

// mayTriage reports whether me may open the triage queue at all: a global
// reviewer, or someone with at least one reviewer grant.
func (s *Server) mayTriage(ctx context.Context, me auth.Identity) bool {
	if isGlobalReviewer(me) {
		return true
	}
	sc, err := s.resolver().ScopeOf(ctx, me.UserID)
	return err == nil && sc.CanDecideAny()
}

func (s *Server) guardTriage(h handlerFunc) http.HandlerFunc {
	return s.guard(auth.RoleViewer, func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		if !s.mayTriage(r.Context(), me) {
			writeErr(w, http.StatusForbidden, "the triage queue needs a reviewer role or a team grant")
			return
		}
		h(w, r, me)
	})
}

func (s *Server) guardTriageHTML(h handlerFunc) http.HandlerFunc {
	return s.guardHTML(auth.RoleViewer, func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		if !s.mayTriage(r.Context(), me) {
			s.render(w, r, http.StatusForbidden, "forbidden", me, "Forbidden", "The triage queue needs a reviewer role or a team grant.")
			return
		}
		h(w, r, me)
	})
}
