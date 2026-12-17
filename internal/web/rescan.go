package web

import (
	"context"
	"net/http"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/logging"
)

// Rescanner queues a full rescan of a repo (#59): a whole-history scan whose
// result replaces the repo's findings. Implemented by scan.Worker.
type Rescanner interface {
	Rescan(repoID int64, repoPath string) bool
	RescanPending(repoID int64) bool
}

// WithRescanner enables POST /api/v1/repos/{id}/rescan and the page button.
func (s *Server) WithRescanner(r Rescanner) *Server {
	s.rescanner = r
	return s
}

func (s *Server) rescanPending(repoID int64) bool {
	return s.rescanner != nil && s.rescanner.RescanPending(repoID)
}

// applyRescan is shared by the API and the button. Idempotent: a rescan
// already queued or running absorbs the request.
func (s *Server) applyRescan(ctx context.Context, repoID int64, actor string) (queued bool, ie *intentError) {
	if s.rescanner == nil {
		return false, &intentError{code: http.StatusServiceUnavailable, msg: "rescans are not available on this server"}
	}
	rp, found, err := s.store.RepoByID(ctx, repoID)
	if err != nil {
		return false, &intentError{code: http.StatusInternalServerError, msg: "repo lookup failed"}
	}
	if !found {
		return false, &intentError{code: http.StatusNotFound, msg: "no such repo"}
	}
	queued = s.rescanner.Rescan(repoID, rp.MirrorPath)
	logging.Audit(ctx, s.log, "repo-rescan", logging.Success, "user.name", actor, "tulli.repo.id", repoID,
		"tulli.rescan.already_pending", !queued)
	return queued, nil
}

func (s *Server) apiRescan(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	queued, ie := s.applyRescan(r.Context(), repoID, me.Login)
	if ie != nil {
		writeIntentErr(w, ie)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"rescan_pending": true, "queued": queued})
}

func (s *Server) htmlRescan(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if _, ie := s.applyRescan(r.Context(), id, me.Login); ie != nil {
		s.renderRepo(w, r, me, id, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, repoPath(id), http.StatusSeeOther)
}
