package web

import (
	"context"
	"net/http"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/retention"
)

// Fetch records (spec §5.9): who fetched what is personal data, kept no
// longer than fetch_retention.

// WithFetchPurge enables POST /api/v1/fetches/purge: the retention sweep on
// request.
func (s *Server) WithFetchPurge(f func(ctx context.Context) (retention.Result, error)) *Server {
	s.fetchPurge = f
	return s
}

func (s *Server) apiFetchPurge(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if s.fetchPurge == nil {
		writeProblem(w, http.StatusServiceUnavailable, "the retention sweep is not enabled in this process")
		return
	}
	res, err := s.fetchPurge(r.Context())
	if err != nil {
		s.log.Error("fetch purge failed", "err", err)
		s.audit(r, "fetches.purge", "failure", me.Login, me.UserID)
		writeProblem(w, http.StatusInternalServerError, "the retention sweep failed")
		return
	}
	s.audit(r, "fetches.purge", "success", me.Login, me.UserID, "access_events", res.AccessEvents)
	writeJSON(w, http.StatusOK, res)
}
