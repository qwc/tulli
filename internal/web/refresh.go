package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/logging"
)

// Staged refresh surface (spec §8.9; #22): "update now", the staged-update queue
// with approve / reject / promote-now, and the per-repo cooldown. Like every
// web write, these only record intent in the DB; the refresher (mirror-owning
// process) fetches and moves refs.

// RefreshStore is the part of Store this file needs.
type RefreshStore interface {
	RepoRefreshInfo(ctx context.Context, repoID int64) (core.RefreshCandidate, bool, error)
	RequestRefresh(ctx context.Context, repoID int64, at time.Time) (bool, error)
	SetRepoCooldown(ctx context.Context, repoID int64, cooldown *time.Duration) (bool, error)
	ListRefUpdates(ctx context.Context, repoID int64, limit int) ([]core.RefUpdate, error)
	ListHeldRefUpdates(ctx context.Context) ([]core.RefUpdate, error)
	RefUpdateByID(ctx context.Context, id int64) (core.RefUpdate, bool, error)
	ApproveRefUpdate(ctx context.Context, id int64, promoteNow bool, actor int64, reason string) (bool, error)
	ResolveRefUpdate(ctx context.Context, id int64, state string, actor int64, reason string) (bool, error)
}

// DefaultCooldown is shown when a repo has no override. The refresher owns the
// real value; main wires the same flag into both.
const DefaultCooldown = 72 * time.Hour

// WithCooldown sets the global cooldown the UI and API display. Returns the
// server for chaining.
func (s *Server) WithCooldown(d time.Duration) *Server {
	s.cooldown = d
	return s
}

// refUpdateView is one staged (or past) upstream ref movement.
type refUpdateView struct {
	ID          int64     `json:"id"`
	RepoID      int64     `json:"repo_id"`
	Repo        string    `json:"repo"`
	Ref         string    `json:"ref"`
	Kind        string    `json:"kind"`
	OldSHA      string    `json:"old_sha"`
	NewSHA      string    `json:"new_sha"`
	State       string    `json:"state"`
	ScanState   string    `json:"scan_state"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	// EligibleAt is when the cooldown ends (STAGED only). Promotion also needs
	// a finished, clean (or waived) scan.
	EligibleAt *time.Time `json:"eligible_at"`
	PromoteNow bool       `json:"promote_now"`
	DecidedBy  string     `json:"decided_by"`
	DecidedAt  *time.Time `json:"decided_at"`
	Reason     string     `json:"reason"`
}

// refreshView is a repo's refresh status.
type refreshView struct {
	LastRefreshed    *time.Time `json:"last_refreshed"`
	RefreshRequested *time.Time `json:"refresh_requested"`
	Cooldown         string     `json:"cooldown"`
	CooldownDefault  bool       `json:"cooldown_default"`
	// Open are the updates waiting for promotion or a human; History the
	// recent closed ones, newest first.
	Open    []refUpdateView `json:"open_updates"`
	History []refUpdateView `json:"history"`
}

const refUpdateHistory = 20

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func (s *Server) defaultCooldown() time.Duration {
	if c, ok := s.settings.(interface{ RefreshCooldown() time.Duration }); ok {
		return c.RefreshCooldown() // runtime setting (§5.3)
	}
	if s.cooldown == 0 {
		return DefaultCooldown
	}
	return s.cooldown
}

func (s *Server) toRefUpdateView(ctx context.Context, u core.RefUpdate, cooldown time.Duration) refUpdateView {
	v := refUpdateView{
		ID: u.ID, RepoID: u.RepoID, Ref: u.Ref, Kind: u.Kind, OldSHA: u.OldSHA, NewSHA: u.NewSHA,
		State: u.State, ScanState: u.ScanState, FirstSeenAt: u.FirstSeenAt, PromoteNow: u.PromoteNow,
		DecidedAt: timePtr(u.DecidedAt), Reason: u.Reason,
	}
	if u.State == core.UpdateStaged {
		at := u.FirstSeenAt.Add(cooldown)
		v.EligibleAt = &at
	}
	if u.DecidedBy != 0 {
		if who, ok, err := s.store.UserByID(ctx, u.DecidedBy); err == nil && ok {
			v.DecidedBy = who.Login
		}
	}
	return v
}

// buildRefreshView assembles a repo's refresh status (shared by API and HTML).
func (s *Server) buildRefreshView(ctx context.Context, repoID int64) (refreshView, error) {
	info, ok, err := s.store.RepoRefreshInfo(ctx, repoID)
	if err != nil || !ok {
		return refreshView{}, err
	}
	cooldown, isDefault := s.defaultCooldown(), true
	if info.Cooldown != nil {
		cooldown, isDefault = *info.Cooldown, false
	}
	v := refreshView{
		LastRefreshed:    timePtr(info.LastRefreshed),
		RefreshRequested: timePtr(info.RefreshRequested),
		Cooldown:         cooldown.String(),
		CooldownDefault:  isDefault,
		Open:             []refUpdateView{},
		History:          []refUpdateView{},
	}
	updates, err := s.store.ListRefUpdates(ctx, repoID, 200)
	if err != nil {
		return refreshView{}, err
	}
	for _, u := range updates {
		uv := s.toRefUpdateView(ctx, u, cooldown)
		if u.Open() {
			v.Open = append(v.Open, uv)
		} else if len(v.History) < refUpdateHistory {
			v.History = append(v.History, uv)
		}
	}
	return v, nil
}

// --- shared intent writers (API + HTML) ---

// applyRefresh records an "update now" request (#22). It does not skip the
// cooldown: what the refresh finds is staged like any other update.
func (s *Server) applyRefresh(ctx context.Context, repoID int64, actor string) *intentError {
	ok, err := s.store.RequestRefresh(ctx, repoID, time.Now())
	if err != nil {
		return &intentError{code: http.StatusInternalServerError, msg: "request refresh failed"}
	}
	if !ok {
		return &intentError{code: http.StatusNotFound, msg: "no such repo"}
	}
	logging.Audit(ctx, s.log, "repo-refresh", logging.Success, "user.name", actor, "tulli.repo.id", repoID)
	return nil
}

// Update decisions. Approve releases a held update (a moved tag) into the normal
// flow; reject closes it for good (the same upstream movement is not re-staged);
// promote-now (admin) skips the cooldown but never the scan.
const (
	actionApprove    = "approve"
	actionReject     = "reject"
	actionPromoteNow = "promote-now"
)

func (s *Server) applyUpdateDecision(ctx context.Context, repoID, updateID int64, action, reason string, me auth.Identity) *intentError {
	if reason == "" {
		return &intentError{code: http.StatusBadRequest, msg: "a decision on a staged update requires a reason", field: "reason"}
	}
	// Approve and reject: the route checked the decision permission on the
	// repo (global reviewer or team grant, §5.7). Promote-now stays
	// admin-only; no grant reaches it.
	if action == actionPromoteNow && roleRank(me.Role) < roleRank(auth.RoleAdmin) {
		return &intentError{code: http.StatusForbidden, msg: "role " + string(me.Role) + " may not " + action + " an update"}
	}
	u, found, err := s.store.RefUpdateByID(ctx, updateID)
	if err != nil {
		return &intentError{code: http.StatusInternalServerError, msg: "update lookup failed"}
	}
	if !found || u.RepoID != repoID {
		return &intentError{code: http.StatusNotFound, msg: "no such update for this repo"}
	}
	var ok bool
	switch action {
	case actionApprove:
		if u.State != core.UpdateHeld {
			return &intentError{code: http.StatusConflict, msg: "only a held update can be approved"}
		}
		ok, err = s.store.ApproveRefUpdate(ctx, updateID, false, me.UserID, reason)
	case actionPromoteNow:
		ok, err = s.store.ApproveRefUpdate(ctx, updateID, true, me.UserID, reason)
	case actionReject:
		ok, err = s.store.ResolveRefUpdate(ctx, updateID, core.UpdateRejected, me.UserID, reason)
	default:
		return &intentError{code: http.StatusBadRequest, msg: "unknown action " + action}
	}
	if err != nil {
		return &intentError{code: http.StatusInternalServerError, msg: "record decision failed"}
	}
	if !ok {
		return &intentError{code: http.StatusConflict, msg: "the update is no longer open"}
	}
	// decided_by is a user id; the bootstrap admin has none, so the audit line
	// is the record of who acted.
	logging.Audit(ctx, s.log, "update-"+action, logging.Success, "user.name", me.Login, "user.id", me.UserID,
		"tulli.repo.id", repoID, "tulli.update.id", updateID, "tulli.ref", u.Ref, "event.reason", reason)
	return nil
}

// applyCooldown sets (or, with "" / "default", clears) a repo's cooldown override.
func (s *Server) applyCooldown(ctx context.Context, repoID int64, value, actor string) *intentError {
	var d *time.Duration
	if value = strings.TrimSpace(value); value != "" && value != "default" {
		v, err := time.ParseDuration(value)
		if err != nil || v < 0 {
			return &intentError{code: http.StatusBadRequest, msg: "cooldown must be a duration like 72h, 0 or \"default\"", field: "cooldown"}
		}
		d = &v
	}
	ok, err := s.store.SetRepoCooldown(ctx, repoID, d)
	if err != nil {
		return &intentError{code: http.StatusInternalServerError, msg: "set cooldown failed"}
	}
	if !ok {
		return &intentError{code: http.StatusNotFound, msg: "no such repo"}
	}
	logging.Audit(ctx, s.log, "repo-cooldown", logging.Success, "user.name", actor, "tulli.repo.id", repoID, "tulli.cooldown", value)
	return nil
}

// --- JSON API ---

func (s *Server) apiRefresh(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	if ie := s.applyRefresh(r.Context(), repoID, me.Login); ie != nil {
		writeIntentErr(w, ie)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"applied": "refresh requested; changes are staged, not served, until promoted"})
}

type decisionReq struct {
	Reason string `json:"reason"`
}

func (s *Server) apiUpdateDecision(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	updateID, err := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if err != nil || updateID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid update id")
		return
	}
	var req decisionReq
	if !decode(w, r, &req) {
		return
	}
	if ie := s.applyUpdateDecision(r.Context(), repoID, updateID, r.PathValue("action"), strings.TrimSpace(req.Reason), me); ie != nil {
		writeIntentErr(w, ie)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"applied": "pending promotion sweep"})
}

type cooldownReq struct {
	Cooldown string `json:"cooldown"` // Go duration, or "" / "default"
}

func (s *Server) apiCooldown(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	var req cooldownReq
	if !decode(w, r, &req) {
		return
	}
	if ie := s.applyCooldown(r.Context(), repoID, req.Cooldown, me.Login); ie != nil {
		writeIntentErr(w, ie)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cooldown": req.Cooldown})
}

// --- HTML forms ---

func (s *Server) htmlRefresh(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if ie := s.applyRefresh(r.Context(), id, me.Login); ie != nil {
		s.renderRepo(w, r, me, id, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, safeReturn(r.FormValue("return"), repoPath(id)), http.StatusSeeOther)
}

func (s *Server) htmlUpdateDecision(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	updateID, err := strconv.ParseInt(r.PathValue("uid"), 10, 64)
	if err != nil || updateID <= 0 {
		http.NotFound(w, r)
		return
	}
	reason := strings.TrimSpace(r.FormValue("reason"))
	if ie := s.applyUpdateDecision(r.Context(), id, updateID, r.PathValue("action"), reason, me); ie != nil {
		s.renderRepo(w, r, me, id, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, safeReturn(r.FormValue("return"), repoPath(id)), http.StatusSeeOther)
}

func (s *Server) htmlCooldown(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if ie := s.applyCooldown(r.Context(), id, r.FormValue("cooldown"), me.Login); ie != nil {
		s.renderRepo(w, r, me, id, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, repoPath(id), http.StatusSeeOther)
}

// safeReturn allows only local absolute paths as a post-action redirect target
// (no open redirect via //host or a scheme).
func safeReturn(target, fallback string) string {
	if strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") && !strings.ContainsAny(target, "\\\r\n") {
		return target
	}
	return fallback
}

// heldUpdates lists held updates across repos for the triage page.
func (s *Server) heldUpdates(ctx context.Context) ([]refUpdateView, error) {
	held, err := s.store.ListHeldRefUpdates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]refUpdateView, 0, len(held))
	for _, u := range held {
		v := s.toRefUpdateView(ctx, u, 0)
		if rp, ok, err := s.store.RepoByID(ctx, u.RepoID); err == nil && ok {
			v.Repo = rp.UpstreamURL
		}
		out = append(out, v)
	}
	return out, nil
}
