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
	"codeberg.org/qwc/tulli/internal/verdict"
)

// Waivers (overrides) as addressable objects (spec §6.6, #50): list, read by
// ID, create-or-update (addOverride), delete. A deleted waiver no longer
// waives: the finding blocks again at the next reconcile sweep.

type overrideJSON struct {
	ID          int64     `json:"id"`
	Ref         string    `json:"ref"` // "" = repo-wide
	LeakID      string    `json:"leak_id"`
	Fingerprint string    `json:"fingerprint"`
	Reason      string    `json:"reason"`
	Actor       string    `json:"actor"`
	CreatedAt   time.Time `json:"created_at"`
	// AI: written by an auto-waive rule (spec §6.8 stage 2b), linked to its
	// record; not judged by the actor's name.
	AI           bool   `json:"ai"`
	AutoWaiverID *int64 `json:"auto_waiver_id"`
	// ManagedBy: the tool that manages this waiver (spec §5.10).
	ManagedBy string `json:"managed_by"`
}

func (j *overrideJSON) managedKey() string     { return idKey(j.ID) }
func (j *overrideJSON) setManagedBy(by string) { j.ManagedBy = by }

func toOverrideJSON(o core.Override) overrideJSON {
	j := overrideJSON{ID: o.ID, Ref: o.Ref, Reason: o.Reason, Actor: o.Actor, CreatedAt: o.CreatedAt, AI: o.AutoWaiverID != 0, AutoWaiverID: optNum(o.AutoWaiverID)}
	if id, ok := strings.CutPrefix(o.Fingerprint, verdict.LeakOverridePrefix); ok {
		j.LeakID = id
	} else {
		j.Fingerprint = o.Fingerprint
	}
	return j
}

func overrideIDVal(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("override"), 10, 64)
	return id, err == nil && id > 0
}

func (s *Server) applyOverrideDelete(ctx context.Context, repoID, overrideID int64, actor string) *intentError {
	o, found, err := s.store.OverrideByID(ctx, repoID, overrideID)
	if err != nil {
		return &intentError{code: http.StatusInternalServerError, msg: "lookup failed"}
	}
	if !found {
		return &intentError{code: http.StatusNotFound, msg: "no such override"}
	}
	if _, err := s.store.DeleteOverride(ctx, repoID, overrideID); err != nil {
		return &intentError{code: http.StatusInternalServerError, msg: "delete failed"}
	}
	s.forgetManaged(ctx, kindOverride, idKey(overrideID))
	logging.Audit(ctx, s.log, "finding-waive-undo", logging.Success, "user.name", actor, "tulli.repo.id", repoID,
		"tulli.override.id", overrideID, "tulli.ref", o.Ref, "tulli.override.key", o.Fingerprint, "event.reason", o.Reason)
	return nil
}

func (s *Server) apiListOverrides(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	p, ok := parsePage(w, r)
	if !ok {
		return
	}
	ovs, err := s.store.OverridesForRepo(r.Context(), repoID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list failed")
		return
	}
	byAI := r.URL.Query().Get("by") == "ai" // the "Waived by AI" filter
	out := make([]overrideJSON, 0, len(ovs))
	for _, o := range ovs {
		if byAI && o.AutoWaiverID == 0 {
			continue
		}
		out = append(out, toOverrideJSON(o))
	}
	if err := markList(r.Context(), s, kindOverride, out); err != nil {
		writeErr(w, http.StatusInternalServerError, "list failed")
		return
	}
	writePage(w, p, out, func(o overrideJSON) int64 { return o.ID }, false)
}

func (s *Server) apiGetOverride(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	oid, ok := overrideIDVal(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid override id")
		return
	}
	o, found, err := s.store.OverrideByID(r.Context(), repoID, oid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "lookup failed")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no such override")
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindOverride, nil, ptr(toOverrideJSON(o)))
}

func (s *Server) apiDeleteOverride(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	oid, ok := overrideIDVal(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid override id")
		return
	}
	if ie := s.applyOverrideDelete(r.Context(), repoID, oid, me.Login); ie != nil {
		writeIntentErr(w, ie)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) htmlDeleteOverride(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	oid, ok := overrideIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if ie := s.applyOverrideDelete(r.Context(), id, oid, me.Login); ie != nil {
		s.renderRepo(w, r, me, id, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, safeReturn(r.FormValue("return"), repoPath(id)), http.StatusSeeOther)
}
