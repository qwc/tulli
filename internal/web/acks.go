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

// Acknowledgements (spec §6.6, triage): a reviewer confirms a secret finding
// is real. It leaves the triage queue; a HIGH one stays blocked, and one below
// HIGH (#57) blocks from now on (verdict.ResolveConfirmed). Addressable:
// GET/POST /api/v1/repos/{id}/acks, GET/DELETE /api/v1/repos/{id}/acks/{ackID}.

type ackJSON struct {
	ID          int64     `json:"id"`
	LeakID      string    `json:"leak_id"`
	Fingerprint string    `json:"fingerprint"`
	Reason      string    `json:"reason"`
	Actor       string    `json:"actor"`
	CreatedAt   time.Time `json:"created_at"`
}

func toAckJSON(a core.Ack) ackJSON {
	j := ackJSON{ID: a.ID, Reason: a.Reason, Actor: a.Actor, CreatedAt: a.CreatedAt}
	if id, ok := strings.CutPrefix(a.Key, verdict.LeakOverridePrefix); ok {
		j.LeakID = id
	} else {
		j.Fingerprint = a.Key
	}
	return j
}

type ackReq struct {
	LeakID      string `json:"leak_id"`
	Fingerprint string `json:"fingerprint"`
	Reason      string `json:"reason"`
}

// ackKey validates the target like an override does: exactly one of leak_id
// and fingerprint, and a leak only through leak_id.
func ackKey(leakID, fingerprint string) (string, *intentError) {
	if (leakID == "") == (fingerprint == "") {
		return "", &intentError{code: http.StatusBadRequest, msg: "an acknowledgement needs either a leak_id or a fingerprint", field: "leak_id"}
	}
	if leakID != "" {
		if !validLeakID(leakID) {
			return "", &intentError{code: http.StatusBadRequest, msg: "leak_id must be 32 lowercase hex characters", field: "leak_id"}
		}
		return verdict.LeakOverrideKey(leakID), nil
	}
	if strings.HasPrefix(fingerprint, verdict.LeakOverridePrefix) {
		return "", &intentError{code: http.StatusBadRequest, msg: "use leak_id to acknowledge a leak", field: "fingerprint"}
	}
	return fingerprint, nil
}

func (s *Server) applyAck(ctx context.Context, repoID int64, req ackReq, actor string) (core.Ack, *intentError) {
	key, ie := ackKey(strings.TrimSpace(req.LeakID), strings.TrimSpace(req.Fingerprint))
	if ie != nil {
		return core.Ack{}, ie
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return core.Ack{}, &intentError{code: http.StatusBadRequest, msg: "an acknowledgement requires a reason (e.g. rotated)", field: "reason"}
	}
	if _, found, err := s.store.RepoByID(ctx, repoID); err != nil {
		return core.Ack{}, &intentError{code: http.StatusInternalServerError, msg: "repo lookup failed"}
	} else if !found {
		return core.Ack{}, &intentError{code: http.StatusNotFound, msg: "no such repo"}
	}
	a, err := s.store.PutAck(ctx, repoID, key, reason, actor)
	if err != nil {
		return core.Ack{}, &intentError{code: http.StatusInternalServerError, msg: "write acknowledgement failed"}
	}
	logging.Audit(ctx, s.log, "secret-confirm", logging.Success, "user.name", actor, "tulli.repo.id", repoID,
		"tulli.ack.id", a.ID, "tulli.ack.key", key, "event.reason", reason)
	return a, nil
}

func (s *Server) applyAckDelete(ctx context.Context, repoID, ackID int64, actor string) *intentError {
	a, found, err := s.store.AckByID(ctx, repoID, ackID)
	if err != nil {
		return &intentError{code: http.StatusInternalServerError, msg: "lookup failed"}
	}
	if !found {
		return &intentError{code: http.StatusNotFound, msg: "no such acknowledgement"}
	}
	if _, err := s.store.DeleteAck(ctx, repoID, ackID); err != nil {
		return &intentError{code: http.StatusInternalServerError, msg: "delete failed"}
	}
	logging.Audit(ctx, s.log, "secret-confirm-undo", logging.Success, "user.name", actor, "tulli.repo.id", repoID,
		"tulli.ack.id", ackID, "tulli.ack.key", a.Key)
	return nil
}

func ackIDVal(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("ack"), 10, 64)
	return id, err == nil && id > 0
}

func (s *Server) apiListAcks(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	p, ok := parsePage(w, r)
	if !ok {
		return
	}
	acks, err := s.store.ListAcks(r.Context(), repoID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list failed")
		return
	}
	out := make([]ackJSON, 0, len(acks))
	for _, a := range acks {
		out = append(out, toAckJSON(a))
	}
	writePage(w, p, out, func(a ackJSON) int64 { return a.ID }, false)
}

func (s *Server) apiGetAck(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	ackID, ok := ackIDVal(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid ack id")
		return
	}
	a, found, err := s.store.AckByID(r.Context(), repoID, ackID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "lookup failed")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no such acknowledgement")
		return
	}
	writeJSON(w, http.StatusOK, toAckJSON(a))
}

func (s *Server) apiPutAck(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	var req ackReq
	if !decode(w, r, &req) {
		return
	}
	a, ie := s.applyAck(r.Context(), repoID, req, me.Login)
	if ie != nil {
		writeIntentErr(w, ie)
		return
	}
	writeJSON(w, http.StatusOK, toAckJSON(a))
}

func (s *Server) apiDeleteAck(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	ackID, ok := ackIDVal(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid ack id")
		return
	}
	if ie := s.applyAckDelete(r.Context(), repoID, ackID, me.Login); ie != nil {
		writeIntentErr(w, ie)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) htmlPutAck(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	req := ackReq{LeakID: r.FormValue("leak_id"), Fingerprint: r.FormValue("fingerprint"), Reason: r.FormValue("reason")}
	if _, ie := s.applyAck(r.Context(), id, req, me.Login); ie != nil {
		s.renderRepo(w, r, me, id, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, safeReturn(r.FormValue("return"), repoPath(id)), http.StatusSeeOther)
}

func (s *Server) htmlDeleteAck(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ackID, ok := ackIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if ie := s.applyAckDelete(r.Context(), id, ackID, me.Login); ie != nil {
		s.renderRepo(w, r, me, id, ie.msg, ie.code)
		return
	}
	http.Redirect(w, r, safeReturn(r.FormValue("return"), repoPath(id)), http.StatusSeeOther)
}
