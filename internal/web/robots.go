package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"codeberg.org/qwc/tulli/internal/auth"
)

// Robot users (spec §5.6, #2): /api/v1/robots (admin) with tokens, rotation
// and SSH keys, and the /robots pages. Robots never get a web session; this
// is only where admins manage them.

// expiringSoon is when the robot page marks a token "expiring soon" (the
// notice to admins goes out at the same distance).
const expiringSoon = 14 * 24 * time.Hour

// robotJSON is a robot as /api/v1/robots shows it.
type robotJSON struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	Description    string     `json:"description"`
	Role           auth.Role  `json:"role"`
	Disabled       bool       `json:"disabled"`
	DisabledReason *string    `json:"disabled_reason"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
	LiveTokens     int        `json:"live_tokens"`
	Keys           int        `json:"keys"`
	ManagedBy      string     `json:"managed_by"` // spec §5.10
}

func (j *robotJSON) managedKey() string     { return idKey(j.ID) }
func (j *robotJSON) setManagedBy(by string) { j.ManagedBy = by }

func robotJSONOf(r auth.Robot) robotJSON {
	return robotJSON{ID: r.ID, Name: r.Name, Description: r.Description, Role: r.Role,
		Disabled: r.Disabled != "", DisabledReason: optStr(string(r.Disabled)), CreatedAt: r.CreatedAt.UTC(),
		LastUsedAt: optTime(r.LastUsedAt), LiveTokens: r.LiveTokens, Keys: r.Keys}
}

// robotReq is what create and replace accept.
type robotReq struct {
	Name         string    `json:"name"`
	Description  string    `json:"description"`
	Role         auth.Role `json:"role"`
	Disabled     bool      `json:"disabled"`
	ConfirmAdmin bool      `json:"confirm_admin"`
	ManagedBy    *string   `json:"managed_by"` // spec §5.10: omitted keeps it, "" releases
}

func (q robotReq) spec() auth.RobotSpec {
	return auth.RobotSpec{Name: q.Name, Description: q.Description, Role: q.Role, Disabled: q.Disabled, ConfirmAdmin: q.ConfirmAdmin}
}

// robotError is a refusal with its HTTP status.
type robotError struct {
	code  int
	msg   string
	field string
}

func (e *robotError) Error() string { return e.msg }

// createRobot validates and creates a robot (disabled if asked), audited.
func (s *Server) createRobot(r *http.Request, me auth.Identity, in auth.RobotSpec) (auth.Robot, error) {
	sp, err := auth.NormalizeRobot(in)
	if err != nil {
		return auth.Robot{}, &robotError{code: http.StatusBadRequest, msg: err.Error(), field: fieldOf(err)}
	}
	ctx := r.Context()
	if s.robotNameTaken(ctx, sp.Name, 0) {
		return auth.Robot{}, &robotError{code: http.StatusConflict, msg: auth.ErrNameTaken.Error()}
	}
	id, err := s.store.CreateUser(ctx, auth.NewUser{Name: sp.Name, Description: sp.Description, Role: sp.Role, Kind: auth.KindRobot})
	if err != nil {
		return auth.Robot{}, &robotError{code: http.StatusConflict, msg: "creating the robot failed (is the name in use?)"}
	}
	if sp.Disabled {
		if err := s.store.DisableUser(ctx, id, auth.DisabledByAdmin, time.Now()); err != nil {
			return auth.Robot{}, &robotError{code: http.StatusInternalServerError, msg: "disabling the new robot failed"}
		}
	}
	s.audit(r, "robot-create", "success", me.Login, me.UserID, "target.user.id", id, "target.user.name", sp.Name,
		"target.user.roles", string(sp.Role), "tulli.robot.admin", sp.Role == auth.RoleAdmin, "tulli.robot.disabled", sp.Disabled)
	rb, _, err := s.store.RobotByID(ctx, id)
	return rb, err
}

func (s *Server) robotNameTaken(ctx context.Context, name string, except int64) bool {
	list, err := s.store.ListRobots(ctx)
	if err != nil {
		return false // the store's unique index still refuses it
	}
	for _, x := range list {
		if x.Name == name && x.ID != except {
			return true
		}
	}
	return false
}

// updateRobot replaces a robot's settings, audited. Disabling stops its
// tokens and keys at once; enabling brings them back.
func (s *Server) updateRobot(r *http.Request, me auth.Identity, id int64, in auth.RobotSpec) (auth.Robot, error) {
	ctx := r.Context()
	cur, ok, err := s.store.RobotByID(ctx, id)
	if err != nil {
		return auth.Robot{}, err
	}
	if !ok {
		return auth.Robot{}, &robotError{code: http.StatusNotFound, msg: "no such robot"}
	}
	sp, err := auth.NormalizeRobot(in)
	if err != nil {
		return auth.Robot{}, &robotError{code: http.StatusBadRequest, msg: err.Error(), field: fieldOf(err)}
	}
	if err := s.store.UpdateRobot(ctx, id, sp.Name, sp.Description, sp.Role); err != nil {
		if errors.Is(err, auth.ErrNameTaken) {
			return auth.Robot{}, &robotError{code: http.StatusConflict, msg: err.Error()}
		}
		return auth.Robot{}, err
	}
	switch {
	case sp.Disabled && cur.Disabled == "":
		err = s.store.DisableUser(ctx, id, auth.DisabledByAdmin, time.Now())
	case !sp.Disabled && cur.Disabled != "":
		err = s.store.EnableUser(ctx, id)
	}
	if err != nil {
		return auth.Robot{}, err
	}
	s.audit(r, "robot-update", "success", me.Login, me.UserID, "target.user.id", id, "target.user.name", sp.Name,
		"target.user.roles", string(sp.Role), "tulli.robot.admin", sp.Role == auth.RoleAdmin, "tulli.robot.disabled", sp.Disabled)
	rb, _, err := s.store.RobotByID(ctx, id)
	return rb, err
}

func (s *Server) deleteRobot(r *http.Request, me auth.Identity, id int64) (bool, error) {
	rb, ok, err := s.store.RobotByID(r.Context(), id)
	if err != nil || !ok {
		return false, err
	}
	done, err := s.store.DeleteRobot(r.Context(), id)
	if err != nil || !done {
		return false, err
	}
	s.forgetManaged(r.Context(), kindUser, idKey(id))
	s.audit(r, "robot-delete", "success", me.Login, me.UserID, "target.user.id", id, "target.user.name", rb.Name)
	return true, nil
}

// robotAccount is the robot behind {id}; a human's id is not found.
func (s *Server) robotAccount(ctx context.Context, id int64) (auth.Account, bool) {
	a, ok, err := s.store.AccountByID(ctx, id)
	if err != nil || !ok || a.Kind != auth.KindRobot {
		return auth.Account{}, false
	}
	return a, true
}

// rotateToken issues a new token in place of tid: same name and scopes,
// the same lifetime from now; the old one works graceHours longer.
func (s *Server) rotateToken(r *http.Request, me auth.Identity, owner auth.Account, tid int64, graceHours int) (string, int64, error) {
	if graceHours < 0 || graceHours > auth.MaxRotateGraceHours {
		return "", 0, &robotError{code: http.StatusBadRequest, msg: "the grace period must be 0 to 168 hours", field: "grace_hours"}
	}
	ctx := r.Context()
	list, err := s.store.ListTokens(ctx, owner.UserID)
	if err != nil {
		return "", 0, err
	}
	var old *auth.TokenInfo
	for i := range list {
		if list[i].ID == tid {
			old = &list[i]
		}
	}
	if old == nil {
		return "", 0, &robotError{code: http.StatusNotFound, msg: "no such token"}
	}
	days, err := auth.RobotTokenDays(old.LifetimeDays)
	if err != nil {
		days = auth.RobotTokenDefaultDays
	}
	raw, err := newToken()
	if err != nil {
		return "", 0, err
	}
	now := time.Now()
	nt := auth.NewToken{UserID: owner.UserID, Hash: auth.HashToken(raw), Name: old.Name, Scopes: old.Scopes,
		ExpiresAt: now.Add(time.Duration(days) * 24 * time.Hour), LifetimeDays: days}
	newID, err := s.store.RotateToken(ctx, owner.UserID, tid, nt, now.Add(time.Duration(graceHours)*time.Hour))
	if errors.Is(err, auth.ErrNotRotatable) {
		return "", 0, &robotError{code: http.StatusConflict, msg: err.Error()}
	}
	if err != nil {
		return "", 0, err
	}
	s.audit(r, "token-rotate", "success", me.Login, me.UserID, "target.user.id", owner.UserID,
		"token.id", tid, "tulli.token.new_id", newID, "token.name", old.Name, "tulli.token.grace_hours", graceHours)
	return raw, newID, nil
}

// addRobotKey registers an SSH public key for a robot, audited.
func (s *Server) addRobotKey(r *http.Request, me auth.Identity, owner auth.Account, line string) (string, error) {
	line = strings.TrimSpace(line)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return "", &robotError{code: http.StatusBadRequest, msg: "that is not a valid SSH public key", field: "public_key"}
	}
	fp := ssh.FingerprintSHA256(pub)
	if err := s.store.InsertSSHKey(r.Context(), owner.UserID, fp, line); err != nil {
		return "", &robotError{code: http.StatusConflict, msg: "storing the key failed (is it registered already?)"}
	}
	s.audit(r, "ssh-key-add", "success", me.Login, me.UserID, "target.user.id", owner.UserID, "tulli.ssh.fingerprint", fp)
	return fp, nil
}

func (s *Server) deleteRobotKey(r *http.Request, me auth.Identity, owner auth.Account, kid int64) (bool, error) {
	done, err := s.store.DeleteSSHKey(r.Context(), owner.UserID, kid)
	if err != nil || !done {
		return false, err
	}
	s.audit(r, "ssh-key-delete", "success", me.Login, me.UserID, "target.user.id", owner.UserID, "tulli.ssh.key.id", kid)
	return true, nil
}

func writeRobotErr(w http.ResponseWriter, err error) {
	var re *robotError
	if errors.As(err, &re) {
		writeIntentErr(w, &intentError{code: re.code, msg: re.msg, field: re.field})
		return
	}
	writeErr(w, http.StatusInternalServerError, "internal error")
}

// --- JSON API ---

func (s *Server) apiRobotsList(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	list, err := s.store.ListRobots(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list robots failed")
		return
	}
	out := make([]robotJSON, len(list))
	for i, x := range list {
		out[i] = robotJSONOf(x)
	}
	if err := markList(r.Context(), s, kindUser, out); err != nil {
		writeErr(w, http.StatusInternalServerError, "list robots failed")
		return
	}
	writeList(w, out)
}

func (s *Server) apiRobotCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	var req robotReq
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	rb, err := s.createRobot(r, me, req.spec())
	if err != nil {
		writeRobotErr(w, err)
		return
	}
	s.writeManaged(w, r, http.StatusCreated, kindUser, req.ManagedBy, ptr(robotJSONOf(rb)))
}

func (s *Server) apiRobotGet(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	rb, ok, err := s.store.RobotByID(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read robot failed")
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "no such robot")
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindUser, nil, ptr(robotJSONOf(rb)))
}

func (s *Server) apiRobotPut(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req robotReq
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	rb, err := s.updateRobot(r, me, id, req.spec())
	if err != nil {
		writeRobotErr(w, err)
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindUser, req.ManagedBy, ptr(robotJSONOf(rb)))
}

func (s *Server) apiRobotDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	done, err := s.deleteRobot(r, me, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "delete robot failed")
		return
	}
	if !done {
		writeErr(w, http.StatusNotFound, "no such robot")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// apiRobotOwner resolves {id} to a robot account or writes a 404.
func (s *Server) apiRobotOwner(w http.ResponseWriter, r *http.Request) (auth.Account, bool) {
	id, ok := pathID(w, r)
	if !ok {
		return auth.Account{}, false
	}
	a, ok := s.robotAccount(r.Context(), id)
	if !ok {
		writeErr(w, http.StatusNotFound, "no such robot")
	}
	return a, ok
}

func (s *Server) apiRobotTokens(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	owner, ok := s.apiRobotOwner(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListTokens(r.Context(), owner.UserID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list tokens failed")
		return
	}
	out := make([]tokenJSON, len(list))
	for i, t := range list {
		out[i] = tokenJSONOf(t)
	}
	writeList(w, out)
}

// apiRobotTokenGet reads one of the robot's tokens; another account's token
// id is 404.
func (s *Server) apiRobotTokenGet(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	owner, ok := s.apiRobotOwner(w, r)
	if !ok {
		return
	}
	tid, err := strconv.ParseInt(r.PathValue("tid"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no such token")
		return
	}
	t, found := s.tokenOf(r, owner.UserID, tid)
	if !found {
		writeErr(w, http.StatusNotFound, "no such token")
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) apiRobotTokenCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	owner, ok := s.apiRobotOwner(w, r)
	if !ok {
		return
	}
	var req tokenRequest
	if !decode(w, r, &req) {
		return
	}
	raw, id, nt, err := s.mintToken(r, me, owner, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "token": raw, "expires_at": nt.ExpiresAt.UTC()})
}

func (s *Server) apiRobotTokenRevoke(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	owner, ok := s.apiRobotOwner(w, r)
	if !ok {
		return
	}
	tid, err := strconv.ParseInt(r.PathValue("tid"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad token id")
		return
	}
	done, err := s.store.RevokeToken(r.Context(), owner.UserID, tid, time.Now())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "revoke failed")
		return
	}
	if !done {
		writeErr(w, http.StatusNotFound, "no such live token")
		return
	}
	s.audit(r, "token-revoke", "success", me.Login, me.UserID, "target.user.id", owner.UserID, "token.id", tid)
	writeJSON(w, http.StatusOK, map[string]any{"revoked": tid})
}

type rotateReq struct {
	GraceHours *int `json:"grace_hours"` // absent = 24; 0 = cut off at once
}

func (s *Server) apiRobotTokenRotate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	owner, ok := s.apiRobotOwner(w, r)
	if !ok {
		return
	}
	tid, err := strconv.ParseInt(r.PathValue("tid"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad token id")
		return
	}
	var req rotateReq
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad JSON body")
			return
		}
	}
	grace := auth.DefaultRotateGraceHours
	if req.GraceHours != nil {
		grace = *req.GraceHours
	}
	raw, newID, err := s.rotateToken(r, me, owner, tid, grace)
	if err != nil {
		writeRobotErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": newID, "token": raw, "rotated": tid, "grace_hours": grace})
}

type sshKeyJSON struct {
	ID          int64     `json:"id"`
	Fingerprint string    `json:"fingerprint"`
	PublicKey   string    `json:"public_key"`
	AddedAt     time.Time `json:"added_at"`
}

func (s *Server) apiRobotKeys(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	owner, ok := s.apiRobotOwner(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListSSHKeys(r.Context(), owner.UserID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list keys failed")
		return
	}
	out := make([]sshKeyJSON, len(list))
	for i, k := range list {
		out[i] = sshKeyJSON{ID: k.ID, Fingerprint: k.Fingerprint, PublicKey: k.PublicKey, AddedAt: k.AddedAt.UTC()}
	}
	writeList(w, out)
}

// apiRobotKeyGet reads one of the robot's SSH keys; another account's key id
// is 404.
func (s *Server) apiRobotKeyGet(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	owner, ok := s.apiRobotOwner(w, r)
	if !ok {
		return
	}
	kid, err := strconv.ParseInt(r.PathValue("kid"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no such key")
		return
	}
	list, err := s.store.ListSSHKeys(r.Context(), owner.UserID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list keys failed")
		return
	}
	for _, k := range list {
		if k.ID == kid {
			writeJSON(w, http.StatusOK, sshKeyJSON{ID: k.ID, Fingerprint: k.Fingerprint, PublicKey: k.PublicKey, AddedAt: k.AddedAt.UTC()})
			return
		}
	}
	writeErr(w, http.StatusNotFound, "no such key")
}

func (s *Server) apiRobotKeyAdd(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	owner, ok := s.apiRobotOwner(w, r)
	if !ok {
		return
	}
	var req addKeyReq
	if !decode(w, r, &req) {
		return
	}
	fp, err := s.addRobotKey(r, me, owner, req.PublicKey)
	if err != nil {
		writeRobotErr(w, err)
		return
	}
	for _, k := range mustKeys(s.store.ListSSHKeys(r.Context(), owner.UserID)) {
		if k.Fingerprint == fp {
			writeJSON(w, http.StatusCreated, sshKeyJSON{ID: k.ID, Fingerprint: k.Fingerprint, PublicKey: k.PublicKey, AddedAt: k.AddedAt.UTC()})
			return
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"fingerprint": fp})
}

func mustKeys(list []auth.SSHKeyInfo, err error) []auth.SSHKeyInfo {
	if err != nil {
		return nil
	}
	return list
}

func (s *Server) apiRobotKeyDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	owner, ok := s.apiRobotOwner(w, r)
	if !ok {
		return
	}
	kid, err := strconv.ParseInt(r.PathValue("kid"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad key id")
		return
	}
	done, err := s.deleteRobotKey(r, me, owner, kid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "delete key failed")
		return
	}
	if !done {
		writeErr(w, http.StatusNotFound, "no such key")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- HTML ---

type robotsView struct {
	Robots []auth.Robot
	Form   auth.RobotSpec
	Error  string
}

func (s *Server) renderRobots(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, v robotsView) {
	list, err := s.store.ListRobots(r.Context())
	if err != nil {
		http.Error(w, "list robots failed", http.StatusInternalServerError)
		return
	}
	v.Robots = list
	s.render(w, r, status, "robots", me, "Robots", v)
}

func formRobot(r *http.Request) auth.RobotSpec {
	return auth.RobotSpec{Name: r.FormValue("name"), Description: r.FormValue("description"),
		Role: auth.Role(r.FormValue("role")), ConfirmAdmin: r.FormValue("confirm_admin") != ""}
}

func (s *Server) robotsPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	s.renderRobots(w, r, me, http.StatusOK, robotsView{})
}

func (s *Server) robotsCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	sp := formRobot(r)
	rb, err := s.createRobot(r, me, sp)
	if err != nil {
		code := http.StatusInternalServerError
		var re *robotError
		if errors.As(err, &re) {
			code = re.code
		}
		s.renderRobots(w, r, me, code, robotsView{Form: sp, Error: err.Error()})
		return
	}
	http.Redirect(w, r, robotPath(rb.ID), http.StatusSeeOther)
}

func robotPath(id int64) string { return "/robots/" + strconv.FormatInt(id, 10) }

type robotTokenRow struct {
	auth.TokenInfo
	State string // live, expiring, rotated, expired, revoked
}

type robotView struct {
	Robot     auth.Robot
	Tokens    []robotTokenRow
	Keys      []auth.SSHKeyInfo
	Scopes    []auth.Scope
	NewSecret string
	NewName   string
	Message   string
	Error     string
	Defaults  struct{ Days, MaxDays, Grace, MaxGrace int }
}

func (s *Server) renderRobot(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, id int64, v robotView) {
	ctx := r.Context()
	rb, ok, err := s.store.RobotByID(ctx, id)
	if err != nil {
		http.Error(w, "read robot failed", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	v.Robot, v.Scopes = rb, auth.AllScopes
	v.Defaults.Days, v.Defaults.MaxDays = auth.RobotTokenDefaultDays, auth.RobotTokenMaxDays
	v.Defaults.Grace, v.Defaults.MaxGrace = auth.DefaultRotateGraceHours, auth.MaxRotateGraceHours
	toks, err := s.store.ListTokens(ctx, id)
	if err != nil {
		http.Error(w, "list tokens failed", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	for i := len(toks) - 1; i >= 0; i-- { // newest first
		t := toks[i]
		row := robotTokenRow{TokenInfo: t, State: "live"}
		switch {
		case !t.RevokedAt.IsZero():
			row.State = "revoked"
		case !t.Live(now):
			row.State = "expired"
		case t.RotatedTo != 0:
			row.State = "rotated"
		case !t.ExpiresAt.IsZero() && t.ExpiresAt.Sub(now) < expiringSoon:
			row.State = "expiring"
		}
		v.Tokens = append(v.Tokens, row)
	}
	if v.Keys, err = s.store.ListSSHKeys(ctx, id); err != nil {
		http.Error(w, "list keys failed", http.StatusInternalServerError)
		return
	}
	s.render(w, r, status, "robot", me, "Robot "+rb.Name, v)
}

// robotFromPath resolves {id} for the HTML handlers (404 otherwise).
func (s *Server) robotFromPath(w http.ResponseWriter, r *http.Request) (auth.Account, bool) {
	id, ok := pathIDVal(r)
	if ok {
		var a auth.Account
		if a, ok = s.robotAccount(r.Context(), id); ok {
			return a, true
		}
	}
	http.NotFound(w, r)
	return auth.Account{}, false
}

func (s *Server) robotPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.robotFromPath(w, r)
	if !ok {
		return
	}
	msg := ""
	if r.URL.Query().Get("msg") == "saved" {
		msg = "Saved."
	}
	s.renderRobot(w, r, me, http.StatusOK, a.UserID, robotView{Message: msg})
}

func (s *Server) htmlRobotErr(w http.ResponseWriter, r *http.Request, me auth.Identity, id int64, err error) {
	code := http.StatusInternalServerError
	var re *robotError
	if errors.As(err, &re) {
		code = re.code
	}
	s.renderRobot(w, r, me, code, id, robotView{Error: err.Error()})
}

func (s *Server) robotUpdate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.robotFromPath(w, r)
	if !ok {
		return
	}
	sp := formRobot(r)
	sp.Disabled = a.Disabled != "" // the form edits settings; disable has its own buttons
	if _, err := s.updateRobot(r, me, a.UserID, sp); err != nil {
		s.htmlRobotErr(w, r, me, a.UserID, err)
		return
	}
	http.Redirect(w, r, robotPath(a.UserID)+"?msg=saved", http.StatusSeeOther)
}

func (s *Server) robotSetDisabled(disabled bool) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		a, ok := s.robotFromPath(w, r)
		if !ok {
			return
		}
		rb, _, err := s.store.RobotByID(r.Context(), a.UserID)
		if err != nil {
			s.htmlRobotErr(w, r, me, a.UserID, err)
			return
		}
		// Keeping admin through this button is not a fresh grant.
		sp := auth.RobotSpec{Name: rb.Name, Description: rb.Description, Role: rb.Role, Disabled: disabled, ConfirmAdmin: true}
		if _, err := s.updateRobot(r, me, a.UserID, sp); err != nil {
			s.htmlRobotErr(w, r, me, a.UserID, err)
			return
		}
		http.Redirect(w, r, robotPath(a.UserID), http.StatusSeeOther)
	}
}

func (s *Server) robotDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.robotFromPath(w, r)
	if !ok {
		return
	}
	if _, err := s.deleteRobot(r, me, a.UserID); err != nil {
		s.htmlRobotErr(w, r, me, a.UserID, err)
		return
	}
	http.Redirect(w, r, "/robots", http.StatusSeeOther)
}

func (s *Server) robotTokenCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.robotFromPath(w, r)
	if !ok {
		return
	}
	raw, _, nt, err := s.mintToken(r, me, a, formTokenRequest(r))
	if err != nil {
		s.renderRobot(w, r, me, http.StatusBadRequest, a.UserID, robotView{Error: err.Error()})
		return
	}
	s.renderRobot(w, r, me, http.StatusOK, a.UserID, robotView{NewSecret: raw, NewName: nt.Name})
}

func (s *Server) robotTokenRotate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.robotFromPath(w, r)
	if !ok {
		return
	}
	tid, err := strconv.ParseInt(r.PathValue("tid"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	grace, err := strconv.Atoi(strings.TrimSpace(r.FormValue("grace_hours")))
	if err != nil {
		grace = -1 // refused below with the range message
	}
	raw, _, err := s.rotateToken(r, me, a, tid, grace)
	if err != nil {
		s.htmlRobotErr(w, r, me, a.UserID, err)
		return
	}
	name := ""
	if toks, err := s.store.ListTokens(r.Context(), a.UserID); err == nil {
		for _, t := range toks {
			if t.ID == tid {
				name = t.Name
			}
		}
	}
	s.renderRobot(w, r, me, http.StatusOK, a.UserID, robotView{NewSecret: raw, NewName: name})
}

func (s *Server) robotTokenRevoke(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.robotFromPath(w, r)
	if !ok {
		return
	}
	tid, err := strconv.ParseInt(r.PathValue("tid"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	done, err := s.store.RevokeToken(r.Context(), a.UserID, tid, time.Now())
	if err != nil || !done {
		s.renderRobot(w, r, me, http.StatusNotFound, a.UserID, robotView{Error: "No such live token."})
		return
	}
	s.audit(r, "token-revoke", "success", me.Login, me.UserID, "target.user.id", a.UserID, "token.id", tid)
	http.Redirect(w, r, robotPath(a.UserID), http.StatusSeeOther)
}

func (s *Server) robotKeyAdd(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.robotFromPath(w, r)
	if !ok {
		return
	}
	fp, err := s.addRobotKey(r, me, a, r.FormValue("public_key"))
	if err != nil {
		s.htmlRobotErr(w, r, me, a.UserID, err)
		return
	}
	s.renderRobot(w, r, me, http.StatusOK, a.UserID, robotView{Message: "Key registered: " + fp})
}

func (s *Server) robotKeyDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.robotFromPath(w, r)
	if !ok {
		return
	}
	kid, err := strconv.ParseInt(r.PathValue("kid"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	done, err := s.deleteRobotKey(r, me, a, kid)
	if err != nil || !done {
		s.renderRobot(w, r, me, http.StatusNotFound, a.UserID, robotView{Error: "No such key."})
		return
	}
	http.Redirect(w, r, robotPath(a.UserID), http.StatusSeeOther)
}
