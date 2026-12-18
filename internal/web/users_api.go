package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/oidc"
)

// People as an API resource (spec §5.8): /api/v1/users lists and edits
// people only; robots are under /api/v1/robots, and a robot id here is 404.

type userJSON struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Role  string `json:"role"`
	// Source is where the account signs in: local, ldap or oidc.
	Source   string `json:"source"`
	Disabled bool   `json:"disabled"`
	// DisabledReason: admin, directory or stale; null when active. Only
	// "admin" is set through the API (disabled: true).
	DisabledReason *string `json:"disabled_reason"`
	// SecurityOfficer may look up fetch records (spec §5.9).
	SecurityOfficer bool `json:"security_officer"`
	// ManagedBy names the tool that manages the account (spec §5.10).
	ManagedBy string `json:"managed_by"`
}

func (u *userJSON) managedKey() string     { return idKey(u.ID) }
func (u *userJSON) setManagedBy(by string) { u.ManagedBy = by }

func toUserJSON(a auth.Account) userJSON {
	return userJSON{ID: a.UserID, Name: a.Name, Email: a.Email, Role: string(a.Role), Source: string(a.Source),
		Disabled: a.Disabled != "", DisabledReason: optStr(string(a.Disabled)), SecurityOfficer: a.SecurityOfficer}
}

func (s *Server) apiUsersList(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	p, ok := parsePage(w, r)
	if !ok {
		return
	}
	ids, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list users failed")
		return
	}
	// ?email= is an exact match, case ignored as the database compares it (a
	// lookup for the Terraform data source, spec §5.10).
	email := strings.TrimSpace(r.URL.Query().Get("email"))
	people := ids[:0:0]
	for _, id := range ids {
		if id.Kind == auth.KindHuman && (email == "" || strings.EqualFold(id.Email, email)) {
			people = append(people, id)
		}
	}
	page, next := pageOf(people, func(id auth.Identity) int64 { return id.UserID }, false, p)
	out := make([]userJSON, 0, len(page))
	for _, id := range page {
		a, ok, err := s.store.AccountByID(r.Context(), id.UserID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "list users failed")
			return
		}
		if ok { // deleted in between
			out = append(out, toUserJSON(a))
		}
	}
	if err := markList(r.Context(), s, kindUser, out); err != nil {
		writeErr(w, http.StatusInternalServerError, "list users failed")
		return
	}
	writeJSON(w, http.StatusOK, listJSON[userJSON]{Items: out, NextCursor: next})
}

// apiPerson loads the person the path names; a robot or a deleted person is
// 404.
func (s *Server) apiPerson(w http.ResponseWriter, r *http.Request) (auth.Account, bool) {
	uid, ok := pathID(w, r)
	if !ok {
		return auth.Account{}, false
	}
	a, found, err := s.store.AccountByID(r.Context(), uid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load user failed")
		return auth.Account{}, false
	}
	if !found || a.Kind != auth.KindHuman {
		writeErr(w, http.StatusNotFound, "no such user")
		return auth.Account{}, false
	}
	return a, true
}

func (s *Server) apiUserGet(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	if a, ok := s.apiPerson(w, r); ok {
		s.writeManaged(w, r, http.StatusOK, kindUser, nil, ptr(toUserJSON(a)))
	}
}

type userPutReq struct {
	Name     string    `json:"name"`
	Email    string    `json:"email"`
	Role     auth.Role `json:"role"`
	Disabled *bool     `json:"disabled"`
	// SecurityOfficer: required, as PUT replaces in full.
	SecurityOfficer *bool `json:"security_officer"`
	// ManagedBy (spec §5.10): omitted keeps it, "" releases.
	ManagedBy *string `json:"managed_by"`
}

// apiUserPut replaces a person's name, email, role and admin disable. A
// field the account's source sets (the directory, or a sign-in provider at
// each sign-in) cannot be changed here: the next sync would undo it.
func (s *Server) apiUserPut(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.apiPerson(w, r)
	if !ok {
		return
	}
	var req userPutReq
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	if req.Disabled == nil {
		writeProblem(w, http.StatusBadRequest, "disabled is required (PUT replaces the user in full)",
			fieldError{Field: "disabled", Message: "required"})
		return
	}
	if req.SecurityOfficer == nil {
		writeProblem(w, http.StatusBadRequest, "security_officer is required (PUT replaces the user in full)",
			fieldError{Field: "security_officer", Message: "required"})
		return
	}
	u, msg := newUserFromForm(req.Name, req.Email, req.Role, auth.KindHuman)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	ctx := r.Context()
	owned, err := s.sourceOwned(r, a)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "load the account's sign-in source failed")
		return
	}
	var clash []fieldError
	for _, f := range []struct {
		name     string
		old, new string
	}{{"name", a.Name, u.Name}, {"email", a.Email, u.Email}, {"role", string(a.Role), string(u.Role)}} {
		if by := owned[f.name]; by != "" && !strings.EqualFold(f.old, f.new) {
			clash = append(clash, fieldError{Field: f.name, Message: "set by " + by + "; it cannot be changed here"})
		}
	}
	if len(clash) > 0 {
		writeProblem(w, http.StatusConflict, "this account's "+clash[0].Field+" comes from its sign-in source", clash...)
		return
	}
	losesAdmin := a.Role == auth.RoleAdmin && a.Disabled == "" && (u.Role != auth.RoleAdmin || *req.Disabled)
	if losesAdmin {
		if last, err := s.lastActiveAdmin(r, a.UserID); err != nil {
			writeErr(w, http.StatusInternalServerError, "count admins failed")
			return
		} else if last {
			writeErr(w, http.StatusConflict, "this is the last active admin; make someone else admin first")
			return
		}
	}
	if u.Name != a.Name || u.Email != a.Email || u.Role != a.Role {
		if err := s.store.UpdateUserProfile(ctx, a.UserID, u.Name, u.Email, u.Role); err != nil {
			writeErr(w, http.StatusConflict, "saving failed (is the email already in use?)")
			return
		}
		s.audit(r, "user-update", "success", me.Login, me.UserID, "target.user.id", a.UserID, "target.user.email", u.Email, "target.user.roles", string(u.Role))
	}
	if *req.Disabled != (a.Disabled != "") {
		if err := s.setDisabled(r, me, a.UserID, *req.Disabled); err != nil {
			var ae accountErr
			if errors.As(err, &ae) {
				writeProblem(w, http.StatusConflict, err.Error(), fieldError{Field: "disabled", Message: err.Error()})
				return
			}
			writeErr(w, http.StatusInternalServerError, "update failed")
			return
		}
	}
	if *req.SecurityOfficer != a.SecurityOfficer {
		if err := s.setSecurityOfficer(r, me, a.UserID, *req.SecurityOfficer); err != nil {
			writeErr(w, http.StatusInternalServerError, "update failed")
			return
		}
	}
	if a, ok, err := s.store.AccountByID(ctx, a.UserID); err == nil && ok {
		s.writeManaged(w, r, http.StatusOK, kindUser, req.ManagedBy, ptr(toUserJSON(a)))
		return
	}
	writeErr(w, http.StatusInternalServerError, "reload user failed")
}

// sourceOwned names the fields the account's source sets, with who sets
// them: the directory sets name, email and role at every sync; a sign-in
// provider sets name and email at every sign-in, and the role when it has
// a role_map.
func (s *Server) sourceOwned(r *http.Request, a auth.Account) (map[string]string, error) {
	switch a.Source {
	case auth.SourceLDAP:
		return map[string]string{"name": "the directory (LDAP)", "email": "the directory (LDAP)", "role": "the directory (LDAP)"}, nil
	case auth.SourceOIDC:
		out := map[string]string{"name": "the sign-in provider", "email": "the sign-in provider"}
		ids, err := s.store.IdentitiesOfUser(r.Context(), a.UserID)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			slug, isOIDC := strings.CutPrefix(id.Provider, "oidc:")
			if !isOIDC {
				continue
			}
			p, ok, err := s.store.OIDCProviderBySlug(r.Context(), slug)
			if err != nil {
				return nil, err
			}
			if ok && (len(p.RoleMap[oidc.RoleAdmin]) > 0 || len(p.RoleMap[oidc.RoleReviewer]) > 0) {
				out["role"] = "the sign-in provider's role_map (" + slug + ")"
			}
		}
		return out, nil
	}
	return nil, nil
}

// lastActiveAdmin reports whether uid is the only person who is an active
// admin: taking that away would leave only the bootstrap token.
func (s *Server) lastActiveAdmin(r *http.Request, uid int64) (bool, error) {
	ids, err := s.store.ListUsers(r.Context())
	if err != nil {
		return false, err
	}
	for _, id := range ids {
		if id.UserID == uid || id.Kind != auth.KindHuman || id.Role != auth.RoleAdmin {
			continue
		}
		a, ok, err := s.store.AccountByID(r.Context(), id.UserID)
		if err != nil {
			return false, err
		}
		if ok && a.Disabled == "" {
			return false, nil
		}
	}
	return true, nil
}

// deleteUser deletes a person, leaving a tombstone (spec §5.8). Refused for
// yourself and for the last active admin.
func (s *Server) deleteUser(r *http.Request, me auth.Identity, a auth.Account) error {
	if a.UserID == me.UserID {
		return accountErr("you cannot delete your own account")
	}
	if a.Role == auth.RoleAdmin && a.Disabled == "" {
		last, err := s.lastActiveAdmin(r, a.UserID)
		if err != nil {
			return err
		}
		if last {
			return accountErr("this is the last active admin; make someone else admin first")
		}
	}
	done, err := s.store.DeleteUser(r.Context(), a.UserID, time.Now())
	if err != nil {
		return err
	}
	if !done {
		return errNoAccount
	}
	s.forgetManaged(r.Context(), kindUser, idKey(a.UserID))
	s.audit(r, "user-delete", "success", me.Login, me.UserID, "target.user.id", a.UserID, "target.user.email", a.Email)
	return nil
}

func (s *Server) apiUserDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.apiPerson(w, r)
	if !ok {
		return
	}
	err := s.deleteUser(r, me, a)
	var ae accountErr
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, errNoAccount):
		writeErr(w, http.StatusNotFound, "no such user")
	case errors.As(err, &ae):
		writeError(w, http.StatusConflict, err)
	default:
		writeErr(w, http.StatusInternalServerError, "delete failed")
	}
}

func (s *Server) usersDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	uid, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	a, found, err := s.store.AccountByID(r.Context(), uid)
	if err != nil || !found || a.Kind != auth.KindHuman {
		http.NotFound(w, r)
		return
	}
	if err := s.deleteUser(r, me, a); err != nil {
		s.renderUsers(w, r, me, usersView{Error: "Not deleted: " + err.Error()})
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

// --- people's SSH keys ---

func (s *Server) apiUserKeys(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	a, ok := s.apiPerson(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListSSHKeys(r.Context(), a.UserID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list keys failed")
		return
	}
	out := make([]sshKeyJSON, len(list))
	for i, k := range list {
		out[i] = toSSHKeyJSON(k)
	}
	writeList(w, out)
}

func (s *Server) apiUserKeyDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	a, ok := s.apiPerson(w, r)
	if !ok {
		return
	}
	kid, err := strconv.ParseInt(r.PathValue("kid"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no such key")
		return
	}
	// Scoped to the owner: another user's key id deletes nothing.
	done, err := s.store.DeleteSSHKey(r.Context(), a.UserID, kid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "delete key failed")
		return
	}
	if !done {
		writeErr(w, http.StatusNotFound, "no such key")
		return
	}
	s.audit(r, "key-delete", "success", me.Login, me.UserID, "target.user.id", a.UserID, "key.id", kid)
	w.WriteHeader(http.StatusNoContent)
}

func toSSHKeyJSON(k auth.SSHKeyInfo) sshKeyJSON {
	return sshKeyJSON{ID: k.ID, Fingerprint: k.Fingerprint, PublicKey: k.PublicKey, AddedAt: k.AddedAt.UTC()}
}
