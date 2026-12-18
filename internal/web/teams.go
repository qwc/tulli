package web

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
)

// Teams and repo rules (spec §5.7): /api/v1/teams and /api/v1/repo-rules (admin,
// full CRUD, #50), and the /teams pages where rules are managed per team.

type teamJSON struct {
	ID            int64        `json:"id"`
	Name          string       `json:"name"`
	Description   string       `json:"description"`
	Members       []int64      `json:"members"`
	LDAPGroups    []string     `json:"ldap_groups"`
	OIDCGroups    []string     `json:"oidc_groups"`
	SyncedMembers []syncedJSON `json:"synced_members"`
	CreatedAt     time.Time    `json:"created_at"`
	UpdatedAt     time.Time    `json:"updated_at"`
	ManagedBy     string       `json:"managed_by"`
}

func (t *teamJSON) managedKey() string     { return idKey(t.ID) }
func (t *teamJSON) setManagedBy(by string) { t.ManagedBy = by }

type syncedJSON struct {
	UserID int64  `json:"user_id"`
	Source string `json:"source"`
}

func teamJSONOf(t access.Team) teamJSON {
	out := teamJSON{ID: t.ID, Name: t.Name, Description: t.Description, Members: t.Members,
		SyncedMembers: []syncedJSON{}, CreatedAt: t.CreatedAt.UTC(), UpdatedAt: t.UpdatedAt.UTC()}
	if out.Members == nil {
		out.Members = []int64{}
	}
	out.LDAPGroups, out.OIDCGroups = orNone(t.LDAPGroups), orNone(t.OIDCGroups)
	for _, m := range t.Synced {
		out.SyncedMembers = append(out.SyncedMembers, syncedJSON{m.UserID, m.Source})
	}
	return out
}

type teamReq struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Members     []int64  `json:"members"`
	LDAPGroups  []string `json:"ldap_groups"`
	OIDCGroups  []string `json:"oidc_groups"`
	ManagedBy   *string  `json:"managed_by"`
}

func (r teamReq) team(id int64) access.Team {
	return access.Team{ID: id, Name: r.Name, Description: r.Description, Members: r.Members,
		LDAPGroups: r.LDAPGroups, OIDCGroups: r.OIDCGroups}
}

func orNone(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

type ruleJSON struct {
	ID        int64       `json:"id"`
	TeamID    int64       `json:"team_id"`
	Pattern   string      `json:"pattern"`
	Role      access.Role `json:"role"`
	CreatedAt time.Time   `json:"created_at"`
	UpdatedAt time.Time   `json:"updated_at"`
	ManagedBy string      `json:"managed_by"`
}

func (r *ruleJSON) managedKey() string     { return idKey(r.ID) }
func (r *ruleJSON) setManagedBy(by string) { r.ManagedBy = by }

func ruleJSONOf(r access.Rule) ruleJSON {
	return ruleJSON{ID: r.ID, TeamID: r.TeamID, Pattern: r.Pattern, Role: r.Role,
		CreatedAt: r.CreatedAt.UTC(), UpdatedAt: r.UpdatedAt.UTC()}
}

type ruleReq struct {
	TeamID    int64       `json:"team_id"`
	Pattern   string      `json:"pattern"`
	Role      access.Role `json:"role"`
	ManagedBy *string     `json:"managed_by"`
}

// saveTeam validates and stores a team (id 0 = create), audited.
func (s *Server) saveTeam(r *http.Request, me auth.Identity, t access.Team) (access.Team, int, error) {
	t, err := access.NormalizeTeam(t)
	if err != nil {
		return t, http.StatusBadRequest, err
	}
	ctx := r.Context()
	var saved access.Team
	action := "team-create"
	if t.ID == 0 {
		saved, err = s.store.CreateTeam(ctx, t)
	} else {
		action = "team-update"
		var ok bool
		saved, ok, err = s.store.UpdateTeam(ctx, t)
		if err == nil && !ok {
			return t, http.StatusNotFound, errors.New("no such team")
		}
	}
	switch {
	case errors.Is(err, access.ErrNameTaken):
		return t, http.StatusConflict, err
	case errors.Is(err, access.ErrNoUser):
		return t, http.StatusBadRequest, errors.New("a member is not a known user")
	case err != nil:
		return t, http.StatusInternalServerError, err
	}
	s.audit(r, action, "success", me.Login, me.UserID, "tulli.team.id", saved.ID, "tulli.team.name", saved.Name,
		"tulli.team.members", len(saved.Members), "tulli.team.ldap_groups", orNone(saved.LDAPGroups),
		"tulli.team.oidc_groups", orNone(saved.OIDCGroups))
	return saved, http.StatusOK, nil
}

func (s *Server) deleteTeam(r *http.Request, me auth.Identity, id int64) (bool, error) {
	t, ok, err := s.store.TeamByID(r.Context(), id)
	if err != nil || !ok {
		return false, err
	}
	done, err := s.store.DeleteTeam(r.Context(), id)
	if err != nil || !done {
		return false, err
	}
	s.forgetManaged(r.Context(), kindTeam, idKey(id))
	s.audit(r, "team-delete", "success", me.Login, me.UserID, "tulli.team.id", id, "tulli.team.name", t.Name)
	return true, nil
}

// saveRule validates and stores a repo rule (id 0 = create), audited.
func (s *Server) saveRule(r *http.Request, me auth.Identity, rl access.Rule) (access.Rule, int, error) {
	rl, err := access.NormalizeRule(rl)
	if err != nil {
		return rl, http.StatusBadRequest, err
	}
	ctx := r.Context()
	var saved access.Rule
	action := "repo-rule-create"
	if rl.ID == 0 {
		saved, err = s.store.CreateRepoRule(ctx, rl)
	} else {
		action = "repo-rule-update"
		var ok bool
		saved, ok, err = s.store.UpdateRepoRule(ctx, rl)
		if err == nil && !ok {
			return rl, http.StatusNotFound, errors.New("no such repo rule")
		}
	}
	switch {
	case errors.Is(err, access.ErrRuleExists):
		return rl, http.StatusConflict, err
	case errors.Is(err, access.ErrNoTeam):
		return rl, http.StatusBadRequest, err
	case err != nil:
		return rl, http.StatusInternalServerError, err
	}
	s.audit(r, action, "success", me.Login, me.UserID, "tulli.repo_rule.id", saved.ID, "tulli.team.id", saved.TeamID,
		"tulli.repo_rule.pattern", saved.Pattern, "tulli.repo_rule.role", string(saved.Role))
	return saved, http.StatusOK, nil
}

func (s *Server) deleteRule(r *http.Request, me auth.Identity, id int64) (bool, error) {
	rl, ok, err := s.store.RepoRuleByID(r.Context(), id)
	if err != nil || !ok {
		return false, err
	}
	done, err := s.store.DeleteRepoRule(r.Context(), id)
	if err != nil || !done {
		return false, err
	}
	s.forgetManaged(r.Context(), kindRepoRule, idKey(id))
	s.audit(r, "repo-rule-delete", "success", me.Login, me.UserID, "tulli.repo_rule.id", id, "tulli.team.id", rl.TeamID,
		"tulli.repo_rule.pattern", rl.Pattern)
	return true, nil
}

// --- JSON API ---

func (s *Server) apiTeamsList(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	list, err := s.store.ListTeams(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list teams failed")
		return
	}
	out := make([]teamJSON, len(list))
	for i, t := range list {
		out[i] = teamJSONOf(t)
	}
	if err := markList(r.Context(), s, kindTeam, out); err != nil {
		writeErr(w, http.StatusInternalServerError, "list teams failed")
		return
	}
	writeList(w, out)
}

func (s *Server) apiTeamCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	var req teamReq
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	t, code, err := s.saveTeam(r, me, req.team(0))
	if err != nil {
		writeError(w, code, err)
		return
	}
	s.writeManaged(w, r, http.StatusCreated, kindTeam, req.ManagedBy, ptr(teamJSONOf(t)))
}

func (s *Server) apiTeamGet(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	t, ok, err := s.store.TeamByID(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read team failed")
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "no such team")
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindTeam, nil, ptr(teamJSONOf(t)))
}

func (s *Server) apiTeamPut(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req teamReq
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	t, code, err := s.saveTeam(r, me, req.team(id))
	if err != nil {
		writeError(w, code, err)
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindTeam, req.ManagedBy, ptr(teamJSONOf(t)))
}

func (s *Server) apiTeamDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	done, err := s.deleteTeam(r, me, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "delete team failed")
		return
	}
	if !done {
		writeErr(w, http.StatusNotFound, "no such team")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiRulesList(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	list, err := s.store.ListRepoRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list repo rules failed")
		return
	}
	team, _ := strconv.ParseInt(r.URL.Query().Get("team"), 10, 64)
	out := []ruleJSON{}
	for _, rl := range list {
		if team == 0 || rl.TeamID == team {
			out = append(out, ruleJSONOf(rl))
		}
	}
	if err := markList(r.Context(), s, kindRepoRule, out); err != nil {
		writeErr(w, http.StatusInternalServerError, "list repo rules failed")
		return
	}
	writeList(w, out)
}

func (s *Server) apiRuleCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	var req ruleReq
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	rl, code, err := s.saveRule(r, me, access.Rule{TeamID: req.TeamID, Pattern: req.Pattern, Role: req.Role})
	if err != nil {
		writeError(w, code, err)
		return
	}
	s.writeManaged(w, r, http.StatusCreated, kindRepoRule, req.ManagedBy, ptr(ruleJSONOf(rl)))
}

func (s *Server) apiRuleGet(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	rl, ok, err := s.store.RepoRuleByID(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read repo rule failed")
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "no such repo rule")
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindRepoRule, nil, ptr(ruleJSONOf(rl)))
}

func (s *Server) apiRulePut(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req ruleReq
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	rl, code, err := s.saveRule(r, me, access.Rule{ID: id, TeamID: req.TeamID, Pattern: req.Pattern, Role: req.Role})
	if err != nil {
		writeError(w, code, err)
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindRepoRule, req.ManagedBy, ptr(ruleJSONOf(rl)))
}

func (s *Server) apiRuleDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	done, err := s.deleteRule(r, me, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "delete repo rule failed")
		return
	}
	if !done {
		writeErr(w, http.StatusNotFound, "no such repo rule")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- HTML ---

type teamRow struct {
	access.Team
	Rules       []access.Rule
	MemberNames []string // hand-added, display names
	SyncedNames []string // "name (source)"
}

type teamsView struct {
	Teams []teamRow
	Form  access.Team
	Error string
}

type teamView struct {
	Team    teamRow
	Members string // the edit box: one email or robot name per line
	LDAP    string // one group DN per line
	OIDC    string // one <slug>:<value> per line
	Message string
	Error   string
	Rule    access.Rule // the add-rule form after an error
}

// memberNames maps user IDs to what the pages show and what the member box
// accepts: the email for people, the name for robots.
func (s *Server) memberNames(r *http.Request) (map[int64]string, error) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		return nil, err
	}
	out := map[int64]string{}
	for _, u := range users {
		if u.Kind == auth.KindRobot {
			out[u.UserID] = u.Login
		} else {
			out[u.UserID] = u.Email
		}
	}
	return out, nil
}

func (s *Server) teamRowOf(r *http.Request, t access.Team, rules []access.Rule, names map[int64]string) teamRow {
	row := teamRow{Team: t}
	for _, rl := range rules {
		if rl.TeamID == t.ID {
			row.Rules = append(row.Rules, rl)
		}
	}
	for _, m := range t.Members {
		row.MemberNames = append(row.MemberNames, names[m])
	}
	for _, m := range t.Synced {
		row.SyncedNames = append(row.SyncedNames, names[m.UserID]+" ("+m.Source+")")
	}
	return row
}

func (s *Server) renderTeams(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, v teamsView) {
	ctx := r.Context()
	teams, err := s.store.ListTeams(ctx)
	if err != nil {
		http.Error(w, "list teams failed", http.StatusInternalServerError)
		return
	}
	rules, err := s.store.ListRepoRules(ctx)
	if err != nil {
		http.Error(w, "list rules failed", http.StatusInternalServerError)
		return
	}
	names, err := s.memberNames(r)
	if err != nil {
		http.Error(w, "list users failed", http.StatusInternalServerError)
		return
	}
	for _, t := range teams {
		v.Teams = append(v.Teams, s.teamRowOf(r, t, rules, names))
	}
	s.render(w, r, status, "teams", me, "Teams", v)
}

func (s *Server) teamsPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	s.renderTeams(w, r, me, http.StatusOK, teamsView{})
}

func (s *Server) teamsCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	t := access.Team{Name: r.FormValue("name"), Description: r.FormValue("description")}
	saved, code, err := s.saveTeam(r, me, t)
	if err != nil {
		s.renderTeams(w, r, me, code, teamsView{Form: t, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/teams/"+strconv.FormatInt(saved.ID, 10), http.StatusSeeOther)
}

func (s *Server) renderTeam(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, id int64, v teamView) {
	ctx := r.Context()
	t, ok, err := s.store.TeamByID(ctx, id)
	if err != nil {
		http.Error(w, "read team failed", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	rules, err := s.store.ListRepoRules(ctx)
	if err != nil {
		http.Error(w, "list rules failed", http.StatusInternalServerError)
		return
	}
	names, err := s.memberNames(r)
	if err != nil {
		http.Error(w, "list users failed", http.StatusInternalServerError)
		return
	}
	v.Team = s.teamRowOf(r, t, rules, names)
	if v.Error == "" {
		v.Members = strings.Join(v.Team.MemberNames, "\n")
		v.LDAP = strings.Join(t.LDAPGroups, "\n")
		v.OIDC = strings.Join(t.OIDCGroups, "\n")
	}
	s.render(w, r, status, "team", me, "Team "+t.Name, v)
}

func (s *Server) teamPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	msg := ""
	if r.URL.Query().Get("msg") == "saved" {
		msg = "Saved."
	}
	s.renderTeam(w, r, me, http.StatusOK, id, teamView{Message: msg})
}

// parseMembers resolves the member box: one email (people) or robot name
// per line (commas work too).
func (s *Server) parseMembers(r *http.Request, text string) ([]int64, error) {
	names, err := s.memberNames(r)
	if err != nil {
		return nil, err
	}
	byName := map[string]int64{}
	for id, n := range names {
		if n != "" {
			byName[strings.ToLower(n)] = id
		}
	}
	var out []int64
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		id, ok := byName[strings.ToLower(f)]
		if !ok {
			return nil, errors.New("unknown member " + strconv.Quote(f) + ": give an email (people) or a robot's name")
		}
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func (s *Server) teamUpdate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	box, ldapBox, oidcBox := r.FormValue("members"), r.FormValue("ldap_groups"), r.FormValue("oidc_groups")
	again := teamView{Members: box, LDAP: ldapBox, OIDC: oidcBox}
	members, err := s.parseMembers(r, box)
	if err != nil {
		again.Error = err.Error()
		s.renderTeam(w, r, me, http.StatusBadRequest, id, again)
		return
	}
	t := access.Team{ID: id, Name: r.FormValue("name"), Description: r.FormValue("description"), Members: members,
		LDAPGroups: textLines(ldapBox), OIDCGroups: textLines(oidcBox)}
	if _, code, err := s.saveTeam(r, me, t); err != nil {
		if code == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		again.Error = err.Error()
		s.renderTeam(w, r, me, code, id, again)
		return
	}
	http.Redirect(w, r, "/teams/"+strconv.FormatInt(id, 10)+"?msg=saved", http.StatusSeeOther)
}

func (s *Server) teamDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if _, err := s.deleteTeam(r, me, id); err != nil {
		http.Error(w, "delete team failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/teams", http.StatusSeeOther)
}

func (s *Server) teamRuleCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	rl := access.Rule{TeamID: id, Pattern: r.FormValue("pattern"), Role: access.Role(r.FormValue("role"))}
	if _, code, err := s.saveRule(r, me, rl); err != nil {
		s.renderTeam(w, r, me, code, id, teamView{Rule: rl, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/teams/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

func (s *Server) teamRuleDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	rid, err := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	// Only a rule of this team, so a stale page cannot delete another's.
	if rl, ok, err := s.store.RepoRuleByID(r.Context(), rid); err != nil || !ok || rl.TeamID != id {
		s.renderTeam(w, r, me, http.StatusNotFound, id, teamView{Error: "No such rule."})
		return
	}
	if _, err := s.deleteRule(r, me, rid); err != nil {
		http.Error(w, "delete rule failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/teams/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

// textLines splits a text box into its non-empty lines (a DN holds commas, so
// only line breaks separate).
func textLines(text string) []string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}
