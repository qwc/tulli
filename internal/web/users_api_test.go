package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"codeberg.org/qwc/tulli/internal/auth"
)

// People as an API resource, spec §5.8.

type userOut struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	Email          string  `json:"email"`
	Role           string  `json:"role"`
	Source         string  `json:"source"`
	Disabled       bool    `json:"disabled"`
	DisabledReason *string `json:"disabled_reason"`
}

func putUser(name, email, role string, disabled bool) map[string]any {
	return map[string]any{"name": name, "email": email, "role": role, "disabled": disabled, "security_officer": false}
}

func TestUsersAPI_CRUD(t *testing.T) {
	ts, _ := newAPI(t)

	code, raw := req(t, ts, "POST", "/api/v1/users", adminTok, map[string]any{"name": "Pia", "email": "pia@example.org", "role": "viewer", "kind": "human"})
	var u userOut
	if code != http.StatusCreated || json.Unmarshal(raw, &u) != nil || u.ID == 0 || u.Email != "pia@example.org" ||
		u.Role != "viewer" || u.Source != "local" || u.Disabled || u.DisabledReason != nil {
		t.Fatalf("create = %d %s", code, raw)
	}
	robot, _ := mkUser(t, ts, "ci-users", "viewer", "robot")

	// The list holds people only.
	code, raw = req(t, ts, "GET", "/api/v1/users", adminTok, nil)
	var list []userOut
	mustJSON(t, items(t, raw), &list)
	if code != http.StatusOK || len(list) != 1 || list[0] != u {
		t.Errorf("list = %d %s", code, raw)
	}
	// A robot is not a user here.
	for _, m := range []string{"GET", "DELETE"} {
		if code, _ := req(t, ts, m, fmt.Sprintf("/api/v1/users/%d", robot), adminTok, nil); code != http.StatusNotFound {
			t.Errorf("%s robot under /users = %d, want 404", m, code)
		}
	}

	path := fmt.Sprintf("/api/v1/users/%d", u.ID)
	if code, raw := req(t, ts, "GET", path, adminTok, nil); code != http.StatusOK || !strings.Contains(string(raw), `"disabled_reason":null`) {
		t.Errorf("get = %d %s", code, raw)
	}

	// PUT replaces in full and answers with the result.
	code, raw = req(t, ts, "PUT", path, adminTok, putUser("Pia P.", "pia.p@example.org", "reviewer", true))
	var got userOut
	if code != http.StatusOK || json.Unmarshal(raw, &got) != nil || got.Name != "Pia P." || got.Email != "pia.p@example.org" ||
		got.Role != "reviewer" || !got.Disabled || got.DisabledReason == nil || *got.DisabledReason != "admin" {
		t.Fatalf("put = %d %s", code, raw)
	}
	// The same PUT again changes nothing (idempotent).
	if code, raw2 := req(t, ts, "PUT", path, adminTok, putUser("Pia P.", "pia.p@example.org", "reviewer", true)); code != http.StatusOK || string(raw2) != string(raw) {
		t.Errorf("put again = %d %s, want %s", code, raw2, raw)
	}
	if code, raw := req(t, ts, "PUT", path, adminTok, putUser("Pia P.", "pia.p@example.org", "reviewer", false)); code != http.StatusOK || strings.Contains(string(raw), `"disabled":true`) {
		t.Errorf("enable = %d %s", code, raw)
	}

	// PUT needs every field.
	_, ct, raw := rawReq(t, ts.URL, "PUT", path, adminTok, `{"name":"x","email":"pia.p@example.org","role":"viewer"}`)
	if p := mustProblem(t, ct, raw, http.StatusBadRequest); len(p.Errors) != 1 || p.Errors[0].Field != "disabled" {
		t.Errorf("missing disabled: %+v", p)
	}
	if code, _ := req(t, ts, "PUT", path, adminTok, putUser("x", "not an email", "viewer", false)); code != http.StatusBadRequest {
		t.Errorf("bad email = %d", code)
	}
	if code, _ := req(t, ts, "PUT", "/api/v1/users/99999", adminTok, putUser("x", "x@example.org", "viewer", false)); code != http.StatusNotFound {
		t.Errorf("put unknown = %d", code)
	}
}

// Deleting a person leaves a tombstone: 404 from then on, their token
// dead, the email free for a new account (spec §5.8).
func TestUsersAPI_DeleteIsATombstone(t *testing.T) {
	ts, mem := newAPI(t)
	uid, tok := mkUser(t, ts, "dora", "reviewer", "human")
	path := fmt.Sprintf("/api/v1/users/%d", uid)
	if code, _ := req(t, ts, "GET", "/api/v1/repos", tok, nil); code != http.StatusOK {
		t.Fatalf("token before delete = %d", code)
	}

	if code, raw := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusNoContent {
		t.Fatalf("delete = %d %s", code, raw)
	}
	for _, m := range []string{"GET", "DELETE"} {
		if code, _ := req(t, ts, m, path, adminTok, nil); code != http.StatusNotFound {
			t.Errorf("%s after delete = %d, want 404", m, code)
		}
	}
	if code, _ := req(t, ts, "GET", "/api/v1/repos", tok, nil); code != http.StatusUnauthorized {
		t.Errorf("deleted person's token = %d, want 401", code)
	}
	if _, ok, _ := mem.AccountByEmail(context.Background(), "dora@test.example"); ok {
		t.Error("the email still finds the deleted account")
	}
	code, raw := req(t, ts, "POST", "/api/v1/users", adminTok, map[string]any{"email": "dora@test.example", "role": "viewer", "kind": "human"})
	var again userOut
	if code != http.StatusCreated || json.Unmarshal(raw, &again) != nil || again.ID == uid {
		t.Errorf("re-create with the freed email = %d %s", code, raw)
	}
}

func TestUsersAPI_NoSelfDeleteNoAdminlessInstance(t *testing.T) {
	ts, _ := newAPI(t)
	ann, annTok := mkUser(t, ts, "ann", "admin", "human")
	annPath := fmt.Sprintf("/api/v1/users/%d", ann)

	if code, raw := req(t, ts, "DELETE", annPath, annTok, nil); code != http.StatusConflict || !strings.Contains(string(raw), "your own") {
		t.Errorf("self delete = %d %s", code, raw)
	}
	// Ann is the only active admin person.
	if code, raw := req(t, ts, "DELETE", annPath, adminTok, nil); code != http.StatusConflict || !strings.Contains(string(raw), "last active admin") {
		t.Errorf("delete last admin = %d %s", code, raw)
	}
	if code, _ := req(t, ts, "PUT", annPath, adminTok, putUser("", "ann@test.example", "viewer", false)); code != http.StatusConflict {
		t.Errorf("demote last admin = %d", code)
	}
	if code, _ := req(t, ts, "PUT", annPath, adminTok, putUser("", "ann@test.example", "admin", true)); code != http.StatusConflict {
		t.Errorf("disable last admin = %d", code)
	}
	// A robot admin does not count: it cannot use the web UI.
	mkUser(t, ts, "ci-admin", "admin", "robot")
	if code, _ := req(t, ts, "DELETE", annPath, adminTok, nil); code != http.StatusConflict {
		t.Errorf("delete last admin person next to a robot admin = %d", code)
	}
	mkUser(t, ts, "ben", "admin", "human")
	if code, raw := req(t, ts, "DELETE", annPath, adminTok, nil); code != http.StatusNoContent {
		t.Errorf("delete with another admin = %d %s", code, raw)
	}
}

// Fields a directory or provider sets are refused, unchanged ones pass.
func TestUsersAPI_SourceOwnedFields(t *testing.T) {
	ts, mem := newAPI(t)
	ctx := context.Background()
	lid, err := mem.CreateUser(ctx, auth.NewUser{Name: "Lee", Email: "lee@corp.example", Role: auth.RoleViewer, Kind: auth.KindHuman, Source: auth.SourceLDAP})
	if err != nil {
		t.Fatal(err)
	}
	oid, _ := mem.CreateUser(ctx, auth.NewUser{Name: "Oda", Email: "oda@corp.example", Role: auth.RoleViewer, Kind: auth.KindHuman, Source: auth.SourceOIDC})

	lp := fmt.Sprintf("/api/v1/users/%d", lid)
	_, ct, raw := rawReq(t, ts.URL, "PUT", lp, adminTok, `{"name":"Lee","email":"other@corp.example","role":"admin","disabled":false,"security_officer":false}`)
	p := mustProblem(t, ct, raw, http.StatusConflict)
	if len(p.Errors) != 2 || p.Errors[0].Field != "email" || p.Errors[1].Field != "role" {
		t.Errorf("LDAP fields = %+v", p.Errors)
	}
	if code, raw := req(t, ts, "PUT", lp, adminTok, putUser("Lee", "lee@corp.example", "viewer", true)); code != http.StatusOK {
		t.Errorf("LDAP disable = %d %s", code, raw)
	}

	op := fmt.Sprintf("/api/v1/users/%d", oid)
	if code, _ := req(t, ts, "PUT", op, adminTok, putUser("Oda", "oda2@corp.example", "viewer", false)); code != http.StatusConflict {
		t.Errorf("SSO email change = %d, want 409", code)
	}
	// No provider with a role_map: the role is tulli's to set.
	if code, raw := req(t, ts, "PUT", op, adminTok, putUser("Oda", "oda@corp.example", "reviewer", false)); code != http.StatusOK {
		t.Errorf("SSO role change = %d %s", code, raw)
	}
}

func TestUsersAPI_Keys(t *testing.T) {
	ts, _ := newAPI(t)
	pia, _ := mkUser(t, ts, "pia", "viewer", "human")
	max, _ := mkUser(t, ts, "max", "viewer", "human")
	robot, _ := mkUser(t, ts, "ci-keys", "viewer", "robot")
	base := fmt.Sprintf("/api/v1/users/%d/keys", pia)

	code, raw := req(t, ts, "POST", base, adminTok, map[string]string{"public_key": robotKey})
	var k struct {
		ID          int64  `json:"id"`
		Fingerprint string `json:"fingerprint"`
	}
	if code != http.StatusCreated || json.Unmarshal(raw, &k) != nil || k.ID == 0 || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Fatalf("add = %d %s", code, raw)
	}
	code, raw = req(t, ts, "GET", base, adminTok, nil)
	var keys []struct{ ID int64 }
	mustJSON(t, items(t, raw), &keys)
	if code != http.StatusOK || len(keys) != 1 || keys[0].ID != k.ID {
		t.Errorf("list = %d %s", code, raw)
	}
	// Scoped to the owner.
	if code, _ := req(t, ts, "DELETE", fmt.Sprintf("/api/v1/users/%d/keys/%d", max, k.ID), adminTok, nil); code != http.StatusNotFound {
		t.Errorf("delete through another user = %d", code)
	}
	if code, _ := req(t, ts, "GET", fmt.Sprintf("/api/v1/users/%d/keys", robot), adminTok, nil); code != http.StatusNotFound {
		t.Errorf("robot keys under /users = %d (they are under /robots)", code)
	}
	if code, _ := req(t, ts, "DELETE", fmt.Sprintf("%s/%d", base, k.ID), adminTok, nil); code != http.StatusNoContent {
		t.Errorf("delete = %d", code)
	}
	if code, _ := req(t, ts, "DELETE", fmt.Sprintf("%s/%d", base, k.ID), adminTok, nil); code != http.StatusNotFound {
		t.Errorf("delete again = %d", code)
	}
	if code, _ := req(t, ts, "POST", "/api/v1/users/99999/keys", adminTok, map[string]string{"public_key": robotKey}); code != http.StatusNotFound {
		t.Errorf("key for an unknown user = %d", code)
	}
}

func TestTokensAPI_ReadByID(t *testing.T) {
	ts, _ := newAPI(t)
	pia, piaTok := mkUser(t, ts, "pia", "viewer", "human")
	_, maxTok := mkUser(t, ts, "max", "viewer", "human")

	code, raw := req(t, ts, "POST", "/api/v1/tokens", piaTok, map[string]any{"name": "laptop", "scopes": []string{"git"}})
	var tk struct {
		ID     int64    `json:"id"`
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
		Token  string   `json:"token"`
	}
	if code != http.StatusCreated || json.Unmarshal(raw, &tk) != nil || tk.ID == 0 || tk.Name != "laptop" || tk.Token == "" {
		t.Fatalf("create = %d %s", code, raw)
	}
	own := fmt.Sprintf("/api/v1/tokens/%d", tk.ID)
	code, raw = req(t, ts, "GET", own, piaTok, nil)
	if code != http.StatusOK || strings.Contains(string(raw), tk.Token) || !strings.Contains(string(raw), `"name":"laptop"`) {
		t.Errorf("get own = %d %s (and never the secret)", code, raw)
	}
	if code, _ := req(t, ts, "GET", own, maxTok, nil); code != http.StatusNotFound {
		t.Errorf("someone else's token id = %d, want 404", code)
	}
	if code, _ := req(t, ts, "GET", fmt.Sprintf("/api/v1/users/%d/tokens/%d", pia, tk.ID), adminTok, nil); code != http.StatusOK {
		t.Errorf("admin get = %d", code)
	}
	// Revoked tokens stay readable, with revoked_at.
	req(t, ts, "DELETE", own, piaTok, nil)
	if code, raw := req(t, ts, "GET", own, piaTok, nil); code != http.StatusOK || strings.Contains(string(raw), `"revoked_at":null`) {
		t.Errorf("get revoked = %d %s", code, raw)
	}
}

// The Users page offers Delete for people (not yourself), and it uses the
// same rules as the API.
func TestUI_UsersDelete(t *testing.T) {
	ts, _ := newAPI(t)
	ann, annTok := mkUser(t, ts, "ann", "admin", "human")
	eve, _ := mkUser(t, ts, "eve", "viewer", "human")
	c := browserLogin(t, ts, annTok)

	resp, err := c.Get(ts.URL + "/users")
	if err != nil {
		t.Fatal(err)
	}
	page := readBody(t, resp)
	if !strings.Contains(page, fmt.Sprintf(`action="/users/%d/delete"`, eve)) || strings.Contains(page, fmt.Sprintf(`action="/users/%d/delete"`, ann)) {
		t.Error("want Delete for eve and none for yourself")
	}
	resp, err = postForm(t, c, ts, fmt.Sprintf("/users/%d/delete", ann), nil)
	if err != nil || !strings.Contains(readBody(t, resp), "cannot delete your own account") {
		t.Error("self delete through the form not refused")
	}
	resp, err = postForm(t, c, ts, fmt.Sprintf("/users/%d/delete", eve), nil)
	if err != nil {
		t.Fatal(err)
	}
	if page := readBody(t, resp); strings.Contains(page, "eve@test.example") {
		t.Error("eve is still listed after delete")
	}
}
