package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/web"
)

// The API description (spec §5.8) is checked two ways: its operations are
// exactly the routes under /api/v1, and every response the API tests get
// back (through req and rawReq) validates against it.

const docURL = "file:///openapi.json"

type apiDoc struct {
	raw      map[string]any
	compiler *jsonschema.Compiler
	mu       sync.Mutex
	schemas  map[string]*jsonschema.Schema
}

var loadDoc = sync.OnceValues(func() (*apiDoc, error) {
	b, err := web.OpenAPIJSON()
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource(docURL, inst); err != nil {
		return nil, err
	}
	return &apiDoc{raw: raw, compiler: c, schemas: map[string]*jsonschema.Schema{}}, nil
})

func mustDoc(t *testing.T) *apiDoc {
	t.Helper()
	d, err := loadDoc()
	if err != nil {
		t.Fatalf("openapi.yaml: %v", err)
	}
	return d
}

func (d *apiDoc) paths() map[string]any {
	p, _ := d.raw["paths"].(map[string]any)
	return p
}

// operations is "METHOD /path" for every operation in the document.
func (d *apiDoc) operations() []string {
	var out []string
	for p, item := range d.paths() {
		for m := range item.(map[string]any) {
			switch m {
			case "get", "put", "post", "delete", "patch":
				out = append(out, strings.ToUpper(m)+" "+p)
			}
		}
	}
	slices.Sort(out)
	return out
}

// template finds the document path for a concrete one: literal segments
// beat parameters (/triage/bulk over /triage/{id}).
func (d *apiDoc) template(path string) (string, bool) {
	segs := strings.Split(path, "/")
	best, bestParams := "", -1
	for p := range d.paths() {
		ps := strings.Split(p, "/")
		if len(ps) != len(segs) {
			continue
		}
		params, ok := 0, true
		for i := range ps {
			switch {
			case strings.HasPrefix(ps[i], "{"):
				params++
				ok = ok && segs[i] != ""
			case ps[i] != segs[i]:
				ok = false
			}
		}
		if ok && (bestParams < 0 || params < bestParams) {
			best, bestParams = p, params
		}
	}
	return best, bestParams >= 0
}

// ptr escapes a JSON pointer token.
func ptr(s string) string { return strings.NewReplacer("~", "~0", "/", "~1").Replace(s) }

// deref follows a local $ref to its pointer and object.
func (d *apiDoc) deref(pointer string, obj map[string]any) (string, map[string]any) {
	for {
		ref, ok := obj["$ref"].(string)
		if !ok {
			return pointer, obj
		}
		pointer = strings.TrimPrefix(ref, "#")
		var cur any = d.raw
		for _, tok := range strings.Split(strings.TrimPrefix(pointer, "/"), "/") {
			tok = strings.NewReplacer("~1", "/", "~0", "~").Replace(tok)
			cur = cur.(map[string]any)[tok]
		}
		obj = cur.(map[string]any)
	}
}

func (d *apiDoc) schema(pointer string) (*jsonschema.Schema, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s, ok := d.schemas[pointer]; ok {
		return s, nil
	}
	s, err := d.compiler.Compile(docURL + "#" + pointer)
	if err != nil {
		return nil, err
	}
	d.schemas[pointer] = s
	return s, nil
}

// checkResponse validates one API response against the document. Paths
// outside /api/v1 and plain-text mux answers (no such route) are skipped.
func checkResponse(t *testing.T, method, rawPath string, code int, ctype string, body []byte) {
	t.Helper()
	u, err := url.Parse(rawPath)
	if err != nil || !strings.HasPrefix(u.Path, "/api/v1/") || u.Path == "/api/v1/openapi.json" {
		return
	}
	mt := strings.TrimSpace(strings.Split(ctype, ";")[0])
	if !strings.HasSuffix(mt, "json") && code != http.StatusNoContent {
		return // the mux's own 404/405
	}
	d := mustDoc(t)
	tmpl, ok := d.template(u.Path)
	if !ok {
		t.Errorf("openapi: %s %s is not documented", method, u.Path)
		return
	}
	op, ok := d.paths()[tmpl].(map[string]any)[strings.ToLower(method)].(map[string]any)
	if !ok {
		t.Errorf("openapi: %s %s is not documented", method, tmpl)
		return
	}
	responses := op["responses"].(map[string]any)
	status := strconv.Itoa(code)
	resp, ok := responses[status].(map[string]any)
	if ok {
		covered.Store(strings.ToUpper(method)+" "+tmpl, true)
	}
	if !ok {
		status = "default"
		if resp, ok = responses[status].(map[string]any); !ok || code < 400 {
			t.Errorf("openapi: %s %s answered %d, which is not documented", method, tmpl, code)
			return
		}
	}
	pointer, resp := d.deref("/paths/"+ptr(tmpl)+"/"+strings.ToLower(method)+"/responses/"+status, resp)
	content, _ := resp["content"].(map[string]any)
	if len(body) == 0 || code == http.StatusNoContent {
		if len(content) > 0 && code != http.StatusNoContent {
			t.Errorf("openapi: %s %s %d: empty body, the document has content", method, tmpl, code)
		}
		return
	}
	if _, ok := content[mt]; !ok {
		t.Errorf("openapi: %s %s %d: %s is not documented", method, tmpl, code, mt)
		return
	}
	sch, err := d.schema(pointer + "/content/" + ptr(mt) + "/schema")
	if err != nil {
		t.Errorf("openapi: compile the schema of %s %s %d: %v", method, tmpl, code, err)
		return
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		t.Errorf("openapi: %s %s %d: not JSON: %s", method, tmpl, code, body)
		return
	}
	if err := sch.Validate(inst); err != nil {
		t.Errorf("openapi: %s %s %d does not match the document: %v\nbody: %s", method, tmpl, code, err, body)
	}
}

// covered records the operations a test got a documented success answer
// from; TULLI_OPENAPI_COVERAGE=1 lists the others after the run.
var covered sync.Map

func reportOpenAPICoverage() {
	d, err := loadDoc()
	if err != nil {
		return
	}
	var missing []string
	for _, o := range d.operations() {
		if _, ok := covered.Load(o); !ok {
			missing = append(missing, o)
		}
	}
	fmt.Fprintf(os.Stderr, "openapi coverage: %d of %d operations answered with a success\n", len(d.operations())-len(missing), len(d.operations()))
	for _, o := range missing {
		fmt.Fprintln(os.Stderr, "  not exercised:", o)
	}
}

func TestOpenAPI_RoutesAreDocumented(t *testing.T) {
	srv := web.New(store.NewMem(), auth.NewDBProvider(store.NewMem()), adminTok, []byte("k"), false, discardLogger())
	srv.Handler()
	var routes []string
	for _, r := range srv.Routes() {
		if method, path, ok := strings.Cut(r, " "); ok && strings.HasPrefix(path, "/api/v1/") {
			routes = append(routes, method+" "+path)
		}
	}
	slices.Sort(routes)
	ops := mustDoc(t).operations()
	for _, r := range routes {
		if !slices.Contains(ops, r) {
			t.Errorf("route %s has no operation in openapi.yaml", r)
		}
	}
	for _, o := range ops {
		if !slices.Contains(routes, o) {
			t.Errorf("openapi.yaml documents %s, which is not a route", o)
		}
	}
	if len(routes) < 100 {
		t.Errorf("only %d API routes found; is the recorder still in Handler?", len(routes))
	}
}

// The description is served without a token and is OpenAPI 3.1.
func TestOpenAPI_Served(t *testing.T) {
	ts, _ := newAPI(t)
	resp, err := http.Get(ts.URL + "/api/v1/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var doc struct {
		OpenAPI string         `json:"openapi"`
		Paths   map[string]any `json:"paths"`
	}
	covered.Store("GET /api/v1/openapi.json", true)
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&doc) != nil || doc.OpenAPI != "3.1.0" || len(doc.Paths) == 0 {
		t.Errorf("GET /api/v1/openapi.json = %d %+v", resp.StatusCode, doc.OpenAPI)
	}
}

// The operations no feature test reaches with a success, exercised here so
// every documented answer is checked against the code at least once.
func TestOpenAPI_RemainingOperations(t *testing.T) {
	ts, _ := newFullAPI(t)
	id := func(raw []byte) int64 {
		t.Helper()
		var o struct {
			ID int64 `json:"id"`
		}
		mustJSON(t, raw, &o)
		return o.ID
	}
	must := func(want int, method, path, token string, body any) []byte {
		t.Helper()
		code, raw := req(t, ts, method, path, token, body)
		if code != want {
			t.Fatalf("%s %s = %d %s, want %d", method, path, code, raw, want)
		}
		return raw
	}

	must(http.StatusOK, "GET", "/api/v1/ai-waive-rules", adminTok, nil)

	team := id(must(http.StatusCreated, "POST", "/api/v1/teams", adminTok, map[string]any{"name": "web"}))
	rule := id(must(http.StatusCreated, "POST", "/api/v1/repo-rules", adminTok, map[string]any{"team_id": team, "pattern": "github.com/acme/**", "role": "reviewer"}))
	must(http.StatusOK, "GET", fmt.Sprintf("/api/v1/repo-rules/%d", rule), adminTok, nil)
	must(http.StatusNoContent, "DELETE", fmt.Sprintf("/api/v1/repo-rules/%d", rule), adminTok, nil)

	robot := id(must(http.StatusCreated, "POST", "/api/v1/robots", adminTok, map[string]any{"name": "ci-oa", "role": "viewer"}))
	rtok := id(must(http.StatusCreated, "POST", fmt.Sprintf("/api/v1/robots/%d/tokens", robot), adminTok, map[string]any{"name": "t", "scopes": []string{"git"}}))
	must(http.StatusOK, "DELETE", fmt.Sprintf("/api/v1/robots/%d/tokens/%d", robot, rtok), adminTok, nil)

	uid, utok := mkUser(t, ts, "oa", "viewer", "human")
	var toks []struct{ ID int64 }
	mustJSON(t, items(t, must(http.StatusOK, "GET", fmt.Sprintf("/api/v1/users/%d/tokens", uid), adminTok, nil)), &toks)
	spare := id(must(http.StatusCreated, "POST", fmt.Sprintf("/api/v1/users/%d/tokens", uid), adminTok, map[string]any{"name": "spare", "scopes": []string{"git"}}))
	must(http.StatusOK, "DELETE", fmt.Sprintf("/api/v1/users/%d/tokens/%d", uid, spare), adminTok, nil)

	browserLogin(t, ts, utok)
	browserLogin(t, ts, utok)
	var sessions []struct{ ID int64 }
	mustJSON(t, items(t, must(http.StatusOK, "GET", "/api/v1/sessions", utok, nil)), &sessions)
	if len(sessions) < 2 {
		t.Fatalf("sessions = %v, want two", sessions)
	}
	must(http.StatusNoContent, "DELETE", fmt.Sprintf("/api/v1/sessions/%d", sessions[0].ID), utok, nil)
	must(http.StatusNoContent, "DELETE", fmt.Sprintf("/api/v1/users/%d/sessions/%d", uid, sessions[1].ID), adminTok, nil)
}

// Cancelling a single sign-on mark.
func TestOpenAPI_SSOLinkDelete(t *testing.T) {
	ts, mem, _, p, _ := newOIDCLogin(t)
	uid, _ := mem.CreateUser(context.Background(), auth.NewUser{Email: "pat@example.org", Role: auth.RoleViewer, Kind: auth.KindHuman})
	path := fmt.Sprintf("/api/v1/users/%d/sso-link", uid)
	if code, raw := req(t, ts, "PUT", path, adminTok, map[string]any{"provider_id": p.ID}); code != http.StatusOK {
		t.Fatalf("PUT = %d %s", code, raw)
	}
	if code, raw := req(t, ts, "DELETE", path, adminTok, nil); code != http.StatusNoContent {
		t.Errorf("DELETE = %d %s", code, raw)
	}
	if code, _ := req(t, ts, "GET", path, adminTok, nil); code != http.StatusNotFound {
		t.Errorf("GET after delete = %d", code)
	}
}
