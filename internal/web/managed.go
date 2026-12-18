package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/fielderr"
)

// Managed objects (spec §5.10). An object a tool such as Terraform manages
// carries managed_by. The API reads and writes it like any field; the UI shows
// it and refuses to change the object until an admin releases it.

// Kinds of managed objects, as stored in managed_objects.kind and named in
// the release route.
const (
	kindUser         = "user" // people and robots: one id space
	kindTeam         = "team"
	kindRepoRule     = "repo_rule"
	kindWebhook      = "webhook"
	kindOIDCProvider = "oidc_provider"
	kindAIReviewer   = "ai_reviewer"
	kindAIWaiveRule  = "ai_waive_rule"
	kindSetting      = "setting" // keyed by the setting's key
	kindOverride     = "override"
)

var managedKinds = map[string]bool{
	kindUser: true, kindTeam: true, kindRepoRule: true, kindWebhook: true, kindOIDCProvider: true,
	kindAIReviewer: true, kindAIWaiveRule: true, kindSetting: true, kindOverride: true,
}

// ManagedStore keeps who manages which object.
type ManagedStore interface {
	ManagedBy(ctx context.Context, kind, key string) (string, error)
	ManagedOfKind(ctx context.Context, kind string) (map[string]string, error)
	SetManagedBy(ctx context.Context, kind, key, by string) error
}

var managedByRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)

// checkManagedBy validates a managed_by from a request body: absent (keep),
// "" (release) or a short lower-case name such as "terraform".
func checkManagedBy(v *string) error {
	if v == nil || *v == "" || managedByRe.MatchString(*v) {
		return nil
	}
	return fielderr.New("managed_by", `use a short lower-case name such as "terraform", or "" for none`)
}

// managedOK writes the 400 for a bad managed_by and reports whether it was
// fine; call it right after decoding, before anything is saved.
func managedOK(w http.ResponseWriter, v *string) bool {
	if err := checkManagedBy(v); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return false
	}
	return true
}

// setManaged stores a managed_by from a request after the object is saved;
// nil keeps what is there.
func (s *Server) setManaged(ctx context.Context, kind, key string, v *string) error {
	if v == nil {
		return nil
	}
	return s.store.SetManagedBy(ctx, kind, key, *v)
}

// forgetManaged drops the mark of a deleted object. A failure is logged: ids
// are never reused, so a stale row marks nothing.
func (s *Server) forgetManaged(ctx context.Context, kind, key string) {
	if err := s.store.SetManagedBy(ctx, kind, key, ""); err != nil {
		s.log.Error("clear managed_by failed", "kind", kind, "key", key, "err", err)
	}
}

func idKey(id int64) string { return strconv.FormatInt(id, 10) }

// managedJSON is an API object that carries managed_by.
type managedJSON interface {
	managedKey() string
	setManagedBy(string)
}

// markManaged fills managed_by of the objects.
func (s *Server) markManaged(ctx context.Context, kind string, objs ...managedJSON) error {
	if len(objs) == 1 {
		by, err := s.store.ManagedBy(ctx, kind, objs[0].managedKey())
		objs[0].setManagedBy(by)
		return err
	}
	all, err := s.store.ManagedOfKind(ctx, kind)
	for _, o := range objs {
		o.setManagedBy(all[o.managedKey()])
	}
	return err
}

// markList fills managed_by of every element of a list.
func markList[T any, P interface {
	*T
	managedJSON
}](ctx context.Context, s *Server, kind string, list []T) error {
	objs := make([]managedJSON, len(list))
	for i := range list {
		objs[i] = P(&list[i])
	}
	return s.markManaged(ctx, kind, objs...)
}

// writeManaged answers with a saved object: it stores set (nil keeps the
// mark) and fills managed_by.
func (s *Server) writeManaged(w http.ResponseWriter, r *http.Request, status int, kind string, set *string, obj managedJSON) {
	ctx := r.Context()
	if err := s.setManaged(ctx, kind, obj.managedKey(), set); err != nil {
		writeErr(w, http.StatusInternalServerError, "store managed_by failed")
		return
	}
	if err := s.markManaged(ctx, kind, obj); err != nil {
		writeErr(w, http.StatusInternalServerError, "read managed_by failed")
		return
	}
	writeJSON(w, status, obj)
}

func ptr[T any](v T) *T { return &v }

// unlessManaged wraps a UI write to an object: while a tool manages it, the
// write is refused (403) and nothing changes. param names the path value
// with the object's key.
func (s *Server) unlessManaged(kind, param string, h handlerFunc) handlerFunc {
	return func(w http.ResponseWriter, r *http.Request, me auth.Identity) {
		by, err := s.store.ManagedBy(r.Context(), kind, r.PathValue(param))
		if err != nil {
			// Fail closed: a guard that cannot read is no guard.
			http.Error(w, "reading managed_by failed", http.StatusInternalServerError)
			return
		}
		if by != "" {
			s.render(w, r, http.StatusForbidden, "forbidden", me, "Forbidden", managedRefusal(by))
			return
		}
		h(w, r, me)
	}
}

func managedRefusal(by string) string {
	return "Managed by " + by + ": change it there, or release it here first (an admin, with a reason)."
}

// --- release ---

type releaseReq struct {
	Reason string `json:"reason"`
}

var errNotManaged = errors.New("not managed")

// release clears managed_by of one object, audited with the reason.
func (s *Server) release(r *http.Request, me auth.Identity, kind, key, reason string) error {
	if !managedKinds[kind] {
		return errNotManaged
	}
	reason = strings.TrimSpace(reason)
	if l := len([]rune(reason)); l < 3 || l > 500 {
		return fielderr.New("reason", "say why, in 3 to 500 characters")
	}
	ctx := r.Context()
	by, err := s.store.ManagedBy(ctx, kind, key)
	if err != nil {
		return err
	}
	if by == "" {
		return errNotManaged
	}
	if err := s.store.SetManagedBy(ctx, kind, key, ""); err != nil {
		return err
	}
	s.audit(r, "managed.release", "success", me.Login, me.UserID, "tulli.managed.kind", kind,
		"tulli.managed.key", key, "tulli.managed.by", by, "event.reason", reason)
	return nil
}

// apiRelease: POST /api/v1/managed/{kind}/{key}/release (admin).
func (s *Server) apiRelease(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	var req releaseReq
	if !decode(w, r, &req) {
		return
	}
	switch err := s.release(r, me, r.PathValue("kind"), r.PathValue("key"), req.Reason); {
	case errors.Is(err, errNotManaged):
		writeErr(w, http.StatusNotFound, "no such managed object")
	case err != nil && isFieldErr(err):
		writeError(w, http.StatusBadRequest, err)
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "release failed")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// htmlRelease: POST /managed/{kind}/{key}/release (admin), from the banner
// on a managed object's page; back to that page.
func (s *Server) htmlRelease(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	back := safeReturn(r.FormValue("return"), "/")
	switch err := s.release(r, me, r.PathValue("kind"), r.PathValue("key"), r.FormValue("reason")); {
	case errors.Is(err, errNotManaged):
		http.Redirect(w, r, back, http.StatusSeeOther)
	case err != nil && isFieldErr(err):
		s.render(w, r, http.StatusBadRequest, "forbidden", me, "Release", "Releasing needs a reason (3 to 500 characters). Go back and try again.")
	case err != nil:
		http.Error(w, "release failed", http.StatusInternalServerError)
	default:
		http.Redirect(w, r, back, http.StatusSeeOther)
	}
}

func isFieldErr(err error) bool {
	_, ok := fielderr.Field(err)
	return ok
}

// --- UI ---

// managedMarks answers templates: which objects a tool manages. It reads
// each kind once per page.
type managedMarks struct {
	ctx   context.Context
	st    ManagedStore
	csrf  string
	path  string // the page, where a release returns to
	admin bool
	cache map[string]map[string]string
}

// By is the tool managing the object, "" when none; key is an id or a
// setting's key.
func (m *managedMarks) By(kind string, key any) (string, error) {
	if m.cache == nil {
		m.cache = map[string]map[string]string{}
	}
	all, ok := m.cache[kind]
	if !ok {
		var err error
		if all, err = m.st.ManagedOfKind(m.ctx, kind); err != nil {
			return "", err
		}
		m.cache[kind] = all
	}
	return all[fmt.Sprint(key)], nil
}

// managedBanner is what the "managed" partial shows on an object's page.
type managedBanner struct {
	By, Kind, Key, CSRF, Return string
	Admin                       bool // may release
}

// Banner is the banner for one object; its By is "" when nobody manages it.
func (m *managedMarks) Banner(kind string, key any) (managedBanner, error) {
	by, err := m.By(kind, key)
	return managedBanner{By: by, Kind: kind, Key: fmt.Sprint(key), CSRF: m.csrf, Return: m.path, Admin: m.admin}, err
}
