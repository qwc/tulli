package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/fielderr"
	"codeberg.org/qwc/tulli/internal/settings"
)

// Runtime settings (spec §5.3). Admins change them through the JSON API, which
// the /settings page uses the same way. Every key is addressable by its name
// (#50): read, update in place, and reset (DELETE) back to the env value.

// SettingsAdmin is the write side of the runtime settings (*settings.Layered).
type SettingsAdmin interface {
	Views() []settings.View
	View(key string) (settings.View, bool)
	Put(ctx context.Context, key string, value json.RawMessage, actor string) (settings.View, settings.Change, error)
	Reset(ctx context.Context, key, actor string) (settings.View, settings.Change, error)
}

func (s *Server) settingsAdmin() (SettingsAdmin, bool) {
	a, ok := s.settings.(SettingsAdmin)
	return a, ok
}

// hostsUnset reports whether no upstream host at all is allowed (production
// with nothing configured fails closed): admins get a banner on every page.
func (s *Server) hostsUnset() bool {
	return s.settings != nil && s.settings.UpstreamHosts().None()
}

func compactJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// putSetting stores a value and audits a real change. status is the HTTP
// status for the error.
func (s *Server) putSetting(r *http.Request, me auth.Identity, key string, value json.RawMessage) (settings.View, int, error) {
	a, ok := s.settingsAdmin()
	if !ok {
		return settings.View{}, http.StatusServiceUnavailable, errors.New("runtime settings are not enabled in this process")
	}
	v, ch, err := a.Put(r.Context(), key, value, me.Login)
	var inv *settings.InvalidError
	switch {
	case errors.Is(err, settings.ErrUnknownKey):
		return v, http.StatusNotFound, err
	case errors.As(err, &inv):
		return v, http.StatusBadRequest, fielderr.Errorf("value", "%w", err)
	case err != nil:
		s.log.Error("store setting failed", "setting", key, "err", err)
		return v, http.StatusInternalServerError, errors.New("storing the setting failed")
	}
	if ch.Changed {
		s.audit(r, "setting-update", "success", me.Login, me.UserID, "tulli.setting.key", key,
			"tulli.setting.old", compactJSON(ch.Old), "tulli.setting.new", compactJSON(ch.New))
	}
	return v, http.StatusOK, nil
}

func (s *Server) resetSetting(r *http.Request, me auth.Identity, key string) (settings.View, int, error) {
	a, ok := s.settingsAdmin()
	if !ok {
		return settings.View{}, http.StatusServiceUnavailable, errors.New("runtime settings are not enabled in this process")
	}
	v, ch, err := a.Reset(r.Context(), key, me.Login)
	switch {
	case errors.Is(err, settings.ErrUnknownKey):
		return v, http.StatusNotFound, err
	case err != nil:
		s.log.Error("reset setting failed", "setting", key, "err", err)
		return v, http.StatusInternalServerError, errors.New("resetting the setting failed")
	}
	s.forgetManaged(r.Context(), kindSetting, key)
	if ch.Changed {
		s.audit(r, "setting-reset", "success", me.Login, me.UserID, "tulli.setting.key", key,
			"tulli.setting.old", compactJSON(ch.Old), "tulli.setting.new", compactJSON(ch.New))
	}
	return v, http.StatusOK, nil
}

// --- JSON API ---

// settingJSON is a setting as the API shows it, with managed_by (spec §5.10;
// set only on a stored value, and a reset clears it).
type settingJSON struct {
	settings.View
	ManagedBy string `json:"managed_by"`
}

func (j *settingJSON) managedKey() string     { return j.Key }
func (j *settingJSON) setManagedBy(by string) { j.ManagedBy = by }

func (s *Server) apiSettingsList(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	a, ok := s.settingsAdmin()
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "runtime settings are not enabled in this process")
		return
	}
	views := a.Views()
	out := make([]settingJSON, len(views))
	for i, v := range views {
		out[i] = settingJSON{View: v}
	}
	if err := markList(r.Context(), s, kindSetting, out); err != nil {
		writeErr(w, http.StatusInternalServerError, "list settings failed")
		return
	}
	writeList(w, out)
}

func (s *Server) apiSettingGet(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	a, ok := s.settingsAdmin()
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "runtime settings are not enabled in this process")
		return
	}
	v, found := a.View(r.PathValue("key"))
	if !found {
		writeErr(w, http.StatusNotFound, "no such setting")
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindSetting, nil, &settingJSON{View: v})
}

func (s *Server) apiSettingPut(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	var req struct {
		Value     json.RawMessage `json:"value"`
		ManagedBy *string         `json:"managed_by"` // spec §5.10: omitted keeps it, "" releases
	}
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	if len(req.Value) == 0 || string(req.Value) == "null" {
		writeErr(w, http.StatusBadRequest, `want {"value": ...}; to go back to the env value, DELETE the setting`)
		return
	}
	v, code, err := s.putSetting(r, me, r.PathValue("key"), req.Value)
	if err != nil {
		writeError(w, code, err)
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindSetting, req.ManagedBy, &settingJSON{View: v})
}

func (s *Server) apiSettingDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if _, code, err := s.resetSetting(r, me, r.PathValue("key")); err != nil {
		writeError(w, code, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- HTML ---

type settingRow struct {
	settings.View
	Text      string // the effective value as the form shows it
	EnvText   string
	Multiline bool
}

type settingsView struct {
	Rows    []settingRow
	Enabled bool
	Error   string
	ErrKey  string
	Message string

	// Confirm is set when removing hosts would stop serving mirrored repos.
	Confirm      bool
	ConfirmKey   string
	ConfirmText  string
	ConfirmRepos int
	ConfirmReset bool // the confirmation is for a reset, not a new value
}

var settingsMessages = map[string]string{
	"saved":     "Saved. It applies from the next fetch on.",
	"reset":     "Reset to the start value.",
	"unchanged": "That is already the value; nothing changed.",
}

// settingText renders a view value for a form field: lists one per line.
func settingText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []string:
		return strings.Join(x, "\n")
	}
	return compactJSON(v)
}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, v settingsView) {
	a, ok := s.settingsAdmin()
	v.Enabled = ok
	if ok {
		for _, sv := range a.Views() {
			v.Rows = append(v.Rows, settingRow{View: sv, Text: settingText(sv.Value), EnvText: settingText(sv.EnvValue),
				Multiline: sv.Key == settings.KeyUpstreamHosts || sv.Key == settings.KeySecretPlaceholders})
		}
	}
	s.render(w, r, status, "settings", me, "Settings", v)
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	s.renderSettings(w, r, me, http.StatusOK, settingsView{Message: settingsMessages[r.URL.Query().Get("msg")]})
}

// reposCutOff counts mirrored repos whose host is allowed now but would not be
// under next.
func (s *Server) reposCutOff(ctx context.Context, next settings.HostPolicy) int {
	repos, err := s.store.ListRepos(ctx)
	if err != nil {
		return 0
	}
	cur := s.settings.UpstreamHosts()
	n := 0
	for _, repo := range repos {
		u, err := url.Parse(repo.UpstreamURL)
		if err != nil || u.Host == "" {
			continue
		}
		if cur.Allows(u.Host) && !next.Allows(u.Host) {
			n++
		}
	}
	return n
}

func (s *Server) settingUpdate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	key := r.PathValue("key")
	text := strings.TrimSpace(r.FormValue("value"))
	if key == settings.KeyUpstreamHosts && r.FormValue("confirm") != "yes" {
		if next, err := settings.ParseHostPolicy(text); err == nil {
			if n := s.reposCutOff(r.Context(), next); n > 0 {
				s.renderSettings(w, r, me, http.StatusOK, settingsView{Confirm: true, ConfirmKey: key, ConfirmText: text, ConfirmRepos: n})
				return
			}
		}
	}
	raw, _ := json.Marshal(text) // every setting accepts its text form as a JSON string
	before, _ := s.settingsView(key)
	v, code, err := s.putSetting(r, me, key, raw)
	if err != nil {
		s.renderSettings(w, r, me, code, settingsView{Error: err.Error(), ErrKey: key})
		return
	}
	msg := "saved"
	if before.UpdatedAt != nil && v.UpdatedAt != nil && before.UpdatedAt.Equal(*v.UpdatedAt) {
		msg = "unchanged"
	}
	http.Redirect(w, r, "/settings?msg="+msg+"#"+key, http.StatusSeeOther)
}

func (s *Server) settingsView(key string) (settings.View, bool) {
	a, ok := s.settingsAdmin()
	if !ok {
		return settings.View{}, false
	}
	return a.View(key)
}

// policyAfterReset is the host policy a reset would fall back to.
func policyAfterReset(v settings.View) settings.HostPolicy {
	fallback := v.EnvValue
	if fallback == nil {
		fallback = v.Default
	}
	list, _ := fallback.([]string)
	p, err := settings.ParseHostPolicy(strings.Join(list, ","))
	if err != nil {
		return settings.HostPolicy{} // an empty default: nothing allowed
	}
	return p
}

func (s *Server) settingReset(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	key := r.PathValue("key")
	if key == settings.KeyUpstreamHosts && r.FormValue("confirm") != "yes" {
		if v, ok := s.settingsView(key); ok && v.Source == settings.SourceStored {
			if n := s.reposCutOff(r.Context(), policyAfterReset(v)); n > 0 {
				s.renderSettings(w, r, me, http.StatusOK, settingsView{Confirm: true, ConfirmKey: key, ConfirmRepos: n,
					ConfirmReset: true})
				return
			}
		}
	}
	if _, code, err := s.resetSetting(r, me, key); err != nil {
		s.renderSettings(w, r, me, code, settingsView{Error: err.Error(), ErrKey: key})
		return
	}
	http.Redirect(w, r, "/settings?msg=reset#"+key, http.StatusSeeOther)
}
