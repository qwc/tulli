package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/webhook"
)

// Webhooks (spec §5.2): admins manage them through the JSON API, which the
// admin pages below use the same way. Each webhook is an addressable object
// with full CRUD (#50); secret_ref is a reference, not a secret, so it is
// returned like every other field.

// WebhookTester sends a test event to one webhook (*webhook.Dispatcher).
type WebhookTester interface {
	SendTest(ctx context.Context, h webhook.Webhook) (eventID string, err error)
}

// WithWebhooks enables the test button and endpoint. Without it, webhooks can
// still be managed, but not tested from here.
func (s *Server) WithWebhooks(t WebhookTester) *Server {
	s.webhooks = t
	return s
}

const maxDeliveriesListed = 100

// maxDeliveriesPaged bounds what the API pages through (newest first; old
// deliveries are pruned anyway).
const maxDeliveriesPaged = 10000

// webhookJSON is a webhook as the API reads and writes it.
type webhookJSON struct {
	ID        int64    `json:"id"`
	Name      string   `json:"name"`
	Format    string   `json:"format"`
	URL       string   `json:"url"`
	Target    string   `json:"target"`
	Events    []string `json:"events"`
	SecretRef string   `json:"secret_ref"`
	Enabled   *bool    `json:"enabled"` // omitted on write = true
	// Teams: quarantine and triage.pending only for repos these teams own
	// (spec §5.7); empty = every repo.
	Teams     []int64   `json:"teams"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// ManagedBy (spec §5.10): on write, omitted keeps it and "" releases.
	ManagedBy *string `json:"managed_by"`
}

func (j *webhookJSON) managedKey() string     { return idKey(j.ID) }
func (j *webhookJSON) setManagedBy(by string) { j.ManagedBy = &by }

func toWebhookJSON(h webhook.Webhook) webhookJSON {
	on := h.Enabled
	ev := h.Events
	if ev == nil {
		ev = []string{}
	}
	teams := h.Teams
	if teams == nil {
		teams = []int64{}
	}
	return webhookJSON{ID: h.ID, Name: h.Name, Format: string(h.Format), URL: h.URL, Target: h.Target,
		Events: ev, SecretRef: h.SecretRef, Enabled: &on, Teams: teams, CreatedAt: h.CreatedAt.UTC(), UpdatedAt: h.UpdatedAt.UTC()}
}

func (j webhookJSON) webhook(id int64) webhook.Webhook {
	on := j.Enabled == nil || *j.Enabled
	return webhook.Webhook{ID: id, Name: j.Name, Format: webhook.Format(j.Format), URL: j.URL, Target: j.Target,
		Events: j.Events, SecretRef: j.SecretRef, Enabled: on, Teams: j.Teams}
}

type deliveryJSON struct {
	ID            int64      `json:"id"`
	EventID       string     `json:"event_id"`
	EventType     string     `json:"event_type"`
	State         string     `json:"state"`
	Attempts      int        `json:"attempts"`
	NextAttemptAt *time.Time `json:"next_attempt_at"`
	LastStatus    *int       `json:"last_status"`
	LastError     string     `json:"last_error"`
	CreatedAt     time.Time  `json:"created_at"`
	DeliveredAt   *time.Time `json:"delivered_at"`
	Payload       rawJSON    `json:"payload"`
}

// rawJSON embeds stored JSON as is.
type rawJSON []byte

func (r rawJSON) MarshalJSON() ([]byte, error) {
	if len(r) == 0 {
		return []byte("null"), nil
	}
	return r, nil
}

func toDeliveryJSON(d webhook.Delivery) deliveryJSON {
	out := deliveryJSON{ID: d.ID, EventID: d.EventID, EventType: d.EventType, State: d.State, Attempts: d.Attempts,
		LastStatus: optNum(d.LastStatus), LastError: d.LastError, CreatedAt: d.CreatedAt.UTC(),
		DeliveredAt: optTime(d.DeliveredAt), Payload: rawJSON(d.Payload)}
	if d.State == webhook.StatePending {
		out.NextAttemptAt = optTime(d.NextAttemptAt)
	}
	return out
}

// saveWebhook validates and stores h (create when h.ID == 0). The error is
// for the person who entered the values; status is the HTTP status to use.
func (s *Server) saveWebhook(r *http.Request, me auth.Identity, h webhook.Webhook) (webhook.Webhook, int, error) {
	h, err := webhook.Normalize(h)
	if err != nil {
		return h, http.StatusBadRequest, err
	}
	ctx := r.Context()
	for _, id := range h.Teams {
		if _, ok, err := s.store.TeamByID(ctx, id); err != nil {
			return h, http.StatusInternalServerError, errors.New("team lookup failed")
		} else if !ok {
			return h, http.StatusBadRequest, fmt.Errorf("teams: no team %d", id)
		}
	}
	action := "webhook-create"
	var saved webhook.Webhook
	if h.ID == 0 {
		saved, err = s.store.CreateWebhook(ctx, h)
	} else {
		action = "webhook-update"
		var found bool
		saved, found, err = s.store.UpdateWebhook(ctx, h)
		if err == nil && !found {
			return h, http.StatusNotFound, errors.New("no such webhook")
		}
	}
	switch {
	case errors.Is(err, webhook.ErrNameTaken):
		return h, http.StatusConflict, err
	case err != nil:
		s.log.Error("save webhook failed", "err", err)
		return h, http.StatusInternalServerError, errors.New("saving the webhook failed")
	}
	s.audit(r, action, "success", me.Login, me.UserID, "webhook.id", saved.ID, "webhook.name", saved.Name,
		"webhook.format", string(saved.Format), "url.original", saved.URL, "webhook.events", strings.Join(saved.Events, ","),
		"webhook.enabled", saved.Enabled, "webhook.teams", orNoTeams(saved.Teams))
	return saved, http.StatusOK, nil
}

func (s *Server) deleteWebhook(r *http.Request, me auth.Identity, id int64) (bool, error) {
	ok, err := s.store.DeleteWebhook(r.Context(), id)
	if err == nil && ok {
		s.forgetManaged(r.Context(), kindWebhook, idKey(id))
		s.audit(r, "webhook-delete", "success", me.Login, me.UserID, "webhook.id", id)
	}
	return ok, err
}

func (s *Server) testWebhook(r *http.Request, me auth.Identity, h webhook.Webhook) (string, error) {
	if s.webhooks == nil {
		return "", errors.New("webhook delivery is not running in this process")
	}
	id, err := s.webhooks.SendTest(r.Context(), h)
	if err == nil {
		s.audit(r, "webhook-test", "success", me.Login, me.UserID, "webhook.id", h.ID, "event.id", id)
	}
	return id, err
}

func (s *Server) redeliver(r *http.Request, me auth.Identity, hookID, deliveryID int64) (bool, error) {
	ok, err := s.store.Redeliver(r.Context(), hookID, deliveryID, time.Now())
	if err == nil && ok {
		s.audit(r, "webhook-redeliver", "success", me.Login, me.UserID, "webhook.id", hookID, "webhook.delivery.id", deliveryID)
	}
	return ok, err
}

// --- JSON API ---

func (s *Server) apiWebhooksList(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	list, err := s.store.ListWebhooks(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list webhooks failed")
		return
	}
	out := make([]webhookJSON, len(list))
	for i, h := range list {
		out[i] = toWebhookJSON(h)
	}
	if err := markList(r.Context(), s, kindWebhook, out); err != nil {
		writeErr(w, http.StatusInternalServerError, "list webhooks failed")
		return
	}
	writeList(w, out)
}

func (s *Server) apiWebhookGet(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	h, found, err := s.store.WebhookByID(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "read webhook failed")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "no such webhook")
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindWebhook, nil, ptr(toWebhookJSON(h)))
}

func (s *Server) apiWebhookCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	var req webhookJSON
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	saved, code, err := s.saveWebhook(r, me, req.webhook(0))
	if err != nil {
		writeError(w, code, err)
		return
	}
	w.Header().Set("Location", "/api/v1/webhooks/"+strconv.FormatInt(saved.ID, 10))
	s.writeManaged(w, r, http.StatusCreated, kindWebhook, req.ManagedBy, ptr(toWebhookJSON(saved)))
}

// apiWebhookPut replaces a webhook: every field is taken from the body, and an
// omitted enabled means true, as on create.
func (s *Server) apiWebhookPut(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req webhookJSON
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	if req.ID != 0 && req.ID != id {
		writeProblem(w, http.StatusBadRequest, "the id in the body does not match the path", fieldError{Field: "id", Message: "does not match the path"})
		return
	}
	saved, code, err := s.saveWebhook(r, me, req.webhook(id))
	if err != nil {
		writeError(w, code, err)
		return
	}
	s.writeManaged(w, r, http.StatusOK, kindWebhook, req.ManagedBy, ptr(toWebhookJSON(saved)))
}

func (s *Server) apiWebhookDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	done, err := s.deleteWebhook(r, me, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "delete webhook failed")
		return
	}
	if !done {
		writeErr(w, http.StatusNotFound, "no such webhook")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) apiWebhookTest(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	h, found, err := s.store.WebhookByID(r.Context(), id)
	if err != nil || !found {
		writeErr(w, http.StatusNotFound, "no such webhook")
		return
	}
	eventID, err := s.testWebhook(r, me, h)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"event_id": eventID})
}

func (s *Server) apiWebhookDeliveries(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if _, found, err := s.store.WebhookByID(r.Context(), id); err != nil || !found {
		writeErr(w, http.StatusNotFound, "no such webhook")
		return
	}
	p, ok := parsePage(w, r)
	if !ok {
		return
	}
	list, err := s.store.ListDeliveries(r.Context(), id, maxDeliveriesPaged)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list deliveries failed")
		return
	}
	out := make([]deliveryJSON, len(list))
	for i, d := range list {
		out[i] = toDeliveryJSON(d)
	}
	writePage(w, p, out, func(d deliveryJSON) int64 { return d.ID }, true)
}

func (s *Server) apiWebhookRedeliver(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	did, err := strconv.ParseInt(r.PathValue("did"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid delivery id")
		return
	}
	done, err := s.redeliver(r, me, id, did)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "redeliver failed")
		return
	}
	if !done {
		writeErr(w, http.StatusNotFound, "no such delivery")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]int64{"redelivering": did})
}

// --- HTML ---

type webhooksView struct {
	Hooks   []webhook.Webhook
	Form    webhook.Webhook // the create form's values (kept on error)
	Error   string
	Formats []webhook.Format
	Events  []string
	Teams   []access.Team // for the team filter
}

type webhookView struct {
	Hook       webhook.Webhook
	Deliveries []webhook.Delivery
	Error      string
	Message    string
	Formats    []webhook.Format
	Events     []string
	Teams      []access.Team
}

// webhookMessages are the confirmations a redirect can ask for. Only these
// fixed texts are shown, so a crafted link cannot put words on the page.
var webhookMessages = map[string]string{
	"saved":     "Saved.",
	"test":      "Test event queued. It shows up in the list below within a few seconds.",
	"redeliver": "Delivery queued again.",
}

func formWebhook(r *http.Request, id int64) webhook.Webhook {
	return webhook.Webhook{ID: id, Name: r.FormValue("name"), Format: webhook.Format(r.FormValue("format")),
		URL: r.FormValue("url"), Target: r.FormValue("target"), Events: r.Form["event"],
		SecretRef: r.FormValue("secret_ref"), Enabled: r.FormValue("enabled") == "on", Teams: formIDs(r.Form["team"])}
}

// formIDs reads checkbox IDs; a value that is not a number becomes 0, which
// validation refuses.
func formIDs(vals []string) []int64 {
	var out []int64
	for _, v := range vals {
		id, _ := strconv.ParseInt(v, 10, 64)
		out = append(out, id)
	}
	return out
}

func orNoTeams(v []int64) []int64 {
	if v == nil {
		return []int64{}
	}
	return v
}

func (s *Server) renderWebhooks(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, v webhooksView) {
	list, err := s.store.ListWebhooks(r.Context())
	if err != nil {
		http.Error(w, "list webhooks failed", http.StatusInternalServerError)
		return
	}
	v.Hooks, v.Formats, v.Events = list, webhook.Formats, webhook.EventTypes
	v.Teams, _ = s.store.ListTeams(r.Context())
	if v.Form.Format == "" {
		v.Form = webhook.Webhook{Format: webhook.FormatMatrix, Events: slices.Clone(webhook.DefaultEventTypes), Enabled: true}
	}
	s.render(w, r, status, "webhooks", me, "Webhooks", v)
}

func (s *Server) renderWebhook(w http.ResponseWriter, r *http.Request, me auth.Identity, status int, id int64, v webhookView) {
	h, found, err := s.store.WebhookByID(r.Context(), id)
	if err != nil || !found {
		http.NotFound(w, r)
		return
	}
	if v.Hook.ID == 0 {
		v.Hook = h
	}
	v.Hook.CreatedAt, v.Hook.UpdatedAt = h.CreatedAt, h.UpdatedAt
	v.Deliveries, _ = s.store.ListDeliveries(r.Context(), id, maxDeliveriesListed)
	v.Formats, v.Events = webhook.Formats, webhook.EventTypes
	v.Teams, _ = s.store.ListTeams(r.Context())
	s.render(w, r, status, "webhook", me, "Webhook "+h.Name, v)
}

func (s *Server) webhooksPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	s.renderWebhooks(w, r, me, http.StatusOK, webhooksView{})
}

func (s *Server) webhooksCreate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	h := formWebhook(r, 0)
	saved, code, err := s.saveWebhook(r, me, h)
	if err != nil {
		s.renderWebhooks(w, r, me, code, webhooksView{Form: h, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/webhooks/"+strconv.FormatInt(saved.ID, 10), http.StatusSeeOther)
}

func (s *Server) webhookPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.renderWebhook(w, r, me, http.StatusOK, id, webhookView{Message: webhookMessages[r.URL.Query().Get("msg")]})
}

func (s *Server) webhookUpdate(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	h := formWebhook(r, id)
	if _, code, err := s.saveWebhook(r, me, h); err != nil {
		if code == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		s.renderWebhook(w, r, me, code, id, webhookView{Hook: h, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/webhooks/"+strconv.FormatInt(id, 10)+"?msg=saved", http.StatusSeeOther)
}

func (s *Server) webhookDelete(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if _, err := s.deleteWebhook(r, me, id); err != nil {
		http.Error(w, "delete webhook failed", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/webhooks", http.StatusSeeOther)
}

func (s *Server) webhookTest(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	h, found, err := s.store.WebhookByID(r.Context(), id)
	if err != nil || !found {
		http.NotFound(w, r)
		return
	}
	if _, err := s.testWebhook(r, me, h); err != nil {
		s.renderWebhook(w, r, me, http.StatusServiceUnavailable, id, webhookView{Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/webhooks/"+strconv.FormatInt(id, 10)+"?msg=test", http.StatusSeeOther)
}

func (s *Server) webhookRedeliver(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathIDVal(r)
	did, err := strconv.ParseInt(r.PathValue("did"), 10, 64)
	if !ok || err != nil {
		http.NotFound(w, r)
		return
	}
	done, err := s.redeliver(r, me, id, did)
	if err != nil || !done {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/webhooks/"+strconv.FormatInt(id, 10)+"?msg=redeliver", http.StatusSeeOther)
}
