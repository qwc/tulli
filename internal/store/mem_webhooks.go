package store

import (
	"context"
	"slices"
	"sort"
	"time"

	"codeberg.org/qwc/tulli/internal/webhook"
)

// Webhooks (spec §5.2), in memory. Same contract as the Postgres store
// (storetest.Webhooks).

var _ webhook.Store = (*Mem)(nil)

type memWebhooks struct {
	hooks      map[int64]webhook.Webhook
	deliveries map[int64]*webhook.Delivery
	nextHook   int64
	nextDeliv  int64
}

// wh returns the webhook tables, creating them on first use. Callers hold m.mu.
func (m *Mem) wh() *memWebhooks {
	if m.webhooks == nil {
		m.webhooks = &memWebhooks{hooks: map[int64]webhook.Webhook{}, deliveries: map[int64]*webhook.Delivery{}}
	}
	return m.webhooks
}

func cloneHook(h webhook.Webhook) webhook.Webhook {
	h.Events = slices.Clone(h.Events)
	return h
}

func (m *Mem) ListWebhooks(context.Context) ([]webhook.Webhook, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.wh()
	out := make([]webhook.Webhook, 0, len(w.hooks))
	for _, h := range w.hooks {
		out = append(out, cloneHook(h))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *Mem) WebhookByID(_ context.Context, id int64) (webhook.Webhook, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	h, ok := m.wh().hooks[id]
	return cloneHook(h), ok, nil
}

func (w *memWebhooks) nameTaken(name string, except int64) bool {
	for id, h := range w.hooks {
		if id != except && h.Name == name {
			return true
		}
	}
	return false
}

func (m *Mem) CreateWebhook(_ context.Context, h webhook.Webhook) (webhook.Webhook, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.wh()
	if w.nameTaken(h.Name, 0) {
		return webhook.Webhook{}, webhook.ErrNameTaken
	}
	w.nextHook++
	now := time.Now().UTC()
	h = cloneHook(h)
	h.ID, h.CreatedAt, h.UpdatedAt = w.nextHook, now, now
	w.hooks[h.ID] = h
	return cloneHook(h), nil
}

func (m *Mem) UpdateWebhook(_ context.Context, h webhook.Webhook) (webhook.Webhook, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.wh()
	old, ok := w.hooks[h.ID]
	if !ok {
		return webhook.Webhook{}, false, nil
	}
	if w.nameTaken(h.Name, h.ID) {
		return webhook.Webhook{}, true, webhook.ErrNameTaken
	}
	h = cloneHook(h)
	h.CreatedAt, h.UpdatedAt = old.CreatedAt, time.Now().UTC()
	w.hooks[h.ID] = h
	if !h.Enabled {
		for _, d := range w.deliveries {
			if d.WebhookID == h.ID && d.State == webhook.StatePending && d.EventType != webhook.TypeTest {
				d.State, d.LastError = webhook.StateCancelled, "the webhook was disabled"
			}
		}
	}
	return cloneHook(h), true, nil
}

func (m *Mem) DeleteWebhook(_ context.Context, id int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.wh()
	if _, ok := w.hooks[id]; !ok {
		return false, nil
	}
	delete(w.hooks, id)
	for did, d := range w.deliveries {
		if d.WebhookID == id {
			delete(w.deliveries, did)
		}
	}
	return true, nil
}

func (m *Mem) EnqueueEvent(_ context.Context, eventID, eventType string, payload []byte, only int64, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.wh()
	ids := make([]int64, 0, len(w.hooks))
	for id, h := range w.hooks {
		if (only > 0 && id == only) || (only == 0 && h.Enabled && h.Subscribes(eventType)) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	n := 0
outer:
	for _, hid := range ids {
		for _, d := range w.deliveries {
			if d.WebhookID == hid && d.EventID == eventID {
				continue outer
			}
		}
		w.nextDeliv++
		w.deliveries[w.nextDeliv] = &webhook.Delivery{
			ID: w.nextDeliv, WebhookID: hid, EventID: eventID, EventType: eventType,
			Payload: slices.Clone(payload), State: webhook.StatePending,
			NextAttemptAt: now, CreatedAt: now,
		}
		n++
	}
	return n, nil
}

func (m *Mem) ClaimDueDeliveries(_ context.Context, now, leaseUntil time.Time, limit int) ([]webhook.Delivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var due []*webhook.Delivery
	for _, d := range m.wh().deliveries {
		if d.State == webhook.StatePending && !d.NextAttemptAt.After(now) {
			due = append(due, d)
		}
	}
	sort.Slice(due, func(i, j int) bool {
		if !due[i].NextAttemptAt.Equal(due[j].NextAttemptAt) {
			return due[i].NextAttemptAt.Before(due[j].NextAttemptAt)
		}
		return due[i].ID < due[j].ID
	})
	if len(due) > limit {
		due = due[:limit]
	}
	out := make([]webhook.Delivery, len(due))
	for i, d := range due {
		d.NextAttemptAt = leaseUntil
		out[i] = *d
		out[i].Payload = slices.Clone(d.Payload)
	}
	return out, nil
}

func (m *Mem) FinishAttempt(_ context.Context, deliveryID int64, r webhook.Result) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.wh().deliveries[deliveryID]
	if !ok {
		return nil
	}
	d.State, d.Attempts, d.LastStatus, d.LastError = r.State, d.Attempts+1, r.Status, r.Error
	if !r.NextAttemptAt.IsZero() {
		d.NextAttemptAt = r.NextAttemptAt
	}
	if r.State == webhook.StateDelivered {
		d.DeliveredAt = r.At
	}
	return nil
}

func (m *Mem) ListDeliveries(_ context.Context, webhookID int64, limit int) ([]webhook.Delivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []webhook.Delivery
	for _, d := range m.wh().deliveries {
		if d.WebhookID == webhookID {
			c := *d
			c.Payload = slices.Clone(d.Payload)
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Mem) Redeliver(_ context.Context, webhookID, deliveryID int64, now time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.wh().deliveries[deliveryID]
	if !ok || d.WebhookID != webhookID {
		return false, nil
	}
	d.State, d.NextAttemptAt, d.CreatedAt, d.LastError, d.DeliveredAt = webhook.StatePending, now, now, "", time.Time{}
	return true, nil
}

func (m *Mem) PruneDeliveries(_ context.Context, before time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.wh()
	n := 0
	for id, d := range w.deliveries {
		if d.State != webhook.StatePending && d.CreatedAt.Before(before) {
			delete(w.deliveries, id)
			n++
		}
	}
	return n, nil
}
