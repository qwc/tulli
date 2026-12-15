package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
	"codeberg.org/qwc/tulli/internal/webhook"
)

// Webhooks (spec §5.2).

var _ webhook.Store = (*Store)(nil)

func webhookRow(r sqlc.Webhook) webhook.Webhook {
	return webhook.Webhook{
		ID: r.ID, Name: r.Name, Format: webhook.Format(r.Format), URL: r.Url, Target: r.Target,
		Events: r.Events, SecretRef: r.SecretRef, Enabled: r.Enabled, Teams: nilIfEmpty(r.Teams),
		CreatedAt: ts(r.CreatedAt), UpdatedAt: ts(r.UpdatedAt),
	}
}

func nilIfEmpty(v []int64) []int64 {
	if len(v) == 0 {
		return nil
	}
	return v
}

func orNoIDs(v []int64) []int64 {
	if v == nil {
		return []int64{}
	}
	return v
}

func deliveryRow(r sqlc.WebhookDelivery) webhook.Delivery {
	d := webhook.Delivery{
		ID: r.ID, WebhookID: r.WebhookID, EventID: r.EventID.String(), EventType: r.EventType,
		Payload: r.Payload, State: r.State, Attempts: int(r.Attempts),
		NextAttemptAt: ts(r.NextAttemptAt), LastError: str(r.LastError),
		CreatedAt: ts(r.CreatedAt), DeliveredAt: ts(r.DeliveredAt),
	}
	if r.LastStatus != nil {
		d.LastStatus = int(*r.LastStatus)
	}
	return d
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

func (s *Store) ListWebhooks(ctx context.Context) ([]webhook.Webhook, error) {
	rows, err := s.q.ListWebhooks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]webhook.Webhook, len(rows))
	for i, r := range rows {
		out[i] = webhookRow(r)
	}
	return out, nil
}

func (s *Store) WebhookByID(ctx context.Context, id int64) (webhook.Webhook, bool, error) {
	r, err := s.q.WebhookByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return webhook.Webhook{}, false, nil
	}
	if err != nil {
		return webhook.Webhook{}, false, err
	}
	return webhookRow(r), true, nil
}

func (s *Store) CreateWebhook(ctx context.Context, h webhook.Webhook) (webhook.Webhook, error) {
	r, err := s.q.InsertWebhook(ctx, sqlc.InsertWebhookParams{
		Name: h.Name, Format: string(h.Format), Url: h.URL, Target: h.Target,
		Events: h.Events, SecretRef: h.SecretRef, Enabled: h.Enabled, Teams: orNoIDs(h.Teams),
	})
	if isUniqueViolation(err) {
		return webhook.Webhook{}, webhook.ErrNameTaken
	}
	if err != nil {
		return webhook.Webhook{}, err
	}
	return webhookRow(r), nil
}

func (s *Store) UpdateWebhook(ctx context.Context, h webhook.Webhook) (webhook.Webhook, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return webhook.Webhook{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	r, err := q.UpdateWebhook(ctx, sqlc.UpdateWebhookParams{
		ID: h.ID, Name: h.Name, Format: string(h.Format), Url: h.URL, Target: h.Target,
		Events: h.Events, SecretRef: h.SecretRef, Enabled: h.Enabled, Teams: orNoIDs(h.Teams),
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return webhook.Webhook{}, false, nil
	case isUniqueViolation(err):
		return webhook.Webhook{}, true, webhook.ErrNameTaken
	case err != nil:
		return webhook.Webhook{}, false, err
	}
	if !r.Enabled {
		if err := q.CancelPendingDeliveries(ctx, r.ID); err != nil {
			return webhook.Webhook{}, false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return webhook.Webhook{}, false, err
	}
	return webhookRow(r), true, nil
}

func (s *Store) DeleteWebhook(ctx context.Context, id int64) (bool, error) {
	n, err := s.q.DeleteWebhook(ctx, id)
	return n > 0, err
}

func (s *Store) EnqueueEvent(ctx context.Context, eventID, eventType string, payload []byte, aud webhook.Audience, now time.Time) (int, error) {
	var id pgtype.UUID
	if err := id.Scan(eventID); err != nil {
		return 0, err
	}
	n, err := s.q.EnqueueDeliveries(ctx, sqlc.EnqueueDeliveriesParams{
		EventID: id, EventType: eventType, Payload: payload, Now: pgTime(now), OnlyID: aud.Only,
		RepoScoped: aud.Repo, OwnerTeams: orNoIDs(aud.OwnerTeams),
	})
	return int(n), err
}

func (s *Store) ClaimDueDeliveries(ctx context.Context, now, leaseUntil time.Time, limit int) ([]webhook.Delivery, error) {
	rows, err := s.q.ClaimDueDeliveries(ctx, sqlc.ClaimDueDeliveriesParams{
		Now: pgTime(now), LeaseUntil: pgTime(leaseUntil), Lim: int32(limit),
	})
	if err != nil {
		return nil, err
	}
	out := make([]webhook.Delivery, len(rows))
	for i, r := range rows {
		out[i] = deliveryRow(r)
	}
	return out, nil
}

func (s *Store) FinishAttempt(ctx context.Context, deliveryID int64, r webhook.Result) error {
	var status *int32
	if r.Status != 0 {
		v := int32(r.Status)
		status = &v
	}
	return s.q.FinishAttempt(ctx, sqlc.FinishAttemptParams{
		ID: deliveryID, State: r.State, NextAttemptAt: pgTime(r.NextAttemptAt),
		LastStatus: status, LastError: ptr(r.Error), At: pgTime(r.At),
	})
}

func (s *Store) ListDeliveries(ctx context.Context, webhookID int64, limit int) ([]webhook.Delivery, error) {
	rows, err := s.q.ListDeliveries(ctx, sqlc.ListDeliveriesParams{WebhookID: webhookID, Limit: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]webhook.Delivery, len(rows))
	for i, r := range rows {
		out[i] = deliveryRow(r)
	}
	return out, nil
}

func (s *Store) Redeliver(ctx context.Context, webhookID, deliveryID int64, now time.Time) (bool, error) {
	n, err := s.q.Redeliver(ctx, sqlc.RedeliverParams{ID: deliveryID, WebhookID: webhookID, Now: pgTime(now)})
	return n > 0, err
}

func (s *Store) PruneDeliveries(ctx context.Context, before time.Time) (int, error) {
	n, err := s.q.PruneDeliveries(ctx, pgTime(before))
	return int(n), err
}
