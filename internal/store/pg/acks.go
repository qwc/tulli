package pg

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/store/pg/sqlc"
)

func ackRow(r sqlc.SecretAck) core.Ack {
	return core.Ack{ID: r.ID, RepoID: r.RepoID, Key: r.Key, Reason: r.Reason, Actor: r.Actor, CreatedAt: ts(r.CreatedAt)}
}

// PutAck records (or re-records, with the new reason) a confirmed secret.
func (s *Store) PutAck(ctx context.Context, repoID int64, key, reason, actor string) (core.Ack, error) {
	r, err := s.q.UpsertAck(ctx, sqlc.UpsertAckParams{RepoID: repoID, Key: key, Reason: reason, Actor: actor})
	if err != nil {
		return core.Ack{}, err
	}
	return ackRow(sqlc.SecretAck(r)), nil
}

func (s *Store) ListAcks(ctx context.Context, repoID int64) ([]core.Ack, error) {
	rows, err := s.q.ListAcks(ctx, repoID)
	if err != nil {
		return nil, err
	}
	out := make([]core.Ack, len(rows))
	for i, r := range rows {
		out[i] = ackRow(r)
	}
	return out, nil
}

func (s *Store) AckByID(ctx context.Context, repoID, id int64) (core.Ack, bool, error) {
	r, err := s.q.AckByID(ctx, sqlc.AckByIDParams{RepoID: repoID, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return core.Ack{}, false, nil
	}
	if err != nil {
		return core.Ack{}, false, err
	}
	return ackRow(r), true, nil
}

func (s *Store) DeleteAck(ctx context.Context, repoID, id int64) (bool, error) {
	n, err := s.q.DeleteAck(ctx, sqlc.DeleteAckParams{RepoID: repoID, ID: id})
	return n > 0, err
}

// ConfirmedKeys lists the repo's acknowledgement keys (verdict.Store, #57).
func (s *Store) ConfirmedKeys(ctx context.Context, repoID int64) ([]string, error) {
	acks, err := s.ListAcks(ctx, repoID)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(acks))
	for i, a := range acks {
		out[i] = a.Key
	}
	return out, nil
}
