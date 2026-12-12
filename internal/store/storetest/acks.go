package storetest

import (
	"context"
	"testing"

	"codeberg.org/qwc/tulli/internal/core"
)

// AckStore is what the acknowledgement contract needs (spec §6.6, triage).
type AckStore interface {
	UpsertRepo(ctx context.Context, upstreamURL, mirrorPath string) (int64, error)
	PutAck(ctx context.Context, repoID int64, key, reason, actor string) (core.Ack, error)
	ListAcks(ctx context.Context, repoID int64) ([]core.Ack, error)
	AckByID(ctx context.Context, repoID, id int64) (core.Ack, bool, error)
	DeleteAck(ctx context.Context, repoID, id int64) (bool, error)
}

// Acks: CRUD by stable ID, one per (repo, key), scoped to its repo.
func Acks(t *testing.T, s AckStore) {
	ctx := context.Background()
	a, _ := s.UpsertRepo(ctx, "https://h/acks/a", "/m/acks-a.git")
	b, _ := s.UpsertRepo(ctx, "https://h/acks/b", "/m/acks-b.git")
	ack, err := s.PutAck(ctx, a, "leak:0123456789abcdef0123456789abcdef", "rotated", "ann")
	if err != nil || ack.ID == 0 || ack.RepoID != a || ack.Reason != "rotated" || ack.Actor != "ann" || ack.CreatedAt.IsZero() {
		t.Fatalf("PutAck = %+v, %v", ack, err)
	}
	again, err := s.PutAck(ctx, a, ack.Key, "rotated twice", "bob")
	if err != nil || again.ID != ack.ID || again.Reason != "rotated twice" || again.Actor != "bob" {
		t.Errorf("second PutAck = %+v, %v; want the same ID with the new reason", again, err)
	}
	s.PutAck(ctx, b, ack.Key, "other repo", "ann")
	if l, _ := s.ListAcks(ctx, a); len(l) != 1 || l[0].Reason != "rotated twice" {
		t.Errorf("ListAcks(a) = %+v", l)
	}
	if got, ok, err := s.AckByID(ctx, a, ack.ID); err != nil || !ok || got.Key != ack.Key {
		t.Errorf("AckByID = %+v %v %v", got, ok, err)
	}
	if _, ok, _ := s.AckByID(ctx, b, ack.ID); ok {
		t.Error("AckByID found an ack under another repo")
	}
	if ok, _ := s.DeleteAck(ctx, b, ack.ID); ok {
		t.Error("DeleteAck deleted through another repo")
	}
	if ok, err := s.DeleteAck(ctx, a, ack.ID); err != nil || !ok {
		t.Fatalf("DeleteAck = %v %v", ok, err)
	}
	if ok, _ := s.DeleteAck(ctx, a, ack.ID); ok {
		t.Error("DeleteAck twice reported a delete")
	}
	if _, ok, _ := s.AckByID(ctx, a, ack.ID); ok {
		t.Error("ack still there after delete")
	}
	if l, _ := s.ListAcks(ctx, b); len(l) != 1 {
		t.Errorf("repo b's ack lost: %+v", l)
	}
}
