package webhook

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTokenExpiringEvent(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	exp := now.Add(10 * 24 * time.Hour)
	ev := TokenExpiringEvent(TokenExpiringData{RobotID: 7, Robot: "ci\nmain", TokenID: 3, Token: "build", ExpiresAt: exp, DaysLeft: 10}, "https://t.example", now)
	if ev.Type != TypeTokenExpiring || ev.Link != "https://t.example/robots/7" || strings.ContainsAny(ev.Title+ev.Text, "\n\r") {
		t.Fatalf("event = %+v", ev)
	}
	if !strings.Contains(ev.Text, "2026-12-25") || !strings.Contains(ev.Text, "in 10 days") {
		t.Errorf("text = %q", ev.Text)
	}
	var d TokenExpiringData
	if err := json.Unmarshal(ev.Data, &d); err != nil || d.TokenID != 3 || d.RobotID != 7 || !d.ExpiresAt.Equal(exp) {
		t.Errorf("data = %s %v", ev.Data, err)
	}
	if !slices.Contains(EventTypes, TypeTokenExpiring) {
		t.Error("token.expiring is not subscribable")
	}
}
