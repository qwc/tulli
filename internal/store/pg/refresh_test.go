package pg

import (
	"context"
	"testing"

	"codeberg.org/qwc/tulli/internal/store/storetest"
)

var (
	_ storetest.RefreshStore      = (*Store)(nil)
	_ storetest.ScanCoverageStore = (*Store)(nil)
	_ storetest.AccountStore      = (*Store)(nil)
	_ storetest.TokenStore        = (*Store)(nil)
	_ storetest.WebhookStore      = (*Store)(nil)
	_ storetest.FindingStore      = (*Store)(nil)
	_ storetest.AckStore          = (*Store)(nil)
	_ storetest.OverrideStore     = (*Store)(nil)
	_ storetest.SettingStore      = (*Store)(nil)
	_ storetest.OIDCStore         = (*Store)(nil)
	_ storetest.WebSessionStore   = (*Store)(nil)
)

// The staged-refresh contract (spec §8.9) against a real Postgres: the same
// checks internal/store.Mem passes, so the two cannot drift.
func TestPG_RefreshContract(t *testing.T) {
	dsn := startPG(t)
	s, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t.Run("Accounts", func(t *testing.T) { storetest.Accounts(t, s) }) // first: wants no users yet
	t.Run("Tokens", func(t *testing.T) { storetest.Tokens(t, s) })
	t.Run("RefUpdates", func(t *testing.T) { storetest.RefUpdates(t, s) })
	t.Run("RefreshScheduling", func(t *testing.T) { storetest.RefreshScheduling(t, s) })
	t.Run("ScanCoverage", func(t *testing.T) { storetest.ScanCoverage(t, s) })
	t.Run("Webhooks", func(t *testing.T) { storetest.Webhooks(t, s) })
	t.Run("ReplaceFindings", func(t *testing.T) { storetest.ReplaceFindings(t, s) })
	t.Run("Acks", func(t *testing.T) { storetest.Acks(t, s) })
	t.Run("Overrides", func(t *testing.T) { storetest.Overrides(t, s) })
	t.Run("Settings", func(t *testing.T) { storetest.Settings(t, s) })
	t.Run("OIDCProviders", func(t *testing.T) { storetest.OIDCProviders(t, s) })
	t.Run("OIDCSignIn", func(t *testing.T) { storetest.OIDCSignIn(t, s) })
	t.Run("OIDCWindow", func(t *testing.T) { storetest.OIDCWindow(t, s) })
	t.Run("TOTP", func(t *testing.T) { storetest.TOTP(t, s) })
	t.Run("AIReviews", func(t *testing.T) { storetest.AIReviews(t, s) })
	t.Run("AIAutoWaive", func(t *testing.T) { storetest.AIAutoWaive(t, s) })
	t.Run("Robots", func(t *testing.T) { storetest.Robots(t, s) })
	t.Run("TokenNotice", func(t *testing.T) { storetest.TokenNotice(t, s) })
	t.Run("Teams", func(t *testing.T) { storetest.Teams(t, s) })
	t.Run("WebSessions", func(t *testing.T) { storetest.WebSessions(t, s) })
	t.Run("UserTombstone", func(t *testing.T) { storetest.UserTombstone(t, s) })
}
