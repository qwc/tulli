package store

import (
	"testing"

	"codeberg.org/qwc/tulli/internal/store/storetest"
)

var _ storetest.RefreshStore = (*Mem)(nil)

func TestMem_RefUpdatesContract(t *testing.T)        { storetest.RefUpdates(t, NewMem()) }
func TestMem_RefreshSchedulingContract(t *testing.T) { storetest.RefreshScheduling(t, NewMem()) }

var _ storetest.ScanCoverageStore = (*Mem)(nil)

func TestMem_ScanCoverageContract(t *testing.T) { storetest.ScanCoverage(t, NewMem()) }

var _ storetest.AccountStore = (*Mem)(nil)

func TestMem_AccountsContract(t *testing.T) { storetest.Accounts(t, NewMem()) }

var _ storetest.TokenStore = (*Mem)(nil)

func TestMem_TokensContract(t *testing.T) { storetest.Tokens(t, NewMem()) }

var _ storetest.WebhookStore = (*Mem)(nil)

func TestMem_WebhooksContract(t *testing.T)    { storetest.Webhooks(t, NewMem()) }
func TestMem_AIReviewsContract(t *testing.T)   { storetest.AIReviews(t, NewMem()) }
func TestMem_AIAutoWaiveContract(t *testing.T) { storetest.AIAutoWaive(t, NewMem()) }
func TestMem_RobotsContract(t *testing.T)      { storetest.Robots(t, NewMem()) }
func TestMem_TokenNoticeContract(t *testing.T) { storetest.TokenNotice(t, NewMem()) }
func TestMem_TeamsContract(t *testing.T)       { storetest.Teams(t, NewMem()) }

var _ storetest.FindingStore = (*Mem)(nil)

func TestMem_ReplaceFindingsContract(t *testing.T) { storetest.ReplaceFindings(t, NewMem()) }

var _ storetest.AckStore = (*Mem)(nil)

func TestMem_AcksContract(t *testing.T)      { storetest.Acks(t, NewMem()) }
func TestMem_OverridesContract(t *testing.T) { storetest.Overrides(t, NewMem()) }

var _ storetest.SettingStore = (*Mem)(nil)

func TestMem_SettingsContract(t *testing.T) { storetest.Settings(t, NewMem()) }

var _ storetest.OIDCStore = (*Mem)(nil)

func TestMem_OIDCProvidersContract(t *testing.T) { storetest.OIDCProviders(t, NewMem()) }
func TestMem_OIDCSignInContract(t *testing.T)    { storetest.OIDCSignIn(t, NewMem()) }
func TestMem_OIDCWindowContract(t *testing.T)    { storetest.OIDCWindow(t, NewMem()) }
func TestMem_TOTPContract(t *testing.T)          { storetest.TOTP(t, NewMem()) }

var _ storetest.WebSessionStore = (*Mem)(nil)

func TestMem_WebSessionsContract(t *testing.T)   { storetest.WebSessions(t, NewMem()) }
func TestMem_UserTombstoneContract(t *testing.T) { storetest.UserTombstone(t, NewMem()) }
