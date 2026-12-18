// Package web is tulli's human-facing surface (stage 6b): a JSON API — driven by
// the browser UI and by tullictl — for reading state (repos, verdicts, findings)
// and writing human intents (manual blocks, overrides) and identities (users,
// tokens, keys). It is the single writer of human decisions (IMPLEMENTATION §4):
// it only touches the database (desired state); the reconciler in the git-serving
// process applies those decisions to disk. So it runs on its own port, off the
// public git surface, and here as a goroutine that could later split into its own
// executable against the same DB without a rewrite.
//
// Authentication is by bearer token (auth.Authenticator) plus a bootstrap admin
// token from config, which mints the first real users. Authorization is the
// minimal role model from stage 6a — viewer reads, reviewer writes intents, admin
// manages identities. LDAP/OIDC and cookie sessions join this via the same auth
// seam later (stage 6b-ui / 6e); passwords are intentionally skipped.
package web

import (
	"cmp"
	"codeberg.org/qwc/tulli/internal/aireview"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/mail"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/retention"
	"codeberg.org/qwc/tulli/internal/secretref"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/totp"
	"codeberg.org/qwc/tulli/internal/verdict"
	"codeberg.org/qwc/tulli/internal/webhook"
)

// sessionTTL is how long a browser session cookie stays valid. Role/kind are
// re-resolved every request regardless, so this only bounds re-login frequency.
const sessionTTL = 12 * time.Hour

// Store is the persistence surface the web API needs: reads for the views and
// intent/identity writes. Every method already exists on internal/store.Mem and
// internal/store/pg — the web composes existing seams, adding none.
type Store interface {
	ListRepos(ctx context.Context) ([]core.RepoInfo, error)
	RepoByID(ctx context.Context, id int64) (core.RepoInfo, bool, error)
	ResolveVerdict(ctx context.Context, repoID int64) (core.Verdict, error)
	AffectedRefs(ctx context.Context, repoID int64) ([]string, error)
	FindingsForRef(ctx context.Context, repoID int64, ref string) ([]verdict.Finding, error)
	// OverridesForRepo backs the "waived" annotation on findings (#21).
	OverridesForRepo(ctx context.Context, repoID int64) ([]core.Override, error)
	// Secret acknowledgements (spec §6.6, triage).
	PutAck(ctx context.Context, repoID int64, key, reason, actor string) (core.Ack, error)
	ListAcks(ctx context.Context, repoID int64) ([]core.Ack, error)
	AckByID(ctx context.Context, repoID, id int64) (core.Ack, bool, error)
	DeleteAck(ctx context.Context, repoID, id int64) (bool, error)
	InsertManualBlock(ctx context.Context, repoID int64, ref string, active bool, reason, actor string) error
	PutOverride(ctx context.Context, repoID int64, ref, fingerprint, reason, actor string) (core.Override, error)
	OverrideByID(ctx context.Context, repoID, id int64) (core.Override, bool, error)
	DeleteOverride(ctx context.Context, repoID, id int64) (bool, error)
	// MarkRepoDeleted records removal intent (#24); the reconciler prunes.
	MarkRepoDeleted(ctx context.Context, repoID int64) error
	InsertUser(ctx context.Context, name string, role auth.Role, kind auth.Kind) (int64, error)
	InsertToken(ctx context.Context, userID int64, tokenHash string) error
	InsertSSHKey(ctx context.Context, userID int64, fingerprint, pubkey string) error
	// UserByID re-resolves the session principal each request (revocation).
	UserByID(ctx context.Context, userID int64) (auth.Identity, bool, error)
	// SetSecurityOfficer sets the flag that allows fetch lookups (§5.9).
	SetSecurityOfficer(ctx context.Context, userID int64, on bool) (bool, error)
	// LookupFetches reads fetch records by repo and/or person (§5.9).
	LookupFetches(ctx context.Context, q core.FetchQuery) ([]core.FetchedCommit, error)
	// ListUsers backs the admin users view.
	ListUsers(ctx context.Context) ([]auth.Identity, error)
	// VulnMatchesForRepo backs the CVE section of the repo page.
	VulnMatchesForRepo(ctx context.Context, repoID int64) ([]core.VulnMatch, error)
	// OwnCVEChecks is what the last own-CVE check looked at (§8.10).
	OwnCVEChecks(ctx context.Context, repoID int64) ([]core.OwnCheck, error)
	// Triage (§6d).
	ListPendingTriage(ctx context.Context) ([]core.TriageItem, error)
	TriageByID(ctx context.Context, triageID int64) (repoID int64, ref, sourceID string, ok bool, err error)
	SetTriageStatus(ctx context.Context, triageID int64, status, reviewer, note string) error
	// Staged refresh (§8.9, #22), see refresh.go.
	RefreshStore
	// Accounts (§5.1), see accounts.go.
	auth.AccountStore
	// Scoped tokens (§5.1), see tokens.go.
	auth.TokenStore
	// Managed objects (§5.10), see managed.go.
	ManagedStore
	// Webhooks (§5.2), see webhooks.go.
	webhook.Store
	// Sign-in providers (§5.4), see oidc_providers.go.
	oidc.Store
	// Signing in through them (§5.4), see oidc_login.go.
	oidc.AccountStore
	// The sign-in window (§5.4): banner and Account/Tokens notice.
	oidc.WindowStore
	// TOTP second factor (§5.5), see totp.go.
	totp.Store
	// Robot users (§5.6), see robots.go.
	auth.RobotStore
	// Teams and repo rules (§5.7), see scope.go and teams.go.
	access.Store
	// Browser sessions (§5.1, #7), see websessions.go.
	auth.WebSessionStore
}

type Server struct {
	store         Store
	routes        []string                                            // the patterns Handler registered (the OpenAPI route test)
	fetchPurge    func(ctx context.Context) (retention.Result, error) // nil = POST /api/v1/fetches/purge unavailable
	fetchLookup   *FetchLookup                                        // nil = no lookup (spec §5.9)
	authr         auth.Authenticator
	adminToken    string // bootstrap admin bearer token (empty = no bootstrap admin)
	sessions      *sessions
	secureCookies bool
	tmpl          map[string]*template.Template
	log           *slog.Logger
	cooldown      time.Duration     // global refresh cooldown, for display (0 = DefaultCooldown)
	settings      settings.Provider // public URLs + host list for /setup (nil = none configured)
	passwords     auth.Chain        // password sign-in providers, in order (local first)
	limiter       *loginLimiter
	trustProxy    bool           // take the client IP from X-Forwarded-For (behind a reverse proxy)
	mailer        mail.Sender    // nil = no mail; links are copied by hand
	webhooks      WebhookTester  // nil = webhooks can't be tested from here
	aiStore       aireview.Store // nil = AI pre-review off (§6.8)
	aiWorker      AIReviewer
	aiWaive       aireview.WaiveStore // nil = auto-waive rules not available (§6.8 stage 2b)
	oidcSecrets   secretref.Resolver  // resolves provider secret_refs
	oidcRP        *oidcRP             // discovery cache + HTTP client for sign-in
	production    bool                // TULLI_ENV=production: providers need public_web_url
	rescanner     Rescanner           // nil = no rescans (#59)
	totpBox       *totp.Box           // nil = TOTP cannot be set up (§5.5)
	pending       *sessions           // the pending second-step cookie (§5.5)
	now           func() time.Time    // TOTP clock (nil = time.Now; WithClock)
	// defaultBranch reads a mirror's HEAD branch for the ref categories
	// (spec §6.6); nil or an error = unknown (main/master count as default).
	defaultBranch func(ctx context.Context, mirrorPath string) (string, error)
}

// WithDefaultBranch sets how the ref categories learn a mirror's default
// branch (main passes internal/git.DefaultBranch).
func (s *Server) WithDefaultBranch(f func(ctx context.Context, mirrorPath string) (string, error)) *Server {
	s.defaultBranch = f
	return s
}

func (s *Server) defaultRef(ctx context.Context, mirrorPath string) string {
	if s.defaultBranch == nil || mirrorPath == "" {
		return ""
	}
	ref, err := s.defaultBranch(ctx, mirrorPath)
	if err != nil || !strings.HasPrefix(ref, "refs/heads/") {
		return ""
	}
	return ref
}

// New builds the web server. sessionSecret signs browser session cookies (a
// random per-process secret means sessions do not survive restart / are not
// shared across replicas — set it in prod). secureCookies marks the session
// cookie Secure (set true behind TLS; false for the plain-HTTP prototype).
func New(store Store, authr auth.Authenticator, adminToken string, sessionSecret []byte, secureCookies bool, log *slog.Logger) *Server {
	return &Server{
		store:         store,
		authr:         authr,
		adminToken:    adminToken,
		sessions:      newSessions(sessionSecret, sessionTTL),
		pending:       newSessions(pendingSecret(sessionSecret), pendingTTL),
		secureCookies: secureCookies,
		tmpl:          parseTemplates(),
		log:           log,
		passwords:     auth.Chain{auth.Local{Store: store}},
		limiter:       newLoginLimiter(),
		oidcSecrets:   secretref.Resolver{EnvPrefix: oidc.SecretEnvPrefix},
		oidcRP:        &oidcRP{client: &http.Client{Timeout: 15 * time.Second}},
	}
}

// WithPasswordProviders replaces the sign-in chain (main adds LDAP after the
// local provider). Returns the server for chaining.
func (s *Server) WithPasswordProviders(c auth.Chain) *Server {
	s.passwords = c
	return s
}

// WithMailer enables mail (set-password links, the admin test mail).
func (s *Server) WithMailer(m mail.Sender) *Server {
	s.mailer = m
	return s
}

// WithTrustProxy makes the login rate limit and the audit log use the client
// address a reverse proxy appended to X-Forwarded-For. Only enable it when
// every request comes through that proxy.
func (s *Server) WithTrustProxy(on bool) *Server {
	s.trustProxy = on
	return s
}

func (s *Server) Handler() http.Handler {
	mux := &routeMux{ServeMux: http.NewServeMux()}
	defer func() { s.routes = mux.patterns }()
	mux.HandleFunc("GET /api/v1/openapi.json", serveOpenAPI) // no auth: it holds no data
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})

	// JSON API (tullictl + programmatic clients) — bearer-token auth.
	mux.HandleFunc("GET /api/v1/repos", s.guard(auth.RoleViewer, s.listRepos))
	mux.HandleFunc("GET /api/v1/repos/{id}", s.guard(auth.RoleViewer, s.getRepo))
	mux.HandleFunc("POST /api/v1/repos/{id}/block", s.guardRepo(s.blockRef))
	mux.HandleFunc("POST /api/v1/repos/{id}/unblock", s.guardRepo(s.unblockRef))
	mux.HandleFunc("POST /api/v1/repos/{id}/overrides", s.guardRepo(s.addOverride))
	mux.HandleFunc("GET /api/v1/repos/{id}/overrides", s.guard(auth.RoleViewer, s.apiListOverrides))
	mux.HandleFunc("GET /api/v1/repos/{id}/overrides/{override}", s.guard(auth.RoleViewer, s.apiGetOverride))
	mux.HandleFunc("DELETE /api/v1/repos/{id}/overrides/{override}", s.guardRepo(s.apiDeleteOverride))
	mux.HandleFunc("DELETE /api/v1/repos/{id}", s.guard(auth.RoleAdmin, s.deleteRepo))
	mux.HandleFunc("POST /api/v1/repos/{id}/refresh", s.guardRepo(s.apiRefresh))
	mux.HandleFunc("POST /api/v1/repos/{id}/rescan", s.guardRepo(s.apiRescan))
	mux.HandleFunc("GET /api/v1/repos/{id}/acks", s.guard(auth.RoleViewer, s.apiListAcks))
	mux.HandleFunc("POST /api/v1/repos/{id}/acks", s.guardRepo(s.apiPutAck))
	mux.HandleFunc("GET /api/v1/repos/{id}/acks/{ack}", s.guard(auth.RoleViewer, s.apiGetAck))
	mux.HandleFunc("DELETE /api/v1/repos/{id}/acks/{ack}", s.guardRepo(s.apiDeleteAck))
	mux.HandleFunc("GET /api/v1/triage", s.guardTriage(s.apiTriage))
	mux.HandleFunc("POST /api/v1/triage/ai-summary", s.guardTriage(s.apiTriageAISummary))
	mux.HandleFunc("POST /api/v1/triage/{id}", s.guardTriage(s.apiTriageDecide))
	mux.HandleFunc("POST /api/v1/triage/bulk", s.guardTriage(s.apiTriageBulk))
	mux.HandleFunc("POST /api/v1/repos/{id}/updates/{uid}/{action}", s.guardRepo(s.apiUpdateDecision))
	mux.HandleFunc("PUT /api/v1/repos/{id}/cooldown", s.guard(auth.RoleAdmin, s.apiCooldown))
	mux.HandleFunc("POST /api/v1/fetches/purge", s.guard(auth.RoleAdmin, s.apiFetchPurge))
	// Admins and security officers, checked inside (spec §5.9).
	mux.HandleFunc("GET /api/v1/fetches", s.guard(auth.RoleViewer, s.apiFetches))
	mux.HandleFunc("GET /api/v1/account/fetches", s.guard(auth.RoleViewer, s.apiAccountFetches))
	mux.HandleFunc("POST /api/v1/users", s.guard(auth.RoleAdmin, s.createUser))
	mux.HandleFunc("GET /api/v1/users", s.guard(auth.RoleAdmin, s.apiUsersList))
	mux.HandleFunc("GET /api/v1/users/{id}", s.guard(auth.RoleAdmin, s.apiUserGet))
	mux.HandleFunc("PUT /api/v1/users/{id}", s.guard(auth.RoleAdmin, s.apiUserPut))
	mux.HandleFunc("DELETE /api/v1/users/{id}", s.guard(auth.RoleAdmin, s.apiUserDelete))
	mux.HandleFunc("GET /api/v1/users/{id}/keys", s.guard(auth.RoleAdmin, s.apiUserKeys))
	mux.HandleFunc("DELETE /api/v1/users/{id}/keys/{kid}", s.guard(auth.RoleAdmin, s.apiUserKeyDelete))
	mux.HandleFunc("GET /api/v1/tokens", s.guard(auth.RoleViewer, s.apiTokensList(false)))
	mux.HandleFunc("POST /api/v1/tokens", s.guard(auth.RoleViewer, s.apiTokensCreate(false)))
	mux.HandleFunc("GET /api/v1/tokens/{tid}", s.guard(auth.RoleViewer, s.apiTokenGet(false)))
	mux.HandleFunc("DELETE /api/v1/tokens/{tid}", s.guard(auth.RoleViewer, s.apiTokensRevoke(false)))
	mux.HandleFunc("GET /api/v1/users/{id}/tokens", s.guard(auth.RoleAdmin, s.apiTokensList(true)))
	mux.HandleFunc("POST /api/v1/users/{id}/tokens", s.guard(auth.RoleAdmin, s.apiTokensCreate(true)))
	mux.HandleFunc("GET /api/v1/users/{id}/tokens/{tid}", s.guard(auth.RoleAdmin, s.apiTokenGet(true)))
	mux.HandleFunc("DELETE /api/v1/users/{id}/tokens/{tid}", s.guard(auth.RoleAdmin, s.apiTokensRevoke(true)))
	mux.HandleFunc("POST /api/v1/users/{id}/keys", s.guard(auth.RoleAdmin, s.addKey))
	mux.HandleFunc("GET /api/v1/teams", s.guard(auth.RoleAdmin, s.apiTeamsList))
	mux.HandleFunc("POST /api/v1/teams", s.guard(auth.RoleAdmin, s.apiTeamCreate))
	mux.HandleFunc("GET /api/v1/teams/{id}", s.guard(auth.RoleAdmin, s.apiTeamGet))
	mux.HandleFunc("PUT /api/v1/teams/{id}", s.guard(auth.RoleAdmin, s.apiTeamPut))
	mux.HandleFunc("DELETE /api/v1/teams/{id}", s.guard(auth.RoleAdmin, s.apiTeamDelete))
	mux.HandleFunc("GET /api/v1/repo-rules", s.guard(auth.RoleAdmin, s.apiRulesList))
	mux.HandleFunc("POST /api/v1/repo-rules", s.guard(auth.RoleAdmin, s.apiRuleCreate))
	mux.HandleFunc("GET /api/v1/repo-rules/{id}", s.guard(auth.RoleAdmin, s.apiRuleGet))
	mux.HandleFunc("PUT /api/v1/repo-rules/{id}", s.guard(auth.RoleAdmin, s.apiRulePut))
	mux.HandleFunc("DELETE /api/v1/repo-rules/{id}", s.guard(auth.RoleAdmin, s.apiRuleDelete))
	mux.HandleFunc("GET /api/v1/robots", s.guard(auth.RoleAdmin, s.apiRobotsList))
	mux.HandleFunc("POST /api/v1/robots", s.guard(auth.RoleAdmin, s.apiRobotCreate))
	mux.HandleFunc("GET /api/v1/robots/{id}", s.guard(auth.RoleAdmin, s.apiRobotGet))
	mux.HandleFunc("PUT /api/v1/robots/{id}", s.guard(auth.RoleAdmin, s.apiRobotPut))
	mux.HandleFunc("DELETE /api/v1/robots/{id}", s.guard(auth.RoleAdmin, s.apiRobotDelete))
	mux.HandleFunc("GET /api/v1/robots/{id}/tokens", s.guard(auth.RoleAdmin, s.apiRobotTokens))
	mux.HandleFunc("POST /api/v1/robots/{id}/tokens", s.guard(auth.RoleAdmin, s.apiRobotTokenCreate))
	mux.HandleFunc("GET /api/v1/robots/{id}/tokens/{tid}", s.guard(auth.RoleAdmin, s.apiRobotTokenGet))
	mux.HandleFunc("DELETE /api/v1/robots/{id}/tokens/{tid}", s.guard(auth.RoleAdmin, s.apiRobotTokenRevoke))
	mux.HandleFunc("POST /api/v1/robots/{id}/tokens/{tid}/rotate", s.guard(auth.RoleAdmin, s.apiRobotTokenRotate))
	mux.HandleFunc("GET /api/v1/robots/{id}/keys", s.guard(auth.RoleAdmin, s.apiRobotKeys))
	mux.HandleFunc("POST /api/v1/robots/{id}/keys", s.guard(auth.RoleAdmin, s.apiRobotKeyAdd))
	mux.HandleFunc("GET /api/v1/robots/{id}/keys/{kid}", s.guard(auth.RoleAdmin, s.apiRobotKeyGet))
	mux.HandleFunc("DELETE /api/v1/robots/{id}/keys/{kid}", s.guard(auth.RoleAdmin, s.apiRobotKeyDelete))
	mux.HandleFunc("POST /api/v1/users/{id}/password-link", s.guard(auth.RoleAdmin, s.apiPasswordLink))
	mux.HandleFunc("POST /api/v1/users/{id}/disable", s.guard(auth.RoleAdmin, s.apiSetDisabled(true)))
	mux.HandleFunc("POST /api/v1/users/{id}/enable", s.guard(auth.RoleAdmin, s.apiSetDisabled(false)))
	mux.HandleFunc("GET /api/v1/users/{id}/sso-link", s.guard(auth.RoleAdmin, s.apiGetSSOLink))
	mux.HandleFunc("PUT /api/v1/users/{id}/sso-link", s.guard(auth.RoleAdmin, s.apiPutSSOLink))
	mux.HandleFunc("DELETE /api/v1/users/{id}/sso-link", s.guard(auth.RoleAdmin, s.apiDeleteSSOLink))
	mux.HandleFunc("GET /api/v1/sessions", s.guard(auth.RoleViewer, s.apiSessions(false)))
	mux.HandleFunc("DELETE /api/v1/sessions/{sid}", s.guard(auth.RoleViewer, s.apiSessionDelete(false)))
	mux.HandleFunc("GET /api/v1/users/{id}/sessions", s.guard(auth.RoleAdmin, s.apiSessions(true)))
	mux.HandleFunc("DELETE /api/v1/users/{id}/sessions", s.guard(auth.RoleAdmin, s.apiSessionsDeleteAll))
	mux.HandleFunc("DELETE /api/v1/users/{id}/sessions/{sid}", s.guard(auth.RoleAdmin, s.apiSessionDelete(true)))
	mux.HandleFunc("GET /api/v1/users/{id}/totp", s.guard(auth.RoleAdmin, s.apiGetTOTP))
	mux.HandleFunc("DELETE /api/v1/users/{id}/totp", s.guard(auth.RoleAdmin, s.apiDeleteTOTP))
	mux.HandleFunc("GET /api/v1/settings", s.guard(auth.RoleAdmin, s.apiSettingsList))
	mux.HandleFunc("GET /api/v1/settings/{key}", s.guard(auth.RoleAdmin, s.apiSettingGet))
	mux.HandleFunc("PUT /api/v1/settings/{key}", s.guard(auth.RoleAdmin, s.apiSettingPut))
	mux.HandleFunc("DELETE /api/v1/settings/{key}", s.guard(auth.RoleAdmin, s.apiSettingDelete))
	mux.HandleFunc("POST /api/v1/managed/{kind}/{key}/release", s.guard(auth.RoleAdmin, s.apiRelease))
	mux.HandleFunc("GET /api/v1/oidc-providers", s.guard(auth.RoleAdmin, s.apiOIDCProvidersList))
	mux.HandleFunc("POST /api/v1/oidc-providers", s.guard(auth.RoleAdmin, s.apiOIDCProviderCreate))
	mux.HandleFunc("GET /api/v1/oidc-providers/{id}", s.guard(auth.RoleAdmin, s.apiOIDCProviderGet))
	mux.HandleFunc("PUT /api/v1/oidc-providers/{id}", s.guard(auth.RoleAdmin, s.apiOIDCProviderPut))
	mux.HandleFunc("DELETE /api/v1/oidc-providers/{id}", s.guard(auth.RoleAdmin, s.apiOIDCProviderDelete))
	mux.HandleFunc("GET /api/v1/ai-reviewers", s.guard(auth.RoleAdmin, s.apiAIReviewersList))
	mux.HandleFunc("POST /api/v1/ai-reviewers", s.guard(auth.RoleAdmin, s.apiAIReviewerCreate))
	mux.HandleFunc("GET /api/v1/ai-reviewers/{id}", s.guard(auth.RoleAdmin, s.apiAIReviewerGet))
	mux.HandleFunc("PUT /api/v1/ai-reviewers/{id}", s.guard(auth.RoleAdmin, s.apiAIReviewerPut))
	mux.HandleFunc("DELETE /api/v1/ai-reviewers/{id}", s.guard(auth.RoleAdmin, s.apiAIReviewerDelete))
	mux.HandleFunc("POST /api/v1/ai-reviewers/{id}/test", s.guard(auth.RoleAdmin, s.apiAIReviewerTest))
	mux.HandleFunc("GET /api/v1/ai-waive-rules", s.guard(auth.RoleAdmin, s.apiAIWaiveRulesList))
	mux.HandleFunc("POST /api/v1/ai-waive-rules", s.guard(auth.RoleAdmin, s.apiAIWaiveRuleCreate))
	mux.HandleFunc("GET /api/v1/ai-waive-rules/{id}", s.guard(auth.RoleAdmin, s.apiAIWaiveRuleGet))
	mux.HandleFunc("PUT /api/v1/ai-waive-rules/{id}", s.guard(auth.RoleAdmin, s.apiAIWaiveRulePut))
	mux.HandleFunc("DELETE /api/v1/ai-waive-rules/{id}", s.guard(auth.RoleAdmin, s.apiAIWaiveRuleDelete))
	mux.HandleFunc("GET /api/v1/ai-auto-waivers", s.guard(auth.RoleViewer, s.apiAIAutoWaivers))
	mux.HandleFunc("GET /api/v1/repos/{id}/ai-reviews", s.guard(auth.RoleViewer, s.apiAIReviewsList))
	mux.HandleFunc("POST /api/v1/repos/{id}/ai-reviews", s.guardRepo(s.apiAIReviewRequest))
	mux.HandleFunc("GET /api/v1/webhooks", s.guard(auth.RoleAdmin, s.apiWebhooksList))
	mux.HandleFunc("POST /api/v1/webhooks", s.guard(auth.RoleAdmin, s.apiWebhookCreate))
	mux.HandleFunc("GET /api/v1/webhooks/{id}", s.guard(auth.RoleAdmin, s.apiWebhookGet))
	mux.HandleFunc("PUT /api/v1/webhooks/{id}", s.guard(auth.RoleAdmin, s.apiWebhookPut))
	mux.HandleFunc("DELETE /api/v1/webhooks/{id}", s.guard(auth.RoleAdmin, s.apiWebhookDelete))
	mux.HandleFunc("POST /api/v1/webhooks/{id}/test", s.guard(auth.RoleAdmin, s.apiWebhookTest))
	mux.HandleFunc("GET /api/v1/webhooks/{id}/deliveries", s.guard(auth.RoleAdmin, s.apiWebhookDeliveries))
	mux.HandleFunc("POST /api/v1/webhooks/{id}/deliveries/{did}/redeliver", s.guard(auth.RoleAdmin, s.apiWebhookRedeliver))

	// Browser UI (6b-ui) — session-cookie auth, server-rendered html/template.
	mux.HandleFunc("GET /login", s.getLogin)
	mux.HandleFunc("POST /login", s.postLogin)
	mux.HandleFunc("GET /login/totp", s.getLoginTOTP)
	mux.HandleFunc("POST /login/totp", s.postLoginTOTP)
	mux.HandleFunc("GET /login/totp/setup", s.getLoginTOTPSetup)
	mux.HandleFunc("POST /login/totp/setup", s.postLoginTOTPSetup)
	mux.HandleFunc("GET /login/oidc/{slug}", s.getOIDCStart)
	mux.HandleFunc("GET /login/oidc/{slug}/callback", s.getOIDCCallback)
	mux.HandleFunc("POST /logout", s.postLogout)
	mux.HandleFunc("GET /{$}", s.guardHTML(auth.RoleViewer, s.reposPage))
	mux.HandleFunc("GET /repos/{id}", s.guardHTML(auth.RoleViewer, s.repoPage))
	mux.HandleFunc("POST /repos/{id}/block", s.guardRepoHTML(s.htmlBlock))
	mux.HandleFunc("POST /repos/{id}/unblock", s.guardRepoHTML(s.htmlUnblock))
	mux.HandleFunc("POST /repos/{id}/overrides", s.guardRepoHTML(s.htmlOverride))
	mux.HandleFunc("POST /repos/{id}/overrides/{override}/delete", s.guardRepoHTML(s.unlessManaged(kindOverride, "override", s.htmlDeleteOverride)))
	mux.HandleFunc("POST /repos/{id}/delete", s.guardHTML(auth.RoleAdmin, s.htmlDelete))
	mux.HandleFunc("POST /repos/{id}/refresh", s.guardRepoHTML(s.htmlRefresh))
	mux.HandleFunc("POST /repos/{id}/rescan", s.guardRepoHTML(s.htmlRescan))
	mux.HandleFunc("POST /repos/{id}/acks", s.guardRepoHTML(s.htmlPutAck))
	mux.HandleFunc("POST /repos/{id}/ai-reviews", s.guardRepoHTML(s.htmlAIReviewRequest))
	mux.HandleFunc("POST /repos/{id}/acks/{ack}/delete", s.guardRepoHTML(s.htmlDeleteAck))
	mux.HandleFunc("POST /repos/{id}/updates/{uid}/{action}", s.guardRepoHTML(s.htmlUpdateDecision))
	mux.HandleFunc("POST /repos/{id}/cooldown", s.guardHTML(auth.RoleAdmin, s.htmlCooldown))
	mux.HandleFunc("GET /setup", s.guardHTML(auth.RoleViewer, s.setupPage))
	mux.HandleFunc("GET /setup/tulli.gitconfig", s.guardGitConfig(s.setupDownload))
	mux.HandleFunc("POST /setup/token", s.guardHTML(auth.RoleViewer, s.setupToken))
	mux.HandleFunc("GET /account", s.guardHTML(auth.RoleViewer, s.accountPage))
	mux.HandleFunc("POST /account/password", s.guardHTML(auth.RoleViewer, s.accountChangePassword))
	mux.HandleFunc("POST /account/signout-all", s.guardHTML(auth.RoleViewer, s.accountSignOutAll))
	mux.HandleFunc("POST /account/sessions/{sid}/revoke", s.guardHTML(auth.RoleViewer, s.accountSessionRevoke))
	mux.HandleFunc("GET /account/totp", s.guardHTML(auth.RoleViewer, s.totpSetupPage))
	mux.HandleFunc("POST /account/totp", s.guardHTML(auth.RoleViewer, s.totpSetupConfirm))
	mux.HandleFunc("POST /account/totp/recovery-codes", s.guardHTML(auth.RoleViewer, s.totpNewCodes))
	mux.HandleFunc("POST /account/totp/disable", s.guardHTML(auth.RoleViewer, s.totpDisable))
	mux.HandleFunc("POST /account/test-mail", s.guardHTML(auth.RoleAdmin, s.accountTestMail))
	mux.HandleFunc("GET /set-password", s.getSetPassword)
	mux.HandleFunc("POST /set-password", s.postSetPassword)
	mux.HandleFunc("POST /account/keys", s.guardHTML(auth.RoleViewer, s.accountAddKey))
	mux.HandleFunc("GET /triage", s.guardTriageHTML(s.triagePage))
	mux.HandleFunc("POST /triage/ai-summary", s.guardTriageHTML(s.htmlTriageAISummary))
	mux.HandleFunc("POST /triage/{id}", s.guardTriageHTML(s.triageDecide))
	mux.HandleFunc("POST /triage/bulk", s.guardTriageHTML(s.htmlTriageBulk))
	mux.HandleFunc("GET /admin", s.guardHTML(auth.RoleAdmin, s.adminPage))
	mux.HandleFunc("GET /fetches", s.guardHTML(auth.RoleViewer, s.fetchesPage))
	mux.HandleFunc("POST /fetches", s.guardHTML(auth.RoleViewer, s.fetchesLookup))
	mux.HandleFunc("GET /users", s.guardHTML(auth.RoleAdmin, s.usersPage))
	mux.HandleFunc("POST /users", s.guardHTML(auth.RoleAdmin, s.usersCreate))
	mux.HandleFunc("GET /users/{id}/tokens", s.guardHTML(auth.RoleAdmin, s.tokensPage(true)))
	mux.HandleFunc("POST /users/{id}/tokens", s.guardHTML(auth.RoleAdmin, s.tokensCreate(true)))
	mux.HandleFunc("POST /users/{id}/tokens/{tid}/revoke", s.guardHTML(auth.RoleAdmin, s.tokensRevoke(true)))
	mux.HandleFunc("GET /account/tokens", s.guardHTML(auth.RoleViewer, s.tokensPage(false)))
	mux.HandleFunc("POST /account/tokens", s.guardHTML(auth.RoleViewer, s.tokensCreate(false)))
	mux.HandleFunc("POST /account/tokens/{tid}/revoke", s.guardHTML(auth.RoleViewer, s.tokensRevoke(false)))
	mux.HandleFunc("POST /users/{id}/keys", s.guardHTML(auth.RoleAdmin, s.usersAddKey))
	mux.HandleFunc("POST /users/{id}/profile", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.usersUpdateProfile)))
	mux.HandleFunc("POST /users/{id}/password-link", s.guardHTML(auth.RoleAdmin, s.usersPasswordLink))
	mux.HandleFunc("POST /users/{id}/disable", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.usersSetDisabled(true))))
	mux.HandleFunc("POST /users/{id}/delete", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.usersDelete)))
	mux.HandleFunc("POST /users/{id}/security-officer", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.usersSecurityOfficer)))
	mux.HandleFunc("POST /users/{id}/enable", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.usersSetDisabled(false))))
	mux.HandleFunc("POST /users/{id}/sso-link", s.guardHTML(auth.RoleAdmin, s.usersSSOLink))
	mux.HandleFunc("POST /users/{id}/sso-link/cancel", s.guardHTML(auth.RoleAdmin, s.usersSSOLinkCancel))
	mux.HandleFunc("POST /users/{id}/totp/reset", s.guardHTML(auth.RoleAdmin, s.usersResetTOTP))
	mux.HandleFunc("POST /users/{id}/sessions/revoke", s.guardHTML(auth.RoleAdmin, s.usersSessionsRevoke))
	mux.HandleFunc("GET /teams", s.guardHTML(auth.RoleAdmin, s.teamsPage))
	mux.HandleFunc("POST /teams", s.guardHTML(auth.RoleAdmin, s.teamsCreate))
	mux.HandleFunc("GET /teams/{id}", s.guardHTML(auth.RoleAdmin, s.teamPage))
	mux.HandleFunc("POST /teams/{id}", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindTeam, "id", s.teamUpdate)))
	mux.HandleFunc("POST /teams/{id}/delete", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindTeam, "id", s.teamDelete)))
	mux.HandleFunc("POST /teams/{id}/rules", s.guardHTML(auth.RoleAdmin, s.teamRuleCreate))
	mux.HandleFunc("POST /teams/{id}/rules/{rid}/delete", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindRepoRule, "rid", s.teamRuleDelete)))
	mux.HandleFunc("GET /robots", s.guardHTML(auth.RoleAdmin, s.robotsPage))
	mux.HandleFunc("POST /robots", s.guardHTML(auth.RoleAdmin, s.robotsCreate))
	mux.HandleFunc("GET /robots/{id}", s.guardHTML(auth.RoleAdmin, s.robotPage))
	mux.HandleFunc("POST /robots/{id}", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.robotUpdate)))
	mux.HandleFunc("POST /robots/{id}/disable", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.robotSetDisabled(true))))
	mux.HandleFunc("POST /robots/{id}/enable", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.robotSetDisabled(false))))
	mux.HandleFunc("POST /robots/{id}/delete", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.robotDelete)))
	mux.HandleFunc("POST /robots/{id}/tokens", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.robotTokenCreate)))
	mux.HandleFunc("POST /robots/{id}/tokens/{tid}/rotate", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.robotTokenRotate)))
	mux.HandleFunc("POST /robots/{id}/tokens/{tid}/revoke", s.guardHTML(auth.RoleAdmin, s.robotTokenRevoke))
	mux.HandleFunc("POST /robots/{id}/keys", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.robotKeyAdd)))
	mux.HandleFunc("POST /robots/{id}/keys/{kid}/delete", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindUser, "id", s.robotKeyDelete)))
	mux.HandleFunc("GET /settings", s.guardHTML(auth.RoleAdmin, s.settingsPage))
	mux.HandleFunc("POST /settings/{key}", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindSetting, "key", s.settingUpdate)))
	mux.HandleFunc("POST /managed/{kind}/{key}/release", s.guardHTML(auth.RoleAdmin, s.htmlRelease))
	mux.HandleFunc("POST /settings/{key}/reset", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindSetting, "key", s.settingReset)))
	mux.HandleFunc("GET /oidc-providers", s.guardHTML(auth.RoleAdmin, s.oidcProvidersPage))
	mux.HandleFunc("POST /oidc-providers", s.guardHTML(auth.RoleAdmin, s.oidcProvidersCreate))
	mux.HandleFunc("GET /oidc-providers/{id}", s.guardHTML(auth.RoleAdmin, s.oidcProviderPage))
	mux.HandleFunc("POST /oidc-providers/{id}", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindOIDCProvider, "id", s.oidcProviderUpdate)))
	mux.HandleFunc("POST /oidc-providers/{id}/delete", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindOIDCProvider, "id", s.oidcProviderDelete)))
	mux.HandleFunc("GET /ai-waive-rules", s.guardHTML(auth.RoleAdmin, s.aiWaiveRulesPage))
	mux.HandleFunc("POST /ai-waive-rules", s.guardHTML(auth.RoleAdmin, s.aiWaiveRulesCreate))
	mux.HandleFunc("GET /ai-waive-rules/{id}", s.guardHTML(auth.RoleAdmin, s.aiWaiveRulePage))
	mux.HandleFunc("POST /ai-waive-rules/{id}", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindAIWaiveRule, "id", s.aiWaiveRuleUpdate)))
	mux.HandleFunc("POST /ai-waive-rules/{id}/delete", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindAIWaiveRule, "id", s.aiWaiveRuleDelete)))
	mux.HandleFunc("GET /ai-reviewers", s.guardHTML(auth.RoleAdmin, s.aiReviewersPage))
	mux.HandleFunc("POST /ai-reviewers", s.guardHTML(auth.RoleAdmin, s.aiReviewersCreate))
	mux.HandleFunc("GET /ai-reviewers/{id}", s.guardHTML(auth.RoleAdmin, s.aiReviewerPage))
	mux.HandleFunc("POST /ai-reviewers/{id}", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindAIReviewer, "id", s.aiReviewerUpdate)))
	mux.HandleFunc("POST /ai-reviewers/{id}/delete", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindAIReviewer, "id", s.aiReviewerDelete)))
	mux.HandleFunc("POST /ai-reviewers/{id}/test", s.guardHTML(auth.RoleAdmin, s.aiReviewerTest))
	mux.HandleFunc("GET /webhooks", s.guardHTML(auth.RoleAdmin, s.webhooksPage))
	mux.HandleFunc("POST /webhooks", s.guardHTML(auth.RoleAdmin, s.webhooksCreate))
	mux.HandleFunc("GET /webhooks/{id}", s.guardHTML(auth.RoleAdmin, s.webhookPage))
	mux.HandleFunc("POST /webhooks/{id}", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindWebhook, "id", s.webhookUpdate)))
	mux.HandleFunc("POST /webhooks/{id}/delete", s.guardHTML(auth.RoleAdmin, s.unlessManaged(kindWebhook, "id", s.webhookDelete)))
	mux.HandleFunc("POST /webhooks/{id}/test", s.guardHTML(auth.RoleAdmin, s.webhookTest))
	mux.HandleFunc("POST /webhooks/{id}/deliveries/{did}/redeliver", s.guardHTML(auth.RoleAdmin, s.webhookRedeliver))
	// Every request carries its client address for the audit log.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := logging.WithAuthzSlot(logging.WithSourceIP(r.Context(), s.clientIP(r)))
		mux.ServeHTTP(w, r.WithContext(ctx))
	})
}

// --- auth & rbac ---

type handlerFunc func(w http.ResponseWriter, r *http.Request, id auth.Identity)

// guard authenticates the bearer token and enforces a minimum role before h.
func (s *Server) guard(min auth.Role, h handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.authenticate(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="tulli"`)
			writeErr(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if roleRank(id.Role) < roleRank(min) {
			writeErr(w, http.StatusForbidden, "role "+string(id.Role)+" may not perform this action")
			return
		}
		if sc := apiScope(r); !id.Allows(sc) {
			writeErr(w, http.StatusForbidden, "this token lacks the "+string(sc)+" scope")
			return
		}
		if !s.csrfOK(r) {
			writeErr(w, http.StatusForbidden, "cookie-authenticated writes need the "+csrfHeader+" header; scripts should use a bearer token")
			return
		}
		h(w, r, id)
	}
}

// apiScope is the token scope a request needs: reads need api:read (which api
// implies), anything that changes state needs api.
func apiScope(r *http.Request) auth.Scope {
	if safeMethod(r.Method) {
		return auth.ScopeAPIRead
	}
	return auth.ScopeAPI
}

// authenticate resolves a request to an identity from either credential source:
// an Authorization: Bearer token (tullictl / API), or the browser session
// cookie (UI). A missing/unknown credential is unauthenticated.
func (s *Server) authenticate(r *http.Request) (auth.Identity, bool) {
	if tok, ok := bearer(r); ok {
		return s.identityFromToken(r.Context(), tok)
	}
	if c, err := r.Cookie(sessionCookieName); err == nil {
		return s.identityFromSession(r.Context(), c.Value)
	}
	return auth.Anonymous, false
}

// identityFromToken resolves a raw token: the bootstrap admin token
// (constant-time compared) yields a synthetic admin; otherwise the provider.
func (s *Server) identityFromToken(ctx context.Context, tok string) (auth.Identity, bool) {
	if s.adminToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.adminToken)) == 1 {
		return bootstrapAdminIdentity(), true
	}
	id, ok, err := s.authr.ByToken(ctx, tok)
	if err != nil {
		s.log.Error("web token lookup failed", "err", err)
		return auth.Anonymous, false
	}
	return id, ok
}

// bootstrapAdminIdentity is the synthetic principal for the config bootstrap
// token. It has no user row (UserID 0), so account routes reject it.
func bootstrapAdminIdentity() auth.Identity {
	return auth.Identity{Login: "bootstrap-admin", Role: auth.RoleAdmin, Kind: auth.KindHuman}
}

func roleRank(r auth.Role) int {
	switch r {
	case auth.RoleViewer:
		return 1
	case auth.RoleReviewer:
		return 2
	case auth.RoleAdmin:
		return 3
	default:
		return 0
	}
}

func bearer(r *http.Request) (string, bool) {
	const p = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) > len(p) && h[:len(p)] == p {
		return h[len(p):], true
	}
	return "", false
}

// --- read handlers ---

type repoView struct {
	ID          int64    `json:"id"`
	UpstreamURL string   `json:"upstream_url"`
	MirrorPath  string   `json:"mirror_path"`
	Blocked     bool     `json:"blocked"`
	Reason      string   `json:"reason"`
	HiddenRefs  []string `json:"hidden_refs"`
}

func (s *Server) listRepos(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	p, ok := parsePage(w, r)
	if !ok {
		return
	}
	repos, err := s.store.ListRepos(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list repos failed")
		return
	}
	// ?upstream_url= is an exact match, as upstream_url shows it (a lookup for
	// the Terraform data source, spec §5.10).
	if u := r.URL.Query().Get("upstream_url"); u != "" {
		repos = slices.DeleteFunc(repos, func(rp core.RepoInfo) bool { return rp.UpstreamURL != u })
	}
	// Page first, so only this page's verdicts are resolved.
	repos, next := pageOf(repos, func(rp core.RepoInfo) int64 { return rp.ID }, false, p)
	out := make([]repoView, 0, len(repos))
	for _, rp := range repos {
		v, err := s.store.ResolveVerdict(r.Context(), rp.ID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "resolve verdict failed")
			return
		}
		out = append(out, repoView{
			ID: rp.ID, UpstreamURL: rp.UpstreamURL, MirrorPath: rp.MirrorPath,
			Blocked: v.RepoBlocked, Reason: v.Reason, HiddenRefs: nonNil(v.HiddenRefs),
		})
	}
	writeJSON(w, http.StatusOK, listJSON[repoView]{Items: out, NextCursor: next})
}

type findingView struct {
	Ref         string `json:"ref"`
	Scanner     string `json:"scanner"`
	Severity    string `json:"severity"`
	RuleID      string `json:"rule_id"`
	FilePath    string `json:"file_path"`
	Line        int    `json:"line"`
	Commit      string `json:"commit"`
	Fingerprint string `json:"fingerprint"`
	Description string `json:"description"`
	// Snippet: masked lines around a secret (spec §6.6); never the secret.
	Snippet string `json:"snippet"`
	// LeakID: the secret's keyed hash; one leak, many findings (spec §6.6).
	LeakID string `json:"leak_id"`
	// Noise: why a secret is below HIGH ("placeholder:<word>", "path:<class>"; #57).
	Noise string `json:"noise"`
	// Waived + WaiverReason/WaivedBy are set when an override covers this finding (#21).
	Waived         bool   `json:"waived"`
	WaiverReason   string `json:"waiver_reason"`
	WaivedBy       string `json:"waived_by"`
	WaiverRepoWide bool   `json:"waiver_repo_wide"`
	WaivedByAI     bool   `json:"waived_by_ai"` // an auto-waive rule wrote the waiver
}

// vulnView is one CVE match on the repo page — informational, never gating.
type vulnView struct {
	TriageID     int64  `json:"triage_id"`
	Ref          string `json:"ref"`
	PURL         string `json:"purl"`
	Source       string `json:"source"`
	SourceID     string `json:"source_id"`
	AdvisoryURL  string `json:"advisory_url"`
	Severity     string `json:"severity"`
	Summary      string `json:"summary"`
	ToolSeverity string `json:"tool_severity"`
	FixedVersion string `json:"fixed_version"`
	TriageStatus string `json:"triage_status"`
	// Scope is whose package it is: own, direct, indirect or unknown (§8.10).
	Scope string `json:"scope"`
}

type repoDetail struct {
	repoView
	Findings []findingView `json:"findings"`
	// FindingGroups: the findings once per fingerprint, with every ref.
	FindingGroups []findingGroup `json:"finding_groups"`
	Vulns         []vulnView     `json:"vulnerabilities"`
	// VulnPackages: the matches by package → advisory → ref, worst first.
	VulnPackages []vulnPackage   `json:"vulnerable_packages"`
	VulnSummary  []severityCount `json:"vulnerability_summary"`
	// Refresh is the staged-refresh status (§8.9): cooldown, open updates and
	// recent history.
	Refresh refreshView `json:"refresh"`
	// RescanPending: a full rescan (#59) is queued or running.
	RescanPending bool `json:"rescan_pending"`
	// OwnChecks: what the last own-CVE check looked at (§8.10), in order:
	// the default branch, then the release tags, newest first.
	OwnChecks []ownCheckJSON `json:"own_cve_checks"`
	// Overrides: every waiver of the repo (also at GET /api/v1/repos/{id}/overrides).
	Overrides []overrideJSON `json:"overrides"`
	// Owners: the teams with a matching repo rule (spec §5.7); CanDecide:
	// whether the caller may decide about this repo.
	Owners    []ownerJSON `json:"owners"`
	CanDecide bool        `json:"can_decide"`
}

type ownerJSON struct {
	TeamID int64       `json:"team_id"`
	Team   string      `json:"team"`
	Role   access.Role `json:"role"`
}

// ownersOf lists a repo's owning teams for the page and the API.
func (s *Server) ownersOf(ctx context.Context, upstreamURL string) []ownerJSON {
	owners, err := s.resolver().OwnersOf(ctx, access.RepoName(upstreamURL))
	if err != nil {
		s.log.Warn("owners lookup failed", "err", err)
	}
	out := make([]ownerJSON, len(owners))
	for i, o := range owners {
		out[i] = ownerJSON{o.TeamID, o.Team, o.Role}
	}
	return out
}

func (s *Server) getRepo(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	detail, err := s.buildRepoDetail(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "repo lookup failed")
		return
	}
	detail.Owners = s.ownersOf(r.Context(), detail.UpstreamURL)
	detail.CanDecide, _, _, _ = s.decideOn(r.Context(), me, id)
	writeJSON(w, http.StatusOK, detail)
}

// buildRepoDetail assembles a repo's verdict + findings — shared by the JSON API
// and the HTML detail page so both show the same data.
// findingGroups reads a repo's findings with their waivers, and groups them
// by leak with the acknowledgements attached (shared by the repo page and the
// triage queue).
// defaultRef is the mirror's HEAD branch for the categories ("" = unknown).
func (s *Server) findingGroups(ctx context.Context, rp core.RepoInfo, defaultRef string) ([]findingView, []findingGroup, error) {
	id, upstream := rp.ID, rp.UpstreamURL
	refs, err := s.store.AffectedRefs(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if len(refs) == 0 {
		return nil, nil, nil
	}
	overrides, err := s.store.OverridesForRepo(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	var findings []findingView
	for _, ref := range refs {
		fs, err := s.store.FindingsForRef(ctx, id, ref)
		if err != nil {
			return nil, nil, err
		}
		for _, f := range fs {
			fv := findingView{
				Ref: ref, Scanner: f.Scanner, Severity: f.Severity, RuleID: f.RuleID,
				FilePath: f.FilePath, Line: f.Line, Commit: f.Commit, Fingerprint: f.Fingerprint,
				Description: f.Description, Snippet: f.Snippet, LeakID: f.LeakID, Noise: f.Noise,
			}
			// A waiver covers this finding if its fingerprint matches and the
			// override is repo-wide (ref "") or scoped to this ref (spec §6.7).
			// A ref-scoped waiver is shown in preference to a repo-wide one.
			for _, o := range overrides {
				if verdict.Waived(f, map[string]bool{o.Fingerprint: true}) && (o.Ref == "" || o.Ref == ref) {
					if fv.Waived && o.Ref == "" {
						continue
					}
					fv.Waived, fv.WaiverReason, fv.WaivedBy, fv.WaiverRepoWide = true, o.Reason, o.Actor, o.Ref == ""
					fv.WaivedByAI = o.AutoWaiverID != 0
				}
			}
			findings = append(findings, fv)
		}
	}
	groups := groupFindings(findings, upstream, defaultRef)
	acks, err := s.store.ListAcks(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	attachAcks(groups, acks)
	if s.aiStore != nil {
		rs, err := s.aiStore.ListAIReviews(ctx, id)
		if err != nil {
			return nil, nil, err
		}
		attachAIReviews(groups, rs)
	}
	return findings, groups, nil
}

func (s *Server) buildRepoDetail(ctx context.Context, id int64) (repoDetail, error) {
	rp, _, err := s.store.RepoByID(ctx, id)
	if err != nil {
		return repoDetail{}, err
	}
	v, err := s.store.ResolveVerdict(ctx, id)
	if err != nil {
		return repoDetail{}, err
	}
	findings, groups, err := s.findingGroups(ctx, rp, s.defaultRef(ctx, rp.MirrorPath))
	if err != nil {
		return repoDetail{}, err
	}
	vms, checks, err := s.repoVulns(ctx, id)
	if err != nil {
		return repoDetail{}, err
	}
	vulns := toVulnViews(vms)
	ownChecks := make([]ownCheckJSON, 0, len(checks))
	for _, c := range checks {
		ownChecks = append(ownChecks, ownCheckJSON{Ref: c.Ref, Tip: c.Tip, Manifest: c.Manifest, PURL: c.PURL,
			VersionFrom: c.VersionFrom, Note: c.Note, CheckedAt: c.CheckedAt})
	}
	ovs, err := s.store.OverridesForRepo(ctx, id)
	if err != nil {
		return repoDetail{}, err
	}
	overrides := make([]overrideJSON, 0, len(ovs))
	for _, o := range ovs {
		overrides = append(overrides, toOverrideJSON(o))
	}
	if err := markList(ctx, s, kindOverride, overrides); err != nil {
		return repoDetail{}, err
	}
	refresh, err := s.buildRefreshView(ctx, id)
	if err != nil {
		return repoDetail{}, err
	}
	pkgs, summary := groupVulns(vulns)
	markInTriage(pkgs, s.dependencyTriage())
	return repoDetail{
		repoView:      repoView{ID: id, UpstreamURL: rp.UpstreamURL, MirrorPath: rp.MirrorPath, Blocked: v.RepoBlocked, Reason: v.Reason, HiddenRefs: nonNil(v.HiddenRefs)},
		Findings:      nonNil(findings),
		FindingGroups: nonNil(groups),
		Overrides:     nonNil(overrides),
		Vulns:         nonNil(vulns),
		VulnPackages:  nonNil(pkgs),
		VulnSummary:   nonNil(summary),
		Refresh:       refresh,
		RescanPending: s.rescanPending(id),
		OwnChecks:     ownChecks,
	}, nil
}

// ownCheckJSON is one row of the last own-CVE check (§8.10): a ref and a
// root manifest there, the package identity checked, or why none was.
type ownCheckJSON struct {
	Ref         string    `json:"ref"`
	Tip         string    `json:"tip_sha"`
	Manifest    string    `json:"manifest"`
	PURL        string    `json:"purl"`
	VersionFrom string    `json:"version_from"`
	Note        string    `json:"note"`
	CheckedAt   time.Time `json:"checked_at"`
}

// repoVulns is the repo's CVE matches as the page, the API and the queue
// show them, with the last own-CVE check. A match the own-CVE check made
// is kept only while its ref and package are among the current checks:
// a tag that left the newest own_cve_tags drops out of view (§8.10), and
// its decided items keep their history.
func (s *Server) repoVulns(ctx context.Context, repoID int64) ([]core.VulnMatch, []core.OwnCheck, error) {
	vms, err := s.store.VulnMatchesForRepo(ctx, repoID)
	if err != nil {
		return nil, nil, err
	}
	checks, err := s.store.OwnCVEChecks(ctx, repoID)
	if err != nil {
		return nil, nil, err
	}
	current := map[string]bool{}
	for _, c := range checks {
		if c.PURL != "" {
			current[c.Ref+"\x00"+c.PURL] = true
		}
	}
	kept := vms[:0]
	for _, m := range vms {
		if m.Scanner == core.OwnCVEScanner && !current[m.Ref+"\x00"+m.PURL] {
			continue
		}
		kept = append(kept, m)
	}
	return kept, checks, nil
}

// --- intent write handlers ---

type blockReq struct {
	Ref    string `json:"ref"` // "" = repo-wide
	Reason string `json:"reason"`
}

func (s *Server) blockRef(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	s.setBlock(w, r, id, true)
}
func (s *Server) unblockRef(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	s.setBlock(w, r, id, false)
}

func (s *Server) setBlock(w http.ResponseWriter, r *http.Request, id auth.Identity, active bool) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	var req blockReq
	if !decode(w, r, &req) {
		return
	}
	if ie := s.applyBlock(r.Context(), repoID, req.Ref, active, req.Reason, id.Login); ie != nil {
		writeIntentErr(w, ie)
		return
	}
	// The write is desired state; the reconciler sweep applies it to disk (§4).
	writeJSON(w, http.StatusAccepted, map[string]any{"applied": "pending reconcile"})
}

type overrideReq struct {
	Ref         string `json:"ref"` // "" = repo-wide
	Fingerprint string `json:"fingerprint"`
	// LeakID waives the secret itself, every finding of it (spec §6.6).
	// Exactly one of Fingerprint and LeakID.
	LeakID string `json:"leak_id"`
	Reason string `json:"reason"`
	// ManagedBy (spec §5.10): the tool that manages this waiver.
	ManagedBy *string `json:"managed_by"`
}

func (s *Server) addOverride(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	var req overrideReq
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	o, ie := s.applyOverride(r.Context(), repoID, req.Ref, req.Fingerprint, req.LeakID, req.Reason, id.Login)
	if ie != nil {
		writeIntentErr(w, ie)
		return
	}
	// 202: the verdict follows at the next reconcile sweep.
	s.writeManaged(w, r, http.StatusAccepted, kindOverride, req.ManagedBy, ptr(toOverrideJSON(o)))
}

func (s *Server) deleteRepo(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	repoID, ok := pathID(w, r)
	if !ok {
		return
	}
	if ie := s.applyDelete(r.Context(), repoID, id.Login); ie != nil {
		writeIntentErr(w, ie)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"applied": "pending reconcile"})
}

// intentError carries an HTTP status + message so the shared intent-write
// helpers can serve both the JSON API (writeErr) and the HTML forms (re-render).
type intentError struct {
	code  int
	msg   string
	field string // the request field it is about, if one (spec §5.8)
}

// writeIntentErr answers an intent error, naming its field when it has one.
func writeIntentErr(w http.ResponseWriter, ie *intentError) {
	if ie.field != "" {
		writeProblem(w, ie.code, ie.msg, fieldError{Field: ie.field, Message: ie.msg})
		return
	}
	writeErr(w, ie.code, ie.msg)
}

// applyBlock validates and records a manual block/lift. Single source of the
// rule for both the JSON API and the HTML form so they cannot drift.
func (s *Server) applyBlock(ctx context.Context, repoID int64, ref string, active bool, reason, actor string) *intentError {
	if active && reason == "" {
		return &intentError{code: http.StatusBadRequest, msg: "a block requires a reason", field: "reason"}
	}
	if err := s.store.InsertManualBlock(ctx, repoID, ref, active, reason, actor); err != nil {
		return &intentError{code: http.StatusInternalServerError, msg: "write manual block failed"}
	}
	action := "repo-block"
	if !active {
		action = "repo-unblock"
	}
	logging.Audit(ctx, s.log, action, logging.Success, "user.name", actor, "tulli.repo.id", repoID, "tulli.ref", ref, "event.reason", reason)
	return nil
}

// applyOverride validates and records a finding override (VEX waiver).
// One waiver per repo, scope and key: posting again updates its reason (same ID).
func (s *Server) applyOverride(ctx context.Context, repoID int64, ref, fingerprint, leakID, reason, actor string) (core.Override, *intentError) {
	ref, fingerprint, leakID, reason = strings.TrimSpace(ref), strings.TrimSpace(fingerprint), strings.TrimSpace(leakID), strings.TrimSpace(reason)
	if (fingerprint == "") == (leakID == "") || reason == "" {
		return core.Override{}, &intentError{code: http.StatusBadRequest, msg: "an override requires a reason and either a fingerprint or a leak_id"}
	}
	key, attr, val := fingerprint, "tulli.finding.fingerprint", fingerprint
	if leakID != "" {
		if !validLeakID(leakID) {
			return core.Override{}, &intentError{code: http.StatusBadRequest, msg: "leak_id must be 32 lowercase hex characters", field: "leak_id"}
		}
		key, attr, val = verdict.LeakOverrideKey(leakID), "tulli.leak.id", leakID
	} else if strings.HasPrefix(fingerprint, verdict.LeakOverridePrefix) {
		// Leak waivers go through leak_id only, so they are validated and audited as such.
		return core.Override{}, &intentError{code: http.StatusBadRequest, msg: "use leak_id to waive a leak", field: "fingerprint"}
	}
	if _, found, err := s.store.RepoByID(ctx, repoID); err != nil {
		return core.Override{}, &intentError{code: http.StatusInternalServerError, msg: "repo lookup failed"}
	} else if !found {
		return core.Override{}, &intentError{code: http.StatusNotFound, msg: "no such repo"}
	}
	o, err := s.store.PutOverride(ctx, repoID, ref, key, reason, actor)
	if err != nil {
		return core.Override{}, &intentError{code: http.StatusInternalServerError, msg: "write override failed"}
	}
	logging.Audit(ctx, s.log, "finding-waive", logging.Success, "user.name", actor, "tulli.repo.id", repoID, "tulli.ref", ref,
		"tulli.override.id", o.ID, attr, val, "event.reason", reason)
	return o, nil
}

func validLeakID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// applyDelete records removal intent for a repo (#24, admin-only). Irreversible:
// the reconciler prunes the mirror and hard-deletes the row on its next sweep.
// Shared by the JSON API and the HTML button so they cannot drift.
func (s *Server) applyDelete(ctx context.Context, repoID int64, actor string) *intentError {
	rp, found, err := s.store.RepoByID(ctx, repoID)
	if err != nil {
		return &intentError{code: http.StatusInternalServerError, msg: "repo lookup failed"}
	}
	if !found {
		return &intentError{code: http.StatusNotFound, msg: "no such repo"}
	}
	if err := s.store.MarkRepoDeleted(ctx, repoID); err != nil {
		return &intentError{code: http.StatusInternalServerError, msg: "mark repo deleted failed"}
	}
	// access_events.repo_id is ON DELETE SET NULL, so the row cannot anchor this
	// after the reconciler finalizes the delete; record the removal explicitly.
	logging.Audit(ctx, s.log, "repo-delete", logging.Success, "user.name", actor, "tulli.repo.id", repoID, "url.original", rp.UpstreamURL)
	return nil
}

// --- identity handlers (admin) ---

type createUserReq struct {
	Name  string    `json:"name"`  // display name; required for robots
	Email string    `json:"email"` // required for people
	Role  auth.Role `json:"role"`
	Kind  auth.Kind `json:"kind"`
	// Robots (spec §5.6): admin needs confirm_admin.
	Description  string `json:"description"`
	ConfirmAdmin bool   `json:"confirm_admin"`
	// ManagedBy (spec §5.10): the tool that manages the account.
	ManagedBy *string `json:"managed_by"`
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	var req createUserReq
	if !decode(w, r, &req) || !managedOK(w, req.ManagedBy) {
		return
	}
	u, msg := newUser(req.Name, req.Email, req.Description, req.Role, req.Kind, req.ConfirmAdmin)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	uid, err := s.store.CreateUser(r.Context(), u)
	if err != nil {
		writeErr(w, http.StatusConflict, "create user failed (email or robot name in use?)")
		return
	}
	s.audit(r, "user-create", "success", me.Login, me.UserID, "target.user.id", uid, "target.user.email", u.Email, "target.user.roles", string(u.Role))
	if err := s.setManaged(r.Context(), kindUser, idKey(uid), req.ManagedBy); err != nil {
		writeErr(w, http.StatusInternalServerError, "store managed_by failed")
		return
	}
	if u.Kind == auth.KindRobot {
		w.Header().Set("Location", "/api/v1/robots/"+strconv.FormatInt(uid, 10))
		writeJSON(w, http.StatusCreated, map[string]any{"id": uid})
		return
	}
	w.Header().Set("Location", "/api/v1/users/"+strconv.FormatInt(uid, 10))
	if a, ok, err := s.store.AccountByID(r.Context(), uid); err == nil && ok {
		s.writeManaged(w, r, http.StatusCreated, kindUser, nil, ptr(toUserJSON(a)))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": uid})
}

type addKeyReq struct {
	PublicKey string `json:"public_key"` // an authorized_keys line
}

func (s *Server) addKey(w http.ResponseWriter, r *http.Request, _ auth.Identity) {
	uid, ok := pathID(w, r)
	if !ok {
		return
	}
	var req addKeyReq
	if !decode(w, r, &req) {
		return
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid public key")
		return
	}
	if _, found, err := s.store.AccountByID(r.Context(), uid); err != nil || !found {
		writeErr(w, http.StatusNotFound, "no such user")
		return
	}
	fp := ssh.FingerprintSHA256(pub)
	if err := s.store.InsertSSHKey(r.Context(), uid, fp, req.PublicKey); err != nil {
		writeErr(w, http.StatusConflict, "store key failed (is the key already in use?)")
		return
	}
	for _, k := range mustKeys(s.store.ListSSHKeys(r.Context(), uid)) {
		if k.Fingerprint == fp {
			w.Header().Set("Location", r.URL.Path+"/"+strconv.FormatInt(k.ID, 10))
			writeJSON(w, http.StatusCreated, toSSHKeyJSON(k))
			return
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{"fingerprint": fp})
}

// --- helpers ---

func validKind(k auth.Kind) bool { return k == auth.KindHuman || k == auth.KindRobot }

func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// pathIDVal parses the {id} path value without writing a response.
func pathIDVal(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// pathID is the JSON-API variant: it writes a 400 on a bad id.
func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := pathIDVal(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid id")
	}
	return id, ok
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func toVulnViews(vms []core.VulnMatch) []vulnView {
	vulns := make([]vulnView, 0, len(vms))
	for _, m := range vms {
		vulns = append(vulns, vulnView{
			TriageID: m.TriageID, Ref: m.Ref, PURL: m.PURL, Source: m.Source, SourceID: m.SourceID,
			Severity: m.Severity, Summary: m.Summary, ToolSeverity: m.ToolSeverity,
			FixedVersion: m.FixedVersion, TriageStatus: m.TriageStatus, AdvisoryURL: advisoryURL(m.SourceID),
			Scope: cmp.Or(m.Scope, core.ScopeUnknown),
		})
	}
	return vulns
}
