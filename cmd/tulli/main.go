// Command tulli is the FOSS repo proxy (see docs/prototype-spec-v2.md,
// docs/IMPLEMENTATION.md). A single read-only binary that lazily mirrors a public
// upstream on first fetch, gates it against the verdict store (repo-wide block
// via ERR pkt-line, ref-level via uploadpack.hideRefs — spec §6), serves it via
// git-http-backend, scans it asynchronously (gitleaks, fail-open-once, spec §7),
// and reconciles the on-disk quarantine to the DB. Identity, Trivy/CVE, and the
// web/triage UI (the operator-facing writer) land in later stages behind the
// same seams.
package main

import (
	"codeberg.org/qwc/tulli/internal/aireview"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/auth/ldapauth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/git"
	"codeberg.org/qwc/tulli/internal/httpsrv"
	"codeberg.org/qwc/tulli/internal/logging"
	"codeberg.org/qwc/tulli/internal/mail"
	"codeberg.org/qwc/tulli/internal/mirror"
	"codeberg.org/qwc/tulli/internal/notify"
	"codeberg.org/qwc/tulli/internal/oidc"
	"codeberg.org/qwc/tulli/internal/ownpkg"
	"codeberg.org/qwc/tulli/internal/retention"
	"codeberg.org/qwc/tulli/internal/scan"
	"codeberg.org/qwc/tulli/internal/secretref"
	"codeberg.org/qwc/tulli/internal/settings"
	"codeberg.org/qwc/tulli/internal/sshsrv"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/store/pg"
	"codeberg.org/qwc/tulli/internal/tokennotice"
	"codeberg.org/qwc/tulli/internal/totp"
	"codeberg.org/qwc/tulli/internal/web"
	"codeberg.org/qwc/tulli/internal/webhook"
)

// backend is the full persistence surface tulli needs: the audit hallway
// (core.Store), the scan writer (scan.Store), and the reconcile reader
// (mirror.Store), and the staged refresh (mirror.RefreshStore). Both
// internal/store.Mem and internal/store/pg satisfy it.
type backend interface {
	core.Store
	scan.Store
	scan.DeepStore
	scan.OwnStore
	retention.Store
	core.FetchStore
	scan.BackfillStore
	mirror.Store
	mirror.RefreshStore
	Ping(ctx context.Context) error
	auth.Store
	web.Store
	auth.ExternalIdentityStore
	webhook.Store
	settings.Store
	oidc.Store
	oidc.AccountStore
	oidc.WindowStore
	aireview.Store
	aireview.WaiveStore
	auth.TokenNoticeStore
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envDuration reads a Go duration (e.g. "3s", "30s") from key, falling back to def.
func envDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

// webSessionSecret returns the HMAC secret for browser session cookies. In prod
// set TULLI_SESSION_SECRET so sessions survive restarts and are shared across
// replicas; otherwise a random per-process secret is generated (sessions then
// end on restart), and we warn.
func webSessionSecret(log *slog.Logger) []byte {
	if v := os.Getenv("TULLI_SESSION_SECRET"); v != "" {
		return []byte(v)
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Error("cannot generate a session secret", "err", err)
		os.Exit(1)
	}
	log.Warn("TULLI_SESSION_SECRET unset — using a random per-process secret; web sessions will not survive restart")
	return b
}

func main() {
	// `tulli healthcheck`: probe the running instance's /healthz and exit 0/1.
	// For a compose/docker HEALTHCHECK; the image has no curl.
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck(envOr("TULLI_ADDR", ":8080")))
	}
	addr := flag.String("addr", envOr("TULLI_ADDR", ":8080"), "HTTP listen address")
	sshAddr := flag.String("ssh-addr", envOr("TULLI_SSH_ADDR", ""), "SSH listen address (e.g. :2222); empty disables the SSH door")
	webAddr := flag.String("web-addr", envOr("TULLI_WEB_ADDR", ""), "web/API listen address (e.g. :8081); empty disables the web surface")
	data := flag.String("data", envOr("TULLI_DATA", "./data"), "data dir (mirrors live in <data>/mirrors)")
	upstreamBase := flag.String("upstream-base", envOr("TULLI_UPSTREAM_BASE", "https://"),
		"upstream base: a bare scheme like https:// (default) or a URL prefix for file:// fixtures")
	upstreamHosts := flag.String("upstream-hosts", envOr("TULLI_UPSTREAM_HOSTS", ""),
		"start value of upstream_hosts: hosts tulli mirrors from, comma-separated (e.g. github.com,gitlab.com); * allows any host; empty allows any host, or none in production (spec §5.3)")
	reconcile := flag.Duration("reconcile-interval", envDuration("TULLI_RECONCILE_INTERVAL", 30*time.Second),
		"how often the reconcile safety sweep runs (catches out-of-process verdict/override writes)")
	refreshEvery := flag.Duration("refresh-interval", envDuration("TULLI_REFRESH_INTERVAL", 24*time.Hour),
		"how often each mirror is refreshed from upstream into staging (spec §8.9); 0 disables refresh")
	cooldown := flag.Duration("refresh-cooldown", envDuration("TULLI_REFRESH_COOLDOWN", 72*time.Hour),
		"how long a staged upstream change waits, from when tulli first saw it, before it is served; 0 = as soon as scanned")
	ageOut := flag.Duration("refresh-age-out", envDuration("TULLI_REFRESH_AGE_OUT", 90*24*time.Hour),
		"stop refreshing mirrors nobody pulled for this long")
	refreshTick := flag.Duration("refresh-tick", envDuration("TULLI_REFRESH_TICK", time.Minute),
		"how often the refresher looks for due refreshes and promotable updates")
	backfill := flag.Duration("scan-backfill", envDuration("TULLI_SCAN_BACKFILL", 10*time.Minute),
		"how often repos still owed a scan (lost on restart, or failed) are re-enqueued; runs at start too; 0 disables (#37)")
	trivyDB := flag.Duration("trivy-db-refresh", envDuration("TULLI_TRIVY_DB_REFRESH", 24*time.Hour),
		"how often the trivy vulnerability DB is downloaded (at start, then on this interval); 0 keeps the DB baked into the image")
	shutdownGrace := flag.Duration("shutdown-timeout", envDuration("TULLI_SHUTDOWN_TIMEOUT", 25*time.Second),
		"on SIGTERM, how long in-flight fetches may finish before tulli exits")
	flag.Parse()

	// TULLI_LOG_FORMAT / TULLI_LOG_LEVEL / TULLI_AUDIT_LOG_FILE (internal/logging).
	// The audit file is opened for appending and written unbuffered, so it
	// needs no explicit close on exit.
	log, _, err := logging.New(os.Stderr, logging.FromEnv(os.Getenv))
	if err != nil {
		fmt.Fprintln(os.Stderr, "tulli:", err)
		os.Exit(1)
	}
	os.Exit(run(log, runConfig{
		addr: *addr, sshAddr: *sshAddr, webAddr: *webAddr, data: *data, upstreamBase: *upstreamBase,
		upstreamHosts: *upstreamHosts, cooldownSet: flagOrEnvSet("refresh-cooldown", "TULLI_REFRESH_COOLDOWN"),
		reconcile: *reconcile, refreshEvery: *refreshEvery, cooldown: *cooldown, ageOut: *ageOut,
		refreshTick: *refreshTick, trivyDB: *trivyDB, shutdownGrace: *shutdownGrace,
		backfill: *backfill,
	}))
}

type runConfig struct {
	addr, sshAddr, webAddr, data, upstreamBase, upstreamHosts string
	reconcile, refreshEvery, cooldown, ageOut, refreshTick    time.Duration
	trivyDB, shutdownGrace, backfill                          time.Duration
	cooldownSet                                               bool // -refresh-cooldown or its env var was given
}

// flagOrEnvSet reports whether the flag was passed or its env variable set, so
// a setting's start value is told apart from the built-in default (§5.3).
func flagOrEnvSet(flagName, env string) bool {
	if os.Getenv(env) != "" {
		return true
	}
	set := false
	flag.Visit(func(f *flag.Flag) { set = set || f.Name == flagName })
	return set
}

// run starts tulli and blocks until SIGTERM/SIGINT or a fatal server error. It
// returns the process exit code. Being a function (not main) lets deferred
// cleanups, such as closing the Postgres pool, actually run.
func run(log *slog.Logger, cfg runConfig) int {
	if err := checkProductionConfig(os.Getenv); err != nil {
		log.Error("refusing to start", "err", err)
		return 1
	}

	httpBackend, err := git.NewBackend()
	if err != nil {
		log.Error("git http-backend unavailable", "err", err)
		return 1
	}

	mirrorRoot := filepath.Join(cfg.data, "mirrors")
	if err := os.MkdirAll(mirrorRoot, 0o755); err != nil {
		log.Error("cannot create mirror root", "path", mirrorRoot, "err", err)
		return 1
	}

	m := git.NewMirror(mirrorRoot, cfg.upstreamBase, log)

	// Runtime settings (spec §5.3): env and flags give the start values; a
	// value an admin stores through the API wins. Bad start values still stop
	// tulli here, as before.
	start := settings.Start{
		settings.KeyUpstreamHosts:            cfg.upstreamHosts,
		settings.KeyPublicGitURL:             os.Getenv("TULLI_PUBLIC_GIT_URL"),
		settings.KeyPublicSSH:                os.Getenv("TULLI_PUBLIC_SSH"),
		settings.KeyPublicWebURL:             os.Getenv("TULLI_PUBLIC_WEB_URL"),
		settings.KeyTOTPRequired:             os.Getenv("TULLI_TOTP_REQUIRED"),
		settings.KeySecretPlaceholders:       os.Getenv("TULLI_SECRET_PLACEHOLDERS"),
		settings.KeySecretDowngradePaths:     os.Getenv("TULLI_SECRET_DOWNGRADE_PATHS"),
		settings.KeyDependencyCVETriage:      os.Getenv("TULLI_DEPENDENCY_CVE_TRIAGE"),
		settings.KeyOwnCVETags:               os.Getenv("TULLI_OWN_CVE_TAGS"),
		settings.KeyAnonymousFetch:           os.Getenv("TULLI_ANONYMOUS_FETCH"),
		settings.KeyAnonymousFetchRefuseFrom: os.Getenv("TULLI_ANONYMOUS_FETCH_REFUSE_FROM"),
		settings.KeyFetchRecords:             os.Getenv("TULLI_FETCH_RECORDS"),
		settings.KeyFetchRetention:           os.Getenv("TULLI_FETCH_RETENTION"),
	}
	if cfg.cooldownSet {
		start[settings.KeyRefreshCooldown] = cfg.cooldown.String()
	}
	production := strings.EqualFold(os.Getenv("TULLI_ENV"), "production")

	// Store: Postgres when TULLI_DATABASE_URL is set, else in-memory
	// (non-persistent). Both satisfy the full backend surface.
	var st backend
	storeKind := "mem (non-persistent)"
	if dsn := envOr("TULLI_DATABASE_URL", ""); dsn != "" {
		pgs, err := pg.Open(context.Background(), dsn)
		if err != nil {
			log.Error("postgres store unavailable", "err", err)
			return 1
		}
		defer pgs.Close()
		st = pgs
		storeKind = "postgres"
	} else {
		st = store.NewMem()
	}

	opSettings, err := settings.NewLayered(st, start, production, log)
	if err != nil {
		log.Error("bad settings", "err", err)
		return 1
	}
	if err := opSettings.Reload(context.Background()); err != nil {
		log.Error("cannot read stored settings", "err", err)
		return 1
	}
	switch hp := opSettings.UpstreamHosts(); {
	case hp.Any:
		log.Warn("upstream hosts: ANY host is mirrored; set upstream_hosts (TULLI_UPSTREAM_HOSTS or the settings page) to restrict")
	case hp.None():
		log.Warn("upstream hosts: none allowed yet, so nothing is mirrored; set upstream_hosts on the settings page or in TULLI_UPSTREAM_HOSTS")
	default:
		log.Info("upstream hosts", "allowed", strings.Join(hp.Hosts, ","))
	}

	// Background work (scans, reconcile, refresh) runs on ctx; it is cancelled
	// only after the servers drained, so a fetch that is still being served
	// can finish its audit + scan enqueue.
	ctx, cancelWork := context.WithCancel(context.Background())
	defer cancelWork()
	// SIGTERM (docker stop, the homelab update recreate) or Ctrl-C starts a
	// graceful shutdown.
	sigCtx, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stopSignals()
	fatal := make(chan error, 3) // a server that dies on its own

	// Pick up settings changed by another replica or directly in the database;
	// writes through this process apply at once.
	go opSettings.Run(ctx, time.Minute)

	// Reconciler (mirror-owning process): applies DB verdicts to on-disk hideRefs;
	// its periodic sweep also recomputes verdicts written out of process (the
	// future web API). Scan worker: fail-open-once gitleaks off the request path.
	// Mail (§5.1, #5): one sender for account mails and quarantine notices.
	var mailer mail.Sender
	mailCfg, mailOn, err := mailConfigFromEnv(os.Getenv)
	if err != nil {
		log.Error("bad mail settings", "err", err)
		return 1
	}
	var notifier notify.Notifier = notify.NewLogNotifier(log)
	if mailOn {
		ms, err := mail.New(mailCfg)
		if err != nil {
			log.Error("bad mail settings", "err", err)
			return 1
		}
		mailer = ms
		notifier = notify.Multi{notifier, notify.NewMailNotifier(ms, "").WithWebBase(opSettings.PublicWebURL)}
		log.Info("mail enabled", "from", ms.From())
	}
	// Webhooks (§5.2, #5): configured through the API and stored; the
	// dispatcher turns events into outbox rows and sends them. Secrets are
	// referenced, never stored: env:TULLI_WEBHOOK_SECRET_* or a file here.
	hooks := webhook.NewDispatcher(st, webhook.SecretResolver{
		Dir: envOr("TULLI_WEBHOOK_SECRETS_DIR", webhook.DefaultSecretsDir),
	}, "", log).WithWebBase(opSettings.PublicWebURL)
	// Owner routing (§5.7): the members of a repo's owning teams get its
	// quarantine and triage mail; webhooks can filter by owning team.
	owners := notify.NewOwners(st)
	hooks.WithOwners(owners.TeamIDs)
	var triage notify.TriageNotifier = hooks
	if mailer != nil {
		triage = notify.TriageMulti{hooks, notify.NewTriageMailer(mailer, owners, opSettings.PublicWebURL)}
	}
	notifier = notify.Multi{notifier, hooks}
	go hooks.Run(ctx)
	// Audit records also become audit webhook events (opt-in per webhook).
	// Everything built from here on logs through this logger.
	log = logging.WithAuditSink(log, hooks)
	reconciler := mirror.NewReconciler(st, log).WithNotifier(notifier).WithRemover(m).WithOwners(owners).
		WithFetchRecords(opSettings.FetchRecords)
	// Fetch records are kept no longer than fetch_retention (spec §5.9).
	sweeper := retention.New(st, opSettings.FetchRetention, log)
	go sweeper.Run(ctx, 24*time.Hour)
	// Leak IDs (spec §6.6): keyed hashes of secrets; the key is generated on
	// first start and must survive restarts (it lives in the data volume).
	leakKeyFile := envOr("TULLI_LEAK_KEY_FILE", filepath.Join(cfg.data, "leak.key"))
	leakKey, err := scan.LoadOrCreateLeakKey(leakKeyFile)
	if err != nil {
		log.Error("leak key", "path", leakKeyFile, "err", err)
		os.Exit(1)
	}
	gitleaks := scan.NewGitleaks().WithLeakKey(leakKey).WithNoiseRules(func() scan.NoiseRules {
		return scan.NoiseRules{Placeholders: opSettings.SecretPlaceholders(), DowngradePaths: opSettings.SecretDowngradePaths()}
	})
	// AI pre-review (spec §6.8, #55): reviewers are configured through the
	// API; with none enabled nothing is queued. API keys are referenced,
	// never stored: env:TULLI_AI_SECRET_* or a file here.
	aiWorker := aireview.NewWorker(st, st, secretref.Resolver{
		EnvPrefix: aireview.SecretEnvPrefix, Dir: envOr("TULLI_AI_SECRETS_DIR", secretref.DefaultDir),
	}, log).WithDefaultBranch(func(repoID int64) string {
		rp, found, err := st.RepoByID(ctx, repoID)
		if err != nil || !found {
			return ""
		}
		ref, _, err := git.DefaultBranch(ctx, rp.MirrorPath)
		if err != nil {
			return ""
		}
		return ref
	}).WithAutoWaive(st) // rules are off until an admin enables one (§6.8 stage 2b)
	go aiWorker.Run(ctx)
	worker := scan.NewWorker(gitleaks, st, git.RefsContaining, reconciler, log).
		WithTriageNotifier(triage).WithAIQueue(aiWorker)
	go worker.Run(ctx)
	go reconciler.Run(ctx, cfg.reconcile)

	// Deep lane (stage 6c): Trivy SBOM/CVE over a materialised tree. Independent
	// of the fast/secret worker so a slow external tool can't starve it; its
	// output goes to the vuln tables + triage queue and NEVER gates (§6.6).
	trivy := scan.NewTrivy()
	deepWorker := scan.NewDeepWorker(trivy, st, git.ExportTree, git.DefaultBranch, git.MkTempExport, log).
		WithTriageNotifier(triage).WithDependencyTriage(opSettings.DependencyCVETriage)
	go deepWorker.Run(ctx)
	_, trivyErr := exec.LookPath("trivy")

	// Own CVEs (spec §8.10): the project's own package at the default branch
	// and the latest release tags, matched without a tree export. It follows
	// the deep lane, promoted tags and every DB refresh. Needs trivy.
	var ownCheck core.Enqueuer // nil = no own-CVE check
	if trivyErr == nil {
		listTags := func(ctx context.Context, repoPath string) ([]ownpkg.Tag, error) {
			tags, err := git.ListTags(ctx, repoPath)
			out := make([]ownpkg.Tag, len(tags))
			for i, t := range tags {
				out[i] = ownpkg.Tag{Name: t.Name, Commit: t.Commit, Created: t.Created}
			}
			return out, err
		}
		checker := scan.NewOwnChecker(trivy, st, git.DefaultBranch, listTags, git.ReadFiles, opSettings.OwnCVETags, log).
			WithTriageNotifier(triage)
		go checker.Run(ctx)
		ownCheck = checker
		deepWorker.WithAfterScan(checker)
		trivy.OnDBRefreshed(func(ctx context.Context) {
			repos, err := st.ListRepos(ctx)
			if err != nil {
				log.Error("own CVE re-check: cannot list repos", "err", err)
				return
			}
			for _, r := range repos {
				checker.Enqueue(core.ScanRequest{RepoID: r.ID, RepoPath: r.MirrorPath})
			}
		})
	}

	// The image ships a DB pre-warmed at build time; a long-running instance
	// keeps it current here (#9, #33). Scans themselves stay offline.
	if cfg.trivyDB > 0 {
		if trivyErr == nil {
			go trivy.RunDBRefresh(ctx, cfg.trivyDB, log)
		} else {
			log.Warn("trivy not installed: deep-lane scans and DB refresh are disabled")
		}
	}

	// Scan backfill (#37): the scan queues live in memory, so a restart drops
	// queued and running scans. On boot and then periodically, re-enqueue every
	// repo that never finished its first scan, and every default-branch tip the
	// deep lane has not scanned. Also retries failed scans.
	if cfg.backfill > 0 {
		var deepLane *scan.DeepWorker
		if trivyErr == nil {
			deepLane = deepWorker
		}
		go scan.NewBackfill(st, worker, deepLane, git.DefaultBranch, log).WithOwnCheck(ownCheck).Run(ctx, cfg.backfill)
	}

	// Staged refresh (spec §8.9): fetch upstream into hidden staging refs, scan
	// the new commits on the fast lane, and serve them only after the cooldown.
	if cfg.refreshEvery > 0 {
		refresher := mirror.NewRefresher(st, worker, deepWorker, reconciler, mirror.RefreshConfig{
			Interval: cfg.refreshEvery, Cooldown: cfg.cooldown, CooldownFunc: opSettings.RefreshCooldown,
			AgeOut: cfg.ageOut, Tick: cfg.refreshTick,
		}, log).WithHeldNotifier(triage).WithOwnCheck(ownCheck)
		go refresher.Run(ctx)
		log.Info("refresh enabled", "interval", cfg.refreshEvery.String(), "cooldown", opSettings.RefreshCooldown().String(),
			"age_out", cfg.ageOut.String())
	} else {
		log.Warn("refresh disabled: mirrors stay at their first-clone state")
	}

	// First fetch triggers both lanes.
	gate := core.New(m, st, scan.FanOut{worker, deepWorker}, log).WithSettings(opSettings).
		WithFetchRecords(opSettings.FetchRecords).WithFetchRecorder(st, git.ServedTips)

	// Identity provider (stage 6a): the local database is the first provider;
	// LDAP/OIDC slot in behind auth.Authenticator later.
	authr := auth.NewDBProvider(st)

	// The OIDC sign-in window (spec §5.4): disable accounts with no sign-in
	// through their provider within max_signin_age, mail them before, and
	// tell them in git's output.
	windowNotices := oidc.NewNotices(st, opSettings.PublicWebURL, log)
	if every := envDuration("TULLI_OIDC_SWEEP_INTERVAL", time.Hour); every > 0 {
		go oidc.NewSweeper(st, mailer, opSettings.PublicWebURL, log).RunSweep(sigCtx, every)
	} else {
		log.Warn("OIDC sign-in window sweep off (TULLI_OIDC_SWEEP_INTERVAL=0): people who leave keep their tokens until an admin disables them")
	}

	// Robot token expiry notice (spec §5.6): admins hear 14 days before a
	// robot token expires, by mail and the token.expiring webhook event.
	if every := envDuration("TULLI_TOKEN_NOTICE_INTERVAL", time.Hour); every > 0 {
		go tokennotice.New(st, mailer, hooks, opSettings.PublicWebURL, log).Run(sigCtx, every)
	} else {
		log.Warn("robot token expiry notice off (TULLI_TOKEN_NOTICE_INTERVAL=0)")
	}

	// Web/API surface (stage 6b): the single writer of human intents, on its own
	// port off the git surface. It writes desired state to the DB; the reconciler
	// applies it. The bootstrap admin token (from env, never a flag) mints the
	// first real users; empty means only DB-token users can authenticate.
	var webSrv *http.Server
	if cfg.webAddr != "" {
		secret := webSessionSecret(log)
		secureCookies := envOr("TULLI_WEB_SECURE_COOKIES", "") == "true"
		websrv := web.New(st, authr, os.Getenv("TULLI_BOOTSTRAP_ADMIN_TOKEN"), secret, secureCookies, log).
			WithSettings(opSettings).
			WithTrustProxy(envOr("TULLI_WEB_TRUST_PROXY", "") == "true").
			WithWebhooks(hooks).
			WithAIReview(st, aiWorker).WithAIAutoWaive(st).
			WithOIDCSecrets(envOr("TULLI_OIDC_SECRETS_DIR", secretref.DefaultDir)).
			WithProduction(production).
			WithRescanner(worker).
			WithFetchPurge(sweeper.Sweep).
			WithFetchLookup(web.FetchLookup{Records: opSettings.FetchRecords, Notify: opSettings.FetchReadNotify, Retention: opSettings.FetchRetention}).
			WithDefaultBranch(func(ctx context.Context, mirrorPath string) (string, error) {
				ref, _, err := git.DefaultBranch(ctx, mirrorPath)
				return ref, err
			})
		// TOTP secrets (spec §5.5) are sealed with a key generated on first
		// start; like leak.key it lives in the data volume and belongs in the
		// backup, apart from the database dump.
		totpKeyFile := envOr("TULLI_TOTP_KEY_FILE", filepath.Join(cfg.data, "totp.key"))
		totpKey, err := totp.LoadOrCreateKey(totpKeyFile)
		if err != nil {
			log.Error("totp key", "path", totpKeyFile, "err", err)
			os.Exit(1)
		}
		totpBox, err := totp.NewBox(totpKey)
		if err != nil {
			log.Error("totp key", "path", totpKeyFile, "err", err)
			os.Exit(1)
		}
		websrv.WithTOTP(totpBox)
		if mailer != nil {
			websrv.WithMailer(mailer)
		}
		ldapCfg, ldapOn, err := ldapConfigFromEnv(os.Getenv)
		if err != nil {
			log.Error("bad LDAP settings", "err", err)
			return 1
		}
		if ldapOn {
			lp, err := ldapauth.New(ldapCfg, st, log)
			if err != nil {
				log.Error("bad LDAP settings", "err", err)
				return 1
			}
			websrv.WithPasswordProviders(auth.Chain{auth.Local{Store: st}, lp})
			pingCtx, cancel := context.WithTimeout(context.Background(), ldapCfg.Timeout+5*time.Second)
			if err := lp.Ping(pingCtx); err != nil {
				log.Error("LDAP directory not reachable (people cannot sign in until it is)", "err", err)
			} else {
				log.Info("LDAP sign-in enabled", "servers", strings.Join(ldapCfg.URLs, ","), "base", ldapCfg.UserBase)
			}
			cancel()
			// Offboarding: disable accounts whose person left the directory or
			// its allowed group; re-sync name, email and role.
			if every := envDuration("TULLI_LDAP_SYNC_INTERVAL", 15*time.Minute); every > 0 {
				go lp.RunSync(sigCtx, every)
			} else {
				log.Warn("LDAP sync off (TULLI_LDAP_SYNC_INTERVAL=0): people who leave the directory keep their tulli access until an admin disables them")
			}
		}
		if opSettings.PublicGitURL() == "" {
			log.Warn("public_git_url unset (TULLI_PUBLIC_GIT_URL or the settings page): the /setup page shows a placeholder git URL")
		}
		webSrv = &http.Server{Addr: cfg.webAddr, Handler: websrv.Handler(), ReadHeaderTimeout: 30 * time.Second}
		go serveHTTP(webSrv, "web", log, fatal)
	}

	// SSH door (second transport onto the same hallway). Optional: only when an
	// address is configured. SSH is authenticated — unknown keys are rejected.
	if cfg.sshAddr != "" {
		hostKey, err := sshsrv.LoadOrCreateHostKey(filepath.Join(cfg.data, "ssh_host_ed25519_key"))
		if err != nil {
			log.Error("ssh host key unavailable", "err", err)
			return 1
		}
		ssrv := sshsrv.New(gate, authr, hostKey, log).WithNotices(windowNotices)
		go func() {
			log.Info("tulli ssh listening", "addr", cfg.sshAddr)
			if err := ssrv.ListenAndServe(sigCtx, cfg.sshAddr); err != nil {
				fatal <- fmt.Errorf("ssh server: %w", err)
			}
		}()
	}

	srv := httpsrv.New(gate, authr, httpBackend, log).WithHealth(st.Ping).WithNotices(windowNotices).
		WithAnonymousPolicy(opSettings)
	gitSrv := &http.Server{Addr: cfg.addr, Handler: srv.Handler(), ReadHeaderTimeout: 30 * time.Second}
	log.Info("tulli listening", "addr", cfg.addr, "mirrors", mirrorRoot, "upstreamBase", cfg.upstreamBase, "store", storeKind)
	go serveHTTP(gitSrv, "git", log, fatal)

	code := 0
	select {
	case <-sigCtx.Done():
		log.Info("shutdown requested; draining in-flight requests", "timeout", cfg.shutdownGrace.String())
	case err := <-fatal:
		log.Error("server failed", "err", err)
		code = 1
	}
	stopSignals() // a second signal kills immediately

	// Stop accepting, let in-flight fetches finish (bounded), then stop the
	// background work. Clones and ref updates are atomic (temp dir + rename,
	// update-ref), so even a hard kill leaves mirrors consistent; the drain just
	// avoids cutting clients off.
	drainCtx, cancelDrain := context.WithTimeout(context.Background(), cfg.shutdownGrace)
	defer cancelDrain()
	for _, hs := range []*http.Server{gitSrv, webSrv} {
		if hs == nil {
			continue
		}
		if err := hs.Shutdown(drainCtx); err != nil {
			log.Warn("drain incomplete", "addr", hs.Addr, "err", err)
		}
	}
	cancelWork()
	log.Info("tulli stopped")
	return code
}

// serveHTTP runs one HTTP server until it is shut down; any other exit is fatal.
func serveHTTP(hs *http.Server, name string, log *slog.Logger, fatal chan<- error) {
	log.Info("tulli "+name+" listening", "addr", hs.Addr)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatal <- fmt.Errorf("%s server: %w", name, err)
	}
}

// healthcheck GETs /healthz on the local git port. addr is a listen address
// (":8080", "0.0.0.0:8080" or "host:8080"); only its port is used.
func healthcheck(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck: bad TULLI_ADDR:", err)
		return 1
	}
	c := &http.Client{Timeout: 10 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "healthcheck: status", resp.Status)
		return 1
	}
	return 0
}
