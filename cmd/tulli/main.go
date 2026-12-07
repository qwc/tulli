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
	"context"
	"crypto/rand"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/git"
	"codeberg.org/qwc/tulli/internal/httpsrv"
	"codeberg.org/qwc/tulli/internal/mirror"
	"codeberg.org/qwc/tulli/internal/notify"
	"codeberg.org/qwc/tulli/internal/scan"
	"codeberg.org/qwc/tulli/internal/sshsrv"
	"codeberg.org/qwc/tulli/internal/store"
	"codeberg.org/qwc/tulli/internal/store/pg"
	"codeberg.org/qwc/tulli/internal/web"
)

// backend is the full persistence surface tulli needs: the audit hallway
// (core.Store), the scan writer (scan.Store), and the reconcile reader
// (mirror.Store), and the staged refresh (mirror.RefreshStore). Both
// internal/store.Mem and internal/store/pg satisfy it.
type backend interface {
	core.Store
	scan.Store
	scan.DeepStore
	mirror.Store
	mirror.RefreshStore
	auth.Store
	web.Store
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
	addr := flag.String("addr", envOr("TULLI_ADDR", ":8080"), "HTTP listen address")
	sshAddr := flag.String("ssh-addr", envOr("TULLI_SSH_ADDR", ""), "SSH listen address (e.g. :2222); empty disables the SSH door")
	webAddr := flag.String("web-addr", envOr("TULLI_WEB_ADDR", ""), "web/API listen address (e.g. :8081); empty disables the web surface")
	data := flag.String("data", envOr("TULLI_DATA", "./data"), "data dir (mirrors live in <data>/mirrors)")
	upstreamBase := flag.String("upstream-base", envOr("TULLI_UPSTREAM_BASE", "https://"),
		"upstream base: a bare scheme like https:// (default) or a URL prefix for file:// fixtures")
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
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	httpBackend, err := git.NewBackend()
	if err != nil {
		log.Error("git http-backend unavailable", "err", err)
		os.Exit(1)
	}

	mirrorRoot := filepath.Join(*data, "mirrors")
	if err := os.MkdirAll(mirrorRoot, 0o755); err != nil {
		log.Error("cannot create mirror root", "path", mirrorRoot, "err", err)
		os.Exit(1)
	}

	m := git.NewMirror(mirrorRoot, *upstreamBase, log)

	// Store: Postgres when TULLI_DATABASE_URL is set, else in-memory
	// (non-persistent). Both satisfy the full backend surface.
	var st backend
	storeKind := "mem (non-persistent)"
	if dsn := envOr("TULLI_DATABASE_URL", ""); dsn != "" {
		pgs, err := pg.Open(context.Background(), dsn)
		if err != nil {
			log.Error("postgres store unavailable", "err", err)
			os.Exit(1)
		}
		defer pgs.Close()
		st = pgs
		storeKind = "postgres"
	} else {
		st = store.NewMem()
	}

	ctx := context.Background()

	// Reconciler (mirror-owning process): applies DB verdicts to on-disk hideRefs;
	// its periodic sweep also recomputes verdicts written out of process (the
	// future web API). Scan worker: fail-open-once gitleaks off the request path.
	reconciler := mirror.NewReconciler(st, log).WithNotifier(notify.NewLogNotifier(log)).WithRemover(m)
	worker := scan.NewWorker(scan.NewGitleaks(), st, git.RefsContaining, reconciler, log)
	go worker.Run(ctx)
	go reconciler.Run(ctx, *reconcile)

	// Deep lane (stage 6c): Trivy SBOM/CVE over a materialised tree. Independent
	// of the fast/secret worker so a slow external tool can't starve it; its
	// output goes to the vuln tables + triage queue and NEVER gates (§6.6).
	deepWorker := scan.NewDeepWorker(scan.NewTrivy(), st, git.ExportTree, git.DefaultBranch, git.MkTempExport, log)
	go deepWorker.Run(ctx)

	// Staged refresh (spec §8.9): fetch upstream into hidden staging refs, scan
	// the new commits on the fast lane, and serve them only after the cooldown.
	if *refreshEvery > 0 {
		refresher := mirror.NewRefresher(st, worker, deepWorker, reconciler, mirror.RefreshConfig{
			Interval: *refreshEvery, Cooldown: *cooldown, AgeOut: *ageOut, Tick: *refreshTick,
		}, log)
		go refresher.Run(ctx)
		log.Info("refresh enabled", "interval", refreshEvery.String(), "cooldown", cooldown.String(),
			"age_out", ageOut.String())
	} else {
		log.Warn("refresh disabled: mirrors stay at their first-clone state")
	}

	// First fetch triggers both lanes.
	gate := core.New(m, st, scan.FanOut{worker, deepWorker}, log)

	// Identity provider (stage 6a): the local database is the first provider;
	// LDAP/OIDC slot in behind auth.Authenticator later.
	authr := auth.NewDBProvider(st)

	// Web/API surface (stage 6b): the single writer of human intents, on its own
	// port off the git surface. It writes desired state to the DB; the reconciler
	// applies it. The bootstrap admin token (from env, never a flag) mints the
	// first real users; empty means only DB-token users can authenticate.
	if *webAddr != "" {
		secret := webSessionSecret(log)
		secureCookies := envOr("TULLI_WEB_SECURE_COOKIES", "") == "true"
		websrv := web.New(st, authr, os.Getenv("TULLI_BOOTSTRAP_ADMIN_TOKEN"), secret, secureCookies, log).
			WithCooldown(*cooldown)
		go func() {
			log.Info("tulli web listening", "addr", *webAddr)
			if err := http.ListenAndServe(*webAddr, websrv.Handler()); err != nil {
				log.Error("web server exited", "err", err)
				os.Exit(1)
			}
		}()
	}

	// SSH door (second transport onto the same hallway). Optional: only when an
	// address is configured. SSH is authenticated — unknown keys are rejected.
	if *sshAddr != "" {
		hostKey, err := sshsrv.LoadOrCreateHostKey(filepath.Join(*data, "ssh_host_ed25519_key"))
		if err != nil {
			log.Error("ssh host key unavailable", "err", err)
			os.Exit(1)
		}
		ssrv := sshsrv.New(gate, authr, hostKey, log)
		go func() {
			log.Info("tulli ssh listening", "addr", *sshAddr)
			if err := ssrv.ListenAndServe(ctx, *sshAddr); err != nil {
				log.Error("ssh server exited", "err", err)
				os.Exit(1)
			}
		}()
	}

	srv := httpsrv.New(gate, authr, httpBackend, log)
	log.Info("tulli listening", "addr", *addr, "mirrors", mirrorRoot, "upstreamBase", *upstreamBase, "store", storeKind)
	if err := http.ListenAndServe(*addr, srv.Handler()); err != nil {
		log.Error("server exited", "err", err)
		os.Exit(1)
	}
}
