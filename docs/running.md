# Running tulli

How to build, configure and run tulli — natively, via `docker compose`, and
behind a corporate proxy. For *what* tulli is and *why*, see the
[README](../README.md).

## Build & run natively

Needs `git` on `PATH`. For real scanning also `gitleaks` (secrets) and `trivy`
(SBOM/CVE); without them those scans log a "not installed" error and everything
else still works.

```sh
go build -o tulli ./cmd/tulli
TULLI_ADDR=:8080 TULLI_SSH_ADDR=:2222 TULLI_WEB_ADDR=:8081 \
  TULLI_DATA=./data \
  TULLI_BOOTSTRAP_ADMIN_TOKEN="demo-admin" \
  TULLI_SESSION_SECRET="$(head -c32 /dev/urandom | base64)" \
  ./tulli
```

- git over HTTP: `git clone http://localhost:8080/repos/github.com/octocat/Hello-World`
- git over SSH: `ssh://git@localhost:2222/…` (upload your key in the UI first —
  SSH rejects unknown keys)
- browser UI / JSON API: <http://localhost:8081> — sign in with `demo-admin`
- persistence: add `TULLI_DATABASE_URL=postgres://…` (unset ⇒ in-memory store)

### Making it transparent

tulli doesn't intercept the network — you point the *fetcher* at it, so no
manifest or recipe has to change. The URL maps 1:1:
`…/repos/<host>/<owner>/<repo>` ⇔ `https://<host>/<owner>/<repo>`.

```sh
# plain git (and anything that shells out to git)
git config --global \
  url."http://localhost:8080/repos/github.com/".insteadOf "https://github.com/"
git clone https://github.com/octocat/Hello-World     # now fetched through tulli
```

The web UI's **Setup** page (`/setup`) generates the complete version for
each user: rewrite rules for every allowed host and every URL form (`https://`,
`git@host:`, `ssh://`), identity `pushInsteadOf` rules so pushes still go
straight upstream (tulli is read-only), optional bypass prefixes for the repos
you develop yourself, and the `git credential approve` step for the token
(with `http.proactiveAuth = basic`: tulli never answers 401, so git would
otherwise never send it). Set `TULLI_PUBLIC_GIT_URL` / `TULLI_PUBLIC_SSH` so
it shows the right address.

For Yocto, use `PREMIRRORS` pointing at the same prefix. See
[design spec §4](prototype-spec-v2.md).

## Configuration

Every setting is an environment variable; the main ones also exist as flags.

| Env | Flag | Default | Meaning |
|---|---|---|---|
| `TULLI_ADDR` | `-addr` | `:8080` | git-over-HTTP listen address |
| `TULLI_SSH_ADDR` | `-ssh-addr` | *(off)* | git-over-SSH listen address; empty disables SSH |
| `TULLI_WEB_ADDR` | `-web-addr` | *(off)* | web UI + JSON API listen address; empty disables it |
| `TULLI_DATA` | `-data` | `./data` | data dir; mirrors live in `<data>/mirrors` |
| `TULLI_UPSTREAM_BASE` | `-upstream-base` | `https://` | upstream base: a bare scheme, or a URL prefix such as `file:///fixtures` for tests |
| `TULLI_UPSTREAM_HOSTS` | `-upstream-hosts` | *(any)* | upstream hosts tulli mirrors from, comma-separated (`github.com,gitlab.com,codeberg.org`; `host:port` if not the default port). A fetch for any other host is refused before tulli clones anything. Empty or `*` allows any host |
| `TULLI_PUBLIC_GIT_URL` | — | *(unset)* | the git-over-HTTP(S) URL users reach tulli at (`https://git.tulli.example`), as shown on the `/setup` page; may differ from the web UI's hostname. Unset shows a placeholder |
| `TULLI_PUBLIC_SSH` | — | *(unset)* | the git-over-SSH address for `/setup` (`ssh://git@git.tulli.example:2222`) |
| `TULLI_PUBLIC_WEB_URL` | — | *(request host)* | the web UI's public URL (`https://tulli.example`), used in set-password links |
| `TULLI_RECONCILE_INTERVAL` | `-reconcile-interval` | `30s` | period of the reconcile safety sweep (DB verdicts → on-disk enforcement) |
| `TULLI_REFRESH_INTERVAL` | `-refresh-interval` | `24h` | how often each mirror is fetched from upstream into hidden staging refs (plus up to 10% per-repo jitter); `0` disables refresh |
| `TULLI_REFRESH_COOLDOWN` | `-refresh-cooldown` | `72h` | how long a staged upstream change waits, counted from when tulli first saw it, before it is served; `0` = as soon as it is scanned clean |
| `TULLI_REFRESH_AGE_OUT` | `-refresh-age-out` | `2160h` (90 days) | mirrors nobody pulled for this long are not refreshed; the next pull re-activates them |
| `TULLI_REFRESH_TICK` | `-refresh-tick` | `1m` | how often the refresher looks for due refreshes and promotable updates |
| `TULLI_SCAN_BACKFILL` | `-scan-backfill` | `10m` | at start and then on this interval, enqueue the scans a restart dropped or that failed: repos without a finished first secret scan, and default-branch tips the deep lane hasn't scanned; `0` disables |
| `TULLI_TRIVY_DB_REFRESH` | `-trivy-db-refresh` | `24h` | download a fresh trivy vulnerability DB at start and then on this interval (outbound HTTPS to the DB registry; `TRIVY_DB_REPOSITORY` overrides the source); `0` keeps the DB baked into the image |
| `TULLI_SHUTDOWN_TIMEOUT` | `-shutdown-timeout` | `25s` | on SIGTERM, how long in-flight fetches may finish before tulli exits |
| `TULLI_ENV` | — | *(unset)* | `production` turns missing or unsafe settings into startup errors, see below |
| `TULLI_DATABASE_URL` | — | *(unset)* | Postgres DSN; unset ⇒ in-memory (non-persistent). Migrations run on start. |
| `TULLI_BOOTSTRAP_ADMIN_TOKEN` | — | *(none)* | token for the very first admin login |
| `TULLI_SESSION_SECRET` | — | *(random, ephemeral)* | signs session cookies — set it in any real deployment |
| `TULLI_WEB_SECURE_COOKIES` | — | `false` | set `true` when the web port is behind TLS |
| `TULLI_WEB_TRUST_PROXY` | — | `false` | `true` behind a reverse proxy: the login rate limit and audit log use the client address the proxy appends to `X-Forwarded-For`. Only when every request comes through that proxy |

`tullictl`, the admin CLI, reads `TULLI_URL` and `TULLI_TOKEN`. Scripts should
call the API with a bearer token like it does. A write authenticated only by
the browser session cookie must carry the `X-CSRF-Token` header and is
otherwise refused (CSRF protection).

## Running unattended (production mode)

For an instance that runs on its own and follows new images (the homelab
setup in #33), set `TULLI_ENV=production`. tulli then refuses to start, and
lists every problem at once, unless:

- `TULLI_DATABASE_URL` is set, because the in-memory store forgets everything
  on restart;
- with the web UI on, `TULLI_SESSION_SECRET` has at least 32 bytes
  (`openssl rand -hex 32`) and `TULLI_WEB_SECURE_COOKIES=true`, with TLS
  terminating in front, e.g. at nginx;
- `TULLI_UPSTREAM_HOSTS` is set. Without it, anyone who can reach tulli can
  make it clone from any host, including services on your internal network.
  `*` allows any host on purpose;
- `TULLI_BOOTSTRAP_ADMIN_TOKEN`, if set, has at least 24 characters and is not
  `demo-admin`. Unset it once real admin users exist.

### Users and sign-in

People sign in to the web UI with their **email and password**; tokens and SSH
keys are for git and the API only (a personal token no longer opens a web
session). See [spec §5.1](prototype-spec-v2.md).

1. Sign in once with the bootstrap admin token (the "Bootstrap admin" section
   of the login page).
2. Under **Users**, create a person (email, role). tulli shows a one-time
   **set-password link**, valid 24 hours; send it to them. The same button
   issues a new link if they forget their password. With `tullictl`:
   `user-create admin human alice@example.org Alice`, then `password-link <id>`.
3. Once a real admin exists, unset `TULLI_BOOTSTRAP_ADMIN_TOKEN`.

Passwords need at least 12 characters and are stored as argon2id hashes. After
5 failed sign-ins for an account within 15 minutes, that account is refused
until the window passes (20 per source address). Changing the password, or
"Sign out everywhere" on the Account page, ends every other session. Robot
users never sign in to the web UI.

Upgrading from a version with token sign-in: existing people have no email
yet. Give them one under **Users**, then send a set-password link.

Operational contract:

| | |
|---|---|
| Image | `git.mmo.to/qwc-open/tulli:latest`, multi-arch (amd64, arm64), follows `main`; `:main-<sha12>` per commit for rollback |
| Health | `GET :8080/healthz` → `200 ok`, or `503` when Postgres doesn't answer within 5 s. Inside the container: `tulli healthcheck` (exit 0/1) |
| Shutdown | SIGTERM drains in-flight fetches for `TULLI_SHUTDOWN_TIMEOUT` (25 s), then exits 0. Give the container ≥ 30 s (`stop_grace_period`). Clones and ref updates are atomic, so even a hard kill leaves mirrors consistent |
| Upgrades | Migrations run on start, forward-only. A failed migration exits non-zero before anything is served |
| Restarts | Scan queues live in memory. On start, and every `TULLI_SCAN_BACKFILL`, tulli re-enqueues whatever a restart dropped (#37), so a repo cloned just before an update is still scanned. Until then it is served unscanned, as on its first fetch |
| Trivy DB | Refreshed at start and every `TULLI_TRIVY_DB_REFRESH`. A failed download keeps the previous DB |

## Upstream updates: staged, scanned, cooled down

After the first clone, tulli never serves upstream changes directly (spec §8.9).
A refresh, daily or on demand, fetches them into hidden staging refs. Each
change waits there until three things are true:

- the new commits were scanned clean, or their findings were waived;
- the cooldown has passed (72 h by default), counted from when tulli first saw
  the change, not from the commit date;
- for a tag that upstream **moved** to a different commit, a human approved it.

Until then clients keep getting the last good state. The repo page in the web
UI shows the staged updates, when each one will be served, and the decision
history. Held tags also appear on the triage page.

| Action | Who | UI | CLI |
|---|---|---|---|
| Fetch upstream now ("update now"); does **not** skip the cooldown | reviewer | *Update now* on the repo list and repo page | `tullictl refresh <repo>` |
| Release a held tag move | reviewer | *Approve* | `tullictl update-approve <repo> <update> <reason>` |
| Never serve this change | reviewer | *Reject* | `tullictl update-reject <repo> <update> <reason>` |
| Skip the cooldown (the scan still has to be clean) | admin | *Promote now* | `tullictl update-promote-now <repo> <update> <reason>` |
| Per-repo cooldown (`0` = serve as soon as scanned) | admin | *Set cooldown* | `tullictl cooldown <repo> <24h\|default>` |

A secret found in a staged commit is listed under its `refs/tulli/incoming/…`
ref. Waiving it there (override) releases the update. Update ids are shown in
`tullictl repo <id>` under `refresh`.

## Docker compose: the full testing stack

```sh
docker compose up -d --build
```

| Surface | Address |
|---|---|
| git over HTTP | <http://localhost:8080> |
| web UI | <http://localhost:8081> — sign in with `demo-admin` (`TULLI_BOOTSTRAP_ADMIN_TOKEN`) |
| git over SSH | `ssh://git@localhost:2222` |

Defaults: real `https://` upstreams, mirrors and SSH host key in a persistent
`/data` volume, Postgres in a named volume. The image bundles `git`, `gitleaks`,
`trivy` and a pre-warmed vuln DB, so the deep lane scans offline. Every value is
overridable from the shell or a `.env` file. `docker compose down` keeps the
volumes; `down -v` wipes them.

### Real repos for a live demo

```sh
# secrets → auto-quarantine (fast lane, gitleaks)
git clone http://localhost:8080/repos/github.com/trufflesecurity/test_keys   # tiny: 3 HIGH findings (revoked keys)
git clone http://localhost:8080/repos/github.com/Plazmaz/leaky-repo          # ~235 findings, good for the findings UI

# vulnerable dependencies → triage queue (deep lane, Trivy — never auto-blocks)
git clone http://localhost:8080/repos/github.com/OWASP/NodeGoat              # outdated npm deps → many CVEs
```

The first fetch fans out to both lanes. Secrets quarantine almost immediately;
CVEs show up in the **Triage** tab a little later. These repos keep their secrets
on the default branch, so you'll see whole-repo quarantine — the "clean `main`,
one hidden bad tag" case is what the scripted demo shows.

## The scripted demo

`./demo.sh` runs the design-spec §12 acceptance end to end against the compose
stack, with synthetic offline fixtures. The host needs only `git` and `docker`.

```sh
./demo.sh                 # builds fixtures, brings up the stack, walks steps 1–4
docker compose down -v    # tear down
```

It clones a clean repo (→ CLEAN); points a leaky tag at another repo and watches
gitleaks retro-quarantine it (fail-open-once); shows the tag withheld while
`main` still clones; then overrides the finding and watches the reconcile sweep
lift the block.

## Behind a corporate proxy (Zscaler etc.)

If you build or run tulli behind a **TLS-inspecting proxy**, its root CA has to
be trusted, or the image build (fetching gitleaks/trivy and the trivy vuln DB)
and tulli's own HTTPS `git` fetches fail certificate verification. Put your
proxy's root CA (PEM, `.crt` extension) in **`certs/`** and rebuild:

```sh
cp /path/to/zscaler-root.crt certs/
docker compose build          # or: docker build .
```

The Dockerfile adds everything in `certs/*.crt` to the system trust store in both
build stages, so `git`, `curl`, `trivy` and the Go binary trust it at build time
*and* at runtime. An empty `certs/` (the default) changes nothing, and the files
you add there are git-ignored. See [`certs/README.md`](../certs/README.md).

Two more optional knobs (in `docker-compose.yml` / `--build-arg`):

- **Explicit (non-transparent) proxy** — `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY`
  as build args for the image downloads and as env for tulli's runtime
  `git`/`trivy` fetches. The proxy CA still comes from `certs/`.
- **Internal Debian mirror** — `--build-arg APT_MIRROR=http://apt.corp/debian`
  (rewrites both `…/debian` and `…/debian-security`). Keep it HTTP where you
  can: Debian packages are GPG-signed, so the download doesn't need TLS.
