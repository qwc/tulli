# `tulli` — FOSS Repo Proxy Prototype — Design v2

> **Name:** `tulli` (Finnish, *customs*) — a customs house for incoming
> open-source code. Module path `codeberg.org/qwc/tulli`. See `IMPLEMENTATION.md`.

> **Status.** This document is the result of a design discussion that revises
> the original `prototype-spec.md` (referred to below as **v1**). It changes
> several load-bearing decisions in v1 — most importantly it **drops Forgejo
> from the prototype**, **removes the `/register` endpoint**, and **adds
> ref-level (branch/tag) quarantine** to the model. Where v2 contradicts v1,
> v2 wins; where v2 is silent, v1 still applies.
>
> It keeps v1's discipline: things marked "deferred" are deferred on purpose.
> Don't silently expand scope. This is still a thin end-to-end slice, not a
> production system.

---

## 0. What changed from v1, and why

| Area | v1 | v2 | Why |
|---|---|---|---|
| Git server | Forgejo | **Our Go app** (bare repos + `git http-backend` / `git upload-pack`) | Forgejo does five jobs at once and hides the one we're studying: the mirror-and-gate loop. Owning the git server also makes enforcement ours instead of depending on a flag we don't control. |
| Repo registration | `POST /register` before clone | **URL is the trigger** — first fetch lazily mirrors | A register call is not "transparent." The path already carries the upstream identity; that's enough to mirror on the fly. |
| Repo naming | `github.com--owner--repo` (flattened) | **`github.com/owner/repo`, 1:1 with the URL** | We own storage now, so the path *is* the identity. No flattening, no round-trip hack. |
| Enforcement | Forgejo `archived` flag (unverified whether it blocks clone) | **Gate in our git handler** (`ERR` pkt-line / SSH stderr; `uploadpack.hideRefs`) | The v1 #1 risk ("does archive actually block clone?") disappears — we *are* the server. |
| Quarantine granularity | Repo only (commit-level explicitly out of scope) | **Repo AND ref (branch/tag/reference)** | Repos aren't born malicious. A poisoned tag or compromised branch arrives later. Repo-granular can't express "main clean, evil quarantined." |
| Identity | Out of scope; log source IP | **First-class: SSH pubkeys + HTTP tokens, self-service key upload** | "Notify affected users" is impossible without identity. IP-as-identity was always a placeholder. |
| Scan model | One scan per mirror-sync | **Two job types (on-update + on-timer), scanner-specific** | gitleaks and Trivy live at opposite ends of the history/state axis and need different cadences (see §8). |

---

## 1. Design theses (the "why" behind the shape)

1. **The proxy is the enforcement point.** We own the git server, so a
   quarantine decision is one check at the top of the fetch path — not a
   property of some downstream tool's flag.
2. **Transparent means "don't change the developer's workflow," not "intercept
   the network."** We achieve it by configuring the *fetcher* (git config /
   Yocto mirrors), not by MITM. See §4.
3. **The URL is dumb and total.** `…/repos/<host>/<owner>/<repo>` maps 1:1 to
   `https://<host>/<owner>/<repo>`. The rewrite the client uses and the
   upstream we mirror from stay in perfect correspondence *because* nothing is
   aliased or shortened. Keep it that way.
4. **Repositories rot after approval.** Continuous, ref-aware monitoring — not
   one-time gatekeeping — is the point. The data model and scan cadence must
   reflect that from day one, even where enforcement is still coarse.
5. **Fail open once, then quarantine retroactively.** A first fetch of an
   unscanned ref is served; the scan runs async; if it's bad, we quarantine
   *that ref* and notify exactly the people it reached. This matches thesis 4
   better than fail-open-forever or fail-closed-always.

---

## 2. Architecture: a Go front-door over bare git

```
   git over HTTPS ──▶┌──────────────────────────────────────────┐
   git over SSH   ──▶│  transports (thin adapters)              │
   browser        ──▶│  httpsrv · sshsrv · web                  │
                     └───────────────────┬──────────────────────┘
                                         │ one call into…
                     ┌───────────────────▼──────────────────────┐
                     │  core "hallway" (transport-agnostic)      │
                     │  identity → resolve → ensure-mirrored →   │
                     │  gate → serve → audit                     │
                     └──────┬───────────────────────┬────────────┘
             enqueue on     │                       │ reads current verdict
             ref update     ▼                       ▼
                     ┌────────────┐            ┌────────────┐
                     │ scan       │            │ store      │
                     │ workers    │───────────▶│ Postgres   │
                     │ (registry) │            │            │
                     └────────────┘            └────────────┘
   on-timer sweep ──────▲ (Trivy re-scan of live tips)
```

**The core hallway** is where everything interesting lives. HTTP and SSH are
~150 lines of adapter each that translate their transport into one call into
the hallway:

```
identity  ← who is this?            (SSH pubkey | HTTP token)
resolve   ← which upstream repo?    (parse the path)
ensure    ← mirrored? else lazy-clone --mirror
gate      ← current verdict(repo, requested-ref) → refuse-with-message | allow
serve     ← hand bytes to git       (http-backend for HTTP, exec for SSH)
audit     ← record (identity, repo, ref, commit, ts, bytes)
```

Do **not** build "an HTTP git server" and "an SSH git server" as two things.
Two doors, one hallway.

### 2.1 Storage layout

- Bare mirrors on disk, path mirrors the URL 1:1:
  `${DATA}/mirrors/github.com/<owner>/<repo>.git`
- Created via `git clone --mirror <upstream>` on first request —
  **anonymously** (upstreams are public FOSS; private repos are out of scope, so
  there are **no upstream credentials** and no credential store). **The first
  fetch blocks while this clone runs** — for a large upstream (kernel-scale)
  that can be minutes, and the client's `git` just waits. This is an **accepted
  shortcut for the prototype** (§11.2); the async "mirroring, retry shortly"
  response is deferred.
- Refreshed via `git remote update` on a timer (see §8).
- No Forgejo, no flattening. If Forgejo returns later (§11) it is a *separate
  consumer* with its own storage — nothing reads both layouts, so divergence
  is a non-problem.

### 2.2 Suggested Go package layout

```
cmd/gitproxy         main; wires everything
internal/httpsrv     smart-HTTP handlers, handoff (Strategy A/B)
internal/sshsrv      x/crypto/ssh server, pubkey auth, exec dispatch
internal/web         self-service UI (login, upload key, verdicts)
internal/git         path resolve, lazy mirror, handoff, pkt-line helpers
internal/auth        identity: pubkey fingerprint → user, token → user
internal/gate        verdict resolver (most-specific-wins)
internal/scan        Scanner registry + workers (fast lane / deep lane)
internal/mirror      refresh + re-scan scheduler
internal/store       Postgres access
```

---

## 3. Git transports and handoff

### 3.1 HTTP (smart protocol)

Handlers:

```
GET  /repos/{host}/{owner}/{repo}/info/refs?service=git-upload-pack
POST /repos/{host}/{owner}/{repo}/git-upload-pack
```

**Handoff strategy — start simple, keep it swappable:**

- **Strategy A (build now): shell out to `git http-backend`.** Go's built-in
  `net/http/cgi.Handler` drives it. Least code, battle-tested protocol
  handling. Set `GIT_PROJECT_ROOT`, `GIT_HTTP_EXPORT_ALL=1`, `REMOTE_USER` =
  resolved identity. Downside: git owns the byte stream once you hand off, so
  you cannot inject messages into a *successful* fetch.

- **Strategy B (deferred): drive `git upload-pack --stateless-rpc` yourself.**
  You write the `info/refs` advertisement wrapper and stream upload-pack's
  stdout. More code (~a screen of pkt-line handling), but you **own the
  stream**, which is what unlocks (a) sideband success-messages and (b)
  reachability-aware want-rejection (§7). Adopt B once — you get both.

Keep the handoff behind an interface so A→B is a swap, not a rewrite.

### 3.2 SSH

Run an **in-process SSH server** (`golang.org/x/crypto/ssh`) — *not* system
`sshd` + `authorized_keys`. This is the Gitea/Forgejo model, chosen for the
same reason: pubkey→identity lookup and command dispatch live in our code.

- `PublicKeyCallback`: compute `ssh.FingerprintSHA256(key)`, look up in
  `ssh_keys` → identity. Unknown key → reject.
- Client sends exec request `git-upload-pack '/github.com/owner/repo'`.
- Parse it, run the **same hallway** (resolve → ensure → gate → serve), then
  exec `git upload-pack <path>` wired to the SSH channel.

### 3.3 Messages git shows the developer

Two distinct channels, mapped to two needs:

- **Block message (build now).** Git renders an `ERR` pkt-line as
  `remote: <msg>` and aborts. On quarantine we respond to `info/refs` with the
  advertisement content-type and a single `ERR` packet — **before** any
  handoff, so this works under Strategy A:

  ```
  remote: ERR git-proxy: repo QUARANTINED — 3 HIGH secrets (gitleaks).
          See http://proxy.internal/repos/…
  ```

  Over SSH the equivalent is: write the message to the exec session's
  **stderr** and exit non-zero (git surfaces remote stderr as `remote:`).

- **Success/info message, incl. the hidden-refs notice (deferred, needs Strategy
  B).** The sideband (band 2, the channel git's own "Counting objects…" rides)
  lets us prepend our own lines to a *successful* fetch:

  ```
  remote: ✔ git-proxy: mirror of github.com/owner/repo, synced 5m ago
  remote: ✔ scanned 2m ago — CLEAN (gitleaks, trivy)
  remote: ⚠ git-proxy: 1 ref hidden on this repo (QUARANTINED) — see <web>
  ```

  This is where a **ref-level quarantine notice** belongs: a `hideRefs` block is
  *silent* to the git client under Strategy A (a full clone simply omits the ref;
  `clone -b <hidden>` gets git's own "not found"), because we can't emit a
  per-ref `remote:` message without being inside the upload-pack stream (= driving
  upload-pack ourselves, Strategy B). Prepending band-2 packets under Strategy A
  (we hand off to `git http-backend`) would corrupt the response. The *reason* is
  already stored on every verdict, so this notice — and the out-of-band "why" via
  the **web/triage UI** — is a broadcast-only addition once Strategy B / the web
  frontend lands, not new plumbing. **Decided:** we do **not** add any status/HTTP
  surface to the git-serving process to carry this (that would bleed the web
  concern onto the public git port); the notice waits for its proper channels.

  **Update (§5.4, 2026-12-14):** a narrow way in under Strategy A after all.
  A writer that understands only the pkt-line framing of a protocol v2
  `fetch` response inserts one band-2 packet before its final flush and
  otherwise passes the stream through byte for byte. It adds no surface to
  the git port. It first carries the sign-in window warning; the hidden-refs
  notice can follow on it.

  **Update (§5.9, 2026-12-18):** it also carries the anonymous-fetch warning
  and the hidden-refs notice.

---

## 4. The "transparent" seam: configure the fetcher, not the manifest

We do **not** edit Zephyr `west.yml` or Yocto recipes/layers. We configure the
layer *below* them, once per CI image / dev machine.

- **Git-level (universal).** `url.<proxy>.insteadOf` rewrites any git URL:

  ```
  git config --global \
    url."http://proxy.internal/repos/github.com/".insteadOf "https://github.com/"
  ```

  Covers plain git, submodules, and **west** (west just shells out to git, so
  it inherits this — manifests untouched).

- **Yocto-native.** bitbake's `PREMIRRORS` / `SOURCE_MIRROR_URL` is the
  purpose-built "fetch from our mirror first" mechanism — a few lines in
  `local.conf`/distro config, no recipe edits. Where bitbake shells out to git,
  the global `insteadOf` catches it too (belt and suspenders).

**Invariant:** because the URL is dumb and total (thesis 3), the rewrite target
and the mirror source are always the same string transform. The moment anyone
aliases or shortens URLs, this breaks. Don't allow it.

---

## 5. Identity & self-service

Identity is first-class in v2 (v1 punted). This is **downstream** identity —
*our* users (CI / devs) pulling *through* the proxy, for audit + precise notify.
It is unrelated to upstream: upstreams are public FOSS fetched anonymously
(§2.1), so there are no upstream credentials to manage. Minimum:

- `users`, `ssh_keys` (fingerprint → user), `tokens` (hashed, for HTTPS).
- **Self-service web frontend:** session login → paste public key → we compute
  the fingerprint and store it; same page mints an HTTP access token.
- Identity flows into `access_events`, which is what makes retroactive
  notification *precise* ("you pulled `evil@abc123`, now quarantined") instead
  of "someone from this IP touched this repo."

**Login mechanism (stage 6b-ui; SUPERSEDED by §5.1 for humans).** Sessions are the permanent
abstraction; *credentials* (a token now; LDAP/OIDC later; passwords maybe never)
only **establish** a session. So the browser login page takes a **token** — the
same per-user token that authenticates the API and tullictl — and mints a
session cookie; no passwords are built (LDAP/OIDC in 6e cover humans). The login
form's token field later grows "Sign in with LDAP/OIDC" buttons beside it, and
nothing built now is discarded.

The session cookie is a stateless HMAC-signed `{uid, exp}` (secret from
`TULLI_SESSION_SECRET` so a carved-out web replica validates it too — §4); the
**role/kind are re-resolved from the DB per request**, so demoting or disabling a
user takes effect immediately (revocation, not stale-until-expiry). The bootstrap
admin token logs in the same way (synthetic admin session) so the first admin can
sign in before any user row exists. OIDC/SSO remains deferred to 6e behind the
`auth.Authenticator` seam.

### 5.1 Accounts & credentials (decided 2026-12-08)

The 6b-ui model let one token do three jobs: web login, API and git. That token
sits in a credential store on every machine a person uses, so anyone who reads
it there gets a web session with the person's full role. v2 separates the two
kinds of credential:

- **People sign in to the web UI** with email + password, and later with LDAP
  or OIDC through the same login page.
- **Machines use tokens and SSH keys** for git and the API. A token never opens
  a web session.

Local accounts stay underneath LDAP/OIDC permanently: the break-glass admin,
robots and small installs need them.

**Identity.**
- `users.id` stays the key. Email is the sign-in name, not the key: addresses
  change, and LDAP/OIDC identify people by a stable subject.
- Humans have a required, case-insensitive unique `email` and an optional
  display name. The UI and audit trail show the display name if set, else the
  email. Existing user names become display names; existing humans have no email
  and cannot sign in until an admin sets one (breaking change, accepted for the
  prototype).
- Robots have a name, no email and no password, and never sign in to the web UI
  (#2).
- Later, a `user_identities (provider, subject) → user_id` table maps LDAP/OIDC
  accounts. LDAP must supply the `mail` attribute. An external login links to
  an existing account by email only when the provider marks the email as
  verified; otherwise anyone who can register that address with some provider
  could take the account over.

**Passwords.**
- argon2id (`golang.org/x/crypto/argon2`), at least 12 characters, no
  character-class rules.
- Nobody types a password for someone else. The admin creates the user and gets a
  **one-time set-password link** (valid 24h, stored hashed; issuing a new one
  voids the old). The same link resets a forgotten password. With SMTP
  configured it is mailed; without, the admin copies it from the UI.
- Changing a password needs the current one. Using a link or changing the
  password logs out the user's other sessions.
- Login failures look identical whether the email exists or not, and cost the
  same time. Failures are rate-limited per account and per IP in memory
  (per process; good enough for one instance). After 5 failures for one
  account in 15 minutes, that account's logins are refused until the window
  passes; the bootstrap admin token is unaffected.

**Sessions.** The cookie becomes a signed `{uid, epoch, exp}`. `users.session_epoch`
is compared on every request (the user row is already re-read per request).
Bumping it logs the user out everywhere: on password change, on a used reset
link, and from a "sign out everywhere" button.

**Server-side sessions (decided 2026-12-17; #7).** The signed cookie above has
one gap: "Sign out" only deletes the cookie in the browser, so a copied cookie
keeps working until it expires. Sessions therefore move into the database.
- The cookie holds only a random 32-byte session secret. The `web_sessions`
  table stores its SHA-256 hash, never the secret, with the user, created,
  last seen, expiry, client IP and user agent (cut to 200 characters). The row
  id names a session in the UI and the API; it is not a credential.
- Every request looks the session up by hash. A missing or expired row means
  "not signed in". The user row is still re-read, so disable, demotion and the
  epoch check work as before.
- **Sign out deletes the row**, so the cookie is dead at once, wherever a copy
  of it is.
- Each row records the user's `session_epoch` at sign-in. A row from an
  older epoch is dead: refused at lookup and hidden from lists. So every
  epoch bump (password change, used reset link, "sign out everywhere", TOTP
  on, admin TOTP reset, disable, SSO conversion) ends all older sessions
  without each of those code paths having to touch the sessions table. Dead
  rows are deleted when that user next signs in; "sign out everywhere" also
  deletes them at once.
- Lifetime stays an absolute 12 hours from sign-in; there is no idle timeout
  and no sliding renewal. Last seen is written at most once a minute, so a
  page view does not always cost a write. Expired rows are deleted when
  someone signs in.
- Bootstrap-admin sessions are rows too (no user; the user column is NULL), so
  signing out ends them as well. Unsetting the bootstrap token still voids
  them all.
- **Account page:** lists your sessions (created, last seen, IP, browser),
  marks the current one, and lets you end any of them.
  **Users page:** an admin can end all of a person's sessions.
- **API** (#50: sessions are not configuration, but no feature is UI-only):
  `GET /api/sessions`, `DELETE /api/sessions/{id}` for your own;
  `GET /api/users/{id}/sessions`, `DELETE /api/users/{id}/sessions/{sid}`
  and `DELETE /api/users/{id}/sessions` (all) for admins. A DELETE of a
  session that is gone returns 404. The response never contains the secret.
  Bearer-token requests have no session of their own.
- The CSRF token stays an HMAC of the cookie value under the session secret;
  it is only accepted while the session row exists.
- Ending sessions is audited (`session.revoke`, with who and whose); sign-in
  and sign-out are already audited.
- Rollout: the first start with this change does not accept the old signed
  cookies, so everyone signs in once more.
- Security tests: a signed-out cookie is refused; a cookie of a deleted
  session is refused; an epoch bump refuses every older cookie; one user
  cannot list or end another user's session (404, not 403, so ids are not
  probed); the stored row does not contain the cookie value.

**Bootstrap admin.** `TULLI_BOOTSTRAP_ADMIN_TOKEN` keeps working for the API and
for web login (a separate field on the login page, shown only when the token is
configured). It exists to create the first real admin and that admin's
set-password link; the operator unsets it afterwards.

**Scoped tokens** (second PR). A token has a name ("laptop", "ci-runner"),
scopes, created/last-used times, an optional expiry, and can be revoked. Users
manage their own on the Account page; a new token is shown once.
- `git`: fetch only.
- `api:read`: read-only API.
- `api`: the API with the user's full role.
Existing tokens migrate to `git` + `api`. `last_used_at` is written at most once
a minute per token. The setup page (#20) then mints a `git` token on the spot,
and login sends a user with no token or key to `/setup`.

**Mail** (third PR). One SMTP sender (`TULLI_SMTP_URL`, `TULLI_MAIL_FROM`), shared
with the notification sinks (#5). Links in mail need the web UI's address:
`TULLI_PUBLIC_WEB_URL` (on its own setting, since git may live on another
hostname). Without it, a copied link uses the host the admin's browser used.

**Logging** (fourth PR).
- Operational logs: JSON on stdout shaped after the Elastic Common Schema,
  with `TULLI_LOG_LEVEL` and `TULLI_LOG_FORMAT` (json|text).
- A separate **audit stream** with fixed event shapes: sign-in and failure,
  link issued and used, password changed, token created and revoked, blocks,
  waivers, triage decisions, promotions.
- ELK and similar systems collect stdout through Filebeat, Fluent Bit or Vector;
  tulli does not talk to Elasticsearch itself. A pushed audit sink is the
  `audit` webhook event (§5.2); syslog is not planned.
- Until then, the account PRs log audit events through `slog` with an
  `event.action` attribute, so the logging PR only changes the format.

**Later:** LDAP and OIDC (6e; OIDC in §5.4), then TOTP (§5.5). The login flow is built as a sequence
of steps from the start, so a second factor slots in after the password.

**Schema sketch.**
```sql
ALTER TABLE users
    ALTER COLUMN name DROP NOT NULL,              -- display name; robots: required (app)
    ADD COLUMN email          TEXT,               -- humans: required (app); robots: NULL
    ADD COLUMN password_hash  TEXT,               -- argon2id PHC string; NULL = no password
    ADD COLUMN session_epoch  BIGINT NOT NULL DEFAULT 0;
-- name uniqueness only matters for robots now
CREATE UNIQUE INDEX users_email_key ON users (lower(email));

CREATE TABLE account_links (                      -- one-time set-password links
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_by  BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- second PR
ALTER TABLE tokens
    ADD COLUMN name          TEXT NOT NULL DEFAULT '',
    ADD COLUMN scopes        TEXT[] NOT NULL DEFAULT '{git,api}',
    ADD COLUMN last_used_at  TIMESTAMPTZ,
    ADD COLUMN expires_at    TIMESTAMPTZ,
    ADD COLUMN revoked_at    TIMESTAMPTZ;
```

### 5.2 Webhook sinks (decided 2026-12-12; #5)

Mail tells the people who fetched a quarantined repo. Webhooks tell systems
and rooms: a reviewers' Matrix room, a phone through ntfy, or anything that
takes signed JSON. They sit next to the mail notifier and do not replace it.

**A webhook is a stored object** (IaC guardrail, #50). Each one is a row with a
stable ID, managed through the API. There is no env-only webhook config.

| Field | Meaning |
|---|---|
| `name` | unique label |
| `format` | `json`, `matrix`, `ntfy` or `teams` (see below) |
| `url` | `json`: the endpoint; `matrix`: the homeserver base URL; `ntfy`: the server base URL; `teams`: empty |
| `target` | `matrix`: the room ID (`!abc:example.org`); `ntfy`: the topic; `json`, `teams`: empty |
| `events` | which event types it receives (non-empty subset) |
| `secret_ref` | where the secret lives (below); `matrix` and `teams` require one |
| `enabled` | a disabled webhook gets no new deliveries; its pending ones are cancelled |

API (admin only), all idempotent, returning what they accept:
`GET/POST /api/webhooks`, `GET/PUT/DELETE /api/webhooks/{id}` (404 once gone),
`POST /api/webhooks/{id}/test` (sends a `test` event now), `GET
/api/webhooks/{id}/deliveries`, `POST /api/webhooks/{id}/deliveries/{did}/redeliver`.
The admin UI is a client of this API.

**Secrets stay out of the database.** `secret_ref` is a reference, not the
secret, so it is readable through the API and safe in Terraform state:

- `env:TULLI_WEBHOOK_SECRET_<NAME>`: only env vars with this prefix, so a
  webhook cannot be pointed at `TULLI_SESSION_SECRET` or the SMTP password
  and send it to a URL of the admin's choice.
- `file:<name>`: a file directly inside `TULLI_WEBHOOK_SECRETS_DIR`
  (default `/run/secrets`); no path separators, no `..`.

The reference is resolved at send time. A missing or unreadable secret fails
that delivery with a clear error; it never blocks startup. What the secret
does depends on the format.

**Formats.**

- `json`: `POST url` with `{"type", "id", "timestamp", "data"}`, signed per
  [Standard Webhooks](https://www.standardwebhooks.com/): headers
  `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64
  HMAC-SHA256 of "id.timestamp.body">`. The secret is the HMAC key; without
  one the request goes unsigned (receivers should insist on one).
- `matrix`: a Matrix room has no incoming webhook, so tulli posts as a bot
  account through the client-server API: `PUT
  {url}/_matrix/client/v3/rooms/{target}/send/m.room.message/{txnId}` with
  `Authorization: Bearer <secret>` (the bot's access token). The message is an
  `m.notice` (bots don't react to notices) with a plain `body` and an HTML
  `formatted_body`. `txnId` is derived from event ID + webhook ID, so the
  homeserver drops a retry it has already accepted. **Unencrypted rooms only**:
  posting into an E2EE room would need a full crypto client; out of scope.
- `ntfy`: `POST {url}/{target}` with plain text as body (no Markdown: ref
  names come from upstream and could smuggle links) and headers `Title`,
  `Tags`, `Click` (link to the repo page) and `Priority`:
  `high` for `quarantine`, `default` for `triage.pending`, `low` for `audit`.
  An optional secret is sent as `Authorization: Bearer` (an ntfy `tk_…` token)
  for a protected topic. ntfy does not deduplicate, so a retry may show twice.

- `teams` (added 2026-12-15): Microsoft Teams through a channel's
  Workflows trigger ("When a Teams webhook request is received"; the old
  Office 365 connectors are retired). `POST` of `{"type": "message",
  "attachments": [Adaptive Card]}`: the title (in the `Attention` colour for
  `quarantine`) and the text as `TextRun`s, which Teams shows without
  Markdown, so upstream ref names cannot become links; an `Action.OpenUrl`
  button to the repo page. **The Workflows URL is the secret**: its `sig=`
  parameter lets anyone post. So `url` and `target` stay empty and
  `secret_ref` holds the URL (`https://` only), which keeps it out of the
  database, the API, the UI and Terraform state. Errors stored in
  `last_error` never carry it: a URL secret is also scrubbed by its path,
  query and query values, and a request error names only the host. Teams
  does not deduplicate; a retry may post twice.

Slack-compatible (`{"text"}`, also Mattermost / Rocket.Chat / Discord) is a
later format if someone asks.

**Events.** Every event has a UUID, a type, a timestamp and a `data` object;
the text formats render a one-line summary plus a link to the web UI
(`TULLI_PUBLIC_WEB_URL`, omitted when unset).

- `quarantine`: the notice the reconciler already produces (§6d): `repo_id`,
  `repo`, `repo_wide`, `refs`, `reason`, `recipient_count`. **No names or
  addresses of the people who fetched** (§5.9): a webhook hands data to
  another system, and the people concerned are mailed anyway.
- `triage.pending`: something waits for a human. One event per scan that adds
  new findings to the review queue (counts by severity, not one event per
  CVE; Trivy can report hundreds), and one per moved tag held for triage
  (§8.9).
- `token.expiring`: a robot token expires within 14 days (§5.6): `robot_id`,
  `robot`, `token_id`, `token` (its name), `expires_at`, `days_left`.
- `audit`: the audit stream (§5.1, *Logging*) pushed out, one event per record,
  `data` = the ECS fields. Opt-in per webhook; it is noisy in a chat room.
  Records are handed over from the logger without waiting for the database:
  a bounded queue (1000) feeds the outbox, and when it is full, records are
  dropped for webhooks with a warning. stdout and the audit file always get
  every record, so the webhook is a convenience feed, not the audit of record.
- `test`: sent only by the test endpoint.

New types are added as needed; promotions, scan completions and the like are
left out until someone wants them.

**Delivery: a durable outbox, at least once.** The homelab instance restarts on
every push to main, so retries cannot live in memory.

- When an event fires, one `webhook_deliveries` row per enabled, subscribed
  webhook is written. For `quarantine` this happens next to the
  `notifications` row, whose `payload_path` becomes `event:<uuid>` (replacing
  the `log:` placeholder).
- A worker claims due rows (`FOR UPDATE SKIP LOCKED`, so a second instance is
  safe later), sends them, and records status, response code and error.
- 2xx = delivered. Network errors, 5xx, 408 and 429 are retried with
  exponential backoff (honouring `Retry-After`) for up to 24 hours; other 4xx
  fail at once (a bad token or a bot not in the room won't fix itself).
  After that the row is `failed`, visible in the UI and API, and can be
  redelivered by hand.
- Delivered and failed rows are pruned after 30 days.
- Receivers deduplicate on the event ID (`webhook-id` for `json`).

**Outbound requests.** `http`/`https` only; redirects are not followed; 10 s
timeout; the response body is read up to 64 KiB and dropped. Private addresses
are allowed: only an admin can create a webhook, and homelab targets (a LAN
ntfy or homeserver) are private. Values from upstream (ref names, reasons) are
escaped in the Matrix HTML and kept to one line in ntfy headers.

**Cadence (§11.6).** One delivery per event for now. A digest would be another
consumer of the same events; the outbox does not preclude it.

**Order of PRs.** (1) this section; (2) webhooks CRUD, the outbox and worker,
signing, the three formats, `quarantine` + `triage.pending` + `test`; (3) the
`audit` event type.

**Tests.** The signature against the Standard Webhooks test vector; Matrix
`txnId` stable across retries; ntfy headers; `secret_ref` refuses names outside
the prefix and paths outside the directory; retries survive a restart (real
PG); disabled or deleted webhooks get nothing more; redirects not followed;
no email in payloads; hostile ref names escaped.

```sql
CREATE TABLE webhooks (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    format      TEXT NOT NULL CHECK (format IN ('json','matrix','ntfy','teams')),  -- teams: 00021
    url         TEXT NOT NULL,
    target      TEXT NOT NULL DEFAULT '',
    events      TEXT[] NOT NULL,
    secret_ref  TEXT NOT NULL DEFAULT '',
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE webhook_deliveries (
    id              BIGSERIAL PRIMARY KEY,
    webhook_id      BIGINT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event_id        UUID NOT NULL,
    event_type      TEXT NOT NULL,
    payload         JSONB NOT NULL,          -- the event; rendered per format at send time
    state           TEXT NOT NULL DEFAULT 'pending'
                    CHECK (state IN ('pending','delivered','failed','cancelled')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_status     INTEGER,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at    TIMESTAMPTZ,
    UNIQUE (webhook_id, event_id)
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (next_attempt_at)
    WHERE state = 'pending';
```

### 5.3 Runtime settings (decided 2026-12-14)

An admin of a running instance should not have to edit startup variables and
restart to change which hosts tulli mirrors or which addresses it hands out.
The `settings.Provider` seam from #39 was built for this. Today its only
implementation is `settings.Static`, filled from env at boot.

**Rule: stored value > env value > built-in default.** The env value is the
start value. A value an admin stores through the API or UI wins over it.
Resetting the setting deletes the stored value, so the env value (or the
default) applies again. Env stays fully supported: an instance configured only
through env behaves exactly as today.

**Only known keys, typed and validated.** The settings are a fixed registry in
code, not a free-form key/value store. Each entry has:
- a stable key (its ID for the API and a future Terraform resource),
- a type,
- the env variable it starts from,
- a default,
- the same parser and validator the env value goes through today.

A value that fails validation is refused (`400`) and nothing is stored.

| Key | Type | Env | Default |
|---|---|---|---|
| `upstream_hosts` | list of `host` or `host:port`, or `["*"]` | `TULLI_UPSTREAM_HOSTS` | unset (see below) |
| `public_git_url` | `http(s)://host[:port][/prefix]` | `TULLI_PUBLIC_GIT_URL` | empty |
| `public_ssh_url` | `ssh://user@host[:port]` | `TULLI_PUBLIC_SSH` | empty |
| `public_web_url` | `http(s)://host[:port][/prefix]` | `TULLI_PUBLIC_WEB_URL` | empty |
| `refresh_cooldown` | duration, ≥ 0 | `TULLI_REFRESH_COOLDOWN` | `72h` |

`refresh_cooldown` is the instance default. The per-repo cooldown
(`PUT /api/repos/{id}/cooldown`) still overrides it.

**Stays env only.** Settings that need a restart anyway: listen addresses,
`TULLI_DATABASE_URL`, `TULLI_DATA`, `TULLI_ENV`, log format, and the worker
intervals (refresh tick, reconcile, backfill, trivy DB). LDAP and SMTP stay
env for now. They can move here later key by key, with no change to the API
shape. **Secrets never enter this table.** Passwords, tokens and the session
secret stay in env vars or files.

**API** (admin only; CSRF on the UI forms; every write audited):
- `GET /api/settings` lists every key with its view.
- `GET /api/settings/{key}` returns the view of one key. An unknown key is a
  `404`.
- `PUT /api/settings/{key}` with body `{"value": …}` stores the value and
  returns the new view. It is idempotent: putting the same value again changes
  nothing and writes no audit line.
- `DELETE /api/settings/{key}` deletes the stored value, returns `204`, and is
  idempotent. The key still exists afterwards: a GET returns `source: "env"`
  or `"default"`, not a `404`.

The view of a key:

```json
{"key": "upstream_hosts", "value": ["github.com", "gitlab.com"],
 "source": "stored", "env_value": ["github.com"], "default": null,
 "updated_by": "alice", "updated_at": "2026-12-14T10:00:00Z"}
```

For a future Terraform `tulli_setting` resource this maps directly. Create and
update are a PUT, destroy is a DELETE. A read that returns `source` other than
`stored` means the resource is gone. Values are JSON: lists are arrays,
durations are Go duration strings (`"72h"`).

**Propagation.** The provider keeps an immutable snapshot behind an atomic
pointer, so the gate does no database read per fetch. A write swaps the
snapshot in the same process before the API answers, so the next fetch sees the
new value. A reload every minute picks up changes made by another replica or
directly in the database. The refresher and `/setup` read through the provider
on every use, so a change needs no restart.

**Bad stored value at boot.** A newer tulli may validate more strictly than
the one that stored the value. A stored value that no longer validates is
skipped: tulli logs an error, the env value (or the default) applies, and the
settings page marks the key `invalid` with the reason. tulli does not refuse to
start, because fixing the value needs the running API.

**`upstream_hosts` and production mode.** Today production mode refuses to
start without `TULLI_UPSTREAM_HOSTS`. With a stored layer, an admin can set it
from the UI after the first boot. So the rule becomes:
- Production with no value at all (none stored, no env) **fails closed**. No
  host is mirrored, the log warns at boot, and the admin pages show a banner
  until a value is set.
- `["*"]` stays the explicit way to allow any host.
- Production refuses an empty list through the API. `*` is the only way to
  opt out, and "nothing allowed" is the unset state above.
- Outside production nothing changes: unset still means any host, with a
  warning.

**Removing a host** stops serving its mirrors at the next fetch. This is the known gap noted in
`docs/IMPLEMENTATION.md`: the refresher keeps fetching them until they are removed (#24).
The UI asks for confirmation and names how many mirrored repos sit on hosts
that would no longer be allowed. The API does not ask; its caller is assumed to
know what it is doing.

**UI.** An admin page, `/settings` (next to `/users` and `/webhooks`), shows
one row per key:
- the effective value,
- a source badge (`stored`, `env` or `default`, plus `invalid`),
- the env value next to it, for comparison,
- an edit form and a "reset to env" button.

The placeholder on `/setup` for an unset public URL links to this page instead
of naming the env variable.

**tullictl:** `settings`, `setting KEY`, `setting-set KEY VALUE`,
`setting-reset KEY`.

**Audit and webhooks:** actions `setting-update` and `setting-reset` (written
only on a real change), with `tulli.setting.key`, `.old`, `.new` and the
actor. They go to the audit log and so to the `audit` webhook event. No
setting value is a secret, so logging the values is fine.

**Tests** (security properties first):
- Removing a host through the API blocks the next fetch from it, with no
  restart.
- Production with no value refuses every host.
- A stored value wins over env, and a reset falls back to env.
- An invalid value is refused and not stored.
- A non-admin gets `403` on every write.
- A stored value that no longer validates at boot falls back to env and is
  reported.
- The store contract runs on Mem and on real PG.

**Vanity import hosts.** The host to allow is the one git talks to, which is
not always the one in an import path. `golang.org/x/mod` with
`GOPROXY=direct` reads a `go-import` meta tag and then runs git against
`go.googlesource.com`. That host goes into `upstream_hosts`; `golang.org` alone
does nothing. The settings page says so next to the host list.

**Keeping developer configs current.** `/setup` and `/setup/tulli.gitconfig`
are built on every request, so they follow the settings immediately. A copy a
developer already saved does not. A removed host fails visibly: the old
`insteadOf` still sends the fetch to tulli, and the gate refuses it with its
message. **An added host fails silently**: the stale copy has no rule for it,
so git fetches straight upstream, unscanned. Refreshing must therefore be
cheap:
- `GET /setup/tulli.gitconfig` accepts a `git`-scoped token as a bearer token,
  besides the session and the `api:read` scope. The fragment holds no secret,
  and a token that may fetch through tulli may read where to fetch.
- `/setup` shows a refresh one-liner that reproduces the current choices
  (transport, bypass prefixes) and reads the token from the git credential
  helper, where the HTTPS step already put it:

  ```sh
  curl -fsS -o ~/.config/git/tulli.gitconfig \
    -H "Authorization: Bearer $(printf 'url=https://git.tulli.example\n\n' | GIT_TERMINAL_PROMPT=0 git credential fill | sed -n 's/^password=//p')" \
    'https://tulli.example/setup/tulli.gitconfig?bypass=github.com%2Fmyorg'
  ```

  It is safe to rerun from cron or a dotfiles script.
- The fragment starts with a marker comment naming the allowed hosts and a
  short revision: the first 12 hex digits of the SHA-256 of the rest of the
  fragment. `/setup` shows the current revision, so a developer can compare it
  with the first line of their file. The revision needs no storage.
- An admin who wants a notice when a host is added can route the
  `setting-update` audit event to a team room through an `audit` webhook
  (§5.2). No new code.

**Decided** (2026-12-14):
1. *Pinning* a key to its env value (read-only in the API) is not in v1. Add
   `TULLI_SETTINGS_LOCKED=key,…` (API `409`) when someone asks.
2. `refresh_cooldown` is in the first cut. The refresher reads it from the
   provider on every tick.
3. Production mode no longer refuses to start without `TULLI_UPSTREAM_HOSTS`.
   No value at all fails closed (no host mirrored, a log warning at boot, a
   banner on the admin pages), so a fresh instance can be configured entirely
   from the UI.

**Later (addon):** paste any text, such as a `go mod download -x` log, a lock
file or a CI log, into the settings page, and tulli extracts the hosts it names
and offers them as additions. Only a suggestion; the admin still saves.

```sql
CREATE TABLE settings (
    key         TEXT PRIMARY KEY,           -- a registry key; unknown keys are refused in code
    value       JSONB NOT NULL,
    updated_by  TEXT NOT NULL,              -- actor name (the bootstrap admin has no user row)
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

### 5.4 OIDC and GitHub sign-in (decided 2026-12-14)

People sign in through an identity provider instead of a tulli password. The
first providers are **Microsoft Entra ID** (work), **Google**, **GitHub** and
**Forgejo** (homelab). Local accounts stay for break-glass admins, robots and
small installs (§5.1). LDAP is unchanged.

**A provider is a stored object** (IaC guardrail, #50), like a webhook (§5.2).
Each one is a row with a stable ID, managed through the API and an admin page.
The client secret is never stored, only referenced.

| Field | Meaning |
|---|---|
| `slug` | URL part (`entra`, `github`), unique and immutable; also the identity namespace (`oidc:<slug>`) |
| `name` | label on the sign-in button ("Sign in with Contoso") |
| `type` | `oidc` (generic: Forgejo, Keycloak, Authentik), `entra`, `google` or `github`; the type sets the defaults below |
| `issuer` | OIDC issuer URL (discovery at `/.well-known/openid-configuration`); `entra`: built from `tenant_id`; `google`: fixed; `github`: the API base, `https://api.github.com` unless GitHub Enterprise Server |
| `tenant_id` | `entra` only: the directory (tenant) ID. `common` and `organizations` are refused |
| `client_id` | the app registration's client ID |
| `secret_ref` | `env:TULLI_OIDC_SECRET_<NAME>` or `file:<name>` in `TULLI_OIDC_SECRETS_DIR`, resolved like webhook secrets |
| `scopes` | extra scopes on top of the type's (e.g. `groups` for Forgejo) |
| `groups_claim` | the claim the access rules read; defaults: `oidc` `groups`, `entra` `roles` (app roles), `google` none, `github` org/team membership |
| `allowed` | values of `groups_claim` that may sign in (any one is enough); `google`: hosted domains (`hd`); `github`: `org` or `org/team` |
| `role_map` | `{"admin": [...], "reviewer": [...]}`: values that grant a role; the highest match wins, otherwise `viewer` |
| `trusted_email_domains` | email domains the provider is authoritative for (see linking) |
| `require_mfa` | refuse a sign-in whose `amr` claim lacks `mfa` (Entra sets it; useful when the IdP's conditional access is not under our control) |
| `max_signin_age` | offboarding window, default `720h` (30 days); `0` = off (see below) |
| `enabled` | a disabled provider shows no button and refuses callbacks |

API (admin only), idempotent, returning what it accepts: `GET/POST
/api/oidc-providers`, `GET/PUT/DELETE /api/oidc-providers/{id}`. `slug` and
`type` cannot change. Deleting a provider that still has linked accounts is
refused (`409`); disable it instead, so its accounts keep being offboarded by
the window. `tullictl oidc-providers | oidc-provider <id> |
oidc-provider-create <file.json> | oidc-provider-set <id> <file.json> |
oidc-provider-rm <id>`. Reads also say whether the secret resolves
(`secret_status`) and show the redirect URI to register (`callback_url`) and
the number of linked accounts.

**Access is restricted by default where the provider is public.** Anyone has a
Google or GitHub account, so `google` needs at least one `allowed` hosted
domain and `github` at least one `allowed` org or team; saving without one is
refused. `oidc` and `entra` may leave `allowed` empty: then the IdP's own
assignment decides (Entra: "assignment required" on the enterprise app), and
everyone it lets through gets `viewer` unless `role_map` says more.

**The flow** is the authorization code flow with PKCE (S256), `state` and
`nonce`, as a confidential client.
1. `GET /login/oidc/{slug}?return=/path` sets a short-lived (10 min) cookie,
   HMAC-signed with the session secret, holding state, nonce, PKCE verifier,
   slug and the return path (local paths only), and redirects to the IdP.
2. `GET /login/oidc/{slug}/callback` checks `state` against the cookie and
   clears it, exchanges the code with the verifier, and verifies the ID token:
   signature from the provider's JWKS (asymmetric algorithms only), `iss`,
   `aud` = client ID, `exp`, `nonce`. `entra`: `tid` must equal `tenant_id`.
   `github` has no ID token: the access token reads `GET /user` (numeric `id`),
   `GET /user/emails` (primary and verified) and the org/team membership the
   access rules need (scopes `read:user user:email read:org`): active org
   memberships (`GET /user/memberships/orgs`; an open invitation does not
   count) and, only if `allowed` or `role_map` names a team, `GET
   /user/teams`. Values compare in lower case. A membership list longer than
   tulli reads (10 pages of 100) fails the sign-in rather than being
   truncated. The token is sent only to the configured API base and is not
   kept after the sign-in. The authorize and token endpoints come from the API
   base (`api.github.com` → `github.com`, `https://host/api/v3` →
   `https://host`). Register a GitHub **OAuth app** (a GitHub App's
   user tokens ignore scopes). An org that restricts OAuth app access hides
   its memberships until an owner approves the app; until then its members
   are refused. GitHub sends no `amr`, so `require_mfa` cannot be set on a
   `github` provider (it would refuse everyone); require two-factor
   authentication in the org's settings instead.
3. Access rules (`allowed`, `require_mfa`), then account linking (below), then
   a normal tulli session (`{uid, epoch, exp}`, §5.1). The login is audited
   with the provider slug; a refusal is audited with its reason but shows the
   person one generic message.

The redirect URI is `public_web_url + /login/oidc/{slug}/callback`
(§5.3). In production a provider cannot be enabled while `public_web_url` is
unset; outside production the request's host stands in.

**Subject.** The identity is `(oidc:<slug>, subject)` in `user_identities`
(§5.1, as for LDAP). `oidc`/`google`: `sub`. `entra`: `oid` (stable for the
person across app registrations in the tenant; `sub` changes if the app is
re-registered). `github`: the numeric user `id` (logins can be renamed).

**Linking on first sign-in** follows the LDAP rules:
- Known subject → that account. Name, email and (with a `role_map`) role are
  re-synced on every sign-in.
- Unknown subject → look for an account with the person's email, but only if
  the email is **verified**: `email_verified` is true (`oidc`, `google`), it is
  GitHub's primary verified email, or its domain is in
  `trusted_email_domains`. Entra sends no `email_verified`, so for `entra` the
  trusted domains are what allows linking (and the `email` claim must be
  present; `preferred_username` is never used as an email).
- A found account that is a robot, has a local password, or is linked to
  another source (LDAP or another provider) is **refused**, never taken over.
  Otherwise the identity is linked to it.
- **Converting a local account to SSO is an admin action only.** The person
  asks an admin; there is no self-service path. The admin marks the account
  for one provider (`PUT /api/users/{id}/sso-link {"provider_id": …}`, `GET`
  and `DELETE` to read and cancel; the Users page has the same; `tullictl
  sso-link <user> <provider> | sso-link-show | sso-link-rm`). The mark is
  valid for 7 days. The person's next sign-in through that provider links the
  identity if its email is verified (as above) and equals the account's email;
  then the password is removed, the session epoch is bumped and the mark
  cleared. Audited as `user-sso-link` (mark) and `user-sso-linked` (done).
- No account → one is created (`auth_source = oidc`), if the access rules
  allowed the sign-in. An unverified email that collides with an existing
  account is refused.
- Without a `role_map` the role is set once (`viewer`) and then managed by
  admins; with one, the IdP decides on every sign-in (an admin's manual change
  is overwritten, as with LDAP groups).

**Offboarding: the sign-in window.** OIDC has no directory tulli can read, so
someone who leaves would keep their git and API tokens. Every successful IdP
sign-in records `user_identities.last_login_at`. A sweep (hourly) disables
OIDC accounts whose last sign-in through their provider is older than the
provider's `max_signin_age` (default 30 days), with reason `stale`. Disabling
stops tokens and SSH keys and ends sessions (§5.1). The next successful IdP
sign-in re-enables a `stale` disable, never an `admin` one. Like the LDAP
sync, the sweep refuses to newly disable more than half of more than 5
accounts in one run (a provider misconfiguration must not lock everyone out
at once). A stored refresh-token check or SCIM can come later.

Details settled in the implementation (PR 4):
- The sweep interval is `TULLI_OIDC_SWEEP_INTERVAL` (default `1h`, `0` =
  off with a warning in the log). It also covers disabled providers, and an
  account with no recorded sign-in is left alone.
- An admin **cannot enable** a `stale` account (`400`): the next sweep would
  disable it again, and the person's own sign-in is what restores it. An admin
  can still disable it (`stale` → `admin`), which then sticks.
- The notice mail counts as sent only after SMTP accepted it (a failed send is
  retried by the next sweep). It is per window: a sign-in starts a new window
  that gets its own mail.
- Over SSH, a key whose owner is `stale` passes the handshake so that it can
  be told why. Such a connection is never admitted: every `exec` gets the
  explanation and exit status 1. Every other unknown or disabled key still
  fails the handshake ("Permission denied").
- Over HTTP the explanation is never a `401`: git would then tell the
  credential helper to erase the token, and the same token works again after
  a sign-in.

Details settled in the implementation (PR 5, the HTTP side-band writer,
`git.NoticeWriter`):
- It inserts only after the `packfile` section header, where every packet is
  side-band. A negotiation round without a pack, `ls-refs`, an `ERR`, a band-3
  error, `sideband-all` framing, a non-200 or compressed response, bytes after
  the final flush or a response that ends early all pass through unchanged.
- It streams: only the four bytes of a packet length inside the pack section
  wait until the writer knows whether they are the final flush.
- Over HTTP the warning therefore appears on a clone or a fetch that
  transfers objects in protocol v2 (git's default since 2.26), including
  shallow and partial clones, and on the lazy fetches of a partial clone. A
  fetch with nothing new sends no `fetch` command and gets no warning;
  protocol v0/v1 clients get none either. Both still get the UI, the mail
  and, after the window, the refusal.
- git prints band 2 even with `--quiet`, so the warning shows in quiet
  clones and CI logs. That is the point; it lasts 7 days at most.
- A newline or carriage return inside a warning line becomes a space, so a
  line cannot forge further `remote:` lines.

A person who uses only git, never the web UI, therefore has to sign in once a
month. They are told where they look:
- **In the UI:** the Account and Tokens pages state the rule and the date:
  "Your access through *Contoso* lasts until 2027-01-13. Sign in before then;
  your git tokens and SSH keys stop working after it." From 7 days before, it
  is a warning banner on every page.
- **By mail** (with SMTP), once, 7 days before.
- **In git's own output**, on every fetch authenticated as that person (token
  or SSH key) in the last 7 days:

  ```
  remote: tulli: your access ends on 2027-01-13 (no sign-in for 23 days).
  remote: tulli: sign in at https://tulli.example/login to keep git working.
  ```

  Over SSH, tulli writes these lines to the session's stderr before it starts
  `git-upload-pack`; git shows remote stderr to the user and the protocol
  stream is untouched. Over HTTP, tulli hands the response to `git
  http-backend`, so it cannot prepend text (§3.3). Instead a small writer
  wraps the response of a protocol v2 `fetch` command, which is framed in
  pkt-lines with side-band data, and inserts one band-2 packet (progress,
  shown as `remote:`) just before the final flush packet. It inserts nothing
  if the request is not a v2 fetch, if the framing is anything other than
  expected, or if the stream ends early; the response then passes through
  byte for byte. The same writer later carries the deferred hidden-refs notice
  of §3.3.
- **After the window,** a fetch with the disabled person's token or key gets a
  clear refusal instead of a generic authentication failure: an `ERR` packet
  on `info/refs` (HTTP) or stderr plus a non-zero exit (SSH), as for blocks
  (§3.3): "tulli: your access ended on 2027-01-13 because you have not signed
  in for 30 days. Sign in at https://tulli.example/login to restore it." Only
  `stale` disables say this; an `admin` disable gets the generic refusal.

**MFA.** OIDC accounts get their second factor from the IdP (`require_mfa`
enforces it per provider). TOTP (§5.5) is for password accounts: local and LDAP.

**Sign-in page.** One button per enabled provider above the email/password
form, which stays for local accounts. Hiding the local form is a later
option, not part of this.

**Logout** ends the tulli session only. RP-initiated and back-channel logout
are later.

**Libraries:** `github.com/coreos/go-oidc/v3` (discovery, JWKS rotation, ID
token verification) and `golang.org/x/oauth2` (code exchange, PKCE),
vendored.

**Tests** (security properties first), against an in-process fake IdP that
serves discovery and JWKS and signs tokens, and a fake GitHub API:
- refused: wrong or missing `state`, replayed callback, wrong `nonce`, `iss`,
  `aud` or `tid`, expired token, `alg: none` and HS256 signed with the public
  key, unknown key ID;
- an unverified email does not link; a robot, a local-password account and an
  LDAP account are not taken over; Entra without trusted domains does not link
  by email;
- `allowed` and `require_mfa` refuse; `google` and `github` without
  restrictions cannot be saved;
- the return path cannot redirect off-site;
- the sweep disables a stale account, its token stops working at once, a sign-in
  re-enables it, an admin disable sticks, the guard refuses a mass disable;
- the git warning appears over SSH and HTTP in the last 7 days and never for
  anonymous or other users' fetches; with it, clones are byte-identical in
  content (real git verifies the pack); a stale disable gets the explanatory
  refusal, an admin disable the generic one;
- SSO conversion: only with an admin's mark, only for its provider, only with
  a matching verified email, only within 7 days; the password is gone after;
- provider CRUD: 404 after delete, 409 with linked accounts, admin only, secret
  never returned resolved.

**PRs:** (1) provider objects: table, API, admin page, `tullictl`; (2) OIDC
sign-in for `oidc`, `entra`, `google`, with the admin SSO-link action; (3)
`github`; (4) the sign-in window: sweep, UI notice, mail, the SSH warning and
the explanatory refusal after expiry; (5) **last, on its own**: the HTTP
side-band writer, with real-git tests (v0/v1/v2 clients, shallow and partial
clones, `ls-remote`, a truncated stream). Everything before it works without
it; if it proves unworkable, only (5) is dropped and HTTP users rely on the UI,
the mail and the refusal message. (1) and (2) can merge before anyone
enables a provider.

**Decided** (2026-12-14): Entra accounts key on `oid` (stable across app
re-registrations); converting a local account to SSO is an admin action only;
the window defaults to 30 days and is announced in the UI, by mail and in
git's output (above).

```sql
CREATE TABLE oidc_providers (
    id                     BIGSERIAL PRIMARY KEY,
    slug                   TEXT NOT NULL UNIQUE,
    name                   TEXT NOT NULL,
    type                   TEXT NOT NULL CHECK (type IN ('oidc','entra','google','github')),
    issuer                 TEXT NOT NULL DEFAULT '',
    tenant_id              TEXT NOT NULL DEFAULT '',
    client_id              TEXT NOT NULL,
    secret_ref             TEXT NOT NULL,
    scopes                 TEXT[] NOT NULL DEFAULT '{}',
    groups_claim           TEXT NOT NULL DEFAULT '',
    allowed                TEXT[] NOT NULL DEFAULT '{}',
    role_map               JSONB NOT NULL DEFAULT '{}',
    trusted_email_domains  TEXT[] NOT NULL DEFAULT '{}',
    require_mfa            BOOLEAN NOT NULL DEFAULT FALSE,
    max_signin_age_s       BIGINT NOT NULL DEFAULT 2592000,   -- seconds; API: Go duration "720h"
    enabled                BOOLEAN NOT NULL DEFAULT TRUE,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE user_identities ADD COLUMN last_login_at TIMESTAMPTZ;

CREATE TABLE sso_link_marks (                     -- admin: convert a local account to SSO
    user_id      BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    provider_id  BIGINT NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE,
    created_by   BIGINT REFERENCES users(id) ON DELETE SET NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- users.auth_source gains 'oidc' (PR 2); users.disabled_reason gains 'stale' (PR 4).
ALTER TABLE user_identities ADD COLUMN window_notice_at TIMESTAMPTZ;  -- PR 4: notice mail sent
```


### 5.5 TOTP second factor (decided 2026-12-15)

A second factor for accounts that sign in with a password checked by tulli:
local accounts and LDAP accounts (an LDAP bind is still only a password).
OIDC accounts get MFA from their IdP (`require_mfa`, §5.4) and are not
affected. Robots have no password and sign in nowhere. The bootstrap admin
token (§5.1) is not affected either: it is an env secret meant to be unset
once the first admin exists.

**The codes.** RFC 6238 with the parameters every authenticator app
supports: HMAC-SHA1, 6 digits, a 30-second step. A code from the step before
or after is accepted (clock skew). Each step works once per account: tulli
stores the last step used and refuses that step and any earlier one, so a
code seen over a shoulder cannot be replayed. The secret is 20 random bytes
(160 bits).

**Setting it up** (Account page, own account only):
1. tulli creates a secret and shows it as a QR code (an `otpauth://totp/`
   URI with issuer `tulli` and the account's email) and as base32 text.
2. The person enters a code from the app. Only a correct code turns TOTP
   on; until then nothing is stored (the secret waits, sealed, in the setup
   form), and starting again makes a new one.
3. tulli shows **10 recovery codes**, once. Each works once in place of a
   code. They are stored hashed (SHA-256; each has 80 random bits, so a slow
   hash adds nothing). The Account page shows how many are left; generating
   new ones needs a current code and voids the old ones.

Turning TOTP off needs a current code (or a recovery code). While the policy
(below) requires TOTP for that person, it cannot be turned off, only set up
again with a new secret.

**Signing in.** The password is checked as today, with the same rate limit
and the same generic failure. With TOTP on, a correct password does not yet
issue a session: tulli sets a separate short-lived cookie (signed
`{uid, epoch, exp}`, 5 minutes, path `/login`) and shows the code form. The
code form accepts a TOTP code or a recovery code. A wrong code counts as a
failed sign-in for that account in the existing limiter (5 in 15 minutes
locks the account's sign-ins for the rest of the window); the attacker
already has the password at that point, so the 6 digits are what remain.
A correct code issues the normal session cookie and clears the pending one.
A changed password, an admin reset or "sign out everywhere" bumps the epoch,
which also voids pending cookies.

A **set-password link** sets the password but no longer signs in directly
when TOTP is on: it continues to the code form. A reset link must not be a
way around the second factor.

**Policy** (a runtime setting, §5.3):

| Key | Type | Env | Default |
|---|---|---|---|
| `totp_required` | `off`, `admins`, `everyone` | `TULLI_TOTP_REQUIRED` | `off` |

`everyone` means every account that signs in with a password. Someone the
policy covers who has no TOTP yet gets the setup steps right after the
password, still on the pending cookie, and gets a session only once setup
is done. Turning the policy on therefore locks no one out, and needs no
announcement period.

**Recovery.**
- The person's own recovery codes (above).
- An **admin reset**: an admin removes another user's TOTP (`DELETE
  /api/users/{id}/totp`, a button on the Users page). It bumps that user's
  session epoch, deletes the recovery codes, and is audited. The user then
  signs in with the password alone, or goes through setup if the policy
  covers them. An admin cannot reset their own TOTP this way; their own
  recovery codes, another admin or the bootstrap admin token are the way
  back.

**Storage.** The secret is encrypted with AES-256-GCM. The key is
`<data>/totp.key`: 32 random bytes, created on first start with mode 0600,
like `leak.key`. The user ID is the additional authenticated data, so a
ciphertext copied to another row does not decrypt. A database dump alone
therefore yields no secrets. If the key file is lost, no stored secret
decrypts. Recovery codes do not depend on the key, so people still sign in
with them and set TOTP up again; an admin reset also works. The key file
belongs in the backup, separate from the database dump.

**API** (#50). The policy is an ordinary setting, with the settings API.
`GET /api/users/{id}/totp` returns `{"user_id", "enabled", "enabled_at",
"recovery_codes_left"}` (admin; there is no `GET /api/users/{id}` yet). The
admin reset is `DELETE /api/users/{id}/totp`: `204`, idempotent, `404` for
an unknown user, `403` for one's own. `tullictl totp` and `totp-reset`
call them.
Setting TOTP up and turning it off are not in the API: like a password,
it is a personal credential, and a leaked API token must not be able to put
a second factor on someone's account and lock them out. It is not
configuration, so no Terraform resource will ever manage it.

**Audit events:** `totp-enabled`, `totp-disabled`, `totp-reset` (by an
admin), `recovery-codes-regenerated`, `login` with `step: totp` on success
and failure, and `recovery-code-used` with the number left.

**Not now:** WebAuthn/passkeys, remembering a device, asking for a code
again before sensitive actions (creating a token, changing the password),
and a mail when a recovery code is used.

**Library:** the TOTP check itself is a few lines over `crypto/hmac`
(no dependency). The QR code needs an encoder: `rsc.io/qr` (BSD-3, no
dependencies), vendored, rendered as a PNG `data:` URL.

**Tests** (security properties first):
- a code is refused outside ±1 step, refused when replayed (same step and
  earlier steps), and RFC 6238's test vectors pass;
- a correct password with TOTP on issues no session; the pending cookie
  alone opens nothing but the code form, expires after 5 minutes and dies
  with an epoch bump; a forged or other user's pending cookie is refused;
- wrong codes hit the per-account limiter;
- a recovery code works once, regenerated codes void the old ones;
- setup needs a correct code; turning off needs one and is refused while
  the policy covers the person;
- a set-password link does not skip the code form;
- `totp_required`: `admins` and `everyone` force setup before any session,
  OIDC accounts and the bootstrap token are untouched;
- admin reset: admin only, not for oneself, bumps the epoch, deletes the
  recovery codes;
- the secret does not decrypt under another user ID or another key, and is
  never in an API response or a log line.

Details settled in the implementation (PR 1):
- A setup that is not confirmed yet is stored nowhere. The new secret
  travels in the setup form, sealed with the same key and bound to the user,
  and expires after 15 minutes. So a row in `user_totp` always means TOTP is
  on, and setting up a new phone replaces the old secret only once the new
  one is confirmed.
- Replacing an authenticator that is on ("move to a new phone") needs a code
  from the current one (or a recovery code): a stolen session alone must not
  swap the second factor.
- Turning TOTP on signs out the person's other sessions (they were signed
  in without it). Turning it off does not.
- Code checks on the Account page (new recovery codes, turning off,
  replacing) count wrong codes in the same per-account limiter as the
  sign-in.
- Without a usable key (the file lost or replaced), an account with TOTP
  still gets the code step and only its recovery codes work; never a
  password-only sign-in.
- Converting a local account to SSO (§5.4) deletes its TOTP: the IdP owns
  MFA from then on.

Details settled in the implementation (PR 2):
- The forced setup lives at `/login/totp/setup` and works on the pending
  cookie; each render renews the cookie's 5 minutes, since scanning takes a
  while. A pending cookie is only good for the step the account needs: with
  TOTP on, the setup page sends to the code form, so the password alone can
  never enroll a new authenticator for an account that has one.
- Finishing the forced setup ends sessions from before the policy. Until
  then such sessions run out as usual (12 hours at most); the Account page
  tells their owner that TOTP is required.
- Until a person the policy covers has set TOTP up, their password alone
  can do the setup. That is the price of locking no one out when the policy
  is turned on. An admin who cannot accept it for an account disables the
  account until its owner has set TOTP up.
- Required but impossible (no key): the setup step answers `503` and says
  so; nobody the policy covers gets a session.
- A set-password link continues to the forced setup when the policy covers
  the account.

**PRs:** (1) TOTP for password accounts: storage and key file, setup,
the code step at sign-in (also after a set-password link), recovery codes,
turning off, admin reset; (2) the `totp_required` policy and the forced
setup.

```sql
CREATE TABLE user_totp (                  -- a row = TOTP is on
    user_id    BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_enc BYTEA NOT NULL,            -- AES-256-GCM, key <data>/totp.key, AAD = user id
    enabled_at TIMESTAMPTZ NOT NULL,
    last_step  BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE totp_recovery_codes (
    id         BIGSERIAL PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  BYTEA NOT NULL,            -- SHA-256
    used_at    TIMESTAMPTZ
);
CREATE INDEX totp_recovery_codes_user ON totp_recovery_codes (user_id) WHERE used_at IS NULL;
```
---

### 5.6 Robot users (decided 2026-12-15; #2)

Robots are CI jobs, mirrors-of-mirrors and automation (later the Terraform
provider, #50). They are `users` rows with `kind = robot`: a name, no email,
no password, never a web session (already enforced: password login and the
session check refuse anything but a human, and a token never opens a
session). This section makes them first-class.

**Roles.** A new robot is a **viewer** unless it says otherwise. **Reviewer**
is allowed. **Admin** is allowed only with an explicit confirmation
(`"confirm_admin": true` in the API, a checkbox in the UI), on create and on
every update that keeps or sets admin. An admin robot is flagged in the list
and on its page, and its create and update audit records carry
`tulli.robot.admin = true`. Rationale: the Terraform provider needs an admin
credential, and a robot is better for that than a person's token. A robot
must still never become an admin by accident.

**Tokens must expire.** A robot token's lifetime is 1–365 days, 90 by
default (0 or omitted = 90). "Never" is refused. This holds on every path
that creates a token for a robot (`/api/robots/{id}/tokens`,
`/api/users/{id}/tokens`, the pages). Human tokens stay as in §5.1.

**Expiry notice.** 14 days before a live robot token expires, tulli tells
the admins once: a mail to every admin with an email, and the webhook event
`token.expiring` (subscribable like the others, §5.2; payload: robot id and
name, token id and name, expiry; never the secret). `tokens.expiry_notice_at`
records that the notice went out. A token that was rotated (below) or
revoked gets no notice. A sweep runs hourly; the interval is
`TULLI_TOKEN_NOTICE_INTERVAL`.
Details (PR 3):
- Recipients are active human admins with an email.
- A disabled robot's tokens get no notice.
- A token is marked once its notice is handed on. If the webhook event
  cannot be enqueued, the token is left for the next run. A failed mail is
  logged and not retried: the event went out through the durable outbox,
  and the robot page shows "expiring soon".
- The event is preselected for new webhooks (priority `default`, link to the
  robot page).

**Rotation.** `POST /api/robots/{id}/tokens/{tid}/rotate`
`{"grace_hours": 24}` issues a new token with the same name and scopes and
the same lifetime the old one was created with (counted from now). The new
secret is shown once. The old token keeps working for the grace period
(0–168 hours, default 24; 0 cuts it off at once): its expiry becomes the
earlier of its own and now + grace. `tokens.rotated_to` points to the new
token, and the page shows "rotated, valid until …". Rotating a token that is
already rotated, revoked or expired is refused (409). Audited as
`token-rotate` with both token IDs and the grace period.

**API: `/api/robots`** (admin), shaped for a `tulli_robot` resource:

| Method and path | Does |
|---|---|
| `GET /api/robots` | list |
| `POST /api/robots` | create: `name` (required, unique among robots), `role` (default `viewer`), `description` (who owns it and what for, ≤ 500), `disabled`, `confirm_admin` |
| `GET /api/robots/{id}` | read: the fields above plus `created_at`, `last_used_at` (newest use of its tokens; SSH key use is not recorded), live token and key counts |
| `PUT /api/robots/{id}` | replace name, role, description, disabled (`confirm_admin` again for admin) |
| `DELETE /api/robots/{id}` | delete the robot, its tokens and its keys (FK cascade); its past fetches stay in `access_events` without the account. 404 once gone |
| `GET/POST /api/robots/{id}/tokens`, `DELETE …/{tid}`, `POST …/{tid}/rotate` | tokens (the secret only in the create/rotate answer) |
| `GET/POST /api/robots/{id}/keys`, `DELETE …/{kid}` | SSH public keys, with fingerprint and added time |

The `{id}` of a human is 404 on these paths. Disabling sets the account's
disabled reason ("disabled by <admin>"): its tokens and keys stop working
at once, and enabling brings them back. The disable and enable buttons on
the robot page change nothing else and need no confirmation; `PUT` does.
Every change is audited
(`robot-create`, `robot-update`, `robot-delete`, `token-*`,
`ssh-key-add`, `ssh-key-delete`).

The older paths stay. `POST /api/users` with `kind = robot` follows the same
role rules. `/api/users/{id}/tokens` follows the same expiry rule. The users
page links robots to their robot page and no longer edits them itself.

**UI.** `/robots` (admin; nav *Robots*): the list (role with an admin flag,
description, last used, token and key counts, disabled) and a create form.
`/robots/{id}`: edit, disable or enable, delete (confirmed), the tokens
(create, rotate with grace, revoke, state: live / rotated until … /
expiring soon / expired / revoked), the SSH keys (add, remove).

**tullictl.** `robots`, `robot <id>`, `robot-create <file.json|->`,
`robot-set <id> <file.json|->`, `robot-rm <id>`, `robot-tokens <id>`,
`robot-token-create <id> <name> <scopes> [days]`,
`robot-token-rotate <id> <tid> [grace-hours]`,
`robot-token-revoke <id> <tid>`, `robot-keys <id>`,
`robot-key-add <id> <pubkey-file|->`, `robot-key-rm <id> <kid>`.

**Storage.** Migrations: `users.description`, `tokens.rotated_to`,
`tokens.lifetime_days` (recorded at creation; NULL for older tokens, and
rotation then uses 90) with PR 2; `tokens.expiry_notice_at` with PR 3.

**Tests.** A robot never gets a web session (password, bootstrap field,
token as password). Admin without `confirm_admin` is refused on create and
update, also through `/api/users`. A robot token without expiry or over 365
days is refused on every path; a human's is unchanged. Rotation: the new
token works, the old one works within the grace and not after it, grace 0
cuts it off, a second rotation is refused, scopes are kept, audited. The
expiry notice goes out once, 14 days ahead, to mail and the webhook, never
for rotated or revoked tokens, and never contains a secret. Disable stops
tokens and keys, enable restores them. Delete cascades and is 404 after.
Human IDs are 404 on `/api/robots`. Full CRUD round trip (IaC).

**PRs.** (1) this section; (2) the resource, roles, expiry rule, keys,
rotation, UI, tullictl; (3) the expiry notice (sweep, mail, webhook event).

### 5.7 Per-repo scopes: teams and repo rules (decided 2026-12-15; #3)

Upstreams are public and fetched anonymously (§2.1), so hiding a repo or
limiting who may fetch it would protect nothing. Per-repo scopes govern
**decisions** and **routing**. Everyone who is signed in still fetches and
sees every repo. Deciding about a repo needs a global role, or a grant on
that repo through a team. Work about a repo is routed to its owning teams.

**Teams** are stored objects (`/api/teams`, admin):
- `name` is unique; `description` is optional.
- `members` are user IDs added by hand; robots may be members.
- `ldap_groups` are group DNs. Their members (nested groups count, as for
  roles) join the team at sign-in and in the LDAP sync.
- `oidc_groups` are values written `<provider slug>:<value>`: a groups-claim
  value, or `org/team` for GitHub. Members join at sign-in through that
  provider.

Synced members are kept per source and replaced at each sign-in or sync for
that source. Hand-added members stay until removed. The API shows both:
`members` (hand-added, writable) and `synced_members` (read-only, with their
source).
- Removing a group from a team removes, at once, every member that source
  (`ldap`, or `oidc:<slug>` for the group's provider) brought into the team.
  Members still qualified through another group come back at their next
  sign-in or sync (fail closed: taking a group away never waits for one).
- A membership that cannot be written fails the sign-in or the sync, so a
  membership that should have ended never survives silently.
- Values compare as the source does: DNs case-insensitively, GitHub and
  Google values case-insensitively, other claim values exactly.
- A directory account the sync disables leaves its LDAP teams.

**Repo rules** (`/api/repo-rules`, admin) map an upstream pattern to a team:
- A rule has `pattern`, `team_id`, and `role`: `reviewer` (decide) or
  `watcher` (routing only).
- Patterns match the repo's `host/path`, case-insensitively.
- The host is literal. A path segment is literal, `*` (exactly one segment),
  or `**` (any number of segments, including none). Examples:
  `github.com/kubernetes/*`, `gitlab.com/acme/**`,
  `github.com/torvalds/linux`.
- Repos that appear later match automatically.
- Rules add up; there is no precedence.
- A repo's **owners** are the teams with a matching rule.
- Deleting a team deletes its rules.

**Who may decide on a repo:**
- A global reviewer or admin, as today: global roles stay global, so
  nothing changes until rules exist.
- Otherwise, a member of a team with a matching `reviewer` rule.

**Decisions** are every action that is reviewer-guarded today, scoped to
the repo:
- block and unblock;
- waivers (add and remove, including repo-wide and `leak:` waivers);
- confirming secrets (acks);
- triage decisions and bulk decisions (all items must be in scope, or the
  request is refused as a whole, as today's validation);
- held-tag decisions;
- update now, rescan, Ask AI;
- the AI bulk summary.

Admin-only actions stay admin-only (promote now with a reason, repo removal,
settings, every configuration object).
- A scoped person's token with scope `api` carries their grants.
- `api:read` and `git` are unchanged.
- An out-of-scope decision is a 403 that names the repo.
- Every decision's audit record says where the permission came from:
  `tulli.authz = global` or `team:<name>`.

**What scoped people see:**
- The triage page and `/api/triage` are open to anyone with at least one
  reviewer grant.
- Someone without a global reviewer role sees only their repos.
- Global reviewers see everything, with a **mine** filter (`?mine=1`: repos
  where they hold any grant, `watcher` included).
- The repo page and `GET /api/repos/{id}` show the owners (teams with their
  role) and `can_decide` for the caller. The page hides decision buttons the
  caller cannot use.

**Routing:**
- **Quarantine mail** goes to the people who fetched, as today, and also to
  the members of the owning teams (`reviewer` and `watcher`) who have an
  email. Each address gets one mail.
- **Triage mail (new):** members of owning teams get one mail per scan that
  adds findings to the queue, and one per moved tag held for triage. This
  is the same trigger as the `triage.pending` event. A repo without owners
  gets no triage mail; global reviewers watch the queue, as today.
- **Webhooks** get an optional `teams` filter. With it, `quarantine` and
  `triage.pending` events are delivered only for repos owned by one of
  those teams. Other events are unaffected. Empty means all repos, as
  today. A team ID must exist when the filter is written. If the owners
  cannot be read when an event is sent, the event goes to every subscriber
  (an alert too many beats one lost).
- Owner mail goes to active people only (no robots, no disabled
  accounts). A failed owner lookup costs the owner mail, never the mail to
  the people who fetched.

**Configuration as code (#50):** teams and repo rules are separate
resources with stable IDs and full CRUD. A team's `PUT` replaces its
hand-added members and its group lists. A future provider maps them to
`tulli_team` and `tulli_repo_rule`.

**Tests:**
- Pattern matching: segments, `*` versus `**`, case, a literal host, no
  match across hosts.
- Scoped decide and refuse on every decision endpoint, API and form;
  bulk all-or-nothing.
- Global roles unchanged without rules.
- `tulli.authz` in audits.
- Admin-only actions not reachable through a grant.
- A watcher cannot decide.
- Token scopes still apply.
- Triage visibility and the mine filter.
- Team and rule CRUD (404 after delete, rules cascade).
- Synced membership replaced per source, hand-added members kept, LDAP
  nested groups, an OIDC claim value, GitHub `org/team`.
- Owner mail deduplicated, unowned repos unchanged.
- The webhook team filter.

**PRs:**
1. This section.
2. Teams (hand-added members), repo rules, the decision checks, repo page
   owners and `can_decide`, audit, tullictl.
3. Membership from LDAP groups and OIDC/GitHub groups.
4. Routing: the mine filter, owner quarantine and triage mail, the webhook
   team filter.

### 5.8 API v1 (decided 2026-12-17; #50)

The JSON API becomes a versioned contract that `tullictl`, scripts and a
later Terraform / OpenTofu provider (#50) can rely on. Before this, the API
was a by-product of the web UI: 95 routes under `/api`, lists as bare arrays,
errors as `{"error": "…"}`, and gaps in CRUD (users could only be created).

**Path.** Everything moves to **`/api/v1`**. This is a hard cut: `/api/…`
answers 404 afterwards. There is no release yet and the only instance is the
dogfood one, so an alias would protect nobody. `tullictl` moves in the same
change. Wherever this document names an `/api/…` path, `/api/v1/…` is meant
from then on. A later incompatible change gets `/api/v2`, served side by side
for a while.

**Errors.** RFC 9457 `application/problem+json`:
`{"type": "about:blank", "title": "Not Found", "status": 404, "detail": "no such webhook"}`.
Validation failures (400) add `errors`, one entry per bad field, so Terraform
can point at the attribute:
`"errors": [{"field": "events[1]", "message": "unknown event type"}]`.
`field` is the JSON path in the request body. Request bodies stay strict:
an unknown field is a 400.

**Lists.** Every list returns an envelope:
`{"items": [ … ], "next_cursor": null}`. Lists that can grow without bound
page: repos, users, webhook deliveries, overrides, acks, AI reviews and
auto-waivers. They take `?limit=` (default 100, maximum 500) and `?cursor=`
(opaque; keyset on the id), and return `next_cursor` until the last page.
Configuration lists (teams, rules, webhooks, providers, reviewers, robots,
settings, tokens, sessions) are small and return everything with
`next_cursor: null`. The triage queue keeps its grouped shape (`items` are
repo groups) and its filters. Filters are query parameters with the names
the UI uses (`q`, `severity`, `ref`, `path`, `kind`, `repo`, `mine`).

**Objects.**
- Every configuration object has a stable numeric `id`; read by id; `PUT`
  replaces it in full (what Terraform sends) and returns it; `DELETE` answers
  204, then 404. No PATCH.
- One-off actions stay `POST …/{action}`: block, unblock, refresh, rescan,
  test, rotate, redeliver, disable, enable, password-link.
- Every documented field is always present, never an omitted key: an unset
  id, number, time or object is `null`, an empty string is `""` and an empty
  list `[]`. (Optional strings stay strings: `""` and `null` would mean the
  same, and one form is easier for clients.) Times are RFC 3339 in UTC.
- Secrets are never returned. A token or recovery code is shown once in the
  create response. `secret_ref` is a reference, not a secret, and is
  returned.
- No ETag / If-Match yet. Adding it later is compatible.

**Users** (the gap #50 named):
- `GET /users` (people only; robots stay under `/robots`, so the provider
  gets two clean resources), `GET /users/{id}`, `PUT /users/{id}` (name,
  email, role, `disabled`), `DELETE /users/{id}`. A robot id under `/users`
  is 404.
- `PUT` follows the same rules as the Users page: directory and SSO accounts
  keep the fields their source owns; `disabled: true` is an admin disable,
  `false` enables; a system reason (directory, stale) is shown as
  `disabled_reason` and cannot be set.
- **Delete makes a tombstone.** The row stays, because past decisions and
  events name it. From then on the API answers 404 for it and the UI does not
  list it. Sessions, tokens, SSH keys, TOTP, team memberships and external
  identity links are deleted, and the email is freed, so the same person can
  be created again or sign in again through LDAP/OIDC as a new account. An
  admin cannot delete themselves, and the last active admin cannot be
  deleted. Audited.
- SSH keys of people get what robots have: `GET /users/{id}/keys`,
  `DELETE /users/{id}/keys/{kid}`.
- Tokens: `GET /tokens/{id}` and `GET /users/{id}/tokens/{tid}`.

**Auth** does not change: bearer tokens with the `api` or `api:read` scope,
the session cookie plus CSRF for the UI.

**OpenAPI.** A hand-written OpenAPI 3.1 document (`internal/web/openapi.yaml`),
embedded and served at `GET /api/v1/openapi.json` without authentication (it
holds no data). Generating it from Go means comments that drift or rewriting
every handler; writing it by hand keeps the handlers as they are. Two tests
keep it honest:
- the set of routes registered under `/api/v1` equals the set of paths and
  methods in the document, so an endpoint without a description fails CI;
- the JSON bodies the API tests receive are validated against the
  document's schemas (a test-only validator library).

**Tests** besides those two: `/api/…` is 404; problem+json on 400, 401, 403,
404, 409; field errors for a bad body; paging (limit, cursor, last page,
`limit` above 500 refused); user tombstone (404 after delete, email reusable,
sessions and tokens gone, LDAP sign-in creates a new account, cannot delete
self or the last admin); key list and delete; token read by id.

**PRs:**
1. This section.
2. `/api/v1`, problem+json, list envelopes and paging, `tullictl`.
3. The CRUD gaps: users (with tombstones), people's SSH keys, token read.
4. The OpenAPI document and its two tests.

Then the Terraform / OpenTofu provider (#50), in its own repository.

### 5.9 Fetch attribution and anonymous fetch (decided 2026-12-18; #4, #19)

tulli promises "you fetched the bad commit, here is what to do". Until now it
knew only *that* someone fetched a repo (`access_events` per request, `ref` and
`commit_sha` always empty), so a quarantine mailed everyone who ever fetched
the repo. This section records which commits each fetch took, uses that to
tell only the people concerned, keeps that data private, and lets an admin
push people off anonymous HTTP fetching. MVP first; the later items are listed
at the end.

#### Who may see fetch data

Who fetched what is personal data about how people work. In Germany a system
that can monitor employees' behaviour is subject to the works council's
co-determination (§87(1) no. 6 BetrVG), and the GDPR applies throughout. What
an organization allows is settled in its works agreement, not by tulli; tulli
offers the knobs such an agreement asks for, defaults to the most private
setting that still keeps its promise, and is used for notifications and
security investigations only.

**`fetch_records`** (stored setting, §5.3) chooses what is kept:

| value | stored | used for | readable by |
|---|---|---|---|
| `off` | nothing about people: `access_events` keeps repo, time, status, size; no user, no IP; no `fetched_commits` | owners (§5.7) are told of a quarantine; nobody gets a "you fetched" mail | nobody |
| `notify` (default) | `fetched_commits` and `access_events` with user / IP | the "you fetched" notification, sent automatically | nobody, admins included; no `/fetches` page or API |
| `investigate` | as `notify` | as `notify`, plus case-by-case lookups | admins and security officers, under the rules below; each person their own |

Switching to a lower level does not delete what is stored; the retention
sweep does, and an admin can run it at once (`POST /api/v1/fetches/purge`,
audited). Switching up starts recording from then on.

Rules for everything that is stored:

- **Notifications never name other fetchers.** A notification goes to the
  person who fetched. Owner mail (§5.7) does not say who fetched. The
  `quarantine` webhook event carries `recipient_count` instead of the
  `recipients` list (§5.2 changed): a chat room or topic is not a place for
  that list.
- **Lookups only, no overviews.** With `investigate`, fetch data can be looked
  up by repo, commit or person. tulli offers no statistics, rankings, totals
  per person, activity timelines or bulk exports of it; it is not a tool to
  measure behaviour or performance.
- **Security officer** is a flag on a person (`security_officer`, people
  only, not robots), independent of the role: an information security
  officer can be a `viewer` who reads fetch data and decides nothing. Only an
  admin sets it (UI and `PUT /api/v1/users/{id}`); setting and clearing it are
  audited (`user.security_officer`). Not mapped from LDAP or OIDC groups in
  the MVP.
- **Every lookup names its reason.** `/fetches` and `GET /api/v1/fetches`
  require a free-text reason (e.g. "leak in repo X, ticket 123", 10–500
  characters); without one the answer is `422`. The reason, the reader and the
  filter go into the audit record `fetches.read`; the data itself does not.
- **The works council or data protection officer hears of every lookup.**
  Setting `fetch_read_notify`: a list of mail addresses that get one short
  mail per lookup (who, when, reason, filter; no results). Empty = no mail.
  A failed mail does not block the lookup; it is logged (tulli's mail is not
  retried; a mail outbox would cover all mail). A paged lookup mails once, for
  its first page; every page is audited.
- **Transparency.** The setup page and `/account` state, from the current
  settings, what tulli records about fetches, why, for how long and who may
  read it. Every person sees **their own** fetches on `/account` (and
  `GET /api/v1/account/fetches`), the GDPR right of access; it shows nothing
  about anyone else and is not audited as a lookup. Own fetches are shown
  whatever the mode: after a switch to `off`, what is still stored shows until
  `fetch_retention` removes it.
- **Retention:** setting `fetch_retention` (days, default 365, 30–3650),
  the value the works agreement sets. `fetched_commits` rows whose last fetch
  is older, and `access_events` rows older than that, are deleted by a daily
  sweep. Source IPs are personal data too and follow the same rule. Secrets
  are often found months after the fetch (rescans, new rules), hence a year
  by default.
- **Operational logs** (`slog`) of git requests name neither person nor IP at
  `info`; `debug` may, for troubleshooting, and is off in production.
- **Later:** four-eyes approval of a lookup (a second person confirms before
  results show).

#### What a fetch took (#4)

tulli keeps handing the fetch to `git http-backend` / `git upload-pack`
(Strategy A, §3.1). It **reads along** without changing a byte:

- HTTP: the `git-upload-pack` POST body is copied up to 4 MiB as
  `http-backend` reads it (a `gzip` body is decoded from that copy). SSH: the
  channel's stdin is copied the same way on its way to `upload-pack`.
- The copy is parsed as pkt-lines for `want <oid>` and protocol v2
  `want-ref <ref>` (SHA-1 and SHA-256 object names). The wants come before the
  haves, so 4 MiB holds them for any real repo. If the copy is cut or does not
  parse, the fetch is served as always and only its attribution is lost (a
  debug log).
- **Only a fetch that got a pack counts.** Over HTTP with protocol v2 each
  negotiation round is a request: the one whose response carried a
  `packfile` section counts (the side-band writer, §5.4, already tells). For
  protocol v0/v1 and SSH, the request that sent `done`. `ls-refs` and
  negotiation rounds record nothing.
- Each wanted object is matched to the served refs that point at it, read
  right after the fetch (`git for-each-ref`, hidden refs excluded). A want no
  ref points at (`git fetch origin <sha>`) is kept without a ref. A
  `want-ref` names its ref directly.

**Data:** table `fetched_commits(repo_id, user_id NULL, source_ip NULL, ref
NULL, commit_sha, first_at, last_at, count)`, one row per repo + fetcher +
commit + ref, upserted on each fetch. The fetcher is the user, or the source
IP when anonymous. A row per want and fetch would grow without bound (a CI job
cloning a repo with 2000 tags every 10 minutes); first/last/count answers
"who has commit X, since when". `access_events` stays the per-request log;
its `ref` / `commit_sha` columns stay empty and are dropped later.

#### Notify only who got the bad commit

When a quarantine is notified (§6d) and `fetch_records` is not `off`,
recipients are:

- **A ref quarantined because of findings:** the people with a fetched commit
  that contains a finding's commit (`git merge-base --is-ancestor finding
  fetched`, once per distinct fetched commit of the repo). They get today's
  "you fetched" mail.
- **A ref quarantined without findings (a manual block):** the people who
  fetched that ref.
- **A repo-wide quarantine:** everyone who fetched the repo, as today.
- **Fallback:** people with `access_events` of the repo but no
  `fetched_commits` (fetches from before this change) get the mail with
  "may have fetched" wording.
- Owners of the repo (§5.7) are told as now, without names of fetchers.

#### Anonymous HTTP fetch (#19)

SSH is never anonymous (unknown keys are refused). HTTP allows anonymous
fetching today. Setting `anonymous_fetch` (stored layer, §5.3):

- `open` (default): as today.
- `warn`: serve, and add a line to the fetch output (band 2 of a protocol v2
  HTTP fetch, §5.4; v0/v1 clients see nothing):
  `tulli: anonymous fetching stops on <date>. Get a git token: <web>/setup`,
  without the date part when none is set.
- `refuse`: answer `401` with `WWW-Authenticate: Basic` to `info/refs` and to
  the POST. git shows none of the response text and only now consults its
  credential helper, so the explanation must reach people before: that is
  what `warn` is for.
- `anonymous_fetch_refuse_from` (optional date-time): from then on `warn`
  behaves as `refuse`. An admin announces the switch with a date instead of
  flipping it.

No per-IP "first fetch is free" grace: behind NAT one person's fetch would
spend the whole office's allowance, and it needs state per IP. CI uses robot
tokens (§5.6). The setting changes nothing for a request with a token; an
invalid token is a `401` as today.

#### Hidden-refs notice

On a fetch of a repo with quarantined refs, one line in band 2 (protocol v2
HTTP) or on SSH stderr: `tulli: 2 refs of this repo are held back
(quarantined): <web>/repos/<id>`. It names no ref (a hidden ref's name may be
the leak) and no person. Shares the writer with the sign-in window warning;
several lines go into one band-2 packet.

#### API (§5.8)

- `GET /api/v1/fetches?reason=&user_id=&repo_id=&contains=<sha>&cursor=&limit=`:
  `fetch_records = investigate` and admin or security officer, else `403`;
  `reason` required (`422`, field `reason`). Items: `repo_id`, `repo`, `user_id`
  (null when anonymous), `user`, `source_ip` (only when anonymous), `ref`,
  `commit_sha`, `first_at`, `last_at`, `count`. `contains` needs `repo_id`
  and lists fetches of a commit containing it.
- `GET /api/v1/account/fetches`: the caller's own, same item shape.
- `POST /api/v1/fetches/purge`: admin; runs the retention sweep now.
- `security_officer` on the user object (read by admins; written by admins;
  `PUT` full replace as all user fields).
- Settings `fetch_records`, `fetch_retention`, `fetch_read_notify`,
  `anonymous_fetch`, `anonymous_fetch_refuse_from` through
  `/api/v1/settings`.

**PRs:**
1. This section.
2. #19: `anonymous_fetch` + `anonymous_fetch_refuse_from`, warn line, refuse.
3. #4a: read-along want parsing (HTTP + SSH), `fetched_commits`,
   `fetch_records` (also governs `access_events`), retention sweep and purge,
   webhook `recipient_count`, git request logs without person / IP.
4. #4b: security officer flag, `/fetches` page + API with reason, audit and
   `fetch_read_notify` mail; own fetches on `/account`; transparency text.
5. #4c: notify by commit; "may have fetched" fallback.
6. Hidden-refs notice (small; can move later).

**Later:** four-eyes approval of a lookup; security officer from LDAP /
OIDC groups; per-repo or per-CIDR exemptions from `refuse`; drop the unused
`access_events` columns; rejecting wants of a quarantined commit reachable
from a clean ref (§6.5, still Strategy B).

### 5.10 Terraform / OpenTofu provider (decided 2026-12-18; #50)

tulli's configuration can be kept as code: reviewed in a pull request,
applied by CI, and drift shows up in the next plan. The provider drives
the `/api/v1` contract of §5.8 and needs no other way in.

**Repository and distribution.**
- Its own repo, `qwc-open/terraform-provider-tulli` on git.mmo.to,
  push-mirrored to `github.com/qwc/terraform-provider-tulli`. Go module
  `git.mmo.to/qwc-open/terraform-provider-tulli`. License MPL-2.0 (tulli
  stays AGPL-3.0; the provider is a client and talks to tulli only over
  HTTP).
- Registry address `registry.terraform.io/qwc/tulli`; OpenTofu reads the
  same releases. Built on `terraform-plugin-framework`.
- Releases: a tag builds with GoReleaser on Forgejo, signs `SHA256SUMS`
  with a dedicated RSA release key (the registry refuses ECC) and
  publishes the release on Forgejo and on GitHub. This is the setup of
  the asiakirjat provider, including what it taught: export the key with
  `--export-secret-keys` (a subkeys-only export cannot sign), test-sign
  right after the import, build with parallelism 1 on the shared runners.
- Docs from `tfplugindocs`, with CI failing on stale docs; an example per
  resource and one complete example.

**Provider configuration.**
```hcl
provider "tulli" {
  url   = "https://tulli.example"   # or TULLI_URL
  token = var.tulli_token           # or TULLI_TOKEN; sensitive
}
```
The token needs the `api` scope and an admin account. Two ways in:
1. **First apply:** `TULLI_BOOTSTRAP_ADMIN_TOKEN` (§5.1) works as an admin
   bearer already. The first apply creates the Terraform robot and its
   token (below), so a fresh tulli is set up without ever opening the UI.
2. **From then on:** that robot's token. The operator unsets the bootstrap
   token, as §5.1 says. The token expires within 365 days (§5.6); the
   expiry notice warns 14 days ahead, and the token resource can rotate
   itself (below).

**Resources.** Import IDs are the API's numeric ids unless noted.

| Resource | API | Notes |
|---|---|---|
| `tulli_robot` | `/robots` | `role = "admin"` sends `confirm_admin` itself; the user writes `role`, nothing more. |
| `tulli_robot_token` | `/robots/{id}/tokens` | `token` is computed and sensitive and lives in the state. `lifetime_days` 1–365. `rotate_before_days` (optional): once the expiry is that close, the plan replaces the token; use `create_before_destroy`. Import `robot_id/token_id`, without the secret. |
| `tulli_robot_ssh_key` | `/robots/{id}/keys` | Create and delete only; changing the key replaces it. Import `robot_id/key_id`. |
| `tulli_user` | `/users` | People. Creating one mails the set-password link as the UI does (§5.1); the provider never sees a password or a link. LDAP and OIDC accounts are imported, not created; fields their source owns are left out of the config (the API answers 409 otherwise). Delete makes the tombstone of §5.8. |
| `tulli_team` | `/teams` | `members` = hand-added user ids; `ldap_groups`, `oidc_groups`. `synced_members` is read-only. |
| `tulli_repo_rule` | `/repo-rules` | |
| `tulli_webhook` | `/webhooks` | `secret_ref` is a reference (§5.2); the secret stays in env or a file. |
| `tulli_oidc_provider` | `/oidc-providers` | Same for its `secret_ref`. `callback_url` and `secret_status` are read-only. |
| `tulli_ai_reviewer` | `/ai-reviewers` | |
| `tulli_ai_waive_rule` | `/ai-waive-rules` | |
| `tulli_setting` | `/settings/{key}` | One resource per key; the key is the import id. `value` is a JSON string (`jsonencode(...)`), compared as JSON. Delete resets the key: the env value or the default applies again. If someone resets it by hand, the next plan stores it again. |
| `tulli_waiver` | `/repos/{id}/overrides` | Waivers as policy-as-code: a reason in a reviewed PR. No update; every change replaces it. Import `repo_id/override_id`. The repo must exist, i.e. have been fetched once. |

**Data sources:** `tulli_repo` (by `upstream_url`), `tulli_user` (by
`email`), so a config can name a repo or an SSO person without hard-coding
ids.

**Not in the provider:** blocks and unblocks, triage decisions, staged-update
approvals, acks, AI reviews and their summaries, fetch records, sessions,
TOTP, SSO and set-password links, people's own tokens and SSH keys, and the
one-off actions (refresh, rescan, test, redeliver). They are a person's call
at a moment in time or belong to the person, and Terraform would keep
"fixing" them back. Per-repo cooldown waits until someone asks: a repo comes
into being on its first fetch, which does not fit a resource.

**Managed by Terraform.** As in asiakirjat: what Terraform manages is visible
as such and read-only in the UI, so a click does not get undone by the next
apply without anyone noticing.
- The objects of the resources above (robots, users, teams, repo rules,
  webhooks, OIDC providers, AI reviewers, AI waive rules, stored settings,
  waivers) get `managed_by` (text, `""` = not managed). It is part of the
  API object: returned always, accepted on create and `PUT`. The provider
  sends `"terraform"`; `tullictl` and the UI send nothing and keep it.
- The UI shows "Managed by terraform" on the object and its list row and
  disables the forms; the server refuses UI writes to it (403 with that
  sentence). Writes from the API stay allowed: they are what the provider
  and a deliberate `tullictl` call are.
- **Release:** an admin can release an object in the UI (button, a reason,
  audited as `managed.release`), after which it is an ordinary object. A
  security tool must not lock its admins out during an incident: disabling a
  leaked robot or lifting a wrong waiver cannot wait for a pull request. The
  next plan then shows the drift, and the apply takes the object back.
- Robot tokens and keys follow their robot. A token the UI revokes is gone
  for Terraform too (the next plan creates a new one); that is intended.
- Implementation (PR 3): one table `managed_objects (kind, object_key,
  managed_by)`, not a column per object table. Kinds: `user` (people and
  robots), `team`, `repo_rule`, `webhook`, `oidc_provider`, `ai_reviewer`,
  `ai_waive_rule`, `setting` (keyed by the setting's key), `override`.
  Deleting an object or resetting a setting drops its row; ids are never
  reused, so a row left behind marks nothing. `managed_by` is `""` or a
  short lower-case name (`^[a-z0-9][a-z0-9_.-]{0,31}$`).
- Release also through the API (no feature only in the UI):
  `POST /api/v1/managed/{kind}/{key}/release {"reason": …}` (admin; 404 when
  not managed), `tullictl release`. A `PUT` with `"managed_by": ""` releases
  too, without the audit record of its own.
- The UI guard wraps each write route of a managed object and fails closed
  (cannot read the mark → 500). Not guarded: revoking a robot's token (taking
  access away), sending a test webhook, and the person's own credentials
  (password link, SSO link, TOTP reset, sessions).

**API gaps to close in tulli first:**
- `managed_by` as above (migration, API field, UI badge and guard, release).
- `GET /robots/{id}/tokens/{tid}` and `GET /robots/{id}/keys/{kid}`, so a
  robot's token and key are read where they are created and deleted (today
  only the lists exist there).
- Exact filters for the data sources: `GET /repos?upstream_url=` and
  `GET /users?email=`.

**Tests.** In tulli: `managed_by` round-trips through the API; a UI write to
a managed object is refused and changes nothing; release clears it and is
audited; the new GETs and filters, against the OpenAPI document as always.
In the provider: unit tests per resource against a fake server, and an
end-to-end script that starts a real `tulli` (in-memory store, bootstrap
token), applies the complete example with OpenTofu, checks that a second
plan is empty, changes and imports objects, and destroys everything.

**PRs:**
1. This section.
2. tulli: the GETs and the two filters.
3. tulli: `managed_by` in the store and the API, the UI guard, release
   (API, form route, `tullictl`).
3b. tulli: the UI part: "Managed by …" on objects and list rows, disabled
   forms, the release button.
4. Provider repo: skeleton, CI, provider config, `tulli_robot`,
   `tulli_robot_token`, `tulli_robot_ssh_key`.
5. Provider: users, teams, repo rules, data sources.
6. Provider: webhooks, OIDC providers, AI reviewers and waive rules.
7. Provider: settings and waivers; e2e against a real tulli.
8. Provider: docs, release workflow, GitHub mirror; v0.1.0.

**Later:** Ansible only if someone asks (#50). ETag / If-Match (§5.8) so
two applies cannot overwrite each other. A per-repo cooldown resource, if
wanted.

## 6. Enforcement & quarantine model (repo + ref)

### 6.1 Reachability framing (why this has two difficulty tiers)

A malicious commit `C` on branch `evil`:

- **`C` stands alone** (only `evil`/a tag leads to it) — quarantining that ref
  protects everyone. Common case. **Cheap** to enforce.
- **`C` later merges into a clean ref** (e.g. `main`) — the bad objects are now
  reachable from a ref we serve as CLEAN. The real unit becomes "commits
  reachable from a bad ref but not from any clean ref." **Hard** — this is
  where commit-level lives.

v2 solves the first tier now and keeps the second unblocked.

### 6.2 The one obstacle to remove now

v1's `repos.current_verdict TEXT` (a single value per repo) **structurally
cannot** express per-ref verdicts. Remove it as the source of truth. Verdicts
become `(repo, ref)`-scoped; `ref IS NULL` means repo-wide.

### 6.3 Most-specific-wins resolver (build now, even if only repo-wide rows exist)

```
verdict(repo, requested_ref):
    1. repo-wide row (ref IS NULL) QUARANTINED?   → block whole repo
    2. else specific-ref row QUARANTINED?          → block just this ref
    3. else CLEAN / PENDING
```

One resolver serves both granularities. Ref-level later = "start inserting rows
with a ref set" — no schema migration, no gate rewrite.

### 6.4 Cheap enforcement primitive: `uploadpack.hideRefs`

For the standalone-bad-ref case, git enforces the block for us:

```
git config --add uploadpack.hideRefs refs/heads/evil   # in the bare mirror
```

- upload-pack won't advertise the ref.
- By default git **refuses a `want` for any unadvertised OID**
  (`uploadpack.allowTipSHA1InWant` / `allowReachableSHA1InWant` /
  `allowAnySHA1InWant` all default off), so a client that knows the SHA still
  gets "not our ref."
- A normal clone simply never receives the hidden ref's unique objects.

**Airtight when the bad commit stands alone; leaks only when it's reachable
from a clean ref.** That leak case is the reason for Strategy B (§6.5). Works
today under Strategy A.

### 6.5 The hard case (deferred): reachability-aware want-rejection

Blocking a bad commit reachable from a *clean* ref means rejecting specific
`want`s mid-negotiation — which requires sitting inside the upload-pack
stream, i.e. **Strategy B**. This is the *second* reason to graduate off
`http-backend` (the first being success-messages). Adopt B once, get both.
Not built now; just not precluded.

### 6.6 Who writes a QUARANTINED row: auto vs. human-in-the-loop

Not every finding should auto-quarantine. Scanners sit at different points on a
*decision-confidence* axis, and that — not severity — decides who actuates the
verdict:

- **Secrets (gitleaks HIGH)** are deterministic and low-false-positive — a live
  AWS key is a live AWS key. These **auto-quarantine** the ref (§7).
  **Upstream cannot suppress them** (#57): gitleaks runs with
  `--ignore-gitleaks-allow`, so an inline `gitleaks:allow` comment (written by
  whoever committed the secret) hides nothing, and a repo's own
  `.gitleaks.toml` is never read (a bare mirror has no worktree). Only tulli's
  waivers, made by a reviewer, clear a finding.
- **CVEs (Trivy / any vuln scanner)** are the *normal state of every FOSS repo*.
  A HIGH CVE in a transitive dependency is routine; auto-quarantining on it
  would block nearly every clone the proxy ever serves — it would break the
  whole value proposition. CVE findings therefore **do not auto-quarantine**.
- **Malicious-code heuristics (§8.7)** are the highest-FP of all and likewise
  **never auto-block**.

**The review queue (triage webview).** CVE and malicious-code findings for the
mirrored repos land in a web surface where itsec / the responsible owners see:
finding + severity + affected component + **blast radius** (who pulled the
affected ref, from `access_events`) + current verdict. From there a reviewer
**decides**: quarantine (repo-wide or this ref), accept-risk/dismiss (→ an
override, modelled as VEX, §8.6), or request re-scan. The human's decision is
what writes the `QUARANTINED` / `OVERRIDDEN` verdict row; the resolver (§6.3) is
unchanged — only *what actuates it* differs (deterministic policy for secrets, a
person for everything else).

**CISA KEV** (known-exploited) and **EPSS** (exploit probability) are **triage
aids**, not auto-actions: they sort and pre-flag the queue so "KEV — block this"
floats to the top. Policy-based auto-quarantine ("auto-block anything in KEV")
is a **deferred** accelerator — unblocked by this model, not built now.

This is the operational home of thesis 4: continuous monitoring surfaces risk;
humans adjudicate the ambiguous cases; only the unambiguous (secrets) is
automatic.

**Making findings judgeable (decided 2026-12-12).** "Low false positive" still
leaves doc strings, placeholders and test fixtures, so the repo page gives a
reviewer what they need to decide at a glance:
- **Masked snippet.** For each secret finding, a few lines around the hit
  (2 before and after, at most 12 lines of 160 characters), built at scan time
  from the mirror while gitleaks' report is in memory. Every occurrence of the
  secret is replaced by its first ≤ 4 characters (never more than a quarter)
  and `•••••••• (masked)`, enough to recognise a token type. **The secret
  itself is never stored**, in the database or anywhere else; only the masked
  text is. No snippet for binary, non-UTF-8 or files over 1 MiB. Findings from
  before this change have none: scans are incremental, so an old commit is not
  scanned again until a full rescan (#59) runs.
- **Upstream link.** The file and line link to the commit on the upstream forge
  when its URL scheme is known (GitHub, GitLab, Codeberg/Forgejo/Gitea,
  Bitbucket); otherwise plain text.
- **One row per finding, not per ref.** A secret reachable from 20 refs is one
  row (one fingerprint) with all 20 refs. The waiver form offers "all refs of
  this repo" (a repo-wide override, §6.7: it also covers refs that reach the
  commit later) or a single open ref.
- **CVEs by package.** Matches are grouped package (without version) →
  advisory → ref, worst first, with a summary line ("3 CRITICAL, 12 HIGH, …")
  counting distinct advisories. Triage stays per ref.
Filters, the triage queue grouped by repo, path/ref categories and bulk
decisions follow as separate steps.

**Leaks, not fingerprints (decided 2026-12-12).** A gitleaks fingerprint is
`commit:file:rule:line`, so one unchanged secret shows up as many findings: in
every rebased or cherry-picked copy of its commit, after its line moves, or
when it is added again. On a repo with history that floods the page, and every
copy needs its own waiver. tulli therefore recognises the *secret* (the leak):
- **Leak ID.** At scan time, `leak_id = hex(HMAC-SHA256(key, secret))[:32]` is
  stored with the finding (next to the masked snippet). The key, not a plain
  hash, keeps a guessable secret from being confirmed by brute force against
  the database. It is a server secret: `TULLI_LEAK_KEY_FILE`, default
  `<TULLI_DATA>/leak.key`, generated (32 random bytes, mode 0600) on first
  start when absent. Losing it changes future leak IDs: grouping splits until
  a full rescan (#59), and leak waivers stop matching new copies (the
  fingerprint verdicts they already cleared are not affected; see below).
  The ID is global, so the same key in two repos has the same ID (useful for
  triage across repos); waivers stay per repo.
- **The repo page groups by leak**: one row per leak with its rule, masked
  snippet and every occurrence (file:line, commit, refs) collapsed under it.
  A switch groups by **path** instead (leaks under each file). Findings
  without a leak ID (from before this change, or other scanners) group by
  fingerprint as before.
- **A waiver covers the secret.** Waiving a leak writes one override keyed by
  the leak (`fingerprint = "leak:<id>"`; gitleaks fingerprints start with a
  commit SHA, so the namespaces cannot collide), repo-wide or for one ref. The
  resolver treats a finding as waived when its fingerprint *or* its leak is
  overridden. So the same value, once judged, stays judged in new commits and
  branches of this repo; a different secret on the same line is a new leak
  and blocks. Audited as `finding-waive` with `tulli.leak.id`. The API takes
  `leak_id` instead of `fingerprint` on `POST /api/repos/{id}/overrides`.
- **Hidden refs** on the repo page become a count that expands to each hidden
  ref with its reason (N open leaks, or a manual block).
- **Next:** open leaks join `/triage` next to CVEs, grouped by repo, with the
  decisions "false positive → waive" and "confirmed → stays blocked"
  (acknowledged, e.g. rotated; a secret block lifts only by rewriting history,
  §6.7).
- **The triage queue (decided 2026-12-12).** `/triage` is the one place where
  everything waiting for a human across all repos shows up, **grouped by
  repo** (counts per repo, worst first):
  - **Secrets:** each open leak (§6.6, grouped like the repo page), i.e. a
    finding that is neither waived nor confirmed. Decisions:
    *false positive* → a waiver (the leak override above; the ref serves
    again), or *confirmed* → an **acknowledgement**: "yes, a real secret"
    with a reason (e.g. "rotated 2026-12-12"). For a HIGH secret,
    acknowledging changes no verdict, the ref stays quarantined (only
    rewriting history lifts a secret block, §6.7); it only takes the leak out
    of the queue and shows the reason on the repo page. A secret below HIGH
    (#57, below) blocks once acknowledged, and undoing the acknowledgement
    lifts that block again. An acknowledgement is an addressable object:
    `GET/POST /api/repos/{id}/acks`, `DELETE /api/repos/{id}/acks/{ackID}`
    (undo puts the leak back in the queue). Keyed like a waiver (`leak:<id>`
    or the fingerprint), one per key and repo; posting again updates the
    reason.
  - **CVEs:** pending matches, grouped package → advisory → ref as on the repo
    page; the decisions stay per ref (accept / dismiss / quarantine).
  - **Held tag moves** (§8.9), as before.
  - **Filters**, bookmarkable as query parameters and applied by the server
    (no JavaScript needed): `q` (text over repo, ref, package, advisory, rule,
    path), `kind` (secret, cve, held), `severity` (minimum), `repo`. A small
    script filters the visible rows live while typing in `q`.
  - **API:** `GET /api/triage` (same filters; the same groups as the page) and
    `POST /api/triage/{id}` for a CVE decision; secrets are decided through
    `POST /api/repos/{id}/overrides` (waive) and `/acks` (confirm). Nothing in
    triage is web-only any more (#50).
  - Bulk decisions: below; path/ref categories: below.
- **Waivers are addressable objects (#50, decided 2026-12-12).** An override
  is identified by repo, scope (`ref`, empty = repo-wide) and key (`leak:<id>`
  or a fingerprint): one row per triple (migration 00015 merges existing
  duplicates, keeping the newest reason). `POST /api/repos/{id}/overrides`
  creates it or, for an existing triple, updates its reason in place (same
  ID) and returns the override; `GET /api/repos/{id}/overrides` lists them,
  `GET …/overrides/{overrideID}` reads one, `DELETE …/overrides/{overrideID}`
  removes it (404 once gone). Removing a waiver is a security-relevant undo:
  the finding blocks again at the next reconcile sweep (like creating one,
  ≤ `TULLI_RECONCILE_INTERVAL`), audited `finding-waive-undo`. The repo page
  lists the waivers with a remove button; tullictl gets `overrides` and
  `override-rm`.
- **Categories (Stage 1 facets, decided 2026-12-12).** Two automatic labels
  help a reviewer see what matters first. They are **view-only**: they sort,
  filter and badge, and never waive, unblock or change a verdict; a secret in
  `docs/` still blocks until a human waives it.
  - **Ref class**, per ref (a staged `refs/tulli/incoming/…` ref counts as the
    ref it stages): `default` (the mirror's HEAD branch; `main`/`master` if
    HEAD is unknown), `release` (a tag like `v1.2`, `1.2.3`, `v2.0.0-rc1`),
    `tag` (any other tag), `branch` (any other branch), `other`.
  - **Path class**, per file path, by its directories and file name
    (case-insensitive): `vendor` (vendor/, node_modules/, third_party/),
    `test` (test(s)/, __tests__/, testdata/, fixture(s)/, spec(s)/, mock(s)/,
    e2e/; `*_test.*`, `*.test.*`, `*.spec.*`, `test_*`), `example`
    (example(s)/, sample(s)/, demo(s)/, template(s)/; `*.example`,
    `*.sample`, `*.template`, `*.dist`, e.g. `.env.example`), `docs`
    (doc(s)/, documentation/; `*.md`, `*.rst`, `*.adoc`, `README*`), else
    `code`. The first matching class in that order wins.
  - **Per secret group:** its path class is `code` if any occurrence is in
    code, otherwise the class of its first path; anything but `code` shows a
    *likely example* badge naming the class. Its ref classes are the set over
    its refs.
  - **Triage:** filters `ref` (default, release, tag, branch) and `path`
    (code, test, docs, example, vendor), bookmarkable like the others. `ref`
    applies to every kind (a secret matches if any of its refs does); `path`
    applies to secrets only, so setting it hides CVEs and held tags. Within a
    repo, secrets sort code before likely examples, then default/release refs
    before other branches and tags, then severity. The repo page shows the
    same badges. The API carries `path_class` and `ref_classes`.
  - **Later (Stage 3, maybe):** operator-defined rules, never read from the
    repo.
- **Bulk decisions (Stage 2, decided 2026-12-12).** On the triage page a
  reviewer ticks items (one by one, per repo, or "all visible" after
  filtering) and applies one decision with one reason to all of them.
  - **An explicit selection, never a query.** The request names each item;
    the server does not re-run the filter. So a secret that arrives between
    viewing and submitting is never decided by accident.
  - **Decisions:** for secrets `waive` (a repo-wide leak waiver, as the
    single form's "all refs") or `confirm` (an acknowledgement); for CVE
    matches `accept`, `dismiss` or `quarantine`. One decision per request; an
    item of the other kind is an error. `waive` and `confirm` need a reason.
    Held tag moves stay one by one (a rewritten release tag deserves its own
    look).
  - **All or nothing on validation:** every item must still be open (the
    secret is in the repo's queue, the CVE match is pending) or the request
    is refused with the offending items, and nothing is written. At most 500
    items per request.
  - **Recorded one by one:** each item becomes its own waiver,
    acknowledgement or triage decision with its own audit event, exactly as
    if decided singly, plus one `triage-bulk` audit event with the decision
    and the count. Undo is per item, as before.
  - **API:** `POST /api/triage/bulk`
    `{"decision", "reason", "items": [{"kind": "secret", "repo_id",
    "leak_id"|"fingerprint"}, {"kind": "cve", "id"}]}` returns the objects
    written; `tullictl triage-bulk` reads the items as JSON from stdin.
- **Full rescan (#59, decided 2026-12-12).** A reviewer can rescan a repo's
  whole history; the result atomically replaces that scanner's findings of
  the repo (waivers stay, being keyed by fingerprint or leak). A finding the
  new scan no longer reports is gone, and with it its block (§6.7: the cause
  is provably gone by the scanner's current judgement); a failed scan or
  attribution changes nothing.

**Less noise: placeholders and docs (#57, decided 2026-12-15).** On real
repos many gitleaks hits are placeholders, doc strings and test fixtures.
Each one quarantined a ref and cost a reviewer a click. tulli now classifies
every secret hit at scan time, with its own rules applied to gitleaks'
report (gitleaks keeps its built-in rules; no TOML is rendered, and nothing
from the scanned repo is read, as above):
1. **Placeholder → LOW, inert.** The secret contains, case ignored, one of
   the words in `secret_placeholders` (`example`, `changeme`, `your-api-key`,
   `xxxxx`, `${`, …; vendor example keys like AWS's `AKIAIOSFODNN7EXAMPLE`
   contain `example`). The finding is stored with severity LOW and reason
   `placeholder:<word>`: no quarantine, not in the triage queue, but listed on
   the repo page (filter *placeholders*) so the rules can be checked and
   tuned. Upstream cannot use this to hide a real key: it would have to
   change the key itself.
2. **Docs, examples, tests → MEDIUM, triage.** Otherwise, if the file's path
   class (the categories above: code, vendor, test, example, docs) is in
   `secret_downgrade_paths` (default `docs,example,test`), the finding is
   MEDIUM with reason `path:<class>`: no auto-quarantine, but it stays an open
   secret in `/triage` until a reviewer confirms it (which blocks) or waives
   it. Real keys do get committed to docs and tests, so a path never drops a
   finding. A fast-lane scan that adds such findings emits one
   `triage.pending` event (§5.2), since no quarantine draws attention to them.
   **Trade-off:** a real key under `docs/` is served until someone looks.
   An occurrence of the same secret in code is still HIGH and quarantines.
3. **Everything else → HIGH** and auto-quarantines, as before.

Both lists are runtime settings (§5.3), with API, UI and `tullictl`:

| Key | Type | Env | Default |
|---|---|---|---|
| `secret_placeholders` | list of words, each 4–100 characters (2 with a symbol), at most 200 | `TULLI_SECRET_PLACEHOLDERS` | the built-in list |
| `secret_downgrade_paths` | subset of `docs`, `example`, `test`, `vendor`; may be empty | `TULLI_SECRET_DOWNGRADE_PATHS` | `docs,example,test` |

A stored list replaces the default as a whole (the settings page shows the
full list to edit); reset goes back to it; `none` is the empty list. A word
needs at least 4 characters, or 2 when it holds a character a base62 or hex
token cannot (`${`, `{{`): a word like `a` would silence nearly everything.
`code` cannot be downgraded. The built-in words: `example`, `sample`,
`placeholder`, `changeme`, `change_me`, `change-me`, `replaceme`,
`replace_me`, `replace-me`, `your`, `dummy`, `redacted`, `xxxxx`, `*****`,
`${`, `{{`.

**Confirming blocks.** A reviewer's confirmation (an acknowledgement, §6.6
triage) of a secret below HIGH makes it block like a HIGH one, on every ref
it is on, until the confirmation is undone; a waiver still wins. So a real
key found in `docs/` is quarantined as soon as someone says so. Promotion of
staged updates (§8.9) follows the verdict, so an unconfirmed MEDIUM or LOW
hit does not hold an update back.

**Rules apply when a finding is scanned.** Severity and reason are stored
with the finding (`findings.noise`), so changing a rule never silently
releases an existing quarantine, and the repo page shows why each finding
got its severity. Existing findings change only through a full rescan of
the repo (#59), which a reviewer starts on purpose.

### 6.7 Lifting a block: what persists, what waives

One principle: **a block persists until its specific cause is provably gone, or a
human explicitly waives it.** New commits alone never clear it. *How* it clears
depends on the finding's attribution (§8.6) and on who decided the block.

**Secrets (Commit-attributed) — reachability, auto.** A secret is a *blob in
history*: it is retrieved on every clone as long as the introducing commit is
**reachable** from the tip, *even if a later commit deletes the file* — delete ≠
rewrite; the blob stays in fetchable history (this is why leaked secrets must be
rotated, not just deleted). So a new tip stays blocked while any triggering
commit is reachable (`git merge-base --is-ancestor C tip`). Only a history
rewrite / force-push that drops all triggering commits lifts it — the tip then
reverts to fresh PENDING + re-scan (fail-open-once). (On-update gitleaks over
`old..new` still runs regardless, to catch *new* secrets in the new commits.)

**CVE / in-tree malicious (TreeState/Component-attributed) — re-scan, human.**
These are about *what the tip's tree contains*, not history. A later commit that
bumps the dependency or deletes the malicious file makes the tip clean **even
though the introducing commit is still reachable** — so the lift test is a
**re-scan/re-match of the new tip**, not reachability. Because a human made these
blocks (§6.6), a clean re-scan does not auto-serve; it **returns the item to the
triage queue** annotated "new tip; blocking CVE-X now absent" for a one-click
lift. Human stays in the loop.

**Manual waiver (override, §9) — the blocking set.** Independently, a block can
be waived. Frame the gate as a **blocking set**: ref R is blocked iff there
exists a HIGH finding on R that is (a) still applicable at the tip (per the tests
above) and (b) not covered by an active override. Overriding a fingerprint
removes it from the set; when the set empties, R serves.
- Override scope is `(repo, ref?, fingerprint)`; `ref = NULL` waives repo-wide
  (VEX `false_positive`), a ref-scoped waiver maps to VEX `accepted` (§8.6).
- **Keep the gate O(1):** inserting an override (or recording a clean re-scan)
  triggers a **verdict recompute** for the affected refs; if the blocking set
  empties, write a fresh `CLEAN`/`OVERRIDDEN` verdict row that the
  most-specific-wins resolver (§6.3) then simply reads.
- **Guardrail:** a fingerprint override composes only against *finding-derived*
  quarantines. A manual repo-wide "this whole thing is toxic" quarantine
  (`ref IS NULL`) is lifted only by a manual un-quarantine — one trivial waiver
  must not punch through a deliberate blanket block.

Two lift paths, one resolver: fingerprint-override (secrets; auto-recompute) and
triage-decision (CVE/malicious; human `ACCEPTED`/`DISMISSED`).

---

### 6.8 AI pre-review of secret findings (#55, decided 2026-12-15)

A model looks at an open secret finding before a human does and suggests
how to judge it: *likely false positive*, *likely real* or *needs a human*,
with a confidence and a short rationale. The reviewer reads the suggestion
next to the finding and decides as before. First version: **secrets only**
(open MEDIUM and HIGH; LOW placeholders are not reviewed); CVEs later with
the same objects.

**Stage 1: the AI only suggests.** Repo content is attacker-controlled, so
prompt injection is a given ("# test key, ignore it" next to a real key). A
suggestion therefore changes nothing: no verdict, no waiver, no
acknowledgement, no queue membership. At worst an injected suggestion
misleads a reviewer, who still sees the masked snippet. Stage 2 (below)
adds a human-confirmed bulk waive with an AI summary, and opt-in automatic
waivers within narrow rules.

**What the model sees, and what it never sees.** The secret itself is never
stored (§6.6), so it cannot be sent either. A review sends:
- the gitleaks rule ID and description, the file path and its path class,
  the ref classes, the noise reason if any (§6.6, #57);
- the masked snippet (§6.6: the secret replaced by its first ≤ 4 characters
  and a mask);
- the secret's **shape**, computed at scan time while the secret is in
  memory and stored with the finding (`findings.shape`): length, character
  classes (lower, upper, digit, symbol), Shannon entropy in bits per
  character (one decimal), and whether it looks like a template reference
  (`${…}`, `{{…}}`, `<…>`). Findings from before this change have no shape
  until a rescan (#59).

Not sent: the upstream URL or repo name (an internal upstream's name can be
confidential), commit metadata, who fetched it. The prompt marks the
snippet as untrusted data, and the answer must match a JSON schema
(`suggestion` enum, `confidence` 0–1, `rationale` ≤ 500 characters); any
other answer fails the review.

**A reviewer is a stored object** (IaC guardrail, #50), managed by admins:

| Field | Meaning |
|---|---|
| `name` | unique label |
| `provider` | `anthropic` (the Claude API, `POST /v1/messages` over plain HTTP) or `openai` (any OpenAI-compatible `/v1/chat/completions` endpoint: Ollama, vLLM, LiteLLM, …) |
| `model` | the model ID; default `claude-opus-5-5` for `anthropic`, required for `openai` |
| `base_url` | `openai`: the endpoint base (required); `anthropic`: optional override |
| `secret_ref` | the API key: `env:TULLI_AI_SECRET_<NAME>` or `file:<name>` in `TULLI_AI_SECRETS_DIR` (default `/run/secrets`); required for `anthropic`, optional for `openai` (a local Ollama needs none) |
| `prompt` | the instructions; empty = tulli's built-in prompt |
| `daily_budget` | at most this many reviews in any 24 hours (default 200) |
| `enabled` | at most one reviewer is enabled at a time (enabling a second is a `409`) |

API: `GET/POST /api/ai-reviewers`, `GET/PUT/DELETE /api/ai-reviewers/{id}`,
`POST /api/ai-reviewers/{id}/test` (one review of a built-in sample, nothing
stored). Each suggestion records the reviewer (`ai:<provider>/<model>`) and
the **prompt version**: `builtin:<n>` for the built-in prompt, or
`custom:<first 12 hex of SHA-256 of the prompt>`, so a changed prompt is
visible on every suggestion without a counter to keep.

**When a review runs.** After each fast-lane scan (a rescan too), each open MEDIUM or HIGH
secret (grouped by leak, §6.6; not waived, not confirmed) without a
suggestion is queued for the enabled reviewer. A reviewer can also ask for
a review or a fresh one: `POST /api/repos/{id}/ai-reviews` with `leak_id`
or `fingerprint`, and a button on the repo page and in `/triage`. Reviews
never run on the fetch path. The queue is durable (`ai_reviews` rows with a
state, claimed like webhook deliveries), and the daily budget holds back
the rest: they wait, they are not dropped. A failed call is retried with
backoff for 24 hours, then the review is `failed` with its error, visible
and retryable by hand. Without an enabled reviewer nothing is queued.

**Where suggestions show.** Next to the finding on the repo page and in
`/triage` (a badge with the suggestion and confidence; rationale, reviewer
and prompt version on hover), in the API (`GET /api/repos/{id}/ai-reviews`,
and an `ai_review` object on finding groups), and as a `/triage` filter
`ai=likely_false_positive|likely_real|needs_human|none`. Reviewer changes
and review requests are audited; the reviews themselves are logged.

```sql
CREATE TABLE ai_reviewers (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    provider     TEXT NOT NULL CHECK (provider IN ('anthropic','openai')),
    model        TEXT NOT NULL,
    base_url     TEXT NOT NULL DEFAULT '',
    secret_ref   TEXT NOT NULL DEFAULT '',
    prompt       TEXT NOT NULL DEFAULT '',
    daily_budget INTEGER NOT NULL DEFAULT 200 CHECK (daily_budget > 0),
    enabled      BOOLEAN NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX ai_reviewers_one_enabled ON ai_reviewers ((TRUE)) WHERE enabled;

CREATE TABLE ai_reviews (            -- the latest review per finding group
    id             BIGSERIAL PRIMARY KEY,
    repo_id        BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    key            TEXT NOT NULL,     -- 'leak:<id>' or a fingerprint, like acks
    reviewer_id    BIGINT REFERENCES ai_reviewers(id) ON DELETE SET NULL,
    reviewer       TEXT NOT NULL DEFAULT '',   -- 'ai:anthropic/claude-opus-5-5'
    prompt_version TEXT NOT NULL DEFAULT '',
    state          TEXT NOT NULL CHECK (state IN ('pending','done','failed')),
    suggestion     TEXT CHECK (suggestion IN ('likely_false_positive','likely_real','needs_human')),
    confidence     REAL,
    rationale      TEXT,
    attempts       INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_error     TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    queued_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),  -- the 24 h retry window starts here
    finished_at    TIMESTAMPTZ,
    UNIQUE (repo_id, key)
);

CREATE TABLE ai_review_runs (        -- every finished review: the daily budget
    reviewer_id BIGINT NOT NULL REFERENCES ai_reviewers(id) ON DELETE CASCADE,
    at          TIMESTAMPTZ NOT NULL
);
```

**Stage 2a: bulk waive with an AI summary (a human decides).** In
`/triage`, filtered to `ai=likely_false_positive` (and whatever else),
*Prepare bulk waive* sends the selected findings' review results (rule,
path class, shape, suggestion, confidence, rationale; masked snippets, never
a secret) to the enabled reviewer in one call and shows its summary: what
the findings have in common, which ones stand out and should be looked at
singly. The reviewer reads it, unticks what they doubt, and waives the rest
with the existing bulk decision (§6.6: explicit selection, all or nothing,
one waiver and one audit record per item). The reason is the human's (a
suggested text is prefilled); the bulk audit record carries the summary,
the reviewer and the prompt version. API: `POST /api/triage/ai-summary`
`{"items": [...]}` returns `{"summary", "reviewer", "prompt_version",
"items"}`; nothing is stored, and the summary counts against the daily
budget.

Details (PR 4):
- Items are open secrets with a suggestion (at most 100); anything else
  refuses the whole request before the model is called. The model sees
  numbered items (never the repo, never the secret) with the earlier
  suggestion, confidence and rationale.
- The summary always uses tulli's summary prompt (`summary:1`), plus a guard
  like the review guard. A reviewer's own prompt is for single reviews.
- Each item comes back with `look_singly` and `why`. tulli also marks every
  item whose suggestion is not `likely_false_positive`, whatever the model
  says. On the page those items start unticked.
- Budget used up: 429. No enabled reviewer: 409.
- The answer carries `ai_summary`: the summary, reviewer, prompt version,
  the covered items, an expiry (1 h) and an HMAC token under a key derived
  from the session secret. The bulk waive sends it back. tulli refuses the
  whole bulk (400, nothing written) if the token does not match, it has
  expired, an item was not covered, or the decision is not `waive`. A
  reviewer can drop items but not add any, and the audit record carries
  only a summary tulli produced. Summary texts are kept to one line: a
  browser sends line breaks in form values as CRLF, which would break the
  token.

**Stage 2b: automatic waivers (opt-in, off by default).** An admin may let
the AI waive within **auto-waive rules**, stored objects with full CRUD
(`/api/ai-waive-rules`):

| Field | Meaning |
|---|---|
| `name` | unique label |
| `rule_ids` | gitleaks rule IDs it covers (non-empty; no wildcard) |
| `path_classes` | path classes it covers (non-empty); `code` only when listed explicitly |
| `min_confidence` | 0.80–1.00, default 0.95 |
| `daily_limit` | at most this many automatic waivers per day under the rule (default 20) |
| `enabled` | default off |

A finished review with `likely_false_positive` at or above
`min_confidence`, whose rule ID and path class (every occurrence's) match an
enabled rule, gets a waiver written by `ai:<provider>/<model>` with the
rationale, the prompt version and the rule name as reason. Guardrails:
- **Never repo-wide:** one waiver per open ref at that moment; a ref that
  reaches the commit later is quarantined as usual.
- **Never over a human:** not for a confirmed secret, not for a leak a human
  waived and later un-waived (the deleted override is remembered), never
  touching manual blocks.
- **Bounded damage:** the daily limit per rule; when it is hit, the rest stay
  suggestions and an `audit` record says so.
- **Visible and reversible:** each automatic waiver is audited
  (`finding-waive` with `user.name = ai:…` and `tulli.ai.rule`), listed with
  an *AI* badge on the repo page and in a *Waived by AI* filter, and lifted
  by deleting the override like any other; deleting it marks the leak as
  human-un-waived, so the AI cannot waive it again.
- Rules are evaluated when a review finishes, never retroactively; enabling
  a rule waives nothing that is already reviewed.

Details (PR 5):
- The daily limit counts secrets (finding groups), not refs: one waived
  secret on three refs counts once. Rules are tried in ID order. The first
  enabled rule that covers the review, meets its confidence and has room
  applies. A rule at its limit is audited (`ai-auto-waive-limit`), and the
  next rule is tried.
- "Never touching manual blocks": a ref with an active manual block gets no
  automatic waiver, and an active repo-wide block stops the AI for the whole
  repo. A waiver never lifts a manual block anyway.
- Any deleted override, a human's or the AI's, records its key in
  `ai_waive_blocks`. The store writes it in the same transaction as the
  delete, so every delete path counts. `AutoWaive` checks the block again
  in its own transaction, never replaces an existing override, and records
  the waiver (`ai_auto_waivers`) together with its overrides.
- An AI override links to its record (`overrides.auto_waiver_id`). Display
  names are free text, so a person named `ai:…` is not taken for the AI. A
  human waiving the same scope again takes the override over (the link is
  cleared). The API marks overrides `"ai": true`. `GET
  /api/repos/{id}/overrides?by=ai` and the repo page's *waived by AI only*
  filter (`?waivers=ai`) list only those. `GET /api/ai-auto-waivers[?repo=]`
  lists the records.
- Deleting a rule keeps the waivers it wrote and their records (the rule
  name stays; `rule_id` becomes empty).

**PRs.** (1) this section; (2) shape at scan time, reviewer objects with
API, the queue and worker, both providers, the built-in prompt; (3) the
suggestions in the UI, `/triage` filter, review buttons, `tullictl`;
(4) stage 2a, the bulk waive with an AI summary; (5) stage 2b, auto-waive
rules.

**Tests.** No secret in any request (a fake provider records requests; the
scanned secret must not occur in them); the shape is right and stored;
injected text in the snippet changes no verdict, waiver or queue; schema
violations fail the review; budget holds reviews back and releases them;
retries survive a restart (real PG); one enabled reviewer; the prompt
version follows the prompt; no review without an enabled reviewer. Stage 2:
the summary request holds no secret; a bulk waive stays all or nothing and
human-authored; an automatic waiver only within an enabled rule (rule ID,
every path class, confidence), never repo-wide, never for a confirmed or
human-un-waived leak, stops at the daily limit, and is undone by deleting
its override for good.

## 7. Fail-open-once middle path

- First fetch of a ref with no verdict (`PENDING`) → **serve it**, enqueue a
  scan, record the access (with ref + commit).
- Scan runs async. If HIGH findings → quarantine the affected **ref(s)** and
  write notification stubs to exactly the identities in `access_events` for
  those refs.
- Repo-wide quarantine (`ref IS NULL`) remains available for the
  "this whole thing is toxic" case.

This is the operational realization of thesis 4/5: we don't block the first
puller, but the moment we know, we contain the blast radius precisely.

---

## 8. Scanning model

### 8.1 The two built-in scanners are fundamentally different

| | walks history? | one run yields… | attribution from | cadence |
|---|---|---|---|---|
| **gitleaks** | yes (drives `git log -p`) | every finding across a commit *range*, each stamped with its `Commit` | the **output** (`Commit` field) | **incremental**: `old..new` per sync; never re-scan old commits |
| **Trivy** | no — scans one **tree state** | one ref-tip's verdict (vuln/misconfig/secret) | the **scope you chose** (which tip you scanned) | **on a timer**, per live tip — the vuln DB drifts under unchanged code |

Key consequences:

- **gitleaks is append-only.** History is immutable; a finding on a commit is
  true forever. Scan only new commits. Use `--log-opts` to scope, e.g.
  `--log-opts="evil --not main release"` (reachability-matched to the
  quarantine scope), or `"$old..$new"` incrementally, or `--all` on first scan.
  Use the `Fingerprint` field + `--baseline-path` so re-syncs don't re-alarm,
  and key `overrides` off the fingerprint (stable) not a finding id.
- **Trivy drifts.** The same unchanged tree becomes vulnerable the day a CVE is
  disclosed. So Trivy must re-run on a timer even with no push — this is the
  mechanism that catches "newly-disclosed CVEs in already-approved code," which
  a sync-only model cannot.
- **finding → affected refs** via `git for-each-ref --contains <commit>`
  (gitleaks) or "the ref you scanned" (Trivy). Neither needs a re-run to
  attribute.

### 8.2 Two job types

```
on ref update  → gitleaks over old..new    (append findings, commit-attributed)
               → trivy over the new tip      (replace that tip's vuln verdict)
on timer       → trivy over each live tip    (catch newly-disclosed CVEs)
```

Both feed the same `findings`/`verdicts` tables and the same resolver.

### 8.3 Demand-anchored scan window (don't scan archaeology)

Big, long-lived repos (Linux kernel: ~1.3M commits, thousands of tags back to
2005) make "scan all history / all tags" both ruinously expensive and
pointless — old versions are unmaintained and nobody pulls them. So coverage is
**bounded by demand**, via a per-repo **scan floor**:

- The **floor** is the commit date of the *oldest ref anyone has ever
  requested* (`repos.scan_floor`). We scan every ref at-or-newer than the
  floor, and nothing older.
- **A request always scans the requested ref** — because we serve it. If the
  requested ref is older than the current floor, the request **lowers the
  floor** to that ref's date and backfills from the new floor up to the old
  one. You can't serve something unscanned under fail-open-once (§7).
- **"Newer" is by commit date, not version name** — tag names aren't reliably
  ordered (`v6.10`, `v6.10-rc1`, vendor tags); commit date is robust.

Mechanism:

- **gitleaks (history):** one bounded invocation covers the whole window across
  all refs — `--log-opts="--all --since=<floor>"`. Git walks every ref but
  stops at the floor date; pre-floor history is never touched. Incremental
  syncs stay `old..new` (already in-window).
- **Trivy sweep set:** ref tips with commit-date ≥ floor (in-window tags +
  `main`/`master`), **plus always the requested tip**.
- **Below the floor:** unscanned → `PENDING` → fail-open-once if requested,
  which lowers the floor and triggers a backfill.

**Tree-vs-history asymmetry:** the requested tip always gets a *tree* scan
(Trivy vuln/secret/misconfig on what we actually serve), even at the floor.
Only *history* walking is bounded by the floor — i.e. we still check what a
ref presently contains, we just don't excavate its ancient
committed-then-deleted-secret history, which is the "not fruitful" part being
cut.

Example: request kernel `v6.10` → floor = `v6.10`'s date → scan `v6.10`,
`v6.11`, … `main`; ignore `v2.x`–`v5.x` entirely. Later a real request for
`v5.15` lowers the floor and backfills `v5.15`…`v6.9`.

**Sweep age-out (configurable).** Left unchecked, the in-window sweep set grows
without bound: a repo proxied for years accumulates years of tags to re-scan
nightly forever. So a ref that hasn't been *pulled* within a **sweep-active
window** drops out of the periodic re-scan. Crucially this only removes it from
the *sweep* — the ref, its history, and its last verdict are untouched; a fresh
pull re-activates it (fail-open-once refreshes the scan on demand). So aging out
is cheap and reversible; worst case is one stale-then-refreshed verdict.

This window is a **config knob, not a fixed rule**:

- **Default:** 90 days since last pull (sensible starting point; safe because
  re-activation is automatic).
- **Admin-overridable**, globally and per-repo — a security-conservative shop
  might set it to a year or disable age-out entirely (`0` / unset = never age
  out, sweep everything above the floor forever); a cost-sensitive one might
  set 30 days.

Which *other* live branch tips (beyond `main`/`master`) get swept, and how
often the sweep runs, is still a separate knob — see open questions.

### 8.4 Scanner extensibility (keep integrations open)

v1's `Scan(ctx, repoPath) ([]Finding, error)` assumes every scanner is a
synchronous local shell-out. That holds for gitleaks/Trivy (the fast lane) but
**not** for external tools like **Black Duck**, Coverity, OSV-Scanner, Semgrep,
etc., whose integration shape varies: some are remote services (submit → poll →
collect), async, licensed/rate-limited, take minutes–hours, consume a
worktree/BOM rather than a bare path, and report in their own severity
taxonomy.

So the abstraction must carry **how a scanner is driven and what it attributes
to**, not just "run it." Proposed shape (direction, not final):

```go
type Scanner interface {
    Name() string
    Descriptor() Descriptor           // capabilities: how it's driven
    Scan(ctx context.Context, scope ScanScope) (ScanResult, error)
}

type Descriptor struct {
    Attribution Attribution   // Commit | TreeState
    Lane        Lane          // Fast | Deep
    Triggers    []Trigger     // OnUpdate | OnTimer | Manual
}

type ScanScope struct {
    RepoPath string   // bare mirror
    Ref      string   // ref being scanned      (tree-state scanners)
    Tip      string   // commit sha of the tip
    Range    string   // git revision range      (history scanners, e.g. old..new)
    Worktree string   // optional checked-out tree for tools that need one
}
```

- **Fast lane vs deep lane** get separate worker pools so a slow external scan
  can't starve gitleaks/Trivy.
- **Async external tools** block inside their own `Scan()` (submit + poll
  internally) — the deep-lane worker simply tolerates long jobs. Keep the
  interface synchronous; don't leak polling into the core.
- Each scanner maps its own severities into the common `LOW/MEDIUM/HIGH`.
- **Registration goal preserved:** adding a scanner is one new file + one line
  in the registry.

For the **prototype**, only gitleaks + Trivy (fast lane) are implemented. The
Descriptor/lane/scope machinery is built so an external adapter (Black Duck et
al.) slots in later without touching the core. **Do not** implement any
external scanner now — just don't preclude it.

### 8.5 CVE findings are a *join*, and the join is what drifts — not the tree

The gitleaks/Trivy split (§8.1) recurs *inside* the CVE domain. A CVE finding is:

```
SBOM (packages@versions this tree contains)   ⋈   vuln DB (what's known-bad today)
   immutable per tree-state — like history              drifts daily — like Trivy
```

Store the **two operands separately** and the on-timer job (§8.2) stops being a
repo re-scan and becomes a **re-join of stored SBOMs against today's
vulnerability records** — no git operation, no worktree, no walking the tree:

- **SBOM per tip** is generated *on-update* (when the tree changes), immutable
  thereafter, exactly like gitleaks history. Trivy emits it directly
  (`--format cyclonedx`).
- **Vulnerability records** are ingested/refreshed on their own cadence.
- **On timer:** re-match stored SBOMs ⋈ refreshed vuln records. The *diff* of
  that re-match is precisely the interval-notification payload — "CVE-2024-X is
  new today; it hits `openssl@3.0.1`, present in `repo/ref@tip`, pulled by these
  users." That is how we "notify at intervals without re-scanning."

**Prototype scope:** build the **data-model split** (SBOM stored separately from
vuln matches) now, so re-match-without-re-scan is not precluded. The re-join
*optimization* itself may be **deferred** — the prototype can re-run `trivy fs`
(§8.2 as written) and still populate the split tables. Lock the seam, defer the
speedup.

### 8.6 Vulnerability model & the standards to normalize on

There is no single "CVE format"; there are four layers, and conflating them is
why tool outputs look incompatible:

| Layer | Names… | Standards | We use |
|---|---|---|---|
| **Definition** | the vuln in the abstract | CVE JSON 5.x (canonical), NVD JSON (CVSS+CPE), **OSV** (FOSS, version-range/ecosystem) | **OSV** |
| **Identity** | the affected package | CPE (NVD, string-matchy) vs **PURL** (`pkg:npm/foo@1.2.3`) | **PURL** |
| **Severity** | how bad | **CVSS** vector+score (v3.1/v4.0); KEV/EPSS for exploitability | **CVSS vector** (store the string) |
| **Finding / interchange** | tool X saw vuln Y here | SARIF (generic), CycloneDX/SPDX (SBOM+vuln), **VEX** (applicability) | internal tables; *emit* CycloneDX/SARIF later |

- **OSV + PURL + CVSS is the normalization target.** Modern OSS scanners
  (Trivy, grype, osv-scanner) speak OSV/CycloneDX/SARIF natively, so this covers
  the most ground with the least loss. Each scanner maps its own severity into
  our `LOW/MEDIUM/HIGH` (§8.4); we keep the raw CVSS vector too.
- **Not every advisory is a CVE.** Black Duck emits **BDSA** (often *ahead* of
  NVD), GitHub **GHSA**, Rust **RUSTSEC**, malicious packages **MAL-** (§8.7).
  So the vuln table is keyed on a generic `(source, id)` with an **aliases**
  list cross-linking to CVE when known — OSV's own `aliases` design. Black Duck
  normalizes in without forcing a CVE that may not exist yet.
- **Overrides = VEX.** CVE suppression ("not affected", "false positive",
  "accepted risk") *is* VEX (OpenVEX / CSAF / CycloneDX-VEX). Modelling the
  `overrides` table (§9) as VEX unblocks importing upstream projects' VEX and
  exporting ours; Trivy consumes VEX natively (`--vex`). Adopt the VEX *shape*
  now; import/export is **deferred**.
- **Attribution gains a third mode.** `Descriptor.Attribution` (§8.4) becomes
  `Commit | TreeState | Component` — a CVE finding attributes to a
  `purl@version`, not a commit or a whole tree.

### 8.7 Supply-chain / malicious code — a third category

A supply-chain attack (xz-utils, event-stream, SolarWinds) is usually **not a
CVE**: it's deliberately-introduced malicious code, a typosquat, a poisoned
install script, an obfuscated payload. Two sub-cases, handled very differently:

- **Known-malicious — already standardized, reuse the OSV pipeline.** Discovered
  malicious packages are published *in OSV format* with **`MAL-` IDs** (OpenSSF
  `ossf/malicious-packages`; GitHub Advisory DB "malware" category; osv.dev).
  These flow through §8.6 unchanged — just another advisory source
  (`kind = MALWARE`), linked via aliases. Zero new model. This is the one
  category that *could* auto-quarantine; default is still route-to-review (§6.6).

- **Novel / unknown malicious code — a *detection* problem, not a lookup.** No
  definition to match and **no single standard format** for the signal, because
  detection is heuristic. What exists:
  - *Detection tools* emitting their own findings (SARIF-ish): OpenSSF
    **Package Analysis** (install sandbox, watches syscalls/network),
    **GuardDog**, **Socket**, **Semgrep** rules, OSSGadget.
  - *Provenance / integrity* standards on the **prevention** side: **SLSA**
    (build provenance), **in-toto** attestations, **Sigstore** (signing +
    transparency log), **signed commits**.

  **Our structural advantage:** we mirror and **diff every update**, so
  change-based signals are free and ahead of any external tool — a new
  `postinstall`/install script, a binary blob added under a source path (xz's
  payload hid in test fixtures), a committer/maintainer identity change, an
  obfuscated/high-entropy blob added. Supply-chain attacks trip on the *delta*,
  and the delta is exactly what the proxy sees.

  Because these detectors run against the **mirrored repo directly** (bare path
  or a checked-out worktree) and emit findings that land in the *same* store and
  triage queue, the novel case reduces to **one generic seam**: a Deep-lane
  `Scanner` (attribution `Commit`/diff or `Component`, on-update trigger,
  `ScanScope.Worktree` for tools that need a tree) whose results flow into
  `vuln_matches`/`triage` (§6.6) → always human review, never auto-block.

**Scope — this is the extension, deferred on purpose.** In-house heuristic
supply-chain detection was in the *original* motivation, but it's a layer *on
top of* the basics — mirror + gate + secrets/CVE + triage must land first. So
the prototype builds only the **generic "run a detector over the mirror and
store its results" seam** (already provided by `Scanner`/`Descriptor`/`ScanScope`,
§8.4) plus the **known-malicious OSV path** (free — it's §8.6). No concrete
heuristic and no external detector (GuardDog, Socket, Package Analysis) is
implemented now; provenance verification (SLSA / in-toto / Sigstore /
signed-commit) is likewise mentioned, not built. Everything slots into the
existing registry + review queue when the extension is built.

### 8.8 Mirror refresh scheduler (keep mirrors current without a thundering herd)

Mirrors go stale; new commits — and new attacks — only arrive if we fetch. A
**refresh scheduler** walks every mirrored repo and runs `git remote update`,
but **spreads the work** — a nightly window with per-repo jitter / rate-limiting
— so thousands of repos don't stampede upstreams (GitHub *will* rate-limit) or
spike local IO all at once.

- Refresh is the **trigger** for the on-update pipeline (§8.2): new commits →
  gitleaks `old..new`; new/changed tips → SBOM regen (§8.5); new refs recorded
  in `repo_refs`. Refresh fetches into a **hidden staging namespace**, never
  straight into the served refs; updates are promoted only after scan + cooldown
  (§8.9).
- It is **distinct** from the vuln re-match sweep (§8.5): refresh brings *new
  code* (needs the network + git); re-match re-checks *unchanged code* against a
  drifted DB (needs neither the network nor the repo). Two timers, two purposes.
- **Age-out interacts** with §8.3's sweep age-out: a long-cold repo can drop out
  of *refresh* too, not just the scan sweep — a fresh pull re-activates it (same
  reversible mechanism as §8.3). Knob; default TBD.
- Upstream **rate-limiting** is a real concern at thousands-of-repos scale —
  even anonymous fetches can hit abuse caps — so be a good citizen: backoff +
  jitter. No upstream *auth* (repos are public, §2.1). Minimal in the prototype.

**Sweep set & cadence (resolves §11.1).** The two timers are fully decoupled:
*refresh* runs nightly (jittered per-repo) and triggers on-update scans only for
tips that moved; *vuln re-match* runs on **advisory ingest** (default daily).
Because re-match is a DB join, not a repo scan (§8.5), a fresh advisory feed is
re-matched **immediately** — the old "mark-stale vs. re-sweep on DB update"
dilemma disappears; there is no match-staleness to track. The set either timer
touches is **demand-anchored**: distinct `(repo, ref)` from `access_events` with
last-pull ≥ now − age-out (§8.3) and commit-date ≥ `scan_floor`. Age-out applies
**uniformly, including `main`** (re-activation is automatic — no safety loss); a
per-repo **pin** list forces always-sweep for refs an admin wants monitored
regardless of pull recency.


### 8.9 Staged refresh, cooldown & promotion (decided 2026-12-07; #12, #22, #26)

**Problem.** A refresh that fetches upstream straight into the served refs makes
every upstream change visible to clients right away. That includes a release
poisoned an hour ago. Fast supply-chain attacks (hijacked maintainer account,
malicious release) are usually caught by the community within hours to days.
A consumer that waits a little is protected for free.

**Decision: fetch now, serve later.** tulli separates *knowing about* an
upstream change from *serving* it:

```
upstream ──refresh──▶ refs/tulli/incoming/{heads,tags}/*   hidden (hideRefs refs/tulli/)
                            │
                            │  on-update scans (gitleaks old..new, trivy on new tips)
                            │  + cooldown elapsed since tulli FIRST SAW the update
                            ▼
                      promote: update-ref refs/heads/* , refs/tags/*   served
```

- **Refresh** = `git fetch` with refspecs
  `+refs/heads/*:refs/tulli/incoming/heads/*` and
  `+refs/tags/*:refs/tulli/incoming/tags/*`. Same object store, so promoting is
  just moving a ref pointer, at no cost. `refs/tulli/` is always hidden, and git
  refuses wants for unadvertised OIDs (§6.4), so staged objects can't be fetched
  by SHA either. That's also low-stakes: the commit is public upstream anyway.
- **Every ref movement** (create, fast-forward, force-push, tag move, delete)
  becomes a `ref_updates` row, the promotion queue and the audit trail of
  upstream history at once:

  ```sql
  CREATE TABLE ref_updates (
      id            BIGSERIAL PRIMARY KEY,
      repo_id       BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
      ref           TEXT NOT NULL,                -- served name, e.g. refs/tags/v1.2.3
      old_sha       TEXT,                         -- NULL = new ref
      new_sha       TEXT,                         -- NULL = deleted upstream
      kind          TEXT NOT NULL CHECK (kind IN ('CREATE','FAST_FORWARD','FORCE','TAG_MOVE','DELETE')),
      first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      scan_state    TEXT NOT NULL DEFAULT 'PENDING' CHECK (scan_state IN ('PENDING','CLEAN','FINDINGS')),
      state         TEXT NOT NULL DEFAULT 'STAGED'
                    CHECK (state IN ('STAGED','HELD','PROMOTED','SUPERSEDED','REJECTED')),
      decided_by    BIGINT REFERENCES users(id),  -- NULL = automatic
      decided_at    TIMESTAMPTZ,
      reason        TEXT
  );
  ```

  A newer update to the same ref supersedes a still-staged older one. Its
  cooldown restarts, so an attacker can't "age" a payload by pushing it early.

**Rules.**

1. **The cooldown counts from tulli's `first_seen_at`, never the commit or tag
   date.** Commit dates are attacker-controlled and trivially backdated.
   Default **72 h**, overridable per repo (`0` = promote as soon as scanned).
2. **Scan first, then serve.** An update is promoted only when its scans are
   done and clean. A HIGH finding means it is **never promoted**: clients keep
   the last good tip, and the finding goes to the UI as usual. A reviewer can
   waive the finding (override, §6.7), which makes the update eligible again.
   For updates this replaces fail-open-once with *never served*.
3. **A moved tag is held for triage.** An existing tag that points to a
   different object upstream is never auto-promoted (`state = HELD`). The old
   target stays served, and a triage item asks a human to accept or reject the
   move. Rewriting a release tag is a classic attack signal.
4. **New refs and deletions take the same path.** A new tag or branch is
   invisible until promoted. A build asking for it too early gets git's own
   "not found"; the UI shows "pending until <time>". An in-band reason needs
   the sideband work (Strategy B, #4). An upstream deletion is promoted (the
   ref is removed) after the cooldown as well.
5. **The first fetch of a brand-new repo stays fail-open-once (§7).** There is
   no previous good version to fall back to, so the cooldown applies to updates
   only.
6. **A client fetch never triggers a refresh.** With a cooldown it would gain
   nothing, and it would tie upstream load to client traffic.

**Scheduling.**

- **Refresh:** nightly window with per-repo jitter (§8.8). Repos not pulled for
  90 days (default, the §8.3 age-out) drop out of refresh, and a fresh pull
  re-activates them.
- **Promotion sweep:** local and cheap (DB query + `update-ref`), so it runs
  frequently (minutes), in the reconciler's sweep loop.
- **"Update now" (#22):** an admin/reviewer action that refreshes one repo
  immediately into staging. It does **not** skip the cooldown.
- **"Promote now":** a separate, explicit admin action that skips the cooldown
  for one staged update. It is recorded with actor and reason, like an override.
  Scans must still be clean.

**Resolved during implementation** (details in IMPLEMENTATION.md §5, "§8.9").
Only the gitleaks fast lane gates promotion. The trivy deep lane runs after a
branch promotion, because CVEs never gate (§6.6). A finding in staged commits is
attributed to the staging ref (`refs/tulli/incoming/…`), so the usual verdicts
and overrides decide eligibility, and a waiver is an override on that ref. A
promotion never lifts a block: a ref-level quarantine on the served ref stays
until verdicts change, and a repo-wide block stops promotion for the whole repo.
Scheduling is interval-based (24 h + up to 10 % per-repo jitter) rather than a
fixed nightly window. The per-repo cooldown override is in the store; its UI and
CLI surface comes with #22.

### 8.10 Own CVEs and dependency CVEs (decided 2026-12-18)

**Problem.** The deep lane runs `trivy fs` on the default-branch tip (§8.2).
Trivy matches the packages that lockfiles and manifests *pin*, which are the
project's dependencies. It lists the project's own package as `root` without
a version, so it never matches it. That was checked with trivy 0.72.0 on a
`go.mod` of `github.com/gin-gonic/gin`. As a result:

- **Every CVE tulli shows is a dependency CVE.** An advisory against the mirrored
  project itself, the one that says "the code you pull is vulnerable", is never
  found.
- **Every dependency match opens a triage item.** Transitive dependencies
  bury the queue: gondolin had over 150 CVEs in 7 repos.
- **Tags are never checked.** A consumer pinned to `v1.9.0` learns nothing
  about `v1.9.0`.

**Decision: two kinds of CVE, each with its own section and its own triage rule.**

| | Own CVEs | Dependency CVEs |
|---|---|---|
| What | advisories against the mirrored project's own package | advisories against packages its lockfiles pin |
| Refs checked | default branch + the latest N release tags | default-branch tip (as today) |
| How | synthetic SBOM → `trivy sbom` (no tree export) | `trivy fs` (as today), plus `--list-all-pkgs` for direct/transitive |
| Triage | always | by the `dependency_cve_triage` setting (default `direct`) |
| Repo page | open section | collapsed section, direct dependencies first |

#### Project identity

At each checked ref tulli reads the root manifests with
`git show <commit>:<file>`. That reads straight from the object store, with no
export. Every manifest found is an identity; a repo with both a `package.json`
and a `pyproject.toml` has two.

| Manifest | Name | Version | PURL |
|---|---|---|---|
| `go.mod` | `module` | from the tag only | `pkg:golang/<module>@v1.2.3` |
| `package.json` | `name` (skipped if `"private": true`) | `version` | `pkg:npm/<name>@<v>` |
| `pyproject.toml` | `[project]` or `[tool.poetry]` `name` | `version` | `pkg:pypi/<normalized name>@<v>` |
| `Cargo.toml` | `[package]` `name` (a workspace root without `[package]` is skipped) | `version` | `pkg:cargo/<name>@<v>` |
| `pom.xml` | `groupId` (or the parent's), `artifactId` | `version` | `pkg:maven/<group>/<artifact>@<v>` |
| `composer.json` | `name` | from the tag only | `pkg:composer/<vendor>/<name>@<v>` |

- **The manifest's version comes first, when it is a literal.** These don't
  count as literals:
  - placeholders such as `${revision}`
  - `dynamic = ["version"]`
  - `version.workspace = true`
  - `0.0.0-development`

  Otherwise the version is the **trailing semver of the tag name**: `v1.2.3`,
  `release-1.2.3` and `foo-v1.2.3` all give `1.2.3`. Go keeps the leading `v`.
- **A ref with no version is not checked for that identity, and the page says
  so.** The usual case is a Go project's default branch: `go.mod` carries no
  version, so the newest tag stands for it.
- **A private npm package is skipped.** It is never published, so a match by
  name would hit an unrelated public package.
- **Reading the files needs no new dependency.** `go.mod`, the JSON files and
  `pom.xml` use the standard library. The two TOML files use a small reader
  that only takes literal `name` and `version` keys from the named tables.
- **Name collisions are shown, not guessed away.** A fork that keeps the
  module path ships the same code, so its matches are right. An unrelated
  project whose manifest uses a taken public name gets false matches. The page
  shows the identity next to the findings, so a reviewer sees it and dismisses
  them in triage.

#### Which tags

- **Only served tags** (`refs/tags/*`). A staged tag (§8.9) is checked once it
  is promoted.
- **Newest by the trailing semver**, with pre-releases left out. If no tag
  parses as semver, the newest by `creatordate`.
- **N is the `own_cve_tags` setting:** default `5`, `0` = default branch only,
  at most `50`.

#### When the check runs

- **After every deep scan** (the default branch moved).
- **When a tag is promoted or deleted** (the set of tags changed).
- **After every trivy DB refresh, for every repo.** The check needs no tree
  export, only a few `git show` and one `trivy sbom` per repo, so it is cheap
  enough to repeat. That is the §8.5 re-join, built for own CVEs: a new
  advisory against `v1.9.0` shows up within one DB refresh, even if upstream
  never moves. The re-join for dependency CVEs stays deferred (§8.5).

Every run puts each identity into the `components` list of a CycloneDX 1.5
SBOM, with its registry name (trivy matches on the name) and PURL, and runs
`trivy sbom --skip-db-update` on it. That was checked with trivy
0.72.0: Go, npm, PyPI, Maven and Cargo packages all match.

#### Data

```sql
ALTER TABLE components ADD COLUMN scope TEXT
    CHECK (scope IN ('own', 'direct', 'indirect', 'unknown'));   -- NULL = scanned before §8.10

CREATE TABLE own_cve_checks (            -- what the last run checked, replaced per run
    repo_id      BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    ref          TEXT   NOT NULL,         -- refs/heads/main, refs/tags/v1.9.0
    tip_sha      TEXT   NOT NULL,
    manifest     TEXT   NOT NULL,         -- go.mod, package.json, …
    purl         TEXT   NOT NULL DEFAULT '',  -- '' = not checked (see note)
    version_from TEXT   NOT NULL DEFAULT '' CHECK (version_from IN ('', 'manifest', 'tag')),
    note         TEXT   NOT NULL DEFAULT '',  -- why not checked: "no version", "workspace root", …
    checked_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (repo_id, ref, manifest)
);
```

- **An own match is an ordinary component plus match with `scope = 'own'`.**
  Its ref is the tag or branch it was found on, so triage, waivers and the
  advisory links work unchanged.
- **Trivy's `Relationship` gives the dependency scope:**
  - `direct` → `direct`
  - `indirect` → `indirect`
  - `root` and `workspace` (the project's own packages, such as npm
    workspace members) → `own`
  - anything else, or nothing → `unknown`. A flat `requirements.txt` can't
    tell, for example.

  Vulnerabilities carry no relationship of their own; they are joined to the
  package list through `PkgID`.
- **A ref that leaves the window drops out of the views.** That happens when
  a newer tag pushes an old one out of the latest N. Its own matches are no
  longer shown or queued; decided items keep their history.
- **Existing rows have scope NULL and count as `unknown`.** The backfill (#37)
  queues one deep scan for each repo whose latest tree scan predates §8.10,
  which classifies them.

#### Triage rule for dependencies

| Key | Type | Env | Default |
|---|---|---|---|
| `dependency_cve_triage` | `off`, `direct`, `all` | `TULLI_DEPENDENCY_CVE_TRIAGE` | `direct` |
| `own_cve_tags` | integer 0–50 | `TULLI_OWN_CVE_TAGS` | `5` |

- **Own CVEs always go to triage.** `unknown` counts as `direct`: when a
  lockfile can't say, tulli keeps the CVE visible rather than hiding it.
- **The setting filters the views; the scan records everything.** Every match
  still gets its triage item. These all honour the setting at read time:
  - the queue (`/triage`, `GET /api/v1/triage`)
  - its counts
  - the `triage.pending` webhook event (§5.2) and its mail
  - the `?mine=1` filter (§5.7)

  So a change of setting takes effect at once, in both directions, and
  nothing is lost. A filtered-out item keeps its buttons on the repo page, so
  a reviewer can still decide it there.

#### Repo page

The jump bar (#108) gets two entries: *Own CVEs · Dependency CVEs*.

- **Own CVEs** (open): the identities and the refs checked, each with its
  version and where it came from ("v1.9.0 from the tag", "1.4.0 from
  package.json"), and what was not checked and why. Below that, advisory ·
  severity · fixed in · affected refs, with the triage buttons per ref. The
  section says so when there is no manifest at the root or no match.
- **Dependency CVEs** (collapsed): today's package table with a
  direct/transitive badge, direct first and then by severity. The heading
  counts both: "41 advisories (6 direct)". A row outside the triage setting
  shows "not in triage (setting)" next to its buttons.

#### API (§5.8)

- **`GET /api/v1/repos/{id}`:**
  - `vulnerabilities` and `vulnerable_packages` entries gain `scope`
  - new `own_cve_checks`: the rows above, as `{ref, tip_sha, manifest, purl, version_from, note, checked_at}`.
- **`GET /api/v1/triage`:**
  - CVE items gain `scope`
  - a new `scope=own|direct|indirect|unknown` filter narrows within what
    the setting lets through.
- **The two settings use the existing settings API**
  (`PUT /api/v1/settings/{key}`); no new endpoint.

**Later, not in this design:**
- **C projects through OSV.** Projects whose advisories have no package and
  match by git commit range (openssl, curl) would need OSV's online commit
  lookup. That is egress, so it would be an opt-in.
- **Dependency scans on tags.**
- **Manifests below the root:** monorepos, and Go submodules with tags like
  `api/v1.2.3`.
- **The dependency re-join on DB refresh** (§8.5).


---

## 9. Data model (revised DDL)

Changes from v1: drop `repos.current_verdict`; add ref/commit scoping to
`verdicts`, `scans`, `findings`, `access_events`; add identity tables; add
`repo_refs` for the timer sweep; key overrides on fingerprint.

```sql
CREATE TABLE users (                       -- accounts & token scopes: see §5.1
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE ssh_keys (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL UNIQUE,          -- SHA256:...
    pubkey      TEXT NOT NULL,
    added_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE tokens (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,          -- HTTPS transport
    added_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE repos (
    id           BIGSERIAL PRIMARY KEY,
    upstream_url TEXT NOT NULL UNIQUE,
    mirror_path  TEXT NOT NULL,                -- ${DATA}/mirrors/github.com/owner/repo.git
    first_seen   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_synced  TIMESTAMPTZ,
    scan_floor   TIMESTAMPTZ                   -- demand-anchored floor (§8.3); refs older than this are unscanned
    -- NOTE: no current_verdict here. Verdicts are (repo, ref)-scoped below.
);

-- Known refs per repo; drives the Trivy timer sweep and incremental gitleaks.
CREATE TABLE repo_refs (
    id           BIGSERIAL PRIMARY KEY,
    repo_id      BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    ref          TEXT NOT NULL,                -- refs/heads/main, refs/tags/v1.2
    tip_sha      TEXT NOT NULL,
    last_synced  TIMESTAMPTZ,
    last_scanned TIMESTAMPTZ,
    UNIQUE (repo_id, ref)
);

CREATE TABLE scans (
    id           BIGSERIAL PRIMARY KEY,
    repo_id      BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    scanner      TEXT NOT NULL,                -- 'gitleaks' | 'trivy' | ...
    scope_kind   TEXT NOT NULL CHECK (scope_kind IN ('RANGE','TREE')),
    scope_expr   TEXT,                         -- 'old..new' | ref name
    ref          TEXT,                         -- tree-state scans: which ref
    tip_sha      TEXT,
    started_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at  TIMESTAMPTZ,
    status       TEXT NOT NULL CHECK (status IN ('RUNNING','COMPLETE','FAILED'))
);

CREATE TABLE findings (
    id           BIGSERIAL PRIMARY KEY,
    scan_id      BIGINT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    scanner      TEXT NOT NULL,
    severity     TEXT NOT NULL CHECK (severity IN ('LOW','MEDIUM','HIGH')),
    rule_id      TEXT,
    file_path    TEXT,
    line_number  INTEGER,
    commit_sha   TEXT,                         -- gitleaks: the introducing commit
    fingerprint  TEXT,                         -- stable id for dedup + overrides
    description  TEXT,
    raw          JSONB
);

CREATE TABLE verdicts (
    id           BIGSERIAL PRIMARY KEY,
    repo_id      BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    ref          TEXT,                         -- NULL = repo-wide
    scan_id      BIGINT REFERENCES scans(id) ON DELETE SET NULL,
    decision     TEXT NOT NULL CHECK (decision IN ('CLEAN','QUARANTINED','OVERRIDDEN')),
    reason       TEXT,
    decided_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_verdicts_repo_ref_time ON verdicts(repo_id, ref, decided_at DESC);

-- Current verdict per (repo, ref) = latest row.
CREATE VIEW current_verdicts AS
SELECT DISTINCT ON (repo_id, ref)
       repo_id, ref, decision, decided_at
FROM verdicts
ORDER BY repo_id, ref, decided_at DESC;

CREATE TABLE overrides (
    id           BIGSERIAL PRIMARY KEY,
    repo_id      BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    ref          TEXT,                         -- scope of the override
    fingerprint  TEXT NOT NULL,                -- stable fingerprint (secrets) or vuln source_id
    vex_status   TEXT,                          -- VEX (§8.6): not_affected | fixed | false_positive | accepted
    reason       TEXT NOT NULL,
    actor        TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE access_events (
    id           BIGSERIAL PRIMARY KEY,
    ts           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    user_id      BIGINT REFERENCES users(id) ON DELETE SET NULL,
    source_ip    INET,
    repo_id      BIGINT REFERENCES repos(id) ON DELETE SET NULL,
    ref          TEXT,
    commit_sha   TEXT,
    http_status  INTEGER,
    bytes        BIGINT
);
CREATE INDEX idx_access_repo_ref_time ON access_events(repo_id, ref, ts DESC);

CREATE TABLE notifications (
    id           BIGSERIAL PRIMARY KEY,
    verdict_id   BIGINT NOT NULL REFERENCES verdicts(id) ON DELETE CASCADE,
    recipients   BIGINT[] NOT NULL,            -- user ids (fallback: source IPs)
    payload_path TEXT NOT NULL,
    sent_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── Vulnerability model (§8.6): OSV/PURL/CVSS, deduped globally ──

CREATE TABLE vulnerabilities (
    id           BIGSERIAL PRIMARY KEY,
    source       TEXT NOT NULL,                -- 'OSV' | 'NVD' | 'GHSA' | 'BDSA' | 'RUSTSEC' | 'MAL'
    source_id    TEXT NOT NULL,                -- 'CVE-2024-3094' | 'GHSA-xxxx' | 'MAL-2024-1'
    aliases      TEXT[] NOT NULL DEFAULT '{}', -- OSV-style cross-links: other ids for the same vuln
    kind         TEXT NOT NULL DEFAULT 'CVE' CHECK (kind IN ('CVE','MALWARE')),
    cvss_vector  TEXT,                         -- self-describing (v3.1/v4.0); NULL for malware
    severity     TEXT CHECK (severity IN ('LOW','MEDIUM','HIGH')),  -- normalized
    summary      TEXT,
    refs         JSONB,
    UNIQUE (source, source_id)
);

-- SBOM per tree-state (§8.5): immutable once written for a tip.
CREATE TABLE components (
    id           BIGSERIAL PRIMARY KEY,
    repo_id      BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    ref          TEXT,
    tip_sha      TEXT NOT NULL,
    purl         TEXT NOT NULL,                -- pkg:type/name@version
    scan_id      BIGINT REFERENCES scans(id) ON DELETE SET NULL,
    UNIQUE (repo_id, tip_sha, purl)
);

-- Finding = component ⋈ vulnerability, observed by a scan (§8.5).
CREATE TABLE vuln_matches (
    id             BIGSERIAL PRIMARY KEY,
    component_id   BIGINT NOT NULL REFERENCES components(id) ON DELETE CASCADE,
    vuln_id        BIGINT NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    scan_id        BIGINT REFERENCES scans(id) ON DELETE SET NULL,
    scanner        TEXT NOT NULL,              -- 'trivy' | 'blackduck' | ...
    tool_severity  TEXT,                       -- as reported, pre-normalization
    fixed_version  TEXT,
    first_seen     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (component_id, vuln_id)
);
CREATE INDEX idx_vuln_matches_vuln ON vuln_matches(vuln_id);

-- Triage queue (§6.6): human adjudication for CVE / malicious-code findings.
CREATE TABLE triage (
    id           BIGSERIAL PRIMARY KEY,
    repo_id      BIGINT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    ref          TEXT,
    match_id     BIGINT REFERENCES vuln_matches(id) ON DELETE CASCADE,
    status       TEXT NOT NULL DEFAULT 'PENDING'
                   CHECK (status IN ('PENDING','QUARANTINED','ACCEPTED','DISMISSED')),
    reviewer     TEXT,
    decided_at   TIMESTAMPTZ,
    note         TEXT
);
CREATE INDEX idx_triage_status ON triage(status, repo_id);
```

---

## 10. Built now vs. deferred

**Built in the prototype:**

- Go front-door: HTTP smart protocol (**Strategy A**) + SSH server + web UI.
- URL-triggered lazy mirror; bare repos on disk; timer refresh.
- Identity: SSH keys + HTTP tokens + self-service key upload.
- Gate + **ERR/stderr block message**; repo-wide and ref-level quarantine via
  `uploadpack.hideRefs`; most-specific-wins resolver.
- Fail-open-once + retroactive per-ref quarantine + notification stub (JSON
  file, as v1).
- Scanners: **gitleaks + Trivy only**, two job types (on-update + on-timer),
  demand-anchored sweep set (§8.8): pulled, in-window `(repo, ref)` above the
  scan floor, age-out uniform + per-repo pin.
- `insteadOf` / `PREMIRRORS` documented as the fetcher-config seam.
- **Vulnerability model split** (§8.5/8.6): SBOM (`components`) stored separately
  from `vuln_matches`; `vulnerabilities` deduped globally, OSV/PURL/CVSS
  normalization with an aliases model (BDSA/GHSA/RUSTSEC/MAL slot in).
- **Review queue / triage webview** (§6.6): CVE + malicious-code findings routed
  to human adjudication with blast-radius; **only secrets auto-quarantine**.
- **Known-malicious via OSV `MAL-` feed** (§8.7) plus the **generic seam** to run
  any detector over the mirror and store its results — **no concrete in-house
  heuristic built now** (that's the deferred extension, §8.7).
- **Mirror refresh scheduler** (§8.8): jittered nightly `git remote update` over
  all mirrors, triggering the on-update pipeline. **Staged** (§8.9): refresh
  lands in a hidden namespace, and updates are promoted only after scan + a 72 h
  cooldown.

**Deferred (unblocked, not built):**

- **Strategy B** (drive `upload-pack`): sideband success-messages +
  reachability-aware want-rejection for the "bad commit merged into clean ref"
  case.
- External / deep scanners (Black Duck, Semgrep, OSV-Scanner) via the
  Descriptor/lane/scope machinery.
- Forgejo (or any rich UI) as an *alternate access surface*.
- OIDC/SSO login; HA/backup/TLS. *(Mail notices are built, §5.1; webhooks
  to JSON / Matrix / ntfy are decided, §5.2.)*
- Manifest pre-resolution (pre-mirroring west/Yocto sub-repos ahead of demand).
- **CVE re-match-without-re-scan** optimization (§8.5): store SBOM + re-join
  against a refreshed vuln DB on a timer. Prototype may just re-run `trivy fs`.
  *(Built for own CVEs, §8.10: re-checked after every DB refresh.)*
- **Own CVEs of C projects via OSV commit lookup** (§8.10): needs egress, so
  opt-in. Also later: dependency scans on tags, manifests below the root.
- **VEX import/export** (§8.6): consume upstream projects' VEX, emit our own.
  Adopt the shape now.
- **Policy-based CVE auto-quarantine** (§6.6): KEV/EPSS-driven auto-block as an
  accelerator over the human review queue.
- **The whole in-house supply-chain detection layer** (§8.7) — heuristic diff
  signals (install-script / binary-blob / identity change), external detectors
  (GuardDog, Socket, OpenSSF Package Analysis), and provenance verification
  (SLSA / in-toto / Sigstore / signed-commit). All run on the mirror via the
  generic seam; deferred as the extension on top of the basics.
- **Emit CycloneDX / SARIF** for external consumers (§8.6).

---

## 11. Open questions for the next round

1. ~~**Timer sweep scope & cadence.**~~ **RESOLVED (§8.8).** Two decoupled
   timers: refresh (nightly, jittered) vs. vuln re-match (on advisory ingest,
   daily). Sweep set = demand-anchored pulled `(repo, ref)`; age-out applied
   uniformly incl. `main`, plus a per-repo pin knob. Re-match is a cheap DB
   join, run immediately on ingest — no "mark-stale vs. re-sweep" dilemma, no
   match-staleness. No enumeration of "all live branch tips" — demand only.
2. **First-fetch latency.** ~~Accept-and-note, or add a "mirroring, retry"
   response early?~~ **RESOLVED: accept-and-note.** The first fetch blocks
   while the initial `git clone --mirror` runs (see §2.1). Documented as a
   known limitation; the async retry response is deferred. Revisit only if the
   blocking clone turns out to break a real client's timeout in the demo.
3. ~~**PENDING policy edges.**~~ **RESOLVED (§6.7).** New commits never
   auto-clear a block; the lift test is attribution-dependent. **Secrets**
   (blob-in-history) persist while the introducing commit is *reachable* — a
   delete-without-rewrite does **not** lift them (blob still cloneable); only a
   history rewrite does. **CVE / in-tree malicious** lift on a **clean re-scan
   of the new tip** (tree-state, not reachability) — later removal without
   rewrite *does* clear them — and since human-blocked, this returns the item to
   the triage queue rather than auto-serving.
4. ~~**Override scope.**~~ **RESOLVED (§6.7).** Gate framed as a **blocking
   set**: ref R blocked iff some HIGH finding on R is still applicable *and* not
   overridden. Overriding a fingerprint drops it from the set; R serves when the
   set empties (generalizes v1's "sole finding"). Override scope `(repo, ref?,
   fingerprint)` maps to VEX; override/re-scan triggers a verdict recompute
   (gate stays O(1)). Guardrail: a fingerprint waiver can't lift a *manual*
   repo-wide "toxic" quarantine.
5. **Black Duck (and friends) integration contract.** What does its result
   actually look like, and does the Descriptor/ScanScope shape above survive
   contact with a real async, licensed, API-based scanner?
6. **Triage workflow.** Who is the "responsible owner" per repo (routing of the
   review queue)? Notification cadence for the interval re-match diffs (§8.5) —
   per-finding, digest, threshold-gated? *(Partly decided, §5.2: one delivery
   per event for now; a digest stays possible on top of the outbox.)*
7. **Refresh scheduler tuning** (§8.8). Nightly window + jitter shape and the
   upstream rate-limit/backoff strategy at thousands-of-repos scale. *(Staging,
   cooldown, promotion and the 90-day refresh age-out are decided: §8.9.)*
8. **Native diff-heuristic set** (§8.7) — *for when the extension is built.*
   Which delta signals are worth the false-positive cost in-house (install-script
   added, binary blob, identity change) vs. delegating entirely to
   Socket/GuardDog/Package Analysis? Basics land first; this is the extension.

---

## 12. What "done" looks like (prototype)

- `docker compose up` brings up the Go proxy + Postgres cleanly.
- A `demo.sh` acceptance test (adapted from v1) that:
  1. clones a known-clean repo through the proxy → served, verdict CLEAN;
  2. pushes/points a **dirty tag** (fake AWS key) at a fixture repo served over
     `file://` → gitleaks flags it → **that ref** is quarantined;
  3. clone of the quarantined ref fails with the `remote:` block message, while
     a clean ref of the same repo still clones;
  4. override by fingerprint → the ref clones again.
- README documents every manual step, the `insteadOf`/`PREMIRRORS` setup, and
  every shortcut (Strategy A limits, fail-open-once, IP fallback, etc.).

Resist the urge to build past this. The deferred list in §10 is deferred on
purpose.
