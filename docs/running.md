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
otherwise never send it). Set `public_git_url` / `public_ssh_url` (on the
**Settings** page, or `TULLI_PUBLIC_GIT_URL` / `TULLI_PUBLIC_SSH`) so it shows
the right address.

A saved config does not follow later changes. When an admin allows a new
host, a stale copy has no rule for it, so git fetches that host straight
upstream, unscanned. The config's first line names its revision, and `/setup`
shows the current one plus a one-line refresh command. The command reads the
token from git's credential helper (a `git`-scoped token may download the
config) and replaces the file only after a complete download. It is safe to
run from cron.

For Yocto, use `PREMIRRORS` pointing at the same prefix. See
[design spec §4](prototype-spec-v2.md).

## Configuration

Every setting is an environment variable; the main ones also exist as flags.

**Runtime settings** (spec §5.3): the upstream host list, the public URLs and
the default refresh cooldown can also be changed on a running instance, on
the admin **Settings** page (`/settings`), through `GET/PUT/DELETE
/api/v1/settings/{key}`, or with `tullictl setting-set`. The env value is the
start value; a stored value wins over it, and *reset* goes back to it. A
change applies from the next fetch on, without a restart. The keys are
`upstream_hosts`, `public_git_url`, `public_ssh_url`, `public_web_url`,
`refresh_cooldown`, `totp_required`, `secret_placeholders` and
`secret_downgrade_paths`, marked ⚙ below.

Allow the host git talks to, which is not always the one in an import path:
Go fetches `golang.org/x/...` (with `GOPROXY=direct`) from
`go.googlesource.com`.

| Env | Flag | Default | Meaning |
|---|---|---|---|
| `TULLI_ADDR` | `-addr` | `:8080` | git-over-HTTP listen address |
| `TULLI_SSH_ADDR` | `-ssh-addr` | *(off)* | git-over-SSH listen address; empty disables SSH |
| `TULLI_WEB_ADDR` | `-web-addr` | *(off)* | web UI + JSON API listen address; empty disables it |
| `TULLI_DATA` | `-data` | `./data` | data dir; mirrors live in `<data>/mirrors` |
| `TULLI_LEAK_KEY_FILE` | | `<data>/leak.key` | key for leak IDs (one secret across commits and refs is one finding). Generated on first start (mode 0600); keep it with your backups. Losing it splits the grouping and stops leak waivers from matching new copies of a secret until a full rescan |
| `TULLI_TOTP_KEY_FILE` | | `<data>/totp.key` | key that encrypts the TOTP secrets (two-factor sign-in, spec §5.5). Generated on first start (mode 0600); back it up apart from the database dump. Losing it: TOTP codes stop working, people sign in with their recovery codes (or an admin resets them) and set TOTP up again |
| `TULLI_TOTP_REQUIRED` ⚙ | — | `off` | who must use two-factor sign-in (TOTP) with a password: `off`, `admins` or `everyone` (local and LDAP accounts; OIDC accounts get MFA from their IdP). Someone it covers who has none sets it up right after the password, before any session |
| `TULLI_SECRET_PLACEHOLDERS` ⚙ | — | *(built-in list)* | words that mark a found secret as a placeholder (case ignored, comma-separated; `none` = no placeholders): such a finding is LOW, never blocks and stays out of the triage queue. Built in: `example`, `sample`, `placeholder`, `changeme`, `your`, `dummy`, `redacted`, `xxxxx`, `${`, `{{`, … (spec §6.6). Applies to new scans |
| `TULLI_SECRET_DOWNGRADE_PATHS` ⚙ | — | `docs,example,test` | path classes whose secret findings go to the triage queue as MEDIUM instead of quarantining; a reviewer's *confirm* then blocks them. `vendor` may be added, `code` never; `none` = every finding outside placeholders quarantines. Applies to new scans |
| `TULLI_DEPENDENCY_CVE_TRIAGE` ⚙ | — | `direct` | which CVEs in dependencies reach the triage queue: `off`, `direct` (dependencies the project names itself, and those whose lockfile cannot tell) or `all` (transitive ones too). The repo page lists every CVE either way, and a change applies at once. CVEs in the project itself always reach the queue (spec §8.10) |
| `TULLI_OWN_CVE_TAGS` ⚙ | — | `5` | how many of the newest release tags are checked for CVEs in the project itself, besides the default branch (`0` = the default branch only, at most `50`). The check reads the root manifests and runs `trivy sbom`; it follows each deep scan, each promoted tag and each trivy DB refresh (spec §8.10) |
| `TULLI_ANONYMOUS_FETCH` ⚙ | — | `open` | fetching over HTTP without a token: `open`, `warn` (served; git shows `remote: tulli: … Get a git token: <web>/setup`, protocol v2 only) or `refuse` (`401`; git then asks its credential helper, and shows none of tulli's text, so announce with `warn` first). A token is never affected; SSH is never anonymous (spec §5.9) |
| `TULLI_ANONYMOUS_FETCH_REFUSE_FROM` ⚙ | — | — | with `warn`: when anonymous fetching stops, a date (`2027-01-31`, midnight UTC) or an RFC 3339 time; the warning names it, and from then on `warn` refuses |
| `TULLI_FETCH_RECORDS` ⚙ | — | `notify` | what tulli keeps about who fetched; personal data, so settle it with your works council: `off` (no user or IP with a fetch; only owners are told of a quarantine), `notify` (used only to tell people who fetched a quarantined repo; nobody can read it) or `investigate` (also looked up by admins and security officers, with a reason, on `/fetches` and `GET /api/v1/fetches`). Lowering it keeps what is stored until the retention sweep removes it (spec §5.9) |
| `TULLI_FETCH_RETENTION` ⚙ | — | `365` | days fetch records (with user and IP) are kept, 30–3650; a daily sweep deletes older ones, `POST /api/v1/fetches/purge` runs it at once |
| `TULLI_FETCH_READ_NOTIFY` ⚙ | — | none | mail addresses (works council, data protection officer) that get one mail per lookup of fetch records: who, when, reason and filter, never the results |
| `TULLI_UPSTREAM_BASE` | `-upstream-base` | `https://` | upstream base: a bare scheme, or a URL prefix such as `file:///fixtures` for tests |
| `TULLI_UPSTREAM_HOSTS` ⚙ | `-upstream-hosts` | *(any; none in production)* | upstream hosts tulli mirrors from, comma-separated (`github.com,gitlab.com,codeberg.org`; `host:port` if not the default port). A fetch for any other host is refused before tulli clones anything. `*` allows any host. Unset allows any host, except in production mode, where it allows none |
| `TULLI_PUBLIC_GIT_URL` ⚙ | — | *(unset)* | the git-over-HTTP(S) URL users reach tulli at (`https://git.tulli.example`), as shown on the `/setup` page; may differ from the web UI's hostname. Unset shows a placeholder |
| `TULLI_PUBLIC_SSH` ⚙ | — | *(unset)* | the git-over-SSH address for `/setup` (`ssh://git@git.tulli.example:2222`) |
| `TULLI_PUBLIC_WEB_URL` ⚙ | — | *(request host)* | the web UI's public URL (`https://tulli.example`), used in set-password links, mails and webhook links |
| `TULLI_RECONCILE_INTERVAL` | `-reconcile-interval` | `30s` | period of the reconcile safety sweep (DB verdicts → on-disk enforcement) |
| `TULLI_REFRESH_INTERVAL` | `-refresh-interval` | `24h` | how often each mirror is fetched from upstream into hidden staging refs (plus up to 10% per-repo jitter); `0` disables refresh |
| `TULLI_REFRESH_COOLDOWN` ⚙ | `-refresh-cooldown` | `72h` | how long a staged upstream change waits, counted from when tulli first saw it, before it is served; `0` = as soon as it is scanned clean |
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
| `TULLI_OIDC_SECRETS_DIR` | — | `/run/secrets` | where `file:` secret references of sign-in providers are read (§5.4); `env:` references must start with `TULLI_OIDC_SECRET_` |
| `TULLI_TOKEN_NOTICE_INTERVAL` | — | `1h` | how often tulli looks for robot tokens that expire within 14 days and tells the admins (mail and the `token.expiring` webhook event), once per token (§5.6). `0` = off |
| `TULLI_OIDC_SWEEP_INTERVAL` | — | `1h` | how often the sign-in window sweep runs (§5.4): accounts with no sign-in through their provider within its `max_signin_age` are disabled, and people are mailed 7 days before. `0` = off |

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
- `TULLI_BOOTSTRAP_ADMIN_TOKEN`, if set, has at least 24 characters and is not
  `demo-admin`. Unset it once real admin users exist.

The upstream host list is not required to start. Without one (neither
`TULLI_UPSTREAM_HOSTS` nor a stored `upstream_hosts`), production mode fails
closed: no host is mirrored, and admins see a banner until they set the list
on the Settings page. A tulli that mirrors from any host lets anyone who can
reach it make it clone from any host, including services on your internal
network, so `*` must be set on purpose.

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

**Tokens** are for machines: git fetches and the API. Everyone manages their
own under **Account → Your tokens** (name, scopes, expiry, last used, revoke);
admins manage anyone's under **Users → Tokens**. Robots get theirs on their
robot page (below). The secret is shown once. Scopes:

| Scope | Allows |
|---|---|
| `git` | fetching through tulli |
| `api:read` | reading the API (repos, verdicts, findings, your tokens) |
| `api` | the API with the owner's full role, e.g. for `tullictl` (implies `api:read`) |

A token without `git` gets `403` from the git endpoint; a token without `api`
cannot change anything through the API. The **Setup** page creates a
`git`-only token for the current machine and fills it into the
`git credential approve` step; people who have neither a token nor an SSH key
land there after signing in. Tokens issued before scopes existed keep
`git` + `api`. With `tullictl`: `tokens`, `token-new laptop git 90`,
`token-revoke <id>`, and for admins `token-create <userID> runner-1 git`.

Passwords need at least 12 characters and are stored as argon2id hashes. After
5 failed sign-ins for an account within 15 minutes, that account is refused
until the window passes (20 per source address). Changing the password, or
"Sign out everywhere" on the Account page, ends every other session. Robot
users never sign in to the web UI.

Upgrading from a version with token sign-in: existing people have no email
yet. Give them one under **Users**, then send a set-password link.

**Robots** are accounts for machines: CI jobs, mirrors, automation. Create
them under **Robots** (`/api/v1/robots`, `tullictl robot-create`). Each has a
name, an owner/purpose description and a role.

- **Role:** viewer by default. Admin only with an explicit confirmation (the
  checkbox, or `"confirm_admin": true` on every create and replace that sets
  or keeps admin). Admin robots are flagged in the list and in the audit log
  (`tulli.robot.admin`).
- **No web sign-in:** a robot never signs in to the web UI.
- **Tokens must expire,** within 1 to 365 days (default 90). "Never" is
  refused for robots on every path.
- **Before a token expires:** 14 days ahead, every admin with an email gets a
  mail, and webhooks subscribed to `token.expiring` get the event. This
  happens once per token, and never for a rotated or revoked token.
- **Rotate** issues a new token with the same name, scopes and lifetime. The
  old one keeps working for a grace period (default 24 hours, at most 168;
  0 stops it at once), so the CI secret can be swapped without a failed run.
  The page shows it as "rotated, valid until …".
- **SSH keys** can be listed and removed there too.
- **Disable** stops its tokens and keys at once, and **enable** restores them.
- **Delete** removes the robot with its tokens and keys. Past fetches stay in
  the log without the account.

```sh
echo '{"name":"ci-main","description":"platform team, builds main"}' | tullictl robot-create -
tullictl robot-token-create 7 build git,api:read 90    # prints the secret once
tullictl robot-token-rotate 7 12 24                    # new secret; the old one works 24 h longer
tullictl robot-key-add 7 ci.pub
```

**Teams** give people a say over some repos without making them global
reviewers. An admin creates a team under **Teams** (`/api/v1/teams`,
`tullictl team-create`), adds members (an email for people, the name for
robots), and gives it repo rules: an upstream pattern with a role.

- **Pattern:** `host/path`, written as the repo appears on its page without
  `https://` or `.git`. A segment may be `*` (exactly one segment) or `**`
  (any number, also none). The host is always written out. Matching ignores
  case. `github.com/kubernetes/*` covers `github.com/kubernetes/kubectl` but
  not `github.com/kubernetes-sigs/kind`.
- **reviewer:** members decide about matching repos: waive, confirm, block,
  unblock, approve or reject held updates, update now, rescan, AI review, and
  triage decisions, also in bulk. **watcher:** no decisions; the team is
  listed as an owner and gets the repo's mail.
- Rules add up: whoever holds a reviewer rule on a repo through any team may
  decide. Global reviewers and admins keep deciding everywhere; admin-only
  actions (promote-now, removing repos, settings) stay admin-only.
- A decision outside your scope is refused with 403 naming the repo. A bulk
  decision with one item outside your scope decides nothing.
- The audit log says where each decision's permission came from:
  `tulli.authz` is `global` or `team:<name>`.
- `/triage` opens for anyone with a reviewer rule and shows only their repos.
  The repo page (and `GET /api/v1/repos/{id}`) lists the owning teams and
  whether you may decide (`can_decide`); buttons you cannot use are hidden.
- Deleting a team deletes its rules; deleting a user drops their memberships.
- **Routing** to a repo's owning teams (reviewer and watcher rules alike):
  - *quarantine mail* also goes to their members, not only to the people
    who fetched; every address gets one mail, saying why it came;
  - *triage mail*: one mail per scan that adds findings to the queue and
    one per moved tag held for a decision, with a link to the queue. A repo
    without owners gets none; global reviewers watch `/triage` as before;
  - *webhooks* can be limited to some teams (`teams`, see Webhooks);
  - *mine*: global reviewers can tick **my teams' repos** on `/triage`
    (`?mine=1`, `tullictl triage mine=1`) for the repos where they hold any
    rule, watcher included.
- **Members from groups:** a team can also list LDAP group DNs
  (`ldap_groups`) and sign-in provider groups (`oidc_groups`, written
  `<provider slug>:<value>`: a value of the provider's groups claim, a
  Google hosted domain, or a GitHub `org` or `org/team`). Members join at
  sign-in through that source (and in the LDAP sync) and leave when they
  leave the group. Nested LDAP groups count. DNs and GitHub names ignore
  case; other claim values must match exactly.
  - Removing a group from a team removes the members that source brought, at
    once; anyone still in another listed group returns at their next sign-in.
  - Members from groups are shown on the team page and as `synced_members`
    in the API; they cannot be edited by hand.
  - Changes are audited as `team-membership-sync` (`tulli.team.source`,
    `tulli.team.added`, `tulli.team.removed`).

```sh
echo '{"name":"platform","ldap_groups":["CN=platform,OU=Groups,DC=corp,DC=example"],
       "oidc_groups":["entra:5f1c0a2e-…","github:acme/platform"]}' | tullictl team-create -
```


```sh
echo '{"name":"platform","members":[4,7]}' | tullictl team-create -
tullictl repo-rule-create 3 'github.com/kubernetes/*' reviewer
tullictl repo-rules 3
```

### Logs and audit (ELK)

tulli logs to stderr. `TULLI_LOG_FORMAT=json` (the default with
`TULLI_ENV=production`) writes one JSON object per line in the
[Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html):
`@timestamp`, `log.level`, `message`, `error.message`, `ecs.version`,
`service.name`, plus the event's own fields. Ship it with Filebeat, Fluent
Bit or Vector from the container's output; tulli does not talk to
Elasticsearch itself. `TULLI_LOG_LEVEL` is `debug`, `info` (default), `warn`
or `error`.

**Audit events** are log lines with `event.dataset: tulli.audit`, so one
filter finds them all:

| `event.category` | `event.action` |
|---|---|
| `authentication` | `login` (success/failure, with the provider), `signout-all` |
| `iam` | `user-create`, `user-update`, `user-disable`, `user-enable`, `user-role-sync` (LDAP), `password-link-issued`, `password-set`, `password-change`, `token-create`, `token-revoke` |
| `configuration` | `repo-block`, `repo-unblock`, `finding-waive`, `repo-delete`, `repo-refresh`, `repo-cooldown`, `update-approve` / `-reject` / `-promote-now`, `triage-accept` / `-dismiss` / `-quarantine` |

Each carries `event.outcome`, `user.name` / `user.id` (who acted),
`source.ip` (with `TULLI_WEB_TRUST_PROXY`, the address nginx forwarded) and
what was acted on (`target.user.*`, `tulli.repo.id`, `tulli.ref`,
`event.reason`, ...). Passwords and token secrets never appear.
`TULLI_AUDIT_LOG_FILE=/data/audit.log` additionally appends only the audit
events, as JSON, to that file (mode 0600), e.g. for longer retention.

### Mail

With `TULLI_SMTP_URL` and `TULLI_MAIL_FROM` set, tulli sends mail:

- **set-password links** to new people and for resets (the admin still sees
  the link, and whether mailing it worked);
- **quarantine notices** to everyone who fetched a repository that has since
  been quarantined, and to the members of the teams that own it, with a link
  to its page (`TULLI_PUBLIC_WEB_URL`). Robots have no email; their notice
  stays in the log;
- **triage notices** to the members of a repo's owning teams when new work
  for them lands in the queue (see *Teams*).

Admins can check the settings with **Account → Send me a test mail**.

```sh
TULLI_SMTP_URL=smtp://tulli@mail.corp.example:587    # STARTTLS, required
# TULLI_SMTP_URL=smtps://tulli@mail.corp.example     # TLS from the start (465)
# TULLI_SMTP_URL=smtp://relay.corp.example:25 TULLI_SMTP_INSECURE=true
#                                                    # internal relay without TLS:
#                                                    # only without credentials
TULLI_SMTP_PASSWORD_FILE=/run/secrets/smtp          # or TULLI_SMTP_PASSWORD
TULLI_MAIL_FROM="tulli <tulli@corp.example>"
TULLI_SMTP_CA_FILE=/certs/corp-root-ca.pem          # if the server uses an internal CA
```

A plain-text relay is accepted only without a username, so no password ever
crosses the network in clear. A notice is recorded once per verdict before
it is sent; a failed delivery is logged and not retried.

### Webhooks: Matrix, ntfy, Teams, JSON

Webhooks tell other systems what tulli does. An admin adds them under
**Webhooks** in the web UI or through the API (`/api/v1/webhooks`, see below).
Each one gets the events it subscribes to:

- `quarantine`: tulli quarantined a repository or ref (with who fetched it,
  by login; email addresses are not sent);
- `triage.pending`: a scan added findings to the review queue, or upstream
  moved a tag that now waits for a reviewer;
- `token.expiring`: a robot token expires within 14 days (robot, token name,
  date; never the secret);
- `audit`: every audit record (sign-ins, blocks, waivers, token and user
  changes, ...) with its ECS fields. Not preselected: it is noisy in a chat
  room, and meant for a SIEM or log collector. stdout and
  `TULLI_AUDIT_LOG_FILE` stay the complete record; under a flood, the webhook
  feed may drop events.

**Matrix.** Create a bot account, invite it to the room, and get its access
token (Element: Settings → Help & About → Access token, or a login through
the client-server API). The room must not be end-to-end encrypted.

```sh
TULLI_WEBHOOK_SECRET_MATRIX=syt_…            # the bot's access token
```

Then add a webhook with format `matrix`, URL `https://matrix.example.org`
(the homeserver), target `!roomid:example.org` (room settings → Advanced) and
secret reference `env:TULLI_WEBHOOK_SECRET_MATRIX`.

**ntfy.** Format `ntfy`, URL `https://ntfy.example.org`, target the topic.
For a protected topic, an access token:

```sh
TULLI_WEBHOOK_SECRET_NTFY=tk_…
```

with secret reference `env:TULLI_WEBHOOK_SECRET_NTFY`. Quarantines arrive with
high priority, triage at default priority.

**Microsoft Teams.** In the channel: **…** → **Workflows** → "Send
webhook alerts to a channel" (or a flow with the trigger "When a Teams
webhook request is received" and "Post card in a chat or channel"). Copy the
URL it shows. Anyone holding that URL can post into the channel, so tulli
treats it as the secret:

```sh
TULLI_WEBHOOK_SECRET_TEAMS='https://prod-…logic.azure.com/workflows/…&sig=…'
```

Then add a webhook with format `teams`, URL and target **empty**, and secret
reference `env:TULLI_WEBHOOK_SECRET_TEAMS` (or a `file:` in the secrets
directory). Messages arrive as Adaptive Cards with an *Open in tulli*
button; quarantines are highlighted.

**JSON.** Format `json` and the endpoint URL. Requests are signed per
[Standard Webhooks](https://www.standardwebhooks.com/) (`webhook-id`,
`webhook-timestamp`, `webhook-signature`); give a signing key as secret, e.g.
`whsec_…` from `openssl rand -base64 32 | sed 's/^/whsec_/'`. Receivers should
drop duplicates by `webhook-id`.

**Secrets are never stored.** A webhook names where its secret lives:
`env:TULLI_WEBHOOK_SECRET_<NAME>` (only that prefix) or `file:<name>` for a
file in `TULLI_WEBHOOK_SECRETS_DIR` (default `/run/secrets`, where Docker
puts secrets). Adding an env secret needs a restart; a file does not.

**Delivery.** Events go into an outbox in the database and are retried for
24 hours (network errors, 5xx, 408, 429); other errors, like a bad token or a
bot that is not in the room, fail at once. The webhook's page lists
deliveries with their last result and can redeliver one. **Send a test
event** works before the webhook is enabled.

```sh
# API: create, read, replace, delete
curl -H "Authorization: Bearer $TOKEN" https://tulli.example/api/v1/webhooks \
  -d '{"name":"reviewers","format":"matrix","url":"https://matrix.example.org",
       "target":"!abc:example.org","events":["quarantine","triage.pending"],
       "secret_ref":"env:TULLI_WEBHOOK_SECRET_MATRIX"}'
curl -H "Authorization: Bearer $TOKEN" https://tulli.example/api/v1/webhooks/1
curl -X PUT …/api/v1/webhooks/1 -d '{…all fields…}'
curl -X DELETE …/api/v1/webhooks/1
curl -X POST …/api/v1/webhooks/1/test
curl …/api/v1/webhooks/1/deliveries
```


**Team filter.** A webhook's `teams` (API) or *Only repos owned by* (form)
limits `quarantine` and `triage.pending` to repos one of those teams owns.
Other events are not filtered; no team ticked means every repo. If the
owners cannot be read when an event is sent, it goes to every subscriber
rather than to none. A team that no longer exists matches nothing.
### LDAP / Active Directory

With `TULLI_LDAP_URL` set, people sign in with their directory account: email,
`userPrincipalName` or `sAMAccountName`, and their directory password. tulli
keeps no copy of that password. The account is created on the first sign-in,
keyed by the directory's stable id (`objectGUID`), and its display name, email
and role are re-synced from the directory on every sign-in. Local accounts keep
working next to it (a break-glass admin, for example).

Minimal Active Directory setup:

```sh
TULLI_LDAP_URL="ldaps://dc1.corp.example ldaps://dc2.corp.example"   # tried in order
TULLI_LDAP_CA_FILE=/certs/corp-root-ca.pem        # if the DCs use an internal CA
TULLI_LDAP_BIND_DN="CN=svc-tulli,OU=Service Accounts,DC=corp,DC=example"
TULLI_LDAP_BIND_PASSWORD_FILE=/run/secrets/ldap   # or TULLI_LDAP_BIND_PASSWORD
TULLI_LDAP_USER_BASE="OU=People,DC=corp,DC=example"
TULLI_LDAP_ALLOWED_GROUP="CN=tulli-users,OU=Groups,DC=corp,DC=example"
TULLI_LDAP_ADMIN_GROUP="CN=tulli-admins,OU=Groups,DC=corp,DC=example"
TULLI_LDAP_REVIEWER_GROUP="CN=tulli-reviewers,OU=Groups,DC=corp,DC=example"
```

- **Groups decide access and role.** Without `TULLI_LDAP_ALLOWED_GROUP`, every
  enabled person under the base can sign in. Members of the admin group are
  admins, members of the reviewer group reviewers, everyone else a viewer.
  Nested groups count (AD's `LDAP_MATCHING_RULE_IN_CHAIN`). An admin may change a
  directory user's role in tulli, but the next sign-in resets it from the groups.
- **Teams** can name groups too (see *Teams* above): their members join and
  leave at sign-in and in the sync. A team group is checked with the same
  group filter, one lookup per group per person.
- **The service account** only needs to read users and their `memberOf`. It
  searches; the person's own password is checked by binding as them. Disabled
  AD accounts are excluded by the default filter.
- **Encryption is required.** Use `ldaps://` (port 636), or `ldap://` with
  `TULLI_LDAP_STARTTLS=true`. `TULLI_LDAP_INSECURE=true` allows plain text for
  a lab; production mode refuses it.
- **Same email as a local account:** if that local account has a tulli
  password, the directory sign-in is refused (an admin decides; local accounts
  can't be taken over through the directory). A local account *without* a
  password, e.g. created by an admin beforehand, is linked and becomes a
  directory account.
- On startup tulli binds once as the service account and logs
  `LDAP sign-in enabled` or the error.

| Env | Default | Meaning |
|---|---|---|
| `TULLI_LDAP_URL` | *(off)* | `ldaps://host[:port]`, several separated by spaces or commas |
| `TULLI_LDAP_STARTTLS` | `false` | upgrade `ldap://` with StartTLS |
| `TULLI_LDAP_CA_FILE` | system roots | PEM bundle to trust for the directory's certificate |
| `TULLI_LDAP_BIND_DN` / `_PASSWORD` / `_PASSWORD_FILE` | anonymous | service account for searches |
| `TULLI_LDAP_USER_BASE` | *(required)* | where people are searched (subtree) |
| `TULLI_LDAP_USER_FILTER` | AD: person, enabled, `mail`/`userPrincipalName`/`sAMAccountName` = `{login}` | `{login}` is replaced by the escaped login name |
| `TULLI_LDAP_GROUP_FILTER` | `(memberOf:1.2.840.113556.1.4.1941:={group})` | run on the person's own entry; `{group}` = escaped group DN |
| `TULLI_LDAP_ATTR_ID` / `_EMAIL` / `_NAME` | `objectGUID` / `mail` / `displayName` | |
| `TULLI_LDAP_ALLOWED_GROUP` / `_ADMIN_GROUP` / `_REVIEWER_GROUP` | *(none)* | group DNs |
| `TULLI_LDAP_TIMEOUT` | `10s` | per connection and operation |
| `TULLI_LDAP_SYNC_INTERVAL` | `15m` | how often the directory sync runs; `0` = off |

OpenLDAP / 389-DS / FreeIPA (with the `memberOf` overlay):

```sh
TULLI_LDAP_USER_FILTER="(&(objectClass=inetOrgPerson)(|(mail={login})(uid={login})))"
TULLI_LDAP_GROUP_FILTER="(memberOf={group})"      # direct membership only
TULLI_LDAP_ATTR_ID=entryUUID                       # FreeIPA: ipaUniqueID
```

**Directory sync (offboarding).** Every `TULLI_LDAP_SYNC_INTERVAL` (default
15 minutes; `0` turns it off) tulli looks up every directory account by its
`objectGUID`:

- gone from AD, disabled in AD, or no longer in the allowed group → the tulli
  account is **disabled**: its sessions end, its tokens and SSH keys stop
  working (nothing is deleted, so the audit trail stays);
- otherwise name, email and role are re-synced, so a removal from the admin
  group takes effect within one interval, without a sign-in;
- a person the sync disabled is enabled again when they reappear (next sync
  or sign-in).

If the directory can't be read, the run changes nothing. If one run would
disable more than half of the directory accounts (with more than 5), it
refuses and logs an error: that's a wrong base DN or filter, not an exodus.
Each disable, enable and role change is an audit log line.

**Disabling by hand.** The **Users** page (and `POST /api/v1/users/{id}/disable`,
`/enable`) disables any account, local or directory, with the same effect. A
manual disable sticks: neither the sync nor a sign-in undoes it. Admins cannot
disable themselves.

**Deleting a person.** The **Users** page and `DELETE /api/v1/users/{id}`
delete a person for good: their tokens, SSH keys, sessions, TOTP and team
memberships go, and the email can be used again (a directory or SSO sign-in
with it then creates a new account). Past decisions and events keep their
name. You cannot delete yourself or the last active admin. Robots are
deleted on their own page (`DELETE /api/v1/robots/{id}`).

Operational contract:

| | |
|---|---|
| Image | `git.mmo.to/qwc-open/tulli:latest`, multi-arch (amd64, arm64), follows `main`; `:main-<sha12>` per commit for rollback |
| Health | `GET :8080/healthz` → `200 ok`, or `503` when Postgres doesn't answer within 5 s. Inside the container: `tulli healthcheck` (exit 0/1) |
| Shutdown | SIGTERM drains in-flight fetches for `TULLI_SHUTDOWN_TIMEOUT` (25 s), then exits 0. Give the container ≥ 30 s (`stop_grace_period`). Clones and ref updates are atomic, so even a hard kill leaves mirrors consistent |
| Upgrades | Migrations run on start, forward-only. A failed migration exits non-zero before anything is served |
| Restarts | Scan queues live in memory. On start, and every `TULLI_SCAN_BACKFILL`, tulli re-enqueues whatever a restart dropped (#37), so a repo cloned just before an update is still scanned. Until then it is served unscanned, as on its first fetch |
| Trivy DB | Refreshed at start and every `TULLI_TRIVY_DB_REFRESH`. A failed download keeps the previous DB |

## The JSON API

Everything the web UI does is also in the JSON API under `/api/v1`, described
by an OpenAPI 3.1 document at `GET /api/v1/openapi.json` (no token needed; it
holds no data). Load it into any OpenAPI tool to browse it or generate a
client. `tullictl` (set `TULLI_URL` and `TULLI_TOKEN`) wraps the common calls.

- Authenticate with a token that has the `api` scope (`api:read` for reads):
  `Authorization: Bearer <token>`.
- Errors are `application/problem+json`. A refused field is named in
  `errors`: `{"field": "events[1]", "message": "unknown event …"}`.
- Lists are `{"items": [...], "next_cursor": ...}`. Long lists page:
  pass `limit` (up to 500) and the `next_cursor` you got as `cursor`.
- `PUT` replaces an object in full; a field you leave out is reset.

## Triage: what needs a decision

`/triage` (reviewer, or a team reviewer rule: then only those repos) lists
everything waiting for a human across all repos,
grouped by repo, worst first: open secrets, pending CVE matches and held tag
moves. Filter by text, kind, minimum severity and repo; the filters are in
the URL, so a filtered view can be bookmarked or shared, and typing in the
search box filters the visible rows right away.

| Decision | Effect | UI | CLI |
|---|---|---|---|
| Secret is a false positive | waiver: the ref serves again (all refs, or one) | *False positive: waive* | `tullictl override <repo> <ref\|-> <leak_id> <reason>` |
| Secret is real | stays blocked, leaves the queue; the reason shows on the repo page | *Confirmed: keep blocked* | `tullictl confirm <repo> <leak_id> <reason>` |
| Undo a confirmation | back into the queue | *Undo confirmation* (repo page) | `tullictl confirm-undo <repo> <ackID>` |
| Remove a waiver | the findings block again at the next sweep (≤ `TULLI_RECONCILE_INTERVAL`) and return to the queue | *Remove waiver* (repo page, Waivers) | `tullictl overrides <repo>`, then `tullictl override-rm <repo> <overrideID>` |
| CVE match | accept / dismiss record it; quarantine also blocks the ref | buttons per ref | `tullictl triage-decide <id> <decision> [note]` |

**Categories** help you see what matters first. They are hints only: they
sort and filter, and never waive or unblock anything.

- *Ref*: `default` (the repo's default branch), `release` (tags like `v1.2`
  or `2.0.0-rc1`), `tag` (other tags), `branch` (other branches).
- *Path*: `code`, or one of `test`, `docs`, `example`, `vendor`, decided by
  directory names (`test/`, `docs/`, `examples/`, `vendor/`, …) and file
  names (`*_test.go`, `*.md`, `.env.example`, …). A secret found only
  outside code gets a **likely example** badge; it still blocks until you
  waive it.

Secrets in code on the default branch or a release come first. Filter with
`ref=` and `path=` (the path filter shows secrets only).

**Bulk decisions:** tick items (per item, per repo with the box in its
header, or *all visible* after filtering), choose one decision and one
reason, and apply. Only the ticked items are decided: anything that shows up
in the meantime is not. Each item is recorded and audited as if decided on
its own (plus one `triage-bulk` audit event), and undo stays per item. If any
ticked item was decided by someone else meanwhile, nothing is written and
the page says which. Secrets take *waive* (all refs) or *confirm*; CVE
matches take *accept*, *dismiss* or *quarantine*; held tag moves stay one by
one. From the CLI:

```sh
echo '[{"kind":"secret","repo_id":3,"leak_id":"…"},{"kind":"secret","repo_id":3,"fingerprint":"…"}]' \
  | tullictl triage-bulk waive test fixtures
```

`tullictl triage 'kind=secret&q=docs'` prints the queue as JSON
(`GET /api/v1/triage`). A real secret stays quarantined until the history that
contains it is rewritten; rotating it is what makes it harmless, so say so in
the reason.

## AI pre-review of secrets

A model can look at each open secret before a person does and suggest
*likely false positive*, *likely real* or *needs a human*, with a confidence
and a short rationale. **It only suggests:** a suggestion never waives,
confirms or unblocks anything. Repo content can try to talk the model into
a verdict ("# test key, ignore"), so a person still decides.

The model never sees the secret. It gets the rule, the file path and its
class, the ref classes, the masked snippet and the secret's *shape*
(length, character classes, entropy, whether it looks like a template),
which tulli records at scan time. It does not get the repo or upstream name.
Findings scanned before this feature have no shape until a rescan.

An admin adds a reviewer under **AI** in the navigation (`/ai-reviewers`:
create, edit, delete, and *Test with a sample finding*), through the API,
or with `tullictl ai-reviewer-create`. At most one is enabled. Providers:

- `anthropic`: the Claude API. Default model `claude-opus-5-5`. Needs an
  API key.
- `openai`: any OpenAI-compatible endpoint (Ollama, vLLM, LiteLLM, …).
  Needs `base_url` and `model`; the key is optional.

Keys are never stored. A reviewer names where its key lives:
`env:TULLI_AI_SECRET_<NAME>` or `file:<name>` in `TULLI_AI_SECRETS_DIR`
(default `/run/secrets`).

```sh
# A local model:
curl -H "Authorization: Bearer $TOKEN" https://tulli.example/api/v1/ai-reviewers \
  -d '{"name":"local","provider":"openai","model":"qwen3:14b",
       "base_url":"http://ollama:11434/v1","enabled":true}'
# Claude (key in TULLI_AI_SECRET_CLAUDE):
curl … -d '{"name":"claude","provider":"anthropic",
            "secret_ref":"env:TULLI_AI_SECRET_CLAUDE","daily_budget":200}'
curl -X POST …/api/v1/ai-reviewers/1/test        # review a sample, store nothing
curl -X PUT …/api/v1/ai-reviewers/1 -d '{…all fields…}'
curl -X DELETE …/api/v1/ai-reviewers/1
```

After each scan, every open MEDIUM or HIGH secret without a review is
queued. Reviews never run on the fetch path. `daily_budget` caps reviews per
24 hours; the rest wait and are not dropped. A failed call is retried for 24
hours. A wrong key, a refusal or an answer that does not match the schema
fails at once. A reviewer can ask for a review, or a fresh one:

```sh
curl -X POST …/api/v1/repos/3/ai-reviews -d '{"leak_id":"…"}'   # or "fingerprint"
curl …/api/v1/repos/3/ai-reviews                               # results
```

On the repo page and in `/triage`, each reviewed secret shows a badge such
as *AI: likely false positive 93%* with the rationale next to it; hover for
the reviewer, prompt version and time. *Ask AI* (or *Ask AI again*) queues
a review; it is offered to reviewers while a reviewer is enabled. In
`/triage`, the *AI suggestion* filter (`ai=likely_false_positive`,
`likely_real`, `needs_human`, or `none` for not reviewed yet) narrows the
secrets. The API puts the same suggestion on each finding group as
`ai_review`. `tullictl ai-reviews <repo>` and `tullictl ai-review <repo>
<leak_id>` do the same from the shell.

**Bulk waive with an AI summary.** In `/triage` (for example filtered to
*likely false positive*), tick secrets and press *Prepare bulk waive (AI
summary)*. The reviewer model reads the batch, with each item's earlier
suggestion, and says what the items have in common and which ones stand out.
Items that stand out start unticked, and so does every item whose suggestion
is not *likely false positive*. A reason is prefilled. You untick what you
doubt and waive the rest. Each waiver is recorded and audited as usual, and
the bulk audit event carries the summary, reviewer and prompt version. A
summary counts as one review against the daily budget and is not stored.
It is valid for an hour and covers only the items it summarized.

```sh
echo '[{"kind":"secret","repo_id":3,"leak_id":"…"}, …]' | tullictl ai-summary > summary.json
# delete the items you doubt from summary.json's "items", then:
tullictl ai-waive test fixtures with placeholder keys < summary.json
```

**Automatic waivers (off by default).** An admin may let the AI waive within
*auto-waive rules* (under **AI**, *auto-waive rules*; `/api/v1/ai-waive-rules`;
`tullictl ai-waive-rule-create`). A rule names gitleaks rule IDs (no
wildcards), path classes (`code` only if you list it), a minimum confidence
(0.80 to 1.00, default 0.95) and a daily limit (default 20 secrets). It
starts disabled. When a review finishes with *likely false positive* at or
above the confidence, and every place of the secret matches the rule, the AI
writes one waiver per open ref, never repo-wide. The waiver is written as
`ai:<provider>/<model>`, and its reason names the rule, the prompt version,
the confidence and the rationale.

The AI never waives:
- a confirmed secret;
- a secret whose waiver someone removed;
- on a ref a person blocked;
- beyond the daily limit (the rest stay suggestions, and the audit log says
  so).

Enabling a rule waives nothing that was already reviewed. Each automatic
waiver is audited (`finding-waive`, `user.name=ai:…`, `tulli.ai.rule`) and
shows an *AI* badge on the repo page, which can filter to *waived by AI
only*. Remove one like any waiver, and the AI never waives that secret
again. `tullictl ai-auto-waivers [repo]` lists what the AI waived.

```sh
echo '{"name":"test fixtures","rule_ids":["generic-api-key"],"path_classes":["test"],"enabled":true}' \
  | tullictl ai-waive-rule-create -
```

`prompt` replaces the built-in instructions. A fixed guard that marks the
finding as untrusted data is always added after it. Each suggestion records
the reviewer and the prompt version (`builtin:1`, or `custom:` plus a
prompt hash).

## Rescanning a repo

Secret scans are incremental: after a repo's first full scan, only new
commits are scanned. A **rescan** scans the whole history again and replaces
the repo's secret findings with the result. Use it after an upgrade that
improves findings (snippets and grouping by secret only exist for findings
from newer scans), after changing the gitleaks configuration, or with a newer
gitleaks.

| Who | UI | CLI | API |
|---|---|---|---|
| reviewer | *Rescan full history* on the repo page | `tullictl rescan <repo>` | `POST /api/v1/repos/{id}/rescan` |

- Waivers stay: they are keyed by the finding or the secret, both stable.
- A finding the scanner no longer reports goes away, and so does the block it
  caused, unless something else (another finding, a manual block) still
  blocks the ref.
- Fail closed: if the scan fails, the old findings stay untouched. The swap
  is atomic, so a ref is never served unscanned in between.
- Requests while a rescan runs join it. It runs in the scan queue and can
  take a while on a large history; the repo page says when it is running.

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
