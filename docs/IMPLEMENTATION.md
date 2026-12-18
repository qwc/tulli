# Implementation Plan — `tulli` (FOSS Repo Proxy Prototype)

> **Name:** `tulli` — Finnish for *customs*. A customs house for incoming
> open-source code: mirror → hold → inspect → clear-or-quarantine → re-inspect.
> Module path `codeberg.org/qwc/tulli` (see §9).

> Companion to `prototype-spec-v2.md` (the design). This file captures the
> **first coding decisions**: stack, the core interface, process/deployment
> boundary, build order, and testing. Where the spec says *what/why*, this says
> *how we start*. Same discipline: built-now vs. deferred is explicit, and
> deferred things stay unblocked.

---

## 1. Stack (locked)

| Concern | Decision | Note |
|---|---|---|
| Language | Go, latest stable | 1.22+ `ServeMux` method+path patterns |
| Process model | **Single binary** (`cmd/tulli`) | HTTP + SSH + web + workers + scheduler as goroutines. Splittable later (§4). |
| Scope | **Read-only proxy** | serve `git-upload-pack` (fetch/clone) only — never `receive-pack`. No push, no upstream write path. Invariant. |
| HTTP | stdlib `net/http` + `net/http/cgi` | CGI drives `git http-backend` (Strategy A, spec §3.1). No web framework. |
| SSH | `golang.org/x/crypto/ssh` | in-process server, pubkey→identity (spec §3.2). |
| DB driver | `pgx/v5` | native Postgres protocol. |
| Queries | **`sqlc`** | type-safe Go generated from hand-written SQL; matches the spec's SQL-first, own-the-DDL ethos. |
| Migrations | **`goose`** | plain-SQL migrations; applies the spec §9 DDL. |
| Logging | `log/slog` | structured, stdlib. |
| Config | env + flags into a `Config` struct | no config framework. |
| Scan queue | **in-memory** channel worker pool | behind an `Enqueuer` interface so a DB-backed `scan_jobs` table can replace it later without touching callers. What a restart drops is recovered from the `scans` table by the backfill sweep (#37). |

**Git plumbing is delegated to the real `git` binary** (bare repos +
`http-backend`/`upload-pack`, plus `for-each-ref`, `merge-base --is-ancestor`,
`log` for introspection). This is load-bearing (spec §0): our differentiator is
the hallway, not a git reimplementation. A third-party library is adopted only
if it reduces *adapter* boilerplate without taking over the hallway or forcing a
git reimplementation (see §7).

---

## 2. Package layout

Refines spec §2.2.

```
cmd/tulli         main; wires HTTP + SSH + web + workers + scheduler + reconciler
internal/core        the hallway: Gatekeeper (Admit/FinishAudit) + seam interfaces
internal/httpsrv     smart-HTTP handlers; cgi handoff to git http-backend
internal/sshsrv      x/crypto/ssh server; pubkey auth; exec dispatch
internal/web         self-service UI + triage console  (DB-only; see §4)
internal/git         path resolve, lazy mirror, pkt-line (ERR) helpers, introspection
internal/auth        identity: pubkey fingerprint → user, token → user
internal/gate        verdict resolver (most-specific-wins) + blocking-set recompute
internal/scan        Scanner registry + in-memory workers (fast lane)
internal/aireview    AI pre-review of secret findings (§6.8): reviewers, queue, providers
internal/mirror      refresh scheduler + reconciler (hideRefs = DB desired state)
internal/store       core.Store backends: Mem (fast test fake) + pg/ (Postgres, sqlc over pgxpool)
migrations/          embedded goose .sql (spec §9 DDL)
vendor/              vendored deps (dev env module cache is read-only)
```

Packages tagged for later stages (sshsrv, web, auth, gate, scan; mirror's
reconciler) are not built yet — the ones present are core, httpsrv, git, store,
store/pg, migrations.

---

## 3. The hallway interface (core seam)

Two doors, one hallway (spec §2). The hallway runs the **policy** pipeline; each
transport does its own **serve** (CGI vs. exec is irreducibly transport-specific).

```go
// package core
type Admission struct {
    Allowed  bool
    Repo     Repo     // resolved + ensured-present
    RepoPath string   // bare mirror path; the transport serves from here
    BlockMsg string   // remote: message when !Allowed (spec §3.3)
    AuditID  int64    // handle to close out after serve
}

type AdmitRequest struct {
    Identity Identity // resolved by the adapter (pubkey vs token is transport-specific)
    Target   RepoRef  // parsed path: host/owner/repo (+ requested ref/service)
    SourceIP string
}

// Admit = resolve → ensure-mirrored → gate → open audit.
func (g *Gatekeeper) Admit(ctx context.Context, r AdmitRequest) (Admission, error)
func (g *Gatekeeper) FinishAudit(ctx context.Context, id int64, status int, bytes int64)
```

Seam interfaces behind `Gatekeeper` (built + tested independently):

```go
type Mirror interface {
    EnsurePresent(ctx, RepoRef) (path string, created bool, err error) // blocking lazy clone (spec §2.1/§11.2)
    Update(ctx, Repo) error                                            // git remote update (scheduler)
}
type Gate interface {
    Decide(ctx, repoID int64, ref string) (Decision, error)            // most-specific-wins (spec §6.3)
}
type Scanner interface { /* spec §8.4: Name/Descriptor/Scan */ }
type Store   interface { /* sqlc-backed */ }
```

- **HTTP adapter:** resolve identity (token) → `Admit`. Blocked → write `ERR`
  pkt-line at `info/refs` (works under Strategy A). Allowed → `cgi.Handler`
  running `git http-backend` with `GIT_PROJECT_ROOT=RepoPath`, then `FinishAudit`.
- **SSH adapter:** `PublicKeyCallback` resolves identity → `Admit`. Blocked →
  `BlockMsg` to stderr + non-zero exit. Allowed → `exec git upload-pack RepoPath`
  wired to the channel, then `FinishAudit`.

Identity is resolved **by the adapter** and passed **into** `Admit`, keeping the
hallway transport-agnostic.

---

## 4. Process boundary & the reconciler (web-as-separate-exec, unblocked)

The web UI *may later* run as a separate executable against the same DB
(different attack surface: browsers vs. CI fetchers; independent deploy). The
prototype ships it as a goroutine (`internal/web`) in the single binary — but we
enforce the boundary **now** so the split is later a `main()` + Dockerfile, not a
rewrite.

**The deciding constraint:** quarantine enforcement is `uploadpack.hideRefs`, a
**git-config write in the bare mirror on disk** (spec §6.4). Only the
mirror-owning process can do that. So:

- **DB is desired state.** Web (and any human action) writes verdict / override /
  triage rows and runs the *pure* blocking-set recompute (spec §6.7) → all DB, no
  filesystem.
- **Reconciler** (in `internal/mirror`, mirror-owning process) makes on-disk git
  config match the DB — applies/removes `hideRefs` per current verdicts.
  **Cadence (resolved):** event-driven on *in-process* verdict writes (the scan
  worker) **+ a periodic safety sweep** over demand-active `(repo, ref)`. The
  sweep is what catches verdicts written *out of process* — which is exactly how
  the future web API writes them — so the DB-as-desired-state model self-heals
  regardless of writer. Boot runs one sweep (restarts self-heal).

Rule: **`internal/web` touches only the DB and the enqueue/intent path — never
the mirror filesystem, never core functions directly.** This is what makes the
separate-exec split free.

**Administration goes through the web API — decided, and it constrains the CLI.**
The credential surface forces this: the enforcement writer must hold DB creds,
and we will not (a) distribute a write-capable DB credential to an operator CLI,
nor (b) stand up a second admin surface (HTTP or unix socket) on the git-serving
process. So the **web frontend is the single writer for human intents** (override
/ manual-quarantine / triage), holds the DB creds, and lives alongside the proxy.
Any `tullictl` is a **client of that web API** (bearer token, never DB creds) —
the kubectl→apiserver→etcd shape. Consequence: **the real operator CLI cannot
precede the web API**, so it is a **stage-6 artifact**, not stage 4. Stage 4
therefore ships **no operator CLI**; its §12 step-4 override is actuated by a
documented `demo.sh` scaffold (direct `INSERT INTO overrides …`, explicitly a
stand-in for the stage-6 web API), and the periodic reconcile sweep picks up the
out-of-process write — the very path the web API will use.

---

## 5. Build order (de-risk the scary part first)

Each stage is a testable vertical slice.

0. ✅ **DONE (2026-07-08) — Strategy A validated.** Go `net/http` →
   `cgi.Handler` → `git http-backend` over a hand-placed bare repo: real
   `git clone` succeeds, cloned tip SHA == origin, full smart-HTTP
   (`GET info/refs` → `POST git-upload-pack`) flows through the Go handler. See
   `spike/stage0/` (`./run.sh` reproduces). Go 1.26 / git 2.54.
1. ✅ **DONE (2026-07-08).** Walking skeleton: path resolve (`internal/git`
   `RepoRef`/`ParseRequest`) + lazy single-flight `Mirror.EnsurePresent` + CGI
   handoff, wired through `core.Gatekeeper.Admit` and the `httpsrv` door. A real
   `git clone http://proxy/repos/github.com/octocat/Hello-World` works
   end-to-end; concurrent first-fetches collapse to one clone; push refused
   (read-only); unit tests for the path parser. No gate/scan/identity/store yet.
2. ✅ **DONE (2026-07-08).** Postgres + goose + sqlc. Full §9 schema as an
   embedded goose migration; `internal/store/pg` (sqlc-generated queries over
   pgxpool) implements `core.Store`; `repos` upserted on admit, `access_events`
   recorded on serve (status + bytes + INET source_ip). `main` uses Postgres when
   `TULLI_DATABASE_URL` is set, else the in-memory store. **Decision (revises the
   sqlite-local idea):** Postgres-only — embedded-postgres proved runnable in this
   sandbox, so we keep full PG power (JSONB/arrays/DISTINCT ON) and still test the
   real schema locally. `internal/store.Mem` stays as the fast unit-test fake.
   Deps are vendored (read-only module cache). Verified: full §9 DDL applies on
   real PG; upsert idempotent; audit row persists.
3. ✅ **DONE (2026-07-09, HEAD=4175bcc).** Gate + block message. `ResolveVerdict`
   most-specific-wins resolver over `verdicts`; repo-wide QUARANTINED → `ERR`
   pkt-line at info/refs (HTTP **200** — a 403 makes git drop our message);
   ref-level QUARANTINED → `uploadpack.hideRefs` reconcile (fail-closed if it
   can't hide). Tested against real git + real PG.
4. **gitleaks worker + fail-open-once + retro-quarantine + reconciler.** Full
   secret-quarantine flow (§12 steps 1–4). **Mechanism only — no operator CLI**
   (§4: the real actuator is the stage-6 web API). Pieces:
   `internal/verdict` (blocking-set recompute, spec §6.7), `internal/scan`
   (Scanner seam + gitleaks adapter + in-memory Enqueuer + async worker),
   `internal/mirror` (reconciler: event + periodic sweep). §12 step-4 override is
   a documented `demo.sh` SQL scaffold. gitleaks-only; Trivy/SBOM/CVE → stage 6.
5. ✅ **DONE — SSH transport** (second door, same hallway).
6. **Identity / web / scanners / triage**, decomposed (full §9 schema already
   exists, so these are code/UI over existing tables):
   - ✅ **6a identity & access core** — `internal/auth` provider seam
     (`Authenticator`; LDAP/OIDC drop in later), role (viewer/reviewer/admin) +
     kind (human/robot) model, identity threaded into `Admit` for audit.
   - ✅ **6b-core web API + RBAC + tullictl** — `internal/web` JSON API on its own
     port (`TULLI_WEB_ADDR`), single human-intent writer (§4), bearer-token auth +
     bootstrap admin token; `cmd/tullictl` client.
   - **6b-ui web UI** (design below) — server-rendered pages + token→session login.
   - **6c Trivy/SBOM/CVE** (Deep lane; `vuln_matches`→triage; never auto-block).
   - **6d triage + notify** (closes the founding motivation).
   - **6e LDAP**, **6f robot users**, **6g full/per-repo RBAC** — behind 6a's seams.

Demoable secret-quarantine flow by stage 4.

### 6b-ui — web UI shape (RESOLVED, design-first)

Additive to the existing `internal/web` `Server` on the same port — not a new
binary. The mux grows HTML routes beside the `/api/v1/*` JSON routes; `authenticate()`
grows a cookie branch beside the Bearer branch; `guard()`/`roleRank` are untouched,
so the stage-6a RBAC drives the UI unchanged. Still DB-only (§4), so the future
carve-out into its own executable stays a `main()`+Dockerfile change.

- **Sessions (revocable).** Stateless HMAC-signed cookie carrying only `{uid, exp}`
  (secret from `TULLI_SESSION_SECRET`); role/kind **re-resolved per request** via a
  new `auth.Store.UserByID` (mem + pg) so demote/disable is immediate. Wrapped
  behind a small `session` seam (`Issue`/`Verify`) so a DB-backed revocable store
  can replace it later. Cookie attrs: `HttpOnly`, `Path=/`, expiry, `SameSite=Lax`;
  `Secure` gated behind `TULLI_WEB_SECURE_COOKIES` (off in prototype plain-HTTP,
  **must be on in prod / behind TLS**).
- **Login (no passwords).** `GET /login` = single token field (future LDAP/OIDC
  buttons slot beside it); `POST /login` mirrors `authenticate()`'s two branches
  (constant-time bootstrap-admin compare → synthetic admin session; else
  `authr.ByToken`) → sets cookie, `303 /`. `POST /logout` clears it.
- **Pages.** `GET /` repo list (verdict badges); `GET /repos/{id}` detail
  (verdict + findings table + block state). Reviewer action **forms** post to new
  HTML routes (`POST /repos/{id}/block|unblock|overrides`) that call the *same*
  store methods as the JSON handlers (factor a shared intent-write helper so they
  can't drift), then `303` back (Post/Redirect/Get). `GET /account` +
  `POST /account/keys` = **self-service SSH key upload** for the logged-in user
  (closes the 6b-core deferral). **Admin pages** (`GET /users` + create-user / mint-
  token / add-key forms) are in scope for 6b-ui.
- **Escaping (load-bearing).** `html/template` (auto-escaping) only — findings
  carry untrusted upstream data (paths, rule text, commit messages). Never
  `text/template`; no `template.HTML` on those fields. Templates embedded via
  `//go:embed`, parsed once in `New()`.
- **CSRF (done, #6; `internal/web/csrf.go`).** Three layers for
  cookie-authenticated writes:
  - `SameSite=Lax` on the session cookie.
  - Writes the browser labels `Sec-Fetch-Site: cross-site` are refused,
    including login.
  - A synchronizer token: an HMAC of the session cookie under the session
    secret. It is a hidden `csrf` field in every POST form, or the
    `X-CSRF-Token` header for cookie-authenticated `/api/v1` writes. It is
    stateless and rotates with every login: the session payload now carries a
    random nonce, so two logins never share a cookie or a token.

  Bearer-token requests (tullictl, robots) are exempt, because browsers never
  add that header on their own. A test asserts that every rendered POST form
  carries the token.
- **Server-side sessions (`internal/web/websessions.go`, #7, spec §5.1).**
  The session cookie holds a random 32-byte secret; `web_sessions`
  (migration 00030) stores its SHA-256 with user, epoch, times, IP and user
  agent. Every request looks the row up and still re-reads the user; a row
  whose epoch is older than the user's is dead. Sign out deletes the row.
  The pending second-step cookie (§5.5) stays a short signed cookie
  (`session.go`), and the session secret still keys CSRF and other HMACs.
  Account page and `/api/v1/sessions` list and end your sessions; admins use
  `/api/v1/users/{id}/sessions` or the Users page.
- **Navigation (`internal/web/admin.go`).** The top bar holds the daily
  pages only: Repos, Triage (if allowed), Setup, and Admin for admins. The
  username next to "Sign out" links to `/account`. Admin pages share a
  grouped sidebar (`adminNav`: People & access, Review, Notifications,
  System). The active entry comes from the request path, so the section
  URLs are unchanged. `GET /admin` is an overview with status lines per
  section, such as people and disabled accounts, robot tokens expiring
  within 14 days, webhooks whose last delivery failed, unset upstream
  hosts and invalid stored settings. A read error shows up as a red line
  and does not fail the page. To add an admin page, add it to `adminNav`
  and, if it has a status, to the map in `adminPage`.
- **Deferred but unblocked:** LDAP/OIDC login buttons (6e), passwords (never),
  triage views (6d), per-repo RBAC (6g), an audit-events page (needs a
  `RecentAccessEvents` query, not yet written).

### 6c — Trivy / SBOM / CVE (Deep lane, RESOLVED)

The vuln tables already exist (`vulnerabilities`/`components`/`vuln_matches`/
`triage`, migration 00001), so 6c is code, not schema. Key rule: **CVEs never
auto-block** (§6.6) — they go to triage, never the gate.

- **Separate Deep-lane pipeline.** The existing `scan.Worker` feeds the gate
  (finding → RecomputeRepo → hideRefs) and is the *wrong* shape for CVEs. 6c adds
  an independent **`DeepWorker`** (own queue/goroutine, the Lane split the seam
  already anticipates) whose pipeline is: materialize tree → Trivy → write
  `components`/`vulnerabilities`/`vuln_matches` → open `triage` (PENDING). **No
  verdict recompute, no reconcile** — the gate is untouched, so the fast/secret
  path is unaffected.
- **Two result shapes, one machinery.** A `DeepScanner` interface returning a
  `DeepResult{Components, Matches}` sits beside the fast-lane `Scanner`
  (`ScanResult{Findings}`); `Descriptor`/`ScanScope`/`Lane`/`Attribution` are
  shared. Honest about the two lanes producing genuinely different outputs
  (gating findings vs triageable matches).
- **Tree materialization.** `git.ExportTree` = `git archive <tip> | tar -x` into a
  temp dir (works on the bare mirror, no checkout state), scanned then deleted.
  Deep scan targets the default branch tip (HEAD) for the prototype.
- **Normalize on OSV/PURL/CVSS.** Trivy JSON → `vulnerabilities` (source/source_id
  + aliases, cvss_vector, kind=CVE), `components` (PURL per tip), `vuln_matches`
  (the join Trivy already computed; the standalone re-join-without-rescan is the
  deferred optimization — the timer just re-runs Trivy). Severity map:
  CRITICAL+HIGH→HIGH, MEDIUM→MEDIUM, LOW+UNKNOWN→LOW.
- **Trigger.** Enqueued on first-fetch (`created`) alongside the secret scan via a
  fan-out enqueuer (fast + deep). On-timer re-match deferred.
- **Made visible (presentable).** A **read-only vulnerabilities section on the
  repo detail page** (purl→CVE→severity→fix, marked "does not block — triage in
  6d"). Triage *actions* (accept/dismiss/quarantine) are 6d.
- **Advisory links.** The advisory ID on the repo page and the triage queue links
  to its public description, derived from the ID alone (`internal/web/advisory.go`):
  `CVE-*` → NVD, `GHSA-*` → GitHub Advisory Database, anything else → osv.dev.
  The repo API carries it as `advisory_url`. Storing Trivy's own `PrimaryURL` /
  `References` is #52.
- **Judgeable findings (spec §6.6).** `internal/scan/snippet.go` builds the
  masked snippet in `Gitleaks.Scan` (blobs via `git cat-file`, size-capped);
  `findings.snippet` (migration 00012) holds it. `internal/web/findings.go`
  groups findings by fingerprint (`finding_groups` in the repo API, next to the
  flat `findings`), links file:line upstream (`sourceURL`, refuses `..`
  segments and non-SHA commits), and groups CVE matches by package
  (`vulnerable_packages`, `vulnerability_summary`). Tests: masking (also
  multi-line keys; mutation-checked), bounds, no snippet for binary/missing,
  real `git` blob read, grouping/order, purl parsing, the page escaping the
  snippet, and the "all refs" waiver writing a repo-wide override.
- **Leaks (spec §6.6).** `scan.LeakID` = HMAC-SHA256(key, secret)[:32 hex],
  set in `Gitleaks.Scan`; `scan.LoadOrCreateLeakKey` (O_EXCL create, 0600,
  never replaces a short file) at `TULLI_LEAK_KEY_FILE`. `findings.leak_id`
  (migration 00013). A leak waiver is an override with
  `fingerprint = "leak:<id>"` (`verdict.LeakOverrideKey`); `verdict.Waived`
  checks fingerprint or leak and is what `Resolve` and the repo page use. The
  API takes `leak_id` and refuses a `leak:` fingerprint. The page groups by
  leak (`occurrences`, `paths`), `?group=path` regroups by file, and the
  hidden refs expand with their open-finding count. Mutation-checked: the
  empty-leak guard, the prefix, the smuggling check.
- **Triage queue (spec §6.6).** `internal/web/triage.go`: `buildTriage`
  walks every repo (`findingGroups`, shared with the repo page; pending
  `VulnMatchesForRepo` grouped by `groupVulns`; held updates), applies
  `triageFilter` (`q` all words over repo/ref/path/rule/package/advisory,
  `kind`, minimum `severity`, `repo`; unknown values = no filter) and sorts
  repos worst first. `GET /api/v1/triage`, `POST /api/v1/triage/{id}`
  (`applyTriageDecision`, shared with the form). Secret acknowledgements:
  `secret_acks` (migration 00014, unique per repo+key), `core.Ack`,
  `internal/web/acks.go` (CRUD by ID, validated like overrides, audited
  `secret-confirm`/`-undo`); `findingGroup.Ack` and `Open()` (not waived,
  not confirmed). Acks never reach the verdict. Forms return to the
  filtered queue (`safeReturn`). Tests: store contract (Mem + PG), filters,
  CRUD and validation, an ack keeps the ref hidden, the decision API, the
  page; mutation-checked (`Open` ignoring acks).
- **Bulk decisions (spec §6.6, Stage 2).** `internal/web/triage_bulk.go`:
  `applyBulk` validates every item first (decision matches the kind; the
  secret is an open group of its repo via `findingGroups`, the CVE is in
  `ListPendingTriage`; ≤ 500; duplicates collapse) and refuses the whole
  request with per-item reasons; then calls `applyOverride` (repo-wide) /
  `applyAck` / `applyTriageDecision` per item (each audited) and audits one
  `triage-bulk` (`failure` with the count if a write stops it midway).
  `POST /api/v1/triage/bulk`, `POST /triage/bulk` (checkboxes outside the form
  via `form="bulk"`, values `s:<repo>:<key>` / `c:<id>`), `tullictl
  triage-bulk`. Tests: across repos, explicit selection (an unticked leak
  stays open), all-or-nothing validation, confirm keeps the block, bulk
  quarantine blocks, CSRF, audit counts; mutation-checked.
- **Categories (spec §6.6, Stage 1).** `internal/web/categories.go`:
  `refClass(ref, defaultRef)` (staged refs count as served; HEAD from
  `Server.WithDefaultBranch`, main passes `git.DefaultBranch`; unknown →
  main/master) and `pathClass(path)` (vendor, test, example, docs, else
  code; first match wins); `classify` sets `findingGroup.PathClass`,
  `RefClasses`, `groupRef.Class`; `groupFindings` sorts open groups code
  first, then by top ref class, then severity. Triage filters `ref`, `path`
  (`path` selects secrets only). Badges in `templates/categories.html`
  (repo + triage). View-only: nothing reaches the verdict; a test asserts a
  likely example still hides its ref. Mutation-checked.
- **Waivers as objects (#50).** Migration 00015 merges duplicate overrides
  and adds a unique index on (repo, `COALESCE(ref,'')`, key); `PutOverride`
  upserts (same ID, new reason), `OverrideByID`, `DeleteOverride`
  (`InsertOverride` wraps `PutOverride`); contract `storetest.Overrides` on
  Mem + PG, plus a migration test with duplicates. `internal/web/overrides.go`:
  `GET /api/v1/repos/{id}/overrides[/{overrideID}]`, `DELETE …/{overrideID}`
  (audited `finding-waive-undo`); `POST` now returns the override (still 202:
  the verdict follows at the sweep) and 404s for an unknown repo. Repo page:
  a Waivers table with *Remove waiver*. Tests: the ref blocks again after
  removal; mutation-checked (delete not deleting).
- **Rescan (#59).** `core.ScanRequest.Rescan`: `Worker.Rescan` queues one per
  repo (`rescans` map, also marks `full`; `RescanPending` for the page and
  `rescan_pending` in the repo API). `process` collects all attributed
  findings and calls `ReplaceFindings` (PG: one transaction; Mem: one lock),
  so no recompute ever sees the repo without findings. Fail closed: a scan
  error or an attribution error aborts before anything is replaced. Refs
  that had findings before and none after are recomputed explicitly
  (`RecomputeRepo` only visits refs with findings; without this an emptied
  ref kept its stale QUARANTINED). API `POST /api/v1/repos/{id}/rescan`
  (reviewer, audited `repo-rescan`), button, `tullictl rescan`. Tests: the
  storetest contract (Mem + PG), replace/keep-other-scanner/waivers, both
  failure paths, dedupe, the real-gitleaks rescan (old finding gains snippet
  and leak ID, same fingerprint, key never stored), API/UI.
- **Demo packaging.** Trivy binary + a **pre-warmed vuln DB baked into the Docker
  image** so the live demo is fast/offline (decided over runtime download).
- **Tests.** Parser unit test from a Trivy JSON fixture; DeepWorker pipeline with
  a fake deep scanner; real-`trivy` integration test skip-guarded on the binary
  (Trivy pulls a large DB, so it stays opt-in, out of the default suite).

### 6d — Triage + notify (RESOLVED; closes the founding motivation)

Turns 6c's PENDING triage rows into decisions, and notifies whoever pulled
something that later got flagged.

- **Triage actions** (reviewer+): each PENDING `triage` row → ACCEPTED (risk
  accepted / VEX) or DISMISSED (false positive), recording reviewer + note; or
  **QUARANTINED**, which *also* writes a `manual_block` on the ref so a human can
  escalate a CVE into a real gate block through the existing verdict-provenance
  path. CVEs still never *auto*-block — a person decides. A `/triage` queue page
  (all PENDING) plus per-row action buttons on the repo page.
- **Notify fires from the reconciler.** The reconciler is the single point that
  applies *every* quarantine to disk — secret-derived and human — so it's the one
  natural trigger for "this is now blocked, tell who pulled it." Idempotency is
  the `notifications` table keyed by `verdict_id`: a row is recorded for the
  latest verdict only if absent, so the periodic sweep never re-notifies.
  Recipients = distinct `access_events.user_id` for the repo.
- **Repo-precise, not ref-precise (honest limitation).** `access_events` has a
  `ref` column but we don't populate it (no upload-pack want-parsing — Strategy B,
  deferred), so we know *who pulled the repo*, not *which ref*. Notify says "you
  pulled repo X, which now has quarantined ref(s) …" — the precise *who* (from the
  audit identity) is the value; ref-level pull attribution is a documented
  follow-up.
- **Delivery = a `Notifier` seam** (`internal/notify`): a log sink that also
  records the `notifications` row. SMTP/webhook sinks drop in behind the seam
  later; no external deps for the demo.
- **Tests.** Triage action → status + (quarantine) manual_block; reconciler
  records a notification once and not again on re-sweep (idempotency); recipient
  resolution from access_events; the whole arc on real PG.

### #24 — Remove a mirrored repo (RESOLVED; transient tombstone)

Admin-only, irreversible removal of a mirror — DB row **and** on-disk bare
mirror — across both surfaces (`tullictl repo-rm`, web `DELETE /api/v1/repos/{id}` +
a UI button). The design constraint is the §4 single-writer model (the web process
records *intent*; only the mirror-owning process touches the mirror FS) and one
footgun: if the `repos` row is deleted while the on-disk mirror lingers, the next
fetch re-upserts a fresh row, `EnsurePresent` finds the existing bare repo →
`created == false` → **no re-scan** → a previously-quarantined repo serves as
CLEAN/unscanned. Removal must never land in that state.

Resolved as a **transient tombstone** — a nullable `repos.deleted_at`, set on the
row only for the brief window between "removal requested" and "actually gone":

- **Web records intent** — `DELETE /api/v1/repos/{id}` (admin) sets `deleted_at =
  NOW()`, returns 202. No disk touch. An HTML `POST /repos/{id}/delete` button
  (admin, confirm dialog) does the same and 303s back to the list.
- **The gate goes inert immediately** — this is what makes the sweep-paced latency
  *harmless* rather than racy. `Admit` does a `LookupRepo(upstream_url)` **before**
  `EnsurePresent`; if the row is tombstoned it blocks ("repository is being
  removed") and, critically, does **not** re-mirror or serve the about-to-be-deleted
  content. So the footgun window is closed by *state*, not by *speed*. (Cost: one
  indexed SELECT on the hot fetch path, before the clone step — accepted.)
- **The reconciler does the work, dir-first** — each sweep (and boot) it prunes
  every tombstoned repo: `Mirror.Remove(path)` `rm -rf`s the bare dir (guarded —
  skips if a clone is in-flight for that dir per the single-flight map, and refuses
  any path outside the mirror root), and **only on a successful remove** does it
  `DeleteRepo(id)` (FK-cascade drops refs/scans/findings/verdicts/overrides/blocks/
  vuln rows). Order matters: dir gone → row gone, so a skipped/failed prune leaves
  the row tombstoned (still inert, retried next tick), never a row-less dir that
  serves unscanned.
- **Re-mirror is a clean slate** — hard-delete (not a permanent soft-delete row)
  is deliberate: a lingering tombstone row would collide with `UpsertRepo`'s
  `ON CONFLICT (upstream_url)` and force a `deleted_at IS NULL` filter through every
  query forever. Once the row is gone, a later fetch of the same URL lazily
  re-mirrors from scratch (fresh `first_seen`, fresh scan).
- **Latency** — actual disk removal is sweep-paced (`TULLI_RECONCILE_INTERVAL`,
  30s default / 10s compose); the repo vanishes from the web list instantly
  (`ListRepos` excludes tombstoned) and is inert at the gate instantly, so the delay
  is invisible. A wake-up nudge (web pokes the reconciler to prune in ms) is
  **deferred-but-unblocked** — pure UX, not correctness.
- **Policy** — admin-only, no grace period, no undo. The admin is root: removal is
  their responsibility (there's no "are you sure you want to rm -rf" beyond the UI
  confirm dialog).
- **Audit** — `access_events.repo_id` is `ON DELETE SET NULL`, so the row can't
  anchor the record post-delete; the web handler emits an explicit removal audit
  log line (actor + upstream URL) at request time instead.
- **Tests.** Gate blocks a tombstoned repo before ensure (no re-mirror); reconciler
  prune removes dir then row and skips an in-flight dir; `Mirror.Remove` refuses a
  path outside root; web `DELETE` marks deleted + is admin-only; the mark→prune→
  cascade arc on real PG.

### §8.9 — Staged refresh, cooldown & promotion (RESOLVED; #12, #26)

Design in spec §8.9. Built in four PRs: git primitives, the `ref_updates` store,
the refresher (this entry), and the API/UI/CLI surface (#22).

- **Git layer** (`internal/git/refresh.go`). `FetchIncoming` fetches
  `refs/heads/*` and `refs/tags/*` into `refs/tulli/incoming/` with `--prune`.
  `DiffIncoming` classifies each difference to the served refs (CREATE,
  FAST_FORWARD, FORCE, TAG_MOVE, DELETE). `PromoteRef` is a compare-and-swap
  `update-ref`. `refs/tulli/` is written first into `uploadpack.hideRefs` by
  every `SetHiddenRefs`, so no quarantine reconcile can un-hide staging.
  `SetHiddenRefs` is a no-op when the set is unchanged, and otherwise one
  atomic swap: it takes git's own `config.lock` (stale after 2 min), edits a
  temp copy and renames it into place, under a per-mirror mutex shared with
  `ensureStagingHidden`. (Before, it cleared and re-added with separate
  `git config` runs, so a fetch in between saw no hideRefs at all; found by
  the real-stack e2e under load, pinned by
  `TestSetHiddenRefs_NeverUnhidesWhileRewriting`, which fails on the old code
  at the second read.)
- **Refresher** (`internal/mirror/refresher.go`), its own loop in the
  mirror-owning process (default tick 1 m). Each tick it does two things:
  - It refreshes due repos: every 24 h plus a stable per-repo jitter of up to
    10 %, at once on "update now", never if nobody pulled the repo in 90 days.
    A failed fetch backs off 5 m, 10 m, 20 m, … up to the interval.
  - It promotes eligible updates.
- **Scanning the new commits.** One fast-lane scan per refresh covers all
  pending updates: `--log-opts "<staging refs> --not --branches --tags"`, which
  is exactly the commits not yet served. `RefsContaining` now includes the
  staging namespace, so a secret in a staged commit is attributed to its staging
  ref. The normal verdict pipeline then quarantines that staging ref (a no-op on
  disk, since it is hidden anyway), and the normal override flow waives it. The
  worker records each update's scan state last, after verdicts and reconcile, so
  the sweep never sees CLEAN before the verdict exists.
- **Eligible** = STAGED (HELD needs a human), scan not pending, staging ref not
  quarantined, and the cooldown has elapsed since `first_seen_at`, unless
  `promote_now` is set. `promote_now` skips only the cooldown. A repo-wide block
  stops promotion for the whole repo. A quarantine on the served ref is left
  alone: promotion never lifts a block.
- **One clock.** `first_seen_at` is stamped by the refresher's clock (passed to
  `StageRefUpdate`), the same clock it measures the cooldown with. That avoids
  app/DB clock skew and keeps the tests deterministic.
- **Fail closed.** If the scan fails (for example gitleaks is missing), the
  update stays PENDING and is never served. Every refresh re-enqueues PENDING
  updates, so a scan lost to a restart is retried.
- **After a promotion** the refresher runs `ReconcileRepo` (quarantine and HEAD
  safety on the new state). If a branch moved, it also runs a deep-lane
  (trivy) scan.

**Scan backfill (#37).** The queues are channels, so a restart drops queued
and running scans. Staged updates recover on their own (above), but the
fail-open-once first scan is enqueued once, from `FinishAudit`: lose it and the
repo is served CLEAN, never scanned. `scan.Backfill` sweeps on boot and every
`TULLI_SCAN_BACKFILL` (10m), reading what is owed from `scans`, which only gets
a row when a scan completes:
- **fast lane:** live repos without a whole-history `RANGE` scan
  (`scope_expr IS NULL`) by the worker's scanner. A staged-refresh scan has a
  range and doesn't count.
- **deep lane:** live repos whose default-branch tip differs from the tip of
  their newest `TREE` scan, which also catches a post-promotion scan lost to a
  restart. Only when trivy is installed.
- **No duplicates.** The fast worker drops a whole-history scan of a repo that
  already has one queued, running or done in this process (a failure clears
  that). The deep worker drops a request while one for the repo is queued or
  running. The mirror is renamed into place before the repo row exists, so a
  sweep never sees a half-cloned mirror.
- **Retries.** A failed scan leaves no row, so the next sweep retries it.
- `scans.status` stays write-once `COMPLETE`: a `RUNNING` row would add nothing
  the backfill needs.

**Upstream host allowlist.** `TULLI_UPSTREAM_HOSTS` lists the hosts tulli
mirrors from. The gate checks it first, before the tombstone lookup, the store
and the clone, so an unlisted host never reaches the network, the disk or the
`repos` table. Both doors share the gate. It lives in `internal/settings`
behind `Provider` and is a runtime setting (§5.3, below): production mode with
no value fails closed (`*` opts out on purpose). The #20 setup page builds its
`insteadOf` lines from it.
- Known gap: removing a host from the list stops serving its mirrors, but the
  refresher keeps fetching them until they are removed (#24). The host was
  allowed when the mirror was created, so this is not a client-driven fetch.
- **Notifications** skip staging refs: a held-back update was never served, so
  nobody pulled it.
- **Surface (#22).** All writes record intent only; the refresher acts on its
  next tick.
  - `POST /api/v1/repos/{id}/refresh` ("update now", reviewer).
  - `POST /api/v1/repos/{id}/updates/{uid}/{approve|reject|promote-now}`. Approve
    and reject need a reviewer, promote-now an admin. Every decision needs a
    reason.
  - `PUT /api/v1/repos/{id}/cooldown` (admin).
  - Matching UI forms and `tullictl` commands. Held tags also appear on
    `/triage`.
  - `decided_by` is a user id, so the bootstrap admin (no user row) is recorded
    only in the audit log line every decision emits.
  - Post-action `return` targets are restricted to local paths. This also fixes
    a pre-existing open redirect in the triage form.
- **Known gap.** A waiver is an override on the *staging* ref. Once promoted,
  the served ref has no finding rows, which is correct. A future full-history
  rescan, though, would attribute the waived secret to the served ref, where no
  override exists. Carrying overrides over on promotion is left for when full
  rescans exist.
- **Tests.**
  - Git primitives against real repos, including CAS refusals and an
    `ls-remote` check that staging is never advertised.
  - Store contract on Mem and real PG.
  - Refresher end to end over real git, with the real scan worker and a stub
    scanner: cooldown, restart on a newer change, finding blocks until waived,
    moved tag held until approved, create, delete, promote-now, upstream revert
    supersedes, repo block stops promotion.
  - Real gitleaks over the staged range, run in CI.

**Setup page (#20).** `/setup` (any signed-in user) generates a `.gitconfig`
fragment for the user to `include.path`, plus a download of the same text.
GET only, nothing stored. The fragment is built in `internal/web/gitconfig.go`:
- Per allowed host, `url.<tulli>.insteadOf` for `https://h/`, `git@h:` and
  `ssh://git@h/` (only `https://` for a `host:port`), and an identity
  `pushInsteadOf` per form: pushes go straight upstream, since tulli is
  read-only. With "any host" the common hosts stand in.
- **Bypass** prefixes the user enters (`github.com/myorg`): identity
  `insteadOf` for `<path>/` and `<path>.git`; git uses the longest match, so
  the user's own repos skip the refresh delay. Never a bare `<path>`: as a
  string prefix it would also match `<path>-other` and send that repo
  upstream unscanned.
- **HTTPS:** `http.<tulli>.proactiveAuth = basic` (git 2.46+). tulli allows
  anonymous fetches and never answers 401, so git would otherwise never ask
  its credential helper. The token goes in with `git credential approve`,
  never into the config.
- **Addresses:** `public_git_url` and `public_ssh_url` (git may live on a
  different hostname than the web UI). They are runtime settings read through
  `settings.Provider`; unset shows a placeholder and links admins to the
  settings page.
- **Not done:** login does not redirect to `/setup`. Today every user signs
  in with the token git uses, so "no token yet" cannot happen; this becomes
  useful with scoped `git` tokens, which will also fill in the token here.
- **Tests:** the fragment is checked with real git (`remote get-url`,
  fetch and push, every form, bypass lookalikes, `--get-urlmatch`), and one e2e
  follows the page literally: download, `credential approve`, clone of the
  plain upstream URL, authenticated as the user. Without `proactiveAuth` the
  same e2e records only anonymous fetches.
- **Also fixed here:** HTTP requests now drop a trailing `.git` as SSH already
  did. Before, `…/repo` and `…/repo.git` were two mirrors with two scan
  histories. Existing `repo.git` rows and mirrors are left orphaned (remove
  them via #24).


**Accounts (spec §5.1, first PR).** People sign in with email + password;
personal tokens no longer open web sessions (bootstrap admin token still does).
- `auth`: `Account`, `AccountStore`, argon2id PHC hashes (RFC 9106 64 MiB
  profile), `Chain` of `PasswordProvider`s with `NotMine`/`Denied`/`Granted`.
  `Local` claims only local accounts that have a password, and runs the KDF
  either way so unknown emails cost the same. LDAP joins the chain after it.
- Migration 00007: `users.email` (unique on `lower(email)`), `password_hash`,
  `session_epoch`, `auth_source`; `name` unique only among robots;
  `account_links`. The store contract (`storetest.Accounts`) runs on Mem and
  real PG.
- Session cookie `uid:epoch:exp:nonce`; the epoch is compared with the user's
  on every request. A password change or "sign out everywhere" bumps it; the
  browser that changed the password gets a fresh cookie.
- Set-password links: 24h, hashed, one per user (a new one deletes the old),
  consumed before the password is stored. `no-referrer` + `no-store` on the
  page. The URL uses `TULLI_PUBLIC_WEB_URL` or the request's host.
- Login rate limit in memory: 5 failures/account and 20/IP per 15 min. A
  success clears the account's count, not the IP's. `TULLI_WEB_TRUST_PROXY`
  takes the IP from the last `X-Forwarded-For` entry.
- Audit events are `slog` lines `msg=audit` with ECS-style keys
  (`event.action`, `event.outcome`, `user.*`, `source.ip`, `target.user.*`).
- Tests: every UI test now signs in through the real link + password flow;
  dedicated tests for token login refusal, generic failures, rate limit,
  robots, link reuse/replacement/expiry, epoch invalidation (mutation-checked).

**LDAP (spec §5.1, AD first).** `internal/auth/ldapauth.Provider` is the second
`PasswordProvider` in the chain (`Local`, then LDAP), configured from
`TULLI_LDAP_*` (`cmd/tulli/ldapconfig.go`).
- Flow per sign-in: dial the URLs in order (ldaps or StartTLS; plain only with
  `AllowInsecure`, refused in production) → service bind → subtree search with
  the escaped login (size limit 2: two matches = refused) → bind as the
  person's DN → service re-bind → one base-scope search on the person's entry
  per configured group (`memberOf:…1941:=` = nested).
- Empty passwords are refused before any bind (an empty-password bind is an
  "unauthenticated bind" that many servers accept); go-ldap refuses them too.
- Not found → `NotMine` (the chain ends `Denied`); wrong password, not in the
  allowed group, no email, no stable id → `Denied`; network/service-bind
  errors → error (the login page says sign-in is unavailable).
- Provisioning: `user_identities (provider, subject)` (migration 00008),
  subject = hex `objectGUID`. Unknown subject → an account with that email:
  robot or local-with-password → refused; otherwise linked; none → created
  with `auth_source = ldap`. Name, email and role are re-synced every sign-in.
- Tests run against an in-process fake AD built on gldap (`fakedir_test.go`)
  over LDAPS with a test CA. It evaluates real filters (compiled by go-ldap):
  and/or/not, equality, presence, AD's `objectCategory` shorthand, the
  bitwise rule on `userAccountControl` and the in-chain rule on `memberOf`.
  Covered: sign-in by email/UPN/sAMAccountName to one account, denials, filter
  injection, no unauthenticated bind ever sent, nested groups and role
  re-sync, email change keeps the account, collision rules, the chain with a
  local break-glass account, untrusted certificate, failover, wrong service
  password, config validation, and the real login form. Mutation-checked:
  escaping, the empty-password guard and the collision rule.
- **Directory sync** (`ldapauth.Sync`, every `TULLI_LDAP_SYNC_INTERVAL`):
  reads every linked account first (by escaped `objectGUID`, AND-ed with the
  user filter where `{login}` becomes a presence test, so disabled AD accounts
  drop out), then applies. Any read error aborts before a change. A guard
  refuses runs that would newly disable more than half of more than 5
  accounts. Gone/out of group → `DisableUser(directory)`; back → enable;
  otherwise profile + role re-sync.
- **Disabled accounts** (migration 00009, `disabled_at`, `disabled_reason`
  directory|admin): token and SSH-key lookups skip them in SQL, sessions and
  local sign-in refuse them, disabling bumps the epoch. An LDAP sign-in
  re-enables a directory disable, never an admin one. Admins disable/enable on
  the Users page or the API; not themselves.
- Tests: offboarding and return, role demotion without sign-in, deletion and
  AD-disable, admin disable sticks, sign-in re-enables, the guard (refuses
  6 of 8, allows 2 of 8), broken service account and directory down change
  nothing, binary GUID escaping; store contract for disable on Mem and PG; web
  disable ends session, API token and sign-in, enable restores them.
  Mutation-checked: guard, active filter, admin-disable rule.

**Scoped tokens (spec §5.1).** Migration 00010: `tokens.name`, `scopes TEXT[]`
(checked against git/api:read/api, non-empty, default `{git,api}` for old
rows), `last_used_at`, `expires_at`, `revoked_at`. `UserByTokenHash` only
returns live tokens of enabled users and fills `Identity.TokenID`/`Scopes`;
`Identity.Allows(scope)` is true for non-token credentials (session, SSH key,
bootstrap token) and `api` implies `api:read`.
- Enforcement: httpsrv refuses a token without `git` (403, before the gate);
  the web guards require `api:read` for safe methods and `api` otherwise,
  for JSON and HTML alike (a bearer token on an HTML page counts).
- `DBProvider.ByToken` records last use through an optional `TouchToken`,
  at most once a minute per token.
- Revocation is keyed by owner and token id, so a foreign id revokes nothing.
- UI: one `tokens` template for `/account/tokens` and `/users/{id}/tokens`
  (admin). `POST /setup/token` mints a `git`-only token and renders the
  setup page with it in the credential snippet (no redirect, so the secret
  is shown once). Password sign-in redirects to `/setup` when
  `HasLiveCredentials` is false.
- API: `GET/POST /api/v1/tokens`, `GET/DELETE /api/v1/tokens/{tid}`; admin
  `GET/POST /api/v1/users/{id}/tokens`, `GET/DELETE …/{tid}`. A bodiless admin POST
  keeps the old behaviour (a `git`+`api` token named "token").
- Tests: store contract (Mem + PG) for scopes, expiry, owner-only revoke,
  touch, credentials check; web tests for scope matrix, list without secrets,
  last use, own-only revoke (HTML + API), validation, admin robot tokens,
  setup minting and the sign-in redirect; httpsrv refuses an API-only token.
  Mutation-checked: API scope check, git scope check, owner-scoped revoke.

**Mail (spec §5.1, #5 SMTP half).** `internal/mail.SMTP` on `net/smtp`:
`smtps://` (implicit TLS) or `smtp://` with STARTTLS required; plain text only
with `Insecure` and without credentials (checked in `New`). Messages are
text/plain UTF-8 quoted-printable with a Q-encoded subject, `Message-ID`,
`Auto-Submitted`; CR/LF in subject or addresses is refused.
- Uses: `issueLink` mails the set-password link and reports `linkResult`
  (shown with the link; API `mailed`/`mail_error`); `notify.MailNotifier`
  mails each recipient with an email (robots skipped) and links the repo via
  `TULLI_PUBLIC_WEB_URL`; `notify.Multi{Log, Mail}` keeps the log notice;
  admin "test mail" on the Account page.
- Delivery is not retried (the notification row is written first, as before).
- Tests: an in-process SMTP server (STARTTLS, AUTH PLAIN, implicit TLS)
  checks the envelope, TLS, auth, the decoded subject/body, refusal of plain
  text, the plain-text relay opt-in, untrusted certificates and header
  injection; the notifier's per-recipient behaviour; web: mailed link equals
  the shown one and works, a failing relay still shows the link, admin-only
  test mail.
- Webhooks and payload files: see *Webhooks* below. Still open in #5: digest
  cadence.

**Logging (spec §5.1).** `internal/logging`: `New(w, Config)` builds a text or
ECS-JSON slog handler (ReplaceAttr renames time/level/msg/err to
`@timestamp`/`log.level`/`message`/`error.message`; base attrs `ecs.version`,
`service.name`). `Audit(ctx, log, action, outcome, attrs...)` is the only way
audit records are written: `event.dataset=tulli.audit`, `event.kind=event`,
`event.category` from the action prefix, `source.ip` from the context (the web
handler stores the client address there for every request). An optional
`teeAudit` handler copies audit records to `TULLI_AUDIT_LOG_FILE`.
- Audit now also covers reviewer/admin actions in the shared apply functions
  (block/unblock, waive, delete, refresh, cooldown, update decisions) and
  triage decisions, which before were plain log lines or nothing.
- Tests: ECS shape and renames, level filter, audit shape/category/IP, the
  audit file gets only audit records (also via `With`), config defaults; web:
  a failed sign-in through a trusted proxy and an API block produce the
  expected records, and the typed password never reaches the log.

**Webhooks (spec §5.2, #5).** `internal/webhook`:
- `Webhook` + `Normalize` (validation: format, base URL vs. endpoint, Matrix
  room ID, ntfy topic, events, `secret_ref` syntax). `SecretResolver` reads
  `env:TULLI_WEBHOOK_SECRET_*` or `file:<name>` in `TULLI_WEBHOOK_SECRETS_DIR`
  (default `/run/secrets`) at send time; nothing else can be named.
- `Event` holds the JSON envelope (`type`, `id`, `timestamp`, `data`) and the
  human rendering (title, one-line text, link, tags, ntfy priority), built
  by `QuarantineEvent` / `TriageEvent` / `TestEvent`. The whole event is the
  stored payload, so a retry sends what the first attempt did.
- `BuildRequest` renders per format: `json` signed per Standard Webhooks
  (`Sign`, `whsec_` keys decoded); `matrix` as an `m.notice` PUT with a
  `txnId` from event + webhook ID, HTML escaped; `ntfy` as plain text with
  `Title` (RFC 2047 when not ASCII), `Tags`, `Click`, `Priority`.
- `Dispatcher`: `Emit` writes one outbox row per enabled, subscribed webhook
  (`EnqueueEvent`, idempotent per event and webhook) and wakes the worker. It
  is the `notify.Notifier` for quarantine notices (the reconciler now gives
  every notice an `EventID`, and `notifications.payload_path` records
  `event:<uuid>`), the deep worker's `TriageNotifier` (new triage items per
  scan, counted by severity; `OpenTriage` now reports whether it opened one)
  and the refresher's `HeldNotifier` (a newly held tag move). `SendTest`
  targets one webhook, enabled or not.
- Worker (`Run` / `RunOnce`): claims due rows with a 2-minute lease (`FOR
  UPDATE SKIP LOCKED` in PG), sends them with no redirects and a 10 s
  timeout, and classifies: 2xx delivered; network, 5xx, 408, 429 and an
  unresolvable secret retried (30 s doubling to 6 h, `Retry-After` honoured)
  until 24 h after creation; other statuses fail at once. The secret is
  scrubbed from `last_error`. Finished rows are pruned after 30 days.
- `audit` events: `logging.WithAuditSink(log, sink)` wraps the logger's
  handler; every audit record (also through `With` loggers) reaches
  `Dispatcher.AuditRecord` as flat ECS fields (errors as strings). That only
  queues (1000, drop + warn when full); `drainAudit`, started by `Run`, emits
  `AuditEvent`s. main wraps the logger right after creating the dispatcher,
  so the web server and the LDAP sync log through it. The new-webhook form
  preselects quarantine and triage.pending only.
- Storage: migration 00011 (`webhooks`, `webhook_deliveries`), Mem + PG, one
  contract (`storetest.Webhooks`). Disabling a webhook cancels its pending
  deliveries (test events excepted); deleting cascades. Redeliver makes a row
  pending again with a fresh retry window.
- Web: `/api/v1/webhooks` CRUD + `test`, `deliveries`, `redeliver` (admin);
  admin pages `/webhooks` and `/webhooks/{id}` call the same functions.
  Audit actions `webhook-create|update|delete|test|redeliver`.
- Tests: validation; secret references refused outside their prefix or
  directory; the Standard Webhooks test vector; each format's request (HTML
  escaping, one-line ntfy body, no Markdown, Matrix `txnId` stable across
  attempts); the dispatcher against a fake receiver (signed delivery with the
  notice's event ID and no email, 503 then 429 with `Retry-After`, 401 / 404 /
  redirect fail at once and the redirect target is never hit, give-up after
  24 h, disabled and deleted webhooks, missing secret, echoed secret
  scrubbed, triage events); delivery surviving a restart and a crashed claim
  on real PG; API CRUD, 404 after delete, 409, admin only, test/redeliver;
  UI create/edit/test/delete and CSRF on the new forms; deep worker and
  refresher notify once and not again.

**Teams webhook format (spec §5.2).** Format `teams`: an Adaptive Card
(`teamsMessage`: a `message` with one card, title and text as `TextRun`s in
`RichTextBlock`s so upstream text is never Markdown, title in `Attention`
colour at high priority, `Action.OpenUrl` to the repo page) POSTed to a Teams
Workflows URL. That URL carries its own `sig=`, so it is the secret: `url` and
`target` must be empty, `secret_ref` is required, and `TeamsURL` checks the
resolved value is `https://` (errors never repeat it). `scrub` now also
removes a URL secret's path, query and each query value (raw, decoded,
escaped), longest first; `requestError` names only scheme and host of a
failed request. Migration 00021 widens the format check. The list page shows
"URL in <secret_ref>" instead of a URL. Tests: validation (URL or target
refused, secret required), the card (TextRuns only, hostile Markdown kept as
text, colour and action rules), non-https and user-info secrets refused
without echo, scrub forms exactly, a TLS fake receiver echoing path, query and
decoded `sig` never lands in `last_error`, a network error names the host
only; storetest round trip (real PG through the migration); API and form
create; 15 mutants killed.

**Less gitleaks noise (spec §6.6, #57).**
- `internal/pathclass`: the path classes (code, vendor, test, example, docs),
  moved out of the web package so the scanner and the UI share them.
- `internal/settings`: `secret_placeholders` (default
  `DefaultSecretPlaceholders`; words ≥ 4 characters, ≥ 2 with a symbol, at
  most 200) and `secret_downgrade_paths` (subset of docs/example/test/vendor,
  default docs,example,test); text form comma- or line-separated, `none` =
  empty; `listDef` for list settings.
- `internal/scan`: `NoiseRules.Classify(secret, file)`: a placeholder word in
  the secret → LOW `placeholder:<word>`, else a configured path class → MEDIUM
  `path:<class>`, else HIGH. `Gitleaks.WithNoiseRules` reads the rules at
  every scan (main: from the settings). The worker sends one `triage.pending`
  (`WithTriageNotifier`) per scan for new MEDIUM findings that are neither
  waived nor confirmed; not for a rescan.
- `internal/verdict`: `ResolveConfirmed`: a secret below HIGH blocks once
  confirmed (acknowledged), by fingerprint or leak; a waiver wins. The
  reason reads "1 confirmed secret (gitleaks)". `Store.ConfirmedKeys` (Mem,
  PG: from `secret_acks`).
- Storage: migration 00022 `findings.noise`; written by `InsertFinding` and
  rescans, read by `FindingsForRef`.
- Web: groups carry `noise` (from their worst finding); placeholders stay out
  of `/triage`; badges "placeholder: <word>" and "<class>: triage only"
  replace "likely example" for downgraded groups; a hidden ref counts only
  findings that block (HIGH or confirmed). Settings page: placeholders as a
  textarea.
- Tests: the classifier (precedence, case, code never, no rules = HIGH); the
  scan reads the rules per scan and stores no secret; the #57 fixture through
  real gitleaks (README placeholder LOW, docs key MEDIUM, src key HIGH
  despite a hostile `.gitleaks.toml` and an inline `gitleaks:allow`); the
  worker (MEDIUM/LOW hide nothing, one notice counting unwaived and
  unconfirmed MEDIUM, confirm blocks, rescan quiet); `ResolveConfirmed`;
  settings (defaults, forms, `none`, refusals, 200 words); web (triage
  without placeholders, badges, confirm blocks and leaves the queue, the
  worst occurrence wins); rescan stores the new severity and noise (real
  PG). 21 mutants killed.

**AI pre-review of secrets (spec §6.8, #55, PR 2 of 5: the core).**
- `internal/aireview`: `Reviewer` (stored object, `Normalize`, `Label`
  `ai:<provider>/<model>`, `PromptVersion` `builtin:<n>` or
  `custom:<sha256[:12]>`), `ShapeOf`/`ShapeJSON` (length, character classes,
  entropy, template), the built-in prompt plus a guard that is always
  appended, `Input` (rule, path and class, ref classes, noise, severity,
  masked snippet, shape, occurrences; never the secret or the repo name),
  `parseAnswer` (strict JSON, one value, enum, 0..1, rationale ≤ 500).
  Providers: `anthropic` over plain HTTP (`POST /v1/messages`,
  `anthropic-version: 2026-10-21`, bearer key, `output_config.format` JSON schema,
  effort low, server-side refusal fallbacks) and `openai` (any
  `/chat/completions`, `response_format` json_schema, temperature 0).
  Errors carry only a status or host. Not the official Go SDK: its one
  generated package needs ~2.5 GB of RAM to compile and OOM-killed CI.
  `Worker`: `EnqueueRepo` (open MEDIUM
  and HIGH gitleaks groups, by leak or fingerprint, not waived or
  confirmed), `Request` (a fresh review; `ErrNoReviewer`, `ErrNotOpen`),
  `RunOnce`/`Run` (claim within the enabled reviewer's daily budget, lease
  5 min, retry 1 min doubling to 1 h for 24 h from `queued_at`, a bad
  answer or 4xx fails at once, a group closed meanwhile is not sent and
  not counted), `Test` (a built-in sample, nothing stored).
- `internal/pathclass`: `RefClass` moved here from the web package.
- `internal/scan`: `Finding.Shape` from gitleaks; `Worker.WithAIQueue` calls
  `EnqueueRepo` after every successful scan.
- Storage: migration 00023 (`findings.shape`, `ai_reviewers` with one
  enabled at most, `ai_reviews` one row per group, `ai_review_runs` for the
  budget, pruned after 48 h). Mem and PG, `storetest.AIReviews`.
- Web: `/api/v1/ai-reviewers` CRUD + `/{id}/test` (admin), `GET/POST
  /api/v1/repos/{id}/ai-reviews` (viewer / reviewer); audited
  (`ai-reviewer-*`, `ai-review-request`). `cmd/tulli`:
  `TULLI_AI_SECRETS_DIR` (default `/run/secrets`), `env:TULLI_AI_SECRET_*`.
- Tests: the secret never reaches the model and neither does the upstream
  name; injected text changes no verdict, waiver or acknowledgement and
  cannot close the data block; custom prompts keep the guard and change the
  version; bad answers fail (text, unknown value, range, extra field,
  trailing value); budget holds back and releases after 24 h; retries and
  giving up, a fresh request restarts; permanent errors and a missing key
  fail at once; LOW, waived, confirmed and other scanners are not queued;
  providers against fake servers (schema, fallbacks, no thinking field,
  bearer key, refusal, cut-off answer, no key or URL in errors); the scan
  queues after every scan but not after a failed one; the shape through
  real gitleaks; API CRUD, 409s, roles, 503 when off; store contract on Mem
  and real PG.

**AI pre-review: the UI (§6.8, #55, PR 3 of 5).**
- Finding groups carry `ai_review` (API, repo page, `/triage`), attached in
  `findingGroups` by the ack key. Template `aireview.html`: a badge with the
  suggestion and confidence; the rationale is shown as escaped text; hover
  shows reviewer, prompt version and time; *queued* and *failed* states.
- *Ask AI* / *Ask AI again* (`POST /repos/{id}/ai-reviews`, reviewer, CSRF),
  offered only while a reviewer is enabled and the group is open; shares
  `applyAIReviewRequest` with the API.
- `/triage?ai=likely_false_positive|likely_real|needs_human|none`
  (secrets only; `none` = no suggestion yet).
- Admin pages `/ai-reviewers` and `/ai-reviewers/{id}` (create, edit,
  delete, test with the sample, the built-in prompt shown), nav link *AI*.
- `tullictl ai-reviewers|ai-reviewer|ai-reviewer-create|ai-reviewer-set|
  ai-reviewer-rm|ai-reviewer-test|ai-reviews|ai-review`.
- Tests: `ai_review` on groups, the filter, the badge with an HTML
  rationale escaped, the button queues and redirects back, no button
  without an enabled reviewer, the admin pages (bad form keeps values,
  create, update, test, delete, audit, admin only).

**AI pre-review: bulk waive with an AI summary (§6.8 stage 2a, #55, PR 4 of 5).**
- `aireview.Worker.Summarize`: validates every item first (open,
  reviewable, has a suggestion, ≤ 100), checks the budget, sends numbered
  items with the earlier review under `SummaryPrompt` + guard
  (`summary:1`), records the call (`Store.RecordAIRun`, Mem and PG) and
  parses strictly (`parseSummary`: one JSON value, item numbers in range,
  texts cut). Items not suggested as false positive are always marked
  `look_singly`. `Client.Complete` now takes the answer `Schema`.
- Web: `POST /api/v1/triage/ai-summary` (reviewer) and `POST /triage/ai-summary`
  (*Prepare bulk waive*, the summary panel with its own waive form). The
  answer's `ai_summary` holds an HMAC token (key derived from the session
  secret; length-prefixed fields; 1 h). `applyBulk` with `ai_summary`:
  waive only, and the token must match, be unexpired and cover every item.
  Then `triage-bulk` audits `tulli.ai.summary`, reviewer, prompt version and
  item count. Audit `ai-summary`.
- `tullictl ai-summary`, `tullictl ai-waive`.
- Tests: the model sees numbered items, never the secret or the repo, under
  the summary schema; a summary counts against the budget and stores
  nothing; invalid items and the budget refuse before sending; a bad answer
  counts; strict parsing. API: forged summary, `confirm`, an uncovered item
  are refused and write nothing; the human's subset is waived with the
  summary audited; a waived item cannot be summarized again; 429. Page:
  standing-out items unticked, reason prefilled, the panel's form waives.
  Token: every field bound, order-free, expiry, own key.

**AI pre-review: auto-waive rules (§6.8 stage 2b, #55, PR 5 of 5).**
- Migration 00024: `ai_waive_rules` (CHECKs on confidence, limit and
  non-empty lists), `ai_auto_waivers` (one row per waived secret),
  `ai_waive_blocks` (repo, key), `overrides.auto_waiver_id`.
- `aireview`: `WaiveRule`, `NormalizeRule` (rule IDs without wildcards,
  known path classes, 0.80–1.00, 1–1000), `WaiveStore`,
  `Worker.WithAutoWaive`. `autoWaive` runs right after a review finishes
  `done`: suggestion and confidence, enabled rules in ID order, the group
  still open (not waived, not confirmed), not blocked, no repo-wide manual
  block, refs without a manual block, every occurrence covered (rule ID and
  path class), the daily limit (`ai-auto-waive-limit` audit). Then
  `AutoWaive`, and `finding-waive` audits per override with
  `user.name=ai:…` and `tulli.ai.rule`.
- Stores (Mem, PG, `storetest.AIAutoWaive`): rule CRUD; `AutoWaive` in one
  transaction (block re-checked, record first, overrides linked, never over
  an existing one); `DeleteOverride` records the block in the same
  transaction; `PutOverride` clears the link (a human takes it over).
- Web: `/api/v1/ai-waive-rules` CRUD (admin), `GET /api/v1/ai-auto-waivers`
  (viewer), overrides `ai` and `auto_waiver_id`, `?by=ai`; finding views
  `waived_by_ai`. Pages `/ai-waive-rules` (with the recent automatic
  waivers) and `/ai-waive-rules/{id}`. Repo page: *AI* badges, *waived by AI
  only* (`?waivers=ai`). `cmd/tulli` wires it, with every rule off.
- `tullictl ai-waive-rules|ai-waive-rule|ai-waive-rule-create|
  ai-waive-rule-set|ai-waive-rule-rm|ai-auto-waivers`.
- Tests:
  - within a rule: one override per open ref, never repo-wide, by `ai:…`,
    the reason, the audit;
  - nothing below the confidence, for `likely_real` or `needs_human`, for
    another rule ID, when one occurrence is in `code`, or with the rule
    disabled;
  - manual blocks: per ref, and repo-wide;
  - the daily limit, its audit, and its release after 24 h;
  - not retroactive;
  - undone for good (an AI waiver removed, or a human's);
  - never for a confirmed secret;
  - rule validation;
  - the store contract on Mem and real PG: link, takeover, block on any
    delete, rule delete keeps the record, cascade;
  - API CRUD, 404, 409, 400, admins only, audit;
  - end to end through the API: badge, filter, list, removal blocks;
  - a person named `ai:…` is not marked AI;
  - the admin pages.

**Robot users (spec §5.6, #2, PR 2 of 3).**
- Migration 00025: `users.description`, `tokens.rotated_to`,
  `tokens.lifetime_days`.
- `auth`: `Robot`, `RobotSpec`, `NormalizeRobot` (viewer by default, admin
  only with `ConfirmAdmin`, a name without control characters, description
  ≤ 500), `RobotTokenDays` (0 → 90, 1–365), `SSHKeyInfo`, `RobotStore`
  (list, read, update, delete robots only; list/delete keys owner-scoped;
  `RotateToken` atomic). `NewToken`/`TokenInfo` carry `LifetimeDays`;
  `TokenInfo.RotatedTo`.
- Stores (Mem, PG, `storetest.Robots`): rotation locks the old token
  (`FOR UPDATE`, live and not rotated). Its expiry becomes the earlier of
  its own and the grace. A refused rotation creates nothing. Deleting a
  robot cascades to its tokens and keys; a human is never reachable. The Mem
  store now refuses a duplicate SSH key, as the schema does.
- Web: `/api/v1/robots` CRUD plus tokens (create, revoke, rotate) and keys
  (list, add, delete), admin only; a human's id is 404. `tokenRequest`
  applies the robot rule on every path (`/api/v1/users/{id}/tokens` and the
  pages too). `POST /api/v1/users` with `kind=robot` follows the role rules.
  The users page links robots to `/robots/{id}` and refuses to edit them.
  Pages `/robots`, `/robots/{id}` (settings, disable/enable, tokens with
  rotate and grace, keys, delete). Audits: `robot-create`, `robot-update`,
  `robot-delete`, `token-rotate`, `ssh-key-add`, `ssh-key-delete`.
- `tullictl robots|robot|robot-create|robot-set|robot-rm|robot-tokens|
  robot-token-create|robot-token-rotate|robot-token-revoke|robot-keys|
  robot-key-add|robot-key-rm`.
- Tests:
  - CRUD round trip (stable IDs, 404 after delete, 409, 400), admins only,
    audit;
  - the viewer default;
  - admin needs confirmation on create, on replace and through `/api/v1/users`;
  - robot tokens expire on every path (0 means the default 90; below 0 or
    above 365 is refused); a person's may still never expire;
  - rotation: both tokens work during the grace, same name, scopes and
    lifetime, once only (409), grace 0 cuts it off, grace bounds, audited,
    no secret in the log;
  - keys: add, list, duplicate, delete owner-only, a deleted key no longer
    authenticates;
  - disable/enable/delete stop and restore tokens;
  - a robot never signs in (token field, token as password, bearer without
    a session cookie);
  - the pages (admin box, no "never", rotate state, users page no longer
    edits robots);
  - the store contract on Mem and real PG.

**Robot token expiry notice (spec §5.6, #2, PR 3 of 3).**
- Migration 00026: `tokens.expiry_notice_at`.
- `auth.TokenNoticeStore` (`ExpiringRobotTokens(now, before)`,
  `MarkTokenExpiryNotice`) on Mem and PG. It returns live robot tokens of
  enabled robots, not rotated, without a notice.
- `internal/tokennotice`: `Notifier.Sweep` runs 14 days ahead. For each
  token it sends the webhook event (failure leaves the token for the next
  run), mails each active human admin with an email (failure is logged), and
  marks the token. `Run` loops on `TULLI_TOKEN_NOTICE_INTERVAL` (default
  `1h`, `0` = off), wired in `cmd/tulli` with the dispatcher.
- `webhook`: `token.expiring` (`TokenExpiringData`, `TokenExpiringEvent`,
  `Dispatcher.TokenExpiring`), subscribable and preselected.
- Tests:
  - store contract on Mem and real PG: the window edge (14 days in, 15 out),
    never, expired, revoked, rotated, a person's, a disabled robot's, once;
  - the sweep: only active human admins mailed, contents, no secret or hash
    in mail or event, once, 14 not 15 days ahead, webhook failure retried,
    mail failure not repeated, without a public URL, a name cannot add mail
    lines, nothing configured;
  - the event: one line, link, data, subscribable.

**Per-repo scopes: teams and repo rules (spec §5.7, #3, PR 2 of 4).**
- Migration 00027: `teams`, `team_members (team, user, source)` (source
  `manual` now; LDAP/OIDC sync in PR 3), `repo_rules (team, pattern, role)`
  unique per team. Team delete cascades to members and rules, user delete to
  memberships.
- `internal/access`: `NormalizeTeam`, `NormalizeRule`, `NormalizePattern`
  (lowercase, scheme and `.git` stripped, literal host, whole-segment `*` and
  `**` only), `RepoName(upstreamURL)`, `Match`, and `Resolver` (`GrantOn`,
  `ScopeOf`, `OwnersOf`; grants add up over teams, a watcher rule never
  decides). `access.Store` on Mem and PG (`storetest.Teams`).
- Web: `guardRepo`/`guardRepoHTML` on every reviewer `{id}` route (signed in,
  then global reviewer or a decide grant; unknown repo 404, else 403 naming
  the repo). `guardTriage*` lets in grant holders; `buildTriage` filters to
  their repos; `applyTriageDecision`, bulk (every item, 403 for all) and the
  AI summary check per item. Promote-now keeps its admin check in the
  handler. `logging.WithAuthzSlot`/`SetAuthz` put `tulli.authz` on the
  request's audit records. Repo detail and page: `owners`, `can_decide`
  (drives `CanEdit`). `/api/v1/teams` and `/api/v1/repo-rules` CRUD (admin),
  pages `/teams`, `/teams/{id}` (members by email or robot name, rules).
  Audits `team-create|update|delete`, `repo-rule-create|update|delete`.
- `tullictl teams|team|team-create|team-set|team-rm|repo-rules|
  repo-rule-create|repo-rule-set|repo-rule-rm`.
- Tests: patterns and matching (no prefix or host-suffix leaks), resolver;
  store contract on Mem and real PG; every decision endpoint for team
  reviewer / watcher / no team / global, in and out of scope; audit authz;
  admin-only and `api:read` tokens not widened by a grant; triage scoping and
  bulk all-or-nothing; repo detail owners; the pages.

**Team membership from groups (spec §5.7, #3, PR 3 of 4).**
- Migration 00028: `teams.ldap_groups`, `teams.oidc_groups` (TEXT[]).
- `access`: `NormalizeTeam` checks the groups (DN-shaped, `<slug>:<value>`,
  ≤ 50 each, deduplicated as the source compares); `TeamsForLDAP`,
  `TeamsForOIDC` (fold for GitHub/Google), `LDAPGroupsOf`,
  `TeamNamesOIDCTeam`, `DroppedSources` (a removed group drops its source's
  members of the team at once, in `UpdateTeam` on both stores), `DiffIDs`,
  `ApplySync` (store + `team-membership-sync` audit). `SyncStore`
  (`ListTeams`, `SetSyncedTeams(user, source, teams)` → added/removed;
  unknown teams skipped) on Mem and PG.
- LDAP: `describe` also checks every team DN with the group filter
  (`directoryUser.Teams`); sign-in and the sync replace source `ldap`; a
  lookup error aborts before changes; an account the sync disables leaves
  its LDAP teams. A write error fails the sign-in.
- OIDC: `SignIn` replaces source `oidc:<slug>` from `Claims.Groups` and
  reports `TeamsAdded/TeamsRemoved` (audited by the web handler); a write
  error fails the sign-in. GitHub reads `/user/teams` also when a tulli team
  names an `org/team` of that provider (`GitHubClaims(..., wantTeams)`).
- Web: `ldap_groups`/`oidc_groups` on `/api/v1/teams` (read/write) and the team
  page (one per line; DNs keep their commas).
- Tests: store contract (round-trip, per-source replacement, hand-added and
  other sources kept, unknown team skipped, removal drops / addition keeps,
  DN case); LDAP against the fake directory (nested groups, sign-in, sync,
  leaving the group, leaving the directory); OIDC (exact claim values,
  per-provider sources); GitHub end to end (team list read for a team rule,
  org and org/team, case, leaving); API and page.

**Routing to owning teams (spec §5.7, #3, PR 4 of 4).**
- `access.Resolver.OwnerMembers` (members of owning teams, any source, with
  team names) and `OwnerTeamIDs`.
- `notify.Owners` (`Recipients(repoID)`: active humans only; `TeamIDs`).
  `Notice.Owners`: the reconciler (`WithOwners`) adds owners who did not
  fetch; `MailNotifier` sends one mail per address with a fetched or owner
  text and footer. `notify.TriageMailer` (findings: severity counts, link
  to `/triage?repo=`; held tag: SHAs, link to the repo) and `TriageMulti`;
  `cmd/tulli` fans the scan workers' and refresher's triage trigger out to
  the dispatcher and, with mail on, the mailer.
- Webhooks: migration 00029 `webhooks.teams`; `Webhook.Teams`,
  `Audience{Only, Repo, OwnerTeams}`, `Webhook.Receives` (Mem) and the
  enqueue query (PG) apply the filter to repo events; the dispatcher's
  `emitRepo` looks owners up (`WithOwners`), sending to everyone if that
  fails. API field `teams` (existing teams only), form checkboxes.
- Triage `?mine=1` (`triageFilter.Mine`): repos where the caller holds any
  grant; the box is offered to global reviewers.
- Tests: owner resolution (disabled, robots, synced, dedupe), quarantine
  mail to owners (one per address, texts), triage mail (counts worst first,
  one line headers, unowned repos silent, held tags), reconciler owners,
  dispatcher filter (owned, other owner, no owner, non-repo event, lookup
  failure), store contract for the filter on Mem and PG, mine filter API
  and page, webhook `teams` API and form.

**Runtime settings (spec §5.3).** Stored value > start value (env or flag) >
default, for `upstream_hosts`, `public_git_url`, `public_ssh_url`,
`public_web_url` and `refresh_cooldown`.
- `settings.Layered` (`internal/settings/layered.go`) is the Provider main
  wires everywhere: a fixed registry of typed keys, each with its env name,
  text parser (env, flag, form, tullictl), JSON parser (API) and default.
  Reads come from an immutable snapshot behind an `atomic.Pointer`, so the
  gate does no database read per fetch. `Put`/`Reset` write through the store
  and swap the snapshot before returning; `Run` reloads every minute for
  writes from another replica or SQL. Storing the value already stored writes
  nothing. A stored value that no longer validates is skipped (start value
  applies), logged once, and shown as `invalid`.
- `HostPolicy{Any, Hosts}` replaces "nil list = any host": production with
  nothing set is `None()`, and the gate refuses every host. An empty list is
  refused as a value (`*` or reset instead). `checkProductionConfig` no longer
  requires `TULLI_UPSTREAM_HOSTS`.
- Consumers read at use time: the gate and `/setup` through the Provider, the
  refresher through `RefreshConfig.CooldownFunc` on every promotion pass, the
  web UI's displayed default cooldown, and mail and webhook links through
  `WithWebBase(opSettings.PublicWebURL)`.
- Storage: migration 00016 (`settings`: key, JSONB value, updated_by,
  updated_at), Mem + PG, contract `storetest.Settings`. Compared as compacted
  JSON, since PG returns JSONB with its own spacing.
- Web: `GET /api/v1/settings`, `GET/PUT/DELETE /api/v1/settings/{key}` (admin; PUT
  takes `{"value": …}` and returns the view; DELETE is idempotent, 204, and the
  key still reads afterwards with `source: env|default`). The `/settings`
  page posts through the same functions; changing or resetting
  `upstream_hosts` asks first when it would stop serving mirrored repos (count
  from `ListRepos`). Admins see a banner on every page while no host is
  allowed. Audit actions `setting-update` / `setting-reset` with
  `tulli.setting.key|old|new`, only on a real change.
- `/setup`: the fragment starts with `# tulli.gitconfig revision <12 hex of
  SHA-256 of the rest>; hosts: …`; the page shows the revision and a refresh
  one-liner (token from `git credential fill` with `GIT_TERMINAL_PROMPT=0`,
  `$TULLI_TOKEN` over SSH; `curl -f … -o f.new && mv`). The download accepts a
  `git`-scoped token; a request with an Authorization header that does not
  authenticate gets 401, never the login redirect. With no host allowed the
  page says so and the download is 503.
- `tullictl settings | setting <key> | setting-set <key> <value...> |
  setting-reset <key>`; a JSON array or string is sent as is, other words are
  joined by commas.
- Tests: precedence, reset, no-op writes, validation, invalid stored value,
  production fail-closed and reload (unit, on Mem); store contract on Mem and
  real PG; API CRUD, errors, admin only, read-only Static, audit; the page's
  confirm and reset; git-token download, 401s, revision change. E2E: a host
  removed through the API refuses the next clone and fetch with no restart (it
  fails when `Put` does not swap the snapshot); production with no hosts
  mirrors nothing; the page's refresh command, run with `sh`, replaces a stale
  config, git then clones the new host through tulli, and a refused token
  leaves the saved copy alone.

**Sign-in providers, objects only (spec §5.4, PR 1 of 5).** Stores and
validates them; PR 2 (below) signs in through them.
- `internal/oidc`: `Provider`, `Normalize` (type defaults: entra issuer from
  the tenant GUID and claim `roles`, google issuer fixed, github API base,
  oidc claim `groups`; google needs allowed hosted domains, github allowed
  orgs/teams; google has no role_map; http issuers only on loopback; lists
  trimmed, deduped, sorted), `Store`.
- `internal/secretref`: the webhook secret reference code, now shared with a
  per-use env prefix (`TULLI_OIDC_SECRET_` here). An empty prefix refuses
  `env:` instead of reading any variable.
- Storage: migration 00017 (`oidc_providers`, window in seconds), Mem + PG,
  contract `storetest.OIDCProviders`. Delete is one statement that only
  deletes when no `user_identities` row has `provider = 'oidc:' || slug`;
  otherwise `ErrInUse` (409). Update never touches slug or type.
- Web: `/api/v1/oidc-providers` CRUD (admin); reads add `callback_url`,
  `secret_status` (resolves or why not; never the secret) and
  `linked_accounts`. Changing slug or type is a 400; omitting them keeps them.
  Pages `/oidc-providers` and `/oidc-providers/{id}` (nav "Sign-in") use the
  same functions. Audit `oidc-provider-create|update|delete`. tullictl
  `oidc-providers`, `oidc-provider`, `oidc-provider-create`, `-set`, `-rm`.
- Tests: validation per type and refusals; secretref parsing and the
  empty-prefix guard (mutation-checked); store contract on Mem and real PG;
  API CRUD with defaults, immutability, 409 with a linked account, admin only,
  secret never in a response, audit; the pages create, refuse a bad edit and
  delete.

**OIDC sign-in for `oidc`, `entra`, `google` (spec §5.4, PR 2 of 5).**
- `internal/oidc/signin.go`: `Claims` (normalized), `Provider.Admit`
  (allowed, require_mfa, role from role_map; `managed` = the IdP decides the
  role every time), `EmailTrusted` (verified, or a trusted domain), `SignIn`
  (known subject → sync; unknown → link only with a vouched email, never a
  robot / LDAP / other provider / password account unless an admin's SSO mark
  for this provider is valid; else create with `auth_source = oidc`; records
  `last_login_at`). Refusals are `*oidc.Refusal` (audited reason, generic
  message).
- `internal/web/oidc_login.go`: `GET /login/oidc/{slug}` (signed 10-minute
  flow cookie, domain-separated HMAC of the session secret, path
  `/login/oidc/`, holding state, nonce, PKCE verifier, return path) and
  `/callback` (cookie cleared first, state, code exchange with the verifier,
  ID token via go-oidc with asymmetric algorithms only, nonce; `claimsFrom`:
  entra `tid` must match and the subject is `oid`, email never counts as
  verified; google `hd` feeds `allowed`). Discovery is cached per issuer.
  github is PR 3 (below). In production a provider cannot
  be enabled, and nobody signs in, while `public_web_url` is unset.
- SSO conversion (admin only): `GET/PUT/DELETE /api/v1/users/{id}/sso-link`,
  Users page "Convert to SSO", `tullictl sso-link | sso-link-show |
  sso-link-rm`; audit `user-sso-link`, `user-sso-link-cancel`,
  `user-sso-linked`. A set-password link no longer works once the account is
  not local.
- Migration 00018: `auth_source` gains `oidc`, `user_identities.last_login_at`,
  `sso_link_marks`. Contract `storetest.OIDCSignIn`.
- Dependencies: `github.com/coreos/go-oidc/v3`, `golang.org/x/oauth2`
  (vendored).
- Tests: linking rules on Mem; an in-process fake IdP (discovery, JWKS, token
  endpoint checking the client secret and PKCE) for the browser flow:
  success, return path stays on site, and refusals for wrong/missing state,
  missing cookie, replay, nonce, iss, aud, expired, `alg: none`, HS256 with the
  public key, unknown kid, wrong key, no subject, allowed, require_mfa,
  disabled provider; SSO conversion end to end; the production rule. Nonce,
  state, PKCE and cookie clearing are mutation-checked.

**GitHub sign-in (spec §5.4, PR 3 of 5).**
- `internal/oidc/github.go`: `GitHubEndpoints` (authorize and token URL from
  the API base: `api.github.com` → `github.com`, GHES `/api/v3` stripped,
  anything else serves both), `GitHubClaims` (with the access token: `GET
  /user` → subject = numeric `id`, name falls back to the login; `GET
  /user/emails` → the primary address, verified only if GitHub says so;
  active `GET /user/memberships/orgs` as `org`, and `GET /user/teams` as
  `org/team` only when a rule names a team; all lower case). Fixed paths on
  the API base only (Link headers are not followed); more than 10 full pages
  is an error, never a truncated list; 401/403 from the API is a refusal.
- `internal/web/oidc_login.go`: `oauthConfig` covers github (no discovery,
  scopes `read:user user:email read:org` + extra, client credentials in the
  body); the github flow has state and PKCE but no nonce (no ID token).
  github providers now get a button.
- `Normalize` refuses `require_mfa` on github (GitHub sends no `amr`).
- Tests against a fake github.com + API (token endpoint checking secret and
  PKCE, 200-with-error like GitHub): sign-in, numeric subject survives a
  rename, authorize parameters (scopes, S256, no nonce), not in an allowed
  org, pending invitation, forged state, membership 403, bad verification
  code, unverified email does not link, verified links without touching the
  role, teams across pages and case, role_map by team, oversized team list
  refused. The pending filter, verified flag, lower-casing, team read,
  truncation guard and 403-as-refusal are mutation-checked.

**The sign-in window (spec §5.4, PR 4 of 5).**
- Migration 00019: `users.disabled_reason` gains `stale`;
  `user_identities.window_notice_at`. Store: `IdentitiesOfUser`,
  `MarkWindowNotice`, `StaleUserByTokenHash` / `StaleUserByFingerprint`
  (live credential, owner disabled `stale`); contract `storetest.OIDCWindow`.
- `internal/oidc/window.go`: `WindowOf` (the viewer's provider window),
  `Sweeper` (every provider with `max_signin_age` > 0, enabled or not:
  closed window → `DisableUser(stale)` + audit `user-disable` by
  `oidc-window`; per-provider guard, more than half of more than 5 refuses;
  within 7 days → one mail per window, marked only after SMTP accepted it),
  `Notices` (git warning lines, stale explanations). `SignIn` re-enables a
  `stale` account (`Result.Reenabled`, audit `user-enable`); any other
  disable still refuses.
- `cmd/tulli`: `RunSweep` every `TULLI_OIDC_SWEEP_INTERVAL` (default 1h);
  the notices go to both git servers.
- `internal/sshsrv`: the warning goes to stderr after admission, before
  `git upload-pack`. A stale key passes the handshake with only a
  `tulli-stale` extension, and its sessions go to `refuseSession` (message,
  exit 1, never the gate).
- `internal/httpsrv`: a stale token gets an ERR pkt-line at `info/refs` and
  `403` elsewhere, never `401`. The HTTP warning is PR 5 (below).
- Web: `page.Window`. The Account and Tokens pages state the rule; from 7
  days before the end, a banner on every page links to the provider's
  sign-in. The Users page names the `stale` state. Enabling a `stale` account
  by an admin is refused (`400`).
- Tests: sweep (stale only, edge, admin and window-off untouched, disabled
  provider still swept), guard (refuses above half, allows exactly half),
  mail (once per window, retried after a failure), token stops and comes back
  with a sign-in, admin disable sticks, notice texts. SSH: the warning only on
  stderr with a pkt-line stdout, not for another user; a stale key is never
  admitted on any session. HTTP: ERR at info/refs, 403 on POST, no challenge.
  Real git over SSH and HTTP: the warning appears in the last week, the
  clone's HEAD matches the upstream and passes `fsck --strict`; stale →
  explanation, admin → generic refusal. Web: rule, banner, admin enable
  refused, re-enable on sign-in. The guard, once-per-window, the stale-only
  lookups, re-enable-only-stale, the SSH refusal path, the SSH warning, the
  HTTP explanation, the admin rule and `Soon` are mutation-checked.

**The HTTP side-band warning (spec §5.4, PR 5 of 5).**
- `internal/git/notice.go`: `NoticeWriter` wraps the response of a protocol
  v2 `git-upload-pack` POST (`IsV2UploadPack`: `Git-Protocol` has
  `version=2`) and inserts one band-2 pkt before the final flush of a
  `fetch` response that has a `packfile` section. It parses only pkt-line
  framing (section headers, delim, band bytes) and forwards bytes as they
  come; in the pack section it holds a 4-byte length until it knows whether
  it is the final flush. Anything unexpected switches it to pass-through;
  `Finish` inserts the notice only if the final flush is held.
- `internal/httpsrv`: `Notices` gains `GitWarning`. The lookup runs only for
  a person's v2 upload-pack POST; the writer sits between the
  `countingWriter` and the hand-off.
- Tests: insertion after every section combination and for every split of
  the stream into writes (whole, per byte, random); pass-through for ls-refs,
  a negotiation round, ERR, band 3/4, delim or response-end in the pack, bad
  lengths, unknown or double sections, `sideband-all`, bytes after the flush,
  truncation at five points, v0/v1/GET/info/refs requests, non-200, other
  content type, gzip, no lines, an over-long notice; streaming (at most 4
  bytes held); line sanitising; `FuzzNoticeWriter` (output is the input, or
  the input with the notice before its final flush, independent of the
  split). Real git against `git http-backend`: a truncated response fails
  with no notice. Real git through the whole stack: v2, quiet, shallow and
  partial clones (plus the lazy blob fetch) warn and have the same objects
  as a clone without it; v0/v1 clones, ls-remote, a no-op fetch and
  anonymous clones get nothing. Eleven mutants of the writer and the wiring
  are killed.

**TOTP for password accounts (spec §5.5, PR 1 of 2).**
- Migration 00020: `user_totp` (sealed secret, `enabled_at`, `last_step`;
  a row means on) and `totp_recovery_codes` (SHA-256, `used_at`). Store:
  `totp.Store` (`TOTPByUser`, `EnableTOTP` replaces secret and codes in one
  transaction, `UseTOTPStep` is a conditional UPDATE so a step works once
  even under concurrent use, `UseRecoveryCode`, `ReplaceRecoveryCodes`,
  `RecoveryCodesLeft`, `DeleteTOTP`); contract `storetest.TOTP`.
- `internal/totp`: RFC 6238 (`Code`, `Match` with ±1 step and the last used
  step), `URI` for the QR code, recovery codes, `Box` (AES-256-GCM, AAD =
  user ID; `SetupToken` carries an unconfirmed secret in the form for 15
  minutes). `internal/keyfile` now creates both `leak.key` and `totp.key`.
- `internal/web/totp.go`: after a correct password, an account with TOTP
  gets only the `tulli_2fa` cookie (signed with a key derived from the
  session secret, path `/login`, 5 minutes, bound to the epoch) and the code
  form at `/login/totp`, which takes a TOTP or a recovery code. Wrong codes
  count per account (`uid:N`) in the login limiter. A set-password link
  continues to the code form. Account page: setup (QR via `rsc.io/qr`,
  vendored), new recovery codes, turning off, replacing (needs the current
  code). Users page and `GET`/`DELETE /api/v1/users/{id}/totp`: status and the
  admin reset (not one's own; bumps the epoch). `tullictl totp`,
  `totp-reset`. `cmd/tulli`: `TULLI_TOTP_KEY_FILE` (default
  `<data>/totp.key`). SSO conversion deletes TOTP.
- Tests: RFC 6238 vectors, skew, replay (same and earlier steps, the
  setup's step, the same code in two browsers); the box does not open under
  another user, another key, or tampering; setup tokens expire and are
  bound to the user. Web: the password alone issues no session; the pending
  cookie is not a session (cookie and API), is forged-proof, dies with an
  epoch bump, lasts 5 minutes; 5 wrong codes lock the code step and new
  password sign-ins; recovery codes work once and regenerating voids them;
  setup needs a correct code and an own, unexpired token; replacing needs
  the current code; turning off needs a code; a set-password link does not
  skip the code; admin reset (admin only, not oneself, 404, idempotent,
  ends sessions, deletes codes); the secret never shows after setup and is
  stored sealed; without a key only recovery codes work. Store contract on
  Mem and Postgres, including concurrent use of one step. 19 mutants
  killed.


**The TOTP policy (spec §5.5, PR 2 of 2).**
- `internal/settings`: `totp_required` (`off`/`admins`/`everyone`,
  `TULLI_TOTP_REQUIRED`, default `off`), `Layered.TOTPRequired`.
- `internal/web/totp.go`: `nextStep` decides what follows a correct
  password (none, the code form, the forced setup); `pendingAccount` returns
  the step the cookie is good for, and each step's handlers refuse the
  other. `/login/totp/setup` (GET/POST) sets TOTP up on the pending cookie,
  renews it on every render, ends older sessions, issues the session and
  shows the recovery codes. The sign-in and the set-password link both go
  through `startPending`. Turning off is refused while the policy covers
  the account; the Account page says it is required.
- Tests: the setting (values, case, refusals, bad env value); `everyone`
  set through the API forces the setup at once, a wrong setup code issues
  nothing, a pre-policy session ends at setup, the next sign-in asks for
  the code; `admins` covers admins only and not the bootstrap token;
  turning off is refused but moving to a new phone works; a set-password
  link goes to the setup; after an admin reset the setup comes again; with
  TOTP on the setup step is unreachable (no enrolling with the password
  alone); OIDC, robot and password-less accounts are never covered; no key
  → `503`, no session. 12 mutants killed.

**API v1 (spec §5.8, #50).**
- `internal/web/apiv1.go`: every JSON route is under `/api/v1` (`/api` is
  gone). Errors are `application/problem+json` (`writeProblem`; `writeErr`
  is its one-message form); `decode` names the field of a bad body
  (unknown field, wrong type). Lists are `{"items", "next_cursor"}`:
  `writeList` for whole lists, `parsePage` + `pageOf`/`writePage` for
  paged ones (`?limit=` 1–500, default 100; the cursor is an opaque id
  position, so it survives inserts and deletes between pages). Paging is in
  memory over the store's id-ordered list for now. `tullictl` follows
  `next_cursor`.
- `internal/web/users_api.go`: people as a resource. `GET /users` (paged,
  people only), `GET`/`PUT`/`DELETE /users/{id}`; a robot id is 404. `PUT`
  takes name, email, role and `disabled` (required); fields the account's
  source sets are refused with `409` naming them (LDAP: name, email, role;
  OIDC: name and email, and the role when the provider has a `role_map`).
  Demoting, disabling or deleting the last active admin person is `409`, as
  is deleting yourself.
- **Delete is a tombstone**: migration 00031 `users.deleted_at`;
  `DeleteUser` (one transaction) clears email and password, bumps the epoch,
  marks the row disabled, and deletes tokens, SSH keys, sessions, TOTP and
  recovery codes, external identity links, team memberships, the SSO mark
  and pending links. Every account lookup skips tombstones, so the email
  is free and an LDAP/OIDC sign-in makes a new account. The Users page has
  a Delete button with the same rules.
- Also: `GET`/`DELETE /users/{id}/keys[/{kid}]` (owner-scoped),
  `GET /tokens/{tid}` and `GET /users/{id}/tokens/{tid}` (owner-scoped;
  revoked ones too), and creating a user, key or token answers with the
  object (token: plus the secret, once) and a `Location`.
- **OpenAPI** (`internal/web/openapi.yaml`, hand-written 3.1): embedded,
  converted to JSON once and served at `GET /api/v1/openapi.json` without
  auth. `Handler` registers through a `routeMux` that records the patterns;
  `TestOpenAPI_RoutesAreDocumented` compares the `/api/v1` routes with the
  document's operations both ways. Every response the web tests receive
  (`req`, `rawReq`) is validated against the document with
  `santhosh-tekuri/jsonschema/v6` (test-only, JSON Schema 2020-12), by path
  template, method and status (`default` = the problem). Objects are
  `additionalProperties: false` with every field required, so an
  undocumented or missing field fails. `TULLI_OPENAPI_COVERAGE=1 go test
  ./internal/web` lists the operations no test answers with a success (none
  today).
- Always-present fields: no `omitempty` on response types; ints that meant
  "none" with 0 are pointers (`optNum`), lists are `[]` (`nonNil`).
- Field errors: `internal/fielderr.Error` names the request field;
  `Error()` is the plain message, so the UI is unchanged. The domain
  validators (webhook, oidc, aireview, access, robots, tokens) return it;
  `writeError` turns it into `errors[]`, `intentError.field` does the same
  for the web layer's own checks, settings errors name `value`, and bulk
  item errors are `items[i]` (with what was already done as `done`).
- Tests: `apiv1_test.go` (old paths 404, problem+json per status, field
  errors, paging end to end, bad limit/cursor), `TestPageOf`,
  `users_api_test.go` (CRUD, tombstone, self and last admin, source-owned
  fields, keys, token read, the UI button), store contract `UserTombstone`
  (Mem + Postgres).

**Own and dependency CVEs (spec §8.10, PR 1 of 2: dependency scope).**
- Migration 00032 `components.scope` (`own`/`direct`/`indirect`/`unknown`,
  NULL = scanned before §8.10, read as `unknown`). `core.InTriage(scope,
  setting)` is the one rule: own always, `unknown` counts as direct.
- `internal/scan/trivy.go`: `trivy fs --list-all-pkgs`; the vulnerabilities
  carry no relationship, so `parseTrivy` joins them to the package list by
  `PkgIdentifier.UID` (else `PkgID`). `direct`/`indirect` map through,
  `root`/`workspace` are `own`, anything else `unknown`.
- `DeepWorker` stores the scope with the component, announces
  (`triage.pending`, mail) only what `WithDependencyTriage` lets into the
  queue, and after each scan `SettleComponentScopes` marks what it did not
  find again `unknown`. The backfill rescans each repo with unscoped rows
  once (`ReposWithUnscopedComponents`).
- Setting `dependency_cve_triage` (`off`/`direct`/`all`,
  `TULLI_DEPENDENCY_CVE_TRIAGE`, default `direct`), applied when reading:
  the queue and its counts (`buildTriage`), so a change acts at once both
  ways. The triage API and page take `scope=`; packages carry `scope` and
  `in_triage`.
- Repo page: "CVEs in this project" (only when there are any, until PR 2)
  and "CVEs in dependencies" (collapsed, direct first, a scope badge, "not
  in triage (setting)" on the rest, the count of direct ones in the
  heading).
- Tests: the parser's join (UID, PkgID, missing), `InTriage` table, the
  worker's announcement under `direct`, the one-time backfill rescan, the
  queue under each setting value and back, `scope=`, the page split, and
  the Postgres scope round trip (`TestPG_ComponentScopes`). Also fixed:
  `fixed_versions` was `null` for a package with no fix.

**Own and dependency CVEs (spec §8.10, PR 2a: the own-CVE check).**
- `internal/ownpkg` (pure): `Identities` reads `go.mod`, `package.json`,
  `pyproject.toml`, `Cargo.toml`, `pom.xml`, `composer.json` (a small TOML
  reader for the two TOML files, no new dependency) into registry name +
  PURL + version: a literal manifest version first, else the trailing
  semver of the tag (Go keeps the `v`, needs a patch, and gets
  `+incompatible` from v2 without a `/vN` path). Private npm packages and
  Cargo workspace roots are skipped with a note. `LatestReleases` ranks
  tags by trailing semver without pre-releases (newest by date when none
  parses); tags with `/` are left out.
- `internal/git/files.go`: `ListTags` (served tags peeled to commits;
  `refs/tulli/` is not included) and `ReadFiles` (one `cat-file --batch`,
  missing and oversized files left out).
- `scan.OwnChecker`: default branch + `own_cve_tags` newest releases
  (setting, default 5, `TULLI_OWN_CVE_TAGS`); one `Trivy.ScanPackages`
  per repo, which writes a CycloneDX SBOM and maps the answer back by
  `bom-ref`. trivy matches on the component name (a Go package named by
  its PURL matches nothing), so the registry name goes in, and Maven's
  group apart. Matches are `scope = own` components on every checked ref
  with that identity, scanner `trivy-own` (so the deep backfill ignores
  them), each with a triage item; new ones are announced per ref.
  Migration 00033 `own_cve_checks` records each run (ref, tip, manifest,
  PURL, version source, note), replaced per run; an empty repo or one
  without a manifest gets a row with the reason.
- Triggers: after every deep scan (`DeepWorker.WithAfterScan`), after a
  promoted tag (`Refresher.WithOwnCheck`), after every trivy DB refresh
  (`Trivy.OnDBRefreshed`, every live repo), and the backfill for repos
  never checked. Only wired when trivy is installed.
- Own CVEs show under "CVEs in this project" (PR 1).

**Own CVEs on the page and in the API (spec §8.10, PR 2b).**
- `VulnMatch.Scanner` says which lane made a match. `web.repoVulns` keeps
  a `trivy-own` match only while its ref + PURL are among the current
  `own_cve_checks`: a tag that left the newest `own_cve_tags` drops out of
  the page, `GET /api/v1/repos/{id}` and the triage queue; its decided
  items keep their history. Own matches of the deep scan (workspace
  packages) are not windowed.
- The "CVEs in this project" section is always shown: the checked refs
  (manifest, package and version source, or why not checked), then the
  advisories; "not checked yet" before the first check.
- `GET /api/v1/repos/{id}` gains `own_cve_checks` (schema `OwnCVECheck`).
- Tests: `internal/web/own_cves_test.go` (window on page, API and queue;
  section states; deep-scan own matches stay visible).
- Tests: manifests (each kind, placeholders, garbage), tag ranking, git
  helpers on a real repo, the checker (branch + tags, re-check
  idempotent, `own_cve_tags = 0`, the reasons), the triggers (deep scan,
  promoted tag, backfill), `ScanPackages` mapping, Postgres
  `TestPG_OwnCVEChecks`, and against a real trivy + DB when installed
  (gin v1.9.0, log4j-core 2.14.1, @babel/traverse 7.22.0 all match).

---

## 6. Testing

Discipline: pure logic gets table/unit tests; I/O-and-subprocess paths get an
integration test that drives real `git`. Seams are injectable (`Mirror.cloneFn`,
`httpsrv.Gate`/`Handoff` interfaces) so units run without git/network.

- **Unit (in place, stage 1):** `internal/git` path resolve + single-flight /
  cache / retry / context-cancel (injected clone fn); `internal/core` Admit +
  read-only refusal; `internal/httpsrv` routing + block/error mapping (fakes).
  `core`/`httpsrv` at 100% stmt coverage; run under `-race`.
- **Integration (in place, `internal/e2e`):** real git/core/httpsrv stack behind
  an `httptest` server; actual `git clone` over `file://` (deterministic, asserts
  the audit trail) and a real GitHub clone (skipped in `-short`).
- **Postgres (in place, `internal/store/pg`):** embedded-postgres boots a real PG,
  goose applies the full §9 schema, and the store's queries run against it
  (upsert idempotency, INET audit row). Skipped in `-short`; skipped (not failed)
  if the PG binary can't be fetched. Needs a writable `$HOME` for its download
  cache.
- **Future:** verdict resolver (most-specific-wins + blocking-set recompute,
  §6.7), `ERR` pkt-line encoding, reachability lift (`merge-base --is-ancestor`);
  `demo.sh` acceptance per spec §12; `docker compose up` = proxy + Postgres.

---

## 7. Candidate libraries — assessed, none adopted

Rubric (§1): adopt only if it cuts *adapter* boilerplate without taking the
hallway or reimplementing git.

**Caching proxies (Goblet, git-cache-proxy, git-cache) — do NOT adopt.** These
are caching/*acceleration* proxies; we are a *policy-interposition* proxy — near
opposite goals. A cache's purpose is faithful pass-through (be invisible, just
faster); ours is to withhold refs (`hideRefs`), inject `ERR` pkt-lines, and
quarantine. Two structural conflicts:
- Object/demand-level caching does not give us a **vanilla bare mirror** to run
  `git config uploadpack.hideRefs` against and reconcile — that's our enforcement
  primitive (§4, spec §6.4).
- Demand-caching may not hold full history/refs locally, but the **scanners need
  it** (gitleaks `--all`, reachability `merge-base --is-ancestor`, Trivy tips).
  Can't scan what the cache didn't fetch.
- The caching they provide we already get from `git clone --mirror` (the cheap
  part); none touch the hallway (the hard part). Net negative.

**Keep Goblet as reference reading** for two patterns we otherwise hand-wave:
upstream auth at fetch time, and **concurrent first-fetch single-flight** (§8).

**Other classes (unchanged):**
- **`go-git`** (pure-Go git) — **skip for serving.** Diverges from the shell-out
  decision the Strategy A/B + `hideRefs` + reachability design depends on;
  advanced-protocol coverage has gaps; introspection is free from the git CLI.
- **Full server frameworks** (soft-serve, gitkit-as-server, Gitea git module) —
  **misfit.** Push/hosting-oriented; reference reading, not deps.
- **Adapter-layer accelerants** — the only category worth a look:
  `sosedoff/gitkit`, `gliderlabs/ssh`. Adopt only if they don't obscure the
  `ERR`-pkt-line gate at `info/refs`. Default: stdlib, no dep.

---

## 8. Open implementation questions

- Config surface: exact env vars (DATA dir, DB DSN, listen addrs, sweep/age-out
  knobs from spec §8.3/§8.8).
- Reconciler cadence: **RESOLVED (stage 4)** — event-driven on in-process verdict
  writes + periodic safety sweep (default 30s, `TULLI_RECONCILE_INTERVAL`).
- **Verdict provenance — needed before stage 6.** `verdict.RecomputeRepo` derives
  verdicts purely from `findings` + `overrides`, so the sweep would **clobber a
  human/manual verdict** (a repo-wide "toxic" QUARANTINED per §6.6 has no backing
  finding → recompute writes CLEAN over it). Harmless today (nothing writes human
  verdicts yet — all are scan-derived), but before the web API lets a person write
  a decision, add a `provenance` (auto | human) to `verdicts`: recompute manages
  only `auto` rows; the resolver honours both; a human row wins per §6.7's
  toxic-quarantine guardrail. (Found while writing `demo.sh` — it is why the demo
  shows only ref-level secret quarantine, not a repo-wide manual block.)
- **Concurrent first-fetch (single-flight).** Spec §11.2 resolved "first fetch
  blocks," but two clients requesting the *same* un-mirrored repo simultaneously
  must not both run `git clone --mirror`. Collapse to one in-flight clone;
  followers wait on it. (Goblet is the reference, §7.) Needed by build stage 1.
- **Upstream fetch = anonymous.** Public FOSS only; private repos out of scope →
  no upstream credentials, no credential store. Rate-limit politeness
  (backoff + jitter) still applies at scale, but it is not auth.
- (carried) spec §11.5–11.8 remain design-open; not blockers for stages 0–5.

---

## 9. Module path & vanity import path

**Now:** `module codeberg.org/qwc/tulli`. Works immediately, zero infra.
`tulli` is an **application** — only internal imports (`.../tulli/internal/…`),
nobody imports our packages — so changing the module path later is a one-line
`go.mod` edit + a repo-wide import-prefix `sed`, with **zero external breakage**.
No lock-in to future-proof against; don't stand up infra before it's needed.

**Later (own Forgejo instance / domain is real): vanity import path.** Decouples
the *import path* from *where the code is hosted*, so a Codeberg → own-Forgejo
migration doesn't churn every import. Key point: nginx is a **signpost, not a
proxy** — it serves a one-line HTML pointer during *discovery*; the actual
`git clone` goes **directly** from the Go toolchain to the real repo URL.

Mechanism: `go get qwc.example/tulli` → Go requests
`https://qwc.example/tulli?go-get=1` → expects
```html
<meta name="go-import" content="qwc.example/tulli git https://codeberg.org/qwc/tulli">
```
Go reads the real repo URL from the tag and clones from there directly.

Minimal nginx (serves the pointer for the whole `/tulli` prefix; humans get a
link to the repo):
```nginx
location /tulli {
    default_type text/html;
    return 200 '<!DOCTYPE html><meta name="go-import" content="qwc.example/tulli git https://codeberg.org/qwc/tulli"><body>See <a href="https://codeberg.org/qwc/tulli">the repo</a>.';
}
```
Caveats: must be **HTTPS** (Go requires it for module fetch); the tag covers the
whole `/tulli` prefix so nested imports resolve; prefix `location /tulli` also
matches `/tulli*` — tighten with a regex if several modules share the domain.
Optional `go-source` meta tag adds pkg.go.dev source links. Public module →
`sum.golang.org` verification just works.

To adopt: pick the domain, set `module qwc.example/tulli`, `sed` the import
prefix, add the nginx block. One afternoon, whenever the instance lands.

**Anonymous HTTP fetch (spec §5.9, #19).**
- Settings `anonymous_fetch` (`open` | `warn` | `refuse`, default `open`)
  and `anonymous_fetch_refuse_from` (optional; a date or RFC 3339 time,
  `timeDef` / `settings.ParseOptionalTime`). `warn` with a date in the past
  acts as `refuse`.
- `httpsrv.Server.WithAnonymousPolicy` (satisfied by `*settings.Layered`):
  `refuse` answers `401` + `WWW-Authenticate: Basic` to every anonymous
  repo request (info/refs and the POST) before the gate; `/healthz` is
  untouched. `warn` puts one line into the band-2 packet of a protocol v2
  fetch (the same `git.NoticeWriter` as the sign-in window warning), naming
  the date and `<public_web_url>/setup`.
- Tests: `internal/httpsrv/anonymous_test.go` (modes, date turnover, tokens
  unaffected, gate never reached when refused), `TestParseOptionalTime`, and
  `internal/e2e/anonymous_e2e_test.go` with real git (warn line in a clone
  that `fsck`s clean; refuse fails a clone without a token,
  `could not read Username`; a token clones).

**Fetch records under works-council rules (spec §5.9, #4a-1).**
- Settings `fetch_records` (`off` | `notify` | `investigate`, default
  `notify`) and `fetch_retention` (days, 30–3650, default 365).
- `off`: `Gatekeeper.WithFetchRecords` drops user and source IP from the
  access event (repo, status and size stay); `Reconciler.WithFetchRecords`
  tells no one as a fetcher, owners still are.
- `internal/retention`: a daily sweep deletes `access_events` older than
  `fetch_retention` (migration 00034 indexes `ts`); `POST
  /api/v1/fetches/purge` (admin, audited `fetches.purge`) runs it at once.
- The `quarantine` webhook event carries `recipient_count`, never who.
- The SSH `serve` log line names neither user nor IP at `info` (both at
  `debug`); the HTTP one never did.
- `notify` and `investigate` behave the same until the lookup (#4b).
- Tests: gate and reconciler under `off`, the sweep, the purge endpoint
  (admin only, OpenAPI-checked), Postgres `TestPG_DeleteAccessEventsBefore`,
  webhook payloads without names or ids.

**What a fetch took (spec §5.9, #4a-2).**
- Read along, never in the stream: the HTTP `git-upload-pack` body is teed
  into a `git.Capture` (first 4 MiB) as `http-backend` reads it, the SSH
  session's stdin likewise; a `git.PackSniffer` watches the response for a
  band-1 packet or a raw `PACK`. Only a response with a pack counts, so
  negotiation rounds, `ls-refs` and up-to-date fetches record nothing.
- `git.ParseWants`: `want <oid>` (v0/v1 with capabilities, v2) and v2
  `want-ref`, SHA-1 and SHA-256, gzip bodies; a cut stream keeps the wants
  before the cut, garbage is an error (the fetch is never affected; debug
  log).
- `git.ServedTips` maps wanted objects to served refs (annotated tags by
  tag object and by commit, stored as the commit); hidden refs
  (`uploadpack.hideRefs`) and `refs/tulli/` are left out. An object no ref
  points at is kept without a ref.
- `Gatekeeper.WithFetchRecorder` stores it in `fetched_commits` (migration
  00035): one row per repo + fetcher (`u:<id>` or, anonymous, `ip:<addr>`)
  + ref + commit, `first_at`/`last_at`/`count`, one `INSERT … SELECT
  unnest(…) ON CONFLICT` per fetch. Not with `fetch_records = off`.
- The retention sweep and purge cover `fetched_commits` (by `last_at`);
  deleting a person (tombstone) deletes their rows; robots go by cascade.
- Nothing reads it yet: notify by commit is #4c, the lookup #4b.
- Tests: parser, sniffer (whole and byte by byte), capture limit,
  `ServedTips` on a real repo with hidden and staging refs, the core
  mapping (`off`, anonymous, no pack), real git over HTTP v2 and v0 and SSH
  (`internal/e2e/fetched_e2e_test.go`: rows per ref, tag as commit,
  up-to-date fetch not counted, anonymous by IP, repeat counted), Postgres
  `TestPG_FetchedCommits`.

**Notify by commit (spec §5.9, #4c).**
- `Reconciler.fetchers` works out who to tell per quarantine from
  `fetched_commits`: repo-wide → everyone on record; a ref with findings →
  whoever fetched a commit containing a finding's commit, through any ref
  (`git.IsAncestor`, once per distinct fetched commit; an object the mirror
  lacks counts as no); a ref without findings (manual block) → whoever
  fetched that ref. Anonymous rows tell nobody.
- People with access events of the repo but no fetched commits (fetches
  from before #4a-2) go into `Notice.MayHave` and get "you may have
  fetched" wording; `fetch_records = off` tells nobody as a fetcher.
- `NotificationPending` (both stores) is checked first, so the git calls
  run once per new quarantine, not on every sweep.
- Mail: "You fetched content of <repo> … that tulli has since quarantined:
  <refs>" (it may have come through another ref). The webhook's
  `recipient_count` counts both groups. The log notifier logs counts at
  `warn` and the names only at `debug`.
- Tests: `TestReconcile_NotifiesWhoGotTheCommit` on a real commit graph
  (secret on a branch, merged into main: the branch fetcher and the main
  fetcher after the merge are told, main before the merge and the branch
  before the secret are not; manual block by ref; repo-wide; may-have;
  anonymous; no rework once notified), mail wording, log notifier.

**Fetch lookup (spec §5.9, #4b-1).**
- `users.security_officer` (migration 00036; people only by CHECK; cleared
  when a person is deleted): `auth.Account.SecurityOfficer`, set by admins
  in `PUT /api/v1/users/{id}` (required field) and the users page
  (`POST /users/{id}/security-officer`), audited `user.security_officer`.
- `GET /api/v1/fetches` and `/fetches` (`internal/web/fetch_lookup.go`,
  `WithFetchLookup`): only with `fetch_records = investigate`; admins
  (bootstrap included) and security officers, never robots; `reason` 10–500
  characters and `user_id` or `repo_id` required (422 naming the field);
  `contains` needs `repo_id` and keeps fetches of a commit containing it
  (`git.IsAncestor`, once per distinct commit). Store: `LookupFetches`
  (`core.FetchQuery`), `core.FetchedCommit` gained `ID` and `RepoID`.
- Every request is audited `fetches.read` (reason in `event.reason`, filter
  in `tulli.fetches.filter`, never the data); the first page mails
  `fetch_read_notify` (new list setting) who, when, reason and filter. A
  failed mail is logged; the lookup goes on. The page posts its form, so
  the reason stays out of URLs; it shows up to 500 rows.
- `tullictl fetches <filter> <reason...>`, `tullictl fetches-purge`.
- Tests: `TestFetchLookup` (403 under notify, for viewers, robots and
  before the flag; 422s; by person; `contains` on a real graph; paging;
  audit; mail without results), `TestFetchLookup_Page`, `TestPG_FetchedCommits`.

**Own fetches and transparency (spec §5.9, #4b-2).**
- `GET /api/v1/account/fetches` and the "Your fetches" section on
  `/account` (`ownFetches`): the caller's own rows, never anyone else's,
  not audited, in every mode. The bootstrap admin (no account) gets an
  empty list; `lookUpFetches` refuses a query without person or repo, so a
  missing user id can never mean "everyone".
- The `fetchprivacy` partial (base.html) states, from the current
  settings, what tulli records, why, for how long and who may read it
  (number of `fetch_read_notify` addresses, not the addresses): on
  `/setup` and `/account`. `FetchLookup.Retention` feeds the days.
- `tullictl my-fetches`.
- Tests: `TestOwnFetches` (all three modes, no one else's rows, no audit,
  empty for the bootstrap admin, page text), `TestFetchPrivacy_SetupText`.

**Held-back refs notice (spec §5.9, #4).**
- `Gatekeeper.heldBackNotice` puts one line on `Admission.Notices` when
  refs of the repo are quarantined: `tulli: N refs of this repo are held
  back (quarantined): <public web URL>/repos/<id>` (without a web URL: "the
  repo's page in tulli lists why"). It counts the refs and names none (a
  ref's name may be the leak); staged updates (`refs/tulli/`) do not count.
- HTTP: added to the band-2 lines of `git.NoticeWriter` (protocol v2
  upload-pack with a pack only), after the sign-in window or anonymous
  warning. SSH: written to stderr before upload-pack, for everyone; git
  shows it without a `remote:` prefix.
- Tests: `TestAdmit_HeldBackNotice`, `TestE2E_HTTP_HeldBackNotice` (v2
  line, v0 untouched, no ref named), `TestE2E_SSH_HeldBackNotice`.

**Provider reads and lookups (spec §5.10, #50).**
- `GET /api/v1/robots/{id}/tokens/{tid}` (never the secret; a revoked token
  stays readable with `revoked_at`) and `GET /api/v1/robots/{id}/keys/{kid}`.
  Another account's id is 404.
- `GET /api/v1/repos?upstream_url=` (exact) and `GET /api/v1/users?email=`
  (case ignored), filtered before paging; no match is an empty list.
- Tests: `TestAPI_RobotTokenAndKeyByID`, `TestAPI_LookupFilters`.

**Managed objects (spec §5.10, #50).**
- Migration 00037 `managed_objects (kind, object_key, managed_by)`; store
  methods `ManagedBy`, `ManagedOfKind`, `SetManagedBy` (Mem and Postgres).
- `internal/web/managed.go`: kinds, `checkManagedBy`, `writeManaged` (stores
  a request's `managed_by`, fills the response), `markList`, `forgetManaged`
  (called by every delete and by a setting reset), the UI guard
  `unlessManaged` (403 "Managed by …", fails closed) and `release`.
- `managed_by` on users, robots, teams, repo rules, webhooks, OIDC
  providers, AI reviewers, AI waive rules, settings and waivers (also in the
  repo detail); accepted on create and `PUT` (omitted keeps it, `""`
  releases).
- Release: `POST /api/v1/managed/{kind}/{key}/release`, form route
  `POST /managed/{kind}/{key}/release` (back to `return`), `tullictl
  release`; audited as `managed.release` with kind, key, the tool and
  `event.reason`.
- Tests: `TestManaged_APIRoundTrip` (every kind), `TestManaged_BadValue`,
  `TestManaged_UIRefused` (all 27 guarded routes refused and nothing changed;
  token revoke still allowed; API writes), `TestManaged_Release`,
  `TestManaged_DeleteClears`, `TestPG_ManagedObjects`.
- UI (PR 3b): `page.Managed` (`managedMarks`, one read per kind per page)
  for templates: `$.Managed.By kind id` gives the label (partial
  `managedbadge`) and the `disabled` fieldsets and buttons;
  `$.Managed.Banner kind id` gives the "managed" partial (the notice and,
  for admins, the release form that returns to the page). On team, webhook,
  sign-in provider, AI reviewer, AI waive rule and robot pages, their list
  rows, the users list, settings and the repo page's waivers. Test:
  `TestManaged_UIShows`.
