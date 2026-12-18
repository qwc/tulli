# Developing tulli

Tests, CI and code layout. For running tulli, see [running.md](running.md).

## Workflow

`main` is protected: nobody pushes to it directly. Every change goes through a
pull request:

1. Branch off `main` (`feat/…`, `fix/…`, `docs/…`, `ci/…`), one topic per branch,
   ideally one Forgejo issue per PR.
2. Commit in small, meaningful steps; put `Closes #N` in the PR description (or a
   commit message) so the issue closes on merge.
3. Open the PR against `main`. CI must be green before it can merge: the
   `CI / test` and `CI / image` checks are required.
4. Merge with **rebase**, the only merge style enabled. PR commits land on `main`
   as they are, with linear history and no merge commits. The branch is deleted
   after merging.

A push to `main` (that is, a merge) runs CI again and publishes the image via
`release.yml`.

## Tests

```sh
go test ./...            # unit + integration (real Postgres via embedded-postgres)
go test -race ./...      # with the race detector (single-flight is concurrency-critical)
go test -short ./...     # fast: skip Postgres and the real-GitHub e2e test
```

- **Unit:** pure logic, with fakes — `internal/git` (path resolution;
  single-flight/cache/retry/cancel via an injected clone fn; pkt-line + hideRefs
  against a real bare repo), `internal/core` (Admit, gate, fail-open-once
  enqueue), `internal/verdict` (blocking set + recompute), `internal/scan`
  (gitleaks/trivy parsing + worker pipeline via an injected runner, so the
  binaries aren't required), `internal/mirror` (reconcile + sweep),
  `internal/httpsrv`, `internal/sshsrv`, `internal/web`.
- **Integration (`internal/e2e`):** wires the real git/core/httpsrv stack behind
  an `httptest` server and runs real `git clone` — against a local `file://`
  upstream (deterministic) and, unless `-short`, a real GitHub clone.
- **Postgres (`internal/store/pg`):** boots one embedded-postgres for the
  package (`TestMain`, port 54330) and gives each test its own empty database
  (`startPG`), which `Open` migrates; the store's queries then run against a
  real PG. Starting the server is the slow part (about 27s under `-race`), so
  a new test costs well under a second. Needs a writable `$HOME` (download
  cache) and network access on the first run.

Dependencies are vendored (`vendor/`), so `go build` and `go test` work without
a writable module cache.

## CI/CD

Forgejo Actions workflows live in [`.forgejo/workflows/`](../.forgejo/workflows):

- **`ci.yml`** (push to main + every PR): `gofmt` gate, `go vet`, `go build`,
  and the full `go test -race ./...` with gitleaks installed and embedded-postgres
  running, so the secret-scan and real-PG tests run instead of being skipped. On
  PRs it also builds the image (no push) to check the Dockerfile.
- **`release.yml`** (push to main + `v*` tags) builds the container image for
  **amd64 and arm64** and pushes it to the Forgejo registry
  (`git.mmo.to/qwc-open/tulli`):
  - Each arch builds natively, amd64 on `ubuntu-latest` and arm64 on the
    `homelab` runner, and is pushed as `:<base>-amd64` / `:<base>-arm64`.
  - A final job joins them with regctl into **multi-arch** tags: `:latest` and
    `:main-<sha12>` on main, `:<version>` and `:latest` on a tag.
  - `docker pull` picks the right arch. `:main-<sha12>` is the immutable
    per-commit tag for rollback.
  - If either arch fails, the multi-arch tags are not moved.

Images are built with **kaniko** — the maintained
[osscontainertools fork](https://github.com/osscontainertools/kaniko), pinned by
digest. kaniko builds inside its own unprivileged container, so the runner needs
no Docker socket, no privileged mode and no user namespaces. The job runs in the
kaniko `-debug` image and fetches the exact commit through a git build context
(no `actions/checkout`). `runs-on: ubuntu-latest` must match a label your
Forgejo runner advertises.

## Layout

```
cmd/tulli         main; wiring (git doors + web + scan workers + reconciler)
cmd/tullictl      admin CLI (bearer token, talks to the JSON API)
internal/core     the "hallway": Gatekeeper (Admit/FinishAudit) + seams
internal/git      path resolve, lazy mirror (single-flight), http-backend handoff,
                  ERR pkt-line + hideRefs + ref containment (attribution)
internal/httpsrv  HTTP door onto the hallway
internal/sshsrv   SSH door onto the hallway (x/crypto/ssh)
internal/verdict  blocking-set rule + recompute (findings + overrides + blocks → verdict)
internal/scan     Scanner seam + gitleaks (fast lane) + trivy (deep lane) + async workers
internal/mirror   reconciler: DB verdicts → on-disk enforcement (event + sweep + boot)
internal/notify   notify seam: tells whoever pulled a repo that later got quarantined
internal/auth     identity: credential → user, pluggable provider seam
internal/web      JSON API + browser UI + RBAC — the single writer of human intents
internal/store    backends: Mem (test fake) + pg/ (Postgres, sqlc)
internal/e2e      end-to-end tests with real git
migrations/       embedded goose schema (design spec §9)
demo/, demo.sh    fixtures + scripted acceptance demo
spike/stage0      throwaway proof of the CGI handoff (kept for reference)
```

## Design documents

- [prototype-spec-v2.md](prototype-spec-v2.md) — the working design (read §0
  first); [prototype-spec.md](prototype-spec.md) is the superseded v1.
- [IMPLEMENTATION.md](IMPLEMENTATION.md) — build order and per-stage decisions
  (§5 is the stage log).
- [WRAPUP.md](WRAPUP.md) — prototype wrap-up: what's built, what's open.
