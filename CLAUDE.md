# Working on tulli

Notes for coding agents (and people) working in this repo. Start with
`docs/IMPLEMENTATION.md` (what is built and where), `docs/prototype-spec-v2.md`
(the design) and `docs/development.md`.

## How changes land

- `main` is protected. Every change is a pull request on
  `git.mmo.to/qwc-open/tulli` with green CI; rebase-merge only.
- One topic per PR. An agent opens PRs and never merges them; the maintainer
  merges.
- Stacked PRs: once the base merges, `git rebase origin/main` (git drops the
  duplicate commits) and force-push.
- Design first: discuss a non-trivial change, capture the decision in the spec,
  then implement. Security properties get tests that fail when the property
  breaks.
- `.mcp.json` is gitignored and holds a Forgejo token. Never commit it.

## Build and test

- Dependencies are vendored (`vendor/`); `go build ./...` and `go test ./...`
  need no module download. After changing dependencies run `go mod vendor` and
  commit `vendor/`.
- Fast: `go test -short ./...` (skips the Postgres and network tests).
  Full: `go test -race ./...`. The Postgres tests use embedded-postgres, which
  caches a PG binary under `$HOME/.embedded-postgres-go` (set `HOME` to a
  writable directory if yours is not).
- SQL: queries in `internal/store/pg/query.sql`, schema in `migrations/`;
  regenerate with
  `go run github.com/sqlc-dev/sqlc/cmd/sqlc@latest generate`.
- `gofmt` and `go vet` must be clean; CI checks both.

## Keep tulli configurable as code (#50)

A Terraform / OpenTofu provider is planned for a later stage (Ansible only if
it is worth it). It is not being built yet, but no change may make it harder:

- New configuration is an addressable object with a stable ID and full API
  CRUD: create, read by ID, update in place, delete (404 once gone). A one-way
  action is not enough.
- Settings people will change at runtime go through the stored settings layer
  (env value = start value, stored value wins) and get an API, not env only.
- Endpoints are idempotent and return what they accept. Only secrets are
  write-only, and secrets stay in env vars or files.
- No feature is reachable only through the web UI.
- The JSON API is `/api/v1` (spec §5.8): problem+json errors, lists as
  `{"items": [...], "next_cursor": ...}`, `PUT` replaces in full. A new
  endpoint follows those conventions and goes into
  `internal/web/openapi.yaml`; tests fail when a route is missing there or a
  response does not match it. A validation error names its field
  (`internal/fielderr`).

Mention this in a PR when its design touches it.
