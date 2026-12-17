# tulli

[![CI](https://git.mmo.to/qwc-open/tulli/actions/workflows/ci.yml/badge.svg)](https://git.mmo.to/qwc-open/tulli/actions?workflow=ci.yml)

**A customs house for the open-source code your builds pull from the internet.**
(`tulli` is Finnish for *customs*.)

<details>
<summary>How do I say "tulli"?</summary>

In IPA: **/ˈtulːi/**

- **ˈ** (the *stress mark*, a small raised vertical line): stress the
  syllable after it, so **TUL**-li.
- **u**: a short "u", as in English *put* or *full*. It is not the long
  "oo" of *tool*.
- **lː** (the *length mark*, a colon made of two small triangles): hold
  the "l" a moment longer. Finnish says double letters twice as long.
- **i**: a short "ee", as in *see* but clipped.

Without the symbols: say **TULL-lee**. It sounds like English *fully*
with a "t" in place of the "f" and the "l" held a little longer. It
does not sound like *tool-ee*.

</details>

tulli is a git proxy that sits between your builds and public upstream repos.
It **mirrors** what you fetch, **keeps scanning** it, and **quarantines**
repositories, branches or tags that turn bad. It then tells everyone who
already pulled them.

## Why

Modern builds such as Yocto, Zephyr or any large monorepo pull **hundreds to
thousands of external git repositories**. Most organisations protect themselves
with a one-time approval: someone looks at a dependency once, signs it off, and
it gets pulled from then on.

That doesn't hold up:

- **It doesn't scale.** Nobody can review thousands of repos by hand, let alone
  every new tag.
- **Repositories rot after approval.** Repos aren't born malicious. A leaked
  credential, a hijacked maintainer account or a poisoned release tag shows up
  *later*, long after the sign-off.
- **Nobody knows who is affected.** When something turns bad, the question is
  "which teams and builds already pulled it?" With direct internet fetches,
  nobody can answer that.

## What tulli does

tulli becomes the single point that external code passes through, and checks it
**continuously**, not just once:

- **Transparent.** Developers and builds keep their URLs. A one-line
  `git config url.insteadOf` (or Yocto `PREMIRRORS`) routes fetches through
  tulli. There's no manifest to edit, no registration step and no network
  interception.
- **Mirror on first use.** The first fetch of a repo makes tulli mirror it
  automatically. Later fetches are served locally, which also makes them
  faster.
- **Continuous scanning in two lanes.** A *fast lane* (gitleaks) looks for
  leaked secrets across history. A *deep lane* (Trivy) builds an SBOM and
  matches it against known CVEs.
- **Quarantine at the right granularity.** tulli can block a whole repo, or just
  one branch or tag: "`main` is fine, `v1.2.3` is not."
- **Humans decide what machines can't.** Secret findings block automatically.
  CVEs go to a **triage queue** where reviewers accept, dismiss or quarantine
  them. Every block and every waiver is recorded with who did it and why.
- **Notify who's affected.** Every fetch is attributed to a user (SSH key or
  token). When something gets quarantined, tulli knows exactly who already
  pulled it.

## How it works

```mermaid
flowchart LR
    subgraph clients["Your side"]
        direction TB
        dev["Developers"]
        build["CI / Yocto / Zephyr builds"]
    end

    subgraph tulli["tulli - the customs house"]
        direction TB
        gate{"Gate:<br/>verdict for<br/>this repo / ref?"}
        mirror[("Local mirrors<br/>bare git")]
        scan["Scanners<br/>gitleaks: secrets<br/>Trivy: SBOM + CVEs"]
        verdicts[("Verdicts<br/>findings, blocks, waivers,<br/>audit trail")]
        review["Reviewers<br/>web UI / tullictl"]
    end

    subgraph internet["The internet"]
        upstream[("Upstream FOSS<br/>github.com, gitlab.com, ...")]
    end

    dev -- "git clone / fetch<br/>HTTP or SSH" --> gate
    build -- "url.insteadOf /<br/>PREMIRRORS" --> gate
    gate -- "clean: serve" --> mirror
    gate -. "quarantined:<br/>refuse repo / hide ref" .-> dev
    mirror -- "fetches on first use" --> upstream
    mirror -- "new refs" --> scan
    scan -- "findings" --> verdicts
    review -- "triage, block, waive" --> verdicts
    verdicts -- "enforced on every fetch" --> gate
    verdicts -. "notify everyone<br/>who already pulled it" .-> build
```

tulli runs its own git server, so a quarantine is **one check at the top of the
fetch path**. It doesn't depend on a flag in some other tool. A blocked repo is
refused with a clear message (`remote: tulli: repo QUARANTINED — …`). A blocked
ref is simply withheld while the rest of the repo still clones.

### Fail open once, then quarantine retroactively

Blocking every first fetch until a scan finishes would make tulli the thing
everyone routes around. Serving everything forever would make it pointless.
tulli does neither:

```mermaid
sequenceDiagram
    actor Dev as Developer / build
    participant T as tulli
    participant U as Upstream
    participant S as Scanners
    actor R as Reviewer

    Dev->>T: git clone .../repos/github.com/acme/lib
    T->>U: mirror (first fetch only)
    T-->>Dev: served right away (fail open, once)
    T-)S: scan every ref (async)
    S--)T: HIGH: secret on tag v1.2.3
    T->>T: quarantine ref v1.2.3
    T-->>Dev: notify: "you pulled acme/lib, v1.2.3 is quarantined"
    Dev->>T: git fetch
    T-->>Dev: main still served, v1.2.3 withheld
    R->>T: review: waive the finding (with a reason) or keep the block
```

The same loop runs for CVEs, with one difference: the deep lane never blocks on
its own. A CVE match opens a **triage** item, and a reviewer decides whether it
warrants a quarantine.

## Quick start

You need `git` and `docker` (with compose).

```sh
docker compose up -d --build

# fetch something through tulli
git clone http://localhost:8080/repos/github.com/octocat/Hello-World

# or make it transparent for all of github.com
git config --global \
  url."http://localhost:8080/repos/github.com/".insteadOf "https://github.com/"
```

Then open the web UI at <http://localhost:8081> and sign in with the bootstrap
token `demo-admin`. To watch a quarantine happen, clone a repo with known leaked
(revoked) keys:

```sh
git clone http://localhost:8080/repos/github.com/trufflesecurity/test_keys
```

`./demo.sh` runs a scripted, offline walk through the whole secret-quarantine
loop. Configuration, native builds, SSH and running behind a corporate
TLS-inspecting proxy are covered in **[docs/running.md](docs/running.md)**.

## Status

tulli is a **working prototype**: a single read-only Go binary (clone and fetch
only, never push) serving git over HTTP and SSH, with Postgres for state.

**Built:**
- **Mirroring and quarantine:** transparent lazy mirroring · repo- and
  ref-level quarantine · staged upstream refresh: new commits are scanned and
  held back for a cooldown (72 h by default) before they are served, and a
  moved release tag waits for a human.
- **Scanning and review:** gitleaks fast lane with fail-open-once (upstream
  cannot hide a secret with `gitleaks:allow`) · Trivy SBOM/CVE deep lane ·
  one triage queue for secrets, CVEs and held tags, grouped by repo, with
  filters and bulk decisions · placeholders and docs/example/test paths
  rated down so they don't drown real leaks · optional AI pre-review of
  secret findings (Claude or any OpenAI-compatible API): it suggests, a
  human decides, unless an admin turns on narrow auto-waive rules · manual
  blocks and waivers with full provenance.
- **Accounts and sign-in:** local accounts with passwords, LDAP (with group
  sync), OIDC / OAuth2 sign-in (Entra ID, Google, GitHub, Forgejo) with a
  sign-in window that retires stale accounts, TOTP two-factor sign-in with an
  optional policy · SSH keys and scoped tokens (a fetch-only `git` scope per
  machine) · roles (viewer / reviewer / admin) · robot users for CI, whose
  tokens must expire and can be rotated with a grace period · teams and
  repo rules that scope review decisions to the repos a team owns, with
  membership from LDAP or OIDC groups.
- **Telling people:** mail to whoever fetched a quarantined repo and to the
  team that owns it · webhooks to Matrix, ntfy, Microsoft Teams or signed
  JSON · a structured audit log (ECS), also as a webhook feed.
- **Running it:** runtime settings an admin changes in the UI or API without a
  restart · an admin overview that flags what needs attention · a `/setup`
  page with copy-paste git configuration · web UI, JSON API and the
  `tullictl` CLI · Docker image (amd64 and arm64), compose stack, CI.

**Next:** hardening for production use (#7), a versioned `/api/v1` with an
OpenAPI description (#50), then a Terraform / OpenTofu provider, then
ref-level pull attribution (#4).
See the [issue tracker](https://git.mmo.to/qwc-open/tulli/issues).

## Documentation

| Document | What's in it |
|---|---|
| [docs/running.md](docs/running.md) | Build, configure, docker compose, live demo repos, corporate proxies |
| [docs/development.md](docs/development.md) | Tests, CI/CD, code layout |
| [docs/prototype-spec-v2.md](docs/prototype-spec-v2.md) | The design: theses, architecture, data model (read §0 first) |
| [docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md) | Build plan and per-stage decisions |
| [docs/WRAPUP.md](docs/WRAPUP.md) | Prototype wrap-up: what's in, what's open |

## License

[GNU AGPL-3.0](LICENSE). tulli is a network service, so the AGPL's §13 keeps
improvements shared: if you run a modified version and let users reach it over
the network, you must offer them the source. Just *using* tulli puts no
obligation on you.
