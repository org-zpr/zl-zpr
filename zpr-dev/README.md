# `zpr-dev`

A small command-line tool that builds and tests the whole ZPR binary set from
one commit of this repository and the CoreDNS commit it pins. It shells out to
the installed `git`, builds in detached worktrees, and never touches the live
checkouts.

Specification: [`docs/specs/spec-003-build.md`](docs/specs/spec-003-build.md).

---

## Install

From the repository root:

```bash
cargo install --path zpr-dev
```

`zpr-dev build` also needs a clone of `zl-zpr-coredns`, by default beside this
repository:

```text
<parent>/
├── zl-zpr/              this repository; coredns.ref pins the CoreDNS commit
└── zl-zpr-coredns/      the CoreDNS checkout (override with --coredns)
```

---

## `zpr-dev build`

Build and test the whole ZPR binary set — `vs`, `vs-admin`, `vsapikey`,
`zpr-attr-server`, `zpt`, `zpr-dashboard`, `zplc`, `zpdump`, `ph`, `ph-cli`,
`coredns` — from one commit of this repository and the `zl-zpr-coredns` commit
named in that commit's `coredns.ref`.

```bash
zpr-dev build                                # HEAD, default tiers
zpr-dev build origin/main --test all         # last-fetched main, every tier
zpr-dev --dry-run build                      # resolve and print the plan only
zpr-dev build --clean                        # remove .zpr-build/ and prune worktrees
zpr-dev build --test all --exciting          # the same run as a live terminal dashboard
```

```text
zpr-dev [-v|--verbose] [-q|--quiet] [--dry-run] build [REF] [--coredns <path>]
        [--test <list>] [--build-dir <path>] [--keep] [--no-tarball]
        [--jobs <n>] [--note <text>]... [--clean] [--force] [--exciting]

REF                 commit of this repository to build: tag, branch, short or
                    full sha; default HEAD
--coredns <path>    the zl-zpr-coredns checkout; default
                    <repository root>/../zl-zpr-coredns
--test <list>       none | default | all | comma-separated from: unit, proof, netns, docker
--build-dir <path>  default <repository root>/.zpr-build/<first 12 chars of the sha>
--keep              keep worktrees after a successful run
--no-tarball        skip the dist tarball
--jobs <n>          concurrent netns scripts, on either route (default 4)
--note <text>       append this sentence to the build report's notes;
                    repeatable, e.g. why a tier was deliberately left out
--clean             remove the build directory (--build-dir, or the whole
                    <repository root>/.zpr-build tree) and prune worktree
                    registrations in both repositories, then exit
--force             remove a build directory left by a previous run
--exciting          live terminal dashboard; plain output when stdout is not
                    a terminal. After the run, any key leaves the dashboard
                    and the plain output in the scrollback
```

`--verbose`, `--quiet` and `--dry-run` are global, so they may appear before
or after `build`. `--dry-run` resolves both commits and prints the plan, and
creates nothing: no worktree, no directory, no fetch; with `--verbose` it also
prints the report a real run would write.

In order, a run:

1. resolves `REF` to a commit sha in the repository containing the current
   directory, and reads `coredns.ref` from **that commit's tree** — exactly one
   line of 40 lowercase hex characters — then checks the CoreDNS checkout
   has that commit. **Nothing is fetched**: fetch first if a ref or the
   CoreDNS commit is missing. Uncommitted changes are not built.
2. creates detached worktrees of both at those shas under
   `<build dir>/src/`, and builds them at the same time: `cargo build
   --release --workspace`, `ph` and `ph-cli` with the `release-ph` profile,
   and the Go dashboard in this repository; `make build` in CoreDNS. The
   eleven binaries are staged into `<build dir>/dist/`; logs go to
   `<build dir>/logs/`.
3. runs the selected test tiers against those exact binaries (`proof` checks
   the sources they were built from).
4. writes `dist/zpr-build-report.yaml`, which records both shas, the
   toolchain, binary digests and versions, and tier results — including
   recorded skips — and, on full success, the tarball
   `dist/zpr-build-<name>-linux-<arch>.tar.gz`. A run that proves the
   commit known-good (no tier skipped, every tier passed) also writes
   `dist/tag-message.txt`, the body of its `v*` tag message.

The report states what was *not* covered: `tests_requested` is the literal
`--test` value, `tests_skipped` names every tier that did not run and why
(left out of the selection, probe-skipped, or build failed), and `notes`
spells each shortcoming out in a sentence, with any `--note` text appended.
It is written even when a build step or tier fails. Running
`zpr-dev build <zl-zpr sha from the report>` rebuilds the same sources.

The tiers:

- `unit` runs the root `make test` in this repository's worktree (every
  crate's tests, plus the visa service's Go and script tests against policy
  fixtures compiled by the tree's own `zplc`) and `make test` in CoreDNS.
- `proof` checks the formal proofs listed in `PROOFS` (`src/build/tiers.rs`),
  today those of `visaservice/libeval` and `visaservice/vs` (their `verify.sh`). It
  needs Linux x86-64, `curl`, `unzip` and `rustup`. The first run downloads
  the pinned verifier and the Rust it runs on.
- `netns` runs the fourteen `core/integration-test/` scripts against `dist/`.
  It needs Linux, and either its host prerequisites — unprivileged user
  namespaces (`unshare -nr true` succeeds; on Ubuntu 24.04+ set
  `kernel.apparmor_restrict_unprivileged_userns=0` once), `valkey-server`,
  `python3` — or a reachable Docker daemon. It needs no sudo: each script runs
  in its own unprivileged user + network namespace (zipline#189). The host
  route wins whenever it can run; otherwise the same scripts run automatically
  as root inside the privileged container of `core/integration-test/`'s
  `make docker-test`. The report records `privilege: userns` or
  `privilege: container`, the latter with a coverage note naming the real
  host gap. Both routes run `--jobs N` scripts at once (default 4).
- `docker` stages `dist/` into the worktree's `demo/dns-demo/bin`, deploys
  the DNS demo, runs its test, and tears it down.

The live checkouts are never modified: sources come from `git worktree add
--detach`, and nothing fetches, switches branches, or writes inside a source
repository. A build directory left by a previous run is refused; `--force`
removes and recreates it. A build directory deleted *by hand* recovers on its
own: `worktree_add` prunes stale registrations first, so the next build
succeeds with no flag and no manual `git worktree prune` — prune only ever
drops registrations whose directory is already gone, so a live worktree is
never at risk. `--dry-run --clean` reports what `--clean` would remove without
touching it.

### Exit codes

```text
0   success
1   resolution failure (unknown REF, missing or malformed coredns.ref,
    CoreDNS commit missing locally), build failure, or test-tier failure
2   usage or configuration error
```

---

## Development

```bash
cargo fmt --check
cargo clippy -p zpr-dev --all-targets -- -D warnings
cargo test -p zpr-dev           # unit + integration; no network required
```

Integration tests build throwaway repositories with local `git init`, so they
need neither network access nor credentials.

```text
src/
├── main.rs        clap types, global options, dispatch, exit codes
├── git.rs         thin wrappers over the installed git binary
└── build/         the build command: resolution, recipes, test tiers, report
```

Dependencies are limited to `clap`, `serde`, `serde_yaml_ng`, `anyhow` and
`sha2`, plus `tempfile` for tests. No async runtime, HTTP client, `regex`, or
Git library.
