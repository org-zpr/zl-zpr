# `zpr-dev`

A small command-line tool that builds, gates, and tests the whole ZPR binary
set from a build-set manifest. It shells out to the installed `git`, builds in
detached worktrees, and never touches the live checkouts.

Specification: [`docs/specs/spec-003-build.md`](docs/specs/spec-003-build.md).
Install and bootstrap ordering: [`../README.md`](../README.md).

---

## Install

```bash
cargo install --path ~/src/zl_zpr/zl-zpr-dev-context/zpr-dev
```

Clone `zl-zpr-dev-context` *into* the workspace first — the tool ships inside
it. See the root README for the full sequence.

---

## Workspace layout

```text
~/src/zl_zpr/                    workspace root — a plain directory, not a repository
├── zl-zpr-dev-context/          the context checkout
│   ├── build-sets/           committed build-set manifests (see `zpr-dev build`)
│   └── workspace.yaml        the repository manifest
├── zl-zpr-core/
└── ...
```

Paths resolve in this order, first match wins:

| Setting | Order |
|---|---|
| workspace | `--workspace <path>` → `$ZPR_WORKSPACE` → `~/src/zl_zpr` |
| context | `--context <path>` → `<workspace>/zl-zpr-dev-context` |

---

## Global options

```text
--workspace <path>    Override the workspace directory
--context <path>      Override the zl-zpr-dev-context checkout
-v, --verbose         Show additional detail
-q, --quiet           Suppress progress output (results are still printed)
--dry-run             Show intended changes without modifying anything
--force               Remove a build directory left by a previous run
-h, --help
-V, --version
```

All of them are global, so they may appear before or after the subcommand.

`--dry-run` suppresses every mutation: no worktree, no directory, no fetch.

### Exit codes

```text
0   success (warnings permitted)
1   gate, build, or test failure
2   command or configuration error
```

---

## `zpr-dev build`

Build, gate, and test the whole ZPR binary set — `vs`, `vs-admin`, `vsapikey`,
`zpr-attr-server`, `zpt`, `zpr-dashboard`, `zplc`, `zpdump`, `ph`, `ph-cli`,
`coredns` — from a
**build set**: a manifest naming a tag, branch, or commit per binary-producing
repository. Specification: [`docs/specs/spec-003-build.md`](docs/specs/spec-003-build.md);
working knowledge, including how to cut and reproduce a set: `docs/BUILD.md`,
"Compatible build sets".

```bash
zpr-dev build                                # newest set in build-sets/
zpr-dev build --manifest build-sets/2026-09-21.yaml
zpr-dev build --tip --test all               # tip of every default branch
zpr-dev build --tip --gates-only             # just the gates, read-only, seconds
```

```text
--manifest <path>   build set to build; default: newest file in build-sets/
--tip               ignore every ref; use origin/<default_branch> everywhere
--test <list>       none | default | all | comma-separated from: unit, netns, docker
--repo <name>       build only this repository and its prerequisites
--build-dir <path>  default <workspace>/.zpr-build/<name>
--keep              keep worktrees after a successful run
--gates-only        run only the compatibility gates against the live checkouts
--allow-pin-drift   gate 1 disagreements warn instead of failing
--no-tarball        skip the dist tarball
--jobs <n>          concurrent netns scripts, on either route (default 4)
--note <text>       append this sentence to the emitted manifest's notes;
                    repeatable, e.g. why a tier was deliberately left out
--clean             remove the build directory (--build-dir, or the whole
                    <workspace>/.zpr-build tree) and clear its worktree
                    registrations, then exit; resolves and fetches nothing
```

Input manifests live in `<context>/build-sets/`, one YAML file per set;
`--manifest` defaults to the newest by file name (set names are dates). In
order, a run: resolves every ref to a commit sha against the local checkouts
(**no fetch** — fetch each checkout first); runs the three
compatibility gates (shared-dep pin agreement, freshness, `zplc`↔`vs` version)
and stops before compiling anything if a gate errors; builds each repository
in a detached worktree, staging binaries into `dist/`; runs the selected test
tiers against those exact binaries; and writes `dist/zpr-set-<name>.yaml`, an
emitted manifest that pins every sha and records pins, versions, toolchain,
binary digests, and tier results — including recorded skips. The manifest
also states what was *not* covered: `tests_requested` is the literal `--test`
value, `tests_skipped` names every tier that did not run and why (left out of
the selection, probe-skipped, or build failed), and `notes` spells each
shortcoming out in a sentence, with any `--note` text appended. Re-running with
`--manifest dist/zpr-set-<name>.yaml` (or a copy committed under
`build-sets/`) rebuilds the same set.

The live checkouts are never modified: sources come from `git worktree add
--detach`, and nothing fetches, switches branches, or writes inside a source
repository. A build directory left by a previous run is refused; `--force`
removes and recreates it. A build directory deleted *by hand* recovers on its
own: `worktree_add` prunes stale registrations first, so the next build
succeeds with no flag and no manual `git worktree prune` — prune only ever
drops registrations whose directory is already gone, so a live worktree is
never at risk. To clean up without building, `zpr-dev build --clean` removes
the build directory (`--build-dir`, or the whole `<workspace>/.zpr-build`
tree) and prunes every workspace repository's registrations, resolving and
fetching nothing; `--dry-run --clean` reports what would go without touching
it. Exit codes follow the usual contract, with `1` covering gate, build, and
test failures.

The `netns` tier needs Linux, and either its host prerequisites —
unprivileged user namespaces (`unshare -nr true` succeeds; on Ubuntu 24.04+
set `kernel.apparmor_restrict_unprivileged_userns=0` once), `valkey-server`,
`python3` — or a reachable Docker daemon. It needs no sudo: each script runs
in its own unprivileged user + network namespace (zipline#189). The host
route wins whenever it can run; otherwise the same scripts run automatically
as root inside the privileged container of
`zl-zpr-core/integration-test/`'s `make docker-test`. The emitted manifest
records `privilege: userns` or `privilege: container`, the latter with a
coverage note naming the real host gap — no flag needed. Both routes run
`--jobs N` scripts at once (default 4).

---

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                     # unit + integration; no network required
```

Integration tests build a throwaway workspace from local `git init --bare`
origins addressed by `file://` URL, so they need neither network access nor
credentials.

```text
src/
├── main.rs        clap types, global options, dispatch, exit codes
├── config.rs      manifest types and loading; workspace/context resolution
├── git.rs         thin wrappers over the installed git binary
└── build/         the build command: build sets, gates, recipes, test tiers
```

Dependencies are limited to `clap`, `serde`, `serde_yaml_ng`, `anyhow`,
`toml` and `sha2`, plus `tempfile` for tests. No async runtime, HTTP client,
`regex`, or Git library.
