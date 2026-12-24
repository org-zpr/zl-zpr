# SPEC-003: `zpr-dev build` — build and test one commit

Status: implemented. Built as compatible build sets across the separate
repositories (B1–B6, umbrella `org-zpr/zl-zipline#57`, complete 2026-09-21);
the netns container fallback followed (`zipline#90`); reduced to one
repository plus CoreDNS when the repositories were merged
(`org-zpr/zl-zipline#311`)
Date: 2026-09-17, revised 2026-12-01
Parent spec: `spec-000-parent.md`
Design rationale: §9

`zpr-dev build` builds the whole ZPR binary set — `vs`, `vs-admin`, `vsapikey`,
`zpt`, `zpr-dashboard`, `zpr-attr-server`, `zplc`, `zpdump`, `ph`, `ph-cli`,
`coredns` — from one commit of this repository and the `zl-zpr-coredns` commit
that commit pins in `coredns.ref` (§2). It builds both in detached worktrees
(§4), runs the test tiers (§5) against those exact binaries, and writes a
build report that records what was built and what was tested (§3).

This document is the auditable description of the feature. The
security-relevant parts are the CoreDNS pin (§2.2), which accepts only a full
commit sha, and the check that the staged `ph` is not a security-testing build
(§5): their wording is what a reviewer checks the code against.

---

## 1. Scope

### 1.1 In scope (this spec)

- Ref resolution: the requested commit of this repository and the CoreDNS
  commit it pins, each resolved to a 40-character sha against the local
  checkouts, with no fetch (§2).
- The **build report** schema (§3).
- Worktrees, recipes and `dist/` staging (§4).
- Test tiers and their environment contract (§5).
- The CLI surface and exit codes (§6).

### 1.2 Implementation status

Implemented as specified. The history of the multi-repository version (build
sets, compatibility gates, the B1–B6 stages) is summarized in §9.1.

### 1.3 Out of scope (recorded, not scheduled; see §9.9)

No container build; no CI wiring; no `target/` reuse across builds; no
signing or publishing; no fetch.

---

## 2. Inputs

A build has exactly two inputs: a commit of this repository, `zl-zpr`, and a
commit of `zl-zpr-coredns`. The first is chosen on the command line; the
second is pinned by the first.

### 2.1 The `zl-zpr` commit

- The repository is the one containing the current directory
  (`git rev-parse --show-toplevel`); its top level is the **repository root**
  used below.
- `REF` is resolved to a full 40-character commit sha with
  `git rev-parse --verify <REF>^{commit}`. A tag, a branch, a short sha and a
  full sha all resolve; an annotated tag resolves to the commit it points at.
  `REF` defaults to `HEAD`.
- The build is of the **committed** tree at that sha. Uncommitted changes in
  the working tree are not built, because the sources come from a worktree at
  the sha (§4).
- **No fetch, ever.** Resolution runs against whatever the local repository
  already has; `zpr-dev` treats a fetch as a mutation, and `--dry-run` must
  not perform one. A tag pushed but never fetched therefore fails as an
  unknown ref. An unknown ref is an error naming the ref (exit 1).

### 2.2 The CoreDNS commit: `coredns.ref`

`coredns.ref`, at the repository root, holds the `zl-zpr-coredns` commit this
tree is known to work with. It changes by ordinary pull request.

- It is read from the **resolved commit's tree**, not from the working tree,
  so building an older commit builds the CoreDNS that commit pinned.
- It must be exactly one line of 40 lowercase hexadecimal characters, with an
  optional trailing newline. The committed bytes are judged as they are,
  never trimmed. Anything else — a short sha, a branch or tag name, two
  lines, a trailing blank line, leading spaces, an empty file, uppercase
  hex — is an error naming the file. A missing file is an error naming it. Only a full sha is accepted
  because a branch or tag can move and a short sha can become ambiguous: the
  pin must name one commit, forever.
- The sha is resolved in the CoreDNS checkout given by `--coredns`, default
  `<repository root>/../zl-zpr-coredns`. That checkout must already contain
  the commit; `zpr-dev` does not fetch it. A commit missing from the checkout
  is an error naming the sha and the checkout (exit 1). The sha must name a
  commit object: an annotated tag's object id is refused even though it
  peels to a commit, because the report records the pin as the CoreDNS
  commit built.

`demo/dns-demo/Makefile`'s `coredns` target uses the same file and the same
rules: it checks the raw `coredns.ref` and that it names a commit object,
and builds CoreDNS in a detached
worktree of `COREDNS_DIR` (default `../zl-zpr-coredns`) at that commit. The
worktree is a fresh `mktemp -d` directory under `target/` per run, so
concurrent runs never share one, and is removed however the build ends.

### 2.3 Build name and build directory

- The build's **name** is the first 12 characters of the resolved `zl-zpr`
  sha. It names the build directory and the tarball, and is recorded in the
  report.
- The **build directory** is `<repository root>/.zpr-build/<name>`
  (`.zpr-build/` is in `.gitignore`); `--build-dir` overrides it. `dist/`,
  `logs/` and `src/` live inside it.
- An existing build directory is refused. `--force` removes it first, and
  prunes stale worktree registrations in both source repositories.
- The **timing history** is `<repository root>/.zpr-build/timings.yaml`
  (whatever `--build-dir` says). Every real build (not `--dry-run`, not
  `--clean`) rewrites it after the run with how long each passed phase and
  passed step took, how many unit-test results the unit tier reported and
  how many crates the build compiled; failed and skipped work keeps the
  previous run's value. It is local machine state for estimating the next
  run's remaining time, not part of the report. Of two builds of one
  checkout, the one that finishes last writes the file. Reading it never fails a
  build: a missing, unreadable or malformed file is no history, and a file
  that cannot be written is a `warning:` on stderr, not a failure.

---

## 3. The build report

Written to `dist/zpr-build-report.yaml`:

```yaml
version: 1
name: 0123456789ab             # first 12 characters of the zl-zpr sha

repositories:                  # 40-character shas, always
  zl-zpr:         0123456789abcdef0123456789abcdef01234567
  zl-zpr-coredns: 39d49be4c019bbfd9bf535af171dbab0b3aa3d45

resolved:                      # diagnostics
  built_at: 2026-12-01T19:24:40Z
  requested_ref: HEAD          # REF as given on the command line
  host: { os: linux, arch: x86_64 }
  toolchains:                  # per repository, run where that repository built
    zl-zpr: { rustc: "rustc 1.1xx.y ...", cargo: "cargo 1.1xx.y ...",
              capnp: "Cap'n Proto version 1.0.2", go: "go version go1.2x.y linux/amd64" }
    zl-zpr-coredns: { go: "go version go1.2x.y linux/amd64" }
  binaries:                    # one entry per staged binary
    - { name: ph, sha256: "...", bytes: 18234512, from: zl-zpr,
        version: "ph 0.8.0 (v0.2.0-33-g522971a6)" }   # first --version line, raw
    - { name: zpr-dashboard, sha256: "...", bytes: 9433351, from: zl-zpr }  # not asked
  tests_requested: unit,netns  # the literal --test value; "default" when absent
  tests_skipped:               # every known tier that did not execute, and why
    docker: "not selected (--test unit,netns)"
    proof: "not selected (--test unit,netns)"
  notes:                       # the shortcomings, in plain words; read this first
    - "netns integration tests ran in a privileged Docker container, not on the host (host route unavailable: missing: unprivileged user namespaces (unshare -nr failed; on Ubuntu 24.04+ set kernel.apparmor_restrict_unprivileged_userns=0))"
    - "formal proofs did NOT run: not selected (--test unit,netns)"
    - "docker end-to-end tests did NOT run: not selected (--test unit,netns)"
    - "docker tier run by hand on the operator workstation"   # from --note
  tiers:
    unit:  { status: passed, repos: { zl-zpr: passed, zl-zpr-coredns: passed } }
    netns: { status: passed, privilege: container, repos: {...} }  # privilege: userns | container (§5)
```

`host:` holds the os and arch of the machine that built. `toolchains:` holds,
per repository, the version line of each tool found. Normative behavior:

- **The `zl-zpr` sha alone reproduces the inputs.** `zpr-dev build <sha>`
  resolves the same two shas, because the CoreDNS sha is read from that
  commit's `coredns.ref`. The report is a run artefact: `zpr-dev` never reads
  one back, and it is not committed.
- The report is written **whenever resolution succeeded** (§2), even if a
  build step or a test tier fails, with the failure recorded in `tiers:`. The
  most interesting build to reproduce is the one that broke.
- `version` per binary is the first line its `--version` printed, stored
  raw: the `git describe` suffix in it answers "what am I running". Only
  the eight binaries that stamp one (`utils/build-info`: `ph`, `ph-cli`,
  `vs`, `vs-admin`, `vsapikey`, `zpt`, `zplc`, `zpdump`) are asked, from an explicit list in the
  recipe table; any other binary might start a server instead of printing
  a version. A binary not asked, or one that did not answer, has no
  `version`.
- `sha256` per binary is for *comparison*, not a reproducibility claim.
  Reproducible **inputs** are guaranteed — same sources, same `Cargo.lock`;
  byte-identical binaries are not, because cargo output varies with toolchain
  and path. The `toolchains:` block records the toolchain that produced them.
- **Each tool is asked where the build ran it** (zl-zipline#346). A
  toolchain pin is resolved from the working directory
  (`rust-toolchain.toml`, a `go.mod` `go` or `toolchain` line), so a tool
  asked in the invoking directory can name a toolchain that built nothing.
  The recipe table lists each repository's tools and their
  worktree-relative directories: `rustc`, `cargo` and `capnp` at the
  `zl-zpr` root, Go in `visaservice/zpr-dashboard` for `zl-zpr` and in
  `work/coredns` (where its Makefile runs `go build`) for CoreDNS. A tool
  not installed, or a directory a failed build never made, is absent, not an
  error.
- **Coverage is stated, never inferred** (zipline#87). `tests_requested`
  always records the literal `--test` value (`default` when the flag was
  absent). `tests_skipped` names every tier of §5 that did not execute, with
  the reason: `not selected (--test <value>)` for a tier the selection left
  out, the probe's reason for a `skipped` tier (the same text as
  `tiers.<name>.reason`), or `not run: build failed`. `notes` lists each
  shortcoming as a sentence a person can act on — one per `tests_skipped`
  entry (or the single `no tests ran (--test none)`), one per failed tier,
  one when the netns tier ran through the container fallback (the generated
  coverage note of §5) — followed by the operator's `--note` text verbatim.
  Both `tests_skipped` and `notes` are omitted when empty, so their absence
  means a clean, full run. A report from `--test unit` alone therefore says,
  in its own words, that the proof and integration tiers never ran.

The **tag message** `dist/tag-message.txt` is the body of the annotated
`v*` tag that marks the commit known-good (`docs/BUILD.md`, "Versions and
tags"), rendered from the report in the same run. It is written **only**
when the run proves the commit: the build succeeded, no tier was skipped
(`tests_skipped` is empty, so every tier was selected and ran), and every
tier `passed`. Any other run writes no file and prints one line,
`no tag message: <the first note>` (or `build failed`). An absent file
means the commit is not proven. The message holds both shas, the
`zpr-dev build <sha> --test <value>` command with the time and toolchain
(one `go` version when both repositories agree, else each named with its
repository),
one line per tier, the versions, the binary set and the notes; the title
line and what changed are the operator's (§9.7).

The **tarball** `dist/zpr-build-<name>-linux-<arch>.tar.gz` holds everything
in `dist/`, the report included. It is written only when every build step and
every selected tier succeeded, and never with `--no-tarball`.

---

## 4. Worktrees, recipes and `dist/`

Sources come from `git worktree add --detach` at the resolved shas:
`<build dir>/src/zl-zpr` and `<build dir>/src/zl-zpr-coredns`. The live
checkouts are never modified: no branch switch, no checkout, no fetch, no
build inside them. Dropping a dangling worktree registration is not a
modification in this sense: `worktree_add` runs `git worktree prune` on the
source repository first (zipline#71), so a build directory deleted by hand —
which strands a registration in both source repositories — recovers on its
own with no flag and no manual `git worktree prune`. Prune is scoped by git's
own definition: it drops only registrations whose directory is already gone,
so a live worktree, including one a developer created themselves, is never at
risk.

| # | Worktree | Command(s), in order | Staged into `dist/` |
|---|---|---|---|
| 1 | `zl-zpr` | `cargo build --release --workspace`; `cargo build -p ph -p ph-cli --profile release-ph`; `make -C visaservice/zpr-dashboard build` | `zplc`, `zpdump`, `vs`, `vs-admin`, `vsapikey`, `zpt`, `zpr-attr-server` from `target/release/`; `ph`, `ph-cli` from `target/release-ph/`; `zpr-dashboard` from `visaservice/zpr-dashboard/bin/` |
| 2 | `zl-zpr-coredns` | `make build` (Go) | `coredns` from `bin/coredns` |

- **The two recipes run at the same time** (width 2, zipline#144). This is
  safe because neither consumes the other's output during the build: the
  consumers of `dist/` (the test tiers) run after both recipes have
  completed, the worktrees are disjoint, and staging writes distinct file
  names into `dist/`. Within a recipe, commands run in order and the first
  failure ends the recipe.
- **A failure fails the build.** The other recipe runs to completion so its
  logs are whole, the reported failure is the first in table order however
  the two finished, and no tier runs: each is recorded as
  `not run: build failed` (§3). A half-built set must not look built.
- `ph` and `ph-cli` ship with the `release-ph` profile (`panic=abort`), the
  only crates that do; the rest of the workspace is a release build. `ph` is
  therefore compiled twice, once by each `cargo build`, which is accepted.
- After staging, `dist/` is verified to hold exactly the eleven executables
  above: a missing or an extra file fails the build.
- The repository's own build files stay authoritative; recipes here are thin
  wrappers. No build input is ever rewritten: no `[patch]`, no path
  dependency, no `Cargo.lock` edit.
- Per-step output goes to `<build dir>/logs/`, one file per step, written as
  it arrives, with stdout and stderr interleaved in arrival order; the last 40
  lines are echoed on failure. A step whose program cannot be started has no
  log, and fails with only its error.
- Worktrees are removed after a successful run unless `--keep` is given.
  Deliberately retained worktrees remain until something — `--force`,
  `--clean`, or a person — removes them.

---

## 5. Test tiers

| Tier | What runs | Prerequisites | Default |
|---|---|---|---|
| `unit` | the root `make test` in the `zl-zpr` worktree; `make test` in the CoreDNS worktree | none beyond the build | runs |
| `proof` | the listed proof scripts (`PROOFS`) in the `zl-zpr` worktree | Linux x86-64, `curl`, `unzip`, `rustup` | runs; skipped with the reason when the probe fails |
| `netns` | the listed `core/integration-test/` scripts (`NETNS_SCRIPTS`) against `dist/` | Linux, and either (unprivileged user namespaces — `unshare -nr true` succeeds — `valkey-server`, `python3`, nftables NAT in a user namespace) or a reachable Docker daemon | runs; skipped with the reason when the probe fails |
| `docker` | `demo/dns-demo` deploy, `test-dns.sh`, `docker compose down -v` | `docker`, `docker compose` | runs; skipped with the reason when the probe fails |

- **Default** is the selection with no `--test` flag, or `--test default`:
  every implemented tier (`IMPLEMENTED` in `tiers.rs`), none of them
  explicit. A tier that was asked for explicitly — named in a `--test` list
  or covered by `--test all` — and cannot run is an error (exit 1); a
  default-selected tier that cannot run is reported `skipped` with the
  probe's failure text as the reason. An explicit tier that cannot run is
  refused before anything is built, and the report is still written, the
  tier recorded `skipped` with the refusal's text (`--test <tier> was
  requested but cannot run: <probe reason>`). So the report's `tiers:` block, not the
  exit status, is the record of coverage. A skipped test is always visible in
  the output **and** in the report — a green run must never overstate
  coverage.
- `unit` in the `zl-zpr` worktree runs every crate's tests
  (`cargo test --workspace`), then the visa service's Go and script tests,
  with its policy fixtures compiled into a scratch copy by the tree's own
  `zplc`. That compile is the dynamic check that the compiler and the visa
  service agree on a policy format; the static one is the visa service's
  `compiler_version_satisfies_policy_minimum` test (§9.1).
- `proof` checks the formal proofs of the sources, not the binaries in
  `dist/`. Each script runs from the worktree's root and is recorded under its
  component's name (`tiers.proof.repos`), with its log in
  `logs/<component>-verify.log`; a failure does not stop the others. The list
  is guarded against drift: planning the tier fails when the commit has a
  `verify.sh` that is not in `PROOFS`, and a listed script the commit lacks
  fails its run (§9.8).
- `netns` binaries come from `dist/` via `PH_BIN` / `VS_BIN` /
  `VS_ADMIN_BIN` / `VALKEY_SERVER_BIN`; nothing is copied into
  `integration-test/`. The script list is explicit, not globbed, and it is
  guarded against drift (zipline#103): planning the tier fails when the
  worktree carries a top-level `core/integration-test/*-test.sh` that is
  neither in the run list (`NETNS_SCRIPTS`) nor deliberately excluded with a
  reason (`NETNS_EXCLUDED`). Only the top level is judged — `lib/` and
  `unused_or_outdated/` are invisible, matching the Makefile's own
  `$(wildcard *-test.sh)`. Every listed script is required: one the
  worktree lacks is still planned, so its run fails the tier rather than
  the tier quietly shrinking. The list is eighteen scripts:
  `oidc-file-interplay-test.sh`, `fake-idp-smoke-test.sh`,
  `a2a-pubkey-test.sh` and `attr-query-test.sh` (#234 rewrote the first
  three onto Zodes under the same names); `zode-link-test.sh`
  (zl-zipline#250); `zode-join-test.sh`, `zode-line-test.sh`,
  `zode-reroute-test.sh` and `zode-wrong-ca-test.sh` (zl-zipline#254);
  `zode-login-test.sh` (zl-zipline#233); `zode-rejoin-test.sh`
  (zl-zipline#271); #234's ports of the deleted adapter-docked scripts,
  `zode-ping-test.sh`, `zode-oidc-test.sh` and `zode-policy-reauth-test.sh`;
  `zode-relay-restart-test.sh` (zl-zipline#276); `zode-nat-test.sh`
  (zl-zipline#332); `zode-samenat-test.sh` (zl-zipline#343); and
  `zode-visa-role-test.sh` (zl-zipline#384).
- The netns tier selects its route **host → container → skip**
  (zipline#92/#93/#192). The host route wins whenever its own prerequisites
  — unprivileged user namespaces (the probe is `unshare -nr true`; on Ubuntu
  24.04+ AppArmor blocks them until
  `kernel.apparmor_restrict_unprivileged_userns=0`), `valkey-server`,
  `python3`, and nftables NAT in a user namespace (§9.6) — all hold. The
  scripts need no sudo: each re-execs itself under `unshare -nr` and runs
  as that namespace's mapped root
  (zipline#189). Otherwise, when a Docker daemon is reachable (`docker info`
  succeeds), the same scripts run as root inside the privileged container of
  `core/integration-test/`'s `make docker-test`, one `make` invocation per
  script with `WORKSPACE=<build dir>`. Either route runs up to four scripts
  at once (`--jobs N` overrides the width on both). When neither route
  works, the tier skips — or errors when explicitly requested — with a
  reason naming both routes' gaps; a blocked user namespace is reported with
  the sysctl fix. The report records how the tier was privileged:
  `privilege: userns` on the host, `privilege: container` in the fallback,
  which also adds a generated coverage note quoting the host route's real
  failure — `netns integration tests ran in a privileged Docker container,
  not on the host (host route unavailable: <reason>)` — so a green report
  never implies the tests ran on the host.
- `a2a-pubkey-test.sh` needs a `ph` built with `enable-security-testing`;
  the tier builds it in the `zl-zpr` worktree, at `target/debug/ph`, and
  that binary must never be staged into `dist/`. After the tiers, the build
  checks the staged `ph`: it confirms that `ph --help` lists `zode`, and
  fails when `ph zode --help` advertises
  `--security-testing-mangle-forwarded-pings`. It fails closed: a `ph` that
  does not list `zode`, or a `--help` that exits non-zero, is not clean
  (§9.4).
- The `docker` tier stages `dist/` into `<zl-zpr worktree>/demo/dns-demo/bin`,
  so the DNS test exercises the build's own binaries, deploys, runs
  `test-dns.sh`, and always runs `docker compose down -v`, pass or fail.

---

## 6. CLI surface

```text
zpr-dev [-v|--verbose] [-q|--quiet] [--dry-run] build [REF] [--coredns <path>]
        [--test <list>] [--build-dir <path>] [--keep] [--no-tarball]
        [--jobs <n>] [--note <text>]... [--clean] [--force] [--exciting]

REF                 commit of this repository to build: tag, branch, short or
                    full sha; default HEAD (§2.1)
--coredns <path>    the zl-zpr-coredns checkout; default
                    <repository root>/../zl-zpr-coredns (§2.2)
--test <list>       none | default | unit | netns | docker | all (comma-separated)
--build-dir <path>  default <repository root>/.zpr-build/<name> (§2.3)
--keep              keep worktrees after a successful run
--no-tarball        skip the dist tarball
--jobs <n>          concurrent netns scripts, on either route (default 4; §5)
--note <text>       append this sentence to the report's notes (§3);
                    repeatable, recorded verbatim after the generated notes
                    (zipline#87)
--clean             remove the build directory and clear its worktree
                    registrations, then exit (zipline#71)
--force             remove an existing build directory before building
--exciting          live terminal dashboard; plain output when stdout is not
                    a terminal
```

`--exciting` shows the run as a full-screen dashboard (§9.5): one cell per
unit-test result, a tile per netns script, an elapsed clock and, from the
timing history (§2.3), an estimate of the time remaining. It changes
nothing else: what is built and tested, the report and the exit code are
those of a plain run. When the run ends the terminal bell rings and the
final screen stays up until a key is pressed; then the terminal is
restored and everything a plain run would have printed — every message and
failure tail, ending with the report path — is printed to the scrollback.
Ctrl-C restores the terminal, prints the output so far and interrupts the
whole process group, as Ctrl-C does in a plain run; SIGINT, SIGTERM or
SIGHUP sent from outside does the same. With stdout not a
terminal, `--exciting` prints `warning: --exciting needs a terminal on
stdout; showing plain output` to stderr and the run is plain. Errors
printed before the run starts (an unresolvable ref, a refused tier) print
plainly before the dashboard takes the terminal.

`--clean` is a mode, not a modifier: it conflicts with `REF`, `--test`,
`--keep`, `--no-tarball`, `--jobs`, `--note` and `--force` (usage error,
exit 2). `--build-dir` stays allowed — it scopes the clean to that directory;
without it the whole `<repository root>/.zpr-build` tree goes, and with it
the timing history (§2.3). After removing
the directory, `git worktree prune` runs in this repository and in the
CoreDNS checkout, which is what catches registrations whose directories a
person already deleted. `--clean` resolves no refs, reads no `coredns.ref`
and fetches nothing — it must work on a checkout too broken to resolve a
build. It never runs `worktree remove --force` on a path the tool did not
create; the registration side is cleared only by prune, whose blast radius
is limited to already-missing directories by git's own definition. Cleaning
an already-clean repository is a success (exit 0), not an error.

### 6.1 Global options and exit codes

`--verbose`, `--quiet` and `--dry-run` are global and may appear before or
after `build`. `--exciting` conflicts with `--clean`, `--quiet` and
`--dry-run`, in either position (usage error, exit 2). Exit codes:

```text
0   success
1   resolution failure (unknown REF, missing or malformed coredns.ref,
    CoreDNS commit missing locally), build failure, or test-tier failure
    (including an explicitly requested tier that cannot run)
2   usage or configuration error
```

### 6.2 `--dry-run`

Resolves both shas (§2) and prints the plan: the resolved refs, naming
exactly `zl-zpr` and `zl-zpr-coredns`; the planned tier list with
prerequisite probe results; and the target `dist/` path. It creates nothing
— no worktree, no directory, no log file — and performs **no `git fetch`**:
`zpr-dev`'s rule that a fetch is already a mutation applies. Probes that are
themselves read-only (`unshare -nr true`, `docker` on `PATH`) may run;
anything else is reported as "would probe". With `--verbose` it also prints
the report a real run would write.

`--dry-run --clean` follows the same contract: it prints the clean report —
what would be removed and which repositories would be pruned — and removes
nothing; the build directory still exists afterwards (zipline#71).

---

## 7. Testing

Tests live beside the code in `src/build/` and in the crate's integration
tests:

- **`coredns.ref` parsing**: one line of 40 lowercase hex characters is
  accepted with or without a trailing newline; a 7-character sha, `main`,
  two lines, an empty string and uppercase hex are rejected; a committed pin
  with a trailing blank line or leading spaces is rejected; a missing file
  fails with a message naming its path; a pin naming an annotated tag
  object is rejected.
- **Ref resolution**: a tag, a branch, a short sha and a full sha resolve to
  the same 40-character sha; an unknown ref errors naming the ref; a CoreDNS
  commit missing from the checkout errors.
- **`--dry-run`**: the plan names `zl-zpr` and `zl-zpr-coredns` and nothing
  else, and creates nothing — the repository tree is byte-identical before
  and after; an unresolvable ref exits 1.
- **`dist/` verification**: the expected binary list is exactly the eleven
  executables of §4.
- Recipe and tier tests (staging, route selection, the script-list drift
  guard, the `ph` check, coverage notes) live beside the code they test.
- **Versions and the tag message**: exactly the eight `build-info` binaries
  are marked for `--version`, and only they are run; a proven run renders
  the expected message; a failed tier, a skipped tier, a failed build and a
  run that did not select every tier render none; `write_report` writes the
  file for a proven run and otherwise prints why not.
- **Progress and `--exciting`**: the command runner (the log grows while
  the child runs, both streams reach it, stdin is null, a failing step's
  error names the step and the log); the plain listener (each event prints
  today's line, the 40-line failure tail); the shared output parser
  (libtest, Go and script markers, garbage lines ignored); the timing
  history (round trip, missing or malformed files are no history, failed
  work keeps the old value, a plain run writes it); the dashboard state (a
  skipped tier is never passed, failure counts, ETA with and without
  history, grid growth); rendering on ratatui's `TestBackend` at every
  supported size and below it (each part drops at its height, failures stay
  named); the run loop (key mapping, a worker that panics or drops its
  listener without `Done` is a failed run whose output is still printed and
  whose panic is resumed); the CLI conflicts; and, in the integration
  tests, `--exciting` with stdout piped warning and printing plainly.

## 8. Dependencies

`clap`, `serde`, `serde_yaml_ng`, `anyhow` and `sha2` (binary digests, §3),
plus `tempfile` for tests — each recorded in `Cargo.toml` with the reason it
is there. No `cargo-metadata`, no `git2`, no async runtime.

One exception to "no terminal crates": `ratatui` draws the `--exciting`
dashboard (§9.5), which needs layout, resize handling and a reliable
terminal restore. Only its re-exported `crossterm` is used, never a direct
`crossterm` dependency, and both were already in the workspace
`Cargo.lock` (through `core/libnode2`), so the workspace gains no crates.

A second, for the same dashboard: `signal-hook` turns SIGINT, SIGTERM and
SIGHUP sent from outside into the dashboard's Ctrl-C abort (§9.5), since
neither a `Drop` nor a panic hook runs when a signal takes its default
action. It too was already in `Cargo.lock` (through `crossterm`), and it
spares a direct `libc` dependency.

---

## 9. Design decisions

Rationale carried over from the completed master plans, which were retired
once shipped. Full plan text is in git history:

- `git show 30d3e972^:docs/plans/2026-09-17-build-sets.md` — umbrella
  [zipline#57](https://github.com/org-zpr/zl-zipline/issues/57)
- `git show 30d3e972^:docs/plans/2026-09-23-netns-docker-fallback.md` —
  umbrella [zipline#90](https://github.com/org-zpr/zl-zipline/issues/90)

### 9.1 One repository: no build sets, no gates

**Why build sets existed.** While the compiler, visa service, core, demo and
CoreDNS lived in separate repositories, nothing said "these binaries go
together", and what made a set compatible was invisible at build time: cargo
pins (not checkouts) decided what compiled, the visa service hardcodes a
near-exact compiler version, and the tests that would catch a bad set needed
foreign binaries staged by hand. A build set was a committed YAML file naming
a ref per repository, and three gates ran before compiling: shared-dependency
pin agreement across every `Cargo.toml` (later every `Cargo.lock`), tag
freshness, and the compiler/visa-service version rule.
([zipline#57](https://github.com/org-zpr/zl-zipline/issues/57))

**Why they are gone.** The compiler, visa service, core, demo and the
development context are now one repository with one Cargo workspace and one
`Cargo.lock`: there is nothing left to cross-check, and one commit sha says
which sources go together. The one outside input, CoreDNS, is pinned by
`coredns.ref` in that commit, so a `zl-zpr` sha fixes both inputs. Build-set
files, `workspace.yaml`, the `--manifest`, `--tip`, `--gates-only`,
`--allow-pin-drift` and `--repo` flags, the global `--workspace`/`--context`
flags, `ZPR_WORKSPACE`, and the gates were deleted rather than kept unused.
The emitted `zpr-set-<name>.yaml` manifest became the build report (§3),
without its `pins`, `allow_pin_drift`, `versions` and `built_from` fields.
Old build sets are reproducible only with the `zpr-dev` of the archived
`zl-zpr-dev-context` repository.
([org-zpr/zl-zipline#311](https://github.com/org-zpr/zl-zipline/issues/311))

**The compiler-version gate became a unit test.** Gate 3 parsed
`POLICY_MIN_COMPILER_*` from the visa service and the compiler's
`[package] version`, because the two could come from different commits. In
one repository they cannot, so the static check is the visa service test
`compiler_version_satisfies_policy_minimum`, which applies
`libeval::pio::check_version`'s rule (major equal, minor equal, patch greater
or equal) to the compiler's `Cargo.toml`. The dynamic check stays in the
`unit` tier: the visa service's policy fixtures are compiled by the tree's own
`zplc` (§5). ([zipline#59](https://github.com/org-zpr/zl-zipline/issues/59))

**No separate `vs-int` tier.** The visa service's tests, run by the root
`make test`, already include its integration tests; a separate tier would
reimplement that sequencing and drift from it.
([zipline#61](https://github.com/org-zpr/zl-zipline/issues/61))

**Release for `dist/`, debug for `make test`, compiled twice.** Rather than
force one profile, `dist/` is release (what demos and tarballs use) and the
netns scripts are pointed at it via `PH_BIN`/`VS_BIN`; the double compile is
the price of not reimplementing the repository's own test targets.
([zipline#60](https://github.com/org-zpr/zl-zipline/issues/60))

**Reproducible inputs, not reproducible binaries.** The report guarantees
the same sources; `sha256` per binary is for comparison only, since cargo
output varies with toolchain and path. The report is written whenever
resolution succeeds, even on a later failure, because the most interesting
build to reproduce is the one that broke.
([zipline#60](https://github.com/org-zpr/zl-zipline/issues/60))

### 9.2 netns container fallback

**Automatic fallback, no flag.** Host route runnable → host; otherwise a
reachable Docker daemon → container; otherwise skip or error as before. The
fallback covers any host-route miss (user namespaces, `valkey-server`,
`python3`, nftables NAT), not only the privilege one.
([zipline#92](https://github.com/org-zpr/zl-zipline/issues/92))

**`zpr-dev` drives `core/integration-test/`'s Makefile; it never owns
`docker run`.** One `make docker-test TEST=<script> WORKSPACE=<build dir>`
per script keeps the report's per-script breakdown and `zpr-dev`'s explicit
script list; the Makefile's run-all target would collapse the per-script
results into one and use its own glob. `WORKSPACE` is overridden from the
`make` command line, which beats the Makefile's `:=` — the first draft
wrongly scheduled a `?=` change in the core Makefile (zipline#91, withdrawn);
`:=` is better anyway, since an exported `WORKSPACE` in the operator's shell
cannot leak into the mount.
([zipline#93](https://github.com/org-zpr/zl-zipline/issues/93))

**Container-route scripts run four at a time.** Each `make docker-test` is
its own `docker run`, with a private network namespace, `/run/netns`,
`/tmp` and valkey, and the scripts write their scratch files to `mktemp -d`
rather than the bind-mounted build directory, so container runs are
independent. Most of a script's time is spent in fixed `sleep`s, so the tier
takes roughly as long as its slowest script instead of the sum of all of
them. Prep builds (a2a's security-testing `ph`) all run first, serially, so a
cargo build does not compete with running tests. Four is a default, not a
limit: those fixed `sleep`s make heavy CPU contention a flake risk, so
`--jobs` (zipline#144) changes it per run. The host route was serial here,
because its scripts shared fixed `/run/netns` names; it is parallel too
since zipline#192 (§9.3).

**`VALKEY_SERVER_BIN` is removed from the child environment, not merely
omitted.** The Makefile forwards it into the container, where a host path
would not exist, and the child inherits the operator's environment; so the
plan removes it explicitly (`env_remove`).
([zipline#93](https://github.com/org-zpr/zl-zipline/issues/93))

**Provenance is `privilege: container`, and it quotes the real reason.**
The coverage note and the stdout header carry the host route's actual
failure text, because a fixed "user namespaces blocked" would record false
provenance when the miss was `valkey-server`. (The field was `sudo:` with
values `nopasswd | primed | container` until zipline#192 renamed it.)
([zipline#93](https://github.com/org-zpr/zl-zipline/issues/93))

**A selected-but-unrunnable route is refused when the tier is planned,
never at run time.** Skipped outcomes do not fail a build, so a run-time
skip would let an explicitly requested tier exit 0 without running.
([zipline#92](https://github.com/org-zpr/zl-zipline/issues/92))

### 9.3 Unprivileged netns tier

Umbrella [zipline#189](https://github.com/org-zpr/zl-zipline/issues/189):
the integration scripts moved off `sudo ip netns` (#190, #191) and this
tool's route selection followed (#192). No master plan was written; the
issues carry the full text.

**Why `unshare -nr`.** Each script re-execs itself in an unprivileged user +
network namespace where it is mapped root, so every `ip`/`tc`/`tuntap` call
works without sudo. Test namespaces are anonymous, each pinned by a `sleep
infinity` holder and entered with `nsenter`. Four things follow: agents run
the tier without credentials; a crashed run cannot leak namespaces into
`/run/netns`, because they die with their holders; namespace names are
private per run, so host runs go in parallel; and `common_funcs.sh` stayed
close to upstream `main` (`ed071e4`, `bcfe2fa`), which took the same
approach. ([zipline#189](https://github.com/org-zpr/zl-zipline/issues/189))

**`ph` runs as the namespace's mapped root, not as the invoking user.**
Under `unshare -nr` there is no `SUDO_UID`, so ph's control-socket owner
resolution (`socket_owner.rs`, zipline#39) finds no owner and leaves the
socket as created, with a startup warning. The scripts pass
`--control-path` explicitly and `ph-cli -p` runs in the same namespace, so
that is harmless. The harness unsets `SUDO_*`/`PKEXEC_UID` before
re-exec: a script started via sudo would otherwise make ph chown the socket
to a uid unmapped in the namespace, and the bind would fail. Operator
decision on the umbrella, 2026-10-13.
([zipline#190](https://github.com/org-zpr/zl-zipline/issues/190),
[zipline#191](https://github.com/org-zpr/zl-zipline/issues/191))

**zipline keeps `/24` substrate addressing; upstream uses peer addressing.**
A `peer` address on a veth is a `/32`, the kernel does not answer ARP for
it on an ARP-capable device, so neighbour entries stay INCOMPLETE and no
link came up (no adapter docked). TUN devices are NOARP, so
`tun0` kept peer addressing. This was the one deliberate divergence of the
adapter-era `create_network` from `main`; since zl-zipline#234,
`lib/zode_funcs.sh` gives its veths `/24` addresses for the same reason.
([zipline#190](https://github.com/org-zpr/zl-zipline/issues/190))

**`pkill`/`pgrep` are scoped to the run's own user namespace.** Concurrent
runs share the invoking user's real uid and the host PID namespace, and use
the same relative socket names and patterns, so a bare `pkill -f` or
`ph_pid_for_socket`'s `pgrep` would hit another run's process.
`pkill_own`/`pgrep_own` add `--ns $$ --nslist user`.
([zipline#191](https://github.com/org-zpr/zl-zipline/issues/191))

**`remote-node-host-env.sh` stays root-based.** Its namespaces must be
reachable from a real remote Windows or macOS node, so their veths end in
the host's network namespace (the container runs `--network host`) and the
host NATs for them. An unprivileged user namespace has no `CAP_NET_ADMIN`
over the host's network namespace. It is a manual tool, not part of this
tier. ([zipline#191](https://github.com/org-zpr/zl-zipline/issues/191))

**The routes' worktree floors are gone.** Until zl-zipline#311 each route
checked the built worktree once it existed: the host route required
`pkill_own` in `common_funcs.sh` (zipline#191), the container route a
`FORWARD_ENV` Makefile (zipline#93), so an old core pinned by a build set
fell back or skipped instead of running sudo-based scripts four at once
(found in review of zl-zpr-dev-context#65). `zpr-dev build` now builds only
commits of this repository that carry `coredns.ref`, and every such commit
already has both, so the floors could no longer trigger and were deleted.
([zipline#192](https://github.com/org-zpr/zl-zipline/issues/192))

**`--prompt-for-sudo` is retired, and the route probe is `unshare -nr
true`.** Nothing in the tier uses sudo any more, so the prompt, the
credential refresher and the `nopasswd`/`primed` provenances (zipline#70)
had nothing left to serve; the flag is now a usage error. A blocked probe
still falls back to the container, and the skip reason names the AppArmor
sysctl. ([zipline#192](https://github.com/org-zpr/zl-zipline/issues/192))

### 9.4 `ph zode` only (zl-zipline#234)

**One script list served both core branches until zl-zipline#237.** Before
the Zodes work merged, the pinned core kept `ph node`, `ph adapter` and the
adapter-docked scripts, while `feature/zodes` deleted them and added their
Zode ports, so for a while each core ran only the optional scripts it
carried. Once #237 merged `feature/zodes`, no core had the adapter-docked
scripts, and every build recorded seven permanent skips. The follow-up to an
operator decision of 2026-11-20 removed them and the optional list: every listed script is now
required, and a core missing one fails the tier instead of recording a skip
that hides lost coverage.
([zl-zipline#234](https://github.com/org-zpr/zl-zipline/issues/234))

**The `dist/` `ph` check fails closed.** It ran `ph node --help`, ignored
the exit status and grepped for the mangle flag. Once `ph node` is gone that
command fails with clap's "unrecognized subcommand", the flag is absent,
and the check passed whatever `ph` was staged. Now it requires `zode` in
the `Commands:` section of `ph --help` and reads `ph zode --help`; a `ph`
that does not list `zode`, or any `--help` that exits non-zero, is not
clean, and the error says why: a check that cannot run must not report a
pass. For a while it also accepted `node`, a dev-tool concession to cores
from before the Zodes merge (operator decision, 2026-11-18); that was dropped once
no buildable commit had `ph node`, and a `ph` that lists only `node` is now
refused.
([zl-zipline#234](https://github.com/org-zpr/zl-zipline/issues/234),
[zl-zipline#295](https://github.com/org-zpr/zl-zipline/issues/295))

**dns-demo runs Zodes (zl-zipline#235).** Once `ph node` and `ph adapter`
were gone, the `docker` tier could not pass on a Zodes core: `dns-demo`
launched both. It was ported (zl-zpr-demo#10) to a relay Zode that hosts the
visa service, plus web, client and dns endpoint Zodes, with `test-dns.sh`'s
eight sections kept. The tier needed no `zpr-dev` change: it stages `dist/`
into `dns-demo/bin/` and runs the demo's own deploy and test scripts,
whatever they launch. The first Zodes build green on `unit`, `netns`
(fourteen scripts) and `docker` dates from 2026-11-19.
([zl-zipline#235](https://github.com/org-zpr/zl-zipline/issues/235))

### 9.5 Live dashboard (`--exciting`)

**Events and listeners.** The build reports progress as events (phases,
steps, each output line, the messages a person reads, and a final `Done`)
to a listener instead of printing. The plain output is one listener
(`PlainListener`), and it is the only code that prints a run's progress; the
dashboard is another, and the timing recorder a third. Two alternatives
were rejected: tailing the log files guesses state from file names and
still needs every print silenced, which is most of the event work anyway;
a wrapper process parsing a child `zpr-dev build` still needs streaming and
adds a cross-process text contract. A consequence of streaming is that a
step's log interleaves stdout and stderr in arrival order (§4).

**The run loop.** The build runs on a worker thread; the dashboard folds
its events into a pure state (all interpretation is unit tested there)
and draws about 20 frames a second. Child processes get a null stdin, so
none can read the terminal while it is in raw mode. In raw mode Ctrl-C
arrives as a key, not a signal, so the dashboard restores the terminal and
then sends SIGINT to its own process group — every child the build started
— which ends the run as Ctrl-C does in a plain run. SIGINT, SIGTERM and
SIGHUP from outside (another shell, a supervisor, a closed terminal) would
otherwise kill the process with the terminal still in raw mode, so while
the dashboard is up they only set a flag, read each frame as the same
abort; once the terminal is restored they take their default action
again. A hung-up terminal can leave the dashboard stuck in its input read,
so if it has not ended the run two seconds after the signal, a watchdog
thread interrupts the process group as Ctrl-C does, without the restore
and the replay. The terminal is
restored on every exit path; while the dashboard is up, panic messages are
held back and printed after the restore, so they are neither drawn over nor
lost, and the panic is resumed. A worker that panics or ends without
`Done` is a failed run.

**The `ratatui` exception.** See §8.

**The timing history** (`timings.yaml`, §2.3) is local machine state, not
part of the report. It holds only the last run's good values, so one bad
run cannot erase a good estimate; plain runs write it too, so the first
`--exciting` run after plain ones already has an estimate; `--clean`
without `--build-dir` removes it with the rest of `.zpr-build/`, which is
accepted. No history means no estimate, never a guessed one.

**Shrink to fit.** The full layout needs about 80×38 with every tier
selected; a larger terminal gives the room to the activity graph. As the
terminal gets shorter, parts drop away in this order: the activity graph
(with the "now" panel), the running scripts' live lines, the key hints, and
then the netns tiles compact to one line. The top bar (clock, ETA, failure
count), the phase gauges, every skipped tier's reason, the unit grid and
the name of every failed test and script always stay; a long reason or
name wraps over several rows rather than being cut. Below 80×20 only an
"enlarge the terminal" line shows, and the build carries on. A skipped
tier's gauge reads "skipped", with its full reason in a strip below the
gauges, and a passing run with a skipped tier is never "ALL GREEN"
(§5: a green run must never overstate coverage). Nor is a passing run
that did not select every tier: it names what ran instead ("build passed,
no tests run" for `--test none`, "passed: build, unit" for a subset).

### 9.6 nftables NAT probe (zl-zipline#332)

**`zode-nat-test.sh` and `zode-samenat-test.sh` need NAT inside the user
namespace, so the host route probes for it.** The scripts put two Zodes
behind `nft` NAT namespaces (ZBOLT, `docs/ZBOLT.md`). The probe,
`Probes::nft_nat`, runs `unshare -nr nft '<ruleset>'` with what the scripts'
rules use: a masquerade with `fully-random` and a `ct state` match
(`zode-samenat-test.sh`'s forward drop needs nothing more). It is asked only when
`unshare -nr true` passed, and a failure is reported only then, since without
user namespaces it could not run and that gap is already named. A failure is
one more host-route gap (`MISSING_NFT_NAT`), worded with the remedy:
install nftables, and load `nf_nat`, `nf_conntrack`, `nft_chain_nat`,
`nft_masq` and `nft_ct` when the kernel does not load them on demand. Like the
other gaps it selects the container, whose image installs `nftables`, or
skips, or fails an explicit request. The container shares the host's
kernel, so it supplies the `nft` binary but not a missing module; still, a
failed probe on the host cannot be told apart from a broken or old host
`nft`, which the container would replace. So the container stays a route
on any probe failure. If the kernel is the gap, the run fails in the
container at the script's own check, with the remedy, after the build: the
accepted cost of never skipping a tier that could have run. (A review pass
had the selector refuse the container when `nft` was installed and the
probe failed; review of the PR reversed it for this reason.) The probe exists because a user namespace may not load a
module itself; on the kernel the script was written on, the nf_tables
expression modules were loaded on demand for it, so the probe passes there
without any setup. Because it can load a module, the probe is not
read-only: a dry run leaves it out and plans the host route with
`(nftables NAT: would probe)` (§6.2). The two read-only facts it depends
on are still used: without user namespaces, or without `nft` on `PATH`, the
probe cannot pass, and a dry run reports that gap as a real run would. The script checks again for runs outside `zpr-dev`: if
its rules do not load it stops at once with the same remedy, rather than
running every check against Zodes that are not behind NATs. CI's
integration job loads the modules with `modprobe` before every script.
([zl-zipline#332](https://github.com/org-zpr/zl-zipline/issues/332))

### 9.7 The tag message (zl-zipline#328)

**`zpr-dev build` writes the tag message; no command reads a report
back.** The build records each binary's version in the report and writes
`dist/tag-message.txt` (§3), rendered from the in-memory report in the
same run. A separate command that read the report back was the
alternative: it would need `Deserialize`, a compatibility story for old
reports, and a sha256 re-check of `dist/`, none of which is needed when the
message is written from the same digests in the same run. Retyping the
message by hand is how a tag ends up claiming a tier that did not run. The
file is written only for a proven run, so "no file" is the refusal; there
is no `--allow-partial` escape.

Details: the message names the commit by sha, never by the requested ref
(`HEAD` means nothing in a tag). Its version lines drop the program's own
name (`zplc` prints itself as `zpc`). Every binary that stamps
`utils/build-info` is asked for its version, eight in all, including
`zpdump` (compiler crate) and `vsapikey` (`vs` crate). The notes, which
include any `--note` text, go into the message verbatim, so the operator
reads the file before tagging: a tag is public. The report's `version`
field is optional and additive, so the report stays `version: 1`. Not
checked: that the `git describe` suffix names the built sha. The binaries
are built in a clean worktree at that sha, so the check would only test
`build-info`; add it if a mismatched stamp ever shows up.
([zl-zipline#328](https://github.com/org-zpr/zl-zipline/issues/328))

### 9.8 The proof tier

**The formal proofs are a tier of their own, in the default selection**
(operator request, 2026-12-24). Before, only CI and a run by hand checked
them, so `zpr-dev build` could write a tag message for a commit whose proofs
did not hold. A consequence: the proofs need Linux x86-64, so only such a host
can prove a commit known-good. They are not part of `unit`, because
`make test` must keep working on hosts that cannot run the verifier.

**An explicit list, one script per component.** The proofs of other components
will follow, possibly with other verifiers. The tier therefore knows only a
name and a script; the verifier, its version and what counts as success belong
to the script. Running every `verify.sh` found was the alternative, but then a
deleted or renamed script would shrink the coverage in silence. If a later
verifier needs other programs than those of `PROOF_TOOLS`, add them there.

### 9.9 Deferred

Recorded, not scheduled; none has an open issue.

- **`--fetch`.** Opt-in fetch before ref resolution is cheap; making it the
  default would break `zpr-dev`'s rule that a fetch is a mutation.
- **`--in-container` builds.** `dist/` is host-built, so a host glibc newer
  than the container image's can break the `docker` tier and the netns
  container route. Workaround: `make docker-image BASE_IMAGE=ubuntu:<host
  release>` in `core/integration-test/` before the build. No `BASE_IMAGE`
  knob in `zpr-dev` until someone hits it.
- **`--netns-runner host|docker|auto`**, to force the container on a host
  whose user namespaces work.
- **Reusing `target/` across builds** (a shared `CARGO_TARGET_DIR`), the
  first thing to try if the cold build becomes the bottleneck.
- **Narrowing `--privileged`** to a capability set — belongs to
  `core/integration-test/Makefile`.
