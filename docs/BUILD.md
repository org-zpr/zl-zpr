# Building and Testing ZPR

How to build, test and check this repository, what CI runs, and how
`zpr-dev build` turns one commit into a tested binary set.

Each component's own `README.md` and `Makefile` are authoritative for that
component; when they disagree with this document, they are correct and this
file needs updating. See [`LAYOUT.md`](LAYOUT.md) for what each directory
contains.

---

## Prerequisites

| Tool | Why | Needed by |
|---|---|---|
| Rust via [rustup](https://rustup.rs/); rustup installs the version `rust-toolchain.toml` names on first use | Edition 2024 | the whole workspace |
| `make` | drives the builds | the root and each component |
| `build-essential` / Xcode CLI tools | C toolchain for native crates | the whole workspace |
| `pkg-config`, `libssl-dev` | the `openssl` crate | `visaservice/`, `compiler/` |
| `capnproto` (the `capnp` binary) | compiles the Cap'n Proto schemas | `common/`, `core/`, `compiler/` |
| `libpcap-dev` | packet capture in `ph-cli` | `core/adapter/cli` |
| Go | the `zpr-dashboard` CLI | `visaservice/` |
| Valkey or Redis | required by `vs` **at runtime** | running a ZPRnet, `core/` integration tests |
| `nftables` (the `nft` binary), and NAT and conntrack in the kernel | the NATs of `zode-nat-test.sh` and `zode-samenat-test.sh` | `core/` integration tests |
| `openssl` CLI | generating keys and certificates | running a ZPRnet |
| `plantuml` | architecture diagrams | `core/` (`make diagrams`) |
| Docker | reproducible build env, RFC PDFs, the DNS demo | optional |

Debian/Ubuntu:

```bash
sudo apt install build-essential make pkg-config libssl-dev capnproto \
                 libpcap-dev golang valkey jq nftables
```

macOS:

```bash
brew install make pkg-config openssl capnp go valkey jq
```

The canonical prerequisite list is the dev-env image in
`dev-tools/docker/dev-env/Dockerfile` — if a build needs something new, it
is added there.

Windows (building `ph`/`ph-cli` natively, `x86_64-pc-windows-msvc`): Visual
Studio Build Tools with the "Desktop development with C++" workload (MSVC +
Windows SDK + CMake), Rust via rustup, NASM (`choco install -y nasm`, for
`aws-lc-rs`), and Cap'n Proto (`choco install -y capnproto`). `ph-cli` builds
with `--no-default-features` there (no libpcap). Details and the runtime
`wintun.dll` requirement: `core/docs/SETUP.md`, "Windows". To
cross-check from Linux without a Windows box:
`cargo xwin check -p ph --target x86_64-pc-windows-msvc` and
`cargo xwin check -p ph-cli --no-default-features --target x86_64-pc-windows-msvc`
(two invocations: `ph-cli` must drop its default `pcap` feature, but `ph`
needs its defaults — a workspace-wide `--no-default-features` strips `ph`'s
mandatory `rcu-*` backend selection and fails to compile).

---

---

## Building and testing

The whole repository is **one Cargo workspace** (the root `Cargo.toml`, one
`Cargo.lock`, one `target/`). Crates depend on each other by path, so a change
in `common/` is seen by `core/` and `visaservice/` in the same build, with no
tag or pin to move. Every crate inherits `edition`, `license` and
`rust-version` from `[workspace.package]`. A dependency that more than one
crate uses is declared once in `[workspace.dependencies]`, and members use it
with `<name> = { workspace = true }`. From the root:

```bash
make            # same as make build
make build      # cargo build --workspace, plus ph and ph-cli with --profile release-ph
make test       # cargo test --workspace, then the visa service's Go and script tests
make pregen     # recompile visaservice/integration-test/pregen with this tree's zplc
```

Every binary lands in `target/debug/` (or `target/release/`,
`target/release-ph/`). `make test` compiles the visa service's test policies
into a scratch copy under `target/vs-pregen/` with the tree's own `zplc`, so it
leaves tracked files alone; `make pregen` rewrites the checked-in fixtures and
is for a deliberate policy or compiler change. A compiled policy records the
compile host and user (`zpdump` shows them): check that metadata before
committing one to this public repository.

To build or test one crate, name it: `cargo build -p vs`, `cargo test -p
zplc`. A bare `cargo build` builds the whole workspace.

**Release profiles.** `[profile.release]` unwinds on panic. `ph` and `ph-cli`
ship with `[profile.release-ph]` (`panic = "abort"`), built with `cargo build
-p ph -p ph-cli --profile release-ph` into `target/release-ph/`. Every other
binary uses `--release`.

Before pushing, run what CI runs on Linux:

```bash
cargo fmt --all --check
cargo build --workspace --locked
make test
```

After a change in `visaservice/libeval` or `visaservice/vs`, also check the
proofs (Linux x86-64 only):

```bash
visaservice/libeval/verify.sh
visaservice/vs/verify.sh
```

Each checks that the assumptions behind the proofs are the ones listed in
`trusted.txt`, checks the contracts written on the crate's functions with
[Verus](https://github.com/verus-lang/verus), then checks that Verus rejects
each deliberately wrong example (`pdd_refute` in the sources). A change to
`trusted.txt` changes what the proofs take on trust, so review it as such; the
script's header says how to write the list again. The first run
downloads the pinned Verus release and installs the Rust version it runs on,
which is not the one in `rust-toolchain.toml`. If a proof fails, either the
change breaks a contract or the proof needs a new hint. A contract or an
assumption changes only with the operator's approval; the rules are in
`visaservice/libeval/AGENTS.md`. To move to another Verus release, change the
versions at the top of `visaservice/check-proofs.sh` and `vstd` in the `Cargo.toml` of `visaservice/libeval` and `visaservice/vs`
together.

### Component make targets

Each component keeps a `Makefile` that runs cargo for **its own crates only**
(a bare cargo command there would build the whole workspace):

| Directory | Targets | Notes |
|---|---|---|
| `common/` | `build` (`-F all`), `test`, `check`, `bench` | Features `policy`, `vsapi`, `all`. A bare `cargo build -p zpr --all-targets` gates off `serde` and fails in `packet_info.rs` with a misleading "unresolved import `serde`"; use `make build` |
| `core/` | `all`, `test`, `clean`, `diagrams` (needs `plantuml`), `integration-test-docker` | `ph-cli` needs `libpcap-dev`. The `adapter/` directory name is historical: there is no separate adapter |
| `visaservice/` | `build` (Rust + Go dashboard), `test` (`test-rs`, `test-go`, `test-integration`), `check`, `release`, `pregen` | `make release` collects `vs`, `vs-admin`, `vsapikey`, `zpt`, `zpr-dashboard` and `zpr-attr-server` into `build-release/` and a `release-linux-<arch>.tar.gz`. `vs` needs Valkey/Redis at run time only |
| `compiler/` | `build`, `test`, `check` | Produces `zplc` (ZPL to binary policy) and `zpdump` (inspect a compiled policy) |
| `demo/dns-demo/` | see its README | Builds this tree and the CoreDNS checkout beside it |
| `zpr-dev/` | see its README | Install with `cargo install --path zpr-dev` |

`utils/` has no Makefile: `cargo test -p cslab`, and so on. `cslab` and `rcu`
are lock-free and carry [`loom`](https://docs.rs/loom) models behind
`cfg(loom)`. No CI job runs them, so exercise concurrency changes locally:

```bash
RUSTFLAGS="--cfg loom" cargo test --release -p cslab -p rcu
```

`policy/` and `vsapi/` are Cap'n Proto schemas only; `common/build.rs`
compiles them, so `capnproto` must be installed.

`zl-zpr-rfcs` builds its PDFs from Markdown with pandoc, via the Docker image
in its `tools/`:

```bash
cd tools && docker build . --tag rfcgen:latest && cd ..
docker run --rm -v "$PWD":/work -w /work rfcgen:latest \
    sh -lc "git config --global --add safe.directory /work && make"
```

Output goes to `pdf/`. Unix line endings are enforced, so on a machine that has
ever been configured otherwise: `git config --global core.autocrlf input`.

---

## CI

`.github/workflows/ci.yml` runs on every push to `main` (and `ci/**`
branches) and on every pull request. Every commit pushed to `main` gets its
own run and must be shown green. Its jobs:

| Job | What it runs |
|---|---|
| `linux` | a guard that no workflow calls another repository's workflow; `cargo fmt --all --check`; `cargo build --workspace --locked`; `make test`; the feature-gated tests (`zpr/rcu-crossbeam-epoch`, `libnode2/build-lnt`); and a check that the tests left tracked files unchanged |
| `macos` | build and test `ph` and `libnode2` |
| `windows` | build and test `ph`, and `ph-cli` with `--no-default-features` (no `pcap`) |
| `dashboard` | `go test` and `make build` in `visaservice/zpr-dashboard` |
| `integration` | every top-level `core/integration-test/*-test.sh`, one runner per script, against debug binaries built once by `integration-build` (and a security-testing `ph` for `a2a-pubkey-test.sh`). The list comes from the glob, so a new script runs without a workflow change |
| `zpr-dev` | `cargo test -p zpr-dev` |
| `proof` | `visaservice/libeval/verify.sh` and `visaservice/vs/verify.sh`: the Verus proofs of the policy evaluator and of the visas the visa service builds |

`.github/workflows/release.yml` runs on a pushed `v<major>.<minor>.<patch>`
tag: it builds `zplc` and `zpdump` for `x86_64-unknown-linux-gnu` and publishes
them as a GitHub pre-release with generated notes.

No workflow here calls a reusable workflow in another repository; the
`linux` job's guard fails if one does.

---

## Compiler caching with sccache (optional, per-host)

The pipeline creates many worktrees and build directories whose dependency
graphs are identical at the same commit, so the same `rustc` invocations run over
and over. [`sccache`](https://github.com/mozilla/sccache) caches compiler
invocations content-hashed: an identical invocation is served from the cache
instead of re-executed. This changes **nothing** about what is built or tested
— only whether an identical `rustc` run is repeated — so it is safe to combine
with the no-reuse rule for build directories (zipline#60): the build directory
is still fresh, every crate is still "compiled", but unchanged dependency
compiles come back from the cache. Measured on this workspace's host: an
identical dependency compile dropped from 4.33 s to 0.59 s.

The setup is **host-level, not committed to any repository** — each host opts
in for itself. On a host with `sccache` installed (`cargo install sccache`, or
a release binary on `PATH`), a cargo config in the directory that holds your checkouts covers every
checkout and worktree beneath it:

```toml
# <workspace>/.cargo/config.toml  (applies to every checkout under it)
[build]
rustc-wrapper = "/path/to/sccache"
```

The cache lives in `~/.cache/sccache` (10 GiB default cap);
`sccache --show-stats` reports hit rates and cache size, and
`sccache --zero-stats` resets the counters before a measurement. To disable,
remove the `rustc-wrapper` line (or set `RUSTC_WRAPPER=""` for one command) —
builds behave exactly as before, just slower.

Caveats:

- The config file lives *above* the repositories, so `git status` never
  sees it; a host without it simply builds uncached. Do not
  commit a `rustc-wrapper` path into a repository's own `.cargo/config.toml` —
  the path is host-specific and would break every other machine.
- `cargo fmt` and `cargo clippy` are unaffected (sccache wraps `rustc`, not
  the tools), so check results do not change.
- Incremental compiles are not cacheable; sccache passes them through
  unchanged (they run exactly as without it). The wins come from the
  non-incremental dependency compiles, which dominate a fresh build dir.

## Integration tier: how to run it

Two invocations run the netns integration scripts, and they are not the same
speed. **The recommended one is `zpr-dev build --test netns`**, with `--jobs N`
to widen it:

```bash
zpr-dev build --test netns --jobs 8 --no-tarball
```

Add `--exciting` for a live dashboard.

On a host where unprivileged user namespaces work (`unshare -nr true`
succeeds), `valkey-server` and `python3` are on `PATH`, and `nft` can load
NAT rules in such a namespace, it runs the scripts directly on
the host, **with no sudo**; otherwise it falls back automatically to
per-script privileged Docker containers and records the fallback in the
build report — see "Integration tests" below and
`zpr-dev/docs/specs/spec-003-build.md` §6. Either route runs `--jobs N`
scripts at a time (default 4): each script's namespaces are private to it,
so parallel runs cannot collide. That parallelism is what makes it the fast
route.

**`make -C core/integration-test docker-test` (also `make -C core
integration-test-docker`) is the fallback for hosts without unprivileged user namespaces and
without `zpr-dev`**, and it is much slower: it runs every script serially inside a
single privileged container. Reach for it when you need one script under
debugging (`TEST=<script>`), a root shell (`docker-shell`), or a run outside
any build; do not reach for it as the routine tier run.

Measured on this workspace's host (8 cores, 2026-10-21), the eleven
netns scripts only (no repo builds), 4-wide, against the same binaries
(zipline#191's acceptance runs):

| Route | Wall clock |
|---|---|
| Host, unprivileged user namespaces, no sudo (`./<script>`, `xargs -P4`) | **6:00** (360s) |
| Docker fallback (`make docker-test TEST=<script>`, `xargs -P4`, image cached) | **6:33** (393s) |

The host route is a little faster, with no image to build or containers to
start, and it is the one `zpr-dev` picks whenever user namespaces work. The
difference is small because most of each script's time is fixed `sleep`s:
the tier takes about as long as its slowest script (then
`one-node-policy-reauth-test.sh`, which zl-zipline#234 replaced with
`zode-policy-reauth-test.sh`). Width matters far more than the route.

Earlier measurements on the same host (8 cores, Docker fallback route in
both cases, 2026-09-29, before the host route could run in parallel):

| Invocation | What ran | Wall clock |
|---|---|---|
| `zpr-dev build --tip --test netns --jobs 5 --no-tarball` (the fork-era CLI) | all repo builds + 10 scripts (11 since zipline#178 gated `node-restart-test.sh`), 5-wide | **10:44** total (repo builds alone measured 2:41 warm, so the tier itself was roughly 8 minutes) |
| `make docker-test` (`core/`, image cached) | 9 scripts, serial | **~17:08** for the script phase alone (22:53:32Z -> 23:10:40Z), no repo builds included |

---

## Versions and tags

What a crate's `[package] version` in `Cargo.toml` means, when a change moves
it, and what a tag means:

1. **One repository-wide tag line, `v<major>.<minor>.<patch>`.** Tags are
   annotated and cut by the operator on a commit of `main`; agents never push
   tags. A tag marks a **known-good commit**: its message carries the tier
   summary of the `zpr-dev build` report that proved it (see "`zpr-dev
   build`" below). Pushing one also runs `release.yml`. The tag number is not
   any crate's version. "What am I running?" is answered by the `git
   describe` suffix every binary stamps into its `--version` output
   (`utils/build-info`, which describes against `v<digit>` tags only), not by
   a crate version. The message body is not typed by hand: a `zpr-dev
   build <sha> --test all` run that proves the commit writes it to
   `dist/tag-message.txt` in its build directory (the run prints the path),
   and the operator adds the title line and what changed:

   ```bash
   { printf '<title>\n\n' && cat .zpr-build/<first 12 chars of sha>/dist/tag-message.txt; } > tag.msg || rm -f tag.msg
   # read tag.msg and add what changed: a tag is public, and its Notes:
   # carry any --note text verbatim
   sha=<full 40-char sha>
   grep -q "^Validated with \`zpr-dev build $sha " tag.msg && git tag -a --cleanup=verbatim vX.Y.Z "$sha" -F tag.msg
   ```

   Each step guards the tag on its own, because the two are run apart
   (with an edit between) and nothing stops a pasted second line when the
   first failed: a missing `tag-message.txt` (an unproven run) leaves no
   `tag.msg`, and `git tag` runs only when the file holds the validation
   line for the very commit being tagged. Never pipe the body straight into `git tag`: a failed `cat` in a
   pipe or a process substitution still makes a tag with only the title.

2. **A crate version means compatibility, not activity.** Bump it when
   something *outside* the crate has to care (a wire format, a container
   format, a published crate API), not because code changed.

3. **`compiler/`'s version is load-bearing: the only one anything reads.**
   The compiler stamps its `CARGO_PKG_VERSION` into every `PolicyContainer` it
   emits (`compiler/src/compiler.rs:1-2`, written at
   `src/policybinaryv2.rs:208-210`), and the visa service refuses to load a
   container that fails `libeval::pio::check_version`
   (`visaservice/libeval/src/pio.rs:74`). That check is a near-exact match,
   not a floor: the container's **major must equal** the minimum's, the
   **minor must equal** it too, and the **patch must be greater than or
   equal**. The minimum is `POLICY_MIN_COMPILER_{MAJOR,MINOR,PATCH}`
   (`visaservice/vs/src/config.rs:34-36`), and a unit test there reads
   `compiler/Cargo.toml` and fails if the two disagree.

   So: bump the compiler's **minor** when the container's meaning or format
   changes, and move `POLICY_MIN_COMPILER_*` with it **in the same commit**,
   together with every committed `.bin2` a visa service loads (core's
   `integration-test/pregen/*.bin2` and `libnode2/test-data/test.bin2`, and
   the visa service's `integration-test/pregen/zpt-test*.bin2`). **Never move
   the minor for a non-policy reason**: doing so makes the visa service reject
   policy at run time for a reason unrelated to policy. Patch bumps are free:
   an old minimum accepts a newer patch. Since the Zodes epic the pair is zplc
   0.21.0 and a minimum of 0.21.0 (org-zpr/zl-zipline#256).

4. **Everything else** (`visaservice/`, `core/`, `common/`): no bump per
   merge. Bump when compatibility changes.

Why not bump-per-change: a version line that moves in every change makes every
change conflict with every other on that line. It would also dilute the
compiler's version, the only one with a run-time consumer, into a change
counter. Build identity is the `git describe` stamp's job (`zipline#64`).

---

## `zpr-dev build`

`zpr-dev build [REF] [--coredns PATH]` builds and tests the whole binary set
(`vs`, `vs-admin`, `vsapikey`, `zpr-attr-server`, `zpt`, `zpr-dashboard`,
`zplc`, `zpdump`, `ph`, `ph-cli`, `coredns`) from **one commit of this
repository** (`REF`, default `HEAD`) and **the CoreDNS commit that commit
pins** in `coredns.ref`. Install it with `cargo install --path zpr-dev`.
`zpr-dev build --help` is the reference for the CLI;
[`zpr-dev/README.md`](../zpr-dev/README.md) and
[`spec-003-build.md`](../zpr-dev/docs/specs/spec-003-build.md) describe a run
in full.

- **`coredns.ref`** at the root holds the full 40-character sha of the
  `zl-zpr-coredns` commit this tree is known to work with. It changes by an
  ordinary commit here.
- **CoreDNS is a separate checkout**, by default `../zl-zpr-coredns` beside
  this repository, or `--coredns PATH`. It must already contain the pinned
  commit: **`zpr-dev` never fetches**, in either repository. Fetch first if a
  ref or the CoreDNS commit is missing. Uncommitted changes are not built.
- Both commits are built in detached worktrees under
  `.zpr-build/<first 12 chars of the sha>/` (`--build-dir` overrides it); the
  live checkouts are never modified. `ph` and `ph-cli` use the `release-ph`
  profile, everything else `--release`.
- The binaries are staged into `dist/`, and the run writes
  **`dist/zpr-build-report.yaml`**: both shas, the toolchain, each binary's
  sha256, and the tier results, including every tier that did not run and
  why. The report is a run artefact and is not committed. `zpr-dev build <the
  sha in a report>` rebuilds the same sources.
- The report also records the `--version` line of each binary that stamps
  one (`utils/build-info`: `ph`, `ph-cli`, `vs`, `vs-admin`, `vsapikey`,
  `zpt`, `zplc`, `zpdump`).
- **Known good** is an annotated `v*` tag on the commit, whose message carries
  the report's tier summary (`resolved.tiers`) and the binary versions. A run
  that proves the commit (build succeeded, no tier skipped, every tier
  passed, so in practice `--test all`) writes that message body to
  **`dist/tag-message.txt`**; any other run writes no such file and prints
  `no tag message: <why>`. Tag with it as in "Versions and tags" above. Cite
  the tag, not a report file, as the reference for a working set.

```bash
zpr-dev build                                # HEAD, default tiers
zpr-dev build origin/main --test all         # last-fetched main, every tier
zpr-dev --dry-run build                      # resolve and print the plan only
```

### The test tiers

| Tier | What runs | Prerequisites | Probe-gated |
|---|---|---|---|
| `unit` | the root `make test` in this repository's worktree, and `make test` in CoreDNS | none beyond the build | no |
| `proof` | the formal proofs: each script listed in `PROOFS` in `zpr-dev/src/build/tiers.rs`, today `visaservice/libeval/verify.sh` and `visaservice/vs/verify.sh` | Linux x86-64, `curl`, `unzip`, `rustup`; network access on the first run, to download the pinned verifier | yes |
| `netns` | the eighteen `core/integration-test/` scripts listed in `zpr-dev/src/build/tiers.rs`, against `dist/` binaries | Linux, and either (unprivileged user namespaces, `valkey-server`, `python3`, nftables NAT in a user namespace) or a reachable Docker daemon; also `io_uring`, which `zode-ping-test.sh` requires and which the runner does not probe | yes |
| `docker` | `demo/dns-demo` deploy + `test-dns.sh` + `docker compose down -v` | `docker`, `docker compose` | yes |

To add the proofs of another component, put a `verify.sh` in its directory
that exits 0 only when every proof holds, add it to `PROOFS`, and run it in
CI's `proof` job. A `verify.sh` that is not in the list fails the tier.

The `docker` tier is the DNS demo; it is not the Docker fallback of the
`netns` tier. `dns-demo` runs a relay Zode that hosts the visa service on its
own TUN, plus web, client and dns endpoint Zodes linked to it
([DNS.md](DNS.md), "Implementation status"). The demo's relay publishes no
port: its Zodes dial it on the demo network, which is not NATed, so the relay
observes each at its real container address.

`--test` selects: `none`, `default` (the flag absent means the same), `all`,
or a comma-separated list. `default` selects every tier above with the
probe-gated ones allowed to skip: a tier whose prerequisites are missing is
**skipped with the reason recorded** — in the output and in the build
report, so a green run never overstates coverage. The same failure on an
explicitly requested tier (named in a list, or via `--test all`) is an error:
the machine cannot run what was asked.

A tier left *out* of the selection is stated too. The build report
records the literal request as `tests_requested`, lists every tier that did
not run under `tests_skipped` with its reason (`not selected (--test unit)`,
the probe's reason, or `not run: build failed`), and spells each gap out as a
sentence under `notes` — so a run with `--test unit` says in its own
words that the proof and integration tiers never ran. `--note "<text>"` (repeatable)
appends operator context to those notes, e.g. why a tier was run by hand
instead.

---

## Integration tests

### `visaservice/`

Shell-based, driven by `make test` at the repository root, or directly:

```bash
cd integration-test && make test    # zpt-test.sh, zpt-test-connect.sh, tag-test.sh
```

These exercise `libeval` through `zpt` and need no node and no Valkey.

Test policies are pre-compiled and checked in. Regenerating them needs `zplc`
on `PATH` (or `ZPLC=/path/to/zplc`):

```bash
make pregen     # integration-test/pregen: recompile the .zpl fixtures
```

### `core/`

`integration-test/` stands up a real ZPRnet — a relay Zode that hosts the
visa service, and Zodes that dial it — on network namespaces (`ph zode`
only since
[zl-zipline#234](https://github.com/org-zpr/zl-zipline/issues/234)). It is not run by `make test`. Every binary
under test defaults to the root debug build (`make build`, or `cargo build
--workspace`), in `target/debug/`:

```text
ph, ph-cli, vs, vs-admin          every script; override with PH_BIN,
                                  PH_DEBUG_BIN, VS_BIN, VS_ADMIN_BIN
zpr-attr-server                   attr-query-test.sh; ZPR_ATTR_SERVER_BIN
zpdump                            attr-query-test.sh, oidc-file-interplay-test.sh;
                                  ZPDUMP_BIN
integration-test/valkey-server    or set VALKEY_SERVER_BIN
```

Build the tree, then:

```bash
ZPR_TEST_VERBOSE=1 VALKEY_SERVER_BIN=/usr/bin/valkey-server \
    integration-test/zode-ping-test.sh
```

`zode-ping-test.sh` starts one Zode with `--io-engine io_uring` and checks
that it uses it, so it also needs a kernel and sandbox that allow `io_uring`.

`zode-nat-test.sh` and `zode-samenat-test.sh` build their NATs with `nft`
inside the user namespace, so they need `nftables` and, in the kernel,
`nf_nat`, `nf_conntrack`, `nft_chain_nat`, `nft_masq` and `nft_ct`. A user
namespace cannot load a module itself; whether the kernel loads these on
demand for it varies, and on a current Ubuntu kernel it does. Where it does
not, load them once with
`sudo modprobe -a nf_nat nf_conntrack nft_chain_nat nft_masq nft_ct`, as CI
does; the Docker fallback shares the host's kernel, so it needs the same.
Each script stops at once with that remedy if its rules do not load, and
`zpr-dev build --test netns` probes for it first (`Probes::nft_nat`).

Other entry points, each a standalone script:

| Script | Covers |
|---|---|
| `zode-ping-test.sh` | a ping mesh between three Zodes and the visa service across the relay (zl-zipline#234, the port of `one-node-test.sh`): device-only authentication with the bootstrap key, a different `--io-engine` setting on each Zode (`auto`, `io_uring`, `posix_unbatched`; `auto` picks `io_uring` where the host supports it), and `ph-cli tun` output (zipline#202) |
| `zode-oidc-test.sh` | OIDC on a logged-in Zode (zl-zipline#234, the port of `one-node-oidc-test.sh` and `one-node-oidc-renewal-test.sh`): JWKS key rotation at the IdP, and the IdP withdrawing a login's refresh grant, after which a user flow bound before the login expires gets no reply, a later ping asks for a new visa, and a ping after that gets no reply (zl-zipline#274, `docs/ZODE_LINKS.md` "Visa expiry on every use (#274)") |
| `zode-policy-reauth-test.sh` | policy-install re-authentication on Zodes (zipline#124; the port of `one-node-policy-reauth-test.sh`): every policy install obliges every connected Zode to re-authenticate under the new policy generation within `reauth_deadline`, a device-only Zode with its bootstrap key and a logged-in Zode by a silent renewal, and whoever cannot is revoked (a logged-in Zode whose bootstrap key was removed, so that both its renewal and the bootstrap-key fallback fail). A logged-in Zode whose renewal fails but whose bootstrap key still passes stays connected without the login, and a resident `auth-agent` is asked for a new interactive login (OIDC.md); no script covers that case end to end. Takes several minutes: real installs under a continuous ping |
| `oidc-file-interplay-test.sh` | an `oidc` and a `file` trusted service in one policy, with a user logged in on a Zode |
| `attr-query-test.sh` | an `oidc` and a `zpr-attr/1` trusted service in one policy: the reference `zpr-attr-server` decorates the logged-in user's identity over pinned TLS (zipline#81) |
| `a2a-pubkey-test.sh` | security testing: a malicious relay forges the A2A MICV of the pings it forwards between two Zodes, and the receiver must reject them. Needs `ph` built with `enable-security-testing` |
| `zode-link-test.sh` | the Zode link lifecycle (zl-zipline#250, `docs/ZODE_LINKS.md`): a relay Zode that hosts the visa service in its own namespace, on its own TUN (zl-zipline#229), a Zode with an initial link to it, and a Zode outside the relay's topology. Covers join, restart (rule 5), refusal of an unknown CN (rule 3), substrate loss and redial (rules 9-11), a policy that removes the link (rule 12), link-state reports, J7 with the visa service stopped, and that the relay's sessions with the visa service stay in the host (ZODE_LINKS.md, "The relay hosts the visa service (#229)"). All five Zode scripts use the co-located relay |
| `zode-join-test.sh` | two Zodes joining through the relay at once (zl-zipline#254, `docs/ZODE_LINKS.md` J1-J5, J11): each gets its own hand-off of two visa-service IDs, none of them the other's, starts with only those in its table, authenticates, reports its link, registers its VSS, receives topology, has its bootstrap visa superseded, and pings the visa service. No Zode refuses a Stream ID Request |
| `zode-line-test.sh` | zb - relay - zc in a line (zl-zipline#254), in two legs from a clean start. Relay forwarding on: zb and zc ping each other under their own identities, the relay carries the flow on forward-only visas, and no Zode refuses a Stream ID Request. Forwarding off: both still reach the visa service, zb cannot reach zc, and the relay logs that it refuses the forward-only visas |
| `zode-reroute-test.sh` | #251's re-route and the netns Zodes demo (zl-zipline#254, #231, #268, `docs/ZODE_LINKS.md` rules 9, 10, 13, 13a, 14, 15 and F3, F4, F6). zb and zc bring up a direct link and ping over it with no forward-only visa on the relay. A bulk transfer zb -> zc (2000 x 1000-byte echoes) leaves the relay's received bytes flat: the RX counter of `br0` in its namespace, which does not count frames bridged between zb and zc. Then the zb-zc substrate is blocked: both ends report the link down, the visa service proposes the link again once (`LINK_REPROPOSE_DELAY`, 5 s), zb's attempt ends `failed`, then zc's, and the pair is left out of topology (rule 13a). The ping comes back through the relay on forward-only visas, and the same transfer raises the relay's received bytes by at least its size; by then there has still been exactly one re-proposal. Then the block is lifted and zc restarts, the pair change that clears the failed attempts (a policy install keeps them). The link comes back up, and the restarted zc's new flow to zb goes direct with the relay's bytes flat again. Last, a blip: the link is blocked until both ends report it down, then unblocked at once, and it comes back by itself, with no policy install or restart. Needs visa service `v0.22.0-zodes.9` or later |
| `zode-wrong-ca-test.sh` | a Zode in the policy whose certificate comes from another CA (zl-zipline#254): the relay refuses it in the handshake, no link exists at either end, it never gets a hand-off or registers, and a control Zode signed by the right CA joins normally |
| `zode-login-test.sh` | a person logging in on a Zode (zl-zipline#233, `docs/OIDC.md` "A Zode's own login"), against a fake IdP: logged out, a flow that needs the user's attribute is denied and a device flow works; `ph-cli connect` admits it; `ph-cli logout` revokes its visa and the machine stays connected; with a resident `auth-agent`, a policy install is answered by a renewal, silent renewals carry the login past its 60 s lifetime, and a visa-service restart drops the login and the agent prompts again. Takes about three minutes |
| `zode-rejoin-test.sh` | a Zode never matches a new flow to an expired visa (zl-zipline#271, `docs/ZODE_LINKS.md` "Visa expiry at match time (#271)"). zb - relay - zc, with a UDP/53 service on zc that zb may reach only while it holds a `device.hostname` attribute from a file trusted service with a 90 s lifetime (fixture `pregen/zodes-rejoin`), so every visa for it expires during the run, as a ZIPLINE network's DNS visas do. After the visas expire, zb is killed and rejoins (A), then zc is stopped and rejoins (B); each time zb gets every reply, and the other Zode logs that it ejected its expired visa (since zl-zipline#274 the expiry sweep may eject it first, so the ejection baselines are taken before the expiry wait). It failed on core 6e7baba with "visa N not found". Takes about four minutes, most of it waiting for visas to expire |
| `zode-relay-restart-test.sh` | the relay Zode restarting while the visa service it hosts keeps running (zl-zipline#276, `docs/ZODE_LINKS.md` "The relay hosts the visa service (#229)"). zb and zc join through the relay; then the relay's `ph` is killed (SIGKILL) three times and stopped (SIGINT) once, and started again each time. Each round checks that a SIGINT deregisters the relay (NodeShutdown), that `vs.zpr` stays on the relay's TUN and the visa service keeps its PID while `ph` is down, that the relay registers its VSS and reports zb and zc up again, that each end has exactly one Active link, that zb and zc register their VSS again and ping each other and the visa service, and that no Zode refuses a Stream ID Request. It replaces the coverage of the deleted `node-restart-test.sh`. Takes about three minutes |
| `zode-nat-test.sh` | ZBOLT (zl-zipline#332, `docs/ZBOLT.md`): zb and zc each behind its own nftables NAT (masquerade, and a drop for unsolicited input on the public side), with no substrate address in the policy, so the visa service proposes their link with the NAT addresses the relay observed. With NATs that keep a Zode's source port for every destination, the link comes up: zc, the non-owner, punched and zb did not, a bulk transfer leaves the relay's received bytes flat, and the link survives a minute idle. In a second leg from a clean start natc is a hard NAT: it picks a random port for each destination (`fully-random`), and natb filters by address and port: zb reports the link failed, zc's attempt fails too (rule 13a), traffic crosses the relay, and both ends' punching stops within `LINK_UP_WINDOW`. In a third leg (zl-zipline#382) natc is a hard NAT and zb is public: zb's attempt fails, the visa service has zc dial, the link comes up, and a bulk transfer leaves the relay's received bytes flat. Then the visa service restarts: both ends report the link up again, neither reports it down, it is the same connection (link ID), and a bulk transfer still leaves the relay's received bytes flat. Needs `nftables` (above) |
| `zode-samenat-test.sh` | ZBOLT LAN candidates (zl-zipline#343, `docs/ZBOLT.md`): zb and zc behind one nftables NAT router that does not hairpin, with no substrate address in the policy, so the visa service sees both at one public address and gives each the other's LAN candidate and a pair key. Three legs, each from a clean start. Routed (zb and zc on two subnets the router forwards between without NAT): the link comes up over the LAN addresses (the ADDRESS column of `ph-cli link show` on both ends), zb verified zc's candidate, a ping and a bulk transfer leave the relay's received bytes flat, and after zc rejoins all of that holds again under the new pair key. Blocked, the negative control (the router drops LAN-to-LAN forwarding): no probe crosses, zb and then zc report the link failed and traffic crosses the relay. Flat (both on one bridged subnet): as routed, without the rejoin. In every leg both Zodes were observed at the router's public address, each sent at most 3 probes per topology update naming its peer, and the probe budget dropped none. Needs `nftables` (above) |
| `zode-visa-role-test.sh` | only the client end of a visa opens a flow (zl-zipline#384). zb - relay - zc, with TCP and UDP services on both (fixture `pregen/zodes-visa-role`), and packets sent from chosen source ports (`lib/flow_probe.py`). Not delivered: TCP connections and UDP that zc sends from its services' ports to ports on zb that no rule names, before and while zb's visas for those services are live, and a SYN from zc's VSS port to the visa service's admin port. Delivered: zb's use of both services, data the server sends first on an idle connection, zc's use of a service on zb from its own service's port, NTP queries in both directions, one of them from port 123, and two TCP connections with the same two ports, the first opened by zb and the second by zc. A watcher on the receiver's TUN judges delivery, and each "not delivered" check has a control probe that arrives. Takes about two minutes |
| `fake-idp-smoke-test.sh` | the fake IdP's own endpoints. **Needs no root and no netns** — run it first when an OIDC test misbehaves |

Useful overrides: `DEBUG_TARGETS` (default `all=INFO`), `PH_BIN`, `VS_BIN`,
and `PH_DEBUG_BUILD=1`, which says `ph` is a debug build. CI sets it
(`.github/workflows/ci.yml`), and `integration-test/Makefile` forwards it
(`FORWARD_ENV`). With it set, or when `$PH_BIN` contains the counter's name,
`zode-ping-test.sh` requires the debug-only `Actor Packets Out-Of-Order`
counter to be present and 0 on each Zode; otherwise it reports the check as
"not measured". zpr-dev stages a release `ph`, so its runs say "not
measured".
The Zode scripts refuse a non-empty `NETEM_PARAMS` (`zode_preflight` in
`lib/zode_funcs.sh`); link impairment was for the old `one-node-*` scripts.

A stale `*_BIN` override pointing at a binary from an older build is the
usual cause of a confusing failure.

These tests are Linux-only and **need no sudo** (zipline#189). Each script
re-execs itself in an unprivileged user + network namespace (`unshare -nr`)
where it is mapped root, builds its network out of anonymous namespaces
pinned by holder processes, and runs `ph` as that namespace's root. A
crashed run leaves nothing behind in `/run/netns`, and two runs at once
cannot see each other. The one host prerequisite is that unprivileged user
namespaces are allowed. Ubuntu 24.04+ blocks them through AppArmor; the fix
is a one-time admin step, which the scripts print when it is missing:

```bash
echo kernel.apparmor_restrict_unprivileged_userns=0 | sudo tee /etc/sysctl.d/60-zpr-userns.conf
sudo sysctl --system
```

Do not start the scripts under `sudo`: they gain nothing from it.
(The manual Windows and macOS guides, `integration-test/windows-zode-test.md`
and `macos-zode-test.md`, run the relay on a real Linux host instead.)

**Where user namespaces are blocked: run them in Docker.** `zpr-dev build`
does this automatically: when the host route's prerequisites are missing but
a Docker daemon is reachable, it runs the netns tier through `make
docker-test` per script, four containers at a time, and records the
provenance as `privilege: container` in the build
report, with a coverage note naming the real host gap (see
`zpr-dev/docs/specs/spec-003-build.md` §6). For runs outside a build, the
same route is available by hand: `integration-test/Makefile` runs the
same scripts as root inside a throwaway privileged container, so the only host
prerequisite is a running Docker daemon and membership in the `docker` group.
The binaries are still built on the host and bind-mounted in; the image
(`integration-test/Dockerfile`, Ubuntu 26.04 by default so its glibc is at least
as new as a current host's) only supplies the tooling and `valkey-server`:

```bash
make -C integration-test docker-test                        # every *-test.sh, PASS/FAIL summary
make -C integration-test docker-test TEST=zode-ping-test.sh # one script, args allowed
make -C integration-test docker-shell                       # root shell for debugging
```

`make integration-test-docker` in `core/` is the same as the first line. Note this route runs the scripts **serially in one container** — for a
full-tier run prefer `zpr-dev build --test netns --jobs N`, which parallelizes
it; see "Integration tier: how to run it" above for the measured difference.
The container runs `--privileged` because `unshare`, `/dev/net/tun` and
io_uring (which Docker's default seccomp profile blocks) all need it. If the
host's glibc is newer than the image's, the binaries will not load; pass
`BASE_IMAGE=ubuntu:<host release>` to `docker-image` / `docker-test`.

---

## What to build to run a ZPRnet

A minimal ZPRnet is a relay Zode and a visa service, so three binaries:

| Binary | Directory | Role |
|---|---|---|
| `ph` | `core/` (`adapter/ph`) | packet handler — runs a Zode (`ph zode`) |
| `vs` | `visaservice/` (`vs`) | the visa service |
| `zplc` | `compiler/` | compiles the policy `vs` evaluates |

Plus a running Valkey/Redis for `vs`.

`core/docs/SETUP.md` has the full walkthrough: generating the bootstrap RSA
keys, the CA and signed noise certificates, the Zode TOML config,
the visa service TLS credentials, and starting everything in order. That
procedure is runtime setup rather than build, so it is not duplicated here.

---

## Building in the container

For a known build environment, use the dev-env image from
`dev-tools/docker/dev-env` — Debian 12 with the toolchain, `capnproto`,
`libpcap`, and Valkey already installed. Published images are in the
[org-zpr packages area](https://github.com/orgs/org-zpr/packages).

```bash
docker run --rm -it -v "$PWD":/work -w /work <dev-env-image> make
```

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `capnp: command not found`, or `build.rs` fails in `common/` | Cap'n Proto compiler missing | install `capnproto` |
| `common/` build cannot find `.capnp` files | `policy/` or `vsapi/` missing from the checkout | restore them with `git checkout -- policy vsapi` |
| `openssl` crate fails to build | dev headers missing | install `libssl-dev` / `pkg-config` |
| `pcap` crate fails to build | headers missing | install `libpcap-dev` |
| `vs` exits at startup | no Valkey/Redis | `systemctl start valkey-server`, or run `valkey-server` |
| Visa service rejects a policy | policy signed with the wrong key | re-run `zplc -k` with the key `vs` is configured with |
| CI fails but the local build passed | formatting, or a stale `Cargo.lock` (`--locked`) | `cargo fmt --all`, then `cargo build --workspace --locked` |
| `unresolved import `serde`` in `common/packet_info.rs` | built without `-F all` | `make -C common build` |

---

## Design decisions

Rationale carried over from completed master plans, retired once shipped. Full
plan text is in git history (the architecture decisions from the same plan are
in [SYSTEM_OVERVIEW.md](SYSTEM_OVERVIEW.md) "Design decisions"):

- `git show 44e37d0:docs/plans/2026-09-28-windows.md` — umbrella
  [zipline#126](https://github.com/org-zpr/zl-zipline/issues/126)

**Crypto stays on `aws-lc-rs` for Windows.** It supports Windows MSVC; the
build cost is CMake and NASM on the machine (or the
`aws-lc-sys/prebuilt-nasm` feature). Switching to `ring` for Windows was
rejected: two crypto libraries in a security product is worse than one
build-toolchain step.
([zipline#126](https://github.com/org-zpr/zl-zipline/issues/126))

**`ph-cli` builds without `pcap` on Windows.** The `pcap` default feature is
disabled there (`--no-default-features`), so capture-filter-string compilation
is unavailable on Windows until Npcap is worth adding
([zipline#151](https://github.com/org-zpr/zl-zipline/issues/151));
`cbpf-rs` itself is portable.
([zipline#132](https://github.com/org-zpr/zl-zipline/issues/132))

**Mainline capnp; `capnp-ancillary` deleted.** The former `[patch.crates-io]`
fork (`emilazy/capnproto-rust`) did not compile for Windows and blocked the
port; core moved to mainline crates.io capnp and the optional fd-passing
feature was deleted with it — `setCaptureFile` answers Unsupported (no
capture) or redirects to `capture.sock` (unix). *Superseded:* once the port
finished, the fork came back fixed for every target and `capture.sock` was
deleted — see the capnp FD-passing entries below.
([zipline#134](https://github.com/org-zpr/zl-zipline/issues/134))

- `git show c7f15ed:docs/plans/2026-09-29-capnp-fd-passing-unix.md` — umbrella
  [zipline#140](https://github.com/org-zpr/zl-zipline/issues/140)

**Fork base: stay on capnp 0.26, not rebase onto 0.27 (operator direction,
2026-09-29).** The FD-passing fork uses emilazy's PR
capnproto/capnproto-rust#666 (0.26.2 base) plus eight fix/backport commits;
the four repos moved 0.25 → 0.26 in one round (zipline#135, retargeted from
0.27). The alternative — rebasing the 13 fork commits onto 0.27.2 — conflicts
at commit 2 of 13, costs more up front, and diverges further from #666.
([zipline#141](https://github.com/org-zpr/zl-zipline/issues/141))

**Security cost of 0.26 instead of 0.27: nothing security-relevant lost (F1
audit).** Core, on the fork, has every security fix upstream shipped from
0.26.2 through 0.27.2 — either in the base (UB with `pointer::add()`, zeroing
miss, `BufferSegments::new()` panic, `read_message_no_alloc()` desync,
packed-stream EOF bugs, bad-question-ID RPC panic) or cherry-picked (the
peer-triggered re-import `unreachable!()` panic in capnp-rpc, bool
`PrimitiveElement` bounds, `get_data_field` overflow + its regression test).
The upstream changes not taken are a performance fix, an RPC shutdown-ordering
change, and 0.27 API/schema-equality work — none a security fix. The other
three repos, on crates.io 0.26.x, miss only the two 0.27-only
defence-in-depth fixes, which guard internal APIs that generated code does
not call with attacker-controlled values. If upstream ships a security fix
later, follow the fork's
[`ZIPLINE.md`](https://github.com/mkolehmainen/capnproto-rust/blob/zipline/ZIPLINE.md).
*Superseded:* zl-zpr-core#93 dropped the fork; zl-zipline#211 moved all four
repos to capnp 0.27.3.
([zipline#141](https://github.com/org-zpr/zl-zipline/issues/141))

**The fork lives at `mkolehmainen/capnproto-rust`, branch `zipline`, pinned by
`rev`.** Consumers never pin a branch: emilazy's fork was force-pushed once
already, orphaning org-zpr's old pin `cfbcb9b` — GitHub still serves an
orphaned SHA but it can be garbage-collected, so we pin a rev on a branch we
control. The fork also carries copies of emilazy's branches so their SHAs
survive whatever happens upstream. Maintenance rules (fast-forward only, no
version bumps, cherry-pick fixes with their tests) are in the fork's
`ZIPLINE.md`, not here.
([zipline#141](https://github.com/org-zpr/zl-zipline/issues/141))

**Feature shape: unconditional patch, unix-gated use.** Cargo cannot scope a
`[patch]` to a target or feature, and a target-scoped renamed fork package
would drag in a second, type-incompatible `capnp`. So the patch applies
everywhere, the fork builds on every target, and `capnp-ancillary` (a
`ph`/`ph-cli` default feature) pulls `capnp-futures/tokio-unix-fd-stream`
only under `[target.'cfg(unix)'.dependencies]`, with code gated
`cfg(all(unix, feature = "capnp-ancillary"))`; elsewhere `setCaptureFile`
returns Unsupported. A mainline (fork-less) build needs two manifest edits —
delete the patch block *and* delete the feature with its optional
`capnp-futures` dependency — because Cargo rejects any manifest naming a
feature mainline `capnp-futures` does not declare.
([zipline#142](https://github.com/org-zpr/zl-zipline/issues/142))

**`capture.sock` is deleted, not kept as a fallback.** Per org-zpr/zpr-core#1399:
the worker, `--capture-path`, ph-cli `-c/--cap-socket`, the `*_CAP_SOCK`
integration-test variables and the legacy ancillary helper all went; unix
capture hands the FD over the existing `setCaptureFile` admin RPC.
([zipline#142](https://github.com/org-zpr/zl-zipline/issues/142))

**Upstreaming the fork's fixes: neither (operator decision, 2026-10-01).**
The fixes are offered neither to emilazy (capnproto/capnproto-rust#666) nor
to org-zpr. Recorded verbatim from the operator: "Option (D) — neither."
([zipline#143](https://github.com/org-zpr/zl-zipline/issues/143))

**Fork dropped; packet capture compiled out (operator decision,
2026-11-04).** *Supersedes the FD-passing entries above for normal builds.*
`core/` no longer depends on `mkolehmainen/capnproto-rust`: the root
`[patch.crates-io]` block, the `capnp-futures` workspace dependency, and the
`capnp-ancillary` feature in `ph` and `ph-cli` are deleted, and every `capnp*`
crate resolves to crates.io. Turning the feature off was not enough on its own.
Cargo resolves optional git dependencies into `Cargo.lock` whatever features
are on, and a `[patch]` applies regardless of features, so the fork would
still be fetched by every build. The capture code stays in the tree behind
`cfg(all(unix, feature = "capnp-ancillary"))`, and the existing `check-cfg`
lint keeps it warning-free. Why: the fork served only packet capture, a debug
facility, at the cost of a hand-maintained capnp fork that also pinned all four
repositories to capnp 0.26. A capture-enabled debug build reverts the
zl-zpr-core#93 commit (see the comment above `[profile.release]` in the root
`Cargo.toml`).
([zl-zpr-core#93](https://github.com/org-zpr/zl-zpr-core/pull/93))

### Monorepo (2026-12)

The ten `zl-zpr-*` forks were folded into this repository (operator decision,
2026-12-01). The plan and its design are in git history:

- `git show b24000f:docs/plans/2026-12-01-monorepo.md` and
  `git show b24000f:docs/plans/2026-12-01-monorepo-design.md` — umbrella
  [zl-zipline#298](https://github.com/org-zpr/zl-zipline/issues/298)

**The divergence from upstream is permanent.** Nothing is synced from the
upstream `org-zpr/zpr-*` repositories again; an upstream feature we want is
re-implemented here, copying what we can. That removed the only reason for ten
forks, whose split made every change that crossed the shared crates cost a
tag, a pin bump in every consumer and a set of lockstep PRs (six pre-release
tags in the Zodes epic). In one repository and one Cargo workspace that is one
PR. `zl-zpr-coredns` (coupled to the visa service only at run time, over HTTP)
and `zl-zpr-rfcs` (an untouched upstream mirror) stay separate.
([zl-zipline#298](https://github.com/org-zpr/zl-zipline/issues/298))

**History imported with `git filter-repo` into subdirectories (approach A).**
Each fork's `zipline` history was rewritten into `<dir>/` (dev-context into
the root), its tags renamed `<dir>/<tag>`, and the histories merged. Shas
changed, but per-path `git log` and `git blame` reach past the migration,
which an audited reference implementation needs. Rejected: a snapshot import
(blame would stop at the migration) and a subtree merge keeping the shas (its
only benefit, syncing with upstream, is a non-goal). The forks are archived,
never deleted: released tags, old build sets and review threads point at them.
The tools and the import evidence are in
[`docs/monorepo-import/`](monorepo-import/README.md).
([zl-zipline#299](https://github.com/org-zpr/zl-zipline/issues/299),
[zl-zipline#303](https://github.com/org-zpr/zl-zipline/issues/303))

**A new public repository; the tracker stays private.** The code stays
publicly auditable and fetchable without credentials, while
`org-zpr/zl-zipline` keeps its issues and their numbers, so PRs still cite
`org-zpr/zl-zipline#N`. Rejected: moving the code into the private tracker
(the reference implementation would stop being auditable and every fetch
would need credentials) and making the tracker public (it would publish its
private issues). The price is the "Public code, private discussion" rule in
[`AGENTS.md`](../AGENTS.md).
([zl-zipline#298](https://github.com/org-zpr/zl-zipline/issues/298))

**Bare `#N` in imported commit messages was qualified.** In this repository a
bare `#N` would link to the wrong PR or issue. The filter-repo pass rewrote
it by where the commit came from: reachable from upstream `main` →
`org-zpr/zpr-<dir>#N`; fork-only, and the fork has an issue or PR N →
`org-zpr/zl-zpr-<dir>#N`; any other fork-only commit →
`org-zpr/zl-zipline#N`. Qualified references were left alone. There are no
per-commit overrides; the few known mislinks are listed under "Known
residuals" in [`import-report.md`](monorepo-import/import-report.md). Tag
messages were not rewritten.
([zl-zipline#299](https://github.com/org-zpr/zl-zipline/issues/299))

**`ph` and `ph-cli` build with the `release-ph` profile.** Only the workspace
root's profiles take effect, and Cargo cannot set `panic` per package. `ph`
aborts on panic, while `vs` relies on unwinding (it handles
`JoinError::is_panic()`). So `release` unwinds, and `release-ph`
(`inherits = "release"`, `panic = "abort"`) builds `ph` and `ph-cli` into
`target/release-ph/`. Neither side's behaviour changed.
([zl-zipline#306](https://github.com/org-zpr/zl-zipline/issues/306))

**A commit sha replaces the build set.** A build set said which refs across
nine repositories go together; here one commit does, and `coredns.ref` in it
pins the one outside input. `zpr-dev build` writes its run report to
`dist/zpr-build-report.yaml` (not committed), and a known-good commit is an
annotated `v*` tag whose message carries the report's tier summary, the first
being `v0.2.0` (`4a9384f8`). Old build sets reproduce only with the `zpr-dev`
of the archived `zl-zpr-dev-context`; the current one does not read them.
Details are in
[`spec-003-build.md`](../zpr-dev/docs/specs/spec-003-build.md) "Design
decisions".
([zl-zipline#311](https://github.com/org-zpr/zl-zipline/issues/311),
[zl-zipline#314](https://github.com/org-zpr/zl-zipline/issues/314))

**No upstream workflows (operator decision).** Nothing under `.github/` calls a
reusable workflow from the upstream `org-zpr/zpr-*` repositories or the
archived `org-zpr/zl-zpr-*` forks; what was still needed was copied in-tree.
The first step of the `linux` CI job greps for such references and fails.
No `CODEOWNERS` was carried over either (operator decision): dev-tools' copy
went with the other per-directory `.github/` trees.
([zl-zipline#309](https://github.com/org-zpr/zl-zipline/issues/309))

**The adapter-era demos were deleted (operator decision).**
`containerized-demo`, `multinode-demo` and `iot-demo` predated Zodes and
nothing tested them. Only `demo/dns-demo`, the `docker` tier, remains.
([zl-zipline#308](https://github.com/org-zpr/zl-zipline/issues/308))

**The `.bin2` fixtures are published as they are (operator decision).** The
committed compiled policies, and the metadata `zplc` recorded in them, were not
regenerated for the public repository.
