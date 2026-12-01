# Design: fold the zl-zpr forks into one repository

**Status:** APPROVED by the operator (2026-12-01). Plan: `2026-12-01-monorepo.md`
**Repository:** new **public** `org-zpr/zl-zpr`; `org-zpr/zl-zipline` stays the private tracker

## 1. Intent

The zipline work is a permanent divergence from upstream `org-zpr/zpr-*`. We
will not sync from upstream again. When upstream builds something we want, we
re-implement it here, copying as much as we can. That removes the only reason
to keep ten forks.

Most of the cost of the split shows up when one change has to cross the shared
crates:

- A schema change (`policy.capnp` or `vs.capnp`) to `zl-zpr-common` to the
  compiler, visa service and core takes a tag, a pin bump in every consumer in
  the same round, and a merge set of lockstep draft PRs gated together.
- During the Zodes epic that came to six `zl-v0.32.0-zodes.N` pre-release tags.
- `zpr-dev build` carries machinery that exists only to police the split:
  - gate 1 (shared-dep agreement);
  - gate 2 (freshness);
  - the lock dual-version scan;
  - `allow_pin_drift`;
  - capnp lockstep, which is checked by hand.
- `BUILD.md` documents traps that come only from the split: a local edit to
  common doesn't reach core; `[patch]` is silently ignored; URL moves must go
  bottom-up (org-zpr/zl-zipline#209).
- Code PRs and their docs PRs ship as pairs, and worktrees multiply (139 at the
  Zodes close-out).

In one repository with one Cargo workspace, a cross-cutting change becomes one
PR, one CI run and one review, and a build set becomes one commit sha.

## 2. Goals, non-goals, anti-goals

**Goals**

- One repository holds:
  - core, common, policy, vsapi, compiler, visaservice and utils;
  - demo and dev-tools;
  - the dev-context content (docs, plans, skills, `zpr-dev`).
- Every Rust crate is in one Cargo workspace with one `Cargo.lock`. Internal
  crates use path dependencies, so no internal crate is pinned by git tag.
- Each imported repository's full `zipline` history is kept, under its new
  subdirectory, so `git log` and `git blame` reach back past the migration.
- The code stays public, as a reference implementation that anyone can audit.
- Issues stay where they are, in the private `org-zpr/zl-zipline` tracker, and
  their numbers don't change.
- The machinery that existed only because of the split is deleted (§7).

**Non-goals**

- No upstream sync path, whether subtree merge or split. Rewriting history is
  acceptable.
- No refactoring, crate renames or behaviour changes beyond what the build
  wiring needs.
- `zl-zpr-coredns` stays its own repository. It has no build-time coupling;
  it talks to the visa service over HTTP at run time.
- `zl-zpr-rfcs` stays its own repository. It is an untouched mirror of upstream
  (0 commits ahead), written in LaTeX, and never changes in step with the code.

**Anti-goals** (failure even if everything builds)

- A binary that behaves differently after the move. The migration is
  plumbing; any behaviour change is a bug.
- Losing per-file history, which matters for an audited reference
  implementation.
- Breaking anything that refers to the old repositories: released tags whose
  manifests embed fork URLs, old build sets, PR and issue links, and
  `zipline`'s pinned commits. The forks are archived, never deleted.
- Old commit messages auto-linking `#N` to the wrong issue in the new
  repository (§5.3).

## 3. Approaches considered

| | Approach | Trade-off | Verdict |
|---|---|---|---|
| **A** | `git filter-repo` each fork's `zipline` into its own subdirectory, then merge all of them into one repo | Commit shas change. Per-path log and blame are kept. Tags can be renamed in the same pass. | **Chosen** |
| B | Import a snapshot with no history, and keep the archived forks as the historical record | Cheapest. Blame stops at the migration, which is wrong for a security codebase. | Rejected |
| C | Subtree merge that keeps the original shas | Its only benefit was syncing with upstream and splitting changes back out, which is now a non-goal. `git log -- core/` gets clumsier. | Rejected |

**Where it lives** (operator decision, option (c)): a **new public repository,
`org-zpr/zl-zpr`**. `org-zpr/zl-zipline` stays as it is: the private, code-free
issue tracker (26 open issues; issues are disabled on the forks). PRs keep
referring to tracker issues as `org-zpr/zl-zipline#N`, exactly as today.

Considered and rejected:

- **(a) Rename the private `zl-zipline` and push the code there.** Code and
  issues would share a repository, but the reference implementation would stop
  being publicly auditable, and the public forks would freeze while history up
  to the freeze stayed public anyway. Every zipline fetch would need
  credentials. macOS and Windows CI minutes would count against the Team plan,
  and code and secret scanning would be paid features.
- **(b) Make `zl-zipline` public.** That would publish about 300 private issues.

What public means for day-to-day work:

- **What may be published.** Everything pushed is published at once. The rule
  is a "Public code, private discussion" section in the monorepo's root
  `AGENTS.md`. It lands in the first PR after the import (operator decision).
- **Security fixes** go through GitHub private security advisories on
  `org-zpr/zl-zpr`, never through a public issue or PR before release.

## 4. Target layout

Each imported repository becomes one top-level directory, named after the
repository without its `zl-zpr-` prefix. Dev-context goes to the root because
its content (docs, `AGENTS.md`, skills) is about the whole tree. With this
naming, old paths map mechanically (`zl-zpr-core/X` → `core/X`) and each import
is a single `--to-subdirectory-filter`.

```text
zl-zpr/                      (new public org-zpr/zl-zpr; default branch: main)
├── Cargo.toml               workspace root, resolver 3, edition 2024, rust-version 1.98.1
├── Cargo.lock               the only lockfile
├── AGENTS.md  CLAUDE.md     from dev-context
├── docs/                    from dev-context (docs/, docs/plans/)
├── skills/                  from dev-context
├── zpr-dev/                 from dev-context
├── coredns.ref              the zl-zpr-coredns sha this tree works with (§5.8)
│                            (build-sets/ and workspace.yaml are deleted, see §5.8)
├── common/                  the `zpr` crate
├── policy/                  policy.capnp   (was a submodule of common)
├── vsapi/                   vs.capnp       (was a submodule of common)
├── utils/                   cbpf-rs, cslab, rcu, zpr-ext, zpr-utils
├── compiler/
├── visaservice/             incl. the Go zpr-dashboard module, unchanged
├── core/
├── demo/                    no licence of its own; the root Apache-2.0 LICENSE covers it (operator decision)
└── dev-tools/
```

The developer workspace holds `zl-zpr`, `zl-zpr-coredns` and `zl-zpr-rfcs` side by side.

## 5. Migration

### 5.1 Preconditions and freeze

- There are no open PRs in any fork (true on 2026-12-01; check again on the day).
- **Pins must equal tips.** Path dependencies build each library at its tip,
  but today's consumers link pinned tags. Those differ in one place:
  - The `zpr-utils` tip swaps `internet-checksum` for `ip4sum`
    (`src/net_defs.rs`) under the same version, 0.2.3, as the pinned
    `zpr-utils-v0.2.3`.
  - `cbpf-rs` differs only in its manifest.
  - Common, `rcu`, `cslab`, policy and vsapi match their pins.

  So the last fork-era round tags the `zpr-utils` (and `cbpf-rs`) tips and
  moves core and common to them through ordinary CI. Then the baseline below
  is exactly the code the monorepo builds.
- Cut a **baseline build set** from the fork tips:
  `zpr-dev build --tip --test all`, committed to `build-sets/`. This is the
  behaviour the monorepo must reproduce.
- Freeze the forks. Nothing merges into any fork after the baseline sha.

### 5.2 Import

1. For each fork, take a fresh clone of `zipline` and run
   `git filter-repo --to-subdirectory-filter <dir>`. Dev-context gets no
   subdirectory (§4).
2. Rewrite commit messages as in §5.3, and tags as in §5.4.
3. Merge every rewritten history into the empty repository with
   `--allow-unrelated-histories`. Either sequential merges or one octopus merge
   is fine (builder's call).
4. **Acceptance:** for each fork, the tree of `<dir>/` at the import commit is
   byte-identical to the fork's `zipline` tree at the baseline sha. Common's
   submodule gitlinks are the one expected difference. This is a scripted
   check, and its output goes in the PR description.

The import commit has no other changes. All restructuring comes after it, so
the tree comparison stays meaningful.

### 5.3 Commit-message links

Squash-merge subjects end in `(#148)`, meaning a PR *in the repository the
commit was made in*. Inside the new repository, GitHub would link that to
`zl-zpr` PR or issue `#148`, which is wrong. During filter-repo, rewrite every bare
`#N` in a message according to where the commit came from:

- commits reachable from upstream `main` → `org-zpr/zpr-<repo>#N`. Most `(#N)`
  references are of this kind: in core, 528 of 922 upstream commits carry one.
- fork-only commits → `org-zpr/zl-zpr-<repo>#N`.

Leave fully qualified references alone (for example `org-zpr/zl-zipline#237`
and `zl-zipline#237`). They point at the tracker, which is unchanged.

This can't be redone once anyone builds on the new shas, so the rewrite script
is reviewed before the import runs.

### 5.4 Tags

- Import only tags reachable from each fork's `zipline`. Rename each as
  `<dir>/<old-tag>`, for example `common/zl-v0.32.0` or `compiler/v0.21.0`.
  Tags inherited from upstream that are reachable get prefixed too; they are
  part of the history.
- The old tags stay valid in the archived forks. Old `Cargo.toml` files and old
  build sets pin them there.
- New release tags in the monorepo are one repository-wide line, `v<semver>`.
  Per-crate `[package] version` keeps its meaning from `BUILD.md` "Versions and
  tags": compatibility, not activity. The compiler's version is still the
  load-bearing one.
- **Version stamping must not change visibly.** `ph` sends its version on the
  wire (the `VERSION` TLV in `mgmt/requests.rs`), and the zipline pin notes
  quote it.
  - Core's and visaservice's `build-info` crates are byte-identical, and Cargo
    rejects two packages with the same name in one workspace. They merge into
    one shared crate. It takes the version from the *calling* binary's crate,
    not its own.
  - Each component keeps its own `[package] version` (`ph` 0.7.2, `vs` 0.22.1,
    and so on). There is no shared `[workspace.package] version`.
  - The `git describe` suffix (org-zpr/zl-zipline#64) uses `--match 'v*'`, so it ignores
    the prefixed history tags. A first `v*` tag is cut on the import commit, so
    the stamp never falls back to a bare sha.

### 5.5 Restructure (the commits after the import)

- Root `Cargo.toml` workspace with members:
  - every crate from common;
  - the five utils crates;
  - compiler;
  - visaservice's members;
  - core's members;
  - `zpr-dev`.
- Every git dependency between internal crates becomes a path dependency,
  declared once in `[workspace.dependencies]`.
- The capnp crates get one requirement in `[workspace.dependencies]`. That
  makes the lockstep rule structural.
- Merge the `[profile.*]` sections, since only the workspace root's profiles
  take effect.
  - Core's `release` sets `panic = "abort"`. Visaservice and the compiler
    unwind, and `vs` relies on it (`vs/src/listeners.rs` handles
    `JoinError::is_panic()`).
  - Cargo can't set `panic` per package, so `release` stays unwind, and a named
    profile `release-ph` (`inherits = "release"`, `panic = "abort"`) builds
    `ph` and `ph-cli`.
  - Neither side's behaviour changes. The cost is that `ph`'s output moves to
    `target/release-ph/`, and zipline's build scripts, CI and `zpr-dev build`
    follow it. They are being edited anyway.
- Remove common's submodules. Point `common/build.rs` at `../policy/` and
  `../vsapi/` (it uses `src_prefix("zpr-policy")` today).
- Fuzz crates (`core/fuzz`, `utils/cbpf-rs/fuzz`) may stay out of the
  workspace if they need nightly (builder's call).
- Per-component `Makefile`s keep working from their directory. A root
  `Makefile` drives the whole tree.
- Core's integration tests currently download a visa-service **release** by tag
  (`VISA_SERVICE_RELEASE` in `adapter.yml`). They now build it from the same
  tree.
- Each old `AGENTS.repo.md` becomes `<dir>/AGENTS.md` so agents pick it up
  when working in that directory.

### 5.6 CI

- Workflows live in this repository's `.github/workflows/`. They stop calling
  the upstream reusable workflows (`org-zpr/zpr-dev-tools`) and the
  `zl-zpr-dev-tools@v1.5` ones; anything still worth reusing moves in-tree.
- First version: build and test the whole workspace on every PR, including
  the macOS and Windows jobs core runs today. That's affordable because public
  repositories get free Actions minutes. Add path filters only if wall-clock
  time becomes a real problem.
- Turn on GitHub code scanning and secret scanning with push protection. Both
  are free on public repositories.
- Keep the compiler's release workflow, retargeted at the repository-wide tags.
- Keep the docs-only fast path that dev-context has today, if it has one.

### 5.7 Switch-over of everything that points at the forks

- **`org-zpr/zipline`** is a separate repository, so this is a separate PR
  there:
  - zipline's Linux build script (fetches core, visaservice, compiler and
    coredns tarballs);
  - zipline's macOS and Windows build scripts (the core tarball);
  - its unit-and-lint workflow (the compiler tarball);
  - the `zipline-cmd` `zpr-utils` git dependency;
  - the adapter README and package builders.

  Everything stays an unauthenticated download from a public repository. Only
  the URL changes, to `org-zpr/zl-zpr/archive/<sha>.tar.gz`, plus the
  directory prefix in paths (`adapter/ph` → `core/adapter/ph`, and `ph`'s
  output under `target/release-ph/`). The separate core, visaservice and
  compiler refs collapse to one sha. The coredns ref stays separate.
- **`zpr-dev`**: see §5.8.
- **pd and the agent workflow**: pd plans use one target for the monorepo
  instead of one per fork. Update `skills/zpr/SKILL.md`, the gh-pd-dev skill
  and the operator memory notes that describe
  per-fork merge sets.

### 5.8 `zpr-dev` after the move

Today's commands are `setup`, `update`, `status`, `sync`, `validate`,
`build` (with `--test` tiers) and `agent configure|status`. About 14k lines,
4.5k of them in `build/mod.rs` and 1.8k in `build/gates.rs`.

**Keep: `build` and its test tiers** (operator decision).

- **Build sets as files go away** (proposed, pending operator confirmation).
  A build set answered "which refs, across nine repositories, go together".
  In one repository a commit sha answers that, as long as the one remaining
  outside ref is pinned in-tree:
  - `coredns.ref` at the root holds the `zl-zpr-coredns` sha that this tree is
    known to work with. The demo and `zpr-dev build` both read it. It changes by
    ordinary PR, which is the right shape for coredns's run-time coupling to
    the visa service admin API.
  - `zpr-dev build [<ref>]`, defaulting to `HEAD`, builds that commit and the
    coredns it pins, in detached worktrees as today, and stages `dist/`.
  - The run report the emitted manifest carries today (resolved shas,
    toolchain, per-binary sha256, tier results and the skip notes) is still
    written to `dist/`. It is a run artefact and is not committed.
  - "Known good" becomes an annotated tag on the monorepo commit whose message
    carries that report's tier summary. Docs that cite
    `build-sets/2026-11-24.yaml` cite the tag instead.
  - `build-sets/` and the input manifest format are deleted. The old files stay
    in the archived dev-context fork with the `zpr-dev` that reads them.
- The monorepo's binaries come from one `cargo build` (plus the demo staging)
  instead of one recipe per repository.
- `zpr-dev` finds the CoreDNS checkout at `../zl-zpr-coredns`, beside the
  monorepo, by default, with a flag to override it. Since `setup` is gone,
  cloning it is a one-line README step.
- The `unit`, `netns` and `docker` tiers stay as they are. `unit` becomes
  `cargo test --workspace` plus the per-component `make test` targets that do
  more than cargo (for example visaservice's `pregen`).

**Delete: the commands that only existed to manage many checkouts.**

| Command / module | Why it goes | Replacement |
|---|---|---|
| `setup` | Cloned the forks side by side | `git clone` the monorepo (+ coredns) |
| `update` | Fetched and fast-forwarded every checkout | `git pull` |
| `status` | Showed every checkout's state at once | `git status` |
| `sync` / `generate.rs` | Rendered `AGENTS.md` into every repository | `AGENTS.md` files are committed in-tree |
| `validate` | Checked workspace health across checkouts | nothing; one checkout |
| `workspace.yaml`, most of `config.rs`/`git.rs` | The repository manifest | deleted |
| `build` gate 1, gate 2, lock scan, `allow_pin_drift`, `--allow-pin-drift` | Policed pins between repositories | impossible by construction (path deps, one lock) |
| `build` gate 3, `--gates-only` | Compiler vs `POLICY_MIN_COMPILER_*` | a workspace `cargo test` that reads both |
| `build --repo` | Built one repository and its prerequisites | `cargo build -p` |
| `agent configure\|status`, `hermes.rs` | Pointed Hermes at the shared skills | the skills directory is in-tree |

`agent configure|status` (Hermes) is deleted too (operator decision): its
only input, where the shared skills directory lives, is now a fixed path in
the repository.

The "Before you start: run `zpr-dev update`" instruction in `AGENTS.md`
becomes "`git pull`".

### 5.9 Archive the forks

Each fork gets a final commit on `zipline` with a README pointer to the
monorepo, and is then archived (read-only). Archive, don't delete:

- released tags embed fork URLs in their manifests;
- old build sets name fork shas;
- PR history and review threads live there.

## 6. Verification

- **Import:** the per-fork tree-equality check in §5.2.
- **Restructure:** `cargo build --workspace` and `cargo test --workspace` pass.
  Every per-component `make test` passes.
- **Behaviour:** the first monorepo `zpr-dev build --test all` passes (`unit`,
  `netns` with all fourteen scripts, and `docker` dns-demo), the same as the
  baseline set from §5.1.
- **External:** the zipline adapter build produces `ph`, `ph-cli` and `zplc`
  from the monorepo sha on Linux, macOS and Windows.
- **Links:** spot-check one fork-only and one upstream commit in `core/`
  history: they render as `org-zpr/zl-zpr-core#N` and `org-zpr/zpr-core#N`.
- **Versions:** `ph --version`, `vs --version` and `zplc --version` print the
  same version numbers as the baseline build.

## 7. What gets deleted (follow-up, same umbrella)

The project rule is that obsolete code paths go:

- **`zpr-dev`:** the deletions in §5.8, plus `spec-001-zpr-dev.md` (the
  workspace commands) and the gate sections of `spec-003-build.md`.
- **`BUILD.md`:** "Cross-repository dependencies", the tag and pin choreography
  in "Versions and tags" (rules 3 and 6), and the `[patch]` warnings.
- **`REPOSITORIES.md`:** the branch model, upstream sync, tag-prefix rules and
  the per-fork inventory. It is rewritten as a directory map.
- **The decision itself** is recorded under `BUILD.md` "Design decisions":
  permanent divergence, why approach A, and where the forks were archived.

Old build sets stay reproducible with the pre-migration `zpr-dev` from the
archived dev-context fork. The new `zpr-dev` does not read them.

## 8. Calls made in this document (not yet confirmed by the operator)

1. New repository name `org-zpr/zl-zpr` (that it is new and public is the
   operator's decision; the name is mine).
2. Default branch `main` (`zipline` existed only because `main` was the upstream
   mirror).
3. Directory names are the repository names without the prefix. Dev-context
   goes at the root.
4. Bare `#N` in history is rewritten to `zpr-<repo>#N` (upstream commits) or
   `zl-zpr-<repo>#N` (fork commits).
5. History tags become `<dir>/<tag>`. New releases use one `v<semver>` line.
6. CI builds everything on every PR until that is too slow.
7. Old build sets are reproducible only with the archived `zpr-dev`.
8. Build-set files are replaced by `coredns.ref`, `zpr-dev build [<ref>]`, and
   annotated "known good" tags (§5.8).
9. A pre-freeze round moves consumers to the utils tips (§5.1).
10. `release` stays unwind; `ph`/`ph-cli` build with a `release-ph` profile
    (§5.5).
11. One shared `build-info` crate; each binary keeps its own version number
    (§5.4).

## 9. Left to the builder

- Sequential merges or one octopus merge at import.
- Whether the fuzz crates are workspace members.
- How to merge the profiles, provided release binaries don't change in kind
  (same opt level, LTO and panic strategy as today per binary; check any
  conflict with the operator).
- How the workflows are split, the scripting of the tree-equality check, and
  the root `Makefile` targets.
- Ordering of the §7 deletions, as long as they land under the same umbrella.
