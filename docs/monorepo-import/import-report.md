# Monorepo import (T5)

Run on 2026-12-01 against the frozen `zipline` heads in `baseline.env`, with the
import tools at commit `0c2f1b3` (the tools under `docs/monorepo-import/`). Before
the run, every fork's `zipline` head equalled `baseline.env`
(`git ls-remote`), and both unit tests passed. All paths below are relative to the
directory the tools ran in: `out/` is the monorepo, `work/` the per-fork clones.

## baseline.env

```
core=60999a1123494c3a98e8fccf190a280c502550df
common=3cfc0f1cc14612c764561f06b295d6eedad2e82e
policy=bf5d9e9b8a1f80a1ba0b4171bac6fe324fc96337
vsapi=4feb6b86569b36a6b2d0d58352c38b0e3bafb6e9
compiler=a6a8580ba7a9294a35fd1d9e1ded78d3ce321531
visaservice=1151f7d699bf8036d408cf9ad94d24b746e92dbf
utils=3879971d30d5eb77afc636df23aa43cdcae21aaf
demo=ed6929e15688cbfbf8a67ceb3e597770c6ce7b60
dev-tools=3774981191732ac0d33436d9947094d4c7993998
dev-context=e403c640b192b3afc7ceb2b09150988caa1f7625
```

## verify-trees.sh output (exit 0)

```
OK core feaa0b138031802ff963dddc2a6f989e74af3a0f
OK common 9caff0b8f716af4c432ae26a1a23343de2dba094
OK policy 9e6efe61bff77f8df0f1a209cba052c615d42235
OK vsapi 13ea6a634fdbe48be6582d8fd8db8f9496943958
OK compiler cfb7abb8346e7ee3435bef82c96dbcbf8142e923
OK visaservice a679ab4509aae89a01461452c4556b8901221e03
OK utils d24d816347af2fbb7fc995f9a6fea13ed824d347
OK demo 9b31f9302c063d4faa5f0b0785e72fcb59d5ce44
OK dev-tools 3116ddf815c3571d0d59f84e8baa17f9a9982461
OK dev-context 4aa14ca630a397bbb29092d3f754cdc3f4f1bf09
```

Root of `out`: `.gitignore` `AGENTS.md` `CLAUDE.md` `LICENSE` `README.md` `build-sets` `common` `compiler` `core` `demo` `dev-tools` `docs` `policy` `skills` `utils` `visaservice` `vsapi` `workspace.yaml` `zpr-dev` 

That is dev-context's root entries plus the nine fork directories, and nothing else.

## History

- `out` main: 2490 commits = 2481 imported commits + 9 import merges. Every fork kept every commit (rewritten count = original count):

| dir | commits |
|---|---|
| core | 1102 |
| common | 202 |
| policy | 41 |
| vsapi | 72 |
| compiler | 203 |
| visaservice | 306 |
| utils | 143 |
| demo | 125 |
| dev-tools | 69 |
| dev-context | 218 |

- Import commit: `b62d118802720940be6aaa95d5dd8f51beb54673`.
- `v0.1.0`: annotated tag object `8eb1f1c1be25ecf83f561c256545cf3d7a119624`, peels to `b62d118802720940be6aaa95d5dd8f51beb54673` (the import commit). Message: "Import of the ten zl-zpr forks at their frozen zipline heads".
- First-parent log, top ten (the nine import merges on dev-context's tip):

```
b62d1188 Import org-zpr/zl-zpr-vsapi zipline at 4feb6b86569b36a6b2d0d58352c38b0e3bafb6e9
b52bf056 Import org-zpr/zl-zpr-visaservice zipline at 1151f7d699bf8036d408cf9ad94d24b746e92dbf
c6861cd6 Import org-zpr/zl-zpr-utils zipline at 3879971d30d5eb77afc636df23aa43cdcae21aaf
7cb14b66 Import org-zpr/zl-zpr-policy zipline at bf5d9e9b8a1f80a1ba0b4171bac6fe324fc96337
0a8498c2 Import org-zpr/zl-zpr-dev-tools zipline at 3774981191732ac0d33436d9947094d4c7993998
5be4dcb8 Import org-zpr/zl-zpr-demo zipline at ed6929e15688cbfbf8a67ceb3e597770c6ce7b60
ba360334 Import org-zpr/zl-zpr-core zipline at 60999a1123494c3a98e8fccf190a280c502550df
b4eb3546 Import org-zpr/zl-zpr-compiler zipline at a6a8580ba7a9294a35fd1d9e1ded78d3ce321531
19ebed98 Import org-zpr/zl-zpr-common zipline at 3cfc0f1cc14612c764561f06b295d6eedad2e82e
596c8139 Monorepo baseline build set (2026-12-01) (org-zpr/zl-zpr-dev-context#143)
```

## Tags

| prefix | tags |
|---|---|
| common | 53 |
| compiler | 12 |
| core | 10 |
| demo | 3 |
| dev-tools | 15 |
| policy | 23 |
| utils | 21 |
| visaservice | 33 |
| vsapi | 21 |

- Prefixed tags: 191. Each prefix count equals the number of tags reachable from that fork's baseline sha. Dev-context has no tags.
- Unprefixed tags: one, `v0.1.0`. Total: 192.
- Annotated tags: 8 (seven imported, plus `v0.1.0`).

## Sample rewritten subjects

Five per directory, original -> rewritten, newest first, where the subject changed: three from commits reachable from upstream `main` and two fork-only commits. Abbreviated shas of the same repository are rewritten by filter-repo to the new shas.

### core

- upstream: `Bump zpr-ext to v0.5.4 (nix 0.31) (#1409)`  
  -> `Bump zpr-ext to v0.5.4 (nix 0.31) (org-zpr/zpr-core#1409)`
- upstream: `Keep TUN packet info enabled with tokio-tun 0.15 (#1409)`  
  -> `Keep TUN packet info enabled with tokio-tun 0.15 (org-zpr/zpr-core#1409)`
- upstream: `Adapt macOS TUN fcntl call to nix 0.31 AsFd API (#1409)`  
  -> `Adapt macOS TUN fcntl call to nix 0.31 AsFd API (org-zpr/zpr-core#1409)`
- fork: `Pins equal tips: cbpf-rs-v0.2.1, zpr-utils-v0.2.4; CI on zl-zpr-dev-tools v1.5.1 (zl-zipline#300) (#152)`  
  -> `Pins equal tips: cbpf-rs-v0.2.1, zpr-utils-v0.2.4; CI on zl-zpr-dev-tools v1.5.1 (zl-zipline#300) (org-zpr/zl-zpr-core#152)`
- fork: `Merge pull request #151 from org-zpr/mkolehmainen/297-win-nd`  
  -> `Merge pull request org-zpr/zl-zpr-core#151 from org-zpr/mkolehmainen/297-win-nd`

### common

- upstream: `Pin rust-version 1.98.1 and use zpr-dev-tools v1.5.0 CI (#70)`  
  -> `Pin rust-version 1.98.1 and use zpr-dev-tools v1.5.0 CI (org-zpr/zpr-common#70)`
- upstream: `improved test coverage (#69)`  
  -> `improved test coverage (org-zpr/zpr-common#69)`
- upstream: `Fix RUSTSEC-2026-0204: bump crossbeam-epoch to 0.9.20 (#67)`  
  -> `Fix RUSTSEC-2026-0204: bump crossbeam-epoch to 0.9.20 (org-zpr/zpr-common#67)`
- fork: `Zodes: merge feature/zodes into zipline (zl-zipline#237) (#19)`  
  -> `Zodes: merge feature/zodes into zipline (zl-zipline#237) (org-zpr/zl-zpr-common#19)`
- fork: `Merge S1 PR head bf335f7 (org-zpr/zl-zpr-common#18) into feature/zodes`  
  -> `Merge S1 PR head ace0eed (org-zpr/zl-zpr-common#18) into feature/zodes`

### policy

- upstream: `add linkConds to CPolicy (#33) (#34)`  
  -> `add linkConds to CPolicy (org-zpr/zpr-policy#33) (org-zpr/zpr-policy#34)`
- upstream: `support for richer trusted service definition (#32)`  
  -> `support for richer trusted service definition (org-zpr/zpr-policy#32)`
- upstream: `send pr notifications into slack (#30)`  
  -> `send pr notifications into slack (org-zpr/zpr-policy#30)`
- fork: `policy.capnp: document unset Peering substrate; add Policy.transitNodes (#3) (#4)`  
  -> `policy.capnp: document unset Peering substrate; add Policy.transitNodes (org-zpr/zl-zpr-policy#3) (org-zpr/zl-zpr-policy#4)`
- fork: `policy.capnp: document unset Peering substrate; add Policy.transitNodes (#3)`  
  -> `policy.capnp: document unset Peering substrate; add Policy.transitNodes (org-zpr/zl-zpr-policy#3)`

### vsapi

- upstream: `Add zprAddr to Link struct (#33) (#35)`  
  -> `Add zprAddr to Link struct (org-zpr/zpr-vsapi#33) (org-zpr/zpr-vsapi#35)`
- upstream: `Include bootstrap visas in topology messages (#32)`  
  -> `Include bootstrap visas in topology messages (org-zpr/zpr-vsapi#32)`
- upstream: `new field (#31)`  
  -> `new field (org-zpr/zpr-vsapi#31)`
- fork: `Zodes: merge feature/zodes into zipline (zl-zipline#237) (#9)`  
  -> `Zodes: merge feature/zodes into zipline (zl-zipline#237) (org-zpr/zl-zpr-vsapi#9)`
- fork: `vs.capnp: requestBootstrapVisas carries observedAddr (zl-zipline#264) (#8)`  
  -> `vs.capnp: requestBootstrapVisas carries observedAddr (zl-zipline#264) (org-zpr/zl-zpr-vsapi#8)`

### compiler

- upstream: `Pin rust-version 1.98.1 and use zpr-dev-tools v1.5.0 CI workflow (#152)`  
  -> `Pin rust-version 1.98.1 and use zpr-dev-tools v1.5.0 CI workflow (org-zpr/zpr-compiler#152)`
- upstream: `Clear cargo-audit warnings: anyhow 1.0.104, chacha20 0.10.2 (#151)`  
  -> `Clear cargo-audit warnings: anyhow 1.0.104, chacha20 0.10.2 (org-zpr/zpr-compiler#151)`
- upstream: `Reserve the zpr. sub-namespace from declared trusted services (#146) (#147)`  
  -> `Reserve the zpr. sub-namespace from declared trusted services (org-zpr/zpr-compiler#146) (org-zpr/zpr-compiler#147)`
- fork: `Zodes: merge feature/zodes into zipline (zl-zipline#237) (#30)`  
  -> `Zodes: merge feature/zodes into zipline (zl-zipline#237) (org-zpr/zl-zpr-compiler#30)`
- fork: `Merge S1 PR head d4f0905 (org-zpr/zl-zpr-compiler#29) into feature/zodes`  
  -> `Merge S1 PR head 1cf0a5e (org-zpr/zl-zpr-compiler#29) into feature/zodes`

### visaservice

- upstream: `Set rust-version = 1.98.1 and use zpr-dev-tools v1.5.0 workflows (#335)`  
  -> `Set rust-version = 1.98.1 and use zpr-dev-tools v1.5.0 workflows (org-zpr/zpr-visaservice#335)`
- upstream: `switch to the zpr-dev-context framework (#323)`  
  -> `switch to the zpr-dev-context framework (org-zpr/zpr-visaservice#323)`
- upstream: `bump cargo version to 0.19.0 (#332)`  
  -> `bump cargo version to 0.19.0 (org-zpr/zpr-visaservice#332)`
- fork: `cargo lock (#86)`  
  -> `cargo lock (org-zpr/zl-zpr-visaservice#86)`
- fork: `Merge pull request #85 from org-zpr/mk/v0221`  
  -> `Merge pull request org-zpr/zl-zpr-visaservice#85 from org-zpr/mk/v0221`

### utils

- upstream: `Pin rust-version 1.98.1 and bump CI workflows to zpr-dev-tools v1.5.0 (#12)`  
  -> `Pin rust-version 1.98.1 and bump CI workflows to zpr-dev-tools v1.5.0 (org-zpr/zpr-utils#12)`
- upstream: `rcu: fix RUSTSEC-2026-0204 (crossbeam-epoch 0.9.18 -> 0.9.20) (#9)`  
  -> `rcu: fix RUSTSEC-2026-0204 (crossbeam-epoch 0.9.18 -> 0.9.20) (org-zpr/zpr-utils#9)`
- upstream: `add rsa_sign (#6)`  
  -> `add rsa_sign (org-zpr/zpr-utils#6)`
- fork: `Merge pull request #12 from org-zpr/feature/monorepo-pins`  
  -> `Merge pull request org-zpr/zl-zpr-utils#12 from org-zpr/feature/monorepo-pins`
- fork: `Merge pull request #11 from org-zpr/feature/rcubox-drop`  
  -> `Merge pull request org-zpr/zl-zpr-utils#11 from org-zpr/feature/rcubox-drop`

### demo

- upstream: `Mk/multinode demo (#20)`  
  -> `Mk/multinode demo (org-zpr/zpr-demo#20)`
- upstream: `stack of iot demo (#18)`  
  -> `stack of iot demo (org-zpr/zpr-demo#18)`
- upstream: `Ort/mqtts for stubs (#14)`  
  -> `Ort/mqtts for stubs (org-zpr/zpr-demo#14)`
- fork: `Zodes: merge feature/zodes into zipline (zl-zipline#237) (#12)`  
  -> `Zodes: merge feature/zodes into zipline (zl-zipline#237) (org-zpr/zl-zpr-demo#12)`
- fork: `dns-demo: drop --advertised-substrate-addr; the relay observes each Zode (zl-zipline#264) (#11)`  
  -> `dns-demo: drop --advertised-substrate-addr; the relay observes each Zode (zl-zipline#264) (org-zpr/zl-zpr-demo#11)`

### dev-tools

- upstream: `Pin Rust toolchain to 1.98.1 in CI workflows and dev-env image (#53)`  
  -> `Pin Rust toolchain to 1.98.1 in CI workflows and dev-env image (org-zpr/zpr-dev-tools#53)`
- upstream: `first pass a simple go builder (#54)`  
  -> `first pass a simple go builder (org-zpr/zpr-dev-tools#54)`
- upstream: `add ability to specify features for rust builds (#52)`  
  -> `add ability to specify features for rust builds (org-zpr/zpr-dev-tools#52)`
- fork: `Merge pull request #3 from org-zpr/feature/monorepo-pins`  
  -> `Merge pull request org-zpr/zl-zpr-dev-tools#3 from org-zpr/feature/monorepo-pins`
- fork: `Merge pull request #2 from mkolehmainen/mk/fix-docs`  
  -> `Merge pull request org-zpr/zl-zpr-dev-tools#2 from mkolehmainen/mk/fix-docs`

### dev-context

- upstream: `copy in a basic rust skill (#12)`  
  -> `copy in a basic rust skill (org-zpr/zpr-dev-context#12)`
- upstream: `remove the OIDC feature record (#10)`  
  -> `remove the OIDC feature record (org-zpr/zpr-dev-context#10)`
- upstream: `docs: OIDC design spec and multi-repo implementation plan (#9)`  
  -> `docs: OIDC design spec and multi-repo implementation plan (org-zpr/zpr-dev-context#9)`
- fork: `Monorepo baseline build set (2026-12-01) (#143)`  
  -> `Monorepo baseline build set (2026-12-01) (org-zpr/zl-zpr-dev-context#143)`
- fork: `latest build set (#142)`  
  -> `latest build set (org-zpr/zl-zpr-dev-context#142)`

## Size

```
count: 19
size: 76.00 KiB
in-pack: 26788
packs: 10
size-pack: 16.01 MiB
prune-packable: 0
garbage: 0
size-garbage: 0 bytes
```

## Known residuals

These were found in the dry run and accepted with the tools, with no per-commit overrides. They are still present:

- Core fork commit "Merge upstream main (#1410 actor authorization) into zipline" cites upstream PR 1410. 1410 is not a fork number, so each mention became `org-zpr/zl-zipline#1410`, though it means `org-zpr/zpr-core#1410`.
- Dev-context messages that mention a GitHub Project ("org project #6", "project #1") turned those numbers into issue links.
- Tag messages are not rewritten. Of the imported annotated tags, only `common/zl-v0.32.0-zodes.1` has a bare `#N` (`#217`, `#225`). They mean tracker issues and are left as written.
- `#N` glued to `/ - . &` or to a word is left alone (for example `pre-#142`).

## Push

`main` and all tags were pushed to `org-zpr/zl-zpr`, then checked with `git ls-remote` against `out/`:

- Remote `refs/heads/main` is `b62d118802720940be6aaa95d5dd8f51beb54673`, which equals local `main` (the import commit).
- Remote tags: 192, which equals the local count. Every remote tag ref, and every peeled `^{}` entry, is identical to the local one.
- Remote `refs/tags/v0.1.0` is tag object `8eb1f1c1be25ecf83f561c256545cf3d7a119624`, and `v0.1.0^{}` is `b62d118802720940be6aaa95d5dd8f51beb54673`.
