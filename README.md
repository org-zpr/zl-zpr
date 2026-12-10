# ZPR

ZPR (Zero-trust Packet Routing) is a secure networking system: every packet on
a ZPRnet travels under a visa that a visa service issued against a written
policy, and a Zode enforces it. This repository, `org-zpr/zl-zpr`, is a
**reference implementation**: it favours readable, auditable code over clever
code.

The architecture is specified in the public RFCs, in the
[`org-zpr/zl-zpr-rfcs`](https://github.com/org-zpr/zl-zpr-rfcs) repository.
Start with RFC 12 (overview) and RFC 4 (terminology);
[`docs/SYSTEM_OVERVIEW.md`](docs/SYSTEM_OVERVIEW.md) and
[`docs/TERMINOLOGY.md`](docs/TERMINOLOGY.md) describe how this code implements
them.

> Pre-release: breaking changes may land without notice, and the end-to-end
> security features are not all implemented yet.

---

## Layout

```text
core/          ph (the Zode), ph-cli, libnode2, the netns integration tests
visaservice/   the visa service, its evaluator, tools and Go dashboard
compiler/      zplc, the ZPL policy compiler, and zpdump
common/        the shared zpr crate
policy/ vsapi/ the Cap'n Proto schemas
utils/         stand-alone utility crates and build-info
demo/          dns-demo: DNS over ZPR in Docker
zpr-dev/       zpr-dev build: build and test the whole binary set
dev-tools/     Docker build images
docs/          cross-cutting technical documents
skills/        agent workflows
coredns.ref    the zl-zpr-coredns commit this tree works with
```

[`docs/LAYOUT.md`](docs/LAYOUT.md) describes each directory and how they
depend on one another.

---

## Quick start

Clone this repository and the CoreDNS plugin repository side by side:

```bash
mkdir <workspace> && cd <workspace>
git clone https://github.com/org-zpr/zl-zpr.git
git clone https://github.com/org-zpr/zl-zpr-coredns.git
cd zl-zpr
```

Install the prerequisites listed in [`docs/BUILD.md`](docs/BUILD.md) (a Rust
toolchain, `make`, `capnproto`, OpenSSL and libpcap headers, Go), then:

```bash
make build                      # every crate, plus ph and ph-cli (release-ph)
make test                       # every crate's tests, plus the visa service's Go and script tests
cargo install --path zpr-dev    # install zpr-dev
zpr-dev build                   # build and test HEAD and the CoreDNS commit in coredns.ref
```

The Rust version is pinned in `rust-toolchain.toml`; rustup installs it on
the first `cargo` run in this tree.

`zpr-dev build` never fetches: the CoreDNS checkout beside this one (or the
one named with `--coredns`) must already contain the commit `coredns.ref`
names. `zpr-dev build --help` lists its options, and
[`zpr-dev/README.md`](zpr-dev/README.md) explains a run and its report.

---

## Changing the Rust version

The toolchain version is written in four places. Change all four in one PR:

1. `rust-toolchain.toml`: `channel`. This is the compiler that local builds
   and every CI job use.
2. The root `Cargo.toml`: `rust-version` under `[workspace.package]`. Every
   workspace crate inherits it.
3. `utils/cbpf-rs/fuzz/Cargo.toml`: `rust-version`. This fuzz crate is
   outside the workspace, so it cannot inherit.
4. `dev-tools/docker/dev-env/Dockerfile`: `ARG RUST_VERSION`. Also bump
   `this.version` beside it. Merging the change to `main` publishes the
   image.

Then build with the new compiler (`make build`, `make test`, and
`cargo clippy --workspace --all-targets`) and fix what it reports before you
push.

---

## Documentation

- [`AGENTS.md`](AGENTS.md): coding rules, what may be published, and which
  document to read for which task.
- [`docs/`](docs/): the cross-cutting technical documents. Building, testing
  and CI are in [`docs/BUILD.md`](docs/BUILD.md).
- Each component's own `README.md`.

---

## Reporting a vulnerability

Do not open a public issue, pull request or discussion about a security
vulnerability. Report it privately through GitHub's private vulnerability
reporting: the **Report a vulnerability** button on this repository's
**Security** tab.

---

## Licence

Apache License 2.0; see [`LICENSE`](LICENSE). Components that carry their own
`LICENSE` file are licensed under that file.
