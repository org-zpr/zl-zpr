# ZPR Repository Layout

What each directory of this repository holds, how the pieces depend on one
another, and the two repositories that live beside it.

---

## Directory map

```text
zl-zpr/                 org-zpr/zl-zpr, default branch main
├── Cargo.toml          the one Cargo workspace (resolver 3, edition 2024)
├── Cargo.lock          the only lockfile
├── Makefile            make build / make test / make pregen for the whole tree
├── coredns.ref         the zl-zpr-coredns commit this tree works with
├── AGENTS.md  CLAUDE.md
├── docs/               cross-cutting technical documents (this file)
│   └── agents/         configuration the engineering agent skills read
├── skills/             agent workflows
├── zpr-dev/            the zpr-dev build tool
├── common/             the shared `zpr` crate
├── policy/             policy.capnp, the binary policy schema
├── vsapi/              vs.capnp, the visa service API schema
├── utils/              cbpf-rs, cslab, rcu, zpr-ext, zpr-utils, build-info
├── compiler/           zplc and zpdump
├── visaservice/        the visa service, its tools and the Go zpr-dashboard
├── core/               ph (the Zode), ph-cli, libnode2, integration tests
├── demo/               dns-demo, zpr-dev build's docker tier
└── dev-tools/          the Docker build images
```

The developer workspace holds three checkouts side by side:

```text
<workspace>/
├── zl-zpr/             this repository
├── zl-zpr-coredns/     CoreDNS with the zpr plugin (pinned by coredns.ref)
└── zl-zpr-rfcs/        the public ZPR RFCs
```

All three are public repositories in the [`org-zpr`](https://github.com/org-zpr)
organization. Issues are tracked in the private `org-zpr/zl-zipline`.

This repository was assembled in December 2026 from the separate `zl-zpr-*`
forks (`core/`, `common/`, `visaservice/`, and so on), each
imported with its history into the directory named after it without the
`zl-zpr-` prefix. The forks are archived; old `org-zpr/zl-zpr-<name>#N`
references in commit messages and documents point at them.

---

## How the pieces fit together

```text
policy/ ─┐                       (Cap'n Proto schemas, compiled by
vsapi/  ─┴─► common/              common/build.rs)
                │
                ├──► core/          the node
                └──► visaservice/   the visa service
                           ▲
           compiler/ ──────┘   emits the signed binary policy
                               the visa service evaluates
```

- **`common/` is the hub.** It packages the shared types (addresses,
  distinguished names, packet metadata, the NODE–VS API structures and the
  binary policy format) and compiles the schemas in `policy/` and `vsapi/`.
- **`core/` and `visaservice/` depend on `common/`** by path in the one
  workspace. One `Cargo.lock` means every crate sees the same versions.
- **`compiler/` closes the policy loop.** It compiles ZPL source into a signed
  binary policy that the visa service loads; the signing key must match the
  one the visa service is configured with.
- **`zl-zpr-coredns` depends on nothing here at build time.** It talks to the
  visa service over its admin HTTP API at run time, so the API contract, not a
  crate, is the coupling. `coredns.ref` names the commit known to work with
  this tree.
- **`utils/` and `dev-tools/` are leaves**: nothing in the protocol path
  depends on them beyond `build-info`, which stamps every binary's version.
- **`zl-zpr-rfcs` is the specification**, not code. Read it before changing
  protocol behaviour.

---

## The directories

### `core/`

Core ZPR components: `ph`, which runs a Zode (`ph zode`, its only mode), its
admin CLI `ph-cli`, and the integration tests that exercise a running ZPRnet.

```text
adapter/            ph, ph-cli and the admin API schema (the directory
                    name is historical: there is no separate adapter)
libnode2/           the node library
integration-test/   end-to-end tests and the platform test guides
docs/               SETUP.md, how to set up and run Zodes
diagrams/           architecture diagrams
fuzz/               fuzz targets
```

Inside `adapter/ph/src/`, `zbolt/` is ZBOLT, the NAT traversal protocol
that shares the ZDP socket ([ZBOLT.md](ZBOLT.md)); the rest of that directory
is ZDP, the link layer and the management plane ([ZDP.md](ZDP.md)). `fuzz/`
holds `fuzz_substrate_ingress` and `fuzz_zbolt_wire`.

`ph` and `ph-cli` ship with the `release-ph` profile (`panic = "abort"`).

> Pre-release: breaking changes may land without notice, and the end-to-end
> security features are not all implemented yet.

### `common/`

The shared `zpr` crate. Anything used by more than one ZPR service belongs
here rather than being duplicated.

- Shared Rust types: addresses, DNs, packet metadata, and the helpers for
  writing and serializing them.
- Feature-gated wrappers over the policy and VSAPI types.
- `build.rs` compiles `../policy/policy.capnp` and `../vsapi/vs.capnp`.

### `policy/` and `vsapi/`

`policy/policy.capnp` is the Cap'n Proto IDL for the ZPR policy descriptor,
the wire format `compiler/` emits and `libeval` consumes. `vsapi/vs.capnp`
describes the Visa Service API. Both are read by `common/build.rs`, and both
are pre-release: field names, types and structure may still change.

### `visaservice/`

The ZPR Visa Service: policy evaluation and visa issuance.

```text
vs                  the visa service itself (aka "v2vs")
libeval             the evaluator: compares described traffic to policy
                    to decide whether a visa is issued
zpt                 ZPR Policy Tester, a CLI for exercising libeval
vs-admin            CLI administration client for the vs HTTPS admin API
zpr-attr-server     reference attribute service (api = "zpr-attr/1")
zpr-dashboard       Go dashboard for monitoring visa service activity
admin-api-types     data structures shared by vs and vs-admin
integration-test    shell-based integration tests, including libeval
                    evaluation tests driven through zpt
tools               helper scripts, including zpr-pki for PKI operations
admin-http-api.txt  reference for the vs HTTPS admin API
config-example.yaml annotated example vs configuration
```

Needs OpenSSL, and a running Redis/Valkey at run time. Component-specific
agent instructions are in [`visaservice/AGENTS.md`](../visaservice/AGENTS.md).

`libeval` is where an issuance decision is actually made: changes there change
the security posture of the whole system. Its decisions are formally proven; read
[`visaservice/libeval/AGENTS.md`](../visaservice/libeval/AGENTS.md) first.

### `compiler/`

The ZPL compiler. `zplc` translates ZPL source into the binary policy the visa
service evaluates, and `zpdump` inspects a compiled policy.

```bash
zplc -k path/to/rsa-key.pem path/to/policy.zpl
```

The RSA key signs the binary policy and must match the key the visa service is
configured with. Configuration defaults to a `.zplc` file beside the `.zpl`
source; `-c` overrides it. `zpl.bnf` is the grammar, and `test-data/` holds
the compiler's ZPL fixtures.

### `utils/`

Utility crates that are not ZPR-specific and could stand alone, plus
`build-info`, which every binary uses for its `--version` string.

```text
build-info/  version and build metadata for every binary
cbpf-rs/     classic BPF handling
cslab/       an RCU-friendly concurrent slab allocator
rcu/         read-copy-update primitives
zpr-ext/     extension helpers
zpr-utils/   the utility crate itself
```

`cslab` and `rcu` are lock-free data structures verified under
[`loom`](https://docs.rs/loom); treat changes to them as concurrency-critical.

### `demo/`

[`demo/dns-demo`](../demo/dns-demo/README.md): DNS over ZPR, on Zodes, in
Docker. It is also `zpr-dev build`'s `docker` test tier.

### `dev-tools/`

The `docker/` images used for reproducible build environments.

### `zpr-dev/`

`zpr-dev build`, which builds and tests the whole binary set from one commit
of this repository and the CoreDNS commit it pins. See
[`zpr-dev/README.md`](../zpr-dev/README.md) and [BUILD.md](BUILD.md).

---

## The side repositories

### `zl-zpr-coredns`

CoreDNS built with the `zpr` plugin: it answers AAAA queries for ZPL service
names by asking the visa service's admin API for the service's ZPR address, so
a ZPR endpoint can reach a service by name. Written in Go. `make build` clones
CoreDNS at a pinned tag and compiles the plugin into `bin/coredns`. See
[DNS.md](DNS.md) for how it fits together.

`coredns.ref` at the root of this repository holds the full sha of the
`zl-zpr-coredns` commit this tree is known to work with; `zpr-dev build` and
the DNS demo build that commit. Change it by an ordinary commit here.

### `zl-zpr-rfcs`

The publicly available RFCs for Zero-trust Packet Routing. This is the
architectural source of truth; the code implements what the RFCs describe.

Start here:

| RFC | Topic |
|---|---|
| 12 | ZPR overview: the problem and the approach |
| 4 | Terminology: the glossary for everything else |
| 15 | ZPL policy language overview |
| 16 | ZPR's concept of identity |

PDFs live under `pdf/`; they build from source via the Docker image in
`tools/`. Not every internal RFC is published.

---

## Where instructions belong

Instructions for one component belong in that component's `README.md` or
`AGENTS.md`. Cross-cutting architecture belongs in this `docs/` directory.
A design decision belongs in the `## Design decisions` section of the spec that
owns it; one that spans components, or is about process, belongs in
[DECISIONS.md](DECISIONS.md), which also indexes the specs' sections.
