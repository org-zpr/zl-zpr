# SPEC-000: ZPR Development Environment (parent spec)

Status: current for the context layout (§2) and the tool's principles (§3).

This is the parent design document for the shared development context and the
`zpr-dev` tool. It was first written for a workspace of separate checkouts —
a context repository, `zl-zpr-dev-context`, beside one checkout per source
repository, listed in a `workspace.yaml` manifest — and a `zpr-dev` that
cloned, updated, validated and generated agent context across them (`setup`,
`update`, `status`, `sync`, `validate`, `agent`). That design was removed when
the repositories were merged into one (`org-zpr/zl-zipline#310`,
`org-zpr/zl-zipline#311`); its full text is in this file's git history.

The development environment is now this repository, `zl-zpr`, plus a checkout
of `zl-zpr-coredns` beside it. The one command `zpr-dev` has is specified in
[`spec-003-build.md`](spec-003-build.md); where the two disagree, spec-003
governs.

## 1. Purpose

The shared development environment serves both human developers and
software-development agents such as Hermes, Codex and Claude.

The goals are:

1. Maintain one canonical source of ZPR development context.
2. Make the same context available to human developers and development agents.
3. Keep component-specific instructions close to the component that owns them.
4. Avoid maintaining duplicate copies of shared agent instructions.
5. Keep technical documentation usable independently of any particular agent framework.
6. Allow agent-specific skills to be versioned, reviewed, and shared through Git.

---

## 2. Configuration Decisions

### 2.1 Configuration 1: Development context at the repository root

The shared ZPR development context SHALL live at the root of the `zl-zpr`
repository, beside the source it describes.

Layout:

```text
zl-zpr/
├── AGENTS.md
├── docs/
│   ├── SYSTEM_OVERVIEW.md
│   ├── REPOSITORIES.md
│   ├── TERMINOLOGY.md
│   ├── BUILD.md
│   └── ...
├── skills/
│   ├── zpr/
│   │   └── SKILL.md
│   └── ...
├── coredns.ref          # the zl-zpr-coredns commit this tree pins
├── compiler/  core/  visaservice/  demo/  ...
└── zpr-dev/
```

The root is the canonical source for:

- cross-component development instructions;
- architecture and terminology;
- the directory and repository inventory;
- common build and test procedures;
- agent-oriented skills that apply across ZPR components.

Because context and code are in one repository, a change and the
documentation it needs land in the same pull request.

---

### 2.2 Configuration 2: Separate instructions, documentation, and skills

The repository SHALL distinguish among three kinds of information:

```text
AGENTS.md   -> instructions that should usually be in agent context
docs/       -> technical knowledge loaded when relevant
skills/     -> specialized, repeatable agent workflows
```

`AGENTS.md` SHOULD remain concise.

It SHOULD contain:

- essential ZPR terminology;
- important architectural facts;
- development conventions;
- component relationships;
- instructions telling an agent which deeper documents to consult for particular tasks.

It SHOULD NOT attempt to contain the complete ZPR technical documentation.

Example:

```markdown
## Visa Service

The Visa Service evaluates policy and issues visas.

Before modifying visa issuance, revocation, or caching behavior, read:

- `docs/VISA_SERVICE.md`
- `docs/SECURITY_MODEL.md`
```

This keeps always-loaded agent context small while preserving access to detailed documentation.

---

### 2.3 Configuration 3: The local checkouts

The normal local development environment is two checkouts side by side:

```text
<parent>/
├── zl-zpr/              this repository
└── zl-zpr-coredns/      the CoreDNS plugin repository (Go)
```

`zl-zpr` is one Cargo workspace with one `Cargo.lock` and one root `target/`.
`zl-zpr-coredns` stays a separate repository; `coredns.ref` at the root of
`zl-zpr` names the commit of it that the tree is known to work with. Tools
that need the CoreDNS checkout (`zpr-dev build`, `demo/dns-demo/Makefile`)
look for it at `../zl-zpr-coredns` by default and accept an override.

---

### 2.4 Configuration 4: The root AGENTS.md is canonical

The canonical `AGENTS.md` SHALL live at the repository root.

A component directory MAY contain its own `AGENTS.md` (for example
`visaservice/AGENTS.md`). It SHOULD contain only information owned by that
component, and SHALL NOT repeat the shared instructions.

For example, a component `AGENTS.md` might contain:

```markdown
# Visa Service

This directory implements the Visa Service.

Before changing issuance behavior, consult the shared documents:

- docs/VISA_SERVICE.md
- docs/SECURITY_MODEL.md

Component-specific commands:

- `cargo test -p vs`
- `make -C visaservice test-integration`
```

---

### 2.5 Configuration 5: Technical documentation remains ordinary documentation

Technical documentation SHALL remain under `docs/` rather than being hidden inside agent skills.

This allows the same material to be used by:

- Hermes;
- Codex;
- Claude;
- other development agents;
- developers reading the files directly;
- documentation tooling;
- code review.

Skills MAY reference these documents.

For example:

```markdown
Before debugging visa issuance, read:

../../docs/VISA_SERVICE.md
../../docs/SECURITY_MODEL.md
```

---

### 2.6 Configuration 6: Shared skills are version-controlled

Cross-component development skills SHALL live under the root `skills/`
directory.

An agent that takes external skill directories (Hermes, for example) SHOULD
be configured to use that directory directly. Conceptually:

```yaml
skills:
  external_dirs:
    - <repository root>/skills
```

This means edits to a shared skill occur directly inside the Git checkout and can be reviewed with normal Git tools.

Component-specific skills SHOULD remain inside the component that owns them, preferably under:

```text
.agents/skills/
```

when compatibility with multiple agent systems is desired.

---

## 3. `zpr-dev` Tool

`zpr-dev` builds and tests the whole ZPR binary set from one commit of this
repository and the CoreDNS commit it pins. Its one command, `build`, is
specified in [`spec-003-build.md`](spec-003-build.md).

It is not a build system and does not replace Git or the repository's own
`Makefile`s: it drives them.

It is written in Rust, like most of ZPR, and shells out to the installed `git`
command rather than reimplementing Git operations.

It SHALL preserve user state conservatively. In particular, it SHALL NOT:

- fetch, reset, switch branches in, or build inside a live checkout;
- delete branches;
- discard local changes;
- force-push;
- rebase;
- rewrite user-managed configuration unrelated to ZPR.

---

## 4. Component-Specific Documentation

Not all documentation belongs in the root `docs/`.

A useful rule is:

```text
Cross-component architectural knowledge
    -> docs/

Implementation details owned by one component
    -> that component's docs/ (for example core/docs/)

Instructions required whenever working on one component
    -> that component's AGENTS.md
```

For example:

```text
docs/ZDP.md
```

might describe ZDP architecture and protocol relationships.

Meanwhile:

```text
core/docs/zdp-implementation.md
```

might explain the specific Rust modules implementing ZDP in core.

The shared document MAY point to component-owned documentation.

---

## 5. Agent Behavior

The root `AGENTS.md` SHOULD direct agents to consult deeper documentation conditionally.

Example:

```markdown
## Required reading by task

When working on ZPL syntax or semantics:
- read `docs/ZPL.md`

When changing routing:
- read `docs/ROUTING.md`
- read `docs/ZDP.md`

When changing authentication or visa issuance:
- read `docs/SECURITY_MODEL.md`
- read `docs/VISA_SERVICE.md`
```

This allows agent context to grow only when the task requires it.

---

## 6. Security and Secrets

The repository is public. Its development context SHALL NOT contain:

- API tokens;
- SSH private keys;
- cloud credentials;
- passwords;
- private certificates;
- developer-specific secrets.

Documentation MAY reference the names of required environment variables or secret-management procedures.

For example:

```text
GITHUB_TOKEN
AWS_PROFILE
ZPR_TEST_CA
```

but SHALL NOT contain their values.
