# ZPR

The ZPR system is a REFERENCE IMPLEMENTATION.  That means:
- Code should favor readability over clever succinctness.
- Code must to be appropriately commented.


The ZPR system is a secure networking system.  That means:
- Code must be auditable.
- Follow established best practices for building secure software.


Additional coding guidelines:
- Use the DRY principle, favor code reuse and refactor aggressively to achieve this.
- Unit test everything. When a bug is found, before fixing it write a test that fails.
- Unless a function is exceedingly trivial, every function should have a comment explaining what it does.
- Do not leave obsoleted or unused code paths in the code.


## Public code, private discussion

The code repository `org-zpr/zl-zpr`, and also `zl-zpr-coredns`, `zl-zpr-rfcs`
and the archived `zl-zpr-*` forks, are **public**. The issue tracker
`org-zpr/zl-zipline`, the product repository `org-zpr/zipline`, and the org
project boards are **private**. Anything you write into a public repository is
published the moment it is pushed: commits and their messages, branch names,
PR titles and bodies, review comments and replies, code comments, docs, test
fixtures and build reports. Force-pushing or deleting afterwards does not
unpublish it.

In a public repository, never write:

- internal host or machine names, IP addresses, or network names of test or
  deployment hosts (use a role: "the Windows test host", "the relay");
- paths on an operator's or developer's machine (`/home/<user>/...`,
  `~/src/...`, worktree locations);
- names of customers, partners or people outside the project, or deployment
  details of `org-zpr/zipline`;
- credentials, keys, tokens, or anything that looks like one, even expired;
- content quoted or summarized from a private issue, project board or the
  `zipline` repository, beyond what the change itself needs to explain.
  Referring to a private issue by number (`org-zpr/zl-zipline#N`) is fine.

**Security vulnerabilities** are never described in a public issue, PR,
commit message or comment before the fix is released. Stop and ask the
operator. The fix goes through a GitHub private security advisory on
`org-zpr/zl-zpr`.

Documentation and code comments don't cite pd plan, task or gate ids (or
pd URLs): those resolve for one logged-in user only. State the decision,
with who made it and when where that matters ("operator decision,
2026-12-14"), and cite a tracker issue (`org-zpr/zl-zipline#N`) where the
history is needed.

When unsure whether something is safe to publish, leave it out and ask.


## INDEX

Paths are relative to the root of this repository.

- `docs/` -> technical knowledge loaded when relevant. `docs/LAYOUT.md` maps every directory.
- `docs/plans/` -> master plans that are **in flight**: ordering, interface contracts, per-issue scope and acceptance criteria. A simple feature planned in `pd` has no file here; its plan is the pd plan body. Master plans are optional, for complicated multi-issue features. A plan is retired when its umbrella closes -- decisions moved into the spec, file deleted -- so there is usually little or nothing here; `docs/plans/README.md` has the lifecycle and where each retired plan's rationale went.
- `skills/` -> specialized, repeatable agent workflows.
- `zpr-dev/` -> `zpr-dev build`, which builds and tests the whole binary set from one commit.
- `common/`, `policy/`, `vsapi/`, `utils/`, `compiler/`, `visaservice/`, `core/`, `demo/`, `dev-tools/` -> the components (see `docs/LAYOUT.md`). A component may carry its own `AGENTS.md` (for example `visaservice/AGENTS.md`).
- `coredns.ref` -> the `zl-zpr-coredns` commit this tree works with. CoreDNS and the RFCs are separate repositories checked out beside this one.


## Before you start

**This file and everything it points at go stale in a checkout.** Run
`git pull` first (it never needs more: everything is in this one
repository), and if `HEAD` moved, re-read the documents below and
`skills/zpr/SKILL.md` before acting on them.

## Required reading by task

Read these before making the change, not after.

| When you are | Read |
|---|---|
| Taking a task through GitHub: issue, plan, branch, PR, review | `skills/zpr/SKILL.md` |
| Picking up work from `pd`, or turning a GitHub issue into a pd plan | `skills/zpr/SKILL.md` ("Work source: pd first"), `pd skill` |
| New to ZPR, or unsure how the pieces fit | `docs/SYSTEM_OVERVIEW.md`, `docs/TERMINOLOGY.md` |
| Unsure which directory owns something | `docs/LAYOUT.md` |
| Asking why something was decided, or recording a decision | `docs/DECISIONS.md` |
| Building or testing, or changing a dependency, the workspace or CI | `docs/BUILD.md` |
| Building a tested binary set with `zpr-dev build`, moving `coredns.ref`, or proving a known-good commit | `docs/BUILD.md` ("`zpr-dev build`"), `zpr-dev/docs/specs/spec-003-build.md` |
| Changing how `zpr-dev build` runs the netns test tier, or its Docker fallback | `zpr-dev/docs/specs/spec-003-build.md` ("Test tiers"), `docs/BUILD.md` |
| Changing how the visa service assigns, pins or checks a ZPR address | `docs/VISA_SERVICE.md`, `docs/SECURITY_MODEL.md` |
| Working on `ph zode` Windows support (Wintun, `WaitSet`, named-pipe control channel) | `docs/SYSTEM_OVERVIEW.md` ("Design decisions"), `docs/BUILD.md` ("Design decisions") |
| Re-enabling packet capture to a file (the dropped `mkolehmainen/capnproto-rust` fork, unix-only `capnp-ancillary`) | `docs/BUILD.md` ("Design decisions"), the comment above `[profile.release]` in the root `Cargo.toml` |
| Working on `ph zode` on macOS (macOS `new_mq` address rule, `macos-zode-test.md`) | `docs/SYSTEM_OVERVIEW.md` ("Design decisions") |
| Changing ZPL syntax or semantics, or the compiler | `docs/ZPL.md` |
| Changing visa issuance, revocation, or the evaluator | `docs/VISA_SERVICE.md`, `docs/SECURITY_MODEL.md` |
| Changing how the visa service applies control operations (the journal, the applier, epochs on node messages, per-node delivery, the housekeeper), or working on org-zpr/zl-zipline#354 | `docs/VS_CONTROL_JOURNAL.md`, `docs/VISA_SERVICE.md` |
| Changing anything in `visaservice/libeval`, or in a `verus!` block of `visaservice/vs` (the path of a visa request): they are formally proven, and a contract or an assumption changes only with the operator's approval | `visaservice/libeval/AGENTS.md`, `docs/VISA_SERVICE.md` ("What is proven") |
| Changing authentication, identity, attributes, or trusted services | `docs/SECURITY_MODEL.md`, `docs/VISA_SERVICE.md` |
| Changing packet formats, links, forwarding, or compression | `docs/ZDP.md` |
| Changing Zode links: who dials, acceptance, link lifecycle, link-state reports, forwarding (traffic over Zode links), or how the relay hosts the visa service | `docs/ZODE_LINKS.md`, `docs/ZDP.md`, `docs/ROUTING.md` |
| Working on ZBOLT (NAT traversal and same-site direct links for Zode links: punching, LAN candidates and probes, the ZBOLT wire format, the reserved ZPI) | `docs/ZBOLT.md`, `docs/ZODE_LINKS.md`, `docs/ZDP.md`, `docs/SECURITY_MODEL.md`, `docs/VISA_SERVICE.md` (the gate) |
| Changing routing, topology, or address assignment | `docs/ROUTING.md`, `docs/SYSTEM_OVERVIEW.md`, `docs/ZDP.md` |
| Changing DNS resolution, the CoreDNS `zpr` plugin, machine hostnames, or a demo's `Corefile` | `docs/DNS.md` |
| Changing anything cryptographic, or touching the enforcement path | `docs/SECURITY_MODEL.md` |
| Writing or reviewing a policy file | `docs/ZPL.md` |
| Changing the topology schema, `Router`/`TopologyMgr`, or how a visa's next hop is chosen | `docs/ROUTING.md` |
| Changing OIDC token validation, JWKS handling, silent re-authentication, or the `api = "oidc"` trusted service | `docs/OIDC.md`, `docs/SECURITY_MODEL.md` |
| Changing an attribute store, the `api = "zpr-attr/1"` attribute-service API, or implementing that API | `docs/ATTRIBUTE_SERVICE.md`, `docs/VISA_SERVICE.md` |
| Writing or reviewing Rust code | `skills/rust-coding-guidelines/SKILL.md` |

Three rules that apply to every task above:

- **A plan wins over the spec it implements while it is in flight, and is
  retired when it completes.** Every plan in `docs/plans/` opens with a
  `**Status:** IN FLIGHT` line. While in flight it fixes ordering, interface
  contracts and acceptance criteria against the code as it actually is, and wins
  wherever it and the spec disagree: read the spec for intent and the plan for
  what to do. When its umbrella closes, the plan's lasting decisions, findings
  and still-open deferred items move into the spec's `## Design decisions`
  section and the plan file is deleted -- git history keeps the full text. So
  there is no such thing as a completed plan to read: for *why* something was
  decided, read the spec's `## Design decisions`. A task-table row in this file
  that points at a plan goes when the plan does.
- **These documents record design intent, not what runs.** The RFCs describe the
  system as designed; each document in `docs/` has an `## Implementation status`
  section recording where the code diverges, and flags divergence inline where
  it matters. **The code wins.** Check the status section before assuming a
  feature exists, and verify against the source before relying on a detail.
- **A change to what policy can express usually spans three components** --
  the grammar and compiler in `compiler/`, the schema in `policy/`, and the
  evaluator in `visaservice/`. See `docs/LAYOUT.md`.


## Agent skills

### Issue tracker

GitHub issues in the private `org-zpr/zl-zipline`, never in this repository; `skills/zpr/SKILL.md` governs the workflow. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default labels; `ready-for-agent` means fully specified, not approved to start. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `docs/TERMINOLOGY.md` is the glossary and `docs/DECISIONS.md` indexes the decisions. See `docs/agents/domain.md`.
