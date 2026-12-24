# Decisions

Where to find why something in ZPR is the way it is. This file has two parts:

1. **An index** of the `## Design decisions` sections in the specs. A decision
   that belongs to one spec is recorded there, not here.
2. **Cross-cutting decisions**: decisions that no single spec owns, because
   they span components or govern how the work is done.

## Where a decision goes

- **One spec owns it** (a component, a protocol, a wire format): an entry in
  that spec's `## Design decisions` section, just before
  `## Implementation status`. If the entry starts a new topic, add the topic to
  that spec's row in the index below.
- **It spans components and no spec owns it, or it is about process** (how
  issues, plans, reviews and merges work): an entry under "Cross-cutting
  decisions" below.
- **An operator decision that sets lasting policy** (in a pd gate, a `/go`
  comment or a conversation): one of the two places above. Name the source
  and the date. Skill text and `AGENTS.md` say *what to do*; the *why* goes
  here, and the rule links to it.

An entry is a bold title and a few lines: the decision, why, rejected
alternatives worth remembering, and the issue, gate or plan it came from.
Leave out task breakdowns, acceptance criteria and line numbers. They rot.
Retired plans are listed in `docs/plans/README.md` with the spec that took
their rationale.

This repository is public. Refer to a private issue by number only; do not
quote it (see "Public code, private discussion" in `AGENTS.md`).

---

## Index of spec decisions

| Spec | Topics decided in its `## Design decisions` |
|---|---|
| `docs/SYSTEM_OVERVIEW.md` | One mode (`ph zode`); one process, one actor; roles as run-time configuration; Windows support (Wintun, `WaitSet`, named-pipe control); a Zode on Windows and on macOS; the relay hosts the visa service on one TUN; a Zode's substrate address is what the relay observes |
| `docs/VISA_SERVICE.md` | Trusted-service interplay; static addresses are granted, never asserted; authored `zpr.addr` pins retired; policy-install re-authentication; outbound VSS binds `vs_addr`; bootstrap visas on demand; the relay hosts the visa service; policy passes never wait on a VSS; departed Zodes; lost attributes; durable revocation obligations; grant/revoke atomicity; attribute refresh; admin listener limits; OIDC claims on the actor; write-through actor state; atomic actor writes; policy decoded once, at load; the evaluator's decisions proven in place, contracts changed only with approval, the rules on replies among them |
| `docs/VS_CONTROL_JOURNAL.md` | One journal and one applier for every control operation, node messages included; the VS-API change with no compatibility; committed operations behind an in-memory queue; one change on a long-lived branch; attribute refresh off the visa path; the housekeeper's cap per attribute service; change notices refreshed first with a deadline; `GET /admin/journal`; the measured applier, rejoin-storm and install costs; the decision tests |
| `docs/SECURITY_MODEL.md` | Non-transit enforcement; direct links only between Zodes an `allow` rule selects; the receiving Zode enforces a visa's client/server role; login nonces minted by the visa service; durable revocations |
| `docs/ZODE_LINKS.md` | Bootstrap visa rechecks; core visas carry no session keys; `Link.peer`; which links are proposed; a failed direct link retried with the other end dialing; VS-API binding on every node; visa expiry enforcement; a new flow takes a request visa first; VS-API liveness; link observations; `ph-cli link show`; link IDs and DLT IDs never reused; Internal links never closed or reset |
| `docs/ROUTING.md` | Peering substrate addresses; transit as a fail-closed policy list; link-state reports (snapshots, no reason text, stored by CN); link usability and revocation; direct-link retry; direct versus relay cost; forwarding opt-in; `forwardOnly` visas; compiler versioning |
| `docs/ZBOLT.md` | The non-owner punches; the reserved first byte and `Punch` format; egress guard; punch rate; address families; NAT test in the netns tier; the Linux-NAT pitfall; same-site direct links (LAN candidates through the visa service, the #264 exception, probing bounded and benign, visa service first); the candidate, pair key and probe mechanics; the triggered run; the probe constants; the same-NAT netns test |
| `docs/OIDC.md` | Zode logins (nonce, own actor, VS-API session); validation error codes; `client_secret`; session ceiling; `ph-cli auth-agent`; claims on the actor; the adapter relying party removed |
| `docs/DNS.md` | No new admin surface; `zpr_addr` answers; SERVFAIL for failures; hostnames from a trusted service; claims (first wins, one authority, one namespace, atomic) |
| `docs/ATTRIBUTE_SERVICE.md` | HTTPS + JSON; a new `api` value; ZPR key names on the wire; no new store abstraction; a reference server |
| `docs/BUILD.md` | Windows crypto and `pcap`; mainline capnp, capture over fd passing; the monorepo (permanent divergence, history import, public code with a private tracker, no upstream workflows); the `release-ph` profile; a commit sha replaces the build set |
| `zpr-dev/docs/specs/spec-003-build.md` §9 | One repository, no build sets; the netns container fallback; the unprivileged netns tier; `ph zode` only; the live dashboard (`--exciting`); the nftables NAT probe; the tag message |

---

## Cross-cutting decisions

### Where work comes from

**pd is the first work source; GitHub issues are the fallback.** A pd plan is
approved once and split into tasks with leases, so several agents can work one
feature without colliding. The approved plan replaces the per-issue plan
comment and `/go`. When pd has nothing ready, an agent picks from the issue
trackers. Procedure: "Work source: pd first" in `skills/zpr/SKILL.md`.

**`Ready` on the board is the operator's green light, and nothing else sets
it** (org-zpr/zl-zipline#155). The operator files speculative issues freely;
they wait in `Backlog` until the operator moves them to `Ready`. An issue not on the
board, or with no Status, counts as `Backlog`. The dependency graph is still
enforced, so `Ready` on a blocked issue is pre-authorization: it starts when
its last blocker closes. Tooling may *suggest* a promotion, and must report
unblocked `Backlog` issues every run, so a forgotten one does not rot.

**A second issue source, `org-zpr/zipline`, gated by its own board** (operator,
2026-10-07). Its issues are candidates when `Ready` in the current iteration.
Tracker issues go first. There, assigning the agent is the operator's opt-in,
so the underway marker is board Status, not assignment. A `/go` may come from
any active `core-devs` member, not only the operator. Legacy `org-zpr/zpr-*`
issues on that board are never work for an agent, and those repositories are
never touched.

**Each agent has its own GitHub login** (org-zpr/zl-zipline#206). Two agents
run the issue flow. A pickup tool refuses to run under a login other than the
one it was configured for, so a misconfigured agent stops instead of picking
issues for someone else.

**`main` is the default branch; a multi-issue feature gets an integration
branch** (operator, 2026-12-09). A complicated feature lands its issues on
`feature/<topic>` and reaches `main` in one final merge, so `main` never holds
half a feature. Simple work targets `main` directly.

### The checkpoint and approval

**A plan comes before code, and only a later `/go` approves it.** A misread
issue is cheap to fix in a plan comment and expensive to fix in a branch.
Silence, reactions and encouraging comments are not approval. A `/go` older
than the plan approves nothing, because the plan did not exist when it was
written.

**A plan comment opens with `## Notes for humans` and its open questions**
(operator). The operator gates plans by skimming. Questions placed mid-plan
were missed more than once, and a bare `/go` then approved defaults the
operator never saw. The section is in ASD Simplified Technical English so it
reads fast.

**A planner agent re-plans; it is reached by a gate** (operator, 2026-12-09).
When implementation is stuck because the plan is wrong, more effort from the
implementer does not help, and the operator should not have to re-plan. A
gate opened for the planner routes the problem to an agent with context on
the whole feature. Either the implementing or the coordinating agent may open
it. The planner's note, not the failed session, is what the next agent starts
from, because that session's context still holds the approach that failed.

**A plan states invariants and checked premises, not only mechanisms**
(org-zpr/zl-zpr#64). That PR took three hosted review rounds and several local
passes. Most findings were one bug class: the visa service decided what a
node meant from something less exact than what the node sent. Examples are a
failure deduplicated by snapshot rather than by attempt, an ack counted by
peer address rather than by the link as sent, and a coalesced report that lost
a `down`. The plan gave a mechanism (versions, attempts, sequence numbers) but
not the rule behind it, so each review round found one more instance. About a
third of the findings came from plan decisions or review rulings, not from the
first code:
- a ruling assumed that a retry could reach the server while its first try
  still ran, but capnp-rpc cancels the first try on the client's timeout;
- that ruling's replacement let reserved nonces escape a quota;
- a narrowed mark scope missed one writer.
So a plan names the invariant for each piece of state it changes, checks its
premises against the runtime, lists every caller a narrowing affects, and
plans a test for each bug class instead of leaving the class to review.

### Review, merge and done

**The agent never merges; the operator merges and closes the issue.** Closing
the issue is what unblocks its dependents, so it stays a human action. A
GitHub closing keyword cannot do it for us: the issues and the PRs are in
different repositories, and closing keywords work only within one. So a PR
links its issue by a comment on the issue, and never writes `Closes #N`.

**An approving review is not a done condition.** With no reviewer requested,
`reviewDecision` stays empty forever, and requiring `APPROVED` would make
every task unfinishable. Done is: threads resolved, CI green, the PR clean
against its base, and the issue linked.

**Changes to authorization or addressing need the netns integration tier,
not only unit tests** (org-zpr/zl-zipline#95 postmortem). Three visa-service
PRs merged on green unit tests while another change had broken every netns
test (org-zpr/zl-zipline#102). CI now runs every netns script per PR, and a
change to connection authorization, links, actor authentication or addresses
quotes the tier's result.

**An umbrella is done only after the integration tier runs green at tip after
its last code change** (org-zpr/zl-zipline#95 postmortem). The run is a task
or child issue of its own, last in order. An acceptance criterion attached to a
task that merges earlier cannot be checked: in #95 one task carried "netns
passes again after A1/A2" but merged before A1 and A2 existed, so nobody ran
it.

**Breakage found after merge is filed at once, and the feature is reported not
done** (org-zpr/zl-zipline#95 postmortem). An end-to-end run found both #102
regressions the night they merged. They were reported as optional follow-ups,
and the operator found the breakage the next morning.

**A review gate opens only when the PR is ready to merge** (operator,
2026-12-09). The operator treats an open review gate as permission to merge
now. A gate opened at PR creation, while review is still running, invites a
merge of code that review has not finished with.

**A plan completes only after its PRs merge** (operator, 2026-12-09).
Accepting a review gate permits the merge; it is not the merge. So
`pd plan review --completes-plan`, which completes the plan on acceptance, is
not used, and `pd plan complete` runs once every PR shows `MERGED`.

**At most three hosted review rounds per PR** (operator). Findings that
survive three rounds point at the plan, not at effort: P1 findings go to the
planner, lower ones to the operator as fix now or follow-up issue. An
unbounded loop grows the agent's context and the PR's commit list without
converging.

**A PR under review is updated by merging its base in, not by rebase.** A
rebase needs a force-push, which detaches review threads from the commits they
were written on and hides what changed between rounds.

**Run the netns tier locally rather than waiting on CI** (operator,
2026-12-09). A local `zpr-dev build --test netns` answers faster than hosted
CI. CI still runs every netns script, and green CI is still required.

### Documents

**Plans are temporary; specs keep the decisions.** A plan's line references
and "code as it is today" snapshots go stale once the work ships, and an agent
that reads a stale plan pays for wrong context. So a plan lives in
`docs/plans/` only while in flight. A plan document is optional, for
complicated multi-issue features; simple features are planned only in pd. When it closes,
its lasting decisions move into the spec's `## Design decisions` and the file
is deleted; git history keeps the text.

**Documents record design intent; the code wins.** RFCs and specs describe the
system as designed. Each spec keeps an `## Implementation status` section where
the code differs, so a reader checks there before assuming a feature exists.

**Public code, private discussion.** The code repositories are public and the
tracker, product repository and boards are private. Anything pushed to a public
repository is published at once, and deleting it later does not unpublish it.
Rules: "Public code, private discussion" in `AGENTS.md`.

### Code

**No migration burden while the code is early-release.** Breaking state,
schema and API changes are acceptable, and every repository carries a
pre-release notice. A compatibility shim costs more than the break it avoids.

**A version bump only when compatibility changes.** Never as a routine part
of a merge. Rules: "Versions and tags" in `docs/BUILD.md`.
