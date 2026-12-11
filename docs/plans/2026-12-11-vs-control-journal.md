# Plan: the visa service's control path on a journal

**Status:** IN FLIGHT

Umbrella: org-zpr/zl-zipline#354. Spec: `docs/VS_CONTROL_JOURNAL.md`, which
says what is built and why. This plan says in what order, what each step
must deliver, and what must hold before the integration branch merges. It is
retired by J6 (see "Retirement").

## Branches

- **Integration branch:** `feature/vs-control-journal`, cut from `main` at
  365eff5f on 2026-12-11. Every step's PR merges into it. Nothing reaches
  `main` until J6's final PR.
- **Step target branches:** `feature/vs-control-journal-<N>-<slug>`, base the
  integration branch.
- A step that starts after another has merged merges the integration branch
  into its target (merge, never force-push) and re-runs its gate.

## Steps

Strictly in order; each is blocked by the one before it. Each issue body
holds the step's full scope and acceptance criteria.

| Step | Issue | What it delivers |
|---|---|---|
| J0 | org-zpr/zl-zipline#355 | Interface-level tests for every design decision in `docs/VISA_SERVICE.md`, passing before the rewrite starts; the inventory below |
| J1 | org-zpr/zl-zipline#356 | The queue, the applier, plan/commit/apply, outcome records, the in-progress mark and scoped check, `GET /admin/journal`, the crash/lost-reply/cancel harness; disconnect on the applier; the throughput measurement. **Design checkpoint** |
| J2 | org-zpr/zl-zipline#357 | Session operations on the applier: joins, `open`, VSS registration, login nonces, adapter connects, logins, renewals, logouts; visas minted in the plan |
| J3 | org-zpr/zl-zipline#358 | Policy installs and admin operations on the applier; the policy-install plan time measured |
| J4 | org-zpr/zl-zipline#359 | The VS-API change, epochs on node messages, the per-node deliverer (including visa installs), the Zode's resend |
| J5 | org-zpr/zl-zipline#360 | The housekeeper, attribute refresh off the visa path, change notices with a deadline |
| J6 | org-zpr/zl-zipline#361 | Remove what the spec's "What goes away" lists, update the docs, retire this plan, final PR into `main` |

### The design checkpoint after J1

J1 moves one path (disconnect) onto the new machinery and measures the
applier. Before J2 starts:

- the measured throughput is recorded below, against the target;
- anything J1 found wrong with plan/commit/apply, the in-progress mark, the
  scoped check or outcome records is fixed in the spec and in this plan. A
  change to an operator decision in the spec goes through a gate first.

The pd plans for J2 to J5 are written from this plan after the checkpoint,
so that they start from the revised design rather than this first draft.

### Interim rule while paths move

Between J1 and J6, some control paths run on the applier and others still
run in their request handlers under the old locks. Until a path moves, the
applier takes whichever old locks that path still needs to keep the two
apart, in the existing lock order. J6 deletes them. No step adds a new lock.

## Merge gates

The final PR (J6) merges only when all of these hold at the integration
branch's tip:

- `cargo fmt --all --check`, `cargo build --workspace --locked`, `make test`,
  and the netns tier (`zpr-dev build <sha> --test netns`), with nodes and the
  visa service built from the same commit;
- the spec's "Testing" obligations, for every kind of control operation;
- one regression test per item in org-zpr/zl-zipline#323 and #350, each
  written to fail on `main` first;
- the decision-test inventory below: every entry has a passing test, or a
  recorded reason it has none;
- grep shows nothing from the spec's "What goes away" survives.

Each step's own PR runs the full gate plus the netns tier, because every step
touches `connection_control` or the VS-API.

## Decision-test inventory

Filled in by J0 and kept current by every later step. One row per entry
under `## Design decisions` in `docs/VISA_SERVICE.md`. **Kept** means the
promise holds after the rewrite and the test runs unchanged on `main` and on
the branch. **Changed** means the spec deliberately changes the promise; the
test of the new rule is written in the step named.

| Entry | Kept / changed | Tests | Notes |
|---|---|---|---|
| (J0) | | | |

Entries known to be changed: "Attributes are refreshed ahead of expiry
(#275)" (J5), "Revocation obligations are durable (#289)" and "A disconnect's
revocation is durable (#290)" (J1 to J3: the revocation moves into the
operation's commit), and the change-notice handling touched by "A lost
attribute re-checks the live visas (#265)" and "Trusted-service interplay"
(J5). J0 confirms the list.

## Measurements

| What | Target | Measured | Step |
|---|---|---|---|
| Applier throughput (operations per second) | at least connected actors / shortest attribute lifetime, with headroom, for the largest expected network | | J1 |
| Policy-install plan time on a large synthetic network | short enough that joins queued behind it are not refused by node timeouts | | J3 |

## Left to the builder

These the spec leaves open; the step named settles each and records the
choice in the spec's `## Design decisions`:

- Store layout: the key for the log position, the outcome records keyed by
  operation identity, the summaries (J1).
- How long outcome records are kept: at least as long as a caller may retry
  (J1).
- How many operation summaries are kept (a capped list or stream, trimmed in
  the same commit that adds to it), and the default and maximum `limit` of
  `GET /admin/journal` (J1).
- The queue bound (J1). If one transaction per operation falls short of the
  throughput target, the applier may commit several queued operations in one
  transaction, each keeping its own log position and outcome record.
- Whether administrative requests carry a caller-chosen identity, or the
  service mints one, in which case a retry is not recognised (J3).
- The exact wire fields for epochs and identities (J4).
- Whether a large policy install's pass must be split, without breaking "one
  operation, one transaction" (J3).

## Standing rules

- Tests first: each step's new tests fail before its code change.
- A local Codex pass before every PR and every review-loop push.
- Each step ends with a docs task: the spec's `## Design decisions` and
  "Implementation status", and this plan's tables.
- Public repository: the spec, this plan, commits and PRs cite private
  tracker issues by number only.

## Retirement

J6 moves the lasting findings (the measurements, any decision revised at the
checkpoint, the builder's choices) into `docs/VS_CONTROL_JOURNAL.md`'s
`## Design decisions`, deletes this file, adds it to the retired-plans table
in `docs/plans/README.md`, and repoints the `AGENTS.md` row at the spec
alone.
