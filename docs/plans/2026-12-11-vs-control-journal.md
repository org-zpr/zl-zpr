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

The tests are in `visaservice/vs/src/decision_tests/`, one file per ten
entries (`entries_01_10.rs`, `entries_11_20.rs`), named `eNN_...` after the
entry. They drive the service only through `vs/src/test_harness.rs`: the VS-API
over in-process Cap'n Proto, stub VSS nodes that record what they are sent, the
admin router, and the store. A test that fails because of a bug in today's code
is kept `#[ignore = "known bug, fixed by journal rewrite: ..."]`, with the step
that must make it pass in its row; J0 found none.

| Entry | Kept / changed | Tests | Notes |
|---|---|---|---|
| 1. Trusted-service interplay | Kept; change notices changed (J5) | `e01_overlay_chains_on_identity_and_keeps_the_authority` | Chaining on `user.sub` and the authority rule are kept. The compiler's retention rules are the compiler's, tested there. J5 writes the change-notice test. |
| 2. Static addresses are granted, never asserted | Kept | `e02_a_requested_address_is_checked_not_granted` | Through the VS-API only nodes connect (no adapter docks on a Zode since zl-zipline#234), so the adapter grant and the scrub to a pool address keep their `connection_control` unit tests. |
| 3. Authored `zpr.addr` pins retired | Kept | `e03_a_node_gets_its_pinned_address` | The compile error is the compiler's, tested there. |
| 4. Policy-install re-authentication | Kept | `e04_bootstrap_authentication_does_not_expire`, `e04_install_asks_every_node_and_enforces_the_deadline`, `e04_login_nonce_is_single_use` | |
| 5. Outbound VSS connections bind `vs_addr` | Kept | none | A socket bind, below the interfaces the harness drives; `vss_worker` test `vss_connect_originates_from_vs_addr` covers it. |
| 6. Bootstrap visas, on demand | Kept | `e06_only_the_relay_gets_bootstrap_visas`, `e06_a_rejoin_ends_the_previous_session` | |
| 7. The relay hosts the visa service | Kept | `e07_the_first_node_is_the_relay` | |
| 8. A policy pass never waits on a node's VSS | Kept | `e08_a_hung_node_delays_only_its_own_pushes`, `e08_no_push_to_a_node_the_pass_cut_off` | J4's deliverer takes the pushes over; the promise stays. |
| 9. A by-ID fetch returns the node's pending copy | Kept | `e09_a_by_id_fetch_returns_the_pending_copy` | |
| 10. A departed Zode is removed after a grace (#284) | Kept | `e10_a_departed_zode_is_removed_after_the_grace`, `e10_a_link_back_up_within_the_grace_keeps_the_zode`, `e10_a_graceful_stop_deregisters_at_once` | |
| 11. A lost attribute re-checks the live visas (#265) | Kept; change notices changed (J5) | `e11_a_session_replacement_that_drops_the_login_revokes`, `e11_a_renewal_with_fewer_claims_revokes` | |
| 12. A policy install recalculates a node's services (#273) | Kept | `e12_an_install_recalculates_a_nodes_services` | |
| 13. Revocation obligations are durable (#289) | Changed (J1 to J3) | `e13_a_logout_revokes_after_it_returns`, `e13_a_store_flush_that_drops_an_attribute_revokes` | The tests cover what stays: a write that invalidates visas returns, and the visas are revoked after it. The obligations go; surviving a crash is the J1 crash harness's to test. |
| 14. A disconnect's revocation is durable (#290) | Changed (J1 to J3) | `e14_a_disconnect_revokes_the_departed_nodes_visas`, `e14_an_authentication_revocation_revokes_the_nodes_visas` | As entry 13: the tests cover the revocation, not its obligation. `DELETE /admin/actors/{addr}` is still a placeholder, so the admin path tested is `/admin/authrevoke`. |
| 15. A grant is atomic against revocation (#248) | Kept; J4 to confirm the resend | `e15_a_revoke_inside_the_horizon_is_resent_after_it` | A revoked copy is no longer handed out, and a revoke sent inside the grant horizon is sent again after it. J4's deliverer orders installs and revocations on one task; if that makes the resend unnecessary, J4 changes this row and the test. The races themselves keep their unit tests (the entry lists them). `DELETE /admin/visas/{id}` is still a placeholder, so a logout revokes. |
| 16. Attributes are refreshed ahead of expiry (#275) | Changed (J5) | `e16_a_visa_does_not_outlive_its_attributes` | The test covers what stays. The refresh moves off the visa path to the housekeeper; J5 writes its test. |
| 17. Admin listener deadlines and connection cap (#267) | Kept | none | The listener's TLS and HTTP deadlines and its cap are below the admin router the harness drives; tests in `listeners.rs` and `admin_service.rs` cover them. The journal does not touch the listener. |
| 18. OIDC claims live on the actor (#322) | Kept | `e18_claims_live_on_the_actor`, `e18_a_renewal_needs_a_newer_token`, `e18_a_provider_flush_strips_the_claims`, `e18_a_targeted_change_notice_on_oidc_is_refused` | That a restart strips claims needs a restart; `actor_attributes` test `test_claims_stamp_from_another_seed_is_stale` covers it. |
| 19. Actor state is write-through (#347) | Kept | none | Loading the image from a seeded store needs a restart over that store; the `db/actor.rs` tests cover the load and malformed records. |
| 20. Actor writes are one transaction (#327) | Kept | `e20_a_refused_actor_write_changes_nothing`, `e20_a_renewal_with_a_lost_reply_can_be_retried` | `settle` and the post-commit step go (J1, J2); the promises the tests check stay. After a lost reply the renewal test accepts either today's error-then-retry or the journal's committed outcome on the first try. |

The changed entries are the ones listed before J0: #275 (J5), #289 and #290
(J1 to J3: the revocation moves into the operation's commit), and the
change-notice handling of #265 and the trusted-service interplay (J5). J0 adds
one to watch: the resend after the grant horizon of #248 (J4).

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
