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

#### What J1 found (checkpoint note)

- **Plan/commit/apply expresses disconnect cleanly.** One commit carries the
  actor removals, the node record, the router edges and the visa
  revocations; a crash after the plan leaves nothing, after the commit the
  whole disconnect, and a lost reply is resolved by the outcome record. The
  #350 regressions (a cancelled caller, a lost reply) failed before and pass.
- **Throughput is far above the target** (Measurements, below): group
  commit is not needed.
- **The interim rule needs callers to let go before they wait.** The applier
  takes the old locks itself, so a caller holding the topology operation
  lock or the node commit lock must not wait for it. Three callers did: the
  policy pass now judges nodes under one guard, disconnects the invalid ones
  between guards and judges again; the departure check and
  `notifyDisconnect` release the guard before queueing and let the applier
  re-check what they checked under it. No deadlock was found.
- **The commit check refuses rather than decides again.** The spec says an
  overlapped visa request decides again; J1 keeps #248's refusal (the node
  re-requests) and only scopes it. Deciding again in the service changes an
  operator decision, so it needs a gate if J2 wants it.
- **MULTI/EXEC can land in part.** A command that fails inside the
  transaction does not undo the others. The applier treats a commit the
  store answers with an error as unsure: it does not apply it, keeps the
  mark up and stops until a restart (spec, Design decisions). The
  applier's store errors are sorted once into those it waits out and those
  it cannot (`journal::recoverable`).
- **Every exit must stop the applier before the lock goes.** The signal
  handlers released the instance lock with the applier running; all exits
  now go through `Assembly::shutdown`.
- **Sessions are not yet epochs.** A disconnect names the actor's
  `zpr.session` stamp. Adapters carry none, so an adapter's disconnect cannot
  tell its sessions apart. J2's log-position epochs fix both.
- **The mark has two writers for now.** The revocation ledger's passes set it
  for every visa until obligations go (J2, J3), so a login's revocation pass
  still refuses every visa request it overlaps (a J0 weakness) until logins
  move onto the applier.
- **Out of J1's scope:** the re-authentication deadline stored in whole Unix
  seconds (`db/reauth.rs`) is J3's or J5's; the re-authentication sweep's
  re-check of a node's vinst races a re-auth within the same session, as it
  did before, until re-authentication moves onto the applier.

#### What J2 found (checkpoint note for J3 to J5)

For the J3 to J5 plans (p122 to p124) to take in before they start:

- **J3 closes the denylist race.** A denylist add that lands after a join's
  or a connect's denylist read leaves the revoked bootstrap actor admitted
  until the handler's post-persist check, or the next sweep (30 seconds) if
  the caller went away (spec, Design decisions, "Open: a denylist add that
  races a connect or a join"). Moving denylist adds onto the applier (p122
  scope 4) closes it; `enforce_denylist_after_persist` then goes, and so
  does `bootstrap_denylisted` counting a failed store read as a hit, which
  refuses an operation on a transient store error.
- **J3 reuses the per-visa verdict.** `visa_mgr::visa_verdict` is pure and
  synchronous; the caller supplies the actors to judge with (`actor_at`).
  A policy install's plan can call it per visa. Bootstrap visas are judged
  by their peering, as before.
- **Unknown means no, except for visas that follow the join.** Any
  operation that writes an actor whose trusted-service attributes are
  unknown (J5's attribute refresh when a source is down, a trusted-service
  flush, a store rebuild) must revoke the actor's visas unjudged, as the
  fallback logout now does, and must keep its bootstrap and core visas:
  nothing renews a revoked core visa (`core_visas::due_renewals` skips a
  flow with none grantable), so revoking one cuts the node off until it
  joins again.
- **An operation that can revoke nothing puts up no mark.** A reauthorize
  raises the mark only if it may revoke. J3's and J5's operations should
  decide the same before the mark, or a routine refresh refuses the
  actor's visa requests.
- **`Scope::Actors` also matches path nodes.** A login on a transit Zode
  refuses a visa request between two other actors routed through it,
  though the login can revoke only visas the Zode is an end of. An
  endpoint-only scope would narrow it; J4 brings link scopes and can
  decide.
- **A caller waits while the store refuses writes, and an abandoned
  operation can still land** (spec, "Operation identities and replies").
  J4 puts identities on the wire, so a node's retry after giving up is
  recognised rather than queued again; until then a retried login is a
  new operation.
- **Obligations left after J2:** a join that drops attributes (in its own
  commit), administrative trusted-service changes and the policy pass's
  pending sweep. J3 and J5 move them; the revocation ledger goes when the
  last one does.
- **Deferred from J2a** (org-zpr/zl-zpr#56): post-commit session work
  (repropose, the VS-API pair) runs in the RPC handler; a re-registration
  can replace the VSS worker before its visa is granted; a rejected
  disconnect in the policy pass drops the node's policy edges; a bootstrap
  or join whose reservation fails is refused rather than waited out; the
  bootstrap holds the core-visa issuance lock on the applier; a join at a
  carried address always reserves an obligation number; a join reads its
  peers' node records one round trip each; a visa-record rewrite derives
  its expiry from the wall clock; a retried policy pass repeats its broad
  work.
- **Deferred from J2b:** a connect's handler can reply success for an
  adapter that a fresh join of its node tore down between apply and reply
  (the node gets the torn-down state anyway); the connect plan's branch for
  a node actor not yet joined cannot be reached over the wire and should
  become an explicit rejection; `SelfRenewals` stays until J5 moves
  attribute refresh.
- **The netns scripts match log lines.** `zode-login-test.sh` waited for
  the revocation sweep's log line after a logout; J2 changed it to the
  reauthorize's commit line. `attr-query-test.sh` and
  `oidc-file-interplay-test.sh` still wait for the sweep (`VS_SWEEP`), so
  the steps that move attribute changes and flushes onto the applier (J3,
  J5) must change them too.
- **For J6's docs pass:** `docs/VISA_SERVICE.md` (`recheck_before_commit`)
  and `docs/ROUTING.md` (`add_linked_node`) describe `main`; both are gone
  on the branch.

#### What J3 found (checkpoint note for J4 and J5)

For the J4 and J5 plans to take in before they start:

- **The install's pushes are J4's.** After apply, the install sends policy,
  services and re-authentication requests to every node it keeps, on
  spawned tasks, and stops the VSS workers of nodes its links cut off. A
  node that misses a push gets nothing more until its next session start
  or the next install; J4's deliverer should own these as desired state.
  Each per-node push task skips its sends if a newer install has replaced
  its policy, but the check and the send are not atomic, so two installs
  close together can still reach a node out of order. That window, and
  ordering a node's sends by generation in its VSS worker, are carried over
  from the shipped design: J4's deliverer owns them.
- **An install reads no attributes.** Refreshing a changed trusted
  service's attributes before the queue, with the plan validating each
  result against the in-memory freshness state, did not converge: every
  review found another interleaving. An install now treats those
  attributes as unknown and revokes the affected visas unjudged; the visa
  path refreshes them on the next request. J5's refresh results must be
  applier operations that each carry the one freshness token they were
  read under, accepted only on an exact match. A connected node holding
  such attributes is judged on what it holds (interim); J5's housekeeper
  refreshes nodes and decides the lasting rule.
- **The install judges routes on the router as it stands.** A live visa is
  revoked if its path crosses a link going down or a node losing transit;
  a whole path whose cost changed keeps its visa, but the next install's
  verdict compares it with the route the updated router picks and revokes
  it then. Judging a recorded path on whether it is still usable, not on
  whether it is the best, would settle it. J4's link scopes can narrow the
  install's scope `All` mark if the 140 ms window ever matters.
- **The install reads each connected node's VSS registration and docked
  adapters one round trip at a time,** before its plan and under the mark.
  On a local store that is part of the measured 100 ms; against a store
  with a long round trip, 100 nodes could approach the relay's 5 s
  bootstrap timeout. Batch the reads if a deployment's store is remote.
- **A start rechecks every live visa.** Freshness state is held in memory
  only, so every start records one attribute obligation over every actor
  before its first pass; J5's housekeeper must keep that rule when the
  ledger goes, and absorb the apply's re-flush and its retries.
- **The revocation ledger is down to one writer:** administrative
  trusted-service changes (`admin_service`: a cache flush and a change
  notice), with the install's re-flush and the start's obligation above
  written the same way. J5 moves them onto the applier and deletes the ledger, its
  barrier, its passes and `VsEvent::Reconcile`.
- **The netns scripts that match sweep lines** (`attr-query-test.sh`,
  `oidc-file-interplay-test.sh`) wait for the obligation pass of an
  attribute notice or a flush, which J3 left alone; J5 must change them.
- **Install log lines changed:** a node an install tears down is logged
  with the disconnect's line (`disconnect actor at <addr> for reason
  Admin`), and the applied install logs its plan, commit and apply times.

#### What J4 found (checkpoint note for J5 and J6)

- **The deliverer is the VSS worker, and it owns no queue.** Every push to
  a node is built from current state when it is sent, and sent until
  acked: the topology by version, the configuration and services by
  content, the authentication requests by a stamp per entry
  (`node_auth`). An operation records what a node should hold and nudges
  the worker (`VssCmd::Push`). J5's housekeeper should do the same for the
  authentication sweep's revocations and re-authentication requests,
  which are still sent once per sweep with their addresses
  (`RevokeAuthsByZprAddr`, `RequestAuthsByZprAddr`), and then those two
  commands go.
- **The sweep and the install both ask for re-authentication.** The
  install's request is pending until the node acks it; the sweep asks
  again every pass while an actor owes it. J5 should keep one of the two.
- **One delivery record per node; registrations are set only at apply.**
  A node's registration, its VSS address and its worker are one entry,
  written only by the applier, at the log position of the operation that
  sets it. A ping that finds no live worker queues a `resumeVss`; its plan
  checks the session in order, so it relies on every session end applying
  its actor change before it forgets the registration: a new session-ending
  path must keep that order, and must forget the registration before it
  publishes anything the node must not get. J5's housekeeper and J6 must
  add no other writer of registrations: anything that starts a worker goes
  through an operation's apply.
- **The class that took four passes.** "Who serves a node, and what may it
  be sent" came back four times in J4b's reviews: a stale VSS address, a
  second worker under one registration, a ping minting a registration
  number a `registerVss` shared, and a `setServices` still in flight from a
  replaced worker. The first three had one cause: a writer of registration
  state outside the applier, minting an epoch from a counter it did not
  own. The fourth showed that no check on the service's side covers bytes
  already in flight, so the node now fences VSS calls by registration and
  VS-API session (the spec's Design decisions). A later finding in this
  class is liveness at most; a J5 or J6 change that reads or sets an epoch
  outside the applier should still be checked against the first cause.
- **Left for J6's docs pass.** `docs/VISA_SERVICE.md`, `docs/ROUTING.md`
  and `docs/ZODE_LINKS.md` describe `main`: their code maps still name the
  policy pass's `push_policy_to_nodes` in `event_mgr.rs` and
  `ConnectionControl::stop_vss_worker`, which are gone on the branch. A
  refused link-state report releases the Zode's loss barrier (J4a, an
  accepted limit); its record goes into the spec's Design decisions. A
  re-proposal bumps both ends at once (J4a, accepted).
- **Measured.** No push runs on the applier. One new operation,
  `resumeVss`, commits only for a ping that finds no live worker (after a
  restart, a cut-off or a worker exit), and once its worker is live later
  pings commit nothing; an idle network commits none.

#### What J5a found (checkpoint note for J5b)

- **The housekeeper has one timer, and finds its deadlines in state.**
  `auth_sweep.rs` sleeps until the earliest deadline its passes return
  (`SweepStats::next`, `ReauthSweepStats::next`) or its cadence, and
  `Assembly::housekeeper` (`Wake`) wakes it: the actor store wakes it at
  every committed write that sets an earlier authentication expiry (or
  lands during a pass), and an install wakes it for its re-authentication
  deadline. J5b's change deadlines should join the same timer: return the
  next one from their pass, and wake the housekeeper where the deadline is
  written (refresh results already wake it through the actor store). The reconciler kick is at the cadence
  only; J5b deletes it.
- **A deadline is a disconnect with a condition.** `Disconnect::due`
  (`journal::Due`) carries what the housekeeper saw (the expiry, or the
  generation owed); the plan supersedes the disconnect if the actor is no
  longer past it. J5b's `AttributesUnknown` deadline is the same shape:
  the condition is checked in the plan, against memory, not by the
  housekeeper before it queues.
- **What the housekeeper reads.** Each pass lists the actors and copies
  each from the in-memory actor image (`ActorReader`), as the sweep did;
  passes now also run at each deadline and wake, so J5b's refresh
  scheduling (priority, the cap per source) should not copy every actor
  per pass. The re-authentication obligations are read from the store
  (`ReauthRepo::list_obligations`) at every pass.
- **Two store writes stay outside the applier.** The housekeeper prunes a
  re-authentication obligation every connected actor has met, and
  `ReauthRepo::list_obligations` deletes an entry that does not parse.
  Neither revokes anything or sets an epoch. J5b or J6 can move them into
  an operation.
- **Re-authentication requests.** The install records its request when it
  applies; the housekeeper asks again only at its cadence, by an operation
  per node (`AskReauth`) whose plan checks the node's session and records
  only actors with nothing pending, for a published install. J5b's refresh
  results and change deadlines should follow the same shape: the
  housekeeper names what it read, the plan decides from held state. So a node
  may still be asked twice in a window (the install's request, acked, then
  a cadence re-ask before the actor finished), which the node coalesces.
  A restart loses the pending requests; the housekeeper's first pass asks
  again.
- **Authentication sends run beside the worker.** One send at a time per
  worker, one call per entry, up to eight in flight: a node that times out
  costs one RPC timeout per eight entries. Nothing else the worker sends
  waits for it.
- **Epochs.** The housekeeper names the session it read and mints
  nothing; no new writer of registrations.

#### What J5b found (checkpoint note for J6)

- **Freshness is per actor, and the applier's.** The unit is the actor's
  enrichment: one ask of every queryable trusted service, keyed only on
  the actor's anchors (what no queryable service vended), made by one
  function (`trusted_services::enrich`) that connect, join, reauthorize and
  the refresher all call. One stamp per actor holds its position, the
  services it asked, the identities it asked by and its validity, held in
  memory (`freshness.rs`); only the applier's apply writes it
  (`Freshness::accept`), and the start's change deadlines, stored before
  any operation runs (`auth_sweep::start_change_deadlines`), are the one
  write outside it. Tests read the source to keep both so, as one does for
  the mark. Per (actor, service) freshness was tried first and kept
  finding classes: one service's answer keyed another's lookup, and four
  writers stamped it of which one checked identities.
- **The mark has one writer.** With the revocation ledger gone, only an
  operation raises the in-progress mark. J6 can rely on it.
- **Refresh results are judged on held state.** A result is applied only if
  its fetch is newer than what is held and no invalidation came after the
  fetch began; otherwise the actor stays unknown and the refresher tries
  again. Refresh and deadline operations are gated on their operation id,
  not their actor, on the visa path's race gate.
- **A login over unknown credential claims is a gain.** A node's renewal
  that carries an OIDC login over claims the service no longer knows (a
  provider flush, a start) is classified as a login, so it is checked like
  one, with its nonce. A plain renewal of unknown claims is still refused.
- **Unknown means no, per actor.** Whatever the actor holds, nothing
  included: the visa path refuses while it is unknown, and its deadline,
  one per actor, revokes unjudged. Every invalidation is recorded against
  the inputs it names: a service (flush, install, start), a
  `(service, identity)` (targeted notice), a credential-borne service's
  claims (provider flush), the actor (logout without re-enrichment). An
  enrichment is fresh only if it began after the latest invalidation of
  each of its inputs, is within its validity (its answers' and its
  credential identities' expiry) and was asked by its current anchors'
  identities, so an anchor change without an enrichment leaves it unknown.
  A credential identity counts at the validation position of the claims
  the enrichment used, never the actor's current one. The apply and every
  reader decide it with one predicate (`Freshness::check`): an admission
  enriched before an invalidation is refused at apply (with a retry) and
  stores nothing, a refresh asks it again after its plan's waits, and
  every recheck of a live visa and the install take an end that fails it
  as unknown, revoking its visas unjudged but for core and peered
  bootstrap visas. A credential-borne service keeps the marking of held
  claims as expired. The start, a flush and an install that rebuilds a
  service store deadlines for non-holders behind a live visa too. A visa's
  expiry is capped at both actors' validity, and a refresh, a reauthorize
  or a join valid for less time revokes the visas that would outlive it.
  A start judges the visas it restores under the policy it loaded,
  through the install's judgment, before it listens: on stored values, the
  one exception to the predicate, since every actor is unknown at a start.
  The cost is liveness: a recheck or install soon after a start revokes
  the visas of ends not yet refreshed, and their nodes ask again.
- **Open, for J6.** An actor whose answer is shorter-lived than
  `ATTRIBUTE_REFRESH_AHEAD` is refreshed again at once (liveness only). The
  start's deadlines cover credential sources too, which only a renewal or
  a login makes known again. An empty answer from a store that states no
  lifetime for it holds for `MIN_ATTRIBUTE_TTL`, a default still to be
  decided.

#### What J6a found (checkpoint note for J6b and J6c)

- **A visa request's mark reading travels with it.** Core-visa issuance
  read its session, or what was due, before the visa path read the mark,
  so the issuance lock alone kept a bootstrap from letting a stale core
  visa through, and nothing did for an `open` or a caller that gave up.
  The reading is now taken by whoever reads the first input and held to
  the commit check; the lock is gone. J6b and J6c can rely on it: no
  writer outside the applier is left, and every operation that can
  invalidate a visa has a test storing one across it.
- **Removing the node commit lock needed one change in memory.** A login
  nonce minted by a handle of an ended session could sweep the nonces of
  the new one; a mint for an older session than one the actor holds
  nonces for is now refused. Node session state did not change.
- **A refused departure check is dropped on the applier.** The handler's
  write of a failed removal moved into the disconnect's apply.
- **Startup is the one writer outside the applier,** and a failed startup
  write fails the start: nothing repairs a store write outside the
  journal any more (the actor store's unsure-key repair is gone).
- **The fence covers the visa store and the housekeeper.** Visa store
  writes go out fenced on the applier's connection, one call at a time.
  J6c's measurements should include visa issuance under a busy applier.
- **For J6c's docs pass:** `docs/VISA_SERVICE.md`, `docs/ROUTING.md` and
  `docs/ZODE_LINKS.md` still cite the removed locks (`TopoOps`, the node
  commit lock, `ISSUE_LOCK`, `settle`).

#### What J6b found (checkpoint note for J6c)

- **Every change of an actor's inputs meets one predicate.** An install
  owes a change deadline to each actor behind a live visa that it judged
  and that is not fresh under the candidate's inputs, read from one
  snapshot of the candidate (`attr_refresh::known_under`): an added store,
  a changed lookup key or credential-borne service. No second rule per
  cause, and an install that changes no input owes none.
- **Admission takes exact sources.** At apply, an enrichment that asked a
  store the policy no longer declares, or a login whose provider it no
  longer declares, is refused (`attr_refresh::admits`). The refresh had
  refused undeclared sources already; the renewal and the login had not.
  A held enrichment that asked a since-dropped store stays fresh.
- **A policy change at start is an install** (operator decision, B-4).
  Source ids stay bare; the start comes up on the stored policy and
  installs a differing file through the install operation before it
  listens. The start no longer writes the policy record outside the
  journal, except on a fresh store. When the stored policy cannot be
  built, the start comes up on the file's policy and installs it the same
  way, over the stored policy's declarations with every service rebuilt.
  Either install is prepared before the start writes anything, so a
  refusal from its inputs leaves the store as it was; a store failure
  after the fallback's restore is liveness.
- **A refresh's commit is bounded by its answer's validity**
  (`Journal::commit_bounded`): an attempt after it commits the
  supersession. Only the refresh is bounded; a connect, join or
  reauthorize could take a bound later if one is found to need it.
- **The identity invalidations are compacted** below the oldest held
  enrichment that can still be fresh, with a floor; lookup identities
  carry their issuer.
- **Liveness.** A short-lived answer is refreshed from half its
  validity, or sooner while a visa granted on it can still reach its
  minimum lifetime; the refresh queue goes by validity before address
  (org-zpr/zl-zipline#375); a node's hanging revocations no longer hold
  its re-authentication requests.
- **The VSS delivery tests' flake was the test fake**, not the service:
  the fake store's reads took its lock twice, so a queued writer
  deadlocked them.
- **For J6c.** The `approve_connected` comment already named the refresh
  (fixed in J5b). Left open in the spec's Implementation status: the
  redundant core-visa renewal when a VSS worker replaces another (J6a),
  and the non-joining node that redials on a refused `registerVss` (a
  change to node session state).

### Interim rule while paths move

Between J1 and J6, some control paths ran on the applier and others still
ran in their request handlers under the old locks. Until a path moved, the
applier took whichever old locks that path still needed to keep the two
apart, in the existing lock order. No step added a new lock.

**Nothing is left (J6a).** Every control path is on the applier, and J6a
deleted the old locks: the topology operation lock, the node commit lock
and the core-visa issuance lock. Each operation holds only the actor and
visa stores' write guards, from its plan to its apply, and only those it
writes through (a reauthorize that can revoke nothing holds no visa
write; an install another one overtook holds neither). Callers hold none
of them while they queue. The entries below record what each step left
before that.

- **J2:** every operation on the applier took, in this order, the topology
  operation lock, the node commit lock, then the actor and visa stores'
  write locks (`backing`), across its plan, commit and apply; a bootstrap
  request took the core-visa issuance lock before them. Callers released
  every one of them before they queued.
- **J3a:** the denylist's add, removal and clear take the same locks as the
  disconnect, and no other. The applier's apply is the denylist's only
  writer, and every admission decides against it in its plan, so no
  operation-serialization lock is left for the denylist. Its in-memory
  image keeps its own `RwLock` so readers see a whole state: the request
  handlers' early check, which can only refuse and decides nothing, and
  the admin `GET`s.
- **J3b:** a policy install takes the same locks as the disconnect, and no
  other: `PolicyMgr::update_lock` is gone, with the policy obligation, the
  reconciler's policy pass and its catch-up with the store. The install
  handler compiles and prepares before it queues, holding none of them,
  and reads no attributes. Still outside the applier: attribute refresh and administrative
  trusted-service changes (J5), and the expiry and re-authentication
  sweeps (`auth_sweep`, J5's housekeeper, which queues them as disconnects
  since J5a); its denylist sweep is gone.
- **J4a:** a link-state report, a topology acknowledgement and a link
  re-proposal take the topology operation lock, and a report also holds the
  visa store's writes, for the revocations in its commit. The report handler
  no longer holds the topology operation lock: it decodes and validates the
  snapshot, then queues it, and the applier orders reports by their `seq`.
  `NodeTopologies` keeps its own mutex.
- **J4b:** no lock is added. `NodeTopologies` holds each node's delivery
  record (registration, VSS address, worker), and the applier is its only
  writer: a ping that finds no live worker queues a `resumeVss` operation,
  which takes the topology operation lock as a `registerVss` does. The
  pending authentication requests (`node_auth`) keep their own mutex,
  written by the applier and acked by the VSS workers; it is taken before
  `NodeTopologies`', never after. The node's VSS fence takes no visa service lock:
  `ph` judges it in its one serial VSS handler, which alone holds it; the
  node closes each VS-API session with a message in that handler's queue,
  and waits for the handler's answer before any session transition.
- **J5a:** no lock is added. The housekeeper's disconnects take the
  disconnect's locks; it holds none of them while it queues. The VSS
  worker's authentication send takes only the pending requests' mutex, to
  check and ack an entry.
- **J5b:** no lock is added. A refresh result, a deadline and a notice or
  flush take the disconnect's locks. The refresher fetches outside the
  applier and holds none of them; the visa path's nudges have their own
  mutex, taken by nothing else. Freshness is held in memory behind its own
  `RwLock`, written only by the applier's apply, and read by the visa path
  without a lock of the applier's. The revocation ledger and its
  barrier are gone.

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
| 1. Trusted-service interplay | Kept; change notices changed (J5) | `e01_overlay_chains_on_identity_and_keeps_the_authority` | Chaining on `user.sub` and the authority rule are kept. The compiler's retention rules are the compiler's, tested there. J5b: a notice is an operation that makes what it names unknown and stores a deadline (`event_mgr` test `test_a_targeted_notice_makes_only_the_listed_actor_due`); a refresh result revokes only what the new values no longer allow, and the deadline what no refresh met (`journal/refresh.rs` tests `test_a_changed_value_revokes_what_it_no_longer_allows`, `test_an_unchanged_value_raises_no_mark`, `test_a_deadline_revokes_only_what_no_refresh_met`). J6b: an install owes a deadline to an actor not fresh under its inputs (`journal/refresh.rs` tests `test_an_install_adding_a_store_owes_every_actor_behind_a_visa_a_deadline`, `test_an_install_changing_no_input_owes_no_deadline`), and a policy change at start is an install (`journal/install.rs` tests `test_a_start_rebuilding_a_service_revokes_the_visas_resting_on_it`, `test_a_start_changing_a_services_kind_fails`). |
| 2. Static addresses are granted, never asserted | Kept | `e02_a_requested_address_is_checked_not_granted` | Through the VS-API only nodes connect (no adapter docks on a Zode since zl-zipline#234), so the adapter grant and the scrub to a pool address keep their `connection_control` unit tests. |
| 3. Authored `zpr.addr` pins retired | Kept | `e03_a_node_gets_its_pinned_address` | The compile error is the compiler's, tested there. |
| 4. Policy-install re-authentication | Kept | `e04_bootstrap_authentication_does_not_expire`, `e04_install_asks_every_node_and_enforces_the_deadline`, `e04_login_nonce_is_single_use` | J3b: the install is one operation; its commit writes the deadline, now in milliseconds, so one install has one deadline and it never fires early (`db/reauth.rs` test `test_a_deadline_never_fires_early`; `journal/install.rs` tests). The `e04` tests run unchanged. |
| 5. Outbound VSS connections bind `vs_addr` | Kept | none | A socket bind, below the interfaces the harness drives; `vss_worker` test `vss_connect_originates_from_vs_addr` covers it. |
| 6. Bootstrap visas, on demand | Kept | `e06_only_the_relay_gets_bootstrap_visas`, `e06_a_rejoin_ends_the_previous_session` | J2a: the request is one control operation (`journal::tests` in `journal/bootstrap.rs`: whole or absent across a crash at each step, a lost reply and a cancelled caller; one landing for a retried identity; the mark over the joiner; no core visa for the session it ends; a pair withdrawn before the reply is not handed over). The `e06` tests run unchanged. |
| 7. The relay hosts the visa service | Kept | `e07_the_first_node_is_the_relay` | J2a: `registerVss` is a control operation (`journal/register_vss.rs` tests); `e07` runs unchanged. |
| 8. A policy pass never waits on a node's VSS | Kept | `e08_a_hung_node_delays_only_its_own_pushes`, `e08_no_push_to_a_node_the_pass_cut_off` | J4's deliverer takes the pushes over; the promise stays. J3b: the pass is gone; the install's apply pushes without waiting on a node (`journal/install.rs` tests `test_an_install_does_not_wait_on_a_hung_vss`, `test_an_install_sends_nothing_to_a_node_it_cut_off`). J4a: an install no longer sends topology itself (the node's VSS worker sends its new topology version), so `e08_a_hung_node_delays_only_its_own_pushes` waits for any of the install's pushes to the hung node, not for its topology; the promise is unchanged. J4b: the deliverer took the pushes over: an install records a re-authentication request per node and nudges its worker, which builds services and topology when it sends and sends until acked (`vss_worker/delivery_tests.rs`); a cut-off node's registration is forgotten, and its worker stopped, before the install publishes the policy, and a worker reads its right to send and the policy in one locked step, so a cut-off node is sent nothing of the new policy even by a worker that checked before the install (`test_a_cut_off_node_gets_nothing_of_the_new_policy`). Both `e08` tests run unchanged. |
| 9. A by-ID fetch returns the node's pending copy | Kept | `e09_a_by_id_fetch_returns_the_pending_copy` | |
| 10. A departed Zode is removed after a grace (#284) | Kept | `e10_a_departed_zode_is_removed_after_the_grace`, `e10_a_link_back_up_within_the_grace_keeps_the_zode`, `e10_a_graceful_stop_deregisters_at_once` | |
| 11. A lost attribute re-checks the live visas (#265) | Kept; change notices changed (J5) | `e11_a_session_replacement_that_drops_the_login_revokes`, `e11_a_renewal_with_fewer_claims_revokes` | J5b: an attribute a refresh drops re-checks the actor's visas in the refresh's commit, and one left unknown past its deadline revokes what relied on it (`journal/refresh.rs` tests `test_a_changed_value_revokes_what_it_no_longer_allows`, `test_a_deadline_revokes_only_what_no_refresh_met`). |
| 12. A policy install recalculates a node's services (#273) | Kept | `e12_an_install_recalculates_a_nodes_services` | J3b: the install's commit writes each node's services under the candidate (`journal/install.rs` tests); `e12` runs unchanged. |
| 13. Revocation obligations are durable (#289) | Changed (J1 to J3) | `e13_a_logout_revokes_after_it_returns`, `e13_a_store_flush_that_drops_an_attribute_revokes`; J1: `journal::tests::test_a_crash_after_the_{plan,commit,apply}_*`, `test_a_lost_commit_reply_is_applied_once` | The tests cover what stays: a write that invalidates visas returns, and the visas are revoked after it. The obligations go; surviving a crash is the J1 crash harness's to test. J1 moves the generation into the journal's in-progress mark (`event_mgr` test `test_disconnect_parked_after_its_plan_sets_the_mark_for_its_actor`). J2a: a join's obligation is written in the join's own commit, so it exists if and only if the join landed (`vsapi_worker` tests `test_a_join_its_plan_refuses_records_no_obligation`, `test_a_join_the_fence_stops_records_no_obligation`). J2b: a login, renewal or logout records no obligation and revokes in its own commit (`journal/reauthorize.rs` tests); `e13_a_logout_revokes_after_it_returns` runs unchanged. J3b: a policy install records no obligation: its commit holds the revocations and the deadline, and the visas of an actor holding attributes from a trusted service it changes are revoked unjudged (`journal/install.rs` tests: whole or absent across a crash at each step, a lost reply, a cancelled caller, a superseded install, the mark, unknown attributes and the re-grant). A join that drops attributes revokes in its own commit and records no obligation (`vsapi_worker` tests `test_session_replacement_revokes_user_visas_on_{reconnect,reset}`, `test_a_join_that_drops_the_login_keeps_the_core_visas`); the two J2a obligation tests went with it. J5b: administrative trusted-service changes and the start record none either, and the revocation ledger is gone: a flush or a notice is an operation with a deadline, and a refresh result or a deadline revokes in its own commit (`e13_a_store_flush_that_drops_an_attribute_revokes`; `journal/refresh.rs` tests: a crash at each step, a lost reply, a cancel). The mark has one writer, the applier (`journal::mark` test `test_the_mark_has_one_writer`). |
| 14. A disconnect's revocation is durable (#290) | Changed (J1 to J3) | `e14_a_disconnect_revokes_the_departed_nodes_visas`, `e14_an_authentication_revocation_revokes_the_nodes_visas`; J1: `event_mgr` tests `test_disconnect_with_a_failing_store_waits_then_commits_whole`, `test_policy_pass_disconnect_revokes_in_its_commit` | As entry 13: the tests cover the revocation, not its obligation. `DELETE /admin/actors/{addr}` is still a placeholder, so the admin path tested is `/admin/authrevoke`. J1 puts the disconnect's revocation in its commit: no obligation is recorded, and a store failure makes the disconnect wait and then commit whole. J2a: a fresh connect's teardown and a bootstrap's revoke in their own commits too. J3a: `/admin/authrevoke` is an operation; the add tears down every actor its CN admitted in its own commit, composed from the disconnect's teardown (`journal/denylist.rs` tests: whole or absent across a crash at each step, a lost reply, a cancelled caller, one landing for a retried identity, the mark over what it removes; the race tests on the join, connect and renewal paths in `journal/join.rs`, `connect.rs`, `reauthorize.rs`). J3b: a policy install tears down every node it no longer approves in its own commit, composed from the disconnect's teardown (`journal/install.rs` tests); the policy pass's separate disconnects are gone. Both `e14` tests run unchanged. |
| 15. A grant is atomic against revocation (#248) | Kept | `e15_a_revoke_inside_the_horizon_is_resent_after_it` | A revoked copy is no longer handed out, and a revoke sent inside the grant horizon is sent again after it. J4 keeps the resend (approval gate, question 6): grants also leave in VS-API replies and by-id fetches, which no deliverer can order, and revocation acknowledgements stay visa state. J4b: unchanged; the pushed installs and the revocations stay on one worker per node, which now sends only under the node's current registration. The races themselves keep their unit tests (the entry lists them). `DELETE /admin/visas/{id}` is still a placeholder, so a logout revokes. |
| 16. Attributes are refreshed ahead of expiry (#275) | Changed (J5) | `e16_a_visa_does_not_outlive_its_attributes` | The test covers what stays. J5b: the refresh moves off the visa path to the housekeeper (`visareq_worker` test `visa_request_after_a_refresh_ahead_of_expiry_outlives_the_minimum`; `attr_refresh` tests `test_a_burst_of_nudges_gives_one_refresh`, `test_the_cap_per_service_is_never_exceeded`). A refresh is one enrichment of the actor, and a visa ends at both actors' validity (`journal/refresh.rs` tests `test_a_visa_is_capped_at_its_actors_validity`, `test_a_shorter_validity_revokes_the_visas_that_would_outlive_it`, `test_an_admission_with_a_shorter_validity_revokes_what_outlives_it`; `visareq_worker` test `test_a_visa_is_capped_at_the_validity_its_decision_read`). J6b: a short-lived answer is refreshed from half its validity, and the queue goes by validity (`journal/refresh.rs` tests `test_a_short_lived_answer_is_refreshed_at_half_its_validity`, `test_a_short_lived_answer_is_refreshed_while_a_visa_can_use_it`; `attr_refresh` test `test_the_actor_whose_answer_ran_out_first_is_refreshed_first`). |
| 17. Admin listener deadlines and connection cap (#267) | Kept | none | The listener's TLS and HTTP deadlines and its cap are below the admin router the harness drives; tests in `listeners.rs` and `admin_service.rs` cover them. The journal does not touch the listener. |
| 18. OIDC claims live on the actor (#322) | Kept | `e18_claims_live_on_the_actor`, `e18_a_renewal_needs_a_newer_token`, `e18_a_provider_flush_strips_the_claims`, `e18_a_targeted_change_notice_on_oidc_is_refused` | That a restart strips claims needs a restart; `actor_attributes` test `test_claims_stamp_from_another_seed_is_stale` covers it. |
| 19. Actor state is write-through (#347) | Kept | none | Loading the image from a seeded store needs a restart over that store; the `db/actor.rs` tests cover the load and malformed records. |
| 20. Actor writes are one transaction (#327) | Changed (J2): how a caller sees a refused write | `e20_a_refused_actor_write_changes_nothing`, `e20_a_renewal_with_a_lost_reply_can_be_retried` | `settle` and the post-commit step go (J1, J2); the promises the tests check stay. After a lost reply the renewal test accepts either today's error-then-retry or the journal's committed outcome on the first try. J2a: joins, `open` and bootstrap requests write actors on the applier; the bootstrap no longer settles the actor store first. J2b (planner gate g394): logins write on the applier, which waits out a store that refuses the commit, so `e20_a_refused_actor_write_changes_nothing` accepts either form: today's error, after which nothing changed and the retry lands; or the login waits while the store refuses, with nothing of it in the store or the admin view, and lands whole once the store accepts. The promise (a refused write changes nothing; the login still lands) is unchanged. |

The changed entries are the ones listed before J0: #275 (J5), #289 and #290
(J1 to J3: the revocation moves into the operation's commit), and the
change-notice handling of #265 and the trusted-service interplay (J5). J0 adds
one to watch: the resend after the grant horizon of #248 (J4).

## Measurements

| What | Target | Measured | Step |
|---|---|---|---|
| Applier throughput (operations per second) | at least connected actors / shortest attribute lifetime, with headroom, for the largest expected network: 850 for 10,000 actors (gate g385) | 14,700 to 15,200 disconnects per second, three runs: local ValKey 9.0.6 (append-only, fsync every second), 10,000 actors, 3,000 queued at once, release build (`journal::tests::measure_applier_throughput`). The applier makes one store round trip per operation (the commit); each submission also reads its outcome record. No group commit. | J1 |
| Join plan, commit and apply under a rejoin storm | short enough that a storm of rejoins does not hold the applier from other operations for long | 130 to 148 ms for all 100 nodes of the 10,000-actor network (99 adapters each) rejoining at once with a fresh connect, each tearing down its adapters and their visas: 1.30 to 1.48 ms per join, three runs, local ValKey 9.0.6, release build (`journal::tests::measure_rejoin_storm`). Applier throughput at the same commit: 14,160 to 14,337 disconnects per second with the fenced commit. | J2 |
| Policy-install plan time on a large synthetic network | short enough that joins queued behind it are not refused by node timeouts. Measured against the tightest node timeout on a call the applier carries out: a relay's `requestBootstrapVisas`, 5 s (`BOOTSTRAP_VISAS_TIMEOUT`); a join's `authenticate` waits 30 s | Plan 108 to 110 ms, commit 36 to 37 ms, apply 3 ms; 149 ms for the whole install, preparing and queueing included; three runs, local ValKey 9.0.6, release build (`journal::tests::measure_policy_install`), after the install stopped refreshing attributes. Unchanged within noise: this network's policy declares no trusted service, so the install had nothing to refresh before either. The 10,000-actor network, every node approved, 9,900 live visas: the plan judges every node and every visa and, as the policy allows no flow, revokes all 9,900, so the commit writes a revoke record for each (the costliest install that keeps the nodes). The verdicts run against a policy with no flow rules; a policy with many rules costs more per verdict. Scope `All` refuses overlapping visa requests from the start of the plan to the end of the apply: about 150 ms here. No split needed. | J3 |

## Left to the builder

These the spec leaves open; the step named settles each and records the
choice in the spec's `## Design decisions`:

- Store layout: the key for the log position, the outcome records keyed by
  operation identity, the summaries (J1). **Settled:** `journal:position`,
  `journal:outcome:<id>`, hash `journal:summaries` (spec, Design decisions).
- How long outcome records are kept: at least as long as a caller may retry
  (J1). **Settled:** 600 seconds.
- How many operation summaries are kept (a capped list or stream, trimmed in
  the same commit that adds to it), and the default and maximum `limit` of
  `GET /admin/journal` (J1). **Settled:** 1000 kept in a hash trimmed in the
  same commit; `limit` 50 by default, at most 1000.
- The queue bound (J1). If one transaction per operation falls short of the
  throughput target, the applier may commit several queued operations in one
  transaction, each keeping its own log position and outcome record.
  **Settled:** 1024; one transaction per operation meets the target, so no
  group commit.
- Whether administrative requests carry a caller-chosen identity, or the
  service mints one, in which case a retry is not recognised (J3).
  **Settled:** an optional `Idempotency-Key` header, scoped to the API
  key's owner; minted without it (spec, Design decisions).
- The exact wire fields for epochs and identities (J4).
- Whether a large policy install's pass must be split, without breaking "one
  operation, one transaction" (J3). **Settled:** no; one install on 10,000
  actors takes about 150 ms (Measurements).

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
