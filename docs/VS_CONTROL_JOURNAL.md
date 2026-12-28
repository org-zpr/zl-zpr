# A journal for the visa service's control path

**Status:** implemented (org-zpr/zl-zipline#354). Adopted 2026-12-11 and
built as one change in seven steps, J0 to J6 (org-zpr/zl-zipline#355 to
#361), on an integration branch that merged into `main` whole. The body was
written before the build: where it says *today*, it means the visa service
before the journal. What the build settled, measured and left open is under
"Design decisions" and "Implementation status" at the end.
`docs/VISA_SERVICE.md` describes what each operation decides.

## Why

The visa service changes its state in response to requests: a node joins, an
actor connects or disconnects, a node reports a link down, a policy is
installed, an actor's attributes change. Most of these changes touch several
parts of the service at once: the durable store, the in-memory view of
actors, the topology and router, the address pool, the visas already issued,
and what each node has been told.

Today such a change runs inside the request that asked for it, as a sequence
of steps. If that sequence is interrupted part way, the parts disagree. An
interruption is more common than it looks:

- **A dropped request.** Both of the service's request frameworks (Cap'n Proto
  RPC and HTTP) stop the work of a request when the caller goes away: the
  caller cancels, times out, or its connection drops. The service does not
  choose this and cannot opt out. A node whose link fails in the middle of a
  join produces the same effect as an explicit cancel.
- **An unsure write.** A write to the store can fail, or its reply can be
  lost so the service cannot tell whether it landed.
- **A crash or restart.**
- **Messages that cross.** A node's report can arrive after the state it
  describes has moved on: a `failed` from a dial made before a later
  proposal, an acknowledgement for a topology that has since been replaced, a
  report from a worker or session that has been superseded. Nothing in the
  message says which state it answers, so the service acts on it anyway.

The service has answered these case by case: detached writes, undo records,
post-commit hooks, a recheck before each commit, ordering locks between
paths, a renewal marker, worker generations, and a durable ledger for visa
revocations. Each answer is local, each brings its own rules, and the locks
come with a lock order that every path must respect. 
This document replaces the case-by-case approach with one model.

## The principle

**A request to the visa service is a declaration of desired state, not a
procedure that the caller drives.** Once the service has accepted a request,
it is responsible for bringing its state to match. A caller that goes away
does not withdraw the request. Cancelling a request is not a signal to abort
it.

The only reasons a request does not take effect are that the service rejected
it (bad input, failed authentication, a policy refusal, a stale epoch) or
that it was superseded by a later request.

## Two paths

The service has two kinds of work with very different needs, and they get
separate paths.

**The control path** carries everything that changes what the service
believes: node joins and departures, actor connects and disconnects, logins,
renewals and logouts, link-state reports and topology acknowledgements,
policy installs, attribute changes, visa and actor revocations, and
administrative operations. They are few compared with visa requests. The
most frequent kind is the housekeeper's attribute refresh results, about one
per actor per attribute lifetime (a minute or more). They need to be correct,
durable and ordered; they need to be fast enough for that rate, not fast.

**The visa path** carries visa requests and grants. This is the service's
load and it must have high throughput. It reads the state the control path
maintains and decides. It writes visa records (including what each node has
acknowledged installing) and nothing else.

Keeping them apart lets each be simple: the control path is strictly serial,
and the visa path is fully parallel.

## The control path

### The queue, the applier and the journal

Every control operation goes through one in-memory **queue** to one
**applier**, a single task that applies operations one at a time in queue
order. The applier does not belong to any request: a caller that goes away
after its operation is queued does not stop it.

Each applied operation gets the next number in one sequence, the **log
position**. The **journal** is that sequence of committed operations, each
with its position and its outcome. The order of application is the order of
effect; there is no other ordering to reason about.

No two control operations ever interleave, so the locks that today keep
concurrent control paths apart, and the rules about the order in which to
take them, go away. At the rate control operations arrive, running them
serially costs nothing that matters.

The queue is bounded. When it is full, a caller waits to enqueue; a caller
that gives up before its operation is queued has not had it accepted.

### One operation, one transaction

The applier carries out each operation in three steps:

1. **Plan.** A pure function of the operation and the in-memory state decides
   the whole effect: which keys change, what memory becomes, what each
   affected node should now have. It performs no I/O and awaits nothing. If
   it decides to reject, the operation completes as rejected with no effect
   on state.
2. **Commit.** Every store key the plan changes, the new log position, and
   the operation's **outcome record** are written in **one store
   transaction** (one MULTI/EXEC).
3. **Apply.** Only once the commit is known to have landed, the plan's change
   is applied to memory and to the per-node desired state (see "Messages to
   nodes"). This step is synchronous: nothing can interrupt it between the
   store and memory.

This is the pattern the actor store already uses for one actor (see "Actor
writes are one transaction (#327)" in `docs/VISA_SERVICE.md`), extended from
one actor to one operation. It is possible because all of the service's
durable state lives in one store, and the parts that live only in memory
(the router, the address pool, the in-memory actor image) are derived from
it.

So, on a sound store, the store is never half applied, and an operation needs
no undo: it either landed whole or did not land. MULTI/EXEC does not roll
back a command that fails inside it; why none can fail on a sound store, and
what happens on one that is not, is under "A commit lands whole or the
applier stops" in Design decisions.

**An unsure commit is resolved by reading, not guessing.** If the commit
fails or its reply is lost, the applier reads the operation's outcome record.
If it is there, the commit landed and the applier applies it. If it is not,
the commit did not land and the applier commits the same plan again; memory
has not changed meanwhile, because nothing else applies. While the store is
unreachable the applier waits, and so does every control operation behind
it, as every control operation waits for the store today.

### Before the queue: authentication and outside work

The applier never waits on the outside world: one slow step would hold up
every operation behind it. So anything that needs an external party, or is
expensive and independent of state, happens before the operation is queued:

- checking signatures, challenge responses and tokens, including fetching an
  identity provider's keys;
- querying an attribute service;
- compiling and validating a policy.

An operation carries the results of that work, not the instruction to do it,
and it names the epoch of the state it was prepared against (see "Epochs").
For example, an attribute refresh queries the attribute service first and
then queues "apply these attributes to this actor, as fetched at this time,
for session epoch e". The applier checks that the result is still relevant
and applies it, or completes it as superseded.

**Only authenticated, validated requests reach the queue.** A request that
fails authentication or validation is refused by its handler and never
queued, so an unauthenticated caller cannot fill the queue or the journal.

### Rejections that depend on state are decided in order

A check that depends on the service's state (is this address free, is this
session current, does this policy allow this node) is made by the applier,
in log order, against the state at that point in the sequence. Checking in
the handler would let two requests race against the same state.

### Operation identities and replies

Every operation carries an **identity**. Its outcome record, written in its
own commit, is keyed by that identity. A caller that retries with the same
identity (after a timeout, a lost reply, or a reconnect) is recognised: the
handler finds the outcome record and returns the same outcome without
queueing the operation again.

The reply to a control request reports the operation's outcome, once it is
committed and applied. The caller may wait for it, but the operation does not
depend on the caller waiting. A join, for example, must reply with the
address the applier assigned, so it cannot reply earlier.

While the store refuses writes (it does not answer, or it refuses a whole
transaction for want of memory or because it is read-only), the applier
waits until it accepts the commit. A caller sees its operation wait, until
the store accepts it or until the caller gives up. An operation whose
caller gave up may still land, as any queued operation does; nothing of it
is visible before it lands. A login, for example, waits while the store
refuses and then lands whole (planner ruling, 2026-12-14).

Identities come from the caller where the caller can retry (a node's request,
an administrative request), and are minted by the service for its own
operations (the housekeeper's).

An administrative request that changes state names its operation in the
`Idempotency-Key` header: 1 to 64 characters, each an ASCII letter or digit,
`-`, `_` or `.`. A header that breaks these limits, or is sent twice, is
refused with `400` before anything is queued. The identity is scoped to the
owner of the API key the request uses, so the same owner sending the same
name again gets the first attempt's outcome, and another owner using the same
name asks for another operation; neither can read or replay the other's
outcome. The outcome record lives 600 seconds, so a name sent again after
that is a new operation. A request without the header gets an identity the
service mints, and a retry of it is not recognised. A name used again for a different
request (another CN, another entry id, another endpoint) is refused with
`422`. So that a retry gets the same response, an operation whose caller
needs more than its outcome (a denylist add's entry id and the actors it
removed) keeps that reply in its outcome record, never in its summary.

### Work that continues after an operation is state

An operation may leave work to be done later: a visa revocation to deliver to
a node, a refresh deadline after an attribute change notice, a topology a
node has not yet acknowledged. That work is recorded **as state, in the same
commit**, never as a pending step to resume. A revocation is a revoke record;
a deadline is a stored deadline; a topology to deliver is the node's desired
topology version.

Whatever acts on that state later (the deliverer, the housekeeper) reads it
and queues new operations; it does not continue the old one.

### Operations that hand back visas

Some control operations must return visas in their reply: a node's
authentication returns its VS-API visas, a VSS registration returns the VSS
visa, and a bootstrap request returns bootstrap visas. They are of two kinds.

- **The bootstrap pair is control state.** It follows from the relay's
  peering, not from policy evaluation, so it is minted in the bootstrap
  operation's plan, with visa IDs reserved before the plan, and its records
  are written in the operation's commit. It is exactly as consistent with
  control state as the rest of the operation: it cannot be minted from a
  peering that a concurrent policy install is replacing, because with one
  applier there is no concurrent install.
- **The VS-API pair and the VSS visa are policy visas.** They go through
  policy evaluation and the route, and on a first join the route often does
  not exist yet, which a plan cannot wait for. So they are issued on the visa
  path after the operation applies, as before, each checked against the
  session it is issued for (its epoch), and delivered as before. The
  in-progress mark covers them like any policy visa: one that an operation
  on its node overlapped is refused, and its retry then fails the session
  check because the epoch has moved. Nodes see no difference.

A caller hands a visa over only if it is still grantable when the reply is
built: a later operation (a newer bootstrap request, a disconnect) may have
withdrawn it after the operation applied.

### Restart

On restart the service loads its state from the store and rebuilds memory,
as it does today. There is nothing half run to resume: every operation either
committed whole or did not happen. An operation queued but not committed when
the service stopped is lost; its caller never got a reply and retries with
the same identity. Nodes resend until they get an acknowledgement (see
"Messages from nodes"), and the housekeeper rediscovers its work from state.

Freshness state is held in memory only, so a start trusts none of it: what
every actor holds from a trusted service is unknown, and the trusted-service
stores reload fresh. Before it listens, a start stores a change deadline
for every actor behind a live visa that holds attributes from a trusted
service, as an "everything changed" notice would. The housekeeper refreshes
those actors; a visa whose actor's refresh has not landed by the deadline
is judged unknown and revoked. A visa the previous run kept on data it
would have rechecked, had it not stopped, is judged on the reloaded data
(see "A start trusts no in-memory freshness").

### What the journal holds and what it does not

The journal holds the log position and the outcome record of each committed
operation, so that retries are recognised, and a **summary of each recent
operation** by position, so that operators can see what the control path has
done (see "Observing the journal"). It is not the state itself, and it is not
the history the state is derived from: the store remains the record of what
is true. Outcome records are kept only as long as a caller might retry, and
summaries only up to a fixed count.

### Observing the journal

The admin API lists the most recent committed operations:

```
GET /admin/journal?limit=N[&before=P]
X-API-Key: <key with read permission>
```

It returns up to `N` operations, newest first, with positions below `P` if
`before` is given, so an operator can page back through what is kept: the
next page's `before` is the last position on this one. `N` defaults to 50 and
is capped at 1000, the number of summaries kept. A key without read
permission gets `403`.

The response is a JSON object:

- `position`: the current log position, that of the last committed
  operation;
- `queued`: the number of operations waiting in the queue, so an applier that
  is held up (for example by an unreachable store) shows as a queue that
  grows while the position stays put;
- `operations`: the summaries, newest first.

Each summary is written in its operation's own commit and has these fields:

- `position` and `time` (Unix seconds): its log position and commit time;
- `kind` (for example `disconnect`) and `id`, its identity;
- `requested_by`: who asked for it, `node <address>` or `service <name>` for
  the visa service's own work;
- `actors`: the actors it names, by ZPR address;
- `epoch`: the epoch it answered, if it named one (for a disconnect, the
  session it ends);
- `cause`: why it was asked for, if its kind carries one (for a disconnect,
  the reason);
- `outcome`: `applied`, `rejected` or `superseded`, with `reason` for the
  last two;
- `invalidated`: the visas it revoked, if it could invalidate any: `scope`
  (`actors`, `links` or `all`), the `actors` covered, the `links` covered
  (each `<address> <-> <address>` by node ZPR address, left out when empty)
  and the number of `visas`.

**A summary never holds secrets or attribute values.** No tokens, keys, visa
key material, challenge responses or attribute values: an attribute change
is summarised by the attribute keys and source, not what they hold. The
summary is built from a fixed list of fields per kind, never by serialising
the operation, so a field added to an operation later does not leak into the
journal by default.

## Epochs are log positions

Every epoch the service hands out is the log position of the operation that
established it:

- a node's or actor's **session epoch** is the position of the operation that
  started its session (its join or login);
- a node's **topology version** is the position of the operation that last
  changed what that node should hold;
- a **link attempt** is identified by the topology version that proposed it.

One counter covers all of them. A message or a prepared operation that names
an epoch can be checked against the current one with a comparison, and a
mismatch means superseded. This is also the counter the visa path checks
before it commits (see "Keeping the two paths consistent").

## Messages from nodes

Every message from a node that can change control state is a control
operation: a join, a login, a renewal, a logout, a disconnect notice, a
link-state report (including a dial's `failed`), and an acknowledgement of a
topology or of a revocation. It goes through the queue and the applier like
any other operation.

Each one names the epoch it answers: the session it belongs to, the topology
version it acknowledges, the link attempt it reports on. The applier compares
that epoch with the current one. If the message is stale, the operation
completes as **superseded** and changes nothing. That is the whole rule for
the cases in the "Why" section: a late `failed` from an earlier dial, a lost
acknowledgement that would otherwise grant a second retry, a report from a
replaced worker or an old session.

Where the service can infer the epoch, it does: a message arriving on a
connection carries that connection's session epoch. What the service cannot
infer (which topology version a report or an acknowledgement answers) is
carried on the wire (see "Protocol change").

**Nodes resend until acknowledged.** A Zode keeps sending a link-state report
until the service acknowledges it, and an acknowledgement means the report's
operation has committed. A report is never sent once and forgotten. This is a
change on the node side (`core/`), not only in the visa service.

Liveness timestamps (a node's last-seen time, updated on many requests) are
observations, not control state: each is a single key, latest wins, and no
invariant spans it and another part. They are written outside the journal.
Decisions taken from them (culling a node that has not been seen, a
departure after its grace) are control operations.

## Messages to nodes: desired state and delivery

An operation never sends anything to a node itself. Its plan records, for
each affected node, what that node should now hold: its topology version and
links, its services, its configuration, the visa revocations and
authentication revocations it has not yet acknowledged, the
re-authentications it has been asked for.

A **deliverer** per node (today's VSS worker) compares what the node should
hold with what it has acknowledged, and pushes the difference until the node
acknowledges it. An acknowledgement of control state comes back as a control
operation, which records what the node now holds.

**The deliverer also pushes visa installs**, which the visa path hands it,
in the order and with the hop gating it uses today (the other hops first,
the ingress last). So one task per node pushes both installs and
revocations, and a revocation can never overtake an install the deliverer
pushes; a revocation of a visa whose install has not been pushed yet
cancels the install. Grants that leave outside the deliverer (in a VS-API
reply or a by-id fetch) are covered by the grant horizon's resend instead
(Design decisions, "Delivery corrections"). Install acknowledgements are
visa state: the deliverer records them on the visa path, not through the
journal, so visa traffic never loads the applier.

- **Only the latest state counts.** A burst of changes to one node becomes
  one push of its latest desired state. A repeated push is harmless, because
  it carries a version the node can compare.
- **Ordering between nodes is a condition on delivery.** A link is proposed
  to a peer only once the node at the other end has acknowledged a topology
  that contains it. The deliverer waits for that acknowledgement rather than
  racing it.
- **The deliverer owns no state.** It reads desired and acknowledged state
  and pushes; the only thing it keeps is what its node acked by content
  under it (configuration and services), which a new deliverer sends once
  again. A deliverer replaced by a new one cannot undo the new one's work,
  because the node fences it: each deliverer names its registration when it
  connects, and the node hears only the newest registration connected in
  its current VS-API session, refusing a call already in flight from an
  older one. So worker generations are not needed.
- **Desired state that cannot be derived is stored; the rest is rebuilt.**
  Revoke records are stored, as they are today. A node's desired topology,
  services and configuration are rebuilt from state at startup, and nodes
  re-sync after a restart anyway.

## The visa path: decide on what is held

A visa request is decided from the state the service already holds, and the
answer is yes or no. The visa path never stops to consult an outside service
before it decides, and never changes control state.

In particular, **the visa path does not refresh attributes.** Attributes that
are fresh count. Attributes that have expired, or whose source has reported a
change since they were fetched, count as unknown, and unknown means no. An
unknown attribute is never treated as an absent one: some policy conditions
are satisfied by a missing attribute, so treating stale as missing could grant
what policy would refuse.

When the visa path sees stale attributes it nudges the housekeeper ("look at
this actor now") and answers immediately.

The cost of a no is small. A node does not remember a denial: the next packet
on the flow sends a new request, at the pace of the application's own
retries. A no caused by stale attributes delays a flow by about one retry, and
the housekeeper makes it rare.

### Keeping the two paths consistent

A visa decided while a control operation is changing the state underneath it
must not outlive the change. The rule:

- An operation that can make existing visas unacceptable (an actor removed,
  attributes lost or made unknown, a link down, a new policy) writes the
  revoke records for those visas in its own commit, so the revocation is as
  durable as the operation.
- The applier marks such an operation **in progress** before its plan reads
  the visa set, and clears the mark once the operation is applied. This is
  today's revocation generation (odd while a pass runs), kept as a sequence
  lock with one writer, the applier. Without it, a visa stored after the plan
  read the visa set but before the commit would escape the revoke list and
  pass a check of the log position alone.
- A visa request reads the mark before it reads any state, and after it
  stores its visa checks that no invalidating operation was in progress or
  applied in the meantime. Otherwise the visa is revoked and the request
  refused, and the node requests again (#248). The argument that a
  visa is either seen by the plan or sees the mark is the one #248 already
  relies on (see "A grant is atomic against revocation (#248)" in
  `docs/VISA_SERVICE.md`).
- **The check is scoped.** An operation declares what it can invalidate: the
  visas of named actors (a refresh result, a removal, a change-notice
  deadline), the visas over named links (a link down), or every visa (a
  policy install). A visa request is refused only if an operation that
  overlapped it covers the visa's actors or route. Refresh results are the
  most frequent control operation, so a global check would refuse every
  visa request in flight on each one.

- **The reading travels with the request.** Whoever reads the first input
  of a visa decision takes the reading, and the request holds it until its
  commit check: the VS-API handler for a node's request, the issuance of a
  node's core visas before its session check. A reading keeps the record
  of every operation that ended after it began, so a caller that gives up
  while the visa path still works does not lose the operations that
  overlapped it.
- **Every writer is covered.** The applier is the one writer of what a
  visa decision reads, and each operation that can make a visa
  unacceptable raises the mark over what it can invalidate: a join, an
  `open`, a bootstrap request and a disconnect over the node or actor
  whose session they end (and a bootstrap and a disconnect over its
  links), a connect that writes over the address its actor carries, a
  reauthorize that may revoke over its actor, a denylist add that removes
  actors over them, a link-state report over the links it revokes visas
  on, a refresh result, an attribute deadline and a change notice over the
  actors they make unknown, a flush and a policy install over every visa.
  For each, a test stores a visa across the operation, with the request's
  reading taken before its plan, and checks that the commit check refuses
  it for the mark and for no other reason.

Today's revocation ledger, its obligations and its reconciler exist to
connect a state write to its later revocation sweep. With the revocation in
the same commit as its cause, that connection is the commit itself. Only the
generation survives, as the applier's in-progress mark.

## The housekeeper

The housekeeper is the control path's background worker. It reads state and
queues operations, and writes nothing itself: even the removal of a
re-authentication obligation every connected actor has met is an operation,
whose plan checks it again against what is held (and removes an entry that
did not parse only if it still does not, so an install's obligation that
replaced it stays). It extends today's
authentication-expiry sweeper (`auth_sweep.rs`), which already visits every
connected actor every 30 seconds, and takes over its sweeps and the
reconciler's timer:

- **Expired authentication**: queue "remove actor X, session epoch e".
- **Re-authentication deadlines** after a policy install: queue the request
  (one operation per node, naming the node's session as read) or, past the
  deadline, the removal.
- **The bootstrap denylist**: queue the removal of a denylisted actor.
- **Attribute-change deadlines** (see "Attribute change notices").
- **Attribute refresh**, below.

### Attribute refresh

The housekeeper is the only source of attribute refreshes. It refreshes ahead
of expiry, so traffic does not normally meet stale attributes, and a no for
that reason is a fallback: an attribute service that is unreachable, a
refresh that failed, or a change notice that has just arrived.

It refreshes in priority order:

1. actors the visa path has nudged;
2. actors with a live visa;
3. idle actors, with whatever capacity is left.

Within the last two, the actor whose answer runs out first goes first (one
never enriched before any), then by address. A periodic scan rebuilds the
queue, and in address order alone an actor at a high address waiting for a
slot could be overtaken at every scan by lower ones coming due
(org-zpr/zl-zipline#375). An answer that runs out sooner came due sooner,
so the waiting actor keeps its place.

An entry leaves its queue before its actor is judged, and an actor that still
needs a refresh is always in a place that will act on it: a queue, in flight,
or backing off. So each entry is paid for once, however many are queued, and
a nudge that arrives while its actor is judged is a new entry, never lost
(org-zpr/zl-zipline#376).

A retry is the exception to the order above. When its backoff ends, a nudged
actor goes before the other nudged ones, and an actor from the scan before
the rest of the scan's, live visa or not, until the next scan sorts it back
in. A retry of an idle actor never goes before a nudged actor.

An answer is refreshed ahead of expiry by a fixed window, so that a visa
granted on it can still reach its minimum lifetime. A store may vend an
expiry shorter than that window (an attribute service's own `expires_at`),
and such an answer would be due again the moment it is accepted, asking the
service in a loop. So an answer accepted with less than the window to live
is refreshed from half its validity, at the scan's granularity, or, if it
outlives the minimum visa lifetime, from when a visa granted on it could no
longer reach that minimum, if that comes first: past that point a visa
request on it is denied until it is refreshed.

**Each attribute service has a cap** on refreshes in flight. The cost of a
refresh falls on the attribute service, not on the visa service, so "not
busy" is measured against that cap. This answers the objection that led the
visa service to reject a background refresher before ("Attributes are
refreshed ahead of expiry (#275)" in `docs/VISA_SERVICE.md`): its cost grew
with the number of actors. Here the cost is bounded by the cap, and idle
actors only use what active ones leave.

Collapsing repeated requests is simple, because every request for a refresh
goes to one place. Nodes retry visa requests at the pace of their
applications, and every new flow makes its own, so the same actor can be
nudged many times a second. The housekeeper starts a refresh only if none is
already under way for that actor, and the applier applies a refresh result
only if it is newer than what the service holds. A duplicate that slips
through does nothing.

A refresh that fails leaves the actor's attributes unknown, and so its visa
requests are refused, until a later refresh succeeds. The housekeeper retries
with backoff. A refresh task that panics is a failed refresh: it gives back
its actor and its slots and is retried the same way.

OIDC claims are not refreshed by the housekeeper: the visa service cannot
query them, and the client renews them through a renewal, which is a control
operation.

## Attribute change notices

`POST /admin/services/{id}/changed` (see "Change notification" in
`docs/ATTRIBUTE_SERVICE.md`) tells the visa service that some actors'
attributes from one attribute service have changed, or that everything has.
It carries identities, never values. That stays: a `notify` key can read and
change nothing, and if the notice carried values it would become a way to
write attributes. The visa service trusts only attributes it fetched itself.

Until it has re-fetched, the service does not know whether the visas issued
on the old values still hold. The rule is **refresh first, with a deadline**:

1. The notice is a control operation. It marks the named actors' attributes
   from that service as changed, so new visa requests treat them as unknown,
   and it stores a **deadline**, 10 seconds out.
2. The housekeeper refreshes those actors at top priority.
3. A refresh result is an operation that applies the new attributes and
   revokes only the visas the change actually invalidates. Flows the change
   did not affect keep running.
4. If an actor's refresh has not landed by the deadline, the housekeeper
   queues "attributes unknown for actor X", which revokes X's visas: an
   actor whose attributes are unknown is unknown as a whole. The actor's traffic resumes on
   its next request once a refresh lands.

So the window in which a visa may outlive a change is bounded by the
deadline, where today it is unbounded while the attribute service is
unreachable. For an "everything changed" notice against a large store, the
per-service cap may not reach every actor within the deadline, and the ones
it misses lose those visas until their refresh lands. That fails closed, by
design.

An administrator's cache flush is the same operation as an "everything
changed" notice. The flush reloads the store and then queues the operation,
both in one task the caller cannot cancel: a client that disconnects between
the two would leave the reloaded store published with nothing invalidated,
and a crash between them needs nothing, since at the start every actor is
unknown and owed a deadline.

## Protocol change

The VS-API between nodes and the visa service changes, and the visa service
and the nodes are upgraded together. There is no compatibility with nodes
built before the change.

The first versions that speak it are the visa service `vs` 0.24.0 and the
node `ph` 0.9.0, built against `zpr` (`common/`, which holds the shared
VS-API types) 0.33.0; `libeval` moved to 0.23.0 for its own API change. A
`vs` before 0.24.0 and a `ph` before 0.9.0 speak the old VS-API, and a
mixed pair does not work. Nothing checks the version at run time: it is
there for people to tell which builds go together. The compiler's version,
and so the policy container format, is unchanged.

What the wire must carry is what the service cannot infer:

- `setTopology` carries the topology version, and its acknowledgement echoes
  it.
- A link-state report, including a dial's `failed`, names the link attempt
  (the topology version that proposed the link) it reports on, and each
  link's last loss (the Zode's loss epoch at it), so a `down` replaced by a
  newer snapshot before it was sent is not lost.
- A link-state report's acknowledgement means the report has committed; the
  Zode resends until it gets one.
- Requests a caller can retry carry an operation identity.
- A VSS `connect` names the registration the connecting worker serves, so
  a node can refuse the calls of a worker a newer registration replaced
  (Design decisions, "The node fences VSS calls by registration").

The session epoch is inferred from the connection and need not be on the
wire. The exact fields are left to the builder.

## What goes away

These mechanisms exist to coordinate concurrent control paths or to repair
interrupted ones. The journal makes each unnecessary, and none survives the
change. The step that removed each is in brackets:

- the policy install lock (`PolicyMgr::update_lock`) [J3b], the topology
  operation lock (`TopoOps`) and the node commit lock [J6a], with
  `recheck_before_commit` [J2b], and the lock order among them [J6a];
- the core-visa issuance lock (`ISSUE_LOCK`) [J6a]: a visa request's mark
  reading, taken before its first read, covers issuance across a session
  end;
- the actor store's `backing` lock as a coordination point, `settle`, the
  unsure-key repair and the post-commit step [J6a]. `backing` stays as the
  image's guard from a write's plan to its apply;
- the renewal marker (`SelfRenewals`) [J5b];
- undo records (`AuthenticateUndo`) and best-effort cleanups [J2a];
- the revocation ledger, its obligations, its read/write barrier and its
  reconciler (`VsEvent::Reconcile`) [J5b]. Its generation counter stays, as
  the applier's in-progress mark (see "Keeping the two paths consistent");
- worker generations for VSS workers [J4b];
- attribute refresh during a visa request (`refresh_expired_attributes` on
  the request path) [J5b]. This reverses the earlier design: a visa request
  that would have waited for a refresh and then answered yes now answers no
  and nudges the housekeeper.

## Testing

Every kind of control operation is tested for these, and every later change
to the control path keeps them passing:

- **a crash at every step.** Stop the applier after the plan, after the
  commit, after the memory apply, and during delivery; restart; check that
  the store, memory and every node's acknowledged state agree. The
  `race_gate` seams provide the failpoints;
- **lost replies and cancelled callers.** Drop the commit reply and check the
  outcome-record read-back. Cancel the caller at every await and check that
  the operation completes exactly once. Retry with the same identity and
  check that the outcome is the same;
- **a visa between plan and commit.** Store a visa after an invalidating
  operation's plan and before its commit, for each scope (actor, link,
  every visa), and check that the visa request is refused or the visa is
  revoked; and that a non-overlapping operation refuses no request;
- **stale messages.** Each message from a node that names an old epoch
  completes as superseded and changes nothing;
- **change notices.** A refresh that lands before the deadline revokes only
  affected visas; one that does not revokes at the deadline;
- **the journal endpoint.** Every kind of operation appears with its
  outcome, in log order; paging with `before` loses and repeats nothing; and
  no summary of any kind contains a token, key, challenge response or
  attribute value.

### Decision tests

Every design decision in `docs/VISA_SERVICE.md` has an interface-level test
in `visaservice/vs/src/decision_tests/`, named `eNN_...` after the entry and
driven only through `vs/src/test_harness.rs` (the VS-API as a node calls it,
stub VSS nodes that record what they are sent, the admin router and the
store), so the same tests ran before the rewrite and after it
(org-zpr/zl-zipline#355). An entry the journal deliberately changed keeps a
test of what stays, and the new rule is tested where it is built:

| Entry | Tests | Notes |
|---|---|---|
| 1. Trusted-service interplay | `e01_overlay_chains_on_identity_and_keeps_the_authority` | Notices, refresh results and deadlines: `journal/refresh.rs`, `event_mgr` tests; an install owes deadlines to actors not fresh under its inputs, and a policy change at start is an install (`journal/install.rs`). |
| 2. Static addresses are granted | `e02_a_requested_address_is_checked_not_granted` | The adapter grant keeps its `connection_control` unit tests (no adapter docks on a Zode). |
| 3. Authored `zpr.addr` pins retired | `e03_a_node_gets_its_pinned_address` | The compile error is the compiler's. |
| 4. Policy-install re-authentication | `e04_bootstrap_authentication_does_not_expire`, `e04_install_asks_every_node_and_enforces_the_deadline`, `e04_login_nonce_is_single_use` | One deadline per install, in milliseconds, never early (`db/reauth.rs`, `journal/install.rs`). |
| 5. Outbound VSS connections bind `vs_addr` | none | A socket bind, below the harness: `vss_worker` test `vss_connect_originates_from_vs_addr`. |
| 6. Bootstrap visas, on demand | `e06_only_the_relay_gets_bootstrap_visas`, `e06_a_rejoin_ends_the_previous_session` | The operation: `journal/bootstrap.rs`. |
| 7. The relay hosts the visa service | `e07_the_first_node_is_the_relay` | `registerVss` as an operation: `journal/register_vss.rs`. |
| 8. A policy pass never waits on a node's VSS | `e08_a_hung_node_delays_only_its_own_pushes`, `e08_no_push_to_a_node_the_pass_cut_off` | The install and the deliverer: `journal/install.rs`, `vss_worker/delivery_tests.rs` (`test_a_cut_off_node_gets_nothing_of_the_new_policy`). |
| 9. A by-ID fetch returns the pending copy | `e09_a_by_id_fetch_returns_the_pending_copy` | |
| 10. A departed Zode is removed after a grace | `e10_a_departed_zode_is_removed_after_the_grace`, `e10_a_link_back_up_within_the_grace_keeps_the_zode`, `e10_a_graceful_stop_deregisters_at_once` | |
| 11. A lost attribute re-checks the live visas | `e11_a_session_replacement_that_drops_the_login_revokes`, `e11_a_renewal_with_fewer_claims_revokes` | Refresh results and deadlines: `journal/refresh.rs`. |
| 12. An install recalculates a node's services | `e12_an_install_recalculates_a_nodes_services` | |
| 13. Revocation obligations are durable (changed) | `e13_a_logout_revokes_after_it_returns`, `e13_a_store_flush_that_drops_an_attribute_revokes` | What stays: a write that invalidates visas returns, and they are revoked. The obligations are gone; each operation revokes in its commit, and the crash, lost-reply and cancel harness of each operation's module tests it. The mark has one writer (`journal::mark` test `test_the_mark_has_one_writer`). |
| 14. A disconnect's revocation is durable (changed) | `e14_a_disconnect_revokes_the_departed_nodes_visas`, `e14_an_authentication_revocation_revokes_the_nodes_visas` | `journal/disconnect.rs`, `journal/denylist.rs`, `journal/install.rs` (`test_an_install_tears_down_a_node_in_its_own_commit`). |
| 15. A grant is atomic against revocation | `e15_a_revoke_inside_the_horizon_is_resent_after_it` | The races keep their unit tests in `visa_mgr`, `vsapi_worker`, `vss_worker`. |
| 16. Attributes are refreshed ahead of expiry (changed) | `e16_a_visa_does_not_outlive_its_attributes` | The housekeeper's refresh: `attr_refresh`, `journal/refresh.rs`, `visareq_worker` tests. |
| 17. Admin listener deadlines and connection cap | none | Below the admin router: `listeners.rs`, `admin_service.rs` tests. |
| 18. OIDC claims live on the actor | `e18_claims_live_on_the_actor`, `e18_a_renewal_needs_a_newer_token`, `e18_a_provider_flush_leaves_the_claims_unknown`, `e18_a_targeted_change_notice_on_oidc_is_refused` | That a restart leaves claims unknown: `connection_control` test `test_renewal_after_a_restart_is_refused`. |
| 19. Actor state is write-through | none | Loading needs a restart over a seeded store: the `db/actor.rs` tests. |
| 20. Actor writes are one transaction (changed) | `e20_a_refused_actor_write_changes_nothing`, `e20_a_renewal_with_a_lost_reply_can_be_retried` | A login waits while the store refuses its commit and then lands whole; both tests accept that form. |

The items of org-zpr/zl-zipline#350 and #323 each have a regression test,
each shown failing on `main` before the journal (by the same scenario on
`main`'s interfaces) and passing after it:

| Item | Test |
|---|---|
| #350, a cancelled disconnect | `connection_control` `test_a_cancelled_disconnect_never_leaves_a_partial_teardown`, `test_a_disconnect_with_a_lost_reply_never_leaves_a_partial_teardown` |
| #350, a cancelled adapter connect | `vsapi_worker` `test_a_cancelled_adapter_connect_never_leaves_a_partial_adapter`, `test_an_adapter_connect_with_a_lost_reply_connects_once` |
| #350, a cancelled node join | `journal::join` `test_a_cancelled_join_never_leaves_a_partial_node`, `test_a_join_with_a_lost_reply_is_joined_once` |
| #323, a re-proposal before the corrected topology | `vss_worker` `the_owner_dials_only_once_the_answering_end_holds_the_link`; `journal::topology` `test_an_ack_of_a_removed_link_does_not_release_the_owner` |
| #323, a late `failed` | `journal::link_state` `test_a_failed_older_than_the_proposal_changes_nothing`; `ph` `test_an_owned_link_reports_the_version_of_its_window` |
| #323, a superseded worker | `vss_worker` `an_ack_from_a_replaced_worker_changes_nothing` |

## Non-goals

- **Not event sourcing.** The journal records committed operations and their
  outcomes for retries; the state is not derived from it.
- **Not replication.** The journal orders one visa service's operations. One
  instance is active at a time (`lock:vsinstance`), and running several
  against one store is a separate question.
- **Not the visa path.** Visa issuance stays parallel and does not go through
  the queue.
- **Not compatible with older nodes.** See "Protocol change".

## Design decisions

The master plan that sequenced the build is retired; its full text is
`git show 24958236:docs/plans/2026-12-11-vs-control-journal.md`.

- **One ordered journal with a single applier for every control operation**,
  chosen over running control operations as detached tasks under the existing
  locks. Control operations are few, so serial application costs nothing,
  and it replaces lock-ordering rules with a sequence. A drop guard that
  undoes an interrupted operation was rejected: it treats a dropped request
  as an abort, the opposite of the principle above. (Operator decision,
  2026-12-11, from org-zpr/zl-zipline#350.)
- **Messages to and from nodes are in scope.** Messages from nodes are
  control operations that name the epoch they answer; messages to nodes are
  desired state, pushed until acknowledged. Chosen over limiting the journal
  to the service's own multi-step changes, which would have left
  org-zpr/zl-zipline#323's crossing-message cases to separate fixes. A
  unified model keeps the service's core security function easier to reason
  about. (Operator decision, 2026-12-11.)
- **The VS-API changes, and nodes and the visa service upgrade together**,
  with no compatibility for older nodes. Chosen over keeping old nodes
  working with server-side stamping only, which would have left the races
  inside a session open for them. (Operator decision, 2026-12-11.)
- **A journal of committed operations behind an in-memory queue**, with each
  operation planned purely and committed as one transaction with its outcome
  record. Chosen over a durable log of pending operations, which would need
  resuming on restart, step-by-step idempotence, and handling for an entry
  that never completes. Work left after an operation is state in the same
  commit. (Operator decision, 2026-12-11.)
- **One change on a long-lived branch**, merged only after the merge gates
  in the plan pass. Chosen over moving control paths one at a time, which would
  have needed the applier to take the old locks during a mixed period.
  (Operator decision, 2026-12-11.) To reduce the risk of a rewrite, every
  existing design decision in `docs/VISA_SERVICE.md` gets an interface-level
  test that passes on `main` before the rewrite starts, and the branch moves
  disconnect first and measures the applier before moving anything else.
  (Operator decision, 2026-12-11.)
- **Attribute refresh moves out of the visa path** into the housekeeper. The
  visa path decides on what it holds, and stale attributes count as unknown.
  (Operator decision, 2026-12-11.)
- **The housekeeper refreshes idle actors too, within a cap per attribute
  service**, after nudged actors and actors with live visas. This reverses
  #275's rejection of a background refresher, whose objection was cost that
  grows with the actor count; the cap bounds it. (Operator decision,
  2026-12-11.)
- **A change notice is answered by refreshing first, with a deadline**: only
  visas the change invalidates are revoked, and every visa that relied on the
  changed attributes is revoked if no refresh lands within 10 seconds. Chosen
  over revoking at once (drops unaffected flows) and refreshing with no bound
  (an unbounded window). Notices keep carrying identities, not values.
  (Operator decision, 2026-12-11.)
- **The admin API lists recent committed operations**
  (`GET /admin/journal`), so operators can observe the control path. Each
  operation's summary is written in its own commit. (Operator decision,
  2026-12-11.) The fields, the `read` permission, the queue depth in the
  response and the rule that summaries hold no secrets or attribute values
  are calls made in writing it up.
- **Calls made in writing this up**, open to review: every epoch is a log
  position; a node's desired topology, services and configuration are kept in
  memory and rebuilt at startup; control requests reply on completion;
  authentication and other outside work happen before the queue; liveness
  timestamps are written outside the journal; the change-notice deadline is
  10 seconds; the revocation generation survives as the applier's
  in-progress mark, and the visa path's check against it is scoped to the
  actors and links an operation can invalidate; one deliverer per node
  pushes visa installs and revocations both, and install acknowledgements
  stay on the visa path; visas a control operation must return are minted in
  its plan and committed with it.
- **Store layout and limits (J1, builder's choices).** The log position is
  the string `journal:position`. An outcome record is
  `journal:outcome:<identity>`, JSON `{position, outcome}`, kept 600 seconds
  (an absolute expiry, sent as `PEXPIRE` of the time left, worked out again
  at each send, so a commit sent again does not extend it): longer than any
  caller waits to retry. Summaries are the hash
  `journal:summaries`, field = position, value = the `GET /admin/journal`
  entry; the last 1000 are kept, and the commit that adds one deletes the one
  1000 positions back. The visa service mirrors them in memory, loaded at
  startup. `GET /admin/journal` returns 50 by default and at most 1000. The
  queue holds 1024 operations. Identities are UUIDs the visa service mints,
  or derives from an admin request's `Idempotency-Key` (J3, below).
- **One transaction per operation is fast enough (J1 measurement).** Against a
  local ValKey (append-only, fsync every second) with 10,000 actors, the
  applier ran 14,700 to 15,200 disconnects per second, against the target of
  850 (`journal::tests::measure_applier_throughput`). The applier makes
  one store round trip per operation (the commit), so the target holds
  while that stays under about a millisecond; each submission also reads
  its outcome record, outside the applier. The applier does not group commits.
- **An identity is pending once (J1, PR review).** From its submission
  until the applier has applied it, an operation is pending under its
  identity, and a duplicate submitted meanwhile joins it and gets its
  outcome; an identity is queued at most once, however long it waits. The
  outcome record only answers retries that come after the reply, so its
  retention does not depend on how long the queue waits. Two earlier rules
  were tried and dropped, both of which re-planned a duplicate that waited
  long: a bounded in-memory set of recent identities, and an outcome lookup
  by the applier before each plan (a record expires). While the store does
  not answer, a submission waits for its outcome lookup, as it would for
  the applier. Every path that can submit an identity: the visa service's
  own disconnects mint a new one each time, and so does `notifyDisconnect`
  until nodes send one; a duplicate is so far possible only by
  resubmitting an operation.
- **The applier waits out only errors that can clear (J1, PR review).** One
  classifier (`journal::recoverable`) says which store errors the applier
  waits out: no connection, a dropped connection, a store asking to be
  retried later. Anything else answers the same way every time. A read the
  plan needs that fails so (a docking record that does not decode) rejects
  the operation; it is committed as rejected rather than retried forever
  while every operation behind it waits.
- **A commit the store answers with an error stops the applier (J1, PR
  review).** MULTI/EXEC does not roll back: a command that fails inside the
  transaction (a key of the wrong type) leaves the others applied, so the
  commit can land in part. The applier cannot tell what landed, so it does
  not apply the operation, keeps the in-progress mark up over its actors (no
  visa is issued for them from memory the store may no longer match),
  withholds from delivery the visas it would have revoked, logs an error
  and stops; every later submission fails, and the visa service exits with
  a failure status, to be restarted and reload from the store ("A stopped
  applier or housekeeper stops the visa service" below). Why that is a
  broken store and not a case to carry on through is the next entry.
- **A commit lands whole or the applier stops (J1, PR review).** A commit
  uses only DEL, SET, PEXPIRE, SADD, SREM, HSET, HSETNX and HDEL (HSET with
  several fields included). On a sound store the only error any of them can
  raise inside EXEC is WRONGTYPE: a set or hash command on a key holding
  another kind of value; DEL, SET and PEXPIRE take a key of any kind. Arity
  and syntax errors are caught as the commands are queued, and a store out
  of memory, unable to persist or read-only refuses the whole EXEC before
  running any of it, either as each command is queued or at EXEC itself,
  which then answers EXECABORT naming the refusal; in every case nothing
  applies, and the applier waits the refusal out like an unreachable store. Every key family holds
  one kind of value, fixed by its key function, and no two families' keys
  can be equal: each variable part is a parsed IP address, a number, a UUID
  or a cleaned name, under a prefix of the family's own. **A new key family
  must keep both rules.** So on a sound store an outcome record that is
  present means the whole commit ran. A store that holds a key of the wrong
  kind (a hand edit, data from an older layout, a bug) is not sound. A
  received reply reports the failing command (previous entry). After a lost
  reply the outcome record cannot tell, so when it is found the applier
  reads the kind of every key a set or hash command of the commit touched,
  in one pipeline of TYPE, and treats any kind other than the expected one
  or none as a failed command: it stops, and the visa service exits. Reading the values back was
  rejected: the visa path shares some of these keys, so a write landing in
  between
  would pass a whole commit for a partial one, and an expected value is not
  defined for every command (HSETNX, a PEXPIRE, a key deleted again).
  Halting on every lost reply was rejected because a network blip would
  stop the control path. Scripts are not used (operator decision).
  `journal::tests::valkey_commit_errors` checks against a real ValKey that
  a wrong-kind command fails the commit with an error the applier does not
  wait out, and that a store out of memory refuses the commit whole and is
  waited out, the applier's fenced commit included.
- **What a handler decided under a guard it let go, the applier decides
  again under its own (J1, PR review).** `notifyDisconnect` checked that the
  calling node owns the target, released the topology guard, then queued.
  An adapter carried no session stamp, so one that left and docked again in
  that window, at another node or the same one, had its new docking torn
  down. The request now carries the calling node's session and the
  authority the handler found (the node itself, an adapter's docking by its
  epoch, or an AAA registration), and the
  applier recomputes both before planning; a mismatch is superseded. (A
  policy pass's disconnect was likewise judged again until J3 made the
  install one operation that tears its nodes down in its own commit.) The
  departure check's conditions (its token, the session,
  no link up) were already rechecked by the applier.
- **A stopped applier or housekeeper stops the visa service (PR review).**
  The applier can stop on a store error it cannot wait out (above) or by a
  panic; the housekeeper, which also runs the attribute refresher, by a
  panic. Either left a process that still issued visas from its listeners
  and could revoke none: disconnects, the denylist, policy installs, auth
  expiry and attribute deadlines are all operations, so "unknown means no"
  no longer held. Both are now critical tasks beside the two listeners,
  watched by the one `listeners::supervise`: if one ends other than by a
  clean shutdown, `vs` logs which and why, stops the other tasks, runs
  `Assembly::shutdown` (which releases the instance lock) and exits with a
  failure status. The applier reports through a failure signal on the
  journal, kept from the moment it is raised, so a failure during startup,
  before supervision begins, still ends it; a panic halts the journal like
  a store error. `Journal::stop` does not raise it: a SIGTERM or SIGINT
  still exits 0. `vs` needs something to restart it (a service manager);
  the restart reloads from the store. A store damaged enough to stop the
  applier can make the restart fail too, which is the safe outcome: no
  visa service runs on a store it cannot vouch for. Refusing visas once
  halted and staying up was rejected (visas already issued still could not
  be revoked, and every reader would have to check); so was restarting the
  applier in the process (after a partial commit memory cannot be trusted;
  only a reload settles it), and so was an admin health field (the process
  exits, so there is no halted state to report; an applier waiting for the
  store already shows in `GET /admin/journal`, where `queued` grows and the
  position stays). One refresh task that panics is not a critical task: it
  counts as a failed refresh, gives back its actor and its slots and is
  retried with backoff, as one actor's bad answer must not stop the
  service.
- **Every exit stops the applier before it releases the instance lock (J1,
  PR review).** `Assembly::shutdown` is the one exit path once the assembly
  exists (signals, a critical task that ended, a startup error): it stops the
  applier, then releases the held locks within the release timeout. A
  startup error before the assembly exists stops the lock renewal and
  releases the locks the same way. A replacement instance that takes the
  lock never races this one's applier.
- **The commit check refuses (J1; kept at J2's checkpoint).** An overlapped
  visa request is not decided again inside the service: the visa is revoked
  and the request refused, and the node requests again, as the operator
  decided for #248. Only an overlapping operation that covers one of the
  visa's actors or path nodes refuses it. Deciding again was rejected: nodes
  already request again, and it would add a second evaluation inside the
  commit path for a rare case.
- **A commit is conditional on the state it expects (J2).** The applier
  commits on a connection of its own, never reconnected under a commit: on
  any error or timeout it is dropped and a new one opened. Each attempt
  WATCHes `journal:position` and `lock:vsinstance`, reads both, checks that
  the position is the applier's and the lock holds this process's value,
  then sends MULTI ... EXEC, reading EXEC's own answer. A nil EXEC, a fence
  that moved or a lost reply is resolved by reading the lock first (not
  ours: stop), then the outcome record (present: landed, after the kind
  check of the previous entry), then the position (moved without the
  outcome: stop); otherwise the commit is sent again. The lock's renewal
  fires the watch too, so a commit it aborts is simply sent again. No
  scripts in the commit path (operator rule).
- **The instance lock's value is per process (J2).** `lock:vsinstance` holds
  `<token>:<identity>`: a fresh UUID, fixed length and first so the identity
  part is unambiguous, then the instance identity. The commit fence, the
  renewal and the release compare the whole value. A startup acquire takes
  the lock: an absent key is set; a lock held under the same identity, with
  any token, is taken over at once (logged as a warning); another identity
  is refused. A renewal never takes over, or two live processes would trade
  the lock back and forth; a release deletes only its own value. Taking over
  keeps a crash restart from waiting up to the lock's timeout (90 s) for its
  own old lock, which buys nothing: the takeover's write fires every old
  commit's watch, so an old applier's EXEC either landed before it, and the
  new process loads it, or is aborted, and the old applier finds the lock
  not its own and stops. The acquire, renew and release scripts are outside
  the commit path and stay scripts. A separate per-process key next to the
  lock was rejected: two keys cannot be taken in one step without a script.
- **The takeover window is closed (J2, J6).** A second live process of one
  identity (an operator error; a crashed process writes nothing) writes
  nothing once the lock is not its own. Every journal commit is fenced on
  the instance lock, and so is every write of the visa store (a visa
  request's store and its commit mark, a revocation mark, the VSS acks, a
  removal), each in its own transaction: WATCH the lock key and GET it in
  one round trip, compare it with this process's value, then MULTI/EXEC.
  Another value is `StoreError::Fenced`, and nothing is written; a lock
  renewal between the read and the EXEC aborts the transaction, which is
  sent again. The invariant: a fenced write WATCHes every key it writes,
  unless something else it watches is moved by every later write of those
  keys. The journal watches its position, which its next commit moves, so
  an EXEC it gave up on that lands late is aborted. Nothing moves the lock
  between visa writes, so the visa store also watches the records it
  writes, in the same WATCH: otherwise a write whose reply was lost, or
  whose caller was dropped, could land over a newer write of the same visa
  (a revocation), and a restart would load the visa back. That is enough
  because every visa write rewrites the whole record from memory and holds
  the store's write lock: a late EXEC that lands before the newer write is
  overwritten, one that lands between the newer write's WATCH and its EXEC
  aborts the newer write, which is sent again, and one that comes after it
  is aborted. A revision per record, waiting for the outstanding write, and
  watching the journal's position in the visa store were rejected: the
  first adds a field for what WATCH already tells, the second has nobody to
  wait for once a caller is dropped, and the third misses a visa write
  landing over another and aborts on unrelated commits. A late store of a
  new visa after its best-effort DEL can still leave a record (the key was
  absent both times); it is `Pending`, so the next start revokes it. The
  housekeeper's removal of re-authentication obligations is
  an operation's commit. What stays outside the fence, and why each is
  harmless:
  - liveness timestamps (a node's last-seen time): a stale one only moves a
    startup cull;
  - the instance lock's own acquire, renewal and release;
  - ID reservations (INCR of the visa and denylist ids, never inside a
    commit): an id is never handed out twice, and a gap is harmless;
  - the best-effort DEL of a visa record whose store lost its reply: its id
    came from this process's own reservation, so no other process writes
    that key;
  - startup, before the service takes requests: the loads and their
    clean-ups, the culled nodes' teardown, the visa service's own adapter
    and the hostname backfill, and the policy record on a fresh store. A
    policy file that differs from the stored policy, the start's fallback
    included, is written by its install's commit ("A policy change at
    start is an install"). A failed startup write fails the start. These
    writes can only land under a second live process, or from a crashed
    process's connection after a whole start, and a record lost so makes
    its actor join again; visa writes are fenced in startup too.
  The old process stops at its first fenced write and exits at its next
  lock renewal (30 s), or at the lock's timeout (90 s) if its renewals fail
  with errors. Making the new process wait one renewal period before it
  loads was rejected: it taxes every crash restart and still misses the
  error case; waiting for the lock's timeout is what the takeover replaced.
  The visa store's fenced writes go out on the applier's connection, one
  call at a time: the store already serializes its writes, so this adds
  only the applier's commits to their wait.
- **The deferred J2 items are closed (J6).** A bootstrap's visa id
  reservation is waited out like the applier's reads, so a store error that
  passes no longer refuses it. A join reads its peers' node records in one
  round trip. A connect raises its mark only once its plan has decided to
  write, so one that writes nothing refuses no visa request. A reauthorize
  that can revoke nothing, and an install another one overtook, hold no
  visa or actor write across their commit, so the visa path does not wait
  for them. Two are closed without a change:
  - a connect's handler can reply success for an adapter that a fresh join
    of its node tore down between the connect's apply and the reply. The
    node gets the torn-down state anyway: the join's teardown is desired
    state its deliverer sends, so the node drops the adapter. Holding the
    reply until delivery would buy nothing;
  - a renewal that can revoke nothing and whose commit the store answers
    with an error. Nothing is left uncertain: a lost reply is resolved by
    reading the store back, and an error the applier cannot wait out stops
    it before it applies anything ("A commit the store answers with an
    error stops the applier"), so memory never runs apart from the store;
    the restart loads what landed.
- **Session epochs are log positions (J2).** A node's `zpr.session` is the
  log position of the operation that started the session: its join, its
  `open`, or the bootstrap request that ended its previous join. The plan
  writes it; every reader compares it as before. Positions survive a
  restart, so epochs only go up. `open` rewrites the node's actor (its
  session and substrate claim), not its node record. Login nonces stay
  memory only and bind to the session, so to its epoch.
- **Visa IDs for visas a plan mints are reserved before the plan (J2).** One
  INCRBY of `visa:next_visa_id` under the applier, outside any commit, once
  the request has passed its checks: the bootstrap reserves two, one per
  direction. An ID left unused is a harmless gap.
- **An operation's revocation obligation is written in its own commit
  (J2).** A join that drops attributes of the stored actor still needs the
  reconciler's pass until the revocation moves into the commit itself. Its
  sequence number is reserved before the plan (under the ledger's barrier,
  held across the commit), and the plan alone decides whether to write the
  obligation, in the join's commit, so it exists if and only if the join
  landed. Deciding before the plan was rejected: every refusal path added to
  the plan was a new way for the two decisions to disagree. A reserved
  number never written is a gap. Superseded at J3: the join now revokes in
  its commit and records no obligation ("A join revokes what the attributes
  it drops allowed, in its commit", below).
- **The bootstrap request is one operation (J2).** Its plan checks the
  narrow rule, then revokes every visa between the joiner and the visa
  service and every visa crossing a link of the joiner that is up (its
  reports are forgotten at apply, so those links go down), puts the
  joiner's other installed copies back to pending install, gives a joiner
  that still has a session a new one with its substrate claim from the
  observation, and mints the pair; one commit writes all of it, and the
  observation, the pair state and the link reports follow at apply. It
  waits on nothing core-visa issuance holds: an issuance for the session it
  ends overlaps its mark, and the commit check refuses the visa (J6a; the
  global issuance lock it took until then is gone).
- **`registerVss` is one operation (J2).** The handler prepares the VSS visa
  on the visa path first, so a registration whose visa cannot be issued
  changes nothing; the operation checks the session, records
  `node:<z>:vss` in its commit and starts or restarts the worker at apply;
  the handler then grants the visa and checks the session once more before
  it replies.
- **No new key families (J2).** The new commits write existing families:
  `revoke:pending` (a hash), `visa:<id>` and `node:<z>:vss` (strings).
  `journal:applier`, which an earlier draft added, is gone. The actor
  sessions (`authorizeConnect`, `reauthorize`) add none either: they write
  the actor, docking, connection, router-edge and visa records the
  in-request paths wrote, with the same types.
- **The in-progress mark keeps the ended operations a reader still needs
  (J2).** An operation that ends while a visa request that read the mark
  before it is still in flight stays listed until that request has checked;
  a cap of 65,536 ended operations is a backstop: a request that ran while
  more than that many operations ended (one that hangs) finds its history
  gone, counts as overlapped and is refused.

- **An adapter's session epoch is its connect's log position (J2).** An
  `authorizeConnect` is one operation: its plan checks the calling node's
  session and the policy it was prepared under, assigns the address (the
  join's assignment, shared), and writes the actor, `node:<via>:connections`,
  the docking and the router link in one commit. A node actor that connects
  through another node must have joined first. The adapter's `zpr.session`
  is the connect's position, and its docking carries the same epoch (it
  replaced a per-docking incarnation), so `notifyDisconnect` compares
  epochs. A cancelled connect no longer leaks its address.
- **A reauthorize judges its own actor's visas in its commit (J2).** A login,
  renewal or logout prepares before the queue (nonce, blobs, JWKS, the
  policy re-run's trusted-service queries). Its plan checks that the stored
  actor is the one prepared from, in the same session, and for a node's own
  actor that the policy is the one it was prepared under; otherwise a login
  or renewal is superseded and the node retries. It re-mints the identity
  token, writes the actor, and writes in the same commit the revoke records
  of the actor's live visas the new actor no longer allows. Each is judged
  by one pure function, `visa_mgr::visa_verdict(asm, metadata, policy,
  actor_at)` (builder's choice): `actor_at` resolves an address to the actor
  to judge with, so the plan substitutes the actor it is about to write;
  an error revokes (unknown means no). J3 reuses it for policy installs.
  No obligation is recorded, so a login no longer runs a revocation pass
  over every visa: J0's finding that it refused unrelated overlapping visa
  requests is fixed. The mark covers only the actor, and goes up only if
  the reauthorize may revoke (a logout, a namespace change, an actor
  written without re-enrichment, a lost attribute value); a renewal that
  can revoke nothing refuses no visa request.
- **A logout written without re-enrichment revokes what it cannot judge
  (J2, hardening).** A logout is never refused: if its policy re-run failed,
  or the actor or the policy moved while it was prepared, it writes the
  stored actor reduced (`logout_without_reauthorization`). That actor has
  none of its trusted-service attributes, so what they are now is unknown.
  Judging its visas against it would treat them as known to be absent and
  keep a visa that a deny rule on one of them should block; invalidating
  the actor's trusted-service revisions only affects later refreshes. So
  the plan revokes every live visa of the actor unjudged: unknown means no,
  and the node asks again. Visas that follow the node's join rather than
  its attributes are not: a bootstrap visa is judged by its peering, as
  before, and a core visa is never revoked by a reauthorize, fallback or
  not. Core visas are the VS-API pair and the VSS visa, matched by their
  exact flows (`core_visas::is_core_flow`); the VSS visa only at the port
  the node registered (`node:<z>:vss`, read on the applier before the plan,
  so no `registerVss` lands in between), and a node that registered none
  has no VSS visa. The visa for the node's replies on the VSS connection,
  which the node asks for itself, is kept with them
  ([#385](https://github.com/org-zpr/zl-zipline/issues/385)): it matches by
  its reply role and the registered port, whatever port of the visa service
  it goes to, since its record has the port the visa service dialed from.
  Revoked, it would leave the node unable to acknowledge a push. No recheck
  revokes a core visa while the join stands, since nothing renews a revoked
  one. The obligation sweep this replaces had the
  same gap.
- **Admin operation identities (J3, gate answer; builder's limits).** An
  admin request names its operation in the `Idempotency-Key` header (the
  name the IETF draft on idempotent HTTP requests uses), 1 to 64 of ASCII
  letters, digits, `-`, `_` and `.`, checked before the queue. The identity
  is a version 8 UUID made of the first 16 bytes of a SHA-256 over a fixed
  label and then the API key's owner and the name, each preceded by its
  length. So the outcome record stays `journal:outcome:<uuid>`, the
  caller's name never reaches the store, no admin identity equals a minted
  (version 4) one, and one owner cannot name another's operation. Without
  the header the service mints one (operator answer: `header`). The reply a
  caller needs beyond the outcome is kept in the outcome record (`reply`),
  so a retry gets the same response; a name reused for another request is
  `422`. Settles "Left to the builder" in the plan.
- **A denylist add is ordered against every admission (J3, hardening;
  closes J2's open entry).** Until J3, a join, a connect and a renewal read
  the bootstrap denylist under the applier's locks before their plan, but
  an administrative add did not run on the applier. An add that landed
  after that read left the revoked bootstrap actor admitted until the
  post-persist check in the request handler removed it or, if the caller
  went away before that check, until the next periodic denylist sweep (at
  most 30 seconds). On `main` the window is wider: a cancelled
  `authorizeConnect` RPC skips the post-persist check. The fix: the
  denylist is held in memory, loaded at startup and changed only at the
  apply of three operations, `POST /admin/authrevoke/{cn}`,
  `DELETE /admin/authrevoke/{id}` and `POST /admin/authrevoke/clear`
  (`journal/denylist.rs`). Every admission plan (join, `authorizeConnect`,
  `reauthorize`) checks it on the applier, so an add and an admission are
  ordered whichever comes first: an earlier add refuses the admission in its
  plan, and a later add removes every actor the CN admitted in its own
  commit. The add composes the disconnect's teardown
  (`disconnect::plan_teardown`, a node with its docked adapters, as a join
  composes a Reset), revoking every visa of the removed actors, core visas
  included (their join is over); its mark is `Actors` of what it removes,
  and an add that removes nothing, a removal and a clear put up none. An
  entry's id is reserved by INCR before the plan, outside the commit. Gone
  with it: the handlers' post-persist checks, the denylist reads before the
  plan, the failed store read that counted as a hit (a store error now
  refuses no admission), and the periodic denylist sweep, which nothing
  needs: no add defers anything. The handlers' early check, before the
  signature work, and the admin `GET`s read the same memory under its
  `RwLock` but decide nothing: the early check can only refuse, and the
  applier's apply is the only writer. A removed
  adapter's docking node is asked to drop its authentication on a task of
  its own after apply; one that misses it keeps a session for an adapter
  the visa service no longer knows, which gets no visa and no renewal
  (J4b's deliverer took this over: the request is desired state, sent until
  the node acks it). Before, an adapter was removed only on
  the node's acknowledgement; now the visa service removes it at once. A
  store loaded from before this change could hold an actor its CN's entry
  should have removed; its admissions are refused, and the next add of that
  CN removes it. The operator ruled this hardening, described openly.
- **A node connects through another node only once it has joined (J3).**
  The connect plan's branch that wrote a node new to the router could not
  be reached over the wire; it is now a refusal (`connect::NOT_JOINED`).
- **No new key families (J3a).** The denylist operations write the
  existing hash `authrevoke:bootstrap` (HSET, HDEL, DEL); the id counter
  `authrevoke:bootstrap:next-id` moves outside the commit. No new `DbOp`.

- **A policy install is one operation (J3b).** Before the queue, the
  handler decodes and hashes the bundle, compiles and validates the policy
  and builds its candidate state against the policy current then
  (`PolicyMgr::prepare_install`); it reads no attributes (the next entry).
  One commit then writes the policy record and its re-authentication
  deadline, each node's services under the candidate (a node whose
  attributes are unknown keeps those it holds), the hostname claims the
  candidate's service names evict, the teardown of every node whose
  attributes are known that the candidate no longer approves (composed from
  the disconnect's), the router edges, and
  a revoke record for every live visa the candidate no longer allows. The
  candidate is published in the apply; the pushes to the nodes (policy,
  services, re-authentication requests) and the stop of the VSS workers of
  nodes the new links cut off follow it, waiting on no node. Nothing
  reconciles an install afterwards: the policy obligation, the reconciler's
  policy pass, catching up with the store, the separate node disconnects and
  `PolicyMgr::update_lock` are gone. An install raises the mark over every
  visa. The policy generation (`vinst`) stays a counter: the candidate's is
  the base's plus one, and an install whose base is no longer current is
  superseded (`409 Conflict` on the admin API); the caller installs again,
  under a new identity. Such an install answers before it raises the mark
  or reads node state, so it refuses no visa request; the plan checks the
  base again under the same locks. The outcome record answers with the
  policy's hash, so a retried request with the same identity and another
  bundle is refused (`422`) rather than answered with the first install's
  outcome; a retry made while the first attempt is pending waits until it
  is applied. The re-authentication deadline is stored in milliseconds and
  written in the install's commit (`reauth:pending`), so one install has one
  deadline and it never fires early. It is stamped for each commit attempt,
  so the window starts when the install lands, however long the store held
  the commit back.
- **A policy install reads no attributes (J3b).** An install that
  rebuilds a trusted service's store (the service is new, or declared
  differently) does not refresh what that service vouches for: to its
  plan, those attributes are unknown, and unknown means no. The unknown
  actors are the holders of a queryable service it rebuilds, and the ends
  that fail the one predicate of freshness (J5b, below): every stored
  actor behind a live visa, and every connected node, that holds an
  attribute from such a service, or fails the predicate, has its visas revoked
  unjudged in the install's commit, except those that follow its join: its
  core visas are kept and its bootstrap visas are decided by their peering,
  the rule of a logout written without re-enrichment, through the same
  decision function. No actor's attributes are written. The rebuilt store
  starts at a new revision, so the actor's next visa request refreshes it
  against the new store and is decided on what that store says (from J5,
  the housekeeper refreshes it). A service the install no longer declares
  is absent, not unknown: it has no store, what an actor holds from it
  stays on its record until it expires, and under the candidate the
  evaluator treats it as unvouched (zl-zipline#366), so it matches no
  allow and no join policy. Nothing will refresh it, so the install judges
  its holders on it, their visas and, for a node, its membership, like any
  actor whose attributes are known. A credential-borne service the install
  rebuilds leaves nothing to refresh: the apply invalidates its claims at
  the install's position, so the install judges their holders with those
  claims expired (J5b). A connected node whose attributes are known is
  judged, and its services recalculated, on the attributes it holds as
  every decision judges them, its credential-borne claims that are not
  fresh marked expired; only its services are written back. An unknown
  node is neither (J5b). Freshness is asked on the
  queryable services both policies declare, so a dropped service is not
  asked about either. For any install, a stored actor whose
  record does not decode is unknown too: it is never taken for an absent
  one. A denylist add likewise tears down an actor listed under its CN
  whose record does not decode. An install that changes no trusted service
  revokes nothing on attribute grounds. The cost: every flow that relies on
  a rebuilt trusted service drops at such an install until its node asks
  again, which is one re-request and one refresh. Rejected: refreshing those
  attributes before the queue and having the plan write the results, the
  earlier choice. The plan then has to validate an I/O result, read outside
  the applier, against several in-memory clocks, and every review of that
  check found another interleaving it missed: it did not converge. J5 makes
  refresh results applier operations instead.
- **A flush always reaches the store that is published after it returns
  (J3b).** A rebuilt store loads its data while the install prepares, and
  the visa requests after the install refresh against it. A cache flush, or
  an empty change notice, of a queryable trusted service the install
  rebuilds that lands after the install began preparing reaches only the
  store published then, so the apply flushes the rebuilt store again once
  it is published, under the revocation obligation, and queues the
  reconcile, retrying until the flush succeeds or a later install has
  replaced that store. A rebuilt OIDC store is not flushed again: it starts
  at a fresh revision, which invalidates the old claims as a flush would.
  The flush counts itself before it picks its store and the apply reads the
  counts after it publishes, so every flush is either seen by the apply or
  reaches the new store itself. J5b replaces the re-flush: a flush of a
  store the install rebuilds that lands after the install began preparing
  supersedes the install, which the caller prepares again, so the
  published store never holds data from before a flush. The install's
  apply makes what actors hold from each service it rebuilds or drops
  unknown from its position on, and the refreshes that follow fetch from
  the published store.
- **An install judges routes as they stand (J3b).** The plan judges each
  live visa with the per-visa verdict against the router as it is before
  the install, and revokes as well every visa whose path crosses a link the
  install takes down or removes, or an interior node the candidate does not
  make transit-capable. A visa whose path stays whole is kept even if the
  candidate's link costs would choose another route: re-routing live visas
  is not an install's to decide. Open: the per-visa verdict compares a
  visa's path with the route the router picks, so the next install, whose
  router has the new costs, revokes such a visa.
- **A join revokes what the attributes it drops allowed, in its commit
  (J3b).** A join at the address it carries that drops attributes of the
  actor stored there (a device-only authentication replacing a login)
  judges the node's visas as a reauthorize does and revokes the ones no
  longer allowed in its own commit; its core visas are kept, its bootstrap
  visas are decided by their peering, and the node, just authenticated, is
  known. The join records no obligation, and no longer reserves an
  obligation number. After J3 the revocation ledger keeps only the
  administrative trusted-service changes, the install's re-flush of a
  rebuilt store and the start's obligation, until J5.
- **A start trusts no in-memory freshness (J3b, gate answer
  `startup-recheck`).** The per-actor trusted-service revisions, the
  invalidation generations and the flush counts live in memory, so every
  start records one attribute obligation over every actor, after it
  revokes the visas the previous run never commit-checked and before its
  first pass and before it listens. Its pass refreshes every actor behind a
  live visa and judges every live visa; a start that cannot record the
  obligation fails, as it fails on any other store write it needs. One rule
  covers every way a run can stop while a follow-up it owed was still in
  memory: for example, after an install's commit and before its apply's
  flush of a rebuilt store recorded its obligation. No durable "a start
  pass is due" record is needed: a start that stops before its pass
  completes leaves the obligation for the next start. The cost is one full
  pass per start, during which the in-progress mark refuses overlapping
  visa requests as any pending obligation does. Rejected: recording an
  obligation in the install's commit whenever it rebuilds a queryable
  store. A pass could complete on the rebuilt store's stale data before
  the apply's flush lands, so closing the gap would need a barrier between
  that flush and the pass: a new synchronisation edge in code J5 removes.
  J5's housekeeper keeps the rule: its first round after a start treats
  every actor's freshness as unknown. Since J5b the start records no
  obligation: it stores a change deadline, 10 seconds out, for every actor
  behind a live visa and every trusted service the policy declares that it
  holds attributes from, before the housekeeper runs. That is the one
  write of freshness outside the applier, made before any operation runs.
  Credential sources (OIDC) are included: a visa granted on claims the
  start no longer knows is revoked at the deadline unless a renewal or a
  login lands first.
- **A policy install fits in one operation (J3b measurement).** On the
  10,000-actor network with 9,900 live visas, all judged and revoked, the
  plan takes about 100 ms, the commit 40 ms and the apply 3 ms (local
  ValKey, release build), far inside the tightest node timeout on a call
  the applier carries out (a relay's bootstrap request, 5 s). The scope
  `All` mark refuses overlapping visa requests for that long. The install
  is not split. Measured with `journal::tests::measure_policy_install`,
  three runs: plan 108 to 110 ms, commit 36 to 37 ms, apply 3 ms, 149 ms
  for the whole install with preparing and queueing. The verdicts ran
  against a policy with no flow rules, so the plan revoked every visa (the
  costliest install that keeps the nodes); a policy with many rules costs
  more per verdict.
- **No new key families (J3b).** The install writes the existing families:
  the policy record (`policies:<hash>:container`, `policy:current`),
  `reauth:pending`, the router edges and the actor and visa families. No new
  `DbOp`.

- **A node's topology version is a log position, kept in memory (J4a).**
  A node's desired version is the position of the operation whose apply
  last changed the links the service computes for it, or that re-proposed
  a pair to it; a registration (`registerVss`) starts it at the
  registration's position. After every applied operation that can change
  topology (every kind but a connect and a reauthorize), the applier
  recomputes every registered node's links and bumps only those that
  changed, to the operation's position, or one above the node's current
  version if that is higher (a registration made at a later position
  must not be overtaken). `setTopology` carries the version and its reply
  echoes it; the echo is the **topology-ack** operation, superseded if it
  comes under a registration that is not the node's current one (a
  replaced VSS worker) or names a version at or below the acked one. A
  worker sends only while the desired version is above the acked one, so
  the 800 ms heartbeat commits nothing on an idle network. A fresh
  connect (`Reset`) and a disconnect forget the node's registration; a
  reconnect keeps it, since the Zode keeps its state and VSS worker (an
  in-place self re-authentication registers nothing again). The state is
  rebuilt empty at a start: nodes register again. The cost: every
  registered node is recomputed after each such operation, an
  O(nodes x links) pass on the applier. Tracking the nodes an operation
  touches would narrow it, if the applier's rate ever needs it.
- **A link is given to its owner only once the other end holds it (J4a).**
  The owner's computed topology gives a link's `peer` only while the link
  is up, or once the answering end has acked, under its current
  registration, a version at or above the one at which its entry for the
  link last changed (without a `peer` the owner waits, rule 13b). The owner
  is the end that dials the link now (`node_topology::owns`). When a failed
  attempt gives the dial to the other end (rule 13a), both entries change, and
  the old owner is the one that must ack. The
  service keeps that version per answering end and peer (`since`): a node
  has at most one link to a peer, so `since` is kept per peer. It depends
  on no ack, as the delivery condition never touches the answering
  end's entry. Every change bumps, a version names one link list, and acks
  only rise, so an ack counts if the answerer acked at or above the
  version at which its entry last changed: it then holds its current
  entry, whether the link was removed and re-added, changed in place, or
  an ack was lost or came late. The refresh runs in two passes: the first
  computes every node's links and moves `since` (bumping the node) for
  each entry it does not own that is new or changed; the second applies
  the condition to every owner's links, reading only the acks and `since`
  the first left, and bumps an owner whose links differ. A re-proposal
  bumps the answering end without changing its entry, so it does not hold
  the owner back. The answerer's ack bumps the owner through the refresh
  above. This closes org-zpr/zl-zipline#323's "re-proposal before the
  corrected topology".
- **A link attempt is named by the owner's topology version (J4a, gate
  answer `owner-window`).** The service records, per pair, the owner's
  version at which it last proposed the pair (`proposed[pair]`): at every
  bump of the owner, for every link it owns, with or without its `peer`.
  Holding a link back changes the owner's entry, and the Zode ends the
  link's window when it applies that and keeps the record, waiting (rule
  13b), so an attempt from before is over. Each `failed` entry carries the
  attempt it reports on: the version that opened the owner's window, or
  the newest version applied while it was open (a re-proposal in the middle
  of a window must not leave the attempt older than the proposal). A
  `failed` whose attempt is below `proposed[pair]` is stale and ignored
  (#323's "late `failed`"), and so is one from an end that does not own the
  link now (org-zpr/zl-zipline#382).
- **A link-state report is an operation, ordered by a sequence number
  (J4a, gate answer `retried-only`).** `reportLinkStates` carries `seq`,
  increasing within a VS-API session. The plan supersedes a report from a
  session that is not the node's current one (`authRequired`) and one at or
  below the session's last applied `seq` (answered `ok`, so the node stops
  resending it). The links the report takes down are worked out in the
  plan; the revoke records of every visa whose path crosses one of them are
  in the report's commit, under a mark scoped to those links. The apply
  stores the snapshot, which takes the links down in the router, and
  schedules the re-proposal and departure timers, which queue operations of
  their own. A Zode resends a report until it is acknowledged, and takes the
  snapshot at each send, retries included, so changes made while a send is
  in flight share the next snapshot (`docs/ZODE_LINKS.md`, "Reporting
  contract"). Skipping those snapshots loses no transition: each entry
  carries `lost`, the Zode's loss epoch at its last loss of the link, and
  the plan counts an entry whose `lost` is above the stored one as a link
  that went down, whatever its state now. A report is taken when it is
  sent, so it needs no session of its own: what it says is true when it
  goes out, in whichever session carries it. The
  service infers no event from two snapshots in a row. A
  `failed` that counts gives both ends a new topology, through the refresh
  after the report's apply: the first one with the other end dialing, the
  second one without the link, which opens no attempt, so the two cannot
  loop (`docs/ZODE_LINKS.md` rule 13a).
- **A re-proposal is an operation (J4a).** A newly listed `down` of a direct
  link queues, after `LINK_REPROPOSE_DELAY`, the re-proposal of the pair at
  the owner's version at report time. It is superseded if the pair left
  policy, an end is the relay, the pair is failed or up again, the dial
  changed ends since the report (which proposed the pair already), the owner
  has no registered VSS, or the pair was proposed above that version since. Its apply moves the owner's desired version to its
  position and records the proposal. It bumps both ends: the answering
  end's links do not change, but it applies the new version, which re-arms
  its side of the link (a ZBOLT punch run and answering window restart on
  every topology a Zode applies).
- **Identities only where a node retries without an answer (J4a, gate
  answer `retried-only`).** `registerVss` and `reauthorize` carry `opId`, 16
  bytes, and the service makes the operation's identity a version 8 UUID
  over a fixed label, the node's CN and the `opId` (as admin identities, under
  another label), so one node cannot name another's operation. The node
  uses a new `opId` for every request and sends the same one again only
  after a try that timed out on the same session; any answer, an error
  included, ends the request. A handler first looks for the identity's
  outcome (a pending operation is joined), so a retry is answered with the
  first try's outcome without its blobs being checked again (a login's
  nonce is spent once the request is handed to the journal). A node's
  timeout cancels its call: a first try cancelled before that handover has
  committed nothing, and hands a login's nonce back, so the retry runs as a
  first try (`registerVss` spends nothing single-use in its preparation).
  The outcome record of a reauthorize keeps the
  authentication expiry it granted; that of a `registerVss` keeps the id of
  the VSS visa it prepared, and a retry reads that visa from the store.
  Neither holds key material. A retried join, connect or bootstrap request
  is a new operation that supersedes the first, as before.
- **Narrow mark scopes (J4a, gate answer `narrow`).** The actor scope covers
  a visa by its endpoints only: its source, its destination and the node
  that requested it, so a login on a transit Zode refuses nothing it merely
  carries. A links scope covers a visa whose recorded path has the pair
  adjacent, in either order. An operation that removes a node (a
  disconnect, a denylist add's teardown, a bootstrap request's end of the
  previous join) declares the node's router links as well as its actors,
  and so does a fresh (`reset`) join, which drops the node's copy of every
  visa routed through it. A reconnect declares only actors.
  The install keeps the `All` scope. The journal summary of an operation
  scoped to links names them by address pair (`a <-> b`).
- **Delivery corrections (J4).** The grant horizon's
  resend stays: grants also leave in VS-API replies and by-id fetches,
  which no deliverer can order against a revocation, so "a revocation never
  overtakes an install" holds only for the installs the deliverer pushes.
  Revocation acknowledgements stay visa state, like install
  acknowledgements, and are not journal operations.
- **A push is built when it is sent (J4b).** A VSS worker command carries
  no state: `Push` asks the worker to push what the node should hold now.
  The worker builds the configuration, the services list and the topology
  from current state when it sends, and sends each again at every
  heartbeat until the node acks it: the topology by version, the
  configuration and the services by content, kept by the worker (a new
  worker sends both once). So an install's pushes are nudges, two installs
  close together can never reach a node out of order, and an unchanged
  services list is not sent again. The authentication sweep's two commands
  (`RevokeAuthsByZprAddr`, `RequestAuthsByZprAddr`), which carried their
  addresses, went in J5a ("One sender of authentication requests").
- **Authentication requests to nodes are desired state, in memory (J4b).**
  The denylist add's request that a staying node drop a removed adapter's
  authentication, and the install's request that each node it keeps
  re-authenticate itself and its adapters, are recorded per node and sent
  by the node's worker until the node acks them. The node answers for each
  address it knows and skips the others (contract K1); since J5a each entry
  is its own call and is acked on its own ("One sender of authentication
  requests"). An entry asked for again while a request was in flight
  carries a new stamp and stays. A push reads the pending
  authentication requests before the policy, and sends a re-authentication
  request only once the node holds the services list built from that
  policy or a newer one; an install publishes its policy before it records
  its requests, so a pushed request never reaches a node ahead of its
  install's services list. Until J5a the authentication sweep sent its own
  re-authentication requests outside the push, which could reach a node
  ahead of the services list; since J5a they are recorded here, by an
  operation the housekeeper queues.
  A node's entries go when its session ends or it starts afresh. A
  restart loses them: a lost revocation leaves the node a session the
  service does not know, which gets no visa and no renewal; a lost
  re-authentication request is asked again by the housekeeper while the
  actor owes it. A revocation is not
  withdrawn if the adapter is admitted again at the same node before it is
  delivered; it then ends the new session, which fails closed. No adapter
  docks on a Zode (org-zpr/zl-zipline#234).
- **One delivery record per node (J4b).** A node's VSS registration, the
  address of its VSS and the handle of the worker that serves it are one
  entry in the topology state (`NodeTopologies`), under its one mutex. The
  entry is created, replaced and removed only in one locked step, and there
  is no separate worker map: a registration starts its worker in the step
  that records it, and replacing or forgetting the entry tells the old
  worker to stop, without waiting. So a registration has exactly one
  worker, and that worker's endpoint is the registration's. A worker sends
  nothing once its registration is no longer the node's current one: it
  checks before every command and heartbeat, and exits if not. Each push
  reads its right to send and what it sends in the same locked step (the
  policy its services list is built from, and its topology), then builds
  and sends outside the lock; the pending authentication requests are read
  outside it, as their lock comes first, and are acked only under the
  current registration. An operation that ends a registration forgets it
  before it publishes anything the node must not get: an install forgets
  the nodes it cuts off, judged by the candidate policy, before it
  publishes the candidate. A worker that checked before the forget sends
  only the old policy, which the node was entitled to; one that checks
  after finds its registration gone. A failed connect is tried again with
  backoff (1 s doubling to 30 s) while the registration is current. No
  worker generation is needed: what a worker's acks change is fenced by the
  registration (the topology-ack's plan, and the authentication requests'
  acks), and what it sends by the node ("The node fences VSS calls by
  registration", below).
- **A registration is set only at apply (J4b).** The journal's applier is
  the only writer of registrations, and each one is the log position of
  the operation that set it (a `registerVss`, or a `resumeVss`), written
  at that operation's apply. So every registration number is distinct, a
  replacement always changes it, and a replaced worker's sends and acks are
  told apart from its replacement's by number alone. A `ping` that finds
  its node with a stored VSS but no registration with a live worker (after
  a restart, a cut-off, or a worker that gave up on missed VSS pings)
  queues a `resumeVss` naming the node and the session it came in, and does
  not wait: a ping has nothing to reply with. At most one is outstanding
  per node: a ping while one is queues nothing, so a stalled applier does
  not collect a submission per ping, and a later ping resumes the node if
  it still needs it. A node an install cut off is
  sent nothing by the install, which never waits on it; a ping that still
  arrives shows the node is reachable over the old links, so its worker
  resumes and sends the current topology, which drops them. The
  withholding is about waiting, not secrecy: the node is still approved.
  The VSS address is read on the applier before its plan, so it is the one
  the last `registerVss` committed. Its plan supersedes it if that session
  has ended, which every session end applies in order, or if the node
  already has a registration with a live worker, which is how a duplicate
  ends; it costs one commit.
  Its commit holds the outcome and the summary and no store key; its apply
  registers the node at its own position and starts the worker at once.
  Chosen over a ping that registers the node itself: such a ping minted its
  number from the last committed position, which a `registerVss` between
  its commit and its apply shares, so two workers could serve one number.

  *A cut-off node's retries end at the re-authentication deadline*
  (org-zpr/zl-zipline#373; operator decision, 2026-12-22). If the resumed
  worker cannot reach the node, it tries its connect again, with a backoff
  of 1 s doubling to 30 s. The install that cut the node off also gave every
  connected actor a re-authentication deadline. The node misses it, the
  housekeeper disconnects it, and the disconnect forgets the registration
  and stops the worker. A connect in progress at that moment first runs out
  its timeouts, up to 20 s in all: 10 s for the TCP connect and TLS
  handshake, then 10 s for the `connect` call. So the retries last about one
  `reauth_deadline` (300 s by default, roughly a dozen attempts); a longer
  deadline means more log lines, with no grant at stake. Test:
  `test_a_cut_off_nodes_retries_end_at_the_reauth_deadline`
  (`vss_worker/delivery_tests.rs`). One task owning a node's VS-API session
  and its VSS state was considered and not built: the retry it was meant to
  end already ends.
- **The node fences VSS calls by registration (J4b).** The visa service
  can make a node's sender unique when it sends, but not when the node
  receives: a call already written by a worker that has since been
  replaced is still read by the node, from another TCP connection, in an
  order nothing fixes. Only `setTopology` carried a version, so a stale
  `setServices`, configuration, authentication request or visa operation
  could land after its replacement's, and a stale visa install after a
  revocation the replacement had acked. So the node judges who it hears.
  The worker names its registration in `VSSConnectRequest.registration`.
  In its one serial VSS handler (`ph` `vss_worker.rs`), where every connect
  and every call is read in order, the node keeps the highest registration
  connected in the current VS-API session: a connect below it is refused,
  and a call on a handle whose registration is below it is refused with
  `outOfSync` and has no effect. Each VS-API session end advances a
  node-local session counter and resets the highest; every handle records
  the counter at its connect, and a call on a handle from an earlier
  session is refused. The reset alone would reopen the fence for every
  older handle still open to the same listener, which lives as long as the
  process; the counter keeps them shut, and the reset keeps a wiped store,
  whose positions start again, from being refused. `ping` is answered by
  the handle itself and changes nothing on the node, so it is not fenced.
  The visa service takes a refused call as no ack: nothing leaves pending
  and nothing is recorded as held, and the worker stops at its next
  currency check. The session boundary is in the queue order: on every
  session transition, before it changes any node state (and so before it
  sends `registerVss`), the node closes the old session in that same
  handler queue and waits until the handler has done it. A call of the old
  session still queued is then handled before the change, or refused, and
  never lands after it. The visa service starts the new session's worker
  only once `registerVss` applies. A connect the handler has received
  before the boundary is judged in the old session. One still in the
  node's RPC layer at the boundary is judged in the new session; with
  registrations in order, that only lets the old worker be heard until the
  next registration's connect, as "What this leaves" below says. It can
  lock the new worker out until the node's next session end only if the
  next registration is lower. That needs a wiped store, and so a new
  process: the old one stops at its first commit and exits at its next
  lock renewal. Then either the old process is still alive, or the node
  held its connect, received but unhandled, through a whole rejoin. What this
  leaves: after the boundary only a worker of a visa service process still
  running can connect; it is heard until the next registration's connect,
  whose worker then sends the current state over it. A wiped store, where
  the next registration can be lower, is outside this guarantee ("The
  takeover window is closed"). One worker per registration (above) becomes
  efficiency, not safety. Chosen over versioning each payload, which covers
  two calls of six and puts a version on each, and over aborting the old
  worker's connection at replacement, which cannot recall bytes already
  written. This is a wire change; nodes and the visa service change
  together.

  *The lockout after a wiped store is accepted* (org-zpr/zl-zipline#372;
  operator decision, 2026-12-22). It rests on one rule: **wiping the state
  store requires restarting the visa service.** That rules out an old
  process still running on the wiped store. What remains is an old connect
  the node received but had not read, which would have to stay unread
  through a whole rejoin; in `ph` the VSS connection tasks and the VS-API
  worker that drives the rejoin run on one `LocalSet`, so this is not a
  realistic case. Not taken: a session epoch from the visa service on the
  VS-API connect, a second wire change for that same case; the visa service
  ending the session when a node refuses its current worker as outdated,
  which adds a way to disconnect nodes for a case that does not arise; and
  the node stamping each connection with its session, which covers only the
  unread connect.

- **The housekeeper's deadlines are disconnects (J5a).** The
  authentication sweep (`auth_sweep.rs`) is the housekeeper. One timer: it
  sleeps until the earliest deadline still to come (an adapter's
  authentication expiry, a policy install's re-authentication deadline) or
  until its cadence (`MIN_VISA_LIFETIME`, 30 s), whichever is first.
  Writes wake it at the write point: the actor store calls a hook with the
  authentication expiry of every actor a committed write sets, at the one
  place its image changes (`apply_committed`, which both the journal's
  writes and every other actor write go through), and the hook wakes the
  housekeeper if that expiry is earlier than the deadline it sleeps until,
  or if a pass is running (the pass may have read the actor before the
  write). So a connect, a renewal and an attribute refresh are all covered,
  and no writer has to remember to wake it; a write with a later expiry
  costs no pass. A policy install, whose re-authentication deadline is not
  an actor write, wakes it itself. Chosen over a wake in each writer, which
  missed two writers in review. It finds its deadlines in state at every pass, so a restart
  stores nothing and loses nothing, and its first pass counts as a cadence
  pass, so it asks again at once for the re-authentications a restart
  lost. An expired adapter, or
  an actor overdue on a re-authentication, is queued as a disconnect that
  names the session the housekeeper read and the deadline it found the
  actor past (`Disconnect::due`): the plan supersedes it unless the actor
  is still past that deadline, so a renewal or a re-authentication that
  lands first wins. An adapter's disconnect asks the node it was docked at
  to drop its authentication through the node's pending requests, as a
  denylist add does. Before, the sweep sent `revokeAuthentication` itself
  and removed the adapter outside the applier only once the node acked, so
  a node that did not answer kept the adapter; now the removal is the
  operation, and the node's revocation is desired state its worker
  delivers. A disconnect the housekeeper queued is named
  `service housekeeper` in the journal, its cause names the deadline, and
  an expired adapter's reason is `Timeout`. A deadline whose disconnect was
  refused, or could not be queued, is looked at again a second later. The
  housekeeper mints no epoch and writes no registration; its only store
  write is the pruning of a re-authentication obligation every connected
  actor has met.
- **One sender of authentication requests (J5a).** Every authentication
  revocation and re-authentication request goes through the node's
  pending requests (`node_auth`), and only the node's worker sends them.
  The housekeeper asks an actor that still owes a re-authentication inside
  its window again only at its cadence, and never records the request
  itself: it queues one operation per node (`AskReauth`), naming the
  node, the node's session as the pass read it and the newest generation
  owed. The plan decides from what is held: it is superseded if the
  node's session is not the one named or the generation is above the
  published policy's, and otherwise asks the node and the adapters docked
  at it that are still below the generation and have no request pending
  (`AuthRequests::add_missing` keeps a pending entry's stamp, so a request
  in flight is not sent twice). Only its apply records the request. So a
  request never outlives the session it was about (a session end forgets
  the node's requests on the applier, and a write outside it could put one
  back for the next session), never goes to an actor that re-authenticated
  or left since the read, and never precedes its policy's publish: an
  install commits its obligation before it publishes, and a request
  recorded before the publish could reach the node ahead of the new
  services list. So the push's order (services list, then
  re-authentication) covers every request. The ask changes memory only, so
  its commit holds its outcome record and summary, and a restart, which
  loses the pending requests, replays nothing: the first pass asks again. The worker sends the
  pending requests in tasks beside it, one send per kind (revocations,
  re-authentication requests) at a time, aborted when the worker exits,
  so a node's hanging revocations do not hold its re-authentication
  requests (J6b): a node that lets these calls time out no longer
  holds up its core-visa renewal and visa queues, which waited up to the
  RPC timeout per batch at every heartbeat. The send reads its entries
  where the push did, before the policy, and starts only once the node
  holds the services list, so the read boundary of "Authentication
  requests to nodes are desired state" holds. Each entry is its own call,
  up to eight in flight at once, skipped if it is no longer pending under
  its stamp, and removed when the node acks it: the node's count of a call
  naming several actors cannot tell which it failed on (it skips what it
  does not know), so a batch with an error acked nothing, and an acked
  entry was sent again with the rest. Chosen over a shorter RPC timeout,
  which would still stall the worker at every heartbeat, and over sending
  the requests after the visa queues, which would still hold the next
  visa push.
- **Freshness is log positions (J5b, gate answer: freshness is log
  positions).** The unit of freshness is an actor's **enrichment**: one ask
  of every queryable trusted service the policy declares, by the actor's
  lookup identities. For each actor the service holds one stamp: the
  journal position the enrichment began at, the services it asked, the
  identities it asked by and the end of its validity. It also holds the
  positions at which the actor and each service were last invalidated, and
  for a credential-borne service (OIDC) the position at which each actor's
  claims were last validated by a login. Memory only, and the applier's
  apply is its only writer (a test reads the source to keep it so), except
  the start's deadlines (above).

  **Anchors.** An actor's anchors are the attributes no queryable service
  vended: the visa service's own (certificate CN, address, configuration)
  and the claims of a credential-borne service the policy declares. Its
  lookup identities are those of its anchors under the policy's lookup
  keys, and nothing else: a queryable service's answer, the user authority
  a store derives included, never keys a lookup, so no service's answer
  depends on another's. Rejected: freshness per actor and service, which
  needed every service's answer to key the next lookup with a fresh
  identity, a dependency between pairs that every writer had to keep and
  four stamping points to keep it at; and an exception for an identity a
  store vended for its own lookup, which that model needed.

  **One enrichment path.** `trusted_services::enrich` asks every queryable
  service by the anchors' identities and derives the user authority, as a
  connect always has. A connect, a join, a reauthorize (login and renewal)
  and the refresher all call it, and nothing else asks a queryable service
  (a test reads the source to keep it so). It fails whole if any service
  fails, and it does not run, leaving the actor unknown, if a service is
  to be asked and a lookup identity is a credential claim that has
  expired. Its validity is the soonest expiry in the answers or, for an
  empty answer, the answer lifetime of the store snapshot that gave it (a
  file store's snapshot, a `zpr-attr/1` store's `expiration_seconds`).
  The operation that writes the result carries it, and its apply records
  it (`Freshness::accept`), the one writer of the stamp. An applied
  enrichment replaces every attribute a queryable service vended; only
  anchors carry over, so a renewal keeps the claims it did not renew and
  nothing a store answered before.

  **F: an enrichment is fresh if none of its inputs changed since it
  began.** An enrichment's inputs are each queryable service the policy
  declares, each lookup identity it asked by together with the source that
  identity came from (the visa service's own attributes, or a
  credential-borne service), and time. Every invalidation is recorded
  against the inputs it names, never only against the actors stored when
  it applies:
  - a flush, an install that rebuilds a service, and the start name a
    service;
  - a targeted notice names each `(service, key, value)` identity it
    carries, kept as the latest position per identity (memory only). It
    also invalidates each stored actor that carries one, since a notice
    may name a key that is not a lookup identity. At each notice the
    entries at or below the position the oldest held enrichment that can
    still be fresh began at are dropped, since they change no held
    verdict, and the latest of them becomes a floor every identity counts
    as invalidated at, so an enrichment in flight that began before a
    dropped entry is still refused and asked again (J6b). An enrichment
    past its validity, or with none, can never be fresh again (its verdict
    is "past validity" whatever the invalidations, and nothing extends
    it), so it holds nothing; its verdict may become "fetched before a
    change", and both mean "enrich again". The map holds only the notices
    since the oldest held enrichment that can still be fresh, none while
    there is none, with no new map or per-writer state. An actor that
    cannot be refreshed (an expired credential identity) holds it for at
    most its enrichment's remaining validity;
  - a provider flush names a credential-borne service, through the
    validation position of the claims the enrichment used;
  - a logout written without re-enrichment names the actor.

  An enrichment is fresh (`Freshness::check`) only if:
  1. it asked every queryable service the policy declares. At apply it is
     also refused if it asked one the policy does not declare, or validated
     claims of a credential-borne service the policy does not declare, so
     an answer or a login raced across an install that drops the service is
     never written (`attr_refresh::admits`). A held enrichment's extra
     sources are then exactly the services dropped since it was accepted,
     whose answers the policy no longer vouches for, so it stays fresh;
  2. its identities are the ones the actor's **current** anchors give under
     the current policy, each compared with the source that issued it
     (the visa service's own attributes or a credential-borne service; J6b
     hardening: the same key and value from another issuer is another
     input, although no path produced one), and the claims each credential-borne identity came
     from were validated, as the enrichment read them, at or after the
     latest invalidation of their service. The enrichment records that
     validation position per credential-borne service: its own position
     for claims its operation validated itself (a connect, a join, a login
     or renewal), otherwise the one read before the actor (a refresh, the
     claims a renewal carries over). Never the actor's current one: a
     re-login's validation must not vouch for an older copy. A
     change to the anchors by any writer (a login, a logout, a renewal, a
     policy that changes the lookup keys) that comes without an accepted
     enrichment leaves the actor unknown, so no inventory of the anchor
     writers is needed, and an A-B-A change is harmless;
  3. it began at or after the latest invalidation of the actor, of every
     declared service, and of every `(service, identity)` it asked by;
  4. now is before its validity: the soonest expiry of its answers and of
     the credential claims it asked by. It is due for a refresh
     `ATTRIBUTE_REFRESH_AHEAD` before.

  The apply that would record an enrichment and every reader (the visa
  path, the deadline, the refresher, every plan) decide it with this one
  predicate (`attr_refresh::admits` at apply, `attr_refresh::known` and
  `is_fresh` on read). An operation whose enrichment fails it at apply
  writes nothing: a connect, a join or a reauthorize is refused with a
  retry (`temporarilyUnavailable`, as for a moved state; the node or
  adapter enriches again), a refresh is superseded. So nothing stale is
  ever stored, and an admission in flight across a notice naming its
  identity needs no deadline. A refresh asks the predicate again after its
  plan's waits (the docked adapters, the registration, the holds), with the
  time read then: time is the one input that can move while it waits, so
  an answer that expired meanwhile writes nothing and re-runs no node
  approval. Its commit reads the time again at every attempt: one made
  after the answer's validity, while the store refused the earlier ones,
  commits the refresh's supersession instead (`Journal::commit_bounded`;
  J6b). The refresher reads the journal's position before its snapshot
  of the published stores, so an install that rebuilds a store after the
  snapshot is after the position, and the replaced store's answer is not
  admitted.

  Every verdict on a stored end of a live visa goes through the predicate
  too, in one shape: a recheck (a reauthorize, a join, a refresh result, a
  deadline; `reauthorize::no_longer_allowed`) and an install take an end
  that fails it as unknown, so the visa is revoked unjudged but for a core
  visa, and a bootstrap visa is decided by its peering; an end that passes
  is judged with its credential claims that are not fresh marked expired
  (`attr_refresh::judged`). **The start is the one exception:** it judges
  the visas it restores on the values stored, with nothing unknown
  (`install::restored_visas_denied`), under the policy it came up on: the
  stored one they were issued under, or the policy file's under the
  fallback ("A policy change at start is an install"). Freshness is
  memory only, so at a start every actor is unknown and every claim
  unfresh, and judged through the predicate every attribute visa would be
  revoked at every restart; the deadlines the start owes bound what it
  keeps. Accepted cost
  (liveness): a recheck or an install soon after a start revokes the
  visas of ends the refresher has not reached yet, and their nodes ask
  again once it has.

  An actor no queryable service is declared for is fresh. Unknown means
  no, decided per actor whatever it holds, nothing included: the visa path
  refuses a request (as `AttributesIndeterminate`, after the nudge) while
  either actor is unknown, and does not evaluate it. Neither marking what
  is held nor leaving it would do: the evaluator's deny pass matches what
  is held, so a `never` on `user.suspended = true` would see a stale
  `false` and an allow keyed elsewhere would grant, and an actor holding
  nothing would fire no `never` at all. A *credential-borne* service keeps
  the older rule: a claim whose validation is older than an invalidation
  of its service for the actor is marked expired, never absent, so it
  satisfies no allow and fails a deny closed; the service cannot refresh
  it, an actor holding none has no token, and refusing every OIDC user
  after each start until a re-login is a different decision. A refresh
  result is superseded if it fails F, if its session moved, or if its fetch
  is not newer than what is held.

  A visa's expiry is also capped at both actors' validity, as read by the
  one read its decision used (`visareq_worker::judged_for_visa`), so an
  attribute a deny alone keys on cannot expire under a live visa: validity
  passing needs no operation. An accepted enrichment valid for less time
  than what is held -- a refresh result, a reauthorize, a join at the
  address the node carries -- raises the mark over the actor and revokes,
  in its commit, the actor's live visas that would outlive it, but its
  core and bootstrap visas, as a changed value revokes what it no longer
  allows (`refresh::shortens`, `and_outliving`). A connect cannot: an
  adapter takes an address no record holds.

  Rejected: refusing only when the policy names a key of the unknown
  service, which needs a key-to-service map for the same answer in nearly
  every real policy, since a held stale value is as unknown as a missing
  one; and keeping revisions beside positions, since two clocks for one
  question is what the earlier checks failed on. The per-actor
  trusted-service revisions, the invalidation generations, the store
  revisions and the claims stamp are gone.

  Accepted costs: after a start, a notice or a flush, an actor's requests
  are refused until its enrichment lands, even for flows that do not use
  the service. A notice for one service re-asks every queryable service
  for the actors it names, and during one service's outage the others are
  re-asked at each backoff retry; a connect has always asked them all.
  After a start or a provider flush, an actor whose lookup identity is an
  OIDC claim stays unknown until its next login, as the node's own renewal
  already does ("A login over unknown credential claims is a gain"). Such
  an actor is never due for a refresh. If it is a node an install keeps
  unknown, the install's re-authentication obligation judges it: it
  re-authenticates under the new policy by the deadline, and that renewal
  judges it, or it is disconnected.

  **D, the write side: who gets a change deadline.** At most one deadline
  per actor. An operation that makes actors unknown -- a notice, a flush,
  an install that rebuilds a service, the start -- raises the mark over
  the visas it can invalidate before it reads anything (every visa for a
  whole service, the named actors for a targeted notice), holds the visa
  writes, reads the actors behind live visas, commits, and at its apply
  invalidates and stores a deadline for every actor owed one, holder or
  not, through one helper (`journal::notice::owed_deadlines`,
  `store_change_deadlines`). A visa planned before the invalidation and
  stored after it is refused by the mark check; one stored before the hold
  is in the read. A service an install drops is owed none: the new policy
  cannot name its keys, and the install judges every visa under it. An
  install also owes one to every actor behind a live visa that it judged on
  what it holds and that the one predicate finds not fresh under the
  candidate's inputs (`attr_refresh::known_under`, the candidate's policy
  and trusted services read from one snapshot): a queryable service it
  adds, or lookup keys or credential-borne services that change the actor's
  lookup identities. So a change to any input owes a deadline by the
  predicate that meets it, not by a second rule per cause. A
  logout written without re-enrichment also makes the actor unknown, and
  stores no deadline: under the mark over the actor and the visa-writes
  hold, it revokes in its own commit every visa of the actor but its core
  visas and the bootstrap visas its peering keeps, which rest on no
  attribute. So D's rule is: an invalidating writer either stores a
  deadline for everything behind a live visa, or revokes it all in its own
  commit.

  A deadline is cleared only by an accepted enrichment that leaves the
  actor fresh with its claims fresh, by the `AttributesUnknown` apply that
  revoked its visas, by the actor leaving, or by an `AttributesUnknown`
  superseded because the actor is fresh, is never looked up or is gone. An
  operation superseded for any other reason never clears it: one
  superseded because a reconnect moved the session is queued again a
  second later against the new session, whose own enrichment either made
  the actor fresh, which cleared the deadline, or did not.

  **Exempt: actors that are never looked up.** The visa service's own
  actor, which it authenticates itself, and a fabricated AAA actor, which
  is never stored, are not enriched: freshness, the unknown check and
  deadlines do not apply to them, on the visa path too. A deadline that
  does fire classifies a core visa by its node end, the end that is not
  the visa service, and judges a bootstrap visa by its peering, never
  revoking it unjudged.
- **Refresh results and deadlines are operations (J5b).** The refresher
  enriches outside the applier and queues the result as a `Refresh`
  operation. Its plan judges the result against held freshness; if the
  values changed it raises the mark for the actor and revokes what the new
  values no longer allow, in its commit; if they did not, it raises nothing
  and commits only the new fetch (a change of the services they grant
  counts as a change of values). Every accepted refresh of a node re-runs
  its approval, whether or not its values changed, and a node the policy no
  longer approves is disconnected with what it docks, under the mark of a
  removal.
  A notice, a flush, an install that rebuilds a service and a start make
  actors unknown and store a change deadline
  (`freshness::CHANGE_DEADLINE`, 10 seconds), in the order of invariant D
  ("Freshness is log positions"): a targeted notice for every actor it
  names; the others for every actor holding something from the service
  and, for a queryable service, every actor behind a live visa, holder or
  not. An install also revokes, unjudged in its own commit, the visas of
  the actors holding something from a service it rebuilds; it judges the
  holders of a service it drops, which is owed no deadline. A join, a connect or a
  reauthorize whose enrichment leaves the actor fresh meets the deadline,
  as a refresh result does. The housekeeper queues `AttributesUnknown` for
  each deadline that passes (and retries one it could not carry out a
  second later), whose plan is superseded if the actor is fresh with its
  claims fresh, and otherwise revokes, in its commit, the actor's visas:
  unjudged if the actor is unknown, judged with the claims marked expired
  if only credential claims are, keeping a node's join, core and bootstrap
  visas. A targeted notice for a service that cannot be
  queried is refused by the HTTP handler and superseded on the applier,
  where an install may have replaced a queryable service of that id. A notice or a flush is itself an operation
  (`ServiceChanged`), so its invalidation is ordered against every refresh.
  Refresh and deadline operations hold the visa path's race gate on their
  operation id, so two of them for one actor do not wait on each other.
- **The housekeeper refreshes, under a cap per service (J5b, gate answer:
  the cap is 8).** Every 5 seconds, and when the visa path nudges it, the
  housekeeper starts refreshes in the order of "Attribute refresh": nudged
  actors, then actors behind live visas that are unknown or whose
  enrichment is within `ATTRIBUTE_REFRESH_AHEAD` (45 s) of the end of its
  validity (invariant F, condition 4), then idle ones. A refresh is one
  enrichment and takes a slot in every queryable service: at most
  `refresh_cap` (default 8) per trusted service are in flight, a refresh
  starts only when each service has a slot, and one per actor; a burst of
  nudges for one actor gives one refresh. A failed enrichment is retried
  with backoff from 1 to 30 seconds, per actor. The visa path no longer
  refreshes: it nudges, and answers from what is known.
- **A connected node with unknown attributes keeps its membership (J5b,
  gate answer).** A deadline keeps a node's join, core and bootstrap
  visas, and revokes only its other visas; only a refresh result its
  approval rejects disconnects it. An install keeps an unknown node
  unjudged; its next accepted refresh judges it under the current policy,
  whether or not its values changed. A refresh judges a node as the
  install does: on the node as judged (its credential claims that are not
  fresh marked expired), it computes the services first and then the
  node's approval, so a node is never rejected for a service only its old
  attributes granted. Only the services are persisted, and a change of
  services judges the node's visas again. A service the install drops is
  absent, not unknown: its attributes are unvouched under the candidate,
  and nothing will refresh them, so the install judges on them. The
  install judges freshness on the queryable services both policies
  declare; an end it leaves unknown is due after the publish, and its
  refresh judges it. That holds by construction: an end the install keeps
  unknown either holds from a queryable service both policies declare (a
  rebuilt queryable service stays queryable, because a service keeps its
  kind under one id, below), or fails the predicate on a non-empty set of
  queryable services both declare. Either way a queryable service is
  still declared after the publish to refresh it from. A holder of a
  rebuilt credential-borne service is judged, not kept. A node whose
  record does not decode is kept unjudged, as before J5b. An actor that
  cannot be enriched (`can_enrich`, a lookup identity that is an expired
  or unfresh credential-borne claim) is not due, and is judged by the
  install's re-authentication obligation instead (J6b): it renews under
  the new policy by the deadline, and its renewal judges it, or it is
  disconnected. Until then it holds what any unknown node holds, its join
  and core visas. Rejected: disconnecting a node whose
  attribute service is down, which would turn an outage of one service
  into the loss of every node that relies on it.
- **A trusted service keeps its kind under one id (J5b, operator decision
  2026-12-18).** An install that changes a trusted service's kind under
  the same id, queryable (an attribute file or a `zpr-attr/1` service) to
  credential-borne (OIDC) or back, is refused when it is prepared, at the
  diff of the service definitions, before it is queued. The error names
  the service and both kinds and says to declare the service under a new
  id; the admin API answers it like any other invalid policy. The
  freshness rules of the two kinds differ: a queryable service's answers
  are refreshed by the housekeeper, a credential-borne service's claims
  are validated by a login and never refreshed. One id would mix them for
  the attributes actors already hold from it, and an install that kept a
  holder unknown could leave it with nothing to refresh it from. A change
  of backend within one kind is a rebuild, and a rename is a removal plus
  an addition. A source's identity beyond its name is left to J6.
- **A policy change at start is an install (J6b, operator decision
  2026-12-21).** `vs --policy <file>` over a store that holds a policy
  comes up on the stored policy, as a plain restart does, judges the
  visas it restores under it, and then installs the file's container, if
  it differs, through the install operation, before its change deadlines
  and before it listens (`PolicyMgr::start`, `install::install_at_start`;
  the applier starts on that first submit). So the definition diff, the
  kind refusal, the unknown set, the change deadlines, the
  re-authentication obligation, the judge of live visas and the policy
  record's write in the install's own commit apply to it from their one
  path. An install the start cannot carry out fails the start, and the
  stored policy stays current. A fresh store starts on the file; a plain
  restart, or the stored container, installs nothing.

  **The start refuses before it writes.** On a policy change at start,
  every refusal the install makes from its inputs comes before the start
  writes anything: the kind refusal, a container that does not validate,
  and a candidate that cannot be built (a trusted service, a peer).
  `PolicyMgr::start` prepares the install, under the stored policy or the
  fallback alike, before it returns, so before the state
  synchronization, the topology restore and every other start write;
  `install_at_start` only submits the prepared install. Its log position
  is read at the submit: before the applier's first submit nothing has
  been applied and no source invalidated, so it equals the position at
  the prepare. A refusal fails the start with the store as it was.
  Accepted after this rule:
  - store failures after the restore (the install's plan cannot read its
    inputs, or its commit errors). Under the fallback the restore has then
    already run under the file's policy: restored visas it denies are
    revoked and the edges it does not describe are deleted. That is
    liveness: a revoked visa is requested again, edges come back from
    link-state reports, and link-state drift is liveness under the
    settled rule;
  - hostname claims, which the state synchronization reconciles under
    the running policy's service names. It rebuilds them from scratch at
    every start, so the next start redoes it.
  Doing the restore's edge deletion and its judgment in the install's
  commit instead would have to tell the install's plan it is a fallback,
  and would reshape the restore; it would add only the store-failure
  case, which is liveness.

  Before this the
  start built the file's policy with no previous state: no diff, no kind
  refusal, and restored visas judged on claims a reused name no longer
  vouched for, until the start's change deadlines.

  **The fallback.** If the stored policy's state cannot be built on this
  host (a trusted service cannot be configured, a peer does not resolve)
  and a policy file is given, the start comes up on the file's policy at
  the next vinst, unrecorded, with a warning naming the failure, judges
  the restored visas under it as any start does, and then installs the
  file through the install operation over the stored policy's
  trusted-service declarations, with every service rebuilt: the
  declarations are read from the stored policy without building it, and
  no store is carried over. Everything else is the install's, from its
  one path: the kind refusal, the unknown set (every holder of a rebuilt
  queryable service), the judge (every claim of a rebuilt
  credential-borne service judged expired), the teardown of a node or
  adapter the file's policy rejects, the change deadlines, the
  re-authentication obligation and the policy record, written in the
  install's commit. So a start that stops before that commit repeats the
  fallback, and a revocation the store refuses holds the commit back as
  it holds any. Consequences: a kind change across the fallback fails the
  start, and the stored policy stays current (clear the state, or declare
  the service under a new id); the vinst advances by 2, as the start
  comes up at the stored one + 1, never recorded and under which nothing
  is issued before it listens, and installs at + 2; the file's trusted
  services are built twice. An error reading the stored policy, or its
  trusted-service declarations, fails the start. An earlier design judged
  the restored visas by a fallback rule of its own and wrote the record
  outside the journal; a second judge of one policy change missed the
  re-authentication obligation, the teardown and the kind refusal, one
  review at a time, so it was replaced by the install.

  **Why not a richer source id.** Two other designs put the service's
  identity into the source id that stored attributes carry: its kind, or
  a hash of its declaration. Both add an epoch beside log positions, which
  are already freshness's one epoch: within a process, a rebuilt or
  reused name is invalidated at the install's position. The start was the
  one policy change without a position. Making it an install closes that,
  removes the start's second writer of the policy record, and changes no
  stored format.

  Left open, each bounded:
  - a backend that changes under an unchanged declaration (an endpoint's
    name resolving elsewhere, an attribute file replaced, a provider's keys
    signing for someone else) is out of the visa service's sight in any
    design. Bounded by each answer's validity, flushes and notices;
  - two hosts that share the state store with different local
    configuration (attribute file or secrets directory) give one
    declaration two services across a takeover. Bounded as any start is:
    every actor starts unknown, and owes the start's change deadlines;
  - a change notice for a service id applies to whatever service holds
    that id when it lands. It can only make answers less fresh, so it is
    liveness only.
- **A login over unknown credential claims is a gain (J5b).** A node's
  renewal that carries an OIDC login while the claims it holds are unknown
  (a provider flush, a start) is classified as a login, so it is checked
  as one, nonce included, and its claims become known. A renewal without a
  login over unknown claims is still refused: credential-borne claims are
  never stripped and never refreshed by the service.
- **A re-authentication deadline is bounded at load (J5a,
  org-zpr/zl-zipline#365).** The install stamps its deadline in its
  commit, so a `reauth_deadline` too long to stamp stopped the journal, or
  panicked. The config refuses one above a hundred years, and the stamp
  uses a checked add.

- **A rejoin storm fits too (J2 measurement).** All 100 nodes of the
  10,000-actor network (99 adapters each) rejoining at once with a fresh
  connect, each tearing down its adapters and their visas, took 130 to
  148 ms on the applier, 1.30 to 1.48 ms per join (three runs, local ValKey
  9.0.6, release build; `journal::tests::measure_rejoin_storm`). The
  applier's throughput with the fenced commit was 14,160 to 14,337
  disconnects per second. A storm does not hold the applier from other
  operations for long, and no group commit is needed.
- **A refused link-state report releases the Zode's loss barrier (J4a,
  accepted).** A report the service refuses is not sent again, and the
  Zode opens its loss barrier as it does on an ack or at the session's
  end. Resending would be refused again, and holding the barrier until an
  ack would hang the Zode's visa requests for good when a refusal recurs.
  It costs liveness only: the peer count heals at the next topology push.
  Pinned by `ph` tests `test_a_refused_report_ends_the_resend_and_opens_the_barrier`
  and `test_forgetting_a_listed_link_asks_for_a_report`; `docs/ZODE_LINKS.md`
  names the refusal as the third way the barrier opens.
- **A re-proposal bumps both ends at once (J4a, accepted).** The owner may
  start its retry before the answering Zode applies its new version and
  re-arms its answering window. The owner's retry is a 10 s window with
  redials, which outlasts the answering end's apply (milliseconds, at most
  a heartbeat), and after it the answering end's punch run and reopened
  window cover later dials, so ordering the owner behind the answering
  end's ack would buy nothing. Revisit only if a test shows a re-proposal
  failing on it.
- **Lessons from the build that stay true (J1 to J6).**
  - *A writer of control state outside the applier is a bug class.* "Who
    serves a node, and what may it be sent" came back four times in J4b's
    reviews: a stale VSS address, a second worker under one registration,
    a ping minting a registration number a `registerVss` shared, and a
    `setServices` still in flight from a replaced worker. The first three
    had one cause, a writer of registration state outside the applier
    minting an epoch from a counter it did not own; the fourth showed that
    no check on the service's side covers bytes already in flight (so the
    node fences VSS calls). A change that reads or sets an epoch outside
    the applier should be checked against that first.
  - *Freshness per actor, not per (actor, service).* Per (actor, service)
    freshness was tried first and kept finding classes: one service's
    answer keyed another's lookup, and four writers stamped it, of which
    one checked identities.
  - *Callers hold no guard while they queue.* An operation holds the actor
    and visa stores' write guards from its plan to its apply, and only
    those it writes through; a caller that held one while it waited for
    the applier would deadlock it.
  - *A commit the store answers with an error may have landed in part*
    (MULTI/EXEC does not undo the commands that succeeded), so the applier
    treats it as unsure and stops ("A commit lands whole or the applier
    stops").
  - *The netns scripts match log lines.* Changing what an operation logs
    means changing the scripts that wait for it.
  - *A test fake must not take its own lock twice.* The VSS delivery tests'
    flake was the fake store's reads re-taking its fair `RwLock`, which a
    queued writer deadlocked; the service was not at fault.

## Implementation status

Implemented, in seven steps on one integration branch, merged into `main`
whole (org-zpr/zl-zipline#354):

- **J0** (org-zpr/zl-zipline#355): an interface-level test for every design
  decision in `docs/VISA_SERVICE.md` ("Decision tests", above).
- **J1** (#356): the queue, the applier, plan/commit/apply, outcome records,
  summaries and `GET /admin/journal` (`vs/src/journal/`,
  `vs/src/db/journal.rs`); disconnect on the applier.
- **J2** (#357): joins, `open`, `registerVss`, bootstrap requests, connects,
  logins, renewals and logouts on the applier; session epochs are log
  positions; every commit fenced on the instance lock.
- **J3** (#358): the denylist and policy installs on the applier.
- **J4** (#359): the VS-API change, node messages as operations, the
  per-node deliverer (the VSS worker) and the node's fence on VSS calls.
- **J5** (#360): the housekeeper, attribute refresh off the visa path,
  freshness as log positions, change notices with a deadline; the
  revocation ledger gone.
- **J6** (#361): the interim locks gone (the topology operation lock, the
  node commit lock, the core-visa issuance lock), one actor write path,
  the visa store fenced, a policy change at start is an install, and the
  left-open liveness items closed. Nothing from "What goes away" survives.
  The first versions that speak the new VS-API are named under "Protocol
  change".

Left open, each a known limit rather than a hole in the model:

- **A redundant core-visa renewal** (liveness). A VSS worker that replaces
  another while the old one's heartbeat renews core visas can renew the
  same generation again, minting a redundant visa per five-tuple until it
  expires. No visa of an ended session gets through, since each renewal
  carries its mark reading. Keeping one renewal per node would need a new
  per-node lock.
- **A refused `registerVss` costs a non-joining node its session**
  (liveness). A joining node retries a `registerVss` the applier refuses;
  one that is not joining answers any error by disconnecting and dialling
  again. Correct, but costly. The retry is the node's VS-API session
  handling in `ph`, a change to node session state.
- **A re-registration that fails to get its VSS visa** has already replaced
  the node's VSS worker, and the node registers again.
- **Only the refresh bounds its commit in time.** A refresh's commit
  attempted after its answer's validity commits its supersession instead
  (`Journal::commit_bounded`). A connect, join or reauthorize could take a
  bound the same way if one is found to need it.
- **Trusted-service identity beyond its name**: three cases stay, each
  bounded (Design decisions, "A policy change at start is an install").
- **An install reads each connected node's VSS registration one round trip
  at a time**, before its plan. Part of the measured install time on a
  local store; batch the reads if a deployment's store is remote.
- **Visa issuance under a busy applier is not measured.** The visa store's
  writes go out fenced, one call at a time.
- Closed, each with its reason under "Attribute refresh" and Design
  decisions: a short-lived answer is refreshed from half its validity, the
  refresh queue goes by validity before address
  (org-zpr/zl-zipline#375); the start's deadlines for credential-borne
  claim holders with no live visa cost a journal entry and change nothing;
  an empty answer from a store that states no lifetime holds for
  `MIN_ATTRIBUTE_TTL`, so the store is asked too early, never too late.
