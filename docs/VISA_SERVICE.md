# The ZPR Visa Service

The Visa Service examines a description of attempted communication and decides,
from policy and trusted-source attributes, whether to issue a **visa**. Granted
visas are distributed to every node along the communication path.

It is the primary security control of a ZPRnet. Two properties dominate its
design:

- **Correctness** — visa granting *is* the enforcement decision, so the policy
  application logic must be flawless.
- **Performance** — it sits in the path of every new flow and is the obvious
  bottleneck.

Read this before changing issuance, revocation, attribute handling, or
evaluation. Changes to issuance behavior should also be read against
[ZPL.md](ZPL.md) (what policy can express) and ZRFC 12.

Every change to what the service believes (joins, connects, logins and
logouts, disconnects, link-state reports, policy installs, attribute
refreshes and notices, administrative operations) is an operation on the
**control journal**: one queue, one applier, each operation planned,
committed in one fenced transaction with the revocations it causes, then
applied to memory. Visa requests stay parallel and read what the applier
holds. [VS_CONTROL_JOURNAL.md](VS_CONTROL_JOURNAL.md) is the reference for
how control operations are ordered, made durable and kept consistent with
the visa path; this document describes what each operation decides. Design
decisions below that describe a mechanism the journal replaced (the
coordination locks, the commit-time recheck, the revocation ledger and its
reconciler, the request-path attribute refresh) are kept as history and
say what replaced them.

## Sources

| Source | Status |
|---|---|
| *ZPR Visa Service Specification / Design Document* (2025-09-03) | The design intent. Explicitly work-in-progress, and parts are marked sketchy or TODO by its authors. |
| `visaservice/` | What actually runs. Workspace version 0.22.0, released as `v0.22.0`. |
| `visaservice/admin-http-api.txt` | The admin API, current as of 2026-09-15 and changing frequently. |
| `visaservice/libeval/README.md` | The evaluator's API and staging model. |

The design document predates the current implementation and has drifted; §
"Where the implementation diverges from the design document" records the gaps
worth knowing. When the two disagree, **the code is what runs**.

---

## Responsibilities

Beyond issuing visas, in the design document's priority order: an
administrative interface for installing policy and removing visas or
components; routing and addressing for the ZPRnet; tracking active visas and
connected components; removing them when policy or conditions change;
maintaining state across node reboots and disconnections; testing active visas
against a proposed policy; redundancy for failover; a logging interface; and
signaling for policy-triggered events, kept distinct from logging.

Explicitly **excluded** from this implementation, though present in the ZPR
RFCs: Byzantine-style visa-granting agreements, running multiple policies in
parallel, and federated visa services for load balancing.

---

## Repository layout

| Crate | What it is |
|---|---|
| `vs` | The visa service itself, "v2vs" — the v2 distinguishes it from the prototype. Also builds `vsapikey` for generating admin API keys. |
| `libeval` | The evaluator. Compares described traffic to policy and returns the decision. Used by `vs` and `zpt`. |
| `zpt` | ZPR Policy Tester — a REPL and batch runner over `libeval`, for testing how a policy evaluates without standing up a ZPRnet. |
| `vs-admin` | CLI client for the HTTPS admin API. |
| `zpr-dashboard` | Terminal dashboard for monitoring visa service activity. Go, not Rust — a Bubble Tea TUI over the admin API. |
| `admin-api-types` | Request/response types shared by `vs` and `vs-admin`. |
| `integration-test` | Shell-driven integration tests, including `libeval` evaluation tests through `zpt`. |
| `tools` | Helper scripts, including `zpr-pki` for PKI operations. |

Most of it depends on `common/` for the NODE–VS API structures and the
binary policy format, pulled by Git tag in `Cargo.toml` — no manual setup.
Requires Rust edition 2024, `make`, OpenSSL, and a running Redis/Valkey.

### Inside `vs`

Long-lived **managers** own state; **workers** run the per-request and
background work.

| Component | Responsibility |
|---|---|
| `policy_mgr` | The one true source of the current policy. Updates arrive asynchronously from administrators and ripple outward: visas may stop being valid, actors may be forced to disconnect, node connections may change. |
| `actor_mgr` | Actors, and nodes too. |
| `visa_mgr` | Creation, storage, and retrieval of visas. |
| `topology_mgr` | The graph of nodes and links *as it exists* (policy describes how it is *intended* to be), with pathfinding and route selection. Write-through to state. |
| `router` | The in-memory node graph and route cache. Knows nothing of adapters — resolve actors to their docking nodes first. |
| `net_mgr` | Addressing. |
| `connection_control` | New connections to the ZPRnet, node and adapter: authenticate, then authorize against policy. |
| `lan_candidates` | Each Zode's LAN candidate for its current VS-API session, and the change history that limits it (ZBOLT v1.1, see "LAN candidates and pair keys" below). In memory; not a claim. |
| `login_nonce` | Visa-service-minted OIDC login nonces for a Zode's own login (`getLoginNonce`): bound to actor and VS-API session, single-use, short-lived. In memory. |
| `event_mgr` | High-level events with system-wide consequences, such as actor joins and leaves. Fire-and-forget: it cannot report success back to a caller. |
| `freshness` | Whether an actor's attributes are fresh: one stamp per actor for its last enrichment (journal position, services asked, identities asked by, the validation position of the credential claims it used, validity) and the latest position at which each of its inputs (a service, a `(service, identity)`, a credential-borne service's claims, the actor) was invalidated, held in memory and written by the control journal's applier; the visa path refuses an actor that is not fresh (zl-zipline#360). |
| `attr_refresh` | The housekeeper's attribute refresher: actors the visa path nudged first, then those behind live visas, then idle ones, at most `refresh_cap` in flight per trusted service and one per actor; a refresh is one enrichment of the actor (`trusted_services::enrich`), and each result is a journal operation (zl-zipline#360). |
| `journal` | The control journal (`docs/VS_CONTROL_JOURNAL.md`): one queue and one applier for control operations, each planned, committed in one transaction with its outcome record and summary, then applied; the in-progress mark (`journal/mark.rs`); the disconnect operation (`journal/disconnect.rs`). Store in `db/journal.rs`. |
| `visa_reconciler` | At startup, before the control journal's applier runs: revokes the restored visas whose path crosses a link that is down or a node no longer transit-capable, and those the loaded policy no longer allows. |
| `visareq_worker` | "The beating heart" — one worker per visa request. |
| `vsapi_worker` / `vss_worker` | The node-facing APIs; one VSS worker per node. |
| `db_worker` | Renews the shared database lock that keeps exactly one visa service instance active, and terminates the process if it is lost. |
| `signal_worker` | Emits policy-triggered signals. |
| `deny_log` | A bounded in-memory window of recent denials (500 entries), collapsed per flow and deny code (the exact key is under `GET /admin/visas/denies` below; it leaves out the TCP/UDP source port) so a chatty source cannot flush it. Not persisted. |
| `trusted_services/` | Attribute sources and the mapping from their names onto ZPL attribute names. File-backed (`api = "file"`), OIDC (`api = "oidc"`), and networked `api = "zpr-attr/1"` stores — the latter query an external attribute service over HTTPS (see ATTRIBUTE_SERVICE.md). |
| `db/` | State: actors, visas, nodes, links, policy. Valkey/Redis backed, with a fake for tests. Actors and visas are write-through: reads come from an in-memory image, writes go to Valkey first (see "Actor state is write-through" and "Actor writes are one transaction" below). |

---

## Lifecycle

### Bootstrap

A ZPRnet needs a visa service and the relay Zode it runs on before any other
Zode can authenticate. Those come up on static configuration, called
**bootstrap** — which is also enough to run an entirely statically
authenticated ZPRnet.

Bootstrap configuration maps Common Names from ZPR link keys to RSA public key
files; that list is exactly the set of actors permitted to authenticate
statically. The visa service reserves the link key name **`vs.zpr`**, and its
own actor needs no entry: see the next section.

The protocol: a Zode connects over VS-API, signs the visa service's challenge
with its RSA private key (`--auth-private-key`), and the visa service verifies
the signature against the configured public key. A successful `authenticate`
reply, and every `ping` reply after it, carries `vsNowMs`, the visa service's
wall clock, from which the Zode estimates that clock for every expiry check
([zl-zipline#281](https://github.com/org-zpr/zl-zipline/issues/281)). The visa service still
implements the adapter form too, where a node forwarded a docked adapter's CN
and signature, but since zl-zipline#234 no adapter docks on a Zode.

### The visa service on the relay, and trusted services

The visa service runs on the relay Zode, with no adapter (zl-zipline#229). It
runs beside the relay's `ph zode` on the relay's TUN, where `vs.zpr`
(`fd5a:5052::1`) is a second address: the relay lists it in `--zpr-addr`
after its own. The visa service authenticates itself at startup, and every
Zode, the relay first, authenticates to it over VS-API as above. A relay or
Zode accepts only Zode links, so nothing docks on a Zode. See "The relay
hosts the visa service, with no adapter" under *Design decisions*, and
ZODE_LINKS.md.
ZIPLINE runs it this way ([org-zpr/zipline#252](https://github.com/org-zpr/zipline/issues/252)): each network's
`zipline-relay-<id>` container holds the relay Zode, valkey and the
visa service, and its policy has no `vs.zpr` bootstrap key or rule. The visa
service needs neither: it authenticates itself by construction
(`authenticate_visa_service`), and `approve_connection` approves an actor
that matches no join policy.

A trusted service can only join once the visa service is up — Zodes cannot
authenticate connections by themselves. Each time a new
trusted service connects, the visa service refreshes attributes for every
connected actor.

### VS-API calls added for Zodes

For Zodes, `vs.capnp` adds three `VSHandle` calls a node makes over its
existing session, and the visa service implements all three:
`reportLinkStates` ([#217](https://github.com/org-zpr/zl-zipline/issues/217),
[#224](https://github.com/org-zpr/zl-zipline/issues/224)), `getLoginNonce`
([#232](https://github.com/org-zpr/zl-zipline/issues/232)) and
`requestBootstrapVisas` ([#252](https://github.com/org-zpr/zl-zipline/issues/252)).
A fourth, `updateSubstrateAddr`, was removed in #252 without ever being
implemented: a node's substrate address is fixed for the life of its VS-API
session, and a new one arrives with a rejoin's `connect` or `open`. The members
after it were renumbered as a flag day (`zl-v0.32.0-zodes.4`).

| Call | Contract | Errors | Implemented by |
|---|---|---|---|
| `reportLinkStates @8 (links :List(LinkStateReport)) -> (res :OkOrError)` | Snapshot of the node's link states, replacing its previous report; the router uses a link only while both ends list each other `up`, and an end that has not reported counts as down ([ZODE_LINKS.md](ZODE_LINKS.md) rule 14; [#242](https://github.com/org-zpr/zl-zipline/issues/242), done by [#250](https://github.com/org-zpr/zl-zipline/issues/250)). A link going down revokes the visas crossing it. A **new** `failed` entry (one the node's previous snapshot did not list as `failed` for the same attempt) from the end that dials a direct link now, about its current attempt, counts as a failed attempt. After the first, both ends get a `setTopology` in which the other end dials (`Link.reverseDial`, [#382](https://github.com/org-zpr/zl-zipline/issues/382)); after the second, one without the link, until either end (re)connects its VS-API session or acknowledges its first topology under a new VSS registration, which clears the count (rule 13a). See [ROUTING.md](ROUTING.md), "Link-state reports" | `authRequired` on a dead handle; `paramError` for more entries than the node's policy-declared links, an empty `peerCn`, or a `peerCn` listed twice. A visa whose revocation fails is quarantined and retried by the visa service; the report still succeeds. An entry whose CN matches no declared peer is kept, not an error, and cannot make a link usable under the current policy | implemented, [#224](https://github.com/org-zpr/zl-zipline/issues/224), [#250](https://github.com/org-zpr/zl-zipline/issues/250); node side [#250](https://github.com/org-zpr/zl-zipline/issues/250) |
| `getLoginNonce @9 () -> (res :Result(LoginNonce))` | A single-use, expiring nonce for the node's own OIDC login; `LoginNonce { nonce :Text, expiresAt :UInt64 }` (unix seconds). The binding to the node's actor and session lives in the visa service, not in the schema | `authRequired` on a dead handle; `quotaExceeded` when the node holds the maximum number of outstanding nonces | [#232](https://github.com/org-zpr/zl-zipline/issues/232) |
| `requestBootstrapVisas @10 (peerCn :Text, observedAddr :SockAddr) -> (res :Result(BootstrapVisas))` | The relay asks for the bootstrap visas of a Zode joining over an initial link to it, naming the joiner by the CN on its verified link certificate ([ZODE_LINKS.md](ZODE_LINKS.md) J2, J3, J6), and reports `observedAddr`, the source address it saw on that link. A request that passes its checks records it as the joiner's observed substrate address before the previous join is ended and the visas minted, so an `internal` answer may come after both the record and the teardown (see "Lifecycle"; [#264](https://github.com/org-zpr/zl-zipline/issues/264)). The joiner's ZPR address is the one the relay's topology gives that CN. `BootstrapVisas { peer, relay }` holds two visas in each list, the joiner's VS-API flow in both directions, forward first: `peer` for the relay to hand on in ZDP message 146, `relay` for it to install. Every call is a join: see "Bootstrap visas, on demand" below | Checked in this order, so a caller that may not ask learns nothing about the CN: `authRequired` on a dead handle; `invalidOperation` when the caller is not the node the visa service docks on, whatever `peerCn` it sent; `notFound` when `peerCn` is not valid UTF-8 or names no peer in the caller's topology (an unknown CN, the caller's own, an empty one, or a pair left out under rule 13a); `paramError` when `observedAddr` is unparseable or undialable (nothing is recorded or minted); `internal` when the mint fails. `vs.capnp` lists the same errors in the same order | [#252](https://github.com/org-zpr/zl-zipline/issues/252) |

How the nonce is checked on `reauthorize`, and the exception to the exact-set
rule it serves, are under *A Zode's own login and logout* below.

### A Zode's own login and logout

A Zode's machine actor is the node's own actor (RSA only). A user login adds
the `user` namespace to it through `reauthorize`; a logout removes the
login-derived namespace (device-keyed re-enrichment may restore an equivalent
one, below). This is
the one exception to the exact-set rule, and only for a node renewing its own
actor (the `reauthorize` target is the calling node's address):

- **Gain (login):** the device blob plus an OIDC blob. Right after the
  namespace check, before the device proof, the visa service spends the blob's
  nonce in its login-nonce store (`vs/src/login_nonce.rs`): it must have been issued by
  `getLoginNonce` to this actor in its current VS-API session (`zpr.session`)
  and be unexpired. A nonce the store rejects (not issued, another actor or
  session, expired, already spent) is a generic `authError`. Then the token
  is validated exactly as on the connect path; a token whose `nonce` claim
  differs from the blob's nonce fails there as `invalidSignature`. If the
  stored actor or the policy moved between the login's preparation and its
  plan on the control journal, the login is superseded
  (`temporarilyUnavailable`) and the node logs in again with a new nonce
  (see *One operation on the control journal* below).
- **Drop (logout):** the device blob only — on any actor that holds a user
  authority, including one whose OIDC provider policy no longer declares (a
  trusted-service-derived authority is re-derived). The renewed actor keeps only
  attributes the visa service stamped itself (never one in `user.`); the policy
  re-run re-fetches trusted-service attributes from the device identity,
  which may legitimately include `user.*` attributes a store vends for that
  device. The login's OIDC session anchors, provider attributes on the actor,
  go with its claims. A valid logout from
  the node's current session is not refused because of an enrichment failure
  or a policy change, since that would leave the login in place. (A malformed
  request is still a `paramError`, and a logout from a stale handle -- an
  earlier VS-API session -- is still an `authError`.) If the policy re-run
  fails (a trusted service is down), or the actor, the policy or an input
  of its enrichment moved before its plan, the visa service persists the
  *reduced* actor instead: the loaded
  actor with only internal-source attributes and nothing in `user.`, still a
  node, with the services a node gets under the current policy, and a freshly
  minted identity token. Its attributes are then unknown: the same commit
  revokes every live visa of the actor unjudged, except its core visas and
  the bootstrap visas its peering still allows, and the visa path refuses
  the actor until the housekeeper's refresh makes it fresh again
  (`docs/VS_CONTROL_JOURNAL.md`, "A logout written without re-enrichment
  revokes what it cannot judge", "Freshness is log positions"). Dropped data
  is never treated as known-absent, so a removed `device.blocked` cannot
  lift a deny.
- **Device blob always.** An OIDC blob without it, or a namespace change on any
  actor other than the caller's own, is a `paramError`.
- **Visas follow.** A login gain or drop (a namespace change) judges every
  live visa of the actor against the actor it writes, and revokes in the
  same commit those it no longer allows: after a logout, one that needed
  the login's attributes, unless device-keyed re-enrichment restored an
  equivalent attribute. A node authentication that replaces a stored actor
  holding attributes the new one lacks (a session replacement drops the
  login), and a renewal that keeps the login but lost an attribute value,
  such as a claim missing from the renewed token, revoke the same way
  (zl-zipline#265; see "Design decisions"). Each visa is judged by one pure
  function (`visa_mgr::visa_verdict`); an error revokes (unknown means no).
- **One operation on the control journal.** Every write of an actor is an
  operation on the control journal's single applier (`docs/VS_CONTROL_JOURNAL.md`):
  the request is prepared before the queue (blob validation, which may fetch
  a JWKS; authentication; the policy re-run and its trusted-service
  queries), and the operation's plan decides against the state the applier
  holds, then commits the actor and the revoke records of the visas it
  invalidates in one fenced transaction. The plan checks that the stored
  actor is still in the session the request was prepared in (else the
  request is superseded or, from an earlier VS-API session, refused with
  `authError`), for `reauthorize` that the stored actor is the one it was
  prepared from and, for a node's own actor, that the policy is the one it
  was prepared under, and that its enrichment is still fresh under the
  current inputs (`attr_refresh::admits`). A login or renewal that fails
  these is superseded (`temporarilyUnavailable`) and the node retries; a
  logout writes the reduced actor instead (above). No lock orders the
  writers: the applier runs one operation at a time, so of two concurrent
  logins only the first to land succeeds; a renewal prepared before a
  logout landed cannot put the user back; a stale handle cannot act on, or
  mint for, a newer session; and nothing prepared under a superseded policy
  or from a superseded actor is written. A policy install is an operation
  on the same applier, so it lands either before a reauthorize's plan,
  which then sees the new policy, or after its commit, which the install's
  judgment and re-authentication request then cover
  ([zl-zipline#247](https://github.com/org-zpr/zl-zipline/issues/247)). The
  identity token is minted in the plan, for the actor it writes. An actor
  write is one transaction (zl-zipline#327): the applier waits out a store
  that refuses the transaction, which leaves the stored actor as it was, and
  the operation lands whole once the store accepts it. A commit the store
  answers with an error may have landed in part (MULTI/EXEC does not undo
  the commands that ran), so the applier applies nothing in memory and stops
  until a restart (docs/VS_CONTROL_JOURNAL.md, "A commit lands whole or the
  applier stops").
- **Role kept.** The node role is fixed at connect: if the policy re-run no
  longer matches a node join policy (say the only one needs the user attribute
  a logout drops), the actor stays a node and gets the services a node would
  get, which may be none.
- **Durable with its cause.** The revocations are in the operation's own
  commit, so a cancelled RPC or a crash cannot leave a visa usable after the
  write that invalidated it lands. The in-progress mark refuses a visa
  request that overlapped the operation (`docs/VS_CONTROL_JOURNAL.md`,
  "Keeping the two paths consistent"). This replaced the revocation
  obligations and their reconciler (zl-zipline#289, now history; see
  "Design decisions").

The login-nonce store is in memory. A nonce is 32 random bytes (base64url),
usable until `expiresAt` (300 s, `LOGIN_NONCE_TTL_SECS`), at most 4 unexpired
per actor session (`LOGIN_NONCE_MAX_PER_ACTOR`; `getLoginNonce` answers
`quotaExceeded` past it). Expired entries are swept on every mint and spend,
and a mint also drops the node's entries from an earlier session. After a
restart there are none, and the node asks again.

**A node `authenticate` replaces the actor, and the login with it.** Every
node authentication -- a VS-API reconnect (`HasState`), a reset, a
visa-service restart, a rejoin, the K2 in-place re-authentication -- builds
a new, RSA-only actor and stamps a new session (`authenticate_node`), so a
user who was logged in is gone on the visa-service side. Only `open`
(`resume_node_actor_for_open`) keeps the stored actor, and ph does not use
it. ph knows this and marks its login `SessionReplaced`, prompting a
resident `ph-cli auth-agent` for a new login
([zl-zipline#233](https://github.com/org-zpr/zl-zipline/issues/233)). When
the replacement drops attributes the stored actor held, the join revokes in
its own commit the visas granted on the dropped user's attributes (see "A lost attribute re-checks the
live visas (#265)" under Design decisions). A policy install's
`requestAuthentication` to a logged-in Zode is answered with a `reauthorize`
renewal, which keeps the user, instead of K2.

### Loading policy

A policy is required at startup; later updates arrive over the admin API. The
policy carries a compiler version and the visa service rejects versions it does
not support. It requires **compiler 0.21.x**: the major and
minor must equal `POLICY_MIN_COMPILER_*` (0.21.0) and the patch must be at least
its patch (`vs/src/config.rs`; BUILD.md, "Versions and tags"). 0.21 is the
compatibility boundary set together with routing's enforcement of
`Policy.transitNodes`
([#256](https://github.com/org-zpr/zl-zipline/issues/256),
[#255](https://github.com/org-zpr/zl-zipline/issues/255)), so a 0.20.x policy
is refused. A policy without that list would load with no transit-capable
node, and every multi-hop route would be denied `NoRoute`.

A policy can be **tested without loading it**: the service reports which
existing visas the proposed policy would deny. That is only possible because it
retains enough state to re-run the requests behind active visas.

A policy may also change the network topology.

### Authenticating actors

Every authentication-capable trusted service is named in policy and must be
connected for authentication to succeed; if none is reachable and the actor
cannot use bootstrap authentication, authentication fails.

The visa service passes authentication-service addresses to nodes; a Zode
uses them for its own login (zl-zipline#233). A trusted service returns a token carrying the
attributes policy asks for, some of which policy designates as **identity
attributes**. The visa service then queries other trusted services with those
identity attributes to complete the actor's profile.

**OIDC claims are authenticated claims on the actor.** The OIDC arm puts every
claim the provider's `returns_attributes` maps on the actor, beside the
`user.zpr.authority` it stamps, and the actor write is the only place they
live: a credential's claims reach an actor only through a committed
authentication (connect, login or renewal). The OIDC trusted service cannot be
queried, so connect-time enrichment and the attribute refresh never ask it.
The claims carry the provider revision they were validated under (a claims
stamp, written in the same actor write), and an actor copy is current only
while its stamp matches: the refresh prunes the provider's expired claims and
withdraws all of them when its revision moved since (a flush, a rebuilt
store, a restart) (see "Design decisions", *OIDC claims live on the actor*).

**Attribute stores are queried by identity attributes only — plus one reserved
exception — and that is structural, not a policy choice.** The lookup set is
computed from the authenticated claims *before* any store is queried
(`vs/src/trusted_services/mod.rs`, `lookup_identities`), so an attribute that
exists only inside another store's cache can never be a lookup key. Keying a
`file` store on `user.email` therefore cannot work by construction — `email`
is not an identity attribute — and the store's JSON must be keyed on a
declared identity attribute such as `user.sub` (see "Design decisions",
*Attribute chaining runs on identity attributes*). The one
exception is the reserved authority marker: `lookup_identities` feeds
`user.zpr.authority` into every lookup unconditionally, whether or not any
service declares it, because identities such as an OIDC `sub` are unique only
within the issuing service and stores need the authority to scope them
per-issuer. A `file` store *can* therefore key on the authenticated authority
marker even though `zpr.`-namespaced attributes can never appear in
`identity_attributes`. This is a property worth preserving: it makes the set
of query keys a function of what was actually authenticated, never of what
some store happens to vend.

With attributes in hand it evaluates the actor against policy: may it
communicate on the ZPRnet at all, may it host services, does it get special
privileges such as a static ZPR address, and is it explicitly denied? An actor
that passes receives a ZPR address and joins. Since zipline#97/#98 a static
address is **granted, never asserted**: a peer-requested `zpr.addr` is honoured
only when a matched join policy pins it with a `zpr.addr eq` condition — and
since zipline#109 the only source of such a pin is a node's `zpr_address` in
the `.zplc` topology (an authored `["zpr.addr", ...]` provider attribute is a
compile error; adapters get static addresses via the `device.zpr_addr` grant
below) — and
`authorize_connection` then rejects any static address that is outside
`fd5a:5052::/32`, equal to the visa service address, inside a managed pool
(static addresses live in a separate address space from the pools — see
`SYSTEM_OVERVIEW.md`, "Addressing"), or already held by a live actor. An
address the actor already holds passes through unchanged on re-authorization
(session renewal, node reconnect).

Since zipline#99 a trusted service can make that placement decision too, by
vending an authenticated **`device.zpr_addr`** attribute — a `file` store keyed
on the device CN, say. Once authentication has produced the actor, the grant is
read from the accumulated authenticated claims — never from self-asserted peer
claims, which are dropped before this point, so a peer cannot steer its own
address by claiming a grant — and promoted to the actor's `zpr.addr` *before*
the pre-set-address checks run, independently of any address the peer did or
did not request. It therefore flows through exactly the arms a
static pin does: inside `fd5a:5052::/32`, not the visa service's own address,
outside the managed pools, not held by a live actor, and the
renewal/reconnect proof arms. A grant that cannot be understood is an operator
error surfaced loudly with `AuthenticationFailed` naming `device.zpr_addr` —
never a silent fall-through to the pool, which would quietly bring the device
up somewhere other than where the operator placed it. Rejected this way: a
grant resolving to more than one distinct address (multi-valued, or
conflicting grants from two trusted services — the claims are inspected before
the actor's keyed attribute insert collapses them, so a conflict stays
visible), a value that does not parse as an IP address, and a grant that
disagrees with an address already pinned by a matched join policy. Duplicate
grants that agree are redundancy, not ambiguity; a grant agreeing with a pin
is logged and the address keeps its static source. Diagnostics carry the
address source — a rejected pin reads "static", a rejected grant reads
"granted" — so the log tells the two apart
(`vs/src/connection_control.rs`, `authorize_connection`).

A node's **substrate address**, the address its peers dial, never comes from
the node ([#264](https://github.com/org-zpr/zl-zipline/issues/264)). The
relay reports the source address it saw on the node's initial link as
`observedAddr` on `requestBootstrapVisas`, and the visa service records it
when it grants the request (`Assembly::observed_substrate`, canonicalized from
IPv4-mapped IPv6; an unspecified IP or port 0 is a `paramError`). `connect`
and `open` then record the node's `zpr.substrate_addr` claim through one rule,
`substrate_addr_for` (`vs/src/connection_control.rs`): policy's address, else
the observation, else the claim already stored on the node's actor, else none
(no claim, no direct links). A differing observation under a policy address
is logged at `info`. `connect` reads the params `zpr_addr`, `a2a_dh_pubkey`
and `lan_addr`, and `open` only `lan_addr`. Any other is ignored,
`substrate_addr` included, and logged in one `warn` line per call that gives
the number of params and the longest name's length, never their text
([#381](https://github.com/org-zpr/zl-zipline/issues/381), operator decision,
2026-12-23). The rules for adding a param are beside `ParamT` in
`vsapi/vs.capnp`. `lan_addr` is not a
substrate address and never becomes one (see "LAN candidates and pair keys"
below). A rejoin's bootstrap request updates the stored claim at
once, and a node's observation is forgotten when it disconnects. The stored
claim counts as known while the node is registered, that is while its node
actor is stored (zl-zipline#287). It decides
which links the node's peers are offered and what they dial (ZODE_LINKS.md
rule 13b; ROUTING.md, "Substrate address changes"). So the
`zpr.substrate_addr` claim, which policy can read, is now policy's or the
relay's, never the node's word.

The visa service's own address is the one neither source supplies: it is
fixed by configuration, so an actor whose *authenticated* CN is `vs.zpr` is
assigned `fd5a:5052::1` before policy is consulted, with no pin and regardless
of what it requested. The visa service's startup self-authorization writes
that record. A merely claimed `vs.zpr` gets nothing (zipline#102). The visa
service still lets an authenticated `vs.zpr` adapter replace the record, but
since zl-zipline#234 no Zode docks one.

Authentication lifetimes depend on how the actor authenticated. **Bootstrap
(RSA) authentication does not expire**: re-proving possession of a static key
on a timer demonstrates nothing new, so bootstrap `device.zpr.authority` is
stamped far-future, and the `zpr.vs.bootstrap.ident` identity attribute
follows the actor's authority expiry instead of gating on its own
(zipline#119). OIDC lifetimes come from the trusted service's tokens and are
renewed silently through the resident auth agent (`docs/OIDC.md`). The visa
service's own identity attributes are pinned ~100 years out so it can never
expire itself.

What forces re-authentication is a **policy install**, not a clock. Every
install records the new policy generation and a deadline (`now +
reauth_deadline`), then asks each connected node over the VSS-API
(`requestAuthentication`) to re-authenticate itself and its docked adapters
(a Zode has none since zl-zipline#234, and answers for its own actor) under
the new generation; the housekeeper asks again, at its cadence, actors
still owing, and once the deadline passes it revokes whoever has not
re-authenticated —
adapters by a disconnect whose commit removes them and whose revocation the
node's VSS worker sends (`revokeAuthentication`) until acked, nodes by
disconnect (zipline#123). Authenticating under the newest generation satisfies all older
obligations, so a stream of installs cannot postpone enforcement. This is how
a bootstrap key removed from policy takes effect for a connected actor:
within one `reauth_deadline` of the install. Node culling at visa-service
startup is by last-seen age (the 4-hour default lifetime), since with
non-expiring bootstrap authentication expiry can no longer be the criterion.

### LAN candidates and pair keys (ZBOLT v1.1)

Two Zodes behind the same NAT often cannot reach each other at their public
address: many NATs do not hairpin. ZBOLT v1.1
([#338](https://github.com/org-zpr/zl-zipline/issues/338); ZBOLT.md, "LAN
candidates", and its "Design decisions" for the rationale) lets them try
their LAN addresses instead. The visa service's part
([#340](https://github.com/org-zpr/zl-zipline/issues/340)) is to collect each
Zode's **LAN candidate**, pass it only to peers that sit behind the same NAT,
and give each such pair a key to authenticate its probes with. The Zode side
(probing, and dialling a candidate only after an authenticated reply) is
ZBOLT.md's.

- **Validation.** A Zode reports its candidate as the optional `lan_addr`
  param of `connect` or `open` (a `string` in `SocketAddr` form, such as
  `10.1.0.5:5001`). It counts only when there is exactly one, it parses, and
  it passes `zpr::addrs::is_lan_candidate`: a nonzero port and an address in
  `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`, outside ZPR
  space, not the macOS TUN placeholder, with no IPv6 scope id. Anything else
  is logged at `warn` and ignored: the session opens with no candidate, never
  with a `paramError` (`vs/src/lan_candidates.rs`, `lan_addr_from_params`).
- **Storage.** In memory, in `Assembly::lan_candidates` beside
  `observed_substrate`, keyed by ZPR address. A candidate is **not** a claim
  and **not** an actor attribute, so policy cannot read it and it is never
  persisted. It is recorded at session start (`authenticate`, or `open`),
  forgotten when the session ends or is rolled back, and lost on restart: the
  Zode reports it again on its next `connect` or `open`.
- **Change limit.** The visa service also remembers each node's last
  accepted candidate and when it accepted it, **across disconnects**, for
  `LAN_CANDIDATE_MIN_CHANGE` (60 s, `vs/src/config.rs`). A session that
  reports a different candidate within that time gets none, logged at `info`;
  so does every accepted candidate (the audit trail of every address a Zode
  asked its peers to probe). A disconnect and rejoin loop therefore reaches at
  most one new address per minute per Zode.
- **The same-public-IP gate.** In `proposed_links`
  (`vs/src/vss_worker.rs`), a direct link gets `Link.lanPeer` and
  `Link.zboltKey` only when neither end has a policy address, both ends'
  known addresses have the same IP after canonicalization (an IPv4-mapped
  observation equals its IPv4 form), and at least one end has a candidate.
  `lanPeer` is the peer's candidate, unset if only this end has one. The
  known address without a policy address is the stored `SUBSTRATE_ADDR`
  claim, the relay's observation, so the gate still works after a
  visa-service restart. A relay link never gets the fields.
- **The pair key.** `TopologyMgr` holds one 32-byte key per unordered pair,
  minted with `openssl::rand::rand_bytes` the first time a topology for the
  pair needs one, under the map's own lock, so both ends' topologies carry
  the same key. It is rotated at a session start of either end
  (`session_start_pair_change` in `vs/src/vsapi_worker.rs`, under the topology
  guard and before any topology is built for the session). The topology
  refresh after the session's operation gives the peers a new version with the
  new key, and the node's own topology follows once its VSS registers. The
  node's first topology acknowledgement clears failed attempts but does **not**
  rotate: the node already holds its topology then, so a rotation there would
  split the keys. A node's keys are also dropped when its session ends (a
  disconnect, or a rejoin that ends the previous session:
  `session_end_pair_change`), and a pair's key when a topology build no longer
  gives the pair the LAN fields (the pair left the topology, or failed the
  gate). Only a build from the current policy evicts, and only keys minted
  before it started, so neither a queued build from an older policy nor a
  build that waited on a lookup can undo a key the other end already holds. A restart mints fresh keys. Keys are never logged (`ZboltKey`'s
  `Debug` prints `ZboltKey(..)`). "Both ends hold the same key" is best
  effort: a Zode left with a stale key fails its probes and falls back to v1
  behaviour.
- **Deployment order: the visa service first.** A visa service from before
  this change refuses `lan_addr` (an unknown `connect` param, and any `open`
  param, is a `paramError`), so a v1.1 Zode cannot join it. This change is
  released and deployed before any v1.1 Zode. A v1.1 visa service with v1
  Zodes behaves as before: they send no `lan_addr`, and ignore the new
  `Link` fields. Params added later do not need this order: a visa service
  with [#381](https://github.com/org-zpr/zl-zipline/issues/381) ignores a
  param it does not know. Once that change is deployed, a Zode that sends a
  new param can go first.

### Granting a visa

Nodes request visas. Before evaluating, the visa service gathers both actors
and their attributes; a visa is denied outright if an actor is unknown. An
expired authentication token is a denial. The visa path does not refresh
attributes: it nudges the housekeeper's refresher and answers from what is
held (see *Attributes are refreshed ahead of expiry (#275)* below). A request is refused while either
actor's attributes are unknown, whatever it holds; credential-borne (OIDC)
claims whose freshness is unknown are marked expired (zl-zipline#360).

The evaluator receives the current policy, both actors with their attributes,
and a description of the attempt: source and destination ZPR addresses, ports
(or ICMP type and code), protocol, a request flag —
`bidirectional_request`, `unidirectional_request`, or `re_request` — and
whether the packet opens a TCP connection, SYN set and ACK not set
(`PacketDesc.opening`, as the requesting node reports it).

A TCP or UDP visa has a **role**, stored in the visa as the end of the flow its
source is: the client (a request visa) or the server (a reply visa). A request
visa names the service's port as destination and leaves the source port open; a
reply visa names the service's port as source and leaves the destination port
open. A `unidirectional_request` gets the packet's own ports, so the open port
does not tell the role. An ICMP visa has no role: it names the packet's type and
code. In every visa 0 is any port or code; `build_visa` lists the packets that
get none for it (see "What is proven").
The receiving Zode enforces the role ([ZDP.md](ZDP.md), "Delivery").

`visareq_worker` enumerates the outcomes: an actor missing or disconnected; no
route between them; attributes needing refresh; expired authentication; an
existing visa still valid under unchanged policy; denied by policy; allowed but
not over any available route, which is also a denial; or permitted — and even
then, if policy changed underneath the request, the request fails and the
caller is expected to retry.

Once permitted, the path is chosen, the affected nodes are computed, the visa
is queued for installation on each, and it is returned to the caller.

### Distributing visas

The visa returns to the requesting node, the ingress Zode, and propagates to
the nodes along the path. The ingress and egress Zodes bind it (a stream ID)
to their own actor's traffic.

Each node gets its own copy of the visa, cut to its role on the path (the table
in [ROUTING.md](ROUTING.md)). Intermediary and egress copies carry
`Visa.prevHop`, the previous node's ZPR address, so a node can refuse a
`Stream ID Request` from any other neighbour (gap 7). The ingress copy has none.
`actualize_visa_for_target_node` sets it on each copy ([zipline#245](https://github.com/org-zpr/zl-zipline/issues/245)). This
includes the bootstrap visas of a joining Zode: the relay's copy of the forward
visa names the joiner, and the joiner's copy of the reverse visa names the relay.
A visa whose path has fewer than two nodes has no `prevHop`. Core enforces it
since [zipline#253](https://github.com/org-zpr/zl-zipline/issues/253), so a
copy without `prevHop` is never bound from a Zode link.

A node that gets a `Stream ID Request` for a visa it does not hold fetches it
by ID (`visaRequestById`). The visa service returns that node's own copy,
actualized for it, of each requested visa that is still grantable to it, when
the VSS push would deliver that copy now or already has
(`VisaMgr::visas_for_node_by_ids`,
[#262](https://github.com/org-zpr/zl-zipline/issues/262)). So it never hands
out an ingress copy that ingress-last delivery still holds back, nor a copy
off the node's path, revoked or quarantined. The fetch is read-only: it never
marks a copy installed, and the later VSS push of the same copy is a no-op on
the node.

The service records active visas and the requests that created them — the state
that makes policy testing possible.

### Expiration, revocation, renewal

Every visa carries an expiration timestamp, embedded and visible to every
recipient. Bounds are administrative settings: **30 seconds minimum, 24 hours
maximum** in this build. The minimum exists because node installation plus the
round trip would otherwise consume the whole lifetime, and because the visa
store's second-granularity TTL truncates sub-second lifetimes to zero.

Nodes determine expiry locally, so **no "visa expired" message is ever sent**.
On expiry a node stops forwarding and tears down the tethers to its adapters;
further traffic looks new and triggers a fresh request. Nodes can be configured
to re-request before expiry.

*Built* ([#271](https://github.com/org-zpr/zl-zipline/issues/271),
[#274](https://github.com/org-zpr/zl-zipline/issues/274)): as designed, on
expiry every Zode on the path stops forwarding, by its estimate of the visa
service's clock
([#281](https://github.com/org-zpr/zl-zipline/issues/281)), which it
measures over VS-API from the `vsNowMs` of every `authenticate` and `ping`
reply, so Zode clock sync does not matter to expiry: each
forwarding entry carries the bound visa's expiry, and every packet is
checked against it. A new flow that matches an expired visa at its ingress
Zode ejects that visa and looks again, and a `Stream ID Request`, a bind or
a J11 rebind commit for an expired visa is refused, including a visa
fetched by ID. A sweep on the link keep-alive, at least 10 s apart, then
frees expired visas and, at the ingress, withdraws their streams from the
Zode's actor, so further traffic looks new and is matched afresh: it
triggers a fresh request unless the lookup finds another live visa.
(A joiner's check of its bootstrap hand-off, J4, is separate and older.)
Two differences remain. A hop whose stream enters over a Zode link holds
the expired visa, and its stream ID, for a 60 s grace before freeing it,
so the ID is not reused while an upstream Zode may still send on it (an
adapter's withdrawal is asynchronous, and two Zodes' estimates of the
visa service's clock differ by up to a ping round trip); its packets are
dropped meanwhile. And no Zode
re-requests a visa before it expires: a Zode's core visas are renewed by
the visa service (J9), and other flows ask again after the expiry. The visa
service forgets a visa when it expires, so it never revokes an expired one;
before #271 a Zode kept using expired visas for good, and before #274
streams bound before the expiry kept forwarding. See ZODE_LINKS.md, "Visa
expiry on every use (#274)".

A visa whose lifetime would be under `MIN_VISA_LIFETIME` (30 s) is denied.
To keep trusted-service attributes from causing that deny
([#275](https://github.com/org-zpr/zl-zipline/issues/275)), the housekeeper
refreshes an actor whose answers are within `ATTRIBUTE_REFRESH_AHEAD` (45 s)
of expiry, not only once they have expired; an answer shorter-lived than
that is refreshed from half its validity (`docs/VS_CONTROL_JOURNAL.md`,
"Attribute refresh").
The deny still happens when nothing the visa service can do extends the
limit: an actor's authentication about to expire, an OIDC claim (renewed by
the client's silent re-authentication, not by the visa service), or a
`zpr-attr/1` `expires_at` that the service keeps vending unchanged. That deny
is counted and listed, with `NoReason`, by `GET /admin/visas/denies`, and is
logged at WARN with the requesting node, the 5-tuple, the time left and what
limited it: the attribute key (an OIDC claim's too), `source_actor_auth` or
`destination_actor_auth`.

Revocation is different — it is an administrative action or a push from a
trusted service. Installing a policy can revoke visas by newly disallowing a
communication, by changing trusted services in a way that invalidates prior
authentications, or by changing topology so an existing path is no longer
valid. A visa that is judged again is kept only if policy still allows its
packet in the visa's own direction, request or reply, and on its stored path
(`visa_mgr::visa_verdict`); a rule that allows only the other direction would
give another visa. The visa service sends revocation messages over the VSS-API listing
revoked visa IDs; nodes stop forwarding immediately and tear down the sessions.

A trusted-service change revokes visas too, with no policy install. A
change notice or a flush is a control operation that makes the attributes
it names unknown and stores a deadline per affected actor; the
housekeeper's refresh results each re-judge the actor's live visas in their
own commit, and a deadline no refresh met revokes what relied on them
(`docs/VS_CONTROL_JOURNAL.md`, "Attribute change notices"). A refresh
that changes an actor's attributes also recomputes the services the actor
provides (`zpr.services`) from the join policies the new attributes match, the
same computation connect uses. So a service hosted by attribute
(`define ssh as a service with device.tags:'server'.`) follows that attribute:
an actor that loses it stops providing the service and its visas are revoked,
and one that gains it provides the service from its next refresh (zipline#181).

A policy install recomputes the services of every connected node the same
way in its one commit, before it judges the node against that policy (zl-zipline#273, from zl-zpr-visaservice#76; see "A policy install
recalculates a node's services" under Design decisions). Builds before it
disconnect the Zode instead. Deleting a
service a Zode hosts therefore removes it from that Zode, frees the service's
entry and revokes the visas to it, and the Zode stays connected.

For urgent security events the admin API can revoke visas, actors, or trusted
services without installing a policy. **The effective policy is the installed
policy plus any administrative disconnects**, and those disconnects clear when
the next policy is installed.

Renewal covers visas the service can refresh without a new request — node-to-VS
and VS-to-trusted-service traffic — and visas a node asks to renew with the
re-request flag. A renewal is sent over the VSS-API as a replacement carrying
the new visa and the ID of the one it replaces. **Granted visas are
immutable**: a renewal or upgrade is always a new visa under a new ID, and a
Zode treats an ID it already holds as the same visa (ZODE_LINKS.md, "Moving a
live connection onto newer visas").

**A Zode's core visas** are the three it needs to talk to the visa service at
all: its VS-API pair (`node:0 -> vs:VSAPI` and back) and the visa service's
VSS visa to it (`vs:0 -> node:VSS`). The visa service issues them itself
([#252](https://github.com/org-zpr/zl-zipline/issues/252), ZODE_LINKS.md J5a,
J5b, J9; `vs/src/core_visas.rs`):

- **J5a.** A new VS-API pair on every `authenticate` and every `open`. If the
  first try fails (on a first join the node's link to the relay is not
  routable until both ends have reported it), it is retried every second, for
  that session only, until it succeeds, the session is replaced, or the
  bootstrap lifetime (5 minutes) has passed.
- **J5b.** A new VSS visa on every `registerVss`, even when an older one is
  still installed. The answer to `registerVss` carries only the node's copy of
  it.
- **J9.** On every VSS heartbeat (800 ms), for each core five-tuple, the
  newest visa still grantable to the node is checked, and once it has passed
  2/3 of its lifetime a new one is minted. The renewal carries the
  visa request's mark reading from its read of what is due, so a session
  that ends meanwhile gets no new core visa (`docs/VS_CONTROL_JOURNAL.md`,
  "Keeping the two paths consistent"). A failed mint or push
  is retried on the next heartbeat. A node with no VS-API session gets none.
  The new visa is pushed as an ordinary install. Nothing names the visa it
  replaces: the Zode matches the two by five-tuple and role (J11).
- **Not the relay** ([#279](https://github.com/org-zpr/zl-zipline/issues/279)).
  The node `vs.zpr` docks on, the relay that hosts the visa service
  (`visa_bootstrap::is_relay`), gets no core visas: its VS-API session
  and the VSS connection to it run over `lo` and never reach `ph`. J5a
  issues it nothing, its `registerVss` answer carries no visa, and J9 renews
  nothing for it, not even core visas a store kept from before.

All three mint through the ordinary visa-request pipeline, evaluated by
policy, never built by hand. Each is requested as if by the ingress Zode of
its path and **delivered ingress last**: every other Zode on the path gets its
copy by VSS push first, and the ingress copy is pushed only once all of them
have acked (`VisaMgr::deliverable_visas_for_node`). One copy cannot wait for a
push: the registering Zode's own copy of its new J5b VSS visa rides in the
`registerVss` answer, because the VSS connection needs it before any push can
arrive. The ingress then
supersedes the older visa and rebinds the live stream (ZODE_LINKS.md J11),
and every other hop already holds the new visa. **Issuing or renewing a core
visa never revokes the one it supersedes**: superseded visas expire on their
own. No recheck of live visas (a policy install, an attribute change, a join,
a deadline) revokes a core visa of a node whose join stands. One whose path
loses a link or a transit node, also by a policy install, is revoked like any
visa, and all of a node's core visas are revoked when its join ends, by a
rejoin's teardown or a disconnect.
**Core visas carry no session keys** (an empty `KeySet`), because the
bootstrap visas they supersede cannot carry any and J11 refuses a rebind
across a key change (see "Design decisions").

**The node's replies on the VSS connection** travel under a visa of their own,
`node:VSS -> vs:<port>`, for replies only
([#385](https://github.com/org-zpr/zl-zipline/issues/385)). The node asks for
it like any visa; the visa service neither mints nor renews it. It expires at
every hop at the same time, and the node's next packet asks for a new one. But
every recheck keeps it, as it keeps the three core visas
(`core_visas::is_core_flow`): without it the node cannot acknowledge anything
pushed to it. If a recheck revoked it and the relay dropped it first, the node
could not acknowledge even that revocation, and would hear of no other until
the visa service gave up on the connection. The match is on the reply role,
the two addresses and the port the node registered its VSS at. The
destination port is not matched: the visa's record has the port the visa
service dialed from, which changes with every connection. A visa for requests
from the VSS port is rechecked like any other.

---

## Evaluation (`libeval`)

Given source and destination actors plus packet details, `libeval` compares
them to a compiled policy. A policy holds **communication rules** and **join
policies** — the latter govern whether an actor may connect and what attributes
and services it receives on joining. The services are recomputed whenever an
attribute refresh changes the actor's attributes (`Policy::join_services_for_role`), and,
for every connected node, by a policy install's plan, before the node is
judged (zl-zipline#273).

Both kinds of rule are decoded in full when the policy is loaded, and
evaluation reads only the decoded rules, so a policy that loads can be
evaluated any number of times (see "A policy is decoded once, when it is loaded
(#383)").

### Order of decision

1. **All deny statements first**, each tried in both directions. Any match
   denies, and every matching statement is returned with its signals.
2. **Then allow statements.** Every match is returned, each carrying the rule's
   index, the direction it matched in, and its signal. The addresses and ports
   of a visa come from `build_visa` (`vs/src/visa_mgr.rs`), and its expiration
   from `compute_expiration` (`vs/src/visareq_worker.rs`).
3. The visa service builds the visa on the first allow match, if the topology
   manager has a route between the two actors. Without a route it denies the
   visa.

In both lists the matches as requests come first, then the matches as replies,
in policy order within each. So a packet gets a reply visa only if no rule
allows it as a request.

Matching is required to be **deterministic**: the same policy, actors, and
packet must always select the same policies in the same order.

### Join policies

An actor matches a join policy if it meets every condition. All matches count
together: they decide the role, the services, and whether a requested address
is kept (`EvalContext::approve_connection`).

- `Has` or `Excludes` means "any value" only with no value or a single empty
  string. An empty string beside other values is a value like them (operator
  decision, 2026-12-24).
- For `Has` this is the rule of communication rules too. `Excludes` differs:
  here, with values, it needs the attribute to be present; in a communication
  rule it doesn't, an empty string is always a value, and `Excludes` with no
  value is invalid, which fails an allow and fires a deny.
- `EvalContext::approve_connected` judges a connected actor again. It leaves out
  the attributes an earlier run of policy stamped (`key::POLICY_STAMPED`), so a
  past result cannot justify itself. An actor that matches nothing may stay only
  as an adapter that provides no service (operator decision, 2026-12-24).

### Expired and undeclared attributes

An expired attribute is indeterminate: it cannot satisfy an allow condition
or a join policy, and a deny keyed on it still fires. It is not treated as
absent, since absence lets a `never` stop matching. An attribute whose source
the policy being evaluated does not declare as a trusted service is treated
the same way (`Policy::vouches_for`; the visa service's own `zpr` source
always counts as declared): a service the policy no longer declares vouches
for nothing. So after an install drops a trusted service, what actors still
hold from it grants nothing, though it stays on their records until it
expires (zl-zipline#366). An actor whose attributes the visa service no longer knows to be current (a
change notice, a flush, an install or a start invalidated them, their
validity passed, or its anchors changed, and no enrichment has landed
since) is never evaluated as holding or lacking them: its request is
refused, whatever it holds, and claims from a credential-borne service
(OIDC) are marked expired for the evaluator the same way
(`Freshness::judged`, zl-zipline#360). Every invalidation is recorded
against the inputs it names (a service, an identity at a service, a
credential-borne service's claims, the actor), so a connect, join or
reauthorize enriched before an invalidation of one of its inputs is refused
at apply, with a retry, and stores nothing. Every later decision on a
stored actor asks the same predicate: a visa that an operation judges again
is revoked unjudged if an end is not fresh (the start, which judges restored
visas on stored values, is the one exception). A visa's expiry is also
capped at both actors' validity, and an enrichment that shortens it revokes
the actor's visas that would outlive it.

### Service-centric matching

Actors are clients or servers, and a server must have a service registered
through policy. If neither actor hosts a service there is no match. For TCP and
UDP, a destination port mapping to a service on the destination actor is
**forward** communication, a request, and a source port mapping to a service on
the source actor is **reverse**, a reply. For ICMP the TYPE field selects the
candidate services.

A packet between two actors that both host the service, with a service port at each
end, fits both ways. A deny is tried in both directions and fires if either matches;
an allow is tried only as forward (operator decision, 2026-12-23).

A reply is permission for the server to answer the client, not to open a flow to
it. So an allow never matches a packet that opens a TCP connection as a reply.
Denies are tried in both directions for such a packet too. The evaluator does
not read TCP flags: it uses `opening` from the request. A UDP packet does not
show whether it starts a flow, so the evaluator allows it as a reply. In both
cases the receiving Zode has the last word (SECURITY_MODEL.md, "The receiving
Zode enforces a visa's role").

Supported today: TCP, UDP, and ICMPv6 (source port carries the type, destination
port the code).

### Two-stage API

Evaluation is split so route-aware decisions are possible:

| Stage 1 — `eval_request` returns | Meaning |
|---|---|
| `Deny(FinalDeny::Deny(hits))` | Denied by a matching deny policy, regardless of route. |
| `Deny(FinalDeny::NoMatch(msg))` | No policy matched at all. |
| `AllowWithoutRoute(hits)` | Allowed regardless of route. |
| `NeedsRoute(RouteResidualEvaluator)` | A route is needed to decide. |

Stage 2, `RouteResidualEvaluator::eval_route`, takes a `Route` and returns the
final result. **It is a scaffold and not yet implemented** — `over` clauses
(ZPL link constraints) therefore do not yet reach a route-aware verdict inside
`libeval`, though the visa service does check routability through the topology
manager.

### What is proven

These functions are proven with Verus to match the contracts written on them,
for every policy, actor and packet:

| Function | Proven |
|---|---|
| `EvalContext::eval_request` | Every matching deny wins, else every matching allow, else no match. A deny is tried in both directions. A packet reported as opening a TCP connection is never allowed as a reply. Matches as requests come before matches as replies. An expired or unvouched attribute never helps an allow, and still fires a deny. |
| `EvalContext::approve_connection` | The role and services are exactly what the matching join policies give. An address the peer only asked for is kept only if a matching join policy pins it. The actor always has an identity key and records the policy's version. |
| `EvalContext::approve_connected` | True exactly if policy still gives the actor its role and every service it provides. |
| `Policy::join_services_for_role` | Exactly the services policy grants an actor of that role. |
| `build_visa` (`vs`) | A visa grants its packet's protocol, addresses and server port in the direction policy matched, and any client port for a bidirectional flow. A one-way flow keeps the packet's own ports. In a visa a client port of 0 is any port, and an ICMPv6 code of 0 any code. It carries the id, expiry and session keys it was given, and its record says who asked, for what, and what allowed it. A packet that a visa can't express exactly gets none: a server port of 0, an ICMPv6 type of 0, an ICMPv6 type or code over one byte, or ICMPv6 unless both addresses are IPv6 (operator decisions, 2026-12-28). |
| `compute_expiration` (`vs`) | A visa expires at the soonest of: the maximum lifetime after it is granted, whatever that is set to; the expiry of each attribute that the first matching rule names, on the client or the server; the expiry of the server's list of services; the end of either actor's authentication; and the end of what is known about either actor's attributes. Never later, and never sooner. |
| `process_visa_request` (`vs`) | A visa is issued only if a policy in force allows the packet between the actors at its two addresses, and no rule denies it. The visa grants what the first matching rule allows and no more, and expires as `compute_expiration` says. One of the two actors docks at the node that asked, and at most one was made up because it isn't authenticated yet. |
| `visa_from_allow` (`vs`) | The visa is for the first hit. Its only denial is for a visa that would live shorter than the minimum, whatever that is set to. |
| `evaluate_against_policy` (`vs`) | An allow lists exactly the rules that allow the packet, where both actors dock and a route between those nodes. "Denied" means a rule denies the packet, and "no match" that no rule allows it. |
| `VisaMgr::create_visa` (`vs`) | The visa is for the hit and the expiry it was given, and is returned only after the commit checks passed. |
| `VisaMgr::run_commit_checks` and the two checks it calls (`vs`) | A stored visa becomes deliverable only after both checks passed: its route is up, its path ends where the destination docks, it is not revoked, and the mark knows of no overlapping operation on its source, destination, requesting node or path. |
| `MarkState`, the in-progress mark (`vs`) | An operation that covers the visa and was in progress when the request read the mark, or began since, is never missed. A request is refused only for such an operation, or if the mark can't tell: more than 65,536 operations ended meanwhile, or the request no longer holds its reading. |
| `visa_verdict` (`vs`) | A live visa is kept only if policy still allows its packet in the visa's own role, on its stored path. So one without an actor at either address is never kept (operator decision, 2026-12-29). A bootstrap visa is kept only while the relay's peering authorizes it. |
| `VisaMgr::actualize_visa_for_target_node` (`vs`) | A node's copy has the visa's id and expiry. It grants what the visa grants or, on a node that only forwards, nothing. |
| `judged_for_visa` (`vs`) | A decision gets an actor only if its attributes are fresh, and learns until when. Its login claims (OIDC) that are not fresh are marked expired, and nothing else about it changes. An actor that is not stored, or is the visa service's own, is never looked up and taken as it is. |
| `freshness::State`, what is known of every actor's attributes (`vs`) | An actor is fresh only if its attributes were fetched from every service policy declares, by the identities it has now; no change recorded for the actor, for an identity it was looked up by, or for a service is later than the fetch; the login claims it was looked up by still stood; and the answers are still valid. The cleanup of old change notices never hides a change, and never makes an actor with a valid answer unknown. An actor is refused wrongly only if its fetch began before a notice that was cleaned up; it is then fetched again. |
| `approve_adapter_or_node`, `authenticate_node`: who may join, as whom (`vs`) | Every blob the peer presents is proven, there is at least one, and at most one is for the device and one for the user. A device's blob is signed by the key policy has for its CN, within 180 seconds of now, and that CN is not on the denylist. The actor has a CN and a device authority exactly if such a blob proves them, and then that CN: a CN the peer only claims is never the actor's. Its user authority is from the provider that proved the login, or from a service that was asked. Everything is judged under one policy that was in force. `authenticate_node` lets in only nodes, and the blob it proves is exactly the CN, challenge, timestamp and signature it was given. The visa service's own adapter joins through `approve_adapter_or_node` only at the visa service's address. |
| `approve_endpoint` (`vs`) | Policy admits the actor (`approve_connection`) on exactly these claims: what the login proved, what the trusted services return for that (none is asked about the visa service itself), the policy's version (0 if it has none) and, for the visa service only, its own address. Of what the peer merely asserts, policy sees only addresses. If the trusted services grant an address, all their grants name the same one, it agrees with a pinned one, and the actor gets it. |
| `assign_address`, `place`: at which address (`vs`) | An actor gets the address it carries exactly if it may have it. If a live actor holds the address, only a node with the same CN may come back to it, or the visa service to its own. If nobody does, it must be a ZPR address outside the pools, and the visa service's is only for the visa service. An actor whose session at the address was proven keeps it. One that carries no address gets one from the pool for its role, reported as drawn so that a join that fails returns it. |
| `prove_renewal` and what it calls: who may renew a session, and by what proof (`vs`) | A node may ask for its own actor in that actor's current session, or for an actor that docks at it. A device blob comes exactly if the actor has a device authority, and it proves the actor's own CN again. A login token comes with a renewal exactly if the actor's user authority is from a login, and it continues that login: the same provider, subject and login time, by a token minted later than the last one, while neither the login's record on the actor has expired nor its claims were withdrawn. Only a node may log a user in or out, on its own actor and with its device blob. A login in place of another needs that one's claims to be withdrawn or unknown. A login's token is proven with a nonce that the visa service issued to this actor in its current session. |
| `reauthenticate_oidc_blob`, `compute_authority_expiry`: what a renewed login gives (`vs`) | Every claim is the provider's and ends when the renewal does: the provider's lifetime after the token was minted, or at the login's ceiling if that is sooner. None is a CN or a device authority, and a user authority only the provider's own. The login's record moves on to the new token, so that token renews nothing again. |
| `login_nonce::State`, the login nonces (`vs`) | A login gets a nonce exactly if it was issued to this actor in this session, has not expired, and no other login holds it. A spent nonce is gone. One handed back by a cancelled login keeps its actor, session and expiry. A nonce expires no later than its lifetime after it was issued. While a later session of the actor holds an unexpired nonce, an older one gets none, and takes none from it. |
| `Actor::get_authentication_expiration` | Authentication ends with the first to expire of the device's authority, the user's authority and the identity attributes the actor holds. |

**Proven means "matches the contract", not "secure".** The contracts state the
rules this document describes. If a rule is wrong, the proof holds and the
decision is still wrong.

Not proven:

- The visa preview of the `zpt` tool (`EvalContext::visa_info_for_hit`), policy
  loading, and the index of node addresses (`Policy::node_cn_for_addr`).
- That a packet policy allows does get a visa. The proofs of the request path say only
  when one may be issued.
- What the request path reads and calls: the actor store, the docking table, the router,
  who may be made up as an actor that isn't authenticated yet (`try_aaa_actor`), the
  session keys, and the path. The proofs name what each returned, and assume that it is
  right.
- That every change of an attribute is recorded, that a trusted service answers truthfully,
  and that the services and identities a fetch must have used are read rightly from policy
  (`attr_refresh::current`).
- That an actor's freshness and its login claims are judged by one state: they are read one
  after the other, and a change can land between. The commit checks are for that.
- That the address an actor carries, by which its freshness is looked up, is the packet's.
- That what a request read still holds when its visa is issued. The commit checks are for
  that. They rest on each control operation raising the mark over every visa it can
  invalidate, before it reads the visa set, and holding it until it is applied. Tests
  check that for each operation; no proof does.
- Which live visas an operation judges, and that it revokes those it must.
- That a refused peer should have been refused, except by `assign_address`. The proofs of joining say only when a peer
  may get in.
- What joining reads and calls: the RSA check of a blob's signature, the check of a login's
  token (`authenticate_oidc_blob`, and `validated_token` for a renewal, which doesn't check
  the token's nonce), what the trusted services return, the denylist, the actor
  store, and the draw from the pool. The proofs name what each returned, and assume that it is
  right. They also assume that no trusted service returns a CN or a device authority, or a user
  authority other than its own: installing a policy whose service maps to one is refused.
- That the challenge in a blob is fresh. The node that issued it checks that; here only the
  180 seconds are proven.
- What a renewal, a login or a logout writes: which of the actor's old claims a renewal carries over, that a logout
  leaves nothing of the user, and the recheck of the stored actor before the write.
- That nobody can guess a login nonce, that two are never the same, how many a session may hold, and that a
  finished login spends its nonce. Tests check the last two.
- The visa service's own start (`authenticate_visa_service`).
- Anything else in `vs`, such as the delivery of visas to the other nodes on the path.
- The lifetime of a bootstrap visa, a fixed 5 minutes: it is granted before the actor
  is authenticated, so `compute_expiration` plays no part.
- Anything in the nodes, such as how a Zode reads the fields of a visa, or in the
  compiler. That includes two things the reply rules rest on: that a node reports
  `opening` truthfully, and that the receiving Zode enforces the visa's role.
- That a decision uses a fresh reading of the clock.
- That two actors never share a fallback identity: it is a 64-bit hash.

The proofs also assume what `libeval/trusted.txt` and `vs/trusted.txt` list:
mostly getters, the clock, log messages, and the functions that change an
`Actor`, which have unit tests. How to work with the proofs: `visaservice/libeval/AGENTS.md`.

---

## Running and operating

```bash
vs /path/to/policy.bin2        # vs.toml in the working directory is picked up
vs -c my-config.toml -v
```

Needs a running Valkey/Redis (`redis://127.0.0.1:6379` by default) and a
compiled `.bin2` policy. TLS credentials for the admin API default to
`admin-tls-cert.pem` / `admin-tls-key.pem`.

### Configuration (`vs.toml`, `[core]`)

`vs_addr`, `vsapi_port`, `admin_port`, `admin_cert`, `admin_key`, `vk_uri`,
`identity` (ties this instance to its state in the database), `api_keys`,
`file_ts_dir` (where `<service-id>.json` files for `api = "file"` trusted
services live), and `ts_secrets_dir` (where `<service-id>.token` bearer-token
files for `api = "zpr-attr/1"` trusted services live). `refresh_cap` (default 8, 0 refused)
caps the attribute refreshes in flight to one trusted service
(zl-zipline#360). Unknown keys are rejected.

`vs_addr` (default `fd5a:5052::1`, see below) is the visa service's own ZPR
address, and it is used in both directions. The VS-API and admin listeners
bind it, and every outbound VSS connection to a node binds it as its source
address before connecting. VSS traffic therefore always leaves from `vs.zpr`,
even when the interface also carries another address. That is the case on a
relay Zode that hosts the visa service: one TUN carries the relay's address
and `vs.zpr`, and the relay grants the visa service's visas only for
`vs.zpr`. A `vs_addr` that is not a local address makes the connect fail; it
never falls back to a source the kernel picks.

**`vs_addr` must be local before `vs` starts.** If it is not, the
`v0.22.0-zodes.9` release logs an error, ends the VS-API and admin listener
tasks and keeps running without them (`vsapi_worker::launch`); since
visaservice#70 (1037ac7,
[zl-zipline#266](https://github.com/org-zpr/zl-zipline/issues/266)) on its
`feature/zodes`, `vs` exits with status 1 instead. The same holds once it
runs: if either listener, the control journal's applier or the housekeeper
ends (`listeners::supervise`), `vs` logs which one and why, stops its other
tasks, releases the instance lock and exits with status 1
(VS_CONTROL_JOURNAL.md, "A stopped applier or housekeeper stops the visa
service"). A clean shutdown on SIGTERM or SIGINT exits 0. `vs` needs a
supervisor to restart it. On a relay Zode that hosts the visa
service, start order is therefore: the TUN with both addresses, then `ph zode`,
then valkey and `vs` (ZODE_LINKS.md, "The relay hosts the visa service
(#229)").

An OIDC JWKS fetch that goes through the policy's `jwks_proxy_service` binds
`vs_addr` too. That `CONNECT` proxy is always an actor on the ZPRnet (see
[OIDC.md](OIDC.md)): the visa service resolves it to the providing actor's ZPR
address. So on a relay Zode the fetch leaves from `vs.zpr`, which the proxy
visa covers, not from the relay's address. A direct, unproxied JWKS fetch and
the HTTP clients for `api = "zpr-attr/1"` attribute stores are **not** bound:
they reach substrate URLs, and binding a ZPR IPv6 address would break them.
([zl-zipline#240](https://github.com/org-zpr/zl-zipline/issues/240))

### Constants that must stay in sync with the compiler

Changing either side alone will break a ZPRnet, because the compiler writes
policy that assumes these values:

| Value | Default |
|---|---|
| Visa service ZPR address | `fd5a:5052::1` |
| Visa service link-key CN | `vs.zpr` |
| VS-API port (nodes → VS) | 5002 |
| Admin HTTPS port | 8182 |
| Minimum policy compiler version | 0.21.0 (minor must match) |

Other operational bounds: 4-hour default authentication lifetime (the
fallback where no authority sets one — bootstrap authentication itself does
not expire, see *Authenticating actors*), a 300-second default
`reauth_deadline` for re-authentication after a policy install, 180-second
maximum clock skew during node authentication (unchanged by
[#281](https://github.com/org-zpr/zl-zipline/issues/281): visa and login
expiry do not depend on Zode clock sync, because every Zode compares them
with the visa service's clock, measured from the `vsNowMs` of its
`authenticate` and `ping` replies; NTP is recommended, not required), 20 visas per request, 1024
request workers and queue depth, a 7-second VSS ping with 3 failures before the
VSS worker exits (each ping times out after 1 s plus 1 s per earlier failure,
tighter than the Zode's VS-API ping, which is sized to the link keep-alive:
ZODE_LINKS.md, "VS-API liveness (#292)"), and a 30-second database lock refresh against a 90-second
timeout. A VSS worker that exits removes nothing: link state decides when a
departed Zode is removed, 10 seconds (`ZODE_DEPARTURE_GRACE`) after it is left
with no link up (*A departed Zode is removed after a grace (#284)* below).

### Admin API

HTTPS on port 8182, JSON in and out, TLS required. Every request carries an
`X-API-Key` header; a missing or unknown key is 401. Keys carry read,
read/write, or notify permission; write endpoints reject a read-only key with
403, and a notify key can call only `POST /admin/services/{id}/changed` for
its own trusted-service id (it can neither read nor change anything else).
Generate keys with `vsapikey`.

Endpoints cover actors (`/admin/actors`, plus their visas), services and their
caches (including `POST /admin/services/{id}/changed`, the push-invalidation
callback an attribute service uses to make the attributes it names unknown
until they are refreshed), visas
(including `/admin/visas/denies`), the network view, statistics,
policies (`GET`/`POST /admin/policies`, `/admin/policies/curr`), and
authentication revocation. Actor endpoints are keyed by **ZPR address**, not
CN: `GET /admin/actors` returns `{zpr_addr, cn}` entries where `cn` is a
display label that may be null (an OIDC-only connect has no CN), and the
per-actor paths take the address (`/admin/actors/{zpr_addr}`; a malformed
address is a 400). Some — `DELETE` visas and `DELETE` actors — still return
placeholder data; `admin-http-api.txt` marks
each one and is the endpoint reference. `DELETE /admin/actors/{zpr_addr}`,
when implemented, kicks the actor's live session; credential revocation is
`/admin/authrevoke`.

`GET /admin/visas/denies` lists recent visa denials from an in-memory window
of 500 entries. In visa service builds that include
[#296](https://github.com/org-zpr/zl-zipline/issues/296) (older builds have no
`icmp_type` and no DEBUG line), denies are collapsed on `(source_addr,
dest_addr, protocol, dest_port, icmp_type, deny_code)`, and a repeat bumps
`count`. The port fields mean different things per protocol. For TCP/UDP,
`dest_port` is the destination port and `icmp_type` is `null`. For ICMP and
ICMPv6, `dest_port` is the ICMP **code** and `icmp_type` the ICMP **type**
(the request's five-tuple carries them in the port fields), or `null` for a
malformed ICMP type above 255. The TCP/UDP source port is not kept: it is
usually ephemeral, and keying on it would give each connection attempt its own
entry and flood the window. Every deny the window counts is also logged at
DEBUG on target `vreq`, with the requesting node, the deny code and the flow.

Note that unless you are on the same host, reaching the admin API requires
**policy permission** like any other service on the ZPRnet.

The admin listener speaks HTTP/1.1 only. A connection must finish its TLS
handshake within 10 s (`TLS_HANDSHAKE_TIMEOUT`, shared with the VS-API) and
send each request's headers within 30 s (`ADMIN_HEADER_READ_TIMEOUT`, which
also bounds an idle kept-alive connection), or it is closed. At most 64
admin connections are open at once (`ADMIN_MAX_CONNECTIONS`); one more is
closed at once, not queued. An `accept` error that means the listener is
broken stops the visa service, as on the VS-API.

### Building and testing

```bash
make            # build the Rust workspace and the Go dashboard
make test       # unit tests
make check      # fmt --check plus warnings as errors
make release    # tarball of vs, vs-admin, zpt into build-release/
```

The root `Makefile` drives both toolchains (`build-rs`, `build-go`), so a
Rust-only change is faster from inside the crate.

Use `zpt` to test policy evaluation without a ZPRnet: load a compiled policy,
set attributes on named actors, and evaluate. It runs as a REPL or over an
instruction file, with `-j` for JSONL output.

---

## Design decisions

Rationale carried over from the completed master plans, which were retired once
shipped. Full plan text is in git history:

- `git show a35b224:docs/plans/2026-09-14-trusted-service-interplay.md` —
  umbrella [zipline#22](https://github.com/org-zpr/zl-zipline/issues/22)
- `git show a35b224:docs/plans/2026-09-24-static-address-grants.md` — umbrella
  [zipline#95](https://github.com/org-zpr/zl-zipline/issues/95)
- `git show b817c70:docs/plans/2026-09-25-retire-authored-address-pins.md` —
  umbrella [zipline#106](https://github.com/org-zpr/zl-zipline/issues/106)
- `git show 43d56bd:docs/plans/2026-09-28-reauth-on-policy-install-plan.md` —
  umbrella [zipline#118](https://github.com/org-zpr/zl-zipline/issues/118)
- `git show 0686fd8:docs/plans/2026-11-11-zodes.md` in org-zpr/zipline —
  umbrella [zl-zipline#216](https://github.com/org-zpr/zl-zipline/issues/216)

### Trusted-service interplay (an `oidc` authenticator plus a `file` overlay)

**The compiler never prunes a trusted service that vends identity attributes.**
Such a service is a query key for every attribute store, so whether ZPL
references *its own* attributes says nothing about whether the visa service
needs it; reference-based pruning had left the OIDC provider out of the policy
entirely. Naming it in policy does not help either, because both authority keys
resolve to the default trusted service. The accepted cost: a genuinely unused
identity vendor is now woven, and the compiler logs an `info` line for each one
retained this way. Attribute overlays (`file`) are still pruned when
unreferenced — unless they vend a visa-service-interpreted attribute
(`device.zpr_addr`, `device.hostname`); see the retention rule under
*Static addresses are granted, never asserted* below
([zipline#105](https://github.com/org-zpr/zl-zipline/issues/105)).
([zipline#23](https://github.com/org-zpr/zl-zipline/issues/23))

**Attribute chaining runs on identity attributes, and needed no change.** An
OIDC arm stamps `user.sub`, `sub` is a declared identity attribute, and a `file`
store keyed on `user.sub` answers on both the connect and refresh paths. Keying
on a non-identity attribute such as `user.email` is rejected on the merits
(mutable, reusable addresses would transfer a departed user's access) and is
impossible anyway, because the lookup set is fixed before any store is queried.
([zipline#22](https://github.com/org-zpr/zl-zipline/issues/22)) The
refresh is held to the same set: every
lookup, at connect or on refresh, is keyed only on the actor's anchors (the
visa service's own attributes and credential-borne claims), never on what a
queryable store vended (zl-zipline#360).

**The authenticating service keeps `user.zpr.authority`.** A decorating store
vending any `user.*` attribute used to derive a competing authority, and the
last writer won in store order, which follows compiler emission order, not ids.
The displaced authority made the OIDC store's `vouched_here` gate answer empty,
pruning `user.sub` and with it the overlay's attributes mid-session. (The OIDC
store has since stopped being queryable, zl-zipline#322; the rule still governs
a queryable store that owns the authority.) Join
matching failed too: `JPolicy::matches` checks every value of a repeated key, so
an `authority:google` join policy was vetoed and the connection was refused as
`policyDenied`. Since the fix, `derive_user_authority` takes the existing
authority and yields `None` if it names a *different* source. The `!=` is
load-bearing: the authority's own source must still re-stamp its expiry on each
refresh. Side effect: two `file` stores with no IdP present now resolve
first-wins instead of last-wins, which is still arbitrary.
([zipline#24](https://github.com/org-zpr/zl-zipline/issues/24)–[#26](https://github.com/org-zpr/zl-zipline/issues/26))

### Static addresses are granted, never asserted

**The peer's requested `zpr.addr` is a check, not a grant.** Previously any
matched join policy committed it, so any service provider could self-assign any
address, overwriting a live actor keyed on it or colliding with the pool.
Precedence is policy pin, then trusted-service grant, then pool — and since
zipline#109 the only policy pin left is a node's `zpr_address`; for adapters
the precedence starts at the grant (see *Authored `zpr.addr` pins retired*
below). An unconfirmed
request is **scrubbed and the actor gets a pool address, rather than denied**.
That reuses the existing no-match path, and both peers already refuse a
substituted address with a clear message (the adapter's
`GrantedAddressMismatch`). A deny would look like a policy denial, which is the
worse diagnostic for what is usually a misconfiguration.
([zipline#97](https://github.com/org-zpr/zl-zipline/issues/97))

**Static addresses live outside the pools rather than being reserved in them.**
Reserving in-pool needs a take, an undo path and a release path that tells
reserved from allocated, and the adapter path had none of these. A separate
address space needs a single rejection and no bookkeeping, and nothing in the
tree pinned an in-pool address. Pool ranges stay defined only in the visa
service, so an in-pool pin is a join-time error rather than a compile-time one.
([zipline#98](https://github.com/org-zpr/zl-zipline/issues/98))

**The grant is `device.zpr_addr`: a device attribute, from any declared trusted
service.** It is a `device` attribute because nodes and headless servers have
addresses and no user, and a roaming user does not carry the adapter's address.
The name avoids the reserved `zpr.` sub-namespace, which declared services may
not return. That makes it deliverable with no compiler or schema change,
following the `device.hostname` precedent, and `zpr_` keeps it from being
confused with an operator's own `addr` field. `zpr.addr` stays the committed
address, the request and the pin. Any service may grant, not only `file`,
because the mapping is declared in the signed `.zplc`, and attributes already
decide access with ingress enforcement pinning an actor to its address
(zipline#83 added it on the dock side; since zl-zipline#234 a Zode binds only
traffic from its own addresses, `owns_address`). Choosing an address is therefore no new power; the static-range
checks apply to every source alike.
([zipline#99](https://github.com/org-zpr/zl-zipline/issues/99))

**A store vending a visa-service-interpreted attribute is retained by the
compiler.** A `file` store that vends only `device.zpr_addr` vends no identity
attributes and no ZPL-referenced attributes, so reference-based pruning used to
drop it — and the grant silently never happened (the device came up on a pool
address). The weaver now retains any trusted service whose `returns_attributes`
maps to a visa-service-interpreted attribute (`device.zpr_addr`,
`device.hostname` — `zpl::KATTR_VS_INTERPRETED` in `compiler/src/zpl.rs`,
kept in sync with the visa-service consumers), the same way it retains identity
vendors, emitting an `info` diagnostic per retention. Any trusted-service API
qualifies, because any declared service may grant. The accepted cost is that an
unused networked store vending one of these attributes is woven — the same
trade-off as identity vendors. No ZPL reference is needed to keep such a store
woven.
([zipline#105](https://github.com/org-zpr/zl-zipline/issues/105))

**The visa service's own address was missed by the plan.** Nothing could supply
`fd5a:5052::1`, and the non-evicting actor add refused the adapter's re-add over
the startup record, which broke every netns test. The fix is the `vs.zpr`
exception described under "Authenticating actors".
([zipline#102](https://github.com/org-zpr/zl-zipline/issues/102))

### Authored `zpr.addr` pins retired: adapter static addresses come only from grants

Carried over from the retired plan
(`git show b817c70:docs/plans/2026-09-25-retire-authored-address-pins.md`),
umbrella [zipline#106](https://github.com/org-zpr/zl-zipline/issues/106).
An adapter's static ZPR address has exactly one authored source: a trusted
service vending `device.zpr_addr`. The `[["zpr.addr", ...]]` provider entry in
a `.zplc` is a compile error.

**Hard compile error, not a deprecation warning.** Early-release code with no
compatibility burden, and a warning trips `--Werror` anyway. The error names
`device.zpr_addr` and the `file`-store shape, so the fix is in the message.
([zipline#109](https://github.com/org-zpr/zl-zipline/issues/109))

**Nodes keep `zpr_address`, and the visa service keeps `fd5a:5052::1`.** Both
are fixed by the network's own configuration, not granted to an endpoint. Node
addresses feed the compiler's topology planning; the visa service address is a
compile-time constant on both sides ("Constants that must stay in sync").
Neither goes through `vec_to_attributes`, so the compile error does not reach
them. ([zipline#106](https://github.com/org-zpr/zl-zipline/issues/106))

**No visa-service change and no `POLICY_MIN_COMPILER_MINOR` bump.** An old
policy carrying an authored pin is still a signed policy granting an address,
so honouring it is not a hole; bumping the floor to refuse it would buy
nothing. The pin-versus-grant precedence and conflict checks in
`authorize_connection` stay, because the node path still produces pins.
([zipline#109](https://github.com/org-zpr/zl-zipline/issues/109))

**Adapters that bring up a static TUN keep `zpr_addr` in their config.** The
request is scrubbed (no pin matches), the grant supplies the same address, and
the adapter's `GrantedAddressMismatch` check passes. Request and grant must
agree; that is the operator's contract, and the adapter already reports a
mismatch loudly.
([zipline#107](https://github.com/org-zpr/zl-zipline/issues/107))

**One store per deployment, keyed on the adapter CN.** `device.zpr.adapter.cn`
is authenticated for every bootstrap adapter. Where a deployment already has a
device-keyed `file` store, extend it rather than adding a second — dns-demo's
`machines` store was the naming *and* addressing authority until its Zode port
(zl-zipline#235) pinned each Zode's address by its `[nodes]` entry instead.
([zipline#108](https://github.com/org-zpr/zl-zipline/issues/108))

**Depends on zipline#105 and does not work around its absence.** Without the
retention rule an address-only store is pruned unless a ZPL statement
references it, and every fixture would need a throwaway reference — the trap
this work was meant to end.
([zipline#105](https://github.com/org-zpr/zl-zipline/issues/105))

### Policy-install re-authentication; bootstrap authentication does not expire

Carried over from the retired plan
(`git show 43d56bd:docs/plans/2026-09-28-reauth-on-policy-install-plan.md`),
umbrella [zipline#118](https://github.com/org-zpr/zl-zipline/issues/118).

**Bootstrap authentication does not expire; the policy install is the clock.**
Re-proving possession of a static key on a timer demonstrates nothing new, so
bootstrap `device.zpr.authority` is stamped far-future and
`zpr.vs.bootstrap.ident` follows the actor's authority expiry instead of
gating on its own (fixing the latent pin where an RSA+OIDC actor was swept at
connect + 4 h however often OIDC renewed). An earlier draft renewed RSA on a
timer with a policy lifetime knob; it was dropped because timer renewal of a
static key adds nothing, while install-driven re-auth enforces what actually
changes. ([zipline#119](https://github.com/org-zpr/zl-zipline/issues/119))

**Every install asks every connected actor to re-authenticate — no diffing.**
Diffing policy to re-auth only affected actors was rejected: one uniform rule
is easy to audit; revisit only if install-time load matters.
([zipline#123](https://github.com/org-zpr/zl-zipline/issues/123))

**Enforcement is by deadline, not by reply.** The install records `(V = new
policy generation, T = now + reauth_deadline)`; once `now > T`, any actor
whose `zpr.vinst < V` is disconnected by the housekeeper — an adapter
removed in the commit and its `revokeAuthentication` delivered until acked,
a node by disconnect. A rejection does not revoke
early: the actor stays until `T` and a retry may still succeed. With several
installs the earliest unmet deadline applies, and authenticating under the
newest generation satisfies all older ones, so a stream of installs cannot
postpone enforcement. `zpr.vinst` — stamped by `approve_connection`, which
only connect and reauthorize run — is the whole tracking state; no new
per-actor bookkeeping exists.
([zipline#123](https://github.com/org-zpr/zl-zipline/issues/123))

**Every authority is re-proved, and for an adapter the set must match
exactly.** `reauthorize` takes one blob per namespace, and for an adapter
the namespace set must equal the live actor's authorities — all-or-nothing,
so an OIDC actor whose agent cannot refresh silently is revoked at the deadline and logs in again. The SS
arm's freshness comes from the node-minted, HMAC'd challenge (at most 120 s
old) plus the VS skew check; a monotonic-timestamp rule was rejected because
only the docking node could replay, and a compromised docking node is already
SECURITY_MODEL Case 2.
([zipline#120](https://github.com/org-zpr/zl-zipline/issues/120))

**A node may change only its own `user` namespace.** The exact-set rule has
one exception, for a Zode: a node renewing its own actor may gain the `user`
namespace (login) or drop it (logout), with the device blob mandatory. Letting
a node change a docked adapter's namespaces was rejected — the node would then
decide who an adapter is. A gain on an actor whose user authority came from
trusted-service enrichment is refused: one user authority per actor.
([zl-zipline#232](https://github.com/org-zpr/zl-zipline/issues/232))

**The login nonce is minted and spent by the visa service.** On a Zode the
endpoint is its own docking node, so a nonce it mints itself would not stop a
replayed `id_token`. The nonce is bound to actor and VS-API session, single-use
(spent before its own checks and the token's, so a failed login cannot retry
it), and short-lived; the store is in memory and needs no disconnect hook. Past the per-node limit
minting is refused rather than evicting the oldest, as the vs.capnp contract
says. ([zl-zipline#232](https://github.com/org-zpr/zl-zipline/issues/232))

**One commit-time recheck, and a valid logout is not refused for an outage or
a policy change.** Each round of
review on the Zode login found another path that read a node's actor or a
policy snapshot, awaited (enrichment, persistence), and then wrote state the
read no longer justified. Rather than a check per path, every writer of a
node's own actor commits under the same lock and calls one helper just before
the write; the helper checks the session and the policy generation. A login,
renewal or node authentication under a moved generation is refused and
retried. A valid logout from the current session instead commits a reduced
actor, because refusing it would leave the user's login in place; a stale
handle's logout is still refused by the session check. Policy publication takes the same lock, so
an install can never land between a commit's recheck and its write.
([visaservice#63](https://github.com/org-zpr/zl-zpr-visaservice/pull/63),
[zl-zipline#232](https://github.com/org-zpr/zl-zipline/issues/232))

**No network work under the node commit lock.** `reauthorize` first held the
lock from loading the node's actor to its write, so an install waited behind
an in-flight login or logout, including its OIDC validation and its fetch from
a possibly slow, networked attribute service. Now it prepares without the lock,
as the node `authenticate` persist and the attribute refresh already did, and
takes it only for local steps: loading the actor (whose attributes and
identity keys are stored separately, so an unlocked read could see a write
half done), and the recheck and the write. With the lock gone during
preparation, session and generation no longer suffice: a logout could commit
between a renewal's load and its write, and the renewal would put the user
back. So the recheck also requires the stored actor to equal the loaded one.
If it does not, a login or renewal is refused and retried, and a logout
reduces the actor now stored, which can only remove privilege, and drops the
removed login's session anchors with its claims.
A login or renewal whose policy re-run fails after an install landed is
refused the same way, since the failure may be the superseded policy's (a
trusted service the install replaced). A retry costs the node one more round
trip; a lost race costs nothing else.
A Zode answering a policy install's `requestAuthentication` with a silent
renewal retries a `temporarilyUnavailable` refusal a bounded number of times,
while the same login is current, before it falls back to re-authenticating
the node, which would drop the user.

A refresh of the node's attributes -- run by any visa request from the
Zode -- that commits a change while a renewal prepares makes the renewal's
recheck refuse it, again on every retry. (Until zl-zipline#322 the renewal's
own OIDC validation moved the provider's revision, so the refresh always had
such a change.) So a visa request's refresh of a node gives way to a login or
renewal of the node's own actor in progress (a logout commits no OIDC claims):
`PolicyMgr::self_renewals` marks the node, under the node session the
request was made from, from the request's load until it returns or is
cancelled. At most one is marked per node session: a node's overlapping
OIDC renewals are serialized, a second one refused with a retry before its
blobs are validated. A renewal made under a session since replaced (a
reconnect) can no longer commit, so it holds up neither the refresh nor the
new session's renewals. A refresh that finds the node's current session
marked under the lock writes nothing and is `AttributesIndeterminate`
(that visa request is denied; the visa service does not retry it), as
before #247, when the refresh waited for the renewal's lock and was then
discarded. The reconciler's
refreshes (the revocation sweep, the policy pass) do not give way: they wait
for the lock like any commit, so a node's renewals can never defer them, and
a renewal that then finds its actor changed is refused and retried. The
full-actor recheck stays as the backstop.

Rejected: a bounded wait in the install (its latency would still depend on
the attribute service, up to the bound), and splitting the lock into a short
commit lock and a per-actor guard held across the fetch (one more lock to
keep in order with the topology lock, for what the unchanged-actor recheck
already gives). The renewal mark is not that guard: it is not a lock, nothing
waits on it, policy publication and the reconciler never read it; only a
visa request's refresh of the node consults it, and gives way.
([zl-zipline#247](https://github.com/org-zpr/zl-zipline/issues/247))

*History.* The node commit lock, the commit-time recheck and the renewal
mark (`SelfRenewals`) are gone since the control journal
(org-zpr/zl-zipline#354). A reauthorize is an operation on the journal's
applier: it prepares before the queue, network work included, and its plan
checks the stored actor and the policy against those it was prepared from.
The visa path no longer refreshes attributes, so there is nothing for a
renewal to give way to. The promise stands: no network work holds up an
install, and a stale preparation is never written
(`docs/VS_CONTROL_JOURNAL.md`, "A reauthorize judges its own actor's visas
in its commit").

**Login and logout re-check every live visa.** Dropping the user namespace
must revoke visas that needed it (unless device-keyed re-enrichment restores
an equivalent attribute), and gaining it can trip a `never allow`. The
login or logout records a revocation obligation before its write, and the
reconciler re-checks every live visa (#289, below). This costs one full sweep per login or logout; a
per-actor sweep was not built because logins are rare. A renewal that keeps
the login sweeps only when it loses an attribute value (#265, below); one
that only gains claims runs no sweep.
([zl-zipline#232](https://github.com/org-zpr/zl-zipline/issues/232))

*History.* Since the control journal, a login, renewal or logout judges
only its own actor's visas, in its own commit, with no obligation and no
sweep of every visa; a renewal that can revoke nothing raises no mark
(`docs/VS_CONTROL_JOURNAL.md`, same entry).

**A node re-authenticates in place.** It re-runs
`connect(Reconnect)`/`challenge`/`authenticate` on its existing `vs_service`
capability and swaps the handle only on success — no TCP restart, and visas,
docked adapters and router links are undisturbed.
([zipline#121](https://github.com/org-zpr/zl-zipline/issues/121))

**Node culling at visa-service startup is by last-seen age.** `refresh_state`
culled nodes by authentication expiry, which with non-expiring bootstrap auth
would keep dead nodes forever; it now culls nodes not seen for the 4-hour
default lifetime, preserving the old behavior.
([zipline#119](https://github.com/org-zpr/zl-zipline/issues/119))

**No compatibility shims.** An old node answers `requestAuthentication` with
capnp "unimplemented" and an old adapter answers the renewal request without
SS; both are revoked at the deadline and reconnect fresh — acceptable under
the early-release rule, and the dependency-graph ordering kept the tree from
ever doing it to itself.
([zipline#118](https://github.com/org-zpr/zl-zipline/issues/118))

**Findings worth keeping.** `libeval`'s `NEVER_EXPIRES` carries an extra `60`
factor (~6000 years); harmless. `default`'s `cert_path` is written to policy
but never read by the visa service.
([zipline#118](https://github.com/org-zpr/zl-zipline/issues/118))

### Outbound VSS connections bind `vs_addr`

From the Zodes epic ([zl-zipline#216](https://github.com/org-zpr/zl-zipline/issues/216)),
[zl-zipline#228](https://github.com/org-zpr/zl-zipline/issues/228).

**Bind the source address, not `preferred_lft 0`.** With the relay's address
and `vs.zpr` on one TUN, RFC 6724 source selection has nothing that prefers
`vs.zpr`, and a connection from the relay's address has no visa. The
alternative was to mark the relay's own address not-for-automatic-selection
(Linux `preferred_lft 0`). Binding wins because it works on any platform and
does not depend on how a separate process (`ph`) configures the TUN.
`vs_addr` is local whenever the visa service is serving: VSS connections
exist only once a node has connected over VS-API, and the VS-API listener binds
`vs_addr`. If that bind fails, the listener task ends while the process keeps
running (see "Configuration" above), and with no VS-API there are no VSS
connections to bind. The fix is on the visa service side because the node's
VSS listener did not check the peer address then; since
[zl-zipline#259](https://github.com/org-zpr/zl-zipline/issues/259) it accepts
only `vs.zpr`, so the bind is also what lets the dial through.
([zl-zipline#228](https://github.com/org-zpr/zl-zipline/issues/228))

**Attribute-store clients stay unbound** (operator decision on the plan). No
attribute service is reached over the ZPRnet today, and binding a ZPR address
would break a store at a substrate URL. Bind them only when one is on-net, and
only for ZPR-address URLs.
([zl-zipline#228](https://github.com/org-zpr/zl-zipline/issues/228))

**A JWKS fetch binds `vs_addr` only when it goes through the proxy.** The
`jwks_proxy_service` proxy is on the ZPRnet by construction (the visa service
resolves it to an actor's ZPR address), so that leg has the same
source-selection problem VSS had on a relay Zode, and binding fixes it. No
address-range check is needed. A direct fetch goes to a substrate URL and stays
unbound, like the attribute-store clients. Review of the #228 docs found the
gap.
([zl-zipline#240](https://github.com/org-zpr/zl-zipline/issues/240))

### Bootstrap visas, on demand

A Zode that has not connected reaches VSAPI on bootstrap visas the visa service
mints from the policy-declared peering (`vs/src/visa_bootstrap.rs`; ROUTING.md,
"Bootstrap routing"). Since [#252](https://github.com/org-zpr/zl-zipline/issues/252)
they are minted only when the relay asks, with `requestBootstrapVisas`, as the
joiner's initial link comes up (ZODE_LINKS.md J2, J3). Topology carries none
(`Link.visas` is gone), and nothing is minted ahead of time or from a joiner's
traffic: a VSAPI packet about a peer with no actor is evaluated like any other
and denied. The rules:

- **Only the relay may ask**, the node the visa service docks on, and only for
  a peer its topology names by `peerCn`. The joiner's address is the one that
  topology gives the CN, never anything the joiner claims. A non-relay
  neighbour of an unconnected node never gets bootstrap visas, so an endpoint
  never relays a joiner's traffic.
- **Only the joiner's VS-API flow**, one visa per direction, with a 5-minute
  lifetime (`BOOTSTRAP_VISA_LIFETIME`, operator decision, 2026-11-13) and no session keys, even
  if the joiner's A2A key is still stored from an earlier join: it may have
  restarted with a new one. The path is stitched from the peering,
  `[joiner, relay]`, not routed. Each visa is recorded installed on both Zodes
  at once, so ingress-last delivery never holds the relay's copy back.
- **Every request is a join** (J6) and mints new visas, with no dedup. It first
  ends the joiner's previous join (`journal::bootstrap`, one control operation): every visa between the
  joiner and the visa service is revoked (bootstrap pairs, VS-API pairs, VSS
  visas on any port).
- **The rejoin rule.** If the joiner still has a live VS-API session, the
  relay's request is the proof that it is gone, because a peer has one link at
  a time (ZODE_LINKS.md rule 5). The visa service ends that session: a new
  session id is stamped, so the old handles fail, and its VSS worker is
  stopped. Its link-state reports are forgotten, so its links are down until it
  reports again, and the visas crossing a link that went down are revoked.
  Every other visa installed on the joiner is marked not installed, so a
  `reconnect` gets it pushed again. The node actor stays, so
  `reconnect` still works (operator decision, 2026-11-13).
- **A rejoin defeats a pending departure check.** The new session that the
  rejoin stamps is what keeps a Zode that comes back within
  `ZODE_DEPARTURE_GRACE` (#284): the departure check removes only the session
  it was scheduled for. A joiner the visa service already removed has no
  actor (`has_session` is false), so its request simply mints the hand-off.
  Its `reconnect` is then answered `outOfSync` and it connects as `reset`
  (ZODE_LINKS.md J10).

The checks, the teardown and the mint run as one operation on the control
journal's applier (`journal::bootstrap`), so they are atomic against
connect, disconnect, core-visa issuance and policy installs
(`docs/VS_CONTROL_JOURNAL.md`, "The bootstrap request is one operation").
Its apply forgets the joiner's VSS registration and stops the old worker
without waiting on it (`NodeTopologies::forget`). `peerCn` itself comes from the peer's node join
policy (`Policy::node_cn_for_addr`). A peer whose address has no CN in policy —
no node join policy pins that address together with a `device.zpr.adapter.cn`,
or two pin it with different CNs — is left out of the topology, so a request
for it is `notFound`.
([#221](https://github.com/org-zpr/zl-zipline/issues/221),
[#252](https://github.com/org-zpr/zl-zipline/issues/252))

**A sweep rechecks a bootstrap visa against its peering, not its route**
(operator decision, 2026-11-13). A policy or attribute sweep asks what the mint asked: the visa's
holder is still the relay, and the relay's topology still names the joiner by
the CN policy gives the joiner's address. It does not route the visa. A rejoin
forgets the joiner's link reports, so a routed recheck in that window would
revoke the very pair the rejoin needs. A policy that drops the peering or the
joiner's CN revokes the pair. Known limit: the visa does not record its CN, so
a policy that only renames the joiner keeps the pair for at most its 5 minutes.

**A node's core visas carry no session keys** (operator decision, 2026-11-13). Every visa between
the visa service and a node actor, in either direction, is minted with an empty
`KeySet` (`VisaMgr::session_key_for`). The bootstrap visas cannot carry keys,
because the joiner has not authenticated and so has no A2A key registered, and
a Zode refuses to rebind a live stream onto a visa whose keys differ (J11). So
the J5a, J5b and J9 visas that supersede them carry none either; otherwise a
joiner would rejoin every 5 minutes. Visas between two nodes keep their keys.
That traffic is protected by the VS-API and VSS TLS alone, and that TLS does
not authenticate either end, by decision while the visa service runs on the
relay and the relay is the only transit node (SECURITY_MODEL.md, "Design
decisions"; [#335](https://github.com/org-zpr/zl-zipline/issues/335)).

### The relay hosts the visa service, with no adapter

From the Zodes epic ([zl-zipline#216](https://github.com/org-zpr/zl-zipline/issues/216)),
[zl-zipline#229](https://github.com/org-zpr/zl-zipline/issues/229).

**No visa-service change.** The visa service runs beside the relay's `ph zode`
on the relay's TUN, and `vs.zpr` is a local actor of the relay (ZODE_LINKS.md,
"The relay hosts the visa service (#229)"). It authenticates itself at startup
(`self_authorize`). With no adapter, the `vs.zpr` actor's docking node is the
first node to authenticate (`hack_set_vs_docking_node`,
zpr-visaservice#195). That is always the relay: a joiner can authenticate only
over bootstrap visas the relay requested, and `is_relay` needs the docking node
to be set. The relay's held-back `ConnectRequest` for the adapter
(`deferred_vs_connect`) was a second registration of `vs.zpr`; without an
adapter there is none, and nothing in the visa service depended on it.

**Since zl-zipline#234 this is the only layout.** Every Zode is either a relay
or dials one over its initial link, and a relay or Zode refuses any first
handshake that is not a Zode handshake, so no visa-service adapter can dock
anywhere. Before #234 a node that was not a relay could still dock the visa
service's adapter (the `one-node-*` netns tests); that layout and those
tests are gone.

([zl-zipline#229](https://github.com/org-zpr/zl-zipline/issues/229))

### A policy pass never waits on a node's VSS

The policy pass runs on the single event-queue worker, so anything it waits on
delays the next policy install. Until #252 it waited for each node's
`setTopology`, `setServices` and `requestAuthentication`. A policy that removes
a joiner's link to the relay cuts the joiner off, and each call to it then
waited out the 10 s RPC timeout: the next install, even one restoring the link,
was applied 21–50 s later, or in some runs not for minutes. #252 made this
reachable, because a joiner now has a VSS connection. The invariant now (operator
decision, 2026-11-13; `vs/src/event_mgr.rs`):

- **Each node's pushes run in a detached task of their own**, in order:
  topology, then the services list, then (once the obligation is recorded) the
  re-authentication request. A slow or unreachable node delays only its own
  pushes. Overlapping passes are harmless: a `setTopology` or `setServices`
  command makes the worker re-send the current state at its next heartbeat.
- **No push to a node the pass cut off.** A node at the end of a link the pass
  took down, with no route left from the node the visa service docks on
  (`nodes_cut_off`), gets nothing; its VSS worker is stopped. It finds its
  session broken and rejoins (ZODE_LINKS.md J10).
- **Stopping a VSS worker never waits on it**
  (`ConnectionControl::stop_vss_worker` queues the stop from a detached task),
  for the policy pass, a disconnect and a rejoin's teardown alike. No lock is
  held across a VSS call.

*History.* The policy pass, `event_mgr`'s pushes and
`ConnectionControl::stop_vss_worker` are gone since the control journal
(org-zpr/zl-zipline#354); the promise is kept. A policy install is one
operation on the journal's applier: its apply forgets the registration of
every node the new links cut off and stops its worker without waiting
(`journal::install::nodes_cut_off`, `NodeTopologies::forget`) before the new
policy is published, and records what each other node should hold and
nudges its VSS worker (`push_policy_to_nodes`). The worker builds every
push from current state when it sends and sends until acked, so a slow node
delays only its own worker (`docs/VS_CONTROL_JOURNAL.md`, "A push is built
when it is sent", "One delivery record per node").

### A by-ID fetch returns the node's pending copy

[#262](https://github.com/org-zpr/zl-zipline/issues/262): a joining or
restarted Zode refused its first `Stream ID Request`s for a few seconds. The
cause was not ingress-last delivery, which holds back only an ingress copy. For
every on-demand visa the requester is the ingress: it gets its copy in the
reply and starts traffic at once, while every other hop gets its copy by a
background VSS push. A Zode whose VSS connection is not up yet (it starts
`VSS_START_DELAY` after registration, and a restart starts a new one) is asked
for a stream before that push can reach it. It fetches the visa by ID, and
`visaRequestById` returned only copies already recorded `Installed`, so the
answer was empty and the Zode refused the request. The schema already said
that an empty answer means the visa does not exist for that node; only the
filter disagreed. The decisions (operator, 2026-11-13):

- **The fetch returns every copy the push would deliver now, or already has**
  (`VisaMgr::visas_for_node_by_ids`): the node's own copy, still grantable,
  under the same ingress-last rule as the push. It does not widen what a node
  can learn, and the ordering guarantee holds: a `PendingInstall` ingress copy
  is fetchable only once every other hop has acked, exactly as the push
  delivers it. An `Installed` copy has already been delivered, so it is
  returned whatever the other hops' state. A quarantined copy, even an
  `Installed` one, is no longer returned.
- **The fetch is read-only.** It does not mark the copy `Installed`. The
  VSS push stays the only acknowledged delivery, so ingress-last waits on real
  acks. The cost is one redundant push per fetched copy, a no-op on the node
  (`insert_visa` of a held ID).
- **Rejected:** answering "pending" and having core retry (b), which needs a
  schema round and a core retry loop and adds latency to wait for a copy the
  visa service already has; and core treating the refusal as retryable (c),
  which masks the bug and adds a retry path to the security-critical bind.
- **Not done:** in a restart, a `Stream ID Request` that reaches the Zode
  before its new VS-API session is up still fails, because there is no
  session to fetch over. It was not seen in the logs or the acceptance runs.

### A departed Zode is removed after a grace (#284)

From the Zodes epic,
[zl-zipline#284](https://github.com/org-zpr/zl-zipline/issues/284),
org-zpr/zl-zpr-visaservice#72 and org-zpr/zl-zpr-core#138. Before #284
nothing removed a Zode's actor when the Zode went away: a link-down report
only revoked the visas over that link. So a crashed Zode, and the services
it provided, stayed registered for good, and CoreDNS kept resolving them.
The decisions (operator, 2026-11-19):

- **The visa service removes any Zode except the relay once every link of it
  has been down for `ZODE_DEPARTURE_GRACE` (10 s)** (`vs/src/config.rs`).
  This covers transit Zodes too, since "no link up" is the same evidence for
  them. The grace starts when a link report leaves the Zode with no up link.
  The check is scheduled from `reportLinkStates`, for both ends of a link that
  went down and for a peer that the reporter newly reports `down`
  (`schedule_departure_check`).
- **The removal is exact without history.** After the grace,
  `remove_if_departed` queues the removal, naming the check and the session
  it was scheduled for. The control journal's applier removes the Zode only
  if its check is still pending, its `zpr.session` is the one recorded when
  the check was scheduled, and no link of it is up. All three checks are in
  the removal's plan, so they are atomic against `requestBootstrapVisas`,
  `connect`, `notify_disconnect` and policy installs. A link coming up (a
  report or an install) cancels the pending check. Checks are coalesced per session, and a further loss does
  not extend the grace.
- **The removal is the ordinary disconnect**, queued on the control journal
  with `DisconnectReason::Timeout`, naming the session and asking to keep the
  node if a link is up. It removes the actor record (and so its services),
  the router node, the VSS worker, the visas of the node and its actor, and
  the managed address, in one commit. No removal code is new.
- **A graceful stop deregisters at once.** ph sends `notify_disconnect` with
  reason `NodeShutdown` before it tears its links down. It waits at most 2 s,
  and failure is ignored. There is one deregistration path.
- **Why 10 s:** a crash is detected in about 9-12 s, and DNS caches for up to
  30 s, so a crashed service stops resolving within about 52 s. A grace that
  is too short costs only a rejoin as `reset`, which drops what any node
  `authenticate` drops.
- **Known limits.** These are accepted, and the operator declined to fix the first
  and third (2026-11-19):
  - an actor-store error while scheduling or checking drops that check;
  - a Zode that leaves while the visa service is down is never removed, since
    a restart schedules no checks;
  - links lost without a report start no check (a rejoin's teardown, a
    policy change).
- **Rejected:** removal when the VSS worker gives up on pings, which is a
  second, later trigger that cannot see rejoins; and a periodic sweep with
  timestamps.

ZODE_LINKS.md rule 11b and "Zode departure (#284)" have the detail and the
tests.

### A lost attribute re-checks the live visas (#265)

From the Zodes epic,
[zl-zipline#265](https://github.com/org-zpr/zl-zipline/issues/265). Before
it, only a namespace change (a node's login or logout) re-checked live visas.
A session replacement, which persists a fresh device-only node actor and so
drops a logged-in user's login, and a renewal that kept the login but carried
fewer claims, ran no re-check: visas granted on the lost attributes stayed
valid until they expired. The decisions (operator, 2026-11-20, approach A):

- **One check, at both writers of a node's actor.** `attributes_dropped(old,
  new)` (`vs/src/connection_control.rs`) is true when an attribute that does
  not survive a logout lost a value: anything the visa service did not stamp
  itself, and everything in `user.`, that is missing from the new actor or has
  a value the new one lacks. The VS-stamped `zpr.*` attributes are ignored,
  because `zpr.session` changes on every authentication; comparing them would
  sweep on every reconnect. Gains are ignored. A node's join
  (`journal::join`) reads the stored actor under the node commit lock and,
  when the check is true, records a revocation obligation naming the node
  before its commit;
  `reauthorize_actor` records one when the namespace changed or the check is
  true.
- **It reuses the full visa sweep** of a reconciler pass rather than a
  per-actor sweep. It runs only on a real loss, so a reconnect that loses
  nothing costs nothing.
- **A failed write still revokes.** The obligation is recorded before any
  write, because an actor update commits the attributes before its other
  writes: a reconnect whose write fails part way may already have dropped the
  login. A Reset whose replacing write fails after deleting the old actor
  (a Reset of a stored actor records an obligation even without a drop),
  and an `authenticate` undo that removes the node it just committed, leave
  an obligation naming an actor that no longer exists; the reconciler revokes
  every visa of that actor, because the sweep skips visas whose endpoint no
  longer resolves.
- **Known ceiling.** Gains are not re-checked (a `never allow` on a newly
  gained claim waits for the next policy or attribute event). How the
  revocation itself is made durable is "Revocation obligations are durable
  (#289)", below.
- **Changed by the control journal** (zl-zipline#357). The check stays and
  decides whether an operation may revoke, so whether it raises the
  in-progress mark. The obligation and the full sweep are gone: a join
  (`journal::join`) or a reauthorize that drops an attribute judges the
  actor's live visas in its own commit and revokes those the new actor no
  longer allows, in one transaction: one the store refuses changes nothing,
  and one that may have landed in part stops the applier until a restart,
  so neither needs a repair. A refresh result that drops a value
  does the same (`docs/VS_CONTROL_JOURNAL.md`, "A join revokes what the
  attributes it drops allowed, in its commit", "Refresh results and
  deadlines are operations").

### A policy install recalculates a node's services (#273)

From the Zodes epic,
[zl-zipline#273](https://github.com/org-zpr/zl-zipline/issues/273), shipped by
[zl-zpr-visaservice#76](https://github.com/org-zpr/zl-zpr-visaservice/pull/76);
visa-service builds before it still disconnect the Zode. A node's
services (`zpr.services`) are stored when it connects. Before #273 they were
recomputed only by an attribute refresh that changed the node's attributes,
so after `DELETE /api/v1/services/<name>` the Zode hosting `<name>` still
offered it, the new policy no longer granted it, and the policy pass
disconnected the Zode ("connected node … is no longer approved by policy").
It rejoined about 9 s later. No order of policy pushes avoids this: the final
policy no longer grants the service either. The decisions:

- **The install recomputes each connected node's services from the new
  policy before judging it** (`restamp_services` in
  `vs/src/actor_attributes.rs`, called from the install's plan in
  `vs/src/journal/install.rs`; until the control journal, the policy pass
  did it under its locks). It writes the node back in the install's commit
  only if its services changed. The write frees the `service:<name>` entries
  the node stopped providing.
- **It adds as well as removes.** The pass applies the new policy's join
  rules for the node's fixed role (`Policy::join_services_for_role`) to its
  stored claims, as connecting would. A re-authentication that renews the
  claims (an OIDC token that stops asserting an attribute) can still change
  the set afterwards.
- **The disconnect protected nothing.** Every install already obliges every
  node to re-authenticate (see "Policy-install re-authentication"), which
  recomputes its services, and the pass's visa sweep revokes the visas to the
  deleted service. A disconnect only cost the Zode about 9 s plus its DNS.
- **Every pass re-checks every live visa.** A visa requested between the
  install and the pass is judged on the node's previous services but carries
  the new generation, so a sweep gated on the policy generation would skip
  it. The policy step therefore runs inside a reconciler pass, whose one
  sweep re-checks every live visa whatever its generation, every time, not
  only when the step changed a node's services: a pass that failed after
  recalculating them leaves nothing changed for its retry to notice. A pass
  superseded by a newer install defers to that install's pass. The sweep
  revokes idempotently and only while the policy it judged against is still
  current. A revoke is final (`PendingRevoke`), so a newer policy cannot
  cancel it; that is accepted as fail-closed (the endpoint re-requests its
  visa). The generation-gated policy sweep and its per-visa verdicts
  (`checked_vinst`, `revoke_vinst`) were removed by #289.
- **No residual window.** A request that read its actors before the
  recalculation and stores its visa after the sweep listed the visas is caught
  by the request's commit check
  ([zl-zipline#248](https://github.com/org-zpr/zl-zipline/issues/248), below).
  A failed pass is retried (#289, below).
- **Fail-closed.** If recomputing a node's services fails, the node is judged
  on its stored services: at worst it is disconnected, never kept with more
  than the policy grants. A node whose attribute refresh failed in the same
  pass is not recomputed either: its claims are indeterminate, and a policy
  condition a missing key satisfies must not grant it a service. A node no
  join policy matches still gets no services and is still disconnected.
- **Changed by the control journal** (zl-zipline#358). The pass, its sweep
  and the reconciler are gone: an install is one operation whose commit
  writes each node's services under the candidate and the revoke record of
  every live visa the candidate no longer allows, under a mark over every
  visa, so the "every pass re-checks every live visa" and "no residual
  window" rules are met by the commit itself. A node whose attributes are
  unknown keeps the services it holds, and the refresh that follows decides
  it (`docs/VS_CONTROL_JOURNAL.md`, "A policy install is one operation").

### Revocation obligations are durable (#289)

*History.* The obligations, the reconciler, its barrier and the revocation
ledger described here are gone since the control journal
(org-zpr/zl-zipline#354): every operation that can make visas unacceptable
writes their revoke records in its own commit, so the revocation is as
durable as its cause, and the generation survives as the journal's
in-progress mark (`docs/VS_CONTROL_JOURNAL.md`, "Keeping the two paths
consistent"). The promise, that a write which invalidates visas returns and
the visas are revoked after it, stands. The rest of this entry records the
design that ran before.

From the Zodes epic,
[zl-zipline#289](https://github.com/org-zpr/zl-zipline/issues/289), shipped by
[zl-zpr-visaservice#79](https://github.com/org-zpr/zl-zpr-visaservice/pull/79).
Before it, every state write that can make live visas unacceptable was
followed by its own in-memory, best-effort sweep: a logout or session
replacement swept from the RPC handler with a bounded retry, a policy install
and a trusted-service change queued an event. A cancelled RPC, a full event
queue, a failed policy pass or a visa-service crash between the write and its
sweep lost the revocation, and the visas lived until they expired. The
decisions (operator, 2026-11-20):

- **One invariant.** A write that can make live visas unacceptable records a
  revocation obligation durably before it writes, and one reconciler
  satisfies it: it runs the sweep and deletes the obligation only once the
  pass completed with no failure. No RPC handler sweeps by itself, and none
  waits for the sweep: the RPC returns, and revocation follows on the event
  worker.
- **The writers.** A policy install (`PolicyMgr`, before its commit, under
  the node commit lock), a node's join (`journal::join`) when the new actor drops
  attributes or a `Reset` replaces a stored actor (its replacing write deletes
  the stored actor first, so a failed one leaves the node's visas with no actor
  to judge them by; this costs a Reset of a known node one sweep),
  `reauthorize_actor` on a login, logout or lossy renewal, both
  trusted-service admin endpoints (the flush and the `changed` notify),
  and every disconnect (#290, below). A failed record fails the write (fail
  closed): nothing would revoke what it invalidates; a join it fails is
  refused. The disconnect is the exception: it logs and removes the actor
  anyway, because keeping a rejected actor is worse.
- **The store.** Valkey counter `revoke:seq` and hash `revoke:pending`
  (`vs/src/db/revocation.rs`), field = sequence number, value =
  `{kind: policy | attributes, actors: [...], vinst}`, where `vinst`, the
  vinst the install assigned, is present exactly on a policy record (#290;
  a record that breaks that is dropped as unparseable, with no migration: a
  policy record a #289 build left pending is dropped on upgrade, so let a
  pending policy pass finish before upgrading). Records are
  immutable, so the reconciler deletes exactly the fields it read.
- **One reconciler, no new timer.** `VsEvent::Reconcile` replaces
  `PolicyUpdated` and `TrustedServiceChange`. A writer kicks it after its
  write (a non-blocking `try_send`; a full queue is harmless), the auth-expiry
  sweeper's loop kicks it every `MIN_VISA_LIFETIME` (30 s), and startup kicks
  it, so obligations a crash left behind run then, including a policy pass a
  crash cut short. `reconcile_obligations` (`vs/src/event_mgr.rs`) lists the
  pending obligations, then: (0) the policy catch-up (#290, below), which
  drops a policy obligation whose write never landed; (1) if any remaining
  one is a policy install, the policy pass against the current policy; (2) the attribute refresh of the actors behind
  live visas and the sweep of every live visa; (3) the revocation of every
  visa of an actor an obligation names that no longer exists (the sweep skips
  unresolved actors). A failed refresh, re-check or revoke write, a revoke
  only quarantined in memory, or a policy generation that moved leaves the
  work pending. If the policy step completed but a later one did not, the
  listed obligations are replaced by one attribute obligation, so a retry
  does not re-push the policy. A policy step that does run again (its pass
  failed later, or its obligation could not be deleted) keeps the
  generation's first re-authentication deadline (`ReauthRepo::add_obligation`
  writes only if none is recorded), so retries cannot postpone enforcement.
- **The barrier.** A writer holds the read side of a lock
  (`RevocationLedger::begin` returns the guard) from recording its obligation
  until its write has committed or failed. A pass takes the write side only to
  list the obligations, then releases it before it sweeps. Under it, the pass
  first waits for actor writes in flight, whose cancelled callers dropped
  their guards early, and re-commits the actor keys a lost reply left unsure;
  if that repair fails the pass fails and every obligation stays pending
  (zl-zipline#327). So every listed
  obligation's write has landed, and a pass never deletes an obligation whose
  write lands after it read the state. The guard is the innermost of the visa
  service's coordination locks: taken after the topology operation lock and
  the node commit lock, with no other lock, bounded-queue await or second
  guard while it is held (tokio's `RwLock` is fair, so that would deadlock
  with a waiting pass).
- **The generation.** `RevocationLedger::generation()` is a SeqCst
  `u64` sequence lock over passes. A pass that lists at least one obligation
  bumps it to odd under the write side at its start -- after every write
  recorded before it has committed, and before the pass reads any state --
  and back to even when it ends (its `Pass` guard drops, on every exit path).
  A visa request that reads it before it reads its actors and policy, and
  finds it even then and unchanged after it stores its visa
  (`RevocationLedger::no_pass_overlapped`), knows no pass overlapped it. The
  commit check of
  [zl-zipline#248](https://github.com/org-zpr/zl-zipline/issues/248) reads it
  (below).
- **Changed by the control journal** (zl-zipline#356). The generation is now the journal's
  in-progress mark (`journal::mark::InvalidationMark`), a sequence lock with
  a scope: a pass that lists an obligation sets it for every visa, and a
  journal operation for the actors it can invalidate. A disconnect is no
  longer a writer: it runs on the journal's applier and writes its
  revocations in its own commit (#290, below).
- **Not done.** The sweep is still a full sweep of every live visa per pass
  (a `ponytail:` note marks it). The link-down quarantine stays in memory; a
  restart re-derives link state.
- **Gone with the control journal** (zl-zipline#360). The ledger, its
  obligations, its barrier and the reconciler are deleted: every operation
  that invalidates visas revokes them in its own commit, a trusted-service
  change is an operation with a deadline, and the in-progress mark has the
  journal's applier as its only writer.

### A disconnect's revocation is durable; a policy obligation waits for its policy (#290)

*History.* Since the control journal (org-zpr/zl-zipline#354) a disconnect
and a policy install are each one operation that writes its revocations in
its own commit; no obligation is recorded, and nothing catches up with the
store after an install (see the "Changed by the control journal" bullet
below, and `docs/VS_CONTROL_JOURNAL.md`, "A policy install is one
operation").

From the Zodes epic,
[zl-zipline#290](https://github.com/org-zpr/zl-zipline/issues/290), shipped by
[zl-zpr-visaservice#80](https://github.com/org-zpr/zl-zpr-visaservice/pull/80).
Two holes in #289's invariant, both older than it. A disconnect revoked the
departed actor's visas inline, and a revoke whose write failed was only
quarantined in memory: a restart lost it, and no sweep could judge the visas
of an actor that was gone. And a policy install whose write landed in the
store but never returned (a lost reply, a cancelled admin request) never
published the policy, so the next pass ran the policy step under the old one
and deleted the obligation; a restart then loaded the new policy with
nothing left to run its pass. The decisions (operator, 2026-11-23):

- **Changed by the control journal** (zl-zipline#356): the first bullet and the last are
  replaced. A disconnect runs on the journal's applier
  (`journal/disconnect.rs`): one transaction removes the actor, the adapters
  docked at a node, the node record and its router edges, and writes the
  revocation of every visa of the removed actors (the departed node's own
  copies are dropped, a visa left with no copy is deleted). Memory follows
  only once that commit has landed, and a store failure makes the applier
  wait rather than tear down part of it. No obligation is recorded and no
  inline revoke can be lost. A disconnect names the session it ends, so it
  cannot remove a later session at a recycled address. The text below
  describes the code before it.
- **Every disconnect records an obligation.** `teardown_actor`, which every
  disconnect path goes through (the admin endpoint, the denylist and
  re-authentication sweeps, the `reauthorize` undo, the policy pass, the
  Zode departure check), records an attribute obligation naming the actor
  under the node commit lock, before it removes the actor record, and holds
  the guard across that removal only, so a pass that lists the obligation
  finds the actor gone. It kicks the reconciler once the teardown is done.
  The inline revoke stays as the fast path; the reconciler's vanished-actor
  step makes a failed one durable, keeping the obligation until every revoke
  is persisted. That needs the actor record to be gone: if its removal
  failed too (logged), the pass finds the actor and sweeps its visas
  instead. No caller holds a guard of its own when it disconnects. A failed
  record is logged and the teardown goes ahead with its inline revoke, best
  effort (a failed node-record removal returns before it runs); a revoke
  that does not land is retried only from the in-memory quarantine, if at
  all, and past a restart waits for the visa's expiry.
- **Bootstrap visas are not the vanished actor's** (so "every visa of a
  vanished actor" above excludes them, old or new). A departed node can
  rejoin before the pass runs, and its bootstrap visas are minted from the
  relay's peering before it has an actor. The vanished-actor step leaves
  them alone; the sweep re-checks them against the peering.
- **A policy obligation completes only once its vinst is published.** The
  reconciler first compares the highest vinst a listed policy obligation
  names with the published one. If the published one is below it, it
  re-reads the store under the install lock (`catch_up_with_store`): a stored
  vinst above the published one is a write that landed unpublished, and it
  is published there, through the install's own commit tail; otherwise the
  write never landed, and the obligations above the published vinst are
  dropped without a policy pass, so no re-authentication deadline moves. The
  policy pass then runs once, against the current policy, for every landed
  obligation it listed: an install superseded before its pass is covered by
  the later one's. A
  read or build error keeps every listed obligation pending. Startup needs
  nothing new: it publishes the stored policy, and the same rule runs the
  pass or drops the obligation. A failed install kicks the reconciler too,
  so a lost reply converges at once; a cancelled request converges at the
  next sweeper tick.
- **The policy write is one transaction.** "Stored vinst below the
  obligation's" means "never landed" only if the container, `phash` and
  `vinst` land together. The redis backend's `atomic_pipeline` now sends its
  ops as one MULTI/EXEC transaction; before, it sent plain pipelined
  commands, although every caller assumed atomicity.
- **Not done.** A failed revoke of a visa that only passed through
  the departed node is logged, as the link-down quarantine is. The node
  teardown's revocation of adapters docked through the node is not made
  durable: since #234 no adapter docks on a Zode. If an actor holds the
  departed actor's address again before the next pass (a new actor from the
  pool, or the same node at its pinned address), the pass sweeps the old
  visas against it instead of revoking them all; a `ponytail:` note at the
  address release names the upgrade (the departed session's visa IDs in the
  obligation).

### A grant is atomic against revocation; the visa service keeps the revoke record (#248)

From the Zodes epic,
[zl-zipline#248](https://github.com/org-zpr/zl-zipline/issues/248). A visa
could be granted after it, or the state behind it, was revoked, and then stayed
in force until it expired. There were three windows: the VS-API handlers
checked a visa, wrote it into the reply and only then marked it installed, so a
revoke landing in between was ignored; a request that read its actors and
policy before a logout, an attribute drop or a policy install, and stored its
visa after that write's sweep listed the visas, was never swept; and a revoke
sent over VSS could reach the node before the grant (in a VS-API reply or a
VSS push from its own task), the node treats a revoke of a visa it does not
hold as done, the visa service tore its record down on the ack, and the late
grant installed with nothing left to revoke it. Following the operator's
comment on the issue, the visa service keeps the record and the Zode keeps
nothing: "the visa service should not send visas it does not intend -- and if
it happens (with an ordering hiccup) the VS should realize it and immediately
send a revoke." The fix is in `visaservice/` only, with no protocol and no
core change. The decisions (operator, 2026-11-20):

- **The atomic grant.** One store step decides whether a copy is handed out:
  `VisaMgr::grant_copy`, the `PendingInstall -> Installed` compare-and-swap,
  run before the reply is built. A copy already `Installed` (a VSS push
  delivered it first) is granted too. The `visaRequest` handler hands the visa
  out only if it is granted; if not (the copy was revoked, or the visa is
  withheld) the reply is the internal error a visa revoked at commit gets,
  and the node re-requests. `registerVss` grants every prepared visa
  under the topology lock the same way, and fails the call with an internal
  error if one is refused, so the node calls it again and gets a new VSS visa
  (J5b) rather than a reply with no VSS visa. `visaRequestById` stays
  read-only (#262, above). The hold is checked again after the swap: a
  revocation whose write failed while the grant waited for the store
  quarantines the visa but leaves the copy `PendingInstall`, so the swap still
  applies; the copy is then not handed out, and the quarantine retry revokes
  it. A revoke after the swap moves the copy to `PendingRevoke` and goes out
  over VSS; the grant horizon covers its overtaking the reply.
- **The commit check.** A request reads the revocation generation (#289,
  above) before it reads its actors, and once its visa is stored and the
  route check passed, `create_visa` compares it
  (`VisaMgr::check_commit_generation`; since the control journal,
  zl-zipline#356, `check_commit_overlap` against the in-progress mark, which
  refuses only if an overlapping operation covers one of the visa's actors or
  path nodes). If a pass overlapped the request (the
  generation was odd when it was read, or has moved since), the pass may have
  read the state or listed the visas before this one was stored, so the visa
  is revoked and the request refused, through the same revoke-or-quarantine
  step the route check uses (`refuse_at_commit`); the node re-requests. It is
  refused whatever the state now says: the plan re-checked it with
  `recheck_visa_allowed`, but the state the visa service holds may not show
  the change yet -- a pass refreshes trusted-service attributes only for
  actors behind live visas, so a re-check would read the requester's stale
  ones -- and refusing fails closed (operator decision on the local review,
  "refuse on overlap"). The cost is one re-request per request that overlaps
  a pass. It holds because a pass bumps the generation after the write behind
  each obligation it lists has committed and before it reads any state, and
  again when it ends: a request that judged pre-write state either stored its
  visa before any pass for that write started (the pass lists it) or sees a
  pass overlapped it. The store says whether a visa is committed: a visa a
  request commit-checks is stored with its commit state `Pending`
  (`db::CommitState`, persisted in the visa record), and only once both
  commit checks have passed is it marked `Committed`. A pending visa is
  withheld from every delivery path (the VSS push, the fetch by ID, the
  grant), like a quarantined one, but stays visible to revocation passes. A
  refused visa is revoked and stays pending, so it is withheld even while its
  revoke write fails and it is only quarantined in memory; a visa that cannot
  be marked committed is refused the same way (one double fault is not
  covered; see "Not done" below). Because the mark is persisted,
  a crash between the store and the check leaves the visa pending: at startup,
  before the workers and the VS-API listener start, the visa service revokes
  every visa still pending (`VisaMgr::revoke_uncommitted_visas`; operator
  decision on the local review, "persist the hold"). That needs no
  re-evaluation, so it covers a visa whose actor is already gone, which no
  sweep would find. A pending visa whose revoke fails at startup stays pending
  and withheld, and the next start revokes it again. Bootstrap visas are
  stored committed. The record carries the commit state with no fallback: a
  record without it is undecodable and deleted at load. AAA visas take the
  same check. Core visas and
  the VSS visa are issued through the same request path, so they are covered.
  Bootstrap visas are not policy-evaluated: `requestBootstrapVisas` holds the
  topology lock from the peering check through the mint, and policy installs
  commit under that lock. A link-down is caught by the existing commit-time
  route check (#224).
- **The grant horizon.** Every delivery path builds a node's copy in
  `actualize_visa_for_target_node`, which records, in memory, until when that
  copy may still land: now plus `GRANT_HORIZON` (30 s, `vs/src/config.rs`).
  The fetch by ID decides whether a copy goes out before it builds it, so it
  records the horizon of a copy staged on the node before that check too: a
  revoke acked in between still finds it. The grant builds its copies before
  its swap.
  `revoke_acked` checks it against when the revoke was sent (taken before the
  RPC, so a slow ack cannot release it; but see "Not done" for a slow batch):
  the ack of a revoke sent after the
  horizon tears the copy down as before; one sent inside it keeps the copy
  `PendingRevoke`, held back from the
  node's revokes until the horizon has passed, and the heartbeat after that
  sends the revoke once more, whose ack tears it down. For `GRANT_HORIZON`
  after start every copy counts as inside its horizon (a reply sent just
  before a restart can still arrive); the record is not persisted.
  Housekeeping (`purge_expired_visas`) prunes a copy's horizon one more
  `GRANT_HORIZON` after it has passed, since the ack of a revoke sent inside
  it may be processed after it, and scans at most once per
  `PURGE_MIN_INTERVAL` (800 ms) however many nodes' heartbeats call it, like
  the visa store's own purge. The cost is one
  extra revoke per copy revoked within 30 s of its delivery. A VSS push
  queued as a command (`distribute_visa_on_path`) may wait behind other RPCs,
  so the VSS worker drops any copy no longer grantable when it dispatches the
  command; the same worker task sends the node's revokes, so a revoke marked
  after that check goes out after the push.
- **The node contract.** The horizon is sound only while a node discards
  a VS-API reply that arrives after its RPC timeout and that timeout stays
  under `GRANT_HORIZON`. Core wraps every grant-carrying call in
  `rpc_with_timeout` (`libnode2/src/vsconn.rs`): `visa_request`,
  `register_vss` and `visa_request_by_id` at `DEFAULT_RPC_TIMEOUT`, 10 s, and
  the bootstrap request at 5 s; a late reply is dropped with its future. The
  visa service records the horizon after it received the request, so after
  the node sent it. A VSS push is ordered with the revokes on its connection
  once sent, and is sent right after its copy is built. A joiner's bootstrap
  copies travel in ZDP message 146, and it can only receive VSS revokes after
  it used them to register. **Raising a node's RPC timeout to `GRANT_HORIZON`
  or more breaks the guarantee; raise `GRANT_HORIZON` with it.**
- **Tests.** The issue asked for a node test showing a late grant is
  refused; with the record in the visa service, the visa service's fake-node
  tests replace it: `visa_request_revoked_before_the_grant_carries_no_visa`,
  `register_vss_revoked_before_the_grant_carries_no_visa`,
  `test_revocation_racing_a_visa_request_is_never_missed` (a logout, a
  disconnect and a policy install, each parked after the actor refresh, after
  the evaluation and after the store, through the named points of
  `visareq_worker::race_gate`),
  `test_revoke_overtaking_a_{reply,pushed}_grant_is_resent_after_the_horizon`,
  `test_revoke_acked_after_the_horizon_is_torn_down_at_once`,
  `test_startup_floor_holds_back_an_early_ack` and
  `bootstrap_mint_waits_for_the_topology_lock`,
  `test_a_visa_is_withheld_from_delivery_until_its_commit_check`,
  `test_queued_push_of_a_revoked_copy_is_not_sent`, `test_grant_copy`,
  `test_a_copy_quarantined_while_the_grant_waits_is_not_handed_out`,
  `test_a_pass_overlapping_a_request_refuses_it`,
  `test_a_request_starting_during_a_pass_is_refused`,
  `test_uncommitted_visa_of_a_vanished_actor_is_not_delivered_after_a_restart`,
  `test_refused_visa_whose_revoke_failed_is_not_delivered_after_a_restart`,
  `test_late_ack_of_a_revoke_sent_inside_the_horizon_survives_a_prune`,
  `test_horizon_pruning_is_throttled`,
  `test_a_copy_refused_after_the_pending_snapshot_is_not_handed_out` and
  `test_revoke_sent_inside_the_horizon_is_held_however_late_its_ack`;
  `test_a_revoke_acked_while_a_fetched_copy_is_built_is_held` (hosted
  review).
- **Not done.** No Zode-side record of revoked IDs and no protocol change.
  The horizon is in memory, with the startup floor in place of
  persistence. Two limits found by the local review are left open
  (operator decision):
  - *A slow batch of revoke acks.* The VSS worker judges each acked ID of a
    batch against the horizons only when its turn comes, after the earlier
    IDs' teardown writes. If those writes take longer than the extra
    `GRANT_HORIZON` a horizon is kept after it passes (30 s), a later ID's
    horizon may already be pruned and its second revoke lost. The fix is to
    judge the whole batch under one horizons lock before any teardown write.
  - *A lost reply on the commit write with a failed refusal revoke* (two store
    faults). If the store applies `Committed` but its reply is lost, the
    request is refused; if the refusal's revoke write also fails, the visa is
    pending and quarantined in memory but committed and `PendingInstall` in
    the store, so after a restart it is deliverable. The fix is to delete the
    record when the commit write fails (the visa was never delivered).

*History.* Since the control journal (org-zpr/zl-zipline#354) the
revocation generation, its passes and the topology lock named above are
gone. The commit check compares the request's reading of the journal's
in-progress mark, taken by whoever reads the visa's first input, with the
operations that overlapped it (`check_commit_overlap`), and an operation
writes the revocations it causes in its own commit. `registerVss` and the
bootstrap request are operations on the journal's applier, and the visa
store's writes are fenced on the instance lock. The atomic grant, the grant
horizon and the resend after it are unchanged (`docs/VS_CONTROL_JOURNAL.md`,
"Keeping the two paths consistent", "Delivery corrections").

### Attributes are refreshed ahead of expiry (#275)

From the Zodes epic,
[zl-zipline#275](https://github.com/org-zpr/zl-zipline/issues/275). Before
it, the visa service re-queried a trusted service only once one of its
attributes had expired. A visa cannot outlive the attributes it is granted
on, and one that would live under `MIN_VISA_LIFETIME` (30 s) is denied, so
every visa request that needed an attribute was denied in that attribute's
last 30 s, with the cause logged only at DEBUG. The decisions (operator,
2026-11-20, approach A):

- **Refresh-ahead inside the request-path refresh.** `refresh_expired_attributes`
  (`vs/src/actor_attributes.rs`) treats a source as due once one of its
  attributes is expired, or is within `ATTRIBUTE_REFRESH_AHEAD` of expiry
  (`due_for_refresh`) and the source is a configured trusted service that
  can be queried (since zl-zipline#322; an OIDC source's claims are renewed
  by the client). A
  background refresher (B) was rejected: it would refresh idle actors, cost
  grows with the actor count, and it is more code. A refresh-and-retry on the
  deny (C) was rejected: it acts only at deny time and adds a second path next
  to the requester-binding checks.
- **45 s, below `MIN_ATTRIBUTE_TTL`.** `ATTRIBUTE_REFRESH_AHEAD`
  (`vs/src/config.rs`) is `MIN_VISA_LIFETIME` + 15 s: a visa issued after the
  refresh gets more than the floor, and the 15 s cover the refresh and the
  request round trip. It must stay below `MIN_ATTRIBUTE_TTL` (60 s, now one
  constant in `vs/src/trusted_services/mod.rs`), because a file store reloads
  its snapshot only once less than that remains; a refresh earlier would get
  the same expiry back. A compile-time `assert!` enforces it.
- **Only configured sources are looked up early.** An attribute from `zpr`,
  or from a service policy no longer declares, has nobody to ask; looking it
  up would log a warning on every request in the window. The expired path is
  unchanged for every source.
- **"Changed" means a real difference.** A source that re-vends exactly what
  the actor holds (a file snapshot not yet reloaded) causes no actor write, so a repeated early lookup is cheap. The
  revision is still recorded on the revision path.
- **Pruning on a TTL refresh.** A near-expiry attribute the source stopped
  vending is dropped now; one it did return is kept even with a short expiry
  (a `zpr-attr/1` `expires_at` 40 s away). Visas granted on a dropped
  attribute already end at its expiry, at most 45 s later.
- **The deny stays `NoReason` on the wire, but is logged at WARN** with what
  limited the lifetime (`compute_expiration` returns it). A `DenyCode` for it
  would be a vsapi change in core, not needed to diagnose it.
- **Known ceilings.** Authentication expiry and OIDC claims are renewed by the
  client, not the visa service, so their last 30 s still deny. The WARN names
  `source_actor_auth` or `destination_actor_auth` for an authentication; for an
  OIDC claim it names the claim's attribute key, which also wins a tie with the
  authentication expiry. A source that keeps vending a short expiry (a
  `zpr-attr/1` `expires_at`) is re-queried on every request in its last 45 s;
  there is no per-source back-off or coalescing of concurrent lookups.
- **Changed by the control journal** (zl-zipline#360). The background refresher rejected
  above is what replaces the request-path refresh: the housekeeper
  refreshes ahead of expiry under a cap per trusted service (`refresh_cap`,
  default 8), so its cost is bounded by the cap rather than by the actor
  count, and idle actors get only what active ones leave. One refresh per
  actor at a time coalesces concurrent lookups, and a failing refresh is
  retried with backoff from 1 to 30 s. A refresh is one enrichment of the
  actor: every queryable service is asked by the identities of the
  actor's anchors, and what it answers replaces everything those services
  vended, so an attribute no longer vended is dropped whatever its expiry.
  `ATTRIBUTE_REFRESH_AHEAD` is unchanged. See "Attribute refresh" in `docs/VS_CONTROL_JOURNAL.md`.

### Admin listener deadlines and connection cap (#267)

From
[zl-zipline#267](https://github.com/org-zpr/zl-zipline/issues/267). Before
it, an admin connection had no time limit at any stage and there was no cap
on how many could be open, so idle connections could hold file descriptors
that the VS-API, in the same process, needs. The decisions:

- **One accept loop and one bounded handshake for both listeners.**
  `accept_loop` and `accept_tls_within` in `vs/src/listeners.rs` serve the
  VS-API and the admin API, so the admin loop got the VS-API's accept-error
  rules (zl-zipline#266): skip a per-connection error, pause on a resource
  shortage, stop on a broken listener. `zpr-attr-server` is a test tool and
  got its own small fix instead of a dependency on `vs` code.
- **HTTP/1 only.** hyper-util's `auto::Builder` reads a few bytes to tell
  HTTP/1 from HTTP/2 before hyper's header-read timer starts, and that read
  has no timeout, so a timer alone would not close a client that goes silent
  after the TLS handshake. Nothing used HTTP/2 (no ALPN `h2`) or upgrades.
- **A cap of 64, closed rather than queued.** Deadlines free a stalled
  socket only after a delay; the cap bounds how many the admin API can hold
  meanwhile. A queued socket would still hold a descriptor.
- **Known ceiling.** A client that sends its headers and then dribbles a
  body, or never reads the response, keeps its slot. The cap bounds that to
  64 descriptors, so only admin availability suffers, and only to clients
  that can reach the admin port. The fix would be a per-request deadline
  around the service call.

### OIDC claims live on the actor (#322)

From
[zl-zipline#322](https://github.com/org-zpr/zl-zipline/issues/322), a
follow-up of zl-zipline#247. A file or `zpr-attr/1` store holds per-identity
data the visa service can ask for at any time; an OIDC provider cannot be
asked, and its claims are per login session. Before it, the OIDC store kept
the mapped claims of each admitted token by subject and served them through
the same lookup as a queryable store. The decisions (operator, 2026-12-04):

- **The claims live on the actor.** The connect, login and renewal arms put
  every mapped claim on the actor as an authenticated claim, as the
  self-signed arm does, and the store keeps no claims: its provider
  configuration, keys and revision remain. A credential's
  claims reach an actor only through a committed authentication, and each
  session keeps its own claims. Staging the admission until commit, or keying
  it by `(iss, sub, auth_time)`, was rejected: it would keep a cache that
  only re-serves what the actor already holds.
- **Trusted services split into a base contract and an optional lookup
  capability.** `TrustedServiceInterface` (flush, revision, source id) is
  every service's contract; `AttributeLookup` (`get_attributes_for_actor`) is
  offered through `lookup()`, which has no default, so a queryable store
  cannot vend nothing by forgetting it. The file store and `AttrQueryStore`
  return `Some`, OIDC `None`. A stub lookup plus a "can refresh ahead" flag
  was rejected: two meanings of an empty answer, chosen by a flag, would be
  copied by the next credential-borne source.
- **What a refresh may ask follows from the capability; every attribute
  keeps its expiry.** For a source that cannot be queried the refresh never
  asks: an expired claim is pruned, a claim due for refresh is kept until it
  expires (the client renews it). Connect-time enrichment asks only queryable
  sources; the admin endpoints still cover every source.
- **An actor copy says itself whether its credential claims are current.**
  The commit that writes a credential-borne source's claims writes, in the
  same actor write, a claims stamp: an internal attribute
  `zpr.claims_revision.<source>` (the reserved `zpr.` namespace, which no
  trusted-service mapping and no policy can write), vouched for by the source
  and expiring with the claims, holding the source revision captured when the
  request was prepared, before the token was validated. Every refresh, also
  one with nothing expired, decides from the copy it read and nothing else:
  if the copy holds anything from the source and its stamp is missing, from
  another source or behind the source's revision, every attribute the source
  vouched for is withdrawn, the stamp included. The refresh never marks such
  a source current, and the visa service keeps no per-address record for it,
  so nothing written at another time or by another step can vouch for a copy.
  The stamp travels with the claims: a renewal replaces it with them, a
  logout drops it with them.
- **Writes derived from an earlier read commit only over the actor they
  read.** Every actor write computed from an earlier read commits under
  `PolicyMgr::node_commit_lock` (since the control journal, in the
  operation's plan) after checking that the stored actor is still exactly
  the one it read: a node's own `reauthorize` (already), a docked
  actor's `reauthorize`, which is refused with a `temporarilyUnavailable`
  retry if its actor changed, and the attribute refresh of every actor, which
  then writes nothing (the visa request is denied). A refresh no longer
  merges its changes into a newer actor.
- **Invalidation stays immediate and is source-wide.** An admin flush
  (`DELETE /admin/services/{id}/cache`, or `/changed` with no identities) and
  a policy install that changes the provider's declaration (a new store) move
  the revision, so every older stamp is stale everywhere: every live
  session's OIDC claims, `user.zpr.authority` included, are stripped at its
  next refresh, and the revocation obligation they record re-checks the
  visas (since the control journal, a flush is an operation that makes the
  claims unknown, and a deadline revokes the visas that relied on them). A targeted `/changed` with identities on a source that cannot be
  queried is refused with 400 and changes nothing (it did nothing for OIDC
  before either). A stripped actor holds no `user.zpr.authority`, so it
  cannot renew; it logs in again.
- **All OIDC session state lives on the actor and carries the provider
  revision it was established under; every reader rejects a mismatch.** The
  session anchors a renewal is bound to, the login's `sub` and `auth_time`
  and the latest token's `iat`, are internal attributes
  `zpr.session_sub.<source>`, `zpr.session_auth_time.<source>` and
  `zpr.session_iat.<source>`, vouched
  for by the provider and written in the same actor write as the claims and
  the stamp, expiring with them; the OIDC store keeps no session state. The
  only state outside the actor is the provider's revision (and the login
  nonce, a visa-service challenge that is spent by the login itself). The
  refresh strips a copy whose stamp is behind; a renewal captures the
  provider's revision first, and renews only a loaded copy whose stamp equals
  it and whose anchors are present, vouched for by the provider and
  unexpired, binding the token to those anchors (same `sub`, unchanged
  `auth_time`, strictly newer `iat`); its commit writes the captured revision
  as the new stamp. Two concurrent renewals of one session are serialized by the
  commit recheck above. A logout drops the anchors with the claims; a node
  reconnecting while it is already in the topology only gains a link and
  writes none of it. A renewal that keeps every claim runs no visa sweep:
  session state in `zpr.` is not a claim a visa is granted on.
- **Revisions are unique across restarts.** The process-wide revision
  counter is seeded randomly at startup (far from 0, the never-current
  sentinel, and from overflow), so a stamp persisted before a restart never
  matches a revision after it: a visa-service restart still strips OIDC
  claims at the actor's first refresh and refuses its renewal, and the node
  logs in again, as before. Actors stored before the
  stamp existed carry none and are stripped the same way.
- **Not decided here.** Which value wins when an OIDC claim and a queryable
  source map to the same ZPR key is still undefined (the refresh's source
  order is a `HashSet`).

### Actor state is write-through (#347)

From
[zl-zipline#347](https://github.com/org-zpr/zl-zipline/issues/347), step 1 of
umbrella [zl-zipline#349](https://github.com/org-zpr/zl-zipline/issues/349).
Before it, `ActorRepo` (`db/actor.rs`) read ValKey on every call: every read
was a round trip that could fail, and write decisions (service owner checks,
the surviving-claimant scan, hostname claims) came from ValKey reads
interleaved with writes that nothing serialized. The decisions:

- **Memory is authoritative, ValKey is the backing.** `ActorRepo` follows
  `VisaRepo` (`db/visa.rs`): an in-memory image of every actor (attributes,
  identity keys, role, services, hostnames, hostname conflicts) and of the
  `service:`/`host:` owner indexes, loaded in one pass at startup. Every read is
  served from the image and is synchronous; `ActorMgr`'s async API is
  unchanged. One `backing` lock serializes every write, from its plan through
  its commit (see "Actor writes are one transaction (#327)").
- **Single instance.** This is sound only because one visa service instance is
  active at a time (`lock:vsinstance`, kept by `db_worker`, which exits when it
  loses the lock) and every actor key is written through the one `ActorRepo`
  that `main` builds. Nothing else changes the keys behind the image.
  Wiping the state store requires restarting the visa service
  (`docs/VS_CONTROL_JOURNAL.md`, "The node fences VSS calls by registration
  (J4b)").
- **A read-only handle.** `PolicyMgr` and the JWKS proxy resolver hold an
  `ActorReader`, which has only the read methods, so the compiler refuses a
  write through them.
- **`service:` and `host:` stay persisted.** The image could rebuild them from
  the actor records, but they record which actor claimed a name first, which
  the actor records alone cannot reproduce.
- **A malformed record loads as invalid, never as absent.** An actor whose
  record does not decode, or one of whose keys holds the wrong kind of value
  (`WRONGTYPE`), stays listed (its address stays reserved) and reads as
  `InvalidData`. A `service:`/`host:` entry whose owner does not parse, or
  whose key has the wrong type, loads as an invalid owner, and a lookup of
  the name is a store error: the admin API answers 500 and CoreDNS answers
  SERVFAIL, so a hostname never stands in for a service whose entry is broken
  (DNS.md, "Query semantics"). Per-key data errors are told from transport
  errors by the redis reply; a transport error or a failed SCAN fails the load.

### Actor writes are one transaction (#327)

From
[zl-zipline#327](https://github.com/org-zpr/zl-zipline/issues/327), step 2 of
umbrella [zl-zipline#349](https://github.com/org-zpr/zl-zipline/issues/349).
Before it, an actor write ran several ValKey commands in turn, so a failure
or a cancelled RPC could stop it part-way. Login and renewal depended on a
best-effort rollback that a cancelled RPC skipped (and a renewal's advanced
`iat` anchor then made a retry with the same token look like a replay), that
did not undo `service:<name>` registrations, and whose fallback disconnect ran
after the commit lock was dropped and found the actor by address, so it could
tear down a newer reconnect. A failed add cleaned up best-effort, with the
same shape. The decisions:

- **Plan, commit, apply.** Every write (add, replacing add, update, removal,
  and the hostname reconcile, one transaction per actor) is planned by a pure
  function over the image under `backing`. The plan makes the decisions the
  store used to make from ValKey reads: the address claim (`AddressOccupied`
  when a record holds the address and the write is not a replacing add), the
  role check, service ownership with release of dropped names and promotion
  of a surviving claimant, and first-claim-wins hostname claims with
  owner-checked release. Its ops go to ValKey as one MULTI/EXEC; only on
  success is the change applied to the image. On an error nothing is
  applied, and there is nothing to roll back. Each write rewrites every key
  of the actors it touches.
- **Detached.** The caller takes `backing`; the plan, commit and apply then
  run in a spawned task that holds it and that the caller awaits, so a
  cancelled caller cannot stop a write between ValKey and memory (a caller
  cancelled while still waiting for `backing` writes nothing).
- **Locks that order actor writes settle in-flight writes.** A caller
  cancelled mid-write releases its own locks while its write is still in
  flight. So `PolicyMgr::lock_node_commit` takes the node commit lock and then
  waits for every actor write already started (`ActorReader::settle`), and a
  reconciler pass settles under the revocation barrier before it lists the
  obligations. A recheck never reads around such a write (a refresh read
  before a cancelled logout cannot undo the logout), and a pass never reads
  the state before a listed obligation's write has landed.
- **Post-commit step.** A write can carry a synchronous, in-memory step that
  runs in the write task once the write is done, still under `backing`, and
  is told whether it committed. A cancelled caller cannot skip it. A reduced
  logout invalidates the actor's trusted-service revisions this way, whatever
  the outcome, and a disconnect's removal forgets them and drops the relay
  observation once it commits. The step never awaits and never takes another
  lock, so it cannot grow into a second transaction system; anything that
  needs the topology or obligation guards stays in the caller.
- **Role sets are checked at load.** Every write rewrites both `nodes` and
  `adapters`, and a command that fails inside MULTI/EXEC does not stop the
  others, so a role set of the wrong type fails the load.
- **Lost reply.** If the transaction applies but its reply is lost, ValKey
  holds the new state, memory the old, and the caller gets an error. While
  the service runs memory is authoritative: a renewal's anchor has not
  advanced, so the same token can renew again. The store remembers every key
  the uncertain commit wrote (the actors and the `service:`/`host:` names),
  and the next write, of any actor, rewrites them from memory too, so the two
  converge and no orphaned claim is left in ValKey. `ActorReader::settle`
  runs that repair as an empty write, so a reconciler pass (and the node
  commit lock) re-commits the keys before it reads; a pass whose repair fails
  fails and keeps its obligations, since obligations are deleted only by a
  completed pass. So no obligation is cleared while ValKey may hold actor
  state that memory does not. If the service restarts before any repair,
  ValKey's newer state loads, and the same token is refused as a replay,
  which fails closed; the obligation is still pending.
- **Invalid entries stay put.** A malformed `service:`/`host:` entry is held
  by no actor: no write claims, releases or promotes over it, so the name
  stays blocked until an operator repairs it, and a refused hostname claim is
  recorded as a conflict. A write never rewrites an actor record it could not
  decode; an update of one is refused with `InvalidData`.
- **No compensation in the callers.** The login/renewal rollback and its
  disconnect are gone, and so is the revocation obligation a Reset recorded
  only because its failed replacing write used to delete the stored actor.
- **Follow-up.** [zl-zipline#350](https://github.com/org-zpr/zl-zipline/issues/350).
- **Changed by the control journal** (org-zpr/zl-zipline#354). The promise
  stands, and the plan, commit and apply are the journal's: every actor
  write is part of an operation on its single applier, which holds the
  actor store's write guard (`backing`) from the plan to the apply. So
  "Detached", "Locks that order actor writes settle in-flight writes",
  "Post-commit step" and the lost-reply repair are gone, with `settle`, the
  unsure-key repair, `ActorReader::write` and the post-commit step. A
  commit the store answers with an error, which may have landed in part,
  stops the applier until a restart, and a lost reply is resolved by the
  operation's outcome record. Startup, before the applier runs, writes
  through the same held-writes API, and a failed startup write fails the
  start (`docs/VS_CONTROL_JOURNAL.md`, "A commit lands whole or the applier
  stops").

### A policy is decoded once, when it is loaded (#383)

From
[zl-zipline#383](https://github.com/org-zpr/zl-zipline/issues/383); approach
decided by the operator, 2026-12-23. Before it, `Policy` kept the Cap'n Proto
reader it was loaded with, and every evaluation read the communication rules
through it. The decisions:

- **No Cap'n Proto reader outlives the function that decodes it.** A reader's
  read limit is a total for its lifetime, so evaluations sharing one used it
  up: after enough of them, every request failed until a restart or a policy
  install. `Policy::new_from_policy_bytes` copies the communication rules into
  owned structs (`CPolicy`), as it already did for join policies, and drops the
  reader.
- **What cannot be read is refused at load.** An operator, scope type or scope
  flag the schema does not define, or text that is not UTF-8, fails the load,
  and evaluation has no such case left to handle. Before, such a rule made a
  request panic, or silently never matched, even as a deny. A rule is never
  skipped: rules are named by their index in the encoded policy. `zplc` does
  not write such rules. A malformed policy that is already stored stops the
  visa service from starting, as a malformed join policy always has.
- **Rejected: a reader with no read limit.** The limit is what stops a small
  message from expanding hugely while it is walked. It still applies during the
  load.
- **Rejected: a new reader for each evaluation.** Every request would pay for
  parsing the policy again, and errors in its content would still surface
  during a request.
- **A panic in one visa request fails that request only.** It is logged, the
  requester gets an error, and the request arena keeps serving. Before, it took
  the whole service down (`launch_arena`, which also says what happens if the
  panic poisoned a shared lock).

### The evaluator's decisions are proven in place (Verus)

Every issuance and join decision goes through `libeval`, so an error there is a
security hole that tests may not hit. Operator decisions, 2026-12-23 and
2026-12-24:

- **The proof is on the code that ships**, with Verus, not on a model or a
  copy. A model can drift from the code, and nothing would notice.
- **A contract or an assumption changes only with the operator's approval.** The
  contracts are the specification. If whoever changes the code may also change
  the contract to fit, the proof guarantees nothing.
- **CI checks the proofs on every PR** (the `proof` job), the list of
  assumptions included.
- **The rules on replies are part of the contract** (operator decision,
  2026-12-24, org-zpr/zl-zipline#384): an opening is never allowed as a reply,
  and requests come before replies. They are in `libeval`, not in `vs`, so the
  proof covers them. They rest on one more assumption, that the getter
  `PacketDesc::opening` returns what the node reported.

The cost: the `vstd` dependency, a pinned Verus release with its own Rust
version, and index loops where the verifier needs them.

### Deferred

No tracker issues are filed for these unless linked. The adapter item at the
end is visa-service code that no Zode reaches since zl-zipline#234, because
no adapter docks on a Zode.

- **Multi-valued `user.zpr.authority`.** More faithful, but it touches
  evaluation semantics and every consumer of the key. Revisit only if a
  deployment needs two concurrent user authorities.
- **Compile-time pool check.** Once the pool ranges are stable enough to share
  through `common/`.

---

## Where the implementation diverges from the design document

- **Cap'n Proto, not Thrift.** The design document specifies Thrift for the
  binary policy and the node APIs. The implementation uses Cap'n Proto
  throughout (see `policy/policy.capnp`, `vsapi/vs.capnp`); there is no
  Thrift anywhere in the tree.
- **Trusted-service attribute stores were file-backed only** until 2026-09-22:
  the factory accepted `api = "file"` and `api = "oidc"` and rejected
  everything else. The networked `api = "zpr-attr/1"` store landed with
  zipline#78 (see ATTRIBUTE_SERVICE.md). The RFC's network trusted-service API
  was never implemented, and the compiler rejects any `api` other than `file`,
  `oidc` and `zpr-attr/1`.
- **Renewal is a new visa matched by five-tuple and role, not a replacement
  message.**
  The design sends a renewal as a replacement naming the visa it replaces.
  For a Zode's core visas the visa service pushes the new visa as an ordinary install, and the Zode
  supersedes the older visa with the same five-tuple and role (ZODE_LINKS.md J9, J11;
  [#252](https://github.com/org-zpr/zl-zipline/issues/252)).
- **A transit hop frees an expired visa late, and no node re-requests
  early.** As designed, every Zode stops forwarding a stream at its visa's
  expiry ([#271](https://github.com/org-zpr/zl-zipline/issues/271),
  [#274](https://github.com/org-zpr/zl-zipline/issues/274)). But a hop whose
  stream enters over a Zode link keeps the expired visa and its stream ID
  for a 60 s grace, and no node re-requests a visa before it expires (see
  *Expiration, revocation, renewal*).
- **No actor docks on a node.** The design has adapters dock on nodes, and
  the visa service still implements the adapter roles: adapter
  authentication through a node, pool and granted addresses,
  and `revokeAuthentication`. Since
  [zl-zipline#234](https://github.com/org-zpr/zl-zipline/issues/234) every
  node is a Zode, which accepts only Zode links, so in v1 every actor other
  than `vs.zpr` is a Zode's own actor and these paths are unused. The AAA
  prefix push is still live: the visa service sends `Configure([AAA_PREFIX])`
  and the Zode validates it and fills its pool
  (`vss_worker::process_configuration`), though nothing allocates from that
  pool in v1 ([ZODE_LINKS.md](ZODE_LINKS.md), "AAA kept, unused"). The visa
  service has no adapter either: it runs on the relay (see *The visa service
  on the relay, and trusted services*).
- **Authentication and OIDC claims are not refreshed ahead of expiry.** In
  the last 30 seconds of an actor's authentication, or of an OIDC claim that
  bounds a visa, visa requests that need it are denied with `NoReason` (logged
  at WARN, naming the limit) until the client re-authenticates. Trusted-service
  attributes are refreshed ahead of expiry
  ([#275](https://github.com/org-zpr/zl-zipline/issues/275)).
- **Route-aware evaluation is a scaffold.** Stage 2 of `libeval` is defined but
  not implemented.
- **Configuration moved to TOML.** `config-example.yaml` at the repository root
  is prototype-era — YAML, gRPC admin connection, RSA certs "left over from
  prototype". The current service reads `vs.toml`; treat the YAML sample as
  historical.
- The design document leaves several things open, and they remain open: how the
  end-to-end HMAC secret reaches ingress and egress adapters; how path
  constraints interact with deny statements; how administrative disconnects are
  logged when admins act concurrently; when renewal is automatic rather than
  requiring a fresh request; and how nodes are told which other nodes to link
  to. Its sections on state and resiliency, logging, visualization, and
  replication are headings only.
- **Which links a node should have now has a contract**, outside the design
  document: `setTopology` names each peer with its link-certificate CN
  (`Link.peerCn`), and the node answers with `reportLinkStates` (see
  ROUTING.md) ([#217](https://github.com/org-zpr/zl-zipline/issues/217)). The
  visa service fills `peerCn` from policy
  ([#221](https://github.com/org-zpr/zl-zipline/issues/221)) and acts on
  `reportLinkStates` ([#224](https://github.com/org-zpr/zl-zipline/issues/224)),
  including rule 13a, one attempt with each end dialing and then none
  ([#382](https://github.com/org-zpr/zl-zipline/issues/382)); Zodes accept links by `peerCn` and send
  `reportLinkStates` ([#250](https://github.com/org-zpr/zl-zipline/issues/250),
  [ZODE_LINKS.md](ZODE_LINKS.md)). Since
  [#255](https://github.com/org-zpr/zl-zipline/issues/255) `Link.peer` is the
  peer's policy address or, since
  [#264](https://github.com/org-zpr/zl-zipline/issues/264), the address the
  relay observed on its initial link, or unset on a relay link
  when neither is known, and a direct link is offered only when both ends'
  addresses are known (ZODE_LINKS.md rule 13b).

---

## Where the code lives

| Concern | Location |
|---|---|
| Decision logic | `libeval/src/eval.rs`, `eval_result.rs`, `eval_route.rs` |
| Communication rules, decoded | `libeval/src/compolicy.rs` |
| Join policy | `libeval/src/joinpolicy.rs` |
| Policy loading | `libeval/src/pio.rs`, `policy.rs` |
| Per-request path | `vs/src/visareq_worker.rs` |
| Policy lifecycle | `vs/src/policy_mgr.rs`, `journal/install.rs`, `visa_reconciler.rs` (startup) |
| Connection admission | `vs/src/connection_control.rs`, `auth.rs`, `login_nonce.rs` |
| Routing, transit | `vs/src/topology_mgr.rs`, `router.rs`; `libeval/src/policy.rs` (`transitNodes`) |
| A node's substrate address (`substrate_addr_for`); the relay's observations (`Assembly::observed_substrate`, recorded in `request_bootstrap_visas`) | `vs/src/connection_control.rs`, `vs/src/visa_bootstrap.rs` |
| Which links a node is offered (`proposed_links`, `known_substrate_addr`) | `vs/src/vss_worker.rs` |
| Bootstrap visas (`requestBootstrapVisas`, the rejoin teardown, the sweep recheck) | `vs/src/visa_bootstrap.rs`, `vsapi_worker.rs`, `journal/bootstrap.rs`, `visa_mgr.rs` (`bootstrap_visa`) |
| A node's core visas (J5a, J5b, J9), none for the relay (`visa_bootstrap::is_relay`), ingress-last delivery, the by-ID fetch | `vs/src/core_visas.rs`, `visa_mgr.rs` (`deliverable_visas_for_node`, `visas_for_node_by_ids`) |
| The atomic grant, the commit check and the grant horizon (zl-zipline#248) | `vs/src/visa_mgr.rs` (`grant_copy`, `create_visa`, `check_commit_overlap`, `revoke_uncommitted_visas`, `GrantHorizons`, `revoke_acked`), `journal/mark.rs` (`InvalidationMark`), `db/visa.rs` (`CommitState`), `main.rs` (`revoke_uncommitted_visas` at startup), `vsapi_worker.rs` (`visa_request`, `register_vss`), `vss_worker.rs` (`push_queued_visas`, `send_pending_revokes`), `config.rs` (`GRANT_HORIZON`) |
| Removing a departed Zode (`schedule_departure_check`, `remove_if_departed`; the pending checks in `LinkStateTable`) | `vs/src/vsapi_worker.rs`, `link_state.rs`, `topology_mgr.rs` |
| Control operations: the queue, the applier, plan/commit/apply, outcome records, the in-progress mark, one module per operation | `vs/src/journal/`, `db/journal.rs` (docs/VS_CONTROL_JOURNAL.md) |
| A policy install's pushes to nodes and the nodes it cuts off | `vs/src/journal/install.rs` (`push_policy_to_nodes`, `nodes_cut_off`) |
| The housekeeper: authentication deadlines, re-authentication requests, attribute refresh | `vs/src/auth_sweep.rs`, `attr_refresh.rs`, `freshness.rs` |
| Attribute sources | `vs/src/trusted_services/` |
| State | `vs/src/db/` |
| Admin API | `vs/src/admin_service.rs`, `admin_apikeys.rs`, `admin-http-api.txt` |
| Configuration and constants | `vs/src/config.rs` |
| Wire formats | `vsapi/vs.capnp`, `policy/policy.capnp` |

A change to what policy can express usually spans three repositories — see
[ZPL.md](ZPL.md) and [LAYOUT.md](LAYOUT.md).
