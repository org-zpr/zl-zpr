# Zode links: lifecycle (v1)

**Status:** Implemented for zl-zipline#250 (rules 1–15 except 11a) and for
#251, forwarding over Zode links (F1–F8; F2's `prev_hop` check is #253's,
zl-zpr-core#115). Rules 11a and 16 and the relay join (J1–J11) are
implemented for #252: the hand-off codec and checks (zl-zpr-core#111) and J11
(zl-zpr-core#112) are merged; the relay and joiner (zl-zpr-core#113), the visa
service's half (zl-zpr-visaservice#67) and the compiler's pin
(zl-zpr-compiler#26) are #252's merge set C, which lands together with this
document. See "Implementation status" for where the code lives and what it
does differently.

This document says how two Zodes bring up, keep, lose and recover a link between
them. It replaces the link handling built in core#104 (closed), which grew
without a design: crossed dials, redials, duplicate and stale links. Read it with
`ZDP.md` (packet format, Hello, keying), `ROUTING.md` (topology, link-state routing)
and `VISA_SERVICE.md` (VS-API session, reconnect).

## Why

A Zode is the one `ph` process on a machine. Endpoints reach the network through a
**relay** Zode and, where both ends can reach each other, over **direct** links
that the visa service hands out in `setTopology`. Link handling has to be simple
enough to reason about. That means a small set of rules decides **who dials**,
**what is accepted** and **what happens on loss**, so that no case needs special
handling.

## Goals

- Exactly one link per Zode pair, with no crossed dials and no duplicates, by
  construction.
- Every link loss is handled the same way: clear that link's state, report it,
  and let the visa service decide what happens next.
- An endpoint that changes networks gets back on the network by itself.
- Direct links carry traffic only once both ends have confirmed them.

## Non-goals (v1)

- Reaching a Zode that can't be dialed beyond what ZBOLT covers
  ([ZBOLT.md](ZBOLT.md)): two Zodes that are both behind address-dependent
  ("symmetric", or hard) NATs, port-mapping protocols and rendezvous. That is
  v2. **In v1 a direct (non-relay) link exists only between two Zodes of which
  at least one can reach the other, or whose NATs ZBOLT can open: each behind
  a NAT with endpoint-independent mapping, where the non-owner's punches
  (rule 2) let the owner's dial in; one of them behind a hard NAT, if it is
  the one that dials (rule 13a) and the other end's router does not filter by
  port; and (ZBOLT v1.1) two Zodes behind the same NAT whose LAN candidates
  answer each other's probes.** Everything else goes through the relay.
- Unbounded background retries of direct links. A direct link reported `down`
  gets **one** re-proposal from the visa service (rules 10, 13 and 13a,
  zl-zipline#268), and a failed attempt one more with the other end dialing
  (rule 13a, zl-zipline#382). If that fails too, the link stays down until
  something about the pair changes. The Zode itself never retries a topology
  link.
- Preserving link or stream state across a link loss.
- Backwards compatibility. Old or legacy values and formats are rejected, not
  tolerated (operator rule for all Zodes work).

## Anti-goals

- Any rule that needs a race, a tie-break after keying, or a "which duplicate
  wins" decision. If the design needs one, the design is wrong.
- The relay redialing an endpoint. From the relay's side a vanished endpoint is
  the same as one that was force-quit.

## Kinds of link

| Kind | Where it comes from | Owner (dials) | Retries |
|---|---|---|---|
| **Initial link** | The Zode's own config: relay substrate address and the relay's expected CN | The side that has it configured, which is always the endpoint | **Yes**, with backoff, until it comes back. It is the Zode's lifeline. |
| **Topology link** | `setTopology` from the visa service | The end `Link.reverseDial` names: unset or false, the end with the **lower ZPR address**; true, the higher one. The two addresses compare as 128-bit unsigned integers (IPv4 as its IPv4-mapped IPv6 form); equal addresses are invalid and nobody dials | **No.** One attempt per `setTopology`. |

If a link is both (the relay also appears in the endpoint's topology), the
**initial-link rule wins**: the endpoint owns it and retries it.
`Link.reverseDial` never matters there, nor on a relay's links (rule 4), and
the visa service never sets it on a relay link.

The internal pair inside `ph` (links 1 and 2: the local actor link and the
dock link) is not a Zode link, and it is never closed or reset ("Internal
links are never closed or reset", under Design decisions).

`Link.zprAddr` and `Link.peerCn` are **required** in `setTopology`. A link missing
either is rejected and logged, and the rest of the topology is applied. The schema
comments saying "may be unset (older senders)" go away.

`Link.peer`, the substrate address the owner dials, is **optional** since #255.
It is unset when the receiving Zode never dials this link (it is the relay, or the
link is the one it reaches through its own initial link) and its peer's address is
unknown, and for an owner that must not dial yet. A Zode never dials a link
it owns that has no `peer`. If it has no record of the link, it logs it and
skips it; if it has one, it keeps the record and waits. Either way it applies
the rest (rule 13b).

`Link.reverseDial` says which end dials a direct link
([#382](https://github.com/org-zpr/zl-zipline/issues/382)). It is the same at
both ends, and it is binding, not a hint.

## Rules

### Who dials

1. Only the owner dials, and only the owner ever redials. One shared function,
   `zpr::addrs::dials`, decides the owner of a direct link from the two ZPR
   addresses and `Link.reverseDial`; the Zodes and the visa service both call
   it. The visa service sets the flag, and changes it when an attempt fails
   (rule 13a).
   **A new owner counts from the next attempt.** While a link is up, its owner
   stays the end that dialed it, whatever a later topology says; the owner the
   topology names then counts once the link is lost. The record of a link that
   is not up changes owner in place: a window of the old owner ends, its
   attempt in flight is closed, and `failed` is no longer listed. `down` and
   `lost` stay.
2. The non-owner never dials that peer. It only answers, and it punches
   (ZBOLT.md, "Punching"): while it waits it sends small ZBOLT `Punch`
   datagrams to `Link.peer`, which open its own NAT to the owner's dial. A
   punch is not a dial: it starts no handshake and creates no state at
   either end.

### What is accepted (inbound)

3. An inbound link is accepted only if the peer's verified certificate CN appears
   in this Zode's **current** topology **and** the peer is that link's owner.
   Anything else is refused after keying, when the CN is known, and logged with
   the reason. That covers both an unknown CN and a known peer that isn't the
   owner. A link that is already up is not refused because its peer stopped
   being the owner (rule 1). A topology closes it only by no longer naming the
   peer (rule 12).
4. **A Zode configured as a relay never dials** an endpoint, whatever the address
   order. It accepts inbound links from any peer whose CN is in its topology. The
   relay is the one exception to "the dialer must be the owner". No schema marker is
   needed: being a relay is the Zode's own configuration. As in #252, the joiner's CN
   is in the relay's topology before the joiner connects. *(Coordinator call,
   from the builder check.)*
5. An inbound link from a peer that already has an established link **replaces**
   it: the old link is closed and its state cleared, then the new one is set up.
   The usual reason is that the owner restarted and dialed again.

### Bringing a topology link up (owner)

6. When `setTopology` names a link this Zode owns, the owner dials and keys. If the
   link isn't up within **10 seconds** (default, see "Left to the builder"), it
   reports `failed` and stops. **Within that window the owner may redial about once
   a second.** This covers the case where the owner's copy of topology lands first
   and the peer refuses it because the peer doesn't know the link yet (rule 3).
   The non-owner stays strict: an unknown CN is refused, never held. *(Coordinator
   call, from the builder check.)* When the link has a LAN candidate
   (`Link.lanPeer`), the owner holds each window's first dial for up to
   `LAN_PROBE_GRACE` (1 s) and dials the candidate if a probe verified it,
   `Link.peer` otherwise (ZBOLT.md, "LAN candidates", L5).
7. Once up and the CN verified, it reports `up`.

### Bringing a topology link up (non-owner)

8. The non-owner reports `up` once the owner's link arrives and passes rule 3. It
   never reports `failed` for a link it doesn't own.

### Loss

9. When any link is lost or closed, **both sides clear all state tied to that
   link**: streams bound over it, the visas with a stream bound over it (on
   either side: it is the binding's ingress or egress link), the bootstrap visas
   installed for it, bound or not, and pending requests (a bind waiting on the
   link as its next hop is refused and its visa revoked too).
   Re-requesting visas afterwards is harmless. Nothing about the old link survives.
10. For a topology link, each side reports `down`. The owner does **not** redial:
    the Zode keeps no retry logic. Instead, the visa service sends `setTopology`
    to both ends again `LINK_REPROPOSE_DELAY` (5 s) after the first `down` report,
    and the owner retries under rule 13 (zl-zipline#268; see rule 13a for the
    bound).
11. For the initial link, the endpoint redials with backoff until it comes back.
    The relay does nothing except clear the state, per rule 9.
11a. **Every return to the relay is a join.** Each new initial link goes through the
    same join hand-off as the first one (#252): after Hello, the relay asks the
    visa service for the endpoint's bootstrap visas and passes them on (J2–J4).
    The visa service mints new ones on every request, and each request ends
    whatever the endpoint's previous join left behind (J6). Only then does rule
    16 apply.
11b. **A Zode with no link up is removed after a grace** (zl-zipline#284).
    When a link report leaves a Zode other than the relay with no up link, the
    visa service waits `ZODE_DEPARTURE_GRACE` (10 s). If no link of that Zode
    came up meanwhile and it is still in the same VS-API session, the visa
    service removes it: its actor, the services it provides, its router node,
    its VSS worker, its visas and its managed address. This is the ordinary
    disconnect teardown with reason `Timeout`. A Zode that stops gracefully
    deregisters first (`notify_disconnect`, reason `NodeShutdown`), so it is
    removed at once. A Zode removed while still alive comes back through J10.
    *Built:* see "Zode departure (#284)" below.

### Topology changes

12. A link removed from `setTopology` is closed, and its state cleared per rule 9.
    It is no longer reported. A link whose peer is still named is not removed:
    an up link outlives a topology that names the other owner (rule 1) or
    leaves its `peer` unset (rule 13b).
13. **Every new topology version retries** each `failed` or `down` link it still
    contains: the owner makes one more attempt under rule 6. Links that are up are
    untouched, and so is one still in its link-up window, unless this Zode no
    longer owns it (rule 1) or it has no `peer` (rule 13b): then the window
    ends. The Zode keeps no other retry logic. `setTopology` carries a `version`, a log position of the visa service,
    and its reply echoes it. The Zode keeps the last version it applied in the
    VS-API session: a `setTopology` at or below it is acknowledged and not applied,
    so a resent push after a lost acknowledgement opens no second window
    (zl-zipline#323). Each owned link's window records the version that opened it,
    or the newest one applied while it is open, and reports it as the entry's
    `attempt`. A new version comes when the links the visa service computes for the
    node change (a policy install, a peer's session start or end, a pair change,
    or the first failed attempt, which gives the dial to the other end), or when
    it re-proposes a link reported `down` (rule 13a). The visa service sends a
    version until the node acknowledges it, and nothing once it has
    (docs/VS_CONTROL_JOURNAL.md, Design decisions).
13b. **The visa service proposes a direct link only when it can work.** It needs a known substrate address for the peer the owner must dial, from policy or observed by the relay ([#264](https://github.com/org-zpr/zl-zipline/issues/264)). No address means no direct link, and traffic goes through the relay. The visa service never asks a Zode to make a connection it can't possibly make. *(Operator, 2026-11-12; #255 drops visaservice#65's `[::]:0` fallback.)* In detail (operator decision, 2026-11-13):
    - A node's **known address** is its policy substrate address (DNS-resolved).
      Failing that, it is the relay's observation of the node's initial link
      (J2), stored on its node actor, and only while the node is registered,
      that is while its node actor is stored (#287). Nothing else counts,
      nothing is guessed, and the node itself never supplies one (#264). A
      rejoin replaces the observed address when the relay asks for the
      joiner's bootstrap visas, before the joiner's next `connect` or `open`.
    - A **relay link**, one end of which is the relay, is always proposed: the
      endpoint dials its configured initial link, and the relay must hold the
      joiner's CN before the joiner connects (rule 4, J2). `peer` is the other
      end's known address, or **unset** when there is none. The relay never dials,
      so it never needs one.
    - A **direct link**, between two endpoints, is proposed only when **both** ends
      have a known address. Each end's `peer` is the other end's address, so
      either end can be asked to dial.
    - **The owner is given `peer` only once the other end holds the link.** Until
      the other end has acknowledged its current entry for the link, or the link
      is up, the owner's entry has no `peer` (docs/VS_CONTROL_JOURNAL.md, "A
      link is given to its owner only once the other end holds it"). When the
      dial changes ends, the new owner therefore waits for the old one's
      acknowledgement, and never dials an end that would refuse it (rule 3).
    - **A Zode that owns a link with no `peer`** does not dial it. If the link is
      up, nothing changes: after a visa-service restart every link counts as
      down until both ends have reported, so an up link can arrive this way. If
      it is not up and the Zode has a record of it, the record stays and waits:
      no dial, no probes, no punches, any window ends, and `failed` is no longer
      listed, while `down` and `lost` are kept, so a loss is still reported. The
      topology that brings `peer` opens the window. If the Zode has no record,
      it logs the link and skips it.
    - When a node's VS-API session starts, its address may just have become
      known, so the visa service sends `setTopology` to each of its policy peers
      that has a live VSS connection, and again at its VSS worker's first
      topology sync (a pair change, rule 13a). Whether the node has a VSS worker
      does not affect its known address (#287).
      Nothing is sent when a session ends. Once a node with no policy address is
      no longer registered (its node actor is removed), the next topology built
      for any reason leaves out its direct links. A node with a policy address
      keeps its direct links whether or not it has a session: its address is
      known from policy.
    - As built, "can work" means a **known, dialable** address: a specific IP
      and a non-zero port, from policy or from the relay's observation. The visa
      service cannot check that the address is reachable. An unreachable address
      (an observation behind a NAT that does not hairpin, or one that a source
      NAT in front of the relay rewrote) gives a failed dial, and the pair falls
      to rule 13a. So does an address of the other family than the Zode's
      substrate address (unless that is the IPv6 wildcard): `dial_interface`
      refuses it, for a dial and for a punch alike. A policy address is the operator's fix.
    - A Zode cannot choose the address its peers dial
      ([#264](https://github.com/org-zpr/zl-zipline/issues/264)). And a
      wrong address only steers where a peer dials: the link still needs the
      peer's CA-signed certificate with the expected CN (rule 3).
    - **LAN fields** (ZBOLT v1.1,
      [#340](https://github.com/org-zpr/zl-zipline/issues/340); ZBOLT.md,
      "LAN candidates").
      A direct link also gets `Link.lanPeer` and `Link.zboltKey` when neither
      end has a policy address, both ends' known addresses have the same IP
      (after canonicalization: two Zodes behind one NAT), and at least one end
      reported a LAN candidate on `connect` or `open`. `lanPeer` is the peer's
      candidate, a private address, unset when only this end has one;
      `zboltKey` is the pair's 32-byte key, the same at both ends. A relay link
      never gets them. They do not change `peer`, and they are not an address
      the Zode dials: see VISA_SERVICE.md, "LAN candidates and pair keys".
13a. **The visa service owns the retry policy: a pair gets two attempts, one with
    each end dialing** (operator decision, 2026-12-23, zl-zipline#382). For some
    NAT pairs only one of the two directions works (ZBOLT.md, "Punching"). For
    each pair the visa service keeps who dials and how many attempts have
    failed:

    | Event | Failed attempts | Who dials |
    |---|---|---|
    | First `failed` that counts | 1 | the other end from now on |
    | Second `failed` that counts | 2: the pair is **failed** | kept |
    | The pair changes | 0 | kept |
    | Both ends report the link `up` | 0 | kept |
    | A `down`, or a policy install | kept | kept |

    A new pair starts with the lower address dialing. After the first failure
    both ends get a topology with `reverseDial` changed, and the other end dials
    once this one has acknowledged it (rule 13b). A failed pair is left out of
    the topology until its count goes back to 0.

    **A pair changes** when a peer reconnects, or a peer acknowledges its first
    topology under a new VSS registration (zl-zipline#287), or in v2 when a
    rendezvous step says the pair can try again. The next attempts start in the
    direction the pair has: the one that worked, if the link was up.

    **A `failed` counts** only if it comes from the end that dials now, is about
    its current attempt, and is not a repeat ("Reporting contract"). One whose
    `attempt` is below the version at which the visa service last proposed the
    pair to the owner is stale and ignored: a newer attempt is already under way
    (zl-zipline#323). One from the other end says nothing about the current
    direction. Every `failed` about a relay link is ignored, so a relay link is
    never left out for that reason.

    A peer's substrate address changes only with a reconnect: it is fixed for the
    life of a VS-API session, and a new one arrives with a rejoin, when the relay
    reports the address it observed on the new initial link (J2).
    (`updateSubstrateAddr` was removed from the schema in #252, after #223 was
    closed.)

    The second failure gives both ends a
    topology without the link, which opens no attempt, so the two can't loop.
    Dropping the link from topology closes it under rule 12.

    **All of this is in memory.** A visa-service restart forgets it, so every
    pair is proposed again with the lower address dialing. A link that is up
    with the higher address dialing stays up (rules 1 and 12). If it later
    drops, the pair spends one failed attempt before the dial changes ends
    again. Accepted: storing the direction would save that one attempt.

    **The first-ack bound.** A pair gets two more attempts that count per VSS
    registration: the node's first topology acknowledgement under a registration
    clears the failed attempts of its pairs, and the topology that follows gives
    the failed pairs back to both ends. A registration starts only on `registerVss` and on a VS-API
    `ping` that finds no worker, never on a link's outcome, so link outcomes and
    retries cannot loop.
    ZBOLT works inside this policy, not beside it ([ZBOLT.md](ZBOLT.md)):
    each proposal, the first, a re-proposal or one with the dial at the other
    end, is one window in which the owner dials and the non-owner punches.

    **A `down` report gets one re-proposal** (zl-zipline#268, visaservice#71).
    When either end of a direct link newly reports it `down` (its previous
    snapshot did not list the peer as `down`), the visa service waits
    `LINK_REPROPOSE_DELAY` (5 s) and then gives **both ends** a new topology
    version: the owner dials again, and the other end, whose links did not
    change, re-arms its side of the link (ZBOLT's punch run and answering window
    restart on every topology it applies). The other end's `down`, and any
    repeated `down`, within the delay coalesce into that one version. When the delay ends, the re-proposal is
    superseded if the pair is failed, the dial has changed ends since the `down`
    (that proposed the link already), the link is up again, policy
    no longer declares it, the owner has no registered VSS (its next registration
    proposes its links), or the pair was proposed to the owner again since the
    `down`. A link listed `down` stays listed, with the same `lost`, while it
    waits for its `peer` (rule 13b): that is no new `down`. Relay links are left
    out: the endpoint redials its initial link itself (rule 11).

    **The bound.** Each re-proposal needs a new `down`, and a link reports `down`
    only after it was `up`. A failed attempt ends in `failed`; the first gives
    the dial to the other end, the second leaves the pair out, and then nothing
    is proposed again. So a pair change or a real `up` buys at most two failed
    attempts that count, one per direction. An attempt that fails just as the visa
    service proposes the link to its owner again does not count (zl-zipline#323),
    and the owner then opens one more window for the newer version. Each newer
    proposal can excuse at most one attempt. It comes from a `down` report (at most
    one re-proposal per end for each loss) or from another change to the owner's
    topology, never from the uncounted failure itself, so the Zode and the visa
    service cannot loop.

### Routing on link state

14. The visa service routes over a topology link only when **both** ends report it
    `up`. A link with no report counts as **down**. This replaces #224's
    transitional "never reported = up" rule; #242 is folded into this work.
15. `down` or `failed` revokes visas over that link, as #224 does today. New visa
    requests then take another path, usually through the relay.

### VS-API session

16. The VS-API session runs over the initial link. When it is lost, the Zode
    reconnects as `VSConnT::reconnect` once its initial link is back. **The visa
    service decides** whether that is enough: it may answer `outOfSync` or
    `invalidOperation`, and then the Zode clears its state and connects as `reset`,
    re-authenticating the machine and user. After either, the visa service re-sends
    topology and anything else the Zode needs. *Built:* "clears its state" means
    the Zode resets every link except the one carrying the VS-API session it is
    resetting, then revokes every visa except those for its own VS-API flows. On
    a relay, each joiner on the other links redials and gets a new hand-off.
    *Built (#292):* the Zode probes the session's liveness with VS-API pings on
    the link keep-alive's budget, no tighter: each ping gets the echo timeout
    (3 s), the next goes out as soon as one misses, and the session is lost
    after the keep-alive's miss count (3), about 9 s from the first unanswered
    ping (which goes out up to 5 s after the last answered one). One slow TCP
    segment therefore no longer costs a Zode its VS-API session; a TCP stall
    that outlasts all three pings still does, even if the link's echoes get
    through. See "VS-API liveness (#292)" under *Implementation status*.
    *Built (#281):* every ping reply, and a successful `authenticate` reply, carries
    `vsNowMs`, the visa service's wall clock, from which the Zode keeps its
    estimate of that clock ("Visa expiry is on the visa service's clock",
    under *Design decisions*).

## Walkthroughs

**Laptop switches networks.** The laptop's old address goes away, so its
initial link stops working. There is no network-change listener: the
keep-alive notices, as for any dead link. After 3 missed keep-alives, about
12 s, the laptop closes the initial link and clears its state (rule 9). Until
then, sends from the old address fail, and each one is dropped and counted;
none stops `ph`. The laptop keeps redialing the relay with backoff (rule 11).
A laptop Zode has a wildcard `self_addr`, so each dial takes the local
address the OS picks for the relay, which is the new network's. Meanwhile the
relay sees a dead link, clears its state and waits. The new initial link goes
through the join hand-off again (rule 11a), and the relay's bootstrap request
carries the source address it observed on that link, the laptop's new address
as the relay sees it (J2). The laptop then reconnects its VS-API session (rule
16), and the visa service either resumes it or demands a fresh login. Policy
gives a laptop no substrate address, so the observation is its substrate
address (rule 13b), and the relay's next topology carries it. Topology arrives again. Direct links that
were up before are attempted once by their owners (rule 13).

**Two reachable Zodes get a direct link.** Both receive `setTopology` naming each
other, with `reverseDial` unset. The lower ZPR address dials (rules 1 and 6), the
higher one accepts it (rule 3), and both report `up` (rules 7 and 8). The visa
service starts routing over it (rule 14).

**The Zode that is not the owner dials anyway**, from a bug or a stale topology.
The owner refuses it after keying because the dialer isn't the owner (rule 3). No
duplicate is possible.

**Only the higher address can dial** (the lower one's peer is behind a hard NAT,
say). After 10 seconds the lower address reports `failed` (rule 6), and traffic
goes through the relay. The visa service sends both ends the link with
`reverseDial` set. The lower address takes the new owner, starts to punch and
acknowledges; the higher one, which has waited without a `peer`, now gets it and
dials (rule 13b). The link comes up and both report `up`, which clears the failed
attempt. If the link later drops, the higher address dials first (rule 13a).

**A direct link can't come up** (a firewall, say). After 10 seconds the owner
reports `failed` (rule 6). Traffic goes through the relay. The visa service
proposes the link once more with the other end dialing; that attempt fails too, and
the visa service stops proposing the link (rule 13a) until something about the pair
changes. When it does propose the link again, the pair has two attempts again. If
the link was up and then went `down` behind a lasting block, the visa service
proposes it again after `LINK_REPROPOSE_DELAY`; that attempt and the one with the
other end dialing fail, and the pair stays on the relay from then on, as above. A
policy install does not bring it back; a restart or rejoin of either end does. `zode-reroute-test.sh` steps 3 and 4 run this case.

**A direct link blips.** The substrate between two Zodes drops for a few seconds.
Keep-alive gives up after about 9-12 s, and both ends report the link `down` (rule
10). The visa service revokes the visas over it (rule 15), and their flows
re-request through the relay. `LINK_REPROPOSE_DELAY` (5 s) after the first `down`
report, the visa service sends `setTopology` to both ends (rule 13a). The owner
redials about once a second for its 10 s window (rule 6). If the outage has cleared,
the link comes back, both report `up`, and new flows take it again (rule 14). No
policy install or restart is needed. This works for an outage that clears within
about `LINK_REPROPOSE_DELAY` + `LINK_UP_WINDOW` (15 s) of the first `down`. After
that the other end dials for one more window, so an outage of up to about 25 s
heals too if the link can come up in that direction. A longer one leaves the pair
failed, as in the walkthrough above. `zode-reroute-test.sh` step 5
runs this case.

**The owner restarts.** It dials again. The non-owner's old link is replaced by
the new one (rule 5), and both report `up`.

## Reporting summary

| Event | Owner reports | Non-owner reports |
|---|---|---|
| Link up, CN verified | `up` | `up` |
| Didn't come up within the timeout | `failed` | nothing (counts as down) |
| Established link lost or closed | `down` | `down` |
| Removed from topology | nothing (no longer in topology) | nothing |

Every listed entry also carries `lost`: the Zode's loss epoch when it last lost
that link while up, 0 if it has not (see "Reporting contract").

## Scope of #250 (decided)

core `feature/zodes` has none of core#104's link code, so #250 builds the Zode link
layer from scratch:

- **`core/`:** initial-link config (relay substrate address plus expected CN,
  generalizing `node_addr`), Zode-to-Zode keying and Hello, the owner and CN rules
  (1–8), the per-link state machine, loss handling (9–12), retry on topology
  (13) and link-state reporting.
- **Schema:** `Link.zprAddr` and `Link.peerCn` become required. That touches
  `vsapi/`, then a `common/` tag, then the visa service and core moving
  their pins together (the fork-era pin rule).
- **`visaservice/`:** rule 13a (stop proposing failed links until the pair
  changes), and rule 14 (unreported = down), which is #242, done alongside.
- **Not in #250:** the relay's bootstrap-visa hand-off (rule 11a) is #252.
  Until #252 lands, #250 is tested with Zodes whose initial link is the visa
  service's own node, the way `node_addr` works today.

## Reporting contract (snapshot semantics)

`reportLinkStates` is a snapshot. A topology link that isn't listed counts as not up.

- **A report is sent until one is acknowledged, and taken when it is sent.** It
  carries `seq`, which increases with every snapshot in the VS-API session, and
  each entry carries the `attempt` it reports on (rule 13) and the loss it last saw
  (`lost`, below). An `ok` answer means the snapshot is committed,
  or was overtaken by a newer one already applied (at or below the last applied
  `seq`): either way the Zode stops sending. A send that times out, loses its
  connection, or is answered `internal` or `temporarilyUnavailable` (the visa service
  could not record it) is sent again after a pause that grows from 500 ms to 8 s,
  as a new snapshot under a new `seq`, taken at that send. The Zode stores no
  snapshot for later: changes made while a send is in flight share the next
  snapshot. `authRequired` ends it: the next session sends a fresh snapshot.

- The owner lists a link as `failed` **only while that link's attempt has ended
  without the link coming up** (the 10 s window ran out). Once a new `setTopology`
  starts a retry, names the other end as the owner (rule 1) or holds the link back
  (rule 13b), the entry is **no longer listed**. If a retry fails too, it is
  listed as `failed` again.
- Every change to the set of listed entries sends a new snapshot. That includes
  `failed` → not listed → `failed`.
- The visa service counts a failed attempt (rule 13a) only on a **new** failure,
  meaning a `failed` entry whose attempt that reporter's previous snapshot did not
  already list as `failed`. A snapshot that repeats an old `failed`, because it was
  sent for some other change before the new topology arrived, does not count
  again. A retry's failure names a newer attempt, so it is new even when the
  snapshot between the two failures was never sent. That prevents a
  re-proposed link from being dropped before it is ever tried. *(Agreed between core
  and the visa service while implementing #250, from a Copilot review finding on visaservice#66.)*
- **A loss is named, not inferred from two snapshots.** Each entry carries `lost`,
  the Zode's loss epoch (a counter of its link losses, F6, that never goes back
  while the Zode runs) at its last loss of that link while up; 0 if it has not lost
  it. A change can share a snapshot with a later one, so a `down` the visa
  service never sees can be followed by an `up`. The visa service treats an entry
  whose `lost` is above the one it stored for that link as "went down", whatever the
  entry's state: it revokes the visas crossing the pair in the report's commit, as
  for a `down`, and if the entry is `down` it is a new `down` (re-proposed), even
  after a `down`. With no stored entry (the session's first report, or after its
  reports were forgotten) the state alone counts. A restarted Zode starts its epoch
  again at 0, but it also rejoins, which forgets its stored reports. So any snapshot
  may replace any older one without losing a transition, and the Zode sends only
  the newest.

## Forwarding over Zode links (#251, design approved 2026-11-12, implemented)

The link layer above decides **which links exist**. This section covers how traffic
**crosses** them.

**The visa service drives all forwarding.** It plans each path and seeds every
Zode on it with that hop's visa: the forward-only visa and its next hop, plus
`prev_hop` since #245. A Zode never picks a route and never agrees teardown with
a neighbour. It does what its visas say.

### Rules

F1. **Egress to a Zode.** When a visa's next hop is another Zode, the egress is the
    **up** Zode link whose peer has that ZPR address. The address is the topology
    `Link.zprAddr` of the entry matched by the peer's verified CN. It never comes
    from the Hello or anything else the peer claims about itself (gap 5).
    The one exception is a joiner until a `setTopology` names its relay: its
    initial link's peer address is the relay address its bootstrap hand-off
    recorded
    (see "The joiner's egress before it has topology" below). F2's
    previous-hop check uses this same lookup, exception included.
    `find_egress_link` matches these links just as it matches local and adapter
    addresses. A next hop with no up link is `DestNotFound`, and the bind is
    refused. **An endpoint's initial link to its relay is always also an entry in
    the endpoint's `setTopology`**, carrying the relay's `zprAddr` and `peerCn`, so
    F1 can always find the relay. That is the path F6's recovery depends on. *(Coordinator call, builder check.)*
F2. **Binding.** Streams bind hop by hop as today: a `Stream ID Request` for the
    `visa_id` walks down the path, and each Zode fills its forwarding (PFT) entry
    when the answer comes back. Keep the loop guard (egress == ingress is
    refused) and refuse when transaction IDs run out, instead of panicking. A
    request that arrives on a Zode link is accepted only from the visa's
    **previous hop** (#253): the visa's `prev_hop` must be set, and F1's
    egress lookup for that address must give exactly the link the request
    came in on. So the address is F1's: the topology `zprAddr` of the entry
    matched by the link's verified CN, or, on a joiner until a `setTopology`
    names its relay, the relay address its hand-off recorded (J4). The link's
    record must be up and point at this connection. An unset `prev_hop`, or a
    link with no address, is refused, with no fallback. A refusal is an error
    `Stream ID Response`; the link stays open. It is logged with its reason
    and counted (`StreamIdRequestRejected`, which counts every refused
    `Stream ID Request`, whatever the reason). An adapter or the local actor
    is a stream's ingress and has no previous hop, so the check does not
    apply to it.
F3. **Both sides of a binding are recorded.** Each binding remembers its ingress
    link and its egress link. Then rule 9 (a lost link clears everything tied to
    it) clears entries on **both** sides, so no forwarding entry points at a dead
    link ID. Losing either side **revokes the visa locally**, not just
    its binding. So at the Zode where a flow starts, the next packet finds no visa
    and F6 applies. *(Coordinator call, builder check.)*
F4. **Teardown has exactly three causes.**
    - The visa **expires**. *Built (#271, #274, #281):* every Zode on the path
      stops forwarding a stream at its visa's expiry, by its estimate of the
      visa service's clock, on every packet; a sweep then frees the visa. See "Visa expiry on every
      use (#274)" under "Implementation status".
    - The visa service **revokes** it. Only the visa service tears a binding down
      administratively, and it tells every Zode on the path directly with a VSS
      revoke. A link going down causes this too (#224).
    - A **link drops**: local cleanup under rule 9, a `down` report, then the
      revocation above.
F5. **No Zode-to-Zode teardown messages.** On Zode links, `Stream ID Withdrawal`
    (ZDP type 5) and `Unbind Egress Stream Indication` (type 13) are neither sent
    nor accepted. Zodes don't use them with each other: the existing NodeToNode
    handlers and the `node::unbind_stream` send path are **removed**, not fixed.
    The message types stay for a Zode's internal links to its own adapter
    and local actor: since #283 the node sends type 13 to its own adapter
    over the local actor link (`Assembly::unbind_local_egress`) to reclaim a
    DLT entry. See "DLT reclaimed on visa removal (#283)".
F6. **Recovery is lazy.** After a revoke, the next packet at the ingress Zode
    finds no visa and sends a `visaRequest`. The visa service plans a route that
    avoids the dead link, usually through the relay. No other recovery signal
    exists. The race where the request beats the `down` report can't happen for
    the Zode that saw the link drop, because its report and its request are
    ordered on one VS-API session. A `down` or `failed` transition is reported
    **at once**, skipping the reporter's coalescing window, and any `visaRequest`
    made after a link loss goes out only after that report has been sent. Other
    Zodes lose their visa only after the visa service already knows the link is
    down. *(Coordinator call, builder check: the 100 ms coalescing would
    otherwise let the request overtake the report.)*
F7. **An unknown Stream ID on a Zode link is dropped silently** and counted.
    This deliberately departs from the RFC's `Destination Unreachable`, for the
    reason the RFC's own editorial note gives: answering would let a compromised
    upstream probe which stream IDs are live. A stale stream ID shows up after
    a link loss or restart, or on a healthy link when expiry or revocation
    removed the downstream entry before the upstream stopped sending; F4 and
    F6, and the upstream's own expiry, already recover from all of these.
F8. **One-address endpoint.** A Zode's own traffic, sent from the address it also
    authenticates with, leaves through a Zode link under F1. Expected to need
    tests only.

### Acceptance (#251)
- Unit tests for F1 (egress by topology address, up links only, Hello addresses
  ignored), F2's guards, and F3 on both sides of a link loss. Also a test that
  a withdrawal or unbind arriving on a Zode link is refused and logged.
- Netns, modelled on the sj branch's `two-node-test.sh`: two Zodes on a direct
  link ping across it under their own identities, the link is dropped, and the
  flow re-routes through the relay after the revoke and re-request.

### Order
#251's code and unit tests can land before #252. Its netns acceptance needs
Zodes with their own VS-API sessions, which only #252's relay join provides. So
that scenario moves to #254, after #252, the same way #250 deferred its two-Zode
scenarios. *(Coordinator call, builder check.)*

### Prior art
`org-zpr/zpr-core` branch `sj/link-state-inter-node` routed between nodes the
same way: it filled the peer's actor addresses so `find_egress_link` matched, and
it relied on visa-service revocation for teardown. It took the peer address from
the Hello, which F1 forbids. #250 replaces its link-layer rework.

## Joining through the relay (#252, design approved 2026-11-12, implemented)

**Bootstrap visas are requested on demand, not stocked ahead of time.** The relay
already has a VS-API session, so it asks for a joining Zode's bootstrap visas
when that Zode's initial link comes up. This is the same idea as a node that
once acted for an adapter docked with it (before #234). The visa service no
longer keeps bootstrap visas for offline Zodes in topology.

The steps below are the approved design. Where the code does something more
specific, or something different, a *Built:* note says so. "Implementation
status" says where the code lives.

### Steps

J1. **The link comes up.** The joiner dials its configured relay (an initial
    link). The relay verifies the joiner's certificate and accepts the link only
    if that CN is in its topology (rule 4). The joiner starts with an empty VS-API
    visa table. *Built:* so does the relay, which has no initial link
    (`VisaTable::new`). Its session to its own visa service runs over `lo` and
    needs no visa (#279, see "The relay hosts the visa service (#229)").
J2. **The relay requests the bootstrap visas.** Once the link is up, the relay
    asks over its own VS-API session for joiner ↔ visa service:VSAPI, in both
    directions. The request names the joiner by its **link-verified CN**. The
    joiner's ZPR address is the relay's topology `zprAddr` for that CN, never
    anything the joiner claims. *Built:* the request is a separate VS-API call,
    `requestBootstrapVisas(peerCn, observedAddr)`, not a `visaRequest` (operator
    decision, 2026-11-13). `observedAddr` is the source address of the joiner's initial link
    as the relay's substrate socket saw it, read from the link that keyed with
    that CN; the relay sends it only while that link is Active for the CN. The
    visa service records it as the joiner's substrate address unless policy
    declares one (#264, rule 13b). The
    answer holds two lists of two visas: `peer` (the joiner's copies) and
    `relay` (the relay's own). The relay waits at most
    `BOOTSTRAP_REQUEST_TIMEOUT` (5 s).
J3. **A narrow rule in the visa service.** A relay may request on behalf of a peer
    with no VS-API session only for a CN in that relay's topology, and only to
    the visa service's VSAPI port. The visa service mints these visas from the
    policy-declared peering, the same authorization `visa_bootstrap.rs` used
    for the stocked visas. Only the timing changes: they are minted on request
    instead of pushed ahead of time. They are **short-lived**: they only have to
    last through authentication. *Built:* the lifetime is 5 minutes
    (`BOOTSTRAP_VISA_LIFETIME`, operator decision, 2026-11-13). The visas carry no session keys.
    Their path is stitched from the peering, `[joiner, relay]`, not routed. They
    are recorded as installed on both Zodes at once, so ingress-last delivery
    (J5a) never holds them back. The refusals and their order are in
    VISA_SERVICE.md, "VS-API calls added for Zodes".
J4. **The hand-off.** The relay sends the two visas in the `Bootstrap Visas`
    message right after Hello. The joiner keeps the strict checks: initial link
    only, no VS-API session yet, exactly two visas, the right five-tuple, Active,
    and never inside Hello. *Built:* ZDP type 146, defined in
    [ZDP.md](ZDP.md) ("Bootstrap Visas"). The relay installs its own copies,
    bound to the link (rule 9), before it sends the joiner's, so the joiner's
    first packet already matches at the relay. The joiner installs both visas
    bound to the link, and a refused hand-off closes the link. *Built (#253,
    operator decision, 2026-11-13):* the joiner also refuses a pair whose reverse visa's
    `prev_hop` is unset or is not the forward visa's next hop, the relay
    address the hand-off records (`HandoffError::PrevHopMismatch`). The relay's
    `Stream ID Request` for that visa would otherwise be refused at bind time
    (F2), a silent J10 rejoin loop.
J5. **Authentication.** The joiner authenticates as a node over the bootstrap
    visas, or reconnects (`reconnect` vs `reset`: the visa service decides, R16).
    *Built:* the joiner connects only once a hand-off is installed, and after a
    rejoin only once a new one is. It reports its link states right after
    `connect`, before `registerVss`, and retries `registerVss` on `internal` up
    to 5 times, 1 s apart: its link to the relay is routable only once both ends
    have reported it (rule 14).
    - **J5a.** When it succeeds, the visa service issues the Zode its **own VS-API
      visas** (Zode ↔ visa service:VSAPI, both directions), bound to the
      authenticated node, with a normal lifetime. The Zode switches to them at
      once. *Built:* they are minted through the ordinary visa-request pipeline
      on `authenticate` and on `open`, and they reach the Zodes by VSS push, not
      in the call's answer. Each Zode on the path except the ingress gets its
      copy first, and the ingress copy goes last, once the others have acked
      (operator decision, 2026-11-13). "Switches at once" is J11: the new visa supersedes the
      bootstrap visa, and the ingress rebinds the live stream onto it. A failed
      issue is retried every second, for the same session only, until it
      succeeds, the session is replaced, or `BOOTSTRAP_VISA_LIFETIME` has
      passed. The relay that hosts the visa service gets no J5a visas, and no
      J5b or J9 visas either: its session and its VSS connection run over `lo`
      (#279). The visas carry no session keys (see "Design decisions").
    - **J5b.** On `registerVss`, the visa service issues the **VSS visa** (visa
      service → Zode's VSS port), as today. *Built:* a new VSS visa on every
      `registerVss`, even when an older one is still installed. The answer to
      `registerVss` carries only the Zode's copy of it.
    - **J5c.** The bootstrap visas are left to expire. They only carried the
      authentication exchange. *Built:* issuing a core visa never revokes
      the visa it supersedes (see J9). On the Zodes the bootstrap visas also go
      when the link they arrived on goes (rule 9).
J6. **Every return is a join** (rule 11a). A new initial link means a new request
    and a new hand-off. Nothing waits in the visa service for an offline Zode, so
    bootstrap visas expiring while a Zode is away is never a problem. *Built:*
    each request first ends the joiner's previous join in the visa service: it
    revokes every visa between the joiner and the visa service, and if the
    joiner still has a VS-API session, it ends that session (see "Settled after
    the builder check").
J7. **If the relay can't reach the visa service**, it can't request visas. It
    closes the link instead of handing off, and the joiner retries with its
    initial-link backoff. *Built:* so does any refusal, a timeout, a failed
    install of the relay's own copies, and an answer that cannot be sent in one
    message. There is no retry. An answer for a link that dropped while the
    request was in flight is dropped.
J8. **`Link.visas` is removed from the schema.** Topology no longer carries
    bootstrap visas: vsapi, then a common tag, then the pins move together (BUILD.md
    rule 6). *Built:* vsapi#6 and common#15, tag `zl-v0.32.0-zodes.4`. The
    capnp ordinals after each removed member were renumbered, with no
    placeholders and no backwards compatibility (operator decision, 2026-11-13).

### Settled after the builder check *(coordinator calls)*

- **The joiner's egress before it has topology.** Bootstrap visas are bound to
  the initial link they arrive on. The joiner records the relay's ZPR address
  from the forward bootstrap visa's next hop, as that link's peer address.
  This is the one exception to F1's "address from topology", and it holds only
  until the Zode's first `setTopology`, which then includes the relay (F1).
  *Built:* once a `setTopology` names the relay, the exception ends for the
  life of the node, across redials. If the two addresses differ, the topology
  wins, with a warning.
- **Who may request on someone's behalf (J3).** In v1 that is only **the node the
  visa service docks on**: one relay, one hop from the visa service. This
  matches `visa_bootstrap.rs` and an operator decision of 2026-11-11. A Zode reached over a direct link never
  qualifies, so the non-transit rule holds. Multiple relays, and relays that
  don't host the visa service, are deferred.
- **A rejoin before the visa service has noticed the old session is gone.** The
  relay's on-behalf request is the proof: one link per peer (rule 5) means the
  relay holds no other live link for that CN. So the visa service tears down
  the old session state and mints the bootstrap visas, instead of refusing.
  *Built (operator decision, 2026-11-13):* the old session's handles fail from then on, its VSS
  worker is stopped, and its link-state reports are forgotten, so its links are
  down until it reports again (rule 14). The node actor and its adapters stay,
  so a `reconnect` can still succeed (R16).
- **`reconnect` after a link wipe.** A rejoin may still be `reconnect`: the
  Zode's identity and local actors survive. But the visa service treats every
  visa it pushed to that Zode as **not installed** and pushes them again,
  including the VSS visa. Rule 9 cleared those bound over the lost links on the
  Zode. *Built differently
  for the core visas:* the previous join's VS-API visas and VSS visas are
  revoked, not pushed again. The rejoin brings new ones (J5a, and J5b on the
  next `registerVss`). Every other visa is marked not installed and pushed
  again. Since zl-zpr-vsapi#8 (#264, folding in #260) the comment on
  `requestBootstrapVisas` in `vs.capnp` says so too.
- **The `Bootstrap Visas` message** is a new ZDP control message, type 146
  (the value core#104 used), defined in [ZDP.md](ZDP.md). Its body holds
  exactly two visas.

### Keeping the core visas alive (operator approved 2026-11-12)

The three core visas from J5a and J5b are what the Zode needs to talk to the visa
service at all. If they lapse, the Zode can't send a `visaRequest` (that needs
VSAPI), and the visa service can't push anything (that needs VSS). So F6's
"re-request on the next packet" cannot renew them.

J9. **The visa service renews them.** It re-mints a Zode's three core visas
    before they expire, at about two-thirds of their lifetime, and pushes them
    over VSS while the current VSS visa is still valid. The Zode installs the new
    ones and lets the old ones expire. *Built:* the check runs on every VSS
    worker heartbeat (800 ms). For each core five-tuple it takes the newest visa
    still grantable to the Zode, and once that visa has passed `RENEW_AT`
    (2/3 of its lifetime, operator decision, 2026-11-13), mints a new one, delivered ingress last
    like J5a. Issuing or renewing a core visa never revokes the one it
    supersedes, which expires on its own. No recheck of live visas (a policy
    install, an attribute change) revokes a core visa while the Zode's join
    stands. One whose path loses a link or a transit node is revoked like any
    visa, and all of a Zode's core visas are revoked when its join ends (a rejoin or
    a disconnect). A failed mint
    or push is retried on the next heartbeat.
    *Not renewed:* the visa for the Zode's replies on the VSS connection
    (`Zode:VSS → visa service`, any port). The Zode asks for it itself, so when
    it expires, at every hop at once, the next packet asks for a new one. A
    recheck keeps it as it keeps the core visas (#385): without it the Zode
    cannot acknowledge a push.
J10. **Fallback: a broken session means rejoin.** If a Zode's VS-API session
    fails for any reason, including its core visas lapsing, it closes its
    initial link and dials it again. That is J1–J6: fresh bootstrap visas, then
    reconnect or re-authentication. There is always a way back, and only one
    recovery path to test. *Built:* the triggers are a failed `connect`, a
    failed `registerVss` (after its retries), the VS-API run loop exiting (which
    is how an `authRequired` handle shows up), and losing the initial link.
    The Zode closes the link once, and its record redials. The relay that hosts
    the visa service has no initial link: when it loses its session, it just
    reconnects over `lo`, with no visa (#279).
    *Built (#284):* a Zode that the visa service removed while it was still
    alive (rule 11b, for example a partition longer than the grace) takes the
    same path with no manual step. The rejoin's `requestBootstrapVisas` finds
    no actor and simply mints the hand-off, the `reconnect` is answered
    `outOfSync` ("no state"), and the Zode then connects as `reset`.

### Moving a live connection onto newer visas (operator: supersede and rebind)

**Core tenet: visas are immutable** (operator). Once granted, a visa is never changed: not its expiry, not its binding to an actor, nothing. Renewing or upgrading a visa always means issuing a **new** visa, and the old one is revoked or left to expire. A visa ID from the visa service always names the same visa: a Zode never compares two visas with the same ID, and when asked to install an ID it already holds it drops the incoming visa and answers success, so install is idempotent for the visa service (operator decision, 2026-11-13).

J11. The visas from J5a (after authentication) and J9 (renewal) have the **same
     five-tuple and role** as visas the Zode already uses for a live VS-API or
     VSS connection. A newer visa for an identical five-tuple and role (request
     or reply) **supersedes** the older one. Visas of different roles never
     supersede one another, even with the same five-tuple: both ends learn a
     stream's role when it is bound, and a rebind does not tell them a new one.
     Each Zode on the path moves the existing stream binding onto the
     new visa ID **atomically**: a `Stream ID Request` for the new visa ID goes
     down the path, and each hop swaps its forwarding entry once the answer
     comes back, so packets are never left without a binding. Only then does the
     older visa stop being used, and it expires on its own. If the rebind fails
     at any hop, the old binding stays until it expires. If that kills the
     session, J10's rejoin recovers.
     This is general: it applies to any visa replacement with the same
     five-tuple and role, not only the core visas.
     *Built differently at non-ingress hops (operator decision, 2026-11-13):* only the ingress
     swaps its forwarding entry. It sends the `Stream ID Request` for the new
     visa and, when the answer comes back, moves the stream onto the new next
     hop under the same Stream ID. Every other hop binds the new visa as an
     ordinary F2 bind, a new forwarding entry beside the old one, and keeps the
     old entry until the old visa is revoked, a link it crosses drops, or the
     expiry sweep frees it after its expiry and the stream-ID grace (#274;
     it forwards nothing from the expiry on).
     Expiry stops a stream at every hop (#274): from the visa's expiry on,
     each Zode drops its packets. The expiry sweep frees the visa at the
     ingress on its first run after the expiry, and at other hops on its
     first run after the stream-ID grace
     (see "Visa expiry on every use (#274)"). So "the old binding stays
     until it expires" above holds literally: a stream whose rebind failed
     stops at the old visa's expiry. A commit moves the ingress PFT entry
     onto the new visa's expiry with its next hop, and refuses a new visa
     that has already expired. *Built:* the rebind is refused, and
     counted as `RebindFailed`, when the new visa's session keys differ from
     the old one's, since the requestor still holds the old keys.
     A failed rebind is not retried. When the next hop grants a rebind whose
     target a still newer visa superseded while it was in flight, the commit
     is refused, but that stale commit is **not counted as a failure**: the
     newer visa's own rebind, started when that visa arrived, is the one
     that moves the stream, and it can still fail on its own (different
     session keys, say), which counts then. The stale commit is logged at
     INFO (#271, operator decision, 2026-11-18). A refused commit with no newer
     successor, and a next hop that refuses the rebind itself, still warn
     ("stays on visa") and count `RebindFailed`. The supersede of zb's
     bootstrap visas by its J5a visas runs in netns in `zode-link-test.sh`
     (join, restart and forced-drop rejoin), which also checks that no rebind
     fails and that the relay holds no VS-API or VSS visa (#279). `zode-rejoin-test.sh` (#271) sends two
     concurrent queries per round to a UDP service, whose reply visas
     (`zc:53 -> zb:*`, a wildcard port) share a five-tuple and role and can
     supersede one another at zc.

### Answered at the planning gate

The design left two items open: how the on-behalf-of identity is carried, and
the bootstrap lifetime with the J9 threshold. The operator's planning decisions for #252
(2026-11-13) answered them, along with the choices the code forced:

- **On-behalf identity:** a separate VS-API call,
  `requestBootstrapVisas(peerCn)`, rather than an optional `onBehalfOfCn` field
  on `visaRequest`. The narrow J3 rule sits in one handler, the visa service
  derives both five-tuples from the CN, and the relay gets its own copies in
  the same answer.
- **Lifetime and threshold:** bootstrap visas live 5 minutes; core visas
  are renewed at 2/3 of their lifetime.
- **Delivery:** J5a and J9 visas always go by VSS push, ingress copy last,
  because J11 has no retry.
- **A rejoin with a live session:** end the session and revoke its core
  visas, mark the Zode's other visas for a new push, and keep the node actor,
  so `reconnect` still works.
- **Schema removals:** renumber the later ordinals as a flag day, with all
  pins moving together.
- **The relay:** it gets J5a/J9 visas like every Zode, and grants itself
  its VS-API pair again whenever it loses its session. *Superseded by #279:*
  the relay gets no core visas and grants itself none (see "Design
  decisions").
- **Netns scope:** the join and rejoin go into `zode-link-test.sh`; the
  two-joiner and wrong-CA scripts are #254. *Done in #254:*
  `zode-join-test.sh` and `zode-wrong-ca-test.sh`.
- **Core CI:** core takes the visa service from a pre-release cut from the
  visaservice PR's head while the set is open (BUILD.md).
- **J11 per hop:** only the ingress swaps its forwarding entry (see J11).

## The relay hosts the visa service (#229)

The relay Zode and the visa service share one host, one network namespace and
one TUN. `vs.zpr` has no adapter of its own.

- **One TUN, two addresses.** The relay's `zpr_addr` lists its own address
  first and `vs.zpr` (`fd5a:5052::1`) after it. `zpr_addr[0]` stays the
  relay's own address everywhere: its VS-API session and the source of that
  session, its VSS listener, and link ownership. `ph zode` applies every
  `zpr_addr` entry to the TUN at startup if it is missing
  (`Assembly::ensure_local_zpr_addrs_on_tun`), and it never removes them at
  exit.
- **The visa service is a local actor of the relay.** Every `zpr_addr` entry
  is a local-actor address, so flows between `vs.zpr` and a Zode enter and
  leave at the relay's local actor, the way the relay's own flows do (F8).
  Endpoints reach the visa service through the relay: a packet from zb to
  `vs.zpr` reaches the relay's local actor, and the relay writes it to the TUN.
- **The relay's sessions with the visa service stay in the host**
  (`git show 0686fd8:docs/plans/2026-11-11-zodes.md` in org-zpr/zipline,
  §7 check 1). `vs.zpr` is a local address, so the kernel routes the relay's
  VS-API session to `vs.zpr`, and the visa service's VSS session to the relay,
  over `lo`. Those packets never reach the TUN or `ph`. The visa service's VSS
  sessions to other Zodes leave from `vs.zpr` (VISA_SERVICE.md, "Outbound VSS
  connections bind `vs_addr`") and go out through the relay's TUN.
- **Every client on the relay host binds its source.** With two addresses on
  one interface, the kernel picks `vs.zpr` as the source of an unbound
  connection to `vs.zpr` (RFC 6724 rule 1), and the address added last for
  other destinations. So the relay's VS-API connection binds `zpr_addr[0]`
  (`VSConn`, every Zode, operator decision, 2026-11-13), the visa service's VSS and proxied
  JWKS connections bind `vs_addr`, and a future ZPRnet client on the relay
  host must bind too. `ph` does not deprecate `vs.zpr` (`preferred_lft 0`).
- **Startup order.** The TUN carries both addresses, then `ph zode` starts,
  then valkey and the visa service. The visa service's VS-API and admin
  listeners bind `vs_addr`, so `vs.zpr` must already be on the TUN. If
  `vs_addr` is not local, the `v0.22.0-zodes.9` release logs an error, ends
  the listener task and keeps running; since visaservice#70 (1037ac7,
  [zl-zipline#266](https://github.com/org-zpr/zl-zipline/issues/266)) on its
  `feature/zodes`, `vs` exits with status 1 instead. The relay's VS-API connection retries until the visa service
  listens (`run_with_reconnect`). In netns, `ph` applies both addresses and the
  harness waits for `vs.zpr` on `tun0` before it starts the visa service.
  ZIPLINE's relay container (`zipline-relay-<id>`, [org-zpr/zipline#252](https://github.com/org-zpr/zipline/issues/252))
  pre-creates a persistent TUN with both addresses, so restarting `ph` never
  takes `vs.zpr` away from a running visa service. The netns test
  `zode-relay-restart-test.sh` checks this
  ([zl-zipline#276](https://github.com/org-zpr/zl-zipline/issues/276)): it
  kills and stops the relay's `ph` and starts it again while the visa service
  keeps running. Then the container starts `ph zode
  --relay true --forwarding true`, valkey (127.0.0.1 only) and, once valkey
  answers PING, the visa service. If the visa service is not listening on
  `vs.zpr` (VS-API 5002, admin 8182) within 30 s, the container exits and
  Docker restarts it. That check stays now that `vs` exits on a failed bind
  ([zl-zipline#266](https://github.com/org-zpr/zl-zipline/issues/266)): it
  still bounds a `vs` that runs but never listens (zipline
  `docs/decisions/deploy.md`, 2026-11-19).
- **No Zode accepts an adapter dock, so neither does the relay.** Dispatch
  refuses and counts (`UnknownPeer`) any first handshake that is not a Zode
  handshake, so a relay or a Zode accepts Zode links only. An operator decision of
  2026-11-13 first closed the visa service's own adapter dock on a relay; zl-zipline#234 removed
  adapter docks everywhere.
- **The relay holds no visas for its own sessions** (#279). Its VS-API
  session and the visa service's VSS connection to it run over `lo`, so a visa
  for either would match no packet. `ph` grants it none, and the visa service
  mints it no J5a, J5b or J9 visa.
- **The visa service knows the relay as its docking node.** It authenticates
  itself at startup. With no adapter, the first node to authenticate becomes
  the node the `vs.zpr` actor docks on (VISA_SERVICE.md), and that is always
  the relay. That node is the one it issues no core visas
  (`visa_bootstrap::is_relay`).

## Left to the builder

- The link-up timeout: 10 s is the default. It is a constant with a comment.
  It started at 5 s (my call); the operator raised it to 10 s on 2026-11-14, because the
  non-owner can learn the link about 4 s after the owner (see Deviations).
- The initial-link backoff schedule: start around 1 s, double, cap around 30 s,
  with jitter (my call).
- Where the per-link state machine lives in `ph`, and its exact state names. The
  states have to cover at least: dialing, keying, CN check, up, closing, closed.
  Every transition gets a unit test, and the rules above are the acceptance criteria.
- How rules 9 and 12 find "state tied to a link". Recommended: hang everything
  link-scoped off one per-link object, so dropping it clears everything.

## Design decisions

Decisions taken while #252, #253 and #255 were built, each an operator
decision unless marked otherwise.
The planning answers are in "Answered at the planning gate" above.
The master plan these issues implemented is retired; its text is
`git show 0686fd8:docs/plans/2026-11-11-zodes.md` in org-zpr/zipline, umbrella
[zl-zipline#216](https://github.com/org-zpr/zl-zipline/issues/216), and its
still-open items are under "Deferred" at the end of this section.

**A bootstrap visa is rechecked against its peering, not its route** (operator
decision, 2026-11-13). A policy or attribute sweep rechecks every live visa. A bootstrap
visa was minted from the policy peering, not from policy evaluation, so the
sweep asks the same questions the mint asked: the visa's holder is still the
relay, and the relay's topology still names the joiner by the CN policy gives
the joiner's address. Route and link state play no part. They cannot: a
rejoin of a Zode with a live session forgets that Zode's link reports (J6), so
it has no route until it reports again. A routed recheck in that window would
answer `NoRoute` and revoke the very pair the rejoin needs. A policy that
drops the peering or the joiner's CN still revokes the pair. Known limit: the
visa does not record the CN it was minted for, so a policy that only renames
the joiner keeps the pair for the rest of its 5-minute life. The rejected
options were skipping bootstrap visas in the sweep (a removed peering would
not end them) and a follow-up issue (a badly timed sweep would break rejoins
until it was fixed).

**A node's core visas carry no session keys** (operator decision, 2026-11-13). J11 refuses to
rebind a live stream onto a visa with different session keys, because the
stream's requestor still holds the old keys. A bootstrap visa cannot carry
keys: the joiner has not authenticated, so it has registered no A2A key yet.
So the visas that supersede it, the J5a VS-API pair, the J5b VSS visa and
their J9 renewals, carry none either. Otherwise the J5a supersede could never
happen, and every joiner would rejoin each time its bootstrap pair expired.
The visa service applies this to every flow between itself and a node, in
one place (`session_key_for`). Visas between two nodes keep their keys. This
traffic is the VS-API and VSS connections, which have their own TLS. That
TLS authenticates neither end, by decision while the visa service runs on
the relay and the relay is the only transit node; see SECURITY_MODEL.md,
"Design decisions", and [#335](https://github.com/org-zpr/zl-zipline/issues/335).
Rejected: letting core rebind across a key change for node-to-VS flows only
(a special case in J11's guard), and accepting a rejoin every 5 minutes.

**A policy pass never waits on a node's VSS** (operator decision, 2026-11-13). The policy pass
runs on the visa service's single event worker. It used to wait for every
node's `setTopology`, `setServices` and `requestAuthentication`. A policy
that removes a joiner's link to the relay cuts the joiner off, and each of
its calls then waited out the 10 s RPC timeout, so the next policy install,
even one that restored the link, waited behind them: 21–50 s, and sometimes
minutes. #252 made this reachable, because a joiner now has a VSS
connection. Now:

- Each node's pushes run in a detached task of their own, in order: topology,
  then services, then the re-authentication request. A slow or unreachable
  node delays only its own pushes.
- The pass sends nothing to a node that a link it took down has cut off: an
  end of such a link with no route from the node the visa service docks on.
  That node's VSS worker is stopped. The node finds its session broken and
  rejoins (J10).
- Stopping a VSS worker never waits on the worker's queue.

No lock is held across a VSS call. Two passes' pushes for one node may
interleave, which is harmless: a `setTopology` or `setServices` makes the
worker re-send the current state at its next heartbeat.

*History.* The policy pass and its detached pushes are gone since the
control journal (org-zpr/zl-zipline#354). The promise stands, kept another
way: a policy install is one operation on the journal's applier, which
records what each node should hold and nudges its VSS worker; the worker
builds every push from current state when it sends and sends until acked,
and a cut-off node's registration is forgotten and its worker stopped
before the new policy is published (docs/VS_CONTROL_JOURNAL.md, "A push is
built when it is sent", "One delivery record per node").

**A Zode binds a `Stream ID Request` only from the visa's previous hop**
(gap 7, #253, operator decision, 2026-11-13). Decided:

- **One address, F1's** (operator decision, 2026-11-13). The check runs F1's egress lookup in
  reverse: `find_zode_egress_link(prev_hop)` must return the link the
  request arrived on. After topology that is the topology `zprAddr` for the
  verified CN; on a joiner until a `setTopology` names its relay, the relay
  address from the hand-off. The record must be up and point at this connection, so the old
  connection of a CN replaced under rule 5 is refused. Rejected: a second
  link-to-address helper that ignores record state (two definitions to keep
  in step).
- **It sits with the other F2 guards**, in `prepare_next_hop_bind`, first
  after the visa and egress lookup, and before the loop guard. Every bind
  path that can see a Zode requestor goes through it. A J11 rebind starts
  only at an adapter or local-actor ingress, and its `Stream ID Request` is
  checked at the next hop against the new visa's `prev_hop`.
- **The visa-by-ID fetch runs before the check**: `prev_hop` is in the visa.
  The cost is bounded: the visa service returns only this Zode's own copy
  of a visa on its path, when the VSS push would deliver it now or already
  has ([#262](https://github.com/org-zpr/zl-zipline/issues/262)), and the
  requestor's transaction IDs bound its open requests.
- **A refusal keeps the link open**: it is an error `Stream ID Response`,
  not the handler-error path F5 uses.
- **One counter for every refusal** (operator decision, 2026-11-13): `StreamIdRequestRejected`
  ("Stream ID Request Rejected") counts every refused `Stream ID Request`:
  the previous-hop check, the other F2 guards, no egress, a visa denial,
  and rule 9's refusal of a bind pending over a lost link. The log line
  carries the reason; the previous-hop line says "not the visa's previous
  hop". `zode-link-test.sh` asserts that no previous-hop refusal is logged
  on the relay or the joiner, and that the counter is zero on both until
  the first scenario that breaks a link.
- **J4 refuses a mismatched pair** (operator decision, 2026-11-13), see J4.
- **Symmetric visas stay separate**
  ([#246](https://github.com/org-zpr/zl-zipline/issues/246)). A request
  from a visa's next hop is refused, which is #246's recorded state; #246
  will extend this one check when it defines reverse binding.
- The core PR and this document merge together (operator decision, 2026-11-13).

**`Link.peer` is optional, and a link without it is not dialed** (#255, operator decision,
2026-11-13). A relay must hold a joiner's CN before the joiner connects (rule 4, J2).
A joiner with no substrate address in policy, such as a laptop that changes
networks, has not reported one yet at that point, so the relay's `Link` for it
has nothing true to carry. The relay never dials that link, so the field is now
optional in `vs.capnp`. `common/` decodes an unset `peer` as `None`, and
refuses a set one with an unspecified IP or port 0, so there is no sentinel on
the wire. Rejected: a `[::]:0` placeholder on ends that do not dial (a
fallback, which the no-backwards-compatibility rule forbids), requiring every
endpoint to have a policy address (an endpoint that changes networks cannot
have one), and leaving the link out until a follow-up (no such endpoint could
join).

**A reported address comes from the node's session, and a session start
re-proposes the node's links** (operator decision, 2026-11-13). An address changes only by a
rejoin (rule 13a), so a session start is the one moment a peer's link can
become possible. The visa service then sends `setTopology` to the node's policy
peers that have a live VSS connection. This replaces what visaservice#65 did
with `updateSubstrateAddr`. Nothing is sent when a session ends. *Superseded in
part by #264 (below):* the node no longer reports the address, the relay's
bootstrap request replaces it at a rejoin.

**Relay links are always proposed; direct links need both addresses** (operator
decision, 2026-11-13). The relay link is the joiner's way in, so it cannot wait for an
address. A direct link is proposed only when both ends are known: the owner needs
the address to dial and the other end to punch, and either end may be asked to
dial. A pair that cannot reach each other at those addresses falls to rule 13a.

**A failed direct link is tried once more with the other end dialing**
([#382](https://github.com/org-zpr/zl-zipline/issues/382)). Behind a hard NAT a
Zode can often dial out but not be dialed, so with a fixed dialer such a pair's
direct link depended on which end had the lower address. Rule 13a has the policy.

- **An `up` resets the attempts** (operator decision, 2026-12-23). Each pair
  change and each real `up` buys at most two attempts, one per direction. The
  direction is kept, so a later loss starts with the one that worked.
- As built, the bound is on failures that count; see rule 13a, "The bound".
- **The wire field is one Bool, `Link.reverseDial`, the same at both ends**
  (operator decision, 2026-12-23). False or unset, the lower address dials;
  true, the higher one.
- **Only the current dialer's `failed` counts.** A late `failed` from the end
  that dialed before would otherwise use up the other end's attempt.
- **An up link outlives any topology that still names its peer**, even one that
  names the other owner or has no `peer`. A visa-service restart forgets the
  direction and counts every link as down until both ends report, so without
  this rule it would close links that work.
- **The direction is not stored** (rule 13a, "All of this is in memory").
- **No version check.** A Zode built before `reverseDial` ignores it, so an
  attempt with the higher address dialing cannot succeed, and the pair stays
  on the relay. If the higher address is the old one, it neither dials nor
  reports `failed`, so the dial does not change ends again until the visa
  service restarts or that Zode is upgraded.
- **Pairs that stay on the relay:** two Zodes both behind hard NATs, and one
  behind a hard NAT whose peer's router filters by IP and port (ZBOLT.md,
  "Deferred").

**The relay is the node the visa service docks on, not the policy's `vsdock`
flag.** zplc sets the `vsdock` join flag on every node today (the "Not all nodes
are VS docks" TODO in `policybuilder.rs`), so using it would make every link a
relay link. `visa_bootstrap::is_relay` is the test `requestBootstrapVisas`
already uses (visaservice#68).

Operator decisions of 2026-11-13
([#229](https://github.com/org-zpr/zl-zipline/issues/229)):

**The relay lists `vs.zpr` explicitly**. A relay must list
`fd5a:5052::1` in `zpr_addr` after its own address. Startup refuses a relay
without it, a relay that lists it first, a duplicate address, and a node that
is not a relay but lists it. Each refusal names the fix. Rejected: deriving
`vs.zpr` from `relay = true`, which hides the TUN's second address behind a
flag. ZIPLINE writes the address into the config, so the addressing is
visible there.

**Every node binds its own address for VS-API**. One code path, and the
session always comes from the address the node claims. If the address is not
on the TUN yet, the dial fails and `VSConn` retries; there is no fallback to an
unbound connect. Rejected: binding only on a relay, a special case that leaves
joiners with a kernel-chosen source.

**The adapter-docked visa service is retired on a relay**. A relay closed
a dock from the visa service's adapter, and every Zode netns script runs the
co-located relay, with J7 tested by stopping the visa service (SIGSTOP and
SIGCONT). zl-zipline#234 then removed adapter docks and the adapter-docked
`one-node-*` scripts: no Zode accepts a dock now.

**The relay holds no visas for its own VS-API and VSS flows** (#279). Both run over `lo` and never reach `ph`, so every such visa was dead: the
pair `ph` granted itself (IDs 1 and 2, re-granted when the session was lost)
and the J5a, J5b and J9 visas the visa service minted for the relay. All are
gone, end to end. The visa service recognises the relay as the node `vs.zpr`
docks on and checks that one predicate once each in J5a, J5b and J9; the
relay's `registerVss` reply carries no visa. In `ph` every node starts with an
empty table, and the exceptions that spared IDs below `MIN_VISA_ID` from a
link's revocation are gone with the pair. This replaces the operator decisions of 2026-11-13
that kept the visas until #234 retired adapters. If the visa service
ever runs off the relay, or is reached over a transit path, the relay needs
VS-API visas again, and that work brings them back.

**Bind, never deprecate.** Following #228, `ph` does no `preferred_lft`
handling on the relay's TUN; every client that matters binds its source.

Decisions for #271
([#271](https://github.com/org-zpr/zl-zipline/issues/271)):

**A Zode enforces visa expiry when it matches a flow, with no sweep**
(operator, 2026-11-18). *Extended by #274 (below):* expiry is
now checked on every use of a visa, the bind commit refuses an expired
visa, and a sweep frees expired visas. The bullets marked *Superseded* no
longer hold. `ph` never enforced expiry when binding a flow
(J4 checks only a bootstrap hand-off), while the visa service
forgets a visa when it expires, so no revocation can reach an expired copy
afterwards. The fix checks expiry where a Zode uses a visa for a new
binding:

- **Each hop checks once, at its lookup.** The ingress checks at its
  match; a transit hop when it handles the `Stream ID Request`, against
  the visa it holds or, if it must fetch it by ID, at the visa service's
  live lookup. *Superseded (#274):* `VisaTable::bind` now refuses an
  expired visa too, so a bind that commits after the expiry fails, and
  the fast path drops every packet from the expiry on.
- **At a flow's ingress, an expired visa is ejected.** `match_traffic`, the
  one lookup every new flow from an adapter or the local actor goes through,
  removes an expired visa through the one removal path (`revoke`: bindings,
  PFT entries, J11 indexes) and looks again. Unless that lookup finds a
  live visa, the Zode asks the visa service for a new visa (F6). The adapter streams that were
  bound under the ejected visa are withdrawn, outside the visa-table lock,
  so the adapter's next packet binds afresh. This is the "tears down the
  tethers to its adapters" of VISA_SERVICE.md.
- **Further down the path, a `Stream ID Request` for an expired visa the
  hop holds is refused**, and the visa is neither ejected nor fetched again by ID. Its
  live transit streams come from an upstream Zode that no withdrawal reaches
  (F5), so freeing their stream IDs here could hand one to an unrelated
  stream while that Zode still sends on it. The visa service has forgotten
  the visa, so a fetch would find nothing. The ingress Zode recovers by
  ejecting its own copy at its next match.
- **No periodic sweep.** *Superseded (#274):* every packet is checked
  against its visa's expiry, and `VisaTable::handle_expirations` is the
  expiry sweep, run from the link keep-alive. The visa service still
  cannot revoke an expired visa: it has forgotten it.
- **A rebind superseded mid-flight is no failure** (operator, 2026-11-18): see J11.

Rejected: a periodic sweep in this fix (#274 then made expiry a check on
every use of a visa, with a sweep that only reclaims); ejecting an
expired visa at a transit hop's by-ID request (stream ID reuse, above);
fetching an expired visa again by ID (the visa service no longer has it);
and revoking a visa locally when a next hop refuses it with "visa N not
found" (that is [#257](https://github.com/org-zpr/zl-zipline/issues/257)'s
question, and the match-time check already ends the expired case).

**A new flow takes a request visa first** (operator decision, 2026-12-24;
[#384](https://github.com/org-zpr/zl-zipline/issues/384)). A Zode can hold a
request visa and a reply visa that both match a flow's first packet. The
receiving Zode checks the role (SECURITY_MODEL.md, "The receiving Zode enforces
a visa's role"), so a request sent under a reply visa can be dropped. The
ingress Zode therefore chooses in a fixed order (`held_visa_for`):

1. A held request visa, or an ICMP visa, which has no role.
2. Otherwise a held reply visa, except for a packet that opens a TCP connection.
   For a UDP packet, only if the record below holds the request it answers.
3. Otherwise it asks the visa service, and binds the flow under the visa it is
   granted. If an opening is granted a reply visa, by a visa service that
   ignores `PacketDesc.opening`, the Zode installs the visa and refuses the
   bind.

An expired match is ejected and the choice is made again, as above. Among
matching visas of one role, the one with the highest ID wins.

- **An opening on a bound five-tuple.** The sending table (ELT) keeps a flow's
  stream until that stream is withdrawn, long after its TCP connection has
  closed. If a packet that opens a TCP connection meets a reply stream there,
  the Zode removes that table entry and treats the packet as a new flow, in the
  order above (`remove_active_reply`). An entry bound for requests is used, and
  one still waiting for its bind is kept.
  - *The old stream* stays bound, unused, until its reply visa ends. Like any
    idle stream, it moves onto a visa that supersedes that one (J11). Its
    withdrawal then finds no table entry, or leaves the new one alone, because
    the new stream has another ID.
  - *If the new bind is refused*, no table entry is left. The next packet that
    is not an opening binds again under the reply visa, which the Zode still
    holds, so a refused opening does not end the replies on its five-tuple. They
    are dropped only while the opening's bind is pending.
- **The record of received UDP requests.** UDP has no flag that tells a reply
  from a new request. So the Zode notes each UDP packet it delivers on a request
  stream, just before delivery, under the exact five-tuple of the reply. Choosing
  a held reply visa takes the entry out. The record is a fixed table of 16,384
  keyed hashes in memory, and a new entry overwrites an old one in its slot.
- **The record is a hint, never a permission.** A lost entry costs one visa
  request. A wrong or old one can only pick a reply visa that the flow matches
  anyway, and the receiving Zode still checks each packet.
- **Rejected:** asking the visa service whenever only a reply visa fits. A DNS
  server would then need a visa request for nearly every lookup.

Decisions for #234
([#234](https://github.com/org-zpr/zl-zipline/issues/234)):

**AAA kept, unused** (operator, `git show 0686fd8:docs/plans/2026-11-11-zodes.md` in org-zpr/zipline, §5.4; operator decision, 2026-11-18). The
Actor Authentication Address code stays for a future need, but without the
behaviour only adapter docks used. It is compiled and unit tested. In v1 the
pool still fills from the live `AAA_PREFIX` push, but nothing allocates or
installs an AAA address. Each kept item says so in a comment.

- **Kept:** the pool fill from the visa service's `Configure([AAA_PREFIX])`
  (`vss_worker::process_configuration`, live code, not test-only, because the
  visa service still sends the prefix; binding and link cleanup also still
  check for an AAA address, but find none, since nothing allocates one); the Hello AAA TLV, which no code sends and a Zode
  still refuses on a Zode link; `allocate_aaa` and `install_aaa`; giving the
  address back to the pool on link cleanup; and the AAA arms of
  `find_egress_link` and `bind_actor_address`. Allocation and installation
  have no production caller; the tests that exercise the kept code are `vss_worker` `test_configure_aaa_prefix_fills_the_pool_and_refuses_a_bad_one`,
  `link_state` `install_aaa_adds_an_authentication_address` and
  `allocated_aaa_is_given_back_by_link_cleanup`, and `mgmt::handlers`
  `test_hello_response_aaa_round_trips`.
- **Dropped:** the adapter-dock Hello policy: refusing a dock when the pool
  is empty, and "no ordinary link without an AAA".

Rejected: deleting AAA outright (a future need would rebuild it), and keeping
the dock policy (dead behaviour with no link that could reach it).

Decisions for #274
([#274](https://github.com/org-zpr/zl-zipline/issues/274)):

**A Zode enforces visa expiry on every use of a visa** (operator
decision, 2026-11-19). #271 checked expiry only where a new binding starts, so a stream
bound before its visa expired kept forwarding: a user's access outlived the
login on any flow already open (an ICMP five-tuple has no echo ID, so even a
new `ping` reused the bound stream). Now:

- **Every packet is checked, on the PFT entry** (D1). `PftPep` carries a
  copy of the bound visa's expiry; the visa itself is never edited.
  `FastpathWorker::forward`, the one choke point for ingress, transit and
  egress delivery, drops a packet at or after that expiry and counts it as
  `Visa Expired`, silently, like F7's unknown Stream ID. A visa's expiry
  is an absolute instant on the visa service's clock, so the clock is the
  visa service's, as the Zode estimates it since #281; it is read once per
  fast-path wakeup, not per packet.
- **A J11 rebind moves the next hop and the expiry together** (D5). The
  entry holds them under a sequence lock, so the fast path never pairs one
  binding's next hop with another's expiry. A committed rebind carries the
  stream onto the new visa's expiry; a failed one leaves it to stop at the
  old visa's expiry (J10's rejoin recovers a core session; a user flow
  binds afresh).
- **Bind and the J11 commit refuse an expired visa** (D2). This covers a
  visa fetched by ID for a `Stream ID Request`, which binds through the
  same function. `request_stream`'s refusal and `match_traffic`'s eject
  (#271) stay.
- **A sweep reclaims; it enforces nothing** (D3). `handle_expirations`
  drains `timeout_queue` and frees expired visas with their bindings and
  PFT entries. A visa with no stream entering over a Zode link (this Zode
  is the ingress, or the visa has no stream left) is freed by the first
  sweep after its expiry, and its local streams are withdrawn, so the
  actor's next packet binds afresh: under another live visa the lookup finds, a new one, or
  none.
- **A transit hop keeps the stream-ID slot for a grace** (D4). A visa with
  a stream entering over a Zode link is freed only
  `STREAM_ID_REUSE_GRACE` (60 s) after its expiry, so its stream ID is not
  handed to a new stream while an upstream Zode may still send on it
  (operator decision, 2026-11-19). Since #282 (core `90d9205`) the freed ID then waits another
  60 s in quarantine. The grace was first sized as the clock skew between
  Zodes it tolerated. Since
  [#281](https://github.com/org-zpr/zl-zipline/issues/281) every Zode
  compares the expiry with its estimate of the visa service's clock, so
  the grace no longer stands in for skew: it covers the asynchronous
  withdrawal and the estimate's error, at most one ping round trip (3 s)
  plus a wall-clock step until the next ping (5 s). See "Visa expiry is
  on the visa service's clock", below.
- **No new timer** (operator decision, 2026-11-19). The sweep runs on the first link
  keep-alive tick (every 3 s per active Zode link) at least
  `VISA_EXPIRY_SWEEP_INTERVAL` (10 s) after the last sweep, outside the
  link-state lock, so sweeps are at least 10 s apart, about 13 s with a fast keep-alive echo. Every stream
  crosses a Zode link, so a visa with a stream is swept while that link
  is up, and losing the link revokes it (F3). While no Zode link is
  active, nothing sweeps: an expired visa with no binding stays in the
  table until a link comes up, forwarding nothing.

Rejected: a sweep with no per-packet check (late at every hop, and at a
transit hop it cannot free the slot, so it would need the same per-entry
mark); a per-packet visa-table lookup (the visa-table lock on the fast
path); freeing a transit visa at its expiry (the stream-ID reuse of #271);
a proactive re-request before expiry (not needed for enforcement); and a
dedicated 1 s sweep task (operator decision, 2026-11-19).

**A Zode's substrate address is what the relay observes; policy is the
only override** (#264, operator decision, approach A). Before, a Zode
told the visa service its own substrate address on `connect` and `open`, and
nothing checked it. The visa service handed it to the Zode's peers as
`Link.peer`, so a malicious Zode could point every peer it was proposed to at
any host and port. Now:

- **Why the relay, not the visa service.** "Take it from the socket" is right,
  but the visa service sees no substrate socket of a Zode: the VS-API session
  runs over ZPR, so it sees only the Zode's ZPR address. The relay does see
  one. Every Zode but the relay joins over an initial link to it, from the same
  UDP socket it listens on, so the source the relay sees is where the Zode can
  be reached from outside: its own address with no NAT, or the NAT's mapping.
  A spoofed source cannot complete the handshake, because the replies go to
  the spoofed address, so the observation is always an address the CN holder
  itself sends from and receives at.
- **Carried on `requestBootstrapVisas`.** The relay already calls it at J2,
  once the joiner's CN is verified and before the joiner's `connect` or
  `open`, and every rejoin repeats it. Rejected: the relay's link-state report
  (coalesced and asynchronous; it could land after `connect`, so the first
  topology would lack the address) and a new `reportObservedAddr` call (the
  same data at the same moment, plus an RPC and an ordering problem).
- **Policy is the only override.** Keeping `advertised_substrate_addr`,
  cross-checked against the observation, was rejected by the operator. A
  server whose NAT does not keep its forwarded port for outbound traffic, or a
  multi-homed server, declares its address in policy. The visa service logs a
  differing observation at `info` so the operator can spot the case.
- **No Zode sends where it shouldn't** (operator, hard requirement). A Zode
  sends to a substrate address only if it is its own configured initial link,
  a policy address, a relay observation of a link that keyed with a verified
  CN, or the source of an inbound packet it answers. The relay never dials
  (rule 4); only the owner dials, and only to `Link.peer` (rules 1, 2, 6, 13a),
  and only the non-owner punches, and only to `Link.peer` (rule 2,
  ZBOLT.md). ZBOLT v1.1 adds a fifth destination: a peer's LAN candidate from
  the visa service, under the same-public-IP gate, and then only metered
  ZBOLT probes; a dial goes there only after an authenticated reply from it
  (ZBOLT.md, "LAN candidates", H1-H5);
  a link never roams to a later packet's source; and an observed address counts
  only while its Zode has a live session, so once the visa service sees a
  vanished Zode's session end, its old IP, perhaps reassigned, is no longer
  proposed.
- **Two Zodes behind one NAT link over the LAN when their candidates
  verify** (ZBOLT v1.1, operator, 2026-12-08). v1 left such a pair on the
  hairpin or the relay (a builder check), because a Zode-supplied LAN
  address would let a Zode aim its peers at any internal host. v1.1 allows
  exactly one such address, narrowly: each Zode reports its own private
  LAN candidate, the visa service passes it only to peers at the same
  public IP, and a peer sends it only metered, authenticated ZBOLT probes
  until a reply from it verifies. When both ends report a candidate and the
  path verifies, the link is direct over the LAN; otherwise it is as
  before: the hairpin, then the relay (ZBOLT.md, "LAN candidates").
- **The relay must see each Zode at an address its peers can dial.** A Zode's
  own NAT is fine when its mapping accepts the peers' traffic. A source NAT or
  proxy that the peers cannot dial back through, in front of the relay, makes
  the relay observe every Zode at that box's address, so no direct link can
  form (each dial goes to the NAT) and all traffic goes through the relay.
  Docker's userland proxy, or a masquerade in front of a published port, does
  exactly that. The operator fix in such a deployment is to remove that NAT
  or, with hand-written policy, to declare policy addresses. Found on the libvirt testbed
  (org-zpr/zipline#289; see "On real machines").
- **No backwards compatibility.** `ph` refuses `advertised_substrate_addr` as
  an unknown key. `connect` and `open` ignore a leftover `substrate_addr`, like
  any param they do not know, and never read it
  ([zl-zipline#381](https://github.com/org-zpr/zl-zipline/issues/381), operator
  decision, 2026-12-23; before that they refused it).
- **Not done.** NAT traversal beyond ZBOLT v1's case (ZBOLT.md,
  "Why"), and the issue's mitigations
  2-4 (rate-limiting changes, a public-address check, protecting rule 13a from
  re-reports), which defend against a Zode choosing its address, which it no
  longer can. Mitigation 1, the dialer's CN check, already existed.

**VS-API liveness is no stricter than the link keep-alive** (zl-zipline#292,
operator decision, 2026-11-23). A joining Zode's VS-API session is TCP carried over its initial
ZDP link (the relay that hosts the visa service reaches it locally, with the
same budget), so a lost
segment waits for a TCP retransmit timeout, a second or more on a loaded link,
while the link's own echoes, which ZDP answers directly, keep arriving. The
old ping budget (1 s, then 2 s, two misses) turned one such retransmit into a
miss and two into a rejoin: a Windows Zode serving a large download rejoined
about once a minute, and every rejoin also broke its direct links. Whether
the link is alive is keep-alive's call (rule 9); the VS-API probe only has to
notice a visa service that stopped answering, and the keep-alive's budget,
3 misses of 3 s, is soon enough for that. The values derive from the
keep-alive constants, so the two cannot drift apart. Carrying the host's own
control flows ahead of bulk traffic in the Windows fast path was the larger
alternative, and was not taken (operator decision, 2026-11-23).

**Visa expiry is on the visa service's clock**
([zl-zipline#281](https://github.com/org-zpr/zl-zipline/issues/281),
operator 2026-12-03). A visa's expiry, an authentication's expiry and a
login nonce's expiry are absolute times on the visa service's wall clock,
and since #274 every Zode compared them with its own wall clock on every
packet, so a Zode whose clock was off dropped traffic early or forwarded it
late: renewal gaps, a bind loop at the end of a login, and stream-ID reuse
past the grace. Now `VSGate.authenticate` and `VSHandle.ping` (every 5 s)
return `vsNowMs`, the visa service's wall clock in Unix ms, read while it
handles the call. The Zode keeps `offset = vsNowMs - sent_at`, where
`sent_at` is its own wall clock read just before it sent the request, and
compares every time the visa service issued with its wall clock plus that
offset (`VsClock`, shared as `Assembly::vs_clock`): the per-packet check,
bind, the J11 commit, the match eject, the sweep, the J4 hand-off check,
and its own login's expiry, renewal deadline and nonce.

- **An offset measured on the Zode's own request, not a TTL.** The visa
  service read its clock no earlier than `sent_at`, so the estimate is never
  behind it: a delayed request or reply only makes a visa expire earlier,
  by at most one round trip (3 s for a ping), never later. A TTL taken at
  receipt would be extended by every delay and every re-send. Visas stay
  immutable, with an absolute expiry, and the `Visa` struct is unchanged.
- **Against the wall clock, not a monotonic clock.** A monotonic clock
  stops while the machine is suspended, so after a resume visas would expire
  late. The wall clock stays right across a suspend; a step of it between
  two pings skews the estimate until the next ping corrects it, within 5 s.
- **The newest sample wins.** Keeping the sample with the shortest round
  trip of a window would tighten the estimate under jitter; not needed yet.
  The offset is kept when the VS-API session ends; the rejoin's
  `authenticate` refreshes it.
- **J4 uses the local clock before the first sample.** A joiner checks its
  bootstrap hand-off before it has any VS-API session; a rejoin uses the
  last offset.
- **`MAX_CLOCK_SKEW_SECS` (180 s) is unchanged**, with its checks of the
  node's `authenticate` timestamp and of self-signed blobs. Visa and login
  expiry no longer depend on Zode clock sync: NTP is recommended, not
  required.

This supersedes the 2026-11-19 decision on #281, which would have held
Zode skew to 10 s at `authenticate` and required NTP: a Zode whose clock
syncs rarely (Windows' default syncs once a week) could drift past 10 s and
be cut off at its next authentication, a K2 re-authentication after a
policy install included. With `vs.capnp` in this repository the schema
change is one PR, which removed the reason it was deferred.

**An observation is known while its Zode is registered** (zl-zipline#287;
operator, 2026-12-03). A Zode's observed substrate address counts as
known while it has a stored node actor: the same notion of a live session as
the departure check (#284) and `core_visas::require_current_session` use. Its
VSS worker plays no part. A VSS worker exits on its own after
`VSS_MAX_PING_FAILURES` missed VSS pings while the VS-API session stays up,
and gating on it left a healthy direct link out of every topology built in
that window: the peer closed it (rule 12) and traffic detoured through the
relay until the worker restarted. The `has_live_worker` filters on *send*
targets stay: they decide whether a topology can be sent, a different
question.

- **A VSS worker's first topology sync is a pair change** (operator re-plan,
  2026-12-03). The first cut removed the re-proposals at a VSS worker start
  (`registerVss`, and a `ping` that restarts a missing worker), on the
  grounds that the observation is now known from the session start. Local
  review found two windows they had covered:
  - *A slow join.* A joiner known only by its observation is named to its
    peers at its session start, before its own topology arrives over VSS
    (`registerVss`, then `VSS_START_DELAY`, 3 s, then the worker's sync).
    Until then the joiner refused the owner (rule 3). If that took longer
    than the owner's rule-6 window (10 s), the owner reported `failed`, and
    R13a left the pair out, even of the joiner's first topology, until a
    later pair change.
  - *A `down` during a VSS outage.* A direct link that goes `down` while
    one end has no live worker is not proposed again
    (`repropose_link_after_down` skips it), and nothing told the owner once
    the worker was back.

  The first cut of the fix made the worker's first topology sync clear its
  node's failed pairs and re-propose its links to its peers. It left three
  races (org-zpr/zl-zipline#323): a re-proposal before the node had its
  corrected topology, a late `failed` from a dial before the sync, and a
  superseded worker clearing pairs for its replacement. All three are
  closed since zl-zipline#359 (docs/VS_CONTROL_JOURNAL.md, Design
  decisions): the clear is the apply of the node's first topology
  acknowledgement under its VSS registration, an operation superseded for a
  registration that is not the current one; an owner is given a link only
  once the other end has acknowledged a topology containing it; and a
  `failed` names the attempt it reports on, and one older than the pair's
  latest proposal is ignored. The bound is in rule 13a: two more attempts per VSS
  registration, one with each end dialing, and a link's outcome never starts one. The session start's
  clear is unchanged; its re-proposal is the topology refresh after the
  session's operation applies.

- **The trade-off.** A Zode that vanishes without a disconnect keeps its
  observation known until its actor is removed: by `notifyDisconnect`, by the
  departure removal (`ZODE_DEPARTURE_GRACE`, 10 s after a peer reports a link
  of it `down`), or by the startup cull (`ActorMgr::refresh_state`, which runs
  only when the visa service starts and removes a node last seen more than 4 h
  before).
- **The longer window.** A Zode that left while the visa service was down has
  its actor restored at startup, and its links stay proposed. Nobody dials
  its old address: it has no VSS registration, so a peer that owns the link
  is given no `peer` (rule 13b). A peer that does not own it punches there,
  one run per topology it applies (ZBOLT.md, P2, P3). So no failed dial
  shows that it left. Unless a peer still lists its link to it as `down`,
  which starts a departure check, the actor stays until a later visa-service
  start finds it stale, which may be never.
- **Why that is acceptable.** A dial to an address that now belongs to someone
  else is refused by the dialer's CN check (`check_keyed_peer`,
  `Refusal::WrongCn`): a peer is never linked to the wrong Zode.
- **Upgrade path.** If the window ever matters, gate on VS-API liveness
  instead, for example the node's last-seen time from its VS-API pings (every
  5 s).

**`ph-cli link show` reads the link records**
([zl-zipline#321](https://github.com/org-zpr/zl-zipline/issues/321)). An
operator sees each link by peer: who dials, its state, and why it last
failed. To show that the record keeps two more fields, and stays pure:

- `since`, set when the record is made and whenever `state` changes, from
  the `now` the driver passes to `handle`;
- `last_failure`, when and why an owner's attempt ended without the link
  coming up, or an up link was lost; kept until the link is next up.

The reason has one source. A dial that cannot start carries it in
`Event::DialFailed` (`cannot dial: ...`). A closed connection carries it in
`Event::Closed`: the connection records it once, in
`LinkStateMachine::set_state`, from the stage it left (`closed before
keying finished`, `closed during hello`, `lost`), or `refused: <why>` when
`KeyingDone` refuses it, and `drop_peer` hands it to `link_dropped`. The
window's end says `the link-up window ended`, plus the last attempt's
failure when that was in the same window. Inbound and outbound links
refused at `KeyingDone` are kept in a ring of the newest 16 in
`ZodeLinkTable`, beside the records, under a lock of their own. The
link-state snapshot and report are unchanged: they read only `outcome`.
The per-connection list moved to `link show --connections`. Skipped
topology links (an owner with no address and no record, equal addresses) are not shown:
`apply_topology` only logs them (see "Deferred").

**Link IDs are never reused** within a process
([zl-zipline#351](https://github.com/org-zpr/zl-zipline/issues/351)).
Per-link work holds a bare link ID and outlives its peer: the Terminate and
keep-alive echo tasks, FSM timers, link cleanup, and queued management and
key-management messages. When the peer table handed a freed slot's ID to the
next peer, that work reached the new peer: a relay panicked polling the new
peer's ZDP-R sender for an old sequence number, and a stale `SaEstablished`
could install an old session's SA and peer certificate on the new peer.

- **Encoding.** Each peer-table slot has a generation, advanced when its peer
  is removed: `id = generation * MAX_ACTIVE_LINKS + slot + 1` (the shared
  `SlotIds` helper in `slot_ids.rs`, which the DLT uses too). Generation 0
  gives `slot + 1`, so the internal links stay 1 and 2. The generation wraps
  to 0 before the ID would overflow a `u32`, after about 4.19 million reuses
  of one slot; stale work ends long before that, when the old `PeerState` is
  reclaimed.
- **Insert.** The ID is computed and the peer inserted under one writer
  guard (`PeerTable::insert_with`, which builds the peer from its ID). A
  removal is finalized, and its slot freed, under the slab's writer lock, on
  whichever thread drops the last reader of the removing generation. So with
  the ID read first and the insert done separately, a slot freed in between
  could take the peer, under an ID naming another slot.
- **Lookup.** Every lookup by ID returns the slot's occupant only if its ID is
  the requested one, so a stale ID behaves exactly like a removed peer, a path
  every holder already handles. Link IDs never go on the wire.
- **Restart of the same peer.** A send future also records the ZDP-R session
  of its packet, and compares it under the sender's lock: a link restart
  discards the previous session's packets.
- **Rejected:** fixing only the send future's check (it covers one of eight
  sites); a per-peer token checked at every site (every holder of a link ID
  would change); aborting per-peer tasks on removal (misses queued messages,
  and the next task added is easy to forget); delaying slot reuse (only
  narrows the window).
- **Tether IDs.** DLT IDs use the same encoding through the same helper
  ("DLT IDs are never reused", below). PFT IDs keep `slot + 1`: they go on
  the wire on Zode links, and the 60 s `STREAM_ID_REUSE_GRACE` quarantine
  already keeps a freed PFT ID from being handed out while anything could
  still act on it
  ([zl-zipline#367](https://github.com/org-zpr/zl-zipline/issues/367)).

**DLT IDs are never reused** either
([zl-zipline#367](https://github.com/org-zpr/zl-zipline/issues/367)).
`DockLookupTable::remove` checked only that a slot was occupied, so a late or
duplicate Unbind Egress Stream Indication (type 13), arriving after its slot
was freed and granted again, would remove the new binding, and that flow
would be dropped until its visa expired. No sender unbinds twice today, but
nothing enforced it, and the slab's free list hands a freed slot out first.

- **Encoding.** DLT IDs encode a per-slot generation like link IDs
  (`generation * 2^20 + slot + 1`). Each entry stores the ID it was inserted
  under; `get`, `inspect` and `remove` act only on an entry whose ID matches,
  and `remove` advances the slot's generation. `insert` computes the ID and
  inserts under one writer guard, as the peer table does. DLT IDs travel only
  between a Zode's node and its own adapter, in the 32-bit stream ID, so
  nothing on the wire changes.
- **Wrap.** A slot has 4095 generations before its ID repeats. The wrap is
  counted in bind/unbind cycles of one slot, while a stale unbind or packet
  waits only for one internal queue hop, so it is acceptable. Past a wrap,
  the expand, MICV and classifier checks still stop a stale packet.
- **No quarantine.** A freed slot is still reused at once; only its ID
  changes, so "No DLT ID quarantine" (below) holds.
- **Rejected:** making the three unbind senders send at most once by
  construction (each sender would need its own guarantee, and the
  receiver-side check covers all of them); doing nothing (the gap is latent,
  but a new sender could open it silently).

**Internal links are never closed or reset**
([zl-zipline#371](https://github.com/org-zpr/zl-zipline/issues/371)). An
admin `reset_link` of link 1 or 2 used to drop that link and send a Terminate
over the pair; the other link went `Closing`, then `Inactive` for good, kept
its peer entry, and kept the visas bound over it. A link cleanup also called
`PeerForwardingTable::clear()`, an empty stub left from when links restarted
in place.

- **Internal links never leave `Active`.** Every entry into `Closing` or
  `Resetting` refuses an Internal link: a close, a reset (so `reset_link`
  fails on links 1 and 2) and a received Terminate. A closed or reset Zode
  link always drops its peer entry; no link stays `Inactive` after a close.
- **A PFT is emptied only through the visa table**: per visa through
  `revoke_no_rebuild` and `PeerTable::remove_route` (revocation, expiry,
  match eject), and per link through `Assembly::drop_peer` and
  `revoke_for_link`. `clear()` is gone.
- **Rejected:** implementing `clear()`. It would empty only the link's own
  PFT, not the entries on other links that forward into it, and it would be
  a second way to remove bindings that bypasses the visa table.

### Deferred

Out of scope for the Zodes epic. No issue is filed for any of these; file
one if asked. (NAT traversal, several relays and a visa service on its own
Zode are the v2 items in "What waits for which issue".)

- **A separate user actor, or several users on one machine.** A Zode has one
  actor that logs in (SYSTEM_OVERVIEW.md, *Design decisions*, "One process,
  one actor"); a second would be authorized over the internal link pair,
  with its own address. No issue filed; file if asked.
- **Moving live flows back onto a recovered direct link.** Only new visas
  take a link that comes back; flows that moved to the relay stay there until
  their visas expire (ROUTING.md, *Design decisions*, "Link down revokes;
  link up does not"). No issue filed; file if asked.
- **A2A confidentiality as the alternative to non-transit.** Payloads are
  protected link by link, so an endpoint must not carry other endpoints'
  traffic (SECURITY_MODEL.md, *Design decisions*, "Non-transit has two
  halves"). End-to-end encryption would lift that reason. No issue filed;
  file if asked.
- **Skipped topology links in `link show`.** A topology link that
  `apply_topology` skips (this Zode owns it but has neither an address to dial
  nor a record of it, or both ends have the same ZPR address) has no record, so `ph-cli link show`
  does not list it; only the log says so (zl-zipline#321). No issue
  filed; file if asked.
- **On-net authentication through AAA.** The AAA code is kept, unused
  ("AAA kept, unused", above). No issue filed; file if asked.

## Implementation status

Built on `feature/zodes` in three core PRs (zl-zpr-core#105 keying and
acceptance, #106 lifecycle, and the reporting PR), with the visa-service half in
zl-zpr-visaservice#66 and the schema in zl-zpr-vsapi#5 and zl-zpr-common#14
(tag `zl-v0.32.0-zodes.3`). Rules 11a and 16 and the relay join came with #252;
see "Relay join (#252)" below.

Adapter mode is removed (#234). `ph zode` is the only `ph` subcommand; `ph node`
and `ph adapter` are gone. A Zode is either a relay or dials its relay over an
initial link, and it accepts Zode links only: dispatch refuses any other first
handshake. The visa service runs behind the relay, never as a docked adapter.

### Where the code lives

| Concern | Location |
|---|---|
| Who owns a link (`link_owner`), acceptance after keying (`check_keyed_peer`, rules 3 and 4), replacing an established link (rule 5) | `core/adapter/ph/src/zode_links.rs` |
| Whether the non-owner punches (`punch_target`) and the hooks that start and stop its punch runs (rule 2, ZBOLT.md) | `core/adapter/ph/src/zode_links.rs`; the runs in `core/adapter/ph/src/zbolt/puncher.rs` |
| The per-peer link record and its state machine (rules 6–8, 10, 11, 13): kind, owner, dial address, current connection, state, timers | `core/adapter/ph/src/zode_link_record.rs` |
| Driving the records: connection events, `setTopology` (rules 12, 13), dials, closes and timers; the link-state snapshot builder (`ZodeLinkTable::snapshot`) and reporter (`run_link_state_reporter`) | `core/adapter/ph/src/zode_links.rs` |
| The per-connection state machine (`LinkType::NodeToNode`, `ZodeEnd::Dialer`/`Answerer`) | `core/adapter/ph/src/link_state.rs` |
| Recognising an inbound Zode handshake; the return-address check and per-source cap before keying (#291, #286) | `core/adapter/ph/src/mgmt/dispatch.rs` (`answer_first_message`, `handle_check_reply`), `km_noise.rs` (`ZODE_HANDSHAKE_MARKER`), `zode_check.rs` |
| `reportLinkStates` RPC; per-link `setTopology` decoding | `core/libnode2/src/vsconn.rs`, `libnode2/src/vss.rs` (`decode_topology_links`) |
| The address rule for who dials (rule 1): `dials`, called by `ph` (`owner_of`) and the visa service (`node_topology::owns`) | `common/src/addrs.rs` |
| Rule 14 (`end_agrees`), rule 13a (`PairAttempts`: who dials and the failed attempts; `record_failures`, `is_reversed_pair`, `is_failed_pair`, `clear_failed_pairs_for`, called on a session start and on a node's first topology acknowledgement under a VSS registration) | `visaservice/vs/src/link_state.rs`, `vs/src/topology_mgr.rs`, `vs/src/vsapi_worker.rs`, `vs/src/journal/topology.rs` |
| The link-state report operation (zl-zipline#359): session and `seq` checks, `failed` entries that do not count (`current_attempts`), the links a report takes down and the revocation of their visas in its commit | `visaservice/vs/src/journal/link_state.rs`, `vs/src/topology_mgr.rs` (`links_a_report_takes_down`) |
| Topology versions, acknowledgements and the delivery condition (rule 13; zl-zipline#359) | `visaservice/vs/src/node_topology.rs`, `vs/src/journal/topology.rs`, `vs/src/vss_worker.rs` |
| The re-proposal after a `down` report (rules 10, 13 and 13a; zl-zipline#268, visaservice#71): newly-down detection (`LinkStateTable::newly_down`), `TopologyMgr::record_link_states`; scheduling (`schedule_link_repropose`) and the re-proposal operation (`journal::Repropose`) | `visaservice/vs/src/link_state.rs`, `vs/src/topology_mgr.rs`, `vs/src/vsapi_worker.rs`, `vs/src/journal/topology.rs` |
| Removing a departed Zode (rule 11b; zl-zipline#284, visaservice#72): the pending checks (`LinkStateTable::mark_departure`, `take_departure`, `link_is_up`), `TopologyMgr::mark_departure`, `take_departure`; scheduling and the delayed removal (`schedule_departure_check`, `remove_if_departed`) | `visaservice/vs/src/link_state.rs`, `vs/src/topology_mgr.rs`, `vs/src/vsapi_worker.rs` |
| A graceful stop deregisters first (rule 11b; zl-zipline#284, core#138): `Assembly::deregister_from_vs`, called first in `Assembly::shutdown`; the debug CLI's stop (`deregister_and_stop`) | `core/adapter/ph/src/assembly.rs`, `libnode2/src/cli/handler.rs` |
| `ph-cli visa show [id]` (zl-zipline#321): the pure formatters `visa_role`, `visa_summary_line` and `visa_detail`, which never print key material; the admin handlers collect under the visa-table read lock and format after releasing it | `core/adapter/ph/src/visa_show.rs`, `adapter/ph/src/admin_worker.rs` |
| `ph-cli link show` by peer (zl-zipline#321): the pure formatters (`link_show.rs`); the record copy (`ZodeLinkTable::records`) and the refusal ring (`record_refusal`, `refusals`, `REFUSALS_KEPT`); the connection's close reason (`LinkStateWrapper::close_reason`, set in `LinkStateMachine::set_state`); the admin handlers `show_zode_links` and `show_link` | `core/adapter/ph/src/link_show.rs`, `adapter/ph/src/zode_links.rs`, `adapter/ph/src/link_state.rs`, `adapter/ph/src/admin_worker.rs` |
| netns test: a relay, a Zode with an initial link to it, and a Zode outside the relay's topology; since #252 also the join, restart and rejoin (see "Relay join (#252)"); since #229 the relay hosts the visa service, with §7 check 1 asserted at the end of scenario 1 | `core/integration-test/zode-link-test.sh`, `integration-test/lib/zode_funcs.sh` |
| The relay hosts the visa service (#229): the relay's `zpr_addr` rules (`check_node_zpr_addrs`); the VS-API connection binds `zpr_addr[0]` (`VSConn::new`, `connect_from`); any first handshake that is not a Zode handshake is refused (since #234) | `core/adapter/ph/src/config.rs`, `libnode2/src/vsconn.rs`, `adapter/ph/src/mgmt/dispatch.rs` |
| netns tests (#254): two joiners at once; zb - relay - zc with the relay's forwarding on and off; a direct link that drops and re-routes through the relay; a Zode in the policy with a certificate from another CA | `core/integration-test/zode-join-test.sh`, `zode-line-test.sh`, `zode-reroute-test.sh`, `zode-wrong-ca-test.sh` |
| netns test (#276): the relay's `ph` restarts (three SIGKILLs and one SIGINT) while the visa service it hosts keeps running; `vs.zpr` stays on the TUN, the links, VSS registrations and pings recover, and no Zode refuses a Stream ID Request | `core/integration-test/zode-relay-restart-test.sh` |

Everything scoped to one connection hangs off that connection's peer-table
entry, so dropping the entry clears it (rule 9). A record holds only the
connection's id. #251's stream bindings are the exception: they live beside
their visa in the visa table, and `drop_peer` revokes every visa bound over the
lost connection (F3). #252's bootstrap visas hang off the peer entry
(`PeerState::bootstrap_handoff`).

### Constants

All in `core/adapter/ph/src/`, each with a comment:

- `LINK_UP_WINDOW` = 10 s, the owner's link-up window (rule 6), `zode_link_record.rs`.
- `OWNER_REDIAL_INTERVAL` = 1 s, the owner's redial inside the window (rule 6).
- `LAN_PROBE_GRACE` = 1 s, how long the owner of a link with a LAN candidate
  holds each window's first dial for a probe to verify it (rule 6,
  ZBOLT.md L5).
- `INITIAL_LINK_BACKOFF_MIN` = 1 s, doubling to `INITIAL_LINK_BACKOFF_MAX` = 30 s,
  each delay jittered to between half and all of it (rule 11).
- `ZODE_KEYING_TIMEOUT` = 2 s and `ZODE_HELLO_TIMEOUT` = 2 s, `config.rs`. Together
  they fit inside the window, which a compile-time assertion checks, so an
  attempt ends on its own before the window does. When the window ends, the
  owner also closes any attempt still in flight. Keying covers two round
  trips: the return-address check, then Noise XX.
- `ZODE_CHECK_SECRET_LIFETIME` = 120 s, `MAX_HALF_OPEN_ZODE_LINKS_PER_SOURCE` =
  4 and `MAX_CHECK_REPLIES_PER_ATTEMPT` = 3, `config.rs`: the return-address
  check before keying ([ZDP.md](ZDP.md), "Keying"; #291, #286).
- `REPORT_COALESCE` = 100 ms: report requests that close together go out as one
  snapshot, `zode_links.rs`.

In `visaservice/vs/src/config.rs`:

- `LINK_REPROPOSE_DELAY` = 5 s, from the first `down` report of a direct link
  to its re-proposal (rule 13a, zl-zipline#268, operator decision, 2026-11-16). A silent link is
  reported only after keep-alive gives up (about 9-12 s), but a closed
  connection is reported at once, so the wait keeps the retry from landing in
  the same instant as the fault. The two ends detect a silent link up to one
  3 s keep-alive period apart, so the second end's `down` coalesces into the
  pending re-proposal. With the owner's 10 s window, an outage that clears
  within about 15 s of the first `down` heals by itself, or within about 25 s
  if the link can also come up with the other end dialing. Much longer would
  only keep the pair on the relay for no benefit.
- `ZODE_DEPARTURE_GRACE` = 10 s, from the report that leaves a Zode with no
  up link to its removal (rule 11b, zl-zipline#284, operator decision, 2026-11-19). See "Zode
  departure (#284)" below for the timing budget.

And in `core/adapter/ph/src/config.rs`, `SHUTDOWN_DEREGISTER_TIMEOUT`
= 2 s: how long a graceful shutdown waits for the visa service to answer its
`notify_disconnect(NodeShutdown)` before it tears the links down anyway (rule
11b, zl-zipline#284).

### Configuration

- **Initial link.** `[node.initial_link]` with `addr = "IP:port"` (the relay's
  substrate address) and `cn = "<relay CN>"`, or `ph zode --initial-link
  CN@IP:PORT`, which overrides the file. At most one. Validation rejects an empty
  CN, an unspecified IP and port 0. On a ZIPLINE machine,
  `zipline register` writes the initial link: the server's poll answer carries
  the relay's CN and IPv4 substrate address, and `zipline service-run` passes
  them as `--initial-link <relay_cn>@<relay_addr>`, beside the Zode
  certificate (`--certificate-file`, `--private-key-file`, `--ca-file`) the
  same registration issued. It never sets `--self-addr` on an endpoint, and
  no Zode names its own substrate address (`ph` has no option for it since
  [#264](https://github.com/org-zpr/zl-zipline/issues/264))
  ([org-zpr/zipline#251](https://github.com/org-zpr/zipline/issues/251);
  SECURITY_MODEL.md, *Design decisions*).
- **Relay.** `relay = true` in `[node]`, or `ph zode --relay true`. Default off.
- **Exactly one of the two.** A Zode is a relay or has an initial link, never
  both and never neither: `Config::check_valid` refuses both cases.
- **The relay's topology on ZIPLINE.** Rule 4 needs every joiner's CN in the
  relay's topology before the joiner connects. ZIPLINE's generated policy
  declares a link from the relay to every registered Zode, so the push that
  enrols a machine already holds its relay link. Deleting the machine removes
  that link, and the relay refuses its still-valid certificate from then on.
  The network's own `dns.zpr` Zode is in that topology too ([org-zpr/zipline#252](https://github.com/org-zpr/zipline/issues/252)):
  ZIPLINE's dns container runs CoreDNS behind a `ph zode` named `dns.zpr`,
  with `--initial-link node.zpr.org@<relay dock address>`, a server-generated
  link certificate and RSA key, and its fixed address `fd5a:5052:90de::2`. It
  links to the relay only; no rule gives it a direct link.
  Direct links follow the network's allow rules (ROUTING.md, "Implementation
  status"; [org-zpr/zipline#253](https://github.com/org-zpr/zipline/issues/253)).
- A Zode's own address, the one ownership compares, is `zpr_addr[0]`. It must
  be IPv6, because the VS-API session to `vs.zpr` leaves from it (#229).
- **The relay hosts the visa service** (#229, operator decision, 2026-11-13). A relay lists
  `fd5a:5052::1` (`vs.zpr`) in `zpr_addr`, and not first. No address may be
  listed twice, and a node that is not a relay never lists `vs.zpr`.
  `Config::check_valid` refuses each case and names the fix. The command
  line's `--zpr-addr` values come before the file's.

### Wire

- **Handshake marker.** A dialing Zode puts `ZODE1` in the plaintext payload of
  the first Noise XX message. The node it reaches reads the marker before any
  link exists. It first answers with a return-address check, and creates a
  Zode link only when the first message comes back carrying that check
  (#291, #286). A first message without the marker is refused
  and counted: there are no adapter docks (#234). Noise mixes
  the payload into the handshake hash, so a marker changed in transit breaks the
  handshake. See [ZDP.md](ZDP.md), "Keying" and "Zode links".
- **Return-address check.** Key Management type 3 (`KM_ID_HANDSHAKE_CHECK`),
  32 bytes: a check reply sent alone to an unverified source, then the same
  32 bytes in front of the dialer's unchanged first message. The dialer reads
  the answerer's Noise reply only after that; one that comes earlier is
  dropped and counted, and the attempt goes on. After the check, the
  answerer keeps at most 4 links keying per IPv4 address or IPv6 /64. See
  [ZDP.md](ZDP.md), "Keying".
- **Hello.** The dialer sends the HelloRequest. The answerer replies with none
  of the old adapter-dock TLVs (`AAA`, `OIDC_IDP`, `VS_BOOTSTRAP_LINK`; no code
  sends them in v1), and a Zode
  HelloResponse that carries any of them closes the link.
- **`setTopology`.** A `Link` without `zprAddr` or with an empty `peerCn` is
  logged and skipped, and the rest are applied. The call still answers `ok`.
  `Link.peer` is optional (tag `zl-v0.32.0-zodes.5`): a link this Zode owns with
  no `peer` is not dialed, and is logged and skipped if the Zode has no record
  of it (rule 13b); and a set `peer` with an unspecified IP or
  port 0 fails to decode. A link the peer owns, the relay's links and the initial
  link's entry need no `peer`. The log line for a received topology prints each
  peer as `addr:port` or `unset`, and `reverseDial`. `reverseDial` unset reads as
  false. The ZBOLT v1.1 fields `lanPeer` and
  `zboltKey` are optional: a `zboltKey` of any length but 32 bytes, a set
  `lanPeer` that is not a private address (`zpr::addrs::is_lan_candidate`), or
  a `lanPeer` without a `zboltKey` fails to decode, and the link is logged and
  skipped like one with a bad `peer`. ZBOLT.md, "LAN candidates", says how a
  Zode uses them.
- **`reportLinkStates`.** Snapshots follow "Reporting summary" and "Reporting
  contract". A snapshot goes out after every change to the listed set, after
  every VS-API registration (`registerVss`), and never while there is no VS-API
  session: VSConn refuses the call locally and nothing goes on the wire. The
  next registration asks for a fresh one.

### Deviations from the rules as written

- **Rule 5 (replace).** The new inbound link keys alongside the established one.
  The old link is closed only once the new link's CN has passed rule 3, so a
  stray or refused dial cannot take down a working link. A redial from the
  same substrate address takes over that address only then (operator decision, 2026-11-12).
- **Rules 3 and 6 (refuse, then redial).** A link refused after keying gives
  up the peer's substrate address at once, then closes. Its close can wait
  up to `DEFAULT_TERMINATE_TIMEOUT` for a Terminate ack the dialer often
  cannot send, because it has already dropped its SA. Before #254 the
  address stayed with the dying link for that wait, and the owner's redial
  from the same address went to it and was lost, so the link ended
  `failed` (operator decision, 2026-11-13, found by `zode-reroute-test.sh`). Now the redial
  starts a link of its own.
- **Rule 6 (the window).** The window is 10 s, not 5 s (operator decision, 2026-11-14). If the
  owner already has a VSS session when the non-owner authenticates, the
  visa service sends the owner the link at once. The non-owner gets it
  only after the visa service's VSS start delay (3 s) and a NoRoute retry
  (1 s). `zode-reroute-test.sh` saw a lag of 4.2 s. With 5 s and a redial
  every second, the window ended `failed` although both ends were healthy.

### Forwarding over Zode links (#251)

Built on `feature/zodes` in two core PRs: zl-zpr-core#109 (F1, F2, F5, and the
F7 and F8 tests) and the F3/F6 PR (merge set B with this document). Covered by
unit tests and core CI, and in netns since #254 by `zode-reroute-test.sh`:
zb and zc bring up a direct link and ping across it with no forward-only
visa on the relay; the zb-zc substrate is blocked, both ends report the link
down, the visa service stops routing over it, and zb's next echo re-requests
and comes back through the relay on forward-only visas (rules 9, 10, 14, 15;
F3, F4, F6). Since [#231](https://github.com/org-zpr/zl-zipline/issues/231)
the same script is the netns Zodes demo. A bulk transfer leaves the relay's
received bytes (`br0`'s RX counter in its namespace) flat over the direct
link and raises them through the relay. Then the block is lifted, and new
flows go direct again. *As built:*
- **A `down` link is proposed again once.** The owner does not redial (rule
  10). Since [#268](https://github.com/org-zpr/zl-zipline/issues/268), the
  visa service sends the pair new topology `LINK_REPROPOSE_DELAY` after a
  `down` report. The owner then makes one attempt, and a `failed` report
  falls to rule 13a, which gives the other end one attempt too, so the
  retries are bounded. The test's long block outlasts both, so the pair ends
  failed after one re-proposal; the test then restarts zc, a pair change, to bring the link back, because a
  policy install keeps the pair failed. A last step blocks the link only
  until both ends report it `down`, and the link comes back by itself.
- **Flows that moved to the relay stay there** until their visas expire.
  Only new visas take the link (ROUTING.md, *Design decisions*, "Link down
  revokes; link up does not"). A TCP client visa
  wildcards the source port, and every echo request between two addresses
  shares one ICMP visa, so a new connection or ping between the same pair
  is not a new flow. The test's new flow is zc -> zb.

`zode-line-test.sh` runs a flow between two Zodes through the
relay with its `forwarding` on and off (F1, F2, F8).

| Rule | Location (`core/adapter/ph/src/`) |
|---|---|
| F1 egress to a Zode: an up link record whose verified CN's topology `zprAddr` is the next hop; address matching on the Internal links only (`actor_auth`, and the kept, unused AAA arm): the local-actor link and its pair inside the process, which carry no Zode link record; a configured local address resolves to the local-actor link | `assembly.rs::find_egress_link` |
| F1 warning when a `setTopology` lacks the initial link's CN | `zode_links.rs::apply_topology` (`initial_link_missing_from_topology`) |
| F2 guards, in order: no visa or no egress, the previous hop (#253: `check_prev_hop`, F1's `find_zode_egress_link` for the visa's `prev_hop` must give the ingress link; `Visa::prev_hop`), the loop guard (egress == ingress is refused), a forward-only visa from or to an adapter, and a refusal when transaction IDs run out. Every refused `Stream ID Request` is counted once, as `StreamIdRequestRejected`, in `bind_reject` | `mgmt/node.rs::prepare_next_hop_bind` |
| F3 bindings beside the visa (`StreamBinding { ingress, egress }`), recorded by `requested_tether_granted`; `revoke_for_link` revokes on either side. Rule 9's cleanup of the bootstrap visas carried over an initial link is #252's `bootstrap_handoff::revoke_for_lost_link` | `visa_table.rs` (`VisaTable::bind`, `revoke_for_link`), `mgmt/node.rs` |
| Rule 9 for pending binds: binds waiting on the lost link are refused, next-hop binds issued for it are abandoned | `mgmt/node.rs::clear_pending_binds_for_lost_link`, called from `assembly.rs::drop_peer` |
| F5 types 5 and 13 refused on Zode links; none sent on one | `mgmt/handlers.rs` (`handle_stream_id_withdrawal`, `handle_unbind_indication`), `assembly.rs::withdraw_streams` |
| F6 `down`/`failed` skip the coalescing window; the loss barrier | `zode_links.rs` (`register_loss`, `wait_for_loss_reports`, `run_link_state_reporter`), `mgmt/node.rs` (`visa_request_task`, `visa_push_request_task`) |
| F7 unknown Stream ID dropped and counted (`UnknownStreamId`) | `fastpath.rs::forward` |
| F8 a Zode's own traffic out a Zode link | `mgmt/node.rs` (test `test_own_traffic_binds_out_a_zode_link`) |

**The tenet in code.** `visa_table::Visa` has only private fields, set once
when the visa is inserted; nothing hands out `&mut Visa`. Stream bindings live
in a separate table in `VisaTable`, under the same lock. `bind` is the only
writer that adds one; revocation, expiry and link loss all remove a visa's
bindings, with their PFT entries, through one function. `insert_visa` of a held
ID returns success before it parses anything, so a duplicate leaves no trace.
#252's J11 adds one `commit_supersede(old, new, ...)` under the same lock: it
moves a binding onto the superseding visa's ID and swaps the ingress PFT entry
onto the new next-hop stream under the same Stream ID, replacing the visa
without editing either one. The supersede state (`current`, `newest`,
`held_per_flow`) lives beside the visas in `VisaTable`, keyed by five-tuple and
role (`FlowKey`).

Decided while building it:

- **The F6 barrier releases when the report is acknowledged, when the
  VS-API session is over, or when the visa service refuses the report**
  (zl-zipline#359). A report is resent until one of these
  (Reporting contract), so a visa request waits for a report the visa service
  has committed. With no VS-API session the report fails locally at once, so a
  visa request never hangs on it. A refusal (`paramError`, `invalidOperation`)
  says the report itself is wrong, so a resend would be refused again and
  waiting for it would keep the barrier closed for good; the reporter gives up
  on that report and the next change sends a fresh one. This matches the
  behaviour before the journal. Only one refusal happens without a Zode bug:
  the report lists more links than the policy now declares, because a policy
  install dropped a peer and the snapshot was taken before the Zode applied the
  new topology. That topology push heals it: forgetting the dropped peer's
  listed record asks for a report (rule 12), and the fresh snapshot is within
  the count. In the window before the push a visa request can pass the barrier
  without the loss being committed; that costs liveness only, since the Zode
  revokes visas over a lost link itself (F3). Each send is bounded by the RPC timeout, and the loss report
  waits behind at most the send in flight and its retry: the next snapshot, taken
  when that send ends, covers the loss. A
  waiting request rechecks the current loss epoch whenever the reported epoch
  moves, so a second loss registered while it waits holds it until that report
  has returned too (core#110 review). Each snapshot carries
  the loss epoch read just before it was taken; the reporter publishes the epoch
  of the last snapshot sent once sending ends, by any of the three.
- **A loss is registered before any revocation.** `drop_peer` registers it
  first, then revokes and withdraws, so a visa request that a withdrawal
  triggers already waits. Only a connection serving an up link record counts as
  a loss: a dial attempt that never came up, or a connection a newer one
  replaced (rule 5), revokes its visas but sends no extra report.
- **A late answer to an abandoned next-hop bind is ignored.** When the bind it
  served is gone (its link was lost, it was refused, or the requestor reused
  its transaction ID), the next-hop transaction stays open and its answer is
  dropped. Refusing it as an unknown transaction would close the next hop's
  link, which did nothing wrong. The consistency panics on that path are gone.
- **A visa request's result is dropped** unless the bind request it serves is
  still there and still names that request's worker task, so it never answers
  a bind that is gone, or a newer request that reused the transaction ID
  (core#110 review).
- Operator decisions, 2026-11-13: a type 5 or 13 on a Zode link is refused through the strict
  handler-error path, which closes the link. A type 13 from a node's own
  adapter or local actor is refused too: type 13 runs only from the node to
  its own adapter, over the local actor link (#283). A held visa ID is an idempotent
  no-op with no content comparison (the tenet above).

### Relay join (#252)

Built in five PRs. The schema is zl-zpr-vsapi#6 and zl-zpr-common#15 (tag
`zl-v0.32.0-zodes.4`). The hand-off codec and the joiner's checks are
zl-zpr-core#111, and J11 is zl-zpr-core#112; all four are merged. The relay and
the joiner (zl-zpr-core#113), the visa service's half
(zl-zpr-visaservice#67) and the compiler's pin (zl-zpr-compiler#26) are #252's
merge set C, which merges together with this document.

| Concern | Location |
|---|---|
| ZDP 146: the codec (`encode`, `decode`), the joiner's checks (`check_handoff`) and install bound to the link (`accept`, `install_bound_to_link`); rule 9 for bootstrap visas (`revoke_for_lost_link`); the joiner's egress before topology (`pre_topology_relay_cn`, `topology_names_relay`) | `core/adapter/ph/src/bootstrap_handoff.rs`; the handler is `mgmt/handlers.rs::handle_bootstrap_visas`, the packing `tlv.rs` (`pack_visa`, `unpack_visa`) |
| The relay's request and hand-off, and J7 (`start_relay_hand_off`, `relay_hand_off`), started after Hello | `core/adapter/ph/src/bootstrap_handoff.rs`, called from `zode_links.rs::link_up` |
| `requestBootstrapVisas` on the node | `core/libnode2/src/vsconn.rs` (`VSConnHandle::request_bootstrap_visas`) |
| J1 (`VisaTable::new`, every node); R16 reset (`retain_vs_api_visas`, `vs_api_flow_keys`) | `core/adapter/ph/src/visa_table.rs` |
| J5 (connect only after a hand-off), J10 (`rejoin`), the `registerVss` retries, R16 | `core/adapter/ph/src/vs_worker.rs` |
| J11 supersede in the visa table (`insert_superseding`, `commit_supersede`, `has_same_session_keys`) | `core/adapter/ph/src/visa_table.rs` |
| J11 rebind at the ingress (`rebind_stream`, counted `RebindFailed`), started by `visa_mgmt.rs::insert_visa`; the in-place PFT swap | `core/adapter/ph/src/mgmt/node.rs`, `forwarding_tables.rs` |
| `requestBootstrapVisas`: the handler, the rule (`request_bootstrap_visas`), the rejoin teardown (`journal::bootstrap`), the sweep recheck (`bootstrap_visa_authorized`) | `visaservice/vs/src/vsapi_worker.rs`, `vs/src/visa_bootstrap.rs` |
| The bootstrap mint (`VisaMgr::bootstrap_visa`, stored in the bootstrap operation's commit), ingress-last delivery (`deliverable_visas_for_node`), the by-ID fetch (`visas_for_node_by_ids`), no keys on node-to-VS flows (`session_key_for`, `is_node_vs_flow`), a rejoin's re-push (`forget_installs_on_node`) | `visaservice/vs/src/visa_mgr.rs` |
| J5a, J5b, J9 (`issue_vsapi_visas`, `issue_vss_visa`, `renew_core_visas`); none for the relay (`visa_bootstrap::is_relay`, #279); a session end between a caller's first read and the mint is caught by the visa request's mark reading (docs/VS_CONTROL_JOURNAL.md, "Keeping the two paths consistent") | `visaservice/vs/src/core_visas.rs`; a join's core-visa revocation is in the bootstrap operation's plan (`HeldVisaWrites::plan_rejoin`, `vs/src/db/visa.rs`) |
| A policy install's pushes (`push_policy_to_nodes`) and the cut-off rule (`nodes_cut_off`); forgetting a cut-off node's registration and stopping its VSS worker without waiting (`NodeTopologies::forget`) | `visaservice/vs/src/journal/install.rs`, `vs/src/node_topology.rs` |
| Topology without visas (`topology_links`) | `visaservice/vs/src/vss_worker.rs` |

**Constants**, each with a comment:

- `BOOTSTRAP_REQUEST_TIMEOUT` = 5 s, the relay's bound on the request (J7),
  `bootstrap_handoff.rs`. It is libnode2's `BOOTSTRAP_VISAS_TIMEOUT`, the
  VS-API call's own bound, so a request the relay gave up on is not sent.
- `HANDOFF_VISA_COUNT` = 2, `bootstrap_handoff.rs`; common's
  `BootstrapVisas::VISAS_PER_LIST` = 2.
- `REGISTER_VSS_ATTEMPTS` = 5, one `VSCONN_RETRY_WAIT` (1 s) apart, a joiner's
  `registerVss` tries while the visa service answers `internal`,
  `vs_worker.rs`.
- In the visa service: `BOOTSTRAP_VISA_LIFETIME` = 5 min
  (`visa_bootstrap.rs`), `RENEW_AT` = 2/3 (`core_visas.rs`),
  `CORE_VISA_RETRY_INTERVAL` = 1 s for a failed J5a issue
  (`vsapi_worker.rs`), and the J9 check on every `VSS_HEARTBEAT_INTERVAL`
  (800 ms, `config.rs`).

**Wire.** ZDP type 146 `Bootstrap Visas` ([ZDP.md](ZDP.md)). In `vs.capnp`,
`VSHandle.requestBootstrapVisas @10 (peerCn :Text, observedAddr :SockAddr)
-> (res :Result(BootstrapVisas))` (`observedAddr` since #264) and `struct BootstrapVisas { peer @0 :List(Visa);
relay @1 :List(Visa); }`; common refuses any list that does not hold exactly
two visas. `Link.visas` and `VSHandle.updateSubstrateAddr` are gone. The
members after them were renumbered (`Link.zprAddr` @3, `Link.peerCn` @4,
`getLoginNonce` @9) as a flag day: a binary built against `zodes.3` fails
against one built against `zodes.4` with a decode or "unimplemented" error.

**Tests.** Unit tests in each PR, written first. In netns,
`zode-link-test.sh` covers the join: the relay hands zb two new visa IDs
(1000 or above), zb holds only those before it authenticates, then it
authenticates, reports its link to the relay up, registers its VSS and gets
topology. The J5a VS-API visa supersedes zb's forward bootstrap visa; no
rebind fails and nothing rejoins. Since #279 it also checks that the relay
holds no VS-API or VSS visa. It also covers a restart and a forced link drop (a rejoin, with new
IDs each time), a CN outside the relay's topology (no request), J7 (the relay
cut off from its visa service closes zb's link), and the relay never dialing.
Before the fix decided on 2026-11-13 (a policy pass never waits on a node's VSS), the policy scenario (a policy removes, then restores, the
relay-zb link) failed in about 2 of 8 local runs; with it, 7 of 7 passed.
Since #254, `zode-join-test.sh` runs two joiners at once: each gets its own
hand-off, none of whose IDs is the other's, holds only those before it
authenticates, joins fully and pings the visa service.
`zode-wrong-ca-test.sh` has a Zode in the policy whose certificate comes
from another CA: the relay refuses it in the handshake, it never links, gets
a hand-off or registers, and a joiner beside it is unaffected. No Zode in
either script refuses a Stream ID Request. In `zode-line-test.sh` that holds
for every Zode with the relay's `forwarding` on; with it off, the relay
refuses the forward-only binds by design, so only zb and zc are checked.

**Deviations** (each is flagged inline above):

- J2: a separate call, not a `visaRequest` (operator decision, 2026-11-13).
- J5a: delivered by ordered VSS push, not in a call's answer; the switch is
  J11's supersede.
- J11: only the ingress swaps its forwarding entry; other hops bind the new
  visa beside the old (operator decision, 2026-11-13). A key change refuses the rebind.
- "`reconnect` after a link wipe": the previous join's VS-API and VSS visas
  are revoked and replaced, not pushed again. `vs.capnp`'s comment says the
  same since zl-zpr-vsapi#8 (#264, folding in #260).
- `requestBootstrapVisas` errors: since zl-zpr-vsapi#8, `vs.capnp` lists what
  the visa service answers, in the order it checks: `authRequired` (a dead
  handle), `invalidOperation`, `notFound`, `paramError` (an undialable
  `observedAddr`, #264) and `internal`. The relay closes the link on any
  error.

Visa-service pre-releases for core CI while set C is open are in
[BUILD.md](BUILD.md).

### Links from known addresses (#255)

Rule 13b with known addresses. #255 took them from the node's own report;
since #264 they are policy's or the relay's observation, never the node's
word (see "Observed substrate addresses (#264)" below). The schema is zl-zpr-vsapi#7 and
zl-zpr-common#16 (tag `zl-v0.32.0-zodes.5`), both merged. The visa service's half
(zl-zpr-visaservice#68), core (zl-zpr-core#121) and the compiler (zl-zpr-compiler#27,
zplc 0.21.0) are #255's merge set, which merges together with this document.

| Concern | Location |
|---|---|
| The one rule for a node's address on `connect` and `open` (`substrate_addr_for`, since #264; `require_dialable_substrate`) | `visaservice/vs/src/connection_control.rs`, called from `vs/src/vsapi_worker.rs` |
| A node's known address (`known_substrate_addr`); which links are proposed and with which `peer` (`proposed_links`) | `visaservice/vs/src/vss_worker.rs` |
| A peer with no policy address kept as `None` (`resolve_peers`) | `visaservice/vs/src/policy_mgr.rs` |
| Re-proposal on session start, and after a node's first topology acknowledgement under a VSS registration, which also clears its pairs' failed attempts: the topology refresh after each applied operation (`NodeTopologies::refresh`, since zl-zipline#359) | `visaservice/vs/src/node_topology.rs`, `vs/src/journal/topology.rs` |
| `Link.peer: Option<SockAddr>`, the decoder's refusal of an unspecified IP or port 0 | `common/` `vsapi_types` |
| An owned link with no `peer`: skipped without a record, held with one (`apply_topology`, `Event::Held`); `LinkRecord.dial_addr` is an `Option` | `core/adapter/ph/src/zode_links.rs`, `zode_link_record.rs` |

**Tests.** Unit tests in each PR, written first. In netns, `zodes.zplc` gives zb
no substrate address (operator decision, 2026-11-13). `zode-link-test.sh` checks that the
relay's topology names zb with `peer` unset before zb connects, that zb joins
and authenticates, and that the relay's next topology carries zb's address
(since #264, the one the relay observed). A direct link between two endpoints
from known addresses has unit tests only. Its netns scenario is left to #254
or later.

*The known limit is gone (#264).* #255 kept a rejoined node's old reported
address known until its next `connect` or `open`. Now the relay's bootstrap
request replaces it at the rejoin itself, and an observed address counts only
while its node has a live session.

### Network change (#230)

A Zode survives a change of its own substrate address by the rejoin above:
rules 11, 11a and 16, with the keep-alive as the detector (operator decision, 2026-11-13).
There is no new protocol and no visa-service change. Built in zl-zpr-core#119
(Windows pktinfo, which lets a Windows Zode bind the wildcard) and
zl-zpr-core#123.

| Concern | Location |
|---|---|
| The new address: the relay observes it on the new initial link and reports it on `requestBootstrapVisas` (since #264; until then the Zode reported its initial link's local address itself, through `ReportedSubstrateAddr`, `initial_link_local_addr` and `SubstrateAddrSource`, all deleted) | see "Observed substrate addresses (#264)" below |
| A send error from a vanished source address is dropped, counted in `OutPacksDrop` and logged at most once per interval, instead of stopping `ph` (`is_network_change_send_error`): network or host unreachable, network down, address not available, and `EINVAL` for a send that named its source (Linux IPv6). Every other send error is still fatal | `core/adapter/ph/src/fastpath_io.rs` |
| Detection: the keep-alive closes the initial link after `KEEP_ALIVE_MAX_MISSES`. A comment there notes that OS address or route notifications could detect it sooner | `core/adapter/ph/src/link_state.rs` |
| netns scenario 8: zb, with a wildcard `self_addr`, moves to another subnet. It keeps running, drops its sends from the old address, rejoins with a new hand-off, the relay's bootstrap request carries zb's new observed address, and the relay's next topology carries it | `core/integration-test/zode-link-test.sh` |

A concrete `self_addr` is still allowed for a Zode with a static address. It
binds that address, so it does not follow a network change (operator decision, 2026-11-13). Detection takes up to about
12 s, plus the redial backoff (at most 30 s) after a long outage. Direct links
to a Zode at its new address need peers to receive the new `Link.peer`, which
the visa service sends with the topology it re-proposes on that Zode's session
start (#255) and again after its first topology acknowledgement under a VSS registration (#287). Windows and macOS were checked by hand before #264: a Zode with a wildcard `self_addr` starts, joins through
the relay and is known at its real local address (`windows-zode-test.md` and
`macos-zode-test.md`, section 2 "a Zode with a wildcard address", with the
results under Findings). Network-change runs on those two hosts are
[zl-zipline#263](https://github.com/org-zpr/zl-zipline/issues/263).

### Observed substrate addresses (#264)

A Zode never tells anyone its own substrate address. The relay reports what
its socket saw on the Zode's initial link, and policy overrides it (rule 13b,
J2; ROUTING.md, "Substrate address changes"). The merge set is
zl-zpr-vsapi#8, zl-zpr-common#17 (tag `zl-v0.32.0-zodes.6`),
zl-zpr-visaservice#73 (pre-release `v0.22.0-zodes.11`), zl-zpr-core#139,
zl-zpr-compiler#28 (common pin only), org-zpr/zipline#289 (package 2.0.9),
zl-zpr-demo#11 and this document.

| Concern | Location |
|---|---|
| `requestBootstrapVisas @10 (peerCn, observedAddr)`; the method's errors and the `VSHandle` comment on where the address comes from | `vsapi/vs.capnp` |
| The relay reads the joiner's link `substrate_addr` from the peer table and passes it as `observedAddr`, only while that link is Active for the joiner's CN (`start_relay_hand_off`) | `core/adapter/ph/src/bootstrap_handoff.rs`, `libnode2/src/vsconn.rs` |
| `connect` and `open` carry no `substrate_addr`; `advertised_substrate_addr` and `--advertised-substrate-addr` are gone, and a config that still sets the key is refused by the unknown-key check | `core/libnode2/src/vsconn.rs`, `adapter/ph/src/config.rs`, `main_args.rs`, `main_argparse.rs` |
| The observation recorded on a granted request, canonicalized from IPv4-mapped IPv6, an undialable one refused with `paramError` (`request_bootstrap_visas`, `Assembly::observed_substrate`); forgotten when the node disconnects | `visaservice/vs/src/visa_bootstrap.rs`, `assembly.rs`, `connection_control.rs` |
| The one rule on `connect` and `open`: policy, else observation, else the stored claim, else none (`substrate_addr_for`); unknown params ignored and logged (`log_ignored_params`, since #381) | `visaservice/vs/src/connection_control.rs`, `vsapi_worker.rs` |
| A stored claim counts as known while its node is registered, that is has a stored node actor (`known_substrate_addr`, since #287); `db::Node.substrate_addr` is an `Option` | `visaservice/vs/src/vss_worker.rs`, `db/node.rs` |

**Tests.** Unit tests in each PR, written first. Core: a relay given a
`setTopology` with `Link.peer` set on every link dials none of them; a packet
from another source never moves a keyed link (no roaming); the hand-off
passes the link's peer address; config refuses `advertised_substrate_addr`.
Visa service: the observation is recorded, canonicalized and refused when
undialable; the address order on `connect` and `open`; a rejoin updates the
stored claim; a node that is no longer registered has no known observed
address, and a VSS-only outage does not make it unknown (#287).
In netns, `zode-link-test.sh` checks that the relay's bootstrap request
carries zb's observed address, on the first join and after the network
change, and that the relay's next topology carries it as `Link.peer`.

**Already there: the dialer's CN check.** The issue's first mitigation, that
a dialer refuses a peer whose certificate CN differs from the `Link.peerCn`
it dialed, existed before #264: `check_keyed_peer` refuses
`Refusal::WrongCn` (`core/adapter/ph/src/zode_links.rs:147`, test
`test_check_keyed_peer_dialer`).

**An observation is known while its Zode is registered** (zl-zipline#287).
`known_substrate_addr` honours an observed address while the Zode has a
stored node actor, whether or not it has a VSS worker. Until #287 it required
a live VSS worker, so a brief VSS-only outage that overlapped a policy push
left a healthy direct link out of its peer's topology, and the link flapped
through the relay. The cost is a longer window for a Zode that vanished
without a disconnect; see "An observation is known while its Zode is
registered" under *Design decisions*.

**Same LAN, one NAT.** Two Zodes behind one NAT are both observed at the
NAT's public address. Since ZBOLT v1.1
([#342](https://github.com/org-zpr/zl-zipline/issues/342)) they link
directly over their LAN addresses when both report a LAN candidate and the
owner's probe of the peer's candidate is answered (ZBOLT.md, "LAN
candidates"). Otherwise they link directly only if the NAT hairpins or
policy declares their LAN addresses, and their traffic goes through the
relay.

### The relay hosts the visa service (#229)

Built in zl-zpr-core#118, with no visa-service change (core CI runs visa
service `v0.22.0-zodes.8`). The design is "The relay hosts the visa service
(#229)" above; the code is in "Where the code lives".

- The netns Zode layout (`lib/zode_funcs.sh`) has no `zpr-vs` namespace and no
  visa-service adapter. The relay's `ph zode` gets `--zpr-addr` for its own
  address and then for `vs.zpr`, and applies both to `tun0` itself. The
  harness waits for `vs.zpr` on `tun0`, then starts valkey and the visa
  service in the relay's namespace, then waits for the relay to register.
  All five Zode scripts use it.
- `zode-link-test.sh` asserts §7 check 1 at the end of scenario 1: in the
  relay's namespace, `ip -6 route get fd5a:5052::1` gives `dev lo`, and `ss`
  shows the relay's VS-API connection from its own address to
  `[fd5a:5052::1]:5002` and the visa service's VSS connection from
  `fd5a:5052::1` to zb's `:8183`.
- J7 (scenario 6) stops the visa service with SIGSTOP. The relay's bootstrap
  request times out after `BOOTSTRAP_REQUEST_TIMEOUT` (5 s) and it closes zb's
  link. SIGCONT follows at once, so the relay's own session never drops.
- #279 removed the relay's dead visas (see "Design decisions"). Scenario 7 of
  `zode-link-test.sh` asserts over the whole run that the relay inserts no
  visa with ID 1 or 2 and that the visa service logs no J5a or J5b issue for
  the relay, while it does for zb.

### On real machines (org-zpr/zipline#255, #256)

The demo first ran on real machines (2026-11-17) against a ZIPLINE dev
server: relay and DNS Zodes in containers, Ubuntu and Windows Zodes on
adapter 2.0.4, and the visa service at `65fe475` (`v0.22.0-zodes.9`).
- **The runner and the recordings.** The runner is zipline
  `e2etest/manual/zodes-demo/demo.sh`, and the recordings are in its `runs/`.
- **Linux-Linux passed every step:** the direct link, a 256 MiB transfer that
  leaves the relay container's received bytes flat, a firewall block that
  sends the next one through the relay, and recovery.
- **Linux-Windows passed the same steps but one.** A Linux client
  downloaded from a Windows server. After the recovery restart, the direct
  link was Active on both ends again, but the restarted Linux client's DNS
  lookups got no answer (#271), so the last download failed. The cause
  was an expired visa, fixed in core (see "Visa expiry at match
  time (#271)" below) and in ZIPLINE from package 2.0.5.
- **Windows was not tested as the client.** It couldn't reach the DNS Zode
  (#272): `ph` applied its ZPR address as a /64. The code fix (a /32, see
  SYSTEM_OVERVIEW.md, *Design decisions*) is in ZIPLINE from package 2.0.5.
- **macOS has not been run.** The Mac was unavailable; the Linux-macOS and
  macOS-Windows pairs will be tested by hand later.
- **The #271 and #272 retest** (2026-11-18, package 2.0.5, core `9f67284`).
  Linux-Windows passed every step, step 5 included. Windows as the client
  resolved its server by name and passed every step on the second run; the
  first run's step 5 download got a TCP reset
  ([#277](https://github.com/org-zpr/zl-zipline/issues/277), intermittent).
- **`ph zode` everywhere**
  ([org-zpr/zipline#256](https://github.com/org-zpr/zipline/issues/256)).
  Package 2.0.6 pins core `13d27db` (the zl-zipline#234 merge, `ph zode`
  only), the visa service at `65fe475`, the compiler at `3e16a94` and
  CoreDNS at `39d49be`. The Linux and Windows Zodes, the relay container and
  the DNS container all run `ph zode` (2026-11-19, ubuvm1, ubuvm2 and
  Windows). On a fresh network, a Windows Zode reached `vs.zpr` and the DNS
  Zode with no /128 visa-service route, only the on-link `fd5a:5052::/32`;
  its address had PrefixLength 32, and it resolved names by DNS
  ([checks](https://github.com/org-zpr/zipline/tree/feature/zodes/e2etest/manual/zodes-demo/runs/2026-11-19-checks)). The demo results:
  - Linux-Linux: 17/17 steps ([L-L](https://github.com/org-zpr/zipline/tree/feature/zodes/e2etest/manual/zodes-demo/runs/2026-11-19-L-L)).
  - Linux client, Windows server: 16/17 on the first run
    ([L-W-1](https://github.com/org-zpr/zipline/tree/feature/zodes/e2etest/manual/zodes-demo/runs/2026-11-19-L-W-1)). The step 3 direct download got a TCP reset with no
    restart before it, so
    [#277](https://github.com/org-zpr/zl-zipline/issues/277) covers more than
    a restart: TCP to or from a Windows Zode can be reset mid-transfer. The
    re-run passed 17/17 ([L-W-2](https://github.com/org-zpr/zipline/tree/feature/zodes/e2etest/manual/zodes-demo/runs/2026-11-19-L-W-2)).
  - Windows client, Linux server, by DNS name: 17/17 ([W-L](https://github.com/org-zpr/zipline/tree/feature/zodes/e2etest/manual/zodes-demo/runs/2026-11-19-W-L)).

  #277 is open. It has reset 2 of the Windows runs: 2026-11-18 W-L-1
  (step 5, after a restart) and 2026-11-19 L-W-1 (step 3, no restart).

What the real machines showed beyond the netns test:

- **A Windows Zode must accept inbound substrate UDP.** The lower ZPR address
  dials first (rule 1), and before #382 it was the only end that ever dialed,
  so a Windows Zode registered after its peer must
  accept the peer's dial. Windows Firewall dropped it, the attempt ended
  `failed`, and rule 13a kept the pair on the relay. The MSI now installs an
  inbound rule for `ph.exe` on UDP 5000, on every profile
  (org-zpr/zipline#268; SECURITY_MODEL.md, *Implementation status*).
- **Recovery after a long block needs a reconnect.** A silent block is
  reported `down` only after keep-alive gives up (about 9-12 s). A block
  that then outlasts the re-proposal and the attempt with the other end
  dialing (about 25 s from that first `down` report: `LINK_REPROPOSE_DELAY`
  plus two `LINK_UP_WINDOW`s) leaves the pair failed until either end reconnects (rule 13a). The demo restarts one Zode. A policy push does not
  clear the mark.
- **The testbed's masquerade in front of the relay hid the Zodes' addresses**
  (#264, org-zpr/zipline#289). On the libvirt testbed the VMs reach the relay
  container's published port through libvirt's masquerade, which Docker then
  DNATs, so the relay observed both VMs at the Docker bridge gateway.
  The VS proposed that address as `Link.peer`, the direct
  dial failed, rule 13a marked the pair, and traffic flowed through the relay
  (a 64 MiB download matched its SHA-256;
  [2026-11-19-264-L-L](https://github.com/org-zpr/zipline/tree/feature/zodes/e2etest/manual/zodes-demo/runs/2026-11-19-264-L-L)). Before #264 each Zode reported
  its own address, so the NAT did not matter. The testbed fix is a `RETURN`
  rule in libvirt's `LIBVIRT_PRT` chain that exempts VM-to-Docker-subnet
  traffic from the masquerade. With it (package 2.0.9, core `d0f6121`, visa
  service `6b85e4e`), the relay observed the VMs at their real addresses
  (their own libvirt NAT addresses, port 5000), the direct links formed, and
  L-L and L-W both passed 17/17: the 256 MiB direct download raised the
  relay's received bytes by 38 KB, against 291 MB when the direct link was
  blocked ([L-L-natfix](https://github.com/org-zpr/zipline/tree/feature/zodes/e2etest/manual/zodes-demo/runs/2026-11-19-264-L-L-natfix),
  [L-W-natfix](https://github.com/org-zpr/zipline/tree/feature/zodes/e2etest/manual/zodes-demo/runs/2026-11-19-264-L-W-natfix)). In a deployment that cannot
  avoid such a NAT, give the Zodes policy addresses.
- **Block inbound only.** A host firewall that drops a Zode's *outgoing*
  substrate UDP makes the kernel fail `ph`'s send with EPERM. ZIPLINE 2.0.9
  pins core `d0f6121`, where `ph` panics on it; core `ecfa4c3` (#270) drops
  and counts such a send instead, and ZIPLINE gets that with its next core
  pin. The demo's block drops only what comes in from the peer, which
  silences the link both ways.

### Visa expiry at match time (#271)

Built in zl-zpr-core#128; no visa-service change. The design decision is "A
Zode enforces visa expiry when it matches a flow, with no sweep" above.

**The root cause** (reproduced on two Linux Zodes):
`ph` never enforced visa expiry when binding a flow (only J4's check of a
bootstrap hand-off). `VisaTable::handle_expirations` had no
production caller, and `match_traffic` did not check expiry. The visa
service forgets a visa when it expires, so the revocations a rejoin or a
link loss triggers (`journal::bootstrap`, `revoke_visas_over_link`) never
include an expired one. A Zode kept matching every new flow to its expired
copy. Once a next hop had lost its own copy (its link dropped, or it
restarted), every bind was refused ("visa N not found", a refused `Stream
ID Request`), and the Zode never asked for a new visa. A ZIPLINE network's
DNS visas live at most 120 s: the DNS rule needs the client's
`device.hostname`, whose trusted service sets `expiration_seconds = 120`. So
after an endpoint rejoined, the DNS Zode's expired reply visa `dns:53 ->
zode:*` dropped every answer. Restarting only the DNS container broke every
endpoint whose own DNS visa had expired, in the same way. netns did not
show it because no visa expired during a test.

**The fix**, as decided above: `match_traffic` ejects an expired visa and
looks again, and the ejected visa's adapter streams are withdrawn;
`request_stream` refuses a `Stream ID Request` for an expired visa it
holds, without ejecting or fetching it. #274 then added the per-packet
check and the sweep (next section). The same PR made
a rebind superseded mid-flight an INFO line rather than a `RebindFailed`
(J11, operator decision, 2026-11-18). On the real hosts that misleading warning had pointed the
triage at J11.

| Concern | Location (`core/`) |
|---|---|
| Expiry at a flow's ingress: `Visa::has_expired_at`, `match_traffic` (eject and look again), `eject_if_expired` through `revoke` | `adapter/ph/src/visa_table.rs` |
| The ejected visa's adapter streams withdrawn outside the lock (`bind_actor_address`, `Assembly::withdraw_streams`); a `Stream ID Request` for an expired held visa refused (`request_stream`); the J11 superseded-rebind INFO line (`rebind_granted`) | `adapter/ph/src/mgmt/node.rs`, `adapter/ph/src/assembly.rs` |
| Unit tests: `test_an_expired_visa_never_matches_a_new_flow`, `test_matching_an_expired_visa_ejects_it_cleanly`, `test_a_bind_matching_an_expired_visa_asks_for_a_new_visa`, `test_a_stream_request_for_an_expired_visa_is_refused`, `test_a_refused_rebind_with_no_newer_successor_is_a_failure` | `adapter/ph/src/visa_table.rs`, `adapter/ph/src/mgmt/node.rs` |
| netns: zb - relay - zc with a UDP/53 service on zc that needs zb's `device.hostname`, a file attribute that lives 90 s (fixture `pregen/zodes-rejoin`). After the visas expire, zb restarts (A), then zc (B); zb gets every reply and the other Zode logs the ejection. It fails on core 6e7baba | `integration-test/zode-rejoin-test.sh`, `integration-test/lib/udp_echo.py` |

**Fixed in the visa service**
([#275](https://github.com/org-zpr/zl-zipline/issues/275)). The visa
service denies a visa whose lifetime would be under `MIN_VISA_LIFETIME`
(30 s). It used to refresh an attribute only once it had expired, so every
visa request that needed the attribute was denied in its last 30 s: on
ZIPLINE, a Zode's DNS queries that no held visa covers. It now refreshes a
trusted-service attribute within `ATTRIBUTE_REFRESH_AHEAD` (45 s) of expiry,
and logs a remaining short-lifetime deny at WARN (see VISA_SERVICE.md,
"Attributes are refreshed ahead of expiry (#275)").
`zode-rejoin-test.sh` still queries only after the visas expire.

### Visa expiry on every use (#274)

Built in zl-zpr-core#137; no visa-service change. The design decision is "A
Zode enforces visa expiry on every use of a visa" above. #234's OIDC test
port found the gap: a user flow bound before the login expired was still
answered 20 s after its visas expired.

**The per-packet check.** `forward` reads the PFT entry's expiry and next hop
with `PftPep::target()` and drops the packet if the cached clock
(`FastpathWorker::now_ms`, refreshed by `refresh_clock` once per wakeup in
`fastpath_main`; since #281 the visa service's clock as the Zode estimates
it, `Assembly::vs_clock`) is at or past the expiry. Its cost is two version loads
and an acquire fence beside the reads `forward` already did, plus a
compare: free on x86, and far below the per-packet MAC and crypto. The
clock read (about 20 ns) is paid once per wakeup, and is stale by at most
one loop iteration. The expiry is kept in milliseconds since the UNIX
epoch (`forwarding_tables::unix_ms`).

**The sequence lock.** `PftPep::rebind`, the only writer after `new`, runs
under the visa-table write lock. It makes `version` odd, stores the visa
ID, next hop and expiry, and makes it even again. `target()` reads the
expiry and next hop between two version loads and reads again if a rebind
overlapped, so a racing J11 commit can never pair the old next hop with
the new expiry or the other way round.

**Reclamation.** `visa_mgmt::sweep_expired_visas_if_due` is called from the
`Active` branch of the link keep-alive (`link_state.rs`,
`process_timeout`) after the FSM lock is dropped. It runs the sweep at most
once every `VISA_EXPIRY_SWEEP_INTERVAL` across all links
(`Assembly::last_visa_sweep`). `sweep_expired_visas` calls
`VisaTable::handle_expirations(peer_table, now)` under the visa-table
write lock and withdraws the returned streams from the local actor once
the lock is released, through `Assembly::update_visa_table_and_withdraw`,
the tail it shares with `bind_actor_address` and `handle_revocation`.
`handle_expirations` drains `timeout_queue`, which grew forever before;
re-queues a visa still in its transit grace (O(visas in grace) per sweep);
skips a stale queue entry for a visa revoked meanwhile; and rebuilds the
lookup only when it freed a visa. Whether a stream enters over a Zode link
is `PeerState::is_zode_link`, shared with `withdraw_streams` and
`drop_peer`. So an expired local flow can stay stalled until the next
sweep, about 13 s with a fast keep-alive echo and longer when the echo
reply is slow (the keep-alive period runs from the reply), before it binds
again; its packets are dropped meanwhile. The cutoff itself is per packet,
at the Zode's estimate of the visa service's clock sampled once per
fast-path wakeup (#281): never late, and early by at most one ping round
trip. A backward step of the Zode's wall clock before the sweep frees a
visa makes its streams forward again until the next ping corrects the
estimate, within 5 s: nothing records that an entry has already expired.

**Constants** (`adapter/ph/src/config.rs`): `VISA_EXPIRY_SWEEP_INTERVAL` =
10 s; `STREAM_ID_REUSE_GRACE` = 60 s.

| Concern | Location (`core/`) |
|---|---|
| The expiry in the PFT entry, the sequence lock (`PftPep::new`, `target`, `rebind`), `unix_ms` | `adapter/ph/src/forwarding_tables.rs` |
| The per-packet drop in `forward`, counted `Visa Expired`; the cached clock (`refresh_clock`) | `adapter/ph/src/fastpath.rs`, `fastpath_worker.rs`, `counters.rs` |
| Bind and the J11 commit refuse an expired visa (`VisaTableError::Expired`); `Visa::has_expired_at`; the sweep (`handle_expirations`, `has_stream_from_a_zode_link`) | `adapter/ph/src/visa_table.rs` |
| The sweep's driver and rate limit (`sweep_expired_visas_if_due`, `sweep_expired_visas`), called from the keep-alive | `adapter/ph/src/visa_mgmt.rs`, `link_state.rs` |
| `update_visa_table_and_withdraw`, `last_visa_sweep`; `is_zode_link` | `adapter/ph/src/assembly.rs`, `peer_table.rs` |
| Unit tests: `test_a_packet_on_an_expired_stream_is_dropped_and_counted`, `test_a_packet_on_a_live_stream_is_forwarded`, `test_rebind_moves_the_expiry_with_the_target`, `test_a_racing_reader_reads_the_expiry_and_next_hop_of_one_binding`, `test_bind_refuses_an_expired_visa`, `test_commit_supersede_refuses_an_expired_successor`, `test_commit_supersede_moves_the_expiry`, `test_the_sweep_ejects_an_expired_ingress_visa_at_once`, `test_the_sweep_keeps_an_expired_transit_visa_until_the_grace_passes`, `test_the_sweep_ejects_a_superseded_visa_with_no_binding_at_expiry`, `test_a_stream_id_grant_for_an_expired_visa_is_rejected`, `test_the_expiry_sweep_withdraws_local_streams`, `test_the_expiry_sweep_runs_at_most_once_an_interval` | `adapter/ph/src/fastpath.rs`, `forwarding_tables.rs`, `visa_table.rs`, `mgmt/node.rs` |
| netns: `zode-oidc-test.sh` leg 2 binds the user flow before the login expires, then, once zb has logged the user out, checks that the flow gets no reply (dropped per packet, or already withdrawn by the sweep), reports zb's `Visa Expired` count (not asserted, for that reason), and waits up to 30 s for a ping that makes zb's `Visa Requested` count rise (the sweep's withdrawal; that ping's reply is not checked); a further ping then gets no reply. It does not observe the visa service's denial itself. The exact per-packet cutoff is covered by the unit tests. It fails on core 13d27db (every ping answered after the expiry). `zode-rejoin-test.sh` takes its ejection baselines before the expiry wait, since the sweep now ejects during it | `integration-test/zode-oidc-test.sh`, `integration-test/zode-rejoin-test.sh` |

**Gaps found here, both closed.** They were in the visa removal path
(`revoke_no_rebuild`) that expiry shares with revocation, link loss and the
#271 match eject. A freed local stream ID was reused before the actor had
processed its withdrawal: since core `90d9205`
([#282](https://github.com/org-zpr/zl-zipline/issues/282)) every removal
path quarantines the stream ID for `STREAM_ID_REUSE_GRACE` before reuse.
The destination's DLT entry was never reclaimed: see "DLT reclaimed on
visa removal (#283)".

### Visa expiry on the visa service's clock (#281)

The design decision is "Visa expiry is on the visa service's
clock" above. The visa service sets `vsNowMs` on every `ping` reply and on
a successful `authenticate` reply (a refusal leaves it 0, which the Zode
ignores). The Zode records `vsNowMs + 1 - sent_at` in milliseconds (the
1 ms because `vsNowMs` is truncated), in an atomic the fast path reads
without a lock. `VSConn` samples in `do_connect`, so K2 re-authentication
too, and in `do_ping`, for the liveness probe and the ping command alike.
`MAX_CLOCK_SKEW_SECS` and the node's own `authenticate` timestamp are
unchanged: the visa service still refuses a Zode more than 180 s off.

| Concern | Location |
|---|---|
| `vsNowMs` on `VSGate.authenticate` and `VSHandle.ping` | `vsapi/vs.capnp` |
| Setting it (`vs_now_ms`) | `visaservice/vs/src/vsapi_worker.rs` |
| The estimate (`VsClock`: `record`, `now`) | `core/libnode2/src/vs_clock.rs` |
| Sampling it (`do_connect`, `do_ping`); one instance per process, shared through `VSConnHandle::vs_clock` | `core/libnode2/src/vsconn.rs` |
| `Assembly::vs_clock`, set from the VS-API connection in `main` | `core/adapter/ph/src/assembly.rs`, `main.rs` |
| Its users: `refresh_clock`; `match_traffic`/`eject_if_expired`, `request_stream`, bind, the J11 commit; the sweep; the J4 check; the Zode login's grant time, expiry, renewal and nonce | `core/adapter/ph/src/fastpath.rs`, `visa_table.rs`, `mgmt/node.rs`, `visa_mgmt.rs`, `bootstrap_handoff.rs`, `zode_login.rs` |
| Unit tests: `VsClock` (the estimate is never behind and at most a round trip ahead, for either sign of offset; the newest sample wins; 0 is ignored); `the_vs_clock_follows_vs_now_from_authenticate_and_ping`; `a_ping_reply_carries_vs_now`, `a_successful_authenticate_reply_carries_vs_now`; a Zode 60 s fast and one 60 s slow through the sweep, the Stream ID Request, bind, the match eject and the fast path (`test_a_fast_zode_*`, `test_a_slow_zode_*`); `renewal_comes_due_by_the_vs_clock`, `the_login_expires_by_the_vs_clock` | `core/libnode2/src/vs_clock.rs`, `vsconn.rs`, `visaservice/vs/src/vsapi_worker.rs`, `core/adapter/ph/src/mgmt/node.rs`, `fastpath.rs`, `zode_login.rs` |

### Zode departure (#284)

Built in org-zpr/zl-zpr-visaservice#72 (visa service pre-release
`v0.22.0-zodes.10`, cut from its head `64df4c3`) and org-zpr/zl-zpr-core#138,
for zl-zipline#284. The gap was found while porting the
`dns-demo` to Zodes. After `demo-stop-ph web`, the visa service kept web's
actor and its services for good, so CoreDNS kept answering `web.demo`. In
the adapter era the docking node noticed a departed adapter and disconnected
it; nothing did that for a Zode. The design decision is VISA_SERVICE.md, "A
departed Zode is removed after a grace (#284)".

**The departure check (visa service).** `report_link_states` calls
`schedule_departure_check` for both ends of every link that went from up to
down, and for every peer the reporter newly reports `down`. The second case
covers a link that never came up, which only one end reported. A check is
scheduled only for a Zode that:

- is not the relay;
- has no link up any more, so the grace starts when the **last** up link goes
  down;
- has a stored node actor.

The check records the actor's `zpr.session` and a token
(`LinkStateTable::mark_departure`), then `remove_if_departed` sleeps
`ZODE_DEPARTURE_GRACE`. After the sleep it queues the Zode's removal, which
the control journal's applier makes only if all three of these hold:

1. Its token is still pending (`departure_pending`).
2. Its session is unchanged (the disconnect names it). A
   rejoin always stamps a new session, through the bootstrap operation (`journal::bootstrap`) on the
   relay's `requestBootstrapVisas` or any node `authenticate`, so a Zode that
   came back within the grace is kept, even before its new link is routable.
   A Zode that already disconnected fails this check too, and is left alone.
3. No link of it is up (`link_up` for every router peer). A dead Zode's own
   last report is stale, but a link is up only while both ends report it so
   (rule 14), and the live end reports `down`.

In practice it queues a disconnect on the control journal
(`journal::disconnect_session`, `DisconnectReason::Timeout`) that carries the
check's token and the session it was scheduled for, and the applier makes
all three checks in the removal's plan, so they stay atomic with it
(docs/VS_CONTROL_JOURNAL.md); it takes the check when it removes the node. It logs
`Zode <addr>: every link down for 10s; removed it` once it is applied. This is the teardown `notify_disconnect`
queues, so no removal code is new.

Three behaviours came out of the review of visaservice#72:

- **A link coming up cancels the pending check**, whichever way it comes up:
  a report's refresh (`refresh_link`), an install (`install_router_link`) or a
  policy install (`apply_policy_links`) all call
  `LinkStateTable::link_is_up`. So a link that recovers and drops again
  starts a new, full grace.
- **Checks are coalesced per session.** A further loss in the same session
  is covered by the pending check and does not extend its grace. A check
  for a newer session replaces the older one.
- **A peer's newly reported `down` also starts a check** (above).

**Graceful shutdown (ph).** `Assembly::shutdown`, which SIGINT, SIGTERM and
the Windows console events reach, first calls `deregister_from_vs`. That
sends `notify_disconnect` with no address and reason `NodeShutdown`, bounded
by `SHUTDOWN_DEREGISTER_TIMEOUT` (2 s), while the links are still up. It is
best effort: an error or a timeout is logged at `warn` and the shutdown goes
on. The relay does this too. The departure check that the following link
loss schedules finds no actor and does nothing. `VS2Command::Stop` lost its
`deregister` flag, and the debug CLI's stop now calls `notify_disconnect`
and then `stop()`, so there is **one deregistration path**
(`do_notify_disconnect`).

**Timing budget** (operator decision, 2026-11-19). A crash is noticed when the peers'
keep-alive gives up, about 9-12 s. Add the 10 s grace and one positive DNS
cache period (the demo's 30 s), and a crashed service stops resolving
within about 52 s, inside the 60 s that `test-dns.sh` section 3 allows. A
15 s grace would leave about 3 s of slack. A grace that is too short costs
little, because a removed Zode that is still alive rejoins (J10). A grace
that is too long only keeps a departed Zode visible for longer.

**Known limits:**

- **An actor-store error drops the check.** If reading the actor fails while
  scheduling the check, or the session check after the grace fails for a
  store error, no removal happens and nothing retries (operator decision, 2026-11-19). Only a
  later link report about that Zode schedules another check.
- **A Zode that leaves while the visa service is down is never removed.** A
  restart restores its actor but schedules no check, since only a link
  report does that. A startup sweep would fix it; it is not built.
- **Links lost without a report start no check.** That covers a rejoin's
  teardown, which forgets the old link reports, and a policy change that
  removes a link (operator decision, 2026-11-19).
- **ph does not treat SIGHUP as a graceful stop.** dns-demo's
  `demo-stop-ph` kills ph's tmux session, so the demo exercises the crash
  path, not the deregistration.

**Rejected:** removing a Zode when its VSS worker gives up on pings (a second
trigger for the same fact, later than link state, and blind to rejoins); a
periodic sweep with "all links down since" timestamps (the session check makes
a one-shot delayed check exact); ph using `stop(true)` on shutdown (it did not
wait, and stopping the run loop starts a J10 rejoin mid-shutdown); and pushing
removals to CoreDNS (DNS.md: liveness is TTL-bounded).

| Concern | Location |
|---|---|
| VS unit tests: `a_zode_whose_every_link_stays_down_is_removed_after_the_grace`, `a_zode_that_rejoins_within_the_grace_is_kept`, `a_zode_with_a_link_still_up_is_kept`, `the_last_link_down_removes_the_zode`, `the_relay_is_never_removed`, `a_zode_that_disconnected_is_not_touched_again` (these failed on `1037ac7` first), and from the review `the_grace_starts_when_the_last_link_goes_down`, `a_link_that_recovers_and_drops_again_restarts_the_grace`, `a_recovery_drops_the_pending_check`, `a_zode_whose_link_never_came_up_is_removed`, `a_departure_check_is_coalesced_per_session_and_dropped_on_recovery`, `test_revalidate_installing_an_up_link_drops_pending_departure_checks` | `visaservice/vs/src/vsapi_worker.rs`, `link_state.rs`, `topology_mgr.rs` |
| ph unit tests: `graceful_shutdown_deregisters_before_resetting_links`, `graceful_shutdown_is_bounded_when_the_vs_does_not_answer`, `graceful_shutdown_goes_on_when_deregistration_fails` (all three failed on `30d54cf` first); `cli_stop_deregisters_through_notify_disconnect` (libnode2, feature `build-lnt`) | `core/adapter/ph/src/assembly.rs`, `fake_vs.rs`, `libnode2/src/cli/handler.rs` |
| netns: `zode-rejoin-test.sh`. **A**: zb is killed and back at once, and is never removed. **B**: zc's SIGTERM deregisters it, so its actor is gone within 5 s (before link loss is even detected), with the VS log `disconnect actor at <zc> for reason NodeShutdown`. **C**: zb is frozen with SIGSTOP for 35 s, so the visa service removes it. Once thawed, zb rejoins (`outOfSync`, then `reset`) and its DNS query is answered. B and C fail at the old tips (VS `v0.22.0-zodes.9`, ph `30d54cf`) and pass at the new ones. Core CI runs it against `v0.22.0-zodes.10`. `zode-link-test.sh` and `zode-reroute-test.sh` show no departure removal | `core/integration-test/zode-rejoin-test.sh` |

The `demo/dns-demo` docker tier, run at the PR heads, passes
`test-dns.sh` section 3 unchanged: NXDOMAIN 25 s after `demo-stop-ph web`,
inside its 60 s deadline.

### DLT reclaimed on visa removal (#283)

Built in org-zpr/zl-zpr-core#144, operator decision, 2026-11-20. Since #234 the
in-process adapter half of a Zode still uses its Dock Lookup Table (DLT) on
every packet delivered to the local actor: `actor_input` takes the
decompression classifier and the A2A key from it. An entry is inserted when
the node binds a stream whose egress is this Zode's own actor
(`adapter::bind_egress_stream`), but nothing removed one, so the table
(1M fixed slots) only grew and kept stale mappings.

**What changed.** The visa removal path returns both sides of each removed
binding (`revoke_no_rebuild` returns `StreamBinding`s, not ingress entries).
The shared tail `Assembly::withdraw_streams` still sends type 5 for an
ingress from a local requestor still in the peer table (never on a Zode
link, F5), and now also calls `Assembly::unbind_local_egress` on each egress.
If that egress is the local actor link, it sends `Unbind Egress Stream
Indication` (type 13) over `LOCAL_ACTOR_LINK_ID`; the hairpin hands it to the
adapter on the dock link, which removes the entry (`adapter::unbind_stream`,
which ignores an ID it does not hold). Any other egress is a Zode link, and
nothing is sent there (F5). The unbind goes out:

- when a binding is removed: expiry sweep, VSS revocation, link loss, the
  #271 match eject, and the VS worker's R16/J10 revocations. A visa held in
  its expiry grace keeps its binding, so a destination Zode, whose stream
  enters over a Zode link, sends its unbind when the sweep frees the
  binding after the grace;
- when a J11 commit replaces a binding's egress: `commit_supersede` returns
  the replaced egress and `rebind_granted` unbinds it. A rebind starts at
  the stream's ingress Zode, whose egress is never local today, so this only
  guards that invariant;
- when a grant goes unused (operator decision, 2026-11-20): `install_tether` unbinds the
  granted ID after an abandoned next-hop bind, a grant
  `requested_tether_granted` cannot bind (the requestor is gone, the bind
  is refused), and a refused J11 commit.

**A freed slot comes back once its RCU readers are gone.** `DockLookupTable`
is an RCU slab: an unbound entry is hidden from new readers at once, and its
slot returns to the free list only once the old readers are reclaimed. With
the default `rcu-crossbeam-epoch` backend, the ZDP-R retry worker
(`zdpr_worker::launch`) used to hold a peer-table guard while it waited, which
pinned the epoch of the `spawn_local` thread whenever a link had nothing to
retry, so no slot ever came back. It now takes the guard only for
synchronous work (core#144, local Codex review). Peer-table slots are now
reclaimed too, but a link ID is never reused ("Link IDs are never reused",
above), so a worker stops once its peer is gone and never serves a later
peer in the same slot.

**No DLT ID quarantine** (operator decision, 2026-11-20). A packet can reach a reused
slot: the fast path copies the DLT ID out of the PFT entry, and the slot can
be unbound and granted to another binding before the DLT lookup. Since
zl-zipline#367 the reused slot has a new ID ("DLT IDs are never reused",
above), so a stale packet misses the table and is dropped as
`UnknownStreamId`. Only once the slot's ID has wrapped does it reach the new
binding, and the checks that follow remain the defence for that case.
`compress::expand` refuses a body too short for the new binding's
classifier (`BadStructure`), and a body it does expand fails the A2A MICV
check unless it reconstructs exactly the original packet (and, for a keyed
MICV, the new binding has the same A2A peer). A packet that passes is then
checked against the new binding's classifier (`Ip5TupleTc::classify_packet`,
wildcards allowed) and dropped on a mismatch, counted `ClassifierMismatch`
(Copilot review): an ICMP or ICMPv6 type and code stay in the compressed
body, so a stale ICMP packet for the same A2A peer and addresses expands
unchanged and passes the MICV. So a stale packet is dropped unless it is
exactly the original packet and the new binding's classifier admits it.
The classifier now refuses an ICMP, ICMPv6 or IPv6 extension header too
short for what it reads instead of panicking, since an A2A peer can seal
such a body with a valid MICV (Copilot review).
`expand` now returns an error on a truncated header or an IPv4 header length
out of range instead of panicking, which also closes a crash a peer Zode
could cause with a short body on a valid stream. See SECURITY_MODEL.md,
"Clean-up after a visa is removed".

**Removed:** `DockLookupTable::clear` and `EndpointLookupTable::clear`, dead
since #234 dropped their only caller, and the "remote dock" wording on
`bind_egress_stream`. Graceful Zode shutdown (process exit frees the table)
and an occupancy counter are out of scope (operator decision, 2026-11-20).

| Concern | Location (`core/adapter/ph/src/`) |
|---|---|
| `withdraw_streams`, `unbind_local_egress`, `update_visa_table_and_withdraw` | `assembly.rs` |
| `send_unbind_egress_stream_indication` | `mgmt/requests.rs` |
| `revoke_no_rebuild` and its callers return `StreamBinding`s; `commit_supersede` returns the replaced egress | `visa_table.rs`, `bootstrap_handoff.rs` |
| J11 and unused grants (`rebind_granted`, `install_tether`, `requested_tether_granted`) | `mgmt/node.rs` |
| The adapter's handler (`handle_unbind_indication`, `adapter::unbind_stream`) | `mgmt/handlers.rs`, `mgmt/adapter.rs` |
| `expand` returns an error; `actor_input` drops it as `BadStructure`, and a packet its stream's classifier does not admit as `ClassifierMismatch` (`Ip5TupleTc::classify_packet`); the classifier refuses a truncated ICMP, ICMPv6 or IPv6 extension header instead of panicking | `compress.rs`, `fastpath.rs`, `tc.rs`, `counters.rs`, `classifier.rs` |
| The retry worker holds no RCU guard while it waits, and stops once its peer is gone; a link ID is never reused (`launch`; `PeerTable::get`) | `zdpr_worker.rs`, `peer_table.rs` |
| Unit tests: `test_revoke_returns_the_removed_bindings_egress`, `test_revocation_unbinds_the_local_egress`, `test_revocation_removes_the_dlt_entry`, `test_expiry_sweep_unbinds_the_local_egress_after_the_grace`, `test_link_loss_unbinds_the_local_egress`, `test_match_eject_unbinds_the_local_egress`, `test_reset_unbinds_the_local_egress`, `test_a_zode_link_egress_is_not_unbound`, `test_a_rebind_unbinds_the_replaced_local_egress`, `test_a_refused_rebind_unbinds_its_grant`, `test_an_abandoned_grant_is_unbound`, `test_a_grant_for_a_refused_bind_is_unbound`, `test_a_used_grant_is_not_unbound`, `test_expand_rejects_truncated_headers`, `test_expand_rejects_a_bad_ipv4_header_length`, `test_actor_input_drops_a_short_body_as_bad_structure`, `test_actor_input_drops_a_packet_on_a_reused_dlt_id_as_micv_failure`, `test_actor_input_drops_an_icmp_packet_the_reused_dlt_id_does_not_admit`, `test_actor_input_drops_a_truncated_icmp_body_with_a_valid_micv`, `test_actor_input_drops_a_packet_on_a_stale_dlt_id_as_unknown`, `test_dlt_reused_slot_gets_a_new_id_and_old_id_is_stale` (zl-zipline#367), `test_truncated_l4_and_extension_headers_are_refused`, `test_an_idle_worker_does_not_pin_the_rcu_epoch` | `visa_table.rs`, `assembly.rs`, `mgmt/node.rs`, `compress.rs`, `fastpath.rs`, `adapter_tables.rs`, `zdpr_worker.rs` |

### VS-API liveness (#292)

zl-zpr-core#148. The link keep-alive constants (`DEFAULT_KEEP_ALIVE_PERIOD`,
`DEFAULT_KEEP_ALIVE_TIMEOUT`, `KEEP_ALIVE_MAX_MISSES`) live in
`core/libnode2/src/keepalive.rs`; `ph`'s `config.rs` re-exports them.
`libnode2/src/vsconn.rs` derives `VSAPI_PING_TIMEOUT` (3 s) and
`VSAPI_MAX_PING_MISSES` (3) from them; `VSAPI_PING_INTERVAL` stays 5 s
between answered pings.

- **One probe at a time, as its own task** (`VSConn::probe_liveness`). It
  sends up to three pings and ends on the first answer, or with an error once
  all three missed; the run loop then ends the session (`RunLoopExits`), which
  is J10's trigger. A command queued while a ping is out goes out at once: it
  used to wait for the ping's answer or timeout.
- **Every miss takes the full 3 s**, so a ping the visa service refuses at
  once (`authRequired`) uses up the budget no faster than silence.
- **A new handle starts liveness afresh.** When `connect`, `open` or a
  re-authentication installs a new VS handle, the probe on the old one is
  aborted, so its misses cannot end the new session.
- **Known limit.** A command in progress holds the run loop. A probe already
  running keeps pinging meanwhile, but a probe that failed is acted on only
  when that command returns, and a probe that falls due during the command
  starts only then. Each RPC of the command has its own timeout (10 s by
  default; 5 s for `requestBootstrapVisas`; 30 s for
  the calls of `connect`, `open` and a re-authentication), so a command that
  makes several calls in sequence can hold the loop for longer: `connect` and
  a re-authentication, three 30 s calls, up to about 90 s.
- **Not changed: the visa service's VSS ping.** `visaservice/`
  `vs/src/vss_worker.rs` still pings each Zode's VSS every 7 s
  (`VSS_PING_INTERVAL`) with a timeout of 1 s plus 1 s per earlier failure;
  after a failure it retries 1 s later, and the third consecutive failure
  (`VSS_MAX_PING_FAILURES`) ends the VSS worker. It awaits the ping in its
  command loop. It showed the same `ping to VSS ...
  timed out` warnings in the #292 run.
- **Tests.** `libnode2/src/vsconn.rs` unit tests against the fake visa
  service: a ping answered after 1.5 s is not a miss; an unanswering visa
  service, and one that refuses every ping, each end the session after the
  9 s budget and not before; a command is not held by an in-flight ping; a
  re-authentication during the third miss keeps the session up and pings the
  new handle.

### What waits for which issue

- **#257** a visa granted for a next hop whose link is already down: its
  bind is refused, but the visa stays in the table until the visa service
  revokes it or it expires, so F6's re-request does not happen. It should be
  revoked locally, as F3 does for a link lost during a bind.
- **#258** an index of the visa-table bindings by five-tuple, so a supersede
  finds the bindings to move in O(1). Today an insert skips the scan in O(1)
  when this Zode holds no other visa for the five-tuple (operator decision, 2026-11-13), and scans
  the bindings otherwise.
- **#335 (not planned)** end-to-end authentication of both ends of the VS-API
  and VSS connections. Since an operator decision of 2026-11-13 their TLS is the only end-to-end
  protection of a node's traffic to and from the visa service: its core visas
  carry no A2A keys. Not needed while the visa service runs on the relay and
  the relay is the only transit node; a second transit node, or the visa
  service on a host of its own, reopens it. Done already (#259): a node's VSS
  listener accepts only `vs.zpr` as the source, and a failed TLS handshake no
  longer stops it (SECURITY_MODEL.md, "Design decisions").
- **org-zpr/zipline#278** the generated policy allows DNS on UDP 53 only, so
  a resolver's TCP fallback is denied.
- **v2**: dialing a Zode that ZBOLT can't reach (two Zodes behind symmetric
  NATs, rendezvous), unbounded
  background retries of direct links, more than one relay, and relays that
  don't host the visa service. The bounded retries are in v1: one re-proposal
  per `down` report (zl-zipline#268, visaservice#71, visa service
  `v0.22.0-zodes.9`), and one attempt with the other end dialing after a
  failed one (zl-zipline#382).

## Related

- #251 node-to-node forwarding, #252 relay join, #253 gap 7, #254 netns
  scripts. These build on this lifecycle.
- #242 (removing "never reported = up") is folded into rule 14.
- v2: dialing a Zode that ZBOLT v1 can't reach (rendezvous), unbounded retries.
