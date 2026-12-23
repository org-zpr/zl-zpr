# ZBOLT: direct Zode links through common NATs

ZBOLT (ZPR Bootstrap and Overlay Link Traversal) is the substrate-level
protocol that lets two Zodes behind NATs bring up the direct link that policy
already says they should have.

> *ZPR policy decides that a link should exist. ZBOLT decides how to realize
> it on the substrate.*

Read this before changing anything in `core/adapter/ph/src/zbolt/`, the
first-byte demux at the top of substrate ingress, the to-address ZBOLT
egress, or the ZPI that ZBOLT reserves. Read it with
[ZODE_LINKS.md](ZODE_LINKS.md) (rules 1-16, especially 2, 6, 13, 13a and
13b), [ZDP.md](ZDP.md) ("Packet format", "Security") and
[SECURITY_MODEL.md](SECURITY_MODEL.md).

**Status.** ZBOLT v1 (umbrella org-zpr/zl-zipline#329) and ZBOLT v1.1
(direct links between Zodes behind the same NAT, "LAN candidates", umbrella
org-zpr/zl-zipline#338) are built. Both master plans are retired; their
decisions are in "Design decisions" below and the work they left open is
under "Deferred". See "Implementation status" for what runs today.

---

## Why

Without ZBOLT a direct link exists only between two Zodes that can each
reach the other. Behind a home or office NAT the owner's dial (ZODE_LINKS.md
rule 1) reaches the non-owner's NAT, nothing has opened that NAT, and the
packet is dropped, because the non-owner only answers. ZBOLT has the non-owner send
small `Punch` datagrams toward the owner, which open the non-owner's NAT so
the owner's next dial gets through.

v1 targets NATs with endpoint-independent mapping (RFC 4787), with any
filtering behaviour; v1.1 adds two Zodes behind the same NAT ("LAN
candidates"). One Zode behind an address-dependent ("symmetric", or hard) NAT
is covered in part, because the visa service has the other end dial after a
failed attempt ("Punching"). Two such NATs, port-mapping protocols and relaying
other than through the relay are out of scope; "Design decisions" and
"Deferred" record why.

## A separate protocol on the ZDP socket

ZBOLT shares the ZDP UDP socket but is not part of ZDP. The first byte of
every ZDP datagram is the ZPI, read before anything else, so ZBOLT reserves
one ZPI value:

- **`ZPI_ZBOLT = 0x5A`** (`common/src/packet_info.rs`). ZDP never assigns it
  to a security association, and the key-management handshake refuses a peer
  that asks to be sent it. Its high bit is clear, so it never reads as
  encrypted.
- **Ingress demux.** The first thing substrate ingress does, before the peer
  lookup or decryption, is look at the first byte. A datagram that starts
  with `ZPI_ZBOLT` goes to ZBOLT and ZDP never sees it. ZDP learns nothing
  about ZBOLT beyond "this first byte is not mine", and its rule that only
  Key Management is accepted under ZPI 0 is unchanged.

Putting the punch into ZDP instead (a new Key Management type under ZPI 0)
was rejected: it would put NAT traversal into the unknown-source, pre-keying
path, the most security-sensitive code in ZDP.

## Wire format

Every ZBOLT datagram starts with two bytes:

```text
+-------------+--------+------------------+
| ZBOLT mark  | Type   | body (per type)  |
| 1 B = 0x5A  | 1 B    |                  |
+-------------+--------+------------------+
```

- **Mark.** `ZPI_ZBOLT`.
- **Type.** The high bit is always set. The Linux `SO_REUSEPORT` steering
  program (`packet_steering.rs`) reads byte 1 as a ZDP packet type, and a set
  high bit sends the datagram to hash-based steering instead of a stream-ID
  read. A type byte with the high bit clear is malformed. The type also
  versions the protocol: a type this Zode does not know is dropped and counted
  as an unknown type.
- **`Punch` = `0x80`, no body.** The datagram is exactly 2 bytes; any other
  length is malformed. It carries no identity: no CN, no ZPR address, nothing
  that tells an observer more than the UDP header already does.
- **`Probe` = `0x81` and `ProbeReply` = `0x82`**, 42 bytes each; any other
  length is malformed. Both have the same body:

  ```text
  +------+------+----------+----------+----------+
  | 0x5A | type | key_id   | nonce    | tag      |
  | 1 B  | 1 B  | 8 B      | 16 B     | 16 B     |
  +------+------+----------+----------+----------+
  ```

  A Probe's nonce is fresh random (`aws_lc_rs::rand::fill`); a ProbeReply
  copies the nonce of the probe it answers. Nothing in either comes from
  outside `ph`: a type, a key id, a random nonce and a tag.

**Probe authentication** (`zbolt/probe.rs`). With `K` the 32-byte pair key
the visa service gives both Zodes of a pair:

| Value | Computation |
|---|---|
| `key_id` | `blake3::derive_key(KEY_ID_CONTEXT, K)[..8]` |
| probe tag key `Kp` | `blake3::derive_key(PROBE_TAG_CONTEXT, K)` |
| reply tag key `Kr` | `blake3::derive_key(REPLY_TAG_CONTEXT, K)` |
| Probe `tag` | `blake3::keyed_hash(Kp, nonce)[..16]` |
| ProbeReply `tag` | `blake3::keyed_hash(Kr, nonce)[..16]` |

```text
KEY_ID_CONTEXT    = "org-zpr zpr-core 2026-12-08 zbolt probe key id"
PROBE_TAG_CONTEXT = "org-zpr zpr-core 2026-12-08 zbolt probe tag"
REPLY_TAG_CONTEXT = "org-zpr zpr-core 2026-12-08 zbolt probe reply tag"
```

Three derive-key contexts give three independent keys, so a probe's tag is
never a valid reply tag for the same nonce: a reflected probe cannot pass as
a reply. The key id lets a receiver find the key without trying every pair;
it is public, compared with `==`, and reveals only that datagrams belong to
the same pair. Tags are compared in constant time
(`zode_check::is_equal`). `PairKey` keeps only the three derived values,
never the raw key, and its `Debug` prints the key id only. A unit test pins
the key id and both tags for a fixed key and nonce.

## Receiving

A received ZBOLT datagram is decoded and counted (`zbolt::receive`). It never
creates a peer-table entry, never starts a link and never triggers a dial. A
punch is dropped: its only job is done on the sender's NAT before it
arrives. The one answer ZBOLT ever sends is a ProbeReply to a Probe.

**Answering a Probe** (`probe::Answering`). A Zode keeps an answering window
per peer CN, open for `LINK_UP_WINDOW` (10 s) under that pair's key. A Probe
is answered only if its key id names the key of a window that is open, its
tag verifies under that key, and its nonce has not been answered in that
window. The nonce is then recorded in the window's replay cache, which holds
at most `ANSWERED_NONCES_MAX` (64) nonces; a 65th distinct nonce is refused
and nothing is evicted (fail closed). A window that expires or is closed
answers nothing but keeps its replay cache. Opening a window again under the
same key, whether it is open, expired or closed, only extends it and keeps
its cache, so a replayed probe never gets a second reply.

The invariant: a pair key's window and replay cache live exactly as long as
that key is current for its peer. Only two things discard them, and both
retire the key: opening the peer's window under a different key, and
`Answering::retire`, which the link layer calls when the peer leaves the
topology (it calls `close`, which keeps the cache, when the link comes up or
has no key, since the same key may come back within a session). Discarding
is safe because a retired key never returns: pair keys come from the visa
service's CSPRNG, are rotated at every session start of either end, are
dropped when the pair leaves the topology, and are minted fresh after a
visa-service restart. If a visa service ever re-sent a retired key, a
replayed probe under it would be answered once more; that reply is still
metered by the probe budget and still goes only to the probe's source, at
the probe's size. So the answering state is one window, about 1 KiB, per
peer in the topology.

The reply carries the probe's key id and nonce and the reply tag. The
fastpath writes it into the probe's own buffer (the same 42 bytes) and sends
it to the probe's source, from the address the probe arrived at, through the
guarded egress and its budget (below), like every probe. So a reply is the
same size as its probe, goes only to the probe's source, and is sent at most
once per nonce: no amplification. Each answered probe is also reported, with
the window's CN and the probe's source, on a bounded channel
(`Probes::incoming`, 64 entries, `try_send`) for the link layer; a full or
closed channel loses the report, never blocks the fastpath, and the reply is
still sent.

**Verifying a ProbeReply** (`probe::ProbeRuns`). A Zode that probes a peer's
LAN candidate starts a run for that peer CN, toward that address, under the
pair key. A run mints at most `PROBES_PER_RUN` (3) probes and remembers
their nonces; there is at most one run per CN, and starting one replaces the
old run, whose nonces then stop verifying. Runs are found by key id, like
answering windows. A received ProbeReply verifies only if its key id names a
run, its nonce is pending in that run, its tag verifies under the run's key,
and it came from exactly that run's address (IPs compared after
`to_canonical()`, ports equal). The run is then marked verified and its
nonces are dropped. A reply is never answered.

Fastpath workers share all of this through `Assembly::probes`: the steering
program hashes ZBOLT datagrams to any worker, so nothing is per worker.

## Sending

ZBOLT datagrams go out through a to-address egress of their own,
`MgmtSubstrateEgress::try_enqueue_zbolt_to_addr`, beside the key-management
`try_enqueue_to_addr` and sharing its destination header. The packet is
marked `TO_ADDR` and `ZBOLT`, and the fastpath sends it **verbatim**: no ZPI
header, no encryption or checksum, and no capture (the capture facility
assumes ZDP).

This is the only unencrypted send path that carries no ZDP, so it is guarded:
the fastpath asks ZBOLT to check the bytes (`zbolt::check_egress`) and
refuses, drops and counts anything that is not a well-formed ZBOLT message.
It can never emit ZDP bytes. The caller chooses the source interface.

**The probe budget.** Every ZBOLT datagram that leaves a Zode passes
`check_egress` (ZDP egress always prepends a link ZPI, the non-ZBOLT
to-address path carries only key management, and the handshake refuses
`ZPI_ZBOLT`), so that guard is the one point where every Probe and
ProbeReply is metered (`zbolt/budget.rs`, `ProbeBudget`). A punch passes
unmetered; a malformed datagram is refused before it can spend budget. A
Probe or ProbeReply goes only if both limits allow it:

| Constant | Value | Limit |
|---|---|---|
| `PROBE_BUDGET_RATE`, `PROBE_BUDGET_BURST` | 20/s, burst 120 | per Zode: a token bucket |
| `PROBE_DEST_MAX`, `PROBE_DEST_WINDOW` | 24 per 60 s | per destination IP (after `to_canonical()`): a sliding window |

Both limits are checked before either is consumed, so a refused datagram
changes neither, and a peer cannot drain the per-Zode budget by aiming at
one destination. Probes and replies share both budgets. The bucket uses
integer arithmetic, so over any interval `[a, b]` it admits at most
`BURST + floor((b - a) * RATE)`. The per-destination limit is a log of the
sends admitted in the last 60 s, which by the bucket's bound never holds
more than `BURST + RATE * 60` = 1320 entries; nothing is evicted, so the
limit holds exactly. A datagram over either limit is dropped and counted.
The limits are compiled in: there is no setter, no configuration and no
reset, and the budget lives on the `Assembly`, which a VS-API reconnect
never rebuilds. Running out of budget costs only a direct link. A property
test drives random sequences of runs, restarts, received probes and
reconnect storms through the budget and checks both bounds over every
window; two more tests show that check fails with either limit removed.

The budget is charged when `check_egress` admits a datagram to the worker's
send queue, not when the socket sends it. ZBOLT datagrams are never
`PRIORITY`, so the worker sends each one in its next flush or drops it (and
counts the drop); none is carried over to a later flush. A send therefore
trails its admission by at most one worker loop, `D`, and over any interval
of length `L` the wire carries at most `BURST + RATE * (L + D)` probes and
replies from a Zode: the sends in it were admitted in an interval of length
`L + D`. For the same reason the wire carries at most `PROBE_DEST_MAX` to one
destination in any interval of length `PROBE_DEST_WINDOW - D` (for `D`
below `PROBE_DEST_WINDOW`). A dropped datagram keeps its charge (fail
closed).
Metering at the socket instead would put ZBOLT decoding into the I/O layer
for a `D` of milliseconds.

## Punching

The non-owner of a direct link opens its own NAT toward the owner by
punching while the owner dials (org-zpr/zl-zipline#331). The link layer
decides whether and when (P1, P2, P4); the Puncher decides how (P3).

**P1. Eligibility (link layer).** A Zode punches toward a topology link's
`Link.peer` only when all of these hold: the link is a topology link this Zode
does **not** own (`Owner::Peer`); `Link.peer` is set; this Zode is not a
relay; the link is not this Zode's initial link; and the link's record is not
`Up`.

**P2. Trigger.** Every `apply_topology` that leaves an eligible link starts
(or restarts) its punch run: the first proposal, the re-proposal after a
`down` (rule 13a), and every later `setTopology` the owner treats as a retry
(rule 13). The owner needs no punch: its dial already opens its own NAT. When
the dial changes ends (`Link.reverseDial`, rule 13a), so does the punching: the
old owner starts to punch when it applies that topology, before the new owner
is given the address to dial (rule 13b).

A link still in the topology that is no longer eligible (it has lost its
`Link.peer`, or this Zode now owns it, say) is not punched either:
`apply_topology` either starts or stops the run of every link it keeps.

**P3. Run.** A run sends one `Punch` at once, then one every second
(`PUNCH_INTERVAL`), until `LINK_UP_WINDOW` (10 s) has passed since it
started. A restart replaces the run and its window, toward the latest
`Link.peer`. At most one run exists per peer CN. A punch that can't be
queued (no route to the address, or a full egress queue) is logged at debug
and dropped; the run's next punch is the retry.

**P4. Stop.** A run stops early when its link comes up (`link_up`), when its
link leaves the topology (rule 12), or when the Zode stops.

**P5. Receive.** As in "Receiving" above.

**Bound.** Punches go only to addresses the visa service put in topology,
the same addresses an owner already dials. Each `setTopology` buys at most 10
punches per eligible link. Failed pairs leave the topology (rule 13a), so
their punching stops too.

**Walkthrough.** zb (the lower ZPR address, so the first owner) and zc each sit
behind their own NAT; the relay observed them at `B:pb` and `C:pc`.

1. The visa service sends both a `setTopology` with the zb-zc link:
   `peer = C:pc` to zb, `peer = B:pb` to zc.
2. zb dials `C:pc`. That opens NAT-B toward `C:pc`; NAT-C drops the packet.
3. zc punches `B:pb`. That opens NAT-C toward `B:pb`. NAT-B lets the punch
   through, since zb has already sent to `C:pc`, and zb counts and drops
   it. If the punch arrives first, NAT-B drops it instead, which is
   harmless.
4. zb's attempt times out and it redials (rule 6). Its next first message
   passes NAT-C. The return-address check, Noise, the CN check and Hello
   run as for any link, and both ends report `up`.
5. Echo keep-alives hold both NAT mappings open, and the visa service
   routes over the link (rule 14).

**When zc's NAT is hard.** A hard NAT gives every destination another external
port, so `C:pc` is zc's port toward the relay only, and the end behind it must
be the one that dials.

1. zb's dial to `C:pc` is dropped at NAT-C, and zc's punches leave from another
   port, so they do not help. After 10 s zb reports `failed`.
2. The visa service gives the dial to zc (rule 13a). zb punches `C:pc`, which
   opens NAT-B toward the address `C`.
3. zc dials `B:pb`, from a new port `C:x`. If zb's router filters by address
   only, or not at all, the dial gets in and the link comes up. The source port
   does not matter to zb: an answering Zode takes the address from the packet
   and checks the CN (rule 3).
4. If zb's router filters by address and port, the punches opened it for `C:pc`
   only. It drops `C:x`, and the pair stays on the relay. So does a pair whose
   NATs are both hard: `B:pb` is then zb's port toward the relay only.

## LAN candidates

ZBOLT v1.1 (umbrella
[org-zpr/zl-zipline#338](https://github.com/org-zpr/zl-zipline/issues/338);
the rationale is in "Design decisions")
brings up the direct link between two Zodes behind the same NAT, whether or
not the NAT hairpins, over their private addresses. The relay sees both at
the NAT's public address, so only the Zodes can say where they are on the
site network. The site network need not be flat: the two may be on routed
subnets.

**The candidate (H4).** A Zode's LAN candidate is the local address its OS
uses to reach the relay (its initial link's address), with its substrate
port: `zbolt::lan_candidate`, through `dial_interface`, the same route
lookup every dial and punch uses (a concrete `self_addr` is its own answer).
It is reported only when it is private (`is_lan_candidate`: `10/8`,
`172.16/12`, `192.168/16`, ULA `fc00::/7` minus ZPR space and the macOS
placeholder; not `100.64/10`), and never by a relay or a Zode with no
initial link or no route to it. No config key or CLI option sets it. It is
computed afresh at every VS-API `connect`, including a self
re-authentication, and sent as the `lan_addr` param; no Zode sends `open`.
The visa service hands it, with a per-pair key, only to a peer observed at
the same public IP (VISA_SERVICE.md, "LAN candidates and pair keys"), as
`Link.lanPeer` and `Link.zboltKey`.

**Hard requirement: probing is bounded and benign** (operator,
2026-12-08). The hosts Zodes run on may run other software, autonomous
agents included, that wants to communicate in ways policy does not allow.
ZBOLT must never give it a channel, and must never become a traffic
generator.

- **H1. Bounded, always.** Every Probe and ProbeReply a Zode sends counts
  against a fixed per-Zode and a fixed per-destination budget, enforced at
  one point every probe and reply passes ("Sending"). Exceeding either drops
  the datagram and counts it. Nothing can raise or reset the budgets: they
  are compiled in and meter wall-clock time. Running out costs only a
  direct link.
- **H2. Nothing chosen by the host goes on the wire.** A probe is a type, a
  key id, a random nonce and a tag under the pair key. The key is never
  logged, never shown by `ph-cli` and never written to disk.
- **H3. No amplification, no handshake to an unproven address.** A Zode
  answers only a Probe that verifies under the key of a pair in its
  answering window, once per nonce, with a same-size reply to the probe's
  source. The owner sends a ZDP handshake to a LAN candidate only after an
  authenticated ProbeReply came from exactly that address, in answer to one
  of its own nonces.
- **H4. The candidate is `ph`'s own observation**, at most one, private
  only (above). Software with root on the host already controls the Zode;
  H1 and H3 still hold for it.
- **H5. Few distinct targets.** The visa service holds at most one
  candidate per Zode, fixed for a session, and refuses a different one
  within `LAN_CANDIDATE_MIN_CHANGE` (60 s) of the last, across disconnects.

**Who probes, when** (the L-rules, mirroring the P-rules). The probe
mechanics (wire, tags, budget, answering, runs and verification) are
`zbolt`'s, above; the link layer (`zode_links.rs`) decides whether and when.

- **L1. Eligibility.** A topology link is probed when it has `lanPeer` and
  `zboltKey`, this Zode is not a relay, the link is not the initial link,
  and its record is not `Up` (`probe_target`). Both ends probe: the owner to
  find a path to dial, the non-owner to open stateful firewalls between the
  subnets in its direction. An owner that waits for its `Link.peer` (rule 13b)
  dials nothing, so it does not probe yet; it still answers (L3). A `lanPeer`
  outside the private ranges is ignored and logged (defence in depth: the decoder refuses one too).
- **L2. Trigger and run.** A run starts when an eligible link first
  appears, when its `lanPeer`, its key (by key id) or its owner changes, and
  when the owner's record opens a new link-up window (the first, or a rule 13
  retry); not on every `setTopology`, since every peer's session start
  re-pushes topology and restarting on each would spend the
  per-destination budget on a busy site. A run (`probe_task`) sends
  `PROBES_PER_RUN` (3) probes `PROBE_INTERVAL` (500 ms) apart, then waits up
  to `LAN_PROBE_GRACE` for a reply and ends: about 2 s. It stops early when
  a reply verifies, when the link comes up or leaves the topology, when a
  new run replaces it, or when the Zode stops. At most one run per peer CN;
  the run tasks live in a `RunSet`, the per-CN task registry the Puncher
  uses too.
  - **A2, the triggered check** (L3a, a coordinator call). The owner may
    learn a link up to about 4 s before the non-owner (operator decision, 2026-11-14), so its
    run can end before anyone answers. When the owner answers an
    authenticated Probe (`Probes::incoming`) whose source is exactly its
    `lanPeer`, in its link-up window, with nothing verified in that window,
    it starts one more run, replacing any run in progress that no reply has
    verified yet, at most once per window (`triggered_check`,
    `probe_received`, `ProbeRuns::start_unless_verified`, as in ICE, RFC
    8445 section 7.3.1.4). It does not wait for a run in progress to end
    (planner ruling, 2026-12-09): the peer's probe shows that the peer now holds the pair
    key, so fresh probes will be answered, while the old run's may all have
    gone out before that. An authenticated packet starts only metered
    probes, never a dial; a verification from this run picks the next rule
    6 redial's target (L5).
- **L3. Answering.** Every `setTopology` that keeps a keyed link non-up
  opens (or reopens) its answering window (A1, a coordinator call), whether
  or not this end has a `lanPeer` to probe: an end with no candidate must
  still answer, and a non-owner that learns a link late, or whose record is
  `down` when the link is re-proposed (rule 13a), must answer the owner's
  retry. Opening sends nothing. The window closes, keeping its replay cache,
  when the link comes up, has no key, or is up; it is retired, cache and
  all, when the peer leaves the topology ("Receiving").
- **L4. Verification.** A ProbeReply verifies when its tag checks, its
  nonce is one of the current run's, and its source is exactly that run's
  `lanPeer` ("Receiving"). For the owner, the candidate is then verified for
  the link-up window it was verified in (`set_verified`); a new window needs
  a new verification. A non-owner's verification changes nothing.
- **L5. Dial target and timing (owner).** The owner dials the candidate
  verified in its current window, if there is one, else `Link.peer`
  (`dial_target`): the first dial and every rule 6 redial alike. When a link
  has `lanPeer`, the owner's record holds each window's first dial, the
  rule 13 retry's too, until the candidate verifies (it dials at once) or
  `LAN_PROBE_GRACE` (1 s) passes (`Timer::LanGrace`, `Event::PathVerified`).
  A verification after that changes no timing; the next redial picks the
  target. The verified candidate is kept beside the record (`LanPath`), not
  in it.
- **L6. Nothing else changes.** A link that comes up over a LAN candidate
  is an ordinary Zode link: the return-address check, Noise, the CN check,
  Hello, reporting and rules 12-14 are as today, and its keep-alives follow
  the peer entry's address, the LAN address. `LinkRecord.dial_addr` stays
  `Link.peer`. An attempt that fails over every path is reported `failed` once.

**Walkthrough.** zb (the owner) on `10.1.0.5`, zc on `10.2.0.7`, two subnets
routed by one site firewall at public address `P`, which does not hairpin.

1. The visa service sees both at `P` and sends zb `peer = P:pc`,
   `lanPeer = 10.2.0.7:pz` and key `K`, and zc the mirror image.
2. Both start a run. zc's probe to `10.1.0.5:pz` opens the firewall's
   inter-subnet state, if any, in its direction; zb answers it.
3. zb's probe reaches zc; zc answers. zb verifies the reply and dials
   `10.2.0.7:pz` at once, inside its 1 s hold.
4. Noise, the CN check and Hello run as for any link; both report `up`.
5. Had no reply verified, zb would dial `P:pc` after 1 s, and the pair would
   end on the hairpin or the relay as in v1.

## Security

- **Sending.** A Zode punches only addresses the visa service gave it as
  `Link.peer`, the same trust the owner's dial already relies on (rule 13b),
  and a bounded number of times per `setTopology`.
- **Receiving.** A punch is an unauthenticated 2-byte datagram that changes no
  state and gets no reply: no amplification, no reflection, and no cost beyond
  a counter. Its parser is fixed-size and fuzzed (`core/fuzz`,
  `fuzz_zbolt_wire`).
- **Egress guard.** The one unencrypted send path ZBOLT adds refuses anything
  that is not a ZBOLT message.
- **Reserved ZPI.** A peer cannot make ZDP send under `ZPI_ZBOLT`: the
  handshake that would set that up fails.
- **No identity on the wire.** A punch says nothing an observer of the UDP
  header doesn't already know.
- **Probing** (H1-H5 above). A Zode probes only a peer's own report, passed
  on only under the visa service's same-public-IP gate, one private address
  per Zode, rate-limited in its changes; every probe and reply is metered.
  A probe carries nothing from outside `ph`. Without the pair key a probe
  or reply cannot be forged; a replayed probe gets at most one same-size
  reply per nonce, inside the window and the budget; a replayed reply has a
  nonce the owner no longer awaits. A compromised Zode holds the keys of its
  own pairs only. What is left is accepted (operator, 2026-12-08): a
  compromised Zode that shares a peer's public IP can make that peer send a
  few fixed-format probes to one private address the peer can reach.
- **Link authentication is unchanged.** A hole in a NAT, or a LAN path,
  only lets the owner's handshake arrive. The return-address check, CA-signed certificates and the
  CN rules still decide whether a link exists.

## Counters

Fastpath counters (`counters.rs`), summed over the fastpath workers:

| Counter | Counts |
|---|---|
| `ZBOLT Punches Sent` | punches that passed the egress guard and were queued for the socket |
| `ZBOLT Punches Received` | received punches (dropped after counting) |
| `ZBOLT Packets Dropped (Malformed)` | received ZBOLT datagrams that are not well formed |
| `ZBOLT Packets Dropped (Unknown Type)` | received ZBOLT datagrams of a type this Zode does not know |
| `ZBOLT Egress Refused` | packets on the ZBOLT egress that are not a ZBOLT message |
| `ZBOLT Probes Sent` | Probes that passed the egress guard and its budget |
| `ZBOLT Probe Replies Sent` | ProbeReplies that passed the egress guard and its budget |
| `ZBOLT Probes Received` | well-formed Probes received |
| `ZBOLT Probe Replies Received` | well-formed ProbeReplies received |
| `ZBOLT Probes Dropped (Bad Tag)` | a received Probe that is not authentic (a key id no open window holds, or a tag that fails), or a ProbeReply to a pending nonce with a tag that fails or from the wrong source |
| `ZBOLT Probes Dropped (Replay)` | a Probe whose nonce was already answered, or a ProbeReply this Zode does not await: a key id no run holds, or a nonce not pending in that run (stale, replaced, already verified, never sent) |
| `ZBOLT Probes Dropped (Budget)` | a Probe or ProbeReply over the probe budget on egress, or a received Probe refused because its window's replay cache is full |
| `ZBOLT LAN Candidates Verified` | ProbeReplies that verified a probe run |

## Design decisions

The master plans these decisions come from are retired. v1's text is
`git show 0672e02b:docs/plans/2026-12-07-zbolt.md`, umbrella
[org-zpr/zl-zipline#329](https://github.com/org-zpr/zl-zipline/issues/329);
v1.1's is `git show 1774d1d7:docs/plans/2026-12-08-zbolt-v1.1.md`, umbrella
[org-zpr/zl-zipline#338](https://github.com/org-zpr/zl-zipline/issues/338).
v1's entries come first, then v1.1's, from "Same-site direct links are in
scope". Still-open items are under "Deferred" at the end of this section.

**The non-owner punches; nothing else changes** (approach A, operator,
2026-12-07). The relay already observes each joiner's public address and the
visa service already proposes the link with it (ZODE_LINKS.md rule 13b); a
direct link between two NATed Zodes failed only because the non-owner never
sends (rule 2). So the non-owner sends small punches toward the owner while
the owner dials as before. Ownership, acceptance, keying, the return-address
check, reporting and the visa service's retry policy were unchanged, and
nothing crossed a component or schema boundary. (Since
[zl-zipline#382](https://github.com/org-zpr/zl-zipline/issues/382) the visa
service can change which end owns the link, and so which end punches.) Rejected: a punch timed by
the visa service through a new VSS message (approach B, libp2p DCUtR
style), because a flag day across vsapi, the visa service and core buys
timing precision the owner's 10 s of redials does not need; and a punch as
a Key Management message under ZPI 0 (approach C), because it would put NAT
traversal into ZDP's unknown-source, pre-keying path. A relay other than
the visa service's (TURN-like) is out of scope: the relay stays the
fallback (rule 14).
[zl-zipline#329](https://github.com/org-zpr/zl-zipline/issues/329)

**A separate protocol behind a reserved first byte** (operator,
2026-12-07). ZBOLT shares the ZDP socket but reserves one ZPI value, so the
demux is one byte at the top of substrate ingress and ZBOLT packets never
touch ZDP state. ZDP pays two small rules: it never assigns the value, and
its handshake refuses a peer that asks to be sent it. Later ZBOLT messages
(same-LAN discovery, NAT-type probing) have room without touching ZDP; v1.1's
`Probe` and `ProbeReply` used that room.
[zl-zipline#330](https://github.com/org-zpr/zl-zipline/issues/330)

**`ZPI_ZBOLT = 0x5A`, `Punch = 0x80`, two bytes and no body.** `0x5A` has
its high bit clear, so it never reads as encrypted. Every type has its
high bit set, because the Linux `SO_REUSEPORT` steering program reads byte
1 as a ZDP packet type, and a set high bit sends the datagram to hash
steering instead of a stream-ID read. A punch carries no identity.
[zl-zipline#330](https://github.com/org-zpr/zl-zipline/issues/330)

**The egress guard checks the whole message, and counts the punch**
(operator, Z1's plan gate). The unencrypted ZBOLT egress refuses any packet
that is not a well-formed ZBOLT message, not only one whose first byte is
wrong, so it can never emit ZDP bytes. `ZBOLT Punches Sent` is counted at
that guard in the fastpath, not by the Puncher, so it counts what was
queued for the socket.
[zl-zipline#330](https://github.com/org-zpr/zl-zipline/issues/330)

**One punch a second for one `LINK_UP_WINDOW`; the owner is unchanged.**
The run reuses the owner's 10 s window rather than a second constant that
would need its own justification. The two windows are offset by however
late the non-owner learns the link, and a restart can stretch the run past
the owner's window; both are harmless, and the run stays bounded per
`setTopology`. The owner does not redial early when a punch arrives: that
would cut latency, but an unauthenticated packet must not trigger a dial.
[zl-zipline#331](https://github.com/org-zpr/zl-zipline/issues/331)

**A dial or punch never crosses address families.** `dial_interface`
refuses a destination of the other family unless `self_addr` is the IPv6
wildcard, and an IPv4-mapped destination counts as IPv4: a cross-family send
is fatal to the fastpath, and the visa service does not filter `Link.peer` by
family. [zl-zipline#331](https://github.com/org-zpr/zl-zipline/issues/331)
The IPv6 wildcard is left to the route probe: on Linux its dual-stack socket
reaches IPv4 peers; on macOS the probe refuses one, so that dial or punch is
dropped and the pair gets no direct link.

**`ph` refuses an IPv4-mapped substrate address at startup.** A `self_addr`
or `initial_link` address written as `[::ffff:a.b.c.d]:port` is refused with
the plain IPv4 form to use instead. On macOS a socket bound to a mapped
address cannot send to a plain IPv4 peer, and converting destinations at
egress would not help: the peer table keys links by exact address, so mapped
and plain forms of one peer would not match. Plain IPv4 does everything the
mapped form did. [zl-zipline#336](https://github.com/org-zpr/zl-zipline/issues/336)

**No visa-service change, so a same-NAT pair still gets a proposal.** Two
Zodes behind one NAT are both observed at its public address. The link
comes up if the NAT hairpins and otherwise fails into the relay after 10 s,
during which traffic already uses the relay. Filtering such pairs out
would deny the hairpin case for no gain. *Superseded in part by v1.1:* the
pair still gets its proposal, but the visa service now adds the LAN fields
under the same-public-IP gate, and the pair links over its LAN addresses
when a probe verifies (below).
[zl-zipline#329](https://github.com/org-zpr/zl-zipline/issues/329)

**The NAT test is part of the netns tier** (operator, 2026-12-07).
`zode-nat-test.sh` counts toward a known-good build; the tier probes for
`nft` and the NAT modules first and names what is missing, and the Docker
fallback image carries `nftables`. Its negative control is a separate leg
started clean with a `fully-random` NAT, not a switch and restart in the
middle of the run: live conntrack entries would keep the port-keeping
mappings, and `conntrack-tools` is not a prerequisite. On the development
kernel the nf_tables expression modules do auto-load from an unprivileged
user namespace; the probe stays for hosts where they don't.
[zl-zipline#332](https://github.com/org-zpr/zl-zipline/issues/332)

**The Linux-NAT pitfall.** If the owner's packet reaches a Linux NAT before
the non-owner has punched, and the NAT accepts it into its own input path,
conntrack confirms an entry for it; the punch then collides with that entry
and MASQUERADE picks another external port, in effect a symmetric NAT for
this peer. Routers that drop unsolicited WAN input, the usual default, are
unaffected, and the netns NATs drop it too. If it shows up in the field,
the fix is to delay the owner's first dial (see "Deferred").
[zl-zipline#332](https://github.com/org-zpr/zl-zipline/issues/332)

**The timing margin.** The non-owner can learn the link up to about 4 s
after the owner, and the owner tries about every 3 s (a 2 s keying timeout
plus the redial interval), so as few as two owner attempts may land after
the first punch. That is enough for the target case; it is the margin to
watch if field results disappoint.
[zl-zipline#331](https://github.com/org-zpr/zl-zipline/issues/331)

**Acceptance beyond Linux is one manual real-NAT run** (operator,
2026-12-07): a Windows or macOS Zode and a Linux Zode behind real NATs
bring up their direct link. It is still open. The one run so far
(2026-12-08) had two Linux Zodes behind two symmetric NATs, the only kind
available, and failed as v1 expects (see "Implementation status"). Until
the open run passes, the direct-link pass rests on the netns test.
[zl-zipline#337](https://github.com/org-zpr/zl-zipline/issues/337)
[zl-zipline#333](https://github.com/org-zpr/zl-zipline/issues/333)

**Left out of v1: capture and per-link state.** ZBOLT datagrams are not
captured, because the capture facility assumes ZDP, and `ph-cli link show`
has no per-link punching state; the counters are the view.
[zl-zipline#331](https://github.com/org-zpr/zl-zipline/issues/331)

**Same-site direct links are in scope, and the site network is not
assumed flat** (operator, 2026-12-08). Several Zodes on one site's private
network, behind one firewall with the relay in the cloud, is a common
deployment, and many site firewalls do not hairpin, so in v1 such a pair's
traffic left the site and came back through the relay. The Zodes may sit on
routed subnets or VLANs, so one-subnet discovery is not enough. Approach A,
**LAN candidates through the visa service under a same-public-IP gate**, was
chosen: the gate, the change limit (H5) and an audit trail of every reported
address live in the one place the operator controls. Rejected: B, the Zodes
swapping LAN addresses end to end over the relayed path, because the visa
service could neither gate, limit nor record it, and it would add a control
protocol inside ZPR traffic that policy must allow; C, multicast on the LAN
plus A for routed sites, because it covers one subnet only and A covers flat
subnets too. Policy addresses remain the tool for servers; they are useless
for DHCP hosts.
[zl-zipline#338](https://github.com/org-zpr/zl-zipline/issues/338)

**A narrow exception to #264, and its residual risk** (operator,
2026-12-08). Since #264 a Zode never names its own substrate address. v1.1
lets a Zode send metered ZBOLT probes, and the owner a dial after an
authenticated reply, to a private address its peer reported for itself,
handed out only under the same-public-IP gate (SECURITY_MODEL.md, "One
exception: a LAN candidate"; ZODE_LINKS.md, "No Zode sends where it
shouldn't"). Accepted, on condition that probing is benign and bounded: a
compromised Zode that shares a peer's public IP (carrier-grade NAT, or one
exit NAT shared by several sites) can make that peer send a bounded number of
fixed-format probes to one private address the peer can reach. Within one
real site it gains nothing, since it could send there itself.
[zl-zipline#338](https://github.com/org-zpr/zl-zipline/issues/338)

**Probing is bounded and benign: a security requirement, not tuning**
(operator, 2026-12-08). The hosts Zodes run on may run other software,
autonomous agents included, that wants to communicate in ways policy does
not allow; ZBOLT must never give it a channel and must never become a
traffic generator. H1-H5 ("LAN candidates" above, and SECURITY_MODEL.md)
are that requirement; H1 (every probe and reply metered at one point by
compiled-in budgets) and H3 (no amplification, no handshake to an unproven
address) carry it, and H4 and H5 narrow it further. The probe budget test is
a property test shown to fail with either limit removed.
[zl-zipline#341](https://github.com/org-zpr/zl-zipline/issues/341)

**The visa service is deployed first, and the Zode keeps no fallback**
(operator, 2026-12-08). A v1 visa service refuses the `lan_addr` param, so a
v1.1 Zode that has a candidate to report cannot join it (one with no
private candidate sends no `lan_addr` and joins, which proves nothing about
the visa service's version). The visa-service change shipped to `main` on its
own, ahead of the Zode work, and a v1.1 Zode does not retry without
`lan_addr` on a `paramError`: no compatibility path is kept. A v1.1 visa
service with v1 Zodes behaves as v1. Params added later do not need this
order: a visa service with
[zl-zipline#381](https://github.com/org-zpr/zl-zipline/issues/381) (operator
decision, 2026-12-23) ignores a param it does not know. Once that change is
deployed, a Zode that sends a new param can go first.
[zl-zipline#340](https://github.com/org-zpr/zl-zipline/issues/340)

**The candidate: one per Zode, private, never a claim** (coordinator
calls). A Zode reports at most one candidate, the address of the interface
its OS uses to reach the relay, through the same route lookup every dial
uses, never from config. Only private ranges count; `100.64.0.0/10` is
excluded, because carrier NATs and overlay VPNs use it, and so are ZPR space
and the macOS TUN placeholder. It is kept out of claims and attributes so
policy can never key on an unverified address. A refused `lan_addr` is
ignored and logged, and the session opens without a candidate rather than
failing.
[zl-zipline#340](https://github.com/org-zpr/zl-zipline/issues/340)
[zl-zipline#342](https://github.com/org-zpr/zl-zipline/issues/342)

**The pair key and the change history** (coordinator calls). `TopologyMgr`
holds one key per pair, from OpenSSL's CSPRNG, minted lazily when a topology
first needs it, so both ends get the same key. A session start of either
end rotates it before any topology is built for that session, so once
each peer has applied the topology that carries the new key, a Zode that
left holds no key a current peer still answers to (until then a peer may
still hold the old one: delivery is best effort); rotating at the node's
first topology acknowledgement instead would split the keys, because the
node already holds its topology then. Keys are also
dropped when a session ends and when a topology build no longer gives the
pair the LAN fields, and a fresh one is minted when the pair qualifies again
(VISA_SERVICE.md, "LAN candidates and pair keys"). A key mismatch fails closed into v1
behaviour. The change history behind H5 is kept across disconnects, so a
rejoin loop cannot sweep a peer's network, and has no timer: the next
session start after the interval reports the candidate again.
[zl-zipline#340](https://github.com/org-zpr/zl-zipline/issues/340)

**Probe mechanics** (coordinator calls). Both ends probe: the owner to find
a path to dial, the non-owner to open stateful firewalls between the
subnets in its direction. Answering has a window of its own, because the
owner's `LinkRecord` window exists only on the owner, and it is reopened on
every `setTopology` that keeps a keyed link non-up (A1), so a late
non-owner or a re-proposal after `down` still answers. Runs are not
restarted by every `setTopology`, since every peer's session start re-pushes
topology and restarting on each would spend the per-destination budget on a
busy site. Probes and replies share both budgets at the one chokepoint, and
a datagram consumes from neither unless both allow it; because the kernel's
`SO_REUSEPORT` steering sends a reply to any fastpath worker, the budgets,
runs and replay caches are shared through `Assembly`, not per worker. The
wire is a fixed 42-byte layout, tags keyed BLAKE3 over derived per-label
keys, truncated to 16 bytes, with a 64-nonce replay cache per window. A link
already up through a hairpin is left there.
[zl-zipline#341](https://github.com/org-zpr/zl-zipline/issues/341)
[zl-zipline#342](https://github.com/org-zpr/zl-zipline/issues/342)

**The triggered run replaces a run in progress** (planner ruling, 2026-12-09). The
owner may learn a link before the non-owner, so its first run can end
before anyone holds the key to answer. An authenticated probe from exactly
the owner's `lanPeer` shows the peer now holds the key, so it starts one more
run at once, at most once per window, replacing a run no reply has verified
yet rather than waiting for it to end (A2). This was the same-NAT ordering
that `zode-samenat-test.sh` found. The check and the replace happen under
the run set's reply lock (`ProbeRuns::start_unless_verified`), so a reply
that verifies the old run while the new one starts is not lost.
[zl-zipline#343](https://github.com/org-zpr/zl-zipline/issues/343)

**Two known limits, accepted** (planner ruling, 2026-12-09). A verified LAN candidate
whose ZDP handshake then fails keeps the window's redials on the LAN
address; rule 13a still reaches the relay. The non-owner does not re-probe
on a re-proposal that changes neither its owner nor its LAN fields; A1's
reopened answering window and the owner's run cover that case.
[zl-zipline#342](https://github.com/org-zpr/zl-zipline/issues/342)

**The constants** (coordinator calls; see "Sending" and "LAN candidates"
for where each applies). `PROBES_PER_RUN` 3: one loss on a LAN is rare, three
covers it. `PROBE_INTERVAL` 500 ms: all three inside `LAN_PROBE_GRACE` plus
one redial. `LAN_PROBE_GRACE` 1 s: a LAN round trip is milliseconds, and a
second costs little against the 10 s window. `PROBE_BUDGET_RATE` /
`_BURST` 20/s, burst 120: a policy install that proposes 20 same-site peers
at once fits in the burst (3 probes and up to 3 replies each), and sustained
output is at most about 7 kbit/s. `PROBE_DEST_MAX` / `PROBE_DEST_WINDOW` 24
per 60 s: four exchanges to one address a minute, covering rule 13 retries.
`LAN_CANDIDATE_MIN_CHANGE` 60 s: a Zode that reports a new candidate within
a minute of its last has none for that session, and gets it at its next
session start after the minute (a laptop normally changes networks far less
often); a rejoin loop reaches one new target per minute per Zode.
[zl-zipline#338](https://github.com/org-zpr/zl-zipline/issues/338)

**The same-NAT netns test runs separate legs from a clean start**
(`zode-samenat-test.sh`). Routed, blocked (the negative control) and flat
are separate runs, because a pair's failed attempts (rule 13a) survive until a
session start and live conntrack entries would carry over. It reuses the
`zodes-nat` policy, and its routed leg rejoins one Zode to check that an
ordinary rejoin leaves neither end on a stale key. Accepted limits of the
test, from review: its probe-count bound is loose (three per topology
update naming the peer, not per run); the rejoin check proves that the two
ends agree on a key after the rejoin, not that the key changed; and zc's
counters are checked only after its restart.
[zl-zipline#343](https://github.com/org-zpr/zl-zipline/issues/343)

**Left out of v1.1.** More than one candidate per Zode (multi-homed hosts),
IPv6 global and link-local candidates, multicast or broadcast discovery,
moving a link already up onto a LAN path, and private paths between sites
(a VPN or private WAN between two public IPs; policy addresses remain the
tool there). Each is a decision, not deferred work.
[zl-zipline#338](https://github.com/org-zpr/zl-zipline/issues/338)

**The same-site check ran on an emulated site** (operator, 2026-12-09).
The master plan asked for a run behind a real site firewall before closure.
The operator chose a local run instead: a Linux and a Windows Zode behind
one emulated, non-hairpinning site NAT, which passed (see "Implementation
status"), with the real site-firewall run over the Internet to follow on
the operator's own deployment after v1.1 reaches `main`. In that run the
non-owner learned the link first: its probes reached the owner before the
owner held the key and were dropped as `Bad Tag`, and the owner's own first
run brought the link up (the ordinary path; A2 covers the opposite order).
[zl-zipline#344](https://github.com/org-zpr/zl-zipline/issues/344)

### Deferred

- **Pairs with hard NATs that dialing from the other end does not help,
  port-mapping protocols (UPnP IGD, NAT-PMP, PCP), and delaying the owner's
  first dial** if the Linux-NAT pitfall shows up in the field. Since
  [zl-zipline#382](https://github.com/org-zpr/zl-zipline/issues/382) one Zode
  behind a hard NAT gets its direct link if the peer's router does not filter
  by port ("Punching", "When zc's NAT is hard"). Two pairs still stay on the
  relay: two hard NATs, and a hard NAT with a router that filters by IP and
  port.
  [zl-zipline#339](https://github.com/org-zpr/zl-zipline/issues/339)
- **The real-NAT acceptance run:** a Windows or macOS Zode and a Linux
  Zode behind endpoint-independent NATs bring up their direct link, and
  the non-owner punched.
  [zl-zipline#337](https://github.com/org-zpr/zl-zipline/issues/337)

## Implementation status

- **Built (org-zpr/zl-zipline#330):** the reserved ZPI and the handshake's
  refusal of it, the wire format, the ingress demux and `zbolt::receive`,
  the guarded to-address egress, the counters and the fuzz target.
- **Built (org-zpr/zl-zipline#331):** punching (P1-P4): the Puncher, its
  send function, `punch_target` and the link-layer hooks. Unit and
  link-layer tests only.
- **Built (org-zpr/zl-zipline#332):** the netns test with two Zodes behind
  two NATs, `core/integration-test/zode-nat-test.sh`, in the build's netns
  tier. Two nftables NAT namespaces that keep a Zode's source port for every
  destination, and drop unsolicited input on their public side: the direct
  link comes up, only the non-owner punches, and the link survives a minute
  idle. A NAT that maps each destination to a random port (`fully-random`,
  address-dependent mapping) is the negative control: the other NAT filters
  by address and port, so the link fails in both directions, traffic takes
  the relay, and punching stops within `LINK_UP_WINDOW`.
- **Real NATs (org-zpr/zl-zipline#333, 2026-12-08):** one run of two Linux
  Zodes behind two real NATs, joined through a relay on the internet. Both
  NATs turned out to be address-dependent ("symmetric"), a pair v1 does not
  cover, so the run is a real-NAT run of a v1 non-goal: the non-owner
  punched and the owner dialed the relay-observed addresses, nothing
  crossed between the NATs, the link ended `failed` at the end of the
  link-up window, and traffic stayed on the relay. That is the expected
  failure. The direct-link pass rests on `zode-nat-test.sh`; a pass through
  real endpoint-independent NATs is still to be recorded,
  [org-zpr/zl-zipline#337](https://github.com/org-zpr/zl-zipline/issues/337).
  Findings and the procedure: `core/integration-test/windows-zode-test.md`
  (section 6). No Windows or macOS Zode has punched through a real NAT yet.
- **Built (org-zpr/zl-zipline#382):** the attempt with the other end dialing
  (ZODE_LINKS.md, rule 13a): punching and probing follow the owner. The third
  leg of `zode-nat-test.sh` runs it: zc behind an address-dependent NAT and zb
  public. zb's attempt fails, zc's brings the link up, and the link outlives a
  visa-service restart. In the second leg, and in the blocked leg of
  `zode-samenat-test.sh`, both attempts fail. One run by hand on virtual
  machines (2026-12-23) had a Windows Zode behind a hard NAT, a Linux router
  VM, bring the link up by dialing a public Linux Zode. Not yet run through a
  commercial router or over the internet, or with a macOS Zode.
- **Built (org-zpr/zl-zipline#341):** `Probe` and `ProbeReply` on the wire,
  their authentication, the answering windows and replay caches, the probe
  runs and reply verification, the probe budget at the egress guard, the
  eight probe counters, and the fuzz target's receive stage.
- **Built (org-zpr/zl-zipline#342):** the LAN candidate and its report on
  `connect` (`zbolt::lan_candidate`), the L-rules in the link layer
  (`probe_target`, `probe_task`, the answering-window hooks, A1),
  verification and the owner's held first dial and dial target (L4, L5),
  and the triggered check (A2: `triggered_check`, `probe_received`,
  `run_incoming_probes`). Unit and link-layer tests only, among them a
  sink test: a `lanPeer` that is no Zode gets only metered probes, never a
  ZDP byte or a dial.
- **Built (org-zpr/zl-zipline#343):** the netns test of two Zodes behind one
  non-hairpinning NAT, `core/integration-test/zode-samenat-test.sh`, in the
  build's netns tier, three legs each from a clean start:
  - routed (two subnets the router forwards between): the link comes up
    over the LAN addresses with the relay's bytes flat, and again after an
    ordinary rejoin, under the new pair key;
  - blocked (LAN-to-LAN forwarding dropped), the negative control: no
    probe crosses, the link fails and traffic takes the relay;
  - flat (one bridged subnet): as routed, without the rejoin.

  The test found that A2's triggered check was refused while the owner's
  own run waited for a reply, which left an owner that learned the link
  first on the relay; the triggered run now replaces a run in progress
  (planner ruling, 2026-12-09).
- **Same-site check (org-zpr/zl-zipline#344, 2026-12-09):** a Linux and a
  Windows Zode behind one emulated, non-hairpinning site NAT (libvirt's
  Linux masquerade, one flat subnet, the relay on a routed network of the
  same host) brought their direct link up over their LAN addresses, with
  the owner's `ZBOLT LAN Candidates Verified` at 1 and bulk traffic off the
  relay. Not a real site firewall or Internet path: that run is the
  operator's, pending after `feature/zbolt-v1.1` merges to `main`. Findings
  and the procedure: `core/integration-test/windows-zode-test.md`
  (section 7).
- ZBOLT datagrams are not captured by the packet-capture facility.
- There is no per-link "punching" or "probing" state in `ph-cli link show`;
  the counters are the only view.

## Where the code lives

All paths under `core/adapter/ph/src/` unless noted.

| Concern | Location |
|---|---|
| The reserved ZPI | `common/src/packet_info.rs` (`ZPI_ZBOLT`) |
| Wire format: pure encode and decode | `zbolt/wire.rs` |
| Receiving, and the egress check | `zbolt/mod.rs` (`receive`, `check_egress`) |
| Probe keys, tags, answering windows, probe runs | `zbolt/probe.rs` (`PairKey`, `Answering`, `ProbeRuns`) |
| The probe budget | `zbolt/budget.rs` (`ProbeBudget`) |
| Probe state shared by the fastpath workers | `zbolt/mod.rs` (`Probes`), `assembly.rs` (`Assembly::probes`) |
| Answering a probe in the fastpath | `fastpath.rs` (`zbolt_ingress`) |
| The first-byte demux | `fastpath.rs` (`substrate_ingress`) |
| The to-address egress and its flag | `queues.rs` (`try_enqueue_zbolt_to_addr`), `packet.rs` (`flags::ZBOLT`), `fastpath.rs` (`zbolt_egress`) |
| Refusing a requested `ZPI_ZBOLT` | `km_noise.rs` (`parse_km_payload`); the ZPIs a Zode asks for, `link_state.rs` |
| Punch runs: cadence, window, cancellation | `zbolt/puncher.rs` (`Puncher`, `PUNCH_INTERVAL`) |
| Sending one punch or probe (fresh packet, source interface, to-address egress) | `zbolt/mod.rs` (`send`, `punch_sender`) |
| Whether to punch (P1) and when to start and stop (P2, P4) | `zode_links.rs` (`punch_target`, `apply_topology`, `link_up`) |
| The per-CN task registry of punch runs and probe tasks | `zbolt/runs.rs` (`RunSet`) |
| The LAN candidate | `zbolt/mod.rs` (`lan_candidate`); sent by `vs_worker.rs` and `vss_worker.rs` (`spawn_self_reauth`) through `libnode2/src/vsconn.rs` (`NodeConnect::lan_addr`) |
| Whether and when to probe and answer (L1-L3, A1) | `zode_links.rs` (`probe_target`, `probe_if_triggered`, `probe_task`, `PROBE_INTERVAL`, `apply_topology`, `link_up`) |
| Verification and the owner's dial target (L4, L5) | `zode_links.rs` (`lan_path_verified`, `set_verified`, `dial_target`, `LanPath`) |
| The owner's held first dial (L5) | `zode_link_record.rs` (`LAN_PROBE_GRACE`, `Timer::LanGrace`, `Event::PathVerified`) |
| The triggered check (A2) | `zode_links.rs` (`triggered_check`, `probe_received`, `run_incoming_probes`), spawned in `main.rs` |
| The Puncher's owner | `assembly.rs` (`Assembly::puncher`) |
| Counters | `counters.rs` |
| Fuzz target | `core/fuzz/fuzz_targets/fuzz_zbolt_wire.rs` |
| The netns test: two Zodes behind two NATs | `core/integration-test/zode-nat-test.sh`, fixture `core/integration-test/pregen/zodes-nat.zplc` |
| The netns test: two Zodes behind one NAT (LAN candidates) | `core/integration-test/zode-samenat-test.sh`, fixture `core/integration-test/pregen/zodes-nat.zplc` (shared with `zode-nat-test.sh`) |
