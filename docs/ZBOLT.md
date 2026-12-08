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

**Status.** ZBOLT v1 is being built under the in-flight master plan
[plans/2026-12-07-zbolt.md](plans/2026-12-07-zbolt.md) (umbrella
org-zpr/zl-zipline#329). While that plan is in flight it wins where it and
this document disagree; when it completes, its decisions move into
"Design decisions" below. See "Implementation status" for what runs today.

---

## Why

Without ZBOLT a direct link exists only between two Zodes that can each
reach the other. Behind a home or office NAT the owner's dial (ZODE_LINKS.md
rule 1) reaches the non-owner's NAT, nothing has opened that NAT, and the
packet is dropped, because the non-owner only answers. ZBOLT has the non-owner send
small `Punch` datagrams toward the owner, which open the non-owner's NAT so
the owner's next dial gets through.

v1 targets NATs with endpoint-independent mapping (RFC 4787), with any
filtering behaviour. Same-LAN Zodes, address-dependent ("symmetric") NATs,
port-mapping protocols and relaying other than through the relay are out of
scope; the master plan records why.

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

## Receiving

A received ZBOLT datagram is decoded, counted and dropped
(`zbolt::receive`). It never creates a peer-table entry, never starts a link,
never triggers a dial and never gets an answer. A punch's only job is done on
the sender's NAT before it arrives.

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
(rule 13). The owner is unchanged: its dial already opens its own NAT.

A link still in the topology that is no longer eligible (it has lost its
`Link.peer`, say) is not punched either: `apply_topology` either starts or
stops the run of every link it keeps.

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
- **Link authentication is unchanged.** A hole in a NAT only lets the owner's
  handshake arrive. The return-address check, CA-signed certificates and the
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
  address-dependent mapping) is the negative control: the link fails,
  traffic takes the relay, and punching stops within `LINK_UP_WINDOW`. This
  is Linux NAT only; no run through a real home router is recorded yet.
- ZBOLT datagrams are not captured by the packet-capture facility.
- There is no per-link "punching" state in `ph-cli link show`; the counters
  are the only view.

## Design decisions

Recorded in the in-flight master plan
([plans/2026-12-07-zbolt.md](plans/2026-12-07-zbolt.md), "Design decisions")
until it is retired, when they move here.

## Where the code lives

All paths under `core/adapter/ph/src/` unless noted.

| Concern | Location |
|---|---|
| The reserved ZPI | `common/src/packet_info.rs` (`ZPI_ZBOLT`) |
| Wire format: pure encode and decode | `zbolt/wire.rs` |
| Receiving, and the egress check | `zbolt/mod.rs` (`receive`, `check_egress`) |
| The first-byte demux | `fastpath.rs` (`substrate_ingress`) |
| The to-address egress and its flag | `queues.rs` (`try_enqueue_zbolt_to_addr`), `packet.rs` (`flags::ZBOLT`), `fastpath.rs` (`zbolt_egress`) |
| Refusing a requested `ZPI_ZBOLT` | `km_noise.rs` (`parse_km_payload`); the ZPIs a Zode asks for, `link_state.rs` |
| Punch runs: cadence, window, cancellation | `zbolt/puncher.rs` (`Puncher`, `PUNCH_INTERVAL`) |
| Sending one punch (fresh packet, source interface, to-address egress) | `zbolt/mod.rs` (`punch_sender`) |
| Whether to punch (P1) and when to start and stop (P2, P4) | `zode_links.rs` (`punch_target`, `apply_topology`, `link_up`) |
| The Puncher's owner | `assembly.rs` (`Assembly::puncher`) |
| Counters | `counters.rs` |
| Fuzz target | `core/fuzz/fuzz_targets/fuzz_zbolt_wire.rs` |
| The netns test: two Zodes behind two NATs | `core/integration-test/zode-nat-test.sh`, fixture `core/integration-test/pregen/zodes-nat.zplc` |
