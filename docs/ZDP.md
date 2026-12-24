# ZDP — the ZPR Data Protocol

ZDP is the wire protocol of a ZPRnet. Everything that crosses a substrate
network between two ZPR entities is a ZDP packet: application traffic
(*transit packets*), flow setup, link and docking-session management, and key
exchange. ZDP is what makes a ZPRnet an overlay — an actor's IP packet is
stripped of its addresses, wrapped in a ZDP header carrying only a numeric
Stream ID, and switched hop by hop on that ID.

Read this before touching `adapter/ph` packet handling, adding or renumbering
a message type, or changing anything about how packets are secured on the wire.

## Authoritative sources

| Source | What it governs |
|---|---|
| **Internal RFC 17** — "ZDP Protocol Definition" | The current protocol definition: procedures, packet formats, message types. |
| **Internal RFC 6.4** — "ZPR Data Protocols" | The predecessor. Still the best source for **substrate** requirements and encapsulations (§3), the addressing model (§4), and the rationale behind field sizes. Its packet formats are superseded. |
| **`core/adapter/ph/src/zdp.rs`** | The wire format **as actually implemented** — header structs and the message-type enum. |

The ZDP RFCs live only as `.docx`/`.pdf`; unlike internal RFCs 4, 12, 15, 16,
and 19 there is no Markdown source. Extract text with `pdftotext -layout`.

Code comments cite "RFC 6.5" (17 places) — a revision that is **not** in the
internal RFC set, which stops at 6.4. Section numbers in those comments track
6.4 closely enough to follow; treat them as approximate.

Related: internal RFC 4 (terminology), internal RFC 12 (ZPR overview),
internal RFC 16 (identity).
For policy see [ZPL.md](ZPL.md); for terms see [TERMINOLOGY.md](TERMINOLOGY.md).

---

## A note on names

The same entity has three names across three eras, and all three are in the
tree right now:

| Internal RFC 6.4 | Internal RFC 17 | `core/` code |
|---|---|---|
| Agent | Endpoint | **Actor** |
| Agent Packet | Endpoint Packet | actor packet |
| D2D (dock-to-dock) security | Adapter-to-Adapter security | **A2A** |
| Visa Heralding | Visa Installation / Stream ID Request | `StreamIdRequest` |

The code is the newest and says *actor*, but leftovers survive (e.g.
`ZdpBindActorAddressRequestHeader.endpoint_packet_length`). ZPL had its own
version of this churn: `device` → `endpoint` → `device` again. Expect to
translate.

---

## The protocol family

Internal RFC 6.4 §1 names five protocols. ZDP is the transport under the others:

| Protocol | Between | Status in `core/` |
|---|---|---|
| **ZDP** — data protocol | any two ZPR entities | implemented |
| **ZIP** — ZPR Interface Protocol | adapter ↔ dock | implemented as ZDP management messages |
| **ZPR Link Management** | forwarder ↔ forwarder | implemented: Zode links come up, are kept and recover ([ZODE_LINKS.md](ZODE_LINKS.md)); forwarding over them is [#251](https://github.com/org-zpr/zl-zipline/issues/251) |
| **ZPR Keying** | adapter ↔ dock, forwarder ↔ forwarder | implemented with **Noise**, not IKEv2 |
| **ZARP** — address resolution | multipoint substrates | not implemented (type reserved) |

ZIP and Link Management are not separate wire protocols — they are ZDP
management message types, disambiguated by the Type field.

---

## Substrate

ZDP requires very little of the substrate (6.4 §3.1): an unreliable,
unordered, best-effort packet service. No security, no flow control, no
fragmentation, no delivery notification. Substrate addresses are required only
where an interface can reach more than one peer.

The RFC defines encapsulations for raw links, PPP, bare Ethernet, IP, and
IP/UDP. **`core/` implements IP/UDP only** — `ph` binds
`std::net::UdpSocket` per configured interface (`main.rs`), IPv4 and IPv6 both.
`self_addr = "129.6.7.1:5000"` in a node config is the substrate address.

A node keeps ZPR-address → (substrate IP, UDP port) mappings in its peer
table, keyed for receive by source substrate address
(`peer_table.lookup_peer`). A packet from an unknown substrate address becomes
a candidate new link and goes to the management plane.

---

## Addressing and identifiers

ZDP separates the addresses that appear on the wire in headers (almost none)
from the addresses used to name things in the control plane.

**Control-plane addresses** (6.4 §4.1). Never appear in ZDP headers, so their
syntax is unconstrained — strings, DNs, or IP addresses all work:

| | |
|---|---|
| **AA** — Actor Address | The actor's own IP address. The only one visible outside the ZPRnet, and the only one in an actor packet. |
| **SA** — Substrate Address | An interface's address on the substrate. Visible outside. |
| **NA** — Node Address | Names a node; a prefix from which DA and FA are cut. |
| **DA / FA** — Dock / Forwarder Address | Derived from the NA. |
| **LA / TA** — Link / Tether Address | Derived from FA / DA. A link has two LAs, one per end. |

Routing is to a **Tether Address**; because NA ⊃ DA ⊃ TA as prefixes, a route
to a dock covers every tether on it.

**Data-plane identifiers** (6.4 §4.2, `common/src/packet_info.rs`):

| Name | Type | Notes |
|---|---|---|
| **Stream ID** | `u32` | The generic name. Called a **Visa ID** on a link, a **Tether ID** on a docking session. Sole basis of forwarding. |
| Visa ID (control plane) | `u64` | The visa service's name for a visa. Distinct from the on-wire Stream ID. The visa service issues none below `MIN_VISA_ID = 1000`. |
| **Link ID** | `u32` | Local handle for a link or docking session. `0` = unknown, `1` = local actor, `2` = the dock. |
| **ZPI** | `u8` | ZPR Parameter Index — selects SA and configuration. |
| **A2A SAID** | `u8` | Selects the adapter-to-adapter SA within a flow. |

Stream ID **0** is reserved for node-to-node control-plane traffic. Each
direction of each link has its own ID space, so the same ID may name four
different flows around a two-link path — deliberately, so that neither end has
to coordinate allocation and so IDs can be raw table indices.

Stream IDs are allocated from 1 after a restart, and a terminated tether's ID
is held for 10 seconds before reuse (6.4 §5.9) so in-flight packets drain.

---

## Packet format

ZDP has no fixed packet format. Field widths come from a **ZPR
Configuration**, selected — along with the security association — by the ZPI
byte, which is always the first byte and never encrypted. The RFC therefore
specifies a **Baseline Configuration** that every implementation must hard-code
and that is used when nothing else is active.

**ZPI `0x5A` is reserved for ZBOLT** (`ZPI_ZBOLT`, [ZBOLT.md](ZBOLT.md)),
the NAT traversal protocol that shares the ZDP socket. ZDP never assigns it to
a security association, and the keying handshake fails if a peer asks to be
sent under it. Substrate ingress hands every datagram whose first byte is
`0x5A` to ZBOLT before the peer lookup or decryption, so ZDP never sees one.

The layouts below are what `core/` actually builds. Headers are pushed
inner-to-outer with `alloc_zeroed_header`, so read the source in reverse.

### Transit packet (Type 0)

```text
+-------+-------+---------------+-----------------+----------+-------------+---------+---------+
|  ZPI  | Type  | Excess Length |    Stream ID    | A2A SAID | compressed  | A2A MAC | link    |
|  1 B  | 1 B   |     1 B       |       4 B       |   1 B    | actor pkt   |   8 B   | MAC 8 B |
+-------+-------+---------------+-----------------+----------+-------------+---------+---------+
        |<------------- HMAC'd (transit) or encrypted (mgmt) --------------------->|
```

### Management packet

```text
+-------+-------+---------------+-----------------+-------------+---------+-----------------+
|  ZPI  | Type  | Excess Length | Sequence Number | Stream ID   | Txn ID  | message body    |
|  1 B  | 1 B   |     1 B       |      8 B        | 4 B (per-   | 2 B     |                 |
|       |       |               |                 | flow only)  | (most)  |                 |
+-------+-------+---------------+-----------------+-------------+---------+-----------------+
```

Per-flow versus non-per-flow is encoded in the **high bit of the Type field**:
clear (`0x00`–`0x7f`) means a Stream ID follows the sequence number, set
(`0x80`–`0xff`) means it does not. `ZdpPacketType::is_per_flow()`. The cBPF
`SO_REUSEPORT` steering program in `packet_steering.rs` relies on exactly this,
plus the convention that a ZPI with the high bit set (`ZPI_ENCRYPTED_HEADER_FLAG
= 0x80`) means the payload is encrypted and the Stream ID cannot be read.

Divergences from the RFC's baseline packet, all live in the code today:

- **No Flags field.** The RFC's `Flags` byte and its Partial Encryption (`P`)
  bit do not exist. The implementation makes the same distinction with two
  ZPIs per SA instead (see below).
- **Sequence number is 8 bytes, not 2, and only on management packets.** The
  RFC puts a 2-byte sequence number in every header for replay protection.
  `ZdpMgmtHeader` is a full `u64` and transit packets carry none.
- **Field order differs**: sequence number precedes the Stream ID.
- **A 2-byte transaction ID** matches requests to responses for most
  management messages. The RFC uses the sequence number for that.
- **No Pad field**; the MICV/MAC is appended to the end of the packet rather
  than sitting between header and payload.
- **`Excess Length` is never set or read** — always 0. It exists for
  substrates with a minimum frame size (Ethernet's 46 bytes); irrelevant while
  the only substrate is UDP.

### Message types

As implemented (`zdp.rs`). **The numbering is not internal RFC 6.4's** — 6.4's
table is superseded by internal RFC 17 and the code follows the newer scheme.
Never infer a type value from 6.4.

| Value | Type | Per-flow |
|---|---|---|
| 0 | Transit Packet | yes |
| 1 | Destination Unreachable | yes |
| 2 | Set Path MTU | yes |
| 3 / 4 | Stream ID Request / Response | yes |
| 5 | Stream ID Withdrawal | yes |
| 6 / 7 | Bind Actor Address Request / Response | yes |
| 8 / 9 | Bind Egress Stream Request / Response † | yes |
| 13 | Unbind Egress Stream Indication | yes |
| 128 | ZPR ARP (reserved, unimplemented) | no |
| 129 | Key Management | no |
| 130 | Discard | no |
| 131 | Echo | no |
| 132 | Report | no |
| 133 | Terminate Link or Docking Session | no |
| 134 / 135 | Hello Request / Response | no |
| 136 / 137 | Configuration Request / Response | no |
| 138–145 | Reserved (were actor authorization and renewal over a dock) ¶ | no |
| 146 | Bootstrap Visas ‡ | no |
| 252 / 253 | Canceled / Cancel † | no |
| 254 | Acknowledgement | no |
| 255 | Reserved — silently discard | — |

† marked `TODO: add to RFC` in `zdp.rs`: implemented ahead of the spec.

¶ Acquire / Grant / Revoke ZPR Address, Init Authentication, Start
Authentication, Abandon Authentication Attempt, and the zipline-only Renew
Authentication Request / Response. They carried the authorization and renewal
of an actor docked over an adapter link. No actor docks on a Zode
(zl-zipline#234), so no code sends them, and a message of these types is
refused as an unknown type (`zdp.rs`).

‡ zipline-only (zipline#252): the relay hands a joining Zode its bootstrap
visas on a Zode link (see "Bootstrap Visas" below).

Note the shape of the divergence: the RFC has separate Echo Request/Response
and Terminate Request/Response/Indication types; the implementation has one
type each and distinguishes direction in the body. Types 252–254 are the
reliability layer, which the RFC does not have at all.

---

## Security

Two independent layers, deliberately (6.4 §6.2.1). Together they protect what
the network itself reads without making every forwarder do actor-payload crypto.

**ZDP Header SA (ZHSA)** — per link or docking session, pairwise, established
by the keying protocol during bring-up. Covers the ZDP header, and for
management packets the payload too. Provides integrity, origin authenticity,
confidentiality, and replay protection. Does **not** cover the encapsulated
actor packet.

**A2A SA** (the RFC's D2D) — end to end for a flow. Integrity only, no
confidentiality and no replay protection. Keys come from the visa service with
the visa, never propagated hop by hop, so a compromised forwarder cannot forge
actor payloads. The RFC specifies dock-to-dock and notes in a margin comment
that pushing it out to the adapters would offload the docks; the
implementation did exactly that, hence "A2A".

As implemented:

- The A2A MICV is BLAKE3, keyed by `blake3::derive_key(ZDP_A2A_MICV_KEY_CONTEXT,
  shared_secret)` over an X25519 exchange, truncated to 8 bytes. With no key
  established it degrades to an unkeyed `blake3::hash` — integrity check only,
  no authentication. Only A2A SAID `0` is handled; anything else is `todo!()`.
- Computed by the **ingress adapter over the uncompressed packet** before
  compression, and checked by the **egress adapter after expansion** — so the
  A2A MICV is invariant across whatever the docks compress.
- The link MAC is BLAKE3 keyed with the SA's send key, 8 bytes, appended last.
- Each SA gets **two ZPIs** (`ZPIPair { encr, hmac }`). Transit packets go out
  under the `hmac` ZPI: MAC appended, body in the clear. Management packets go
  out under the `encr` ZPI: whole body encrypted. This replaces the RFC's
  Partial Encryption flag.

**ZPI 0** is the NULL SA (6.4 §5.25.2): no encryption, a 2-byte unkeyed
Internet checksum for error detection, Baseline Configuration. It exists
because the keying protocol has to run before any SA exists, and it is
self-securing. `core/` enforces the restriction on ingress — under ZPI 0,
**only Key Management messages are accepted**; anything else is dropped and
counted.

**Keying.** The RFC specifies IKEv2, with a long editorial aside about
redefining it to run over non-IP substrates. `core/` implements **Noise**
(`km_noise.rs`, `KM_ID_NOISE = 2`) with X.509 certificates carrying Noise
public keys, signed by a CA (`km_cert_exchange.rs`, `pki.rs`). On a link
between two Zodes both ends send their certificate and both verify the peer's:
the handshake aborts on a missing certificate, a certificate not signed by the
local CA or outside its validity window, or a certificate whose key is not the
peer's Noise static key, and a
Zode without a CA certificate does not start the link. After keying, before
Hello, the CN decides whether the link stays: the dialer keeps it only if the
CN is the one it dialed for, and the answerer only if the CN is a `peerCn` in
its current topology and that peer owns the link. Anything else is closed and
logged (see "Zode links" below, [ZODE_LINKS.md](ZODE_LINKS.md) rules 3 and 4,
and [SECURITY_MODEL.md](SECURITY_MODEL.md), *Design decisions*;
[zipline#220](https://github.com/org-zpr/zl-zipline/issues/220)).
`KM_ID_IKEV2 = 1` exists as a constant and a predicate; there is no IKEv2
implementation.

**Return-address check before keying.** An answering Zode does no keying
work for a source until that source has shown it receives packets at its
address, as IKEv2's COOKIE (RFC 7296 §2.6, the RFC 8019 approach), DTLS's
HelloVerifyRequest and QUIC's Retry do
([zl-zipline#291](https://github.com/org-zpr/zl-zipline/issues/291),
[zl-zipline#286](https://github.com/org-zpr/zl-zipline/issues/286)):

- **The check reply.** A first Zode handshake message (below, "Zode links")
  without a valid check gets a check reply and nothing else: no peer-table
  entry, no Diffie-Hellman, no certificate, no timer. The reply is a Key
  Management message of type `KM_ID_HANDSHAKE_CHECK = 3` whose 32-byte body
  (`zdp.rs`, `ZdpHandshakeCheck`) is the check (16 bytes) and the echo
  (16 bytes). It goes back to the message's source address and port from the
  interface address it arrived on, under ZPI 0 with the null checksum, on no
  link (`queues.rs`, `try_enqueue_to_addr`; `fastpath.rs`,
  `substrate_egress_to_addr`). It is never larger than the message that caused
  it: 41 bytes on the wire against the first message's 46.
- **The check.** A BLAKE3 keyed MAC (`zode_check.rs`), truncated to 16 bytes,
  over the source IP address, port and scope, the receiving interface's
  address and scope, and the dialer's ephemeral public key. The key is a
  random 32-byte secret that is replaced every `ZODE_CHECK_SECRET_LIFETIME`
  (120 s); a check made with the current or the previous secret is accepted,
  so a check is honoured for under 240 s. The answerer stores nothing per
  source, and compares in constant time.
- **The echo.** `blake3::derive_key("ZPR ZDP Zode handshake check echo v1",
  ephemeral)`, truncated to 16 bytes. The dialer answers a check reply only
  if its echo matches the first message it sent, only while it waits for
  the second Noise message, and at most `MAX_CHECK_REPLIES_PER_ATTEMPT` (3)
  times per attempt; after that the attempt ends at `ZODE_KEYING_TIMEOUT`.
  Other check replies are counted (`Zode Check Replies Ignored`).
- **The checked first message.** The dialer sends its first Noise message
  again, unchanged, in one ZDP packet behind a type-3 Key Management message
  carrying the check and the echo: 82 bytes on the wire. The answerer
  verifies the check, strips it, and keys as before. Only then does it send
  Noise message 2, which carries its certificate (about 382 bytes with the
  test CA). The dialer reads message 2 only after it has sent its checked
  first message: one that comes before is dropped and counted (`Unreadable
  Handshake Messages Dropped`), the handshake stays as it was, and the
  attempt goes on. An answerer without the check cannot complete a link
  with it, in either direction.
- **Per-source cap.** After the check, an answerer keeps at most
  `MAX_HALF_OPEN_ZODE_LINKS_PER_SOURCE` (4) Zode links in `Keying` for one
  source: one IPv4 address, or one IPv6 /64. A checked first message beyond
  it is refused and counted (`Zode Handshakes Refused by Per-Source Cap`), as
  is one from an address whose handshake is already keying (`Zode Handshakes
  Already Keying`).
- **Unreadable handshake messages are dropped.** A handshake message that
  fails to read is dropped and counted (`Unreadable Handshake Messages
  Dropped`), and the handshake continues: snow 0.10 restores the handshake
  hash and chaining key on a failed read, and the real message rewrites the
  rest. The one exception is a final message that fails after its static-key
  field has decrypted: the attempt ends at the keying timeout and the owner
  redials (SECURITY_MODEL.md, *Design decisions*). There is no give-up after
  N such messages; the attempt is bounded by `ZODE_KEYING_TIMEOUT`.

A real handshake takes two round trips, the check and then Noise XX, inside
the 2-second keying timeout. The timeout now covers the check round trip as
well, so a path with a round-trip time above about 1 s depends on the
owner's redial.

---

## Reliability (ZDPR)

Management messages need request/response semantics. Internal RFC 6.4 §6.4 specifies
stop-and-wait ARQ: window of exactly 1, 64-bit non-wrapping sequence numbers
per link, 1-second timer, 3 retries. The RFC argues the simplicity is worth the
throughput because these are low-frequency operations.

`core/` implements a sliding-window version in `zdpr.rs` (`Sender` /
`Receiver`, one pair per direction per link) with cancellation:

| | Internal RFC 6.4 | `core/` |
|---|---|---|
| Window | 1 | `DEFAULT_ZDPR_RECEIVE_WINDOW_SIZE = 32` |
| Retry timer | 1 s | `DEFAULT_ZDPR_RETRY_TIMER = 600 ms` |
| Retry limit | 3 | `DEFAULT_ZDPR_RETRY_LIMIT = 3` |
| Matching | sequence number | sequence number for ack; 2-byte transaction ID for request/response |
| Cancellation | none | `Cancel` / `Canceled` types |

Sequence numbers are per link and never wrap (`SeqNum = u64`), which is what
makes replay impossible without a replay window. The sender tracks
out-of-window, duplicate, too-old and too-new acks as statistics, and
`SenderStat::is_protocol_error()` marks the ones that indicate a misbehaving
peer — the caller may reset the link on those.

---

## Procedures

### Link bring-up

Every link to another `ph` is a Zode link (below). A Zode's adapter and local
actor reach its node half over the `Internal` links (link IDs 1 and 2), which
have no bring-up. A node refuses and counts any first handshake that is not a
Zode handshake, as `UnknownPeer` (`mgmt/dispatch.rs`).

*History.* Before zl-zipline#234 a separate `ph` adapter docked with a node.
The adapter always initiated the docking session (6.4 §5.6), and after Hello
the node authorized the adapter's actor over the dock with types 138-145.
That path is gone: no actor docks on a Zode, and those types are reserved.

The sequence is: keying (Noise) → `Hello` Request/Response → link Active with
`Echo` keep-alives. Each side names the connection policy under which it
initiated or accepted.

- **Link** (`link_state.rs`). States: `Inactive`, `Keying`, `Helloing`, `Active`,
  `Closing`, `Resetting`, `Error`. Link types: `Internal` and `NodeToNode` (a
  Zode link; each end records whether it is the dialer or the answerer,
  `ZodeEnd`).
- **Actor.** No actor is authorized over a link. A Zode authenticates its own
  actor to the visa service over its VS-API session, and a user logs in
  through `zode_login.rs` (see [OIDC.md](OIDC.md)).

The Hello exchange carries TLV 9 `ACTOR_AUTH_PROTOCOL` (both directions,
version 1, mandatory). TLVs 3 `AAA`, 10 `VS_BOOTSTRAP_LINK` and the
zipline-only 11 `OIDC_IDP` belonged to the adapter dock. No code sends them in
v1, and a Zode refuses a HelloResponse that carries any of them. The AAA code
is kept, unused ([ZODE_LINKS.md](ZODE_LINKS.md), "AAA kept, unused"). The
upstream ASA TLV (4) is not used: zipline removed it with the BAS client
(zipline#15).

Keep-alive is `Echo` every `DEFAULT_KEEP_ALIVE_PERIOD = 3 s` with a matching
3-second timeout; a link is torn down after `KEEP_ALIVE_MAX_MISSES = 3`
consecutive misses (zipline#113). The constants are in
`core/libnode2/src/keepalive.rs`, because the VS-API session's liveness
probe is sized from them too (ZODE_LINKS.md, rule 16). A link never restarts itself: only its owner
redials. Keying and Hello are bounded on both ends, so an attempt ends inside
the owner's 10-second link-up window: `ZODE_KEYING_TIMEOUT = 2 s` and
`ZODE_HELLO_TIMEOUT = 2 s`.

### Zode links

A link between two Zodes (`LinkType::NodeToNode`) uses keying, Hello and
keep-alive as above. Who dials, what is accepted, and what happens on loss are
in [ZODE_LINKS.md](ZODE_LINKS.md)
([#250](https://github.com/org-zpr/zl-zipline/issues/250)). A link is dialed
only by its owner: the Zode whose initial link it is, or else the end with the
lower ZPR address, or the higher one if the visa service sets
`Link.reverseDial` (ZODE_LINKS.md, rules 1 and 13a). A relay never dials.

- **Handshake marker.** The dialing Zode puts the five bytes `ZODE1`
  (`km_noise.rs`, `ZODE_HANDSHAKE_MARKER`) in the plaintext payload of the
  first Noise XX message. A node that receives a Key Management packet from an
  unknown substrate address reads that payload before any link exists
  (`mgmt/dispatch.rs`): with the marker it answers with the return-address
  check ("Keying", above), and once the message comes back with a valid
  check it starts a Zode link as the answerer; without the marker the packet
  is refused and counted as `UnknownPeer`. A first message on an existing
  Zode link, a redial from the same address, needs the check too. Noise mixes the payload into the handshake hash,
  so a marker changed in transit breaks the handshake. Adding the marker gains
  an attacker nothing: a Zode link demands a CA-signed certificate whose CN
  passes the acceptance rules.
- **Both ends present certificates**, as above, and the CN is checked once
  keying finishes, before Hello.
- **The dialer sends the HelloRequest.** The answerer
  waits for it, bounded by `ZODE_HELLO_TIMEOUT`.
- **The answer carries no adapter-dock TLVs.** A Zode's HelloResponse has no
  `AAA` address, no `OIDC_IDP` and no `VS_BOOTSTRAP_LINK`. A dialer that
  receives any of them on a Zode link closes the link.

### Bootstrap Visas (type 146)

A Zode joining through its relay has no VS-API session, so it holds no visa
that lets it reach the visa service. The relay asks the visa service for the
joiner's two VS-API visas and hands them over in this message
([ZODE_LINKS.md](ZODE_LINKS.md) J2–J4,
[#252](https://github.com/org-zpr/zl-zipline/issues/252)).

- **Direction and timing.** Relay to joiner, on a Zode link, after Hello,
  once the link is Active. Never inside Hello: a visa in a Hello Response is
  never installed. One per link: a second one on the same link is refused.
- **Header.** A management packet with neither a Stream ID (type ≥ 128) nor
  a Transaction ID. No response message answers it; a refusal closes the
  link.
- **Body.** A count byte, then for each visa a big-endian `u16` length and
  that many bytes of a packed Cap'n Proto `Visa` (the same packing as the
  `BOOTSTRAP_VISA` TLV, `tlv.rs` `pack_visa`):

  ```text
  +-------+---------+--------------------+---------+--------------------+
  | count | len 1   | visa 1             | len 2   | visa 2             |
  | 1 B   | 2 B, BE | len 1 B, packed    | 2 B, BE | len 2 B, packed    |
  |  = 2  |         | capnp Visa         |         | capnp Visa         |
  +-------+---------+--------------------+---------+--------------------+
  ```

  The decoder refuses a count other than 2, a length that runs past the end,
  a visa that does not decode (including an expiry the node cannot
  represent) and trailing bytes.
- **The joiner's checks**, in this order (`check_handoff`). It refuses the
  message unless:
  1. it arrived on a Zode link,
  2. that link is Active,
  3. the peer's verified certificate CN is the joiner's configured
     initial-link CN,
  4. the joiner has no VS-API session yet,
  5. it holds exactly two visas,
  6. neither visa has an ID below `MIN_VISA_ID` (the visa service never
     issues one),
  7. the visas are exactly one forward visa (full, TCP, from the joiner's own
     address, any port, to the visa service's VSAPI port, with a forwarding
     PEP whose next hop is set and is not the joiner) and one reverse visa
     (full, TCP, from the visa service's VSAPI port to the joiner's address,
     any port, with no forwarding PEP), with different IDs,
  8. the reverse visa's `prevHop` is set and is the forward visa's next hop,
     the relay address the hand-off records (so the relay's later
     `Stream ID Request` for the reverse visa passes the previous-hop rule;
     [zipline#253](https://github.com/org-zpr/zl-zipline/issues/253)), and
  9. neither has expired.

  A refusal is logged, counted (`BootstrapHandoffRefused`) and closes the
  link, and the joiner redials with its initial-link backoff. On success
  both visas are installed together, bound to the link, so they are revoked
  when it goes (ZODE_LINKS.md rule 9). A visa ID the joiner already holds is
  left as it is (visas are immutable).
- **The relay's half.** The relay installs its own copies of the pair, bound
  to the link, before it sends the message, so the joiner's first packet
  already matches. If it has no answer within 5 s, is refused, or cannot
  install or send, it closes the link instead (J7).
- **The relay's address.** The forward visa's next hop is the relay's ZPR
  address. The joiner uses it to send on its initial link until a
  `setTopology` names the relay, and never takes it from Hello.

### Flow setup

In a Zode the adapter and its dock are the two halves of one `ph` process,
joined by the internal links; "adapter" and "dock" below are those halves.
The adapter keeps an **Actor Lookup Table** (ALT/ELT) keyed by 5-tuple and a
**Dock Lookup Table** (DLT) keyed by Stream ID; the node keeps a **Peer
Forwarding Table** (PFT) per link, keyed by Stream ID. A lookup yields a
**PEP** (Policy Enforcement Procedure): where to send the packet, what Stream ID
to write, how to compress, plus any traffic constraints.

First packet of a new flow (`fastpath.rs::actor_output_post_classify`):

1. Adapter classifies the packet, decrements TTL, looks up the 5-tuple. Miss →
   a `Bind Actor Address Request` carrying the packet body (capped at
   `BIND_REQUEST_MAX_PAYLOAD_LENGTH = 256`) goes to the dock, and the ALT entry
   goes `Pending`.
2. Further packets on a `Pending` entry are **dropped**, counted as
   `DroppedAwaitingBind`. (The RFC says buffer the most recent one.)
3. The dock either matches an existing visa, a request visa before a reply visa
   (ZODE_LINKS.md, "A new flow takes a request visa first"), or asks the visa
   service, which evaluates policy against classified attributes and returns a
   visa plus A2A keying material. The visa request says whether the packet opens
   a TCP connection (`PacketDesc.opening`).
4. The dock allocates a Tether ID and answers with a `Bind Actor Address
   Response` carrying the traffic classifier, compression mode, and the peer's
   A2A public key. The adapter finalizes the ALT entry and re-injects the held
   packet.
5. Downstream, a `Stream ID Request` naming the `visa_id` walks toward the
   egress; `Bind Egress Stream Request/Response` sets up the egress adapter's
   DLT entry and returns the Stream ID to use. When the binding is removed or
   replaced, the node unbinds that entry with an `Unbind Egress Stream
   Indication` (type 13, [#283](https://github.com/org-zpr/zl-zipline/issues/283)).

The traffic classifier starts with a flags byte: destination port present
(`0x01`), source port present (`0x02`), IPv4 (`0x04`), and **request**
(`0x08`), set when the stream's visa is for requests, from a client to a
server. Unset on a TCP or UDP stream means that it is for replies, so a missing
flag gets the stricter checks ("Delivery", below). The flag comes from the
visa and plays no part in matching a packet. The node sends it to its own
adapter in the `Bind Actor Address Response` (for the ALT) and the `Bind Egress
Stream Request` (for the DLT). Neither message crosses a Zode link, so two
Zodes never have to agree on it.

This is the successor to **Visa Heralding** (6.4 §5.11), where the visa itself
travelled hop by hop in `Visa Herald Request` messages with a hop count, each
forwarder validating it and offering back a Visa ID. Read §5.11 for the
intended semantics of re-heralding around a failed link and of the
`Visa Deaccept` cascade that tears a half-built path back down — the
implementation does not herald visas, so none of it is exercised.

An intermediary node holds a `forwardOnly` visa for the flow: an ID and a next
hop, no 5-tuple. It answers a `Stream ID Request` from the previous node by
sending its own `Stream ID Request` for the same `visa_id` to the next hop, then
maps the upstream Stream ID to the downstream one in the upstream link's PFT. It
does this only with its `forwarding` setting on, and only between two node
links: an adapter binds by traffic classifier, which a `forwardOnly` visa lacks.
See [ROUTING.md](ROUTING.md) ([zipline#219](https://github.com/org-zpr/zl-zipline/issues/219)).

A `Stream ID Request` is accepted only from the visa's **previous hop**:
`Visa.prevHop`, compared against the ZPR address the node has for the
arriving link's peer. That address comes from topology (the `zprAddr` for the
peer's verified CN) or, on a joining Zode until a `setTopology` names its
relay, from the bootstrap hand-off, which records its relay's address (the one
exception to F1 in [ZODE_LINKS.md](ZODE_LINKS.md)). It never comes from
Hello. A visa without `prevHop` (every ingress visa) never accepts one, so it
cannot be bound for forwarding. A refused request gets an error
`Stream ID Response`, the link stays open, and the node counts it as
`StreamIdRequestRejected`, the counter of every refused `Stream ID Request`
(gap 7; [zipline#243](https://github.com/org-zpr/zl-zipline/issues/243),
[zipline#253](https://github.com/org-zpr/zl-zipline/issues/253)).

### Forwarding

Forwarding is on **Stream ID alone** (6.4 §5.14): the ingress link plus the
Stream ID in the header determine the outbound link and the Stream ID to write.
Nothing else is consulted for the next hop; the substrate's own IP routing is
invisible to ZDP. The forwarding entry also carries the expiry of the visa it is bound to, and
at every hop a packet is dropped silently and counted (`Visa Expired`) when the
fast-path worker's clock sample, taken once per wakeup, is at or past that
expiry. The sample is of the visa service's clock as the Zode estimates it
over VS-API ([zl-zipline#281](https://github.com/org-zpr/zl-zipline/issues/281)),
never behind it and at most one VS-API ping round trip ahead. A J11 rebind
moves the entry onto its new visa's expiry. So the cutoff is early by at most
that round trip, and late by at most one wakeup
([zl-zipline#274](https://github.com/org-zpr/zl-zipline/issues/274);
ZODE_LINKS.md, "Visa expiry on every use (#274)").
Stream ID 0 goes to the control plane. An unknown Stream ID is dropped
silently and counted (`UnknownStreamId`), **by design**: the RFC says send
`Destination Unreachable` upstream, but its own editorial note warns that doing
so lets a compromised upstream probe which IDs are live (ZODE_LINKS.md F7). A
stale Stream ID shows up after a link loss or restart, or on a healthy link when
expiry or revocation removed the downstream entry before the upstream stopped
sending. The counter is not by itself a sign of link loss. Recovery is the
upstream's own visa cleanup (expiry, or the visa service's revocation on every
Zode on the path) followed by a new visa request. `fastpath.rs::forward` still has a
`TODO: policy enforcement` where the PEP's constraints should be applied.

### Delivery

The egress adapter (`fastpath.rs::actor_input`) looks up the Stream ID in the
DLT, expands the packet, and checks it in this order. A packet that fails is
dropped silently and counted.

1. The A2A MICV (`MicvFailure`).
2. The stream's traffic classifier (`ClassifierMismatch`).
3. On a TCP or UDP stream without the request flag, the reply checks:
   - a TCP packet with SYN set and ACK not set is dropped
     (`ReplyStreamTcpOpening`, shown as `TCP Openings Dropped (Reply Stream)`);
   - a UDP packet is dropped unless the ALT holds an `Active` entry for exactly
     the reversed 5-tuple, bound under a request visa
     (`ReplyStreamUdpUnrequested`, shown as `Unrequested UDP Dropped (Reply
     Stream)`). A `Pending` entry does not count, nor does one bound under a
     reply visa.

The ports and the TCP flags come from one walk of the packet's headers
(`classifier.rs`), so they cannot disagree. ICMP has no role and gets no reply
check. Why the receiver checks this: SECURITY_MODEL.md, "The receiving Zode
enforces a visa's role".

A UDP packet delivered on a request stream is also noted in the record of
received requests, which helps the Zode choose a visa for the reply
(ZODE_LINKS.md, "A new flow takes a request visa first").

### Compression

Two stages, and only the first is mandatory (6.4 §5.26).

The **ingress adapter always removes the IP addresses**, which the bind
exchange has already given to both ends. This is not primarily a bandwidth
optimization: for IPv6 it reclaims exactly the room the ZDP headers need, so
the packet does not grow and trip an MTU somewhere. (For IPv4 it does not
reclaim enough.) It also raises payload entropy.

Optionally the **ingress dock** removes further fields — only invariant ones,
as directed by the visa — and the egress dock restores them. So a packet on a
tether has exactly its addresses removed; a packet on a link may have more.

`compress.rs` implements the adapter stage for IPv4 and IPv6 plus the ports:
`compression_mode` bits `SOURCE_PORT_PRESENT` (0x40) and
`DESTINATION_PORT_PRESENT` (0x20) say which ports remain on the wire. IPv4
keeps header length, DSCP, fragment id/offset/flags and TTL; total length and
header checksum are recomputed on expansion. There is a known deviation in how
fragment flags are packed, marked `NOTE/TODO: spec deviation`. Fragments
themselves are **not handled** — the classifier detects them and the packet is
dropped.

---

## Implementation status

**Forwarding over Zode links is implemented**
([#251](https://github.com/org-zpr/zl-zipline/issues/251), ZODE_LINKS.md
"Forwarding over Zode links"): egress to a Zode by its topology address, hop by
hop binding with the loop guard, both sides of each binding recorded, a lost
link revoking its visas locally, and `down`/`failed` reported before any visa
request that follows. **`Stream ID Withdrawal` (5) and `Unbind Egress Stream`
(13) are used only on a Zode's internal links** to its own adapter and local
actor (F5): a Zode never sends one on a Zode link and
refuses one that arrives there, which closes the link. It is covered by unit
tests and core CI, and in netns by `zode-line-test.sh` and
`zode-reroute-test.sh` ([#254](https://github.com/org-zpr/zl-zipline/issues/254)).

**The DLT is reclaimed**
([#283](https://github.com/org-zpr/zl-zipline/issues/283), core#144). The
node sends type 13 to its own adapter over the local actor link, which
removes the DLT entry. It does so when a binding whose egress is that
adapter is removed (expiry, revocation, link loss, a match eject, an
R16/J10 reset) or replaced by a J11 rebind, and when a granted DLT entry
goes unused (an abandoned next-hop bind, a refused grant, a refused J11
commit). DLT IDs have no quarantine: a packet that reaches a reused slot is
refused by `compress::expand` (`BadStructure`), fails the A2A MICV check, or
fails the new binding's classifier (`ClassifierMismatch`). It is dropped
unless it is exactly the original packet (for a keyed MICV, the new binding
has the same A2A peer) and the new binding's classifier admits it, which
matters for ICMP, whose type and code compression leaves in the body
(SECURITY_MODEL.md, "Clean-up after a visa is removed"). It is covered by
unit tests (ZODE_LINKS.md, "DLT reclaimed on visa removal (#283)").

**`Bootstrap Visas` (146) is implemented**
([#252](https://github.com/org-zpr/zl-zipline/issues/252)): the codec and the
joiner's checks in zl-zpr-core#111 (merged), the relay's request and hand-off
in zl-zpr-core#113 (#252 merge set C). Check 8, the reverse visa's `prevHop`,
is zl-zpr-core#115 ([#253](https://github.com/org-zpr/zl-zipline/issues/253)).
`zode-link-test.sh` runs the hand-off in netns: a joiner's first join, a
restart and a rejoin after a forced link drop. `zode-join-test.sh` runs two
joiners at once, each with its own hand-off (#254).

Specified, not implemented:

- **Visa heralding, next-hop selection (6.4 §5.11.2), and route distribution
  (§5.12).** The visa service plans every path and seeds each Zode with its
  hop's visa; a Zode never picks a route.
- **Substrates other than IP/UDP** — raw links, PPP, bare Ethernet.
- **ZARP** (6.4 §3.3.1) — type 128 reserved, no implementation.
- **IKEv2** — constant only; Noise is what runs.
- **IP fragmentation and path-MTU management** (§5.19, §5.29, §7.2). The RFC's
  own editorial notes call this area unfinished.
- **ZPR Configurations.** Only the Baseline Configuration exists; field widths
  are Rust struct definitions, not runtime-configurable.
- **A2A SAIDs other than 0**, and MAC sizes other than 8 bytes.
- **Reverse binding for symmetric visas** is undefined
  ([zipline#246](https://github.com/org-zpr/zl-zipline/issues/246)): a
  `Stream ID Request` from a visa's next hop is refused by the previous-hop
  rule, which core enforces since
  [zipline#253](https://github.com/org-zpr/zl-zipline/issues/253).
- **Visa lifetime expiry, retraction, de-acceptance, and refusal** (§5.15) as a
  cascade. Teardown has three causes only: expiry, a visa-service revocation,
  and a lost link (ZODE_LINKS.md F4). `Stream ID Withdrawal` and `Unbind Egress
  Stream` exist for a Zode's internal links: the node sends type 13 to its own
  adapter when a binding with a local egress is removed or replaced, or a
  granted DLT entry goes unused (#283).
- **PEP traffic constraints** — rate limits, QoS, DSCP marking, queue
  assignment. The PEP carries next-hop only.

Implemented ahead of the RFC: the reliability layer (`Cancel`/`Canceled`/
`Acknowledgement`), `Bind Egress Stream`, and transaction IDs. Types 138-145
were implemented ahead of the RFC too, and are reserved since zl-zipline#234.

Before assuming a message or field works, read `zdp.rs` and grep
`mgmt/handlers.rs` for a handler. A type in the enum does not imply a
handler, and a handler does not imply the RFC describes it.

---

## Where the code lives

All paths under `core/adapter/ph/src/` unless noted.

| Concern | Location |
|---|---|
| Wire format: header structs, type enum, constants | `zdp.rs` |
| Shared identifier types, ZPI, KM IDs, compression modes | `common/src/packet_info.rs` |
| Datapath: ingress, egress, forwarding, encrypt/decrypt | `fastpath.rs`, `fastpath_io.rs`, `batch_io.rs` |
| Packet buffer: metadata / headroom / body / tailroom | `packet.rs` |
| 5-tuple classification | `classifier.rs` |
| Traffic classifier with its request flag | `tc.rs`, `zdp.rs` (`traffic_classifier_flags`) |
| The record of received UDP requests | `request_record.rs` |
| Header compression and expansion | `compress.rs` |
| Reliable-transport state machine | `zdpr.rs` |
| Management plane: dispatch, handlers, senders | `mgmt/`, `mgmt_dispatch_worker.rs`, `mgmt_processor_worker.rs` |
| Transaction IDs | `mgmt/txn_mgr.rs` |
| Link/docking-session FSM | `link_state.rs`, `peer_table.rs` |
| Zode links: owner, acceptance, per-link record and lifecycle, link-state reports | `zode_links.rs`, `zode_link_record.rs` |
| `Bootstrap Visas` (146): codec, the joiner's checks, the relay's hand-off | `bootstrap_handoff.rs`, `mgmt/handlers.rs` (`handle_bootstrap_visas`), `tlv.rs` (`pack_visa`, `unpack_visa`) |
| Keying | `km.rs`, `km_noise.rs`, `km_cert_exchange.rs`, `km_multiplexor.rs`, `pki.rs` |
| Return-address check before keying: the check and echo; sending and answering it | `zode_check.rs`; `mgmt/dispatch.rs` (`answer_first_message`, `handle_check_reply`); `mgmt/requests.rs` |
| Visa and forwarding tables | `visa_table.rs`, `forwarding_tables.rs`, `adapter_tables.rs` |
| Visa service connection | `visa_mgmt.rs`, `libnode2/src/vsconn.rs` |
| Receive-queue steering (cBPF over ZDP headers) | `packet_steering.rs` |
| Timers, window sizes, buffer sizes | `config.rs` |
| Counters (per-drop-reason, per-worker) | `counters.rs` |
| ZBOLT, the NAT traversal protocol on the same socket ([ZBOLT.md](ZBOLT.md)) | `zbolt/` |

A change to the wire format usually touches `zdp.rs`, the datapath in
`fastpath.rs`, the management plane in `mgmt/`, and — if an identifier type or
constant is shared — `common/`. The visa service side of visa issuance lives
in `visaservice/`; see [LAYOUT.md](LAYOUT.md).
