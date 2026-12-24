# ZPR Security Model

What ZPR defends against, what it deliberately does not, and where the guarantees
actually come from in the implementation.

Read this before changing anything in the enforcement path: visa issuance or
revocation, authentication, attribute handling, packet integrity, or key
distribution.

## Sources

Distilled from the ZPR RFCs, principally:

| RFC | Title | Bearing on this document |
|---|---|---|
| internal RFC-9 | Threat Resistance to Bad Actors with Access | The threat model. Structures §"Threat model" below. |
| internal RFC-14.1 | The Reasoning Behind Visas | Why the visa is the security primitive. |
| internal RFC-13.1 | Authentication, Identity and Attributes | Trusted services, attribute trust and expiry. |
| internal RFC-17 | ZDP Protocol Definition | Packet-level security: A2A integrity, SAs, replay. |
| internal RFC-1.4 | Zero-Trust Packet Routing | The foundational design. |
| RFC-16 | ZPR's Concept of Identity | Identity as an attribute-lookup key. Published. |
| RFC-12 | Overview of Zero-trust Packet Routing | Published. |
| RFC-4 | ZPR Terminology | Published. |

RFCs 4, 12, 15, 16, and 19 are published in `zl-zpr-rfcs`. The rest are internal
to Applied Invention; cited here by number, they live in the private RFC
repository.

Where an RFC and the code disagree, the code is what runs — §"Implementation
status" records the gaps found while writing this.

---

## The core idea

**Local origin confers no trust.** Traffic that originates inside the network
is treated with exactly the suspicion given to traffic from outside. There is
no trusted interior.

Two consequences shape everything else:

1. **Every flow must be explicitly permitted.** Communication that policy does
   not allow does not happen; there is no default-permit path. Unallowed
   activity is detected and reported.
2. **Permission is bound to authenticated identity, in the network itself.**
   Not at the endpoint, not at a proxy — at the IP layer, at every node.

A ZPR network is, in effect, a distributed firewall that is aware of
authenticated identities, and that does not require the nodes to perform
firewall-style pattern matching.

### The visa is the security primitive

A **visa** is a granted permission for a specific authenticated endpoint to
send to another under specific circumstances. Packets carry a visa identifier
instead of the usual IP header fields.

That single identifier simultaneously certifies that both endpoint identities
were authenticated, that policy permits this communication, and under which
conditions — and it names the secret key used for the integrity check. Because
all of it derives from the same identifier, **the certification is inseparable
from the destination and conditions**. Delivery of the packet is itself
evidence of policy compliance.

Three properties follow that are hard to get otherwise:

- **The expensive work happens once.** Policy compliance is determined at
  issuance. Per-packet enforcement is a table lookup plus a check of local
  circumstances (time, sometimes a traffic count) and, where the packet is
  delivered, of the visa's role ("The receiving Zode enforces a visa's role",
  below).
- **Nodes never hold the policy.** Every node enforces policy without policy
  being distributed to it.
- **Revocation is immediate.** Unlike TLS or HTTPS sessions, which survive the
  revocation of the credentials that established them, revoking a visa
  terminates in-progress communication in real time.

A granted visa is never changed. Replacing one means issuing a new visa, and
a Zode keeps per-stream state beside the visa, never in it (ZODE_LINKS.md,
"visas are immutable"). A newer visa for an identical five-tuple and role
supersedes the older one: the ingress Zode moves a live stream onto it without
editing either visa, and the older one is revoked or expires (ZODE_LINKS.md J11,
[#252](https://github.com/org-zpr/zl-zipline/issues/252)). The rebind is
refused if the two visas' session keys differ, since the stream's endpoints
still hold the old keys.

### Least privilege in the distribution itself

The visa service distributes visa information **only to the nodes that need
it, and only the part each needs**. A forwarding node learns the outgoing link,
the incoming links a packet may legitimately arrive on, and the local
circumstances to check — nothing more. Only the ingress and egress adapters
receive the secret key for the integrity check. **Only the visa service holds
the whole visa.**

This is what limits the blast radius of a compromised node (see Case 2 below).

---

## Identity, attributes, and trust

**An identity is a key for looking up attributes.** It is not a name; it may
have names as attributes, and may be known by different names in different
identity services. Every endpoint, device, user, and service in a ZPRnet has an
identity unique within it.

**Policy is written against attributes, never identities.** That separation is
deliberate: policies become simple statements of what attributes are required,
they seldom change, and they stay distant from the day-to-day churn of
users, roles, and machines. See [ZPL.md](ZPL.md).

An **endpoint** is a 4-tuple: the endpoint identity, the identity of the
network-connected device carrying its flows, an optional user identity, and an
optional service identity. Multiple endpoints may share a device — a server
hosting several services has one endpoint per service.

### What authentication has to prove

Authenticating an identity means proving two things, not one: that the identity
is valid, *and* that it is associated with this endpoint's communication.
Authentication policies specify the required method.

- **Physical devices** typically authenticate through a TPM or hardware
  security module holding serial numbers and keys; **virtual devices** through
  the operating system.
- **Services** are typically authenticated by cryptographic certificates
  binding the service identity to the device and to any port numbers.
- **Users** may authenticate through an identity service, biometrics, card
  readers, or challenge response. A device may have no user, one, or many.

Multiple identity services can coexist in one ZPRnet — necessary across clouds
and customer sites, where the same user may authenticate differently and even
carry a different name in different parts of the network.

### Attributes are only as trustworthy as their source

Attributes come from **trusted services**, and from ZPR itself. Their
trustworthiness is exactly that of their source, which is why the set of
trusted services is named in policy rather than discovered.

- **Attributes expire.** The system tracks lifetimes and will not grant or
  sustain a visa on expired attributes. Expirations are usually set by the
  source; **policy can shorten them but not extend them**.
- **Only a declared source vouches.** An attribute from a trusted service
  the policy does not declare (one a later policy dropped, say) is treated
  as expired: it grants nothing, and a deny keyed on it still fires.
- **An identity has a lifetime too** — the minimum across all the
  authentications composing it, again reducible by policy. On expiry the
  endpoint must re-authenticate to keep using the network. Bootstrap (RSA)
  authentication is the deliberate exception: it does not expire on a clock,
  because re-proving possession of a static key on a timer demonstrates
  nothing new. What bounds it instead is the policy generation: every policy
  install obliges every connected actor to re-authenticate under the new
  policy within the visa service's `reauth_deadline`, and an actor that
  cannot — its key removed from policy, say — is revoked at the deadline
  (zipline#118).
- **Identities carry provenance.** Each component records the trusted source
  that produced it plus a digital signature attesting authenticity.
- **Identity attributes are immutable and unique.** An authentication service
  that returns a `machine_id` must return the same value for the same machine
  every time.
- **Attribute changes propagate.** Because sources are dynamic, changed values
  feed back into policy checking and can invalidate live visas.
- **The authority marker belongs to the credential verifier.**
  `user.zpr.authority` (and its device twin) names the trusted service that
  *verified the credential* establishing the identity — the OIDC provider that
  validated the token, or `zpr-bootstrap` for a device key. A service that
  merely *adds* attributes to an already-identified actor (a `file` store
  decorating on an identity attribute) never displaces it: the visa service's
  `derive_user_authority` refuses to mint an authority over an existing one
  held by a different source (zipline#25/#26). The one deliberate exception is
  re-derivation *by the same source* — the guard is `existing != source`, not
  `existing.is_some()` — because the authenticator must re-stamp the marker's
  expiry against its own user record on every refresh; blocking that would
  freeze the expiry and let the authority lapse mid-session. Without this rule
  a decorating store could silently take ownership of an identity it never
  verified, and the authenticator's `vouched_here` gate would then prune the
  real identity attributes on the next refresh.
- **A renewed authentication is bound to the session, not to a fresh
  challenge.** An identity's lifetime can be *extended* without the human
  re-authenticating, which is a deliberate relaxation and is scoped to one
  entry point. See *Silent re-authentication* below.

Trusted-service API calls are themselves signed with an HMAC over the function
name, an RFC3339 timestamp, and the canonically serialized arguments; the
service rejects a bad HMAC or a stale timestamp. The API being reachable only
over the ZPRnet is not treated as sufficient — the connection's owner is not
assumed to be the caller. The implemented `zpr-attr/1` attribute-service API
deliberately departs from this: bearer token over pinned TLS, no HMAC — see
ATTRIBUTE_SERVICE.md, "Departure from RFC-13.1", for the reasoning. No
implemented trusted-service API uses the HMAC.

### Silent re-authentication: what replaces the nonce

An OIDC user authentication is renewed in the background so a human logs in
once per session ceiling rather than once per renewal cadence
(`docs/OIDC.md`, *Credential lifetimes and re-authentication*). Renewal needs
a documented relaxation, because **the connect path's nonce check cannot
apply to it**. OIDC Core §12.2 says an `id_token` returned from a refresh
grant

> SHOULD NOT have a `nonce` Claim, even when the ID Token issued at the time
> of the original authentication contained `nonce`; however, if it is
> present, its value MUST be the same as in the ID Token issued at the time
> of the original authentication

— so the claim is *absent or original, never fresh*. Google omits it. Either
way there is no new authorization request and therefore no new nonce to bind,
so a comparison against a freshly issued challenge cannot succeed. A check
that cannot pass is not a control; pretending otherwise would mean either a
permanently failing renewal or a nonce comparison quietly reduced to a no-op.
Both branches must be accepted: the visa service's reauth path performs no
nonce check at all rather than requiring the claim's presence, which is what
keeps a spec-preferred provider working.

So the visa service's `reauthorize` entry point binds the credential to the
**live session** instead. All of these must hold, and each is a rejection:

| Bound to | Why it is the right binding |
|---|---|
| the same `sub` as the admitted actor | the renewal may not change who the actor is |
| a strictly **increasing** `iat` | replaying a captured renewal token is refused; `iat` is the only monotonic per-credential claim |
| an **unchanged** `auth_time` | this is what makes the session ceiling enforceable: a different login is a different session and must reconnect, not renew |
| a `zprAddr` that is a **live actor on the calling node** | the renewal is for an endpoint already docked here, not an address a caller names |
| the **same trusted service** that admitted the actor | one provider cannot renew another's session |
| everything else — signature, `iss`, `aud`, `exp`, `kid`, `alg`, `hd`, `email_verified` | unchanged from the connect path |

**Scope.** The relaxation applies to renewals on `reauthorize` and to nothing
else. A Zode's own login on `reauthorize` is not a renewal and keeps a nonce
check, against a visa-service nonce (*A Zode's own login* below). The
connect path is untouched, and the two paths deliberately do not share a
validation function taking a "skip the nonce" boolean — the nonce expectation
is an enum, so the connect arm cannot be constructed with checking off by
accident.

**The same caller binding scopes `notifyDisconnect` (zipline#182).** A live
node's disconnect notice is accepted only for itself, an adapter docked to
it, or an AAA actor whose registered docking node is the caller; any other
target — another node, an adapter docked elsewhere, an unknown address — is
refused with `invalidOperation`, logged with the caller CN and target
address, and leaves all state unchanged. Without this, one subverted node
could disconnect any actor or node in the ZPRnet, breaking the Case 2
containment ("a compromised component can deny only the services it
provides"). The adapter and AAA arms are the visa service's and stay; since
zl-zipline#234 no adapter docks on a Zode.

**The SS (bootstrap-signature) arm.** `reauthorize` also accepts a
self-signed blob, so a device authority is re-proved the same way install-driven
re-authentication demands (zipline#120). One `reauthorize` carries at most one
blob per namespace. For an adapter the namespace set must equal the live
actor's credential-backed authorities exactly — an actor that authenticated as
RSA+OIDC re-proves both or fails. A node renewing its **own** actor may also
change its `user` namespace (see *A Zode's own login* below); the `device`
blob is mandatory either way and the `device` namespace can never be gained or
dropped. Any other set mismatch is a `paramError`. The SS arm requires all of: the target is a live actor admitted
through the calling node; the actor holds a bootstrap `device.zpr.authority`;
the blob's CN equals its authenticated CN; the signature verifies against the
**pinned new snapshot's** bootstrap key; and the blob's timestamp is within
the maximum clock skew (180 s). There is no monotonic-timestamp rule:
freshness comes from the node-minted, HMAC'd challenge (at most 120 s old),
and only the docking node could replay — a compromised docking node is
already Case 2.

**A Zode's own login: the nonce comes from the visa service.** On a Zode the
machine's actor is the node's own actor, and a user login adds the `user`
namespace to it through `reauthorize` (logout drops what the login added;
device-keyed enrichment may restore an equivalent user namespace, below). The connect path
binds an OIDC token to a nonce derived from the docking node's link challenge;
that protects against a replayed `id_token` only because the docking node is a
separate party. A Zode is its own docking node, so a node-minted nonce would
let a subverted Zode log in as anyone whose `id_token` (and nonce) it holds,
until the token expires. So a login must carry a nonce the visa service
issued through `getLoginNonce`:

| Bound to | Why |
|---|---|
| the calling node's actor address | a nonce issued to one node never serves another |
| its VS-API session generation (`zpr.session`) | a re-authenticated node starts with no usable nonces |
| one use, taken as soon as the request is classified as a login — before its own binding and expiry checks, the device proof and the token — and spent once the login reaches a verdict or is handed to the journal; handed back only if the call is cancelled before either | a login that fails on any of them cannot be retried with it; a login whose call timed out can (the caller learned no verdict, so the hand-back is no oracle) |
| a short lifetime (300 s) and at most 4 outstanding per node session | bounds what the visa service holds; `quotaExceeded` past it |

Only the namespace-set check runs before the nonce is taken; a request with
the wrong blob set leaves it unspent. After the nonce, the device proof and
the token are checked, the token exactly as on the connect path. Only the
node renewing its own actor may gain or drop the namespace; an adapter keeps
the exact set. A device-only
self-renewal drops any user authority the actor holds, including one whose
OIDC provider policy no longer declares, and a node's reauthorizations of its
own actor are serialized, so two concurrent logins cannot both succeed; a
node's re-authentication persists its new `zpr.session` under the same lock,
and a self-renewal is refused if that session changed while it was in flight.
A logout clears the previous login's state: every `user.*` attribute —
whatever store vended it — and the login's session anchors, which live on
the actor with its claims. The policy re-run
then re-enriches the actor from its device identity, which can legitimately
restore `user.*` attributes (and a trusted-service-derived user authority)
that a store vends for that device. Every login and logout re-checks all live
visas against the resulting actor, so a visa is revoked when it no longer
passes policy — in particular one that needed the logged-out user's
attributes. What remains: a subverted Zode can still use a login of its own
user, as any endpoint can.

**Who may log in or out on a Zode.** Anyone who can open ph's control
channel: the socket owner or the `control_group` on Linux and macOS, the
owner, Administrators or the `control_group` on Windows (the named pipe's
DACL). There is one logged-in user per Zode, so any such local user logs in
or out for the whole machine. ph keeps no tokens: the refresh token stays in
the `ph-cli auth-agent` process, and ph holds only the issuer, the login
nonce and the expiry, and logs neither tokens nor nonces.
([zl-zipline#233](https://github.com/org-zpr/zl-zipline/issues/233))

**A replaced session drops the login.** Every node authentication (a VS-API
reconnect, a visa-service restart, a rejoin, a K2 re-authentication) builds
a new, device-only actor, and only `open` keeps the stored one, which ph does
not use. The login cannot come back silently: a login needs a fresh
visa-service nonce in the token, and a refresh-grant `id_token` carries none.
So ph marks the login logged out (`SessionReplaced`) and asks a resident
`auth-agent` for a new interactive login. A policy install's
`requestAuthentication` for a logged-in Zode is answered with a renewal,
which re-runs authorization under the new policy and keeps the user; it
falls back to K2, which drops the user, only when no renewal can be had. When
nothing renews a login, ph logs the user out itself at the expiry: the visa
service has no expiry sweep for a node's own actor.

**Live visas are re-checked when an actor loses attributes.** Every node
authentication that replaces a stored actor holding attributes the new one
lacks (so every session replacement of a logged-in Zode), and every renewal
that keeps the login but lost an attribute value (a claim missing from the
renewed token, a trusted-service attribute missing at re-enrichment),
judges every live visa of the actor against the actor it writes, as an
explicit logout and the expiry logout do, and revokes in the same commit
those the new actor no longer allows. So visas granted on the dropped
attributes are revoked instead of living until they expire. The revocation
is as durable as the write that causes it: each such write is an operation
on the visa service's control journal, committed in one transaction with
its revoke records, so a cancelled RPC or a visa-service crash cannot
separate the two, and VSS delivery then brings the revocation to the nodes
(docs/VS_CONTROL_JOURNAL.md). The check ignores the attributes the visa
service stamps itself (`zpr.*`, which change on every authentication) and
ignores gains: a renewal that only gained a claim is not re-checked, so a
`never allow` on a newly gained claim waits for the next policy or
attribute event. A write that removes an actor (a Reset's teardown, any
disconnect) revokes every visa of the removed actor in its commit, except
its bootstrap visas, which are judged by the relay's peering and expire
quickly. A grant that read state before such a write and stores its visa
after the write's plan is caught by its commit check: the request's
reading of the journal's in-progress mark shows that an operation covering
the visa's actors overlapped it, so the visa is revoked and the request
refused (the node re-requests)
([zl-zipline#248](https://github.com/org-zpr/zl-zipline/issues/248)). Until
the control journal (org-zpr/zl-zipline#354) this was a durable revocation
obligation and a reconciler sweep ([zl-zipline#289](https://github.com/org-zpr/zl-zipline/issues/289),
[zl-zipline#290](https://github.com/org-zpr/zl-zipline/issues/290)). Unit
tests: `test_session_replacement_revokes_user_visas_on_reconnect`,
`..._on_reset`, `test_renewal_with_fewer_claims_revokes_visas`,
`test_logout_cancelled_after_the_write_is_still_revoked`, the
`journal/reauthorize.rs` tests and the `attributes_dropped` tests in
`visaservice/`. End to end, `zode-login-test.sh` scenario 3
sees a logout revoke the user flow's visa, and scenario 6 runs the session
replacement path (a visa-service restart)
([zl-zipline#265](https://github.com/org-zpr/zl-zipline/issues/265)).

**What this hands to an attacker, and why it is not a new threat.** The
binding is enforced by the visa service against its own session record, and
the only party that can present a renewal is one that can both mint a
refresh-grant `id_token` for that `sub` and speak as the actor's docking
node. A **compromised node** can therefore keep one of its own already-docked
actors authenticated for as long as the ceiling allows. That is Case 2, and it
adds nothing: a compromised node already forwards that actor's traffic, and
the node is the party that relays every connect and renewal in the first
place. It cannot extend past `auth_time + max_auth_age_seconds`, cannot renew
an actor docked elsewhere, cannot change the actor's `sub` or its attributes,
and cannot replay a token twice. The cryptographically stronger alternative —
a user-held keypair bound to `sub` at first login — is recorded as deferred in
`docs/OIDC.md` (*Deferred*) and is the thing to revisit if this relaxation
fails a later review.

**Running as root: the mitigation holds, conditionally.** The refresh token
that makes renewal possible is held in memory by `ph-cli auth-agent` for the
life of that process — never on disk, never logged, never returned over the
RPC. `docs/OIDC.md` argues this is acceptable partly because the token "lives
in the *user's* session rather than the root daemon". Whether that holds
depends only on how `ph` was started, because the control socket is handed
off after bind (`adapter/ph/src/sys/posix/socket_access.rs`,
`adapter/admin-api/src/socket_owner.rs`):

- `ph` started via `sudo`/`pkexec`: the socket is chowned to the invoking
  user at `/var/run/zpr/<uid>/control.sock` (mode 0600), `ph-cli auth-agent`
  runs unprivileged, and the refresh token lives in a process owned by the
  invoking user's uid. **The mitigation holds.**
- `ph` started by systemd with a `control_group` configured and present on
  the host: the shared socket is in that group (mode 0660), group members
  run `ph-cli` unprivileged, and the token lives under the member's uid.
  **The mitigation holds.** (On Windows the same setting adds the group to
  the control pipe's DACL, with the same effect for a service-run `ph`.)
- Residual case — no recorded owner and no usable `control_group` (none
  configured, or configured but absent; since zipline#154 there is no
  implicit `zpr` group), under systemd or a direct
  root login on an unpackaged host: the socket stays root-only, `ph-cli`
  runs under `sudo`, and the refresh token sits in a root-owned process for
  hours. The marginal risk is small — root already owns the tun device and
  could harvest an `id_token` at any interactive login, so what is added is
  persistence, not access — but it is recorded here rather than inherited,
  and deployments that will not accept persistence leave
  `allow_offline_access = false`.

---

## Threat model

From internal RFC-9, loosely following STRIDE. The stated assumption is strong:
**the adversary has unlimited ability to modify and control the software on the
endpoint they have access to**, whether obtained legitimately, by compromising
a device or agent, or by compromising the identity management system.

### Case 1 — a bad actor with network access

An authorized-but-compromised endpoint; no ZPRnet component compromised; not an
administrator.

| Threat | What ZPR provides |
|---|---|
| Spoofing | Source and destination of every packet are authenticated. |
| Tampering | Communication between endpoints cannot be modified without detection. All unexpected communication is disallowed. |
| Repudiation | The source of all communication is authenticated. The source of every configuration change is authenticated and recorded. |
| Information disclosure | ZPR headers are encrypted across links; payloads associated with a permission are encrypted across links and within forwarders when policy specifies. The only information exposed about policies, devices, and connectivity is what can be inferred from allowed communication, from the failure of attempted communication, or what policy explicitly exposes. Caps on allowances limit exfiltration. |
| Denial of service | Endpoints can use network services only within quantitative limits set by policy. Internal services are protected because communication with them is capped the same way. ZPR is immune to traffic injection on links; where links are virtual, an attack on the substrate can only degrade the virtual link. Policy assertions can require minimum topological redundancy. |
| Elevation of privilege | Privileges are limited by network-enforced policy. Compromising a single device cannot elevate privilege. Global limits — total exfiltrated data, connection counts — are enforceable. |

The worked example: a web server bridging the public Internet and a ZPRnet is
fully compromised from the Internet side. On the ZPRnet the attacker can send
packets only to the addresses and ports policy allows that web service, within
policy's resource limits. They **cannot**:

- send packets claiming a different or unused ZPR address — detected at the dock;
- port-scan or probe for unknown systems — blocked at the dock;
- discover ZPRnet configuration beyond the addresses they may already talk to;
- discover policy, except by inference from what is and is not allowed;
- participate in a DoS beyond policy-compliant traffic within its limits.

If an endpoint becomes untrusted, an administrator can revoke all its active
visas and cut off its communication immediately.

### Case 2 — a bad actor who also compromises a component

ZPR assumes conventional protections (supply chain, physical security, trusted
platforms, cryptographic protection against reprogramming) are **not
infallible**. Docks get the most attention: they are the most exposed, because
their function requires accepting connections from non-ZPR networks.

The design goal shifts from prevention to **containment, detection, and
traceability**:

| Threat | Limit |
|---|---|
| Spoofing | Misattribution is confined to endpoints sharing the compromised dock. |
| Tampering | Confined to communication passing through the compromised dock. |
| Repudiation | Anonymity is limited to what spoofing achieves. |
| Information disclosure | Disclosure is limited to what an endpoint discloses to that dock; a component learns policy only for the specific communications active through it. |
| Denial of service | A compromised component can deny only the services it provides; the network has other means of providing them. |
| Elevation of privilege | Because all administration happens through the network, ZPR resists privilege elevation via physical access. |

The worked example: total control of a forwarding node, with all its state. The
attacker can drop, copy, spoof, or modify traffic through that node until
detected, and can measure its traffic statistics. They **cannot**:

- read the contents of the packets they forward;
- see the IP source or destination — the forwarder holds only the fragment of
  visa state needed to forward, insufficient to recover addresses;
- exfiltrate by sending packets to themselves through the network;
- forge packets under another endpoint's permissions — the next node or the
  egress dock detects and blocks them;
- probe for other systems or ports — the connected nodes block it;
- discover ZPRnet configuration beyond the nodes they directly connect to;
- discover policy beyond the specific flows passing through them;
- mount a DoS beyond duplicating policy-compliant packets within the flows'
  limits, which is detected and reported as anomalous.

### Case 3 — a malicious administrator

Administrator status is just an attribute, and only administrators may change
policy and configuration. Because administration happens *through the network*,
ZPR can defend against rogue administrators in ways conventional networks
cannot.

The structural answer is **k-of-n concurrence**: policy can require that
consequential configuration changes — including policy changes — be
authenticated by several administrators. The RFC's example requires every
packet reaching the visa service's policy-changing ports to be authenticated by
three different administrators, on specific authorized equipment, in three
different protected locations.

Since the concurrence requirement is itself network policy, the network
protects itself from single-administrator error or malice. **A k-of-n policy
reduces Case 3 to Case 1 or 2.**

Administrators remain the likeliest route to component compromise, because they
have physical access. ZPR components are therefore designed not to be
reconfigurable through physical access.

---

## Packet-level protection

### Adapter-to-adapter (A2A) integrity

Endpoint packets are protected end to end by an integrity check — the Message
Integrity Check Value (MICV) — computed by the ingress adapter over the
**entire IP packet before compression**, so the original addresses and ports
are covered.

The key material is generated and distributed **by the visa service as part of
installing the visa**, reaching the adapters through their docks. The egress
adapter looks up the security association, decompresses, recomputes, and
compares.

The critical property: **docks and intermediate forwarders never hold the A2A
key material.** They cannot check the MICV and cannot generate one — which is
precisely what stops a compromised dock or forwarder from injecting undetectable
endpoint-to-endpoint data.

A failed A2A lookup or a bad MICV means the packet is silently discarded and
the event reported as a potential security issue. Silent discard is
deliberate — an error response would itself be an information leak.

Where the protection is unnecessary, such as a physically protected network, a
zero-length MICV and no encryption are permitted to save computation.

### Link security and security associations

A security association fixes the session key for encrypting the ZDP header, the
session key for its MICV, the algorithms, the MICV size, which of its bits ride
in the header, and the block size. SAs come from the key management protocol or
are set directly by the admin service.

Multiple SAs may be active at once, and a transmitter should choose randomly
among them. An SA being retired goes inactive: it may not be used to send, but
receivers must still process packets under it so in-flight traffic can drain.

### Replay

All ZPR packets carry per-SA sequence numbers for replay protection. They must
be wide enough never to roll over within the SA's lifetime — 64 bits
recommended — and a near-wrap forces a new SA with new keys and a reset
counter. Only the low-order bits ride in the header (16 in the baseline
configuration), but **the whole sequence number is covered by the MICV**. The
receiver must reject a repeated sequence number, typically with a sliding
window as in RFC 4303.

---

## What ZPR does not defend against

Stated plainly in internal RFC-9: not every security property a ZPR deployment
depends on is enforced by the network. These remain external:

- **Identity management and authentication systems.** ZPR depends on them and
  is not part of them. It can help maintain their integrity when they are
  reachable through the ZPRnet, but it cannot ensure it.
- **Credential lifecycle** — issuing, validating, distributing, revoking, and
  controlling access to credentials, and informing administrators of changes.
- **Supply chain integrity** for hardware and for the software and firmware
  initially loaded onto it.
- **Control of the startup channel.**
- **Trust evaluation.** A deployment may use an external service to compute
  something like a trust score; how it does so is external policy.
- **Integrity of administrator tooling** and of the external databases policy
  references.
- **Configuration management discipline** — for instance, how much testing a
  new configuration gets before activation. ZPR supports testing a
  configuration before it goes live; requiring it is external policy.

Internal RFC-9 is explicit that it states goals rather than delivering a
comprehensive threat analysis, and that a full analysis must account for all of
the above.

---

## Design decisions

The Zodes entries below carry the decisions of a master plan retired once
shipped: `git show 0686fd8:docs/plans/2026-11-11-zodes.md` in
org-zpr/zipline, umbrella
[zl-zipline#216](https://github.com/org-zpr/zl-zipline/issues/216).

**Non-transit has two halves, and the node's half is defence in depth.** A
machine whose owner is not trusted with other people's traffic must not relay
it: payloads are protected only link by link today (A2A confidentiality is not
implemented, below), so a relay can read what it forwards. The primary check
belongs in the visa service: path computation must never route through a node
that policy does not list as transit-capable (`Policy.transitNodes`). That check
is built ([zipline#255](https://github.com/org-zpr/zl-zipline/issues/255),
*Implementation status*, below), and it fails closed: an unset or empty list
means no node may carry other nodes' traffic. The node's check is its `forwarding`
setting (`[node] forwarding`, `ph zode --forwarding`, default off). With it off,
the node refuses every `forwardOnly` visa. The setting cannot be the only
guard, because a subverted node can turn it on; that is why the visa-service
half is required. ([zipline#219](https://github.com/org-zpr/zl-zipline/issues/219))

**Zode links are mutually authenticated, and the peer's name must come from the
topology.** Both ends of a Zode-to-Zode link require the peer to present a
certificate signed by the network's CA, inside its validity window, whose key is
the peer's Noise static key; a certificate-less peer, another CA's certificate,
an expired or not-yet-valid certificate, or a key mismatch aborts the
handshake. A Zode without a CA certificate starts no Zode links at all rather
than linking unverified. A CA signature only proves "some registered Zode of
this network", so the CN is checked too, when keying finishes and before
Hello, and the check depends on the direction. The answering end keeps an
inbound link only if the CN equals a `Link.peerCn` in the topology the visa
service last pushed and that peer owns the link, that is dials it (ZODE_LINKS.md rule
1; the visa service decides which end, by `Link.reverseDial`); a relay owns no
link, so it
accepts any peer in its topology. The dialing end keeps a link only if the CN
is the one it dialed for: the peer's `peerCn`, or for the initial link the
relay CN in its own config. A `Link` with an empty `peerCn` is rejected. Every
topology update closes the links whose peer left it, except the Zode's
configured initial link, which its config, not the topology, authorizes. That
is what makes deleting a Zode effective without a revocation list: its
still-valid certificate names a peer no topology lists, so no relay or peer
accepts it. Deleting a relay takes reconfiguring the Zodes that name it as
their initial link.
([zipline#220](https://github.com/org-zpr/zl-zipline/issues/220),
[#250](https://github.com/org-zpr/zl-zipline/issues/250); see
[ZODE_LINKS.md](ZODE_LINKS.md) rules 3 and 12)

**ZIPLINE issues each Zode's link certificate at registration, from a
per-customer CA whose key no container can read.** Each ZIPLINE network has
its own RSA CA, and a network belongs to one customer, so the CA is that
customer's trust root. The ZIPLINE web server keeps the CA's private key at
`${ZIPLINE_DATA_DIR}/ca/<networkId>/ca.key` (directory 0700, file 0600). It is
deliberately not in the network's data directory, which is bind-mounted into
the network's root containers: a compromised relay or visa service holding the
key could mint a certificate for any CN. The key never appears in a log, an
error or an API response.

- **The request.** `zipline register` generates the Zode's X25519 link key on
  the device and sends only the public half. The register request is signed
  (RSA-SHA256, PKCS#1 v1.5) with the registration key, the RSA key the Zode
  later authenticates to the visa service with, over
  `zipline-register\n<hostname>\n<os>\n<pubkey>\n<linkPubkey>`.
- **The certificate.** When the user confirms the registration, the server
  signs a certificate with CN = the Zode's name (`zode-` plus six base-36
  characters), the link key as its SPKI, and keyUsage keyAgreement. It is
  valid until the CA itself expires, at most ten years, and v1 has no renewal.
  Deleting a Zode is made effective by the CN-in-topology rule above, not by
  expiry or a revocation list.
- **What the signature proves.** It binds the link key to the registration
  key, so nothing on the path can swap in a link key of its own. It does not
  prove that the device holds the X25519 private key, because X25519 cannot
  sign. That is acceptable: a certificate for a key you don't hold cannot
  complete a Noise handshake, so it authenticates nobody.
- **No fallback.** A request without the link key or the signature is
  refused. Every network has a stored CA key: one provisioned before the
  change got one at the Zodes flag day
  ([org-zpr/zipline#254](https://github.com/org-zpr/zipline/issues/254)), so a
  missing key at registration is a server fault (a logged 500), not a client
  error.

Rejected: a one-year certificate with renewal (renewal code on both sides,
where deleting the Zode already handles a leaked key); the server generating
the link key (it would then hold every Zode's private key); keeping the CA key
in the database, encrypted with a server secret (key management for a key
that re-provisioning replaces anyway).
([org-zpr/zipline#251](https://github.com/org-zpr/zipline/issues/251), operator
decisions of 2026-11-13; the 2026-11-13 entries in zipline's
`docs/decisions/adapters.md`)

**On ZIPLINE an endpoint is a node, and the node role gives it nothing an
adapter didn't have** (`git show 0686fd8:docs/plans/2026-11-11-zodes.md` in org-zpr/zipline, §7 check 4). Every ZIPLINE machine
authenticates as a node, so it matches its own node join policy. An adapter
matches every join policy except the ones flagged node.
`Policy::join_services_for_role` gives a node all of them, and only while it
still matches its node join policy. So what a Zode gains over an adapter with
the same CN and tags is exactly what its node join policy grants (compiler
`set_connects` and `add_node`):
- `/zpr/<cn>`, a placeholder service on TCP port 1. No communication policy
  grants it, and no ZPL statement can name it.
- `zpr/<cn>/vss`, the node's visa support service. The compiler's only rule for
  it is the built-in "allow visa service to access node visa support", so only
  the visa service reaches it.

The node join policy also pins the CN to the node's `zpr_address`, so the visa
service refuses a Zode that asks for another address. The compiler flags every
node join policy `vsdock` (its TODO "Not all nodes are VS docks"), but the visa
service only parses that flag and never acts on it. A ZIPLINE compile test pins
all of this against the compiled policy with zpdump. The node role also enables
things that aren't services: node authentication, a self-renewing `reauthorize`
(zl-zipline#232) and a router vertex (never transit unless listed). It also
enabled adapter docking until zl-zipline#234; no Zode accepts a dock now.
([org-zpr/zipline#253](https://github.com/org-zpr/zipline/issues/253))

**A direct link is proposed only between Zodes that an `allow` rule selects.**
ZIPLINE derives each direct link from the selectors of an `allow` rule
(ROUTING.md, "Implementation status"). A link carries nothing without a visa,
so one link too many grants no access. What a link does disclose is each end's
substrate address to the other (`Link.peer`). Deriving links from `allow`
selectors limits that disclosure to the pairs those selectors name. It is not
limited to pairs that may actually talk: `never` rules are ignored, so a pair
that an `allow` rule selects learns each other's address even when a `never`
rule denies all of its traffic. Meshing every endpoint was rejected because
every endpoint would then learn every other's address.
([org-zpr/zipline#253](https://github.com/org-zpr/zipline/issues/253))

**A joining node's bootstrap visas are requested on demand, and only by the
relay.** Bootstrap visas let a node that has no actor yet reach VSAPI, so
whoever carries them relays that node's traffic. `requestBootstrapVisas` is
the trust boundary for them (ZODE_LINKS.md J2–J4, VISA_SERVICE.md "Bootstrap
visas, on demand"):

- **Who may ask.** Only the node the visa service docks on (the relay), over
  its own live VS-API session. Any other caller is refused with
  `invalidOperation` before its `peerCn` is even decoded, so it learns nothing
  about which CNs exist.
- **For whom.** Only a peer the relay's topology names by `peerCn`, which the
  relay takes from the joiner's verified link certificate. The joiner's ZPR
  address comes from that topology, never from anything the joiner claims.
  Anything else is `notFound`.
- **For what.** Only the joiner's VS-API flow, both directions, for 5 minutes,
  with no session keys. The peering declared in policy is the authorization;
  policy evaluation cannot answer for a node with no actor.

Every other neighbour of an unconnected node gets the link and no bootstrap
visas, so the visa service's half of the join path cannot turn an endpoint into
a transit node. The node's half is built too: the joiner accepts a hand-off
only on its initial link, from the relay CN in its own config, after Hello
(never inside it), with no VS-API session yet, and only exactly its own two
VS-API visas, unexpired (ZDP.md, "Bootstrap Visas"). A relay that lies can
then affect only the joiner's VS-API flow, which it carries anyway. Each
request is a join: it revokes every visa between the joiner and the visa
service, and ends any session the visa service still holds for the joiner.
([#221](https://github.com/org-zpr/zl-zipline/issues/221),
[#252](https://github.com/org-zpr/zl-zipline/issues/252))

**Control traffic between a node and the visa service carries no A2A keys; it
relies on TLS, and that TLS does not authenticate either end.** A node's
core visas (its VS-API pair and the visa service's VSS visa to it, with their
renewals) are minted with an empty `KeySet`, like the bootstrap visas they
supersede (operator decision, 2026-11-13). The bootstrap visas cannot carry keys, because the
joiner has not authenticated, and a Zode refuses to rebind a live stream onto
a visa whose keys differ, so keys on the core visas would stop the supersede
and force a rejoin every 5 minutes. The traffic on those flows is the VS-API
and VSS connections, which are TLS. **That TLS authenticates neither end
today:** the client side of each (the node for VS-API, the visa service for
VSS) accepts any server certificate (`NoVerification`) and presents none. So
it gives confidentiality against a passive observer only. The node proves
its identity to the visa service at the application layer (`authenticate`,
an RSA challenge), but nothing proves the visa service's identity to the
node, or the node's to the visa service on VSS, beyond the ZPR path itself:
Noise-keyed Zode links with CA-checked CNs, and visas the visa service
issued. A node's VSS listener accepts a connection only from `vs.zpr`
(`VISA_SERVICE_ADDR`) and closes any other before the TLS handshake, because
a connection from the node's own host is not visa-enforced. This holds on the
relay too: the visa service's VSS dial binds `vs.zpr` (#228, below). A failed
TLS handshake is logged and the listener keeps accepting
(`core/libnode2/src/vss.rs`, `serve_vss`).
Of the visa service's own VSS connections, the node hears only the worker of
the newest registration in its VS-API session (`docs/VS_CONTROL_JOURNAL.md`,
"The node fences VSS calls by registration"). That orders the visa service's
workers; it is not a credential, since anything that can connect from
`vs.zpr` can name any registration.
Rejected: letting the rebind cross a key change for node-to-VS flows only (a
special case in J11's guard).
([#252](https://github.com/org-zpr/zl-zipline/issues/252))

**Not authenticating either end of the control TLS is a decision, and it holds
while the visa service runs on the relay and the relay is the only transit
node** (`transit = true`). Then every node's path to the visa service crosses
only the relay, which is the visa service's trusted base (below). A second
transit node, or the visa service on a host of its own, would put another
host on that path, and either reopens this decision. The candidate then needs
almost no new provisioning: the visa service verifies a node's VSS
certificate against the registration key it already holds for that node, and
the node verifies a visa service certificate signed by the per-network CA
(ZIPLINE registration,
[org-zpr/zipline#251](https://github.com/org-zpr/zipline/issues/251), operator
decision, 2026-11-13) against the CA certificate it already has. Rejected: binding the TLS
to the Noise link identity, which is per hop and so authenticates only the
first link. ([#259](https://github.com/org-zpr/zl-zipline/issues/259),
[#335](https://github.com/org-zpr/zl-zipline/issues/335))

**On the relay host, traffic between the relay and the visa service is not
visa-enforced.** The relay hosts the visa service on its own TUN, so `vs.zpr`
is a local address of the relay, and the kernel carries the relay's VS-API
session and the visa service's VSS session to the relay over `lo`. Neither
reaches `ph`, so no visa covers them. The relay host is the visa service's
trusted base: whoever controls it controls the visa service anyway. Traffic
between `vs.zpr` and every other Zode still crosses the relay's local actor and
needs visas. With two addresses on one interface, the kernel may source a
connection from the wrong one, and the wrong source has no visa (or is refused
by the visa service). So every client on the relay host that talks to the
ZPRnet binds its source: the relay's VS-API connection binds the node's own
address, and the visa service's VSS and proxied JWKS connections bind
`vs_addr`. A new client there must bind too. There is no `preferred_lft`
handling. ([zl-zipline#229](https://github.com/org-zpr/zl-zipline/issues/229),
[#228](https://github.com/org-zpr/zl-zipline/issues/228),
[#240](https://github.com/org-zpr/zl-zipline/issues/240); ZODE_LINKS.md, "The
relay hosts the visa service (#229)")

**A visa is enforced until its expiry on every packet, not only when a flow
starts.** The visa service bounds a user flow's visas by the login's expiry
and forgets a visa when it expires, so it never revokes an expired one: the
Zodes must stop it themselves. Each forwarding entry carries the bound
visa's expiry and the fast path checks it per packet, so access ends at the
visa's expiry on flows that were already open too, which the login's
expiry bounds from above. A packet is dropped once the fast-path worker's
clock sample reaches the expiry: the clock is read once per wakeup, so a
batch that began just before the expiry still passes. The clock is the
visa service's as the Zode estimates it, never behind it and at most one
VS-API ping round trip ahead, so a skewed Zode clock no longer moves the
cutoff ([#281](https://github.com/org-zpr/zl-zipline/issues/281)) (operator decision, 2026-11-19;
[#274](https://github.com/org-zpr/zl-zipline/issues/274)). The sweep that
frees expired visas reclaims memory and enforces nothing. Rationale and the
rejected options: ZODE_LINKS.md, "Design decisions".

**The receiving Zode enforces a visa's role.** A TCP or UDP visa is for
requests, from a client to a service, or for replies, from the service to the
client. A reply visa leaves the client's port open, because one visa serves all
of a client's connections to the service. The Zode that delivers a packet
limits it to replies (operator decision, 2026-12-24;
[org-zpr/zl-zipline#384](https://github.com/org-zpr/zl-zipline/issues/384)). On
a stream that is not marked as a request stream:

- a TCP packet that opens a connection (SYN set, ACK not set) is dropped;
- a UDP packet is delivered only if this Zode has a live stream of its own, bound
  under a request visa, for exactly the reverse flow: the same two addresses
  and the same two ports.

*Why there.* The receiving Zode runs on the machine being protected, so the
check holds whatever the sending Zode does, and a Zode has it as soon as it is
upgraded, whatever version its peers run. The visa service refuses a reply visa
for a TCP opening too, and an honest sending Zode never uses one for it. Those
two give a clean, logged denial and save useless visas. They are not the
protection, because they rely on what the sending node reports.

*Fail closed.* A stream counts as a request stream only if its visa says so. A
TCP or UDP visa with no role gets the reply checks; the visa service issues
none. ICMP visas have no role and name the exact type and code, so these checks
do not apply to them.

*Rejected:*

- Visas with both ports exact: two visa requests for every connection, and no
  new connection while the visa service is down.
- Refusing replies only to known service ports: the other ports stay open.
- Connection tracking for TCP: its timeouts would break idle connections. The
  TCP check keeps no state.

*Accepted limits:*

- A TCP packet that is not an opening is delivered with no matching connection.
  The client's operating system rejects it.
- A UDP port that sent a request stays reachable from that service, at that
  service's port, until the request's stream goes: at the latest when its visa
  expires, at most 24 hours.
- A server that keeps sending UDP to a client that has gone silent is no longer
  heard once the client's request visa ends, until the client sends again.
- UDP only: a sending Zode keeps the stream it first bound for an exact
  five-tuple. If that is a reply stream, a later request with the same addresses
  and ports in the same direction (NTP from port 123 to port 123, for example)
  goes out on it. The request is dropped once the peer's own request stream has
  ended, until the reply stream ends too. The flow is also bound as a reply if
  the peer's earlier request was delivered but never answered.

A service that opens a connection to its client, or sends it UDP that it did not
ask for, needs a rule of its own ([ZPL.md](ZPL.md), "`allow` — permissions").
How a sending Zode picks a visa: ZODE_LINKS.md, "A new flow takes a request
visa first".

**The visa service mints a Zode's login nonce.** Every endpoint is a node, so
"a compromised docking node" now includes every laptop; a nonce the endpoint
mints itself cannot stop it replaying a stolen `id_token`. The operator chose
a visa-service nonce (`getLoginNonce`) over accepting that risk for v1. See
*A Zode's own login* above.
([zl-zipline#232](https://github.com/org-zpr/zl-zipline/issues/232))

**A Zode's substrate address comes from what the relay observes, never from
the Zode; policy is the only override.** Before
[#264](https://github.com/org-zpr/zl-zipline/issues/264) a Zode reported the
address its peers should dial, and nothing checked it, so a malicious Zode
could aim every peer it was proposed to at any host and port: a bounded dial
redirection, and a reflection vector. Now a Zode's `zpr.substrate_addr`
claim, an authenticated claim that policy can read, is policy's declared
address or the relay's observation of the Zode's initial link (ZODE_LINKS.md,
J2 and *Design decisions*):

- **The observation is self-proving.** It is the source of a link that
  completed keying with a verified CN. A spoofed source cannot complete the
  handshake, because the replies go to the spoofed address, so the address is
  one the CN holder itself sends from and receives at.
- **No party can aim another's traffic** (operator, hard requirement). A Zode
  sends to a substrate address only if it is its own configured initial link,
  a policy address, such an observation, or the source of an inbound packet
  it answers. The relay never dials; only a link's owner dials, and only to
  `Link.peer`; a keyed link never roams to a later packet's source; and an
  observed address counts only while its Zode is registered (has a stored
  node actor, zl-zipline#287), so once the visa service removes a vanished
  Zode's actor, its IP, perhaps reassigned by DHCP or CGNAT, is no longer
  proposed. Until then a topology built meanwhile may still carry it: up to
  the departure grace after a peer reports the link `down`, and, for a Zode
  that left while the visa service was down, until a later visa-service start
  culls it as last seen more than 4 h before. A dial
  that reaches the IP's new holder is refused by the dialer's CN check, so a
  peer is never linked to the wrong Zode (ZODE_LINKS.md, *Design decisions*,
  "An observation is known while its Zode is registered").
- **Policy is the only override**, for a NAT that does not keep a forwarded
  port for outbound traffic or a multi-homed server. A Zode-supplied address
  cross-checked against the observation was rejected (operator).
- **One exception: a LAN candidate, probed but not trusted** (ZBOLT v1.1,
  operator, 2026-12-08). Two Zodes behind one NAT may report a private LAN
  candidate each, which the visa service passes only to a peer observed at
  the same public IP. It is never a claim or an attribute, so policy cannot
  key on it, and it is never dialed on trust: a peer sends it only metered,
  authenticated ZBOLT probes, and the owner dials it only after an
  authenticated reply came from exactly that address (ZBOLT.md, "LAN
  candidates", H1-H5). Without a verified candidate such a pair links
  directly only if the NAT hairpins or policy declares their LAN
  addresses, and otherwise goes through the relay.
- **Deployment requirement: the relay must see each Zode at an address its
  peers can dial.** A Zode's own NAT is fine when its mapping accepts the
  peers' traffic. A source NAT or proxy in front of the relay that the peers
  cannot dial back through, Docker's userland proxy included, makes the relay
  observe every Zode at that box's address. Direct
  links then fail (each owner dials the NAT) and rule 13a sends the traffic
  through the relay: a loss of direct links, not of reachability or of any
  check. On the libvirt testbed, libvirt's masquerade of the VMs' traffic to
  the relay container's published port did this (org-zpr/zipline#289); the
  testbed fix is a `RETURN` rule in libvirt's `LIBVIRT_PRT` chain for
  VM-to-Docker-subnet traffic, after which the relay observed the VMs at their
  real addresses and the direct links formed (ZODE_LINKS.md, "On real
  machines"). A deployment with hand-written policy that cannot avoid the NAT
  gives its Zodes policy addresses; ZIPLINE 2.0.9's generated policy declares
  none, so there the NAT has to go.
- **Not needed any more:** the issue's mitigations 2-4 (rate-limiting address
  changes, a public-address check at the visa service, protecting rule 13a
  from re-reports) all defend against a Zode choosing its address. Mitigation
  1, the dialer's CN check (`check_keyed_peer`, `Refusal::WrongCn`), already
  existed.

**A departed Zode is removed on link evidence that a single peer cannot
forge.** The visa service removes a Zode other than the relay, with the
ordinary disconnect teardown (reason `Timeout`), once every link of it has
been down for `ZODE_DEPARTURE_GRACE` (10 s) in the same VS-API session
([#284](https://github.com/org-zpr/zl-zipline/issues/284); VISA_SERVICE.md,
"A departed Zode is removed after a grace (#284)"). A link counts as up only
while both of its ends report it up (ZODE_LINKS.md rule 14). So a subverted
peer can take down only its own links to a Zode. It can get the Zode removed
only if it is an end of every link the Zode has, and then it could cut the
Zode off anyway. That keeps Case 2 containment. A removal destroys nothing
the Zode cannot get back: the Zode rejoins on its own as `reset`, losing what
any node `authenticate` drops (a user login, and a managed address that has
no static grant). A graceful stop deregisters through the caller-scoped
`notifyDisconnect` above, for the caller only, so it adds no new authority.
Removal also releases a managed address, which may be handed to another
actor; DNS answers for the old holder end within the cache TTL (DNS.md).

**A revocation the visa service owes is not kept only in memory.** Every
write that can make live visas unacceptable, a disconnect and a policy
install included, writes their revoke records in the same transaction as
the write itself, so a write the store refuses leaves both undone and a
landed one both done, across a crash and a restart. The visa service's
control journal makes this so: one applier runs every such write as an
operation in one MULTI/EXEC. A store that refuses the transaction (out of
memory, read-only, the fence) refuses all of it, and the applier waits that
out. MULTI/EXEC does not undo the commands that ran when one inside it
fails, so a commit the store answers with an error may have landed in part:
the applier then applies nothing in memory and stops until a restart (docs/VS_CONTROL_JOURNAL.md, "A commit lands
whole or the applier stops"). A policy install is one operation, so a
policy whose write landed with its reply lost is in force with its
revocations, and a retry with the same identity gets its outcome. Until
the control journal (org-zpr/zl-zipline#354) this was a durable obligation
completed by a reconciler pass
([zl-zipline#289](https://github.com/org-zpr/zl-zipline/issues/289),
[zl-zipline#290](https://github.com/org-zpr/zl-zipline/issues/290)), with
gaps named in VISA_SERVICE.md that the journal closed.

**A visa the visa service revoked is never left in force by a race; the
visa service keeps the revoke record, the Zode keeps nothing.** A grant could
escape a revocation three ways: a revoke landing between the last check and
the reply; a request that judged state from before a revoking write and stored
its visa after that write's sweep listed the visas; and a VSS revoke reaching
the node before its grant, which the node acks as done because it does not hold
the visa. Each is closed in the visa service, with no protocol change
([zl-zipline#248](https://github.com/org-zpr/zl-zipline/issues/248), operator
decision, 2026-11-20): the copy is granted by one compare-and-swap before the reply is built
(a lost swap replies with an internal error and the node re-requests); a
request reads the control journal's in-progress mark before it reads any
state (the revocation generation before the journal) and, if an operation
that can invalidate its visa overlapped it, revokes its stored visa and refuses the request
rather than re-check it against state that may not show the change yet (the
visa is stored marked uncommitted and withheld until the check passes, and the
mark is persisted, so startup revokes a visa whose check a crash cut short);
and the ack
of a revoke sent within `GRANT_HORIZON` (30 s) of the copy's delivery, or of a
restart, is held and the revoke sent once more after it. Two limits stay
open: a refused visa whose commit write applied with its reply lost, and
whose refusal revoke also failed, is deliverable after a restart; and a batch
of revoke acks whose teardown writes take more than 30 s can lose a later
ID's second revoke (VISA_SERVICE.md, the #248 decision's "Not done").
Since the control journal (org-zpr/zl-zipline#354) the visa store's writes
are fenced on the visa service's instance lock, so a process that lost the
lock writes no visa state (docs/VS_CONTROL_JOURNAL.md, "The takeover window
is closed").
The last step rests on a **node contract**: a node discards a VS-API reply that
arrives after its RPC timeout, and that timeout stays under `GRANT_HORIZON`
(core's `DEFAULT_RPC_TIMEOUT` is 10 s; the bootstrap request's 5 s). A node
that kept waiting longer could install a grant after the visa service gave up
on revoking it. See VISA_SERVICE.md, "A grant is atomic against revocation;
the visa service keeps the revoke record (#248)".

**A Zode answers a handshake only after a return-address check, and caps
half-open handshakes per source**
([zl-zipline#291](https://github.com/org-zpr/zl-zipline/issues/291),
[zl-zipline#286](https://github.com/org-zpr/zl-zipline/issues/286); the
mechanism is in ZDP.md, "Keying").

- **The check, always on.** An answerer keeps no state and does no
  Diffie-Hellman for a first handshake message until its source shows that
  it receives at its address, as IKEv2's COOKIE (RFC 7296 §2.6), DTLS's
  HelloVerifyRequest and QUIC's Retry do. The check is a keyed MAC over the
  source address and port, the receiving interface and the dialer's
  ephemeral key, under a secret that rotates every 120 s, so the answerer
  stores nothing per source. It runs on every answerer, relay and Zodes
  alike, on every link setup including the initial link: one extra round
  trip inside the unchanged 2-second keying timeout, so a path with a
  round-trip time above about 1 s depends on the owner's redial, and no load
  trigger whose two modes would both need testing. The check reply is no
  larger than the message that caused it, and the certificate goes only to a
  checked source. A dialer reads the answerer's reply only after it has sent
  a checked first message, so a Zode without the check links in neither
  direction: legacy behaviour is rejected, not tolerated.
- **The per-source cap.** After the check an answerer keeps at most 4 Zode
  links keying per source, so one host cannot hold the peer table's slots
  through many ports. A source is an IPv4 address or an IPv6 /64, because one
  host can hold a whole /64; the port is ignored. The cap is counted only
  after the check, when the source address is known to be real. Cost:
  Zodes behind one shared (CGNAT) address that all dial within the same
  2-second keying window can meet it; they redial with their usual backoff.
- **Keying drops a handshake message it cannot read; the handshake
  continues.** snow 0.10's `read_message` restores only the symmetric hash
  state (handshake hash, chaining key) on a failed read, not the cipher key
  and nonce. A reply (message 2) always recovers: the real one rewrites the
  rest before it decrypts anything. So does a final message (message 3) that
  fails at its static-key field. A final message that fails after that field
  has decrypted ends the attempt at the keying timeout, and the owner
  redials; only a party holding this handshake's keys can cause that. The
  recovering cases are tested to transport in `km_noise.rs`. There is no
  give-up after N unreadable messages: `ZODE_KEYING_TIMEOUT` already bounds
  the attempt.
- **Rejected.** A half-open budget kept apart from the peer table, or a
  global or per-address cap without the check: an unchecked source address
  proves nothing, so such a cap limits the wrong party. Several handshakes
  keying at one address, told apart by the dialer's key: after the check
  only a host that receives at an address creates state there, so it would
  add nothing.
- **Non-goal.** Floods from many real addresses that each pass the check are
  volumetric load for the network or hosting provider (*Implementation
  status*, "Not yet").

## Implementation status

What the code does today, checked against the RFCs while writing this.
`core/` is a **pre-release reference implementation** whose README states
that the full suite of end-to-end security features is not yet implemented — do
not read the RFCs as a description of current guarantees.

**Implemented:**

- **A2A integrity** — keyed BLAKE3 over the packet body, 8-byte MAC. The key is
  derived with `blake3::derive_key` under a versioned context string
  (`ZDP_A2A_MICV_KEY_CONTEXT`), from the secret the visa service distributes.
  The admin API shows the distribution side: a visa carries a `session_key` with
  separate base64 `ingress_key` and `egress_key`.
- **Link security** — three modes selected per security association: null,
  HMAC-only (keyed BLAKE3, 8-byte MAC appended after the A2A MAC), and full
  encryption through a codec.
- **Link key management** — Noise `Noise_XX_25519_ChaChaPoly_BLAKE2s` (the
  `snow` crate), with X.509 and Ed25519 certificate exchange.
- **Enforcement at the ingress Zode** — the Zode where a flow enters ZPR
  matches it against a visa when the flow binds, and every Zode on the path
  drops and counts a packet whose stream it does not know or whose visa has
  expired. Apart from the role, checked on delivery (next entry), the visa's
  other constraints are not rechecked per packet
  (`fastpath.rs::forward` still has a `TODO: policy enforcement`;
  [ZDP.md](ZDP.md#forwarding)). There are no docks since zl-zipline#234.
- **Enforcement at the receiving Zode** — every packet is checked against its
  stream's classifier, and every TCP and UDP packet on a stream that is not for
  requests against the visa's role (*Design decisions*, "The receiving Zode
  enforces a visa's role"; [ZDP.md](ZDP.md#delivery)). It is covered by unit
  tests, and with real packets in netns by `zode-visa-role-test.sh`.
- **Bootstrap authentication** — CN-to-RSA-public-key mapping with challenge
  signing, for the components that must connect before trusted services exist.
- **Revocation** — visa revocation over the VSS-API, plus administrative
  revocation of visas, endpoints, and trusted services without a policy
  install. The revocation a state change owes (a policy install, an actor
  losing attributes, a trusted-service change, a disconnect) is written in
  the same transaction as the change, by an operation on the control
  journal (docs/VS_CONTROL_JOURNAL.md); a trusted-service change makes what
  it names unknown, and a deadline revokes what no refresh met. Until the
  journal it was a durable obligation completed by a reconciler pass
  ([zl-zipline#289](https://github.com/org-zpr/zl-zipline/issues/289),
  [zl-zipline#290](https://github.com/org-zpr/zl-zipline/issues/290)).
  See [VISA_SERVICE.md](VISA_SERVICE.md).
- **Visa expiry on every use of a visa** — every Zode on a stream's path
  drops its packets from the visa's expiry on, by its estimate of the visa
  service's clock (#281): each
  forwarding entry carries a copy of the bound visa's expiry, checked on
  every packet at the ingress, at transit and at egress delivery, and
  counted as `Visa Expired`. A J11 rebind moves the next hop and the
  expiry together, atomically, so a renewed stream lives as long as its
  new visa and one whose rebind failed stops at the old visa's expiry. A
  Zode never matches a new flow to an expired visa (#271), and a bind or
  a J11 commit refuses one, including a visa just fetched by ID. A sweep
  on the link keep-alive (at least 10 s apart) then frees expired
  visas: at the ingress on its first run after the expiry, withdrawing
  the local streams, so once the actor has processed the withdrawal its
  traffic is matched afresh (a new visa request, unless the lookup finds
  another live visa); at a hop a stream enters over a Zode link, only
  60 s later (`STREAM_ID_REUSE_GRACE`), so its stream ID is not reused
  while an upstream Zode may still send on it. Since #282 (core `90d9205`)
  the freed ID then spends another 60 s in quarantine before reuse. Expiry
  is an absolute instant on the visa service's clock, and since
  [#281](https://github.com/org-zpr/zl-zipline/issues/281) every Zode
  compares it with its estimate of that clock: each Zode measures its
  offset from the visa service over VS-API (`vsNowMs` on `authenticate`
  and on every 5 s `ping`), on its own request, so the estimate is never
  behind and at most one round trip ahead. A visa can expire early by that
  much, never late, and Zode clock sync no longer matters to expiry (NTP is
  recommended, not required). The grace thus covers the asynchronous
  withdrawal and the estimate's error, no longer raw skew between Zodes.
  See
  [#271](https://github.com/org-zpr/zl-zipline/issues/271),
  [#274](https://github.com/org-zpr/zl-zipline/issues/274), and
  ZODE_LINKS.md, "Visa expiry on every use (#274)". Before #271 `ph` never
  checked expiry when binding a flow (a joiner already refused an expired
  bootstrap hand-off: ZODE_LINKS.md J4, ZDP.md "Bootstrap Visas"), and
  since the visa service never revokes an expired visa, a Zode kept
  admitting new flows under it; before #274 a stream bound before the
  expiry kept forwarding after it.
- **Authentication expiry is enforced, not just recorded.** The visa
  service's housekeeper, which keeps these deadlines on one timer and queues
  each as a disconnect on the control journal, drops every connected adapter
  whose expiration has passed in that disconnect's commit, whether or not
  its node answers. The revocation is then desired state: the node's VSS
  worker sends it as `revokeAuthentication`, one actor per call, until the
  node acks it, so a transport outage delays the notice, not the removal.
  The node honors the revocation through its normal disconnect path. The housekeeper also enforces
  install-driven re-authentication (zipline#123): a policy install records the
  new generation and a deadline, the housekeeper re-sends `requestAuthentication` to
  actors still authenticated under an older generation, and once the deadline
  passes it disconnects them the same way: adapters removed in the commit
  and their revocation delivered until acked, nodes by disconnect. This is what makes the
  identity-lifetime rule above an enforced bound rather than a stored value.
  Since zl-zipline#234 no adapter docks on a Zode, so a Zode acknowledges a
  `revokeAuthentication` without acting on it (`process_revoke_auth`), and
  it acts on a `requestAuthentication` only for its own actor.
- **Session-bound renewal** — the `reauthorize` bindings in *Silent
  re-authentication* above are implemented and unit-tested per row
  (zipline#43).
- **Caller-scoped disconnect** — `notifyDisconnect` accepts only the calling
  node itself, adapters docked to it, and AAA actors registered to it; see
  *Silent re-authentication* above for the binding (zipline#182).
- **Non-transit, node half** — a node with `forwarding` off refuses
  `forwardOnly` visas: a pushed one is dropped, logged and acknowledged, and a
  bind that needs one is refused ([zipline#219](https://github.com/org-zpr/zl-zipline/issues/219)). See *Design decisions* above.
- **Grants are atomic against revocation** — the VS-API grant is a
  compare-and-swap before the reply, a visa request is refused when a
  revocation pass overlapped it, and a revoke sent within `GRANT_HORIZON` of
  the copy's delivery (or of a restart) is sent once more after it
  ([zl-zipline#248](https://github.com/org-zpr/zl-zipline/issues/248)). The
  horizon is in memory only, and relies on the node contract above. See
  *Design decisions* above.
- **Non-transit, visa-service half** — path computation passes only through
  nodes listed in `Policy.transitNodes`, and an unset or empty list means none
  ([zipline#255](https://github.com/org-zpr/zl-zipline/issues/255)). A policy
  that takes a node off the list stops new routes through it as the install lands: the install commits the
  new transit set and the revoke records of the visas already through the
  node in one transaction, and its apply updates the router (before the
  control journal, the policy pass withdrew transit before any step that
  could fail). VSS housekeeping revokes them on the nodes,
  so they stay usable until that reaches them; a failed revocation write is
  quarantined and retried. Startup revokes restored visas the same way. A policy entry
  that is not an IP address fails the policy load. See
  ROUTING.md, "Path computation" and "Transit changes".
- **A Zode's substrate address is policy's or the relay's observation,
  never its own word** — the relay reports the source address of a joiner's
  initial link, once it has keyed with the joiner's verified CN, as
  `observedAddr` on `requestBootstrapVisas`. The visa service records it
  (refusing an unspecified IP or port 0 with `paramError`), and `connect` and
  `open` take policy's address first, then the observation, then the stored
  claim (`substrate_addr_for`). The guarantee is that no code reads a
  substrate address from the node's own params: both calls ignore any parameter they do not
  know, the old `substrate_addr` included, and log only how many there were
  and the longest name's length, never the caller's text
  ([zl-zipline#381](https://github.com/org-zpr/zl-zipline/issues/381),
  operator decision, 2026-12-23). `ph` has no option to set one. A stored
  claim counts only while its node is registered (has a stored node actor,
  [zl-zipline#287](https://github.com/org-zpr/zl-zipline/issues/287); see
  "No party can aim another's traffic" above for the window). The claim does not record its
  source, so a visa-service store kept across the upgrade may still hold a
  claim a pre-#264 Zode reported, until that Zode's next bootstrap request
  replaces it. Upgrading a visa service across #264 (on `zipline`, the
  zl-zipline#237 base merge) is a flag day: start it with an empty store. The address only goes
  into peers' `Link.peer`, and the link still needs the node's CA-signed
  certificate with the CN policy gives it
  ([zipline#264](https://github.com/org-zpr/zl-zipline/issues/264); see
  *Design decisions*).
- **Zode handshakes: return-address check before keying, and a cap per
  source** ([zl-zipline#291](https://github.com/org-zpr/zl-zipline/issues/291),
  [zl-zipline#286](https://github.com/org-zpr/zl-zipline/issues/286);
  *Design decisions*, above; ZDP.md, "Keying"). Every answerer, the relay
  and Zodes alike, answers a first handshake message from a source it has
  not checked with a check reply no larger than that message (41 bytes on
  the wire against 46), and sends its certificate-bearing reply (about 382
  bytes with the test CA) only to a source that returned the check. After
  the check it keeps at most 4 Zode links keying per IPv4 address or IPv6
  /64. A handshake message that fails to read is dropped and counted; the
  handshake continues. Unit-tested in `mgmt/dispatch.rs`, `km_noise.rs` and
  `zode_check.rs`.
- **ZBOLT punches: a second unencrypted, unauthenticated datagram type**
  ([zl-zipline#330](https://github.com/org-zpr/zl-zipline/issues/330),
  [zl-zipline#331](https://github.com/org-zpr/zl-zipline/issues/331);
  ZBOLT.md). The non-owner of a direct link sends 2-byte `Punch` datagrams to
  the owner's address so that its own NAT lets the owner's dial in
  (ZODE_LINKS.md rule 2).
  - **Where a Zode punches.** Only to a topology link's `Link.peer`, the
    address the visa service gave it and the same trust the owner's dial
    relies on (rule 13b); never to an address taken from a received packet.
    A relay never punches. Each `setTopology` buys at most 10 punches per
    link, and a pair that failed leaves the topology (rule 13a), so its
    punching stops. A Zode can't be made to punch an address of an
    attacker's choosing without control of the visa service.
  - **What a received punch does.** It is counted and dropped at the first
    byte of substrate ingress, before any peer lookup: no peer-table entry,
    no link, no dial and no reply, so no amplification and no reflection.
    The parser is fixed-size and fuzzed (`fuzz_zbolt_wire`).
  - **What goes out unencrypted.** The ZBOLT egress refuses and counts
    anything that is not a well-formed ZBOLT message, so it can never emit
    ZDP bytes; and a peer cannot make ZDP send under the reserved ZPI (the
    handshake refuses it).
  - **What it reveals.** Nothing beyond the UDP header: a punch carries no
    CN, no ZPR address and no other identity.
  - **What it does not change.** Link authentication. A hole in a NAT only
    lets the owner's handshake arrive; the return-address check, CA-signed
    certificates and the CN rules (rule 3) still decide whether a link
    exists. Unit- and link-layer-tested (`zbolt/`, `zode_links.rs`); the
    two-NAT netns test is
    [zl-zipline#332](https://github.com/org-zpr/zl-zipline/issues/332).
- **ZBOLT probes: a LAN candidate a Zode did not observe itself**
  ([zl-zipline#341](https://github.com/org-zpr/zl-zipline/issues/341),
  [zl-zipline#342](https://github.com/org-zpr/zl-zipline/issues/342);
  ZBOLT.md, "LAN candidates"). Two Zodes behind one NAT probe each other's
  LAN candidate with 42-byte `Probe` datagrams, and the owner dials it once
  a reply verifies.
  - **Who chooses the target.** Only the peer, by its own report: one
    private address per Zode (H4), passed on only to peers at the same
    public IP, its changes rate-limited by the visa service (H5). A Zode
    ignores a `lanPeer` outside the private ranges.
  - **How much goes there.** Every probe and reply passes one budget at the
    egress guard: 20/s with a burst of 120 per Zode, and 24 per 60 s per
    destination IP, compiled in (H1). A run is 3 probes, and starts only on
    a trigger (a new link, a new candidate or key, a new owner window, or
    a new owner, once per window an authenticated probe from the candidate, A2), not on
    every `setTopology`. A link-layer test pushes a sink address two keys
    at a time for two minutes and checks it gets only probes, within the
    per-destination budget, and never a ZDP byte or a dial.
  - **Content.** Fixed format: type, key id, random nonce, tag (H2).
    Nothing from outside `ph` goes on the wire, so another process on the
    host gets no channel through it.
  - **Spoofing and replay.** Without the pair key a probe or reply cannot be
    forged. A probe is answered once per nonce, with a same-size reply to
    its source, only in an open answering window (H3); a replayed reply
    names a nonce the owner no longer awaits; a reply from any other source
    than the candidate does not verify.
  - **The key.** 32 bytes from the visa service's CSPRNG per pair, known to
    the two Zodes and the visa service, rotated at every session start,
    never logged, shown or stored. A compromised Zode holds only its own
    pairs' keys.
  - **What it does not change.** Link authentication: a LAN path only
    carries the handshake, and the return-address check, certificates and
    CN rules decide whether a link exists.
  - **Residual risk (accepted).** A compromised Zode that shares a peer's
    public IP (carrier-grade NAT, a shared exit NAT) can make that peer send
    a few fixed probes to one private address the peer can reach.
- **A Windows Zode accepts direct links through Windows Firewall.** The
  ZIPLINE MSI installs an inbound rule, "Zipline (direct links)": `ph.exe`
  only, UDP 5000, every profile, removed with the package
  ([zipline#268](https://github.com/org-zpr/zipline/issues/268), confirmed by
  the #255 demo).
  - **Why it is needed.** Without the rule, the dial from a peer with a lower
    ZPR address was dropped and the pair stayed on the relay (ZODE_LINKS.md
    rules 1 and 13a). Since
    [zl-zipline#382](https://github.com/org-zpr/zl-zipline/issues/382) the
    Windows Zode is asked to dial after that failure; the rule spares the pair
    the failed attempt.
  - **What it exposes.** Anyone on the substrate can now reach `ph`'s
    substrate listener, as on Linux and macOS, where nothing filters it.
    Only the Zode link responder answers there: `mgmt/dispatch.rs` refuses
    and counts (`UnknownPeer`) any first handshake that is not a Zode
    handshake, and a Zode handshake gets only a return-address check until
    its source returns it (#291). Before zl-zipline#234 an unmarked handshake reached a legacy
    adapter-docking responder, as it still does on a ZIPLINE MSI whose
    service runs `ph node` (the 2.0.x Zode packages before 2.0.6). 2.0.6 ships the `ph zode`-only core
    ([org-zpr/zipline#256](https://github.com/org-zpr/zipline/issues/256)).
  - **Why that is acceptable.** A Zode link survives keying only with a
    certificate signed by the network's CA whose CN is in the Zode's current
    topology, and only from the link's owner (rule 3). Everything else on the
    machine stays closed.
  - **Every profile.** Laptops on public Wi-Fi are the common case.
- **A Zode's own login, visa-service half** — `getLoginNonce` and the
  `reauthorize` gain/drop for a node's own actor are implemented in the visa
  service and unit-tested per binding row
  ([zl-zipline#232](https://github.com/org-zpr/zl-zipline/issues/232)). The
  node and `ph-cli` side is built too
  ([zl-zipline#233](https://github.com/org-zpr/zl-zipline/issues/233)): login,
  logout, silent renewal, logout at expiry, the session-replaced prompt and
  the renewal answer to a policy re-authentication, unit-tested against a
  fake visa service, and end to end in netns by `zode-login-test.sh`. The
  visa service re-checks live visas when a session replacement drops a login
  or a renewal loses an attribute value
  ([zl-zipline#265](https://github.com/org-zpr/zl-zipline/issues/265)).

- **Stream binding restricted to the previous hop (gap 7)**
  ([zipline#253](https://github.com/org-zpr/zl-zipline/issues/253)): a node
  accepts a `Stream ID Request` for a visa only on the link F1 would use to
  send to the visa's `Visa.prevHop`, whose peer's topology ZPR address (by
  verified CN) is `prevHop`, or, on a joiner until a `setTopology` names its
  relay, the initial link whose hand-off recorded `prevHop` as the relay's
  address. A visa without `prevHop` (every ingress visa) never accepts one,
  and there is no fallback. So a neighbour cannot pull a flow onto a path it
  is not on. `Visa.prevHop` is in the schema
  ([zipline#243](https://github.com/org-zpr/zl-zipline/issues/243)) and the
  visa service sets it ([zipline#245](https://github.com/org-zpr/zl-zipline/issues/245)).
- **Clean-up after a visa is removed.** A freed local stream ID is
  quarantined for `STREAM_ID_REUSE_GRACE` before reuse on every removal
  path since core `90d9205`
  ([#282](https://github.com/org-zpr/zl-zipline/issues/282)). The
  destination Zode's DLT entry is reclaimed whenever a visa is removed
  (expiry, revocation, link loss, a match eject, an R16/J10 reset) or a
  J11 rebind replaces it, and when a grant goes unused
  ([#283](https://github.com/org-zpr/zl-zipline/issues/283), core#144): the
  node sends type 13 to its own adapter over the local actor link, never
  on a Zode link (ZODE_LINKS.md F5). A **DLT ID has no quarantine**
  (operator decision, 2026-11-20). A packet can still reach a reused DLT slot: the
  fast path reads the DLT ID out of the PFT entry, and the slot can be
  unbound and granted to another binding before the DLT lookup. That packet
  is expanded with the new binding's classifier and checked with its A2A
  key. `compress::expand` refuses a body too short for that classifier
  (counted `BadStructure`). A body it does expand passes the MICV check
  only if the reconstructed bytes are the ones the MICV was computed over
  and, for a keyed MICV, the key is the same; the key depends only on the
  A2A peer, not on the bind. A packet that passes the MICV check is then
  checked against the new binding's classifier (wildcards allowed) and
  dropped on a mismatch (counted `ClassifierMismatch`): compression does not
  rebuild everything a classifier names, and an ICMP or ICMPv6 type and code
  stay in the body, so a stale ICMP packet for the same A2A peer and
  addresses expands unchanged and passes the MICV. So a stale packet is
  dropped unless it is exactly the original packet and the new binding's
  classifier admits it: the new binding's classifier must reconstruct the
  same addresses and ports (a wildcard port is taken from the packet
  itself), a keyed MICV needs the same A2A peer, and the classifier must
  match the packet, including an ICMP type and code. A binding
  whose visa supplies no A2A public key is checked with an unkeyed hash,
  which says nothing about the peer. Since
  core#144 `expand` returns an error instead of panicking on a truncated
  header or an IPv4 header length out of range; it is no general
  validator. That also closes a crash a peer Zode could cause with a short
  body on a valid stream.

**Not yet, or verify before relying on it:**

- **A backward clock step can reopen an expired stream, briefly.** The fast
  path compares each packet with the Zode's estimate of the visa service's
  clock, its wall clock plus the offset of the last VS-API sample, and
  records nothing once an entry has expired. So if the Zode's wall clock
  steps back before the sweep frees the visa, its streams forward again
  until the next ping corrects the offset, within 5 s
  ([#281](https://github.com/org-zpr/zl-zipline/issues/281)). The
  stream-ID grace (at a hop the stream entered over a Zode link, 60 s
  after the expiry, plus 60 s of quarantine since #282; see *Visa expiry
  on every use*, above) is far larger than that, and than the estimate's
  round-trip error, so an upstream Zode no longer sends on an ID the
  downstream Zode has freed and reused because of clock skew.
- **Attribute lifetimes near their end.** A visa that would live under 30
  seconds is denied. The visa service refreshes trusted-service attributes
  within 45 seconds of expiry, so they no longer cause it
  ([#275](https://github.com/org-zpr/zl-zipline/issues/275)); it remains for
  limits the visa service cannot extend: an actor's authentication, an OIDC
  claim, or a `zpr-attr/1` `expires_at` the service keeps vending unchanged.
  A flow that a held, unexpired visa already covers is unaffected. This fails
  closed: the deny is counted and listed, with `NoReason`, by
  `GET /admin/visas/denies`, and logged at WARN naming what limited it.
- **A2A confidentiality.** Internal RFC-17 says outright that A2A currently
  protects message integrity only and that encryption could be added later. The
  Case 1 table's payload-encryption row is a design goal, not a current
  guarantee.
- **Anti-replay enforcement.** ZDP headers carry sequence numbers, but no
  receiver-side sliding window or duplicate rejection appears in `core/`;
  searches for anti-replay logic came up empty. Treat replay protection as
  specified but unverified, and confirm before depending on it.
- **Floods of Zode handshakes from many real addresses.** The return-address
  check and the per-source cap (*Design decisions*) bound what one source can
  make an answerer do. Many sources that each pass the check are volumetric
  load, for the network or hosting provider to absorb, not something a Zode
  can tell apart from real dialers
  ([zl-zipline#291](https://github.com/org-zpr/zl-zipline/issues/291)).
- **Quantitative limits.** Caps on bandwidth, connections, and transferred data
  carry much of the DoS and exfiltration story in the threat model, but ZPL
  conditions and limits do not compile — see [ZPL.md](ZPL.md).
- **`over`-clause path constraints.** Link constraints are recorded in policy
  and routability is checked by the topology manager, but route-aware
  evaluation in `libeval` is a scaffold.
- **Reverse binding for symmetric visas** stays undefined
  ([zipline#246](https://github.com/org-zpr/zl-zipline/issues/246)): the
  previous-hop rule (under *Implemented*) refuses a `Stream ID Request` from a
  visa's next hop.
- **k-of-n administrative concurrence.** No mechanism for it exists in the visa
  service admin API, which authenticates a single API key per request with a
  read or read/write permission.
- **Networked attribute sources** are implemented as of 2026-09-22: the
  `api = "zpr-attr/1"` trusted service queries an external attribute service
  over HTTPS with a bearer token, and `POST /admin/services/{id}/changed`
  gives it push invalidation, so the attribute-expiry and push-invalidation
  machinery is exercised against a live source (netns end-to-end test,
  zipline#81) as well as local JSON. `zpr-attr/1` departs from the RFC-13.1
  per-call HMAC — see ATTRIBUTE_SERVICE.md.
- **Topology-bound link certificates (Zodes).** The verification and the
  CN-in-topology rule are implemented for Zode-to-Zode links
  ([#220](https://github.com/org-zpr/zl-zipline/issues/220); *Design
  decisions*, above), and the visa service fills `Link.peerCn` from the peer's
  node join policy ([#221](https://github.com/org-zpr/zl-zipline/issues/221)).
  Zodes start links from the topology and from their configured initial link
  ([#250](https://github.com/org-zpr/zl-zipline/issues/250)). Forwarding over
  Zode links is implemented and unit-tested
  ([#251](https://github.com/org-zpr/zl-zipline/issues/251), ZODE_LINKS.md
  F1-F8): a lost link revokes its visas locally, and the `down` report goes out
  before any visa request that follows. The relay join is implemented
  ([#252](https://github.com/org-zpr/zl-zipline/issues/252); *Design
  decisions*, above): in netns, `zode-link-test.sh` carries a joiner's VS-API
  flow across its Zode link to the relay. Since
  [#254](https://github.com/org-zpr/zl-zipline/issues/254), flows between two
  Zodes cross Zode links in netns too (`zode-line-test.sh`,
  `zode-reroute-test.sh`), and `zode-wrong-ca-test.sh` shows a Zode whose
  certificate comes from another CA refused in the handshake.
- **ZIPLINE issues link certificates at registration**
  ([org-zpr/zipline#251](https://github.com/org-zpr/zipline/issues/251);
  *Design decisions*, above). `zipline register` writes the Zode's link key,
  its certificate, the CA certificate, its ZPR address and the relay's CN and
  substrate address, and `zipline service-run` starts `ph zode` with them.
  Since package 2.0.6
  ([org-zpr/zipline#256](https://github.com/org-zpr/zipline/issues/256)),
  ZIPLINE runs `ph zode` on Linux and
  Windows Zodes and in its relay and DNS containers. The real-machine runs
  are in ZODE_LINKS.md, "On real machines".
  The network's generated policy lists every registered Zode in the relay's
  topology and pins its address
  ([org-zpr/zipline#253](https://github.com/org-zpr/zipline/issues/253)).
  Networks provisioned before the change were cut over at the Zodes flag day
  ([org-zpr/zipline#254](https://github.com/org-zpr/zipline/issues/254)): at
  the web server's first start after the upgrade, such a network gets a new
  CA (a stored one is kept) and a new data dir and containers, keeping its
  id, DNS zone, port and policy rows. Its machines, which had no Zode
  identity, were removed with the rules and services pinned to them, and
  register again as Zodes (`zipline register --force`). Every ZIPLINE machine
  is now a Zode with a pinned address and a CA-signed link certificate, which
  the database enforces (NOT NULL).
- **TLS on VS-API and VSS authenticates neither end.** Both are encrypted, but
  neither client verifies the server's certificate and neither presents one.
  Since the core visas carry no A2A keys (*Design decisions*, above), this is
  the only end-to-end protection of a node's control traffic with the visa
  service. A node's VSS listener accepts only `vs.zpr` as the source, and a
  failed handshake does not stop it. End-to-end authentication of both ends
  is not planned while the visa service runs on the relay and the relay is
  the only transit node (*Design decisions*, above;
  [#335](https://github.com/org-zpr/zl-zipline/issues/335)).

---

## Where the enforcement lives

| Guarantee | Enforced in |
|---|---|
| Policy decision | `visaservice/libeval` |
| Visa issuance and revocation | `visaservice/vs` — `visareq_worker.rs`, `visa_mgr.rs`, `journal/` (every revocation in its operation's commit; the in-progress mark), `visa_reconciler.rs` (startup) |
| Endpoint admission | `visaservice/vs/src/connection_control.rs`, `auth.rs` |
| Attribute sourcing and expiry | `visaservice/vs/src/trusted_services/` |
| A2A integrity | `core/adapter/ph` — `zdp.rs`, `fastpath.rs`, `adapter_tables.rs` |
| Link crypto and key management | `core/adapter/ph` — `km_noise.rs`, `km_cert_exchange.rs`, `pki.rs` |
| Per-packet visa enforcement | `core/libnode2`, and the node side of `ph` in `core/adapter/ph` |
| Visa expiry on every packet; the expiry sweep | `core/adapter/ph` — `fastpath.rs` (`forward`), `forwarding_tables.rs` (`PftPep`), `visa_table.rs` (`bind`, `commit_supersede`, `handle_expirations`), `visa_mgmt.rs` |
| A visa's role, on every TCP and UDP packet delivered | `core/adapter/ph` — `fastpath.rs` (`actor_input`, `reply_refusal`, `has_live_request`), `adapter_tables.rs` (`active_request_stream`), `tc.rs` |
| What policy can express | `compiler/` — see [ZPL.md](ZPL.md) |

[ZDP.md](ZDP.md), "Flow setup", traces a flow's first packet and is the best
orientation to the data path.

Related: [VISA_SERVICE.md](VISA_SERVICE.md), [ZPL.md](ZPL.md),
[LAYOUT.md](LAYOUT.md).
