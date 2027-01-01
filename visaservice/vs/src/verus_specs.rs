//! The crate's one spec module, compiled only by the verifier. It states what a visa must grant ([pep_grants]) and what the
//! proofs assume about code the verifier does not check. Nothing here runs.
//!
//! Each spec of outside code is an assumption, so it has a `// TRUSTED: <why>` comment directly above it. Specs of the
//! types `libeval` uses too (packets, hits, addresses, times) are in its own spec module.
use crate::assembly::Assembly;
use crate::config::{MAX_CLOCK_SKEW_SECS, VS_CN};
use crate::connection_control::{
    ATTR_KEY_VS_IDENT, AddrClaim, ConnectionControl, ProvenRenewal, UserNamespaceChange,
};
use crate::db::VisaMetadata;
use crate::error::ServiceError;
use crate::freshness::{Change, Current, Enrichment, Freshness, Identity, Input, Stamp, State};
use crate::journal::Outcome;
use crate::journal::mark::{Invalidation, Reading, Scope as MarkScope, VisaReach};
use crate::login_nonce::{Issued, LoginNonceStore, Reservation};
use crate::net_mgr::NetMgr;
use crate::oidc::{OidcTrustedService, ValidatedToken};
use crate::policy_mgr::PolicySnapshot;
use crate::trusted_services::{session_auth_time_key, session_iat_key, session_sub_key};
use crate::visa_mgr::{VisaMgr, VisaWithMetadata};
use crate::visareq_worker::{Judged, VisaLifetimes};
use libeval::actor::{Actor, Role};
use libeval::attribute::{Attribute, key};
use libeval::compolicy::CPolicy;
use libeval::eval_result::{Direction, Hit};
use libeval::policy::Policy;
use libeval::route::{LinkId, Route};
use libeval::verus_specs::*;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use vstd::laws_eq::{obeys_concrete_eq, obeys_deep_eq};
use vstd::prelude::*;
use vstd::std_specs::{cmp::PartialEqSpec, hash::*};
use zpr::vsapi_types::{
    AuthBlob, AuthCodeBlob, ChallengeAlg, Claim, CommFlag, ConnectRequest, Constraints, DenyCode,
    DockPep, DockPepType, EndpointT, FwdPep, IcmpPep, KeySet, OidcBlob, PacketDesc, PublicKey,
    SelfSignedBlob, TcpUdpPep, Visa, VisaType,
};

verus! {

// ---- Outside types ----

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExVisa(Visa);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExVisaType(VisaType);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExDockPep(DockPep);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExDockPepType(DockPepType);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExTcpUdpPep(TcpUdpPep);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExEndpointT(EndpointT);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExIcmpPep(IcmpPep);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExVisaMetadata(VisaMetadata);

// TRUSTED: opaque; the contract says the visa holds the keys it was given.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExKeySet(KeySet);

// TRUSTED: opaque; the contract says a new visa has none.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExFwdPep(FwdPep);

// TRUSTED: opaque; the contract says a new visa has none.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExConstraints(Constraints);

// TRUSTED: opaque; the proofs only tell an error from a success.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExServiceError(ServiceError);

// TRUSTED: opaque; the service's shared state, which the proofs only pass on.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExAssembly(Assembly);

// TRUSTED: opaque; its contracts only name the state it holds under its lock.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExFreshness(Freshness);

// TRUSTED: opaque; the proofs only pass it on.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExVisaMgr(VisaMgr);

// TRUSTED: opaque; the proofs only pass on the number it holds.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExReading(Reading);

// TRUSTED: opaque; [snapshot_policy] names the policy it captured.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExPolicySnapshot(PolicySnapshot);

// TRUSTED: opaque; the proofs only pass it on.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExLinkId(LinkId);

// TRUSTED: opaque; the proofs never use the channel.
#[verifier::external_type_specification]
#[verifier::external_body]
#[verifier::reject_recursive_types(T)]
pub struct ExSender<T>(tokio::sync::oneshot::Sender<T>);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExDenyCode(DenyCode);

// ---- Outside functions ----

// TRUSTED: a struct literal; test_visa_metadata_new_contract in db/visa.rs checks every field.
pub assume_specification[ VisaMetadata::new ](
    requesting_node: IpAddr, pver: u64, vinst: u64, zpl: String, direction: Direction, path: Option<Vec<IpAddr>>,
    pdesc: &PacketDesc,
) -> (metadata: VisaMetadata)
    ensures
        metadata.requesting_node == requesting_node,
        metadata.policy_version == pver,
        metadata.created_vinst == vinst,
        metadata.zpl == zpl,
        metadata.signal_msgs@ == Seq::<String>::empty(),
        metadata.direction == direction,
        metadata.path == path,
        metadata.five_tuple == pdesc.five_tuple;

// ---- What a visa grants ----

/// The server's port in a TCP or UDP packet: where a request goes, or where a reply comes from.
pub open spec fn server_port(request: PacketDesc, dir: Direction) -> u16 {
    if dir is Forward { dest_port(request) } else { source_port(request) }
}

/// A visa can grant just this packet's service: TCP or UDP with a server port, or ICMPv6 between IPv6 addresses with a
/// type, and with a type and a code of one byte each. In a visa 0 is any port, or any type, so neither can be 0.
pub open spec fn expressible(request: PacketDesc, dir: Direction) -> bool {
    if protocol(request) == libeval::eval::TCP || protocol(request) == libeval::eval::UDP {
        server_port(request, dir) != 0
    } else {
        &&& protocol(request) == libeval::eval::IPV6_ICMP
        &&& request.five_tuple.source_addr is V6 && request.five_tuple.dest_addr is V6
        &&& 0 < source_port(request) <= 0xff
        &&& dest_port(request) <= 0xff
    }
}

/// The ports a TCP or UDP visa grants; 0 is any port. The server's port is always the packet's own. The client's is
/// open if the flow is bidirectional, else the packet's own.
pub open spec fn granted_ports(request: PacketDesc, dir: Direction) -> (u16, u16) {
    let any_client = request.comm_flags is BiDirectional;
    (
        if any_client && dir is Forward { 0 } else { source_port(request) },
        if any_client && dir is Reverse { 0 } else { dest_port(request) },
    )
}

/// The sender's role in the flow: a request comes from the client, a reply from the server.
pub open spec fn sender_role(dir: Direction) -> EndpointT {
    if dir is Forward { EndpointT::Client } else { EndpointT::Server }
}

/// `pep` grants the packet, in direction `dir`, and no more than [granted_ports] says.
pub open spec fn pep_grants(pep: DockPepType, request: PacketDesc, dir: Direction) -> bool {
    match pep {
        DockPepType::TCP(ports) => protocol(request) == libeval::eval::TCP
            && (ports.source_port, ports.dest_port) == granted_ports(request, dir) && ports.endpoint == sender_role(dir),
        DockPepType::UDP(ports) => protocol(request) == libeval::eval::UDP
            && (ports.source_port, ports.dest_port) == granted_ports(request, dir) && ports.endpoint == sender_role(dir),
        DockPepType::ICMP(message) => protocol(request) == libeval::eval::IPV6_ICMP
            && message.icmp_type as int == source_port(request) as int
            && message.icmp_code as int == dest_port(request) as int,
    }
}

// ---- How long a visa lives ----

/// A span of time as a number of nanoseconds, on the scale of `instant`.
pub uninterp spec fn nanos(span: Duration) -> int;

/// The attributes of the providing actor that a grant by `rule` rests on: those its conditions name, and its services.
pub open spec fn service_limit_keys(rule: CPolicy) -> Seq<Seq<char>> {
    cond_keys(rule.service_conds@).push(key::SERVICES@)
}

/// One of the attributes named in `keys` that the actor holds expires at `time`.
pub open spec fn expires_at(actor: Map<Seq<char>, Attribute>, keys: Seq<Seq<char>>, time: int) -> bool {
    exists|i: int| 0 <= i < keys.len() && actor.contains_key(#[trigger] keys[i]) && attr_expires(actor[keys[i]]) == time
}

/// `time` limits a visa that `rule` grants, to last until `latest` at most, for a packet from `src` to `dst`, matched in direction `dir`.
pub open spec fn is_limit(time: int, latest: int, src: Judged, dst: Judged, rule: CPolicy, dir: Direction) -> bool {
    let (client, server) = if dir is Forward { (src, dst) } else { (dst, src) };
    // The longest lifetime there is.
    ||| time == latest
    // An attribute the rule asks of the client, or of the server, or the server's list of services.
    ||| expires_at(attrs(client.actor), cond_keys(rule.client_conds@), time)
    ||| expires_at(attrs(server.actor), service_limit_keys(rule), time)
    // What either actor is authenticated by.
    ||| expires_at(attrs(src.actor), authentication_keys(src.actor), time)
    ||| expires_at(attrs(dst.actor), authentication_keys(dst.actor), time)
    // The end of what is known about either actor's attributes.
    ||| (src.known_until matches Some(until) && time == instant(until))
    ||| (dst.known_until matches Some(until) && time == instant(until))
}

/// `expiry` is one of the times that limit the visa, and none of them is sooner.
pub open spec fn is_soonest_limit(expiry: int, latest: int, src: Judged, dst: Judged, rule: CPolicy, dir: Direction) -> bool {
    &&& is_limit(expiry, latest, src, dst, rule, dir)
    &&& forall|time: int| #[trigger] is_limit(time, latest, src, dst, rule, dir) ==> expiry <= time
}

// ---- What a request reads ----
//
// Each of these says that the running service read this, not when: a proof can't tell a fresh reading from an old one.

/// The actor store had `actor` at the address.
pub uninterp spec fn stored_at(addr: IpAddr, actor: Actor) -> bool;

/// `actor` was made up for an endpoint that is not authenticated yet and reaches an authentication service from `addr`.
pub uninterp spec fn made_up(addr: IpAddr, actor: Actor) -> bool;

/// `judged` is `actor` as a decision may use it: known to be fresh, until then, with its stale claims marked expired. An
/// actor that is not `stored`, or is the visa service's own, is never looked up and taken as it is.
pub open spec fn judged_as(actor: Actor, stored: bool, judged: Judged) -> bool {
    if !stored || (cached_addr(actor) matches Some(addr) && own_address(addr)) {
        judged.actor == actor && judged.known_until is None
    } else {
        (exists|now: int| #[trigger] clock_read(now) && known_fresh(actor, now, judged.known_until)) && claims_judged(judged.actor, actor)
    }
}

/// The address is the visa service's own.
pub uninterp spec fn own_address(addr: IpAddr) -> bool;

/// The service's freshness state was this when it was read, under its lock.
pub uninterp spec fn freshness_was(state: State) -> bool;

/// An enrichment must have used `needed` to make the actor fresh, by the policy in force and its trusted services.
pub uninterp spec fn needs(actor: Actor, needed: Current) -> bool;

/// Asked whether policy declares `source` as a service whose claims come with a login, the service answered `answer`.
pub uninterp spec fn login_borne(source: Seq<char>, answer: bool) -> bool;

/// The actor, at this address, docked at `node`.
pub uninterp spec fn docked_at(actor: Actor, addr: IpAddr, node: IpAddr) -> bool;

/// The router gave `route` as the best one between the two nodes.
pub uninterp spec fn connects(route: Route, from: IpAddr, to: IpAddr) -> bool;

/// The policy was the one in force.
pub uninterp spec fn in_force(policy: Policy) -> bool;

/// The router had every link of the route up and, with a recorded path, joining its nodes in order.
pub uninterp spec fn route_up(links: Seq<LinkId>, path: Option<Seq<IpAddr>>) -> bool;

/// The traffic of the actor at the address entered the network at `node`.
pub uninterp spec fn traffic_enters_at(addr: IpAddr, node: IpAddr) -> bool;

/// The store had the visa, and no node's copy of it was revoked.
pub uninterp spec fn unrevoked(visa_id: u64) -> bool;

/// The mark knew of no operation covering one of the endpoints or the path that overlapped a request that read `start`.
pub uninterp spec fn none_overlapped(start: u64, endpoints: Seq<IpAddr>, path: Seq<IpAddr>) -> bool;

/// The router derived `path` for the route from the node `ingress`; `None` if the route stays on that node.
pub uninterp spec fn leads_along(route: Route, ingress: IpAddr, path: Option<Seq<IpAddr>>) -> bool;

/// The peering of the relay the visa was issued to still names the joiner it was minted for.
pub uninterp spec fn peering_authorizes(snapshot: PolicySnapshot, metadata: VisaMetadata) -> bool;

// ---- What the opaque types hold ----

/// The links of a route, in order.
pub uninterp spec fn route_links(route: Route) -> Seq<LinkId>;

/// The policy a snapshot captured.
pub uninterp spec fn snapshot_policy(snapshot: PolicySnapshot) -> Policy;

// ---- When a stored visa may be delivered, and when a live one is kept ----

/// The nodes on a recorded path.
pub open spec fn nodes_of(path: Option<Vec<IpAddr>>) -> Option<Seq<IpAddr>> {
    match path { Some(nodes) => Some(nodes@), None => None }
}

/// The nodes on the visa's path; none if it records no path.
pub open spec fn path_or_none(metadata: VisaMetadata) -> Seq<IpAddr> {
    match metadata.path { Some(nodes) => nodes@, None => Seq::empty() }
}

/// Whom an operation must name to cover the visa: its source, its destination and the node that asked for it.
pub open spec fn ends_of(metadata: VisaMetadata) -> Seq<IpAddr> {
    seq![metadata.five_tuple.source_addr, metadata.five_tuple.dest_addr, metadata.requesting_node]
}

/// After the visa was stored its route was up, its path ended where the destination docks, it was not revoked, and no
/// operation that covers it overlapped the request, which read the mark as `start`.
pub open spec fn passed_commit_checks(stored: VisaWithMetadata, route: Route, start: u64) -> bool {
    &&& route_up(route_links(route), nodes_of(stored.metadata.path))
    &&& stored.metadata.path matches Some(nodes) ==> nodes@.len() > 0
        && traffic_enters_at(stored.metadata.five_tuple.dest_addr, nodes@.last())
    &&& unrevoked(stored.visa.issuer_id)
    &&& none_overlapped(start, ends_of(stored.metadata), path_or_none(stored.metadata))
}

/// The packet a live visa is judged by: its addresses and ports, as a flow in both directions that is open already.
pub open spec fn judged_packet(metadata: VisaMetadata) -> PacketDesc {
    PacketDesc { five_tuple: metadata.five_tuple, comm_flags: CommFlag::BiDirectional, opening: false }
}

/// The policy allows the visa's packet between the two actors, by a rule that gives the visa's own role, and the best
/// route between the nodes they dock at takes the visa's stored path.
pub open spec fn still_allowed(metadata: VisaMetadata, src: Actor, dst: Actor, policy: Policy) -> bool {
    exists|hits: Seq<Hit>, own: int, route: Route, src_dock: IpAddr, dst_dock: IpAddr| {
        &&& #[trigger] allowed_by(hits, src, dst, judged_packet(metadata), policy)
        &&& 0 <= own < hits.len() && (#[trigger] hits[own]).direction == metadata.direction
        &&& docked_at(src, metadata.five_tuple.source_addr, src_dock)
        &&& docked_at(dst, metadata.five_tuple.dest_addr, dst_dock)
        &&& #[trigger] connects(route, src_dock, dst_dock)
        &&& leads_along(route, src_dock, nodes_of(metadata.path))
    }
}

// ---- When a visa may be issued ----

/// At a reading of the clock, `hits` are exactly the rules that allow the packet, there is one, and no rule denies it.
pub open spec fn allowed_by(hits: Seq<Hit>, src: Actor, dst: Actor, packet: PacketDesc, policy: Policy) -> bool {
    &&& hits.len() > 0
    &&& exists|now: int| #[trigger] clock_read(now) && {
        &&& all_matches(policy_rules(policy), false, attrs(src), attrs(dst), packet, vouched_sources(policy), now).len() == 0
        &&& hits_report(hits, policy_rules(policy),
                all_matches(policy_rules(policy), true, attrs(src), attrs(dst), packet, vouched_sources(policy), now))
    }
    // A packet that opens a TCP connection is never allowed as a reply.
    &&& opening(packet) ==> hits[0].direction is Forward
}

/// At a reading of the clock, a rule denies the packet.
pub open spec fn denied_by_rule(src: Actor, dst: Actor, packet: PacketDesc, policy: Policy) -> bool {
    exists|now: int| #[trigger] clock_read(now)
        && all_matches(policy_rules(policy), false, attrs(src), attrs(dst), packet, vouched_sources(policy), now).len() > 0
}

/// The packet is of a protocol that policy can't allow, or at a reading of the clock no rule matches it.
pub open spec fn matched_by_no_rule(src: Actor, dst: Actor, packet: PacketDesc, policy: Policy) -> bool {
    ||| !supported(protocol(packet))
    ||| policy_rules(policy).len() == 0
    ||| exists|now: int| #[trigger] clock_read(now) && {
        &&& all_matches(policy_rules(policy), false, attrs(src), attrs(dst), packet, vouched_sources(policy), now).len() == 0
        &&& all_matches(policy_rules(policy), true, attrs(src), attrs(dst), packet, vouched_sources(policy), now).len() == 0
    }
}

/// The visa grants the packet, in direction `dir`, between its two addresses and no more than [granted_ports] says; or
/// nothing at all, as the copy of a node that only forwards.
pub open spec fn grants_packet(visa: Visa, packet: PacketDesc, dir: Direction) -> bool {
    visa.dock_pep matches Some(dock) ==> {
        &&& pep_grants(dock.pep, packet, dir)
        &&& dock.source_addr == packet.five_tuple.source_addr
        &&& dock.dest_addr == packet.five_tuple.dest_addr
    }
}

/// `expiry` is the soonest limit ([is_soonest_limit]) of a visa granted for `hit` at a reading of the clock.
pub open spec fn is_expiry(expiry: int, hit: Hit, src: Judged, dst: Judged, policy: Policy, lifetimes: VisaLifetimes) -> bool {
    &&& hit.match_idx < policy_rules(policy).len()
    &&& exists|now: int| #[trigger] clock_read(now) && is_soonest_limit(
        expiry, now + nanos(lifetimes.max), src, dst, policy_rules(policy)[hit.match_idx as int], hit.direction,
    )
}

/// The visa grants what `hit` allows and no more. It ends at the soonest limit, and at a reading of the clock it had at
/// least the minimum lifetime left.
pub open spec fn grants_hit(
    visa: Visa, packet: PacketDesc, hit: Hit, src: Judged, dst: Judged, policy: Policy, lifetimes: VisaLifetimes,
) -> bool {
    &&& grants_packet(visa, packet, hit.direction)
    &&& is_expiry(instant(visa.expires), hit, src, dst, policy, lifetimes)
    &&& exists|now: int| #[trigger] clock_read(now) && now + nanos(lifetimes.min) <= instant(visa.expires)
}

/// A visa for `hit` would have had less than the minimum lifetime left, at a reading of the clock.
pub open spec fn lives_too_short(hit: Hit, src: Judged, dst: Judged, policy: Policy, lifetimes: VisaLifetimes) -> bool {
    exists|expiry: int, now: int| #[trigger] is_expiry(expiry, hit, src, dst, policy, lifetimes)
        && #[trigger] clock_read(now) && expiry < now + nanos(lifetimes.min)
}

/// `judged` is the actor at the address: the one the store has, or one made up for an endpoint not authenticated yet.
pub open spec fn is_actor_at(addr: IpAddr, stored: bool, judged: Judged) -> bool {
    exists|actor: Actor| #[trigger] judged_as(actor, stored, judged)
        && if stored { stored_at(addr, actor) } else { made_up(addr, actor) }
}

/// The visa answers the request as it must: some policy in force allows the packet between the actors at its two
/// addresses, the visa grants just what the first matching rule allows, and one of the two docks at the node that asked.
pub open spec fn rightly_issued(visa: Visa, packet: PacketDesc, asked_by: IpAddr, lifetimes: VisaLifetimes) -> bool {
    let (from, to) = (packet.five_tuple.source_addr, packet.five_tuple.dest_addr);
    exists|src: Judged, dst: Judged, src_stored: bool, dst_stored: bool, policy: Policy, hits: Seq<Hit>| {
        // The actors: those the store has at the packet's addresses. At most one is made up.
        &&& src_stored || dst_stored
        &&& #[trigger] is_actor_at(from, src_stored, src)
        &&& #[trigger] is_actor_at(to, dst_stored, dst)
        // The decision.
        &&& in_force(policy)
        &&& #[trigger] allowed_by(hits, src.actor, dst.actor, packet, policy)
        // What the visa grants, and for how long.
        &&& grants_hit(visa, packet, hits[0], src, dst, policy, lifetimes)
        // Who asked.
        &&& docks(src.actor, asked_by) || docks(dst.actor, asked_by)
    }
}

/// The actor docked at `node`.
pub open spec fn docks(actor: Actor, node: IpAddr) -> bool {
    exists|addr: IpAddr| #[trigger] docked_at(actor, addr, node)
}

// ---- Outside functions of the request path ----

// TRUSTED: compares the two addresses.
pub assume_specification[ <IpAddr as PartialEq>::eq ](a: &IpAddr, b: &IpAddr) -> (same: bool)
    ensures same == (*a == *b);

// TRUSTED: returns a field.
pub assume_specification[ PacketDesc::source_addr ](packet: &PacketDesc) -> (addr: &IpAddr)
    ensures *addr == packet.five_tuple.source_addr;

// TRUSTED: returns a field.
pub assume_specification[ PacketDesc::dest_addr ](packet: &PacketDesc) -> (addr: &IpAddr)
    ensures *addr == packet.five_tuple.dest_addr;

// TRUSTED: the compiler's derived copy of every field.
pub assume_specification[ <Actor as Clone>::clone ](actor: &Actor) -> (copy: Actor)
    ensures copy == *actor;

// TRUSTED: returns the `source` field.
pub assume_specification[ Attribute::get_source ](attr: &Attribute) -> (source: &str)
    ensures source@ == attr_source(*attr);

// TRUSTED: returns the cached address.
pub assume_specification[ Actor::get_zpr_addr ](actor: &Actor) -> (addr: Option<&IpAddr>)
    ensures
        addr is Some == cached_addr(*actor) is Some,
        addr matches Some(addr) ==> cached_addr(*actor) == Some(*addr);

// TRUSTED: takes the lock and returns what `State::known` does, which is proven. Every writer under the lock is a proven
// function of `State` that keeps its invariant, or changes only the deadlines, which the invariant doesn't mention.
pub assume_specification[ Freshness::known ](freshness: &Freshness, actor: &IpAddr, current: &Current, now: SystemTime) -> (result: Result<Option<SystemTime>, &'static str>)
    ensures result matches Ok(until) ==> exists|state: State| #[trigger] freshness_was(state) && is_fresh_until(state, *actor, *current, instant(now), until);

// TRUSTED: takes the lock and returns what `State::claims_are_fresh` does, which is proven.
pub assume_specification[ Freshness::claims_are_fresh ](freshness: &Freshness, actor: &IpAddr, source: &str) -> (fresh: bool)
    ensures exists|state: State| #[trigger] freshness_was(state) && fresh == claims_stand(state, *actor, source@);

/// The version its author gave the policy, if any.
pub uninterp spec fn policy_version(policy: Policy) -> Option<u64>;

// TRUSTED: returns a field.
pub assume_specification[ Policy::get_version ](policy: &Policy) -> (version: Option<u64>)
    ensures version == policy_version(*policy);

// TRUSTED: returns a field; no contract mentions it.
pub assume_specification[ Policy::vinst ](policy: &Policy) -> u64;

// TRUSTED: looks up a rule's text, which no contract mentions.
pub assume_specification[ Policy::get_cpol_source ](policy: &Policy, idx: usize) -> Option<&str>;

// TRUSTED: returns a field; no contract mentions it.
pub assume_specification[ Reading::start ](reading: &Reading) -> u64;

// TRUSTED: a derived clone.
pub assume_specification[ <Route as Clone>::clone ](route: &Route) -> (copy: Route)
    ensures copy == *route;

// TRUSTED: a derived clone.
pub assume_specification[ <Visa as Clone>::clone ](visa: &Visa) -> (copy: Visa)
    ensures copy == *visa;

// TRUSTED: returns a field.
pub assume_specification[ PolicySnapshot::policy_arc ](snapshot: &PolicySnapshot) -> (policy: Arc<Policy>)
    ensures *policy == snapshot_policy(*snapshot);

// TRUSTED: compares the visa with the relay's peering, which no proof covers; the contract only names the answer.
pub assume_specification[ crate::visa_bootstrap::bootstrap_visa_authorized ](
    asm: &Assembly, snapshot: &PolicySnapshot, metadata: &VisaMetadata,
) -> (authorized: bool)
    ensures authorized ==> peering_authorizes(*snapshot, *metadata);

// ---- Which operations can invalidate a visa ----

/// The one key of the link between two nodes, whichever is named first.
pub uninterp spec fn link_key(a: IpAddr, b: IpAddr) -> (IpAddr, IpAddr);

/// The scope covers the visa: it names an actor at one of its endpoints, or a link its path crosses, or every visa.
pub open spec fn reaches(scope: MarkScope, visa: VisaReach) -> bool {
    match scope {
        MarkScope::All => true,
        MarkScope::Actors(actors) => exists|i: int| 0 <= i < visa.endpoints@.len()
            && actors@.contains(#[trigger] visa.endpoints@[i]),
        MarkScope::Links(links) => exists|i: int| 0 <= i < visa.path@.len() - 1
            && links@.contains(link_key(#[trigger] visa.path@[i], visa.path@[i + 1])),
    }
}

/// The operation covers the visa, and had not ended when a request read the mark as `start`: it was in progress then, or
/// has begun since.
pub open spec fn overlaps(op: Invalidation, start: u64, visa: VisaReach) -> bool {
    &&& op.ended matches Some(end) ==> end > start
    &&& reaches(op.scope, visa)
}

// ---- When an actor's attributes are fresh ----

// TRUSTED: the standard library's equality and hash of an address, both derived from its bytes.
pub broadcast axiom fn axiom_address_is_key()
    ensures #![trigger obeys_key_model::<IpAddr>()] obeys_key_model::<IpAddr>(), obeys_concrete_eq::<IpAddr>();

// TRUSTED: the standard library's hash of a tuple, that of its three texts in order.
pub broadcast axiom fn axiom_identity_is_key()
    ensures #[trigger] obeys_key_model::<Identity>();

/// Two texts are the same key exactly if they read the same.
pub broadcast proof fn lemma_text_keys()
    ensures #[trigger] obeys_deep_eq::<String>(),
{
    reveal(obeys_deep_eq);
}

/// Two identities are the same key exactly if their three texts read the same.
pub broadcast proof fn lemma_identity_keys()
    ensures #[trigger] obeys_deep_eq::<Identity>(),
{
    reveal(obeys_deep_eq);
}

/// The identities as texts.
pub open spec fn identity_texts(identities: Seq<Identity>) -> Seq<(Seq<char>, Seq<char>, Seq<char>)> {
    identities.map_values(|id: Identity| (id.0@, id.1@, id.2@))
}

/// The list gives `source` the position `at`.
pub open spec fn listed_at(list: Seq<(String, u64)>, source: Seq<char>, at: u64) -> bool {
    exists|i: int| 0 <= i < list.len() && (#[trigger] list[i]).0@ == source && list[i].1 == at
}

/// The enrichment used claims from `source` as validated at `at`: its own position if it validated them itself, else what
/// it read.
pub open spec fn used_claims(enrichment: Enrichment, source: Seq<char>, at: u64) -> bool {
    if has_text(enrichment.credentials@, source) { at == enrichment.fetched_at } else { listed_at(enrichment.vouched@, source, at) }
}

/// The stamp says what the enrichment used.
pub open spec fn stamps_enrichment(stamp: Stamp, enrichment: Enrichment) -> bool {
    &&& stamp.fetched_at == enrichment.fetched_at
    &&& stamp.valid_until == enrichment.valid_until
    &&& forall|source: Seq<char>| #[trigger] has_text(stamp.sources@, source) == has_text(enrichment.sources@, source)
    &&& identity_texts(stamp.identities@) == identity_texts(enrichment.identities@)
    &&& forall|source: Seq<char>, at: u64| #[trigger] listed_at(stamp.validations@, source, at) <==> used_claims(enrichment, source, at)
}

/// The change withdraws the claims the actor holds from `source`: it names the actor there, or the whole service.
pub open spec fn withdraws(change: Change, actor: IpAddr, source: Seq<char>) -> bool {
    change.input == Input::Actor(actor, source) || change.input == Input::Service(source)
}

/// No change that withdraws what the actor holds from `source` is later than `at`.
pub open spec fn stands(changes: Seq<Change>, actor: IpAddr, source: Seq<char>, at: u64) -> bool {
    forall|i: int| 0 <= i < changes.len() && withdraws(#[trigger] changes[i], actor, source) ==> changes[i].at <= at
}

/// The actor's claims from `source` were validated at or after every change that withdraws them.
pub open spec fn claims_stand(state: State, actor: IpAddr, source: Seq<char>) -> bool {
    state.validated(actor, source) matches Some(at) && stands(state.recorded(), actor, source, at)
}

/// The enrichment used claims from `source` that were validated at or after every change that withdraws them.
pub open spec fn claims_used_stand(stamp: Stamp, actor: IpAddr, changes: Seq<Change>, source: Seq<char>) -> bool {
    exists|i: int| 0 <= i < stamp.validations@.len() && (#[trigger] stamp.validations@[i]).0@ == source
        && stands(changes, actor, source, stamp.validations@[i].1)
}

/// The change came after the enrichment began, and is about something it asked `source`: about the actor, about one of
/// the identities it asked by, or about the whole service.
pub open spec fn outdates(change: Change, stamp: Stamp, actor: IpAddr, source: Seq<char>) -> bool {
    change.at > stamp.fetched_at && {
        ||| withdraws(change, actor, source)
        ||| exists|i: int| 0 <= i < stamp.identities@.len()
                && change.input == Input::Identity(source, (#[trigger] stamp.identities@[i]).1@, stamp.identities@[i].2@)
    }
}

/// The enrichment is still valid at `now`.
pub open spec fn still_valid(stamp: Stamp, now: int) -> bool {
    stamp.valid_until matches Some(until) && now < instant(until)
}

/// The enrichment makes the actor fresh at `now`, given what one must have used (`needed`) and the changes recorded.
pub open spec fn makes_fresh(stamp: Stamp, actor: IpAddr, needed: Current, changes: Seq<Change>, now: int) -> bool {
    // It asked every service that policy declares.
    &&& forall|i: int| 0 <= i < needed.queryable@.len() ==> has_text(stamp.sources@, #[trigger] needed.queryable@[i]@)
    // It asked by the identities the actor has now.
    &&& identity_texts(stamp.identities@) == identity_texts(needed.identities@)
    // Those that came with a login were still vouched for.
    &&& forall|i: int| 0 <= i < needed.credentials@.len()
            ==> claims_used_stand(stamp, actor, changes, #[trigger] needed.credentials@[i]@)
    // Nothing it asked has changed since it began.
    &&& forall|i: int, k: int| 0 <= i < needed.queryable@.len() && 0 <= k < changes.len()
            ==> !outdates(#[trigger] changes[k], stamp, actor, #[trigger] needed.queryable@[i]@)
    // Its answers are still valid.
    &&& still_valid(stamp, now)
}

/// The actor is fresh at `now`, until `until`: by the enrichment held for it, or because no service is there to ask.
pub open spec fn is_fresh_until(state: State, actor: IpAddr, needed: Current, now: int, until: Option<SystemTime>) -> bool {
    if needed.queryable@.len() == 0 {
        until is None
    } else {
        &&& state.held().contains_key(actor)
        &&& makes_fresh(state.held()[actor], actor, needed, state.recorded(), now)
        &&& until == state.held()[actor].valid_until
    }
}

/// The actor was fresh at `now`, until `until`, by the state as it was read; or it is the visa service's own.
pub open spec fn known_fresh(actor: Actor, now: int, until: Option<SystemTime>) -> bool {
    cached_addr(actor) matches Some(addr) && {
        ||| own_address(addr) && until is None
        ||| exists|state: State, needed: Current| #[trigger] freshness_was(state) && #[trigger] needs(actor, needed)
                && is_fresh_until(state, addr, needed, now, until)
    }
}

/// The claims from `source` of the actor at the address were fresh, or not, by the state as it was read. Without an
/// address they are not.
pub open spec fn claims_were(addr: Option<IpAddr>, source: Seq<char>, fresh: bool) -> bool {
    match addr {
        Some(addr) => exists|state: State| #[trigger] freshness_was(state) && claims_stand(state, addr, source) == fresh,
        None => !fresh,
    }
}

/// `judged` is the actor with each claim that came with a login and is not fresh marked expired, and nothing else changed.
pub open spec fn claims_judged(judged: Actor, actor: Actor) -> bool {
    &&& identity_keys(judged) == identity_keys(actor)
    &&& attrs(judged).dom() == attrs(actor).dom()
    &&& forall|key: Seq<char>| #[trigger] attrs(actor).contains_key(key) ==> {
        let source = attr_source(attrs(actor)[key]);
        ||| attrs(judged)[key] == attrs(actor)[key] && (login_borne(source, false) || claims_were(cached_addr(actor), source, true))
        ||| is_expired_copy(attrs(judged)[key], attrs(actor)[key]) && login_borne(source, true) && claims_were(cached_addr(actor), source, false)
    }
}

/// The change names the actor.
pub open spec fn names_actor(change: Change, actor: IpAddr) -> bool {
    change.input matches Input::Actor(named, _) && named == actor
}

/// The changes a notice about these identities, each a key and a value, makes at `source`.
pub open spec fn identity_changes(source: Seq<char>, named: Seq<(String, String)>, at: u64) -> Seq<Change> {
    named.map_values(|id: (String, String)| Change { input: Input::Identity(source, id.0@, id.1@), at })
}

/// `held` is each attribute of the actor once, and the actor could be given each of them again.
pub open spec fn lists_attributes(held: Seq<&Attribute>, actor: Map<Seq<char>, Attribute>) -> bool {
    &&& forall|i: int| 0 <= i < held.len() ==> actor.contains_key(attr_key(#[trigger] *held[i])) && actor[attr_key(*held[i])] == *held[i]
            && acceptable(*held[i])
    &&& forall|key: Seq<char>| #[trigger] actor.contains_key(key) ==> exists|i: int| 0 <= i < held.len() && attr_key(#[trigger] *held[i]) == key
    &&& forall|i: int, j: int| 0 <= i < j < held.len() ==> attr_key(#[trigger] *held[i]) != attr_key(#[trigger] *held[j])
}

/// `copy` is the attribute, but expired since the start of time as the clock counts it.
pub open spec fn is_expired_copy(copy: Attribute, attr: Attribute) -> bool {
    &&& attr_key(copy) == attr_key(attr)
    &&& attr_source(copy) == attr_source(attr)
    &&& attr_values(copy).map_values(|value: String| value@) == attr_values(attr).map_values(|value: String| value@)
    &&& attr_expires(copy) == 0
}

/// Asked about `source`, the function answered `answer`.
#[verifier::prophetic]
pub open spec fn answered<F: Fn(&str) -> bool>(asked: F, source: Seq<char>, answer: bool) -> bool {
    exists|text: &str| text@ == source && #[trigger] asked.ensures((text,), answer)
}

/// A map with no entry has none by text either.
pub broadcast proof fn lemma_no_entries<K: DeepView, V: DeepView>(map: HashMap<K, V>)
    requires map@ == Map::<K, V>::empty(),
    ensures #[trigger] map.deep_view() == Map::<K::V, V::V>::empty(),
{
    broadcast use lemma_hashmap_deepview_dom;
    assert(map.deep_view().dom() =~= Set::<K::V>::empty());
    assert(map.deep_view() =~= Map::<K::V, V::V>::empty());
}

/// An entry of the map is found by its key's texts.
pub proof fn lemma_entry_by_text<Key: Eq + std::hash::Hash + DeepView>(map: HashMap<Key, u64>, key: Key)
    requires hash_map_inv(&map), map@.contains_key(key), obeys_deep_eq::<Key>(),
    ensures map.deep_view().contains_key(key.deep_view()), map.deep_view()[key.deep_view()] == map@[key],
{
    broadcast use lemma_hashmap_deepview_dom;
    reveal(hash_map_deep_view_impl);
    reveal(obeys_deep_eq);
    assert(map@.dom().map(|k: Key| k.deep_view()).contains(key.deep_view()));
    let found = choose|k: Key| map@.contains_key(k) && #[trigger] k.deep_view() == key.deep_view();
    assert(found.eq_spec(&key));
}

/// Each text of the map is that of an entry.
pub proof fn lemma_text_of_entry<Key: Eq + std::hash::Hash + DeepView>(map: HashMap<Key, u64>, text: Key::V)
    requires map.deep_view().contains_key(text),
    ensures exists|key: Key| #[trigger] map@.contains_key(key) && key.deep_view() == text,
{
    broadcast use lemma_hashmap_deepview_dom;
    assert(map@.dom().map(|k: Key| k.deep_view()).contains(text));
}

/// A copy of an attribute with another expiry is as acceptable as the attribute.
pub proof fn lemma_expired_copy_acceptable(copy: Attribute, attr: Attribute)
    requires is_expired_copy(copy, attr), acceptable(attr),
    ensures acceptable(copy),
{
    let (a, b) = (attr_values(copy), attr_values(attr));
    let texts = |values: Seq<String>| values.map_values(|value: String| value@);
    assert(texts(a) == texts(b));
    assert(a.len() == texts(a).len() && b.len() == texts(b).len());
    if a.len() > 0 { assert(texts(a)[0] == a[0]@ && texts(b)[0] == b[0]@); }
}

pub proof fn lemma_has_text_push(texts: Seq<String>, more: String, text: Seq<char>)
    ensures has_text(texts.push(more), text) == (has_text(texts, text) || more@ == text),
{
    if has_text(texts, text) {
        let i = choose|i: int| 0 <= i < texts.len() && #[trigger] texts[i]@ == text;
        assert(texts.push(more)[i]@ == text);
    }
    assert(texts.push(more)[texts.len() as int] == more);
}

pub proof fn lemma_listed_push(list: Seq<(String, u64)>, more: (String, u64), source: Seq<char>, at: u64)
    ensures listed_at(list.push(more), source, at) == (listed_at(list, source, at) || (more.0@ == source && more.1 == at)),
{
    if listed_at(list, source, at) {
        let i = choose|i: int| 0 <= i < list.len() && (#[trigger] list[i]).0@ == source && list[i].1 == at;
        assert(list.push(more)[i] == list[i]);
    }
    assert(list.push(more)[list.len() as int] == more);
}

// ---- Who may join, and at which address ----

// TRUSTED: opaque; the proofs only tell a refusal from a success.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExOutcome(Outcome);

// TRUSTED: opaque; the proofs only ask it whether an address is in one of its pools.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExNetMgr(NetMgr);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExRole(Role);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExSelfSignedBlob(SelfSignedBlob);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExChallengeAlg(ChallengeAlg);

// TRUSTED: opaque; the proofs read nothing from it.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExConnectionControl(ConnectionControl);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExConnectRequest(ConnectRequest);

// TRUSTED: opaque; the proofs only pass it on.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExClaim(Claim);

// TRUSTED: opaque; the proofs only pass it on.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExPublicKey(PublicKey);

/// The address is in ZPR's own network.
pub uninterp spec fn in_zpr_network(addr: IpAddr) -> bool;

/// The address is in one of the ranges the visa service hands out addresses from.
pub uninterp spec fn in_a_pool(addr: IpAddr) -> bool;

// TRUSTED: compares the address with a constant network; its unit tests are in common/src/addrs.rs.
pub assume_specification[ zpr::addrs::is_zpr_addr ](addr: &IpAddr) -> (inside: bool)
    ensures inside == in_zpr_network(*addr);

// TRUSTED: compares the address with the constant ranges.
pub assume_specification[ NetMgr::is_managed_address ](pool: &NetMgr, addr: &IpAddr) -> (inside: bool)
    ensures inside == in_a_pool(*addr);

/// `actor` may have the address it carries, `addr`, given who claims and who holds it.
pub(crate) open spec fn may_have(actor: Actor, addr: IpAddr, claim: AddrClaim, vs_addr: IpAddr) -> bool {
    let holder = match claim.holder {
        Some(holder) => Some(*holder),
        None => None,
    };
    may_take(actor, addr, claim.renewal_of, holder, vs_addr)
}

/// `actor` may have `addr`, which `holder` has now, if its session at `renewal_of` was proven.
pub open spec fn may_take(
    actor: Actor, addr: IpAddr, renewal_of: Option<IpAddr>, holder: Option<Actor>, vs_addr: IpAddr,
) -> bool {
    let cn = actor_cn(attrs(actor));
    let is_vs = cn == Some(VS_CN@);
    // The caller proved the session of the actor at this address.
    ||| renewal_of == Some(addr)
    ||| match holder {
        // A live actor holds it: only a node with the same CN, or the visa service itself, may come back to it.
        Some(holder) => {
            let holder_cn = actor_cn(attrs(holder));
            ||| is_node_actor(attrs(holder)) && is_node_actor(attrs(actor)) && cn is Some && holder_cn == cn
            ||| addr == vs_addr && is_vs && holder_cn == cn
        },
        // Nobody holds it: it must be a ZPR address outside the pools, and only the visa service may have its own.
        None => in_zpr_network(addr) && !in_a_pool(addr) && (addr == vs_addr ==> is_vs),
    }
}

/// Whole seconds from the UNIX epoch to the time; 0 for a time before it.
pub uninterp spec fn epoch_secs(time: int) -> u64;

/// The bootstrap key that policy binds to the blob's CN signed the blob's timestamp, CN and challenge.
pub uninterp spec fn bootstrap_signed(policy: Policy, blob: SelfSignedBlob) -> bool;

/// The blob proves its CN at `now`: that CN's key in policy signed it, at most [MAX_CLOCK_SKEW_SECS] before or after.
pub open spec fn device_proven(policy: Policy, blob: SelfSignedBlob, now: int) -> bool {
    &&& bootstrap_signed(policy, blob)
    &&& -MAX_CLOCK_SKEW_SECS <= epoch_secs(now) - blob.timestamp <= MAX_CLOCK_SKEW_SECS
}

/// The visa service's own statement that the CN is `cn`.
pub open spec fn is_cn_claim(attr: Attribute, cn: Seq<char>) -> bool {
    attr_key(attr) == key::CN@ && is_only_value(attr, cn) && attr_source(attr) == "zpr"@
}

/// The peer claimed the CN.
pub open spec fn claims_cn(claims: Seq<Attribute>, cn: Seq<char>) -> bool {
    exists|claim: Attribute| #[trigger] claims.contains(claim) && attr_key(claim) == key::CN@ && is_only_value(claim, cn)
}

// ---- Who may join, as whom, and at which address ----

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExAuthBlob(AuthBlob);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExAuthCodeBlob(AuthCodeBlob);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExOidcBlob(OidcBlob);

/// The actor store had `holder` at the address, or nobody.
pub uninterp spec fn held_by(addr: IpAddr, holder: Option<Actor>) -> bool;

/// The pool for the role handed out the address.
pub uninterp spec fn drawn_for(role: Role, addr: IpAddr) -> bool;

/// The CN was not on the denylist of revoked bootstrap keys.
pub uninterp spec fn not_denylisted(cn: Seq<char>) -> bool;

/// `service` is the identity provider that policy declares for the blob's issuer, and it vouches for the blob: its token
/// is signed by the provider's keys, unexpired, meant for this client, and carries the blob's nonce.
pub uninterp spec fn login_proven(snapshot: PolicySnapshot, blob: OidcBlob, service: Seq<char>) -> bool;

/// The provider that proved the login says this in the blob's token: a claim that policy maps to an attribute, the user
/// authority that names the provider, or an anchor of the session (`sub`, `auth_time`, `iat`).
pub uninterp spec fn login_claims(snapshot: PolicySnapshot, blob: OidcBlob, claim: Attribute) -> bool;

/// The policy declares `source` as a service whose claims arrive with a login.
pub uninterp spec fn login_service(snapshot: PolicySnapshot, source: Seq<char>) -> bool;

/// The policy declares `source` as a service that is asked for attributes.
pub uninterp spec fn queried_service(snapshot: PolicySnapshot, source: Seq<char>) -> bool;

/// Every service of the policy that is asked for attributes answered for an actor with these anchors, and `vended` is all
/// they returned, with the user authority derived from it. For the visa service's own actor none is asked, and `vended` is
/// empty.
pub uninterp spec fn vended_for(snapshot: PolicySnapshot, anchors: Seq<Attribute>, vended: Seq<Attribute>) -> bool;

/// `place`: the actor gets `addr`, given who holds the address it carries.
pub(crate) open spec fn rightly_placed(actor: Actor, addr: IpAddr, drawn: Option<IpAddr>, holder: Option<Actor>) -> bool {
    match cached_addr(actor) {
        // It carries an address: it gets that one, if it may have it from the actor the store has there.
        Some(carried) => {
            &&& addr == carried && drawn is None && held_by(carried, holder)
            &&& exists|vs_addr: IpAddr| #[trigger] own_address(vs_addr) && may_take(actor, addr, None, holder, vs_addr)
        },
        // It carries none: it gets one from the pool for its role, reported so that a failed join returns it.
        None => holder is None && drawn == Some(addr)
            && drawn_for(if is_node_actor(attrs(actor)) { Role::Node } else { Role::Adapter }, addr),
    }
}

/// A service that is asked for attributes may return the claim: never a CN or a device authority, which only a login proves,
/// and a user authority only as its own.
pub open spec fn may_vend(snapshot: PolicySnapshot, claim: Attribute) -> bool {
    &&& attr_key(claim) != key::CN@ && attr_key(claim) != key::DEVICE_AUTHORITY@
    &&& attr_key(claim) == key::USER_AUTHORITY@ ==> queried_service(snapshot, attr_source(claim))
}

/// The claim is an anchor: the visa service's own, or that of a login.
pub open spec fn is_anchor_claim(snapshot: PolicySnapshot, claim: Attribute) -> bool {
    attr_source(claim) == "zpr"@ || login_service(snapshot, attr_source(claim))
}

/// The claims prove that the actor is the visa service.
pub open spec fn claims_vs(claims: Seq<Attribute>) -> bool {
    exists|c: Attribute| #[trigger] claims.contains(c) && attr_key(c) == key::CN@ && has_text(attr_values(c), VS_CN@)
}

/// The claims include one of this key.
pub open spec fn claims_key(claims: Seq<Attribute>, key: Seq<char>) -> bool {
    exists|c: Attribute| #[trigger] claims.contains(c) && attr_key(c) == key
}

/// The trusted services grant exactly one address: there is a grant, and every value of every grant has this text.
pub open spec fn grants_only(claims: Seq<Attribute>, text: Seq<char>) -> bool {
    &&& exists|c: Attribute| #[trigger] claims.contains(c) && attr_key(c) == key::DEVICE_ZPR_ADDR@ && attr_values(c).len() > 0
    &&& forall|c: Attribute, i: int| claims.contains(c) && attr_key(c) == key::DEVICE_ZPR_ADDR@
        && 0 <= i < attr_values(c).len() ==> (#[trigger] attr_values(c)[i])@ == text
}

/// The claim grants an address, by at least one value.
pub open spec fn has_grant(claim: Attribute) -> bool {
    attr_key(claim) == key::DEVICE_ZPR_ADDR@ && attr_values(claim).len() > 0
}

/// Every address the claim grants, if any, has this text; with no text it grants none.
pub open spec fn grants_at_most(claim: Attribute, text: Option<Seq<char>>) -> bool {
    attr_key(claim) == key::DEVICE_ZPR_ADDR@ ==> forall|i: int| 0 <= i < attr_values(claim).len() ==>
        text == Some((#[trigger] attr_values(claim)[i])@)
}

/// The text, if there is one.
pub open spec fn text_of(text: Option<&str>) -> Option<Seq<char>> {
    match text { Some(text) => Some(text@), None => None }
}

/// `actor` is `approved` with the address the trusted services grant, if they grant one.
pub open spec fn has_granted_address(actor: Actor, approved: Actor, claims: Seq<Attribute>) -> bool {
    if !claims_key(claims, key::DEVICE_ZPR_ADDR@) {
        attrs(actor) == attrs(approved)
    } else {
        exists|text: Seq<char>| #[trigger] grants_only(claims, text) && address_in(text) is Some
            && cached_addr(actor) == address_in(text) && {
            // The grant must agree with an address the actor has already.
            ||| cached_addr(approved) == address_in(text) && attrs(actor) == attrs(approved)
            ||| cached_addr(approved) is None && attrs(actor).remove(key::ZPR_ADDR@) == attrs(approved)
                && attrs(actor).contains_key(key::ZPR_ADDR@) && is_only_value(attrs(actor)[key::ZPR_ADDR@], text)
        }
    }
}

/// The blob is what a node presented: this signature of this CN, challenge and timestamp.
pub open spec fn is_blob_of(blob: SelfSignedBlob, cn: Seq<char>, challenge: Seq<u8>, timestamp: u64, signature: Seq<u8>) -> bool {
    &&& blob.cn@ == cn && blob.challenge@ == challenge
    &&& blob.timestamp == timestamp && blob.signature@ == signature
}

/// The visa service's own statement of the policy's version, or of 0 for a policy without one.
pub open spec fn is_version_claim(claim: Attribute, policy: Policy) -> bool {
    &&& attr_key(claim) == key::CONFIG_ID@ && attr_source(claim) == "zpr"@
    &&& attr_values(claim).len() == 1
    &&& is_number_text(match policy_version(policy) { Some(version) => version, None => 0 }, attr_values(claim)[0]@)
}

/// Policy approved the actor as `approved`, and then it got its granted address, for claims that are exactly: the anchors
/// among `authenticated` and `config`, what every trusted service `vended` for them (none is asked about
/// the visa service itself), and `own`, the visa service's address.
pub open spec fn admitted_with(
    actor: Actor, snapshot: PolicySnapshot, authenticated: Seq<Attribute>, asserted: Seq<Attribute>,
    approved: Actor, config: Attribute, vended: Seq<Attribute>, own: Seq<Attribute>, now: int,
) -> bool {
    let anchors = authenticated.push(config).filter(|c: Attribute| is_anchor_claim(snapshot, c));
    let known = anchors + vended;
    let claims = known + own;
    // The policy's version is among them, and every trusted service that had to be asked answered.
    &&& is_version_claim(config, snapshot_policy(snapshot))
    &&& vended_for(snapshot, anchors, vended)
    &&& forall|c: Attribute| #[trigger] vended.contains(c) ==> may_vend(snapshot, c)
    // The visa service, and only it, is given its own address.
    &&& if claims_vs(known) && !claims_key(known, key::ZPR_ADDR@) {
        own.len() == 1 && attr_key(own[0]) == key::ZPR_ADDR@
            && (address_in(first_text(own[0])) matches Some(addr) && own_address(addr))
    } else {
        own.len() == 0
    }
    // Policy approved exactly these claims, under the same snapshot. Of what the peer asserted it saw only addresses.
    &&& clock_read(now)
    &&& rightly_approved(approved, snapshot_policy(snapshot), claims,
        addresses_among(asserted), now)
    // Nothing was added since but a granted address, and its authorities as identity attributes.
    &&& has_granted_address(actor, approved, claims)
    &&& address_agrees(actor)
    &&& identity_keys(approved).is_prefix_of(identity_keys(actor))
    &&& forall|k: Seq<char>| k == key::DEVICE_AUTHORITY@ || k == key::USER_AUTHORITY@ ==>
        (attrs(actor).contains_key(k) ==> #[trigger] identity_keys(actor).contains(k))
}

/// `approve_endpoint`: policy admits the actor, given what was `authenticated` and what the peer only `asserted`.
pub open spec fn rightly_admitted(
    actor: Actor, snapshot: PolicySnapshot, authenticated: Seq<Attribute>, asserted: Seq<Attribute>,
) -> bool {
    exists|approved: Actor, config: Attribute, vended: Seq<Attribute>, own: Seq<Attribute>, now: int|
        #[trigger] admitted_with(actor, snapshot, authenticated, asserted, approved, config, vended, own, now)
}

/// The self-signed blob proves its CN, by a bootstrap key that isn't revoked.
pub open spec fn blob_proves_device(snapshot: PolicySnapshot, blob: SelfSignedBlob) -> bool {
    &&& not_denylisted(blob.cn@)
    &&& exists|now: int| #[trigger] clock_read(now) && device_proven(snapshot_policy(snapshot), blob, now)
}

/// The blob proves whom it names. An authorization-code blob never does.
pub open spec fn blob_proven(snapshot: PolicySnapshot, blob: AuthBlob) -> bool {
    match blob {
        AuthBlob::SS(blob) => blob_proves_device(snapshot, blob),
        AuthBlob::Oidc(blob) => exists|service: Seq<char>| login_proven(snapshot, blob, service),
        AuthBlob::AC(_) => false,
    }
}

/// `approve_adapter_or_node` and `authenticate_node`: the actor is who the blobs prove, and nobody else.
pub open spec fn rightly_identified(actor: Actor, snapshot: PolicySnapshot, blobs: Seq<AuthBlob>) -> bool {
    let held = attrs(actor);
    // At least one blob, every one proven, and at most one for the device and one for the user.
    &&& blobs.len() > 0
    &&& forall|i: int| 0 <= i < blobs.len() ==> blob_proven(snapshot, #[trigger] blobs[i])
    &&& forall|i: int, j: int| 0 <= i < j < blobs.len() ==>
        ((#[trigger] blobs[i]) is SS != (#[trigger] blobs[j]) is SS)
    // It has a CN exactly if a self-signed blob proves it, and then that one.
    &&& held.contains_key(key::CN@) == exists|i: int| 0 <= i < blobs.len() && (#[trigger] blobs[i]) is SS
    &&& forall|i: int| 0 <= i < blobs.len() ==>
        ((#[trigger] blobs[i]) matches AuthBlob::SS(blob) ==> is_only_value(held[key::CN@], blob.cn@))
    // It has the device authority exactly if it has a CN.
    &&& held.contains_key(key::DEVICE_AUTHORITY@) == held.contains_key(key::CN@)
    // It has a user authority only from the provider that proved a login, or from a service that was asked.
    &&& held.contains_key(key::USER_AUTHORITY@) ==> {
        let source = attr_source(held[key::USER_AUTHORITY@]);
        ||| queried_service(snapshot, source)
        ||| exists|i: int| 0 <= i < blobs.len()
            && ((#[trigger] blobs[i]) matches AuthBlob::Oidc(blob) && login_proven(snapshot, blob, source))
    }
}

/// The visa service's own statement of where the peer docks, or of its substrate address or public key.
pub open spec fn is_connection_claim(claim: Attribute) -> bool {
    attr_source(claim) == "zpr"@ && (attr_key(claim) == key::CONNECT_VIA@ || attr_key(claim) == key::SUBSTRATE_ADDR@
        || attr_key(claim) == key::A2A_DH_PUBKEY@)
}

/// The visa service's own statement that it authenticated the device.
pub open spec fn is_device_authority(claim: Attribute) -> bool {
    attr_source(claim) == "zpr"@ && attr_key(claim) == key::DEVICE_AUTHORITY@
}

/// The login gives the claim: never a CN or a device authority, and a user authority only that of its own provider.
pub open spec fn login_claim(snapshot: PolicySnapshot, blob: OidcBlob, claim: Attribute) -> bool {
    &&& login_claims(snapshot, blob, claim)
    &&& attr_key(claim) != key::CN@ && attr_key(claim) != key::DEVICE_AUTHORITY@
    &&& attr_key(claim) == key::USER_AUTHORITY@ ==> login_proven(snapshot, blob, attr_source(claim))
}

/// The claim was authenticated by one of the blobs, or is what the visa service itself saw of the connection.
pub open spec fn claim_authenticated(snapshot: PolicySnapshot, blobs: Seq<AuthBlob>, claim: Attribute) -> bool {
    ||| is_connection_claim(claim)
    // The CN and the device authority that a blob proved.
    ||| exists|i: int| 0 <= i < blobs.len() && ((#[trigger] blobs[i]) matches AuthBlob::SS(blob)
        && (is_device_authority(claim) || is_cn_claim(claim, blob.cn@)))
    // A login's: what its provider's token says, by the mapping in policy.
    ||| exists|i: int| 0 <= i < blobs.len()
        && ((#[trigger] blobs[i]) matches AuthBlob::Oidc(blob) && login_claim(snapshot, blob, claim))
}

/// `actor` is `admitted` with an identity token of the visa service, which now identifies it first.
pub(crate) open spec fn is_stamped(actor: Actor, admitted: Actor) -> bool {
    &&& attrs(actor).remove(ATTR_KEY_VS_IDENT@) == attrs(admitted).remove(ATTR_KEY_VS_IDENT@)
    &&& attrs(actor).contains_key(ATTR_KEY_VS_IDENT@)
    &&& identity_keys(actor) == seq![ATTR_KEY_VS_IDENT@] + identity_keys(admitted)
    &&& cached_addr(actor) == cached_addr(admitted)
}

/// `approve_adapter_or_node` and `authenticate_node`: the actor may join. The blobs prove who it is, and one policy
/// that was in force admits it on nothing but what they prove and what the trusted services add.
pub(crate) open spec fn may_join(actor: Actor, blobs: Seq<AuthBlob>, asserted: Seq<Attribute>) -> bool {
    exists|snapshot: PolicySnapshot, admitted: Actor, authenticated: Seq<Attribute>| {
        &&& in_force(snapshot_policy(snapshot))
        &&& #[trigger] rightly_identified(actor, snapshot, blobs)
        &&& forall|i: int| 0 <= i < authenticated.len() ==>
            claim_authenticated(snapshot, blobs, #[trigger] authenticated[i])
        &&& #[trigger] rightly_admitted(admitted, snapshot, authenticated, asserted)
        &&& is_stamped(actor, admitted)
    }
}

/// `approve_adapter_or_node` only: whoever has the visa service's CN has its address.
pub open spec fn vs_at_own_address(actor: Actor) -> bool {
    actor_cn(attrs(actor)) == Some(VS_CN@) ==> (cached_addr(actor) matches Some(addr) && own_address(addr))
}

// ---- Login nonces ----

/// The epoch of a VS-API session: a later session of a node has a larger one.
pub uninterp spec fn epoch_of(session: Seq<char>) -> u64;

// TRUSTED: parses the session's text as a number, 0 if it is none; session_epoch_is_the_position checks it.
pub assume_specification[ crate::link_state::session_epoch ](session: Option<&str>) -> (epoch: u64)
    ensures session matches Some(session) ==> epoch == epoch_of(session@);

/// The nonces that `keeps` accepts.
pub open spec fn kept_nonces(nonces: Map<Seq<char>, Issued>, keeps: spec_fn(Issued) -> bool) -> Map<Seq<char>, Issued> {
    nonces.restrict(nonces.dom().filter(|text: Seq<char>| keeps(nonces[text])))
}

/// The nonces that can still be used at `now`.
pub open spec fn unexpired(nonces: Map<Seq<char>, Issued>, now: int) -> Map<Seq<char>, Issued> {
    kept_nonces(nonces, |n: Issued| now <= n.expires)
}

/// The nonces without those the actor holds under another session.
pub open spec fn of_session(nonces: Map<Seq<char>, Issued>, actor: IpAddr, session: Seq<char>) -> Map<Seq<char>, Issued> {
    kept_nonces(nonces, |n: Issued| n.actor != actor || n.session == session)
}

/// The unexpired nonces, without those the actor holds under another session.
pub open spec fn current_nonces(nonces: Map<Seq<char>, Issued>, actor: IpAddr, session: Seq<char>, now: int) -> Map<Seq<char>, Issued> {
    of_session(unexpired(nonces, now), actor, session)
}

/// The nonce is the actor's, under a later session than `session`.
pub open spec fn is_newer(nonce: Issued, actor: IpAddr, session: Seq<char>) -> bool {
    nonce.actor == actor && epoch_of(nonce.session) > epoch_of(session)
}

/// The actor holds a nonce under a later session than `session`.
pub open spec fn newer_session(nonces: Map<Seq<char>, Issued>, actor: IpAddr, session: Seq<char>) -> bool {
    exists|text: Seq<char>| #[trigger] nonces.contains_key(text) && is_newer(nonces[text], actor, session)
}

/// The nonce was issued to this actor in this session, has not expired, and no login holds it.
pub open spec fn is_usable(nonces: Map<Seq<char>, Issued>, nonce: Seq<char>, actor: IpAddr, session: Seq<char>, now: int) -> bool {
    &&& nonces.contains_key(nonce)
    &&& nonces[nonce].actor == actor && nonces[nonce].session == session
    &&& now <= nonces[nonce].expires
    &&& !nonces[nonce].held
}

/// The nonces with one of them held by a login, or no longer.
pub open spec fn with_held(nonces: Map<Seq<char>, Issued>, nonce: Seq<char>, held: bool) -> Map<Seq<char>, Issued> {
    nonces.insert(nonce, Issued { held, ..nonces[nonce] })
}

/// The nonces after one was presented: held if it was `accepted`, left alone if another login holds it, else gone.
pub open spec fn after_presenting(nonces: Map<Seq<char>, Issued>, nonce: Seq<char>, accepted: bool) -> Map<Seq<char>, Issued> {
    if accepted {
        with_held(nonces, nonce, true)
    } else if nonces.contains_key(nonce) && nonces[nonce].held {
        nonces
    } else {
        nonces.remove(nonce)
    }
}

// TRUSTED: opaque; its contracts only name the state it holds under its lock.
#[verifier::external_type_specification]
#[verifier::external_body]
pub(crate) struct ExLoginNonceStore(LoginNonceStore);

// TRUSTED: opaque; [holds_nonce] names the nonce it holds. Its `Drop` hands the nonce back (`State::hand_back`, proven),
// which login_nonce.rs tests.
#[verifier::external_type_specification]
#[verifier::external_body]
pub(crate) struct ExReservation<'a>(Reservation<'a>);

/// The nonce store held this state when it was asked.
pub uninterp spec fn nonces_were(state: crate::login_nonce::State) -> bool;

/// The reservation is that of the nonce with this text.
pub(crate) uninterp spec fn holds_nonce(reservation: Reservation<'_>, nonce: Seq<char>) -> bool;

// TRUSTED: takes the lock and does what `State::reserve` does, which is proven. Every writer under the lock is a proven
// function of `State` that keeps its invariant.
pub(crate) assume_specification<'a>[ LoginNonceStore::consume ](
    store: &'a LoginNonceStore, nonce: &str, actor: IpAddr, session: &str, now: SystemTime,
) -> (reserved: Option<Reservation<'a>>)
    ensures
        reserved matches Some(reservation) ==> holds_nonce(reservation, nonce@)
            && exists|state: crate::login_nonce::State| #[trigger] nonces_were(state)
                && is_usable(state.nonces(), nonce@, actor, session@, instant(now));

// ---- Renewals ----

// TRUSTED: opaque; the functions below name what its fields say.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExOidcTrustedService(OidcTrustedService);

// TRUSTED: opaque; the functions below name what its fields say.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExValidatedToken(ValidatedToken);

/// The identity provider's name in policy, which its claims carry as their source.
pub uninterp spec fn provider_id(provider: OidcTrustedService) -> Seq<char>;

/// How long after its token was minted a login or renewal ends.
pub uninterp spec fn provider_lifetime(provider: OidcTrustedService) -> int;

/// When a login made at `auth_time` ends however often it is renewed; `None` if policy sets no such limit.
pub uninterp spec fn login_ceiling(provider: OidcTrustedService, auth_time: int) -> Option<int>;

/// The attribute that policy maps the provider's subject to, if any.
pub uninterp spec fn subject_key(provider: OidcTrustedService) -> Option<Seq<char>>;

/// The policy declares the provider for this issuer.
pub uninterp spec fn provider_for(snapshot: PolicySnapshot, issuer: Seq<char>, provider: OidcTrustedService) -> bool;

/// `token` is what the blob's token says, and the provider vouches for it: it is signed by the provider's keys, meant for
/// this client, from an allowed domain, and neither expired nor minted in the future, give or take the clock skew the
/// provider is allowed. Nothing is said of its nonce, which a renewal doesn't check.
pub uninterp spec fn token_proven(provider: OidcTrustedService, blob: OidcBlob, token: ValidatedToken) -> bool;

/// The token's subject.
pub uninterp spec fn token_sub(token: ValidatedToken) -> Seq<char>;

/// When the user logged in, by the token.
pub uninterp spec fn token_auth_time(token: ValidatedToken) -> int;

/// When the token was minted.
pub uninterp spec fn token_iat(token: ValidatedToken) -> int;

/// The number of seconds the text spells, if it is one.
pub uninterp spec fn seconds_in(text: Seq<char>) -> Option<u64>;

/// The clock can represent the time.
pub uninterp spec fn representable(time: int) -> bool;

// TRUSTED: returns a field.
pub assume_specification[ OidcTrustedService::id ](provider: &OidcTrustedService) -> (id: &str)
    ensures id@ == provider_id(*provider);

// TRUSTED: a field, as a span of seconds.
pub assume_specification[ OidcTrustedService::lifetime ](provider: &OidcTrustedService) -> (lifetime: Duration)
    ensures nanos(lifetime) == provider_lifetime(*provider);

// TRUSTED: adds a constant span to the time; the tests in oidc/store.rs check it.
pub assume_specification[ OidcTrustedService::session_ceiling ](provider: &OidcTrustedService, auth_time: SystemTime) -> (ceiling: Option<SystemTime>)
    ensures instant_of(ceiling) == login_ceiling(*provider, instant(auth_time));

// TRUSTED: looks `sub` up in the provider's mapping.
pub(crate) assume_specification[ OidcTrustedService::mapped_sub_key ](provider: &OidcTrustedService) -> (key: Option<String>)
    ensures match key { Some(key) => subject_key(*provider) == Some(key@), None => subject_key(*provider) is None };

// TRUSTED: maps the token's claims by the provider's mapping, with the provider's id and this expiry on each (tests in
// oidc/store.rs). Installing a policy that maps one to an attribute only ZPR may set is refused
// (test_reserved_attributes_are_refused).
pub assume_specification[ OidcTrustedService::map_claims ](provider: &OidcTrustedService, token: &ValidatedToken, expires: SystemTime) -> (result: Result<Vec<Attribute>, ServiceError>)
    ensures
        result matches Ok(claims) ==> forall|i: int| 0 <= i < claims@.len() ==>
            provider_claim(#[trigger] claims@[i], provider_id(*provider), instant(expires))
            && attr_key(claims@[i]) != key::USER_AUTHORITY@;

// TRUSTED: compares the issuer with those of the snapshot's providers; the contract only names the answer.
pub assume_specification[ PolicySnapshot::oidc_service_for_issuer ](snapshot: &PolicySnapshot, issuer: &str) -> (provider: Option<Arc<OidcTrustedService>>)
    ensures provider matches Some(provider) ==> provider_for(*snapshot, issuer@, *provider);

// TRUSTED: joins the two texts; test_session_keys checks it.
pub(crate) assume_specification[ session_sub_key ](source: &str) -> (key: String)
    ensures key@ == sub_record(source@);

// TRUSTED: joins the two texts; test_session_keys checks it.
pub(crate) assume_specification[ session_auth_time_key ](source: &str) -> (key: String)
    ensures key@ == auth_time_record(source@);

// TRUSTED: joins the two texts; test_session_keys checks it.
pub(crate) assume_specification[ session_iat_key ](source: &str) -> (key: String)
    ensures key@ == iat_record(source@);

/// The attributes that record a login on the actor: its subject, when it was made, and when its latest token was minted.
pub open spec fn sub_record(source: Seq<char>) -> Seq<char> { "zpr.session_sub."@ + source }
pub open spec fn auth_time_record(source: Seq<char>) -> Seq<char> { "zpr.session_auth_time."@ + source }
pub open spec fn iat_record(source: Seq<char>) -> Seq<char> { "zpr.session_iat."@ + source }

/// The instant, if there is a time.
pub open spec fn instant_of(time: Option<SystemTime>) -> Option<int> {
    match time { Some(time) => Some(instant(time)), None => None }
}

/// When a credential ends: `lifetime` after its token was minted, or at the login's ceiling if that is sooner. At the
/// minting itself if the clock can't represent the sum.
pub open spec fn credential_end(iat: int, ceiling: Option<int>, lifetime: int) -> int {
    let end = if representable(iat + lifetime) { iat + lifetime } else { iat };
    match ceiling { Some(ceiling) if ceiling < end => ceiling, _ => end }
}

/// The actor holds exactly this value of `key` from the provider `id`, and it has not expired.
pub open spec fn anchored(held: Map<Seq<char>, Attribute>, id: Seq<char>, key: Seq<char>, value: Seq<char>, now: int) -> bool {
    holds_only(held, key, value) && attr_source(held[key]) == id && attr_expires(held[key]) > now
}

/// The actor's record of its login at the provider `id`, unexpired: this subject, login time and latest minting time.
pub open spec fn carries_login(held: Map<Seq<char>, Attribute>, id: Seq<char>, sub: Seq<char>, auth_time: u64, iat: u64, now: int) -> bool {
    &&& anchored(held, id, sub_record(id), sub, now)
    &&& exists|text: Seq<char>| #[trigger] anchored(held, id, auth_time_record(id), text, now) && seconds_in(text) == Some(auth_time)
    &&& exists|text: Seq<char>| #[trigger] anchored(held, id, iat_record(id), text, now) && seconds_in(text) == Some(iat)
}

/// The token continues the login that the actor carries from the provider.
pub open spec fn continues_login(held: Map<Seq<char>, Attribute>, provider: OidcTrustedService, token: ValidatedToken, now: int) -> bool {
    let id = provider_id(provider);
    // The same provider admitted the actor.
    &&& holds_only(held, key::USER_AUTHORITY@, id)
    // The same subject, as the actor's attribute and as the login's own record.
    &&& subject_key(provider) matches Some(key) && holds_only(held, key, token_sub(token))
    // The same login, by a token minted later than the last one.
    &&& exists|iat: u64| iat < epoch_secs(token_iat(token))
        && #[trigger] carries_login(held, id, token_sub(token), epoch_secs(token_auth_time(token)), iat, now)
}

/// The claim is the provider's and ends at `expires`: never a CN or a device authority, and a user authority only its own.
pub open spec fn provider_claim(claim: Attribute, id: Seq<char>, expires: int) -> bool {
    &&& attr_source(claim) == id && attr_expires(claim) == expires
    &&& attr_key(claim) != key::CN@ && attr_key(claim) != key::DEVICE_AUTHORITY@
    &&& attr_key(claim) == key::USER_AUTHORITY@ ==> is_only_value(claim, id)
}

/// The claims start with the user authority of the provider `id` and the record of the login: the token's subject, and
/// when the login and the token were made.
pub open spec fn records_login(claims: Seq<Attribute>, id: Seq<char>, token: ValidatedToken) -> bool {
    &&& claims.len() >= 4
    &&& attr_key(claims[0]) == key::USER_AUTHORITY@ && is_only_value(claims[0], id)
    &&& attr_key(claims[1]) == sub_record(id) && is_only_value(claims[1], token_sub(token))
    &&& attr_key(claims[2]) == auth_time_record(id) && attr_values(claims[2]).len() == 1
    &&& is_number_text(epoch_secs(token_auth_time(token)), first_text(claims[2]))
    &&& attr_key(claims[3]) == iat_record(id) && attr_values(claims[3]).len() == 1
    &&& is_number_text(epoch_secs(token_iat(token)), first_text(claims[3]))
}

/// What the actor at `addr` holds from the login service `source` was withdrawn, or was never known, when asked.
pub open spec fn claims_withdrawn(addr: IpAddr, source: Seq<char>) -> bool {
    exists|state: State| #[trigger] freshness_was(state) && !claims_stand(state, addr, source)
}

/// What the actor holds from the login service `source` had not been withdrawn when asked.
pub open spec fn claims_stood(actor: Actor, source: Seq<char>) -> bool {
    &&& cached_addr(actor) is Some
    &&& exists|state: State| #[trigger] freshness_was(state) && claims_stand(state, cached_addr(actor)->0, source)
}

/// `renews_login`, by this provider and token at `now`.
pub open spec fn renews_login_by(
    actor: Actor, snapshot: PolicySnapshot, blob: OidcBlob, claims: Seq<Attribute>,
    provider: OidcTrustedService, token: ValidatedToken, now: int,
) -> bool {
    let (id, iat) = (provider_id(provider), token_iat(token));
    let end = credential_end(iat, login_ceiling(provider, token_auth_time(token)), provider_lifetime(provider));
    &&& clock_read(now)
    // The provider that policy declares for the blob's issuer vouches for the token.
    &&& provider_for(snapshot, blob.issuer@, provider) && token_proven(provider, blob, token)
    // It continues the login that the actor carries, and what the actor holds from the provider was not withdrawn.
    &&& continues_login(attrs(actor), provider, token, now)
    &&& claims_stood(actor, id)
    // The renewal is not over yet, and every claim is the provider's and ends with it.
    &&& now < end
    &&& forall|i: int| 0 <= i < claims.len() ==> provider_claim(#[trigger] claims[i], id, end)
    // The login's record moves on to this token.
    &&& records_login(claims, id, token)
}

/// `reauthenticate_oidc_blob`: the blob's token renews the login that the actor carries, and gives these claims.
pub open spec fn renews_login(actor: Actor, snapshot: PolicySnapshot, blob: OidcBlob, claims: Seq<Attribute>) -> bool {
    exists|provider: OidcTrustedService, token: ValidatedToken, now: int|
        #[trigger] renews_login_by(actor, snapshot, blob, claims, provider, token, now)
}

/// `reauthenticate_ss_blob`: the blob proves the actor's own device again, and gives these claims.
pub open spec fn renews_device(actor: Actor, snapshot: PolicySnapshot, blob: SelfSignedBlob, claims: Seq<Attribute>) -> bool {
    // The actor was admitted by bootstrap, and the blob's CN is its own.
    &&& holds_only(attrs(actor), key::DEVICE_AUTHORITY@, key::AUTHORITY_METHOD_BOOTSTRAP@)
    &&& actor_cn(attrs(actor)) == Some(blob.cn@)
    // The blob proves that CN now, under this policy, by a key that isn't revoked.
    &&& blob_proves_device(snapshot, blob)
    // It renews the device authority and the CN, and nothing else.
    &&& claims.len() == 2 && is_device_authority(claims[0]) && is_cn_claim(claims[1], blob.cn@)
}

/// The request is a node's, for its own actor.
pub open spec fn is_own_actor(actor: Actor, addr: IpAddr, via: IpAddr) -> bool {
    addr == via && is_node_actor(attrs(actor))
}

/// The actor docks at the node `via`.
pub open spec fn docks_via(held: Map<Seq<char>, Attribute>, via: IpAddr) -> bool {
    held.contains_key(key::CONNECT_VIA@) && attr_values(held[key::CONNECT_VIA@]).len() == 1
        && address_in(first_text(held[key::CONNECT_VIA@])) == Some(via)
}

/// The node `via` may ask to renew the actor at `addr`: a node its own, in that actor's current session, and else the node
/// at which the actor docks.
pub open spec fn may_ask(actor: Actor, addr: IpAddr, via: IpAddr, session: Option<Seq<char>>) -> bool {
    if is_own_actor(actor, addr, via) {
        session is Some && holds_only(attrs(actor), key::SESSION@, session->0)
    } else {
        docks_via(attrs(actor), via)
    }
}

/// The blobs are exactly these: at most one for the device, one for the user, and no other kind.
pub open spec fn is_blob_split(blobs: Seq<AuthBlob>, device: Option<SelfSignedBlob>, user: Option<OidcBlob>) -> bool {
    &&& blobs.len() == (if device is Some { 1int } else { 0 }) + (if user is Some { 1int } else { 0 })
    &&& device matches Some(blob) ==> blobs.contains(AuthBlob::SS(blob))
    &&& user matches Some(blob) ==> blobs.contains(AuthBlob::Oidc(blob))
}

/// There is at least one blob, and they are exactly these.
pub open spec fn right_blobs(blobs: Seq<AuthBlob>, device: Option<SelfSignedBlob>, user: Option<OidcBlob>) -> bool {
    blobs.len() > 0 && is_blob_split(blobs, device, user)
}

/// The login service that gave the actor its user authority, if policy declares it as one.
pub open spec fn login_backing(snapshot: PolicySnapshot, held: Map<Seq<char>, Attribute>) -> Option<Seq<char>> {
    if held.contains_key(key::USER_AUTHORITY@) && attr_values(held[key::USER_AUTHORITY@]).len() == 1
        && login_service(snapshot, first_text(held[key::USER_AUTHORITY@])) {
        Some(first_text(held[key::USER_AUTHORITY@]))
    } else {
        None
    }
}

/// The visa service issued the nonce to the actor in its current session; it was free and unexpired, and the reservation
/// holds it now.
pub(crate) open spec fn login_nonce_held(reservation: Reservation<'_>, actor: Actor, addr: IpAddr, nonce: Seq<char>) -> bool {
    &&& holds_nonce(reservation, nonce)
    &&& exists|state: crate::login_nonce::State, session: Seq<char>, now: int| #[trigger] nonces_were(state) && #[trigger] clock_read(now)
        && #[trigger] holds_only(attrs(actor), key::SESSION@, session) && is_usable(state.nonces(), nonce, addr, session, now)
}

/// `prove_renewal`: the change is one the request may make to the actor, and the blobs prove it.
pub(crate) open spec fn rightly_proven(
    proven: ProvenRenewal, actor: Actor, snapshot: PolicySnapshot, addr: IpAddr, via: IpAddr,
    device: Option<&SelfSignedBlob>, user: Option<&OidcBlob>, nonce: Option<Reservation<'_>>,
) -> bool {
    let held = attrs(actor);
    let backing = login_backing(snapshot, held);
    // A node's own device, for the changes that only a node may make to its own actor.
    let own = is_own_actor(actor, addr, via) && device is Some;
    // A device blob comes exactly if the actor has a device authority, and it renews that device.
    &&& device is Some == held.contains_key(key::DEVICE_AUTHORITY@)
    &&& match device {
        Some(blob) => renews_device(actor, snapshot, *blob, proven.device@),
        None => proven.device@.len() == 0,
    }
    &&& match proven.change {
        // A renewal: a login token comes exactly if the actor's user authority is from a login, and continues that login.
        UserNamespaceChange::Keep => {
            &&& user is Some == backing is Some
            &&& own && user is None ==> !held.contains_key(key::USER_AUTHORITY@)
            &&& match user {
                Some(blob) => renews_login(actor, snapshot, *blob, proven.user@),
                None => proven.user@.len() == 0,
            }
        },
        // A login, on an actor without a user authority or with a login whose claims were withdrawn. Its token is proven
        // with its nonce, which the visa service issued to this actor in its current session, and which this request holds.
        UserNamespaceChange::Gain => {
            &&& own
            &&& match backing {
                Some(service) => claims_withdrawn(addr, service),
                None => !held.contains_key(key::USER_AUTHORITY@),
            }
            &&& user matches Some(blob) && {
                &&& exists|service: Seq<char>| login_proven(snapshot, *blob, service)
                &&& forall|i: int| 0 <= i < proven.user@.len() ==> login_claim(snapshot, *blob, #[trigger] proven.user@[i])
                &&& nonce matches Some(reservation) && login_nonce_held(reservation, actor, addr, blob.nonce@)
            }
        },
        // A logout: the actor has a user authority, and no user claim is proven.
        UserNamespaceChange::Drop => own && user is None && held.contains_key(key::USER_AUTHORITY@) && proven.user@.len() == 0,
    }
}

/// The key is that of a CN or an authority.
pub open spec fn is_login_key(k: Seq<char>) -> bool {
    k == key::CN@ || k == key::DEVICE_AUTHORITY@ || k == key::USER_AUTHORITY@
}

/// One more blob of a kind that wasn't there.
pub proof fn lemma_blob_split(blobs: Seq<AuthBlob>, device: Option<SelfSignedBlob>, user: Option<OidcBlob>, blob: AuthBlob)
    requires is_blob_split(blobs, device, user),
    ensures
        blob matches AuthBlob::SS(ss) ==> (device is None ==> is_blob_split(blobs.push(blob), Some(ss), user)),
        blob matches AuthBlob::Oidc(login) ==> (user is None ==> is_blob_split(blobs.push(blob), device, Some(login))),
{
    let more = blobs.push(blob);
    assert(more[blobs.len() as int] == blob);
    assert forall|b: AuthBlob| #[trigger] blobs.contains(b) implies more.contains(b) by {
        let i = choose|i: int| 0 <= i < blobs.len() && blobs[i] == b;
        assert(more[i] == b);
    }
}

/// No record of a login is a CN or an authority.
pub proof fn lemma_anchor_keys(id: Seq<char>)
    ensures
        !is_login_key(sub_record(id)), !is_login_key(auth_time_record(id)), !is_login_key(iat_record(id)),
        key::USER_AUTHORITY@ != key::CN@, key::USER_AUTHORITY@ != key::DEVICE_AUTHORITY@,
{
    reveal_strlit("zpr.session_sub.");
    reveal_strlit("zpr.session_auth_time.");
    reveal_strlit("zpr.session_iat.");
    reveal_strlit("device.zpr.adapter.cn");
    reveal_strlit("device.zpr.authority");
    reveal_strlit("user.zpr.authority");
    assert(sub_record(id)[0] == 'z' && auth_time_record(id)[0] == 'z' && iat_record(id)[0] == 'z');
    assert(key::CN@[0] == 'd' && key::DEVICE_AUTHORITY@[0] == 'd' && key::USER_AUTHORITY@[0] == 'u');
}

// ---- Lemmas about joining ----

/// An approved actor without a cached address has no address attribute: a claimed one is committed only if it is an address.
pub proof fn lemma_no_address(actor: Actor, policy: Policy, claims: Seq<Attribute>, asked: Seq<Attribute>, now: int)
    requires rightly_approved(actor, policy, claims, asked, now), address_agrees(actor), cached_addr(actor) is None,
    ensures !attrs(actor).contains_key(key::ZPR_ADDR@),
{
    lemma_distinct_keys();
    if attrs(actor).contains_key(key::ZPR_ADDR@) {
        let matched = joins_matched(policy_joins(policy), (claims + asked).to_set(), vouched_sources(policy), now);
        let used = if some_pins_address(matched) { claims + asked } else { claims };
        assert(attrs(actor)[key::ZPR_ADDR@] == committed(used)[key::ZPR_ADDR@]);
        lemma_committed_from(used, key::ZPR_ADDR@);
    }
}

/// Every one of the claims was authenticated by one of the blobs, or is the visa service's own.
pub open spec fn all_authenticated(snapshot: PolicySnapshot, blobs: Seq<AuthBlob>, claims: Seq<Attribute>) -> bool {
    forall|i: int| 0 <= i < claims.len() ==> claim_authenticated(snapshot, blobs, #[trigger] claims[i])
}

/// If the blob is a device's, its CN and a device authority are among the claims.
pub open spec fn has_device_claims(blob: AuthBlob, claims: Seq<Attribute>) -> bool {
    blob matches AuthBlob::SS(blob) ==> {
        &&& exists|i: int| 0 <= i < claims.len() && is_cn_claim(#[trigger] claims[i], blob.cn@)
        &&& exists|i: int| 0 <= i < claims.len() && is_device_authority(#[trigger] claims[i])
    }
}

/// More claims take none away.
pub proof fn lemma_device_claims_kept(blob: AuthBlob, before: Seq<Attribute>, after: Seq<Attribute>)
    requires has_device_claims(blob, before), before.is_prefix_of(after),
    ensures has_device_claims(blob, after),
{
    if let AuthBlob::SS(ss) = blob {
        let i = choose|i: int| 0 <= i < before.len() && is_cn_claim(#[trigger] before[i], ss.cn@);
        let j = choose|j: int| 0 <= j < before.len() && is_device_authority(#[trigger] before[j]);
        assert(after[i] == before[i] && after[j] == before[j]);
    }
}

/// What a device's blob proves can be added to the claims.
pub proof fn lemma_device_claims(
    snapshot: PolicySnapshot, blobs: Seq<AuthBlob>, i: int, blob: SelfSignedBlob, before: Seq<Attribute>, proven: Seq<Attribute>,
)
    requires
        0 <= i < blobs.len(), blobs[i] == AuthBlob::SS(blob), all_authenticated(snapshot, blobs, before),
        proven.len() == 2, is_device_authority(proven[0]), is_cn_claim(proven[1], blob.cn@),
    ensures all_authenticated(snapshot, blobs, before + proven), has_device_claims(blobs[i], before + proven),
{
    let all = before + proven;
    assert(all[before.len() as int] == proven[0] && all[before.len() as int + 1] == proven[1]);
    assert forall|j: int| 0 <= j < all.len() implies claim_authenticated(snapshot, blobs, #[trigger] all[j]) by {
        if j < before.len() { assert(all[j] == before[j]); }
    }
}

/// What a login proves can be added to the claims.
pub proof fn lemma_user_claims(
    snapshot: PolicySnapshot, blobs: Seq<AuthBlob>, i: int, blob: OidcBlob, before: Seq<Attribute>, proven: Seq<Attribute>,
)
    requires
        0 <= i < blobs.len(), blobs[i] == AuthBlob::Oidc(blob), all_authenticated(snapshot, blobs, before),
        forall|j: int| 0 <= j < proven.len() ==> login_claim(snapshot, blob, #[trigger] proven[j]),
    ensures all_authenticated(snapshot, blobs, before + proven),
{
    let all = before + proven;
    assert forall|j: int| 0 <= j < all.len() implies claim_authenticated(snapshot, blobs, #[trigger] all[j]) by {
        if j < before.len() { assert(all[j] == before[j]); } else { assert(all[j] == proven[j - before.len()]); }
    }
}

/// The key of a proven identity attribute is no other key that joining uses.
proof fn lemma_identity_keys_differ(k: Seq<char>)
    requires k == key::CN@ || k == key::DEVICE_AUTHORITY@ || k == key::USER_AUTHORITY@,
    ensures
        k != key::ZPR_ADDR@, k != key::ROLE@, k != key::SERVICES@, k != key::VINST@, k != key::ACTOR_HASH@,
        k != key::CONFIG_ID@, k != key::CONNECT_VIA@, k != key::SUBSTRATE_ADDR@, k != key::A2A_DH_PUBKEY@,
        k != ATTR_KEY_VS_IDENT@,
        key::CN@ != key::DEVICE_AUTHORITY@, key::CN@ != key::USER_AUTHORITY@, key::DEVICE_AUTHORITY@ != key::USER_AUTHORITY@,
{
    reveal_strlit("device.zpr.adapter.cn");
    reveal_strlit("device.zpr.authority");
    reveal_strlit("user.zpr.authority");
    reveal_strlit("zpr.addr");
    reveal_strlit("zpr.role");
    reveal_strlit("zpr.services");
    reveal_strlit("zpr.vinst");
    reveal_strlit("zpr.actor_hash");
    reveal_strlit("zpr.config_id");
    reveal_strlit("zpr.connect_via");
    reveal_strlit("zpr.substrate_addr");
    reveal_strlit("zpr.a2a_dh_pubkey");
    reveal_strlit("zpr.vs.bootstrap.ident");
    assert(key::CN@[0] == 'd' && key::DEVICE_AUTHORITY@[0] == 'd' && key::USER_AUTHORITY@[0] == 'u');
    assert(key::ZPR_ADDR@[0] == 'z' && key::ROLE@[0] == 'z' && key::SERVICES@[0] == 'z' && key::VINST@[0] == 'z');
    assert(key::ACTOR_HASH@[0] == 'z' && key::CONFIG_ID@[0] == 'z' && key::CONNECT_VIA@[0] == 'z');
    assert(key::SUBSTRATE_ADDR@[0] == 'z' && key::A2A_DH_PUBKEY@[0] == 'z' && ATTR_KEY_VS_IDENT@[0] == 'z');
    assert(key::CN@.len() == 21 && key::DEVICE_AUTHORITY@.len() == 20);
}

/// The admitted actor holds an identity attribute exactly if the claims have one, and it is authenticated or vended.
proof fn lemma_admitted_holds(
    actor: Actor, snapshot: PolicySnapshot, authenticated: Seq<Attribute>, asserted: Seq<Attribute>, k: Seq<char>,
)
    requires
        rightly_admitted(actor, snapshot, authenticated, asserted),
        k == key::CN@ || k == key::DEVICE_AUTHORITY@ || k == key::USER_AUTHORITY@,
    ensures
        attrs(actor).contains_key(k) ==> attr_key(attrs(actor)[k]) == k
            && (authenticated.contains(attrs(actor)[k]) || may_vend(snapshot, attrs(actor)[k])),
        forall|i: int| 0 <= i < authenticated.len() && attr_key(#[trigger] authenticated[i]) == k
            && attr_source(authenticated[i]) == "zpr"@ ==> attrs(actor).contains_key(k),
{
    lemma_identity_keys_differ(k);
    lemma_distinct_keys();
    let (approved, config, vended, own, now) = choose|approved: Actor, config: Attribute, vended: Seq<Attribute>, own: Seq<Attribute>, now: int|
        #[trigger] admitted_with(actor, snapshot, authenticated, asserted, approved, config, vended, own, now);
    let is_one = |c: Attribute| is_anchor_claim(snapshot, c);
    let given = authenticated.push(config);
    let anchors = given.filter(is_one);
    let claims = anchors + vended + own;
    let asked = addresses_among(asserted);
    let matched = joins_matched(policy_joins(snapshot_policy(snapshot)), (claims + asked).to_set(), vouched_sources(snapshot_policy(snapshot)), now);
    let used = if some_pins_address(matched) { claims + asked } else { claims };
    // A granted address is the only attribute added after the approval.
    assert(attrs(actor).contains_key(k) == attrs(approved).contains_key(k));
    assert(attrs(approved).contains_key(k) ==> attrs(actor)[k] == attrs(approved)[k]) by {
        assert(attrs(approved).contains_key(k) ==> attrs(actor).remove(key::ZPR_ADDR@)[k] == attrs(actor)[k]);
    }
    assert(attrs(approved).contains_key(k) == committed(used).contains_key(k));
    if attrs(actor).contains_key(k) {
        let held = attrs(actor)[k];
        assert(held == committed(used)[k]);
        lemma_committed_from(used, k);
        let i = choose|i: int| 0 <= i < used.len() && used[i] == held;
        if i < anchors.len() {
            assert(anchors[i] == held);
            assert(anchors.contains(held));
            given.lemma_filter_contains_rev(is_one, held);
            let j = choose|j: int| 0 <= j < given.len() && given[j] == held;
            assert(j < authenticated.len() ==> authenticated[j] == held);
        } else if i < anchors.len() + vended.len() {
            assert(vended[i - anchors.len()] == held);
            assert(vended.contains(held));
        } else if i < claims.len() {
            assert(own[i - anchors.len() - vended.len()] == held);
        } else {
            let of_address = |a: Attribute| attr_key(a) == key::ZPR_ADDR@;
            assert(asked[i - claims.len()] == held);
            asserted.lemma_filter_pred(of_address, i - claims.len());
        }
    }
    assert forall|i: int| 0 <= i < authenticated.len() && attr_key(#[trigger] authenticated[i]) == k
        && attr_source(authenticated[i]) == "zpr"@ implies attrs(actor).contains_key(k) by {
        let claim = authenticated[i];
        assert(given[i] == claim);
        given.lemma_filter_contains(is_one, i);
        let j = choose|j: int| 0 <= j < anchors.len() && anchors[j] == claim;
        assert(used[j] == claim);
        lemma_committed_has(used, claim);
    }
}

/// An actor that policy admits on what the blobs prove is the one they prove.
pub(crate) proof fn lemma_identified(
    actor: Actor, admitted: Actor, snapshot: PolicySnapshot, blobs: Seq<AuthBlob>, authenticated: Seq<Attribute>, asserted: Seq<Attribute>,
)
    requires
        blobs.len() > 0,
        forall|i: int| 0 <= i < blobs.len() ==> blob_proven(snapshot, #[trigger] blobs[i]),
        forall|i: int, j: int| 0 <= i < j < blobs.len() ==> ((#[trigger] blobs[i]) is SS != (#[trigger] blobs[j]) is SS),
        all_authenticated(snapshot, blobs, authenticated),
        forall|i: int| 0 <= i < blobs.len() ==> has_device_claims(#[trigger] blobs[i], authenticated),
        rightly_admitted(admitted, snapshot, authenticated, asserted),
        is_stamped(actor, admitted),
    ensures rightly_identified(actor, snapshot, blobs),
{
    lemma_identity_keys_differ(key::CN@);
    lemma_identity_keys_differ(key::DEVICE_AUTHORITY@);
    lemma_identity_keys_differ(key::USER_AUTHORITY@);
    let held = attrs(actor);
    lemma_admitted_holds(admitted, snapshot, authenticated, asserted, key::CN@);
    lemma_admitted_holds(admitted, snapshot, authenticated, asserted, key::DEVICE_AUTHORITY@);
    lemma_admitted_holds(admitted, snapshot, authenticated, asserted, key::USER_AUTHORITY@);
    // The token changes none of these.
    assert forall|k: Seq<char>| k != ATTR_KEY_VS_IDENT@ implies #[trigger] held.contains_key(k) == attrs(admitted).contains_key(k)
        && (held.contains_key(k) ==> held[k] == attrs(admitted)[k]) by {
        assert(held.remove(ATTR_KEY_VS_IDENT@).contains_key(k) == held.contains_key(k));
        assert(attrs(admitted).remove(ATTR_KEY_VS_IDENT@).contains_key(k) == attrs(admitted).contains_key(k));
        if held.contains_key(k) {
            assert(held.remove(ATTR_KEY_VS_IDENT@)[k] == held[k]);
            assert(attrs(admitted).remove(ATTR_KEY_VS_IDENT@)[k] == attrs(admitted)[k]);
        }
    }
    assert forall|i: int| 0 <= i < blobs.len() && (#[trigger] blobs[i]) is SS implies
        held.contains_key(key::CN@) && held.contains_key(key::DEVICE_AUTHORITY@)
        && (blobs[i] matches AuthBlob::SS(blob) ==> is_only_value(held[key::CN@], blob.cn@)) by {
        assert(has_device_claims(blobs[i], authenticated));
        assert(attrs(admitted).contains_key(key::CN@) && attrs(admitted).contains_key(key::DEVICE_AUTHORITY@));
        assert(held.contains_key(key::CN@) && held.contains_key(key::DEVICE_AUTHORITY@));
        let j = choose|j: int| 0 <= j < authenticated.len() && authenticated[j] == held[key::CN@];
        assert(claim_authenticated(snapshot, blobs, authenticated[j]));
    }
    if held.contains_key(key::CN@) {
        let j = choose|j: int| 0 <= j < authenticated.len() && authenticated[j] == held[key::CN@];
        assert(claim_authenticated(snapshot, blobs, authenticated[j]));
    }
    if held.contains_key(key::DEVICE_AUTHORITY@) {
        let j = choose|j: int| 0 <= j < authenticated.len() && authenticated[j] == held[key::DEVICE_AUTHORITY@];
        assert(claim_authenticated(snapshot, blobs, authenticated[j]));
    }
    if held.contains_key(key::USER_AUTHORITY@) && authenticated.contains(held[key::USER_AUTHORITY@]) {
        let j = choose|j: int| 0 <= j < authenticated.len() && authenticated[j] == held[key::USER_AUTHORITY@];
        assert(claim_authenticated(snapshot, blobs, authenticated[j]));
    }
}

} // verus!
