//! The crate's one spec module, compiled only by the verifier. It states what a visa must grant ([pep_grants]) and what the
//! proofs assume about code the verifier does not check. Nothing here runs.
//!
//! Each spec of outside code is an assumption, so it has a `// TRUSTED: <why>` comment directly above it. Specs of the
//! types `libeval` uses too (packets, hits, addresses, times) are in its own spec module.
use crate::assembly::Assembly;
use crate::db::VisaMetadata;
use crate::error::ServiceError;
use crate::freshness::{Change, Current, Enrichment, Freshness, Identity, Input, Stamp, State};
use crate::journal::mark::{Invalidation, Reading, Scope as MarkScope, VisaReach};
use crate::policy_mgr::PolicySnapshot;
use crate::visa_mgr::{VisaMgr, VisaWithMetadata};
use crate::visareq_worker::{Judged, VisaLifetimes};
use libeval::actor::Actor;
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
    CommFlag, Constraints, DenyCode, DockPep, DockPepType, EndpointT, FwdPep, IcmpPep, KeySet,
    PacketDesc, TcpUdpPep, Visa, VisaType,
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

/// The address the actor keeps beside its attributes.
pub uninterp spec fn cached_addr(actor: Actor) -> Option<IpAddr>;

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

// TRUSTED: returns the cached address. That it equals the address attribute is not assumed.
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

// TRUSTED: returns a field; no contract mentions it.
pub assume_specification[ Policy::get_version ](policy: &Policy) -> Option<u64>;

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

} // verus!
