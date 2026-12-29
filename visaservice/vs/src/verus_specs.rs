//! The crate's one spec module, compiled only by the verifier. It states what a visa must grant ([pep_grants]) and what the
//! proofs assume about code the verifier does not check. Nothing here runs.
//!
//! Each spec of outside code is an assumption, so it has a `// TRUSTED: <why>` comment directly above it. Specs of the
//! types `libeval` uses too (packets, hits, addresses, times) are in its own spec module.
use crate::db::VisaMetadata;
use crate::error::ServiceError;
use crate::visareq_worker::Judged;
use libeval::attribute::{Attribute, key};
use libeval::compolicy::CPolicy;
use libeval::eval_result::{Direction, Hit};
use libeval::verus_specs::{
    attr_expires, attrs, authentication_keys, cond_keys, dest_port, instant, protocol, source_port,
};
use std::net::IpAddr;
use std::time::{Duration, SystemTime};
use vstd::prelude::*;
use zpr::vsapi_types::{
    CommFlag, Constraints, DockPep, DockPepType, EndpointT, FwdPep, IcmpPep, KeySet, PacketDesc,
    TcpUdpPep, Visa, VisaType,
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

} // verus!
