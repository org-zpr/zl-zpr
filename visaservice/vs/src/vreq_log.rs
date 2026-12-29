//! Log messages of the proven part of the request path: the verifier can't read `tracing` macros.
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use libeval::actor::Actor;
use tracing::{debug, info, warn};
use vstd::prelude::*;
use zpr::vsapi_types::{DenyCode, PacketDesc};

use crate::error::ServiceError;
use crate::logging::targets::VREQ;
use crate::packet::describe_five_tuple;

verus! {

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn authentication_expired(end: &str, actor: &Actor) {
    info!(target: VREQ, "eval denied: {end} actor authentication expired: {actor:?}");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn not_docked(end: &str, actor: &Actor) {
    warn!(target: VREQ, "eval denied: {end} actor {actor:?} is not docked to any node");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn no_route(from: &IpAddr, to: &IpAddr) {
    info!(target: VREQ, "eval denied: no route between {from:?} and {to:?}");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn no_match(message: &str) {
    info!(target: VREQ, "eval denied (no match): {message}");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn denied_by_policy() {
    info!(target: VREQ, "eval denied by policy");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn no_actor(node: &IpAddr, packet: &PacketDesc, code: &DenyCode, missing: &IpAddr, peer: &IpAddr) {
    // Names the requesting node and the flow: without them a denial for an
    // unconnected peer is indistinguishable from a genuine AAA miss.
    warn!(target: VREQ,
        "visa denied ({code:?}) for node {node}: {missing} has no actor and is not a registered AAA address (peer {peer}, flow {})",
        describe_five_tuple(&packet.five_tuple)
    );
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn no_address(node: &IpAddr, end: &str, actor: &Actor) {
    debug!(target: VREQ, "visa request from {node:?} denied: {end} actor {actor:?} has no ZPR address");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn not_docked_at_requester(node: &IpAddr, packet: &PacketDesc, src: &Option<IpAddr>, dst: &Option<IpAddr>) {
    warn!(target: VREQ,
        "visa request from node {node} denied: flow {} is between actors not docked at \
         the requesting node (source docks at {src:?}, dest docks at {dst:?})",
        describe_five_tuple(&packet.five_tuple)
    );
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn docking_moved(node: &IpAddr, packet: &PacketDesc, src: &IpAddr, dst: &IpAddr) {
    warn!(target: VREQ,
        "visa request from node {node} denied: docking moved during the request; \
         flow {} is no longer between actors docked at the requesting node \
         (source docks at {src:?}, dest docks at {dst:?})",
        describe_five_tuple(&packet.five_tuple)
    );
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn attributes_unknown(node: &IpAddr, packet: &PacketDesc, why: &ServiceError) {
    info!(target: VREQ,
        "visa request from node {node} denied: flow {}: {why}",
        describe_five_tuple(&packet.five_tuple)
    );
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn expiration_computed(expiration: &SystemTime, gate: &str) {
    debug!(target: VREQ, "visa request computed expiration {expiration:?} (gate: {gate})");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn lifetime_too_short(
    node: &IpAddr, packet: &PacketDesc, expiration: &SystemTime, now: &SystemTime, min: &Duration, gate: &str,
) {
    let left = expiration.duration_since(*now).unwrap_or_default();
    warn!(target: VREQ,
        "visa request from node {node} denied: flow {} would get a visa living {left:?}, \
         under the minimum {min:?} (limited by {gate})",
        describe_five_tuple(&packet.five_tuple)
    );
}

} // verus!
