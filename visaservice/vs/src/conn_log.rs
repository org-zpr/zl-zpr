//! Log messages of the proven part of authentication and joining: the verifier can't read `tracing` macros.
use std::net::IpAddr;

use libeval::actor::Actor;
use libeval::attribute::{Attribute, key};
use tracing::{info, warn};
use vstd::prelude::*;
use zpr::vsapi_types::{ApiResponseError, ErrorCode};

use crate::error::ServiceError;
use crate::logging::targets::CC;

/// "node" or "adapter", for the messages below.
fn role(actor: &Actor) -> &'static str {
    if actor.is_node() { "node" } else { "adapter" }
}

verus! {

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn session_renewed(actor: &Actor, cn: &str, addr: &IpAddr) {
    info!(target: CC, "re-authorizing {} cn {cn} at its live ZPR addr {addr} (proven session renewal)", role(actor));
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn node_reconnected(cn: &str, addr: &IpAddr) {
    info!(target: CC, "re-authorizing node cn {cn} at its live ZPR addr {addr} (RSA-proven node reconnect)");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn visa_service_returned(addr: &IpAddr) {
    info!(target: CC, "re-authorizing the visa service at its own ZPR addr {addr}");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn address_refused(source: &str, why: &str, cn: &str, addr: &IpAddr) {
    warn!(target: CC, "rejecting {source} zpr address {why}, claimed by cn {cn}: {addr}");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn address_accepted(actor: &Actor, cn: &str, source: &str, addr: &IpAddr) {
    info!(target: CC, "authorized connection of {} cn {cn} with {source} ZPR addr {addr}", role(actor));
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn cn_claim_missing() {
    warn!(target: CC, "adapter auth blob missing cn claim");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn cn_mismatch(claimed: &Attribute, blob: &str) {
    warn!(target: CC, "cn mismatch: claim '{}' != blob '{blob}'", claimed.get_value_as_string());
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn clock_skewed(cn: &str) {
    info!(target: CC, "ss blob rejected for cn {cn}: timestamp outside the clock-skew window");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn signature_refused(cn: &str) {
    info!(target: CC, "blob signature verification failed for cn {cn}");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn revocation_unchecked() {
    info!(target: CC, "authorize_connection - TODO: check revocation table");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn grant_agrees(cn: &str, granted: &IpAddr) {
    info!(target: CC, "trusted-service grant {}={granted} agrees with the pre-set zpr address for cn {cn}", key::DEVICE_ZPR_ADDR);
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn grant_honored(cn: &str, granted: &IpAddr) {
    info!(target: CC, "honoring trusted-service grant of zpr address {granted} for cn {cn}");
}

// TRUSTED: only writes to the log.
#[verifier::external_body]
pub(crate) fn not_a_node(cn: &str) {
    info!(target: CC, "connection not approved for cn {cn}: not a node");
}

/// Log why a renewal or login is refused, and build the refusal: a generic `authError` that echoes nothing, so a probing
/// caller learns only "rejected".
// TRUSTED: writes to the log and builds the error, whose text no proof depends on.
#[verifier::external_body]
pub(crate) fn renewal_refused(why: &str) -> ServiceError {
    info!(target: CC, "reauth rejected: {why}");
    ApiResponseError::new_code_msg(ErrorCode::AuthError, "authentication rejected").into()
}

/// [renewal_refused], for a device whose blob proves nothing.
// TRUSTED: writes to the log and builds the error, whose text no proof depends on.
#[verifier::external_body]
pub(crate) fn device_renewal_refused(why: ServiceError) -> ServiceError {
    renewal_refused(&format!("device: {why}"))
}

} // verus!
