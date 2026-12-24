//! The log messages of [crate::eval], as functions the verifier takes on trust.
//!
//! The verifier can't read the `tracing` macros, so verified code calls these instead. Their contract is only that
//! they return: nothing the proofs state depends on a log message.
use crate::actor::AttributeError;
use crate::compolicy::CPolicy;
use crate::eval_result::{Direction, Signal};
use crate::logging::targets::EVAL;
use std::collections::HashSet;
use tracing::{debug, warn};
use vstd::prelude::*;
use zpr::policy_types::AttrExp;

verus! {

// TRUSTED: only logs.
#[verifier::external_body]
pub(crate) fn trying_rule(idx: usize, rule: &CPolicy) {
    let kind = if rule.allow { "allow" } else { "deny" };
    debug!(target: EVAL, "trying to match {kind} policy #{idx}");
}

// TRUSTED: only logs.
#[verifier::external_body]
pub(crate) fn service_not_provided(idx: usize, dir: &str, service_id: &str) {
    debug!(
        target: EVAL,
        "policy #{idx} matches {dir} on ports but actor does not provide service {service_id}"
    );
}

// TRUSTED: only logs.
#[verifier::external_body]
pub(crate) fn rule_hit(idx: usize, direction: Direction, signal: &Option<Signal>) {
    debug!(target: EVAL, "policy #{idx} hits {direction} with signal: {signal:?}");
}

// TRUSTED: only logs.
#[verifier::external_body]
pub(crate) fn rules_matched(count: usize) {
    debug!(target: EVAL, "matched {count} policies");
}

// TRUSTED: only logs.
#[verifier::external_body]
pub(crate) fn condition_not_met(party: &str, cond: &AttrExp) {
    debug!(target: EVAL, "-- {party} condition not met: {cond:?}");
}

// TRUSTED: only logs.
#[verifier::external_body]
pub(crate) fn condition_lapsed(key: &str) {
    debug!(target: EVAL, "-- condition key '{key}' is expired or unvouched, cannot match allow");
}

// TRUSTED: only logs.
#[verifier::external_body]
pub(crate) fn condition_without_value(key: &str, op: &str) {
    warn!(target: EVAL, "INVALID ZPL: condition key '{key}' has {op} op but no value");
}

// TRUSTED: only logs.
#[verifier::external_body]
pub(crate) fn join_policies_matched(count: usize) {
    debug!(target: EVAL, "found {count} matching join policies");
}

// TRUSTED: only logs.
#[verifier::external_body]
pub(crate) fn address_scrubbed(count: usize) {
    warn!(
        target: EVAL,
        "scrubbing {count} unauthenticated claim(s) from actor: no matched join policy pins zpr.addr"
    );
}

// TRUSTED: only logs.
#[verifier::external_body]
pub(crate) fn claim_dropped(error: &AttributeError) {
    warn!(target: EVAL, "dropping invalid claim attribute: {error}");
}

// TRUSTED: only logs.
#[verifier::external_body]
pub(crate) fn services_provided(services: &HashSet<String>) {
    if !services.is_empty() {
        debug!(target: EVAL, "actor provides services: {services:?}");
    }
}

} // verus!
