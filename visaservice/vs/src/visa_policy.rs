//! Shared policy-evaluation core: given two resolved actors and a packet, decide
//! whether policy permits the flow and over which route.
//!
//! This is deliberately neutral ground. Both the visa-request path
//! (`visareq_worker`) and the journal plans that judge live visas (through
//! `visa_mgr::visa_verdict`) run through here so a re-check applies exactly
//! the same rules as the original decision. Actor *resolution* is not part of
//! this -- that stays per-caller, since the request path fabricates AAA actors
//! and denies on missing ones while a plan does neither.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

use libeval::actor::Actor;
use libeval::eval::EvalContext;
use libeval::eval_result::{FinalDeny, FinalEvalResult, Hit, PartialEvalResult};
use libeval::eval_route::RouteResidualEvaluator;
use libeval::policy::Policy;
use libeval::route::Route;

use vstd::prelude::*;
use zpr::vsapi_types::{DenyCode, PacketDesc};

use crate::assembly::Assembly;
use crate::error::ServiceError;
#[cfg(verus_only)]
use crate::verus_specs::*;
use crate::vreq_log;
#[cfg(verus_only)]
use libeval::verus_specs::*;

verus! {

/// Outcome of running resolved actors and a packet through policy (docking-node
/// resolution, routing, and eval). Shared by the request path and the
/// policy-update visa sweep so both run identical policy logic.
///
/// An `Allow` carries the docking nodes the evaluation resolved (`src_dock`,
/// `dst_dock`) so the request path can bind the requester to the SAME docking
/// state the decision used (zipline#183, PR #52 review): a check against an
/// earlier snapshot can pass for a requester whose endpoint undocked while the
/// attribute refreshes were awaited. The sweep ignores them.
pub(crate) enum PolicyOutcome {
    // default_route: None => route came from the hit (NeedsRoute-allow);
    // Some(best) => the AllowWithoutRoute case.
    Allow {
        hits: Vec<Hit>,
        default_route: Option<Route>,
        src_dock: IpAddr,
        dst_dock: IpAddr,
    },
    Deny(DenyCode),
}

/// Resolve an actor's docking node: the connection-table entry, falling back to
/// the AAA table for fabricated anonymous actors. `None` means undocked.
/// `pub(crate)` so the request path can bind a request to its requesting node
/// (zipline#183) with exactly the resolution the shared eval core uses.
// TRUSTED: looks the actor up in the docking table; the contract only names what was read.
#[verifier::external_body]
pub(crate) fn resolve_docking_node(asm: &Assembly, actor: &Actor, zpr_addr: &IpAddr) -> (dock: Option<IpAddr>)
    ensures dock matches Some(node) ==> docked_at(*actor, *zpr_addr, node),
{
    asm.actor_mgr
        .get_docking_node_for_actor(actor)
        .or_else(|| asm.actor_mgr.get_docking_node_for_aaa(zpr_addr))
}

} // verus!

/// Docking node of whatever actor owns `zpr_addr` -- the node its traffic enters the fabric
/// at. As [resolve_docking_node] but starting from the address alone, for callers holding a
/// five-tuple rather than an actor. `None` if the actor is unknown or undocked.
pub(crate) async fn docking_node_for_addr(asm: &Assembly, zpr_addr: &IpAddr) -> Option<IpAddr> {
    match asm.actor_mgr.get_actor_by_zpr_addr(zpr_addr).await {
        Ok(Some(actor)) => resolve_docking_node(asm, &actor, zpr_addr),
        // Anonymous actors are fabricated per request and never stored, so for an AAA
        // address the AAA table is the only record of where it docked.
        _ => asm.actor_mgr.get_docking_node_for_aaa(zpr_addr),
    }
}

verus! {

/// The best route between two nodes, if there is any.
// TRUSTED: asks the router; the contract only names what was read.
#[verifier::external_body]
fn best_route(asm: &Assembly, from: &IpAddr, to: &IpAddr) -> (best: Option<Route>)
    ensures best matches Some(route) ==> connects(route, *from, *to),
{
    asm.topo_mgr.get_best_route(from, to)
}

/// Whether `time` has passed.
fn has_passed(time: Option<SystemTime>) -> (passed: bool) {
    match time {
        Some(time) => time < SystemTime::now(),
        None => false,
    }
}

/// Shared policy-evaluation core: resolve both docking nodes, require a route,
/// then run the actors and packet through the policy (handling `NeedsRoute` route
/// evaluation). An undocked endpoint or no best route falls out as `Deny`. Reads
/// memory only, with no await, so a journal plan can call it.
pub(crate) fn evaluate_against_policy(
    asm: &Assembly,
    src: &Actor,
    dst: &Actor,
    src_zpr: &IpAddr,
    dst_zpr: &IpAddr,
    pkt: &PacketDesc,
    policy: &Arc<Policy>,
) -> (result: Result<PolicyOutcome, ServiceError>)
    ensures
        // An allow lists exactly the rules that allow the packet, at a reading of the clock, and no rule denies it.
        result matches Ok(PolicyOutcome::Allow { hits, .. }) ==> allowed_by(hits@, *src, *dst, *pkt, **policy),
        // It names where both actors dock, and a route between those nodes.
        result matches Ok(PolicyOutcome::Allow { default_route, src_dock, dst_dock, .. }) ==> {
            &&& docked_at(*src, *src_zpr, src_dock)
            &&& docked_at(*dst, *dst_zpr, dst_dock)
            &&& default_route matches Some(route) && connects(route, src_dock, dst_dock)
        },
        // It says "denied" only if a rule denies the packet, and "no match" only if no rule allows it.
        result matches Ok(PolicyOutcome::Deny(DenyCode::Denied)) ==> denied_by_rule(*src, *dst, *pkt, **policy),
        result matches Ok(PolicyOutcome::Deny(DenyCode::NoMatch)) ==> matched_by_no_rule(*src, *dst, *pkt, **policy),
{
    // If auth is expired it's a no.
    if has_passed(src.get_authentication_expiration()) {
        vreq_log::authentication_expired("source", src);
        return Ok(PolicyOutcome::Deny(DenyCode::SourceAuthError));
    }
    if has_passed(dst.get_authentication_expiration()) {
        vreq_log::authentication_expired("dest", dst);
        return Ok(PolicyOutcome::Deny(DenyCode::DestAuthError));
    }

    // For AAA actors the docking node comes from the AAA table registered on the
    // request side rather than the connection table.
    let Some(node_addr_a) = resolve_docking_node(asm, src, src_zpr) else {
        vreq_log::not_docked("source", src);
        return Ok(PolicyOutcome::Deny(DenyCode::SourceNotFound));
    };
    let Some(node_addr_b) = resolve_docking_node(asm, dst, dst_zpr) else {
        vreq_log::not_docked("dest", dst);
        return Ok(PolicyOutcome::Deny(DenyCode::DestNotFound));
    };

    // When the evaluator does not care about the route, we use the "best" route.
    // And if there is no route at all then we don't bother evaluating.
    let Some(default_route) = best_route(asm, &node_addr_a, &node_addr_b) else {
        vreq_log::no_route(&node_addr_a, &node_addr_b);
        return Ok(PolicyOutcome::Deny(DenyCode::NoRoute));
    };

    let ctx = EvalContext::new(policy.clone());
    let decision = ctx.eval_request(src, dst, pkt)?;

    match decision {
        PartialEvalResult::Deny(FinalDeny::NoMatch(message)) => {
            vreq_log::no_match(&message);
            Ok(PolicyOutcome::Deny(DenyCode::NoMatch))
        }
        PartialEvalResult::AllowWithoutRoute(hits) => Ok(PolicyOutcome::Allow {
            hits,
            default_route: Some(default_route),
            src_dock: node_addr_a,
            dst_dock: node_addr_b,
        }),
        PartialEvalResult::Deny(FinalDeny::Deny(_hits)) => {
            vreq_log::denied_by_policy();
            Ok(PolicyOutcome::Deny(DenyCode::Denied))
        }
        PartialEvalResult::NeedsRoute(residual_evaluator) => evaluate_routes(
            asm,
            residual_evaluator,
            src_zpr,
            dst_zpr,
            node_addr_a,
            node_addr_b,
        ),
    }
}

/// Evaluate the routes between the actors, for a decision that depends on the route.
///
/// The evaluator never asks for this yet, and the contract says so: `requires false`. When it does, the proof of
/// [evaluate_against_policy] fails, and this function needs a real contract.
// TRUSTED: never called; the verifier proves that.
#[verifier::external_body]
fn evaluate_routes(
    asm: &Assembly,
    residual_evaluator: RouteResidualEvaluator,
    src_zpr: &IpAddr,
    dst_zpr: &IpAddr,
    src_dock: IpAddr,
    dst_dock: IpAddr,
) -> Result<PolicyOutcome, ServiceError>
    requires false,
{
    let hint = residual_evaluator.hint();
    let routes = asm.topo_mgr.get_routes(src_zpr, dst_zpr, hint);
    match residual_evaluator.eval_routes(&routes, &asm.topo_mgr)? {
        // TODO: Note that when we get a match using routes, the route is returned in the hit.
        FinalEvalResult::Allow(hits) => Ok(PolicyOutcome::Allow {
            hits,
            default_route: None,
            src_dock,
            dst_dock,
        }),
        FinalEvalResult::Deny(_hits) => {
            vreq_log::denied_by_policy();
            Ok(PolicyOutcome::Deny(DenyCode::Denied))
        }
        FinalEvalResult::NoMatch(message) => {
            vreq_log::no_match(&message);
            Ok(PolicyOutcome::Deny(DenyCode::NoMatch))
        }
    }
}

/// Pick the route for an allow decision: the first hit's own route if it has
/// one, else the supplied default route. Shared by the request path
/// (`visa_from_allow`) and the sweep recheck so route selection stays identical.
pub(crate) fn route_for_allow(hits: &[Hit], default_route: Option<Route>) -> (result: Result<Route, ServiceError>)
    requires hits@.len() > 0,
    ensures
        result matches Ok(route) ==> match hits@[0].route {
            Some(own) => route == own,
            None => default_route == Some(route),
        },
        result is Err ==> hits@[0].route is None && default_route is None,
{
    match hits[0].route.as_ref() {
        Some(route) => Ok(route.clone()),
        None => match default_route {
            Some(route) => Ok(route),
            None => Err(no_route_to_use()),
        },
    }
}

// TRUSTED: builds the error, whose text no proof depends on.
#[verifier::external_body]
fn no_route_to_use() -> ServiceError {
    ServiceError::Internal("policy allowed visa but no route in hit and no default route".into())
}

} // verus!
