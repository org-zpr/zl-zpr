//! Visa request worker work on matching packets to policy in order to create visas.
//! The beating heart of the visa service.
//!
//! Each worker gets a single visa request and tries to run it through the policy.
//! There are several outcomes:
//! - One or both actors may be missing (disconnected)
//! - There may not be a route between the actors, so request fails.
//! - One or both actors may need to be refreshed from attribute services.
//! - One or both actors may have expired authentication.
//! - A visa may already exist and policy has not changed, in which case we can use existing visa.
//! - The visa may be denied by policy.
//! - The visa may be allowed, but not over any available route, so that is a deny.
//! - If at the end of all this a visa is permitted, then
//! - If policy has not been updated in the meanwhile, we issue a visa, else we fail it and hope caller tries again.
//!
//! Once a visa is issued we need to pick the path and figure out which nodes need to be informed.
//! There may be path constraints that make the visa invalid.
//!
//! Once we have a path, the visa is queued up for install on all the impacted nodes and
//! returned to the caller.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use futures::StreamExt;
use futures::future::{FutureExt, join_all};

use libeval::actor::Actor;
use libeval::attribute::{Attribute, ROLE_ADAPTER, key};
use libeval::eval_result::{Direction, Hit};
use libeval::policy::Policy;
use libeval::route::Route;

use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;
use tracing::{debug, error, warn};
use vstd::prelude::*;
use zpr::vsapi_types::{DenyCode, PacketDesc, Visa};

use crate::assembly::Assembly;
use crate::counters::CounterType;
use crate::deny_log::deny_code_name;
use crate::error::ServiceError;
use crate::journal::mark::Reading;
use crate::logging::targets::VREQ;
use crate::packet::describe_five_tuple;
#[cfg(verus_only)]
use crate::verus_specs::*;
use crate::visa_mgr::{VisaMgr, VisaWithMetadata};
use crate::visa_policy::{
    PolicyOutcome, evaluate_against_policy, resolve_docking_node, route_for_allow,
};
use crate::{config, net_mgr, vreq_log};
#[cfg(verus_only)]
use libeval::verus_specs::*;

verus! {

pub enum VisaDecision {
    Allow(Visa, Route),
    Deny(DenyCode),
}

/// The result is either a [Visa], or a regular denial, or there was an unexpected failure
/// and you get a [ServiceError].
pub type VisaRequestResult = Result<VisaDecision, ServiceError>;

/// TODO: add a job ID for tracing/logging.
pub struct VisaRequestJob {
    pub requesting_node: IpAddr,
    pub packet_desc: PacketDesc,
    /// The in-progress mark as the request's caller read it, before it read
    /// the first input the decision depends on ([crate::journal::mark]). The
    /// job holds it until its commit check, so a caller that goes away while
    /// the job runs does not take the request's history with it.
    reading: Reading,
    // A channel to send the result back to the requester.
    response_chan: oneshot::Sender<VisaRequestResult>,
}

/// The shortest and the longest time a visa may live when it is granted.
#[derive(Clone, Copy)]
pub struct VisaLifetimes {
    pub min: Duration,
    pub max: Duration,
}

} // verus!

/// The lifetimes this service grants visas with.
const VISA_LIFETIMES: VisaLifetimes = VisaLifetimes {
    min: config::MIN_VISA_LIFETIME,
    max: config::MAX_VISA_LIFETIME,
};

/// Visa requests come into the arena where they are processed by workers, up to
/// `max_concurrent` at a time.
///
/// A panic in one request's job ends that request only: it is logged, and the
/// requester gets an error at once, because the dropped job closes its response
/// channel. The next requests are answered as usual.
///
/// This does not keep a service running whose shared state a panic broke. A panic
/// that holds a lock poisons it, and what needs that lock then panics too:
/// - The in-progress mark ([crate::journal::mark]): the job's own [Reading] takes
///   the lock again as the panic drops it, which aborts the process. The journal's
///   applier takes it too, and it is a critical task: its panic stops the service
///   ([crate::listeners::supervise]).
/// - The visa store and the refresher's queue: the housekeeper, also a critical
///   task, takes both, the store at every scan ([crate::attr_refresh::SCAN_PERIOD]).
/// - The grant horizons and the quarantine list of [crate::visa_mgr::VisaMgr]: no
///   critical task is sure to take them, so a panic under one could leave the
///   service running and failing requests. Nothing prevents that but this rule:
///   nothing that can panic may run under them. Today only map and set operations
///   and the comparison of times do.
/// - The router's topology ([crate::router::Router]): a request only reads under it,
///   and a panic under a read guard poisons nothing. `Router::get_routes` writes its
///   route cache under it, but only an evaluation that returns
///   [libeval::eval_result::PartialEvalResult::NeedsRoute] calls that, and none does
///   yet. Whoever makes one do so must check this lock again.
pub async fn launch_arena(
    asm: Arc<Assembly>,
    incoming: mpsc::Receiver<VisaRequestJob>,
    max_concurrent: usize,
) {
    let stream = ReceiverStream::new(incoming);

    // TODO: This looks slick but we may want to know when we are under pressure.
    stream
        .for_each_concurrent(max_concurrent, |job| {
            // Copied out before the job is moved, to name the request if it panics.
            let requesting_node = job.requesting_node;
            let five_tuple = job.packet_desc.five_tuple;
            tokio::spawn(process_visa_request_job(asm.clone(), job)).map(move |ended| {
                if let Err(e) = ended {
                    error!(target: VREQ,
                        "visa request from node {} for flow {} failed: {}",
                        requesting_node,
                        describe_five_tuple(&five_tuple),
                        e
                    );
                }
            })
        })
        .await;
}

/// Helper function to submit a visa request job and wait for the decision.
/// All visa request jobs should run through this so that visa request related counters
/// are properly updated.
///
/// `reading` is the in-progress mark as the caller read it, before the first read its
/// decision depends on (the node's session, which visas are due, the request itself):
/// the job carries it to the commit check ([crate::journal::mark]).
///
/// ### Errors
/// - [ServiceError::Timeout] if the request times out.
/// - [ServiceError::InternalError] if there is an internal error enqueuing the request or receiving the response.
pub async fn request_visa_wait_response(
    asm: &Assembly,
    requesting_node: &IpAddr,
    pkt_data: PacketDesc,
    reading: Reading,
    timeout: Duration,
) -> Result<VisaDecision, ServiceError> {
    let deadline = tokio::time::Instant::now() + timeout;
    // Copied out before the job takes ownership of pkt_data; needed for the deny log
    // and its DEBUG line below.
    let five_tuple = pkt_data.five_tuple;
    let (job, response_rx) = VisaRequestJob::new(*requesting_node, pkt_data, reading);

    asm.counters.incr(CounterType::VisaRequests);
    asm.counters
        .incr_node(CounterType::VisaRequests, requesting_node);
    asm.counters.update_request_time(requesting_node);

    match tokio::time::timeout_at(deadline, asm.vreq_chan.reserve()).await {
        Ok(Ok(permit)) => {
            permit.send(job);
            Ok(())
        }

        Ok(Err(_closed)) => {
            asm.counters.incr(CounterType::VisaRequestQueueError);
            Err(ServiceError::Internal(
                "internal error enqueuing visa request".to_string(),
            ))
        }

        Err(_timedout) => {
            asm.counters.incr(CounterType::VisaRequestQueueFull);
            Err(ServiceError::Timeout(
                "timeout enqueuing visa request".into(),
            ))
        }
    }?;

    // Now wait for a response with the remaining timeout.
    match tokio::time::timeout_at(deadline, response_rx).await {
        // Increment the appropriate counters before returning.
        Ok(Ok(vr_result)) => match vr_result {
            Ok(VisaDecision::Allow(_, _)) => {
                asm.counters.incr(CounterType::VisaRequestsApproved);
                asm.counters
                    .incr_node(CounterType::VisaRequestsApproved, requesting_node);

                vr_result
            }
            Ok(VisaDecision::Deny(ref code)) => {
                asm.counters.incr(CounterType::VisaRequestsDenied);
                asm.counters
                    .incr_node(CounterType::VisaRequestsDenied, requesting_node);
                // Every deny the deny log counts gets one DEBUG line with its full
                // flow, so the log can identify denied traffic (zl-zipline#296).
                debug!(target: VREQ,
                    "visa request from node {} denied ({}): flow {}",
                    requesting_node,
                    deny_code_name(code),
                    describe_five_tuple(&five_tuple)
                );
                asm.deny_log.record(&five_tuple, code);
                vr_result
            }
            Err(_) => {
                asm.counters.incr(CounterType::VisaRequestFailed);
                vr_result
            }
        },
        Ok(Err(e)) => {
            // Queue read error -- probably closed?
            asm.counters.incr(CounterType::VisaRequestQueueError);
            Err(ServiceError::Internal(format!(
                "queue error receiving visa request response: {}",
                e
            )))
        }
        Err(_timedout) => {
            asm.counters.incr(CounterType::VisaRequestTimeout);
            Err(ServiceError::Timeout(format!(
                "timeout waiting for visa request response after {:?}",
                timeout
            )))
        }
    }
}

impl VisaRequestJob {
    /// A job for the request of `requesting_node` for `packet_desc`, decided against
    /// `reading`, the in-progress mark as its caller read it; and the receiver of its
    /// result.
    pub fn new(
        requesting_node: IpAddr,
        packet_desc: PacketDesc,
        reading: Reading,
    ) -> (Self, oneshot::Receiver<VisaRequestResult>) {
        let (tx, rx) = oneshot::channel();
        (
            VisaRequestJob {
                requesting_node,
                packet_desc,
                reading,
                response_chan: tx,
            },
            rx,
        )
    }

    /// Complete this job by sending a result to the requester.
    /// Logs a warning if the requester has dropped the receiver.
    ///
    pub fn complete(self, result: VisaRequestResult) {
        if let Err(_) = self.response_chan.send(result) {
            // Means the requester has dropped the receiver.
            warn!(target: VREQ,
                "failed to enqueue visa request result for {:?}",
                self.requesting_node
            );
        }
    }
}

/// Main processing function for processing a visa request.
///
/// This is just a rough sketch for now.
async fn process_visa_request_job(asm: Arc<Assembly>, job: VisaRequestJob) {
    // Run the job, send the result back over the job response channel.
    let vrr = process_visa_request(asm.clone(), &job, VISA_LIFETIMES).await;
    #[cfg(test)]
    race_gate::pause_if_gated(&job.requesting_node, race_gate::Point::AfterDecision).await;
    job.complete(vrr);
}

verus! {

/// An actor as a decision judges it ([judged_for_visa]).
pub struct Judged {
    /// The actor, its credential-borne claims that are not fresh marked
    /// expired.
    pub actor: Actor,
    /// Until when its freshness, as the same read found it, bounds a visa
    /// granted on it: past it the actor is unknown. `None` if nothing does.
    pub known_until: Option<SystemTime>,
}

/// `actor` as a decision judges it: the one function that judges an actor's
/// attributes, for a visa request and for a change deadline's recheck.
/// Unknown means no ([crate::freshness]): if the actor is not fresh,
/// whatever it holds, nothing included, it is refused
/// ([ServiceError::AttributesIndeterminate]) and not evaluated. The claims
/// it holds from a credential-borne service (OIDC) that are not fresh are
/// marked expired ([crate::freshness::Freshness::judged]). The refresher is
/// nudged first if a refresh is due ([crate::attr_refresh::due]). Reads
/// memory only and never waits: no decision refreshes.
///
/// An actor that is not `stored` (a fabricated AAA actor, reaching an
/// authentication service before it has authenticated) and the visa
/// service's own actor ([crate::attr_refresh::never_looked_up]) are never
/// looked up, so they are taken as they are.
///
/// ## Errors
/// [ServiceError::AttributesIndeterminate] if the actor is unknown.
pub(crate) fn judged_for_visa(asm: &Assembly, actor: &Actor, stored: bool) -> (result: Result<Judged, ServiceError>)
    ensures
        // An actor is judged only if it is fresh, with its stale claims marked expired, and until its freshness ends. One
        // that is never looked up is taken as it is.
        result matches Ok(judged) ==> judged_as(*actor, stored, judged),
{
    let exempt = match actor.get_zpr_addr() {
        Some(addr) => crate::attr_refresh::never_looked_up(asm, addr),
        None => false,
    };
    if !stored || exempt {
        return Ok(Judged {
            actor: actor.clone(),
            known_until: None,
        });
    }
    let now = SystemTime::now();
    nudge_if_due(asm, actor, now);
    match crate::attr_refresh::known(asm, actor, now) {
        Ok(known_until) => Ok(Judged {
            actor: crate::attr_refresh::judged(asm, actor),
            known_until,
        }),
        Err(why) => Err(attributes_indeterminate(actor, why)),
    }
}

/// Nudge the refresher if a refresh of the actor's attributes is due.
// TRUSTED: only asks for a refresh later; no contract mentions it.
#[verifier::external_body]
fn nudge_if_due(asm: &Assembly, actor: &Actor, now: SystemTime) {
    if let Some(addr) = actor.get_zpr_addr()
        && crate::attr_refresh::due(asm, actor, now)
    {
        asm.refresher.nudge(*addr);
    }
}

/// The error for an actor whose attributes are unknown.
// TRUSTED: the error's text only; no contract mentions it.
#[verifier::external_body]
fn attributes_indeterminate(actor: &Actor, why: &str) -> ServiceError {
    ServiceError::AttributesIndeterminate(format!(
        "actor {:?}: attributes unknown: {why}",
        actor.get_zpr_addr()
    ))
}

/// Run visa request.
async fn process_visa_request(
    asm: Arc<Assembly>,
    job: &VisaRequestJob,
    lifetimes: VisaLifetimes,
) -> (result: VisaRequestResult)
    ensures
        // A visa is issued only for what policy allows between the two actors, to a node where one of them docks, and it
        // grants and lasts no more than that.
        result matches Ok(VisaDecision::Allow(visa, _)) ==> rightly_issued(
            visa, job.packet_desc, job.requesting_node, lifetimes,
        ),
{
    #[cfg(test)]
    race_gate::pause_if_gated(&job.requesting_node, race_gate::Point::BeforeRequest).await;
    // The in-progress mark, read by the caller before anything the decision rests
    // on (actors, policy, docking, and the caller's own reads): the commit check
    // after the store compares against it (zl-zipline#248, see
    // VisaMgr::check_commit_overlap).
    let commit_generation = job.reading.start();
    let (source_actor, dest_actor) = get_actors(&asm, job).await?;
    // Which ends are stored actors: the other is a fabricated AAA actor.
    let stored = (source_actor.is_some(), dest_actor.is_some());

    let (source_actor, dest_actor) =
        match resolve_actors_or_deny(&asm, job, source_actor, dest_actor).await {
            Ok(actors) => actors,
            Err(decision) => return Ok(decision),
        };

    // Both actors must have addresses. Extract them here or return a fail.
    let source_zpr_addr = match source_actor.get_zpr_addr() {
        Some(addr) => *addr,
        None => {
            vreq_log::no_address(&job.requesting_node, "source", &source_actor);
            return Ok(VisaDecision::Deny(DenyCode::SourceNotFound));
        }
    };
    let dest_zpr_addr = match dest_actor.get_zpr_addr() {
        Some(addr) => *addr,
        None => {
            vreq_log::no_address(&job.requesting_node, "dest", &dest_actor);
            return Ok(VisaDecision::Deny(DenyCode::DestNotFound));
        }
    };

    // Bind the request to the requesting node (zipline#183): refuse it unless that
    // node docks the source or the destination actor. VISA_SERVICE.md requires the
    // requester to have a directly connected ingress or egress adapter; without
    // this check a subverted node could probe policy for flows between other
    // actors ("allowed" leaked as an internal error, distinguishable from a deny)
    // and push unrequested visas onto other nodes' paths. The deny is deliberately
    // DenyCode::NoMatch -- byte-for-byte the response an ordinary policy no-match
    // produces -- so the refusal reveals nothing about what policy would have
    // said; the log below is the only record (server-side) of the real reason.
    // Fabricated AAA actors resolve through the AAA table, which the request side
    // registered to `job.requesting_node` moments ago, so AAA passes by
    // construction. The bootstrap path returned above, before this check.
    //
    // This early check is not the binding guarantee -- it rejects off-path probes
    // before the refresh awaits below spend anything on them. The authoritative
    // check re-runs on the Allow arm against the docking state evaluation itself
    // resolved (PR #52 review, Codex P1): docking can move while those awaits are
    // suspended, and a snapshot taken here can authorize a requester that no
    // longer docks either endpoint by the time policy evaluates.
    let src_dock = resolve_docking_node(&asm, &source_actor, &source_zpr_addr);
    let dst_dock = resolve_docking_node(&asm, &dest_actor, &dest_zpr_addr);
    if src_dock != Some(job.requesting_node) && dst_dock != Some(job.requesting_node) {
        vreq_log::not_docked_at_requester(&job.requesting_node, &job.packet_desc, &src_dock, &dst_dock);
        return Ok(VisaDecision::Deny(DenyCode::NoMatch));
    }

    // Decide on what is known: an actor whose attributes from a queryable
    // trusted service are unknown is refused (unknown means no, never
    // absent), and what it holds from a credential-borne one that is not
    // fresh is marked expired. The refresher is nudged for any actor with
    // attributes unknown or due, both actors judged before either refuses.
    let judged = (
        judged_for_visa(&asm, &source_actor, stored.0),
        judged_for_visa(&asm, &dest_actor, stored.1),
    );
    let (source, dest) = match judged {
        (Ok(source), Ok(dest)) => (source, dest),
        (Err(e), _) | (_, Err(e)) => {
            vreq_log::attributes_unknown(&job.requesting_node, &job.packet_desc, &e);
            return Ok(VisaDecision::Deny(DenyCode::NoReason));
        }
    };

    // Test seam (zipline#183 review): docking state can move between the early
    // binding check and the evaluation. A gated test parks the request here and
    // mutates the connection table, standing in for a disconnect/reconnect that
    // lands meanwhile -- deterministic, no timing games. Compiled out of release.
    #[cfg(test)]
    race_gate::pause_if_gated(&job.requesting_node, race_gate::Point::AfterRefresh).await;

    // Docking-node resolution, routing, and policy eval all live in the shared
    // core (used by the Phase 2 sweep too). Actor resolution above stays
    // per-caller — the request path fabricates AAA and denies on missing.
    let policy = current_policy(&asm);
    let outcome = evaluate_against_policy(
        &asm,
        &source.actor,
        &dest.actor,
        &source_zpr_addr,
        &dest_zpr_addr,
        &job.packet_desc,
        &policy,
    )?;

    match outcome {
        PolicyOutcome::Allow {
            hits,
            default_route,
            src_dock,
            dst_dock,
        } => {
            // Re-run the requester-binding check against the docking state the
            // evaluation itself resolved (zipline#183, PR #52 review, Codex P1).
            // The early check above ran before the refresh awaits; if the
            // requester's endpoint undocked and re-docked elsewhere while they
            // were suspended, the allow would otherwise reach visa_from_allow,
            // which stores the visa and starts path distribution before
            // actualization fails for the now-off-path requester -- restoring
            // exactly the oracle and unrequested pushes the early check exists
            // to prevent. Same deliberate Deny(NoMatch) + server-side warn.
            if src_dock != job.requesting_node && dst_dock != job.requesting_node {
                vreq_log::docking_moved(&job.requesting_node, &job.packet_desc, &src_dock, &dst_dock);
                return Ok(VisaDecision::Deny(DenyCode::NoMatch));
            }
            // Test seam (zl-zipline#248): a revocation landing between the
            // evaluation and the store. Compiled out of release.
            #[cfg(test)]
            race_gate::pause_if_gated(&job.requesting_node, race_gate::Point::AfterEval).await;
            proof {
                assert(judged_as(source_actor, stored.0, source) && judged_as(dest_actor, stored.1, dest));
                assert(is_actor_at(job.packet_desc.five_tuple.source_addr, stored.0, source));
                assert(is_actor_at(job.packet_desc.five_tuple.dest_addr, stored.1, dest));
                assert(allowed_by(hits@, source.actor, dest.actor, job.packet_desc, *policy));
                assert(docks(source.actor, src_dock) && docks(dest.actor, dst_dock));
            }
            visa_from_allow(
                asm.clone(),
                job,
                commit_generation,
                &hits,
                &policy,
                default_route,
                &source,
                &dest,
                lifetimes,
            )
            .await
        }
        PolicyOutcome::Deny(code) => Ok(VisaDecision::Deny(code)),
    }
}

} // verus!

/// Run one visa request end to end, for tests in other modules. A [VisaRequestJob]'s response
/// channel is private, so they cannot drive [process_visa_request] themselves.
#[cfg(test)]
pub(crate) async fn process_visa_request_for_test(
    asm: Arc<Assembly>,
    requesting_node: IpAddr,
    pkt: PacketDesc,
) -> VisaRequestResult {
    let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());
    process_visa_request(asm, &job, VISA_LIFETIMES).await
}

/// Fabricate an AAA actor for an anonymous endpoint at the given address.
fn fabricate_aaa_actor(anon_addr: &IpAddr, expiration: SystemTime) -> Actor {
    let mut anon_actor = Actor::new();
    let _ =
        anon_actor.add_attribute(Attribute::builder(key::ZPR_ADDR).value(anon_addr.to_string()));
    let _ = anon_actor
        .add_attribute(Attribute::builder(key::DEVICE_AUTHORITY).value("vs_hack_anon_to_auth"));
    let _ = anon_actor.add_attribute(Attribute::builder(key::ROLE).value(ROLE_ADAPTER));
    let _ = anon_actor.add_attribute(
        Attribute::builder(key::CN)
            .expires(expiration)
            .value(format!("hack.{}.zpr", anon_addr)),
    );
    let _ = anon_actor.add_identity_key(0, key::CN);
    anon_actor
}

verus! {

/// Given that we have an ALLOW decision, pass the hist list in here and we will pick the first
/// hit and create a visa based on it.
///
/// If the hit has a route, we use that, otherwise we use the default route passed in. If there
/// is no default route and no route in the hit the create fails.
///
/// `hits` - Positive hits from the evaluator. We choose the first one: the evaluator lists
/// requests before replies, so the visa is for replies only if no rule allows a request.
/// `default_route` - A default route for the visa, only used if there is no route on the first hit.
/// Creates and returns the visa for the requesting node, then spawns a background task to
/// push actualized copies to any other nodes on the multihop path.
///
/// Note that an ALLOW decision can still come back as a [VisaDecision::Deny]: if the
/// authentication or attribute expirations leave less than [config::MIN_VISA_LIFETIME] to
/// work with, the visa would lapse before the nodes could install and use it, so we deny
/// rather than issue it. The request path refreshes trusted-service attributes ahead of
/// expiry ([config::ATTRIBUTE_REFRESH_AHEAD]) so this should not happen for them; when it
/// does (an authentication about to expire, a service vending a short expiry) the deny
/// is logged at WARN naming what limited the lifetime. The wire code stays `NoReason`.
async fn visa_from_allow(
    asm: Arc<Assembly>,
    job: &VisaRequestJob,
    commit_generation: u64,
    hits: &[Hit],
    policy: &Policy,
    default_route: Option<Route>,
    src: &Judged,
    dst: &Judged,
    lifetimes: VisaLifetimes,
) -> (result: Result<VisaDecision, ServiceError>)
    requires
        // An allow has at least one hit.
        hits@.len() > 0,
    ensures
        // The visa grants what the first hit allows, and lasts as long as that allows and no longer.
        result matches Ok(VisaDecision::Allow(visa, _)) ==> grants_hit(
            visa, job.packet_desc, hits@[0], *src, *dst, *policy, lifetimes,
        ),
        // Its route is the hit's own, or else the default route.
        result matches Ok(VisaDecision::Allow(_, route)) ==> match hits@[0].route {
            Some(own) => route == own,
            None => default_route == Some(route),
        },
        // The only denial here is for a visa that would live too short.
        result matches Ok(VisaDecision::Deny(code)) ==> code is NoReason && lives_too_short(
            hits@[0], *src, *dst, *policy, lifetimes,
        ),
{
    // TODO: For now we pick the first hit.
    let hit = &hits[0];
    let policy_version = policy.get_version().unwrap_or(0);
    let vinst = policy.vinst();
    let zpl = policy
        .get_cpol_source(hit.match_idx)
        .unwrap_or("")
        .to_string();

    let allowed_route: Route = route_for_allow(hits, default_route)?;

    let (expiration, gate) =
        compute_expiration(src, dst, policy, hit, SystemTime::now(), lifetimes.max)?;
    proof { assert(is_expiry(instant(expiration), *hit, *src, *dst, *policy, lifetimes)); }
    vreq_log::expiration_computed(&expiration, &gate);

    // Too little time left to be usable. Deny rather than issue a visa that cannot be
    // installed before it lapses -- and that the store would silently discard.
    let now = SystemTime::now();
    if expiration < later(now, lifetimes.min) {
        proof { assert(clock_read(instant(now))); }
        vreq_log::lifetime_too_short(
            &job.requesting_node, &job.packet_desc, &expiration, &now, &lifetimes.min, &gate,
        );
        return Ok(VisaDecision::Deny(DenyCode::NoReason));
    }

    let visawmd = visa_mgr(&asm)
        .create_visa(
            &asm,
            &job.requesting_node,
            &job.packet_desc,
            hit,
            &allowed_route,
            zpl,
            policy_version,
            vinst,
            expiration,
            commit_generation,
        )
        .await?;

    // Clone the visa for the requesting node before moving visawmd into the background task.
    let visa_for_requester = visawmd.visa.clone();
    distribute_in_background(asm.clone(), visawmd, job.requesting_node);

    let visa = visa_mgr(&asm)
        .actualize_visa_for_target_node(visa_for_requester, &job.requesting_node)
        .await?;
    Ok(VisaDecision::Allow(visa, allowed_route))
}

// TRUSTED: returns a field.
#[verifier::external_body]
fn visa_mgr(asm: &Assembly) -> &VisaMgr {
    &asm.visa_mgr
}

/// The policy in force.
// TRUSTED: returns a field of the policy manager; the contract only names what was read.
#[verifier::external_body]
fn current_policy(asm: &Assembly) -> (policy: Arc<Policy>)
    ensures in_force(*policy),
{
    asm.policy_mgr.get_current()
}

/// Send the visa's copies to the other nodes on its path, in a task of its own.
// TRUSTED: starts a task that nothing here waits for; no proof covers what it does.
#[verifier::external_body]
fn distribute_in_background(asm: Arc<Assembly>, visawmd: VisaWithMetadata, requesting_node: IpAddr) {
    tokio::spawn(async move {
        distribute_visa_on_path(asm, visawmd, requesting_node).await;
    });
}

/// The time `by` after `time`.
// TRUSTED: the standard library's addition; test_later_contract in this file checks it. It panics if the sum is out of
// range, which takes a `by` of billions of years: a lifetime read from outside needs a bound where it is read.
#[verifier::external_body]
pub(crate) fn later(time: SystemTime, by: Duration) -> (sum: SystemTime)
    ensures instant(sum) == instant(time) + nanos(by),
{
    time + by
}

// TRUSTED: builds the error, whose text no proof depends on.
#[verifier::external_body]
fn no_such_rule(idx: usize) -> ServiceError {
    ServiceError::Internal(format!("no communication policy at index {idx} for allow hit"))
}

/// The sooner of `limit` and `other`, each a time and the name of what sets it; `limit` if they are equal.
fn sooner(limit: (SystemTime, String), other: Option<(SystemTime, String)>) -> (soonest: (SystemTime, String))
    ensures
        soonest == limit || other == Some(soonest),
        instant(soonest.0) <= instant(limit.0),
        other matches Some(o) ==> instant(soonest.0) <= instant(o.0),
{
    match other {
        Some(other) if other.0 < limit.0 => other,
        _ => limit,
    }
}

/// The time in `limit`, if any, under the name `gate`.
fn named(limit: Option<SystemTime>, gate: &str) -> (named: Option<(SystemTime, String)>)
    ensures
        named is Some == limit is Some,
        named matches Some(n) ==> limit == Some(n.0),
{
    match limit {
        Some(time) => Some((time, gate.to_string())),
        None => None,
    }
}

/// Compute the expiration of a visa granted at `now`, and name what set it (the "gate": a condition
/// attribute key, `source_actor_auth`, `destination_actor_auth`,
/// `source_actor_attribute_validity`, `destination_actor_attribute_validity` or
/// `max_visa_lifetime`). The expiration is set to the soonest of:
/// - source actor authentication expiration.
/// - dest actor authentication expiration.
/// - soonest attribute expiration used in the policy conditions for the hit.
/// - the [key::SERVICES] attribute on the providing actor, which selected the policy.
/// - until when each actor's attributes are known ([Judged::known_until]): past it an
///   actor is unknown, whatever its visa keys on.
/// - the maximum visa lifetime, `max_lifetime` after `now`.
///
/// Note/(TODO?) that [key::SERVICES] holds every service id in a single attribute, so there is one
/// expiration for the whole set: a provider whose service ids come from sources with
/// different TTLs is bounded by the soonest of them.
///
/// TODO: In future we may want to specify a max lifetime in the matched communication policy.
/// TODO: We may want max lifetime to be a policy setting, not compile time setting.
///
/// ### Errors
/// - [ServiceError::Internal] if the hit does not name a communication policy in `policy`.
///   An allow hit always does, so this means policy state is inconsistent. We refuse to
///   guess an expiration rather than silently issue a visa with no attribute constraint.
fn compute_expiration(
    src: &Judged,
    dst: &Judged,
    policy: &Policy,
    hit: &Hit,
    now: SystemTime,
    max_lifetime: Duration,
) -> (result: Result<(SystemTime, String), ServiceError>)
    ensures
        // There is an expiration exactly if the hit names a rule of the policy.
        result is Ok == (hit.match_idx < policy_rules(*policy).len()),
        // It is the soonest of the times that limit the visa.
        result matches Ok((expiration, _)) ==> is_soonest_limit(
            instant(expiration), instant(now) + nanos(max_lifetime), *src, *dst,
            policy_rules(*policy)[hit.match_idx as int], hit.direction,
        ),
{
    // Both sides come back Some for a valid index -- an empty vec means that side has no
    // conditions -- so a None here is only ever a failed lookup.
    let (Some(client_keys), Some(mut service_keys)) =
        policy.get_condition_keys_for_com_policy(hit.match_idx)
    else {
        return Err(no_such_rule(hit.match_idx));
    };
    let ghost rule = policy_rules(*policy)[hit.match_idx as int];

    let (client, server) = match hit.direction {
        Direction::Forward => (src, dst),
        Direction::Reverse => (dst, src),
    };

    // zpr.services on the providing actor is what selected this policy -- eval only matches
    // when the service side satisfies provides(service_id) -- so it bounds the visa as much
    // as any condition attribute does.
    service_keys.push(key::SERVICES.to_string());
    proof { assert(texts(service_keys@) =~= service_limit_keys(rule)); }

    let limit = (later(now, max_lifetime), "max_visa_lifetime".to_string());
    let limit = sooner(limit, client.actor.soonest_expiration(&client_keys));
    let limit = sooner(limit, server.actor.soonest_expiration(&service_keys));
    let limit = sooner(limit, named(src.actor.get_authentication_expiration(), "source_actor_auth"));
    let limit = sooner(limit, named(dst.actor.get_authentication_expiration(), "destination_actor_auth"));
    let limit = sooner(limit, named(src.known_until, "source_actor_attribute_validity"));
    let limit = sooner(limit, named(dst.known_until, "destination_actor_attribute_validity"));
    Ok(limit)
}

} // verus!

/// Pushes actualized copies of a visa to all non-requesting nodes on the path.
/// Runs all pushes concurrently. Intended to be called as a background task after the
/// requesting node has already received its visa.
///
/// Note that if these fail the visas should have already been marked as pending-install
/// for the target nodes before calling this, so the vss worker will pick up on that
/// during housekeeping.
async fn distribute_visa_on_path(
    asm: Arc<Assembly>,
    visa_with_metadata: VisaWithMetadata,
    requesting_node: IpAddr,
) {
    let issuer_id = visa_with_metadata.visa.issuer_id;

    let Some(ref path) = visa_with_metadata.metadata.path else {
        return;
    };

    // Build one future per non-requesting path node and drive them all concurrently.
    // Each node has its own VssHandle (independent channel), so there is no contention.
    let push_futures: Vec<_> = path
        .iter()
        .filter(|node_addr| **node_addr != requesting_node)
        .map(|node_addr| {
            let asm = asm.clone();
            let onpath_visa = visa_with_metadata.visa.clone();
            let node_addr = *node_addr;
            async move {
                match asm
                    .visa_mgr
                    .actualize_visa_for_target_node(onpath_visa, &node_addr)
                    .await
                {
                    Ok(onpath_visa) => {
                        if let Some(vss_handle) = asm.node_topologies.worker(&node_addr) {
                            match vss_handle.push_visas(vec![onpath_visa]).await {
                                Ok(1) => {
                                    if let Err(e) =
                                        asm.visa_mgr.visa_installed(issuer_id, &node_addr).await
                                    {
                                        warn!(target: VREQ,
                                            "error marking visa {issuer_id} as installed for node {node_addr}: {e}"
                                        );
                                    }
                                }
                                Ok(_) => {
                                    warn!(target: VREQ,
                                        "failed to push visa {issuer_id} to node {node_addr}"
                                    );
                                }
                                Err(e) => {
                                    debug!(target: VREQ,
                                        "error pushing visa {issuer_id} for node {node_addr} in VSS: {e}"
                                    );
                                }
                            }
                        }
                    }
                    Err(_) => {
                        warn!(target: VREQ,
                            "error actualizing visa {issuer_id} for node {node_addr}"
                        );
                    }
                }
            }
        })
        .collect();

    join_all(push_futures).await;
}

verus! {

/// Resolves a pair of optional actors into concrete actors. One side may be missing because
/// it is an unauthenticated actor reaching an auth service over an AAA address, in which case
/// we fabricate it; anything else missing is a deny.
///
/// Returns `Ok((source, dest))` when both actors are resolved, or `Err(decision)` for an
/// early deny that should be returned directly to the caller.
async fn resolve_actors_or_deny(
    asm: &Arc<Assembly>,
    job: &VisaRequestJob,
    mut source_actor: Option<Actor>,
    mut dest_actor: Option<Actor>,
) -> (result: Result<(Actor, Actor), VisaDecision>)
    ensures
        // An actor that was found is kept. Only one that was not is made up, for the packet's own address, and never both.
        result matches Ok((source, dest)) ==> {
            &&& source_actor is Some || dest_actor is Some
            &&& match source_actor { Some(found) => source == found, None => made_up(job.packet_desc.five_tuple.source_addr, source) }
            &&& match dest_actor { Some(found) => dest == found, None => made_up(job.packet_desc.five_tuple.dest_addr, dest) }
        },
        // Otherwise the request is denied.
        result matches Err(decision) ==> decision is Deny,
{
    if source_actor.is_some() && dest_actor.is_some() {
        return Ok((source_actor.unwrap(), dest_actor.unwrap()));
    }
    if source_actor.is_none() && dest_actor.is_none() {
        return Err(VisaDecision::Deny(DenyCode::SourceNotFound));
    }

    // Exactly one side is missing from here on.
    let missing_source = source_actor.is_none();

    // "candidate" => the known actor's address, "anon_addr" => the missing actor's address.
    let (candidate_addr, anon_addr) = if missing_source {
        (job.packet_desc.dest_addr(), job.packet_desc.source_addr())
    } else {
        (job.packet_desc.source_addr(), job.packet_desc.dest_addr())
    };

    let expiration = anon_expiration();

    // The missing side names its own deny code.
    let deny = if missing_source {
        DenyCode::SourceNotFound
    } else {
        DenyCode::DestNotFound
    };

    let actor = match try_aaa_actor(
        asm,
        job,
        anon_addr,
        candidate_addr,
        missing_source,
        expiration,
    )
    .await
    {
        Ok(Some(actor)) => actor,
        Err(code) => return Err(VisaDecision::Deny(code)),
        Ok(None) => {
            // Names the requesting node and the flow: without them a denial for an
            // unconnected peer is indistinguishable from a genuine AAA miss.
            vreq_log::no_actor(&job.requesting_node, &job.packet_desc, &deny, anon_addr, candidate_addr);
            return Err(VisaDecision::Deny(deny));
        }
    };

    if missing_source {
        source_actor = Some(actor);
    } else {
        dest_actor = Some(actor);
    }

    Ok((source_actor.unwrap(), dest_actor.unwrap()))
}

/// Until when an actor made up now is authenticated.
// TRUSTED: the clock and a constant; no contract mentions it.
#[verifier::external_body]
fn anon_expiration() -> SystemTime {
    SystemTime::now() + config::DEFAULT_ANON_AUTH_EXPIRATION
}

/// Tries to resolve `anon_addr` as an unauthenticated actor using an AAA address to reach an
/// authentication service.
///
/// `Ok(None)` means this is not an AAA case at all, so the caller should deny with the
/// missing side's code. `Err(code)` means it is an AAA case but a denied one, and the code
/// names whichever endpoint is actually at fault.
// TRUSTED: checks the address against the AAA networks and table; the contract only names the actor it makes up.
#[verifier::external_body]
async fn try_aaa_actor(
    asm: &Arc<Assembly>,
    job: &VisaRequestJob,
    anon_addr: &IpAddr,
    candidate_addr: &IpAddr,
    missing_source: bool,
    expiration: SystemTime,
) -> (result: Result<Option<Actor>, DenyCode>)
    ensures result matches Ok(Some(actor)) ==> made_up(*anon_addr, actor),
{
    if missing_source {
        // Request side: the anonymous actor must be in the requesting node's AAA subnet,
        // and the destination must actually be a registered auth service.
        if !net_mgr::aaa_network_for_node(&job.requesting_node).contains(anon_addr) {
            return Ok(None);
        }

        match asm
            .actor_mgr
            .has_auth_services(asm.clone(), candidate_addr)
            .await
        {
            Ok(true) => (),
            Ok(false) => {
                warn!(target: VREQ, "visa denied: actor using AAA addr attempting to contact non-authentication service at {candidate_addr}");
                // Names the candidate rather than the missing side: the dest is the problem.
                return Err(DenyCode::DestNotFound);
            }
            Err(e) => {
                debug!(target: VREQ, "visa denied: error checking authentication services for actor at {candidate_addr}: {e}");
                return Err(DenyCode::DestNotFound);
            }
        }

        // Record the docking node so the response side can resolve it correctly,
        // even when the response arrives via a different requesting node.
        asm.actor_mgr
            .register_aaa(*anon_addr, job.requesting_node, expiration);
    } else {
        // Response side: the AAA address must already be in the table, put there by the
        // request side. Whether the peer is really an auth service is left to policy eval.
        if asm.actor_mgr.get_docking_node_for_aaa(anon_addr).is_none() {
            return Ok(None);
        }
    }

    debug!(target: VREQ, "fabricated AAA actor for anonymous endpoint {anon_addr} (peer {candidate_addr})");
    Ok(Some(fabricate_aaa_actor(anon_addr, expiration)))
}

// Lookup source and destination actors in the DB based on ZPR address.
// TRUSTED: reads the actor store; the contract only names what was read, for which address.
#[verifier::external_body]
async fn get_actors(
    asm: &Arc<Assembly>,
    job: &VisaRequestJob,
) -> (result: Result<(Option<Actor>, Option<Actor>), ServiceError>)
    ensures
        result matches Ok((Some(source), _)) ==> stored_at(job.packet_desc.five_tuple.source_addr, source),
        result matches Ok((_, Some(dest))) ==> stored_at(job.packet_desc.five_tuple.dest_addr, dest),
{
    // TODO: The source or destination could be from an unauthenticated adapter
    // using an AAA address to talk to an authentication service.

    // See prototype code in vsinst-core.go (around line 128). In there we create
    // a fake actor to use for granting the visa.  But we need to establish that
    // the AAA address is correct for the node the adapter is connected to.

    let source_actor = match asm
        .actor_mgr
        .get_actor_by_zpr_addr(&job.packet_desc.source_addr())
        .await
    {
        Ok(maybe_actor) => maybe_actor,
        Err(e) => {
            debug!(target: VREQ,
                "error retrieving source actor for visa request from {:?}: {e}",
                job.requesting_node
            );
            return Err(ServiceError::Internal(
                "error retrieving source actor".into(),
            ));
        }
    };

    let dest_actor = match asm
        .actor_mgr
        .get_actor_by_zpr_addr(&job.packet_desc.dest_addr())
        .await
    {
        Ok(maybe_actor) => maybe_actor,
        Err(e) => {
            debug!(target: VREQ,
                "error retrieving dest actor for visa request from {:?}: {e}",
                job.requesting_node
            );
            return Err(ServiceError::Internal("error retrieving dest actor".into()));
        }
    };
    Ok((source_actor, dest_actor))
}

} // verus!

/// Test-only rendezvous for racing state changes against an in-flight request
/// or write (zipline#183 review, Codex P1; zl-zipline#248). A test arms a gate
/// for its (unique) node address at one named [Point]; the code under test parks
/// when it reaches that point for that node, the test mutates state, then
/// resumes it. Keyed by node so concurrently-running tests never trip each
/// other's gates. Compiled only into test builds.
#[cfg(test)]
pub(crate) mod race_gate {
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex, OnceLock};

    use tokio::sync::Notify;

    vstd::prelude::verus! {

    /// Where a gated request or write parks.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Point {
        /// `process_visa_request`, first thing, before it reads anything.
        BeforeRequest,
        /// `process_visa_request_job`, once the request is decided and before
        /// its result is sent to the caller.
        AfterDecision,
        /// `process_visa_request`, after the actors are read and refreshed.
        AfterRefresh,
        /// `process_visa_request`, after the policy evaluation allowed the flow.
        AfterEval,
        /// `VisaMgr::create_visa`, right after the visa is stored.
        AfterStore,
        /// `core_visas`: an issuance or a renewal of a node's core visas,
        /// after it read the node's session and before it mints, keyed by
        /// the node.
        BeforeCoreMint,
        /// The `visaRequest` and `registerVss` handlers, after the visas are
        /// prepared and before `VisaMgr::grant_copy` decides to hand them out;
        /// `requestBootstrapVisas`, after its operation applied and before its
        /// reply is built.
        BeforeGrant,
        /// `VisaMgr::grant_copy`, after its first withheld check and before the install
        /// CAS.
        InsideGrant,
        /// `VisaMgr::visas_for_node_by_ids`, after a copy passed the fetch check and
        /// before it is built.
        AfterFetchCheck,
        /// `authenticate_adapter_or_node`, after the auth blobs validated and
        /// before the policy run, keyed by the connecting node's address.
        BeforeConnectAuthorization,
        /// `reauthorize_actor`, right before it validates an OIDC blob, which
        /// runs before the operation is queued (zl-zipline#247).
        BeforeReauthValidation,
        /// `reauthorize_actor`, right before its policy re-run (the trusted-service
        /// fetch), which runs before the operation is queued (zl-zipline#247).
        BeforeReauthEnrichment,
        /// `reauthorize_actor`, right after the actor write.
        AfterActorWrite,
        /// The journal's applier, after an operation's plan and before its
        /// commit, keyed by the address the operation is about.
        AfterPlan,
        /// The journal's applier, after an operation's commit and before its
        /// memory apply.
        AfterCommit,
        /// The journal's applier, after an operation's memory apply.
        AfterApply,
        /// `VisaMgr::get_pending_visas_for_node`, after the pending rows are read.
        AfterPendingSnapshot,
        /// The `notifyDisconnect` handler, after its liveness gate and before it
        /// reads the caller's authority and the target's session, keyed by the
        /// caller.
        BeforeDisconnectQueued,
        /// The `ping` handler, after it found the node's VSS and before it
        /// checks whether the node has a live worker.
        BeforePingRegistration,
        /// The VSS worker's push, after it checked its registration and read
        /// what it sends, in one locked step.
        AfterSendCheck,
        /// The housekeeper's re-authentication pass, after it read the
        /// connected actors and before it asks a node again for those that
        /// still owe a re-authentication, keyed by the node.
        BeforeReauthAsk,
    }

    } // verus!

    struct Gate {
        point: Point,
        parked: Arc<Notify>,
        resume: Arc<Notify>,
        /// The code panics at the gate instead of parking ([arm_panic]).
        panics: bool,
    }

    fn gates() -> &'static Mutex<HashMap<IpAddr, Gate>> {
        static GATES: OnceLock<Mutex<HashMap<IpAddr, Gate>>> = OnceLock::new();
        GATES.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// Arm a gate at `point` for `node`. Returns `(parked, resume)`: await
    /// `parked.notified()` to learn the code has reached the gate, then
    /// `resume.notify_one()` to let it continue. Single-permit `Notify`
    /// semantics make both directions race-free regardless of arrival order.
    ///
    /// Panics if a gate is already armed for `node`: gates are keyed by
    /// address only and shared by every test in the process, so two tests
    /// whose nodes had the same address would otherwise park or resume each
    /// other's requests. The panic comes after the map's lock is released, so
    /// it does not poison the map for the other tests.
    pub(crate) fn arm(node: IpAddr, point: Point) -> (Arc<Notify>, Arc<Notify>) {
        arm_gate(node, point, false)
    }

    /// Arm a gate at `point` for `node` that panics when the code reaches
    /// it, as a bug there would. Panics as [arm] does if a gate is already
    /// armed for `node`.
    pub(crate) fn arm_panic(node: IpAddr, point: Point) {
        arm_gate(node, point, true);
    }

    /// [arm] and [arm_panic]: arm a gate that parks, or that panics.
    fn arm_gate(node: IpAddr, point: Point, panics: bool) -> (Arc<Notify>, Arc<Notify>) {
        let parked = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let armed = {
            let mut map = gates().lock().unwrap();
            let free = !map.contains_key(&node);
            if free {
                map.insert(
                    node,
                    Gate {
                        point,
                        parked: parked.clone(),
                        resume: resume.clone(),
                        panics,
                    },
                );
            }
            free
        };
        assert!(armed, "a race gate is already armed for {node}");
        (parked, resume)
    }

    /// Disarm the gate so later requests from `node` run through unimpeded.
    pub(crate) fn disarm(node: &IpAddr) {
        gates().lock().unwrap().remove(node);
    }

    vstd::prelude::verus! {

    /// Called at `point`: if a gate is armed there for `node`, signal the test
    /// and wait to be resumed. No-op (and lock-only cost) otherwise.
    // TRUSTED: test builds only; waits, and changes nothing a contract mentions.
    #[verifier::external_body]
    pub(crate) async fn pause_if_gated(node: &IpAddr, point: Point) {
        let armed = {
            let map = gates().lock().unwrap();
            map.get(node)
                .filter(|g| g.point == point)
                .map(|g| (g.parked.clone(), g.resume.clone(), g.panics))
        };
        if let Some((_, _, true)) = armed {
            panic!("race gate: a panic at {point:?} for {node}");
        }
        if let Some((parked, resume, _)) = armed {
            parked.notify_one();
            resume.notified().await;
        }
    }

    } // verus!
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::assembly::Assembly;
    use crate::assembly::tests::new_assembly_for_tests;
    use crate::test_helpers::{
        make_actor, make_actor_with_services_defexp, make_adapter_actor_defexp,
        make_container_bytes, make_node_actor_defexp, make_policy_with_com_conditions,
    };
    use libeval::attribute::ROLE_ADAPTER;
    use libeval::eval_result::Direction;
    use libeval::policy::Policy;
    use libeval::route::LinkId;
    use std::time::{Duration, SystemTime};
    use zpr::policy_types::{JoinPolicy, PFlags, Scope, Service, ServiceType};

    /// zl-zipline#247 (PR review): arming a second gate for an address that
    /// already has one panics, so two tests whose gates would collide fail
    /// loudly instead of parking or resuming each other's requests. The
    /// panic leaves the gate map usable (it is not poisoned).
    #[test]
    fn test_race_gate_refuses_a_second_gate_for_an_address() {
        let node: IpAddr = "fd5a:5052::247".parse().unwrap();
        let _first = race_gate::arm(node, race_gate::Point::AfterEval);
        let second = std::panic::catch_unwind(|| {
            race_gate::arm(node, race_gate::Point::AfterRefresh);
        });
        race_gate::disarm(&node);
        assert!(second.is_err(), "a second gate for the address must panic");
        let _again = race_gate::arm(node, race_gate::Point::AfterEval);
        race_gate::disarm(&node);
    }
    use zpr::write_to::WriteTo;

    /// Builds a Policy that declares one Authentication service with the given id.
    fn make_policy_with_auth_service(service_id: &str) -> Vec<u8> {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut policy_bldr = msg.init_root::<zpr::policy::v1::policy::Builder>();
            policy_bldr.set_created("2024-01-01T00:00:00Z");
            policy_bldr.set_version(2);
            policy_bldr.set_metadata("");

            let mut jp_list = policy_bldr.reborrow().init_join_policies(1);
            let mut jp_bldr = jp_list.reborrow().get(0);
            let jp = JoinPolicy {
                conditions: Vec::new(),
                flags: PFlags::default(),
                provides: Some(vec![Service {
                    id: service_id.to_string(),
                    endpoints: vec![Scope {
                        protocol: 0,
                        flag: None,
                        port: Some(4000),
                        port_range: None,
                    }],
                    kind: ServiceType::Authentication,
                }]),
            };
            jp.write_to(&mut jp_bldr);
        }
        let mut bytes = Vec::new();
        capnp::serialize::write_message(&mut bytes, &msg).unwrap();
        make_container_bytes(
            config::POLICY_MIN_COMPILER_MAJOR,
            config::POLICY_MIN_COMPILER_MINOR,
            config::POLICY_MIN_COMPILER_PATCH,
            &bytes,
        )
    }

    // This test just runs a request through the pipeline. There is no real policy here
    // so it will fail.  But it should be a visa-deny not some other error.
    #[tokio::test]
    async fn request_visa_wait_response_denies_when_policy_has_no_match() {
        let (vreq_tx, vreq_rx) = mpsc::channel(8);
        let asm_inner = new_assembly_for_tests(Some(vreq_tx)).await;
        let src_zpr: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let dst_zpr: IpAddr = "fd5a:5052:3000::2".parse().unwrap();
        asm_inner.topo_mgr.add_node(src_zpr).unwrap();
        asm_inner.topo_mgr.add_node(dst_zpr).unwrap();
        asm_inner
            .topo_mgr
            .add_link(src_zpr, dst_zpr, LinkId("test-link".into()), vec![], 1)
            .unwrap();
        let asm = Arc::new(asm_inner);

        let source_actor =
            make_node_actor_defexp("fd5a:5052:3000::1", "source-node", "10.0.0.1:10001");
        let dest_actor = make_node_actor_defexp("fd5a:5052:3000::2", "dest-node", "10.0.0.2:10002");
        asm.actor_mgr
            .add_node(&source_actor, false, &Default::default())
            .await
            .unwrap();
        asm.actor_mgr
            .add_node(&dest_actor, false, &Default::default())
            .await
            .unwrap();

        let arena = tokio::spawn(launch_arena(asm.clone(), vreq_rx, 1));

        let requestor_ip: IpAddr = "fd5a:5052:3000::ff".parse().unwrap();
        let pkt_data =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();

        let result = request_visa_wait_response(
            &asm,
            &requestor_ip,
            pkt_data,
            asm.journal.mark.read(),
            Duration::from_secs(1),
        )
        .await
        .unwrap();

        assert!(matches!(result, VisaDecision::Deny(DenyCode::NoMatch)));

        // The deny funnel must have logged this exact 5-tuple in the deny log.
        let denies = asm.deny_log.recent(None, None);
        assert_eq!(denies.len(), 1);
        assert_eq!(denies[0].source_addr, src_zpr);
        assert_eq!(denies[0].dest_addr, dst_zpr);
        assert_eq!(denies[0].protocol, zpr::vsapi_types::vsapi_ip_number::TCP);
        assert_eq!(denies[0].dest_port, 80);
        assert_eq!(denies[0].deny_code, "NoMatch");
        assert_eq!(denies[0].count, 1);

        arena.abort();
    }

    /// A request whose job panics is answered with an error at once, not left to
    /// time out, and the arena answers the next request, here with its only worker.
    #[tokio::test]
    async fn a_panicking_request_fails_alone() {
        let (vreq_tx, vreq_rx) = mpsc::channel(8);
        let asm = Arc::new(new_assembly_for_tests(Some(vreq_tx)).await);
        let arena = tokio::spawn(launch_arena(asm.clone(), vreq_rx, 1));
        let request_from = async |node: IpAddr| {
            let packet =
                PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();
            let reading = asm.journal.mark.read();
            request_visa_wait_response(&asm, &node, packet, reading, Duration::from_secs(5)).await
        };

        let panicking_node: IpAddr = "fd5a:5052::383a".parse().unwrap();
        race_gate::arm_panic(panicking_node, race_gate::Point::BeforeRequest);
        let failed = request_from(panicking_node).await;
        race_gate::disarm(&panicking_node);
        assert!(
            matches!(failed, Err(ServiceError::Internal(_))),
            "a panicked request is an error, and no timeout"
        );

        // Neither end is connected, so the ordinary answer is a deny.
        let next = request_from("fd5a:5052::383b".parse().unwrap()).await;
        assert!(
            matches!(next, Ok(VisaDecision::Deny(DenyCode::SourceNotFound))),
            "the next request must be answered: {:?}",
            next.err()
        );

        arena.abort();
    }

    // Verifies that visa_from_allow issues a visa and returns Allow when given a valid hit and route,
    // and that the stored metadata records the installed policy vinst as created_vinst.
    #[tokio::test]
    async fn visa_from_allow_issues_visa_on_allow() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let requesting_node: IpAddr = "fd5a:5052:3000::ff".parse().unwrap();
        let pkt_data =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt_data, asm.journal.mark.read());

        let hits = vec![Hit::new_no_signal(0, Direction::Forward)];
        let mut policy = make_policy_with_com_conditions(&[], &[]);
        policy.set_vinst(7);
        let route = Route::new_direct(requesting_node.into());

        let src_actor = make_node_actor_defexp("fd5a:5052:3000::1", "src", "10.0.0.1:1001");
        let dst_actor = make_node_actor_defexp("fd5a:5052:3000::2", "dst", "10.0.0.2:1002");

        let result = visa_from_allow(
            asm.clone(),
            &job,
            asm.journal.mark.read().start(),
            &hits,
            &policy,
            Some(route),
            &unbounded(src_actor),
            &unbounded(dst_actor),
            VISA_LIFETIMES,
        )
        .await;
        let visa = match result {
            Ok(VisaDecision::Allow(visa, _)) => visa,
            _ => panic!("expected Allow"),
        };

        let md = asm
            .visa_mgr
            .get_visa_metadata_by_id(visa.issuer_id)
            .await
            .unwrap()
            .expect("metadata should be stored");
        assert_eq!(md.created_vinst, 7);
    }

    // An actor whose authentication expires almost immediately leaves less than
    // MIN_VISA_LIFETIME to work with, so an ALLOW must come back as a deny and no visa may
    // be stored. Issuing here would half-succeed: the store drops a sub-second TTL silently
    // but create_visa still returns Ok, so the caller would fail on actualize.
    #[tokio::test]
    async fn visa_from_allow_denies_when_expiration_below_min_lifetime() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let requesting_node: IpAddr = "fd5a:5052:3000::ff".parse().unwrap();
        let pkt_data =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt_data, asm.journal.mark.read());

        let hits = vec![Hit::new_no_signal(0, Direction::Forward)];
        let policy = make_policy_with_com_conditions(&[], &[]);
        let route = Route::new_direct(requesting_node.into());

        // DEVICE_AUTHORITY drives get_authentication_expiration; one second is well under the floor.
        let mut src_actor = make_node_actor_defexp("fd5a:5052:3000::1", "src", "10.0.0.1:1001");
        src_actor
            .add_attribute(
                Attribute::builder(key::DEVICE_AUTHORITY)
                    .expires_in(Duration::from_secs(1))
                    .value("about-to-expire"),
            )
            .unwrap();
        let dst_actor = make_node_actor_defexp("fd5a:5052:3000::2", "dst", "10.0.0.2:1002");

        let result = visa_from_allow(
            asm.clone(),
            &job,
            asm.journal.mark.read().start(),
            &hits,
            &policy,
            Some(route),
            &unbounded(src_actor),
            &unbounded(dst_actor),
            VISA_LIFETIMES,
        )
        .await;

        assert!(
            matches!(result, Ok(VisaDecision::Deny(DenyCode::NoReason))),
            "expected deny when expiration is under MIN_VISA_LIFETIME"
        );
        assert!(
            asm.visa_mgr.list_all_visa_ids().await.unwrap().is_empty(),
            "no visa may be stored when the request is denied"
        );
    }

    /// [compute_expiration] now, for actors whose attributes are known without a bound.
    fn expiration_for(
        src: &Actor,
        dst: &Actor,
        policy: &Policy,
        hit: &Hit,
    ) -> Result<(SystemTime, String), ServiceError> {
        let (src, dst) = (unbounded(src.clone()), unbounded(dst.clone()));
        compute_expiration(
            &src,
            &dst,
            policy,
            hit,
            SystemTime::now(),
            config::MAX_VISA_LIFETIME,
        )
    }

    /// What the proofs assume of [later]: it adds exactly the time given, to the nanosecond.
    #[test]
    fn test_later_contract() {
        let time = SystemTime::UNIX_EPOCH + Duration::from_nanos(7);
        for by in [
            Duration::ZERO,
            Duration::from_nanos(1),
            config::MAX_VISA_LIFETIME,
        ] {
            assert_eq!(later(time, by).duration_since(time).unwrap(), by);
        }
    }

    /// `actor` judged with no freshness bound, as an actor no queryable
    /// service is declared for is.
    fn unbounded(actor: Actor) -> Judged {
        Judged {
            actor,
            known_until: None,
        }
    }

    // The attribute named by a policy condition expires before MAX_VISA_LIFETIME, so it
    // sets the visa expiration.
    /// The visa service's own actor is exempt from freshness on the visa
    /// path too: what it holds from a trusted service is never judged, so
    /// none of it is marked expired.
    #[tokio::test]
    async fn test_the_visa_services_own_actor_is_not_judged() {
        let asm = new_assembly_for_tests(None).await;
        asm.ts_mgr.update_services(vec![
            crate::trusted_services::test_support::CredentialBorneService::new("idp"),
        ]);
        let mut vs = Actor::new();
        vs.add_attribute(
            Attribute::builder(key::ZPR_ADDR).value(asm.config.get_vs_addr().to_string()),
        )
        .unwrap();
        vs.add_attribute(
            libeval::attribute::AttributeSource::new("idp")
                .builder("user.role")
                .expires_in(Duration::from_secs(600))
                .value("ops"),
        )
        .unwrap();
        let judged = judged_for_visa(&asm, &vs, true).unwrap().actor;
        assert!(
            !judged.get_attribute("user.role").unwrap().is_expired(),
            "the visa service's own attribute is judged"
        );
    }

    #[test]
    fn compute_expiration_uses_soonest_condition_attribute() {
        let policy = make_policy_with_com_conditions(&["user.role"], &[]);
        let src = make_actor(&[("user.role", "admin")], Duration::from_secs(600));
        let dst = make_node_actor_defexp("fd5a:5052:3000::2", "dst", "10.0.0.2:1002");
        let hit = Hit::new_no_signal(0, Direction::Forward);

        let expected = src.get_attribute("user.role").unwrap().get_expires();
        let (exp, gate) = expiration_for(&src, &dst, &policy, &hit).unwrap();
        assert_eq!(exp, expected);
        assert_eq!(gate, "user.role");
    }

    // Client conditions apply to the source on a Forward hit and to the dest on a Reverse
    // hit, so the same policy must pick up a different actor's attribute per direction.
    #[test]
    fn compute_expiration_swaps_client_and_service_by_direction() {
        let policy = make_policy_with_com_conditions(&["user.role"], &[]);
        let src = make_actor(&[("user.role", "admin")], Duration::from_secs(600));
        let dst = make_actor(&[("user.role", "admin")], Duration::from_secs(1200));

        let fwd = expiration_for(
            &src,
            &dst,
            &policy,
            &Hit::new_no_signal(0, Direction::Forward),
        )
        .unwrap();
        let rev = expiration_for(
            &src,
            &dst,
            &policy,
            &Hit::new_no_signal(0, Direction::Reverse),
        )
        .unwrap();

        assert_eq!(
            fwd,
            (
                src.get_attribute("user.role").unwrap().get_expires(),
                "user.role".to_string()
            )
        );
        assert_eq!(
            rev,
            (
                dst.get_attribute("user.role").unwrap().get_expires(),
                "user.role".to_string()
            )
        );
    }

    // The zpr.services attribute selected the policy, so its expiration bounds the visa even
    // though it is not named by any policy condition. It lives on the providing actor, which
    // is the dest on a Forward hit and the source on a Reverse one.
    #[test]
    fn compute_expiration_uses_services_attribute_of_provider() {
        let policy = make_policy_with_com_conditions(&[], &[]);
        let provider = make_actor(&[(key::SERVICES, "svc:x")], Duration::from_secs(600));
        let client = make_node_actor_defexp("fd5a:5052:3000::1", "client", "10.0.0.1:1001");
        let expected = provider.get_attribute(key::SERVICES).unwrap().get_expires();

        // Forward: the dest provides the service.
        let fwd = expiration_for(
            &client,
            &provider,
            &policy,
            &Hit::new_no_signal(0, Direction::Forward),
        )
        .unwrap();
        assert_eq!(fwd, (expected, key::SERVICES.to_string()));

        // Reverse: the source provides the service.
        let rev = expiration_for(
            &provider,
            &client,
            &policy,
            &Hit::new_no_signal(0, Direction::Reverse),
        )
        .unwrap();
        assert_eq!(rev, (expected, key::SERVICES.to_string()));
    }

    // With no condition attributes and no authentication expiration, the expiration falls
    // back to the MAX_VISA_LIFETIME clamp.
    #[test]
    fn compute_expiration_clamps_to_max_visa_lifetime() {
        let policy = make_policy_with_com_conditions(&[], &[]);
        let src = make_actor(&[("some.attr", "x")], libeval::attribute::NEVER_EXPIRES);
        let dst = make_actor(&[("some.attr", "y")], libeval::attribute::NEVER_EXPIRES);
        let hit = Hit::new_no_signal(0, Direction::Forward);

        let before = SystemTime::now();
        let (exp, gate) = expiration_for(&src, &dst, &policy, &hit).unwrap();
        assert_eq!(gate, "max_visa_lifetime");
        assert!(exp >= before + config::MAX_VISA_LIFETIME);
        assert!(exp <= SystemTime::now() + config::MAX_VISA_LIFETIME);
    }

    // A hit whose match_idx names no communication policy is a broken invariant, not a
    // visa with no attribute constraints: fail rather than issue a full-lifetime visa.
    #[test]
    fn compute_expiration_errors_when_hit_names_no_com_policy() {
        let policy = make_policy_with_com_conditions(&[], &[]);
        let src = make_node_actor_defexp("fd5a:5052:3000::1", "src", "10.0.0.1:1001");
        let dst = make_node_actor_defexp("fd5a:5052:3000::2", "dst", "10.0.0.2:1002");

        // Index 9 is past the single com policy in the test policy.
        let hit = Hit::new_no_signal(9, Direction::Forward);
        assert!(matches!(
            expiration_for(&src, &dst, &policy, &hit),
            Err(ServiceError::Internal(_))
        ));

        // Same for a policy with no com policies at all.
        let hit = Hit::new_no_signal(0, Direction::Forward);
        assert!(matches!(
            expiration_for(&src, &dst, &Policy::new_empty(), &hit),
            Err(ServiceError::Internal(_))
        ));
    }

    // When both actors are None the request cannot proceed: deny the source immediately.
    #[tokio::test]
    async fn resolve_actors_or_deny_both_missing_denies_source() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let requesting_node: IpAddr = "fd5a:5052:3000::ff".parse().unwrap();
        let pkt = PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());

        let result = resolve_actors_or_deny(&asm, &job, None, None).await;
        assert!(matches!(
            result,
            Err(VisaDecision::Deny(DenyCode::SourceNotFound))
        ));
    }

    // When both actors are known they pass through unchanged.
    #[tokio::test]
    async fn resolve_actors_or_deny_both_present_passes_through() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let requesting_node: IpAddr = "fd5a:5052:3000::ff".parse().unwrap();
        let pkt = PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());

        let src = make_node_actor_defexp("fd5a:5052:3000::1", "src", "10.0.0.1:1001");
        let dst = make_node_actor_defexp("fd5a:5052:3000::2", "dst", "10.0.0.2:1002");
        let src_addr: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let dst_addr: IpAddr = "fd5a:5052:3000::2".parse().unwrap();

        let (ra, rb) = resolve_actors_or_deny(&asm, &job, Some(src), Some(dst))
            .await
            .ok()
            .expect("expected Ok");
        assert_eq!(ra.get_zpr_addr(), Some(&src_addr));
        assert_eq!(rb.get_zpr_addr(), Some(&dst_addr));
    }

    // Missing source whose address is a plain ZPR address (not in the node's AAA subnet) is denied.
    #[tokio::test]
    async fn resolve_actors_or_deny_missing_source_not_in_aaa_network_denies_source() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let requesting_node: IpAddr = "fd5a:5052:3000::ff".parse().unwrap();
        // source addr is a normal ZPR address, outside any node AAA subnet
        let pkt =
            PacketDesc::new_tcp("fd5a:5052:3000::99", "fd5a:5052:3000::2", 12345, 80).unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());

        let dst = make_node_actor_defexp("fd5a:5052:3000::2", "dst", "10.0.0.2:1002");
        let result = resolve_actors_or_deny(&asm, &job, None, Some(dst)).await;
        assert!(matches!(
            result,
            Err(VisaDecision::Deny(DenyCode::SourceNotFound))
        ));
    }

    // Missing source in the AAA subnet but the destination has no auth service registered:
    // deny because it would be a non-authenticated actor talking to a non-auth endpoint.
    #[tokio::test]
    async fn resolve_actors_or_deny_missing_source_in_aaa_net_dest_not_auth_service_denies() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let requesting_node: IpAddr = "fd5a:5052:3000::ff".parse().unwrap();
        // AAA subnet for node ::ff is fd5a:5052:0:aaa:0:ff00::/88; pick an address inside it.
        let aaa_src = "fd5a:5052:0:aaa:0:ff00::1";
        let pkt = PacketDesc::new_tcp(aaa_src, "fd5a:5052:3000::2", 12345, 80).unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());

        // No actor with auth services in the DB at the dest addr.
        let dst = make_node_actor_defexp("fd5a:5052:3000::2", "dst", "10.0.0.2:1002");
        let result = resolve_actors_or_deny(&asm, &job, None, Some(dst)).await;
        assert!(matches!(
            result,
            Err(VisaDecision::Deny(DenyCode::DestNotFound))
        ));
    }

    // Missing source in the AAA subnet, destination is a registered auth service:
    // fabricate an AAA actor for the anonymous source and register it in the AAA table.
    #[tokio::test]
    async fn resolve_actors_or_deny_missing_source_in_aaa_net_with_auth_service_fabricates_aaa_actor()
     {
        let asm_inner = new_assembly_for_tests(None).await;

        let dest_zpr = "fd5a:5052:3000::2";
        let auth_actor =
            make_actor_with_services_defexp(ROLE_ADAPTER, dest_zpr, &["svc:auth"], "auth-svc");
        asm_inner
            .actor_mgr
            .hack_add_adapter_no_node(&auth_actor, &Default::default())
            .await
            .unwrap();
        asm_inner
            .policy_mgr
            .update_policy_from_container_bytes(make_policy_with_auth_service("svc:auth"))
            .await
            .unwrap();

        let asm = Arc::new(asm_inner);
        let requesting_node: IpAddr = "fd5a:5052:3000::ff".parse().unwrap();
        let aaa_src = "fd5a:5052:0:aaa:0:ff00::1";
        let pkt = PacketDesc::new_tcp(aaa_src, dest_zpr, 12345, 80).unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());

        let dst = make_node_actor_defexp(dest_zpr, "dst", "10.0.0.2:1002");
        let (aaa_src_actor, resolved_dst) = resolve_actors_or_deny(&asm, &job, None, Some(dst))
            .await
            .ok()
            .expect("expected Ok");

        let expected_aaa: IpAddr = aaa_src.parse().unwrap();
        let expected_dst: IpAddr = dest_zpr.parse().unwrap();
        assert_eq!(aaa_src_actor.get_zpr_addr(), Some(&expected_aaa));
        assert_eq!(resolved_dst.get_zpr_addr(), Some(&expected_dst));

        // Confirm the AAA table was populated by the request-side registration.
        assert_eq!(
            asm.actor_mgr.get_docking_node_for_aaa(&expected_aaa),
            Some(requesting_node),
            "aaa_table must record the requesting node as docking node"
        );
    }

    // Missing destination whose address is a plain ZPR address (not in the node's AAA subnet) is denied.
    #[tokio::test]
    async fn resolve_actors_or_deny_missing_dest_not_in_aaa_network_denies_dest() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let requesting_node: IpAddr = "fd5a:5052:3000::ff".parse().unwrap();
        // dest addr is a normal ZPR address, outside any node AAA subnet
        let pkt =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::99", 12345, 80).unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());

        let src = make_node_actor_defexp("fd5a:5052:3000::1", "src", "10.0.0.1:1001");
        let result = resolve_actors_or_deny(&asm, &job, Some(src), None).await;
        assert!(matches!(
            result,
            Err(VisaDecision::Deny(DenyCode::DestNotFound))
        ));
    }

    // Missing destination with the AAA address pre-registered in the table (simulating a prior
    // forward request): fabricate an AAA actor for the anonymous destination.
    #[tokio::test]
    async fn resolve_actors_or_deny_missing_dest_in_aaa_table_fabricates_aaa_actor() {
        let asm_inner = new_assembly_for_tests(None).await;

        let src_zpr = "fd5a:5052:3000::1";
        let auth_actor =
            make_actor_with_services_defexp(ROLE_ADAPTER, src_zpr, &["svc:auth"], "auth-svc");
        asm_inner
            .actor_mgr
            .hack_add_adapter_no_node(&auth_actor, &Default::default())
            .await
            .unwrap();
        asm_inner
            .policy_mgr
            .update_policy_from_container_bytes(make_policy_with_auth_service("svc:auth"))
            .await
            .unwrap();

        let asm = Arc::new(asm_inner);
        let requesting_node: IpAddr = "fd5a:5052:3000::ff".parse().unwrap();
        let aaa_dst = "fd5a:5052:0:aaa:0:ff00::1";
        let aaa_dst_addr: IpAddr = aaa_dst.parse().unwrap();

        // Pre-register as the request side would have done.
        asm.actor_mgr.register_aaa(
            aaa_dst_addr,
            requesting_node,
            SystemTime::now() + Duration::from_secs(300),
        );

        let pkt = PacketDesc::new_tcp(src_zpr, aaa_dst, 12345, 80).unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());

        let src = make_node_actor_defexp(src_zpr, "src", "10.0.0.1:1001");
        let (resolved_src, aaa_dst_actor) = resolve_actors_or_deny(&asm, &job, Some(src), None)
            .await
            .ok()
            .expect("expected Ok");

        let expected_src: IpAddr = src_zpr.parse().unwrap();
        assert_eq!(resolved_src.get_zpr_addr(), Some(&expected_src));
        assert_eq!(aaa_dst_actor.get_zpr_addr(), Some(&aaa_dst_addr));
    }

    // --- AAA actor full pipeline tests ---

    // Shared setup for AAA pipeline tests:
    //   node A (fd5a:5052:3000::1) = requesting node and AAA actor docking node
    //   node B (fd5a:5052:3000::2) = auth service docking node
    //   auth adapter (fd5a:5052:3000::30) docked to node B, service "svc:auth"
    //   AAA subnet for node A: fd5a:5052:0:aaa:0:100::/88
    async fn build_aaa_test_asm(with_link: bool) -> Arc<Assembly> {
        let asm = new_assembly_for_tests(None).await;

        let node_a_addr: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let node_b_addr: IpAddr = "fd5a:5052:3000::2".parse().unwrap();

        let node_a = make_node_actor_defexp("fd5a:5052:3000::1", "node-a", "10.0.0.1:1001");
        let node_b = make_node_actor_defexp("fd5a:5052:3000::2", "node-b", "10.0.0.2:1002");
        asm.actor_mgr
            .add_node(&node_a, false, &Default::default())
            .await
            .unwrap();
        asm.actor_mgr
            .add_node(&node_b, false, &Default::default())
            .await
            .unwrap();
        asm.topo_mgr.add_node(node_a_addr).unwrap();
        asm.topo_mgr.add_node(node_b_addr).unwrap();

        if with_link {
            asm.topo_mgr
                .add_link(
                    node_a_addr,
                    node_b_addr,
                    LinkId("link-ab".into()),
                    vec![],
                    1,
                )
                .unwrap();
        }

        let auth_adapter = make_actor_with_services_defexp(
            ROLE_ADAPTER,
            "fd5a:5052:3000::30",
            &["svc:auth"],
            "auth-svc",
        );
        asm.actor_mgr
            .add_adapter_via_node(&auth_adapter, &node_b_addr, &Default::default())
            .await
            .unwrap();

        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_auth_service("svc:auth"))
            .await
            .unwrap();

        Arc::new(asm)
    }

    // A fabricated AAA actor holds nothing from any trusted service and no
    // fetch can reach it: a queryable service the policy declares does not
    // make it unknown, so its request still reaches policy evaluation once
    // the stored end is fresh. Deny(NoMatch), not the refusal's NoReason.
    #[tokio::test]
    async fn process_visa_request_aaa_source_is_not_unknown_to_a_queryable_service() {
        let asm = build_aaa_test_asm(true).await;
        crate::test_helpers::register_ts(&asm, &[]);
        let auth: IpAddr = "fd5a:5052:3000::30".parse().unwrap();
        assert!(crate::test_helpers::refresh_actor(&asm, auth).await);
        let requesting_node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let pkt = PacketDesc::new_tcp(
            "fd5a:5052:0:aaa:0:100::1",
            "fd5a:5052:3000::30",
            12345,
            4000,
        )
        .unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());
        let result = process_visa_request(asm, &job, VISA_LIFETIMES)
            .await
            .unwrap();
        assert!(matches!(result, VisaDecision::Deny(DenyCode::NoMatch)));
    }

    // An AAA source actor passes the docking-node check and reaches policy evaluation.
    // Deny(NoMatch) confirms the actor was resolved and routing succeeded.
    #[tokio::test]
    async fn process_visa_request_aaa_source_reaches_policy_eval() {
        let asm = build_aaa_test_asm(true).await;
        let requesting_node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        // node_id for ::1 = 0x000001; segments[5] = 0x0001<<8 = 0x0100 → subnet fd5a:5052:0:aaa:0:100::/88
        let pkt = PacketDesc::new_tcp(
            "fd5a:5052:0:aaa:0:100::1",
            "fd5a:5052:3000::30",
            12345,
            4000,
        )
        .unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());
        let result = process_visa_request(asm, &job, VISA_LIFETIMES)
            .await
            .unwrap();
        assert!(matches!(result, VisaDecision::Deny(DenyCode::NoMatch)));
    }

    // An AAA source with no route between the docking node and the auth service docking node
    // is denied NoRoute (not SourceNotFound), confirming the docking check passed.
    #[tokio::test]
    async fn process_visa_request_aaa_source_no_route_denied() {
        let asm = build_aaa_test_asm(false).await;
        let requesting_node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let pkt = PacketDesc::new_tcp(
            "fd5a:5052:0:aaa:0:100::1",
            "fd5a:5052:3000::30",
            12345,
            4000,
        )
        .unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());
        let result = process_visa_request(asm, &job, VISA_LIFETIMES)
            .await
            .unwrap();
        assert!(matches!(result, VisaDecision::Deny(DenyCode::NoRoute)));
    }

    /// zl-zipline#255 acceptance: the direct link between the two docks is down, and
    /// the only other way is through C, which policy does not mark transit-capable.
    /// The visa request is denied `NoRoute`; it is not routed through C.
    #[tokio::test]
    async fn process_visa_request_denied_no_route_through_a_non_transit_node() {
        use crate::test_helpers::{build_transit_asm, report_transit_asm_links, transit_policy};
        let (asm, _a, _b, _c) = build_transit_asm().await;
        asm.policy_mgr
            .update_policy_from_container_bytes(transit_policy(&[]))
            .await
            .unwrap();
        asm.topo_mgr
            .apply_transit_nodes(&asm.policy_mgr.get_current_snapshot());
        report_transit_asm_links(&asm, false);

        let requesting_node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let pkt = PacketDesc::new_tcp("fd5a:5052:4000::a", "fd5a:5052:4000::b", 1234, 80).unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());
        let result = process_visa_request(asm, &job, VISA_LIFETIMES)
            .await
            .unwrap();
        assert!(
            matches!(result, VisaDecision::Deny(DenyCode::NoRoute)),
            "expected NoRoute"
        );
    }

    /// The same, with C in `Policy.transitNodes`: the request is routed through C (and
    /// then denied `NoMatch` by the empty communication policy, which shows routing
    /// succeeded).
    #[tokio::test]
    async fn process_visa_request_routes_through_a_transit_node() {
        use crate::test_helpers::{build_transit_asm, report_transit_asm_links, transit_policy};
        use libeval::route::LinkId;
        let (asm, a, b, c) = build_transit_asm().await;
        asm.policy_mgr
            .update_policy_from_container_bytes(transit_policy(&[c]))
            .await
            .unwrap();
        asm.topo_mgr
            .apply_transit_nodes(&asm.policy_mgr.get_current_snapshot());
        report_transit_asm_links(&asm, false);
        assert_eq!(
            asm.topo_mgr.get_best_route(&a, &b).unwrap().links,
            vec![LinkId("ac".into()), LinkId("cb".into())]
        );

        let pkt = PacketDesc::new_tcp("fd5a:5052:4000::a", "fd5a:5052:4000::b", 1234, 80).unwrap();
        let (job, _rx) = VisaRequestJob::new(a, pkt, asm.journal.mark.read());
        let result = process_visa_request(asm, &job, VISA_LIFETIMES)
            .await
            .unwrap();
        assert!(
            matches!(result, VisaDecision::Deny(DenyCode::NoMatch)),
            "expected routing to succeed (NoMatch from the empty policy)"
        );
    }

    // An AAA destination actor with the AAA table pre-populated reaches policy evaluation.
    // Deny(NoMatch) confirms the actor was resolved and routing succeeded.
    #[tokio::test]
    async fn process_visa_request_aaa_dest_reaches_policy_eval() {
        let asm = build_aaa_test_asm(true).await;
        let node_a_addr: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let aaa_addr: IpAddr = "fd5a:5052:0:aaa:0:100::1".parse().unwrap();

        // Pre-register as the request side would have done.
        asm.actor_mgr.register_aaa(
            aaa_addr,
            node_a_addr,
            SystemTime::now() + Duration::from_secs(300),
        );

        let requesting_node = node_a_addr;
        let pkt = PacketDesc::new_tcp(
            "fd5a:5052:3000::30",
            "fd5a:5052:0:aaa:0:100::1",
            4000,
            12345,
        )
        .unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());
        let result = process_visa_request(asm, &job, VISA_LIFETIMES)
            .await
            .unwrap();
        assert!(matches!(result, VisaDecision::Deny(DenyCode::NoMatch)));
    }

    // Multi-node test: node A is the AAA docking node, node B hosts the auth service.
    // A forward request (requesting_node=A) registers the AAA address.
    // A return visa (requesting_node=B) must resolve the AAA dest to node A via the table.
    #[tokio::test]
    async fn process_visa_request_aaa_dest_multi_node_resolves_to_correct_docking_node() {
        let asm = build_aaa_test_asm(true).await;

        let node_a_addr: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let node_b_addr: IpAddr = "fd5a:5052:3000::2".parse().unwrap();
        let aaa_addr: IpAddr = "fd5a:5052:0:aaa:0:100::1".parse().unwrap();

        // Step 1: forward request from node A registers the AAA address in the table.
        let fwd_pkt = PacketDesc::new_tcp(
            "fd5a:5052:0:aaa:0:100::1",
            "fd5a:5052:3000::30",
            12345,
            4000,
        )
        .unwrap();
        let (fwd_job, _rx) = VisaRequestJob::new(node_a_addr, fwd_pkt, asm.journal.mark.read());
        let _ = process_visa_request(asm.clone(), &fwd_job, VISA_LIFETIMES)
            .await
            .unwrap();

        // Confirm the AAA table now maps the address to node A.
        assert_eq!(
            asm.actor_mgr.get_docking_node_for_aaa(&aaa_addr),
            Some(node_a_addr),
            "aaa_table must map aaa_addr to node A after forward request"
        );

        // Step 2: return visa arrives via node B (the auth service's node).
        // Without the fix, requesting_node=B would cause the subnet check to fail.
        // With the fix, the table lookup finds node A as the correct docking node.
        let ret_pkt = PacketDesc::new_tcp(
            "fd5a:5052:3000::30",
            "fd5a:5052:0:aaa:0:100::1",
            4000,
            12345,
        )
        .unwrap();
        let (ret_job, _rx) = VisaRequestJob::new(node_b_addr, ret_pkt, asm.journal.mark.read());
        let result = process_visa_request(asm, &ret_job, VISA_LIFETIMES)
            .await
            .unwrap();

        // Deny(NoMatch) means routing resolved correctly; the request reached policy eval.
        // Deny(DestNotFound) would mean the table lookup failed (the old bug).
        assert!(
            matches!(result, VisaDecision::Deny(DenyCode::NoMatch)),
            "expected NoMatch (policy eval reached)"
        );
    }

    // --- requesting-node binding tests (zipline#183) ---

    // Shared setup for the binding tests:
    //   node N1 (fd5a:5052:3000::1) docks client adapter A (fd5a:5052:4000::a)
    //   node N2 (fd5a:5052:3000::2) docks provider adapter B (fd5a:5052:4000::b, svc:web)
    //   node N3 (fd5a:5052:3000::3) docks neither actor (the off-path requester)
    //   links N1<->N2 (the flow's route) and N1<->N3, N2<->N3 (N3 is connected,
    //   just not docking either endpoint)
    //   policy: unconditional ALLOW for svc:web on TCP 8080
    pub(super) async fn build_binding_test_asm() -> Arc<Assembly> {
        build_binding_test_asm_in("fd5a:5052:3000", "fd5a:5052:4000").await
    }

    /// As [build_binding_test_asm], with the node and adapter subnets supplied.
    /// The race-gate test needs addresses no other concurrently-running test
    /// requests from: the gate is keyed by requesting-node address, and the AAA
    /// tests above also request from `fd5a:5052:3000::*`.
    async fn build_binding_test_asm_in(node_net: &str, adapter_net: &str) -> Arc<Assembly> {
        let asm = new_assembly_for_tests(None).await;

        let n1: IpAddr = format!("{node_net}::1").parse().unwrap();
        let n2: IpAddr = format!("{node_net}::2").parse().unwrap();
        let n3: IpAddr = format!("{node_net}::3").parse().unwrap();

        for (addr, cn, sub) in [
            (format!("{node_net}::1"), "node-1", "10.0.0.1:1001"),
            (format!("{node_net}::2"), "node-2", "10.0.0.2:1002"),
            (format!("{node_net}::3"), "node-3", "10.0.0.3:1003"),
        ] {
            asm.actor_mgr
                .add_node(
                    &make_node_actor_defexp(&addr, cn, sub),
                    false,
                    &Default::default(),
                )
                .await
                .unwrap();
        }
        asm.topo_mgr.add_node(n1).unwrap();
        asm.topo_mgr.add_node(n2).unwrap();
        asm.topo_mgr.add_node(n3).unwrap();
        asm.topo_mgr
            .add_link(n1, n2, LinkId("link-12".into()), vec![], 1)
            .unwrap();
        asm.topo_mgr
            .add_link(n1, n3, LinkId("link-13".into()), vec![], 1)
            .unwrap();
        asm.topo_mgr
            .add_link(n2, n3, LinkId("link-23".into()), vec![], 1)
            .unwrap();

        // Client adapter A docked at N1; provider adapter B (svc:web) docked at N2.
        asm.actor_mgr
            .add_adapter_via_node(
                &make_adapter_actor_defexp(&format!("{adapter_net}::a"), "client-a"),
                &n1,
                &Default::default(),
            )
            .await
            .unwrap();
        asm.actor_mgr
            .add_adapter_via_node(
                &make_actor_with_services_defexp(
                    ROLE_ADAPTER,
                    &format!("{adapter_net}::b"),
                    &["svc:web"],
                    "web-svc",
                ),
                &n2,
                &Default::default(),
            )
            .await
            .unwrap();

        // Unconditional ALLOW for svc:web on TCP 8080: A -> B dport 8080 is allowed
        // by policy, any other dport has no match.
        asm.policy_mgr
            .update_policy_from_container_bytes(
                crate::test_helpers::make_allow_policy_for_tcp_service("svc:web", 8080),
            )
            .await
            .unwrap();

        Arc::new(asm)
    }

    /// A -> B on the allowed port (8080), i.e. a flow policy WOULD allow.
    fn binding_allowed_pkt() -> PacketDesc {
        PacketDesc::new_tcp("fd5a:5052:4000::a", "fd5a:5052:4000::b", 12345, 8080).unwrap()
    }

    /// A -> B on a port no com policy covers, i.e. a flow policy denies (NoMatch).
    fn binding_unmatched_pkt() -> PacketDesc {
        PacketDesc::new_tcp("fd5a:5052:4000::a", "fd5a:5052:4000::b", 12345, 9999).unwrap()
    }

    /// The contract of [get_actors]: each end is the actor stored at the packet's own address
    /// for it, and `None` if there is none.
    #[tokio::test]
    async fn test_get_actors_contract() {
        let asm = build_binding_test_asm().await;
        let node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let (a, b, none) = (
            "fd5a:5052:4000::a",
            "fd5a:5052:4000::b",
            "fd5a:5052:4000::c",
        );
        for (src, dst) in [(a, b), (b, a), (a, none), (none, b)] {
            let packet = PacketDesc::new_tcp(src, dst, 12345, 8080).unwrap();
            let (job, _rx) = VisaRequestJob::new(node, packet, asm.journal.mark.read());
            let (source, dest) = get_actors(&asm, &job).await.unwrap();
            for (addr, actor) in [(src, source), (dst, dest)] {
                let expected = (addr != none).then(|| addr.parse::<IpAddr>().unwrap());
                assert_eq!(actor.and_then(|a| a.get_zpr_addr().copied()), expected);
            }
        }
    }

    /// Flatten a request's outcome for comparison: deny code, allow marker, or error
    /// marker. The oracle test compares these byte-for-byte between the allowed and
    /// denied flows, so an internal error must NOT collapse into a deny.
    async fn binding_request_outcome(
        asm: Arc<Assembly>,
        requester: &str,
        pkt: PacketDesc,
    ) -> String {
        let requesting_node: IpAddr = requester.parse().unwrap();
        let (job, _rx) = VisaRequestJob::new(requesting_node, pkt, asm.journal.mark.read());
        match process_visa_request(asm, &job, VISA_LIFETIMES).await {
            Ok(VisaDecision::Deny(code)) => format!("Deny({code:?})"),
            Ok(VisaDecision::Allow(..)) => "Allow".to_string(),
            Err(e) => format!("Err({e:?})"),
        }
    }

    // zipline#183: a request from a node that docks neither actor must be refused with
    // a plain Deny(NoMatch) before policy runs, creating no visa and pushing nothing
    // to other nodes -- even when policy would allow the flow.
    #[tokio::test]
    async fn visa_request_from_node_docking_neither_actor_is_denied() {
        let asm = build_binding_test_asm().await;

        let outcome =
            binding_request_outcome(asm.clone(), "fd5a:5052:3000::3", binding_allowed_pkt()).await;
        assert_eq!(
            outcome, "Deny(NoMatch)",
            "off-path requester must get a plain policy-shaped deny, not {outcome}"
        );

        // Nothing may be created or distributed for the refused request.
        assert!(
            asm.visa_mgr.list_all_visa_ids().await.unwrap().is_empty(),
            "no visa may be stored for an off-path request"
        );
        for node in ["fd5a:5052:3000::1", "fd5a:5052:3000::2"] {
            let node_addr: IpAddr = node.parse().unwrap();
            assert!(
                asm.visa_mgr
                    .get_pending_visa_ids_for_node(&node_addr)
                    .await
                    .unwrap()
                    .is_empty(),
                "nothing may be queued for {node} by an off-path request"
            );
        }
    }

    // zipline#183 (the policy oracle): for an off-path requester, the response to a
    // policy-allowed flow must be byte-for-byte the same as to a policy-denied flow.
    // Before the fix the allowed case surfaced as an internal error ("allowed" leaks
    // through the error) while the denied case was Deny(NoMatch).
    #[tokio::test]
    async fn off_path_deny_is_indistinguishable_from_policy_no_match() {
        let asm = build_binding_test_asm().await;

        let allowed_flow_outcome =
            binding_request_outcome(asm.clone(), "fd5a:5052:3000::3", binding_allowed_pkt()).await;
        let denied_flow_outcome =
            binding_request_outcome(asm.clone(), "fd5a:5052:3000::3", binding_unmatched_pkt())
                .await;

        assert_eq!(
            allowed_flow_outcome, denied_flow_outcome,
            "an off-path requester must not be able to distinguish an allowed flow \
             from a denied one"
        );
    }

    // zipline#183 regression: a request from the SOURCE actor's docking node (N1)
    // still succeeds end-to-end for an allowed flow.
    #[tokio::test]
    async fn visa_request_from_source_docking_node_still_allowed() {
        let asm = build_binding_test_asm().await;
        let outcome =
            binding_request_outcome(asm, "fd5a:5052:3000::1", binding_allowed_pkt()).await;
        assert_eq!(
            outcome, "Allow",
            "the source's docking node must still get its visa, got {outcome}"
        );
    }

    // zipline#183 regression: a request from the DESTINATION actor's docking node
    // (N2) -- the reverse-direction / return-visa case -- still succeeds.
    #[tokio::test]
    async fn visa_request_from_dest_docking_node_still_allowed() {
        let asm = build_binding_test_asm().await;
        let outcome =
            binding_request_outcome(asm, "fd5a:5052:3000::2", binding_allowed_pkt()).await;
        assert_eq!(
            outcome, "Allow",
            "the destination's docking node must still get its visa, got {outcome}"
        );
    }

    /// A visa is capped at the validity its decision read: the client was
    /// known for two minutes when its request was judged, and a refresh
    /// that lands before the visa is issued, holding for an hour, does not
    /// lengthen it.
    #[tokio::test]
    async fn test_a_visa_is_capped_at_the_validity_its_decision_read() {
        // Subnets unique to this test: the race gate is keyed by requesting-node
        // address.
        let asm = build_binding_test_asm_in("fd5a:5052:3e44", "fd5a:5052:4e44").await;
        crate::test_helpers::register_ts(&asm, &[]);
        let n1: IpAddr = "fd5a:5052:3e44::1".parse().unwrap();
        let ends: [IpAddr; 2] = [
            "fd5a:5052:4e44::a".parse().unwrap(),
            "fd5a:5052:4e44::b".parse().unwrap(),
        ];
        let known_for = Duration::from_secs(120);
        let stamp = |valid_until: SystemTime| {
            for end in ends {
                let enrichment = crate::freshness::Enrichment {
                    valid_until: Some(valid_until),
                    ..crate::test_helpers::enrichment_of(&asm, &end, asm.journal.applied())
                };
                asm.freshness.accept(end, &enrichment);
            }
        };
        let asked = SystemTime::now();
        stamp(asked + known_for);
        let pkt =
            PacketDesc::new_tcp("fd5a:5052:4e44::a", "fd5a:5052:4e44::b", 12345, 8080).unwrap();
        let (parked, resume) = race_gate::arm(n1, race_gate::Point::AfterRefresh);
        let asm_task = asm.clone();
        let request = tokio::spawn(async move {
            let (job, _rx) = VisaRequestJob::new(n1, pkt, asm_task.journal.mark.read());
            process_visa_request(asm_task, &job, VISA_LIFETIMES).await
        });
        parked.notified().await;
        stamp(SystemTime::now() + Duration::from_secs(3600));
        resume.notify_one();
        let decided = request.await.unwrap();
        race_gate::disarm(&n1);
        let Ok(VisaDecision::Allow(visa, _)) = decided else {
            panic!("the visa is granted");
        };
        assert!(
            visa.expires <= asked + known_for + Duration::from_secs(1),
            "the visa outlives the validity its decision read: {:?}",
            visa.expires.duration_since(asked)
        );
    }

    // zipline#183 review (Codex P1, PR #52): the requester-binding check must hold
    // against the docking state policy evaluation resolves, not a snapshot taken
    // before the attribute-refresh awaits. Here the source adapter A undocks from
    // the requesting node N1 and re-docks at N3 while the request is parked at the
    // refresh seam: by evaluation time N1 docks neither actor, so the request must
    // get the same plain Deny(NoMatch) as any other off-path request, and nothing
    // may be created or distributed. Before the fix the stale pre-refresh snapshot
    // authorizes N1, policy allows A(N3)->B(N2), and a visa is stored and pushed.
    #[tokio::test]
    async fn visa_request_is_denied_when_requester_undocks_during_refresh() {
        // Subnets unique to this test: the race gate is keyed by requesting-node
        // address and other tests also request from fd5a:5052:3000::*.
        let asm = build_binding_test_asm_in("fd5a:5052:3100", "fd5a:5052:4100").await;

        let n1: IpAddr = "fd5a:5052:3100::1".parse().unwrap();
        let n3: IpAddr = "fd5a:5052:3100::3".parse().unwrap();
        let a_addr: IpAddr = "fd5a:5052:4100::a".parse().unwrap();
        let pkt =
            PacketDesc::new_tcp("fd5a:5052:4100::a", "fd5a:5052:4100::b", 12345, 8080).unwrap();

        let (parked, resume) = race_gate::arm(n1, race_gate::Point::AfterRefresh);

        // Request from N1, which docks source A at submission time, for a
        // policy-allowed flow.
        let asm_task = asm.clone();
        let request = tokio::spawn(async move {
            let (job, _rx) = VisaRequestJob::new(n1, pkt, asm_task.journal.mark.read());
            process_visa_request(asm_task, &job, VISA_LIFETIMES).await
        });

        // Wait for the request to pass the early binding check and park at the
        // refresh seam, then move A: disconnect from N1, reconnect through N3.
        parked.notified().await;
        let actor_a = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&a_addr)
            .await
            .unwrap()
            .expect("adapter A must exist");
        asm.actor_mgr
            .remove_actor_by_zpr_addr(&a_addr)
            .await
            .unwrap();
        asm.actor_mgr
            .add_adapter_via_node(&actor_a, &n3, &Default::default())
            .await
            .unwrap();
        resume.notify_one();

        let outcome = match request.await.unwrap() {
            Ok(VisaDecision::Deny(code)) => format!("Deny({code:?})"),
            Ok(VisaDecision::Allow(..)) => "Allow".to_string(),
            Err(e) => format!("Err({e:?})"),
        };
        race_gate::disarm(&n1);

        assert_eq!(
            outcome, "Deny(NoMatch)",
            "a requester that undocked mid-request must get the plain off-path deny, \
             got {outcome}"
        );
        assert!(
            asm.visa_mgr.list_all_visa_ids().await.unwrap().is_empty(),
            "no visa may be stored when the requester undocked mid-request"
        );
        for node in ["fd5a:5052:3100::2", "fd5a:5052:3100::3"] {
            let node_addr: IpAddr = node.parse().unwrap();
            assert!(
                asm.visa_mgr
                    .get_pending_visa_ids_for_node(&node_addr)
                    .await
                    .unwrap()
                    .is_empty(),
                "nothing may be queued for {node} by a request whose requester undocked"
            );
        }
    }

    // zl-zipline#275 end to end: the client's com-policy condition attribute comes
    // from a trusted service whose answer has 20 s left, under MIN_VISA_LIFETIME
    // (30 s). It is due for a refresh ahead of expiry (accepted with less than the
    // refresh-ahead window to live, from half of it), so the actor is refreshed (here
    // as the refresher would) and the next request is allowed with a visa that
    // outlives MIN_VISA_LIFETIME, instead of being capped at 20 s by the stale copy.
    #[tokio::test]
    async fn visa_request_after_a_refresh_ahead_of_expiry_outlives_the_minimum() {
        use crate::test_helpers::{
            TS_KEY, TS_SOURCE, make_trusted_services_policy_allowing, register_ts, ts_source_spec,
        };
        const CLIENT_A: &str = "fd5a:5052:4000::a";

        let asm = build_binding_test_asm().await;
        asm.policy_mgr
            .update_policy_from_container_bytes(make_trusted_services_policy_allowing(
                &[ts_source_spec()],
                &[("svc:web", 8080)],
                Some((TS_KEY, "engineering")),
            ))
            .await
            .unwrap();
        register_ts(&asm, &[(TS_KEY, "engineering")]);
        // The client holds a fetch, so only the TTL can make the source due
        // for a refresh: what it holds now has 20 s left.
        let client: IpAddr = CLIENT_A.parse().unwrap();
        assert!(crate::test_helpers::refresh_actor(&asm, client).await);
        let held = asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&client)
            .unwrap();
        let short = crate::journal::refresh::refresh_for_tests(
            &asm,
            client,
            crate::connection_control::actor_session(&held),
            asm.journal.applied(),
            vec![
                libeval::attribute::AttributeSource::new(TS_SOURCE)
                    .builder(TS_KEY)
                    .expires(SystemTime::now() + Duration::from_secs(20))
                    .value("engineering"),
            ],
        );
        assert_eq!(
            crate::journal::refresh(&asm, short, crate::journal::Requester::Service("test"))
                .await
                .unwrap(),
            crate::journal::Outcome::Applied
        );
        let stored = asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&client)
            .unwrap();
        assert!(
            crate::attr_refresh::due(&asm, &stored, SystemTime::now() + Duration::from_secs(11)),
            "the attribute is due ahead of its expiry"
        );
        assert!(crate::test_helpers::refresh_actor(&asm, client).await);
        // The provider's attributes from the service are known too: unknown
        // means no, whatever it holds.
        let provider: IpAddr = "fd5a:5052:4000::b".parse().unwrap();
        assert!(crate::test_helpers::refresh_actor(&asm, provider).await);

        let requesting_node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let (job, _rx) = VisaRequestJob::new(
            requesting_node,
            binding_allowed_pkt(),
            asm.journal.mark.read(),
        );
        let floor = SystemTime::now() + config::MIN_VISA_LIFETIME;
        match process_visa_request(asm, &job, VISA_LIFETIMES).await {
            Ok(VisaDecision::Allow(visa, _)) => assert!(
                visa.expires > floor,
                "the visa must outlive MIN_VISA_LIFETIME, expires {:?}",
                visa.expires
            ),
            Ok(VisaDecision::Deny(code)) => panic!("expected Allow, got Deny({code:?})"),
            Err(e) => panic!("expected Allow, got Err({e:?})"),
        }
    }

    /// Attributes from a trusted service the published policy no longer
    /// declares vouch for nothing: after an install drops the service, a visa
    /// request that only its attribute could grant is refused, though the
    /// actor still holds that attribute, unexpired.
    #[tokio::test]
    async fn visa_request_on_an_attribute_from_a_dropped_service_is_refused() {
        use crate::test_helpers::{
            TS_KEY, make_trusted_services_policy_allowing, register_ts, seed_source_attr_expiring,
            ts_source_spec,
        };
        const CLIENT_A: &str = "fd5a:5052:4000::a";
        let policy = |specs: &[crate::test_helpers::TrustedServiceSpec]| {
            make_trusted_services_policy_allowing(
                specs,
                &[("svc:web", 8080)],
                Some((TS_KEY, "engineering")),
            )
        };

        let asm = build_binding_test_asm().await;
        asm.policy_mgr
            .update_policy_from_container_bytes(policy(&[ts_source_spec()]))
            .await
            .unwrap();
        register_ts(&asm, &[(TS_KEY, "engineering")]);
        seed_source_attr_expiring(
            &asm,
            CLIENT_A,
            TS_KEY,
            "engineering",
            SystemTime::now() + Duration::from_secs(600),
        )
        .await;
        asm.policy_mgr
            .update_policy_from_container_bytes(policy(&[]))
            .await
            .unwrap();

        let requesting_node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let (job, _rx) = VisaRequestJob::new(
            requesting_node,
            binding_allowed_pkt(),
            asm.journal.mark.read(),
        );
        match process_visa_request(asm.clone(), &job, VISA_LIFETIMES).await {
            Ok(VisaDecision::Deny(_)) => {}
            Ok(VisaDecision::Allow(..)) => panic!("expected Deny, got Allow"),
            Err(e) => panic!("expected Deny, got Err({e:?})"),
        }
        let client = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&CLIENT_A.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(
            client.get_attribute(TS_KEY).is_some(),
            "the actor still holds the attribute"
        );
    }
}

/// Concrete answers of [compute_expiration]. The verifier derives each one from the contract alone, and `cargo test`
/// checks the real code gives it.
#[cfg(test)]
pub(crate) mod expiry_spots {
    use super::*;
    use vstd::pervasive::runtime_assert;

    verus! {

    // TRUSTED: test fixture; `secs` seconds after the epoch.
    #[verifier::external_body]
    pub(crate) fn at(secs: u32) -> (time: SystemTime)
        ensures instant(time) == secs * 1_000_000_000,
    {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs.into())
    }

    // TRUSTED: test fixture; a span of `secs` seconds.
    #[verifier::external_body]
    fn span(secs: u32) -> (span: Duration)
        ensures nanos(span) == secs * 1_000_000_000,
    {
        Duration::from_secs(secs.into())
    }

    // TRUSTED: test fixture; an actor that holds just the attribute `key`, until `expires`, and has no identity.
    #[verifier::external_body]
    pub(crate) fn holding(key: &str, expires: SystemTime, known_until: Option<SystemTime>) -> (judged: Judged)
        ensures
            attrs(judged.actor).dom() == set![key@],
            attr_expires(attrs(judged.actor)[key@]) == instant(expires),
            identity_keys(judged.actor).len() == 0,
            judged.known_until == known_until,
    {
        let mut actor = Actor::new();
        actor.add_attribute(Attribute::builder(key).expires(expires).value("x")).unwrap();
        Judged { actor, known_until }
    }

    // TRUSTED: test fixture; a policy with one rule, which asks the client for the attribute `role`.
    #[verifier::external_body]
    fn role_policy() -> (policy: Policy)
        ensures
            policy_rules(policy).len() == 1,
            cond_keys(policy_rules(policy)[0].client_conds@) == seq!["role"@],
            policy_rules(policy)[0].service_conds@.len() == 0,
    {
        crate::test_helpers::make_policy_with_com_conditions(&["role"], &[])
    }

    /// True if `a` and `b` are the same time.
    fn same(a: SystemTime, b: SystemTime) -> (same: bool)
        ensures same == (instant(a) == instant(b)),
    {
        !(a < b) && !(b < a)
    }

    /// The actor holds the attribute `key`, which expires at `time`.
    spec fn ends_at(judged: Judged, key: Seq<char>, time: int) -> bool {
        attrs(judged.actor).contains_key(key) && attr_expires(attrs(judged.actor)[key]) == time
    }

    /// [is_limit], for a visa that may last until second 3000, for the rule of [role_policy] and actors without identity attributes, key by key.
    spec fn is_example_limit(time: int, src: Judged, dst: Judged, dir: Direction) -> bool {
        let (client, server) = if dir is Forward { (src, dst) } else { (dst, src) };
        ||| time == 3000 * 1_000_000_000
        ||| ends_at(client, "role"@, time)
        ||| ends_at(server, key::SERVICES@, time)
        ||| ends_at(src, key::DEVICE_AUTHORITY@, time) || ends_at(src, key::USER_AUTHORITY@, time)
        ||| ends_at(dst, key::DEVICE_AUTHORITY@, time) || ends_at(dst, key::USER_AUTHORITY@, time)
        ||| (src.known_until matches Some(until) && time == instant(until))
        ||| (dst.known_until matches Some(until) && time == instant(until))
    }

    /// Listing the keys one by one changes nothing.
    proof fn lemma_example_limit(time: int, src: Judged, dst: Judged, rule: libeval::compolicy::CPolicy, dir: Direction)
        requires
            cond_keys(rule.client_conds@) == seq!["role"@],
            rule.service_conds@.len() == 0,
            identity_keys(src.actor).len() == 0,
            identity_keys(dst.actor).len() == 0,
        ensures is_limit(time, 3_000_000_000_000, src, dst, rule, dir) == is_example_limit(time, src, dst, dir),
    {
        assert(service_limit_keys(rule) =~= seq![key::SERVICES@]);
        let authorities = seq![key::DEVICE_AUTHORITY@, key::USER_AUTHORITY@];
        assert(authentication_keys(src.actor) =~= authorities);
        assert(authentication_keys(dst.actor) =~= authorities);
        assert(authorities[0] == key::DEVICE_AUTHORITY@ && authorities[1] == key::USER_AUTHORITY@);
        assert(seq!["role"@][0] == "role"@);
        assert(seq![key::SERVICES@][0] == key::SERVICES@);
    }

    /// When a visa granted at second 1000 for at most 2000 seconds, on the one rule of [role_policy], expires.
    fn expiry(src: &Judged, dst: &Judged, direction: Direction) -> (expiry: SystemTime)
        requires identity_keys(src.actor).len() == 0, identity_keys(dst.actor).len() == 0,
        ensures
            is_example_limit(instant(expiry), *src, *dst, direction),
            forall|time: int| #[trigger] is_example_limit(time, *src, *dst, direction) ==> instant(expiry) <= time,
    {
        let hit = Hit { match_idx: 0, direction, signal: None, route_predicate: None, route: None };
        let policy = role_policy();
        match compute_expiration(src, dst, &policy, &hit, at(1000), span(2000)) {
            Ok((expiry, _)) => {
                proof {
                    let rule = policy_rules(policy)[0];
                    assert forall|time: int| #[trigger] is_example_limit(time, *src, *dst, direction)
                        == is_limit(time, 3_000_000_000_000, *src, *dst, rule, direction) by {
                        lemma_example_limit(time, *src, *dst, rule, direction);
                    }
                }
                expiry
            },
            Err(_) => {
                runtime_assert(false);
                at(0)
            },
        }
    }

    /// The end of a visa that nothing limits but its longest lifetime.
    const LONGEST: u32 = 3000;

    /// The keys the examples use are all different.
    proof fn lemma_keys_differ()
        ensures
            "role"@ != key::SERVICES@, "role"@ != key::DEVICE_AUTHORITY@, "role"@ != key::USER_AUTHORITY@,
            "other"@ != "role"@, "other"@ != key::SERVICES@, "other"@ != key::DEVICE_AUTHORITY@,
            "other"@ != key::USER_AUTHORITY@, key::SERVICES@ != key::DEVICE_AUTHORITY@,
            key::SERVICES@ != key::USER_AUTHORITY@, key::SERVICES@ != "role"@,
            key::DEVICE_AUTHORITY@ != "role"@, key::DEVICE_AUTHORITY@ != key::SERVICES@,
            key::DEVICE_AUTHORITY@ != key::USER_AUTHORITY@,
    {
        reveal_strlit("role");
        reveal_strlit("other");
        reveal_strlit("zpr.services");
        reveal_strlit("device.zpr.authority");
        reveal_strlit("user.zpr.authority");
    }

    /// pdd_spot: a visa ends with the attribute its rule asks of the client.
    #[test]
    fn spot_ends_with_client_attribute() {
        proof { lemma_keys_differ(); }
        let src = holding("role", at(1500), None);
        let dst = holding("other", at(1200), None);
        let ends = expiry(&src, &dst, Direction::Forward);
        proof { assert(is_example_limit(1500 * 1_000_000_000int, src, dst, Direction::Forward)); }
        runtime_assert(same(ends, at(1500)));
    }

    /// pdd_refute: a visa does not outlive the attribute its rule asks of the client.
    #[cfg(pdd_refute = "outlives_client_attribute")]
    #[test]
    fn refute_outlives_client_attribute() {
        proof { lemma_keys_differ(); }
        let src = holding("role", at(1500), None);
        let dst = holding("other", at(1200), None);
        let ends = expiry(&src, &dst, Direction::Forward);
        runtime_assert(same(ends, at(LONGEST))); // must fail: outlives_client_attribute
    }

    /// pdd_spot: for a reply the client is the destination: a visa ends with the destination's attribute.
    #[test]
    fn spot_reply_ends_with_client_attribute() {
        proof { lemma_keys_differ(); }
        let src = holding("role", at(1200), None);
        let dst = holding("role", at(1500), None);
        let ends = expiry(&src, &dst, Direction::Reverse);
        proof { assert(is_example_limit(1500 * 1_000_000_000int, src, dst, Direction::Reverse)); }
        runtime_assert(same(ends, at(1500)));
    }

    /// pdd_refute: a reply's visa does not take the sender for the client.
    #[cfg(pdd_refute = "reply_reads_the_sender")]
    #[test]
    fn refute_reply_reads_the_sender() {
        proof { lemma_keys_differ(); }
        let src = holding("role", at(1200), None);
        let dst = holding("role", at(1500), None);
        let ends = expiry(&src, &dst, Direction::Reverse);
        runtime_assert(same(ends, at(1200))); // must fail: reply_reads_the_sender
    }

    /// pdd_spot: a visa ends with the server's list of services.
    #[test]
    fn spot_ends_with_services() {
        proof { lemma_keys_differ(); }
        let src = holding("other", at(1200), None);
        let dst = holding(key::SERVICES, at(1500), None);
        let ends = expiry(&src, &dst, Direction::Forward);
        proof { assert(is_example_limit(1500 * 1_000_000_000int, src, dst, Direction::Forward)); }
        runtime_assert(same(ends, at(1500)));
    }

    /// pdd_spot: a visa ends with the authentication of the source's device.
    #[test]
    fn spot_ends_with_device_authority() {
        proof { lemma_keys_differ(); }
        let src = holding(key::DEVICE_AUTHORITY, at(1500), None);
        let dst = holding("other", at(1200), None);
        let ends = expiry(&src, &dst, Direction::Forward);
        proof { assert(is_example_limit(1500 * 1_000_000_000int, src, dst, Direction::Forward)); }
        runtime_assert(same(ends, at(1500)));
    }

    /// pdd_spot: a visa ends with the authentication of the destination's user, whichever way the rule matched.
    #[test]
    fn spot_ends_with_user_authority() {
        proof { lemma_keys_differ(); }
        let src = holding("other", at(1200), None);
        let dst = holding(key::USER_AUTHORITY, at(1500), None);
        let ends = expiry(&src, &dst, Direction::Reverse);
        proof { assert(is_example_limit(1500 * 1_000_000_000int, src, dst, Direction::Reverse)); }
        runtime_assert(same(ends, at(1500)));
    }

    /// pdd_refute: a visa does not outlive the authentication of its destination.
    #[cfg(pdd_refute = "outlives_authentication")]
    #[test]
    fn refute_outlives_authentication() {
        proof { lemma_keys_differ(); }
        let src = holding("other", at(1200), None);
        let dst = holding(key::USER_AUTHORITY, at(1500), None);
        let ends = expiry(&src, &dst, Direction::Forward);
        runtime_assert(same(ends, at(LONGEST))); // must fail: outlives_authentication
    }

    /// pdd_spot: a visa ends when an actor's attributes are no longer known, though its rule asks for none that expires.
    #[test]
    fn spot_ends_when_unknown() {
        proof { lemma_keys_differ(); }
        let src = holding("other", at(1200), None);
        let dst = holding("other", at(1200), Some(at(1500)));
        let ends = expiry(&src, &dst, Direction::Forward);
        proof { assert(is_example_limit(1500 * 1_000_000_000int, src, dst, Direction::Forward)); }
        runtime_assert(same(ends, at(1500)));
    }

    /// pdd_refute: a visa does not outlive what is known about its source.
    #[cfg(pdd_refute = "outlives_what_is_known")]
    #[test]
    fn refute_outlives_what_is_known() {
        proof { lemma_keys_differ(); }
        let src = holding("other", at(1200), Some(at(1500)));
        let dst = holding("other", at(1200), None);
        let ends = expiry(&src, &dst, Direction::Forward);
        runtime_assert(same(ends, at(LONGEST))); // must fail: outlives_what_is_known
    }

    /// pdd_spot: a visa lives as long as the maximum lifetime at most. An attribute that no rule asks for does not shorten it.
    #[test]
    fn spot_lives_max_lifetime_at_most() {
        proof { lemma_keys_differ(); }
        let src = holding("role", at(200000), None);
        let dst = holding("other", at(1200), None);
        let ends = expiry(&src, &dst, Direction::Forward);
        proof { assert(is_example_limit(3000 * 1_000_000_000int, src, dst, Direction::Forward)); }
        runtime_assert(same(ends, at(LONGEST)));
    }

    /// pdd_refute: an attribute that no rule asks for does not shorten a visa.
    #[cfg(pdd_refute = "unasked_attribute_shortens")]
    #[test]
    fn refute_unasked_attribute_shortens() {
        proof { lemma_keys_differ(); }
        let src = holding("role", at(200000), None);
        let dst = holding("other", at(1200), None);
        let ends = expiry(&src, &dst, Direction::Forward);
        runtime_assert(same(ends, at(1200))); // must fail: unasked_attribute_shortens
    }

    } // verus!
}

/// Concrete answers of the request path. The verifier derives each one from the contracts alone, and `cargo test` checks
/// the real code gives it: the verifier can't read `#[tokio::test]`, so the tests at the end run the async ones.
#[cfg(test)]
mod request_spots {
    use super::tests::build_binding_test_asm;
    use super::*;
    use crate::db::VisaMetadata;
    #[cfg(verus_only)]
    use crate::freshness::{Current, State};
    use crate::policy_mgr::PolicySnapshot;
    use crate::test_helpers::make_policy_with_com_conditions;
    #[cfg(verus_only)]
    use crate::visa_mgr::BOOTSTRAP_VISA_ZPL;
    use crate::visa_mgr::{VisaRecheck, visa_verdict};
    use libeval::route::RouteKind;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use vstd::pervasive::runtime_assert;
    use zpr::vsapi_types::{DockPepType, EndpointT};

    /// The node where the client of [build_binding_test_asm] docks.
    const NODE: &str = "fd5a:5052:3000::1";

    /// The node between those of the client and the server.
    fn relay() -> IpAddr {
        "fd5a:5052:3000::3".parse().unwrap()
    }

    verus! {

    // TRUSTED: test fixture; its policy allows only the packets of `opening_to(8080)`, which no contract says.
    #[verifier::external_body]
    async fn service() -> Arc<Assembly> {
        let asm = build_binding_test_asm().await;
        asm.topo_mgr.set_transit_nodes(&[relay()]);
        // For the example where the server is not known, but may be authenticating.
        asm.actor_mgr.register_aaa("fd5a:5052:4000::b".parse().unwrap(), relay(), anon_expiration());
        asm
    }

    // TRUSTED: test fixture; it fills in the fields its contract states. Port `port` of the server, over TCP.
    #[verifier::external_body]
    fn opening_to(asm: &Assembly, port: u16) -> (job: VisaRequestJob)
        ensures
            protocol(job.packet_desc) == libeval::eval::TCP,
            dest_port(job.packet_desc) == port,
            job.packet_desc.comm_flags is BiDirectional,
            opening(job.packet_desc),
    {
        let mut packet = PacketDesc::new_tcp("fd5a:5052:4000::a", "fd5a:5052:4000::b", 12345, port).unwrap();
        packet.opening = true;
        VisaRequestJob::new(NODE.parse().unwrap(), packet, asm.journal.mark.read()).0
    }

    // TRUSTED: test fixture; the actors of `opening_to`, taken as they are.
    #[verifier::external_body]
    async fn ends(asm: &Arc<Assembly>, job: &VisaRequestJob) -> (Judged, Judged) {
        let (source, dest) = get_actors(asm, job).await.unwrap();
        (
            Judged { actor: source.unwrap(), known_until: None },
            Judged { actor: dest.unwrap(), known_until: None },
        )
    }

    // TRUSTED: test fixture; a policy without communication rules.
    #[verifier::external_body]
    fn no_rules() -> (policy: Arc<Policy>)
        ensures policy_rules(*policy).len() == 0,
    {
        Arc::new(Policy::new_empty())
    }

    // TRUSTED: test fixture; a policy with one rule, which has no conditions.
    #[verifier::external_body]
    fn one_rule() -> (policy: Policy)
        ensures policy_rules(policy).len() == 1,
    {
        make_policy_with_com_conditions(&[], &[])
    }

    // TRUSTED: test fixture; from the client's node to the server's, through `relay()`.
    #[verifier::external_body]
    fn some_route() -> Route {
        Route { kind: RouteKind::Multihop, links: vec!["link-13".into(), "link-23".into()], cost: 2 }
    }

    // TRUSTED: test fixture; `hours` hours, of which no contract says how long they are.
    #[verifier::external_body]
    fn hours(hours: u32) -> Duration {
        Duration::from_secs(u64::from(hours) * 3600)
    }

    /// A hit of the first rule.
    fn first_rule(direction: Direction) -> (hits: Vec<Hit>)
        ensures hits@.len() == 1, hits@[0].match_idx == 0, hits@[0].direction == direction, hits@[0].route is None,
    {
        vec![Hit { match_idx: 0, direction, signal: None, route_predicate: None, route: None }]
    }

    /// The visa for a packet that opens a TCP connection lets the client reach the server's port, from any port.
    proof fn lemma_visa_of_opening(visa: Visa, packet: PacketDesc, asked_by: IpAddr, lifetimes: VisaLifetimes)
        requires rightly_issued(visa, packet, asked_by, lifetimes), opening(packet),
        ensures grants_packet(visa, packet, Direction::Forward),
    {
    }

    /// pdd_spot: a visa for a connection to port 8080 is for the client to reach port 8080. Tells if a visa was issued.
    async fn spot_visa_is_for_the_port_asked() -> bool {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        let lifetimes = VisaLifetimes { min: hours(0), max: hours(24) };
        match process_visa_request(asm, &job, lifetimes).await {
            Ok(VisaDecision::Allow(visa, _)) => {
                proof { lemma_visa_of_opening(visa, job.packet_desc, job.requesting_node, lifetimes); }
                match visa.dock_pep {
                    Some(dock) => match dock.pep {
                        DockPepType::TCP(ports) => {
                            runtime_assert(ports.source_port == 0);
                            runtime_assert(ports.dest_port == 8080);
                            runtime_assert(matches!(ports.endpoint, EndpointT::Client));
                            true
                        },
                        _ => { runtime_assert(false); false },
                    },
                    None => false,
                }
            },
            _ => false,
        }
    }

    /// pdd_refute: the visa isn't for every port of the server.
    #[cfg(pdd_refute = "visa_for_every_port")]
    async fn refute_visa_for_every_port() {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        let lifetimes = VisaLifetimes { min: hours(0), max: hours(24) };
        if let Ok(VisaDecision::Allow(visa, _)) = process_visa_request(asm, &job, lifetimes).await {
            proof { lemma_visa_of_opening(visa, job.packet_desc, job.requesting_node, lifetimes); }
            if let Some(dock) = visa.dock_pep {
                if let DockPepType::TCP(ports) = dock.pep {
                    runtime_assert(ports.dest_port == 0); // must fail: visa_for_every_port
                }
            }
        }
    }

    /// pdd_spot: a policy without rules allows nothing.
    async fn spot_no_rule_allows_nothing() {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        let (src, dst) = ends(&asm, &job).await;
        let (from, to) = (*job.packet_desc.source_addr(), *job.packet_desc.dest_addr());
        let policy = no_rules();
        let outcome = evaluate_against_policy(&asm, &src.actor, &dst.actor, &from, &to, &job.packet_desc, &policy);
        runtime_assert(!matches!(outcome, Ok(PolicyOutcome::Allow { .. })));
    }

    /// pdd_refute: the policy of [service], which allows port 8080, doesn't deny it.
    #[cfg(pdd_refute = "allowed_port_is_denied")]
    async fn refute_allowed_port_is_denied() {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        let (src, dst) = ends(&asm, &job).await;
        let (from, to) = (*job.packet_desc.source_addr(), *job.packet_desc.dest_addr());
        let policy = current_policy(&asm);
        let outcome = evaluate_against_policy(&asm, &src.actor, &dst.actor, &from, &to, &job.packet_desc, &policy);
        runtime_assert(!matches!(outcome, Ok(PolicyOutcome::Allow { .. }))); // must fail: allowed_port_is_denied
    }

    /// The code [visa_from_allow] denies with, if it does, when a visa must live `min` hours and lives a day at most.
    async fn denial(min: u32) -> (code: Option<DenyCode>)
        ensures code matches Some(code) ==> code is NoReason,
    {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        let (src, dst) = ends(&asm, &job).await;
        let hits = first_rule(Direction::Forward);
        let lifetimes = VisaLifetimes { min: hours(min), max: hours(24) };
        match visa_from_allow(asm, &job, 0, &hits, &one_rule(), Some(some_route()), &src, &dst, lifetimes).await {
            Ok(VisaDecision::Deny(code)) => Some(code),
            _ => None,
        }
    }

    /// pdd_spot: a visa that can't live long enough is denied without a reason. Tells if it was denied.
    async fn spot_too_short_a_life_is_denied() -> bool {
        match denial(48).await {
            Some(code) => { runtime_assert(matches!(code, DenyCode::NoReason)); true },
            None => false,
        }
    }

    /// pdd_refute: that denial doesn't say that no rule matched.
    #[cfg(pdd_refute = "too_short_says_no_match")]
    async fn refute_too_short_says_no_match() {
        if let Some(code) = denial(48).await {
            runtime_assert(matches!(code, DenyCode::NoMatch)); // must fail: too_short_says_no_match
        }
    }

    /// Create a visa under policy version 3, installed as the 7th, with a path of three nodes, and make the copy of
    /// `relay`, the one in the middle.
    async fn created(relay: IpAddr) -> (result: Option<(VisaWithMetadata, Visa)>)
        ensures result matches Some((made, copy)) ==> {
            &&& made.metadata.policy_version == 3 && made.metadata.created_vinst == 7
            &&& copy.issuer_id == made.visa.issuer_id
            &&& copy.dock_pep == made.visa.dock_pep || copy.dock_pep is None
        },
    {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        let hits = first_rule(Direction::Forward);
        let expires = later(SystemTime::now(), hours(1));
        let start = job.reading.start();
        let (node, packet) = (&job.requesting_node, &job.packet_desc);
        let mgr = visa_mgr(&asm);
        match mgr.create_visa(&asm, node, packet, &hits[0], &some_route(), "", 3, 7, expires, start).await {
            Ok(made) => match mgr.actualize_visa_for_target_node(made.visa.clone(), &relay).await {
                Ok(copy) => Some((made, copy)),
                Err(_) => None,
            },
            Err(_) => None,
        }
    }

    /// pdd_spot: a visa's record keeps the policy's version apart from its installation, and a copy keeps the visa's id.
    /// Tells if a visa was created.
    async fn spot_record_and_copy_match(relay: IpAddr) -> bool {
        match created(relay).await {
            Some((made, copy)) => {
                runtime_assert(made.metadata.policy_version == 3);
                runtime_assert(made.metadata.created_vinst == 7);
                runtime_assert(copy.issuer_id == made.visa.issuer_id);
                true
            },
            None => false,
        }
    }

    /// pdd_refute: the record doesn't swap the two numbers.
    #[cfg(pdd_refute = "record_swaps_versions")]
    async fn refute_record_swaps_versions(relay: IpAddr) {
        if let Some((made, _)) = created(relay).await {
            runtime_assert(made.metadata.created_vinst == 3); // must fail: record_swaps_versions
        }
    }

    /// pdd_spot: a created visa passed every commit check, each spelled out here. Tells if a visa was created.
    async fn spot_created_visa_passed_every_check() -> bool {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        let hits = first_rule(Direction::Forward);
        let expires = later(SystemTime::now(), hours(1));
        let start = job.reading.start();
        let (node, packet, route) = (&job.requesting_node, &job.packet_desc, some_route());
        let mgr = visa_mgr(&asm);
        match mgr.create_visa(&asm, node, packet, &hits[0], &route, "", 3, 7, expires, start).await {
            Ok(_made) => {
                proof {
                    let record = _made.metadata;
                    let (from, to) = (record.five_tuple.source_addr, record.five_tuple.dest_addr);
                    assert(unrevoked(_made.visa.issuer_id));
                    match record.path {
                        Some(path) => {
                            assert(route_up(route_links(route), Some(path@)));
                            assert(path@.len() > 0 && traffic_enters_at(to, path@.last()));
                            assert(none_overlapped(start, seq![from, to, record.requesting_node], path@));
                        },
                        None => {
                            assert(route_up(route_links(route), None));
                            assert(none_overlapped(start, seq![from, to, record.requesting_node], Seq::empty()));
                        },
                    }
                }
                true
            },
            Err(_) => false,
        }
    }

    /// pdd_refute: the commit checks don't refuse every visa.
    #[cfg(pdd_refute = "every_visa_is_refused")]
    async fn refute_every_visa_is_refused(relay: IpAddr) {
        runtime_assert(created(relay).await.is_none()); // must fail: every_visa_is_refused
    }

    /// pdd_spot: a visa is refused if its path doesn't end where its destination docks, or that isn't known.
    async fn spot_path_to_another_node_is_refused(end: Ipv6Addr, dock: Ipv4Addr) {
        let asm = service().await;
        let mgr = visa_mgr(&asm);
        let path = [IpAddr::V6(end)];
        let elsewhere = mgr.revoke_if_route_down(&asm, 1, &[], Some(&path), Some(IpAddr::V4(dock))).await;
        runtime_assert(elsewhere.is_err());
        let nowhere = mgr.revoke_if_route_down(&asm, 1, &[], Some(&path), None).await;
        runtime_assert(nowhere.is_err());
    }

    /// pdd_refute: not every node's copy grants something: one that only forwards grants nothing.
    #[cfg(pdd_refute = "every_copy_grants")]
    async fn refute_every_copy_grants(relay: IpAddr) {
        if let Some((_, copy)) = created(relay).await {
            runtime_assert(copy.dock_pep.is_some()); // must fail: every_copy_grants
        }
    }

    /// pdd_spot: an actor that isn't stored is judged as it is: its attribute keeps its expiry, and nothing ends it sooner.
    async fn spot_unstored_actor_is_left_as_it_is() -> bool {
        let asm = service().await;
        let actor = expiry_spots::holding("role", expiry_spots::at(3000), None).actor;
        match judged_for_visa(&asm, &actor, false) {
            Ok(judged) => {
                runtime_assert(judged.known_until.is_none());
                match judged.actor.get_attribute("role") {
                    Some(role) => {
                        let ends = role.get_expires();
                        runtime_assert(!(ends < expiry_spots::at(3000)));
                        runtime_assert(!(expiry_spots::at(3000) < ends));
                        true
                    },
                    None => { runtime_assert(false); false },
                }
            },
            Err(_) => false,
        }
    }

    /// pdd_refute: an actor that isn't stored doesn't have its attribute marked expired.
    #[cfg(pdd_refute = "unstored_actor_expired")]
    async fn refute_unstored_actor_expired() {
        let asm = service().await;
        let actor = expiry_spots::holding("role", expiry_spots::at(3000), None).actor;
        if let Ok(judged) = judged_for_visa(&asm, &actor, false) {
            if let Some(role) = judged.actor.get_attribute("role") {
                runtime_assert(role.get_expires() < expiry_spots::at(3000)); // must fail: unstored_actor_expired
            }
        }
    }

    /// pdd_spot: an actor passed on for a decision is fresh until the time given, with its stale claims marked expired,
    /// each spelled out here. Tells if the actor was passed on.
    async fn spot_judged_actor_is_fresh() -> bool {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        let (client, _) = ends(&asm, &job).await;
        let actor = client.actor;
        match judged_for_visa(&asm, &actor, true) {
            Ok(judged) => {
                proof {
                    let until = judged.known_until;
                    assert(cached_addr(actor) is Some);
                    let addr = cached_addr(actor)->0;
                    // It is the visa service's own, taken as it is, or fresh when the clock was read.
                    assert(own_address(addr) && until is None || exists|now: int, state: State, needed: Current| {
                        &&& #[trigger] clock_read(now) && #[trigger] freshness_was(state) && #[trigger] needs(actor, needed)
                        // Either nothing is there to ask, or the enrichment held for it is good until then.
                        &&& needed.queryable@.len() == 0 ==> until is None
                        &&& needed.queryable@.len() > 0 ==> state.held().contains_key(addr)
                                && makes_fresh(state.held()[addr], addr, needed, state.recorded(), now)
                                && until == state.held()[addr].valid_until
                    });
                    // It holds what it held, and each attribute is as it was or a stale claim marked expired.
                    assert(identity_keys(judged.actor) == identity_keys(actor));
                    assert(attrs(judged.actor).dom() == attrs(actor).dom());
                    assert forall|key: Seq<char>| #[trigger] attrs(actor).contains_key(key) && !own_address(addr) implies {
                        let (is, was) = (attrs(judged.actor)[key], attrs(actor)[key]);
                        ||| is == was && (login_borne(attr_source(was), false)
                                || exists|state: State| #[trigger] freshness_was(state) && claims_stand(state, addr, attr_source(was)))
                        ||| attr_expires(is) == 0 && attr_source(is) == attr_source(was) && login_borne(attr_source(was), true)
                                && exists|state: State| #[trigger] freshness_was(state) && !claims_stand(state, addr, attr_source(was))
                    } by {}
                }
                true
            },
            Err(_) => false,
        }
    }

    /// pdd_spot: a known actor is the visa service's own, which is known without an end, or it is fresh by what was read,
    /// until that ends. Tells if the actor was known.
    async fn spot_known_actor_is_fresh() -> bool {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        let (client, _) = ends(&asm, &job).await;
        let actor = client.actor;
        let now = SystemTime::now();
        match crate::attr_refresh::known(&asm, &actor, now) {
            Ok(until) => {
                proof {
                    assert(cached_addr(actor) is Some);
                    let addr = cached_addr(actor)->0;
                    assert(own_address(addr) && until is None || exists|state: State, needed: Current| {
                        &&& #[trigger] freshness_was(state) && #[trigger] needs(actor, needed)
                        &&& is_fresh_until(state, addr, needed, instant(now), until)
                    });
                }
                true
            },
            Err(_) => false,
        }
    }

    /// pdd_spot: with neither actor known, the request is denied: no two actors are made up.
    async fn spot_two_unknown_actors_are_denied() {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        runtime_assert(resolve_actors_or_deny(&asm, &job, None, None).await.is_err());
    }

    /// pdd_refute: one unknown actor isn't always denied: it may be authenticating.
    #[cfg(pdd_refute = "one_unknown_is_denied")]
    async fn refute_one_unknown_is_denied() {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        let (src, _) = ends(&asm, &job).await;
        let resolved = resolve_actors_or_deny(&asm, &job, Some(src.actor), None).await;
        runtime_assert(resolved.is_err()); // must fail: one_unknown_is_denied
    }

    // TRUSTED: test fixture; the policy in force.
    #[verifier::external_body]
    fn snapshot(asm: &Assembly) -> PolicySnapshot {
        asm.policy_mgr.get_current_snapshot()
    }

    /// The verdict on a live visa for the packet of `opening_to(8080)`, if no actor is at any address.
    async fn verdict_without_actors() -> (verdict: Result<VisaRecheck, ServiceError>)
        ensures
            verdict != Ok::<_, ServiceError>(VisaRecheck::AllowSameRoute),
    {
        let asm = service().await;
        let job = opening_to(&asm, 8080);
        let metadata = VisaMetadata::new(
            job.requesting_node, 1, 1, "allow".to_string(), Direction::Forward, None, &job.packet_desc,
        );
        proof {
            reveal_strlit("allow");
            reveal_strlit("<bootstrap: policy peering>");
            assert("allow"@.len() != BOOTSTRAP_VISA_ZPL@.len());
        }
        let nobody = |_addr: &IpAddr| -> (actor: Result<Option<Actor>, ServiceError>)
            ensures actor == Ok::<Option<Actor>, ServiceError>(None)
            { Ok(None) };
        visa_verdict(&asm, &metadata, &snapshot(&asm), nobody)
    }

    /// pdd_spot: policy never says that a visa between addresses without actors is still allowed.
    async fn spot_verdict_without_actors() {
        let verdict = verdict_without_actors().await;
        runtime_assert(!matches!(verdict, Ok(VisaRecheck::AllowSameRoute)));
    }

    /// pdd_refute: a visa between addresses without actors isn't kept.
    #[cfg(pdd_refute = "kept_without_actors")]
    async fn refute_kept_without_actors() {
        let verdict = verdict_without_actors().await;
        runtime_assert(matches!(verdict, Ok(VisaRecheck::AllowSameRoute))); // must fail: kept_without_actors
    }

    /// pdd_spot: a hit without a route takes the default route.
    #[test]
    fn spot_default_route_is_taken() {
        let hits = first_rule(Direction::Forward);
        runtime_assert(route_for_allow(&hits, Some(some_route())).is_ok());
    }

    /// pdd_refute: without any route there is an error.
    #[cfg(pdd_refute = "route_from_nowhere")]
    #[test]
    fn refute_route_from_nowhere() {
        let hits = first_rule(Direction::Forward);
        runtime_assert(route_for_allow(&hits, None).is_ok()); // must fail: route_from_nowhere
    }

    } // verus!

    // Each also checks that the example reached its assertions.

    #[tokio::test]
    async fn run_spot_visa_is_for_the_port_asked() {
        assert!(spot_visa_is_for_the_port_asked().await);
    }

    #[tokio::test]
    async fn run_spot_no_rule_allows_nothing() {
        spot_no_rule_allows_nothing().await;
    }

    #[tokio::test]
    async fn run_spot_too_short_a_life_is_denied() {
        assert!(spot_too_short_a_life_is_denied().await);
    }

    #[tokio::test]
    async fn run_spot_record_and_copy_match() {
        assert!(spot_record_and_copy_match(relay()).await);
    }

    #[tokio::test]
    async fn run_spot_created_visa_passed_every_check() {
        assert!(spot_created_visa_passed_every_check().await);
    }

    #[tokio::test]
    async fn run_spot_unstored_actor_is_left_as_it_is() {
        assert!(spot_unstored_actor_is_left_as_it_is().await);
    }

    #[tokio::test]
    async fn run_spot_judged_actor_is_fresh() {
        assert!(spot_judged_actor_is_fresh().await);
    }

    #[tokio::test]
    async fn run_spot_known_actor_is_fresh() {
        assert!(spot_known_actor_is_fresh().await);
    }

    #[tokio::test]
    async fn run_spot_path_to_another_node_is_refused() {
        spot_path_to_another_node_is_refused(Ipv6Addr::LOCALHOST, Ipv4Addr::LOCALHOST).await;
    }

    #[tokio::test]
    async fn run_spot_two_unknown_actors_are_denied() {
        spot_two_unknown_actors_are_denied().await;
    }

    #[tokio::test]
    async fn run_spot_verdict_without_actors() {
        spot_verdict_without_actors().await;
    }
}
