//! Attribute refresh results and change deadlines on the applier
//! (`docs/VS_CONTROL_JOURNAL.md`, "Attribute refresh" and "Attribute change
//! notices"; org-zpr/zl-zipline#360).
//!
//! The housekeeper fetches an actor's attributes from one trusted service
//! and queues what came back as a [Refresh]; it never writes the actor
//! itself. The plan decides on the actor as stored then: the result is
//! superseded if the actor left, its session moved on, the policy no longer
//! declares the service, a fetch at least as recent is held, or the fetch
//! used other lookup identities than the actor has now, or one that is not
//! current (`docs/VS_CONTROL_JOURNAL.md`, invariant F). Otherwise it
//! writes the actor with what the service vends now, and the apply records
//! the fetch ([crate::freshness::Freshness::accept]).
//!
//! A change deadline that passes while the attributes are still unknown is
//! queued as [AttributesUnknown]: unknown means no, so it revokes the
//! actor's visas unjudged, but for its core visas (for a credential-borne
//! service, it judges them with what the actor holds from it marked
//! expired). Neither operation fetches anything.
//!
//! Either one raises the in-progress mark over the actor only when it can
//! revoke a visa, decided before the mark goes up: a refresh whose values
//! are what the actor holds (an expiry moved, or nothing) revokes nothing.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

use libeval::actor::Actor;
use libeval::attribute::{Attribute, key};
use libeval::eval::EvalContext;
use tracing::{debug, info, warn};

use super::disconnect::{Alongside, Teardown, apply_teardown, docked_adapters, plan_teardown};
use super::install::rejected_by;
use super::mark::Scope;
use super::reauthorize::{no_longer_allowed, registered_vss_port, revokes};
use super::{About, Committed, Invalidated, OpKind, Operation, Outcome, Requester};
use crate::actor_attributes::restamp_services;
use crate::assembly::Assembly;
use crate::attr_refresh::{lookup_identities_for, never_looked_up};
use crate::connection_control::actor_session;
use crate::core_visas::is_core_flow;
use crate::db::{ActorChange, DbOp, HeldActorWrites, HeldVisaWrites, VisaRevocation};
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;
use crate::topology_mgr::TopoOps;
use crate::trusted_services::derive_user_authority;
use crate::visa_bootstrap::BOOTSTRAP_VISA_ZPL;
use crate::visa_mgr::visa_verdict;

/// What the trusted service `source` vends for the actor at `actor` now,
/// fetched by the housekeeper in the actor's session `session` from log
/// position `fetched_at` on ([crate::journal::Journal::applied]), by the
/// lookup identities `identities` (sorted), and holding until `valid_until`
/// ([crate::trusted_services::answer_valid_until]).
#[derive(Debug, Clone)]
pub struct Refresh {
    pub actor: IpAddr,
    pub source: String,
    pub session: Option<String>,
    pub fetched_at: u64,
    pub identities: Vec<(String, String)>,
    pub valid_until: SystemTime,
    pub attrs: Vec<Attribute>,
}

/// The change deadline `deadline` for the actor at `actor`'s attributes
/// from `source` has passed, as the housekeeper read it, in the actor's
/// session `session`.
#[derive(Debug, Clone)]
pub struct AttributesUnknown {
    pub actor: IpAddr,
    pub source: String,
    pub session: Option<String>,
    pub deadline: SystemTime,
}

/// Why a refresh result or a deadline writes nothing, for the operation's
/// outcome.
pub const ACTOR_GONE: &str = "the actor is gone";
pub const SESSION_MOVED: &str = "the actor's session has moved on";
pub const NOT_DECLARED: &str = "the policy does not declare the trusted service as queryable";
pub const NOT_NEWER: &str = "a fetch at least as recent is held";
pub const FETCHED_BEFORE_CHANGE: &str =
    "the attributes were invalidated after the fetch began; fetch again";
pub const IDENTITIES_CHANGED: &str =
    "the actor's lookup identities are not those the fetch used, or one is unknown; fetch again";
pub const NEVER_LOOKED_UP: &str = "the actor is never looked up from a trusted service";
pub const DEADLINE_MOVED: &str = "the deadline is no longer stored";
pub const FRESH: &str = "the attributes are fresh";

/// Queue `request`, asked for by `by` (the housekeeper), and wait for its
/// outcome. Carried out once queued, whether or not the caller still waits.
/// The caller must hold none of the locks the applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn refresh(
    asm: &Arc<Assembly>,
    request: Refresh,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let op = Operation::new(OpKind::Refresh(request), by);
    Ok(asm.journal.submit(asm, op).await?.outcome)
}

/// Queue `request`, asked for by `by` (the housekeeper), and wait for its
/// outcome; as [refresh].
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn attributes_unknown(
    asm: &Arc<Assembly>,
    request: AttributesUnknown,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let op = Operation::new(OpKind::AttributesUnknown(request), by);
    Ok(asm.journal.submit(asm, op).await?.outcome)
}

/// A refresh result for tests: what `source` vends for the actor at `addr`
/// (`attrs`), fetched in `session` from `fetched_at` on, by the lookup
/// identities the stored actor has now (none if one is unknown), and
/// holding as the published store's answer would
/// ([crate::trusted_services::answer_valid_until]).
#[cfg(test)]
pub(crate) fn refresh_for_tests(
    asm: &Assembly,
    addr: IpAddr,
    source: &str,
    session: Option<&str>,
    fetched_at: u64,
    attrs: Vec<Attribute>,
) -> Refresh {
    let now = SystemTime::now();
    let policy = asm.policy_mgr.get_current();
    let identities = asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(&addr)
        .ok()
        .and_then(|actor| lookup_identities_for(asm, &policy, &actor, source, now))
        .unwrap_or_default();
    let store = asm.ts_mgr.published(source);
    let valid_until = store
        .as_ref()
        .and_then(|store| store.lookup())
        .map_or(now, |lookup| {
            crate::trusted_services::answer_valid_until(lookup, &attrs, now)
        });
    Refresh {
        actor: addr,
        source: source.to_string(),
        session: session.map(str::to_string),
        fetched_at,
        identities,
        valid_until,
        attrs,
    }
}

/// The values `actor` holds from `source`, by key, without their expiry:
/// what a refresh compares to decide whether it can revoke a visa.
fn values_from(actor: &Actor, source: &str) -> BTreeMap<String, Vec<String>> {
    actor
        .attrs_iter()
        .filter(|attr| attr.get_source() == source)
        .map(|attr| (attr.get_key().to_string(), attr.get_value().to_vec()))
        .collect()
}

/// `held` with what it holds from `source` replaced by `attrs`, what the
/// service vends now, and the `user.zpr.authority` they derive (#324
/// follow-up): a source vending `user.*` attributes installs itself as the
/// authority, unless another source already is (zipline#26,
/// [derive_user_authority]). The authority the actor held from this source
/// goes with the rest of what it held from it. What the service still vends
/// is replaced in place, so an identity key it names stays registered; only
/// what it no longer vends is removed.
fn refreshed_actor(held: &Actor, source: &str, attrs: &[Attribute]) -> Actor {
    let mut actor = held.clone();
    let mut vended = attrs.to_vec();
    let authority = held
        .get_attribute(key::USER_AUTHORITY)
        .and_then(|a| a.get_value().first().cloned());
    if let Some(derived) = derive_user_authority(source, &vended, authority.as_deref()) {
        vended.push(derived);
    }
    let dropped: Vec<String> = held
        .attrs_iter()
        .filter(|attr| attr.get_source() == source)
        .map(|attr| attr.get_key().to_string())
        .filter(|key| !vended.iter().any(|attr| attr.get_key() == key))
        .collect();
    for key in &dropped {
        actor.remove_attribute(key);
    }
    for attr in vended {
        if let Err(e) = actor.add_attribute(attr) {
            warn!(target: JOURNAL, "refresh of {:?} from {source}: an attribute is not kept: {e}", held.get_zpr_addr());
        }
    }
    actor
}

/// The stored actor a refresh result or a deadline is about, if it still
/// applies to it: the actor at `addr` in session `session`.
fn stored_in_session(
    asm: &Assembly,
    addr: &IpAddr,
    session: Option<&str>,
) -> Result<Actor, Outcome> {
    let actor = match asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(addr) {
        Ok(actor) => actor,
        Err(StoreError::NotFound(_)) => return Err(Outcome::Superseded(ACTOR_GONE.into())),
        Err(e) => return Err(Outcome::Rejected(format!("{e}"))),
    };
    if actor_session(&actor) != session {
        return Err(Outcome::Superseded(SESSION_MOVED.into()));
    }
    Ok(actor)
}

/// What a refresh result's plan decided.
#[derive(Default)]
struct RefreshPlan {
    outcome: Option<Outcome>,
    /// The actor write, unless the node is torn down.
    actors: Option<ActorChange>,
    /// The visas it revokes beside a node's teardown.
    visas: Option<VisaRevocation>,
    /// The node's teardown, if the policy no longer approves it.
    teardown: Option<Teardown>,
    ops: Vec<DbOp>,
}

impl RefreshPlan {
    /// A plan that writes nothing, ending as `outcome`.
    fn none(outcome: Outcome) -> Self {
        RefreshPlan {
            outcome: Some(outcome),
            ..Default::default()
        }
    }
}

/// Carry out the refresh result `op` asks for on the applier: plan, commit,
/// apply, under the interim locks in the order the disconnect takes them.
///
/// Whether it can revoke is decided first, from the actor as stored: only a
/// result whose values from the service differ from what the actor holds
/// (one changed, went or came) can. Only then does the mark go up over the
/// actor (over its docked adapters and its links too for a node, which the
/// policy may no longer approve), and the plan judges its live visas against
/// the actor it writes, and a node's approval.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run_refresh(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &Refresh,
) -> Result<Committed, StoreError> {
    let addr = request.actor;
    let topo = asm.topo_mgr.ops().await;
    let _node_commit = asm.policy_mgr.lock_node_commit().await;
    // Decided from memory before the mark: whether it applies, and whether
    // it changes a value. Nothing else writes the actor meanwhile: only the
    // applier does.
    let decided = decide_refresh(asm, request);
    let changes = decided.as_ref().is_ok_and(|(held, written)| {
        values_from(held, &request.source) != values_from(written, &request.source)
    });
    let is_node = decided.as_ref().is_ok_and(|(held, _)| held.is_node());
    let docked = if changes && is_node {
        docked_adapters(asm, &addr).await
    } else {
        Ok(None)
    };
    let vss_port = if changes {
        registered_vss_port(asm, addr).await
    } else {
        None
    };
    let _in_progress = match (&docked, changes) {
        (_, false) => Vec::new(),
        (Ok(Some(docked)), true) => asm.journal.mark.begin_removal(
            std::iter::once(addr)
                .chain(docked.iter().copied())
                .collect(),
            asm.topo_mgr.link_pairs_of([&addr]),
        ),
        (_, true) => vec![asm.journal.mark.begin(Scope::Actors([addr].into()))],
    };
    let actor_writes = asm.actor_mgr.hold_actor_writes().await;
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;

    let mut plan = match (decided, docked) {
        (Err(outcome), _) => RefreshPlan::none(outcome),
        (Ok(_), Err(e)) => {
            warn!(target: JOURNAL, "cannot read the adapters docked at {addr}: {e}");
            RefreshPlan::none(Outcome::Rejected(
                "the adapters docked at the node cannot be read".into(),
            ))
        }
        (Ok((_, written)), Ok(docked)) => plan_refresh(
            asm,
            &topo,
            request,
            written,
            changes,
            docked.as_deref(),
            vss_port,
            &actor_writes,
            &visa_writes,
        ),
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &op.id.gate_addr(),
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;

    let outcome = plan.outcome.clone().unwrap_or(Outcome::Applied);
    let revoked = plan.visas.as_ref().map_or(0, VisaRevocation::count)
        + plan.teardown.as_ref().map_or(0, Teardown::revoked);
    let about = About {
        kind: "refresh",
        actors: vec![addr],
        epoch: None,
        cause: Some(request.source.clone()),
        invalidated: changes.then(|| Invalidated::Actors(vec![addr], revoked)),
    };
    let mut ops = std::mem::take(&mut plan.ops);
    if let Some(teardown) = plan.teardown.as_mut() {
        ops.append(&mut teardown.ops);
    }
    let committed = match asm.journal.commit(op, outcome.clone(), about, ops).await {
        Ok(committed) => committed,
        Err(e) => {
            // As for a disconnect: the store may hold part of the commit, so
            // the mark stays up and the visas it revokes are withheld until
            // the visa service restarts.
            std::mem::forget(_in_progress);
            let ids = plan.visas.iter().flat_map(VisaRevocation::visa_ids);
            let torn = plan.teardown.iter().flat_map(Teardown::visa_ids);
            for visa_id in ids.chain(torn) {
                asm.visa_mgr.quarantine(visa_id);
            }
            return Err(e);
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &op.id.gate_addr(),
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    if outcome == Outcome::Applied {
        if let Some(teardown) = plan.teardown {
            apply_teardown(asm, &topo, teardown, &actor_writes, &visa_writes);
            info!(target: JOURNAL, "refresh of {addr} from {}: the node is no longer approved by policy, disconnected it, {revoked} visas revoked (journal position {})", request.source, committed.position);
        } else {
            if let Some(actors) = plan.actors {
                actor_writes.apply(actors);
            }
            if let Some(visas) = plan.visas {
                visa_writes.apply(visas);
            }
            asm.freshness.accept(
                addr,
                &request.source,
                request.fetched_at,
                request.valid_until,
            );
            asm.freshness.settle(addr, &request.source);
            info!(target: JOURNAL, "refreshed {addr} from {} fetched at {}, {} values, {revoked} visas revoked (journal position {})", request.source, request.fetched_at, if changes { "changed" } else { "same" }, committed.position);
        }
    } else {
        debug!(target: JOURNAL, "refresh of {addr} from {} at position {}: {:?}", request.source, committed.position, committed.outcome);
    }
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &op.id.gate_addr(),
        crate::visareq_worker::race_gate::Point::AfterApply,
    )
    .await;
    Ok(committed)
}

/// Whether the refresh result applies, from memory, and if so the actor as
/// stored and the actor it writes (services not yet recomputed). A result
/// fetched before an invalidation of what it fetched does not apply: it may
/// carry the values from before the change. Nor does one fetched by other
/// lookup identities than the stored actor has under the current policy, or
/// by one that is not current ([lookup_identities_for]): the answer is keyed
/// by the identities, so it may be another identity's (an in-place login or
/// logout changes them without a new session). Either way it writes
/// nothing, the actor stays unknown, and the refresher fetches again.
fn decide_refresh(asm: &Assembly, request: &Refresh) -> Result<(Actor, Actor), Outcome> {
    let held = stored_in_session(asm, &request.actor, request.session.as_deref())?;
    if asm.ts_mgr.source_is_queryable(&request.source) != Some(true) {
        return Err(Outcome::Superseded(NOT_DECLARED.into()));
    }
    let policy = asm.policy_mgr.get_current();
    let identities = lookup_identities_for(asm, &policy, &held, &request.source, SystemTime::now());
    if identities.as_ref() != Some(&request.identities) {
        return Err(Outcome::Superseded(IDENTITIES_CHANGED.into()));
    }
    if asm
        .freshness
        .fetched_at(&request.actor, &request.source)
        .is_some_and(|held| held >= request.fetched_at)
    {
        return Err(Outcome::Superseded(NOT_NEWER.into()));
    }
    if !asm
        .freshness
        .fresh_if_fetched_at(&request.actor, &request.source, request.fetched_at)
    {
        return Err(Outcome::Superseded(FETCHED_BEFORE_CHANGE.into()));
    }
    let written = refreshed_actor(&held, &request.source, &request.attrs);
    Ok((held, written))
}

/// Plan a refresh result that applies: write `written` with the services
/// its attributes grant now. If it `changes` a value: a node the policy no
/// longer approves is torn down with the adapters `docked` at it; otherwise
/// the live visas the policy no longer allows with the actor as written are
/// revoked, judged with what it holds from another service that is not
/// fresh marked expired. A node's approval is judged on the actor as
/// written, what another service left unknown included as held: only the
/// values the result brings decide its membership, never another service's
/// outage. `vss_port` is as for [no_longer_allowed].
#[allow(clippy::too_many_arguments)]
fn plan_refresh(
    asm: &Assembly,
    topo: &TopoOps<'_>,
    request: &Refresh,
    mut written: Actor,
    changes: bool,
    docked: Option<&[IpAddr]>,
    vss_port: Option<u16>,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) -> RefreshPlan {
    let addr = request.actor;
    let policy = asm.policy_mgr.get_current();
    restamp_services(&policy, &mut written);
    if changes
        && let Some(docked) = docked
        && rejected_by(&EvalContext::new(policy.clone()), &written)
    {
        info!(target: JOURNAL, "refresh of {addr} from {}: the node is no longer approved by policy", request.source);
        return match plan_teardown(
            asm,
            topo,
            &[(addr, Some(docked))],
            actor_writes,
            visa_writes,
            Alongside {
                updates: &[],
                names: None,
                revoke: &[],
            },
        ) {
            Ok(teardown) => RefreshPlan {
                teardown: Some(teardown),
                ..Default::default()
            },
            Err(reason) => RefreshPlan::none(Outcome::Rejected(reason)),
        };
    }
    let actors = match actor_writes.plan_update(&written, &asm.policy_service_names()) {
        Ok(actors) => actors,
        Err(e) => return RefreshPlan::none(Outcome::Rejected(format!("{e}"))),
    };
    let mut ops = match actor_writes.ops(&actors) {
        Ok(ops) => ops,
        Err(e) => return RefreshPlan::none(Outcome::Rejected(format!("{e}"))),
    };
    let visas = if changes {
        // The visas are judged on the actor as written, with what it holds
        // from another declared service that is not fresh marked expired;
        // the refreshed service is fresh with this fetch ([decide_refresh]).
        let judged = asm.freshness.judged(&written, |source| {
            source != request.source && asm.ts_mgr.source_is_queryable(source).is_some()
        });
        let revoked = no_longer_allowed(asm, visa_writes, &judged, vss_port, true);
        match visa_writes.plan_revocation_of(&revoked) {
            Ok(visas) => Some(visas),
            Err(e) => return RefreshPlan::none(Outcome::Rejected(format!("{e}"))),
        }
    } else {
        None
    };
    ops.extend(visas.iter().flat_map(|visas| visa_writes.ops(visas)));
    RefreshPlan {
        outcome: None,
        actors: Some(actors),
        visas,
        teardown: None,
        ops,
    }
}

/// Carry out the deadline `op` asks for on the applier: plan, commit, apply,
/// under the interim locks in the order the disconnect takes them.
///
/// It is superseded, with no mark, if the actor left or moved to another
/// session, if another deadline is stored for the pair, or if the attributes
/// are fresh by now (a refresh landed in time). Otherwise the mark goes up
/// over the actor, and unknown means no: for a queryable service the plan
/// revokes the actor's live visas unjudged, whatever it holds from the
/// service, nothing included ([revoked_unjudged]), as it does for an actor
/// whose record does not decode. For a credential-borne one (OIDC) it
/// revokes those the policy no longer allows with what the actor holds
/// from a service that is not fresh marked expired. Either way its core
/// visas are kept and its bootstrap visas are judged by their peering
/// ([revokes]); a node keeps its join (its membership is decided only by a
/// refresh result). The apply clears the deadline.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run_attributes_unknown(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &AttributesUnknown,
) -> Result<Committed, StoreError> {
    let addr = request.actor;
    let _topo = asm.topo_mgr.ops().await;
    let _node_commit = asm.policy_mgr.lock_node_commit().await;
    let decided = decide_unknown(asm, request);
    let vss_port = match decided {
        Ok(_) => registered_vss_port(asm, addr).await,
        Err(_) => None,
    };
    let in_progress = decided
        .is_ok()
        .then(|| asm.journal.mark.begin(Scope::Actors([addr].into())));
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;

    let (outcome, visas) = match decided {
        Err(outcome) => (outcome, None),
        Ok(stored) => {
            let queryable = asm.ts_mgr.source_is_queryable(&request.source) == Some(true);
            let revoked = match &stored {
                Some(actor) if !queryable => {
                    let judged = asm.freshness.judged(actor, |source| {
                        asm.ts_mgr.source_is_queryable(source).is_some()
                    });
                    no_longer_allowed(asm, &visa_writes, &judged, vss_port, true)
                }
                _ => revoked_unjudged(asm, &visa_writes, addr, vss_port),
            };
            match visa_writes.plan_revocation_of(&revoked) {
                Ok(visas) => (Outcome::Applied, Some(visas)),
                Err(e) => (Outcome::Rejected(format!("{e}")), None),
            }
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &op.id.gate_addr(),
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;

    let revoked = visas.as_ref().map_or(0, VisaRevocation::count);
    let about = About {
        kind: "attributesUnknown",
        actors: vec![addr],
        epoch: None,
        cause: Some(request.source.clone()),
        invalidated: in_progress
            .is_some()
            .then(|| Invalidated::Actors(vec![addr], revoked)),
    };
    let ops = visas
        .iter()
        .flat_map(|visas| visa_writes.ops(visas))
        .collect();
    let committed = match asm.journal.commit(op, outcome.clone(), about, ops).await {
        Ok(committed) => committed,
        Err(e) => {
            std::mem::forget(in_progress);
            for visa_id in visas.iter().flat_map(VisaRevocation::visa_ids) {
                asm.visa_mgr.quarantine(visa_id);
            }
            return Err(e);
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &op.id.gate_addr(),
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    if outcome == Outcome::Applied {
        if let Some(visas) = visas {
            visa_writes.apply(visas);
        }
        asm.freshness
            .clear_deadline(addr, &request.source, request.deadline);
        info!(target: JOURNAL, "attributes of {addr} from {} unknown past their deadline, {revoked} visas revoked (journal position {})", request.source, committed.position);
    } else {
        // A deadline that is moot goes (a refresh settled it, or the actor's
        // session it was about is over); another one stored, or one whose
        // operation was refused, stays for the housekeeper.
        if matches!(&outcome, Outcome::Superseded(reason) if reason != DEADLINE_MOVED) {
            asm.freshness
                .clear_deadline(addr, &request.source, request.deadline);
        }
        debug!(target: JOURNAL, "attributes-unknown deadline of {addr} from {} at position {}: {:?}", request.source, committed.position, committed.outcome);
    }
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &op.id.gate_addr(),
        crate::visareq_worker::race_gate::Point::AfterApply,
    )
    .await;
    Ok(committed)
}

/// Whether the deadline applies, from memory: the actor as stored, `None`
/// if its record does not decode (its visas are then revoked unjudged), or
/// why it is superseded.
fn decide_unknown(asm: &Assembly, request: &AttributesUnknown) -> Result<Option<Actor>, Outcome> {
    if asm.freshness.deadline(&request.actor, &request.source) != Some(request.deadline) {
        return Err(Outcome::Superseded(DEADLINE_MOVED.into()));
    }
    // No operation stores a deadline for it (`journal::notice`); kept for
    // the one that would, so its visas are never revoked for this.
    if never_looked_up(asm, &request.actor) {
        return Err(Outcome::Superseded(NEVER_LOOKED_UP.into()));
    }
    if asm.freshness.is_fresh(&request.actor, &request.source) {
        return Err(Outcome::Superseded(FRESH.into()));
    }
    match stored_in_session(asm, &request.actor, request.session.as_deref()) {
        Ok(actor) => Ok(Some(actor)),
        Err(Outcome::Rejected(_)) => Ok(None),
        Err(outcome) => Err(outcome),
    }
}

/// The live visas of the actor at `addr` that are revoked unjudged, its
/// attributes from a queryable service unknown past their deadline or its
/// record not decoding: all but the core visas of a node, and the bootstrap
/// visas, which their peering decides ([revokes], [visa_verdict]). Unknown
/// means no.
///
/// A core visa is classified by its node end, the end that is not the visa
/// service ([is_core_flow]): `addr` (with `vss_port`, the port it registered
/// its VSS at) when it is the node. The visa service's own actor, the other
/// end of every core visa, is never given a deadline ([never_looked_up]), so
/// a node end other than `addr` never needs its registration here.
fn revoked_unjudged(
    asm: &Assembly,
    visa_writes: &HeldVisaWrites<'_>,
    addr: IpAddr,
    vss_port: Option<u16>,
) -> Vec<u64> {
    let vs_addr = asm.config.get_vs_addr();
    let policy = asm.policy_mgr.get_current_snapshot();
    visa_writes
        .live_visas_of(&addr)
        .into_iter()
        .filter(|(id, metadata)| {
            let bootstrap = metadata.zpl == BOOTSTRAP_VISA_ZPL;
            let ft = &metadata.five_tuple;
            let core = [ft.source_addr, ft.dest_addr]
                .into_iter()
                .filter(|end| *end != vs_addr)
                .any(|node| {
                    let port = if node == addr { vss_port } else { None };
                    is_core_flow(asm, &node, port, ft)
                });
            // Only a bootstrap visa is ever judged here, on its peering
            // alone: no actor is read.
            revokes(bootstrap, core, false, || {
                match visa_verdict(asm, metadata, &policy, |_| Ok(None)) {
                    Ok(verdict) => Some(verdict),
                    Err(e) => {
                        warn!(target: JOURNAL, "visa {id} of {addr} cannot be judged ({e}); revoking it");
                        None
                    }
                }
            })
        })
        .map(|(id, _)| id)
        .collect()
}

#[cfg(test)]
mod tests {
    //! A refresh result and a deadline on the applier, over the attribute
    //! fixture of the install tests (a client whose visa relies on the
    //! `user.color` the `attrfile` store vends it): what a result writes and
    //! revokes, whole or absent across a crash at each step, one landing for
    //! a retried identity or a cancelled caller, the mark only when a value
    //! changes, a visa stored meanwhile refused, a node's approval on a
    //! result, and a node with unknown attributes at its deadline.
    use super::*;
    use crate::db::FakeDb;
    use crate::journal::install::tests::{
        attr_visa_fixture, attrfile_spec, fixture_client, give_attrfile_attr, node_visas, revoked,
        revoked_on,
    };
    use crate::journal::{OpId, Outcome};
    use crate::test_helpers::stored_attr;
    use crate::visareq_worker::race_gate;
    use libeval::attribute::AttributeSource;
    use std::time::Duration;

    const SOURCE: &str = "attrfile";

    /// The stored actor at `addr`.
    fn stored(asm: &Assembly, addr: &IpAddr) -> Actor {
        asm.actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(addr)
            .unwrap()
    }

    /// A refresh of the actor at `addr` vending `color` from [SOURCE],
    /// fetched in its session from the position applied now.
    fn refresh_to(asm: &Assembly, addr: IpAddr, color: &str) -> Refresh {
        refresh_vending(
            asm,
            addr,
            SOURCE,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires_in(Duration::from_secs(600))
                    .value(color),
            ],
        )
    }

    /// A refresh of the actor at `addr` vending `attrs` from `source`,
    /// fetched in its session from the position applied now.
    fn refresh_vending(
        asm: &Assembly,
        addr: IpAddr,
        source: &str,
        attrs: Vec<Attribute>,
    ) -> Refresh {
        let session = actor_session(&stored(asm, &addr)).map(str::to_string);
        refresh_for_tests(
            asm,
            addr,
            source,
            session.as_deref(),
            asm.journal.applied(),
            attrs,
        )
    }

    /// Queue `request` as the housekeeper does and return its outcome.
    async fn carry_out(asm: &Arc<Assembly>, request: Refresh) -> Outcome {
        refresh(asm, request, Requester::Service("test"))
            .await
            .unwrap()
    }

    /// `request` as an operation, and the gate its race tests park it at:
    /// its identity, which no other test shares (the fixture's addresses are
    /// every test's).
    fn gated(request: Refresh) -> (Operation, IpAddr) {
        let id = OpId::mint();
        let gate = id.gate_addr();
        let op = Operation::named(id, OpKind::Refresh(request), Requester::Service("test"));
        (op, gate)
    }

    /// Queue the operation `op` and return its outcome.
    async fn submit(asm: &Arc<Assembly>, op: Operation) -> Outcome {
        asm.journal.submit(asm, op).await.unwrap().outcome
    }

    /// A refresh whose value changed writes it, makes the actor fresh, and
    /// revokes in its commit the visa the new value no longer allows.
    #[tokio::test]
    async fn test_a_changed_value_revokes_what_it_no_longer_allows() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        let request = refresh_to(&asm, client, "blue");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("blue".to_string())
        );
        assert!(asm.freshness.is_fresh(&client, SOURCE));
        assert!(revoked(&asm, node, visa).await, "the visa is revoked");
        let page = asm.journal.page(1, None);
        let entry = &page.operations[0];
        assert_eq!(entry.kind, "refresh");
        assert_eq!(entry.invalidated.as_ref().map(|i| i.visas), Some(1));
    }

    /// A refresh that changes no value writes the fetch and raises no mark:
    /// it can revoke nothing, so a visa request overlapping it is not
    /// refused for it.
    #[tokio::test]
    async fn test_an_unchanged_value_raises_no_mark() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        let reading = asm.journal.mark.read();
        let start = reading.start();
        let request = refresh_to(&asm, client, "red");
        let fetched_at = request.fetched_at;
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(!asm.journal.mark.overlapped_endpoints(start, &[client]));
        drop(reading);
        assert!(!revoked(&asm, node, visa).await);
        assert_eq!(asm.freshness.fetched_at(&client, SOURCE), Some(fetched_at));
        let page = asm.journal.page(1, None);
        assert!(page.operations[0].invalidated.is_none());
    }

    /// Park a refresh of the client to blue at `point` and "crash" there:
    /// restart on the same store. Returns the client's color and whether its
    /// visa is revoked, as the restarted service holds them.
    async fn crash_refresh_at(point: race_gate::Point) -> (Option<String>, bool) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(FakeDb::new());
        let (asm, _attrs, node, visa) = attr_visa_fixture(db.clone(), dir.path()).await;
        let client = fixture_client();
        let (op, gate) = gated(refresh_to(&asm, client, "blue"));
        let (parked, _resume) = race_gate::arm(gate, point);
        let _parked = tokio::spawn({
            let asm = asm.clone();
            async move { submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the refresh must reach the gate");
        race_gate::disarm(&gate);
        let (restarted, _event_rx) =
            crate::assembly::tests::new_assembly_on(db, None, None, dir.path().to_path_buf()).await;
        let restarted = Arc::new(restarted);
        (
            stored_attr(&restarted, "fd5a:5052:4000::a", "user.color").await,
            revoked(&restarted, node, visa).await,
        )
    }

    #[tokio::test]
    async fn test_a_crash_after_the_refresh_plan_leaves_nothing() {
        let held = crash_refresh_at(race_gate::Point::AfterPlan).await;
        assert_eq!(held, (Some("red".to_string()), false));
    }

    #[tokio::test]
    async fn test_a_crash_after_the_refresh_commit_leaves_the_whole_refresh() {
        let held = crash_refresh_at(race_gate::Point::AfterCommit).await;
        assert_eq!(held, (Some("blue".to_string()), true));
    }

    #[tokio::test]
    async fn test_a_crash_after_the_refresh_apply_leaves_the_whole_refresh() {
        let held = crash_refresh_at(race_gate::Point::AfterApply).await;
        assert_eq!(held, (Some("blue".to_string()), true));
    }

    /// A retry with the same identity (a lost reply) gets the first outcome
    /// and writes nothing more.
    #[tokio::test]
    async fn test_a_refresh_with_a_lost_reply_lands_once() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let before = asm.journal.position();
        let (op, _gate) = gated(refresh_to(&asm, fixture_client(), "blue"));
        let first = asm.journal.submit(&asm, op.clone()).await.unwrap();
        let again = asm.journal.submit(&asm, op).await.unwrap();
        assert_eq!(first.outcome, Outcome::Applied);
        assert_eq!(again, first, "the retry gets the first outcome");
        assert_eq!(asm.journal.position(), before + 1, "one commit");
    }

    /// A refresh whose caller is cancelled once it is queued still lands.
    #[tokio::test]
    async fn test_a_cancelled_refresh_still_lands() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        let (op, gate) = gated(refresh_to(&asm, client, "blue"));
        let (parked, resume) = race_gate::arm(gate, race_gate::Point::AfterPlan);
        let caller = tokio::spawn({
            let asm = asm.clone();
            async move { submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the refresh must reach its plan");
        race_gate::disarm(&gate);
        caller.abort();
        let _ = caller.await;
        resume.notify_one();
        crate::test_harness::eventually("the refresh applied", || async {
            revoked(&asm, node, visa).await.then_some(())
        })
        .await;
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("blue".to_string())
        );
    }

    /// A refresh that changes a value, parked after its plan, has the mark up
    /// over its actor and no other; a visa request for the actor that reads
    /// its state meanwhile and stores a visa the plan did not see is refused
    /// at its commit check, and no copy is left live.
    #[tokio::test]
    async fn test_a_visa_stored_between_a_refresh_plan_and_commit_is_refused() {
        use crate::visareq_worker::{VisaDecision, process_visa_request_for_test};
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        let provider: IpAddr = "fd5a:5052:4000::b".parse().unwrap();
        let start = asm.journal.mark.read().start();
        let (op, gate) = gated(refresh_to(&asm, client, "blue"));
        let (parked, resume) = race_gate::arm(gate, race_gate::Point::AfterPlan);
        let refreshing = tokio::spawn({
            let asm = asm.clone();
            async move { submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the refresh must reach its plan");
        race_gate::disarm(&gate);
        assert!(asm.journal.mark.overlapped_endpoints(start, &[client]));
        assert!(!asm.journal.mark.overlapped_endpoints(start, &[provider]));

        let requesting = tokio::spawn({
            let asm = asm.clone();
            let pkt = zpr::vsapi_types::PacketDesc::new_tcp(
                "fd5a:5052:4000::a",
                "fd5a:5052:4000::b",
                1234,
                80,
            )
            .unwrap();
            async move { process_visa_request_for_test(asm, node, pkt).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        resume.notify_one();
        assert_eq!(refreshing.await.unwrap(), Outcome::Applied);
        let decided = requesting.await.unwrap();
        assert!(
            !matches!(decided, Ok(VisaDecision::Allow(..))),
            "the request is refused"
        );
        let live = asm
            .visa_mgr
            .get_pending_visa_ids_for_node(&node)
            .await
            .unwrap();
        let installed = asm
            .visa_mgr
            .get_installed_visa_ids_for_node(&node)
            .await
            .unwrap();
        assert!(live.is_empty() && installed.is_empty(), "no copy is live");
    }

    /// The fixture's node, holding red from [SOURCE], under a policy whose
    /// node join admits only a red node.
    async fn red_node_fixture(dir: &std::path::Path) -> (Arc<Assembly>, IpAddr) {
        let (asm, _attrs, node, _visa) = attr_visa_fixture(Arc::new(FakeDb::new()), dir).await;
        give_attrfile_attr(&asm, node).await;
        asm.policy_mgr
            .update_policy_from_container_bytes(
                crate::test_helpers::make_trusted_services_policy_joining(
                    &[attrfile_spec(3600)],
                    &[("svc:web", 80)],
                    Some(("user.color", "red")),
                    Some(("user.color", "red")),
                ),
            )
            .await
            .unwrap();
        (asm, node)
    }

    /// A node's approval is decided on a refresh result: one the policy
    /// still approves keeps the node, one it no longer approves tears it
    /// down in the result's own commit.
    #[tokio::test]
    async fn test_a_refresh_the_node_approval_rejects_tears_it_down() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let request = refresh_to(&asm, node, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(asm.topo_mgr.has_node(&node), "an approved node stays");

        let request = refresh_to(&asm, node, "blue");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_none(),
            "the node approval rejects is torn down"
        );
        assert!(!asm.topo_mgr.has_node(&node));
    }

    /// A refresh fetched before an invalidation of what it fetches is
    /// superseded: it may carry the values from before the change, so it
    /// writes nothing and revokes nothing, and the actor stays unknown for
    /// the refresher to fetch again.
    #[tokio::test]
    async fn test_a_refresh_fetched_before_an_invalidation_is_superseded() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        let request = refresh_to(&asm, client, "blue");
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        let outcome = carry_out(&asm, request).await;
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("red".to_string()),
            "nothing is written"
        );
        assert!(!revoked(&asm, node, visa).await, "nothing is revoked");
        assert!(!asm.freshness.is_fresh(&client, SOURCE), "still unknown");
    }

    /// A node's approval is decided by the values a refresh brings, not by
    /// what another service left unknown: a refresh from one service while
    /// the attribute the node joined on is unknown keeps the node.
    #[tokio::test]
    async fn test_a_refresh_keeps_a_node_another_service_left_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        std::fs::write(
            dir.path().join("badgefile.json"),
            r#"{"device.zpr.adapter.cn": {"na": {"badge": ["b-1"]}}}"#,
        )
        .unwrap();
        let badgefile = crate::test_helpers::TrustedServiceSpec {
            id: "badgefile",
            api: "file",
            expiration_seconds: Some(3600),
            mappings: &["badge -> user.badge"],
            identity: &[],
            oidc: None,
            attr_query: None,
        };
        asm.policy_mgr
            .update_policy_from_container_bytes(
                crate::test_helpers::make_trusted_services_policy_joining(
                    &[attrfile_spec(3600), badgefile],
                    &[("svc:web", 80)],
                    Some(("user.color", "red")),
                    Some(("user.color", "red")),
                ),
            )
            .await
            .unwrap();
        // What the node joined on, from attrfile, is unknown.
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        assert!(!asm.freshness.is_fresh(&node, SOURCE));
        let request = refresh_vending(
            &asm,
            node,
            "badgefile",
            vec![
                AttributeSource::new("badgefile")
                    .builder("user.badge")
                    .expires_in(Duration::from_secs(600))
                    .value("b-1"),
            ],
        );
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(asm.topo_mgr.has_node(&node), "the node keeps its join");
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_some(),
            "and its actor"
        );
    }

    /// A connected node whose attributes are unknown at their deadline keeps
    /// its join, its core visas and its bootstrap visas as its peering
    /// decides: its membership is decided only by a refresh result. Its other
    /// visas follow the actor rule.
    #[tokio::test]
    async fn test_a_node_with_unknown_attributes_keeps_its_join_at_the_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let [vsapi, vss, _bootstrap, _other] = node_visas(&asm, node).await;
        let deadline = SystemTime::now();
        let session = actor_session(&stored(&asm, &node)).map(str::to_string);
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        // The deadline as the housekeeper reads it once passed.
        let deadline = asm.freshness.deadline(&node, SOURCE).unwrap_or(deadline);
        let outcome = attributes_unknown(
            &asm,
            AttributesUnknown {
                actor: node,
                source: SOURCE.to_string(),
                session,
                deadline,
            },
            Requester::Service("test"),
        )
        .await
        .unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert!(asm.topo_mgr.has_node(&node), "the node keeps its join");
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_some(),
            "and its actor"
        );
        let revoked = revoked_on(&asm, &node).await;
        assert!(!revoked.contains(&vsapi), "the VS-API visa is kept");
        assert!(!revoked.contains(&vss), "the VSS visa is kept");
        assert_eq!(
            asm.freshness.deadline(&node, SOURCE),
            None,
            "the deadline is met"
        );
    }

    /// A deadline the attributes were refreshed before is superseded and
    /// revokes nothing; one met by nothing revokes the visa they allowed
    /// (rows 1 and 11).
    #[tokio::test]
    async fn test_a_deadline_revokes_only_what_no_refresh_met() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        let unknown = |deadline| AttributesUnknown {
            actor: client,
            source: SOURCE.to_string(),
            session: actor_session(&stored(&asm, &client)).map(str::to_string),
            deadline,
        };

        // A notice, then a refresh before the deadline that changes nothing.
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        let deadline = asm.freshness.deadline(&client, SOURCE).expect("a deadline");
        assert!(!asm.freshness.is_fresh(&client, SOURCE));
        let request = refresh_to(&asm, client, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert_eq!(asm.freshness.deadline(&client, SOURCE), None, "met");
        let outcome = attributes_unknown(&asm, unknown(deadline), Requester::Service("test"))
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert!(!revoked(&asm, node, visa).await, "nothing is revoked");

        // Another notice, and no refresh: the deadline revokes.
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        let deadline = asm.freshness.deadline(&client, SOURCE).expect("a deadline");
        assert!(!revoked(&asm, node, visa).await, "not before the deadline");
        let outcome = attributes_unknown(&asm, unknown(deadline), Requester::Service("test"))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert!(revoked(&asm, node, visa).await, "revoked at the deadline");
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("red".to_string()),
            "the attribute is kept, unknown"
        );
    }

    // ---- Unknown means no, per (actor, queryable source). ----

    /// The provider of [attr_visa_fixture]'s visa, which holds nothing from
    /// [SOURCE].
    fn fixture_provider() -> IpAddr {
        "fd5a:5052:4000::b".parse().unwrap()
    }

    /// [attr_visa_fixture] under a policy whose allow keys on nothing and
    /// whose never refuses `svc:web` to a client holding blue from
    /// [SOURCE], standing in for `user.suspended`: a deny the client's red
    /// does not fire. The client's user authority is another service's, as
    /// for a user who logged in and whom [SOURCE] decorates, so what it
    /// holds from [SOURCE] does not bound its authentication. If `holds` is
    /// false, a refresh first leaves the client holding nothing from
    /// [SOURCE]. Both ends of the visa are fresh, and it is live. Returns
    /// the assembly, the node and the visa.
    async fn never_fixture(dir: &std::path::Path, holds: bool) -> (Arc<Assembly>, IpAddr, u64) {
        let (asm, _attrs, node, visa) = attr_visa_fixture(Arc::new(FakeDb::new()), dir).await;
        asm.policy_mgr
            .update_policy_from_container_bytes(
                crate::test_helpers::make_trusted_services_policy_never(
                    &[attrfile_spec(3600)],
                    &[("svc:web", 80)],
                    ("user.color", "blue"),
                ),
            )
            .await
            .unwrap();
        let client = fixture_client();
        let mut decorated = stored(&asm, &client);
        decorated
            .add_attribute(
                AttributeSource::new("idp")
                    .builder(key::USER_AUTHORITY)
                    .expires_in(Duration::from_secs(3600))
                    .value("idp"),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&decorated, &Default::default())
            .await
            .unwrap();
        if !holds {
            let request = refresh_vending(&asm, client, SOURCE, Vec::new());
            assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
            assert_eq!(
                stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
                None
            );
        }
        assert!(crate::attr_refresh::refresh_one(&asm, fixture_provider(), SOURCE).await);
        for end in [client, fixture_provider()] {
            assert!(asm.freshness.is_fresh(&end, SOURCE), "{end} is fresh");
        }
        assert!(!revoked(&asm, node, visa).await, "the visa is live");
        (asm, node, visa)
    }

    /// Queue a change notice from [SOURCE] naming the actor at `addr`, and
    /// return the change deadline it stored for it.
    async fn notice_naming(asm: &Arc<Assembly>, addr: IpAddr) -> SystemTime {
        let request = crate::journal::ServiceChanged {
            source: SOURCE.to_string(),
            identities: Some(vec![std::collections::HashMap::from([(
                key::ZPR_ADDR.to_string(),
                addr.to_string(),
            )])]),
            flushed: None,
        };
        let outcome =
            crate::journal::service_changed(asm, OpId::mint(), request, Requester::Service("test"))
                .await
                .unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert!(!asm.freshness.is_fresh(&addr, SOURCE), "the notice applied");
        asm.freshness.deadline(&addr, SOURCE).expect("a deadline")
    }

    /// The fixture's visa request, client to provider on `svc:web`, as
    /// `node` asks for it: whether it is granted.
    async fn granted(asm: &Arc<Assembly>, node: IpAddr) -> bool {
        granted_from(asm.clone(), node, fixture_client()).await
    }

    /// As [granted], from the client at `client`.
    async fn granted_from(asm: Arc<Assembly>, node: IpAddr, client: IpAddr) -> bool {
        use crate::visareq_worker::{VisaDecision, process_visa_request_for_test};
        let pkt = zpr::vsapi_types::PacketDesc::new_tcp(
            &client.to_string(),
            "fd5a:5052:4000::b",
            1234,
            80,
        )
        .unwrap();
        matches!(
            process_visa_request_for_test(asm.clone(), node, pkt).await,
            Ok(VisaDecision::Allow(..))
        )
    }

    /// Queue the deadline `deadline` of the actor at `addr` for [SOURCE], as
    /// the housekeeper does once it passed, and return its outcome.
    async fn deadline_passes(asm: &Arc<Assembly>, addr: IpAddr, deadline: SystemTime) -> Outcome {
        let request = AttributesUnknown {
            actor: addr,
            source: SOURCE.to_string(),
            session: actor_session(&stored(asm, &addr)).map(str::to_string),
            deadline,
        };
        attributes_unknown(asm, request, Requester::Service("test"))
            .await
            .unwrap()
    }

    /// Unknown means no, for a holder: once a notice names the client, what
    /// it holds from a queryable service is unknown, and its visa request
    /// is refused, though the red it holds fires no never: the change may
    /// have made it blue.
    #[tokio::test]
    async fn test_a_visa_request_of_a_holder_a_notice_names_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, _visa) = never_fixture(dir.path(), true).await;
        assert!(granted(&asm, node).await, "granted while fresh");
        notice_naming(&asm, fixture_client()).await;
        assert!(!granted(&asm, node).await, "refused while unknown");
    }

    /// Unknown means no, for a non-holder: a client holding nothing from a
    /// queryable service is refused once a notice names it, though nothing
    /// it holds fires the never: the change may have given it blue.
    #[tokio::test]
    async fn test_a_visa_request_of_a_non_holder_a_notice_names_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, _visa) = never_fixture(dir.path(), false).await;
        assert!(granted(&asm, node).await, "granted while fresh");
        notice_naming(&asm, fixture_client()).await;
        assert!(!granted(&asm, node).await, "refused while unknown");
    }

    /// A deadline that passes with what a client holds from a queryable
    /// service unknown revokes its live visa unjudged, whether it holds
    /// something from the service or nothing: the red it holds, or its
    /// holding nothing, would fire no never.
    #[tokio::test]
    async fn test_a_deadline_revokes_unjudged_for_a_holder_and_a_non_holder() {
        for holds in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let (asm, node, visa) = never_fixture(dir.path(), holds).await;
            let deadline = notice_naming(&asm, fixture_client()).await;
            let outcome = deadline_passes(&asm, fixture_client(), deadline).await;
            assert_eq!(outcome, Outcome::Applied);
            assert!(revoked(&asm, node, visa).await, "holds {holds}: revoked");
        }
    }

    /// A node whose attributes from a queryable service are unknown at their
    /// deadline, holding nothing from it, has its visas revoked unjudged --
    /// here one to the visa service's address, whose other end is not
    /// stored, so judged it would be kept -- but keeps its join, its core
    /// visas, and its bootstrap visa as its peering decides (none authorizes
    /// it here).
    #[tokio::test]
    async fn test_a_deadline_keeps_a_nodes_join_and_core_visas_and_revokes_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, _visa) = never_fixture(dir.path(), true).await;
        let [vsapi, vss, bootstrap, other] = node_visas(&asm, node).await;
        let deadline = notice_naming(&asm, node).await;
        assert_eq!(
            deadline_passes(&asm, node, deadline).await,
            Outcome::Applied
        );
        assert!(asm.topo_mgr.has_node(&node), "the node keeps its join");
        let revoked = revoked_on(&asm, &node).await;
        assert!(revoked.contains(&other), "the other visa is revoked");
        assert!(!revoked.contains(&vsapi), "the VS-API visa is kept");
        assert!(!revoked.contains(&vss), "the VSS visa is kept");
        assert!(
            revoked.contains(&bootstrap),
            "no peering keeps the bootstrap visa"
        );
    }

    /// A start and a flush each make every actor's attributes from a
    /// queryable service unknown, and store a change deadline for every
    /// actor behind a live visa, whether it holds something from the
    /// service or nothing: the provider of the fixture's visa holds nothing
    /// from it.
    #[tokio::test]
    async fn test_a_start_and_a_flush_give_a_non_holder_behind_a_visa_a_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let provider = fixture_provider();
        assert!(!crate::actor_attributes::holds_attributes_from(
            &stored(&asm, &provider),
            SOURCE
        ));
        crate::auth_sweep::start_change_deadlines(&asm).await;
        assert!(
            asm.freshness.deadline(&provider, SOURCE).is_some(),
            "the start gives the provider a deadline"
        );

        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        assert!(
            asm.freshness.deadline(&provider, SOURCE).is_some(),
            "the flush gives the provider a deadline"
        );
    }

    // ---- The two freshness invariants, F (read side) and D (write side). ----

    /// Queue every change deadline stored that passes by `by`, as the
    /// housekeeper does once each passed.
    async fn every_deadline_passes(asm: &Arc<Assembly>, by: SystemTime) {
        let (due, _) = asm.freshness.due(by);
        for (actor, source, deadline) in due {
            let session = asm
                .actor_mgr
                .actor_reader()
                .get_actor_by_zpr_addr(&actor)
                .ok()
                .and_then(|stored| actor_session(&stored).map(str::to_string));
            let request = AttributesUnknown {
                actor,
                source,
                session,
                deadline,
            };
            attributes_unknown(asm, request, Requester::Service("test"))
                .await
                .unwrap();
        }
    }

    /// The visa service's own actor is never looked up, so a start gives it
    /// no change deadline: once every deadline the start stored has passed
    /// with no refresh, each node's VS-API and VSS visas are still live
    /// (they have the visa service's actor at one end).
    #[tokio::test]
    async fn test_a_start_keeps_every_nodes_control_visas_past_its_deadlines() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let vs = asm.config.get_vs_addr();
        asm.actor_mgr
            .add_adapter_via_node(
                &crate::test_helpers::make_adapter_actor_defexp(
                    &vs.to_string(),
                    crate::config::VS_CN,
                ),
                &node,
                &Default::default(),
            )
            .await
            .unwrap();
        let [vsapi, vss, _bootstrap, _other] = node_visas(&asm, node).await;
        crate::auth_sweep::start_change_deadlines(&asm).await;
        every_deadline_passes(
            &asm,
            SystemTime::now() + 2 * crate::freshness::CHANGE_DEADLINE,
        )
        .await;
        let revoked = revoked_on(&asm, &node).await;
        assert!(!revoked.contains(&vsapi), "the VS-API visa is kept");
        assert!(!revoked.contains(&vss), "the VSS visa is kept");
    }

    /// F2: a refresh is bound to the lookup identities it fetched with. One
    /// fetched for the client as it was, then an in-place login that gives it
    /// another identity (here the user authority of another service), then
    /// the refresh: it is superseded, and the pair stays unknown.
    #[tokio::test]
    async fn test_a_refresh_fetched_for_identities_since_replaced_is_superseded() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        let request = refresh_to(&asm, client, "red");
        // The login's commit: the same session, another identity.
        let mut logged_in = stored(&asm, &client);
        logged_in
            .add_attribute(
                AttributeSource::new("idp")
                    .builder(key::USER_AUTHORITY)
                    .expires_in(Duration::from_secs(3600))
                    .value("idp"),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&logged_in, &Default::default())
            .await
            .unwrap();
        let outcome = carry_out(&asm, request).await;
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert!(!asm.freshness.is_fresh(&client, SOURCE), "still unknown");
    }

    /// F2: an identity from a trusted service that is not fresh is no key to
    /// look the actor up by. The client's user authority comes from a
    /// credential-borne service (`idp`) whose claims a provider flush made
    /// unknown: the refresher makes no lookup with it, a refresh result
    /// built on it is superseded, and the visa request is refused.
    #[tokio::test]
    async fn test_no_lookup_is_made_with_an_identity_that_is_not_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, _visa) = never_fixture(dir.path(), true).await;
        let client = fixture_client();
        let attrfile = asm.ts_mgr.published(SOURCE).unwrap();
        asm.ts_mgr.update_services(vec![
            attrfile,
            crate::trusted_services::test_support::CredentialBorneService::new("idp"),
        ]);
        // The login vouched for the authority before the flushes.
        let login = asm.journal.applied();
        asm.freshness.restamp(
            client,
            &crate::freshness::Fetched {
                at: login,
                sources: vec!["idp".to_string()],
                ..Default::default()
            },
        );
        for source in ["idp", SOURCE] {
            crate::journal::notice::flush(&asm, source, Requester::Service("test"))
                .await
                .unwrap();
        }
        let request = refresh_to(&asm, client, "red");

        assert!(crate::attr_refresh::refresh_one(&asm, client, SOURCE).await);
        assert!(
            !asm.freshness.is_fresh(&client, SOURCE),
            "no lookup made the client fresh"
        );
        let outcome = carry_out(&asm, request).await;
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert!(!asm.freshness.is_fresh(&client, SOURCE));
        assert!(!granted(&asm, node).await, "refused while unknown");
    }

    /// F3: a fetch is fresh only within its validity. A refresh whose answer
    /// expired, with no invalidation since, leaves the pair unknown: the
    /// visa request is refused.
    #[tokio::test]
    async fn test_a_visa_request_past_the_answers_validity_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, _visa) = never_fixture(dir.path(), true).await;
        let client = fixture_client();
        let request = refresh_vending(
            &asm,
            client,
            SOURCE,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires_in(Duration::from_millis(50))
                    .value("red"),
            ],
        );
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!granted(&asm, node).await, "refused past its validity");
    }

    /// F3: an empty answer is valid for the store's answer lifetime (a file
    /// store's snapshot): past it the pair is due, and a record added for
    /// the actor since takes effect at that refresh.
    #[tokio::test]
    async fn test_an_empty_answer_is_due_past_the_stores_lifetime() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let provider = fixture_provider();
        assert!(crate::attr_refresh::refresh_one(&asm, provider, SOURCE).await);
        assert!(asm.freshness.is_fresh(&provider, SOURCE));
        let held = stored(&asm, &provider);
        let now = SystemTime::now();
        assert!(
            crate::attr_refresh::due_sources(&asm, &held, now).is_empty(),
            "not due while the answer is valid"
        );
        let lifetime = Duration::from_secs(3600);
        assert_eq!(
            crate::attr_refresh::due_sources(&asm, &held, now + lifetime),
            [SOURCE],
            "due once the snapshot it came from is over"
        );
        // A record for the provider, in the snapshot the store loads next.
        std::fs::write(
            &attrs,
            r#"{"device.zpr.adapter.cn": {"src": {"color": ["red"]}, "dst": {"color": ["green"]}}}"#,
        )
        .unwrap();
        asm.ts_mgr.published(SOURCE).unwrap().flush().await.unwrap();
        assert!(crate::attr_refresh::refresh_one(&asm, provider, SOURCE).await);
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::b", "user.color").await,
            Some("green".to_string())
        );
    }

    /// D: a whole-source flush and a first visa for an actor behind none,
    /// granted between the flush's read of who is behind a live visa and its
    /// apply. Either the visa is refused, or the actor gets a change
    /// deadline: a grant on what the flush makes unknown is never left
    /// without one.
    #[tokio::test]
    async fn test_a_visa_granted_during_a_flush_is_refused_or_gets_a_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, _visa) = never_fixture(dir.path(), true).await;
        let newcomer: IpAddr = "fd5a:5052:4000::c".parse().unwrap();
        asm.actor_mgr
            .add_adapter_via_node(
                &crate::test_helpers::make_adapter_actor_defexp(&newcomer.to_string(), "nobody"),
                &node,
                &Default::default(),
            )
            .await
            .unwrap();
        assert!(crate::attr_refresh::refresh_one(&asm, newcomer, SOURCE).await);
        assert!(asm.freshness.is_fresh(&newcomer, SOURCE));

        let id = OpId::mint();
        let gate = id.gate_addr();
        let (parked, resume) = race_gate::arm(gate, race_gate::Point::AfterPlan);
        let request = crate::journal::ServiceChanged {
            source: SOURCE.to_string(),
            identities: None,
            flushed: asm.ts_mgr.published(SOURCE),
        };
        let flushing = tokio::spawn({
            let asm = asm.clone();
            async move {
                crate::journal::service_changed(&asm, id, request, Requester::Service("test"))
                    .await
                    .unwrap()
            }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the flush must reach its plan");
        race_gate::disarm(&gate);
        let requesting = tokio::spawn(granted_from(asm.clone(), node, newcomer));
        tokio::time::sleep(Duration::from_millis(100)).await;
        resume.notify_one();
        assert_eq!(flushing.await.unwrap(), Outcome::Applied);
        let granted = requesting.await.unwrap();
        assert!(
            !granted || asm.freshness.deadline(&newcomer, SOURCE).is_some(),
            "granted, and no deadline"
        );
    }

    /// D: an install that rebuilds a queryable trusted service makes what
    /// every actor holds from it unknown, and gives each actor behind a live
    /// visa a change deadline, holder or not. Here neither end of the visa
    /// holds anything from the service, and the new policy still allows it.
    #[tokio::test]
    async fn test_an_install_that_rebuilds_a_source_gives_non_holders_a_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, visa) = never_fixture(dir.path(), false).await;
        crate::journal::install::tests::install_policy(
            &asm,
            crate::test_helpers::make_trusted_services_policy_never(
                &[attrfile_spec(7200)],
                &[("svc:web", 80)],
                ("user.color", "blue"),
            ),
        )
        .await;
        assert!(!revoked(&asm, node, visa).await, "the visa is kept");
        for end in [fixture_client(), fixture_provider()] {
            assert!(!asm.freshness.is_fresh(&end, SOURCE), "{end} is unknown");
            assert!(
                asm.freshness.deadline(&end, SOURCE).is_some(),
                "{end} has a deadline"
            );
        }
    }

    /// What a refresh writes keeps an identity key registered when the
    /// service still vends its attribute: it is replaced in place, not
    /// removed and added again.
    #[test]
    fn test_a_refresh_keeps_a_still_vended_identity_key_registered() {
        let vended = |key: &str, value: &str| {
            AttributeSource::new(SOURCE)
                .builder(key)
                .expires_in(Duration::from_secs(600))
                .value(value)
        };
        let mut held = Actor::new();
        held.add_attribute(vended("user.color", "red")).unwrap();
        held.add_attribute(vended(key::USER_AUTHORITY, SOURCE))
            .unwrap();
        held.add_identity_key(usize::MAX, key::USER_AUTHORITY)
            .unwrap();
        let written = refreshed_actor(&held, SOURCE, &[vended("user.color", "red")]);
        assert!(
            written
                .identity_keys_iter()
                .any(|key| key == key::USER_AUTHORITY),
            "the identity key stays registered"
        );
    }

    /// What a refresh writes from a service: what it vends now replaces what
    /// the actor held from it, so a value it no longer vends goes; what the
    /// actor holds from another source stays; a service vending `user.*`
    /// attributes installs itself as the authority unless another source
    /// already is (a decorating store does not displace the authenticator),
    /// and the authority it installed goes with what it held.
    #[test]
    fn test_a_refreshed_actor_replaces_what_the_service_vended() {
        let vended = |key: &str, value: &str| {
            AttributeSource::new(SOURCE)
                .builder(key)
                .expires_in(Duration::from_secs(600))
                .value(value)
        };
        let mut held = Actor::new();
        held.add_attribute(vended("user.color", "red")).unwrap();
        held.add_attribute(vended("user.badge", "b-1")).unwrap();
        held.add_attribute(
            AttributeSource::new("other")
                .builder("device.team")
                .expires_in(Duration::from_secs(600))
                .value("ops"),
        )
        .unwrap();

        let written = refreshed_actor(&held, SOURCE, &[vended("user.color", "blue")]);
        assert_eq!(
            written.get_attribute("user.color").unwrap().get_value(),
            ["blue"]
        );
        assert!(written.get_attribute("user.badge").is_none(), "pruned");
        assert!(written.get_attribute("device.team").is_some(), "kept");
        let authority = written.get_attribute(key::USER_AUTHORITY).unwrap();
        assert_eq!(authority.get_value(), [SOURCE], "installed");

        let gone = refreshed_actor(&written, SOURCE, &[]);
        assert!(
            gone.get_attribute(key::USER_AUTHORITY).is_none(),
            "the authority goes with what it held"
        );

        let mut authenticated = held.clone();
        authenticated
            .add_attribute(
                AttributeSource::new("google")
                    .builder(key::USER_AUTHORITY)
                    .expires_in(Duration::from_secs(600))
                    .value("google"),
            )
            .unwrap();
        let decorated = refreshed_actor(&authenticated, SOURCE, &[vended("user.color", "red")]);
        assert_eq!(
            decorated
                .get_attribute(key::USER_AUTHORITY)
                .unwrap()
                .get_value(),
            ["google"],
            "a decorating store does not displace the authenticator"
        );
        assert_eq!(
            values_from(
                &refreshed_actor(
                    &held,
                    SOURCE,
                    &[vended("user.color", "red"), vended("user.badge", "b-1"),]
                ),
                SOURCE
            )
            .into_iter()
            .filter(|(key, _)| key != key::USER_AUTHORITY)
            .collect::<BTreeMap<_, _>>(),
            values_from(&held, SOURCE),
            "an identical re-vend changes no value"
        );
    }
}
