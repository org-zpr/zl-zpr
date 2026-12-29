//! Attribute refresh results and change deadlines on the applier
//! (`docs/VS_CONTROL_JOURNAL.md`, "Attribute refresh" and "Attribute change
//! notices"; org-zpr/zl-zipline#360).
//!
//! The housekeeper enriches an actor ([crate::trusted_services::enrich]) and
//! queues what came back as a [Refresh]; it never writes the actor itself.
//! The plan decides on the actor as stored then: the result is superseded if
//! the actor left, its session moved on, the policy no longer declares the
//! queryable services it asked, an enrichment at least as recent is held, or
//! it does not make the actor fresh ([crate::attr_refresh::admits]: an input
//! it used was invalidated after it began, it was asked by other lookup
//! identities than the actor's anchors give now or by a claim that is no
//! longer fresh, or it is past its validity). Otherwise it writes the actor
//! with what the services vend now, replacing everything they vended before,
//! revokes the visas that would outlive its validity, and the apply records
//! the enrichment ([crate::freshness::Freshness::accept]) and settles the
//! actor's deadline ([settle]).
//!
//! A change deadline that passes while the actor is still unknown is queued
//! as [AttributesUnknown]: unknown means no, so it revokes the actor's
//! visas unjudged, but for its core visas (if only claims of a
//! credential-borne service are unknown, it judges them as a visa request
//! would, both ends). Neither operation fetches anything.
//!
//! Every accepted refresh of a node judges its approval under the current
//! policy, whether or not its values changed: an install keeps a node whose
//! attributes are unknown unjudged, so this is where its membership is
//! decided.
//!
//! Either one raises the in-progress mark over the actor only when it can
//! revoke a visa, decided before the mark goes up: a refresh whose values
//! are what the actor holds, whose validity is no shorter than the one
//! held, and whose node (if it is one) the policy still approves, revokes
//! nothing.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

use libeval::actor::Actor;
use libeval::attribute::Attribute;
use libeval::eval::EvalContext;
use tracing::{debug, info, warn};

use super::disconnect::{Alongside, Teardown, apply_teardown, docked_adapters, plan_teardown};
use super::install::rejected_by;
use super::mark::Scope;
use super::reauthorize::{no_longer_allowed, registered_vss_port, revokes};
use super::{About, Bound, Committed, Invalidated, OpKind, Operation, Outcome, Requester};
use crate::actor_attributes::restamp_services;
use crate::assembly::Assembly;
use crate::attr_refresh::{admits, credential, judged, never_looked_up, settled};
use crate::connection_control::actor_session;
use crate::core_visas::is_core_flow;
use crate::db::{ActorChange, DbOp, HeldActorWrites, HeldVisaWrites, VisaRevocation};
use crate::error::{ServiceError, StoreError};
use crate::freshness::{Enrichment, PAST_VALIDITY};
use crate::logging::targets::JOURNAL;

use crate::trusted_services::is_anchor;
use crate::visa_mgr::{BOOTSTRAP_VISA_ZPL, visa_verdict};
use crate::visareq_worker::judged_for_visa;

/// What the queryable trusted services vend for the actor at `actor` now:
/// the housekeeper's enrichment of it in its session `session`.
#[derive(Debug, Clone)]
pub struct Refresh {
    pub actor: IpAddr,
    pub session: Option<String>,
    pub enrichment: Enrichment,
}

/// The change deadline `deadline` for the actor at `actor` has passed, as
/// the housekeeper read it, in the actor's session `session`.
#[derive(Debug, Clone)]
pub struct AttributesUnknown {
    pub actor: IpAddr,
    pub session: Option<String>,
    pub deadline: SystemTime,
}

/// Why a refresh result or a deadline writes nothing, for the operation's
/// outcome.
pub const ACTOR_GONE: &str = "the actor is gone";
pub const SESSION_MOVED: &str = "the actor's session has moved on";
pub const NOT_NEWER: &str = "an enrichment at least as recent is held";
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

/// A refresh result for tests: the published queryable services vending
/// `attrs` for the actor at `addr`, enriched in `session` from `fetched_at`
/// on by the lookup identities of its stored anchors, and holding as their
/// answers would (the soonest expiry, or a store's answer lifetime for an
/// empty answer).
#[cfg(test)]
pub(crate) fn refresh_for_tests(
    asm: &Assembly,
    addr: IpAddr,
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
        .map(|actor| {
            crate::trusted_services::anchor_identities(
                &policy.lookup_identity_keys(),
                actor.attrs_iter(),
                |s| credential(asm, s),
            )
        })
        .unwrap_or_default();
    let mut sources = asm.ts_mgr.queryable_sources();
    sources.sort_unstable();
    // The user authority the answers derive, as the enrichment derives it.
    let mut authority = asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(&addr)
        .ok()
        .and_then(|actor| {
            actor
                .get_attribute(libeval::attribute::key::USER_AUTHORITY)
                .cloned()
        })
        .filter(|held| crate::attr_refresh::credential(asm, held.get_source()))
        .and_then(|held| held.get_value().first().cloned());
    let mut attrs = attrs;
    for source in &sources {
        let answer: Vec<Attribute> = attrs
            .iter()
            .filter(|attr| attr.get_source() == source)
            .cloned()
            .collect();
        if let Some(derived) =
            crate::trusted_services::derive_user_authority(source, &answer, authority.as_deref())
        {
            authority = Some(source.clone());
            attrs.push(derived);
        }
    }
    let valid_until = sources
        .iter()
        .filter_map(|source| asm.ts_mgr.published(source))
        .filter_map(|store| {
            let lookup = store.lookup()?;
            let answer: Vec<Attribute> = attrs
                .iter()
                .filter(|attr| attr.get_source() == store.get_source_id())
                .cloned()
                .collect();
            let empty_until = now + lookup.empty_answer_lifetime();
            Some(crate::trusted_services::Answer::new(answer, empty_until).valid_until)
        })
        .min();
    Refresh {
        actor: addr,
        session: session.map(str::to_string),
        enrichment: Enrichment {
            fetched_at,
            sources,
            identities,
            attrs,
            valid_until,
            credentials: Vec::new(),
            vouched: asm.freshness.validations(&addr),
        },
    }
}

/// Clear the change deadline of `actor`, as written at an apply that
/// accepted an enrichment, if nothing it holds is unknown now
/// ([crate::attr_refresh::settled]): the enrichment met it. Only the
/// applier calls this, right after [crate::freshness::Freshness::accept].
pub(crate) fn settle(asm: &Assembly, actor: &Actor) {
    let Some(addr) = actor.get_zpr_addr() else {
        return;
    };
    if let Some(deadline) = asm.freshness.deadline(addr)
        && settled(asm, actor, SystemTime::now())
    {
        asm.freshness.clear_deadline(*addr, deadline);
    }
}

/// The values `actor` holds that are not anchors (`credential` names the
/// credential-borne services), by key, without their expiry: what a refresh
/// compares to decide whether it can revoke a visa.
fn vended_values(
    actor: &Actor,
    credential: impl Fn(&str) -> bool,
) -> BTreeMap<String, Vec<String>> {
    actor
        .attrs_iter()
        .filter(|attr| !is_anchor(attr, &credential))
        .map(|attr| (attr.get_key().to_string(), attr.get_value().to_vec()))
        .collect()
}

/// `held` with everything that is not an anchor (`credential` names the
/// credential-borne services) replaced by `vended`, what the queryable
/// services vend now with the user authority it derives
/// ([crate::trusted_services::enrich]): nothing a service vended before is
/// carried over. What is vended again is replaced in place, so an identity
/// key it names stays registered; only what is no longer vended is removed.
fn refreshed_actor(held: &Actor, vended: &[Attribute], credential: impl Fn(&str) -> bool) -> Actor {
    let mut actor = held.clone();
    let dropped: Vec<String> = held
        .attrs_iter()
        .filter(|attr| !is_anchor(attr, &credential))
        .map(|attr| attr.get_key().to_string())
        .filter(|key| !vended.iter().any(|attr| attr.get_key() == key))
        .collect();
    for key in &dropped {
        actor.remove_attribute(key);
    }
    for attr in vended {
        if let Err(e) = actor.add_attribute(attr.clone()) {
            warn!(target: JOURNAL, "refresh of {:?}: an attribute is not kept: {e}", held.get_zpr_addr());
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
    /// The actor it writes, which the apply settles ([settle]).
    written: Option<Actor>,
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
/// apply.
///
/// Whether it can revoke is decided first, from memory ([decide_refresh]):
/// a result whose values from the service differ from what the actor holds
/// (one changed, went or came) can, so can one that changes the services
/// the actor is granted, and so can one whose node the policy no longer
/// approves on it. Only then does the mark go up over the actor (over
/// its docked adapters and its links too for a node the policy rejects), and
/// the plan judges its live visas against the actor it writes, or tears the
/// node down.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run_refresh(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &Refresh,
) -> Result<Committed, StoreError> {
    let addr = request.actor;
    // Decided from memory before the mark: whether it applies, whether it
    // changes a value or the services granted, and whether the policy
    // rejects the node. Nothing else writes the actor or the policy
    // meanwhile: only the applier does.
    //
    // A change of services alone judges the visas again too, whether a
    // service went or came: visas are judged again when anything they are
    // judged on changes. A visa to a service the actor no longer offers is
    // no longer allowed. A service it gains can refuse one as well: a
    // policy, a deny included, applies only where the destination provides
    // its service (libeval's `actor_provides_service`), so a gained service
    // can bring in a deny that covers a live visa's port.
    let decided = decide_refresh(asm, request);
    let changes = decided.as_ref().is_ok_and(|decided| {
        let credential = |source: &str| credential(asm, source);
        let services = |actor: &Actor| {
            actor
                .services_iter()
                .map(str::to_string)
                .collect::<HashSet<_>>()
        };
        vended_values(&decided.held, credential) != vended_values(&decided.written, credential)
            || services(&decided.written) != services(&decided.held)
    });
    let shortens = decided.is_ok() && shortens(asm, &addr, &request.enrichment);
    let rejected = decided.as_ref().is_ok_and(|decided| decided.rejected);
    // The adapters docked at a node the policy rejects, which its teardown
    // takes; read for no other refresh.
    let docked = if rejected {
        docked_adapters(asm, &addr).await
    } else {
        Ok(None)
    };
    let vss_port = if changes || shortens {
        registered_vss_port(asm, addr).await
    } else {
        None
    };
    let _in_progress = match &docked {
        Ok(Some(docked)) => asm.journal.mark.begin_removal(
            std::iter::once(addr)
                .chain(docked.iter().copied())
                .collect(),
            asm.topo_mgr.link_pairs_of([&addr]),
        ),
        _ if changes || shortens => vec![asm.journal.mark.begin(Scope::Actors([addr].into()))],
        _ => Vec::new(),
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
        (Ok(Decided { held, written, .. }), Ok(docked)) => plan_refresh(
            asm,
            request,
            &held,
            written,
            Revisits { changes, shortens },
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
        cause: None,
        invalidated: (changes || shortens || rejected)
            .then(|| Invalidated::Actors(vec![addr], revoked)),
    };
    let mut ops = std::mem::take(&mut plan.ops);
    if let Some(teardown) = plan.teardown.as_mut() {
        ops.append(&mut teardown.ops);
    }
    // A plan that applies is decided on the answer, which holds only until
    // its validity: an attempt after that commits the supersession instead.
    let committed = match match request.enrichment.valid_until {
        Some(until) if outcome == Outcome::Applied => {
            let bound = Bound {
                until,
                past: Outcome::Superseded(PAST_VALIDITY.into()),
            };
            asm.journal
                .commit_bounded(op, outcome.clone(), about, ops, bound)
                .await
        }
        _ => asm.journal.commit(op, outcome.clone(), about, ops).await,
    } {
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

    if committed.outcome == Outcome::Applied {
        if let Some(teardown) = plan.teardown {
            apply_teardown(asm, teardown, &actor_writes, &visa_writes);
            info!(target: JOURNAL, "refresh of {addr}: the node is no longer approved by policy, disconnected it, {revoked} visas revoked (journal position {})", committed.position);
        } else {
            if let Some(actors) = plan.actors {
                actor_writes.apply(actors);
            }
            if let Some(visas) = plan.visas {
                visa_writes.apply(visas);
            }
            asm.freshness.accept(addr, &request.enrichment);
            if let Some(written) = &plan.written {
                settle(asm, written);
            }
            info!(target: JOURNAL, "refreshed {addr} enriched at {}, {} values, {revoked} visas revoked (journal position {})", request.enrichment.fetched_at, if changes { "changed" } else { "same" }, committed.position);
        }
    } else {
        debug!(target: JOURNAL, "refresh of {addr} at position {}: {:?}", committed.position, committed.outcome);
    }
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &op.id.gate_addr(),
        crate::visareq_worker::race_gate::Point::AfterApply,
    )
    .await;
    Ok(committed)
}

/// What [decide_refresh] decided for a refresh result that applies.
struct Decided {
    /// The actor as stored.
    held: Actor,
    /// The actor the result writes: the attributes as vended, with the
    /// services they grant as judged ([decide_refresh]).
    written: Actor,
    /// Whether the actor is a node the current policy does not approve as
    /// judged: the result tears it down.
    rejected: bool,
}

/// Whether the refresh result applies, from memory, and if so what it
/// decides ([Decided]). It judges the actor as the install does: the actor
/// as written seen through [judged] (its credential-borne claims that are
/// not fresh marked expired; a refresh validates no claim), its services
/// computed on that view first, then a node's approval on the same view,
/// under one policy value. Only the services are carried onto the actor
/// written; the marks are derived from freshness again by every later
/// decision. A node is judged whether or not its values changed: an install
/// kept it unjudged if its attributes were unknown then. The policy cannot
/// move before the plan, as installs are applier operations too. It does
/// not apply if an enrichment at least as recent is held, or if it does not
/// make the stored actor fresh now ([crate::attr_refresh::admits]): it
/// asked other queryable services than the policy declares now (it would
/// write what an undeclared one vended), an input it used was invalidated
/// after it began, it was asked by other lookup identities than the actor's
/// anchors give under the current policy (an in-place login or logout
/// changes them without a new session) or by a claim that is no longer
/// fresh, or it is past its validity. Either way it writes nothing, so no
/// node approval is re-run on it, the actor stays unknown, and the refresher
/// enriches it again.
fn decide_refresh(asm: &Assembly, request: &Refresh) -> Result<Decided, Outcome> {
    let held = stored_in_session(asm, &request.actor, request.session.as_deref())?;
    let enrichment = &request.enrichment;
    if asm
        .freshness
        .fetched_at(&request.actor)
        .is_some_and(|held| held >= enrichment.fetched_at)
    {
        return Err(Outcome::Superseded(NOT_NEWER.into()));
    }
    admits(asm, &held, enrichment, SystemTime::now())
        .map_err(|why| Outcome::Superseded(why.into()))?;
    let credential = |source: &str| credential(asm, source);
    let mut written = refreshed_actor(&held, &enrichment.attrs, credential);
    // Services first, then approval, on the judged view (zl-zipline#273): a
    // node judged with services its attributes no longer grant would be
    // rejected for offering them, and a stale claim grants nothing.
    let policy = asm.policy_mgr.get_current();
    let mut as_judged = judged(asm, &written);
    restamp_services(&policy, &mut as_judged);
    written.set_services(as_judged.services_iter().map(str::to_string).collect());
    let rejected = held.is_node() && rejected_by(&EvalContext::new(policy), &as_judged);
    Ok(Decided {
        held,
        written,
        rejected,
    })
}

/// Which of the actor's live visas a refresh result's plan judges again:
/// all of them if it `changes` a value or the services, and those that would outlive its
/// validity if it `shortens` the one held.
struct Revisits {
    changes: bool,
    shortens: bool,
}

/// Plan a refresh result that applies to `held`, the actor as stored: write
/// `written`, with the services [decide_refresh] computed, unless it no
/// longer makes the actor fresh. Time is the one input that can have moved since
/// the decision ([decide_refresh]), while the plan waited for the docked
/// adapters, the registration and the holds (only the applier writes the
/// rest), so the predicate is asked again with the time read now: an answer
/// that expired meanwhile is superseded, and no node is torn down on it. A
/// node the policy no longer approves on the actor as judged
/// ([decide_refresh]) is torn down with the adapters `docked` at it, read
/// only for such a node. Otherwise, if it changes a value or the services, the live visas
/// the policy no longer allows with the actor as written are revoked,
/// judged with the claims it holds from a credential-borne service that are
/// not fresh marked expired. If it shortens the validity held, the live visas that would
/// outlive the new one are revoked too ([and_outliving]). `vss_port` is as for
/// [no_longer_allowed].
#[allow(clippy::too_many_arguments)]
fn plan_refresh(
    asm: &Assembly,
    request: &Refresh,
    held: &Actor,
    written: Actor,
    Revisits { changes, shortens }: Revisits,
    docked: Option<&[IpAddr]>,
    vss_port: Option<u16>,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) -> RefreshPlan {
    let addr = request.actor;
    if let Err(why) = admits(asm, held, &request.enrichment, SystemTime::now()) {
        return RefreshPlan::none(Outcome::Superseded(why.into()));
    }
    if let Some(docked) = docked {
        info!(target: JOURNAL, "refresh of {addr}: the node is no longer approved by policy");
        return match plan_teardown(
            asm,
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
    let mut revoked = Vec::new();
    if changes {
        // The visas are judged on the actor as written, with the claims it
        // holds from a credential-borne service that are not fresh marked
        // expired: what the queryable services vend is this enrichment.
        let judged = judged(asm, &written);
        revoked = no_longer_allowed(asm, visa_writes, &judged, vss_port, true);
    }
    if shortens {
        revoked = and_outliving(
            asm,
            visa_writes,
            revoked,
            &request.enrichment,
            addr,
            vss_port,
        );
    }
    let visas = if changes || shortens {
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
        written: Some(written),
    }
}

/// Whether accepting `enrichment` for the actor at `addr` may shorten what
/// it is known for: it has a validity (it asked a queryable service), and
/// that is sooner than the one held, or none is held. A visa granted on the
/// actor is capped at the validity held then
/// (`visareq_worker`), so a live visa may then outlive the new one
/// ([and_outliving]). Read from memory before the mark goes up: only the
/// applier writes freshness. Every operation that accepts an enrichment over
/// an actor that can hold live visas asks it (a refresh result, a
/// reauthorize, a join at the address the node carries).
pub(super) fn shortens(asm: &Assembly, addr: &IpAddr, enrichment: &Enrichment) -> bool {
    enrichment.valid_until.is_some_and(|new| {
        asm.freshness
            .valid_until(addr)
            .is_none_or(|held| new < held)
    })
}

/// `revoked`, the live visas of the actor at `addr` an operation revokes,
/// with those that expire after the validity of `enrichment`, which it
/// accepts, each once: a visa cannot outlive what its actors are known for.
/// Its core visas (`vss_port` as for [no_longer_allowed]) and bootstrap
/// visas are kept: they follow its join and its peering, not its
/// attributes, and the visa path never issued them. Asked by every
/// operation whose enrichment [shortens] the validity held.
pub(super) fn and_outliving(
    asm: &Assembly,
    visa_writes: &HeldVisaWrites<'_>,
    mut revoked: Vec<u64>,
    enrichment: &Enrichment,
    addr: IpAddr,
    vss_port: Option<u16>,
) -> Vec<u64> {
    if let Some(valid_until) = enrichment.valid_until {
        revoked.extend(
            visa_writes
                .live_visas_of_expiring_after(&addr, valid_until)
                .into_iter()
                .filter(|(_, metadata)| {
                    metadata.zpl != BOOTSTRAP_VISA_ZPL
                        && !is_core_flow(asm, &addr, vss_port, metadata)
                })
                .map(|(id, _)| id),
        );
    }
    revoked.sort_unstable();
    revoked.dedup();
    revoked
}

/// Carry out the deadline `op` asks for on the applier: plan, commit, apply.
///
/// It is superseded, with no mark, if another deadline is stored for the
/// actor, if the actor is never looked up, if it left or moved to another
/// session, or if nothing it holds is unknown by now (an enrichment landed
/// in time). The deadline is cleared then only if the actor is fresh,
/// never looked up, or gone: one superseded because the session moved stays
/// while the actor is unknown, and fires against the new session.
/// Otherwise the mark goes up over the actor, and unknown means no: if the
/// actor is not fresh the plan revokes its live visas unjudged, whatever it
/// holds, nothing included ([revoked_unjudged]), as it does for an actor
/// whose record does not decode. If only claims of a credential-borne
/// service (OIDC) are unknown, it revokes those the policy no longer allows,
/// judged as every recheck judges ([no_longer_allowed]): its claims that are
/// not fresh marked expired ([crate::visareq_worker::judged_for_visa]), and
/// a visa whose other end fails the one predicate revoked unjudged. Either
/// way its core visas are
/// kept and its bootstrap visas are judged by their peering ([revokes]); a
/// node keeps its join (its membership is decided only by a refresh
/// result). The apply clears the deadline.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run_attributes_unknown(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &AttributesUnknown,
) -> Result<Committed, StoreError> {
    let addr = request.actor;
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
            let judged = stored
                .as_ref()
                .map(|actor| judged_for_visa(asm, actor, true));
            let revoked = match judged {
                Some(Ok(judged)) => {
                    no_longer_allowed(asm, &visa_writes, &judged.actor, vss_port, true)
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
        cause: None,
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
        asm.freshness.clear_deadline(addr, request.deadline);
        info!(target: JOURNAL, "attributes of {addr} unknown past their deadline, {revoked} visas revoked (journal position {})", committed.position);
    } else {
        // A deadline that is moot goes: the actor is fresh (the enrichment
        // that made it so would have met it), never looked up, or gone. One
        // superseded because the actor's session moved stays while the
        // actor is unknown, and fires against the new session; another one
        // stored, or one whose operation was refused, stays too.
        if matches!(&outcome, Outcome::Superseded(reason) if [FRESH, NEVER_LOOKED_UP, ACTOR_GONE].contains(&reason.as_str()))
        {
            asm.freshness.clear_deadline(addr, request.deadline);
        }
        debug!(target: JOURNAL, "attributes-unknown deadline of {addr} at position {}: {:?}", committed.position, committed.outcome);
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
    if asm.freshness.deadline(&request.actor) != Some(request.deadline) {
        return Err(Outcome::Superseded(DEADLINE_MOVED.into()));
    }
    // No operation stores a deadline for it (`journal::notice`); kept for
    // the one that would, so its visas are never revoked for this.
    if never_looked_up(asm, &request.actor) {
        return Err(Outcome::Superseded(NEVER_LOOKED_UP.into()));
    }
    match stored_in_session(asm, &request.actor, request.session.as_deref()) {
        Ok(actor) if settled(asm, &actor, SystemTime::now()) => {
            Err(Outcome::Superseded(FRESH.into()))
        }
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
                    is_core_flow(asm, &node, port, metadata)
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
        attr_visa_fixture, attrfile_spec, fixture_client, fixture_provider, give_attrfile_attr,
        install_policy, node_visas, revoked, revoked_on,
    };
    use crate::journal::{OpId, Outcome};
    use crate::test_helpers::stored_attr;
    use crate::visareq_worker::race_gate;
    use libeval::attribute::{AttributeSource, key};
    use std::time::Duration;

    const SOURCE: &str = "attrfile";

    /// The stored actor at `addr`.
    fn stored(asm: &Assembly, addr: &IpAddr) -> Actor {
        asm.actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(addr)
            .unwrap()
    }

    /// A refresh of the actor at `addr` vending `color` from [SOURCE] for an
    /// hour, as the fixture's store does, fetched in its session from the
    /// position applied now.
    fn refresh_to(asm: &Assembly, addr: IpAddr, color: &str) -> Refresh {
        refresh_vending(
            asm,
            addr,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires_in(Duration::from_secs(3600))
                    .value(color),
            ],
        )
    }

    /// A refresh of the actor at `addr` vending `attrs`, enriched in its
    /// session from the position applied now.
    fn refresh_vending(asm: &Assembly, addr: IpAddr, attrs: Vec<Attribute>) -> Refresh {
        let session = actor_session(&stored(asm, &addr)).map(str::to_string);
        refresh_for_tests(asm, addr, session.as_deref(), asm.journal.applied(), attrs)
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
        assert!(crate::test_helpers::fresh(&asm, &client));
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
        let fetched_at = request.enrichment.fetched_at;
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(!asm.journal.mark.overlapped_endpoints(start, &[client]));
        drop(reading);
        assert!(!revoked(&asm, node, visa).await);
        assert_eq!(asm.freshness.fetched_at(&client), Some(fetched_at));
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
        let reading = asm.journal.mark.read();
        let start = reading.start();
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

    /// A policy declaring [SOURCE] with answers valid for `secs` (another
    /// `secs` than the current one rebuilds the store), whose node join
    /// admits only a node whose `user.color` is `color`.
    fn joining(secs: u32, color: &str) -> Vec<u8> {
        crate::test_helpers::make_trusted_services_policy_joining(
            &[attrfile_spec(secs)],
            &[("svc:web", 80)],
            Some(("user.color", "red")),
            Some(("user.color", color)),
        )
    }

    /// The fixture's node, holding red from [SOURCE], under a policy whose
    /// node join admits only a red node.
    async fn red_node_fixture(dir: &std::path::Path) -> (Arc<Assembly>, IpAddr) {
        let (asm, _attrs, node, _visa) = attr_visa_fixture(Arc::new(FakeDb::new()), dir).await;
        give_attrfile_attr(&asm, node).await;
        asm.policy_mgr
            .update_policy_from_container_bytes(joining(3600, "red"))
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
        assert!(!crate::test_helpers::fresh(&asm, &client), "still unknown");
    }

    /// A connected node whose attributes are unknown at their deadline keeps
    /// its join, its core visas and its bootstrap visas as its peering
    /// decides: its membership is decided only by a refresh result. Its other
    /// visas follow the actor rule.
    #[tokio::test]
    async fn test_a_node_with_unknown_attributes_keeps_its_join_at_the_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let [vsapi, vss, reply, _bootstrap, _other] = node_visas(&asm, node).await;
        let deadline = SystemTime::now();
        let session = actor_session(&stored(&asm, &node)).map(str::to_string);
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        // The deadline as the housekeeper reads it once passed.
        let deadline = asm.freshness.deadline(&node).unwrap_or(deadline);
        let outcome = attributes_unknown(
            &asm,
            AttributesUnknown {
                actor: node,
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
        assert!(!revoked.contains(&reply), "the VSS reply visa is kept");
        assert_eq!(asm.freshness.deadline(&node), None, "the deadline is met");
    }

    /// An install keeps a node whose attributes are unknown, unjudged: here
    /// its store's answer is past its validity, and no refresh replaced it
    /// (the store is down). The expired value matches no join policy, yet
    /// an install the node's next refresh may well pass keeps it: it keeps
    /// its join, its core visas and the services it holds, and its other
    /// visas are revoked unjudged. Only a refresh result decides its
    /// membership (zl-zipline#360).
    #[tokio::test]
    async fn test_an_install_keeps_a_node_whose_answer_expired_unjudged() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let request = refresh_vending(
            &asm,
            node,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires_in(Duration::from_millis(200))
                    .value("red"),
            ],
        );
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        let [vsapi, vss, reply, _bootstrap, other] = node_visas(&asm, node).await;
        // Services the install would recalculate if it judged the node.
        let mut held = stored(&asm, &node);
        held.set_services(["svc-gone".to_string()].into());
        asm.actor_mgr
            .update_actor(&held, &Default::default())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!crate::test_helpers::fresh(&asm, &node), "setup: expired");

        install_policy(&asm, joining(3600, "red")).await;

        assert!(asm.topo_mgr.has_node(&node), "the node keeps its join");
        assert_eq!(stored(&asm, &node), held, "and its actor, as held");
        let revoked = revoked_on(&asm, &node).await;
        assert!(!revoked.contains(&vsapi), "the VS-API visa is kept");
        assert!(!revoked.contains(&vss), "the VSS visa is kept");
        assert!(!revoked.contains(&reply), "the VSS reply visa is kept");
        assert!(revoked.contains(&other), "the other visa is revoked");
        crate::test_helpers::assert_kept_unknown_node_is_due(&asm, &node);
    }

    /// A node an install kept unjudged, its attributes unknown, is judged by
    /// its next accepted refresh under the current policy, whether or not
    /// the values changed: here the install rebuilds the node's store and
    /// admits only a blue node, and the refresh returns the red the node
    /// held. It tears the node down.
    #[tokio::test]
    async fn test_a_refresh_judges_a_node_an_install_kept_unjudged() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let request = refresh_to(&asm, node, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);

        install_policy(&asm, joining(7200, "blue")).await;
        crate::test_helpers::assert_kept_unknown_node_is_due(&asm, &node);

        let request = refresh_to(&asm, node, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_none(),
            "the refresh tears the node down"
        );
        assert!(!asm.topo_mgr.has_node(&node));
    }

    /// Whether the node at `node` and its actor are gone.
    async fn torn_down(asm: &Assembly, node: &IpAddr) -> bool {
        let actor = asm.actor_mgr.get_actor_by_zpr_addr(node).await.unwrap();
        actor.is_none() && !asm.topo_mgr.has_node(node)
    }

    /// A trusted service an install drops is absent, not unknown: what it
    /// vouched for is unvouched under the candidate (zl-zipline#366), and
    /// nothing will refresh it. So the install judges a node whose join
    /// rested on it, here under a candidate that declares no queryable
    /// service at all, which no refresh would ever reach, and admits only a
    /// blue node. It tears the red node down.
    #[tokio::test]
    async fn test_an_install_dropping_every_queryable_service_judges_its_nodes() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let request = refresh_to(&asm, node, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);

        let candidate = crate::test_helpers::make_trusted_services_policy_joining(
            &[],
            &[("svc:web", 80)],
            Some(("user.color", "red")),
            Some(("user.color", "blue")),
        );
        install_policy(&asm, candidate).await;
        assert!(torn_down(&asm, &node).await, "the install tears it down");
    }

    /// As above, with another queryable service still declared that the node
    /// holds nothing from, and vending `user.color` too, and a candidate that
    /// still admits a red node: only a red the declared service vends itself
    /// could, so the red the node holds from the dropped service does not
    /// (zl-zipline#366). The install tears the node down rather than leave
    /// it until its answer's validity ends.
    #[tokio::test]
    async fn test_an_install_dropping_a_nodes_service_judges_it() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let request = refresh_to(&asm, node, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);

        std::fs::write(dir.path().join("otherfile.json"), "{}").unwrap();
        let candidate = crate::test_helpers::make_trusted_services_policy_joining(
            &[crate::test_helpers::TrustedServiceSpec {
                id: "otherfile",
                ..attrfile_spec(3600)
            }],
            &[("svc:web", 80)],
            Some(("user.color", "red")),
            Some(("user.color", "red")),
        );
        install_policy(&asm, candidate).await;
        assert!(torn_down(&asm, &node).await, "the install tears it down");
    }

    /// The install asks the one predicate with the queryable services both
    /// policies declare. Here the node's answer is past its validity before
    /// an install that declares no queryable service and admits only a blue
    /// node: under the published policy the node is unknown, but no service
    /// is left to refresh it after the publish, so it would never be judged.
    /// With none in both policies it is fresh to the install, which judges it
    /// on the red it holds and tears it down.
    #[tokio::test]
    async fn test_an_install_dropping_every_queryable_service_judges_a_stale_node() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let request = refresh_vending(
            &asm,
            node,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires_in(Duration::from_millis(200))
                    .value("red"),
            ],
        );
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!crate::test_helpers::fresh(&asm, &node), "setup: expired");

        let candidate = crate::test_helpers::make_trusted_services_policy_joining(
            &[],
            &[("svc:web", 80)],
            Some(("user.color", "red")),
            Some(("user.color", "blue")),
        );
        install_policy(&asm, candidate).await;
        assert!(torn_down(&asm, &node).await, "the install tears it down");
    }

    // ---- A trusted service keeps its kind under one id (zl-zipline#360). ----

    /// The credential-borne (OIDC) trusted service `idp`, vending `team` as
    /// `user.team`, its records valid for `secs` (another `secs` than the
    /// current one rebuilds it).
    fn idp_spec(secs: u32) -> crate::test_helpers::TrustedServiceSpec<'static> {
        crate::test_helpers::TrustedServiceSpec {
            id: "idp",
            api: "oidc",
            mappings: &["team -> user.team"],
            oidc: Some(crate::test_helpers::make_test_oidc_config()),
            ..attrfile_spec(secs)
        }
    }

    /// [SOURCE] re-declared as a credential-borne (OIDC) service under its
    /// own id, with an issuer of its own so it never collides with `idp`'s.
    fn attrfile_as_oidc() -> crate::test_helpers::TrustedServiceSpec<'static> {
        crate::test_helpers::TrustedServiceSpec {
            api: "oidc",
            oidc: Some(zpr::policy_types::OidcConfig {
                issuer: "https://attrfile.example".to_string(),
                ..crate::test_helpers::make_test_oidc_config()
            }),
            ..attrfile_spec(3600)
        }
    }

    /// A policy declaring `specs`, with `svc:web` open to red clients, whose
    /// node join admits only a node holding `node_cond`, if given.
    fn declaring(
        specs: &[crate::test_helpers::TrustedServiceSpec],
        node_cond: Option<(&str, &str)>,
    ) -> Vec<u8> {
        crate::test_helpers::make_trusted_services_policy_joining(
            specs,
            &[("svc:web", 80)],
            Some(("user.color", "red")),
            node_cond,
        )
    }

    /// Give the actor at `addr` a `user.team` of blue from `idp`, valid for
    /// an hour; validated now, as a login does, if `validated`.
    async fn give_idp_claim(asm: &Assembly, addr: IpAddr, validated: bool) {
        let mut actor = stored(asm, &addr);
        actor
            .add_attribute(
                AttributeSource::new("idp")
                    .builder("user.team")
                    .expires_in(Duration::from_secs(3600))
                    .value("blue"),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&actor, &Default::default())
            .await
            .unwrap();
        if validated {
            vouch(asm, addr, "idp", asm.journal.applied());
        }
    }

    /// An install that re-declares a queryable service as credential-borne
    /// under the same id is refused, and changes nothing: the freshness rules
    /// of the two kinds differ, so one id would mix them.
    #[tokio::test]
    async fn test_an_install_changing_a_services_kind_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let request = refresh_to(&asm, node, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        let [vsapi, vss, reply, bootstrap, other] = node_visas(&asm, node).await;
        let vinst = asm.policy_mgr.get_current().vinst();
        let held = stored(&asm, &node);

        let result = crate::journal::install::install(
            &asm,
            declaring(&[attrfile_as_oidc()], Some(("user.color", "red"))),
            OpId::mint(),
            Requester::Service("test"),
        )
        .await;
        let error = result.expect_err("the install is refused").to_string();
        for word in [SOURCE, "queryable", "credential-borne", "new id"] {
            assert!(error.contains(word), "{word:?} not in {error:?}");
        }
        assert_eq!(asm.policy_mgr.get_current().vinst(), vinst, "no policy");
        assert!(!crate::attr_refresh::credential(&asm, SOURCE), "same kind");
        assert!(asm.topo_mgr.has_node(&node), "the node is kept");
        assert_eq!(stored(&asm, &node), held, "and its actor");
        let revoked = revoked_on(&asm, &node).await;
        for visa in [vsapi, vss, reply, bootstrap, other] {
            assert!(!revoked.contains(&visa), "no visa is revoked");
        }
    }

    /// A rebuilt credential-borne service leaves nothing to refresh: its
    /// claims are invalidated at the install's position, so the install
    /// judges their holder with them expired. Here the node's join rests on
    /// its `idp` claim, which the install's rebuild of `idp` expires: it
    /// tears the node down.
    #[tokio::test]
    async fn test_an_install_rebuilding_a_credential_service_judges_its_holders() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let team = Some(("user.team", "blue"));
        asm.policy_mgr
            .update_policy_from_container_bytes(declaring(
                &[attrfile_spec(3600), idp_spec(3600)],
                team,
            ))
            .await
            .unwrap();
        give_idp_claim(&asm, node, true).await;
        assert!(crate::test_helpers::fresh(&asm, &node), "setup: fresh");

        install_policy(
            &asm,
            declaring(&[attrfile_spec(3600), idp_spec(7200)], team),
        )
        .await;
        assert!(torn_down(&asm, &node).await, "the install tears it down");
    }

    /// The install judges a node's approval as every decision judges an
    /// actor: with its credential-borne claims that are not fresh marked
    /// expired. Here the node's join rests on an `idp` claim never
    /// validated, under a candidate that keeps `idp` as it is: the install
    /// tears the node down.
    #[tokio::test]
    async fn test_an_install_judges_a_node_on_its_judged_claims() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let request = refresh_to(&asm, node, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        let specs = [attrfile_spec(3600), idp_spec(3600)];
        let team = Some(("user.team", "blue"));
        asm.policy_mgr
            .update_policy_from_container_bytes(declaring(&specs, team))
            .await
            .unwrap();
        give_idp_claim(&asm, node, false).await;
        assert!(crate::test_helpers::fresh(&asm, &node), "setup: fresh");

        let candidate = crate::test_helpers::make_trusted_services_policy_joining(
            &specs,
            &[("svc:web", 80), ("svc:db", 81)],
            Some(("user.color", "red")),
            team,
        );
        install_policy(&asm, candidate).await;
        assert!(torn_down(&asm, &node).await, "the install tears it down");
    }

    /// The invariant of an install's unknown set over each kind of change to
    /// the trusted services ([crate::test_helpers::assert_kept_unknown_node_is_due]):
    /// whatever the change, a node the install keeps with unknown attributes
    /// is due for a refresh after the publish. Each row runs with the node
    /// fresh, and with its answer past its validity, and states what the
    /// install does with the node, so a node wrongly judged or wrongly kept
    /// fails the row as well.
    #[tokio::test]
    async fn test_a_node_an_install_keeps_unknown_is_due_for_every_change() {
        let red = Some(("user.color", "red"));
        let published = [attrfile_spec(3600), idp_spec(3600)];
        let other = crate::test_helpers::TrustedServiceSpec {
            id: "otherfile",
            ..attrfile_spec(3600)
        };
        /// One kind of change: the candidate's trusted services, whether the
        /// install applies, whether it keeps the node, and whether a node it
        /// keeps is unknown after the publish when it was fresh before the
        /// install (every node it keeps is unknown when it was stale). After
        /// an add the node is unknown though the install judged it: it has
        /// not asked the added service yet.
        struct Row<'a> {
            name: &'a str,
            specs: Vec<crate::test_helpers::TrustedServiceSpec<'a>>,
            applies: bool,
            keeps: bool,
            unknown_after: bool,
        }
        let row = |name, specs, applies, keeps, unknown_after| Row {
            name,
            specs,
            applies,
            keeps,
            unknown_after,
        };
        let rows = [
            row(
                "add",
                vec![attrfile_spec(3600), idp_spec(3600), other],
                true,
                true,
                true,
            ),
            row("drop", vec![idp_spec(3600)], true, false, false),
            row(
                "rebuild queryable",
                vec![attrfile_spec(7200), idp_spec(3600)],
                true,
                true,
                true,
            ),
            row(
                "rebuild credential",
                vec![attrfile_spec(3600), idp_spec(7200)],
                true,
                true,
                false,
            ),
            row(
                "kind change",
                vec![attrfile_as_oidc(), idp_spec(3600)],
                false,
                true,
                false,
            ),
            row("none left", vec![], true, false, false),
        ];
        for Row {
            name,
            specs,
            applies,
            keeps,
            unknown_after,
        } in &rows
        {
            for stale in [false, true] {
                eprintln!("row: {name}, stale: {stale}");
                let dir = tempfile::tempdir().unwrap();
                std::fs::write(dir.path().join("otherfile.json"), "{}").unwrap();
                let (asm, node) = red_node_fixture(dir.path()).await;
                asm.policy_mgr
                    .update_policy_from_container_bytes(declaring(&published, red))
                    .await
                    .unwrap();
                // The red answer and the `idp` claim, as a login validates
                // them, the answer valid for `validity`.
                give_idp_claim(&asm, node, false).await;
                let validity = if stale {
                    Duration::from_millis(200)
                } else {
                    Duration::from_secs(3600)
                };
                let enrichment = crate::freshness::Enrichment {
                    credentials: vec!["idp".to_string()],
                    valid_until: Some(SystemTime::now() + validity),
                    ..crate::test_helpers::enrichment_of(&asm, &node, asm.journal.applied())
                };
                asm.freshness.accept(node, &enrichment);
                if stale {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }

                let result = crate::journal::install::install(
                    &asm,
                    declaring(specs, red),
                    OpId::mint(),
                    Requester::Service("test"),
                )
                .await;
                assert_eq!(result.is_ok(), *applies, "{result:?}");
                if !*keeps {
                    assert!(torn_down(&asm, &node).await, "the install tears it down");
                } else if stale || *unknown_after {
                    crate::test_helpers::assert_kept_unknown_node_is_due(&asm, &node);
                } else {
                    assert!(asm.topo_mgr.has_node(&node), "the install keeps it");
                    assert!(crate::test_helpers::fresh(&asm, &node), "known");
                }
            }
        }
    }

    /// A name reused across installs vouches for nothing it vouched for
    /// before: install 1 drops [SOURCE] (queryable), and its red stays
    /// stored on the node, which no join of install 1 rests on; install 2
    /// declares [SOURCE] again as credential-borne and admits only a red
    /// node. The red was never validated as a claim, so it counts as
    /// expired, and install 2 tears the node down.
    #[tokio::test]
    async fn test_a_reused_name_vouches_for_none_of_its_old_attributes() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let request = refresh_to(&asm, node, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);

        install_policy(&asm, declaring(&[], None)).await;
        assert!(asm.topo_mgr.has_node(&node), "install 1 keeps the node");
        assert!(
            crate::actor_attributes::holds_attributes_from(&stored(&asm, &node), SOURCE),
            "and the red it holds from the dropped service"
        );

        install_policy(
            &asm,
            declaring(&[attrfile_as_oidc()], Some(("user.color", "red"))),
        )
        .await;
        assert!(torn_down(&asm, &node).await, "install 2 tears it down");
    }

    // ---- A refresh judges a node as the install does (zl-zipline#360). ----

    /// The service `svc:s` (TCP 8443), which a join policy grants only on
    /// the attribute `(key, value)`, as [crate::test_helpers::make_trusted_services_policy_granting]
    /// takes it.
    fn granting_s(
        key: &'static str,
        value: &'static str,
    ) -> ((&'static str, &'static str), (&'static str, u16)) {
        ((key, value), ("svc:s", 8443))
    }

    /// Whether the stored actor at `addr` offers `svc:s`.
    fn offers_s(asm: &Assembly, addr: &IpAddr) -> bool {
        stored(asm, addr).services_iter().any(|s| s == "svc:s")
    }

    /// A refresh computes the node's services before it judges the node's
    /// approval, as the install does. Here the node joins on its red, and a
    /// second join grants it `svc:s` on a gold `user.tier`, both from
    /// [SOURCE]. A refresh vending the red without the gold keeps the node
    /// and its docked adapters, writes what it vends, and drops `svc:s`:
    /// judged with the `svc:s` it held, which no join grants it any more,
    /// the node would be torn down.
    #[tokio::test]
    async fn test_a_refresh_dropping_a_service_attribute_keeps_the_node() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let tiered = crate::test_helpers::TrustedServiceSpec {
            mappings: &["color -> user.color", "tier -> user.tier"],
            ..attrfile_spec(3600)
        };
        let red = Some(("user.color", "red"));
        asm.policy_mgr
            .update_policy_from_container_bytes(
                crate::test_helpers::make_trusted_services_policy_granting(
                    &[tiered],
                    &[("svc:web", 80)],
                    red,
                    red,
                    granting_s("user.tier", "gold"),
                ),
            )
            .await
            .unwrap();
        let vended = |key: &str, value: &str| {
            AttributeSource::new(SOURCE)
                .builder(key)
                .expires_in(Duration::from_secs(3600))
                .value(value)
        };
        let request = refresh_vending(
            &asm,
            node,
            vec![vended("user.color", "red"), vended("user.tier", "gold")],
        );
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(offers_s(&asm, &node), "setup: the gold grants svc:s");

        let request = refresh_vending(&asm, node, vec![vended("user.color", "red")]);
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(!torn_down(&asm, &node).await, "the node is kept");
        for adapter in [fixture_client(), fixture_provider()] {
            let actor = asm.actor_mgr.get_actor_by_zpr_addr(&adapter).await.unwrap();
            assert!(actor.is_some(), "and its docked adapter {adapter}");
        }
        assert!(!offers_s(&asm, &node), "it no longer offers svc:s");
        let held = stored(&asm, &node);
        assert_eq!(
            held.get_attribute("user.color")
                .map(|a| a.get_value().to_vec()),
            Some(vec!["red".to_string()]),
            "the red is written"
        );
        assert!(
            held.get_attribute("user.tier").is_none(),
            "the gold is gone"
        );
    }

    /// A refresh computes the node's services on the node as judged: a
    /// credential-borne claim that is not fresh grants none. Here a join
    /// grants the node `svc:s` on an `idp` claim never validated. A refresh
    /// vending the values the node holds drops `svc:s`, and since its
    /// services change, it judges the node's visas again: the live visa to
    /// `svc:s` at the node is revoked.
    #[tokio::test]
    async fn test_a_refresh_drops_a_service_a_stale_claim_granted() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let request = refresh_to(&asm, node, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        let red = Some(("user.color", "red"));
        asm.policy_mgr
            .update_policy_from_container_bytes(
                crate::test_helpers::make_trusted_services_policy_granting(
                    &[attrfile_spec(3600), idp_spec(3600)],
                    &[("svc:web", 80)],
                    red,
                    red,
                    granting_s("user.team", "blue"),
                ),
            )
            .await
            .unwrap();
        give_idp_claim(&asm, node, false).await;
        // The services the raw claim grants, as stored before the claim
        // went stale.
        let mut held = stored(&asm, &node);
        crate::actor_attributes::restamp_services(&asm.policy_mgr.get_current(), &mut held);
        asm.actor_mgr
            .update_actor(&held, &Default::default())
            .await
            .unwrap();
        assert!(offers_s(&asm, &node), "setup: the raw claim grants svc:s");
        let generation = asm.journal.mark.read().start();
        let visa = crate::connection_control::tests::create_zode_visa_read_at(
            &asm,
            node,
            (fixture_client(), 40000),
            (node, 8443),
            "",
            generation,
        )
        .await
        .expect("the visa is stored")
        .visa
        .issuer_id;

        let request = refresh_to(&asm, node, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(!torn_down(&asm, &node).await, "the node is kept");
        assert!(!offers_s(&asm, &node), "it no longer offers svc:s");
        assert!(
            revoked(&asm, node, visa).await,
            "the visa to svc:s is revoked"
        );
    }

    /// A gained service judges the visas again too: a deny applies only
    /// where the destination provides its service, so a service an actor
    /// gains can bring in a deny that refuses a live visa. Here the provider
    /// of [attr_visa_fixture] holds blue, and a policy then grants it `svc:t`
    /// (TCP 80, the visa's port) on blue and refuses `svc:t` to a red client.
    /// The provider's next refresh vends the blue it holds: its values do not
    /// change, but it gains `svc:t`, and the client's visa to it is revoked.
    /// Both ends stay fresh, so the verdict, not unknown, revokes it.
    #[tokio::test]
    async fn test_a_refresh_gaining_a_service_revokes_what_its_deny_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let (client, provider) = (fixture_client(), fixture_provider());
        let request = refresh_to(&asm, provider, "blue");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(
            !revoked(&asm, node, visa).await,
            "setup: blue keeps the visa"
        );
        asm.policy_mgr
            .update_policy_from_container_bytes(
                crate::test_helpers::make_trusted_services_policy_granting_never(
                    &[attrfile_spec(3600)],
                    &[("svc:web", 80)],
                    (("user.color", "blue"), ("svc:t", 80)),
                    ("user.color", "red"),
                ),
            )
            .await
            .unwrap();
        let offers_t = || {
            stored(&asm, &provider)
                .services_iter()
                .any(|s| s == "svc:t")
        };
        assert!(!offers_t(), "setup: the provider does not offer svc:t yet");

        let request = refresh_to(&asm, provider, "blue");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(offers_t(), "the blue grants it svc:t");
        for end in [client, provider] {
            assert!(crate::test_helpers::fresh(&asm, &end), "{end} is known");
        }
        assert!(
            revoked(&asm, node, visa).await,
            "the deny on svc:t revokes the visa"
        );
    }

    /// A refresh judges a node's approval on the node as judged, as the
    /// install does: the refresh side of
    /// [test_an_install_judges_a_node_on_its_judged_claims]. Here the node
    /// joins on its `idp` claim, and an install rebuilds both [SOURCE] and
    /// `idp`: it keeps the node unjudged (it holds from the rebuilt
    /// queryable [SOURCE]) and invalidates the claim. The node's refresh
    /// tears it down: the claim is not fresh, so it counts as expired.
    #[tokio::test]
    async fn test_a_refresh_judges_a_node_on_its_judged_claims() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let team = Some(("user.team", "blue"));
        asm.policy_mgr
            .update_policy_from_container_bytes(declaring(
                &[attrfile_spec(3600), idp_spec(3600)],
                team,
            ))
            .await
            .unwrap();
        give_idp_claim(&asm, node, true).await;
        assert!(crate::test_helpers::fresh(&asm, &node), "setup: fresh");

        install_policy(
            &asm,
            declaring(&[attrfile_spec(7200), idp_spec(7200)], team),
        )
        .await;
        assert!(asm.topo_mgr.has_node(&node), "the install keeps the node");
        crate::test_helpers::assert_kept_unknown_node_is_due(&asm, &node);

        let request = refresh_to(&asm, node, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(torn_down(&asm, &node).await, "the refresh tears it down");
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
            session: actor_session(&stored(&asm, &client)).map(str::to_string),
            deadline,
        };

        // A notice, then a refresh before the deadline that changes nothing.
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        let deadline = asm.freshness.deadline(&client).expect("a deadline");
        assert!(!crate::test_helpers::fresh(&asm, &client));
        let request = refresh_to(&asm, client, "red");
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert_eq!(asm.freshness.deadline(&client), None, "met");
        let outcome = attributes_unknown(&asm, unknown(deadline), Requester::Service("test"))
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert!(!revoked(&asm, node, visa).await, "nothing is revoked");

        // Another notice, and no refresh: the deadline revokes.
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        let deadline = asm.freshness.deadline(&client).expect("a deadline");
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
        declare_idp(&asm);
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
        // The login that gave it the authority validated it, as of a
        // position before the refreshes below.
        vouch(&asm, client, "idp", asm.journal.applied().saturating_sub(1));
        if !holds {
            // The empty answer lasts as long as the visa, as a store's whose
            // empty answers last an hour: the shorter default would revoke
            // the visa, which would outlive it.
            let mut request = refresh_vending(&asm, client, Vec::new());
            request.enrichment.valid_until = Some(SystemTime::now() + Duration::from_secs(3600));
            assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
            assert_eq!(
                stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
                None
            );
        }
        assert!(crate::test_helpers::refresh_actor(&asm, fixture_provider()).await);
        for end in [client, fixture_provider()] {
            assert!(crate::test_helpers::fresh(&asm, &end), "{end} is fresh");
        }
        assert!(!revoked(&asm, node, visa).await, "the visa is live");
        (asm, node, visa)
    }

    /// Declare the credential-borne service `idp` beside the published
    /// trusted services: a user's login authority, an anchor.
    fn declare_idp(asm: &Assembly) {
        let mut services = asm.ts_mgr.services().to_vec();
        services.retain(|service| service.get_source_id() != "idp");
        services.push(crate::trusted_services::test_support::CredentialBorneService::new("idp"));
        asm.ts_mgr.update_services(services);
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
        assert!(
            !crate::test_helpers::fresh(asm, &addr),
            "the notice applied"
        );
        asm.freshness.deadline(&addr).expect("a deadline")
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
            session: actor_session(&stored(asm, &addr)).map(str::to_string),
            deadline,
        };
        attributes_unknown(asm, request, Requester::Service("test"))
            .await
            .unwrap()
    }

    /// The per-writer proof of the mark (J6) for an operation that `run`
    /// queues, parked after its plan at `gate`: a visa of `client` decided
    /// before the plan and stored across it is refused at its commit check.
    /// The operation must apply.
    async fn assert_refused_across<F>(asm: &Arc<Assembly>, client: IpAddr, gate: IpAddr, run: F)
    where
        F: std::future::Future<Output = Outcome> + Send + 'static,
    {
        let reading = asm.journal.mark.read();
        let (parked, resume) = race_gate::arm(gate, race_gate::Point::AfterPlan);
        let running = tokio::spawn(run);
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the operation must reach its plan");
        race_gate::disarm(&gate);
        let stored = crate::test_helpers::store_across(asm, client, reading);
        resume.notify_one();
        assert_eq!(running.await.unwrap(), Outcome::Applied);
        crate::test_helpers::assert_refused_by_the_mark(stored.await.unwrap());
    }

    /// A change notice naming the client, and a flush of its service, each
    /// refuse a visa of the client stored across them.
    #[tokio::test]
    async fn test_a_visa_stored_across_a_notice_or_a_flush_is_refused() {
        for flush in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (asm, _attrs, _node, _visa) =
                attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
            let client = fixture_client();
            let request = crate::journal::ServiceChanged {
                source: SOURCE.to_string(),
                identities: (!flush).then(|| {
                    vec![std::collections::HashMap::from([(
                        key::ZPR_ADDR.to_string(),
                        client.to_string(),
                    )])]
                }),
                flushed: flush.then(|| asm.ts_mgr.published(SOURCE)).flatten(),
            };
            let id = OpId::mint();
            let gate = id.gate_addr();
            let run = {
                let asm = asm.clone();
                async move {
                    crate::journal::service_changed(&asm, id, request, Requester::Service("test"))
                        .await
                        .unwrap()
                }
            };
            assert_refused_across(&asm, client, gate, run).await;
        }
    }

    /// A change deadline that passes with the client unknown refuses a visa
    /// of the client stored across it.
    #[tokio::test]
    async fn test_a_visa_stored_across_a_deadline_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        let deadline = notice_naming(&asm, client).await;
        let request = AttributesUnknown {
            actor: client,
            session: actor_session(&stored(&asm, &client)).map(str::to_string),
            deadline,
        };
        let id = OpId::mint();
        let gate = id.gate_addr();
        let op = Operation::named(
            id,
            OpKind::AttributesUnknown(request),
            Requester::Service("test"),
        );
        let run = {
            let asm = asm.clone();
            async move { submit(&asm, op).await }
        };
        assert_refused_across(&asm, client, gate, run).await;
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
        let [vsapi, vss, reply, bootstrap, other] = node_visas(&asm, node).await;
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
        assert!(!revoked.contains(&reply), "the VSS reply visa is kept");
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
            asm.freshness.deadline(&provider).is_some(),
            "the start gives the provider a deadline"
        );

        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        assert!(
            asm.freshness.deadline(&provider).is_some(),
            "the flush gives the provider a deadline"
        );
    }

    // ---- The two freshness invariants, F (read side) and D (write side). ----

    /// Queue every change deadline stored that passes by `by`, as the
    /// housekeeper does once each passed.
    async fn every_deadline_passes(asm: &Arc<Assembly>, by: SystemTime) {
        let (due, _) = asm.freshness.due(by);
        for (actor, deadline) in due {
            let session = asm
                .actor_mgr
                .actor_reader()
                .get_actor_by_zpr_addr(&actor)
                .ok()
                .and_then(|stored| actor_session(&stored).map(str::to_string));
            let request = AttributesUnknown {
                actor,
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
        let [vsapi, vss, reply, _bootstrap, _other] = node_visas(&asm, node).await;
        crate::auth_sweep::start_change_deadlines(&asm).await;
        every_deadline_passes(
            &asm,
            SystemTime::now() + 2 * crate::freshness::CHANGE_DEADLINE,
        )
        .await;
        let revoked = revoked_on(&asm, &node).await;
        assert!(!revoked.contains(&vsapi), "the VS-API visa is kept");
        assert!(!revoked.contains(&vss), "the VSS visa is kept");
        assert!(!revoked.contains(&reply), "the VSS reply visa is kept");
    }

    /// F2: a refresh is bound to the lookup identities it fetched with. One
    /// fetched for the client as it was, then an in-place login that gives it
    /// another identity (here the user authority of another service), then
    /// the refresh: it is superseded, and the actor stays unknown.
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
        declare_idp(&asm);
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
        assert!(!crate::test_helpers::fresh(&asm, &client), "still unknown");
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
        vouch(&asm, client, "idp", login);
        for source in ["idp", SOURCE] {
            crate::journal::notice::flush(&asm, source, Requester::Service("test"))
                .await
                .unwrap();
        }
        let request = refresh_to(&asm, client, "red");

        assert!(crate::test_helpers::refresh_actor(&asm, client).await);
        assert!(
            !crate::test_helpers::fresh(&asm, &client),
            "no lookup made the client fresh"
        );
        let outcome = carry_out(&asm, request).await;
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert!(!crate::test_helpers::fresh(&asm, &client));
        assert!(!granted(&asm, node).await, "refused while unknown");
    }

    /// F3: a fetch is fresh only within its validity. A refresh whose answer
    /// expired, with no invalidation since, leaves the actor unknown: the
    /// visa request is refused.
    #[tokio::test]
    async fn test_a_visa_request_past_the_answers_validity_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, _visa) = never_fixture(dir.path(), true).await;
        let client = fixture_client();
        let request = refresh_vending(
            &asm,
            client,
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

    /// Refresh the client of [never_fixture] with an answer valid for
    /// `lifetime`, shorter than the refresh-ahead window: it is not due
    /// right after its refresh, and is due from `due_from` after it, while
    /// still fresh.
    async fn assert_refreshed_from(lifetime: Duration, due_from: Duration) {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _node, _visa) = never_fixture(dir.path(), true).await;
        let client = fixture_client();
        assert!(lifetime < crate::config::ATTRIBUTE_REFRESH_AHEAD);
        let request = refresh_vending(
            &asm,
            client,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires_in(lifetime)
                    .value("blue"),
            ],
        );
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        let held = stored(&asm, &client);
        let now = SystemTime::now();
        assert!(
            !crate::attr_refresh::due(&asm, &held, now),
            "not due again right after its refresh"
        );
        assert!(
            crate::attr_refresh::due(&asm, &held, now + due_from + Duration::from_secs(1)),
            "due from {due_from:?}"
        );
    }

    /// An answer shorter-lived than the refresh-ahead window, and no longer
    /// than the minimum visa lifetime, is refreshed at half its validity,
    /// not again at once.
    #[tokio::test]
    async fn test_a_short_lived_answer_is_refreshed_at_half_its_validity() {
        let lifetime = Duration::from_secs(20);
        assert!(lifetime <= crate::config::MIN_VISA_LIFETIME);
        assert_refreshed_from(lifetime, lifetime / 2).await;
    }

    /// An answer shorter-lived than the refresh-ahead window but longer than
    /// the minimum visa lifetime is refreshed by the time a visa granted on
    /// it could no longer live that minimum, before half its validity: from
    /// then on a visa request on it is denied.
    #[tokio::test]
    async fn test_a_short_lived_answer_is_refreshed_while_a_visa_can_use_it() {
        let lifetime = Duration::from_secs(35);
        let floor = crate::config::MIN_VISA_LIFETIME;
        assert!(lifetime > floor && lifetime - floor < lifetime / 2);
        assert_refreshed_from(lifetime, lifetime - floor).await;
    }

    /// F3: an empty answer is valid for the store's answer lifetime (a file
    /// store's snapshot): past it the actor is due, and a record added for
    /// the actor since takes effect at that refresh.
    #[tokio::test]
    async fn test_an_empty_answer_is_due_past_the_stores_lifetime() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let provider = fixture_provider();
        assert!(crate::test_helpers::refresh_actor(&asm, provider).await);
        assert!(crate::test_helpers::fresh(&asm, &provider));
        let held = stored(&asm, &provider);
        let now = SystemTime::now();
        assert!(
            !crate::attr_refresh::due(&asm, &held, now),
            "not due while the answer is valid"
        );
        let lifetime = Duration::from_secs(3600);
        assert!(
            crate::attr_refresh::due(&asm, &held, now + lifetime),
            "due once the snapshot it came from is over"
        );
        // A record for the provider, in the snapshot the store loads next.
        std::fs::write(
            &attrs,
            r#"{"device.zpr.adapter.cn": {"src": {"color": ["red"]}, "dst": {"color": ["green"]}}}"#,
        )
        .unwrap();
        asm.ts_mgr.published(SOURCE).unwrap().flush().await.unwrap();
        assert!(crate::test_helpers::refresh_actor(&asm, provider).await);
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
        assert!(crate::test_helpers::refresh_actor(&asm, newcomer).await);
        assert!(crate::test_helpers::fresh(&asm, &newcomer));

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
            !granted || asm.freshness.deadline(&newcomer).is_some(),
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
            assert!(!crate::test_helpers::fresh(&asm, &end), "{end} is unknown");
            assert!(
                asm.freshness.deadline(&end).is_some(),
                "{end} has a deadline"
            );
        }
    }

    /// What a refresh writes keeps an identity key registered when the
    /// enrichment still vends its attribute: it is replaced in place, not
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
        let written = refreshed_actor(
            &held,
            &[
                vended("user.color", "red"),
                vended(key::USER_AUTHORITY, SOURCE),
            ],
            |_| false,
        );
        assert!(
            written
                .identity_keys_iter()
                .any(|key| key == key::USER_AUTHORITY),
            "the identity key stays registered"
        );
    }

    /// What a refresh writes: the enrichment replaces everything the actor
    /// held that is not an anchor, whatever service vended it, so a value
    /// no longer vended goes and nothing is carried over; anchors (the visa
    /// service's own attributes and credential-borne claims) stay; an
    /// identical re-vend changes no value.
    #[test]
    fn test_a_refreshed_actor_replaces_everything_but_its_anchors() {
        let vended = |source: &str, key: &str, value: &str| {
            AttributeSource::new(source)
                .builder(key)
                .expires_in(Duration::from_secs(600))
                .value(value)
        };
        let credential = |source: &str| source == "google";
        let mut held = Actor::new();
        held.add_attribute(vended(SOURCE, "user.color", "red"))
            .unwrap();
        held.add_attribute(vended("other", "device.team", "ops"))
            .unwrap();
        held.add_attribute(vended("google", "user.email", "a@b"))
            .unwrap();
        held.add_attribute(Attribute::builder(key::CN).value("src"))
            .unwrap();

        let written = refreshed_actor(&held, &[vended(SOURCE, "user.color", "blue")], credential);
        assert_eq!(
            written.get_attribute("user.color").unwrap().get_value(),
            ["blue"]
        );
        assert!(
            written.get_attribute("device.team").is_none(),
            "not carried over"
        );
        assert!(
            written.get_attribute("user.email").is_some(),
            "a claim stays"
        );
        assert!(written.get_attribute(key::CN).is_some(), "the CN stays");
        assert_eq!(
            vended_values(
                &refreshed_actor(
                    &held,
                    &[
                        vended(SOURCE, "user.color", "red"),
                        vended("other", "device.team", "ops")
                    ],
                    credential
                ),
                credential
            ),
            vended_values(&held, credential),
            "an identical re-vend changes no value"
        );
    }

    // ---- The actor's enrichment is the unit of freshness. ----

    /// The deadline `deadline` of the actor at `addr`, as the housekeeper
    /// queues it once passed, read in the actor's session `session`.
    fn unknown_in(
        addr: IpAddr,
        session: Option<String>,
        deadline: SystemTime,
    ) -> AttributesUnknown {
        AttributesUnknown {
            actor: addr,
            session,
            deadline,
        }
    }

    /// A store's answer never keys another store's lookup. [SOURCE] vends
    /// the client a `user.badge`, an identity key of the policy, and the
    /// store `badgefile` has a record keyed only on that badge. Refreshing
    /// the client asks `badgefile` by its anchors alone, so the record is
    /// never vended, and a visa request that needs it is refused.
    #[tokio::test]
    async fn test_an_identity_a_store_vends_never_keys_a_lookup() {
        use crate::test_helpers::{TrustedServiceSpec, refresh_actor};
        let dir = tempfile::tempdir().unwrap();
        let (asm, attrs, node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        std::fs::write(
            &attrs,
            r#"{"device.zpr.adapter.cn": {"src": {"color": ["red"], "badge": ["b-1"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("badgefile.json"),
            r#"{"user.badge": {"b-1": {"clearance": ["high"]}}}"#,
        )
        .unwrap();
        let attrfile = TrustedServiceSpec {
            mappings: &["color -> user.color", "badge -> user.badge"],
            identity: &["badge"],
            ..attrfile_spec(3600)
        };
        let badgefile = TrustedServiceSpec {
            id: "badgefile",
            mappings: &["clearance -> user.clearance"],
            ..attrfile_spec(3600)
        };
        crate::journal::install::tests::install_policy(
            &asm,
            crate::test_helpers::make_trusted_services_policy_allowing(
                &[attrfile, badgefile],
                &[("svc:web", 80)],
                Some(("user.clearance", "high")),
            ),
        )
        .await;
        for end in [client, fixture_provider()] {
            assert!(refresh_actor(&asm, end).await);
        }
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.badge").await,
            Some("b-1".to_string()),
            "the store vended the badge"
        );
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.clearance").await,
            None,
            "a vended identity keyed another store's lookup"
        );
        assert!(!granted(&asm, node).await, "refused without the clearance");
    }

    /// A deadline is cleared only by an enrichment that leaves the actor
    /// fresh, the deadline's own revocation, or the actor leaving: a
    /// deadline superseded because the actor's session moved (a reconnect
    /// that did not make it fresh) stays, and fires on the new session.
    #[tokio::test]
    async fn test_a_deadline_superseded_by_a_session_move_stays_and_fires_later() {
        use crate::test_helpers::deadline_of;
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        let old = actor_session(&stored(&asm, &client)).map(str::to_string);
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        let deadline = deadline_of(&asm, &client).expect("a deadline");
        // A reconnect in another session, with no enrichment.
        let mut moved = stored(&asm, &client);
        moved
            .add_attribute(Attribute::builder(key::SESSION).value("a-newer-session"))
            .unwrap();
        asm.actor_mgr
            .update_actor(&moved, &Default::default())
            .await
            .unwrap();
        let outcome = attributes_unknown(
            &asm,
            unknown_in(client, old, deadline),
            Requester::Service("test"),
        )
        .await
        .unwrap();
        assert_eq!(outcome, Outcome::Superseded(SESSION_MOVED.into()));
        assert_eq!(
            deadline_of(&asm, &client),
            Some(deadline),
            "the deadline stays while the actor is unknown"
        );
        let outcome = attributes_unknown(
            &asm,
            unknown_in(client, Some("a-newer-session".into()), deadline),
            Requester::Service("test"),
        )
        .await
        .unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert!(
            revoked(&asm, node, visa).await,
            "it fires on the new session"
        );
    }

    /// Freshness holds only within the answer's validity, at every reader:
    /// a refresh whose answer has already expired is superseded, leaves a
    /// notice's deadline in place, and the deadline then revokes.
    #[tokio::test]
    async fn test_an_expired_answer_meets_no_deadline() {
        use crate::test_helpers::deadline_of;
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, visa) = never_fixture(dir.path(), true).await;
        let client = fixture_client();
        let deadline = notice_naming(&asm, client).await;
        let request = refresh_vending(
            &asm,
            client,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires(SystemTime::now() - Duration::from_secs(1))
                    .value("red"),
            ],
        );
        assert_eq!(
            carry_out(&asm, request).await,
            Outcome::Superseded(crate::freshness::PAST_VALIDITY.into())
        );
        assert_eq!(
            deadline_of(&asm, &client),
            Some(deadline),
            "an expired answer meets no deadline"
        );
        assert_eq!(
            deadline_passes(&asm, client, deadline).await,
            Outcome::Applied
        );
        assert!(revoked(&asm, node, visa).await, "the deadline revokes");
    }

    /// No lookup is made with a credential-borne identity that has expired:
    /// the client's user authority, from the credential-borne `idp`, expired,
    /// so a refresh after a flush asks no store and the client stays
    /// unknown.
    #[tokio::test]
    async fn test_an_expired_credential_identity_stops_the_enrichment() {
        use crate::test_helpers::{fresh, refresh_actor};
        let dir = tempfile::tempdir().unwrap();
        let (asm, _node, _visa) = never_fixture(dir.path(), true).await;
        let client = fixture_client();
        let attrfile = asm.ts_mgr.published(SOURCE).unwrap();
        asm.ts_mgr.update_services(vec![
            attrfile,
            crate::trusted_services::test_support::CredentialBorneService::new("idp"),
        ]);
        let mut expired = stored(&asm, &client);
        expired
            .add_attribute(
                AttributeSource::new("idp")
                    .builder(key::USER_AUTHORITY)
                    .expires(SystemTime::now() - Duration::from_secs(1))
                    .value("idp"),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&expired, &Default::default())
            .await
            .unwrap();
        vouch(&asm, client, "idp", asm.journal.applied());
        crate::journal::notice::flush(&asm, SOURCE, Requester::Service("test"))
            .await
            .unwrap();
        refresh_actor(&asm, client).await;
        assert!(!fresh(&asm, &client), "an expired claim keyed a lookup");
    }

    /// Record that the claims the actor at `addr` holds from the
    /// credential-borne `source` were validated at log position `at`, as a
    /// login does, with an enrichment that makes it fresh.
    fn vouch(asm: &Assembly, addr: IpAddr, source: &str, at: u64) {
        let enrichment = crate::freshness::Enrichment {
            credentials: vec![source.to_string()],
            ..crate::test_helpers::enrichment_of(asm, &addr, at)
        };
        asm.freshness.accept(addr, &enrichment);
    }

    /// A visa never outlives what its actors' attributes are known for: the
    /// client's answer holds for two minutes, and the policy's allow keys on
    /// nothing it holds (the color only feeds a never), so the visa is
    /// capped at the client's validity.
    #[tokio::test]
    async fn test_a_visa_is_capped_at_its_actors_validity() {
        use crate::visareq_worker::{VisaDecision, process_visa_request_for_test};
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, _visa) = never_fixture(dir.path(), true).await;
        let client = fixture_client();
        let valid_for = Duration::from_secs(120);
        let request = refresh_vending(
            &asm,
            client,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires_in(valid_for)
                    .value("red"),
            ],
        );
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        let asked = SystemTime::now();
        let pkt = zpr::vsapi_types::PacketDesc::new_tcp(
            "fd5a:5052:4000::a",
            "fd5a:5052:4000::b",
            1234,
            80,
        )
        .unwrap();
        let Ok(VisaDecision::Allow(visa, _)) =
            process_visa_request_for_test(asm.clone(), node, pkt).await
        else {
            panic!("the visa is granted");
        };
        assert!(
            visa.expires <= asked + valid_for,
            "the visa outlives the client's validity: {:?}",
            visa.expires.duration_since(asked)
        );
    }

    // ---- Freshness names inputs (an actor's enrichment and what it used). ----

    /// A provider flush invalidates an input of every enrichment keyed on
    /// one of its claims: the client's user authority is a lookup identity
    /// vouched for by the credential-borne `idp`, so once `idp` is flushed
    /// what the queryable store answered for it is unknown too. The client
    /// is not fresh, its visa request is refused, and its deadline revokes
    /// unjudged.
    #[tokio::test]
    async fn test_a_provider_flush_leaves_an_actor_keyed_on_its_claim_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, visa) = never_fixture(dir.path(), true).await;
        let client = fixture_client();
        crate::journal::notice::flush(&asm, "idp", Requester::Service("test"))
            .await
            .unwrap();
        assert!(
            !crate::test_helpers::fresh(&asm, &client),
            "the flush left the client fresh"
        );
        assert!(
            !granted(&asm, node).await,
            "granted on an answer keyed on a claim no longer vouched for"
        );
        let deadline = crate::test_helpers::deadline_of(&asm, &client).expect("a deadline");
        assert_eq!(
            deadline_passes(&asm, client, deadline).await,
            Outcome::Applied
        );
        assert!(revoked(&asm, node, visa).await, "the deadline revokes");
    }

    /// A refresh result already past its validity when it applies is
    /// superseded like any other that is not fresh: the node approval is
    /// never re-run on it, so the expired blue it carries does not tear the
    /// node down.
    #[tokio::test]
    async fn test_a_refresh_past_its_validity_is_superseded_before_node_approval() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let request = refresh_vending(
            &asm,
            node,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires(SystemTime::now() - Duration::from_secs(1))
                    .value("blue"),
            ],
        );
        let outcome = carry_out(&asm, request).await;
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert!(
            asm.topo_mgr.has_node(&node),
            "the node approval ran on an expired enrichment"
        );
    }

    /// A deadline judges both ends of a visa as the visa path does: the
    /// provider's deadline fires with only its own claims unknown, and the
    /// visa it judges allows the client only on a claim the client holds
    /// from `idp`, which the flush left unknown. That claim satisfies no
    /// allow, so the visa is revoked.
    #[tokio::test]
    async fn test_a_deadline_judges_the_other_end_as_the_visa_path_does() {
        use crate::test_helpers::{deadline_of, fresh};
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        // `idp` is declared, as a credential-borne (OIDC) service: the
        // evaluator takes no attribute from a source the policy does not
        // declare.
        let idp = crate::test_helpers::TrustedServiceSpec {
            id: "idp",
            api: "oidc",
            mappings: &["team -> user.team"],
            oidc: Some(crate::test_helpers::make_test_oidc_config()),
            ..attrfile_spec(3600)
        };
        asm.policy_mgr
            .update_policy_from_container_bytes(
                crate::test_helpers::make_trusted_services_policy_allowing(
                    &[attrfile_spec(3600), idp],
                    &[("svc:web", 80)],
                    Some(("user.team", "blue")),
                ),
            )
            .await
            .unwrap();
        assert!(crate::attr_refresh::credential(&asm, "idp"));
        let (client, provider) = (fixture_client(), fixture_provider());
        for (end, claim) in [(client, "user.team"), (provider, "user.dept")] {
            let mut actor = stored(&asm, &end);
            actor
                .add_attribute(
                    AttributeSource::new("idp")
                        .builder(claim)
                        .expires_in(Duration::from_secs(3600))
                        .value("blue"),
                )
                .unwrap();
            asm.actor_mgr
                .update_actor(&actor, &Default::default())
                .await
                .unwrap();
            vouch(&asm, end, "idp", asm.journal.applied());
        }
        assert!(granted(&asm, node).await, "allowed on the client's claim");
        crate::journal::notice::flush(&asm, "idp", Requester::Service("test"))
            .await
            .unwrap();
        assert!(
            fresh(&asm, &provider),
            "only the provider's claims are unknown"
        );
        let deadline = deadline_of(&asm, &provider).expect("a deadline");
        assert_eq!(
            deadline_passes(&asm, provider, deadline).await,
            Outcome::Applied
        );
        assert!(
            revoked(&asm, node, visa).await,
            "the client's unknown claim kept the visa"
        );
    }

    /// A visa cannot outlive its actors' validity: a refresh that vends the
    /// same values with a shorter validity revokes the client's live visa
    /// that expires after it (the fixture's visa holds for an hour).
    #[tokio::test]
    async fn test_a_shorter_validity_revokes_the_visas_that_would_outlive_it() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        let request = refresh_vending(
            &asm,
            client,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires_in(Duration::from_secs(120))
                    .value("red"),
            ],
        );
        assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
        assert!(
            revoked(&asm, node, visa).await,
            "the visa outlives what its client is known for"
        );
    }

    // ---- Every reader decides through the one predicate. ----

    /// The fixture's node with a visa of its own that only stored values
    /// allow: the node holds red and a `user.dept` from [SOURCE], and asks
    /// for `svc:web` at the provider, which the policy allows to red. The
    /// provider is fresh. Beside it the node's VS-API, VSS, bootstrap and
    /// other visas ([node_visas]). Returns the assembly, the node, its visa
    /// to the provider, and those four.
    async fn node_end_fixture(dir: &std::path::Path) -> (Arc<Assembly>, IpAddr, u64, [u64; 5]) {
        use crate::connection_control::tests::create_zode_visa_read_at;
        let (asm, _attrs, node, _visa) = attr_visa_fixture(Arc::new(FakeDb::new()), dir).await;
        let mut actor = stored(&asm, &node);
        for (key, value) in [("user.color", "red"), ("user.dept", "eng")] {
            actor
                .add_attribute(
                    AttributeSource::new(SOURCE)
                        .builder(key)
                        .expires_in(Duration::from_secs(3600))
                        .value(value),
                )
                .unwrap();
        }
        asm.actor_mgr
            .update_actor(&actor, &Default::default())
            .await
            .unwrap();
        // The provider first: its refresh would revoke a visa that outlives
        // what the store's empty answer holds for.
        assert!(crate::test_helpers::refresh_actor(&asm, fixture_provider()).await);
        let others = node_visas(&asm, node).await;
        let generation = asm.journal.mark.read().start();
        let to_provider = create_zode_visa_read_at(
            &asm,
            node,
            (node, 1234),
            (fixture_provider(), 80),
            "",
            generation,
        )
        .await
        .expect("the visa is stored")
        .visa
        .issuer_id;
        assert!(crate::test_helpers::fresh(&asm, &fixture_provider()));
        assert!(!revoked(&asm, node, to_provider).await, "the visa is live");
        (asm, node, to_provider, others)
    }

    /// A reauthorize of the stored node rewriting it as `renewed` with
    /// `enrichment`, as a node's renewal queues it; its outcome.
    async fn reauthorize_node(
        asm: &Arc<Assembly>,
        node: IpAddr,
        renewed: Actor,
        enrichment: Enrichment,
    ) -> Result<Actor, Outcome> {
        let request = crate::journal::Reauthorize::new(
            stored(asm, &node),
            renewed,
            None,
            false,
            Some(enrichment),
            false,
            asm.cc.ident.clone(),
        );
        crate::journal::reauthorize(asm, OpId::mint(), request, node, None)
            .await
            .unwrap()
    }

    /// A reconnecting join of the stored node as `approved`, enriched by
    /// `enrichment`; its outcome.
    async fn rejoin_node(
        asm: &Arc<Assembly>,
        approved: &Actor,
        enrichment: Enrichment,
    ) -> Result<super::super::join::Joined, Outcome> {
        let mut request = super::super::join::tests::approved_join(asm, approved, true);
        request.approved.enrichment = enrichment;
        crate::journal::join(asm, request, Requester::Service("test"))
            .await
            .unwrap()
    }

    /// A recheck judges the other end of each visa through the one
    /// predicate: a notice made the provider unknown, and a reauthorize
    /// dropping an attribute of the node, a join dropping one, and a refresh
    /// changing a value each revoke the node's visa to it unjudged, though
    /// the provider's stored record still allows it. The node's core visas
    /// are kept.
    #[tokio::test]
    async fn test_a_recheck_revokes_a_visa_whose_other_end_is_unknown() {
        let mut wrong = Vec::new();
        for case in ["reauthorize", "join", "refresh"] {
            let dir = tempfile::tempdir().unwrap();
            let (asm, node, to_provider, [vsapi, vss, reply, _bootstrap, _other]) =
                node_end_fixture(dir.path()).await;
            notice_naming(&asm, fixture_provider()).await;
            let mut dropped = stored(&asm, &node);
            dropped.remove_attribute("user.dept");
            let enrichment = crate::test_helpers::enrichment_of(&asm, &node, asm.journal.applied());
            match case {
                "reauthorize" => {
                    reauthorize_node(&asm, node, dropped, enrichment)
                        .await
                        .expect("the reauthorize applies");
                }
                "join" => {
                    rejoin_node(&asm, &dropped, enrichment)
                        .await
                        .expect("the join applies");
                }
                _ => {
                    // Red kept, `user.dept` gone, `user.shape` new.
                    let vended = [("user.color", "red"), ("user.shape", "round")]
                        .into_iter()
                        .map(|(key, value)| {
                            AttributeSource::new(SOURCE)
                                .builder(key)
                                .expires_in(Duration::from_secs(3600))
                                .value(value)
                        })
                        .collect();
                    let request = refresh_vending(&asm, node, vended);
                    assert_eq!(carry_out(&asm, request).await, Outcome::Applied);
                }
            }
            let revoked = revoked_on(&asm, &node).await;
            if !revoked.contains(&to_provider) {
                wrong.push(format!("{case}: the visa to the unknown provider is kept"));
            }
            if [vsapi, vss, reply]
                .iter()
                .any(|core| revoked.contains(core))
            {
                wrong.push(format!("{case}: a core visa is revoked"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// An install judges every end of a live visa through the one
    /// predicate: one that changes no trusted service revokes, unjudged, the
    /// visas of the node a notice made unknown before it, though its stored
    /// red still allows them, and keeps its core visas.
    #[tokio::test]
    async fn test_an_install_revokes_the_visas_of_an_end_a_notice_made_unknown() {
        use crate::journal::install::tests::attr_policy;
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, to_provider, [vsapi, vss, reply, _bootstrap, _other]) =
            node_end_fixture(dir.path()).await;
        notice_naming(&asm, node).await;
        install_policy(&asm, attr_policy(3600)).await;
        let revoked = revoked_on(&asm, &node).await;
        assert!(
            revoked.contains(&to_provider),
            "the visa of the unknown node is kept"
        );
        assert!(!revoked.contains(&vsapi), "the VS-API visa is kept");
        assert!(!revoked.contains(&vss), "the VSS visa is kept");
        assert!(!revoked.contains(&reply), "the VSS reply visa is kept");
    }

    /// A visa cannot outlive its actors' validity, whatever accepts the
    /// enrichment that shortens it: a reauthorize, and a join, with the
    /// node's values and an enrichment valid for two minutes revoke its live
    /// visas that expire after that (they hold for an hour), and keep its
    /// core and bootstrap visas.
    #[tokio::test]
    async fn test_an_admission_with_a_shorter_validity_revokes_what_outlives_it() {
        let mut wrong = Vec::new();
        for case in ["reauthorize", "join"] {
            let dir = tempfile::tempdir().unwrap();
            let (asm, node, to_provider, [vsapi, vss, reply, bootstrap, other]) =
                node_end_fixture(dir.path()).await;
            let enrichment = Enrichment {
                valid_until: Some(SystemTime::now() + Duration::from_secs(120)),
                ..crate::test_helpers::enrichment_of(&asm, &node, asm.journal.applied())
            };
            let same = stored(&asm, &node);
            if case == "reauthorize" {
                reauthorize_node(&asm, node, same, enrichment)
                    .await
                    .expect("the reauthorize applies");
            } else {
                rejoin_node(&asm, &same, enrichment)
                    .await
                    .expect("the join applies");
            }
            let revoked = revoked_on(&asm, &node).await;
            for (visa, what) in [(to_provider, "to the provider"), (other, "other")] {
                if !revoked.contains(&visa) {
                    wrong.push(format!(
                        "{case}: the visa {what} outlives the node's validity"
                    ));
                }
            }
            for (visa, what) in [
                (vsapi, "VS-API"),
                (vss, "VSS"),
                (reply, "VSS reply"),
                (bootstrap, "bootstrap"),
            ] {
                if revoked.contains(&visa) {
                    wrong.push(format!("{case}: the {what} visa is revoked"));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// A recheck judges the actor it writes as it judges every end: a
    /// renewal that drops an attribute of the client and renews nothing
    /// from `idp` carries over the client's `idp` claim, which a provider
    /// flush left unknown. That claim satisfies no allow, so the visa it
    /// alone allowed is revoked.
    #[tokio::test]
    async fn test_a_renewal_judges_the_claims_it_carries_over() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let idp = crate::test_helpers::TrustedServiceSpec {
            id: "idp",
            api: "oidc",
            mappings: &["team -> user.team"],
            oidc: Some(crate::test_helpers::make_test_oidc_config()),
            ..attrfile_spec(3600)
        };
        asm.policy_mgr
            .update_policy_from_container_bytes(
                crate::test_helpers::make_trusted_services_policy_allowing(
                    &[attrfile_spec(3600), idp],
                    &[("svc:web", 80)],
                    Some(("user.team", "blue")),
                ),
            )
            .await
            .unwrap();
        let client = fixture_client();
        let mut actor = stored(&asm, &client);
        actor
            .add_attribute(
                AttributeSource::new("idp")
                    .builder("user.team")
                    .expires_in(Duration::from_secs(3600))
                    .value("blue"),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&actor, &Default::default())
            .await
            .unwrap();
        vouch(&asm, client, "idp", asm.journal.applied());
        assert!(granted(&asm, node).await, "allowed on the client's claim");
        crate::journal::notice::flush(&asm, "idp", Requester::Service("test"))
            .await
            .unwrap();
        let mut renewed = stored(&asm, &client);
        renewed.remove_attribute("user.color");
        let enrichment = crate::test_helpers::enrichment_of(&asm, &client, asm.journal.applied());
        reauthorize_node(&asm, client, renewed, enrichment)
            .await
            .expect("the renewal applies");
        assert!(
            revoked(&asm, node, visa).await,
            "the carried-over unknown claim kept the visa"
        );
    }

    /// Time is checked after the plan's waits: a refresh that changes the
    /// node's value to one its approval rejects, whose validity passes while
    /// it waits for the visa store (held here, after its decision raised the
    /// mark), is superseded as past its validity, and the node is not torn
    /// down on it.
    #[tokio::test]
    async fn test_a_refresh_whose_validity_passes_before_its_plan_is_superseded() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let valid_until = SystemTime::now() + Duration::from_secs(2);
        let request = refresh_vending(
            &asm,
            node,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires(valid_until)
                    .value("blue"),
            ],
        );
        let start = asm.journal.mark.read().start();
        let held = asm.visa_mgr.hold_visa_writes().await;
        let refreshing = tokio::spawn({
            let asm = asm.clone();
            async move { carry_out(&asm, request).await }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            while !asm.journal.mark.overlapped_endpoints(start, &[node]) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the refresh decided and raised its mark");
        let wait = valid_until
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        tokio::time::sleep(wait + Duration::from_millis(100)).await;
        drop(held);
        let outcome = tokio::time::timeout(Duration::from_secs(5), refreshing)
            .await
            .expect("the refresh ends")
            .unwrap();
        assert_eq!(
            outcome,
            Outcome::Superseded(crate::freshness::PAST_VALIDITY.into())
        );
        assert!(
            asm.topo_mgr.has_node(&node),
            "the node approval ran on an expired enrichment"
        );
    }

    /// Time is checked at every commit attempt: a refresh whose commit the
    /// store refuses until after the answer's validity has passed records
    /// its supersession as past its validity, and writes nothing.
    #[tokio::test]
    async fn test_a_refresh_whose_commit_is_retried_past_its_validity_is_superseded() {
        use crate::db::FaultMode;
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(FakeDb::new());
        let (asm, _attrs, _node, _visa) = attr_visa_fixture(db.clone(), dir.path()).await;
        let client = fixture_client();
        let valid_until = SystemTime::now() + Duration::from_millis(1500);
        let request = refresh_vending(
            &asm,
            client,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires(valid_until)
                    .value("green"),
            ],
        );
        db.set_key_fault("journal:summaries", FaultMode::Reject); // fails each commit
        let refreshing = tokio::spawn({
            let asm = asm.clone();
            async move { carry_out(&asm, request).await }
        });
        let wait = valid_until
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        tokio::time::sleep(wait + Duration::from_millis(200)).await;
        assert!(!refreshing.is_finished(), "the commit waits for the store");
        db.set_key_fault("journal:summaries", FaultMode::None);
        let outcome = tokio::time::timeout(Duration::from_secs(10), refreshing)
            .await
            .expect("the refresh commits once the store recovers")
            .unwrap();
        assert_eq!(
            outcome,
            Outcome::Superseded(crate::freshness::PAST_VALIDITY.into())
        );
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("red".to_string()),
            "the expired answer was written"
        );
    }

    /// An attempt whose reply was lost can land after the read back found it
    /// had not, while later attempts retry. If the answer's validity passes
    /// meanwhile and a later attempt carries the supersession, the attempt
    /// that landed is still the refresh's own commit: it is found and
    /// applied, and the applier does not stop as if another writer had
    /// moved the position.
    #[tokio::test]
    async fn test_a_bounded_commit_that_lands_late_is_its_own() {
        use crate::db::FaultMode;
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(FakeDb::new());
        let (asm, _attrs, _node, _visa) = attr_visa_fixture(db.clone(), dir.path()).await;
        let client = fixture_client();
        let valid_until = SystemTime::now() + Duration::from_millis(1500);
        let request = refresh_vending(
            &asm,
            client,
            vec![
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires(valid_until)
                    .value("green"),
            ],
        );
        db.hold_next_commit(); // the first attempt stays in flight
        db.set_key_fault("journal:summaries", FaultMode::Reject); // the rest fail
        let refreshing = tokio::spawn({
            let asm = asm.clone();
            async move { refresh(&asm, request, Requester::Service("test")).await }
        });
        let wait = valid_until
            .duration_since(SystemTime::now())
            .unwrap_or_default();
        tokio::time::sleep(wait + Duration::from_millis(200)).await;
        assert!(!refreshing.is_finished(), "the commit waits for the store");
        assert_eq!(db.land_held().await.unwrap(), crate::db::Fenced::Landed);
        db.set_key_fault("journal:summaries", FaultMode::None);
        let outcome = tokio::time::timeout(Duration::from_secs(10), refreshing)
            .await
            .expect("the refresh ends once the store recovers")
            .unwrap();
        assert_eq!(
            outcome.unwrap(),
            Outcome::Applied,
            "the attempt that landed"
        );
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("green".to_string()),
        );
        assert!(!asm.journal.halted(), "the applier stopped");
    }

    /// The refresher reads the journal's position before it takes its
    /// snapshot of the published stores: an install that rebuilds a store
    /// between the snapshot and the refresh's reads is after the refresh's
    /// position, so the old store's answer does not make the client fresh.
    #[tokio::test]
    async fn test_an_answer_from_a_store_an_install_rebuilt_is_not_admitted() {
        use crate::journal::install::tests::attr_policy;
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let client = fixture_client();
        let fetched_at = asm.journal.applied();
        let services = asm.ts_mgr.services();
        install_policy(&asm, attr_policy(7200)).await;
        crate::attr_refresh::refresh_one(&asm, client, fetched_at, &services).await;
        assert!(
            !crate::test_helpers::fresh(&asm, &client),
            "the rebuilt store's predecessor made the client fresh"
        );
    }

    // ---- An install's inputs under the candidate (zl-zipline#361). ----

    /// A credential-borne (OIDC) trusted service `id` with an issuer of its
    /// own, vending `badge` as `user.badge`, which it declares a lookup
    /// identity if `identity`.
    fn badge_idp(
        id: &'static str,
        identity: bool,
    ) -> crate::test_helpers::TrustedServiceSpec<'static> {
        crate::test_helpers::TrustedServiceSpec {
            id,
            api: "oidc",
            mappings: &["badge -> user.badge"],
            identity: if identity { &["badge"] } else { &[] },
            oidc: Some(zpr::policy_types::OidcConfig {
                issuer: format!("https://{id}.example"),
                ..crate::test_helpers::make_test_oidc_config()
            }),
            ..attrfile_spec(3600)
        }
    }

    /// Give the stored actor at `addr` the `user.badge` claim `b-1` from the
    /// credential-borne `source`, valid for `valid_for`.
    async fn give_badge(asm: &Assembly, addr: IpAddr, source: &str, valid_for: Duration) {
        let mut actor = stored(asm, &addr);
        actor
            .add_attribute(
                AttributeSource::new(source)
                    .builder("user.badge")
                    .expires_in(valid_for)
                    .value("b-1"),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&actor, &Default::default())
            .await
            .unwrap();
    }

    /// The fixture's visa over a published policy declaring `specs`, the
    /// client holding the `user.badge` claim of `badge_from`, validated now
    /// as a login does, and both ends fresh. Returns the assembly, the
    /// visa's node and the visa.
    async fn badge_fixture(
        dir: &std::path::Path,
        specs: &[crate::test_helpers::TrustedServiceSpec<'_>],
        badge_from: &str,
    ) -> (Arc<Assembly>, IpAddr, u64) {
        let (asm, _attrs, node, visa) = attr_visa_fixture(Arc::new(FakeDb::new()), dir).await;
        asm.policy_mgr
            .update_policy_from_container_bytes(declaring(specs, None))
            .await
            .unwrap();
        let client = fixture_client();
        give_badge(&asm, client, badge_from, Duration::from_secs(3600)).await;
        vouch(&asm, client, badge_from, asm.journal.applied());
        for end in [client, fixture_provider()] {
            assert!(crate::test_helpers::fresh(&asm, &end), "setup: {end} fresh");
        }
        (asm, node, visa)
    }

    /// F3, a dropped lookup key: `idp2` declares `user.badge` a lookup
    /// identity, and the client's anchor is that claim from `idp`. An
    /// install dropping `idp2` changes the client's lookup identities, so
    /// after the publish its held answer is not for its inputs: the install
    /// judges it on what it holds and keeps the visa, and owes it, and only
    /// it, a change deadline. Once that passes with the client still
    /// unknown, the visa is revoked.
    #[tokio::test]
    async fn test_an_install_dropping_a_lookup_key_owes_its_holders_a_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, visa) = badge_fixture(
            dir.path(),
            &[
                attrfile_spec(3600),
                badge_idp("idp", false),
                badge_idp("idp2", true),
            ],
            "idp",
        )
        .await;
        let (client, provider) = (fixture_client(), fixture_provider());

        install_policy(
            &asm,
            declaring(&[attrfile_spec(3600), badge_idp("idp", false)], None),
        )
        .await;
        assert!(
            !revoked(&asm, node, visa).await,
            "judged on what it holds, kept"
        );
        let deadline = crate::test_helpers::deadline_of(&asm, &client)
            .expect("the client is owed a change deadline");
        assert_eq!(
            crate::test_helpers::deadline_of(&asm, &provider),
            None,
            "the provider's inputs did not change"
        );
        assert!(
            !crate::test_helpers::fresh(&asm, &client),
            "unknown after the publish"
        );
        assert_eq!(
            deadline_passes(&asm, client, deadline).await,
            Outcome::Applied
        );
        assert!(revoked(&asm, node, visa).await, "revoked at the deadline");
    }

    /// F3, a credential-borne rebuild that reaches a non-holder: `google`
    /// is rebuilt to declare `user.badge` a lookup identity, which makes the
    /// client's `okta` claim one of its lookup identities. The client holds
    /// nothing from `google`, and is owed a change deadline all the same.
    #[tokio::test]
    async fn test_an_install_adding_a_lookup_key_owes_a_non_holder_a_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, node, visa) = badge_fixture(
            dir.path(),
            &[
                attrfile_spec(3600),
                badge_idp("google", false),
                badge_idp("okta", false),
            ],
            "okta",
        )
        .await;

        install_policy(
            &asm,
            declaring(
                &[
                    attrfile_spec(3600),
                    badge_idp("google", true),
                    badge_idp("okta", false),
                ],
                None,
            ),
        )
        .await;
        assert!(
            !revoked(&asm, node, visa).await,
            "judged on what it holds, kept"
        );
        assert!(
            crate::test_helpers::deadline_of(&asm, &fixture_client()).is_some(),
            "the client is owed a change deadline"
        );
        assert_eq!(
            crate::test_helpers::deadline_of(&asm, &fixture_provider()),
            None,
            "the provider's inputs did not change"
        );
    }

    /// A file store `otherfile` declared like [SOURCE], vending nothing.
    fn otherfile_spec() -> crate::test_helpers::TrustedServiceSpec<'static> {
        crate::test_helpers::TrustedServiceSpec {
            id: "otherfile",
            ..attrfile_spec(3600)
        }
    }

    /// Publish a policy declaring [SOURCE] and [otherfile_spec], whose
    /// (empty) attribute file is written into `dir`.
    async fn declare_otherfile(asm: &Assembly, dir: &std::path::Path) {
        std::fs::write(dir.join("otherfile.json"), "{}").unwrap();
        asm.policy_mgr
            .update_policy_from_container_bytes(declaring(
                &[attrfile_spec(3600), otherfile_spec()],
                None,
            ))
            .await
            .unwrap();
    }

    /// F7, a lookup identity's issuer is an input: the client's lookup
    /// identity `user.badge` b-1 came from `idpa`, and both providers' claims
    /// were validated when it was enriched. A write that replaces the claim
    /// with the same key and value from `idpb`, with no enrichment, leaves
    /// the client unknown: its enrichment was not asked by `idpb`'s claim.
    #[tokio::test]
    async fn test_a_lookup_identity_from_another_issuer_is_another_input() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _node, _visa) = badge_fixture(
            dir.path(),
            &[
                attrfile_spec(3600),
                badge_idp("idpa", true),
                badge_idp("idpb", false),
            ],
            "idpa",
        )
        .await;
        let client = fixture_client();
        let both = Enrichment {
            credentials: vec!["idpa".to_string(), "idpb".to_string()],
            ..crate::test_helpers::enrichment_of(&asm, &client, asm.journal.applied())
        };
        asm.freshness.accept(client, &both);
        assert!(crate::test_helpers::fresh(&asm, &client), "setup: fresh");

        let mut reissued = stored(&asm, &client);
        reissued.remove_attribute("user.badge");
        asm.actor_mgr
            .update_actor(&reissued, &Default::default())
            .await
            .unwrap();
        give_badge(&asm, client, "idpb", Duration::from_secs(3600)).await;
        assert!(
            !crate::test_helpers::fresh(&asm, &client),
            "an identity from another issuer kept the client fresh"
        );
    }

    /// The fixture's client renewing its attributes: its stored actor with
    /// `user.color` green from [SOURCE], and an enrichment of it from the
    /// published queryable services, begun now.
    fn green_renewal(asm: &Assembly) -> (Actor, Enrichment) {
        let client = fixture_client();
        let mut renewed = stored(asm, &client);
        renewed
            .add_attribute(
                AttributeSource::new(SOURCE)
                    .builder("user.color")
                    .expires_in(Duration::from_secs(3600))
                    .value("green"),
            )
            .unwrap();
        let enrichment = crate::test_helpers::enrichment_of(asm, &client, asm.journal.applied());
        (renewed, enrichment)
    }

    /// F5: an adapter's renewal that asked [SOURCE] before an install
    /// dropped it, applied after, is superseded and writes nothing: its
    /// answer from the dropped store is not written. `otherfile` stays
    /// declared.
    #[tokio::test]
    async fn test_a_renewal_that_asked_a_dropped_store_is_superseded() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        declare_otherfile(&asm, dir.path()).await;
        let (renewed, enrichment) = green_renewal(&asm);
        assert_eq!(enrichment.sources, ["attrfile", "otherfile"], "setup");

        install_policy(&asm, declaring(&[otherfile_spec()], None)).await;
        let client = fixture_client();
        let outcome = reauthorize_node(&asm, client, renewed, enrichment).await;
        assert_eq!(
            outcome.err(),
            Some(Outcome::Superseded(crate::freshness::NOT_DECLARED.into()))
        );
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("red".to_string()),
            "the dropped store's answer was written"
        );
    }

    /// F5, the last queryable store: as above, with an install that leaves
    /// no queryable service declared. The one predicate holds for every
    /// actor then, so the renewal's sources are checked apart from it.
    #[tokio::test]
    async fn test_a_renewal_that_asked_the_last_dropped_store_is_superseded() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let (renewed, enrichment) = green_renewal(&asm);
        assert_eq!(enrichment.sources, ["attrfile"], "setup");

        install_policy(&asm, declaring(&[], None)).await;
        let client = fixture_client();
        let outcome = reauthorize_node(&asm, client, renewed, enrichment).await;
        assert_eq!(
            outcome.err(),
            Some(Outcome::Superseded(crate::freshness::NOT_DECLARED.into()))
        );
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("red".to_string()),
            "the dropped store's answer was written"
        );
    }

    /// F5, credential-borne: an adapter's login that validated `okta`
    /// claims before an install dropped `okta`, applied after, is
    /// superseded: it would record claims of a service the policy no longer
    /// declares as validated.
    #[tokio::test]
    async fn test_a_login_that_validated_a_dropped_providers_claims_is_superseded() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _node, _visa) = badge_fixture(
            dir.path(),
            &[attrfile_spec(3600), badge_idp("okta", false)],
            "okta",
        )
        .await;
        let client = fixture_client();
        let renewed = stored(&asm, &client);
        let enrichment = Enrichment {
            credentials: vec!["okta".to_string()],
            ..crate::test_helpers::enrichment_of(&asm, &client, asm.journal.applied())
        };

        install_policy(&asm, declaring(&[attrfile_spec(3600)], None)).await;
        let request = crate::journal::Reauthorize::new(
            stored(&asm, &client),
            renewed,
            None,
            false,
            Some(enrichment),
            true,
            asm.cc.ident.clone(),
        );
        let outcome = crate::journal::reauthorize(&asm, OpId::mint(), request, client, None)
            .await
            .unwrap();
        assert_eq!(
            outcome.err(),
            Some(Outcome::Superseded(
                crate::freshness::UNDECLARED_CREDENTIALS.into()
            ))
        );
    }

    /// Guard, adding a store: an install that adds a queryable service
    /// revokes no visa unjudged; it judges them, keeps what the candidate
    /// allows, and owes every actor behind a live visa a change deadline.
    #[tokio::test]
    async fn test_an_install_adding_a_store_owes_every_actor_behind_a_visa_a_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        std::fs::write(dir.path().join("otherfile.json"), "{}").unwrap();
        install_policy(
            &asm,
            declaring(&[attrfile_spec(3600), otherfile_spec()], None),
        )
        .await;
        assert!(!revoked(&asm, node, visa).await, "judged, kept");
        for end in [fixture_client(), fixture_provider()] {
            assert!(
                crate::test_helpers::deadline_of(&asm, &end).is_some(),
                "{end} is owed a change deadline"
            );
        }
    }

    /// Guard, a dropped store at a reader: after an install drops
    /// [SOURCE], an actor whose held enrichment asked it and `otherfile` is
    /// still fresh, and owed no deadline.
    #[tokio::test]
    async fn test_a_held_enrichment_that_asked_a_dropped_store_stays_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        declare_otherfile(&asm, dir.path()).await;
        let client = fixture_client();
        crate::test_helpers::stamp_fresh(&asm, client, asm.journal.applied());

        install_policy(&asm, declaring(&[otherfile_spec()], None)).await;
        assert!(crate::test_helpers::fresh(&asm, &client), "fresh");
        assert_eq!(crate::test_helpers::deadline_of(&asm, &client), None);
    }

    /// Guard, the never-due node (an unknown node that cannot be enriched):
    /// its lookup identity is an `idp` claim that has expired, and an
    /// install rebuilding [SOURCE], which it holds from, keeps it unknown.
    /// No refresh will judge it, but the install's re-authentication
    /// obligation does: once its deadline passes with the node not
    /// re-authenticated under the new policy, it is disconnected.
    #[tokio::test]
    async fn test_an_unknown_node_that_cannot_be_enriched_is_judged_by_reauthentication() {
        use crate::db::{ReauthObligation, ReauthRepo};
        let dir = tempfile::tempdir().unwrap();
        let (asm, node) = red_node_fixture(dir.path()).await;
        let specs = |secs| [attrfile_spec(secs), badge_idp("idp", true)];
        asm.policy_mgr
            .update_policy_from_container_bytes(declaring(&specs(3600), None))
            .await
            .unwrap();
        give_badge(&asm, node, "idp", Duration::from_millis(200)).await;
        vouch(&asm, node, "idp", asm.journal.applied());
        tokio::time::sleep(Duration::from_millis(300)).await;

        install_policy(&asm, declaring(&specs(7200), None)).await;
        let held = stored(&asm, &node);
        let now = SystemTime::now();
        assert!(asm.topo_mgr.has_node(&node), "the install keeps the node");
        assert!(!crate::attr_refresh::is_fresh(&asm, &held, now), "unknown");
        assert!(!crate::attr_refresh::due(&asm, &held, now), "and never due");

        let vinst = asm.policy_mgr.get_current().vinst();
        let repo = ReauthRepo::new(asm.state_db.clone());
        repo.remove_obligation(vinst).await.unwrap();
        repo.add_obligation(&ReauthObligation {
            vinst,
            deadline: SystemTime::now() - Duration::from_secs(1),
        })
        .await
        .unwrap();
        crate::auth_sweep::sweep_reauth_obligations(&asm, false).await;
        assert!(torn_down(&asm, &node).await, "disconnected at the deadline");
    }

    /// Guard: an install that changes no input of any actor (a new
    /// communication rule only) owes no deadline to a fresh actor behind a
    /// live visa.
    #[tokio::test]
    async fn test_an_install_changing_no_input_owes_no_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        install_policy(
            &asm,
            crate::test_helpers::make_trusted_services_policy_allowing(
                &[attrfile_spec(3600)],
                &[("svc:web", 80), ("svc:mail", 25)],
                Some(("user.color", "red")),
            ),
        )
        .await;
        for end in [fixture_client(), fixture_provider()] {
            assert!(crate::test_helpers::fresh(&asm, &end), "{end} fresh");
            assert_eq!(crate::test_helpers::deadline_of(&asm, &end), None);
        }
    }
}
