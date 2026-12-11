//! The disconnect operation: end an actor's session and remove it
//! (`docs/VS_CONTROL_JOURNAL.md`; zl-zipline#350).
//!
//! One commit removes the actor's keys and, for a node, the actors docked at
//! it, its node record and its persisted router edges, and writes the
//! revocation of every visa of the removed actors (and every copy the node
//! held) as revoke records. Only then is memory brought in line: the actor
//! image and the visa store, the router, the address pool, the trusted-service
//! revisions and relay observation, the node's LAN candidate and pair keys,
//! and its VSS worker, which is stopped. So a caller that goes away, or a
//! commit whose reply is lost, never leaves the actor removed with the rest of
//! its state behind.
//!
//! A disconnect names the session it ends. If the actor's session has moved
//! on by the time the applier reaches it (it rejoined, or an earlier
//! disconnect removed it), it is superseded and changes nothing, so an address
//! released for one session is never released again for a later one.

use std::net::IpAddr;
use std::sync::Arc;

use libeval::actor::Actor;
use tracing::{debug, info, warn};
use zpr::vsapi::v1 as vsapi;

use super::mark::Scope;
use super::{About, Committed, OpKind, Operation, Outcome, Requester};
use crate::assembly::Assembly;
use crate::connection_control::{ConnectionControl, actor_session};
use crate::db::{ActorChange, DbOp, HeldActorWrites, HeldVisaWrites, NodeRepo, VisaRevocation};
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;
use crate::topology_mgr::TopoOps;

/// A request to end the session `session` of the actor at `addr`.
#[derive(Debug, Clone)]
pub struct Disconnect {
    /// The actor's ZPR address.
    pub addr: IpAddr,
    /// The session it ends: the actor's `zpr.session` when the caller decided
    /// to disconnect it (`None` for an actor that carries none).
    pub session: Option<String>,
    /// Why it is disconnected.
    pub reason: vsapi::DisconnectReason,
    /// Keep the node if one of its router links is up by the time the
    /// disconnect is applied: the Zode departure check (zl-zipline#284).
    pub unless_link_up: bool,
}

/// Disconnect the actor at `addr`, ending the session it holds now, and wait
/// for the outcome. See [disconnect_session].
pub async fn disconnect(
    asm: &Arc<Assembly>,
    addr: IpAddr,
    reason: vsapi::DisconnectReason,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let session = match asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(&addr) {
        Ok(actor) => actor_session(&actor).map(str::to_string),
        Err(_) => None,
    };
    let request = Disconnect {
        addr,
        session,
        reason,
        unless_link_up: false,
    };
    disconnect_session(asm, request, by).await
}

/// Disconnect `actor`, ending the session it carries, and wait for the
/// outcome: for a caller that decided on the actor as it read it, so a
/// session started since is left alone. See [disconnect_session].
pub async fn disconnect_actor(
    asm: &Arc<Assembly>,
    actor: &Actor,
    reason: vsapi::DisconnectReason,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let Some(addr) = actor.get_zpr_addr() else {
        return Ok(Outcome::Superseded("the actor has no address".into()));
    };
    let request = Disconnect {
        addr: *addr,
        session: actor_session(actor).map(str::to_string),
        reason,
        unless_link_up: false,
    };
    disconnect_session(asm, request, by).await
}

/// Queue `request`, asked for by `by`, and wait for its outcome. The
/// disconnect is carried out once queued, whether or not the caller still
/// waits. The caller must hold none of the locks the applier takes (the
/// topology operation lock, the node commit lock).
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn disconnect_session(
    asm: &Arc<Assembly>,
    request: Disconnect,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let op = Operation::new(OpKind::Disconnect(request), by);
    Ok(asm.journal.submit(asm, op).await?.outcome)
}

/// What a disconnect's plan decided.
struct Plan {
    outcome: Outcome,
    /// The actors it removes: the actor, and for a node the adapters docked at
    /// it (never the visa service's own). Empty unless applied.
    removed: Vec<IpAddr>,
    /// Whether the actor is a node.
    is_node: bool,
    /// The node the actor is docked at, for an adapter.
    dock: Option<IpAddr>,
    actors: Option<ActorChange>,
    visas: Option<VisaRevocation>,
    /// Every store key it changes.
    ops: Vec<DbOp>,
}

impl Plan {
    /// A plan that changes nothing, ending as `outcome`.
    fn none(outcome: Outcome) -> Self {
        Plan {
            outcome,
            removed: Vec::new(),
            is_node: false,
            dock: None,
            actors: None,
            visas: None,
            ops: Vec::new(),
        }
    }
}

/// Carry out the disconnect `op` asks for (`request`) on the applier: plan,
/// commit, apply.
///
/// Interim rule (`docs/plans/2026-12-11-vs-control-journal.md`): the paths
/// that have not moved onto the applier keep their locks, so this takes the
/// ones they need kept apart from a disconnect, in their order -- the topology
/// operation lock, then the node commit lock -- and then holds the actor and
/// visa stores' writes, across the plan, the commit and the apply.
pub(super) async fn run(asm: &Arc<Assembly>, op: &Operation, request: &Disconnect) -> Committed {
    let topo = asm.topo_mgr.ops().await;
    let _node_commit = asm.policy_mgr.lock_node_commit().await;
    // The mark goes up before the plan reads the visa set
    // (docs/VS_CONTROL_JOURNAL.md, "Keeping the two paths consistent").
    let _in_progress = asm.journal.mark.begin(Scope::Actors([request.addr].into()));
    let actor_writes = asm.actor_mgr.hold_actor_writes().await;
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;

    let mut plan = plan(asm, &topo, request, &actor_writes, &visa_writes);
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;

    let about = about(request, &plan);
    let ops = std::mem::take(&mut plan.ops);
    let committed = asm
        .journal
        .commit(op, plan.outcome.clone(), about, ops)
        .await;
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    if plan.outcome == Outcome::Applied {
        apply(asm, &topo, request, plan, &actor_writes, &visa_writes);
        info!(target: JOURNAL, "disconnected {} for {:?} at position {}", request.addr, request.reason, committed.position);
    } else {
        debug!(target: JOURNAL, "disconnect of {} at position {}: {:?}", request.addr, committed.position, committed.outcome);
    }
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterApply,
    )
    .await;
    committed
}

/// Decide the disconnect from memory, with no I/O: whether it still applies
/// and, if so, every store key it changes. The caller holds the locks and the
/// held writes [run] takes.
fn plan(
    asm: &Assembly,
    topo: &TopoOps<'_>,
    request: &Disconnect,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) -> Plan {
    let addr = request.addr;
    let actor = match asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(&addr) {
        Ok(actor) => actor,
        Err(StoreError::NotFound(_)) => {
            return Plan::none(Outcome::Superseded("the actor is gone".into()));
        }
        Err(e) => return Plan::none(Outcome::Rejected(format!("{e}"))),
    };
    if actor_session(&actor) != request.session.as_deref() {
        return Plan::none(Outcome::Superseded("its session has ended".into()));
    }
    if request.unless_link_up && asm.topo_mgr.has_a_link_up(&addr) {
        return Plan::none(Outcome::Superseded("a link of the node is up".into()));
    }

    let is_node = actor.is_node();
    let vs_addr = asm.config.get_vs_addr();
    let mut removed = vec![addr];
    let mut ops = Vec::new();
    let dock = if is_node {
        // The visa service keeps running across its docking node's departure
        // (zipline#167), so its own adapter is spared.
        removed.extend(
            asm.actor_mgr
                .adapters_docked_at(&addr)
                .into_iter()
                .filter(|adapter| *adapter != vs_addr),
        );
        ops.extend(NodeRepo::removal_ops(&addr));
        ops.extend(asm.topo_mgr.node_removal_ops(topo, &addr));
        None
    } else {
        let dock = asm.actor_mgr.get_docking_node_for_adapter(&addr);
        ops.extend(dock.map(|node| NodeRepo::undock_op(&node, &addr)));
        dock
    };

    let actors = actor_writes.plan_removal(&removed);
    let visas = match visa_writes.plan_revocation(&removed, is_node.then_some(addr)) {
        Ok(visas) => visas,
        Err(e) => return Plan::none(Outcome::Rejected(format!("{e}"))),
    };
    match actor_writes.ops(&actors) {
        Ok(actor_ops) => ops.extend(actor_ops),
        Err(e) => return Plan::none(Outcome::Rejected(format!("{e}"))),
    }
    ops.extend(visa_writes.ops(&visas));
    Plan {
        outcome: Outcome::Applied,
        removed,
        is_node,
        dock,
        actors: Some(actors),
        visas: Some(visas),
        ops,
    }
}

/// The summary fields of a disconnect: the actor, the session generation it
/// ends, its reason, and the visas it revoked.
fn about(request: &Disconnect, plan: &Plan) -> About {
    About {
        kind: "disconnect",
        actors: vec![request.addr],
        epoch: Some(crate::link_state::session_generation(
            request.session.as_deref(),
        )),
        cause: Some(format!("{:?}", request.reason)),
        invalidated: plan
            .visas
            .as_ref()
            .map(|visas| (plan.removed.clone(), visas.count())),
    }
}

/// Bring memory in line with a disconnect whose commit has landed. Synchronous:
/// nothing can come between the store and memory.
fn apply(
    asm: &Assembly,
    topo: &TopoOps<'_>,
    request: &Disconnect,
    plan: Plan,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) {
    let addr = request.addr;
    if let Some(actors) = plan.actors {
        actor_writes.apply(actors);
    }
    if let Some(visas) = plan.visas {
        visa_writes.apply(visas);
    }
    for removed in &plan.removed {
        // A later actor at a recycled address must not inherit these.
        asm.ts_mgr.forget_actor_revisions(removed);
        if asm.net_mgr.is_managed_address(removed)
            && let Err(e) = asm.net_mgr.release_zpr_addr(*removed)
        {
            // Only means the address is not from our pool.
            warn!(target: JOURNAL, "failed to release ZPR address {removed}: {e}");
        }
    }
    // The node is gone; its next join through the relay records a new
    // observation (zl-zipline#264). Its LAN candidate and pair keys go too
    // (ZBOLT v1.1).
    asm.observed_substrate.remove(&addr);
    crate::vsapi_worker::session_end_pair_change(asm, topo, &addr);
    if plan.is_node {
        asm.topo_mgr.forget_node(topo, &addr);
        asm.actor_mgr.forget_node(&addr);
        ConnectionControl::stop_vss_worker(asm.vss_mgr.get_handle(&addr), &addr);
    } else if plan.dock.is_some() {
        asm.actor_mgr.forget_docking(&addr);
    }
}
