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
    /// The Zode departure check this carries out (zl-zipline#284), by its
    /// token: the disconnect is superseded unless that check is still pending
    /// (no link of the node came up since it was scheduled) and no router link
    /// of the node is up.
    pub departure: Option<u64>,
    /// The policy instance (vinst) the actor was judged invalid under, for a
    /// policy pass: the disconnect is superseded if another is current, as the
    /// actor may be valid under it. The applier also judges the actor again
    /// under that policy, and the disconnect is superseded if the policy
    /// approves it now (its attributes were refreshed meanwhile).
    pub policy: Option<u64>,
    /// The node that asked (`notifyDisconnect`), as its handler found it
    /// under the topology guard. The applier checks that it still holds under
    /// its own guard before it plans ([AskedBy::still_holds]), and the
    /// disconnect is superseded if not. `None` for the visa service's own
    /// disconnects.
    pub asked_by: Option<AskedBy>,
}

/// A node that asks for a disconnect: its address and session, and its
/// authority over the actor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskedBy {
    /// The node's ZPR address.
    pub node: IpAddr,
    /// The node's session (its `zpr.session`) when it asked: a session of
    /// the node that started since did not ask.
    pub session: Option<String>,
    /// Its authority over the actor ([authority_over]): an adapter that
    /// docked again since, at another node or the same one, is a new
    /// docking the request has no authority over.
    pub authority: Authority,
}

impl AskedBy {
    /// The node at `node` asking now to disconnect the actor at `target`, or
    /// `None` if it has no authority over it. The caller holds the topology
    /// guard.
    pub(crate) fn now(asm: &Assembly, node: IpAddr, target: IpAddr) -> Option<AskedBy> {
        Some(AskedBy {
            node,
            session: session_of(asm, &node),
            authority: authority_over(asm, node, target)?,
        })
    }

    /// Whether the node asking still could, in the same session, for the
    /// actor at `target`. The caller holds the topology guard.
    fn still_holds(&self, asm: &Assembly, target: IpAddr) -> bool {
        AskedBy::now(asm, self.node, target).as_ref() == Some(self)
    }
}

/// The session of the actor at `addr` (its `zpr.session`), if it has one.
fn session_of(asm: &Assembly, addr: &IpAddr) -> Option<String> {
    asm.actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(addr)
        .ok()
        .and_then(|actor| actor_session(&actor).map(str::to_string))
}

/// What lets a node disconnect an actor (zipline#182): only itself, an
/// adapter docked at it, or an AAA actor registered to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authority {
    /// The actor is the node itself.
    Itself,
    /// The actor is an adapter docked at the node, in the docking with this
    /// incarnation ([crate::actor_mgr::Docking::incarnation]).
    Docked(u64),
    /// The actor is an AAA actor registered to the node.
    Aaa,
}

/// The authority the node at `caller` has over the actor at `target` now, if
/// any. The caller holds the topology guard, so the answer stands while it
/// holds it; a request that carries it past the guard is checked again by the
/// applier ([Disconnect::asked_by]).
fn authority_over(asm: &Assembly, caller: IpAddr, target: IpAddr) -> Option<Authority> {
    if target == caller {
        return Some(Authority::Itself);
    }
    if let Some(docking) = asm.actor_mgr.docking_of(&target)
        && docking.node == caller
    {
        return Some(Authority::Docked(docking.incarnation));
    }
    (asm.actor_mgr.get_docking_node_for_aaa(&target) == Some(caller)).then_some(Authority::Aaa)
}

impl Disconnect {
    /// A disconnect of `addr` ending `session` for `reason`, with no departure
    /// check and no policy to compare.
    pub fn of(addr: IpAddr, session: Option<String>, reason: vsapi::DisconnectReason) -> Self {
        Disconnect {
            addr,
            session,
            reason,
            departure: None,
            policy: None,
            asked_by: None,
        }
    }
}

/// Disconnect the actor at `addr`, ending the session it holds now, and wait
/// for the outcome. See [disconnect_session].
pub async fn disconnect(
    asm: &Arc<Assembly>,
    addr: IpAddr,
    reason: vsapi::DisconnectReason,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let request = Disconnect::of(addr, session_of(asm, &addr), reason);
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
    let request = Disconnect::of(*addr, actor_session(actor).map(str::to_string), reason);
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
    /// The actors whose visas it revokes: those it removes, or the address
    /// alone when there is no actor there.
    revoked_for: Vec<IpAddr>,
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
            revoked_for: Vec::new(),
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
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &Disconnect,
) -> Result<Committed, StoreError> {
    let topo = asm.topo_mgr.ops().await;
    let _node_commit = asm.policy_mgr.lock_node_commit().await;
    let docked = docked_adapters(asm, &request.addr).await;
    // The mark goes up before the plan reads the visa set, for every actor the
    // disconnect can remove (docs/VS_CONTROL_JOURNAL.md, "Keeping the two paths
    // consistent").
    let scope = std::iter::once(request.addr).chain(docked.iter().flatten().flatten().copied());
    let in_progress = asm.journal.mark.begin(Scope::Actors(scope.collect()));
    let actor_writes = asm.actor_mgr.hold_actor_writes().await;
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;

    let mut plan = match &docked {
        Ok(docked) => plan(
            asm,
            &topo,
            request,
            docked.as_deref(),
            &actor_writes,
            &visa_writes,
        ),
        // The reason is published (`GET /admin/journal`): the store's error,
        // which can quote what the store holds, goes to the log only.
        Err(e) => {
            warn!(target: JOURNAL, "cannot read the adapters docked at {}: {e}", request.addr);
            Plan::none(Outcome::Rejected(
                "the adapters docked at the node cannot be read".into(),
            ))
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;

    let about = about(request, &plan);
    let ops = std::mem::take(&mut plan.ops);
    let committed = match asm
        .journal
        .commit(op, plan.outcome.clone(), about, ops)
        .await
    {
        Ok(committed) => committed,
        Err(e) => {
            // The store may hold part of the commit, and memory does not
            // follow it. Until the visa service restarts, the mark stays up
            // for these actors, so no visa is issued for them from memory the
            // store may no longer match, and the visas it revokes are
            // withheld, so none is delivered from that memory either.
            std::mem::forget(in_progress);
            for visa_id in plan.visas.iter().flat_map(|visas| visas.visa_ids()) {
                asm.visa_mgr.quarantine(visa_id);
            }
            return Err(e);
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    if plan.outcome == Outcome::Applied {
        apply(asm, &topo, request, plan, &actor_writes, &visa_writes);
        // The integration tests wait for this line (`disconnected` in
        // core/integration-test/lib/zode_funcs.sh): keep its wording.
        info!(target: JOURNAL, "disconnect actor at {} for reason {:?} (journal position {})", request.addr, request.reason, committed.position);
    } else {
        debug!(target: JOURNAL, "disconnect of {} at position {}: {:?}", request.addr, committed.position, committed.outcome);
    }
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterApply,
    )
    .await;
    Ok(committed)
}

/// The adapters docked at `addr` if memory holds a node there, `None` if it
/// holds anything else: those memory records, and those the store records. A
/// docking write whose caller went away before memory followed is in the
/// store only (`add_adapter_via_node`), and the node's removal must take that
/// adapter too. Waits, as the commit does, while the store cannot be read.
///
/// ## Errors
/// A store error waiting cannot clear, such as a docking record that does not
/// decode ([super::recoverable]).
async fn docked_adapters(asm: &Assembly, addr: &IpAddr) -> Result<Option<Vec<IpAddr>>, StoreError> {
    let is_node = asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(addr)
        .is_ok_and(|actor| actor.is_node());
    if !is_node {
        return Ok(None);
    }
    let mut docked = asm.actor_mgr.adapters_docked_at(addr);
    let stored = super::until_answered(&format!("the adapters docked at {addr}"), || {
        asm.actor_mgr.get_adapters_connected_to_node(addr)
    })
    .await?;
    docked.extend(stored);
    docked.sort_unstable();
    docked.dedup();
    Ok(Some(docked))
}

/// Decide the disconnect from memory, with no I/O: whether it still applies
/// and, if so, every store key it changes. `docked` are the adapters docked
/// at the actor if it was a node when [run] looked ([docked_adapters]). The
/// caller holds the locks and the held writes [run] takes.
fn plan(
    asm: &Assembly,
    topo: &TopoOps<'_>,
    request: &Disconnect,
    docked: Option<&[IpAddr]>,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) -> Plan {
    let addr = request.addr;
    if let Some(asked_by) = &request.asked_by
        && !asked_by.still_holds(asm, addr)
    {
        return Plan::none(Outcome::Superseded(format!(
            "node {} is no longer in the session, or has no longer the authority over the actor, it asked under",
            asked_by.node
        )));
    }
    let actor = match asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(&addr) {
        Ok(actor) => actor,
        // A stored actor is gone, or the address never had one (an AAA actor a
        // node registered): only visas can be left at the address.
        Err(StoreError::NotFound(_)) if request.session.is_none() => {
            return plan_visas_only(asm, request, visa_writes);
        }
        Err(StoreError::NotFound(_)) => {
            return Plan::none(Outcome::Superseded("the actor is gone".into()));
        }
        Err(e) => return Plan::none(Outcome::Rejected(format!("{e}"))),
    };
    if actor_session(&actor) != request.session.as_deref() {
        return Plan::none(Outcome::Superseded("its session has ended".into()));
    }
    if let Some(token) = request.departure
        && (!asm.topo_mgr.departure_pending(topo, &addr, token)
            || asm.topo_mgr.has_a_link_up(&addr))
    {
        return Plan::none(Outcome::Superseded(
            "a link of the node came up since its departure check".into(),
        ));
    }
    if let Some(vinst) = request.policy {
        let policy = asm.policy_mgr.get_current_snapshot();
        if policy.vinst() != vinst {
            return Plan::none(Outcome::Superseded(
                "a newer policy is installed than the one it was judged under".into(),
            ));
        }
        if !crate::event_mgr::policy_rejects(&policy, &actor) {
            return Plan::none(Outcome::Superseded(
                "the policy approves the actor as it is now".into(),
            ));
        }
    }

    let is_node = actor.is_node();
    if is_node != docked.is_some() {
        // Not expected under the locks [run] holds; refused rather than
        // planned without the node's docked adapters, or the mark over them.
        return Plan::none(Outcome::Rejected(
            "the actor at the address changed while the disconnect was planned".into(),
        ));
    }
    let vs_addr = asm.config.get_vs_addr();
    let mut removed = vec![addr];
    let mut ops = Vec::new();
    let dock = if let Some(docked) = docked {
        // The visa service keeps running across its docking node's departure
        // (zipline#167), so its own adapter is spared.
        removed.extend(docked.iter().filter(|adapter| **adapter != vs_addr));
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
        revoked_for: removed.clone(),
        removed,
        is_node,
        dock,
        actors: Some(actors),
        visas: Some(visas),
        ops,
    }
}

/// The plan for an address with no actor: revoke the visas it is the source
/// or destination of, undock it if it is still docked (a removal cancelled
/// after its actor write leaves the docking behind), and change nothing else
/// -- in particular, release no address, which may be one handed to a node
/// that is joining. Superseded if there is nothing to do.
fn plan_visas_only(asm: &Assembly, request: &Disconnect, visa_writes: &HeldVisaWrites<'_>) -> Plan {
    let visas = match visa_writes.plan_revocation(&[request.addr], None) {
        Ok(visas) => visas,
        Err(e) => return Plan::none(Outcome::Rejected(format!("{e}"))),
    };
    let dock = asm.actor_mgr.get_docking_node_for_adapter(&request.addr);
    if visas.count() == 0 && dock.is_none() {
        return Plan::none(Outcome::Superseded("the actor is gone".into()));
    }
    let mut ops = visa_writes.ops(&visas);
    ops.extend(dock.map(|node| NodeRepo::undock_op(&node, &request.addr)));
    Plan {
        outcome: Outcome::Applied,
        removed: Vec::new(),
        revoked_for: vec![request.addr],
        is_node: false,
        dock,
        actors: None,
        ops,
        visas: Some(visas),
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
            .map(|visas| (plan.revoked_for.clone(), visas.count())),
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
    if let Some(token) = request.departure {
        asm.topo_mgr.take_departure(topo, &addr, token);
    }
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
