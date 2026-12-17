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

use super::{About, Committed, Invalidated, OpKind, Operation, Outcome, Requester};
use crate::assembly::Assembly;
use crate::connection_control::actor_session;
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
    /// The node that asked (`notifyDisconnect`), as its handler found it
    /// under the topology guard. The applier checks that it still holds under
    /// its own guard before it plans ([AskedBy::still_holds]), and the
    /// disconnect is superseded if not. `None` for the visa service's own
    /// disconnects.
    pub asked_by: Option<AskedBy>,
    /// The deadline the housekeeper found the actor past
    /// ([crate::auth_sweep]): the disconnect is superseded unless the actor is
    /// still past it ([Due::still_due]), so a renewal or a re-authentication
    /// that lands first wins. A disconnect with a deadline also asks the
    /// node an adapter was docked at to drop its authentication
    /// ([revoke_undocked_auths]). `None` for every other disconnect.
    pub due: Option<Due>,
}

/// A deadline an actor is past, which a disconnect the housekeeper queues
/// for it carries ([Disconnect::due]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Its authentication expired at this time.
    AuthExpired(std::time::SystemTime),
    /// It owes a re-authentication under this policy generation (vinst),
    /// whose deadline has passed.
    Reauth(u64),
}

impl Due {
    /// Whether `actor` is still past this deadline: its authentication
    /// expires no later than the expiry the housekeeper saw (a renewal moves
    /// it later), or its `zpr.vinst` is still below the generation it owes
    /// (a re-authentication raises it).
    fn still_due(&self, actor: &Actor) -> bool {
        match self {
            Due::AuthExpired(expired) => actor
                .get_authentication_expiration_with_gate()
                .is_some_and(|(expiry, _gate)| expiry <= *expired),
            Due::Reauth(vinst) => crate::auth_sweep::actor_vinst(actor) < *vinst,
        }
    }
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
    /// session epoch ([crate::actor_mgr::Docking::epoch]).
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
        return Some(Authority::Docked(docking.epoch));
    }
    (asm.actor_mgr.get_docking_node_for_aaa(&target) == Some(caller)).then_some(Authority::Aaa)
}

impl Disconnect {
    /// A disconnect of `addr` ending `session` for `reason`, with no departure
    /// check.
    pub fn of(addr: IpAddr, session: Option<String>, reason: vsapi::DisconnectReason) -> Self {
        Disconnect {
            addr,
            session,
            reason,
            departure: None,
            asked_by: None,
            due: None,
        }
    }
}

/// Disconnect the actor at `addr`, ending the session it holds now, and wait
/// for the outcome: for the tests, which drive a disconnect of whatever is
/// there. See [disconnect_session].
#[cfg(test)]
pub async fn disconnect(
    asm: &Arc<Assembly>,
    addr: IpAddr,
    reason: vsapi::DisconnectReason,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let request = Disconnect::of(addr, session_of(asm, &addr), reason);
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
    /// What it tears down, if it applies.
    teardown: Option<Teardown>,
}

impl Plan {
    /// A plan that changes nothing, ending as `outcome`.
    fn none(outcome: Outcome) -> Self {
        Plan {
            outcome,
            teardown: None,
        }
    }
}

/// The teardown of one or more actors, planned under the applier's locks and
/// held writes ([plan_teardown]) and applied once its commit has landed
/// ([apply_teardown]). The disconnect is one; an operation that removes
/// actors as part of what it does (a denylist add) composes it.
pub(super) struct Teardown {
    /// The actors it was asked to remove, or for an address with no actor
    /// left, the address.
    pub targets: Vec<IpAddr>,
    /// The actors it removes: the targets, and for a node the adapters docked
    /// at it (never the visa service's own).
    pub removed: Vec<IpAddr>,
    /// The actors whose visas it revokes: those it removes, or the address
    /// alone when there is no actor there.
    pub revoked_for: Vec<IpAddr>,
    /// The nodes among the targets.
    nodes: Vec<IpAddr>,
    /// The adapters it undocks.
    undocked: Vec<IpAddr>,
    actors: Option<ActorChange>,
    visas: VisaRevocation,
    /// Every store key it changes.
    pub ops: Vec<DbOp>,
}

impl Teardown {
    /// How many hostname claims its actor change refused, for
    /// `CounterType::HostnameClaimRejected`.
    pub fn rejected_claims(&self) -> usize {
        self.actors.as_ref().map_or(0, ActorChange::rejected_claims)
    }

    /// How many visas it revokes.
    pub fn revoked(&self) -> u64 {
        self.visas.count()
    }

    /// The adapters it undocks.
    pub fn undocked_adapters(&self) -> &[IpAddr] {
        &self.undocked
    }

    /// The visas it rewrites, for the caller to withhold if its commit stops
    /// the applier.
    pub fn visa_ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.visas.visa_ids()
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
    // disconnect can remove and, for a node, the links visas through it cross
    // (docs/VS_CONTROL_JOURNAL.md, "Keeping the two paths consistent").
    let scope = std::iter::once(request.addr).chain(docked.iter().flatten().flatten().copied());
    let in_progress = asm
        .journal
        .mark
        .begin_removal(scope.collect(), asm.topo_mgr.link_pairs_of([&request.addr]));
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
    let ops = plan
        .teardown
        .as_mut()
        .map(|teardown| std::mem::take(&mut teardown.ops))
        .unwrap_or_default();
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
            for visa_id in plan.teardown.iter().flat_map(Teardown::visa_ids) {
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

    if let Some(teardown) = plan.teardown {
        if let Some(token) = request.departure {
            asm.topo_mgr.take_departure(&topo, &request.addr, token);
        }
        if request.due.is_some() {
            revoke_undocked_auths(asm, &topo, teardown, &actor_writes, &visa_writes);
        } else {
            apply_teardown(asm, &topo, teardown, &actor_writes, &visa_writes);
        }
        log_disconnected(&request.addr, request.reason, committed.position);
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
/// docking a restart did not load into memory, or a commit that stopped the
/// applier left, is in the store only, and the node's removal must take that
/// adapter too. Waits, as the commit does, while the store cannot be read.
///
/// ## Errors
/// A store error waiting cannot clear, such as a docking record that does not
/// decode ([super::recoverable]).
pub(super) async fn docked_adapters(
    asm: &Assembly,
    addr: &IpAddr,
) -> Result<Option<Vec<IpAddr>>, StoreError> {
    // By the role it is stored in: known for a record that does not decode.
    let is_node = asm.actor_mgr.actor_reader().role_of(addr) == Some(crate::db::Role::Node);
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
    if let Some(due) = &request.due
        && !due.still_due(&actor)
    {
        return Plan::none(Outcome::Superseded(
            "it renewed or re-authenticated since it was found past its deadline".into(),
        ));
    }
    if let Some(token) = request.departure
        && (!asm.topo_mgr.departure_pending(topo, &addr, token)
            || asm.topo_mgr.has_a_link_up(&addr))
    {
        return Plan::none(Outcome::Superseded(
            "a link of the node came up since its departure check".into(),
        ));
    }

    if actor.is_node() != docked.is_some() {
        // Not expected under the locks [run] holds; refused rather than
        // planned without the node's docked adapters, or the mark over them.
        return Plan::none(Outcome::Rejected(
            "the actor at the address changed while the disconnect was planned".into(),
        ));
    }
    match plan_teardown(
        asm,
        topo,
        &[(addr, docked)],
        actor_writes,
        visa_writes,
        Alongside::default(),
    ) {
        Ok(teardown) => Plan {
            outcome: Outcome::Applied,
            teardown: Some(teardown),
        },
        Err(reason) => Plan::none(Outcome::Rejected(reason)),
    }
}

/// What an operation writes in the commit of a teardown it composes, beside
/// the teardown ([plan_teardown]): a policy install's actor writes and visa
/// revocations (`journal::install`). Nothing, for a disconnect or a denylist
/// add.
#[derive(Default)]
pub(super) struct Alongside<'a> {
    /// Actors written over their stored records, none of them torn down.
    pub updates: &'a [Actor],
    /// The policy service names their writes claim under, and whether the
    /// hostname claim pass runs again over every actor under them; `None`
    /// for the current policy's, and no pass.
    pub names: Option<(&'a std::collections::HashSet<String>, bool)>,
    /// Other live visas it revokes.
    pub revoke: &'a [u64],
}

/// Plan the teardown of `targets`, actors memory holds, each with the
/// adapters docked at it if it is a node ([docked_adapters]), else `None`:
/// every store key that removes them, the adapters docked at the nodes (never
/// the visa service's own: it keeps running across its docking node's
/// departure, zipline#167), the nodes' records and router edges, the
/// adapters' dockings, and the revocation of every live visa of the removed
/// actors and of every copy the nodes held, with what an operation composing
/// it writes `alongside` in the same actor change and visa revocation. Pure:
/// reads memory only. The caller holds the locks and the held writes the
/// disconnect's run takes, and the mark over every actor it can remove (or
/// over every visa, for a policy install).
///
/// ## Errors
/// Why it is refused: a record cannot be written.
pub(super) fn plan_teardown(
    asm: &Assembly,
    topo: &TopoOps<'_>,
    targets: &[(IpAddr, Option<&[IpAddr]>)],
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
    alongside: Alongside<'_>,
) -> Result<Teardown, String> {
    let vs_addr = asm.config.get_vs_addr();
    let mut removed = Vec::new();
    let mut nodes = Vec::new();
    let mut undocked = Vec::new();
    let mut ops = Vec::new();
    for (addr, docked) in targets {
        removed.push(*addr);
        if let Some(docked) = docked {
            removed.extend(docked.iter().filter(|adapter| **adapter != vs_addr));
            ops.extend(NodeRepo::removal_ops(addr));
            ops.extend(asm.topo_mgr.node_removal_ops(topo, addr));
            nodes.push(*addr);
        } else if let Some(node) = asm.actor_mgr.get_docking_node_for_adapter(addr) {
            ops.push(NodeRepo::undock_op(&node, addr));
            undocked.push(*addr);
        }
    }
    removed.sort_unstable();
    removed.dedup();
    let actors = match alongside.names {
        None => actor_writes.plan_removal(&removed),
        Some((names, reclaim)) => actor_writes
            .plan_install(&removed, alongside.updates, names, reclaim)
            .map_err(|e| format!("{e}"))?,
    };
    let visas = visa_writes
        .plan_revocation_with(&removed, &nodes, alongside.revoke)
        .map_err(|e| format!("{e}"))?;
    ops.extend(actor_writes.ops(&actors).map_err(|e| format!("{e}"))?);
    ops.extend(visa_writes.ops(&visas));
    Ok(Teardown {
        targets: targets.iter().map(|(addr, _)| *addr).collect(),
        revoked_for: removed.clone(),
        removed,
        nodes,
        undocked,
        actors: Some(actors),
        visas,
        ops,
    })
}

/// The plan for an address with no actor: revoke the visas it is the source
/// or destination of, undock it if it is still docked (a removal cancelled
/// after its actor write leaves the docking behind), and change nothing else
/// -- in particular, release no address, which may be one handed to a node
/// that is joining. Superseded if there is nothing to do.
fn plan_visas_only(asm: &Assembly, request: &Disconnect, visa_writes: &HeldVisaWrites<'_>) -> Plan {
    let visas = match visa_writes.plan_revocation(&[request.addr], &[]) {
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
        teardown: Some(Teardown {
            targets: vec![request.addr],
            removed: Vec::new(),
            revoked_for: vec![request.addr],
            nodes: Vec::new(),
            undocked: dock.map(|_| request.addr).into_iter().collect(),
            actors: None,
            visas,
            ops,
        }),
    }
}

/// The summary fields of a disconnect: the actor, the session generation it
/// ends, its reason and the deadline it was queued for, and the visas it
/// revoked.
fn about(request: &Disconnect, plan: &Plan) -> About {
    About {
        kind: "disconnect",
        actors: vec![request.addr],
        epoch: Some(crate::link_state::session_epoch(request.session.as_deref())),
        cause: Some(match request.due {
            None => format!("{:?}", request.reason),
            Some(Due::AuthExpired(_)) => format!("{:?}: authentication expired", request.reason),
            Some(Due::Reauth(vinst)) => format!(
                "{:?}: no re-authentication under vinst {vinst} by the deadline",
                request.reason
            ),
        }),
        invalidated: plan
            .teardown
            .as_ref()
            .map(|teardown| Invalidated::Actors(teardown.revoked_for.clone(), teardown.revoked())),
    }
}

/// Log that the actor at `addr` was disconnected for `reason` by the
/// operation at journal `position`. The integration tests wait for this line
/// (`disconnected` in core/integration-test/lib/zode_funcs.sh): keep its
/// wording.
pub(super) fn log_disconnected(addr: &IpAddr, reason: vsapi::DisconnectReason, position: u64) {
    info!(target: JOURNAL, "disconnect actor at {addr} for reason {reason:?} (journal position {position})");
}

/// Bring memory in line with a teardown whose commit has landed: the actor
/// image and the visa store, the address pool and trusted-service revisions
/// of every removed actor, each target's relay observation, LAN candidate
/// and pair keys, the router and VSS worker of each node, and each undocked
/// adapter's docking. Synchronous: nothing can come between the store and
/// memory.
pub(super) fn apply_teardown(
    asm: &Assembly,
    topo: &TopoOps<'_>,
    teardown: Teardown,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) {
    if let Some(actors) = teardown.actors {
        actor_writes.apply(actors);
    }
    visa_writes.apply(teardown.visas);
    for removed in &teardown.removed {
        // A later actor at a recycled address must not inherit these.
        asm.ts_mgr.forget_actor_revisions(removed);
        if let Err(e) = asm.net_mgr.release_assigned(*removed) {
            warn!(target: JOURNAL, "failed to release ZPR address {removed}: {e}");
        }
    }
    // A node that is gone records a new observation at its next join
    // through the relay (zl-zipline#264). Its LAN candidate and pair keys go
    // too (ZBOLT v1.1).
    for target in &teardown.targets {
        asm.observed_substrate.remove(target);
        crate::vsapi_worker::session_end_pair_change(asm, topo, target);
    }
    for node in &teardown.nodes {
        asm.topo_mgr.forget_node(topo, node);
        asm.actor_mgr.forget_node(node);
        asm.node_topologies.forget(node);
    }
    for adapter in &teardown.undocked {
        asm.actor_mgr.forget_docking(adapter);
    }
}

/// Apply `teardown`, as [apply_teardown] does, and ask each node that stays
/// to drop the authentication of the adapters it undocked from it: the
/// request is recorded for the node ([crate::node_auth]) and its worker is
/// nudged, which sends it until the node acks it. Used by the operations
/// that remove an adapter the node did not ask to remove: a denylist add,
/// and a disconnect the housekeeper queued for a deadline.
pub(super) fn revoke_undocked_auths(
    asm: &Assembly,
    topo: &TopoOps<'_>,
    teardown: Teardown,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) {
    // Read before the teardown forgets the dockings. A node the teardown
    // removes takes its adapters' authentications with it.
    let departing: std::collections::HashSet<IpAddr> = teardown.targets.iter().copied().collect();
    let mut by_node: std::collections::BTreeMap<IpAddr, Vec<IpAddr>> = Default::default();
    for adapter in teardown.undocked_adapters() {
        if let Some(node) = asm.actor_mgr.get_docking_node_for_adapter(adapter)
            && !departing.contains(&node)
        {
            by_node.entry(node).or_default().push(*adapter);
        }
    }
    apply_teardown(asm, topo, teardown, actor_writes, visa_writes);
    for (node, adapters) in by_node {
        asm.auth_requests
            .add(crate::node_auth::AuthRequest::Revoke, node, &adapters);
        if let Some(handle) = asm.node_topologies.worker(&node) {
            handle.nudge();
        }
    }
}
