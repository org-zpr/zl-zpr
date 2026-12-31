//! The join operation: a node's VS-API `authenticate`, which starts its
//! session (`docs/VS_CONTROL_JOURNAL.md`; zl-zipline#350, #357).
//!
//! The caller authenticates the node and has policy approve it before it
//! queues the join: the challenge, the signature, the trusted-service
//! queries. The plan decides everything that depends on the state: whether
//! the approval still holds, the node's address (the one it carries, or one
//! from the pool), its session (the join's log position), and for a fresh
//! connect (`ctype=Reset`) the teardown of its previous session. One commit
//! writes the node's actor, its node record, its router edges, that
//! teardown, and the revocation of the node's visas that the attributes it
//! drops of the stored actor allowed. Only then is memory brought in line: the actor image and the
//! visa store, the router, the visa service's docking and the pair change.
//! So a caller that goes away, or a commit whose reply is lost, never leaves
//! a node half joined, and no peer's topology names a joiner whose join has
//! not committed (zl-zipline#323).

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use libeval::actor::{Actor, Role};
use libeval::attribute::{Attribute, key};
use tracing::{debug, info, warn};
use vstd::prelude::*;

use super::reauthorize;
use super::{About, Committed, Invalidated, OpKind, Operation, Outcome, Requester};
use crate::assembly::Assembly;
use crate::connection_control::{
    AddrAssignment, AddrClaim, Approved, assign_address, attributes_dropped, own_addr,
};
use crate::counters::CounterType;
use crate::db::{
    ActorChange, DbOp, HeldActorWrites, HeldVisaWrites, LinkRepo, Node, NodeRepo, VisaRevocation,
};
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;
use crate::net_mgr::NetMgr;
#[cfg(verus_only)]
use crate::verus_specs::*;
#[cfg(verus_only)]
use libeval::verus_specs::*;

use libeval::policy::LinkDescription;

/// A request to join the node policy approved (`authenticate`).
#[derive(Debug, Clone)]
pub struct Join {
    /// The node, as authentication and policy approved it: it carries the
    /// address it was pinned or granted, if any, and no session.
    pub approved: Approved,
    /// The address the node asked for.
    pub requested: IpAddr,
    /// Whether the node joined over a link: it is reachable only at the
    /// address it asked for, so any other refuses the join.
    pub over_link: bool,
    /// A reconnect keeps the node's previous state; a fresh connect
    /// (`ctype=Reset`) tears it down.
    pub reconnect: bool,
    /// The node's LAN candidate for this session (ZBOLT v1.1).
    pub lan_addr: Option<SocketAddr>,
    /// Where the applier leaves the joined node for the caller. A join's
    /// identity is never retried (a retried `authenticate` is a new join), so
    /// only the call that queued it reads this.
    joined: Arc<OnceLock<Joined>>,
}

/// A join that applied: the node as it joined. Its peers learn of it from the
/// topology refresh that follows the join on the applier
/// ([crate::node_topology]), whether or not the caller is still there.
#[derive(Debug, Clone)]
pub struct Joined {
    pub actor: Actor,
}

impl Join {
    /// A join of the node `approved`, which asked for `requested`.
    pub fn new(
        approved: Approved,
        requested: IpAddr,
        over_link: bool,
        reconnect: bool,
        lan_addr: Option<SocketAddr>,
    ) -> Self {
        Join {
            approved,
            requested,
            over_link,
            reconnect,
            lan_addr,
            joined: Arc::default(),
        }
    }

    /// The address the approved node carries, if any.
    fn preset(&self) -> Option<IpAddr> {
        self.approved.actor.get_zpr_addr().copied()
    }
}

/// Queue `request`, asked for by `by`, and wait for its outcome: the joined
/// node if it applied, else how it ended. The join is carried out once
/// queued, whether or not the caller still waits. The caller must hold none
/// of the locks the applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn join(
    asm: &Arc<Assembly>,
    request: Join,
    by: Requester,
) -> Result<Result<Joined, Outcome>, ServiceError> {
    let joined = request.joined.clone();
    let op = Operation::new(OpKind::Join(request), by);
    let committed = asm.journal.submit(asm, op).await?;
    match (committed.outcome, joined.get()) {
        (Outcome::Applied, Some(joined)) => Ok(Ok(joined.clone())),
        (Outcome::Applied, None) => Err(ServiceError::Internal(
            "the join applied without its node".into(),
        )),
        (outcome, _) => Ok(Err(outcome)),
    }
}

/// What the plan reads of the store before it runs, under the applier's
/// locks.
struct Reads {
    /// The adapters docked at the node's previous session, for a fresh
    /// connect at a known address.
    docked: Vec<IpAddr>,
    /// The node's policy peers with a node record.
    connected: Vec<IpAddr>,
}

/// What a join's plan decided.
struct Plan {
    outcome: Outcome,
    /// The node as it joins.
    actor: Option<Actor>,
    /// The address drawn from the pool for it, returned if the join is not
    /// applied.
    drawn: Option<IpAddr>,
    /// The adapters a fresh connect tears down.
    removed: Vec<IpAddr>,
    /// Whether the visa service's own adapter is recorded as docked at the
    /// node (the docking hack: the visa service assumes the first node to
    /// join is its dock).
    docks_vs: bool,
    /// The node's policy links.
    links: Vec<(IpAddr, LinkDescription)>,
    /// How many links policy declares that cannot be described.
    undescribed: usize,
    actors: Option<ActorChange>,
    visas: Option<VisaRevocation>,
    /// Whether it revokes visas of the node itself: those the attributes it
    /// drops of the stored actor allowed, and those that would outlive the
    /// validity of its enrichment.
    revokes_own: bool,
    /// Every store key it changes.
    ops: Vec<DbOp>,
}

impl Plan {
    /// A plan that changes nothing, ending as `outcome`.
    fn none(outcome: Outcome) -> Self {
        Plan {
            outcome,
            actor: None,
            drawn: None,
            removed: Vec::new(),
            docks_vs: false,
            links: Vec::new(),
            undescribed: 0,
            actors: None,
            visas: None,
            revokes_own: false,
            ops: Vec::new(),
        }
    }

    /// A refusal for `reason`, after `drawn` was drawn from the pool.
    fn rejected(drawn: Option<IpAddr>, reason: impl Into<String>) -> Self {
        Plan {
            drawn,
            ..Plan::none(Outcome::Rejected(reason.into()))
        }
    }
}

/// Carry out the join `op` asks for (`request`) on the applier: plan,
/// commit, apply, holding the actor and visa stores' writes.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &Join,
) -> Result<Committed, StoreError> {
    let reads = read(asm, request).await;
    let preset = request.preset();
    let scope = preset
        .iter()
        .chain(reads.iter().flat_map(|reads| &reads.docked))
        .copied();
    // A fresh join drops the node's copy of every visa routed through it
    // (`plan_reset`), so it declares the node's links as well; a reconnect
    // drops no copy.
    let links = match preset {
        Some(addr) if !request.reconnect => asm.topo_mgr.link_pairs_of([&addr]),
        _ => Default::default(),
    };
    let in_progress = asm.journal.mark.begin_removal(scope.collect(), links);
    // A join at the address it carries can drop attributes of the actor
    // stored there, and then judges that actor's visas
    // ([reauthorize::no_longer_allowed]), or shorten its validity
    // ([super::refresh::and_outliving]), which needs the port the node
    // registered its VSS at.
    let vss_port = match preset {
        Some(addr) => reauthorize::registered_vss_port(asm, addr).await,
        None => None,
    };
    let actor_writes = asm.actor_mgr.hold_actor_writes().await;
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;

    let position = asm.journal.position() + 1;
    let mut plan = match &reads {
        Ok(reads) => plan(
            asm,
            request,
            reads,
            vss_port,
            position,
            &actor_writes,
            &visa_writes,
        ),
        // The reason is published (`GET /admin/journal`): the store's error
        // goes to the log only.
        Err(e) => {
            warn!(target: JOURNAL, "cannot read the state a join of {:?} needs: {e}", request.approved.actor.get_cn());
            Plan::none(Outcome::Rejected(
                "the state the join needs cannot be read".into(),
            ))
        }
    };
    let gate = plan
        .actor
        .as_ref()
        .and_then(|actor| actor.get_zpr_addr().copied())
        .unwrap_or(request.requested);
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;

    let about = about(&plan, position, gate);
    let ops = std::mem::take(&mut plan.ops);
    let committed = match asm
        .journal
        .commit(op, plan.outcome.clone(), about, ops)
        .await
    {
        Ok(committed) => committed,
        Err(e) => {
            // The store may hold part of the commit, and memory does not
            // follow it: as for a disconnect, the mark stays up and the visas
            // it revokes are withheld until the visa service restarts. The
            // drawn address stays taken: the store may give it to the node.
            std::mem::forget(in_progress);
            for visa_id in plan.visas.iter().flat_map(|visas| visas.visa_ids()) {
                asm.visa_mgr.quarantine(visa_id);
            }
            return Err(e);
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    if plan.outcome == Outcome::Applied {
        let revoked = plan.visas.as_ref().map_or(0, VisaRevocation::count);
        let joined = apply(asm, request, plan, &actor_writes, &visa_writes);
        info!(target: JOURNAL, "node {:?} joined at {}, {revoked} visas revoked (journal position {})", joined.actor.get_cn(), gate, committed.position);
        let _ = request.joined.set(joined);
    } else {
        release_drawn(asm, plan.drawn);
        debug!(target: JOURNAL, "join of {:?} at position {}: {:?}", request.approved.actor.get_cn(), committed.position, committed.outcome);
    }
    drop((actor_writes, visa_writes));
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterApply,
    )
    .await;
    Ok(committed)
}

/// Read what the plan needs of the store, waiting while the store cannot be
/// read: the adapters docked at the node's previous session (a fresh
/// connect at a known address), and which of its policy peers have a node
/// record.
///
/// ## Errors
/// A store error waiting cannot clear ([super::recoverable]).
async fn read(asm: &Arc<Assembly>, request: &Join) -> Result<Reads, StoreError> {
    // From memory and from the store: a docking whose write the store holds
    // but memory does not is torn down too, and so is one whose node actor
    // is gone while its node record stayed.
    let docked = match request.preset() {
        Some(addr) if !request.reconnect => {
            let mut docked = asm.actor_mgr.adapters_docked_at(&addr);
            docked.extend(
                super::until_answered("the adapters docked at the node", || {
                    asm.actor_mgr.get_adapters_connected_to_node(&addr)
                })
                .await?,
            );
            docked.sort_unstable();
            docked.dedup();
            docked
        }
        _ => Vec::new(),
    };
    // Only the peers policy declares for the address the node carries can
    // have a link to it; a node drawing a pool address has none.
    let snapshot = asm.policy_mgr.get_current_snapshot();
    let peers: Vec<IpAddr> = request
        .preset()
        .and_then(|addr| snapshot.policy().get_peers_for_node(&addr))
        .unwrap_or_default()
        .iter()
        .map(|peer| peer.remote_zpr_addr)
        .collect();
    let connected = super::until_answered("the peers' node records", || {
        asm.actor_mgr.with_node_records(&peers)
    })
    .await?;
    Ok(Reads { docked, connected })
}

/// `approved` as it joins at `addr`: with its address, its AAA network and,
/// if given, its session.
fn joining_actor(approved: &Actor, addr: IpAddr, session: Option<u64>) -> Actor {
    let mut actor = approved.clone();
    let aaa_net = crate::net_mgr::aaa_network_for_node(&addr);
    actor
        .add_attribute(Attribute::builder(key::ZPR_ADDR).value(addr.to_string()))
        .expect("an address attribute is valid");
    actor
        .add_attribute(Attribute::builder(key::AAA_NET).value(aaa_net.to_string()))
        .expect("an AAA network attribute is valid");
    if let Some(session) = session {
        actor
            .add_attribute(Attribute::builder(key::SESSION).value(session.to_string()))
            .expect("session attribute is unvalidated and cannot fail");
    }
    actor
}

verus! {

/// Where a plan places an approved actor ([place]).
pub(super) struct Placed {
    /// Its address.
    pub addr: IpAddr,
    /// The same address if the plan drew it from the pool: the operation
    /// returns it if it is not applied ([release_drawn]).
    pub drawn: Option<IpAddr>,
    /// The actor memory holds at the address the approved actor carries, if
    /// any.
    pub holder: Option<Actor>,
}

/// Decide in a plan, from memory, the address of the actor `approved`: the
/// one it carries, if it may have it ([assign_address], against the actor
/// that holds it now), else one drawn from the pool for its role. Shared by
/// every operation that admits an actor (a join, a connect).
///
/// ## Errors
/// The outcome that refuses the operation: the address's holder cannot be
/// read, the actor may not have the address, or the pool has none left.
pub(super) fn place(asm: &Assembly, approved: &Approved) -> (result: Result<Placed, Outcome>)
    ensures
        // The actor gets the address it carries only if it may have it, else one from the pool for its role.
        result matches Ok(placed) ==> rightly_placed(approved.actor, placed.addr, placed.drawn, placed.holder),
{
    let actor = &approved.actor;
    let cn = actor.get_cn().unwrap_or("");
    let holder = match actor.get_zpr_addr() {
        Some(addr) => holder_of(asm, addr, cn)?,
        None => None,
    };
    let claim = AddrClaim {
        endpoint_cn: cn,
        source: approved.addr_source,
        renewal_of: None,
        holder: holder.as_ref(),
    };
    let (addr, drawn) = match assign_address(actor, &claim, own_addr(asm), net_mgr(asm)) {
        Ok(AddrAssignment::Carried(addr)) => (addr, None),
        Ok(AddrAssignment::Pool(role)) => {
            let addr = draw(asm, &role, cn)?;
            (addr, Some(addr))
        }
        Err(e) => return Err(rejected(&e)),
    };
    Ok(Placed { addr, drawn, holder })
}

/// The actor that memory holds at the address, if any.
///
/// ## Errors
/// The record there does not decode: it keeps its address reserved, since
/// only an absent one is no holder.
// TRUSTED: reads the actor store; the contract only names the answer.
#[verifier::external_body]
fn holder_of(asm: &Assembly, addr: &IpAddr, cn: &str) -> (result: Result<Option<Actor>, Outcome>)
    ensures result matches Ok(holder) ==> held_by(*addr, holder),
{
    match asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(addr) {
        Ok(holder) => Ok(Some(holder)),
        Err(StoreError::NotFound(_)) => Ok(None),
        Err(e) => {
            warn!(target: JOURNAL, "the actor at the address {cn} carries cannot be read: {e}");
            Err(Outcome::Rejected("the address's current holder cannot be read".into()))
        }
    }
}

/// An address from the pool for the role.
///
/// ## Errors
/// The pool has none left.
// TRUSTED: draws from the pool, whose tests check that it hands out no address twice; the contract only names the draw.
#[verifier::external_body]
fn draw(asm: &Assembly, role: &Role, cn: &str) -> (result: Result<IpAddr, Outcome>)
    ensures result matches Ok(addr) ==> drawn_for(*role, addr),
{
    asm.net_mgr.get_next_zpr_addr(role).map_err(|e| {
        warn!(target: JOURNAL, "no ZPR address for {cn}: {e}");
        Outcome::Rejected("no address is free".into())
    })
}

/// The refusal for an address the actor may not have.
// TRUSTED: builds the outcome, whose text no proof depends on.
#[verifier::external_body]
fn rejected(why: &ServiceError) -> Outcome {
    Outcome::Rejected(format!("{why}"))
}

// TRUSTED: returns a field.
#[verifier::external_body]
fn net_mgr(asm: &Assembly) -> &NetMgr {
    &asm.net_mgr
}

} // verus!

/// Return `drawn`, an address a plan drew from the pool for an operation
/// that was not applied.
pub(super) fn release_drawn(asm: &Assembly, drawn: Option<IpAddr>) {
    if let Some(addr) = drawn
        && let Err(e) = asm.net_mgr.release_assigned(addr)
    {
        warn!(target: JOURNAL, "failed to release ZPR address {addr}: {e}");
    }
}

/// Decide the join from memory and `reads`, with no I/O: whether it still
/// applies and, if so, the node as it joins at log position `position` and
/// every store key it changes. The caller holds the locks and the held
/// writes [run] takes.
fn plan(
    asm: &Assembly,
    request: &Join,
    reads: &Reads,
    vss_port: Option<u16>,
    position: u64,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) -> Plan {
    let approved = &request.approved.actor;
    let cn = approved.get_cn().unwrap_or_default();
    // The denylist, in memory, on the applier: an add queued before this
    // join refuses it, one queued after removes the node it joins
    // (`journal::denylist`).
    if asm.denylist.refuses(approved, asm.config.get_vs_addr()) {
        return Plan::none(Outcome::Rejected("not authorized".into()));
    }
    // Approved (before the queue: authentication can query trusted services)
    // under the policy current then. If a newer one is installed, its pass
    // may have run without this node: refused, the node retries and is judged
    // under the current policy.
    if !crate::vsapi_worker::approved_under_current_policy(asm, approved) {
        return Plan::none(Outcome::Superseded(
            "policy changed during authentication".into(),
        ));
    }

    let Placed {
        addr,
        drawn,
        holder,
    } = match place(asm, &request.approved) {
        Ok(placed) => placed,
        Err(outcome) => return Plan::none(outcome),
    };
    // Policy can hand back an address other than the one the node asked for.
    // A node that joined over a link is reachable only at the one it asked
    // for: its bootstrap visa and its peering are keyed to it.
    if request.over_link && addr != request.requested {
        warn!(target: JOURNAL, "node {cn} asked for {} but policy granted {addr}: refused, it joined over a link at the address it asked for", request.requested);
        return Plan::rejected(drawn, "requested zpr address not granted by policy");
    }

    let mut actor = joining_actor(approved, addr, Some(position));
    // The join writes what its approval enriched: only if that makes the
    // node fresh now, by the predicate every reader applies
    // (`crate::freshness`). An input of the enrichment invalidated since it
    // began, a notice naming an identity of a node not yet stored included,
    // supersedes it: the node retries with a new one.
    if let Err(why) = crate::attr_refresh::admits(
        asm,
        &actor,
        &request.approved.enrichment,
        std::time::SystemTime::now(),
    ) {
        return Plan {
            drawn,
            ..Plan::none(Outcome::Superseded(why.into()))
        };
    }
    // The substrate claim, resolved on the applier, where the relay's
    // bootstrap request also records an observation, so a rejoin observed
    // meanwhile is not lost, and a claim nothing vouches for any more is
    // dropped (zl-zipline#264).
    match crate::connection_control::substrate_addr_given(asm, &addr, holder.as_ref()) {
        Some(substrate) => crate::vsapi_worker::set_substrate_claim(&mut actor, substrate),
        None => {
            actor.remove_attribute(key::SUBSTRATE_ADDR);
        }
    }

    let mut ops = Vec::new();
    // A fresh connect: the node discarded everything it knew, so its previous
    // session's state goes with it -- the adapters docked at it (never the
    // visa service's own: it keeps running across its dock's reset), their
    // visas, its copies of every other visa, its node keys and its edges.
    let vs_addr = asm.config.get_vs_addr();
    let removed: Vec<IpAddr> = if request.reconnect {
        Vec::new()
    } else {
        ops.extend(NodeRepo::removal_ops(&addr));
        ops.extend(asm.topo_mgr.node_removal_ops(&addr));
        reads
            .docked
            .iter()
            .copied()
            .filter(|adapter| *adapter != vs_addr)
            .collect()
    };
    // A join at the address it carries that drops attributes of the actor
    // stored there (a fresh, device-only authentication replacing a login,
    // zl-zipline#265) revokes the visas they allowed in its own commit,
    // judged as every recheck judges them: its core visas are kept, its
    // bootstrap visas are decided by their peering. The node was just
    // authenticated, so what it holds is known. One whose enrichment
    // shortens the validity held revokes the visas that would outlive it
    // too. A first join, or one at a pool address, holds no visa.
    let rejoins = drawn.is_none() && holder.is_some();
    let revokes_own = rejoins
        && holder
            .as_ref()
            .is_some_and(|stored| attributes_dropped(stored, &actor));
    let enrichment = &request.approved.enrichment;
    let mut own: Vec<u64> = if revokes_own {
        // Judged as every end is; the join validated the node's claims itself.
        let judged = crate::attr_refresh::judged_renewing(asm, &actor, &enrichment.credentials);
        reauthorize::no_longer_allowed(asm, visa_writes, &judged, vss_port, true)
    } else {
        Vec::new()
    };
    if rejoins && super::refresh::shortens(asm, &addr, enrichment) {
        own = super::refresh::and_outliving(asm, visa_writes, own, enrichment, addr, vss_port);
    }
    let visas = match (request.reconnect, own.is_empty()) {
        (true, true) => None,
        (true, false) => match visa_writes.plan_revocation_of(&own) {
            Ok(visas) => Some(visas),
            Err(e) => return Plan::rejected(drawn, format!("{e}")),
        },
        (false, _) => match visa_writes.plan_reset(&removed, addr, &own) {
            Ok(visas) => Some(visas),
            Err(e) => return Plan::rejected(drawn, format!("{e}")),
        },
    };
    let actors = match actor_writes.plan_join(
        &removed,
        &actor,
        &asm.policy_service_names(),
        !request.reconnect,
    ) {
        Ok(actors) => actors,
        Err(StoreError::NotFound(_)) => {
            return Plan::rejected(drawn, "no node is stored to reconnect; connect afresh");
        }
        Err(e) => return Plan::rejected(drawn, format!("{e}")),
    };
    match actor_writes.ops(&actors) {
        Ok(actor_ops) => ops.extend(actor_ops),
        Err(e) => return Plan::rejected(drawn, format!("{e}")),
    }
    ops.extend(visas.iter().flat_map(|visas| visa_writes.ops(visas)));
    match Node::new_from_node_actor(&actor).and_then(|node| NodeRepo::record_ops(&node)) {
        Ok(node_ops) => ops.extend(node_ops),
        Err(e) => return Plan::rejected(drawn, format!("{e}")),
    }

    // TODO (hack, zpr-visaservice#195): the visa service's adapter needs to
    // know the node it is docked at. Until it is asked, the first node to join
    // is assumed to be its dock; a dock that connects afresh keeps it.
    let vs_dock = asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(&vs_addr)
        .ok()
        .map(|vs| asm.actor_mgr.get_docking_node_for_actor(&vs));
    let docks_vs = matches!(vs_dock, Some(None)) || vs_dock == Some(Some(addr));
    if docks_vs {
        ops.push(NodeRepo::dock_op(&addr, &vs_addr));
    }

    let snapshot = asm.policy_mgr.get_current_snapshot();
    let (links, undescribed) = asm.topo_mgr.join_links(&snapshot, &addr, &reads.connected);
    ops.extend(
        links
            .iter()
            .map(|(peer, _)| LinkRepo::edge_add_op(peer, &addr)),
    );

    Plan {
        outcome: Outcome::Applied,
        actor: Some(actor),
        drawn,
        removed,
        docks_vs,
        links,
        undescribed,
        actors: Some(actors),
        visas,
        revokes_own: !own.is_empty(),
        ops,
    }
}

/// The summary fields of a join: the node, the session it starts, and the
/// visas of the adapters a fresh connect revoked.
fn about(plan: &Plan, position: u64, addr: IpAddr) -> About {
    About {
        kind: "join",
        actors: vec![addr],
        epoch: Some(position),
        cause: None,
        invalidated: plan
            .visas
            .as_ref()
            .filter(|visas| visas.count() > 0)
            .map(|visas| {
                let mut actors = plan.removed.clone();
                if plan.revokes_own {
                    actors.push(addr);
                }
                Invalidated::Actors(actors, visas.count())
            }),
    }
}

/// Bring memory in line with a join whose commit has landed, and return the
/// joined node. Synchronous: nothing can come between the store and memory.
fn apply(
    asm: &Assembly,
    request: &Join,
    plan: Plan,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) -> Joined {
    let actor = plan.actor.expect("an applied join has its node");
    let addr = *actor.get_zpr_addr().expect("a joined node has an address");
    if let Some(actors) = plan.actors {
        for _ in 0..actors.rejected_claims() {
            asm.counters.incr(CounterType::HostnameClaimRejected);
        }
        actor_writes.apply(actors);
    }
    if let Some(visas) = plan.visas {
        visa_writes.apply(visas);
    }
    if !request.reconnect {
        for removed in &plan.removed {
            // A later actor at a recycled address must not inherit its
            // freshness.
            asm.freshness.forget(removed);
            if let Err(e) = asm.net_mgr.release_assigned(*removed) {
                warn!(target: JOURNAL, "failed to release ZPR address {removed}: {e}");
            }
        }
        asm.actor_mgr.forget_reset_node(&addr, &plan.removed);
        asm.topo_mgr.forget_node(&addr);
        // A fresh process holds no topology: until it registers its VSS and
        // acks one, its peers are not told to dial it. Nor does it hold the
        // authentications requests pending for it were about. A reconnect
        // keeps its registration, and its VSS worker keeps serving it.
        asm.node_topologies.forget(&addr);
        asm.auth_requests.forget(&addr);
    }
    // What the node holds from its trusted services is what the join's
    // approval enriched (`crate::freshness`), after the removed actors'
    // freshness went; the enrichment settles its deadline.
    asm.freshness.accept(addr, &request.approved.enrichment);
    super::refresh::settle(asm, &actor);
    if plan.docks_vs
        && asm
            .actor_mgr
            .get_docking_node_for_adapter(&asm.config.get_vs_addr())
            .is_none()
    {
        asm.actor_mgr.dock(asm.config.get_vs_addr(), addr, 0);
    }
    let snapshot = asm.policy_mgr.get_current_snapshot();
    asm.topo_mgr.install_join_links(&snapshot, addr, plan.links);
    for _ in 0..plan.undescribed {
        asm.counters.incr(CounterType::LinkInstallFailed);
    }
    // A new connect, reconnect or reset is a pair change (failed pairs
    // cleared, R13a; pair keys rotated; the LAN candidate recorded). The
    // refresh after the join tells the peers.
    crate::vsapi_worker::session_start_pair_change(asm, &addr, request.lan_addr);
    Joined { actor }
}

#[cfg(test)]
pub(crate) mod tests {
    //! The join on the applier: whole or absent across a cancelled caller, a
    //! lost reply and a crash at each step (zl-zipline#350, the node-join
    //! case), nothing a peer can see before its commit (zl-zipline#323), a
    //! retry with the same identity, and the mark over a visa request that
    //! overlaps it.
    use super::*;
    use crate::assembly::tests::{new_assembly_for_tests, new_assembly_on_db};
    use crate::db::FaultMode;
    use crate::test_harness::{Harness, Net, local};
    use crate::test_helpers::make_node_actor_defexp;
    use crate::visareq_worker::race_gate;
    use std::time::Duration;

    /// Join `actor` on `asm`'s applier, as if authentication and policy had
    /// just approved it, at the address it carries: under the policy its
    /// `zpr.vinst` names, or the current one if it names none. `reconnect` as
    /// for [Join::reconnect].
    pub(crate) async fn join_actor(
        asm: &Arc<Assembly>,
        actor: &Actor,
        reconnect: bool,
    ) -> Result<Result<Joined, Outcome>, ServiceError> {
        join(
            asm,
            approved_join(asm, actor, reconnect),
            Requester::Service("test"),
        )
        .await
    }

    /// The [Join] [join_actor] queues.
    pub(crate) fn approved_join(asm: &Assembly, actor: &Actor, reconnect: bool) -> Join {
        let mut actor = actor.clone();
        if actor.get_attribute(key::VINST).is_none() {
            let vinst = asm.policy_mgr.get_current_snapshot().vinst();
            actor
                .add_attribute(Attribute::builder(key::VINST).value(vinst.to_string()))
                .unwrap();
        }
        let requested = *actor.get_zpr_addr().expect("the actor has an address");
        let approved = Approved {
            actor,
            addr_source: "static",
            enrichment: Default::default(),
        };
        Join::new(approved, requested, false, reconnect, None)
    }

    /// One relay: the node that joins. Its address is under
    /// `fd5a:5052:d1::/48`, which no other test uses (race gates are keyed by
    /// address); `n` tells the tests apart.
    fn relay_only(n: u8) -> Net {
        Net::new().node("relay", &format!("fd5a:5052:d1::{n}"))
    }

    /// How much of the node at `addr` the service holds, part by part: its
    /// actor in memory, its actor keys in the store, its node record and its
    /// router node. A join leaves all of them or none.
    async fn joined_parts(asm: &Assembly, db: &crate::db::FakeDb, addr: IpAddr) -> [bool; 4] {
        drop(asm.actor_mgr.actor_reader().hold_writes().await);
        let in_memory = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .is_some();
        let zaddr = addr.to_string().replace(':', "-");
        let in_store = !db.dump(&[&format!("actor:{zaddr}")]).is_empty();
        let node_record = asm
            .actor_mgr
            .list_node_addrs()
            .await
            .unwrap()
            .contains(&addr);
        let router = asm.topo_mgr.has_node(&addr);
        [in_memory, in_store, node_record, router]
    }

    /// A join whose caller goes away at any point leaves the node joined whole
    /// or not at all: never its actor stored with its node record or router
    /// node missing. Fails on the integration branch before the join moved
    /// onto the applier.
    #[tokio::test]
    async fn test_a_cancelled_join_never_leaves_a_partial_node() {
        local(async {
            let net = relay_only(1);
            let node = net.n("relay").clone();
            let (mut partial, mut joined) = (Vec::new(), 0);
            for yields in 0..60 {
                let h = Harness::start(&net).await;
                h.authenticate_then_drop(&node, yields).await;
                let parts = joined_parts(&h.asm, &h.db, node.addr).await;
                if parts.iter().any(|p| *p) && !parts.iter().all(|p| *p) {
                    partial.push(format!("dropped after {yields} turn(s): {parts:?}"));
                }
                joined += usize::from(parts.iter().all(|p| *p));
            }
            assert!(joined > 0, "a late enough drop leaves the node joined");
            assert!(
                partial.is_empty(),
                "[actor in memory, actor in store, node record, router node]: {partial:#?}"
            );
        })
        .await;
    }

    /// A join whose commit lands but whose reply is lost is found landed by
    /// its outcome record: the node is joined whole, once, and a restart over
    /// the store agrees with memory.
    #[tokio::test]
    async fn test_a_join_with_a_lost_reply_is_joined_once() {
        local(async {
            let net = relay_only(2);
            let node = net.n("relay").clone();
            let h = Harness::start(&net).await;
            h.db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
            h.authenticate(&node, false).await.expect("the node joins");
            assert_eq!(joined_parts(&h.asm, &h.db, node.addr).await, [true; 4]);
            assert_eq!(h.asm.journal.position(), 1, "one commit");
            let (restarted, _rx) = new_assembly_on_db(h.db.clone()).await;
            restarted.topo_mgr.add_node(node.addr).ok();
            assert!(
                restarted
                    .actor_mgr
                    .get_actor_by_zpr_addr(&node.addr)
                    .await
                    .unwrap()
                    .is_some(),
                "a restart loads the joined node"
            );
        })
        .await;
    }

    /// Park the join of a fresh node at `point` and "crash" there: restart on
    /// the same store. Returns what the restarted service holds of the node:
    /// its actor and its node record.
    async fn crash_join_at(addr: &str, point: race_gate::Point) -> (bool, bool) {
        let (asm, _event_rx, db) =
            crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        let asm = Arc::new(asm);
        let node: IpAddr = addr.parse().unwrap();
        let actor = make_node_actor_defexp(addr, "node-357", "[fd5a:5052::1357]:1234");
        let (parked, _resume) = race_gate::arm(node, point);
        let _parked_join = tokio::spawn({
            let asm = asm.clone();
            async move { join_actor(&asm, &actor, false).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the join must reach the gate");
        race_gate::disarm(&node);
        let (restarted, _event_rx) = new_assembly_on_db(db).await;
        (
            restarted
                .actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_some(),
            restarted
                .actor_mgr
                .list_node_addrs()
                .await
                .unwrap()
                .contains(&node),
        )
    }

    /// A crash after the plan leaves nothing of the join.
    #[tokio::test]
    async fn test_a_crash_after_the_join_plan_leaves_nothing() {
        assert_eq!(
            crash_join_at("fd5a:5052::3571", race_gate::Point::AfterPlan).await,
            (false, false)
        );
    }

    /// A crash after the commit, before memory is updated, leaves the whole
    /// join: the restart loads it from the store.
    #[tokio::test]
    async fn test_a_crash_after_the_join_commit_leaves_the_whole_join() {
        assert_eq!(
            crash_join_at("fd5a:5052::3572", race_gate::Point::AfterCommit).await,
            (true, true)
        );
    }

    /// A crash after the apply leaves the whole join.
    #[tokio::test]
    async fn test_a_crash_after_the_join_apply_leaves_the_whole_join() {
        assert_eq!(
            crash_join_at("fd5a:5052::3573", race_gate::Point::AfterApply).await,
            (true, true)
        );
    }

    /// zl-zipline#323 (P2, "observation proposed before the join commits"):
    /// while a first-time joiner's join waits before its commit, no peer's
    /// topology can name it -- its observed address is not known as its
    /// substrate address -- and once the join applies, it is.
    #[tokio::test]
    async fn test_no_topology_names_a_joiner_before_its_commit() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = "fd5a:5052::3574".parse().unwrap();
        let observed: SocketAddr = "192.0.2.74:5000".parse().unwrap();
        asm.observed_substrate.insert(node, observed);
        let actor = make_node_actor_defexp("fd5a:5052::3574", "node-3574", "[fd5a:5052::1]:1");
        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterPlan);
        let joining = tokio::spawn({
            let asm = asm.clone();
            async move { join_actor(&asm, &actor, false).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the join must reach its plan");
        race_gate::disarm(&node);
        assert_eq!(
            crate::vss_worker::known_substrate_addr(&asm, None, &node).unwrap(),
            None,
            "a peer's topology built now does not name the joiner"
        );
        resume.notify_one();
        assert!(joining.await.unwrap().unwrap().is_ok(), "the join applies");
        assert_eq!(
            crate::vss_worker::known_substrate_addr(&asm, None, &node).unwrap(),
            Some(observed),
            "once joined, it is named at its observed address"
        );
    }

    /// A join submitted again under the same identity gets the first
    /// attempt's outcome, and the node joins once.
    #[tokio::test]
    async fn test_a_join_retried_with_the_same_identity_joins_once() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let actor = make_node_actor_defexp("fd5a:5052::3575", "node-3575", "[fd5a:5052::1]:1");
        let op = Operation::new(
            OpKind::Join(approved_join(&asm, &actor, false)),
            Requester::Service("test"),
        );
        let first = asm.journal.submit(&asm, op.clone()).await.unwrap();
        let again = asm.journal.submit(&asm, op).await.unwrap();
        assert_eq!(first.outcome, Outcome::Applied);
        assert_eq!(again, first, "the retry gets the first outcome");
        assert_eq!(asm.journal.position(), 1, "one commit");
    }

    /// A node's session is the log position of the join that started it.
    #[tokio::test]
    async fn test_a_joins_session_is_its_position() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let actor = make_node_actor_defexp("fd5a:5052::3576", "node-3576", "[fd5a:5052::1]:1");
        let first = join_actor(&asm, &actor, false).await.unwrap().unwrap();
        let again = join_actor(&asm, &actor, false).await.unwrap().unwrap();
        let session = |joined: &Joined| {
            crate::connection_control::actor_session(&joined.actor).map(str::to_string)
        };
        assert_eq!(session(&first).as_deref(), Some("1"));
        assert_eq!(session(&again).as_deref(), Some("2"));
    }

    /// A fresh rejoin of a node parked after its plan has the mark up for the
    /// node: a visa request that read its state before is refused at commit
    /// (zl-zipline#248); one for another actor is not.
    #[tokio::test]
    async fn test_a_join_parked_after_its_plan_sets_the_mark_for_its_node() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = "fd5a:5052::3577".parse().unwrap();
        let other: IpAddr = "fd5a:5052::3578".parse().unwrap();
        let actor = make_node_actor_defexp("fd5a:5052::3577", "node-3577", "[fd5a:5052::1]:1");
        join_actor(&asm, &actor, false).await.unwrap().unwrap();
        let reading = asm.journal.mark.read();
        let start = reading.start();

        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterPlan);
        let rejoin = tokio::spawn({
            let asm = asm.clone();
            async move { join_actor(&asm, &actor, false).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the join must reach its plan");
        race_gate::disarm(&node);
        assert!(
            asm.journal.mark.overlapped_endpoints(start, &[node]),
            "a visa of the node overlaps"
        );
        assert!(
            !asm.journal.mark.overlapped_endpoints(start, &[other]),
            "a visa of another actor does not"
        );
        let stored = crate::test_helpers::store_across(&asm, node, reading);
        resume.notify_one();
        assert!(rejoin.await.unwrap().unwrap().is_ok());
        crate::test_helpers::assert_refused_by_the_mark(stored.await.unwrap());
    }

    /// A fresh rejoin drops the node's copy of every visa routed through it,
    /// so it declares the node's links: from its plan on, a visa routed
    /// through the node is overlapped, though neither end is it. A reconnect
    /// drops no copy and declares only actors.
    #[tokio::test]
    async fn test_a_fresh_rejoin_marks_the_links_of_the_node() {
        local(async {
            let (h, _net, nodes) = crate::journal::topology::tests::settled(27).await;
            let (relay, a, b) = (nodes[0].addr, nodes[1].addr, nodes[2].addr);
            let actor = h
                .asm
                .actor_mgr
                .actor_reader()
                .get_actor_by_zpr_addr(&a)
                .unwrap();
            let through_a = crate::journal::mark::VisaReach {
                endpoints: &[relay, b],
                path: &[relay, a, b],
            };
            for (reconnect, overlaps) in [(true, false), (false, true)] {
                let reading = h.asm.journal.mark.read();
                let (parked, resume) = race_gate::arm(a, race_gate::Point::AfterPlan);
                let rejoin = tokio::task::spawn_local({
                    let (asm, actor) = (h.asm.clone(), actor.clone());
                    async move { join_actor(&asm, &actor, reconnect).await }
                });
                tokio::time::timeout(Duration::from_secs(5), parked.notified())
                    .await
                    .expect("the join must reach its plan");
                race_gate::disarm(&a);
                assert_eq!(
                    h.asm.journal.mark.overlapped(reading.start(), through_a),
                    overlaps,
                    "reconnect {reconnect}: a visa routed through the node"
                );
                resume.notify_one();
                assert!(rejoin.await.unwrap().unwrap().is_ok());
            }
        })
        .await;
    }

    /// Codex review: a fresh rejoin of a node whose actor is gone but whose
    /// node record and docking set stayed tears the docked adapters down.
    #[tokio::test]
    async fn test_a_reset_reads_the_docking_set_without_the_node_actor() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = "fd5a:5052::357b".parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:4000::357b".parse().unwrap();
        let actor = make_node_actor_defexp("fd5a:5052::357b", "node-357b", "[fd5a:5052::1]:1");
        asm.actor_mgr
            .add_node(&actor, false, &Default::default())
            .await
            .unwrap();
        asm.actor_mgr
            .add_adapter_via_node(
                &crate::test_helpers::make_adapter_actor_defexp("fd5a:5052:4000::357b", "a"),
                &node,
                &Default::default(),
            )
            .await
            .unwrap();
        asm.actor_mgr.remove_actor_by_zpr_addr(&node).await.unwrap();
        asm.actor_mgr.forget_docking(&adapter);

        join_actor(&asm, &actor, false).await.unwrap().unwrap();
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&adapter)
                .await
                .unwrap()
                .is_none(),
            "the docked adapter goes with the node's previous session"
        );
    }

    /// A join whose enrichment began before a change notice naming its
    /// lookup identity, and applies after it, is refused and records no
    /// enrichment: the node retries with a new one.
    #[tokio::test]
    async fn test_a_join_enriched_before_a_notice_naming_its_identity_is_refused() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        crate::test_helpers::register_ts(&asm, &[]);
        let node = make_node_actor_defexp("fd5a:5052::3581", "node-3581", "[fd5a:5052::1]:1");
        let mut request = approved_join(&asm, &node, false);
        request.approved.enrichment = crate::test_helpers::enrichment_for(
            &asm,
            &request.approved.actor,
            asm.journal.applied(),
        );
        assert_eq!(
            crate::test_helpers::notice_naming_identity(&asm, key::CN, "node-3581").await,
            Outcome::Applied
        );
        let outcome = join(&asm, request, Requester::Service("test"))
            .await
            .unwrap();
        assert!(
            matches!(outcome, Err(Outcome::Superseded(_))),
            "{outcome:?}"
        );
        let addr: IpAddr = "fd5a:5052::3581".parse().unwrap();
        assert_eq!(asm.freshness.fetched_at(&addr), None, "a stamp is written");
    }

    /// A join refused in its plan returns the address it drew from the pool.
    #[tokio::test]
    async fn test_a_refused_join_returns_its_pool_address() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let mut request = approved_join(
            &asm,
            &make_node_actor_defexp("fd5a:5052::3579", "node-3579", "[fd5a:5052::1]:1"),
            false,
        );
        request.approved.actor.remove_attribute(key::ZPR_ADDR);
        request.over_link = true; // it asked for ::3579, and the pool cannot give it that
        let allocated = asm.net_mgr.node_addrs_allocated();
        let outcome = join(&asm, request, Requester::Service("test"))
            .await
            .unwrap();
        assert!(matches!(outcome, Err(Outcome::Rejected(_))), "{outcome:?}");
        assert_eq!(
            asm.net_mgr.node_addrs_allocated(),
            allocated,
            "the drawn address is back in the pool"
        );
    }

    /// A node its bootstrap key admitted (device authority `zpr-bootstrap`),
    /// at `addr` with CN `cn`.
    pub(crate) fn bootstrap_node(addr: &str, cn: &str) -> Actor {
        let mut actor = make_node_actor_defexp(addr, cn, "[fd5a:5052::1]:1");
        actor
            .add_attribute(
                Attribute::builder(key::DEVICE_AUTHORITY).value(key::AUTHORITY_METHOD_BOOTSTRAP),
            )
            .unwrap();
        actor
    }

    /// Wait until `asm` holds an actor at `addr`.
    pub(crate) async fn wait_for_actor(asm: &Assembly, addr: IpAddr) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while asm
                .actor_mgr
                .actor_reader()
                .get_actor_by_zpr_addr(&addr)
                .is_err()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the actor is admitted");
    }

    /// The denylist race, on the join (zl-zipline#358): a node approved
    /// before its CN was denylisted, whose join is planned after the add, is
    /// refused in the plan and leaves nothing behind.
    #[tokio::test]
    async fn test_a_denylist_add_before_a_join_refuses_it() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let actor = bootstrap_node("fd5a:5052:d2::1", "node-d2-1");
        let request = approved_join(&asm, &actor, false);
        crate::test_helpers::denylist(&asm, "node-d2-1").await;
        let outcome = join(&asm, request, Requester::Service("test"))
            .await
            .unwrap();
        assert!(matches!(outcome, Err(Outcome::Rejected(_))), "{outcome:?}");
        assert!(!asm.topo_mgr.has_node(&"fd5a:5052:d2::1".parse().unwrap()));
    }

    /// The denylist race, on the join: an add that comes after the join
    /// removes the node, and revokes its visas, in the add's own commit. No
    /// sweep is involved.
    #[tokio::test]
    async fn test_a_denylist_add_after_a_join_removes_the_node_in_its_commit() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = "fd5a:5052:d2::2".parse().unwrap();
        join_actor(&asm, &bootstrap_node("fd5a:5052:d2::2", "node-d2-2"), false)
            .await
            .unwrap()
            .unwrap();
        let visa = crate::test_helpers::create_sweep_visa(&asm, &node, 0).await;
        let before = asm.journal.position();
        let added = crate::test_helpers::denylist(&asm, "node-d2-2").await;
        assert_eq!(added.position, before + 1, "one commit");
        assert_eq!(asm.journal.position(), before + 1);
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_none()
        );
        assert!(!asm.topo_mgr.has_node(&node));
        assert!(asm.visa_mgr.get_visa_by_id(visa).await.unwrap().is_none());
        let summary = &asm.journal.page(1, None).operations[0];
        assert_eq!(summary.kind, "denylist-add");
        let invalidated = summary.invalidated.as_ref().expect("it revoked");
        assert!(invalidated.actors.contains(&node.to_string()));
    }

    /// The denylist race, on the join: a join whose caller went away after
    /// its commit, before anything in the request could check the denylist
    /// again, is still removed by a later add.
    #[tokio::test]
    async fn test_a_join_whose_caller_went_away_is_removed_by_a_later_add() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = "fd5a:5052:d2::3".parse().unwrap();
        let actor = bootstrap_node("fd5a:5052:d2::3", "node-d2-3");
        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterCommit);
        let caller = tokio::spawn({
            let asm = asm.clone();
            async move { join_actor(&asm, &actor, false).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the join must reach its commit");
        race_gate::disarm(&node);
        caller.abort();
        resume.notify_one();
        wait_for_actor(&asm, node).await;
        crate::test_helpers::denylist(&asm, "node-d2-3").await;
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// The denylist lives in memory, so a store that fails the denylist's
    /// reads refuses no join (on the old path, a failed read counted as a
    /// hit).
    #[tokio::test]
    async fn test_a_failing_denylist_read_refuses_no_join() {
        let (asm, _rx, db) = crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        let asm = Arc::new(asm);
        db.set_key_fault("authrevoke:", FaultMode::Reject);
        let joined = join_actor(&asm, &bootstrap_node("fd5a:5052:d2::4", "node-d2-4"), false)
            .await
            .unwrap();
        assert!(joined.is_ok(), "{joined:?}");
    }
}

/// Examples of the address an actor gets when it joins (see `libeval/AGENTS.md`).
#[cfg(test)]
mod place_spots {
    use super::*;
    use crate::connection_control::join_spots::{actor_of, address, approved_as};
    use vstd::pervasive::runtime_assert;

    verus! {

    // TRUSTED: test fixture.
    #[verifier::external_body]
    async fn assembly() -> Assembly {
        crate::assembly::tests::new_assembly_for_tests(None).await
    }

    /// pdd_spot: an actor gets the address it carries, and nothing is drawn. Tells if it got one.
    async fn spot_carried_address() -> bool {
        let (asm, addr) = (assembly().await, address("fd5a:5052:9::7"));
        let approved = approved_as(actor_of(true, "node.zpr", Some(addr)));
        match place(&asm, &approved) {
            Ok(placed) => {
                proof {
                    // Whoever holds it now, the actor may have it: nobody does, or a node with its CN.
                    assert(held_by(addr, placed.holder));
                    assert(exists|vs_addr: IpAddr| #[trigger] own_address(vs_addr) && match placed.holder {
                        Some(holder) => is_node_actor(attrs(holder)) && actor_cn(attrs(holder)) == Some("node.zpr"@)
                            || addr == vs_addr && "node.zpr"@ == "vs.zpr"@,
                        None => in_zpr_network(addr) && !in_a_pool(addr) && (addr == vs_addr ==> "node.zpr"@ == "vs.zpr"@),
                    });
                }
                runtime_assert(placed.drawn.is_none());
                proof { assert(placed.addr == addr); }
                true
            },
            Err(_) => false,
        }
    }

    /// pdd_spot: an actor that carries no address gets one from the pool for its role, reported as drawn. Tells if both a
    /// node and an adapter got one.
    async fn spot_drawn_address() -> bool {
        let asm = assembly().await;
        let (node, adapter) = (approved_as(actor_of(true, "node.zpr", None)), approved_as(actor_of(false, "a.zpr", None)));
        match (place(&asm, &node), place(&asm, &adapter)) {
            (Ok(node), Ok(adapter)) => {
                proof {
                    assert(drawn_for(Role::Node, node.addr) && node.drawn == Some(node.addr));
                    assert(drawn_for(Role::Adapter, adapter.addr) && adapter.drawn == Some(adapter.addr));
                }
                runtime_assert(node.drawn.is_some() && node.holder.is_none());
                runtime_assert(adapter.drawn.is_some() && adapter.holder.is_none());
                true
            },
            _ => false,
        }
    }

    /// pdd_refute: a drawn address isn't kept secret, or a failed join would never return it.
    #[cfg(pdd_refute = "draw_unreported")]
    async fn refute_draw_unreported() {
        let asm = assembly().await;
        if let Ok(placed) = place(&asm, &approved_as(actor_of(false, "a.zpr", None))) {
            runtime_assert(placed.drawn.is_none()); // must fail: draw_unreported
        }
    }

    } // verus!

    // Each also checks that the example reached its assertions.

    #[tokio::test]
    async fn run_spot_carried_address() {
        assert!(spot_carried_address().await);
    }

    #[tokio::test]
    async fn run_spot_drawn_address() {
        assert!(spot_drawn_address().await);
    }

    /// The trusted read of the actor store: it names the actor at the address, and nobody at a free one.
    #[tokio::test]
    async fn test_holder_of() {
        let asm = std::sync::Arc::new(assembly().await);
        let addr = address("fd5a:5052:9::7");
        assert!(holder_of(&asm, &addr, "cn").unwrap().is_none());
        let node = actor_of(true, "node.zpr", Some(addr));
        super::tests::join_actor(&asm, &node, false)
            .await
            .unwrap()
            .unwrap();
        let holder = holder_of(&asm, &addr, "cn").unwrap().unwrap();
        assert_eq!(holder.get_cn(), Some("node.zpr"));
    }
}
