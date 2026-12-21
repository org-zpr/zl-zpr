//! The connect operation: a node's `authorizeConnect` for an actor that
//! connects through it, an adapter docking at it or a node coming up over a
//! link to it (`docs/VS_CONTROL_JOURNAL.md`; zl-zipline#350, #357).
//!
//! The caller authenticates the actor and has policy approve it before it
//! queues the connect: the blobs, the trusted-service queries, the ident
//! token. The plan decides everything that depends on the state: whether the
//! calling node's session and the approval still hold, and the actor's
//! address (the one it carries, or one from the pool). For an adapter, one
//! commit writes the actor, with its session (the connect's log position),
//! and its docking at the node; for a node, which must have joined, the
//! link's edge. Only then is memory brought in line. So a caller that goes
//! away, or a commit whose reply is lost, never leaves an adapter without
//! its docking, or an address taken that no actor holds.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use libeval::actor::Actor;
use libeval::attribute::{Attribute, key};
use libeval::policy::LinkDescription;
use tracing::{debug, info};

use super::join::{Placed, place, release_drawn};
use super::mark::Scope;
use super::{About, Committed, OpKind, Operation, Outcome, Requester};
use crate::assembly::Assembly;
use crate::connection_control::{Approved, actor_session};
use crate::counters::CounterType;
use crate::db::{ActorChange, DbOp, HeldActorWrites, LinkRepo, NodeRepo};
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;

/// Why a connect is superseded when the node that asked for it is no longer
/// connected in the session it asked in: it re-authenticates.
pub const CALLER_GONE: &str = "the calling node is no longer connected";

/// Why a connect is superseded when the policy it was approved under is no
/// longer current: the node retries.
pub const POLICY_MOVED: &str = "policy changed during authorization";

/// A request to admit the actor `approved` connecting through the node at
/// `via` (`authorizeConnect`).
#[derive(Debug, Clone)]
pub struct Connect {
    /// The actor, as authentication and policy approved it: it carries the
    /// address it was pinned or granted, if any.
    pub approved: Approved,
    /// The node it connects through: the one that asked.
    pub via: IpAddr,
    /// That node's session (its `zpr.session`) when it asked: a session of
    /// the node that started since did not ask.
    pub via_session: Option<String>,
    /// Where the applier leaves the connected actor for the caller. A
    /// connect's identity is never retried (a retried `authorizeConnect` is
    /// a new connect), so only the call that queued it reads this.
    connected: Arc<OnceLock<Actor>>,
}

impl Connect {
    /// A connect of `approved` through the node at `via`, asked in its
    /// session `via_session`.
    pub fn new(approved: Approved, via: IpAddr, via_session: Option<String>) -> Self {
        Connect {
            approved,
            via,
            via_session,
            connected: Arc::default(),
        }
    }
}

/// Queue `request`, asked for by its node, and wait for its outcome: the
/// connected actor if it applied, else how it ended. Carried out once
/// queued, whether or not the caller still waits. The caller must hold none
/// of the locks the applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn connect(
    asm: &Arc<Assembly>,
    request: Connect,
) -> Result<Result<Actor, Outcome>, ServiceError> {
    let connected = request.connected.clone();
    let by = Requester::Node(request.via);
    let op = Operation::new(OpKind::Connect(request), by);
    let committed = asm.journal.submit(asm, op).await?;
    match (committed.outcome, connected.get()) {
        (Outcome::Applied, Some(actor)) => Ok(Ok(actor.clone())),
        (Outcome::Applied, None) => Err(ServiceError::Internal(
            "the connect applied without its actor".into(),
        )),
        (outcome, _) => Ok(Err(outcome)),
    }
}

/// What a connect's plan decided.
struct Plan {
    outcome: Outcome,
    /// The actor as it connects.
    actor: Option<Actor>,
    /// The address drawn from the pool for it, returned if the connect is
    /// not applied.
    drawn: Option<IpAddr>,
    /// The actor store's change: the adapter (a node keeps the actor its join
    /// wrote).
    actors: Option<ActorChange>,
    /// For a node, the link to install between it and the calling node, if
    /// the router does not have it yet.
    link: Option<LinkDescription>,
    /// Every store key it changes.
    ops: Vec<DbOp>,
}

impl Plan {
    /// A refusal or supersession as `outcome`, after `drawn` was drawn from
    /// the pool.
    fn none(outcome: Outcome, drawn: Option<IpAddr>) -> Self {
        Plan {
            outcome,
            actor: None,
            drawn,
            actors: None,
            link: None,
            ops: Vec::new(),
        }
    }
}

/// Carry out the connect `op` asks for (`request`) on the applier: plan,
/// commit, apply, holding the actor store's writes. A connect revokes
/// nothing, but if it writes, its mark covers the address the actor
/// carries, whose holder's record it can replace (the visa service's own
/// adapter).
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &Connect,
) -> Result<Committed, StoreError> {
    let actor_writes = asm.actor_mgr.hold_actor_writes().await;

    let position = asm.journal.position() + 1;
    let mut plan = plan(asm, request, position, &actor_writes);
    // The mark goes up once the plan has decided to write, before the
    // commit: a connect that writes nothing refuses no visa. The plan reads
    // memory only, which nothing but the applier changes.
    let preset = request.approved.actor.get_zpr_addr().copied();
    let in_progress = (plan.outcome == Outcome::Applied).then(|| {
        asm.journal
            .mark
            .begin(Scope::Actors(preset.into_iter().collect()))
    });
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.via,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;

    let addr = plan
        .actor
        .as_ref()
        .and_then(|actor| actor.get_zpr_addr().copied());
    let about = About {
        kind: "connect",
        actors: addr.into_iter().collect(),
        // Only an adapter that docks starts a session: its epoch.
        epoch: plan
            .actor
            .as_ref()
            .is_some_and(|actor| !actor.is_node())
            .then_some(position),
        cause: None,
        invalidated: None,
    };
    let ops = std::mem::take(&mut plan.ops);
    let committed = match asm
        .journal
        .commit(op, plan.outcome.clone(), about, ops)
        .await
    {
        Ok(committed) => committed,
        Err(e) => {
            // The store may hold part of the commit, and memory does not
            // follow it: as for a disconnect, the mark stays up until the
            // visa service restarts. The drawn address stays taken: the
            // store may give it to the actor.
            std::mem::forget(in_progress);
            return Err(e);
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.via,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    if plan.outcome == Outcome::Applied {
        let actor = apply(asm, request, plan, position, &actor_writes);
        info!(target: JOURNAL, "{} {:?} connected through {} at {:?} (journal position {})", if actor.is_node() { "node" } else { "adapter" }, actor.get_cn(), request.via, addr, committed.position);
        let _ = request.connected.set(actor);
    } else {
        release_drawn(asm, plan.drawn);
        debug!(target: JOURNAL, "connect of {:?} through {} at position {}: {:?}", request.approved.actor.get_cn(), request.via, committed.position, committed.outcome);
    }
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.via,
        crate::visareq_worker::race_gate::Point::AfterApply,
    )
    .await;
    Ok(committed)
}

/// Whether the node at `via` is connected now in the session `session`: its
/// actor is a node and carries that `zpr.session`. A handle of a session
/// that has ended since must not change the state of a later one.
fn caller_is_live(asm: &Assembly, via: &IpAddr, session: Option<&str>) -> bool {
    match asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(via) {
        Ok(actor) => actor.is_node() && actor_session(&actor) == session,
        Err(_) => false,
    }
}

/// Decide the connect from memory, with no I/O: whether it still applies
/// and, if so, the actor as it connects at log position `position` and every
/// store key it changes. The caller holds the locks and the held writes
/// [run] takes.
fn plan(asm: &Assembly, request: &Connect, position: u64, actor_writes: &HeldActorWrites) -> Plan {
    if !caller_is_live(asm, &request.via, request.via_session.as_deref()) {
        return Plan::none(Outcome::Superseded(CALLER_GONE.into()), None);
    }
    // Approved (before the queue: authentication can query trusted services)
    // under the policy current then. If a newer one is installed, its pass
    // may have run without this actor: superseded, the node retries and the
    // actor is judged under the current policy.
    let approved = &request.approved.actor;
    // The denylist, in memory, on the applier: an add queued before this
    // connect refuses it, one queued after removes the actor it admits
    // (`journal::denylist`).
    if asm.denylist.refuses(approved, asm.config.get_vs_addr()) {
        return Plan::none(Outcome::Rejected("not authorized".into()), None);
    }
    if !crate::vsapi_worker::approved_under_current_policy(asm, approved) {
        return Plan::none(Outcome::Superseded(POLICY_MOVED.into()), None);
    }
    let Placed { addr, drawn, .. } = match place(asm, &request.approved) {
        Ok(placed) => placed,
        Err(outcome) => return Plan::none(outcome, None),
    };
    let mut actor = approved.clone();
    actor
        .add_attribute(Attribute::builder(key::ZPR_ADDR).value(addr.to_string()))
        .expect("an address attribute is valid");
    // A connect is admitted on what its approval enriched: only if that
    // makes the actor fresh now, by the predicate every reader applies
    // (`crate::freshness`). An input of the enrichment invalidated since it
    // began, a notice naming an identity of an actor not yet stored
    // included, supersedes it: the node retries with a new one. A node's
    // connect over a link writes no actor, but adds a link on that approval,
    // so it is held to the same predicate.
    if let Err(why) = crate::attr_refresh::admits(
        asm,
        &actor,
        &request.approved.enrichment,
        std::time::SystemTime::now(),
    ) {
        return Plan::none(Outcome::Superseded(why.into()), drawn);
    }
    let planned = if actor.is_node() {
        plan_node(asm, request.via, actor)
    } else {
        plan_adapter(asm, request.via, actor, position, actor_writes)
    };
    match planned {
        Ok(plan) => Plan { drawn, ..plan },
        Err(reason) => Plan::none(Outcome::Rejected(reason), drawn),
    }
}

/// The plan of an adapter docking at `via`: the adapter, in a session of its
/// own (the connect's position), and its docking.
///
/// ## Errors
/// Why it is refused: its record cannot be written at its address.
fn plan_adapter(
    asm: &Assembly,
    via: IpAddr,
    mut actor: Actor,
    position: u64,
    actor_writes: &HeldActorWrites,
) -> Result<Plan, String> {
    let addr = *actor.get_zpr_addr().expect("the plan gave it an address");
    actor
        .add_attribute(Attribute::builder(key::SESSION).value(position.to_string()))
        .expect("session attribute is unvalidated and cannot fail");
    // The visa service's own adapter re-adds itself at its fixed address,
    // where its startup self-authorization already wrote a record: that
    // record is its own, so it is replaced rather than reported occupied
    // (zipline#102). Every other adapter takes its address only if no record
    // holds it (PR #33 review, P2).
    let is_vs_self =
        actor.get_cn() == Some(crate::config::VS_CN) && addr == asm.config.get_vs_addr();
    let actors = actor_writes
        .plan_add(&actor, &asm.policy_service_names(), is_vs_self)
        .map_err(|e| format!("{e}"))?;
    let mut ops = actor_writes.ops(&actors).map_err(|e| format!("{e}"))?;
    ops.push(NodeRepo::dock_op(&via, &addr));
    Ok(Plan {
        outcome: Outcome::Applied,
        actor: Some(actor),
        drawn: None,
        actors: Some(actors),
        link: None,
        ops,
    })
}

/// Why a node's connect through another node is refused when the node has
/// not joined: a node joins itself first (`authenticate`), and then comes up
/// over a link.
pub const NOT_JOINED: &str = "a node must join before it connects through another node";

/// The plan of a node coming up over a link to `via`: the link's edge. The
/// node must have joined ([NOT_JOINED]): its actor is the one its join wrote,
/// and stays. One already linked to `via` gets its edge written again, which
/// repairs a store that missed it.
///
/// ## Errors
/// Why it is refused: the node has not joined, or policy does not describe
/// the link.
fn plan_node(asm: &Assembly, via: IpAddr, actor: Actor) -> Result<Plan, String> {
    let addr = *actor.get_zpr_addr().expect("the plan gave it an address");
    // The router refuses a link from a node to itself, so the plan does too:
    // a commit memory cannot follow must never land.
    if addr == via {
        return Err("a node cannot connect through itself".into());
    }
    if !asm.topo_mgr.has_node(&addr) {
        return Err(NOT_JOINED.into());
    }
    let link = asm
        .policy_mgr
        .get_current_snapshot()
        .describe_link(&via, &addr)
        .map_err(|e| format!("{e}"))?;
    let linked = asm.topo_mgr.get_peers(&addr).contains(&via);
    Ok(Plan {
        outcome: Outcome::Applied,
        actor: Some(actor),
        drawn: None,
        actors: None,
        link: (!linked).then_some(link),
        ops: vec![LinkRepo::edge_add_op(&via, &addr)],
    })
}

/// Bring memory in line with a connect whose commit has landed at
/// `position`, and return the connected actor. Synchronous: nothing can come
/// between the store and memory. An adapter's connect wakes the housekeeper,
/// which keeps its authentication expiry ([crate::auth_sweep]).
fn apply(
    asm: &Assembly,
    request: &Connect,
    plan: Plan,
    position: u64,
    actor_writes: &HeldActorWrites,
) -> Actor {
    let actor = plan.actor.expect("an applied connect has its actor");
    let addr = *actor
        .get_zpr_addr()
        .expect("a connected actor has an address");
    if let Some(actors) = plan.actors {
        for _ in 0..actors.rejected_claims() {
            asm.counters.incr(CounterType::HostnameClaimRejected);
        }
        actor_writes.apply(actors);
        // What the adapter holds from its trusted services is what the
        // connect's approval enriched (`crate::freshness`), which settles
        // its deadline. A node's connect writes no actor: it keeps what its
        // join enriched. Unlike a refresh, a reauthorize or a join, a
        // connect cannot shorten the validity of an actor with live visas
        // ([super::refresh::and_outliving]): an adapter takes an address no
        // record holds ([plan_adapter]), and the removal of the actor there
        // before revoked its visas. The visa service's own adapter, which
        // replaces its record, is never looked up.
        asm.freshness.accept(addr, &request.approved.enrichment);
        super::refresh::settle(asm, &actor);
    }
    if actor.is_node() {
        let snapshot = asm.policy_mgr.get_current_snapshot();
        let links = plan
            .link
            .map(|link| (request.via, link))
            .into_iter()
            .collect();
        asm.topo_mgr.install_join_links(&snapshot, addr, links);
    } else {
        asm.actor_mgr.dock(addr, request.via, position);
    }
    actor
}

#[cfg(test)]
mod tests {
    //! The connect on the applier, for an adapter at the address it carries:
    //! whole or absent across a crash at each step, one landing for a retried
    //! identity, and the mark over that address while it is planned. The
    //! cancelled caller and the lost reply go through `authorizeConnect`
    //! itself (`vsapi_worker` tests, `authorize_connect_op`).
    use super::*;
    use crate::assembly::tests::{new_assembly_on_db, new_assembly_with_event_rx_and_db};
    use crate::db::FakeDb;
    use crate::test_helpers::make_node_actor_defexp;
    use crate::visareq_worker::race_gate;
    use std::time::Duration;

    /// A visa service with the live node `via`, and the connect of an adapter
    /// that carries the static address `adapter`, approved under the current
    /// policy.
    async fn fixture(via: &str, adapter: &str) -> (Arc<Assembly>, Arc<FakeDb>, Connect) {
        let (asm, event_rx, db) = new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);
        let mut node = make_node_actor_defexp(via, "via-357c.zpr", "[fd5a:5052::1357]:1234");
        crate::test_helpers::stamp_test_session(&mut node);
        asm.actor_mgr
            .add_node(&node, false, &Default::default())
            .await
            .unwrap();
        let session = actor_session(&node).map(str::to_string);
        let vinst = asm.policy_mgr.get_current_snapshot().vinst();
        let mut actor = crate::test_helpers::make_adapter_actor_defexp(adapter, "adapter-357c");
        actor
            .add_attribute(Attribute::builder(key::VINST).value(vinst.to_string()))
            .unwrap();
        let approved = Approved {
            actor,
            addr_source: "static",
            enrichment: Default::default(),
        };
        (
            asm,
            db,
            Connect::new(approved, via.parse().unwrap(), session),
        )
    }

    /// A connect whose enrichment was asked for other lookup identities than
    /// the actor's anchors give at its apply is refused, and records no
    /// enrichment.
    #[tokio::test]
    async fn test_a_connect_enriched_for_other_identities_is_refused() {
        let (asm, _db, mut request) = fixture("fd5a:5052:c0::43", "fd5a:5052:90de::443").await;
        crate::test_helpers::register_ts(&asm, &[]);
        request.approved.enrichment = crate::test_helpers::enriched_for_another(&asm);
        let outcome = connect(&asm, request).await.unwrap();
        assert!(
            matches!(outcome, Err(Outcome::Superseded(_))),
            "{outcome:?}"
        );
        let adapter: IpAddr = "fd5a:5052:90de::443".parse().unwrap();
        assert_eq!(
            asm.freshness.fetched_at(&adapter),
            None,
            "a stamp is written"
        );
    }

    /// A connect whose enrichment began before a change notice naming its
    /// lookup identity, and applies after it, is refused and records no
    /// enrichment: the notice could not name an actor not yet stored, so
    /// only the order of the two says the answer may be the old one.
    #[tokio::test]
    async fn test_a_connect_enriched_before_a_notice_naming_its_identity_is_refused() {
        let (asm, _db, mut request) = fixture("fd5a:5052:c0::45", "fd5a:5052:90de::445").await;
        crate::test_helpers::register_ts(&asm, &[]);
        request.approved.enrichment = crate::test_helpers::enrichment_for(
            &asm,
            &request.approved.actor,
            asm.journal.applied(),
        );
        assert_eq!(
            crate::test_helpers::notice_naming_identity(&asm, key::CN, "adapter-357c").await,
            Outcome::Applied
        );
        let outcome = connect(&asm, request).await.unwrap();
        assert!(
            matches!(outcome, Err(Outcome::Superseded(_))),
            "{outcome:?}"
        );
        let adapter: IpAddr = "fd5a:5052:90de::445".parse().unwrap();
        assert_eq!(
            asm.freshness.fetched_at(&adapter),
            None,
            "a stamp is written"
        );
    }

    /// Park the connect of `adapter` through `via` at `point` and "crash"
    /// there: restart on the same store. Returns what the restarted service
    /// holds of the adapter: its actor, and its docking at `via`.
    async fn crash_connect_at(via: &str, adapter: &str, point: race_gate::Point) -> (bool, bool) {
        let (asm, db, request) = fixture(via, adapter).await;
        let via: IpAddr = via.parse().unwrap();
        let adapter: IpAddr = adapter.parse().unwrap();
        let (parked, _resume) = race_gate::arm(via, point);
        let _parked_connect = tokio::spawn({
            let asm = asm.clone();
            async move { connect(&asm, request).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the connect must reach the gate");
        race_gate::disarm(&via);
        let (restarted, _event_rx) = new_assembly_on_db(db).await;
        restarted.actor_mgr.refresh_state().await.unwrap();
        (
            restarted
                .actor_mgr
                .get_actor_by_zpr_addr(&adapter)
                .await
                .unwrap()
                .is_some(),
            restarted.actor_mgr.get_docking_node_for_adapter(&adapter) == Some(via),
        )
    }

    #[tokio::test]
    async fn test_a_crash_after_the_connect_plan_leaves_nothing() {
        let held = crash_connect_at(
            "fd5a:5052:c0::21",
            "fd5a:5052:90de::3581",
            race_gate::Point::AfterPlan,
        )
        .await;
        assert_eq!(held, (false, false));
    }

    #[tokio::test]
    async fn test_a_crash_after_the_connect_commit_leaves_the_whole_connect() {
        let held = crash_connect_at(
            "fd5a:5052:c0::22",
            "fd5a:5052:90de::3582",
            race_gate::Point::AfterCommit,
        )
        .await;
        assert_eq!(held, (true, true));
    }

    #[tokio::test]
    async fn test_a_crash_after_the_connect_apply_leaves_the_whole_connect() {
        let held = crash_connect_at(
            "fd5a:5052:c0::23",
            "fd5a:5052:90de::3583",
            race_gate::Point::AfterApply,
        )
        .await;
        assert_eq!(held, (true, true));
    }

    /// A retry with the same identity gets the first outcome and connects
    /// nothing more.
    #[tokio::test]
    async fn test_a_connect_retried_with_the_same_identity_connects_once() {
        let (asm, _db, request) = fixture("fd5a:5052:c0::24", "fd5a:5052:90de::3584").await;
        let op = Operation::new(
            OpKind::Connect(request),
            Requester::Node("fd5a:5052:c0::24".parse().unwrap()),
        );
        let first = asm.journal.submit(&asm, op.clone()).await.unwrap();
        let again = asm.journal.submit(&asm, op).await.unwrap();
        assert_eq!(first.outcome, Outcome::Applied);
        assert_eq!(again, first, "the retry gets the first outcome");
        assert_eq!(asm.journal.position(), 1, "one commit");
    }

    /// A connect parked after its plan has the mark up over the address its
    /// actor carries, whose record it can replace, and over no other: a visa
    /// of another actor is not refused for it.
    #[tokio::test]
    async fn test_a_connect_parked_after_its_plan_sets_the_mark_for_its_address() {
        let (asm, _db, request) = fixture("fd5a:5052:c0::25", "fd5a:5052:90de::3585").await;
        let via: IpAddr = "fd5a:5052:c0::25".parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:90de::3585".parse().unwrap();
        let reading = asm.journal.mark.read();
        let start = reading.start();
        let (parked, resume) = race_gate::arm(via, race_gate::Point::AfterPlan);
        let connecting = tokio::spawn({
            let asm = asm.clone();
            async move { connect(&asm, request).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the connect must reach its plan");
        race_gate::disarm(&via);
        assert!(asm.journal.mark.overlapped_endpoints(start, &[adapter]));
        assert!(!asm.journal.mark.overlapped_endpoints(start, &[via]));
        let stored = crate::test_helpers::store_across(&asm, adapter, reading);
        resume.notify_one();
        assert!(connecting.await.unwrap().unwrap().is_ok());
        crate::test_helpers::assert_refused_by_the_mark(stored.await.unwrap());
    }

    /// An adapter whose bootstrap credential is revoked after its approval,
    /// before its connect is planned, is refused in the plan and leaves
    /// nothing behind: the applier reads the denylist under its locks, as a
    /// join does.
    #[tokio::test]
    async fn test_a_connect_revoked_before_its_plan_is_refused() {
        let (asm, db, mut request) = fixture("fd5a:5052:c0::27", "fd5a:5052:90de::27").await;
        request
            .approved
            .actor
            .add_attribute(
                Attribute::builder(key::DEVICE_AUTHORITY).value(key::AUTHORITY_METHOD_BOOTSTRAP),
            )
            .unwrap();
        crate::test_helpers::denylist(&asm, "adapter-357c").await;
        let before = db.dump(&["actor:", "node:"]);
        let outcome = connect(&asm, request).await.unwrap().unwrap_err();
        assert!(matches!(outcome, Outcome::Rejected(_)), "{outcome:?}");
        assert_eq!(db.dump(&["actor:", "node:"]), before);
    }

    /// A connect through a node whose session has ended since it asked is
    /// superseded and changes nothing.
    #[tokio::test]
    async fn test_a_superseded_connect_changes_nothing() {
        let (asm, db, mut request) = fixture("fd5a:5052:c0::26", "fd5a:5052:90de::3586").await;
        request.via_session = Some("an ended session".into());
        let before = db.dump(&["actor:", "node:"]);
        let outcome = connect(&asm, request).await.unwrap().unwrap_err();
        assert_eq!(outcome, Outcome::Superseded(CALLER_GONE.into()));
        assert_eq!(db.dump(&["actor:", "node:"]), before);
    }

    /// A connect that writes nothing raises no mark: a visa request that read
    /// the mark before it is not refused for it.
    #[tokio::test]
    async fn test_a_connect_that_writes_nothing_raises_no_mark() {
        let (asm, _db, mut request) = fixture("fd5a:5052:c0::27", "fd5a:5052:90de::3587").await;
        let adapter: IpAddr = "fd5a:5052:90de::3587".parse().unwrap();
        request.via_session = Some("an ended session".into());
        let reading = asm.journal.mark.read();
        let outcome = connect(&asm, request).await.unwrap().unwrap_err();
        assert_eq!(outcome, Outcome::Superseded(CALLER_GONE.into()));
        assert!(
            !asm.journal
                .mark
                .overlapped_endpoints(reading.start(), &[adapter]),
            "the superseded connect left a mark over its address"
        );
    }

    /// [fixture], with the adapter admitted by its bootstrap key under CN
    /// `adapter-357c`.
    async fn bootstrap_fixture(via: &str, adapter: &str) -> (Arc<Assembly>, Arc<FakeDb>, Connect) {
        let (asm, db, mut request) = fixture(via, adapter).await;
        request
            .approved
            .actor
            .add_attribute(
                Attribute::builder(key::DEVICE_AUTHORITY).value(key::AUTHORITY_METHOD_BOOTSTRAP),
            )
            .unwrap();
        (asm, db, request)
    }

    /// The denylist race, on the connect (zl-zipline#358): an add that comes
    /// after the connect removes the adapter, undocked, in the add's own
    /// commit; its node stays.
    #[tokio::test]
    async fn test_a_denylist_add_after_a_connect_removes_the_adapter_in_its_commit() {
        let (asm, _db, request) = bootstrap_fixture("fd5a:5052:c0::31", "fd5a:5052:90de::31").await;
        let via: IpAddr = "fd5a:5052:c0::31".parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:90de::31".parse().unwrap();
        connect(&asm, request).await.unwrap().unwrap();
        let before = asm.journal.position();
        let added = crate::test_helpers::denylist(&asm, "adapter-357c").await;
        assert_eq!(added.position, before + 1, "one commit");
        assert_eq!(
            added.reply,
            Some(super::super::Reply::DenylistAdded {
                cn: "adapter-357c".into(),
                id: 1,
                revoked: vec![adapter],
            })
        );
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&adapter)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(asm.actor_mgr.get_docking_node_for_adapter(&adapter), None);
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&via)
                .await
                .unwrap()
                .is_some()
        );
    }

    /// The denylist race, on the connect: a connect whose caller went away
    /// after its commit is still removed by a later add (on `main`, a
    /// cancelled `authorizeConnect` skipped its post-persist check).
    #[tokio::test]
    async fn test_a_connect_whose_caller_went_away_is_removed_by_a_later_add() {
        let (asm, _db, request) = bootstrap_fixture("fd5a:5052:c0::32", "fd5a:5052:90de::32").await;
        let via: IpAddr = "fd5a:5052:c0::32".parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:90de::32".parse().unwrap();
        let (parked, resume) = race_gate::arm(via, race_gate::Point::AfterCommit);
        let caller = tokio::spawn({
            let asm = asm.clone();
            async move { connect(&asm, request).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the connect must reach its commit");
        race_gate::disarm(&via);
        caller.abort();
        resume.notify_one();
        super::super::join::tests::wait_for_actor(&asm, adapter).await;
        crate::test_helpers::denylist(&asm, "adapter-357c").await;
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&adapter)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// A node's connect through another node is an admission too: one whose
    /// enrichment began before a change notice naming its lookup identity is
    /// refused by the predicate before anything else is decided, though it
    /// writes no actor, so no link is added on an approval that used it.
    #[tokio::test]
    async fn test_a_node_connect_enriched_before_a_notice_naming_its_identity_is_refused() {
        let (asm, db, mut request) = fixture("fd5a:5052:c0::35", "fd5a:5052:90de::35").await;
        crate::test_helpers::register_ts(&asm, &[]);
        request.approved.actor =
            make_node_actor_defexp("fd5a:5052:c0::36", "node-c0-36", "[fd5a:5052::1]:1");
        let vinst = asm.policy_mgr.get_current_snapshot().vinst();
        request
            .approved
            .actor
            .add_attribute(Attribute::builder(key::VINST).value(vinst.to_string()))
            .unwrap();
        request.approved.enrichment = crate::test_helpers::enrichment_for(
            &asm,
            &request.approved.actor,
            asm.journal.applied(),
        );
        assert_eq!(
            crate::test_helpers::notice_naming_identity(&asm, key::CN, "node-c0-36").await,
            Outcome::Applied
        );
        let before = db.dump(&["actor:", "node:", "link"]);
        let outcome = connect(&asm, request).await.unwrap();
        assert!(
            matches!(outcome, Err(Outcome::Superseded(_))),
            "{outcome:?}"
        );
        assert_eq!(db.dump(&["actor:", "node:", "link"]), before);
    }

    /// A node connecting through another node must have joined: one that
    /// has not is refused in the plan and changes nothing.
    #[tokio::test]
    async fn test_a_node_that_has_not_joined_is_refused() {
        let (asm, db, mut request) = fixture("fd5a:5052:c0::33", "fd5a:5052:90de::33").await;
        request.approved.actor =
            make_node_actor_defexp("fd5a:5052:c0::34", "node-c0-34", "[fd5a:5052::1]:1");
        let vinst = asm.policy_mgr.get_current_snapshot().vinst();
        request
            .approved
            .actor
            .add_attribute(Attribute::builder(key::VINST).value(vinst.to_string()))
            .unwrap();
        let before = db.dump(&["actor:", "node:", "link"]);
        let outcome = connect(&asm, request).await.unwrap().unwrap_err();
        assert_eq!(outcome, Outcome::Rejected(NOT_JOINED.into()));
        assert_eq!(db.dump(&["actor:", "node:", "link"]), before);
    }
}
