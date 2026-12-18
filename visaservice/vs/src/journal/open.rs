//! The open operation: a node resuming its VS-API session over an existing
//! link (`open`), with a new session (`docs/VS_CONTROL_JOURNAL.md`;
//! zl-zipline#357).
//!
//! The plan loads the node's own actor from memory, keeps its substrate
//! claim current and gives it a new session: the open's log position, the
//! same order a join's session is in, so a session that starts later always
//! has the higher epoch (`link_state::session_epoch`). One commit writes the
//! actor; memory follows once it has landed, with the pair change.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use libeval::attribute::{Attribute, key};
use tracing::{debug, info};

use super::join::Joined;
use super::mark::Scope;
use super::{About, Committed, OpKind, Operation, Outcome, Requester};
use crate::assembly::Assembly;
use crate::db::{ActorChange, DbOp, HeldActorWrites};
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;

/// The refusal of an open by a node the visa service holds no state for: it
/// connects afresh (`outOfSync`).
pub const NO_STATE: &str = "no state";

/// The refusal of an open from an address whose actor is not a node.
pub const NOT_A_NODE: &str = "address in use";

/// A request to resume the session of the node at `addr`.
#[derive(Debug, Clone)]
pub struct Open {
    /// The node's ZPR address: the source of its VS-API connection.
    pub addr: IpAddr,
    /// The node's LAN candidate for this session (ZBOLT v1.1).
    pub lan_addr: Option<SocketAddr>,
    /// Where the applier leaves the resumed node for the caller, as for a
    /// join ([super::join::Join]).
    opened: Arc<OnceLock<Joined>>,
}

impl Open {
    /// An open of the node at `addr`.
    pub fn new(addr: IpAddr, lan_addr: Option<SocketAddr>) -> Self {
        Open {
            addr,
            lan_addr,
            opened: Arc::default(),
        }
    }
}

/// Queue `request`, asked for by the node, and wait for its outcome: the
/// resumed node if it applied, else how it ended. Carried out once queued,
/// whether or not the caller still waits. The caller must hold none of the
/// locks the applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn open(
    asm: &Arc<Assembly>,
    request: Open,
) -> Result<Result<Joined, Outcome>, ServiceError> {
    let opened = request.opened.clone();
    let op = Operation::new(OpKind::Open(request.clone()), Requester::Node(request.addr));
    let committed = asm.journal.submit(asm, op).await?;
    match (committed.outcome, opened.get()) {
        (Outcome::Applied, Some(opened)) => Ok(Ok(opened.clone())),
        (Outcome::Applied, None) => Err(ServiceError::Internal(
            "the open applied without its node".into(),
        )),
        (outcome, _) => Ok(Err(outcome)),
    }
}

/// Carry out the open `op` asks for (`request`) on the applier: plan,
/// commit, apply, under the interim locks a join takes
/// (`journal::join::run`). An open revokes nothing, but its mark covers the
/// node, whose session it replaces.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &Open,
) -> Result<Committed, StoreError> {
    let topo = asm.topo_mgr.ops().await;
    let _node_commit = asm.policy_mgr.lock_node_commit().await;
    let in_progress = asm.journal.mark.begin(Scope::Actors([request.addr].into()));
    let actor_writes = asm.actor_mgr.hold_actor_writes().await;

    let position = asm.journal.position() + 1;
    let (outcome, planned, ops) = match plan(asm, request, position, &actor_writes) {
        Ok((actor, change, ops)) => (Outcome::Applied, Some((actor, change)), ops),
        Err(outcome) => (outcome, None, Vec::new()),
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;
    let about = About {
        kind: "open",
        actors: vec![request.addr],
        epoch: Some(position),
        cause: None,
        invalidated: None,
    };
    let committed = match asm.journal.commit(op, outcome, about, ops).await {
        Ok(committed) => committed,
        Err(e) => {
            // The store may hold the commit, and memory does not follow it:
            // as for a disconnect, the mark stays up until the visa service
            // restarts.
            std::mem::forget(in_progress);
            return Err(e);
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    if let Some((actor, change)) = planned {
        actor_writes.apply(change);
        // A session reconnect is a pair change (failed pairs cleared, R13a;
        // pair keys rotated; the LAN candidate recorded). The refresh after
        // the open tells the peers.
        crate::vsapi_worker::session_start_pair_change(asm, &topo, &request.addr, request.lan_addr);
        info!(target: JOURNAL, "node {} resumed its session (journal position {})", request.addr, committed.position);
        let _ = request.opened.set(Joined { actor });
    } else {
        debug!(target: JOURNAL, "open of {} at position {}: {:?}", request.addr, committed.position, committed.outcome);
    }
    Ok(committed)
}

/// Decide the open from memory, with no I/O: the node as it resumes at log
/// position `position`, its actor change and the ops that commit it, or the
/// outcome that refuses it ([NO_STATE], [NOT_A_NODE]).
fn plan(
    asm: &Assembly,
    request: &Open,
    position: u64,
    actor_writes: &HeldActorWrites,
) -> Result<(libeval::actor::Actor, ActorChange, Vec<DbOp>), Outcome> {
    let mut actor = match asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(&request.addr)
    {
        Ok(actor) => actor,
        Err(StoreError::NotFound(_)) => return Err(Outcome::Rejected(NO_STATE.into())),
        Err(e) => return Err(Outcome::Rejected(format!("{e}"))),
    };
    if !actor.is_node() {
        return Err(Outcome::Rejected(NOT_A_NODE.into()));
    }
    // The same substrate rule as a join (zl-zipline#264): a rejoin through the
    // relay may have moved the node, so keep the stored claim current.
    if let Some(substrate) =
        crate::connection_control::substrate_addr_given(asm, &request.addr, Some(&actor))
    {
        crate::vsapi_worker::set_substrate_claim(&mut actor, substrate);
    }
    // A new session: every handle from before this open fails the liveness
    // gate, so a revoked capability cannot ride the reconnect back to life
    // (zipline#123).
    actor
        .add_attribute(Attribute::builder(key::SESSION).value(position.to_string()))
        .expect("session attribute is unvalidated and cannot fail");
    let change = actor_writes
        .plan_join(&[], &actor, &asm.policy_service_names(), false)
        .map_err(|e| Outcome::Rejected(format!("{e}")))?;
    let ops = actor_writes
        .ops(&change)
        .map_err(|e| Outcome::Rejected(format!("{e}")))?;
    Ok((actor, change, ops))
}

#[cfg(test)]
mod tests {
    //! The open on the applier: its session is ordered with joins', and it
    //! is whole or absent across a lost reply and a crash.
    use super::*;
    use crate::assembly::tests::{new_assembly_on_db, new_assembly_with_event_rx_and_db};
    use crate::connection_control::actor_session;
    use crate::db::FaultMode;
    use crate::journal::join::tests::join_actor;
    use crate::test_helpers::make_node_actor_defexp;
    use crate::visareq_worker::race_gate;
    use std::time::Duration;

    /// A node joined at `addr` on a fresh assembly, with its store.
    async fn joined(addr: &str) -> (Arc<Assembly>, Arc<crate::db::FakeDb>, IpAddr) {
        let (asm, event_rx, db) = new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);
        let actor = make_node_actor_defexp(addr, "node-open", "[fd5a:5052::1]:1");
        join_actor(&asm, &actor, false).await.unwrap().unwrap();
        (asm, db, addr.parse().unwrap())
    }

    /// The session the store holds for the node at `addr`.
    async fn stored_session(asm: &Assembly, addr: IpAddr) -> Option<String> {
        let actor = asm.actor_mgr.get_actor_by_zpr_addr(&addr).await.unwrap()?;
        actor_session(&actor).map(str::to_string)
    }

    /// Codex review: an open after a join starts a session with a higher
    /// epoch, so the link-state table accepts its reports. Its epoch is its
    /// log position, as a join's is.
    #[tokio::test]
    async fn test_an_open_after_a_join_has_the_later_epoch() {
        let (asm, _db, node) = joined("fd5a:5052::3581").await;
        let joined_epoch =
            crate::link_state::session_epoch(stored_session(&asm, node).await.as_deref());
        let opened = open(&asm, Open::new(node, None)).await.unwrap().unwrap();
        let opened_epoch = crate::link_state::session_epoch(actor_session(&opened.actor));
        assert_eq!((joined_epoch, opened_epoch), (1, 2));
        let mut table = crate::link_state::LinkStateTable::default();
        assert!(table.accept_session(node, Some(&joined_epoch.to_string())));
        assert!(table.accept_session(node, actor_session(&opened.actor)));
    }

    /// An open parked after its plan has the mark up over its node: a visa
    /// of the node decided before the plan and stored across it is refused
    /// at its commit check.
    #[tokio::test]
    async fn test_a_visa_stored_across_an_open_is_refused() {
        let (asm, _db, node) = joined("fd5a:5052::35a6").await;
        let reading = asm.journal.mark.read();
        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterPlan);
        let opening = tokio::spawn({
            let asm = asm.clone();
            async move { open(&asm, Open::new(node, None)).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the open must reach its plan");
        race_gate::disarm(&node);
        let stored = crate::test_helpers::store_across(&asm, node, reading);
        resume.notify_one();
        assert!(opening.await.unwrap().unwrap().is_ok());
        crate::test_helpers::assert_refused_by_the_mark(stored.await.unwrap());
    }

    /// An open of an address with no actor is refused with [NO_STATE].
    #[tokio::test]
    async fn test_an_open_with_no_state_is_refused() {
        let (asm, _db, _) = joined("fd5a:5052::3582").await;
        let outcome = open(&asm, Open::new("fd5a:5052::3583".parse().unwrap(), None))
            .await
            .unwrap();
        assert!(matches!(outcome, Err(Outcome::Rejected(why)) if why == NO_STATE));
    }

    /// An open whose commit reply is lost lands once, and a restart holds
    /// its session.
    #[tokio::test]
    async fn test_an_open_with_a_lost_reply_lands_once() {
        let (asm, db, node) = joined("fd5a:5052::3584").await;
        db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
        open(&asm, Open::new(node, None)).await.unwrap().unwrap();
        assert_eq!(asm.journal.position(), 2);
        assert_eq!(stored_session(&asm, node).await.as_deref(), Some("2"));
        let (restarted, _rx) = new_assembly_on_db(db).await;
        assert_eq!(stored_session(&restarted, node).await.as_deref(), Some("2"));
    }

    /// A crash after the open's plan leaves the session it replaces; a crash
    /// after its commit leaves the new one.
    #[tokio::test]
    async fn test_a_crash_leaves_the_open_whole_or_absent() {
        for (addr, point, session) in [
            ("fd5a:5052::3585", race_gate::Point::AfterPlan, "1"),
            ("fd5a:5052::3586", race_gate::Point::AfterCommit, "2"),
        ] {
            let (asm, db, node) = joined(addr).await;
            let (parked, _resume) = race_gate::arm(node, point);
            let _parked_open = tokio::spawn({
                let asm = asm.clone();
                async move { open(&asm, Open::new(node, None)).await }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the open must reach the gate");
            race_gate::disarm(&node);
            let (restarted, _rx) = new_assembly_on_db(db).await;
            assert_eq!(
                stored_session(&restarted, node).await.as_deref(),
                Some(session),
                "{point:?}"
            );
        }
    }
}
