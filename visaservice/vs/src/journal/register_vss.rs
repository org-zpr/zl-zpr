//! The registerVss operation: a node naming the socket its VSS listens on
//! (`docs/VS_CONTROL_JOURNAL.md`; zl-zipline#357).
//!
//! The plan checks that the node is still in the session it registers under,
//! and one commit records its VSS address (`node:<z>:vss`). Once it has
//! landed, the node's VSS worker is started, or restarted for a node that
//! registers again. The node's VSS visa is not minted here: it is a policy
//! visa, issued on the visa path after the operation applies and checked
//! against the session it is asked for (`core_visas::issue_vss_visa`).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tracing::{debug, info, warn};

use super::{About, Claim, Committed, OpKind, Operation, Outcome, Reply, Requester};
use crate::assembly::Assembly;
use crate::config;
use crate::connection_control::actor_session;
use crate::db::NodeRepo;
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;

/// The refusal of a registration from a session that is no longer the
/// node's current one: it re-authenticates (`authRequired`).
pub const STALE_SESSION: &str = "the node's session has ended";

/// A node's request to register its VSS at `vss`, under its session
/// `session`.
#[derive(Debug, Clone)]
pub struct RegisterVss {
    /// The node's ZPR address: the source of its VS-API connection.
    pub addr: IpAddr,
    /// The VS-API session it registers under.
    pub session: Option<String>,
    /// Where its VSS listens.
    pub vss: SocketAddr,
    /// The id of the VSS visa the caller prepared for it, if any: kept in
    /// the outcome record ([super::Reply::VssRegistered]), so a retry is
    /// answered with the same visa.
    pub vss_visa: Option<u64>,
}

/// Queue `request` under `claim`, the claim of the identity the node named
/// it by ([super::Journal::claim]), and wait for its outcome. Carried out
/// once queued, whether or not the caller still waits. The caller must hold
/// none of the locks the applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn register_vss(
    asm: &Arc<Assembly>,
    claim: Claim<'_>,
    request: RegisterVss,
) -> Result<Committed, ServiceError> {
    let op = Operation::named(
        claim.id(),
        OpKind::RegisterVss(request.clone()),
        Requester::Node(request.addr),
    );
    asm.journal.submit_claimed(asm, claim, op).await
}

/// Carry out the registration `op` asks for (`request`) on the applier:
/// plan, commit, apply. Under the topology operation lock, as the old path
/// was, so no join or disconnect of the node comes between its session check
/// and its worker start. It revokes no visa and ends no session, so it sets
/// no mark.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &RegisterVss,
) -> Result<Committed, StoreError> {
    let _topo = asm.topo_mgr.ops().await;
    let (outcome, ops) = match plan(asm, request) {
        Ok(ops) => (Outcome::Applied, ops),
        Err(outcome) => (outcome, Vec::new()),
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;
    let about = About {
        kind: "registerVss",
        actors: vec![request.addr],
        epoch: Some(crate::link_state::session_epoch(request.session.as_deref())),
        cause: None,
        invalidated: None,
    };
    let reply = Reply::VssRegistered {
        visa: request.vss_visa,
    };
    let committed = asm
        .journal
        .commit_with_reply(op, outcome, Some(reply), about, ops, None)
        .await?;
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;
    if committed.outcome == Outcome::Applied {
        apply(asm, request, committed.position);
        info!(target: JOURNAL, "node {} registered its VSS at {} (journal position {})", request.addr, request.vss, committed.position);
    } else {
        debug!(target: JOURNAL, "registerVss of {} at position {}: {:?}", request.addr, committed.position, committed.outcome);
    }
    Ok(committed)
}

/// Decide the registration from memory, with no I/O: the op that records the
/// VSS address, or [STALE_SESSION] if the node at the address is not a node
/// in the session the request names. A joined node has its node record: a
/// join writes it in the same commit as the node actor.
fn plan(asm: &Assembly, request: &RegisterVss) -> Result<Vec<crate::db::DbOp>, Outcome> {
    let current = asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(&request.addr)
        .ok()
        .filter(|actor| actor.is_node());
    if current
        .as_ref()
        .is_none_or(|actor| actor_session(actor) != request.session.as_deref())
    {
        return Err(Outcome::Superseded(STALE_SESSION.into()));
    }
    NodeRepo::vss_op(&request.addr, &request.vss)
        .map(|op| vec![op])
        .map_err(|e| Outcome::Rejected(format!("{e}")))
}

/// Register the node's VSS at `position`, the registration's log position
/// ([crate::node_topology::NodeTopologies::register]), and start its VSS
/// worker for that registration, for a registration whose commit has landed.
/// A worker may already be running for the node: a reconnecting node
/// registers its VSS again while the previous session's worker is still
/// around (zipline#123, K2). The node just restarted its listener, so that
/// worker's connection is dead: it is replaced. The worker starts after a
/// short delay, so the node's VSS visa can reach the node first.
fn apply(asm: &Arc<Assembly>, request: &RegisterVss, position: u64) {
    asm.node_topologies.register(asm, request.addr, position);
    let started = if asm.vss_mgr.get_handle(&request.addr).is_some() {
        info!(target: JOURNAL, "VSS worker already running for node {}; restarting it for the re-registered VSS", request.addr);
        asm.vss_mgr.restart_vss_worker(
            asm.clone(),
            &request.addr,
            &request.vss,
            position,
            config::VSS_START_DELAY,
        )
    } else {
        asm.vss_mgr.start_vss_worker(
            asm.clone(),
            &request.addr,
            &request.vss,
            position,
            config::VSS_START_DELAY,
        )
    };
    if let Err(e) = started {
        warn!(target: JOURNAL, "failed to start VSS worker for node {}: {e}", request.addr);
    }
}

#[cfg(test)]
mod tests {
    //! The registration on the applier: whole or absent across a crash at
    //! each step, a lost reply and a cancelled caller; a retry with the same
    //! identity lands once; a stale session is refused.
    use super::*;
    use crate::assembly::tests::new_assembly_on_db;
    use crate::db::FaultMode;
    use crate::test_harness::{Harness, Net, local};
    use crate::visareq_worker::race_gate;
    use std::time::Duration;

    /// A relay and a Zode linked to it, both joined, under
    /// `fd5a:5052:b6::/48`, which no other test uses; `n` tells the tests
    /// apart. Returns the harness and the Zode's address.
    async fn joined(n: u8) -> (Harness, IpAddr) {
        let net = Net::new()
            .node("relay", &format!("fd5a:5052:b6:{n}::1"))
            .node("zode", &format!("fd5a:5052:b6:{n}::7"))
            .link("relay", "zode")
            .transit("relay");
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "zode"]).await;
        let zode = nodes[1].addr;
        (h, zode)
    }

    /// The Zode's registration of a VSS at port `port`, under its current
    /// session.
    fn request(asm: &Assembly, zode: IpAddr, port: u16) -> RegisterVss {
        let session = asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&zode)
            .ok()
            .and_then(|actor| actor_session(&actor).map(str::to_string));
        RegisterVss {
            addr: zode,
            session,
            vss: SocketAddr::new(zode, port),
            vss_visa: None,
        }
    }

    /// The VSS address `asm`'s store holds for `zode`.
    async fn stored_vss(asm: &Assembly, zode: IpAddr) -> Option<SocketAddr> {
        asm.actor_mgr.get_node_vss(&zode).await.unwrap()
    }

    /// A registration records the VSS address and starts the worker; one
    /// under a session that has ended is refused and records nothing.
    #[tokio::test]
    async fn test_a_registration_lands_only_in_its_session() {
        local(async {
            let (h, zode) = joined(1).await;
            let mut stale = request(&h.asm, zode, 9001);
            stale.session = Some("0".into());
            let refused = register_vss(&h.asm, h.asm.journal.claim_new().await, stale)
                .await
                .unwrap();
            assert_eq!(refused.outcome, Outcome::Superseded(STALE_SESSION.into()));
            assert_ne!(
                stored_vss(&h.asm, zode).await.map(|vss| vss.port()),
                Some(9001)
            );

            let applied = register_vss(
                &h.asm,
                h.asm.journal.claim_new().await,
                request(&h.asm, zode, 9002),
            )
            .await
            .unwrap();
            assert_eq!(applied.outcome, Outcome::Applied);
            assert_eq!(
                stored_vss(&h.asm, zode).await.map(|vss| vss.port()),
                Some(9002)
            );
            assert!(h.asm.vss_mgr.get_handle(&zode).is_some(), "the worker runs");
        })
        .await;
    }

    /// A crash after the plan leaves the registration out; one after the
    /// commit or the apply leaves it in the store.
    #[tokio::test]
    async fn test_a_crash_leaves_the_registration_whole_or_absent() {
        local(async {
            for (n, point, whole) in [
                (2, race_gate::Point::AfterPlan, false),
                (3, race_gate::Point::AfterCommit, true),
            ] {
                let (h, zode) = joined(n).await;
                let (parked, resume) = race_gate::arm(zode, point);
                let parked_op = tokio::task::spawn_local({
                    let asm = h.asm.clone();
                    let request = request(&asm, zode, 9003);
                    async move { register_vss(&asm, asm.journal.claim_new().await, request).await }
                });
                tokio::time::timeout(Duration::from_secs(5), parked.notified())
                    .await
                    .expect("the registration must reach the gate");
                race_gate::disarm(&zode);
                let (restarted, _rx) = new_assembly_on_db(h.db.clone()).await;
                let port = stored_vss(&restarted, zode).await.map(|vss| vss.port());
                assert_eq!(port == Some(9003), whole, "{point:?}");
                resume.notify_one();
                let _ = parked_op.await;
            }
        })
        .await;
    }

    /// A registration whose commit reply is lost lands once.
    #[tokio::test]
    async fn test_a_registration_with_a_lost_reply_lands_once() {
        local(async {
            let (h, zode) = joined(4).await;
            let position = h.asm.journal.position();
            h.db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
            let outcome = register_vss(
                &h.asm,
                h.asm.journal.claim_new().await,
                request(&h.asm, zode, 9004),
            )
            .await
            .unwrap();
            assert_eq!(outcome.outcome, Outcome::Applied);
            assert_eq!(h.asm.journal.position(), position + 1, "one commit");
            assert_eq!(
                stored_vss(&h.asm, zode).await.map(|vss| vss.port()),
                Some(9004)
            );
        })
        .await;
    }

    /// A caller that goes away once its registration is queued does not
    /// stop it; a retry with the same identity gets the first outcome.
    #[tokio::test]
    async fn test_a_cancelled_or_retried_registration_lands_once() {
        local(async {
            let (h, zode) = joined(5).await;
            let (parked, resume) = race_gate::arm(zode, race_gate::Point::AfterPlan);
            let caller = tokio::task::spawn_local({
                let asm = h.asm.clone();
                let request = request(&asm, zode, 9005);
                async move { register_vss(&asm, asm.journal.claim_new().await, request).await }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the registration must reach its plan");
            race_gate::disarm(&zode);
            caller.abort();
            resume.notify_one();
            crate::test_harness::eventually("the registration lands", || async {
                (stored_vss(&h.asm, zode).await.map(|vss| vss.port()) == Some(9005)).then_some(())
            })
            .await;

            let op = Operation::new(
                OpKind::RegisterVss(request(&h.asm, zode, 9006)),
                Requester::Node(zode),
            );
            let first = h.asm.journal.submit(&h.asm, op.clone()).await.unwrap();
            let position = h.asm.journal.position();
            let again = h.asm.journal.submit(&h.asm, op).await.unwrap();
            assert_eq!(again, first);
            assert_eq!(h.asm.journal.position(), position, "no second commit");
        })
        .await;
    }

    /// A `registerVss` retried with the same `opId` while the first try is
    /// still being prepared (its VSS visa prepared, not yet registered) lands
    /// once: the retry joins the first try, which claimed the identity before
    /// its preparation, rather than preparing a second VSS visa. Both get the
    /// same visa.
    #[tokio::test]
    async fn test_a_register_vss_retried_during_its_preparation_lands_once() {
        use crate::test_harness::new_op_id;
        local(async {
            let net = Net::new()
                .node("relay", "fd5a:5052:b9:1::1")
                .node("zode", "fd5a:5052:b9:1::7")
                .link("relay", "zode")
                .transit("relay");
            let h = Harness::start(&net).await;
            let nodes = std::rc::Rc::new(h.join_all(&net, &["relay", "zode"]).await);
            let zode = nodes[1].addr;
            let op_id = new_op_id();
            let position = h.asm.journal.position();
            let send = || {
                let nodes = nodes.clone();
                tokio::task::spawn_local(async move { nodes[1].register_vss_as(op_id).await })
            };

            let (parked, resume) = race_gate::arm(zode, race_gate::Point::BeforeGrant);
            let first = send();
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the registration must prepare its visa");
            race_gate::disarm(&zode);
            let retry = send();
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(!retry.is_finished(), "the retry joins the first try");
            resume.notify_one();

            let visa = |ops: Vec<zpr::vsapi_types::VisaOp>| match &ops[..] {
                [zpr::vsapi_types::VisaOp::Grant(visa)] => visa.issuer_id,
                other => panic!("not the VSS visa alone: {other:?}"),
            };
            let first = visa(first.await.unwrap().expect("the first try registers"));
            let retry = visa(retry.await.unwrap().expect("the retry gets its outcome"));
            assert_eq!(retry, first, "the same visa");
            assert_eq!(h.asm.journal.position(), position + 1, "one commit");
        })
        .await;
    }

    /// A `registerVss` the node retries with the same `opId` after a lost
    /// reply is answered with the same VSS visa, read from the store, and
    /// lands once. Its outcome record holds the visa's id only. Another
    /// `opId` is another registration.
    #[tokio::test]
    async fn test_a_register_vss_retried_after_a_lost_reply_gets_the_same_visa() {
        use crate::test_harness::new_op_id;
        local(async {
            let net = Net::new()
                .node("relay", "fd5a:5052:b6:6::1")
                .node("zode", "fd5a:5052:b6:6::7")
                .link("relay", "zode")
                .transit("relay");
            let h = Harness::start(&net).await;
            let nodes = h.join_all(&net, &["relay", "zode"]).await;
            let granted = |ops: Vec<zpr::vsapi_types::VisaOp>| -> Vec<u64> {
                ops.into_iter()
                    .map(|op| match op {
                        zpr::vsapi_types::VisaOp::Grant(visa) => visa.issuer_id,
                        other => panic!("not a grant: {other:?}"),
                    })
                    .collect()
            };
            let op_id = new_op_id();
            let first = granted(nodes[1].register_vss_as(op_id).await.unwrap());
            assert_eq!(first.len(), 1, "the VSS visa");
            let position = h.asm.journal.position();

            let retried = granted(nodes[1].register_vss_as(op_id).await.unwrap());
            assert_eq!(retried, first, "the same visa");
            assert_eq!(h.asm.journal.position(), position, "no second commit");
            let recorded = h
                .asm
                .journal
                .outcome_of(&crate::journal::OpId::of_node(&net.n("zode").cn, &op_id))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                recorded.reply,
                Some(Reply::VssRegistered {
                    visa: Some(first[0])
                })
            );

            let other = granted(nodes[1].register_vss_as(new_op_id()).await.unwrap());
            assert_ne!(other, first, "another opId registers again");
            assert_eq!(h.asm.journal.position(), position + 1);
        })
        .await;
    }
}
