//! The two operations that register a node's VSS (`docs/VS_CONTROL_JOURNAL.md`;
//! zl-zipline#357, zl-zipline#359): the node's `registerVss`, naming the
//! socket its VSS listens on, and the resumption a `ping` asks for when the
//! node has no live VSS worker.
//!
//! **registerVss.** The plan checks that the node is still in the session it
//! registers under, and one commit records its VSS address (`node:<z>:vss`).
//! The node's VSS visa is not minted here: it is a policy visa, issued on the
//! visa path after the operation applies and checked against the session it
//! is asked for (`core_visas::issue_vss_visa`).
//!
//! **resumeVss.** A node whose worker exited, or that is not registered (a
//! restarted visa service, a node an install cut off), still pings. Its ping
//! queues this operation without waiting for it. The VSS address is read on
//! the applier, before the plan, so it is the one the last `registerVss`
//! committed. The plan supersedes it if the node's session is not the one the
//! ping checked, or the node has a registration whose worker is live, which a
//! duplicate finds once the first has applied. Its commit holds the outcome
//! and the summary and no store key.
//!
//! Either one's apply registers the node at the operation's own log position
//! and starts the worker that serves that registration, in one locked step
//! ([crate::node_topology::NodeTopologies::register]). The applier is the only
//! writer of registrations, so each is a distinct log position.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tracing::{debug, info, warn};

use super::{About, Committed, OpId, OpKind, Operation, Outcome, Reply, Requester};
use crate::assembly::Assembly;
use crate::config;
use crate::connection_control::actor_session;
use crate::db::NodeRepo;
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;

/// The refusal of a registration from a session that is no longer the
/// node's current one: it re-authenticates (`authRequired`).
pub const STALE_SESSION: &str = "the node's session has ended";

/// Why a resumption changes nothing, for the operation's outcome.
pub const ALREADY_SERVED: &str = "the node has a registration whose VSS worker is live";
pub const NO_VSS: &str = "the node has no registered VSS";

/// A `ping` from `addr`, in its VS-API session `session`, that found the node
/// with no live VSS worker: register its VSS again, at the address its last
/// `registerVss` recorded, and start the worker that serves it.
#[derive(Debug, Clone)]
pub struct ResumeVss {
    /// The node's ZPR address: the source of its VS-API connection.
    pub addr: IpAddr,
    /// The VS-API session the ping came in.
    pub session: Option<String>,
}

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

/// Queue `request` under the identity `id` the node named it by, and wait
/// for its outcome. Carried out once queued, whether or not the caller still
/// waits. The caller must hold none of the locks the applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn register_vss(
    asm: &Arc<Assembly>,
    id: OpId,
    request: RegisterVss,
) -> Result<Committed, ServiceError> {
    let op = Operation::named(
        id,
        OpKind::RegisterVss(request.clone()),
        Requester::Node(request.addr),
    );
    asm.journal.submit(asm, op).await
}

/// Queue `request` for the node's `ping`, under a new identity, and return
/// without waiting: a ping has nothing to reply with. At most one is
/// outstanding per node: a ping while one is does nothing, so a stalled
/// applier does not collect a submission per ping, and a later ping resumes
/// the node if it still needs it. A duplicate that does reach the applier
/// (one queued after the first applied, before the ping saw the worker) is
/// superseded in its plan.
pub fn resume_vss(asm: &Arc<Assembly>, request: ResumeVss) {
    let addr = request.addr;
    if !asm.journal.resuming.lock().unwrap().insert(addr) {
        return;
    }
    let asm = asm.clone();
    tokio::spawn(async move {
        // Ends the node's outstanding resumption however this task ends.
        let _outstanding = Outstanding {
            asm: &asm,
            node: addr,
        };
        if let Err(e) = submit_resume_vss(&asm, request).await {
            warn!(target: JOURNAL, "the resumption of the VSS of node {addr} failed: {e}");
        }
    });
}

/// A node's outstanding resumption ([resume_vss]), ended when dropped.
struct Outstanding<'a> {
    asm: &'a Assembly,
    node: IpAddr,
}

impl Drop for Outstanding<'_> {
    fn drop(&mut self) {
        self.asm.journal.resuming.lock().unwrap().remove(&self.node);
    }
}

/// Queue `request` under a new identity and wait for its outcome
/// ([resume_vss] does not wait). The caller must hold none of the locks the
/// applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub(crate) async fn submit_resume_vss(
    asm: &Arc<Assembly>,
    request: ResumeVss,
) -> Result<Committed, ServiceError> {
    let by = Requester::Node(request.addr);
    asm.journal
        .submit(asm, Operation::new(OpKind::ResumeVss(request), by))
        .await
}

/// Carry out the registration `op` asks for (`request`) on the applier:
/// plan, commit, apply. On the applier, so no join or disconnect of the node
/// comes between its session check and its worker start. It revokes no visa
/// and ends no session, so it sets no mark.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &RegisterVss,
) -> Result<Committed, StoreError> {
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
    check_session(asm, &request.addr, request.session.as_deref())?;
    NodeRepo::vss_op(&request.addr, &request.vss)
        .map(|op| vec![op])
        .map_err(|e| Outcome::Rejected(format!("{e}")))
}

/// [STALE_SESSION] unless the actor at `addr` is a node in VS-API session
/// `session`. Read from memory, which the applier writes: a session that a
/// join or disconnect applied before this operation ended is seen as ended.
fn check_session(asm: &Assembly, addr: &IpAddr, session: Option<&str>) -> Result<(), Outcome> {
    let current = asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(addr)
        .ok()
        .filter(|actor| actor.is_node());
    if current
        .as_ref()
        .is_none_or(|actor| actor_session(actor) != session)
    {
        return Err(Outcome::Superseded(STALE_SESSION.into()));
    }
    Ok(())
}

/// Register the node's VSS at `position`, the registration's log position,
/// and start its VSS worker for that registration, for a registration whose
/// commit has landed ([crate::node_topology::NodeTopologies::register]). The
/// worker the node already has is replaced: a reconnecting node registers
/// its VSS again while the previous session's worker is still around
/// (zipline#123, K2), and the node just restarted its listener, so that
/// worker's connection is dead. The worker starts after a short delay, so
/// the node's VSS visa can reach the node first.
fn apply(asm: &Arc<Assembly>, request: &RegisterVss, position: u64) {
    asm.node_topologies.register(
        asm,
        request.addr,
        position,
        request.vss,
        config::VSS_START_DELAY,
    );
}

/// Carry out the resumption `op` asks for (`request`) on the applier: read
/// the node's registered VSS address, plan, commit, apply. Under the topology
/// operation lock, as a `registerVss` is. It revokes no visa and ends no
/// session, so it sets no mark.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run_resume(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &ResumeVss,
) -> Result<Committed, StoreError> {
    // Read on the applier: every registerVss that committed before this
    // operation was queued, or after, is ordered before it or after it whole.
    let vss = super::reauthorize::registered_vss(asm, request.addr).await;
    let (outcome, vss) = match plan_resume(asm, request, vss) {
        Ok(vss) => (Outcome::Applied, Some(vss)),
        Err(outcome) => (outcome, None),
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;
    let about = About {
        kind: "resumeVss",
        actors: vec![request.addr],
        epoch: Some(crate::link_state::session_epoch(request.session.as_deref())),
        cause: None,
        invalidated: None,
    };
    let committed = asm.journal.commit(op, outcome, about, Vec::new()).await?;
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.addr,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;
    match vss {
        Some(vss) if committed.outcome == Outcome::Applied => {
            // The ping found no live worker: start this one at once.
            asm.node_topologies.register(
                asm,
                request.addr,
                committed.position,
                vss,
                Duration::ZERO,
            );
            info!(target: JOURNAL, "node {} resumed its VSS at {vss} (journal position {})", request.addr, committed.position);
        }
        _ => {
            debug!(target: JOURNAL, "resumeVss of {} at position {}: {:?}", request.addr, committed.position, committed.outcome);
        }
    }
    Ok(committed)
}

/// Decide a resumption from memory and the VSS address `vss` read on the
/// applier: the address to register the node's VSS at, or why it is
/// superseded: the session the ping came in has ended ([STALE_SESSION]), the
/// node has a registration whose worker is live ([ALREADY_SERVED]), or it
/// has no VSS address ([NO_VSS]).
fn plan_resume(
    asm: &Assembly,
    request: &ResumeVss,
    vss: Option<SocketAddr>,
) -> Result<SocketAddr, Outcome> {
    check_session(asm, &request.addr, request.session.as_deref())?;
    if asm.node_topologies.has_live_worker(&request.addr) {
        return Err(Outcome::Superseded(ALREADY_SERVED.into()));
    }
    vss.ok_or_else(|| Outcome::Superseded(NO_VSS.into()))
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
            let refused = register_vss(&h.asm, OpId::mint(), stale).await.unwrap();
            assert_eq!(refused.outcome, Outcome::Superseded(STALE_SESSION.into()));
            assert_ne!(
                stored_vss(&h.asm, zode).await.map(|vss| vss.port()),
                Some(9001)
            );

            let applied = register_vss(&h.asm, OpId::mint(), request(&h.asm, zode, 9002))
                .await
                .unwrap();
            assert_eq!(applied.outcome, Outcome::Applied);
            assert_eq!(
                stored_vss(&h.asm, zode).await.map(|vss| vss.port()),
                Some(9002)
            );
            assert!(
                h.asm.node_topologies.has_live_worker(&zode),
                "the worker runs"
            );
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
                    async move { register_vss(&asm, OpId::mint(), request).await }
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
            let outcome = register_vss(&h.asm, OpId::mint(), request(&h.asm, zode, 9004))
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
                async move { register_vss(&asm, OpId::mint(), request).await }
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

    /// A `registerVss` whose call is cancelled during its preparation (the
    /// node's timeout: its VSS visa prepared, nothing registered) spends
    /// nothing single-use, so the node's retry with the same `opId` runs as a
    /// first try and lands, once.
    #[tokio::test]
    async fn test_a_register_vss_cancelled_in_its_preparation_lands_on_retry() {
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

            let (parked, _resume) = race_gate::arm(zode, race_gate::Point::BeforeGrant);
            let first = tokio::task::spawn_local({
                let nodes = nodes.clone();
                async move { nodes[1].register_vss_as(op_id).await }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the registration must prepare its visa");
            race_gate::disarm(&zode);
            first.abort(); // the node times out: its call is cancelled
            let _ = first.await;

            let granted =
                tokio::time::timeout(Duration::from_secs(10), nodes[1].register_vss_as(op_id))
                    .await
                    .expect("the retry is answered")
                    .expect("the retry registers");
            assert!(
                matches!(&granted[..], [zpr::vsapi_types::VisaOp::Grant(_)]),
                "the VSS visa: {granted:?}"
            );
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
                .outcome_of(&OpId::of_node(&net.n("zode").cn, &op_id))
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

    /// The Zode's resumption, for a ping in its current session.
    fn resumption(asm: &Assembly, zode: IpAddr) -> ResumeVss {
        ResumeVss {
            addr: zode,
            session: request(asm, zode, 0).session,
        }
    }

    /// The summaries of the kept resumptions of `zode`'s VSS in `asm`'s
    /// journal, oldest first.
    fn resumptions(asm: &Assembly, zode: IpAddr) -> Vec<admin_api_types::JournalEntry> {
        let mut entries: Vec<_> = asm
            .journal
            .page(super::super::PAGE_MAX, None)
            .operations
            .into_iter()
            .filter(|entry| entry.kind == "resumeVss" && entry.actors == [zode.to_string()])
            .collect();
        entries.reverse();
        entries
    }

    /// A resumption of a node with no registration (as after a cut-off)
    /// registers it at the operation's own log position, at the VSS address
    /// it last registered, with a live worker, in one commit.
    #[tokio::test]
    async fn test_a_resumption_registers_at_its_own_position() {
        local(async {
            let (h, zode) = joined(20).await;
            h.asm.node_topologies.forget(&zode);
            let position = h.asm.journal.position();

            let committed = submit_resume_vss(&h.asm, resumption(&h.asm, zode))
                .await
                .unwrap();
            assert_eq!(committed.outcome, Outcome::Applied);
            assert_eq!(
                h.asm.node_topologies.registration(&zode),
                Some(committed.position)
            );
            assert!(h.asm.node_topologies.has_live_worker(&zode));
            assert_eq!(
                h.asm.node_topologies.vss(&zode),
                stored_vss(&h.asm, zode).await
            );
            let summary = resumptions(&h.asm, zode).pop().expect("its summary");
            assert_eq!(summary.position, committed.position);
            assert_eq!(committed.position, position + 1, "one commit");
        })
        .await;
    }

    /// A resumption is superseded, changing nothing, if the node has a
    /// registration whose worker is live (a duplicate), if the session the
    /// ping came in has ended, or if the node has no VSS address.
    #[tokio::test]
    async fn test_a_resumption_that_answers_moved_on_state_is_superseded() {
        local(async {
            let (h, zode) = joined(21).await;
            let registered = h.asm.node_topologies.registration(&zode);
            let served = submit_resume_vss(&h.asm, resumption(&h.asm, zode))
                .await
                .unwrap();
            assert_eq!(served.outcome, Outcome::Superseded(ALREADY_SERVED.into()));
            assert_eq!(h.asm.node_topologies.registration(&zode), registered);

            h.asm.node_topologies.forget(&zode);
            let mut stale = resumption(&h.asm, zode);
            stale.session = Some("0".into());
            let ended = submit_resume_vss(&h.asm, stale).await.unwrap();
            assert_eq!(ended.outcome, Outcome::Superseded(STALE_SESSION.into()));
            assert_eq!(h.asm.node_topologies.registration(&zode), None);

            NodeRepo::new(h.asm.state_db.clone())
                .clear_node_vss(&zode)
                .await
                .unwrap();
            let none = submit_resume_vss(&h.asm, resumption(&h.asm, zode))
                .await
                .unwrap();
            assert_eq!(none.outcome, Outcome::Superseded(NO_VSS.into()));
            assert_eq!(h.asm.node_topologies.registration(&zode), None);
        })
        .await;
    }

    /// A crash after a resumption's plan leaves no record of it; one after
    /// its commit leaves its summary. Its effect is memory only, which a
    /// restart rebuilds empty.
    #[tokio::test]
    async fn test_a_crash_leaves_a_resumption_whole_or_absent() {
        local(async {
            for (n, point, whole) in [
                (22, race_gate::Point::AfterPlan, false),
                (23, race_gate::Point::AfterCommit, true),
            ] {
                let (h, zode) = joined(n).await;
                h.asm.node_topologies.forget(&zode);
                let (parked, resume) = race_gate::arm(zode, point);
                let parked_op = tokio::task::spawn_local({
                    let asm = h.asm.clone();
                    let request = resumption(&asm, zode);
                    async move { submit_resume_vss(&asm, request).await }
                });
                tokio::time::timeout(Duration::from_secs(5), parked.notified())
                    .await
                    .expect("the resumption must reach the gate");
                race_gate::disarm(&zode);
                let (restarted, _rx) = new_assembly_on_db(h.db.clone()).await;
                assert_eq!(
                    resumptions(&restarted, zode).len(),
                    usize::from(whole),
                    "{point:?}"
                );
                assert_eq!(restarted.node_topologies.registration(&zode), None);
                resume.notify_one();
                let _ = parked_op.await;
            }
        })
        .await;
    }

    /// A resumption whose commit reply is lost lands once.
    #[tokio::test]
    async fn test_a_resumption_with_a_lost_reply_lands_once() {
        local(async {
            let (h, zode) = joined(24).await;
            h.asm.node_topologies.forget(&zode);
            let position = h.asm.journal.position();
            h.db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
            let committed = submit_resume_vss(&h.asm, resumption(&h.asm, zode))
                .await
                .unwrap();
            assert_eq!(committed.outcome, Outcome::Applied);
            assert_eq!(h.asm.journal.position(), position + 1, "one commit");
            assert_eq!(
                h.asm.node_topologies.registration(&zode),
                Some(committed.position)
            );
        })
        .await;
    }

    /// A ping does not wait for its resumption, and a caller that goes away
    /// once it is queued does not stop it: it lands once.
    #[tokio::test]
    async fn test_a_cancelled_resumption_lands_once() {
        local(async {
            let (h, zode) = joined(25).await;
            h.asm.node_topologies.forget(&zode);
            let (parked, resume) = race_gate::arm(zode, race_gate::Point::AfterPlan);
            let caller = tokio::task::spawn_local({
                let asm = h.asm.clone();
                let request = resumption(&asm, zode);
                async move { submit_resume_vss(&asm, request).await }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the resumption must reach its plan");
            race_gate::disarm(&zode);
            caller.abort();
            resume.notify_one();
            let landed = crate::test_harness::eventually("the resumption lands", || async {
                resumptions(&h.asm, zode).pop()
            })
            .await;
            assert_eq!(landed.outcome, "applied");
            assert_eq!(
                h.asm.node_topologies.registration(&zode),
                Some(landed.position)
            );
            assert_eq!(resumptions(&h.asm, zode).len(), 1);
        })
        .await;
    }

    /// Pings while a node's resumption is outstanding queue nothing more, so
    /// a stalled applier does not collect one detached submission per ping
    /// (Copilot review). Once it has landed, a later ping may resume again.
    #[tokio::test]
    async fn test_pings_coalesce_into_one_outstanding_resumption() {
        local(async {
            let (h, zode) = joined(26).await;
            h.asm.node_topologies.forget(&zode);
            let (parked, resume) = race_gate::arm(zode, race_gate::Point::AfterPlan);
            resume_vss(&h.asm, resumption(&h.asm, zode));
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the first resumption must reach its plan");
            race_gate::disarm(&zode);
            for _ in 0..3 {
                resume_vss(&h.asm, resumption(&h.asm, zode));
            }
            // Give any detached submission time to reach the queue.
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(h.asm.journal.page(1, None).queued, 0, "nothing more queued");
            resume.notify_one();
            crate::test_harness::eventually("the resumption lands", || async {
                resumptions(&h.asm, zode).pop()
            })
            .await;
            assert_eq!(resumptions(&h.asm, zode).len(), 1);

            // The first has landed: a ping of a node that lost its worker
            // again resumes it again.
            h.asm.node_topologies.forget(&zode);
            resume_vss(&h.asm, resumption(&h.asm, zode));
            crate::test_harness::eventually("the second resumption lands", || async {
                (resumptions(&h.asm, zode).len() == 2).then_some(())
            })
            .await;
        })
        .await;
    }
}
