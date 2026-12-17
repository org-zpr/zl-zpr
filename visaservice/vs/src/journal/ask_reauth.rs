//! The housekeeper's re-authentication ask (`docs/VS_CONTROL_JOURNAL.md`,
//! "The housekeeper"; org-zpr/zl-zipline#360): a node is to ask again the
//! actors it serves that still owe a re-authentication after a policy
//! install.
//!
//! The housekeeper reads state and queues this operation, one per node; it
//! never records the request itself. The plan decides from what is held, on
//! the applier, so the ask is serialized with the end of the node's session
//! (which forgets what was pending for it) and with every connect,
//! re-authentication and disconnect of its adapters: a session that ended,
//! or an actor that re-authenticated or left, since the housekeeper's read
//! is not asked. The request is memory only ([crate::node_auth]), so the
//! commit holds the outcome record and the summary and nothing else, and a
//! restart, which loses the pending requests, needs nothing replayed: the
//! housekeeper's first pass asks again.

use std::net::IpAddr;
use std::sync::Arc;

use tracing::debug;

use super::{About, Committed, OpKind, Operation, Outcome, Requester};
use crate::assembly::Assembly;
use crate::auth_sweep::actor_vinst;
use crate::connection_control::actor_session;
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;
use crate::node_auth::AuthRequest;

/// Ask `node`, in VS-API session `session` as the housekeeper read it, to
/// re-authenticate itself and the adapters docked at it that are still
/// authenticated under a policy generation below `vinst`.
#[derive(Debug, Clone)]
pub struct AskReauth {
    pub node: IpAddr,
    pub session: Option<String>,
    pub vinst: u64,
}

/// Why an ask records nothing, for the operation's outcome.
pub const NODE_GONE: &str = "the node is gone";
pub const SESSION_ENDED: &str = "the node's session has ended";
pub const NOT_PUBLISHED: &str = "the generation owed is not published";
pub const NONE_OWES: &str = "no actor at the node owes a re-authentication that is not pending";

/// Queue `request`, asked for by `by` (the housekeeper), and wait for its
/// outcome. The ask is carried out once queued, whether or not the caller
/// still waits. The caller must hold none of the locks the applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn ask_reauth(
    asm: &Arc<Assembly>,
    request: AskReauth,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let op = Operation::new(OpKind::AskReauth(request), by);
    Ok(asm.journal.submit(asm, op).await?.outcome)
}

/// Carry out the ask `op` asks for on the applier: plan, commit, apply.
///
/// The plan supersedes it if the node is gone or in another session than the
/// one named, if the generation owed is above the published policy's, or if
/// no actor at the node owes it without a request already pending. Apply
/// records the request for the actors the plan found, which the node's VSS
/// worker sends until the node acks it, and nudges the worker.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &AskReauth,
) -> Result<Committed, StoreError> {
    let (outcome, actors) = match plan(asm, request) {
        Ok(actors) => (Outcome::Applied, actors),
        Err(outcome) => (outcome, Vec::new()),
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.node,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;
    let about = About {
        kind: "reauthAsk",
        actors: vec![request.node],
        epoch: Some(crate::link_state::session_epoch(request.session.as_deref())),
        cause: Some(format!("owes vinst {}", request.vinst)),
        invalidated: None,
    };
    let committed = asm.journal.commit(op, outcome, about, Vec::new()).await?;
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &request.node,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;
    if committed.outcome == Outcome::Applied
        && asm
            .auth_requests
            .add_missing(AuthRequest::Reauthenticate, request.node, &actors)
        && let Some(handle) = asm.node_topologies.worker(&request.node)
    {
        handle.nudge();
    }
    debug!(target: JOURNAL, "re-authentication ask of node {} for vinst {} at position {}: {:?}, {} actor(s)", request.node, request.vinst, committed.position, committed.outcome, actors.len());
    Ok(committed)
}

/// Decide the ask from memory, with no I/O: the actors to ask, in address
/// order (the node and the adapters docked at it, still below the generation
/// owed and with no request pending, without the visa service's own adapter,
/// which a node cannot re-authenticate), or why it records nothing.
fn plan(asm: &Assembly, request: &AskReauth) -> Result<Vec<IpAddr>, Outcome> {
    let reader = asm.actor_mgr.actor_reader();
    let node = match reader.get_actor_by_zpr_addr(&request.node) {
        Ok(node) if node.is_node() => node,
        Ok(_) | Err(StoreError::NotFound(_)) => return Err(Outcome::Superseded(NODE_GONE.into())),
        Err(e) => return Err(Outcome::Rejected(format!("{e}"))),
    };
    if actor_session(&node) != request.session.as_deref() {
        return Err(Outcome::Superseded(SESSION_ENDED.into()));
    }
    if request.vinst > asm.policy_mgr.get_current_snapshot().vinst() {
        return Err(Outcome::Superseded(NOT_PUBLISHED.into()));
    }
    let pending = asm
        .auth_requests
        .pending(AuthRequest::Reauthenticate, &request.node);
    let vs = asm.config.get_vs_addr();
    let mut actors: Vec<IpAddr> = std::iter::once(request.node)
        .chain(asm.actor_mgr.adapters_docked_at(&request.node))
        .filter(|addr| *addr != vs)
        .filter(|addr| !pending.iter().any(|(actor, _)| actor == addr))
        .filter(|addr| {
            reader
                .get_actor_by_zpr_addr(addr)
                .is_ok_and(|actor| actor_vinst(&actor) < request.vinst)
        })
        .collect();
    actors.sort_unstable();
    actors.dedup();
    if actors.is_empty() {
        return Err(Outcome::Superseded(NONE_OWES.into()));
    }
    Ok(actors)
}

#[cfg(test)]
mod tests {
    //! The re-authentication ask on the applier: what its plan supersedes,
    //! one landing for a retried identity, once for a lost reply, carried out
    //! for a cancelled caller, and summarized. The races with the
    //! housekeeper's read are in [crate::auth_sweep]'s tests.
    use super::*;
    use crate::assembly::tests::new_assembly_with_event_rx_and_db;
    use crate::db::{FakeDb, FaultMode};
    use crate::test_helpers::make_node_actor_defexp;
    use crate::visareq_worker::race_gate;
    use libeval::attribute::{Attribute, key};
    use std::time::Duration;

    /// A visa service on a fresh store holding the node at `addr` in session
    /// "5", one generation behind the published policy. Returns the service,
    /// its store, the node and the generation it owes.
    async fn owing_node(addr: &str) -> (Arc<Assembly>, Arc<FakeDb>, IpAddr, u64) {
        let (asm, event_rx, db) = new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let published = asm.policy_mgr.get_current_snapshot().vinst();
        let mut node = make_node_actor_defexp(addr, "ask-node", "[fd5a:5052:3000::1fe]:1234");
        node.add_attribute(Attribute::builder(key::VINST).value((published - 1).to_string()))
            .unwrap();
        node.add_attribute(Attribute::builder(key::SESSION).value("5"))
            .unwrap();
        asm.actor_mgr
            .add_node(&node, false, &Default::default())
            .await
            .unwrap();
        (Arc::new(asm), db, addr.parse().unwrap(), published)
    }

    /// The ask for `node` in session "5" for generation `vinst`.
    fn ask(node: IpAddr, vinst: u64) -> AskReauth {
        AskReauth {
            node,
            session: Some("5".into()),
            vinst,
        }
    }

    /// What `node` is to be asked to re-authenticate.
    fn asked(asm: &Assembly, node: &IpAddr) -> Vec<IpAddr> {
        asm.auth_requests
            .pending(AuthRequest::Reauthenticate, node)
            .iter()
            .map(|(actor, _)| *actor)
            .collect()
    }

    /// The plan records nothing for another session, an unpublished
    /// generation, or an actor already pending; otherwise the node is asked.
    #[tokio::test]
    async fn test_an_ask_records_only_what_the_held_state_still_owes() {
        let (asm, _db, node, published) = owing_node("fd5a:5052:3000::5c1").await;
        let by = || Requester::Service("test");
        let other_session = AskReauth {
            session: Some("4".into()),
            ..ask(node, published)
        };
        let cases = [
            (other_session, SESSION_ENDED),
            (ask(node, published + 1), NOT_PUBLISHED),
        ];
        for (request, why) in cases {
            let outcome = ask_reauth(&asm, request, by()).await.unwrap();
            assert_eq!(outcome, Outcome::Superseded(why.into()));
            assert!(asked(&asm, &node).is_empty(), "{why}: recorded");
        }
        let outcome = ask_reauth(&asm, ask(node, published), by()).await.unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert_eq!(asked(&asm, &node), [node]);
        let outcome = ask_reauth(&asm, ask(node, published), by()).await.unwrap();
        assert_eq!(outcome, Outcome::Superseded(NONE_OWES.into()));
    }

    /// An ask retried with the same identity lands once, and the retry gets
    /// the first outcome; the summary names the node, its session and the
    /// generation owed.
    #[tokio::test]
    async fn test_an_ask_retried_with_the_same_identity_lands_once() {
        let (asm, _db, node, published) = owing_node("fd5a:5052:3000::5c2").await;
        let op = Operation::new(
            OpKind::AskReauth(ask(node, published)),
            Requester::Service("housekeeper"),
        );
        let first = asm.journal.submit(&asm, op.clone()).await.unwrap();
        let position = asm.journal.position();
        let again = asm.journal.submit(&asm, op).await.unwrap();
        assert_eq!(first.outcome, Outcome::Applied);
        assert_eq!(again, first, "the retry gets the first outcome");
        assert_eq!(asm.journal.position(), position, "no second commit");

        let page = asm.journal.page(10, None);
        let entry = &page.operations[0];
        assert_eq!(entry.kind, "reauthAsk");
        assert_eq!(entry.actors, vec![node.to_string()]);
        assert_eq!(entry.epoch, Some(5));
        assert_eq!(entry.cause, Some(format!("owes vinst {published}")));
        assert_eq!(entry.requested_by, "service housekeeper");
    }

    /// An ask whose commit reply is lost is recorded once.
    #[tokio::test]
    async fn test_an_ask_with_a_lost_reply_lands_once() {
        let (asm, db, node, published) = owing_node("fd5a:5052:3000::5c3").await;
        let position = asm.journal.position();
        db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
        let outcome = ask_reauth(&asm, ask(node, published), Requester::Service("test"))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert_eq!(asm.journal.position(), position + 1, "one commit");
        assert_eq!(asked(&asm, &node), [node]);
    }

    /// A caller that goes away once its ask is queued does not stop it: it
    /// lands, once.
    #[tokio::test]
    async fn test_a_cancelled_ask_still_lands_once() {
        let (asm, _db, node, published) = owing_node("fd5a:5052:3000::5c4").await;
        let position = asm.journal.position();
        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterPlan);
        let caller = tokio::spawn({
            let asm = asm.clone();
            async move { ask_reauth(&asm, ask(node, published), Requester::Service("test")).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the ask must reach its plan");
        race_gate::disarm(&node);
        caller.abort();
        resume.notify_one();
        crate::test_harness::eventually("the ask lands", || async {
            (asked(&asm, &node) == [node]).then_some(())
        })
        .await;
        assert_eq!(asm.journal.position(), position + 1, "one commit");
    }
}
