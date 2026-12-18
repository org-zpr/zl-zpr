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
//!
//! The housekeeper's prune ([PruneReauth]) is the other operation it
//! queues: it removes from the store the obligations every connected actor
//! has met and the entries that do not parse, in its commit, so the removal
//! is fenced on the instance lock as every commit is.

use std::net::IpAddr;
use std::sync::Arc;

use tracing::{debug, error};

use super::{About, Committed, OpKind, Operation, Outcome, Requester};
use crate::assembly::Assembly;
use crate::auth_sweep::actor_vinst;
use crate::connection_control::actor_session;
use crate::db::ReauthRepo;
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

/// Remove re-authentication obligations from the store: `satisfied`, the
/// generations every connected actor had reached as the housekeeper read
/// them, and `unparseable`, the fields of entries that do not parse.
#[derive(Debug, Clone)]
pub struct PruneReauth {
    pub satisfied: Vec<u64>,
    pub unparseable: Vec<String>,
}

/// Why a prune removes nothing, for the operation's outcome.
pub const NONE_MET: &str = "no obligation is met by every connected actor";

/// Why a prune whose read of the obligations failed for good is rejected,
/// for the operation's outcome (the error itself goes to the log).
const PRUNE_UNREADABLE: &str = "the obligations cannot be read";

/// Queue `request`, asked for by `by` (the housekeeper), and wait for its
/// outcome. The prune is carried out once queued, whether or not the caller
/// still waits.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn prune_reauth(
    asm: &Arc<Assembly>,
    request: PruneReauth,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let op = Operation::new(OpKind::PruneReauth(request), by);
    Ok(asm.journal.submit(asm, op).await?.outcome)
}

/// Carry out the prune `op` asks for on the applier: commit the removal of
/// every obligation named that every connected actor still meets, as held
/// now ([least_vinst]), and of every unparseable entry named that still does
/// not parse as read now (an install may have replaced it with a valid
/// obligation since the housekeeper read it). It supersedes itself if that
/// leaves nothing to remove, and is rejected if that read fails for good.
/// Nothing is applied in memory: the obligations live in the store only.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run_prune(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &PruneReauth,
) -> Result<Committed, StoreError> {
    let still_unparseable = match request.unparseable.is_empty() {
        true => Ok(Vec::new()),
        false => {
            let repo = ReauthRepo::new(asm.state_db.clone());
            super::until_answered("the re-authentication obligations", || {
                repo.read_obligations()
            })
            .await
            .map(|(_, unparseable)| unparseable)
        }
    };
    let (outcome, fields) = match still_unparseable {
        // A read that fails for good rejects the prune, and only it.
        Err(e) => {
            error!(target: JOURNAL, "a re-authentication prune cannot read the obligations: {e}");
            (Outcome::Rejected(PRUNE_UNREADABLE.into()), Vec::new())
        }
        Ok(still_unparseable) => {
            let least = least_vinst(asm);
            let fields: Vec<String> = request
                .satisfied
                .iter()
                .filter(|vinst| **vinst <= least)
                .map(u64::to_string)
                .chain(
                    request
                        .unparseable
                        .iter()
                        .filter(|field| still_unparseable.contains(field))
                        .cloned(),
                )
                .collect();
            let outcome = match fields.is_empty() {
                true => Outcome::Superseded(NONE_MET.into()),
                false => Outcome::Applied,
            };
            (outcome, fields)
        }
    };
    let about = About {
        kind: "reauthPrune",
        actors: Vec::new(),
        epoch: None,
        // The summary is published: it counts what goes, and names no field,
        // as a field that does not parse is whatever the store held.
        cause: (!fields.is_empty()).then(|| format!("removes {} entries", fields.len())),
        invalidated: None,
    };
    let ops = fields.iter().map(|f| ReauthRepo::removal_op(f)).collect();
    let committed = asm.journal.commit(op, outcome, about, ops).await?;
    debug!(target: JOURNAL, "re-authentication prune of {fields:?} at position {}: {:?}", committed.position, committed.outcome);
    Ok(committed)
}

/// The least generation any connected actor is authenticated under, as held
/// now, but for the visa service's own adapter, which a node cannot
/// re-authenticate (see [crate::auth_sweep]). An actor whose record does not
/// decode counts as generation 0, so it meets no obligation; with no actor
/// every obligation is met (`u64::MAX`). Each actor is read once.
fn least_vinst(asm: &Assembly) -> u64 {
    let reader = asm.actor_mgr.actor_reader();
    let vs = asm.config.get_vs_addr();
    reader
        .list_actors(None)
        .into_iter()
        .filter(|(addr, _)| *addr != vs)
        .map(|(addr, _)| {
            reader
                .get_actor_by_zpr_addr(&addr)
                .map_or(0, |actor| actor_vinst(&actor))
        })
        .min()
        .unwrap_or(u64::MAX)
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

    /// A prune removes an obligation only if every connected actor meets it
    /// as held on the applier, and an unparseable entry always; the summary
    /// names what it removes.
    #[tokio::test]
    async fn test_a_prune_removes_only_what_every_actor_meets() {
        use crate::db::{DbConnection, ReauthObligation};
        let (asm, db, _node, published) = owing_node("fd5a:5052:3000::5c4").await;
        let repo = ReauthRepo::new(db.clone());
        let deadline = std::time::SystemTime::now();
        for vinst in [published - 1, published] {
            repo.add_obligation(&ReauthObligation { vinst, deadline })
                .await
                .unwrap();
        }
        db.hset("reauth:pending", "bad", "entry").await.unwrap();
        let by = || Requester::Service("test");

        let owed = PruneReauth {
            satisfied: vec![published],
            unparseable: Vec::new(),
        };
        let outcome = prune_reauth(&asm, owed, by()).await.unwrap();
        assert_eq!(outcome, Outcome::Superseded(NONE_MET.into()));

        let met = PruneReauth {
            satisfied: vec![published - 1, published],
            unparseable: vec!["bad".into()],
        };
        let outcome = prune_reauth(&asm, met, by()).await.unwrap();
        assert_eq!(outcome, Outcome::Applied);
        let (left, unparseable) = repo.read_obligations().await.unwrap();
        assert_eq!(
            left.iter().map(|ob| ob.vinst).collect::<Vec<_>>(),
            [published]
        );
        assert!(unparseable.is_empty(), "{unparseable:?}");
        let entry = &asm.journal.page(10, None).operations[0];
        assert_eq!(entry.kind, "reauthPrune");
        assert_eq!(entry.cause, Some("removes 2 entries".into()));
    }

    /// An entry the housekeeper read as unparseable, then replaced by a
    /// valid obligation (an install's) before the prune runs, is not removed:
    /// the plan removes only entries that still do not parse.
    #[tokio::test]
    async fn test_a_prune_keeps_an_obligation_that_replaced_an_unparseable_entry() {
        use crate::db::{DbConnection, ReauthObligation};
        let (asm, db, _node, published) = owing_node("fd5a:5052:3000::5c5").await;
        let repo = ReauthRepo::new(db.clone());
        let field = published.to_string();
        db.hset("reauth:pending", &field, "garbage").await.unwrap();
        let (_, unparseable) = repo.read_obligations().await.unwrap();
        assert_eq!(unparseable, std::slice::from_ref(&field));
        let deadline = std::time::SystemTime::now();
        repo.add_obligation(&ReauthObligation {
            vinst: published,
            deadline,
        })
        .await
        .unwrap();

        let stale = PruneReauth {
            satisfied: Vec::new(),
            unparseable,
        };
        let outcome = prune_reauth(&asm, stale, Requester::Service("test"))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Superseded(NONE_MET.into()));
        let (left, _) = repo.read_obligations().await.unwrap();
        assert_eq!(
            left.iter().map(|ob| ob.vinst).collect::<Vec<_>>(),
            [published]
        );
    }

    /// A prune whose read of the obligations fails for good is rejected,
    /// and the applier runs on: an operation queued after it applies.
    #[tokio::test]
    async fn test_a_prune_whose_read_fails_is_rejected() {
        use crate::db::DbConnection;
        let (asm, db, node, published) = owing_node("fd5a:5052:3000::5c7").await;
        db.set("reauth:pending", "not a hash").await.unwrap();
        let prune = PruneReauth {
            satisfied: Vec::new(),
            unparseable: vec!["bad".into()],
        };
        let outcome = prune_reauth(&asm, prune, Requester::Service("test"))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Rejected(PRUNE_UNREADABLE.into()));
        let outcome = ask_reauth(&asm, ask(node, published), Requester::Service("test"))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Applied);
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
