//! The control journal: one queue and one applier for the visa service's
//! control operations (`docs/VS_CONTROL_JOURNAL.md`).
//!
//! A control operation ([Operation]) is queued by [Journal::submit] and
//! applied by the applier, a single task that the [Assembly] owns, one
//! operation at a time in queue order. A caller that goes away after its
//! operation is queued does not stop it. The applier carries out each
//! operation in three steps:
//!
//! 1. **Plan.** A function of the operation and the in-memory state, with no
//!    I/O and no await, decides the whole effect: the store keys that change
//!    and what memory becomes. A plan can reject the operation, or find it
//!    superseded (it names a session that has ended); then it has no effect.
//! 2. **Commit.** The plan's keys, the new log position, the operation's
//!    outcome record (keyed by its identity) and its summary are written in
//!    one MULTI/EXEC ([Journal::commit]). A commit that fails or whose reply
//!    is lost is resolved by reading the outcome record back: present means it
//!    landed, absent means it is committed again. While the store does not
//!    answer, the applier waits.
//! 3. **Apply.** Only once the commit has landed, memory is updated,
//!    synchronously.
//!
//! Each kind of operation has its own module that plans, commits and applies
//! it ([disconnect]).
//!
//! # The interim rule
//!
//! Until every control path runs on the applier, the paths that do not yet
//! keep their locks, and the applier takes the old locks they still need
//! around an operation's plan, commit and apply, in the existing order. A
//! caller must therefore never wait for the applier while it holds one of
//! them: the applier may be waiting for that lock on an earlier operation.
//!
//! # Identities
//!
//! Every operation carries an identity ([OpId]). A caller that retries with
//! the same identity gets the first attempt's outcome: [Journal::submit] finds
//! its outcome record in the store, or the applier finds it among the
//! operations it applied recently, and nothing is applied twice.

pub(crate) mod disconnect;
pub mod mark;

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use admin_api_types::{JournalEntry, JournalInvalidated, JournalPage};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tracing::{error, warn};

use crate::assembly::Assembly;
use crate::db::{DbConnection, DbOp, JournalRepo};
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;
use mark::InvalidationMark;

pub use disconnect::{Disconnect, disconnect, disconnect_actor, disconnect_session};

/// How many operations may wait in the queue. A caller that finds it full
/// waits to enqueue. At the applier's measured rate this is about a second of
/// work.
pub const QUEUE_BOUND: usize = 1024;

/// How many applied identities the applier remembers, so that a retry queued
/// while its first attempt was still waiting is recognised without a store
/// read. It covers a full queue twice over.
const RECENT_KEPT: usize = 2 * QUEUE_BOUND;

/// The default `limit` of [Journal::page].
pub const PAGE_DEFAULT: usize = 50;

/// The largest `limit` of [Journal::page]: every kept summary.
pub const PAGE_MAX: usize = crate::db::JOURNAL_SUMMARIES_KEPT as usize;

/// The longest the applier waits between two attempts to reach the store.
const STORE_RETRY_MAX: Duration = Duration::from_secs(2);

/// The identity of an operation: its outcome record's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpId(uuid::Uuid);

impl OpId {
    /// A new identity, for an operation the visa service asks for itself.
    pub fn mint() -> Self {
        OpId(uuid::Uuid::new_v4())
    }
}

impl std::fmt::Display for OpId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Who asked for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requester {
    /// A node, over the VS-API.
    Node(IpAddr),
    /// The visa service's own work, named by what asked (a sweep, a check).
    Service(&'static str),
}

impl std::fmt::Display for Requester {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Requester::Node(addr) => write!(f, "node {addr}"),
            Requester::Service(name) => write!(f, "service {name}"),
        }
    }
}

/// What an operation asks for.
#[derive(Debug, Clone)]
pub enum OpKind {
    /// End an actor's session and remove it ([disconnect]).
    Disconnect(Disconnect),
}

/// A control operation: what it asks for, who asked, and its identity.
#[derive(Debug, Clone)]
pub struct Operation {
    pub id: OpId,
    pub by: Requester,
    pub kind: OpKind,
}

impl Operation {
    /// A new operation of `kind` asked for by `by`, with a new identity.
    pub fn new(kind: OpKind, by: Requester) -> Self {
        Operation {
            id: OpId::mint(),
            by,
            kind,
        }
    }
}

/// How an operation ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Its effect is committed and applied.
    Applied,
    /// The state refused it, for the reason given. It had no effect.
    Rejected(String),
    /// It answered state that has since moved on, for the reason given. It
    /// had no effect.
    Superseded(String),
}

/// An operation's outcome record: its log position and how it ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Committed {
    pub position: u64,
    pub outcome: Outcome,
}

/// The fields of an operation's summary that its kind decides
/// ([JournalEntry]); [Journal::commit] adds the rest.
pub(crate) struct About {
    pub kind: &'static str,
    pub actors: Vec<IpAddr>,
    pub epoch: Option<u64>,
    pub cause: Option<String>,
    /// The actors whose visas it revoked, and how many it revoked.
    pub invalidated: Option<(Vec<IpAddr>, u64)>,
}

/// An operation waiting in the queue, with where its caller waits for the
/// outcome.
struct Queued {
    op: Operation,
    reply: oneshot::Sender<Committed>,
    /// Whether [Journal::submit] could not look for an earlier outcome: the
    /// applier then looks before it plans.
    unchecked: bool,
}

/// What readers see of the journal: the last committed position and the kept
/// summaries, oldest first.
struct View {
    position: u64,
    summaries: VecDeque<JournalEntry>,
}

/// The queue, the applier's handle on the store and what it has committed.
/// One per visa service, in the [Assembly] as `journal`.
pub struct Journal {
    /// The in-progress mark the applier sets for operations that can
    /// invalidate visas, and the visa path checks ([mark]).
    pub mark: Arc<InvalidationMark>,
    db: Arc<dyn DbConnection>,
    repo: JournalRepo,
    tx: mpsc::Sender<Queued>,
    /// The queue's receiving end, until the applier takes it ([Self::start]).
    rx: Mutex<Option<mpsc::Receiver<Queued>>>,
    /// The applier's task, once started, until [Self::stop].
    applier: Mutex<Option<tokio::task::JoinHandle<()>>>,
    view: RwLock<View>,
    /// The position of the last operation the applier has applied to memory:
    /// a commit lands before its apply, so this trails [Self::position] while
    /// an operation is between the two.
    applied: std::sync::atomic::AtomicU64,
}

impl Journal {
    /// The journal over `db`, starting from what the store holds: the last
    /// position and the kept summaries. `mark` is the in-progress mark, which
    /// the revocation ledger's passes set too.
    ///
    /// ## Errors
    /// A store error, or a journal key that does not decode.
    pub async fn load(
        db: Arc<dyn DbConnection>,
        mark: Arc<InvalidationMark>,
    ) -> Result<Self, StoreError> {
        let repo = JournalRepo::new(db.clone());
        let (position, summaries) = repo.load().await?;
        let (tx, rx) = mpsc::channel(QUEUE_BOUND);
        Ok(Journal {
            mark,
            db,
            repo,
            tx,
            rx: Mutex::new(Some(rx)),
            applier: Mutex::new(None),
            applied: position.into(),
            view: RwLock::new(View {
                position,
                summaries: summaries.into(),
            }),
        })
    }

    /// Queue `op` and wait for its outcome. If an operation with the same
    /// identity already committed, its outcome is returned and `op` is not
    /// queued.
    ///
    /// Once `op` is queued, the applier carries it out whether or not the
    /// caller is still waiting. A caller cancelled before that has not had it
    /// accepted. The caller must hold none of the locks the applier takes (see
    /// "The interim rule" above).
    ///
    /// ## Errors
    /// An internal error if the applier has stopped (the visa service is
    /// shutting down).
    pub async fn submit(
        &self,
        asm: &Arc<Assembly>,
        op: Operation,
    ) -> Result<Committed, ServiceError> {
        let unchecked = match self.repo.outcome(&op.id).await {
            // Applied already: answer from the record. One that has committed
            // but is not yet applied is queued behind itself, and the applier
            // answers it once memory has followed ([Recent]).
            Ok(Some(committed)) if committed.position <= self.applied() => return Ok(committed),
            Ok(_) => false,
            // The store is down: queue it anyway, so it waits with the applier
            // rather than fails. The applier looks for the outcome before it
            // plans the operation, waiting for the store.
            Err(e) => {
                warn!(target: JOURNAL, "cannot read the outcome record of operation {}: {e}; queueing it", op.id);
                true
            }
        };
        self.start(asm);
        let (reply, outcome) = oneshot::channel();
        let stopped = || ServiceError::Internal("the journal's applier has stopped".into());
        self.tx
            .send(Queued {
                op,
                reply,
                unchecked,
            })
            .await
            .map_err(|_| stopped())?;
        outcome.await.map_err(|_| stopped())
    }

    /// Start the applier for `asm`, unless it is running. The first
    /// [Self::submit] starts it, so every assembly gets one as soon as it has
    /// work. The task holds the assembly only weakly, and ends when the
    /// assembly, and with it the queue's sending end, is dropped.
    fn start(&self, asm: &Arc<Assembly>) {
        let taken = self.rx.lock().expect("journal queue lock poisoned").take();
        if let Some(rx) = taken {
            let task = tokio::spawn(run_applier(Arc::downgrade(asm), rx));
            *self.applier.lock().expect("journal applier lock poisoned") = Some(task);
        }
    }

    /// Stop the applier for good, and return once it can no longer write: the
    /// visa service calls this before it releases its instance lock, so a
    /// replacement instance never races it. An operation the applier was
    /// carrying out is abandoned where it stood (a commit already sent lands
    /// before anything the service sends after it), and later submissions
    /// fail.
    pub async fn stop(&self) {
        // Taking the receiver too means a later submit cannot start another.
        self.rx.lock().expect("journal queue lock poisoned").take();
        let task = self
            .applier
            .lock()
            .expect("journal applier lock poisoned")
            .take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }

    /// The position of the last operation applied to memory.
    fn applied(&self) -> u64 {
        self.applied.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The last committed log position.
    pub fn position(&self) -> u64 {
        self.view
            .read()
            .expect("journal view lock poisoned")
            .position
    }

    /// Up to `limit` summaries (at most [PAGE_MAX]), newest first, of the
    /// operations before position `before` (all kept ones if `None`), with the
    /// current position and the number of operations queued.
    pub fn page(&self, limit: usize, before: Option<u64>) -> JournalPage {
        let view = self.view.read().expect("journal view lock poisoned");
        let operations = view
            .summaries
            .iter()
            .rev()
            .filter(|entry| before.is_none_or(|before| entry.position < before))
            .take(limit.min(PAGE_MAX))
            .cloned()
            .collect();
        JournalPage {
            position: view.position,
            queued: (self.tx.max_capacity() - self.tx.capacity()) as u64,
            operations,
        }
    }

    /// Commit operation `op` at the next log position: its plan's `ops`, the
    /// position, its outcome record and its summary, in one transaction. Only
    /// the applier calls this, between an operation's plan and its apply.
    ///
    /// It returns only once the commit has landed. A commit that fails, or
    /// whose reply is lost, is resolved by reading the outcome record back:
    /// present means it landed, absent means the same ops are committed again
    /// (memory has not changed, as nothing else applies meanwhile). While the
    /// store does not answer it keeps trying, with a growing pause, and every
    /// operation behind it waits.
    pub(crate) async fn commit(
        &self,
        op: &Operation,
        outcome: Outcome,
        about: About,
        mut ops: Vec<DbOp>,
    ) -> Committed {
        let committed = Committed {
            position: self.position() + 1,
            outcome,
        };
        let summary = summary_of(op, &committed, about);
        // Our own types always serialize.
        ops.extend(
            crate::db::journal_commit_ops(&op.id, &committed, &summary)
                .expect("journal records serialize"),
        );
        let mut pause = Duration::from_millis(50);
        loop {
            match self.db.atomic_pipeline(&ops).await {
                Ok(()) => break,
                Err(e) => {
                    warn!(target: JOURNAL, "commit of operation {} at position {} failed or its reply was lost: {e}; reading its outcome record", op.id, committed.position);
                }
            }
            if self.landed(op, &committed, &mut pause).await {
                break;
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(STORE_RETRY_MAX);
        }
        self.publish(summary);
        committed
    }

    /// Whether the commit of `op` as `committed` landed, read from its outcome
    /// record. Waits, with a growing `pause`, until the store answers.
    async fn landed(&self, op: &Operation, committed: &Committed, pause: &mut Duration) -> bool {
        self.read_outcome(&op.id, pause).await.as_ref() == Some(committed)
    }

    /// The outcome record of operation `id`, if any. Waits, with a growing
    /// `pause`, until the store answers.
    async fn read_outcome(&self, id: &OpId, pause: &mut Duration) -> Option<Committed> {
        loop {
            match self.repo.outcome(id).await {
                Ok(found) => return found,
                Err(e) => {
                    error!(target: JOURNAL, "cannot read the outcome record of operation {id}: {e}; waiting for the store");
                    tokio::time::sleep(*pause).await;
                    *pause = (*pause * 2).min(STORE_RETRY_MAX);
                }
            }
        }
    }

    /// Make a committed operation's summary visible: move the position on
    /// and keep the summary, dropping the oldest beyond what the store keeps.
    fn publish(&self, summary: JournalEntry) {
        let mut view = self.view.write().expect("journal view lock poisoned");
        view.position = summary.position;
        view.summaries.push_back(summary);
        while view.summaries.len() > PAGE_MAX {
            view.summaries.pop_front();
        }
    }
}

/// The summary of `op`, committed as `committed`: the fields `about` gives
/// for its kind, plus its position, time, identity, requester and outcome.
fn summary_of(op: &Operation, committed: &Committed, about: About) -> JournalEntry {
    let addrs = |addrs: Vec<IpAddr>| addrs.iter().map(IpAddr::to_string).collect();
    let (outcome, reason) = match &committed.outcome {
        Outcome::Applied => ("applied", None),
        Outcome::Rejected(why) => ("rejected", Some(why.clone())),
        Outcome::Superseded(why) => ("superseded", Some(why.clone())),
    };
    JournalEntry {
        position: committed.position,
        time: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        kind: about.kind.to_string(),
        id: op.id.to_string(),
        requested_by: op.by.to_string(),
        actors: addrs(about.actors),
        epoch: about.epoch,
        cause: about.cause,
        outcome: outcome.to_string(),
        reason,
        invalidated: about.invalidated.map(|(actors, visas)| JournalInvalidated {
            scope: "actors".to_string(),
            actors: addrs(actors),
            visas,
        }),
    }
}

/// The identities the applier applied recently, with their outcomes.
#[derive(Default)]
struct Recent {
    by_id: HashMap<OpId, Committed>,
    order: VecDeque<OpId>,
}

impl Recent {
    /// Remember that `id` committed as `committed`, forgetting the oldest
    /// beyond [RECENT_KEPT].
    fn remember(&mut self, id: OpId, committed: Committed) {
        self.by_id.insert(id, committed);
        self.order.push_back(id);
        if self.order.len() > RECENT_KEPT
            && let Some(old) = self.order.pop_front()
        {
            self.by_id.remove(&old);
        }
    }
}

/// The applier: take each queued operation in order, carry it out, and send
/// its outcome to whoever still waits. An operation whose identity it applied
/// recently, or whose outcome record the store holds when [Journal::submit]
/// could not look, is answered with that outcome instead. Ends when the assembly is
/// dropped.
async fn run_applier(asm: Weak<Assembly>, mut rx: mpsc::Receiver<Queued>) {
    let mut recent = Recent::default();
    while let Some(Queued {
        op,
        reply,
        unchecked,
    }) = rx.recv().await
    {
        let Some(asm) = asm.upgrade() else {
            return;
        };
        let earlier = match recent.by_id.get(&op.id) {
            Some(committed) => Some(committed.clone()),
            None if unchecked => {
                let mut pause = Duration::from_millis(50);
                asm.journal.read_outcome(&op.id, &mut pause).await
            }
            None => None,
        };
        let committed = match earlier {
            Some(committed) => committed,
            None => {
                let committed = apply(&asm, &op).await;
                asm.journal
                    .applied
                    .store(committed.position, std::sync::atomic::Ordering::SeqCst);
                recent.remember(op.id, committed.clone());
                committed
            }
        };
        // A caller that went away no longer listens; the operation stands.
        let _ = reply.send(committed);
    }
}

/// Plan, commit and apply `op` with the module of its kind.
async fn apply(asm: &Arc<Assembly>, op: &Operation) -> Committed {
    match &op.kind {
        OpKind::Disconnect(request) => disconnect::run(asm, op, request).await,
    }
}

#[cfg(test)]
mod tests {
    //! The applier's harness (zl-zipline#356): an operation is whole or absent
    //! across a crash at each step, a lost commit reply, an unreachable store,
    //! a retry and a stale session.
    use super::*;
    use crate::assembly::tests::{new_assembly_on_db, new_assembly_with_event_rx_and_db};
    use crate::db::{FakeDb, FaultMode};
    use crate::test_helpers::{create_sweep_visa, make_node_actor_defexp};
    use crate::visareq_worker::race_gate;
    use zpr::vsapi::v1::DisconnectReason;

    /// What a visa service holds of a fixture node: whether its actor, its node
    /// record and its visa exist, and the journal's position.
    #[derive(Debug, PartialEq, Eq)]
    struct Held {
        actor: bool,
        node: bool,
        visa: bool,
        position: u64,
    }

    /// The state before the disconnect of [node_with_visa]'s node.
    const BEFORE: Held = Held {
        actor: true,
        node: true,
        visa: true,
        position: 0,
    };

    /// The state after it: everything gone, at position 1.
    const AFTER: Held = Held {
        actor: false,
        node: false,
        visa: false,
        position: 1,
    };

    /// A node at `addr` (unique per test: race gates are keyed by address),
    /// holding the only copy of a visa. Returns the assembly, its store, the
    /// node's address and the visa.
    async fn node_with_visa(addr: &str) -> (Arc<Assembly>, Arc<FakeDb>, IpAddr, u64) {
        let (asm, event_rx, db) = new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);
        let node: IpAddr = addr.parse().unwrap();
        asm.actor_mgr
            .add_node(
                &make_node_actor_defexp(addr, "node-356", "[fd5a:5052::1356]:1234"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        asm.topo_mgr.add_node(node).unwrap();
        let id = create_sweep_visa(&asm, &node, 0).await;
        (asm, db, node, id)
    }

    /// What `asm` holds of `node` and visa `id`.
    async fn held(asm: &Assembly, node: IpAddr, id: u64) -> Held {
        Held {
            actor: asm
                .actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_some(),
            node: asm
                .actor_mgr
                .list_node_addrs()
                .await
                .unwrap()
                .contains(&node),
            visa: asm.visa_mgr.get_visa_by_id(id).await.unwrap().is_some(),
            position: asm.journal.position(),
        }
    }

    /// What a visa service restarted on `db` holds of `node` and visa `id`.
    async fn held_after_restart(db: Arc<FakeDb>, node: IpAddr, id: u64) -> Held {
        let (restarted, _event_rx) = new_assembly_on_db(db).await;
        held(&restarted, node, id).await
    }

    /// Queue the disconnect of `node` on a task of its own.
    fn spawn_disconnect(
        asm: &Arc<Assembly>,
        node: IpAddr,
    ) -> tokio::task::JoinHandle<Result<Outcome, ServiceError>> {
        let asm = asm.clone();
        tokio::spawn(async move {
            disconnect(
                &asm,
                node,
                DisconnectReason::Admin,
                Requester::Service("test"),
            )
            .await
        })
    }

    /// Park the disconnect of the fixture node at `point` and "crash" there:
    /// restart on the same store. Returns what the restarted service holds.
    async fn crash_at(addr: &str, point: race_gate::Point) -> Held {
        let (asm, db, node, id) = node_with_visa(addr).await;
        let (parked, _resume) = race_gate::arm(node, point);
        let _parked_disconnect = spawn_disconnect(&asm, node);
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the disconnect must reach the gate");
        race_gate::disarm(&node);
        held_after_restart(db, node, id).await
    }

    /// A crash after the plan leaves nothing of the disconnect.
    #[tokio::test]
    async fn test_a_crash_after_the_plan_leaves_nothing() {
        assert_eq!(
            crash_at("fd5a:5052::3561", race_gate::Point::AfterPlan).await,
            BEFORE
        );
    }

    /// A crash after the commit, before memory is updated, leaves the whole
    /// disconnect: the restart loads it from the store.
    #[tokio::test]
    async fn test_a_crash_after_the_commit_leaves_the_whole_disconnect() {
        assert_eq!(
            crash_at("fd5a:5052::3562", race_gate::Point::AfterCommit).await,
            AFTER
        );
    }

    /// A crash after the apply leaves the whole disconnect.
    #[tokio::test]
    async fn test_a_crash_after_the_apply_leaves_the_whole_disconnect() {
        assert_eq!(
            crash_at("fd5a:5052::3563", race_gate::Point::AfterApply).await,
            AFTER
        );
    }

    /// A commit whose reply is lost is found landed by its outcome record: it
    /// is applied once, at one position, and memory matches the store.
    #[tokio::test]
    async fn test_a_lost_commit_reply_is_applied_once() {
        let (asm, db, node, id) = node_with_visa("fd5a:5052::3564").await;
        db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
        let outcome = spawn_disconnect(&asm, node).await.unwrap().unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert_eq!(held(&asm, node, id).await, AFTER);
        drop(asm);
        assert_eq!(held_after_restart(db, node, id).await, AFTER);
    }

    /// While the store refuses the commit the applier waits, changing nothing,
    /// and commits once the store is back.
    #[tokio::test]
    async fn test_an_unreachable_store_holds_the_disconnect_until_it_is_back() {
        let (asm, db, node, id) = node_with_visa("fd5a:5052::3565").await;
        db.set_key_fault("journal:", FaultMode::Reject);
        let disconnect = spawn_disconnect(&asm, node);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!disconnect.is_finished(), "the applier waits for the store");
        assert_eq!(held(&asm, node, id).await, BEFORE);

        db.set_key_fault("journal:", FaultMode::None);
        let outcome = tokio::time::timeout(Duration::from_secs(10), disconnect)
            .await
            .expect("the disconnect commits once the store is back")
            .unwrap()
            .unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert_eq!(held(&asm, node, id).await, AFTER);
    }

    /// A retry with the same identity gets the first attempt's outcome, both
    /// while the first is still queued (the applier remembers it) and after it
    /// committed (its outcome record), and nothing is applied twice.
    #[tokio::test]
    async fn test_a_retry_with_the_same_identity_gets_the_first_outcome() {
        let (asm, _db, node, id) = node_with_visa("fd5a:5052::3566").await;
        let op = Operation::new(
            OpKind::Disconnect(Disconnect::of(node, None, DisconnectReason::Admin)),
            Requester::Service("test"),
        );
        let submit = |op: Operation| {
            let asm = asm.clone();
            tokio::spawn(async move { asm.journal.submit(&asm, op).await })
        };

        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterPlan);
        let first = submit(op.clone());
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the first attempt must reach its plan");
        race_gate::disarm(&node);
        let queued_retry = submit(op.clone());
        tokio::time::sleep(Duration::from_millis(50)).await;
        resume.notify_one();

        let first = first.await.unwrap().unwrap();
        assert_eq!(
            first,
            Committed {
                position: 1,
                outcome: Outcome::Applied
            }
        );
        assert_eq!(queued_retry.await.unwrap().unwrap(), first);
        assert_eq!(submit(op).await.unwrap().unwrap(), first);
        assert_eq!(held(&asm, node, id).await, AFTER);
    }

    /// A disconnect naming a session that has ended is superseded: it changes
    /// nothing but its own record, and its summary says why.
    #[tokio::test]
    async fn test_a_disconnect_of_an_ended_session_is_superseded() {
        let (asm, _db, node, id) = node_with_visa("fd5a:5052::3567").await;
        let request = Disconnect::of(node, Some("1-ended".into()), DisconnectReason::Admin);
        let outcome = disconnect_session(&asm, request, Requester::Service("test"))
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert_eq!(
            held(&asm, node, id).await,
            Held {
                position: 1,
                ..BEFORE
            }
        );
        let page = asm.journal.page(PAGE_DEFAULT, None);
        assert_eq!(page.operations[0].outcome, "superseded");
        assert_eq!(
            page.operations[0].reason.as_deref(),
            Some("its session has ended")
        );
    }

    /// A disconnect a policy pass decided under one policy is superseded once
    /// another is installed: the node may be valid under it (local Codex
    /// review, P1).
    #[tokio::test]
    async fn test_a_policy_disconnect_from_an_older_policy_is_superseded() {
        use crate::assembly::tests::make_policy;
        let (asm, _db, node, id) = node_with_visa("fd5a:5052::3568").await;
        let judged_under = asm.policy_mgr.get_current_snapshot().vinst();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy(
                "2024-01-02T00:00:00Z",
                2,
                Some("meta"),
            ))
            .await
            .unwrap();
        let request = Disconnect {
            policy: Some(judged_under),
            ..Disconnect::of(node, None, DisconnectReason::Admin)
        };
        let outcome = disconnect_session(&asm, request, Requester::Service("test"))
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert!(held(&asm, node, id).await.actor, "the node is kept");
    }

    /// A departure check's disconnect applies only while its check is pending:
    /// once a link came up and dropped it, a later outage's check, with a
    /// grace of its own, is the one that removes the node (local Codex review).
    #[tokio::test]
    async fn test_a_departure_disconnect_needs_its_check_pending() {
        let (asm, _db, node, id) = node_with_visa("fd5a:5052::3569").await;
        let (first, second) = {
            let ops = asm.topo_mgr.ops().await;
            let first = asm.topo_mgr.mark_departure(&ops, &node, None).unwrap();
            // A link comes up: the pending check is dropped. Then it goes down.
            assert!(asm.topo_mgr.take_departure(&ops, &node, first));
            let second = asm.topo_mgr.mark_departure(&ops, &node, None).unwrap();
            (first, second)
        };
        let departure = |token| Disconnect {
            departure: Some(token),
            ..Disconnect::of(node, None, DisconnectReason::Timeout)
        };
        let outcome = disconnect_session(&asm, departure(first), Requester::Service("test"))
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert!(held(&asm, node, id).await.actor, "the first outage ended");
        let outcome = disconnect_session(&asm, departure(second), Requester::Service("test"))
            .await
            .unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert!(!held(&asm, node, id).await.actor);
    }

    /// An address with no actor (an AAA actor a node registered) still has its
    /// visas revoked, as before the journal (local Codex review).
    #[tokio::test]
    async fn test_a_disconnect_of_an_address_with_no_actor_revokes_its_visas() {
        let (asm, _db, node, id) = node_with_visa("fd5a:5052::356a").await;
        // The fixture's visa runs from an address no actor holds.
        let source: IpAddr = "fd5a:5052:4000::a".parse().unwrap();
        let outcome = disconnect(
            &asm,
            source,
            DisconnectReason::Admin,
            Requester::Service("test"),
        )
        .await
        .unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&node)
                .await
                .unwrap()
                .contains(&id),
            "its visa is revoked from the node holding it"
        );
        assert!(held(&asm, node, id).await.actor, "the node stays");
    }

    /// A node's disconnect removes an adapter docked at it that only the store
    /// records: its docking write landed but its caller went away before memory
    /// followed (local Codex review).
    #[tokio::test]
    async fn test_a_node_disconnect_removes_an_adapter_docked_in_the_store_only() {
        let (asm, _db, node, _id) = node_with_visa("fd5a:5052::356b").await;
        let adapter: IpAddr = "fd5a:5052::356c".parse().unwrap();
        asm.actor_mgr
            .add_adapter_via_node(
                &crate::test_helpers::make_adapter_actor_defexp("fd5a:5052::356c", "adapter-356"),
                &node,
                &Default::default(),
            )
            .await
            .unwrap();
        asm.actor_mgr.forget_docking(&adapter); // memory never followed
        let outcome = disconnect(
            &asm,
            node,
            DisconnectReason::Admin,
            Requester::Service("test"),
        )
        .await
        .unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&adapter)
                .await
                .unwrap()
                .is_none(),
            "the adapter goes with its node"
        );
    }

    /// A stopped applier commits nothing more, even an operation it had
    /// planned, and refuses new ones (local Codex review, P1: the instance lock
    /// is released after it).
    #[tokio::test]
    async fn test_a_stopped_applier_commits_nothing_more() {
        let (asm, db, node, id) = node_with_visa("fd5a:5052::356d").await;
        let (parked, _resume) = race_gate::arm(node, race_gate::Point::AfterPlan);
        let _planned = spawn_disconnect(&asm, node);
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the disconnect must reach its plan");
        race_gate::disarm(&node);
        tokio::time::timeout(Duration::from_secs(5), asm.journal.stop())
            .await
            .expect("the applier stops");
        assert!(
            spawn_disconnect(&asm, node).await.unwrap().is_err(),
            "a stopped journal takes nothing more"
        );
        drop(asm);
        assert_eq!(held_after_restart(db, node, id).await, BEFORE);
    }

    /// A ValKey server on a free local port, for the throughput measurement,
    /// stopped when dropped.
    struct ValKey {
        child: std::process::Child,
        port: u16,
        _dir: tempfile::TempDir,
    }

    impl Drop for ValKey {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Start `valkey-server` with an append-only file synced every second (the
    /// durability the visa service is deployed with), and wait up to five
    /// seconds for it to accept connections.
    fn start_valkey() -> ValKey {
        let dir = tempfile::tempdir().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let child = std::process::Command::new("valkey-server")
            .args(["--bind", "127.0.0.1", "--port", &port.to_string()])
            .args([
                "--appendonly",
                "yes",
                "--appendfsync",
                "everysec",
                "--save",
                "",
            ])
            .arg("--dir")
            .arg(dir.path())
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("valkey-server must be on the PATH");
        let valkey = ValKey {
            child,
            port,
            _dir: dir,
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "valkey-server did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        valkey
    }

    /// The applier's throughput against a real ValKey (zl-zipline#356, plan
    /// "Measurements"). 10,000 actors -- 100 nodes with 99 adapters each, one
    /// visa per adapter -- and 3,000 disconnects queued at once: nine in ten
    /// end an adapter's session (one actor and one visa revoked), one in ten
    /// names an ended session and is superseded. The target is 850 operations
    /// per second for 10,000 actors.
    ///
    /// Run with `cargo test --release -p vs --bin vs -- --ignored
    /// journal::tests::measure_applier_throughput --nocapture`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "measurement: needs valkey-server, run in release"]
    async fn measure_applier_throughput() {
        use crate::assembly::tests::{make_policy, new_assembly_on};
        use crate::test_helpers::make_adapter_actor_defexp;
        use libeval::eval_result::{Direction, Hit};
        use libeval::route::Route;
        use std::time::{Instant, SystemTime};
        use zpr::vsapi_types::PacketDesc;
        const NODES: u16 = 100;
        const ADAPTERS: u16 = 99;
        const OPS: usize = 3_000;
        const TARGET: f64 = 850.0;

        let valkey = start_valkey();
        let client = redis::Client::open(format!("redis://127.0.0.1:{}/", valkey.port)).unwrap();
        let conn = redis::aio::ConnectionManager::new(client).await.unwrap();
        let db: Arc<dyn DbConnection> = Arc::new(crate::db::RedisDb::new(conn));
        let policy = make_policy("2024-01-01T00:00:00Z", 1, Some("meta"));
        let (asm, event_rx) =
            new_assembly_on(db, None, Some(policy), std::path::PathBuf::from(".")).await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);

        let mut adapters = Vec::new();
        for n in 0..NODES {
            let node = format!("fd5a:5052:{:x}::1", 0x7000 + n);
            let node_addr: IpAddr = node.parse().unwrap();
            let substrate = format!("[fd5a:5052:{:x}::2]:1234", 0x8000 + n);
            asm.actor_mgr
                .add_node(
                    &make_node_actor_defexp(&node, &format!("node-{n}"), &substrate),
                    false,
                    &Default::default(),
                )
                .await
                .unwrap();
            asm.topo_mgr.add_node(node_addr).unwrap();
            for a in 0..ADAPTERS {
                let adapter = format!("fd5a:5052:{:x}::{:x}", 0x7000 + n, 0x100 + a);
                let cn = format!("adapter-{n}-{a}");
                asm.actor_mgr
                    .add_adapter_via_node(
                        &make_adapter_actor_defexp(&adapter, &cn),
                        &node_addr,
                        &Default::default(),
                    )
                    .await
                    .unwrap();
                let peer = format!(
                    "fd5a:5052:{:x}::{:x}",
                    0x7000 + n,
                    0x100 + (a + 1) % ADAPTERS
                );
                let pdesc = PacketDesc::new_tcp(&adapter, &peer, 1234, 80).unwrap();
                asm.visa_mgr
                    .create_visa(
                        &asm,
                        &node_addr,
                        &pdesc,
                        &Hit::new_no_signal(0, Direction::Forward),
                        &Route::new_direct(node_addr.into()),
                        "",
                        0,
                        0,
                        SystemTime::now() + Duration::from_secs(3600),
                        asm.journal.mark.read(),
                    )
                    .await
                    .unwrap();
                adapters.push(adapter.parse::<IpAddr>().unwrap());
            }
        }

        // Spread the disconnects over every node.
        adapters.sort_by_key(|addr| match addr {
            IpAddr::V6(v6) => (v6.segments()[7], v6.segments()[2]),
            IpAddr::V4(_) => unreachable!(),
        });
        let started = Instant::now();
        let tasks: Vec<_> = adapters
            .into_iter()
            .take(OPS)
            .enumerate()
            .map(|(i, addr)| {
                let asm = asm.clone();
                tokio::spawn(async move {
                    let request = Disconnect {
                        addr,
                        // The fixtures carry no session; one in ten names one.
                        session: (i % 10 == 9).then(|| "1-ended".to_string()),
                        reason: DisconnectReason::Admin,
                        departure: None,
                        policy: None,
                    };
                    disconnect_session(&asm, request, Requester::Service("measurement")).await
                })
            })
            .collect();
        let mut applied = 0;
        for task in tasks {
            if task.await.unwrap().unwrap() == Outcome::Applied {
                applied += 1;
            }
        }
        let elapsed = started.elapsed();
        let rate = OPS as f64 / elapsed.as_secs_f64();
        println!(
            "applier throughput: {OPS} operations ({applied} applied) in {elapsed:?}: {rate:.0} ops/s (target {TARGET})"
        );
        assert_eq!(applied, OPS - OPS / 10);
        assert_eq!(asm.journal.position(), OPS as u64);
        assert!(
            rate >= TARGET,
            "{rate:.0} ops/s is below the target {TARGET}"
        );
    }
}
