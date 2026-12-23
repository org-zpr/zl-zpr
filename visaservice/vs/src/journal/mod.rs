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
//!    one MULTI/EXEC ([Journal::commit]), on the applier's own connection and
//!    only if the log position and the instance lock still hold what the
//!    applier expects (WATCH). A commit that fails, whose reply is lost or
//!    that a watched key's change aborted is resolved by reading the outcome
//!    record back: present means it landed, absent means it is committed
//!    again, unless the lock is no longer ours or another writer moved the
//!    position, which stops the applier. While the store does not answer, the
//!    applier waits. A store that answers with an error the applier cannot
//!    wait out (a command failing inside the transaction, which may leave the
//!    rest of it applied) stops the applier ([recoverable]).
//! 3. **Apply.** Only once the commit has landed, memory is updated,
//!    synchronously.
//!
//! Each kind of operation has its own module that plans, commits and applies
//! it ([disconnect], [join], [open], [connect], [reauthorize], [denylist],
//! [install], [register_vss], [topology], [ask_reauth], [refresh], [notice]). After an operation that can change
//! a node's links, the applier recomputes them ([refresh_topologies]).
//!
//! # Identities
//!
//! Every operation carries an identity ([OpId]). A caller that retries with
//! the same identity gets the first attempt's outcome: [Journal::submit] finds
//! its outcome record in the store, or the applier does when it takes the
//! retry from the queue, and nothing is applied twice.

pub(crate) mod ask_reauth;
pub(crate) mod bootstrap;
pub(crate) mod connect;
pub(crate) mod denylist;
#[cfg(test)]
mod dial_convergence_tests;
#[cfg(test)]
mod dial_direction_tests;
pub(crate) mod disconnect;
pub(crate) mod install;
pub(crate) mod join;
pub(crate) mod link_state;
pub mod mark;
pub(crate) mod notice;
pub(crate) mod open;
pub(crate) mod reauthorize;
pub(crate) mod refresh;
pub(crate) mod register_vss;
pub(crate) mod topology;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use admin_api_types::{JournalEntry, JournalInvalidated, JournalPage};
use futures::FutureExt;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, warn};

use crate::assembly::Assembly;
use crate::db::{DbConnection, DbOp, Fenced, JournalRepo, LockDescriptor};
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;
use mark::InvalidationMark;

pub use ask_reauth::{AskReauth, PruneReauth, ask_reauth, prune_reauth};
pub use bootstrap::{Bootstrap, bootstrap};
pub use connect::{Connect, connect};
pub use denylist::{Denylist, change_denylist};
#[cfg(test)]
pub use disconnect::disconnect;
pub use disconnect::{Disconnect, Due, disconnect_session};
pub use install::{Install, install};
pub use join::{Join, join};
pub use link_state::{LinkStates, report_link_states};
pub use notice::{ServiceChanged, service_changed};
pub use open::{Open, open};
pub use reauthorize::{Reauthorize, reauthorize};
pub use refresh::{AttributesUnknown, Refresh, attributes_unknown, refresh};
pub use register_vss::{RegisterVss, ResumeVss, register_vss, resume_vss};
pub use topology::{Repropose, TopologyAck, repropose, topology_acked};

/// How many operations may wait in the queue. A caller that finds it full
/// waits to enqueue. At the applier's measured rate this is about a second of
/// work.
pub const QUEUE_BOUND: usize = 1024;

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
    /// A new identity, for an operation the visa service asks for itself, or
    /// for a request whose caller named none: a random (version 4) UUID.
    pub fn mint() -> Self {
        OpId(uuid::Uuid::new_v4())
    }

    /// The identity of an administrative request whose caller named it
    /// `name`, asked with an API key of `owner`: so the same caller's retry is
    /// recognised, and another owner using the same name is another
    /// operation, which can neither read nor replay this one's outcome
    /// (`docs/VS_CONTROL_JOURNAL.md`, "Operation identities and replies").
    ///
    /// It is a version 8 UUID made of the first 16 bytes of a SHA-256 over a
    /// fixed label, then the owner and the name, each preceded by its length,
    /// so the two never run together. An outcome record stays keyed by a UUID
    /// (`journal:outcome:<identity>`), and no admin identity is a minted one
    /// (their versions differ). The caller's name never reaches the store.
    pub fn of_admin(owner: &str, name: &str) -> Self {
        Self::derived(
            b"zpr visa service admin operation\0",
            [owner.as_bytes(), name.as_bytes()],
        )
    }

    /// The identity of a node's request (`registerVss`, `reauthorize`) that
    /// the node named `wire_id`, from the node whose CN is `cn`: so the
    /// node's retry is recognised, and another node sending the same bytes
    /// names another operation. Made as [Self::of_admin] makes an admin
    /// identity, under a label of its own, so no node identity is an admin
    /// one.
    pub fn of_node(cn: &str, wire_id: &[u8; 16]) -> Self {
        Self::derived(
            b"zpr visa service node operation\0",
            [cn.as_bytes(), wire_id.as_slice()],
        )
    }

    /// A version 8 UUID of the first 16 bytes of a SHA-256 over `label`, then
    /// each of `parts` preceded by its length.
    fn derived(label: &[u8], parts: [&[u8]; 2]) -> Self {
        let mut digest = openssl::sha::Sha256::new();
        digest.update(label);
        for part in parts {
            digest.update(&(part.len() as u64).to_be_bytes());
            digest.update(part);
        }
        let digest = digest.finish();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        OpId(uuid::Uuid::new_v8(bytes))
    }
}

impl OpId {
    /// The address an operation is gated at in a race test by its identity
    /// (`visareq_worker::race_gate`): its identity's bytes as an IPv6
    /// address, which no test actor has. An operation that names no actor
    /// is gated there, and so is one whose tests share their actors'
    /// addresses (a refresh result, a deadline).
    #[cfg(test)]
    pub fn gate_addr(&self) -> IpAddr {
        IpAddr::V6(std::net::Ipv6Addr::from(*self.0.as_bytes()))
    }
}

impl std::fmt::Display for OpId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// Who asked for an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requester {
    /// A node, over the VS-API.
    Node(IpAddr),
    /// The visa service's own work, named by what asked (a sweep, a check).
    Service(&'static str),
    /// An administrator, over the admin API: the owner of the API key used.
    Admin(String),
}

impl std::fmt::Display for Requester {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Requester::Node(addr) => write!(f, "node {addr}"),
            Requester::Service(name) => write!(f, "service {name}"),
            Requester::Admin(owner) => write!(f, "admin {owner}"),
        }
    }
}

/// What an operation asks for.
#[derive(Debug, Clone)]
pub enum OpKind {
    /// End an actor's session and remove it ([disconnect]).
    Disconnect(Disconnect),
    /// Start a node's session: its `authenticate` ([join]).
    Join(Join),
    /// Resume a node's session with a new one: its `open` ([open]).
    Open(Open),
    /// A relay's request for a joining peer's bootstrap visas, which ends
    /// the peer's previous join ([bootstrap]).
    Bootstrap(Bootstrap),
    /// A node registering its VSS: its `registerVss` ([register_vss]).
    RegisterVss(RegisterVss),
    /// A node's VSS registered again for its `ping`, which found no live VSS
    /// worker for it ([register_vss]).
    ResumeVss(ResumeVss),
    /// An actor connecting through a node: its `authorizeConnect`
    /// ([connect]).
    Connect(Connect),
    /// A node's `reauthorize` of an actor: a login, a renewal or a logout
    /// ([reauthorize]).
    Reauthorize(Reauthorize),
    /// An administrator's change to the bootstrap-key denylist ([denylist]).
    Denylist(Denylist),
    /// An administrator's policy install ([install]).
    Install(Install),
    /// A node's ack of a topology version, from its VSS worker ([topology]).
    TopologyAck(TopologyAck),
    /// A link proposed to its owner again after it went down ([topology]).
    Repropose(Repropose),
    /// A node's link-state report: its `reportLinkStates` ([link_state]).
    LinkStates(LinkStates),
    /// The housekeeper's ask that a node re-authenticate the actors that
    /// still owe it after a policy install ([ask_reauth]).
    AskReauth(AskReauth),
    /// The housekeeper's removal of the re-authentication obligations every
    /// connected actor has met, and of entries that do not parse
    /// ([ask_reauth]).
    PruneReauth(PruneReauth),
    /// What a trusted service vends for an actor now, fetched by the
    /// housekeeper ([refresh]).
    Refresh(Refresh),
    /// A change deadline passed while an actor's attributes from a trusted
    /// service were still unknown ([refresh]).
    AttributesUnknown(AttributesUnknown),
    /// A trusted service's change notice, or a flush of its cache
    /// ([notice]).
    ServiceChanged(ServiceChanged),
}

impl OpKind {
    /// Whether applying an operation of this kind can change the links the
    /// visa service gives a node ([crate::node_topology]): every kind but
    /// those that only concern adapters, and the housekeeper's
    /// re-authentication ask and prune, which record only authentication
    /// requests and remove only obligations.
    fn can_change_topology(&self) -> bool {
        !matches!(
            self,
            OpKind::Connect(_)
                | OpKind::Reauthorize(_)
                | OpKind::AskReauth(_)
                | OpKind::PruneReauth(_)
                | OpKind::AttributesUnknown(_)
                | OpKind::ServiceChanged(_)
        )
    }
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
        Self::named(OpId::mint(), kind, by)
    }

    /// An operation of `kind` asked for by `by`, with the identity `id` its
    /// caller named.
    pub fn named(id: OpId, kind: OpKind, by: Requester) -> Self {
        Operation { id, by, kind }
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

/// An operation's outcome record: its log position, how it ended, and for
/// a kind whose caller needs to know what it did beyond that, its reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Committed {
    pub position: u64,
    pub outcome: Outcome,
    /// What the operation did, for its caller: kept with the outcome, so a
    /// retry with the same identity gets the same reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<Reply>,
}

/// What an operation did, beyond how it ended, for the caller's reply: only
/// the kinds whose caller needs it, and only what it needs. It lands in the
/// outcome record, never in the summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    /// A denylist add: the CN it put on the list, its entry id, and every
    /// actor it removed: those the CN admitted and the adapters docked at
    /// a node among them.
    DenylistAdded {
        cn: String,
        id: u64,
        revoked: Vec<IpAddr>,
    },
    /// A denylist removal: the id of the entry it removed.
    DenylistRemoved { id: u64 },
    /// A denylist clear: the ids of the entries it removed.
    DenylistCleared { ids: Vec<u64> },
    /// A denylist change that was refused: the change it asked for, so a
    /// name reused for another request is told apart from a retry.
    DenylistRefused { change: Denylist },
    /// A policy install, applied or not: the hash of the policy container it
    /// was asked to install, so a name reused for another policy is told
    /// apart from a retry, and the vinst it gave the policy if it applied.
    PolicyInstall { phash: String, vinst: Option<u64> },
    /// A reauthorize that applied: the actor's authentication expiry, in Unix
    /// seconds, as the `Connection` reply carries it.
    Reauthorized { auth_expires: u64 },
    /// A VSS registration: the id of the VSS visa prepared for it, if the node
    /// gets one (the relay does not), so a retry is answered with the same
    /// visa, read from the store. Never the visa's key material.
    VssRegistered { visa: Option<u64> },
}

/// The fields of an operation's summary that its kind decides
/// ([JournalEntry]); [Journal::commit] adds the rest.
pub(crate) struct About {
    pub kind: &'static str,
    pub actors: Vec<IpAddr>,
    pub epoch: Option<u64>,
    pub cause: Option<String>,
    /// The visas it revoked, if it could revoke any.
    pub invalidated: Option<Invalidated>,
}

/// What an operation's summary says it revoked ([About::invalidated]).
pub(crate) enum Invalidated {
    /// The visas of these actors, and how many.
    Actors(Vec<IpAddr>, u64),
    /// Any visa (a policy install), and how many.
    All(u64),
    /// The visas whose paths cross these links, each an unordered pair of
    /// node addresses, and how many.
    Links(Vec<(IpAddr, IpAddr)>, u64),
}

/// What a plan decided on holds until ([Journal::commit_bounded]).
pub(crate) struct Bound {
    /// When it stops holding.
    pub until: SystemTime,
    /// The outcome an attempt at or after `until` commits instead: the
    /// plan's supersession.
    pub past: Outcome,
}

/// Where the callers of a pending operation wait for its outcome: shared, so
/// that a duplicate submitted meanwhile joins it ([Journal::submit]).
type Waiting = futures::future::Shared<oneshot::Receiver<Committed>>;

/// An operation waiting in the queue, with where its callers wait for the
/// outcome.
struct Queued {
    op: Operation,
    reply: oneshot::Sender<Committed>,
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
    /// invalidate visas, and the visa path checks ([mark]). The applier is
    /// its only writer.
    pub mark: Arc<InvalidationMark>,
    db: Arc<dyn DbConnection>,
    repo: JournalRepo,
    /// The instance lock this process holds: every commit is fenced on its
    /// value, which is this process's alone ([LockDescriptor]), so a later
    /// process that takes the lock over stops this one's commits
    /// ([Journal::commit]).
    instance: LockDescriptor,
    tx: mpsc::Sender<Queued>,
    /// The queue's receiving end, until the applier takes it ([Self::start]).
    rx: Mutex<Option<mpsc::Receiver<Queued>>>,
    /// The applier's task, once started, until [Self::stop].
    applier: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Held by [Self::stop] until the applier has ended, so a second stop
    /// (a second signal) returns only once the first has seen it end.
    stopping: tokio::sync::Mutex<()>,
    view: RwLock<View>,
    /// The operations submitted and not yet answered, by identity: one is
    /// pending from its submission until the applier has applied it. A
    /// duplicate of a pending operation joins it, so an identity is queued at
    /// most once, however long it waits; the outcome record only has to
    /// answer retries that come after the reply.
    pending: Mutex<HashMap<OpId, Waiting>>,
    /// The nodes with a resumption of their VSS outstanding: queued for a
    /// ping and not yet answered ([resume_vss]).
    resuming: Mutex<HashSet<IpAddr>>,
    /// Set when the applier stops for good: on a store error it cannot wait
    /// out (the store may hold part of a commit, and an outcome record it
    /// holds may be one memory never followed), by a panic, or by
    /// [Journal::stop]. No submission is answered after.
    halted: std::sync::atomic::AtomicBool,
    /// The failure signal: the reason the applier stopped on a store error it
    /// cannot wait out or a panic, once it has ([Self::failed]). Unlike
    /// `halted`, [Journal::stop] does not set it: a clean shutdown is no
    /// failure. It keeps its value, so a failure from before the visa service
    /// is supervised (the applier starts at the first submission, during
    /// startup) is seen as soon as supervision starts.
    failure: tokio::sync::watch::Sender<Option<String>>,
    /// The position of the last operation the applier has applied: its
    /// commit landed and its apply returned. A fetch of attributes is stamped
    /// with it ([Self::applied]).
    applied: std::sync::atomic::AtomicU64,
}

impl Journal {
    /// The journal over `db`, starting from what the store holds: the last
    /// position and the kept summaries. `instance` is the instance lock
    /// this process holds: a commit lands only while it does. Load after the
    /// lock is taken, so what is loaded follows every earlier process's last
    /// commit.
    ///
    /// ## Errors
    /// A store error, or a journal key that does not decode.
    pub async fn load(
        db: Arc<dyn DbConnection>,
        instance: LockDescriptor,
    ) -> Result<Self, StoreError> {
        let repo = JournalRepo::new(db.clone());
        let (position, summaries) = repo.load().await?;
        let (tx, rx) = mpsc::channel(QUEUE_BOUND);
        Ok(Journal {
            mark: Arc::new(InvalidationMark::default()),
            db,
            repo,
            instance,
            tx,
            rx: Mutex::new(Some(rx)),
            applier: Mutex::new(None),
            stopping: tokio::sync::Mutex::new(()),
            pending: Mutex::new(HashMap::new()),
            resuming: Mutex::new(HashSet::new()),
            halted: false.into(),
            failure: tokio::sync::watch::Sender::new(None),
            applied: position.into(),
            view: RwLock::new(View {
                position,
                summaries: summaries.into(),
            }),
        })
    }

    /// Queue `op` and wait for its outcome. If an operation with the same
    /// identity is pending, `op` joins it and gets its outcome; if one already
    /// committed, its outcome is returned. Either way `op` is not queued.
    ///
    /// The submissions of one identity: a node's retried request (a
    /// `reauthorize` or `registerVss` whose first try got no answer), and the
    /// visa service's own operations, which mint a new identity each time.
    ///
    /// Once `op` is queued, the applier carries it out whether or not the
    /// caller is still waiting. A caller cancelled before that has not had it
    /// accepted. The caller must not hold the actor store's write guard
    /// ([crate::actor_mgr::ActorMgr::hold_actor_writes]): the applier takes
    /// it for an operation, so it would wait on the caller forever.
    ///
    /// ## Errors
    /// An internal error if the applier has stopped (the visa service is
    /// shutting down, or a commit stopped it).
    pub async fn submit(
        &self,
        asm: &Arc<Assembly>,
        op: Operation,
    ) -> Result<Committed, ServiceError> {
        self.submit_handing_over(asm, op, || ()).await
    }

    /// [Self::submit], calling `handed_over` once `op` is in the journal's
    /// hands: queued, or answered by a pending or recorded operation of its
    /// identity. A login spends its nonce there ([crate::login_nonce]); a
    /// caller cancelled before that point never calls it.
    ///
    /// ## Errors
    /// As [Self::submit].
    pub(crate) async fn submit_handing_over(
        &self,
        asm: &Arc<Assembly>,
        op: Operation,
        handed_over: impl FnOnce(),
    ) -> Result<Committed, ServiceError> {
        if self.halted() {
            return Err(Self::stopped());
        }
        let joined = self.join_or_begin(op.id);
        let (reply, waiting) = match joined {
            Err(waiting) => {
                handed_over();
                return waiting.await.map_err(|_| Self::stopped());
            }
            Ok(begun) => begun,
        };
        // Until it is queued, the operation is this call's: cancelled or
        // failed before that, it is no longer pending.
        let mut unqueued = Unqueued {
            pending: Some(&self.pending),
            id: op.id,
        };
        // Applied already, after a reply: answer from the record. While the
        // store does not answer, the caller waits, as it would for the applier.
        match self.read_outcome(&op.id).await? {
            // Checked again: the record may be that of a commit which stopped
            // the applier while this read waited.
            Some(_) if self.halted() => return Err(Self::stopped()),
            Some(committed) => {
                handed_over();
                let _ = reply.send(committed);
            }
            None => {
                self.start(asm);
                self.tx
                    .send(Queued { op, reply })
                    .await
                    .map_err(|_| Self::stopped())?;
                // The applier answers it and ends its pending entry.
                unqueued.disarm();
                handed_over();
            }
        }
        drop(unqueued);
        waiting.await.map_err(|_| Self::stopped())
    }

    /// The error a caller gets once the applier has stopped.
    fn stopped() -> ServiceError {
        ServiceError::Internal("the journal's applier has stopped".into())
    }

    /// Whether the applier has stopped for good: a commit stopped it, or
    /// [Self::stop] did.
    fn halted(&self) -> bool {
        self.halted.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Record that the applier stopped on a failure, for `reason`: halt the
    /// journal and raise the failure signal. The first reason is kept.
    fn fail(&self, reason: String) {
        self.halted.store(true, std::sync::atomic::Ordering::SeqCst);
        self.failure.send_if_modified(|failure| {
            let first = failure.is_none();
            if first {
                *failure = Some(reason);
            }
            first
        });
    }

    /// Resolves, with the reason, once the applier has stopped on a store
    /// error it cannot wait out or a panic, at once if it already has. A
    /// clean stop ([Self::stop]) never resolves it. The visa service's
    /// supervisor watches it (`crate::listeners::supervise`): the service
    /// cannot revoke anything without its applier, so it exits.
    pub fn failed(&self) -> impl std::future::Future<Output = String> + Send + 'static {
        let mut failure = self.failure.subscribe();
        async move {
            let reason = match failure.wait_for(Option::is_some).await {
                Ok(reason) => reason.clone(),
                Err(_) => None,
            };
            match reason {
                Some(reason) => reason,
                // The journal was dropped without a failure: nothing to report.
                None => std::future::pending().await,
            }
        }
    }

    /// Join the pending operation of identity `id` (`Err`, where its callers
    /// wait), or, if there is none, make it pending (`Ok`, with the reply the
    /// applier will send and where the callers wait for it).
    fn join_or_begin(&self, id: OpId) -> Result<(oneshot::Sender<Committed>, Waiting), Waiting> {
        let mut pending = self.pending.lock().expect("journal pending lock poisoned");
        if let Some(waiting) = pending.get(&id) {
            return Err(waiting.clone());
        }
        let (reply, outcome) = oneshot::channel();
        let waiting = outcome.shared();
        pending.insert(id, waiting.clone());
        Ok((reply, waiting))
    }

    /// Start the applier for `asm`, unless it is running. The first
    /// [Self::submit] starts it, so every assembly gets one as soon as it has
    /// work. The task holds the assembly only weakly, and ends when the
    /// assembly, and with it the queue's sending end, is dropped.
    ///
    /// The queue's lock is held until the task's handle is stored, so a
    /// [Self::stop] that runs meanwhile waits for the handle and stops the
    /// task rather than miss it.
    fn start(&self, asm: &Arc<Assembly>) {
        let mut rx = self.rx.lock().expect("journal queue lock poisoned");
        if let Some(rx) = rx.take() {
            let task = tokio::spawn(run_supervised_applier(Arc::downgrade(asm), rx));
            *self.applier.lock().expect("journal applier lock poisoned") = Some(task);
        }
    }

    /// Stop the applier for good, and return once it can no longer write: the
    /// visa service calls this before it releases its instance lock, so a
    /// replacement instance never races it. An operation the applier was
    /// carrying out is abandoned where it stood (a commit already sent lands
    /// before anything the service sends after it), and later submissions
    /// fail. Concurrent calls all return only once the applier has ended.
    pub async fn stop(&self) {
        let _stopping = self.stopping.lock().await;
        self.halted.store(true, std::sync::atomic::Ordering::SeqCst);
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

    /// The last committed log position.
    pub fn position(&self) -> u64 {
        self.view
            .read()
            .expect("journal view lock poisoned")
            .position
    }

    /// The position of the last operation the applier has applied. A fetch
    /// of an actor's attributes reads it before it begins, and the operation
    /// that writes the result carries it (`crate::freshness`): every
    /// operation at or below it has changed memory, a published trusted
    /// service included, so the fetch began after each of them. The last
    /// committed position ([Self::position]) would not do: an install
    /// committed and not yet applied has not published its stores.
    pub fn applied(&self) -> u64 {
        self.applied.load(std::sync::atomic::Ordering::SeqCst)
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
    /// The commit is conditional on the state the applier expects
    /// ([Self::fence]): the log position it last committed, the instance lock
    /// holding this process's value. So an attempt still in flight on a
    /// connection the applier gave up on can never land once a later one has,
    /// nor any attempt once another process holds the lock.
    ///
    /// It returns only once the commit has landed. An attempt that fails, is
    /// aborted, or whose reply is lost is resolved by reading the store back
    /// ([Self::resolve]): landed, or committed again (memory has not changed,
    /// as nothing else applies meanwhile). While the store does not answer it
    /// keeps trying, with a growing pause, and every operation behind it
    /// waits.
    ///
    /// ## Errors
    /// A store error that waiting cannot clear ([recoverable]), from the
    /// commit or the read back. The commit may then have landed in part (a
    /// command failing inside MULTI/EXEC does not undo the others), so the
    /// caller must not apply it, and the applier stops. So does a fence that
    /// no longer holds: the lock is not ours, or another writer moved the
    /// position.
    pub(crate) async fn commit(
        &self,
        op: &Operation,
        outcome: Outcome,
        about: About,
        ops: Vec<DbOp>,
    ) -> Result<Committed, StoreError> {
        self.commit_with_reply(op, outcome, None, about, ops, None)
            .await
    }

    /// [Self::commit], with the operation's `reply` in its outcome record.
    /// `stamp`, if given, builds one more op for each attempt, so a value it
    /// takes from the clock is that of the attempt that lands (a policy
    /// install's re-authentication deadline); a lost reply keeps the value
    /// that landed.
    ///
    /// ## Errors
    /// See [Self::commit]; or `stamp` fails.
    pub(crate) async fn commit_with_reply(
        &self,
        op: &Operation,
        outcome: Outcome,
        reply: Option<Reply>,
        about: About,
        ops: Vec<DbOp>,
        stamp: Option<&(dyn Fn() -> Result<DbOp, StoreError> + Sync)>,
    ) -> Result<Committed, StoreError> {
        self.commit_attempts(op, outcome, reply, about, ops, stamp, None)
            .await
    }

    /// [Self::commit] for a plan decided on something that holds only until
    /// `bound.until` (a refresh result: its answer's validity). Every attempt
    /// reads the time: one at or after the bound commits `bound.past`, the
    /// plan's supersession, with none of its ops, instead of the plan. Only
    /// time moves while a commit is retried, as nothing else applies, so the
    /// plan is otherwise as good as when it was decided. An attempt from
    /// before the bound whose reply was lost can still land after one past
    /// it was sent; the plan's commit is then the one returned. The caller
    /// applies the plan only if the returned outcome is the one it planned.
    ///
    /// ## Errors
    /// See [Self::commit].
    pub(crate) async fn commit_bounded(
        &self,
        op: &Operation,
        outcome: Outcome,
        about: About,
        ops: Vec<DbOp>,
        bound: Bound,
    ) -> Result<Committed, StoreError> {
        self.commit_attempts(op, outcome, None, about, ops, None, Some(bound))
            .await
    }

    /// The commit loop of [Self::commit_with_reply] and [Self::commit_bounded].
    ///
    /// ## Errors
    /// See [Self::commit]; or `stamp` fails.
    #[allow(clippy::too_many_arguments)]
    async fn commit_attempts(
        &self,
        op: &Operation,
        outcome: Outcome,
        reply: Option<Reply>,
        mut about: About,
        mut ops: Vec<DbOp>,
        stamp: Option<&(dyn Fn() -> Result<DbOp, StoreError> + Sync)>,
        mut bound: Option<Bound>,
    ) -> Result<Committed, StoreError> {
        let mut committed = Committed {
            position: self.position() + 1,
            outcome,
            reply,
        };
        let fence = self.fence();
        let mut planned = ops.len();
        let mut stamp = stamp;
        let mut pause = Duration::from_millis(50);
        // The plan's commit and the ops of its last attempt, once an attempt
        // past the bound commits the supersession instead: an earlier
        // attempt whose reply was lost can still land after its read back,
        // and is then the operation's commit.
        let mut planned_commit: Option<(Committed, Vec<DbOp>)> = None;
        loop {
            // Past the plan's bound, this attempt commits its supersession:
            // nothing the plan changes, and no summary of what it revoked.
            // The attempt before it was resolved as not landed, so far.
            if let Some(past) = bound.take_if(|bound| SystemTime::now() >= bound.until) {
                debug!(target: JOURNAL, "operation {} is past its bound at position {}: {:?}", op.id, committed.position, past.past);
                planned_commit = Some((committed.clone(), ops.clone()));
                committed.outcome = past.past;
                about.invalidated = None;
                planned = 0;
                stamp = None;
            }
            // Built for each attempt: a summary's time is the time of the
            // attempt that lands.
            let summary = summary_of(op, &committed, &about);
            ops.truncate(planned);
            if let Some(stamp) = stamp {
                ops.push(stamp()?);
            }
            // Our own types always serialize.
            ops.extend(
                crate::db::journal_commit_ops(&op.id, &committed, &summary)
                    .expect("journal records serialize"),
            );
            match self
                .db
                .fenced_commit(&fence, &[], &ops)
                .await
                .map_err(StoreError::from)
            {
                Ok(Fenced::Landed) => {
                    self.publish(summary);
                    return Ok(committed);
                }
                // A watched key changed: the lock's renewal does that.
                Ok(Fenced::Moved | Fenced::Aborted) => {}
                Err(e) if recoverable(&e) => {
                    warn!(target: JOURNAL, "commit of operation {} at position {} failed or its reply was lost: {e}; reading the store back", op.id, committed.position);
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(STORE_RETRY_MAX);
                }
                Err(e) => return Err(e),
            }
            let attempts = [
                Some((&committed, &ops)),
                planned_commit.as_ref().map(|(c, o)| (c, o)),
            ];
            if let Some(landed) = self
                .resolve(op, attempts.into_iter().flatten(), &fence)
                .await?
            {
                committed = landed;
                // Landed earlier: publish the summary that landed with it.
                let summary = until_answered("the committed summary", || {
                    self.repo.summary(committed.position)
                })
                .await?
                .unwrap_or(summary);
                self.publish(summary);
                return Ok(committed);
            }
        }
    }

    /// What a commit is conditional on: the log position the applier last
    /// committed (no key before the first commit), and the instance lock
    /// holding this process's value.
    fn fence(&self) -> Vec<(String, Option<String>)> {
        let position = self.position();
        vec![
            (
                crate::db::JOURNAL_POSITION_KEY.to_string(),
                (position > 0).then(|| position.to_string()),
            ),
            (
                self.instance.key().to_string(),
                Some(self.instance.value().to_string()),
            ),
        ]
    }

    /// Resolve an attempt to commit operation `op` that did not report
    /// landing, given each commit its attempts sent as `(committed, ops)`
    /// (two for a bounded commit past its bound, [Self::commit_bounded]):
    /// the one that landed after all, or `None` if none did and the latest
    /// may be sent again. Waits while the store does not answer.
    ///
    /// The fenced keys are read before the outcome record. An attempt still
    /// in flight can land only while the position is the expected one; if it
    /// lands after these reads, the next attempt finds the position moved and
    /// comes back here, and the outcome record is found then.
    ///
    /// ## Errors
    /// [StoreError::Fenced] if the instance lock is not ours (another instance
    /// may be writing) or the position moved with no outcome record of ours
    /// (another writer committed): the applier must stop. A key of the wrong
    /// kind after a landed commit ([Self::check_key_types]). A store error
    /// waiting cannot clear.
    async fn resolve<'a>(
        &self,
        op: &Operation,
        attempts: impl IntoIterator<Item = (&'a Committed, &'a Vec<DbOp>)>,
        fence: &[(String, Option<String>)],
    ) -> Result<Option<Committed>, StoreError> {
        let mut held = Vec::with_capacity(fence.len());
        for (key, _) in fence {
            held.push(until_answered(key, || async { Ok(self.db.get(key).await?) }).await?);
        }
        let [(_, position), (_, lock)] = fence else {
            unreachable!("a fence is the position and the lock")
        };
        // Checked before the outcome record: an applier that is no longer the
        // instance's applies nothing, even a commit of its own that landed.
        if held[1] != *lock {
            return Err(StoreError::Fenced(format!(
                "the instance lock is no longer held by this process (operation {})",
                op.id
            )));
        }
        if let Some(recorded) = self.read_outcome(&op.id).await? {
            let landed = attempts
                .into_iter()
                .find(|(committed, _)| **committed == recorded);
            if let Some((committed, ops)) = landed {
                // The outcome record landed, but the reply that would have
                // reported a command failing beside it is lost.
                self.check_key_types(ops).await?;
                return Ok(Some(committed.clone()));
            }
        }
        if held[0] != *position {
            return Err(StoreError::Fenced(format!(
                "the log position moved to {:?} under operation {}, which did not commit it",
                held[0], op.id
            )));
        }
        Ok(None)
    }

    /// Check, after a commit of `ops` whose reply was lost, that none of its
    /// commands can have failed: every key a command fails on if it holds the
    /// wrong kind of value ([DbOp::type_sensitive_key]) holds the right kind,
    /// or nothing. On a sound store that is so, and the outcome record's
    /// presence means the whole commit landed (docs/VS_CONTROL_JOURNAL.md,
    /// "A commit lands whole or the applier stops"). Waits while the store
    /// does not answer.
    ///
    /// ## Errors
    /// [StoreError::InvalidData] naming a key of the wrong kind: the commit
    /// may have landed in part.
    async fn check_key_types(&self, ops: &[DbOp]) -> Result<(), StoreError> {
        let (keys, expected): (Vec<String>, Vec<&str>) = ops
            .iter()
            .filter_map(DbOp::type_sensitive_key)
            .map(|(key, kind)| (key.to_string(), kind))
            .unzip();
        let found = until_answered("the kinds of the commit's keys", || async {
            Ok(self.db.key_types(&keys).await?)
        })
        .await?;
        for ((key, expected), found) in keys.iter().zip(expected).zip(found) {
            if found != expected && found != "none" {
                return Err(StoreError::InvalidData(format!(
                    "{key} holds a {found}, not a {expected}: the commit may have landed in part"
                )));
            }
        }
        Ok(())
    }

    /// The outcome of operation `id` if it has been submitted, for a caller
    /// that must not redo the work it does before the queue (a policy
    /// install's preparation): answered as [Self::submit] answers a
    /// duplicate. A pending operation is joined, so the outcome comes only
    /// once it is applied; otherwise its outcome record, if any. `None`: no
    /// operation of that identity is pending or recorded. Waits while the
    /// store does not answer.
    ///
    /// ## Errors
    /// An internal error if the applier has stopped (a recorded outcome may
    /// then be of a commit memory never followed), or a store error waiting
    /// cannot clear ([recoverable]).
    pub(crate) async fn outcome_of(&self, id: &OpId) -> Result<Option<Committed>, ServiceError> {
        if self.halted() {
            return Err(Self::stopped());
        }
        let pending = || {
            self.pending
                .lock()
                .expect("journal pending lock poisoned")
                .get(id)
                .cloned()
        };
        if let Some(waiting) = pending() {
            return waiting.await.map(Some).map_err(|_| Self::stopped());
        }
        let recorded = self.read_outcome(id).await?;
        if recorded.is_some() {
            // A submission of the same identity may have been queued and
            // committed while this read waited: its record is there before its
            // apply, and it stays pending until then.
            if let Some(waiting) = pending() {
                return waiting.await.map(Some).map_err(|_| Self::stopped());
            }
            // The record may be that of a commit which stopped the applier.
            if self.halted() {
                return Err(Self::stopped());
            }
        }
        Ok(recorded)
    }

    /// The outcome record of operation `id`, if any. Waits while the store
    /// does not answer ([until_answered]).
    async fn read_outcome(&self, id: &OpId) -> Result<Option<Committed>, StoreError> {
        until_answered(&format!("the outcome record of operation {id}"), || {
            self.repo.outcome(id)
        })
        .await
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
fn summary_of(op: &Operation, committed: &Committed, about: &About) -> JournalEntry {
    let addrs = |addrs: &[IpAddr]| addrs.iter().map(IpAddr::to_string).collect();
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
        actors: addrs(&about.actors),
        epoch: about.epoch,
        cause: about.cause.clone(),
        outcome: outcome.to_string(),
        reason,
        invalidated: about
            .invalidated
            .as_ref()
            .map(|invalidated| match invalidated {
                Invalidated::Actors(actors, visas) => JournalInvalidated {
                    scope: "actors".to_string(),
                    actors: addrs(actors),
                    links: Vec::new(),
                    visas: *visas,
                },
                Invalidated::All(visas) => JournalInvalidated {
                    scope: "all".to_string(),
                    actors: Vec::new(),
                    links: Vec::new(),
                    visas: *visas,
                },
                Invalidated::Links(links, visas) => JournalInvalidated {
                    scope: "links".to_string(),
                    actors: Vec::new(),
                    links: links.iter().map(|(a, b)| format!("{a} <-> {b}")).collect(),
                    visas: *visas,
                },
            }),
    }
}

/// Whether store error `e` may clear by itself, so the applier waits it out:
/// the store cannot be reached, the connection dropped, the store asked to
/// be retried later (it is loading, say), or it refused a whole transaction
/// for a state of its own that can pass ([refused_whole]). Any other error --
/// a command the store refused, a record that does not decode -- answers the
/// same way every time. This is the applier's one place that tells the two
/// apart.
fn recoverable(e: &StoreError) -> bool {
    use redis::RetryMethod;
    matches!(e, StoreError::Redis(e) if refused_whole(e) || matches!(
        e.retry_method(),
        RetryMethod::Reconnect | RetryMethod::RetryImmediately | RetryMethod::WaitAndRetry
    ))
}

/// The store states that make it refuse a write without running any of it:
/// out of memory, unable to persist, read-only (a replica).
const REFUSALS: [&str; 3] = ["OOM", "MISCONF", "READONLY"];

/// Whether `e` is the store refusing a write, or a whole transaction, for one
/// of the [REFUSALS]. The store checks them before it runs any command of an
/// EXEC, so nothing of the transaction applied, and they pass once memory is
/// freed, the disk recovers or a primary is back. The store checks them when
/// a command is queued, and again at EXEC, which then answers EXECABORT
/// naming the refusal ("Transaction discarded because of: OOM ...").
fn refused_whole(e: &redis::RedisError) -> bool {
    if let Some(code) = e.code() {
        if REFUSALS.contains(&code) {
            return true;
        }
        if code == "EXECABORT"
            && let Some(reason) = e
                .detail()
                .and_then(|detail| detail.strip_prefix("Transaction discarded because of: "))
        {
            return REFUSALS
                .iter()
                .any(|refusal| reason.split_whitespace().next() == Some(refusal));
        }
    }
    e.clone().into_server_errors().is_some_and(|errors| {
        !errors.is_empty()
            && errors
                .iter()
                .all(|(_, error)| REFUSALS.contains(&error.code()))
    })
}

/// Run the store read `read` until the store answers: while it fails with a
/// [recoverable] error, log it and try again after a pause that grows to
/// [STORE_RETRY_MAX]. `what` names what is read, for the log.
///
/// ## Errors
/// The first error that is not recoverable.
pub(super) async fn until_answered<T, F, R>(what: &str, mut read: R) -> Result<T, StoreError>
where
    R: FnMut() -> F,
    F: Future<Output = Result<T, StoreError>>,
{
    let mut pause = Duration::from_millis(50);
    loop {
        match read().await {
            Err(e) if recoverable(&e) => {
                error!(target: JOURNAL, "cannot read {what}: {e}; waiting for the store");
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(STORE_RETRY_MAX);
            }
            answered => return answered,
        }
    }
}

/// Ends the pending entry of an operation [Journal::submit] has not queued,
/// when dropped: its callers, the duplicates that joined it among them, get
/// an error (its reply is dropped too).
struct Unqueued<'a> {
    /// The journal's pending operations; `None` once the operation is queued.
    pending: Option<&'a Mutex<HashMap<OpId, Waiting>>>,
    id: OpId,
}

impl Unqueued<'_> {
    /// The operation is queued: the applier ends its pending entry.
    fn disarm(&mut self) {
        self.pending = None;
    }
}

impl Drop for Unqueued<'_> {
    fn drop(&mut self) {
        if let Some(pending) = self.pending {
            pending
                .lock()
                .expect("journal pending lock poisoned")
                .remove(&self.id);
        }
    }
}

/// Run the applier ([run_applier]), and if it stops on a failure -- a store
/// error it cannot wait out, or a panic -- record it ([Journal::fail]): the
/// journal halts, and the failure signal ends the visa service. Aborted by
/// [Journal::stop], it records nothing.
async fn run_supervised_applier(asm: Weak<Assembly>, rx: mpsc::Receiver<Queued>) {
    // The applier's state is all in the store and in the assembly, which a
    // failure halts for good: nothing observes it half-changed after the
    // unwind but the restart, which loads from the store.
    let ended = std::panic::AssertUnwindSafe(run_applier(asm.clone(), rx))
        .catch_unwind()
        .await;
    let reason = match ended {
        Ok(None) => return,
        Ok(Some(reason)) => reason,
        Err(payload) => format!(
            "its task panicked: {}",
            crate::listeners::panic_message(payload.as_ref())
        ),
    };
    if let Some(asm) = asm.upgrade() {
        asm.journal.fail(reason);
    }
}

/// The applier: take each queued operation in order, carry it out, and send
/// its outcome to its callers. Each identity is queued at most once
/// ([Journal::submit]). Ends when the assembly is dropped (`None`), or stops
/// on a store error it cannot wait out (see [Journal::commit]) and returns
/// why; every caller then gets an error.
async fn run_applier(asm: Weak<Assembly>, mut rx: mpsc::Receiver<Queued>) -> Option<String> {
    while let Some(Queued { op, reply }) = rx.recv().await {
        let asm = asm.upgrade()?;
        let carried_out = apply(&asm, &op).await;
        if let Ok(committed) = &carried_out
            && committed.outcome == Outcome::Applied
            && op.kind.can_change_topology()
        {
            refresh_topologies(&asm, committed.position);
        }
        if let Ok(committed) = &carried_out {
            asm.journal
                .applied
                .fetch_max(committed.position, std::sync::atomic::Ordering::SeqCst);
        }
        // Latched before the pending entry ends, so a retry never reads the
        // outcome record of an operation that was not applied.
        if carried_out.is_err() {
            asm.journal
                .halted
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        // Applied, or abandoned with the applier: either way no longer pending.
        asm.journal
            .pending
            .lock()
            .expect("journal pending lock poisoned")
            .remove(&op.id);
        match carried_out {
            // A caller that went away no longer listens; the operation stands.
            Ok(committed) => {
                let _ = reply.send(committed);
            }
            Err(e) => {
                error!(target: JOURNAL, "the journal's applier has stopped: operation {} met a store error it cannot wait out, and the store may hold part of its commit: {e}; the visa service exits", op.id);
                return Some(format!(
                    "operation {} met a store error it cannot wait out: {e}",
                    op.id
                ));
            }
        }
    }
    None
}

/// Recompute every registered node's links after the operation at log
/// position `position` applied, and nudge the VSS worker of each node whose
/// links changed ([crate::node_topology::NodeTopologies::refresh]). Part of
/// the operation's apply: it runs before the next operation is taken.
fn refresh_topologies(asm: &Assembly, position: u64) {
    for node in asm.node_topologies.refresh(asm, position) {
        if let Some(handle) = asm.node_topologies.worker(&node) {
            handle.nudge();
        }
    }
}

/// Plan, commit and apply `op` with the module of its kind.
///
/// ## Errors
/// A store error the commit cannot wait out ([Journal::commit]).
async fn apply(asm: &Arc<Assembly>, op: &Operation) -> Result<Committed, StoreError> {
    match &op.kind {
        OpKind::Disconnect(request) => disconnect::run(asm, op, request).await,
        OpKind::Join(request) => join::run(asm, op, request).await,
        OpKind::Open(request) => open::run(asm, op, request).await,
        OpKind::Bootstrap(request) => bootstrap::run(asm, op, request).await,
        OpKind::RegisterVss(request) => register_vss::run(asm, op, request).await,
        OpKind::ResumeVss(request) => register_vss::run_resume(asm, op, request).await,
        OpKind::Connect(request) => connect::run(asm, op, request).await,
        OpKind::Reauthorize(request) => reauthorize::run(asm, op, request).await,
        OpKind::Denylist(change) => denylist::run(asm, op, change).await,
        OpKind::Install(request) => install::run(asm, op, request).await,
        OpKind::TopologyAck(ack) => topology::run_ack(asm, op, ack).await,
        OpKind::Repropose(request) => topology::run_repropose(asm, op, request).await,
        OpKind::LinkStates(report) => link_state::run(asm, op, report).await,
        OpKind::AskReauth(request) => ask_reauth::run(asm, op, request).await,
        OpKind::PruneReauth(request) => ask_reauth::run_prune(asm, op, request).await,
        OpKind::Refresh(request) => refresh::run_refresh(asm, op, request).await,
        OpKind::AttributesUnknown(request) => {
            refresh::run_attributes_unknown(asm, op, request).await
        }
        OpKind::ServiceChanged(request) => notice::run(asm, op, request).await,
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
    use crate::listeners;
    use crate::test_helpers::{create_sweep_visa, make_node_actor_defexp};
    use crate::visareq_worker::race_gate;
    use zpr::vsapi::v1::DisconnectReason;

    /// The error a store reply of `raw` (RESP) is, as the applier sees it.
    fn reply_error(raw: &[u8]) -> StoreError {
        let value = redis::parse_redis_value(raw).unwrap();
        StoreError::from(value.extract_error().unwrap_err())
    }

    /// ValKey refuses a transaction at EXEC, not at queueing, when it ran
    /// out of memory (or can no longer persist, or became a replica) after
    /// the commands were queued: EXEC answers EXECABORT naming the refusal.
    /// That is waited out like the refusal itself. An EXECABORT for a
    /// command the store refused to queue is not.
    #[test]
    fn test_an_exec_refused_for_a_store_state_is_waited_out() {
        for code in REFUSALS {
            let raw = format!(
                "-EXECABORT Transaction discarded because of: {code} the store refuses writes\r\n"
            );
            assert!(recoverable(&reply_error(raw.as_bytes())), "{code}");
        }
        assert!(!recoverable(&reply_error(
            b"-EXECABORT Transaction discarded because of previous errors.\r\n"
        )));
    }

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

    /// A commit whose EXEC a watched key's change aborted (the instance
    /// lock's renewal does it every renewal) is sent again, and lands once.
    #[tokio::test]
    async fn test_a_commit_aborted_by_the_lock_renewal_is_sent_again() {
        let (asm, db, node, id) = node_with_visa("fd5a:5052::3586").await;
        db.fire_watch(2);
        let outcome = spawn_disconnect(&asm, node).await.unwrap().unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert_eq!(held(&asm, node, id).await, AFTER);
    }

    /// Once another instance holds the instance lock, a commit does not land
    /// and is not applied: the applier stops.
    #[tokio::test]
    async fn test_a_commit_under_another_instances_lock_stops_the_applier() {
        use crate::db::DbConnection;
        let (asm, db, node, id) = node_with_visa("fd5a:5052::3587").await;
        db.del("lock:vsinstance").await.unwrap();
        db.set("lock:vsinstance", "another-instance").await.unwrap();
        let result = spawn_disconnect(&asm, node).await.unwrap();
        assert!(result.is_err(), "{result:?}");
        assert_eq!(held(&asm, node, id).await, BEFORE);
        assert_eq!(db.get("journal:position").await.unwrap(), None);
        assert!(
            spawn_disconnect(&asm, node).await.unwrap().is_err(),
            "the applier has stopped"
        );
    }

    /// A second process launched with the same identity takes the instance
    /// lock over at startup: the first one's commits no longer pass the
    /// fence, and it stops without applying. The takeover's write fires the
    /// first one's WATCH, so its EXEC answers nil and goes to resolve, which
    /// finds the lock is not its own (the lock value is per process).
    #[tokio::test]
    async fn test_a_second_process_with_the_same_identity_fences_the_first() {
        let (asm, db, node, id) = node_with_visa("fd5a:5052::358a").await;
        let (_second, _event_rx) = new_assembly_on_db(db.clone()).await;
        db.fire_watch(1);
        let result = spawn_disconnect(&asm, node).await.unwrap();
        assert!(result.is_err(), "{result:?}");
        assert_eq!(held(&asm, node, id).await, BEFORE);
    }

    /// A log position some other writer moved stops the applier: its memory
    /// no longer follows the store.
    #[tokio::test]
    async fn test_a_position_moved_by_another_writer_stops_the_applier() {
        use crate::db::DbConnection;
        let (asm, db, node, id) = node_with_visa("fd5a:5052::3588").await;
        db.set("journal:position", "7").await.unwrap();
        let result = spawn_disconnect(&asm, node).await.unwrap();
        assert!(result.is_err(), "{result:?}");
        assert_eq!(held(&asm, node, id).await, BEFORE);
    }

    /// A summary carries the time of the attempt that landed, not of the
    /// first attempt (J1 review).
    #[tokio::test]
    async fn test_a_summary_has_the_time_of_the_attempt_that_landed() {
        let (asm, db, node, _id) = node_with_visa("fd5a:5052::3589").await;
        db.set_key_fault("journal:summaries", FaultMode::Reject);
        let disconnect = spawn_disconnect(&asm, node);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let back = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        db.set_key_fault("journal:summaries", FaultMode::None);
        tokio::time::timeout(Duration::from_secs(10), disconnect)
            .await
            .expect("the disconnect commits once the store is back")
            .unwrap()
            .unwrap();
        let time = asm.journal.page(1, None).operations[0].time;
        assert!(time >= back, "summary time {time} is before {back}");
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
                outcome: Outcome::Applied,
                reply: None,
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

    /// A departure check's disconnect applies only while its check is pending:
    /// once a link came up and dropped it, a later outage's check, with a
    /// grace of its own, is the one that removes the node (local Codex review).
    #[tokio::test]
    async fn test_a_departure_disconnect_needs_its_check_pending() {
        let (asm, _db, node, id) = node_with_visa("fd5a:5052::3569").await;
        let (first, second) = {
            let first = asm.topo_mgr.mark_departure(&node, None).unwrap();
            // A link comes up: the pending check is dropped. Then it goes down.
            assert!(asm.topo_mgr.take_departure(&node, first));
            let second = asm.topo_mgr.mark_departure(&node, None).unwrap();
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

    /// A departure check's disconnect that is refused without a removal drops
    /// its check on the applier, so the next outage schedules a new one: the
    /// check's own task no longer writes the link-state table.
    #[tokio::test]
    async fn test_a_refused_departure_disconnect_drops_its_check() {
        use crate::db::DbConnection;
        let (asm, db, node, _id) = node_with_visa("fd5a:5052::35a7").await;
        dock_adapter(&asm, node, "fd5a:5052::35a8").await;
        db.sadd(&docking_key(&db), "not-an-address").await.unwrap();
        let token = asm.topo_mgr.mark_departure(&node, None).unwrap();
        let request = Disconnect {
            departure: Some(token),
            ..Disconnect::of(node, None, DisconnectReason::Timeout)
        };
        let outcome = disconnect_session(&asm, request, Requester::Service("test"))
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Rejected(_)), "{outcome:?}");
        assert!(
            !asm.topo_mgr.departure_pending(&node, token),
            "the refused check is dropped"
        );
        assert!(
            asm.topo_mgr.mark_departure(&node, None).is_some(),
            "the next outage schedules a new check"
        );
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

    /// The store key of `node`'s docking set, as the fixture wrote it.
    fn docking_key(db: &FakeDb) -> String {
        db.dump(&["node:"])
            .into_keys()
            .find(|key| key.ends_with(":connections"))
            .expect("the fixture docked an adapter")
    }

    /// Dock a fresh adapter at `node`.
    async fn dock_adapter(asm: &Assembly, node: IpAddr, adapter: &str) {
        asm.actor_mgr
            .add_adapter_via_node(
                &crate::test_helpers::make_adapter_actor_defexp(adapter, "adapter-docked"),
                &node,
                &Default::default(),
            )
            .await
            .unwrap();
    }

    /// Shutting the assembly down stops the applier before the instance lock
    /// is released: every shutdown path goes through `Assembly::shutdown`
    /// (PR review: SIGTERM and SIGINT released the lock with the applier
    /// still running).
    #[tokio::test]
    async fn test_shutdown_stops_the_applier() {
        let (asm, db, node, id) = node_with_visa("fd5a:5052::356e").await;
        asm.shutdown().await;
        assert!(
            spawn_disconnect(&asm, node).await.unwrap().is_err(),
            "a shut-down service takes no operation"
        );
        drop(asm);
        assert_eq!(held_after_restart(db, node, id).await, BEFORE);
    }

    /// A docking set the store cannot decode is not waited on: the node's
    /// disconnect is committed as rejected and the applier goes on (PR review).
    #[tokio::test]
    async fn test_an_undecodable_docking_set_rejects_the_disconnect() {
        use crate::db::DbConnection;
        let (asm, db, node, id) = node_with_visa("fd5a:5052::356f").await;
        dock_adapter(&asm, node, "fd5a:5052::3570").await;
        db.sadd(&docking_key(&db), "not-an-address").await.unwrap();
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            disconnect(
                &asm,
                node,
                DisconnectReason::Admin,
                Requester::Service("test"),
            ),
        )
        .await
        .expect("a bad record is not waited on")
        .unwrap();
        assert!(matches!(outcome, Outcome::Rejected(_)), "{outcome:?}");
        let published = asm.journal.page(1, None).operations[0].reason.clone();
        assert!(
            !published.unwrap_or_default().contains("not-an-address"),
            "store contents stay out of the published reason"
        );
        assert_eq!(
            held(&asm, node, id).await,
            Held {
                position: 1,
                ..BEFORE
            }
        );
    }

    /// A command that fails inside the transaction (a key of the wrong type)
    /// may leave the rest of it applied: the commit is not taken as landed,
    /// memory is not changed, and the applier stops rather than go on from a
    /// store it cannot vouch for (PR review).
    #[tokio::test]
    async fn test_a_command_failing_inside_the_commit_stops_the_applier() {
        use crate::db::DbConnection;
        let (asm, db, node, _id) = node_with_visa("fd5a:5052::3571").await;
        let adapter: IpAddr = "fd5a:5052::3572".parse().unwrap();
        dock_adapter(&asm, node, "fd5a:5052::3572").await;
        let key = docking_key(&db);
        db.del(&key).await.unwrap();
        db.set(&key, "a string, not a set").await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            disconnect(
                &asm,
                adapter,
                DisconnectReason::Admin,
                Requester::Service("test"),
            ),
        )
        .await
        .expect("the applier does not retry a failed command");
        assert!(result.is_err(), "{result:?}");
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&adapter)
                .await
                .unwrap()
                .is_some(),
            "memory is not changed"
        );
        assert!(
            spawn_disconnect(&asm, node).await.unwrap().is_err(),
            "the applier has stopped"
        );
    }

    /// A retry of the operation whose commit stopped the applier is refused,
    /// though its outcome record landed with the part of the commit that ran:
    /// the operation was never applied (local Codex review).
    #[tokio::test]
    async fn test_a_retry_of_the_operation_that_stopped_the_applier_is_refused() {
        use crate::db::DbConnection;
        let (asm, db, node, _id) = node_with_visa("fd5a:5052::3585").await;
        db.del("nodes").await.unwrap();
        db.set("nodes", "a string, not a set").await.unwrap();
        let op = Operation::new(
            OpKind::Disconnect(Disconnect::of(node, None, DisconnectReason::Admin)),
            Requester::Service("test"),
        );
        assert!(asm.journal.submit(&asm, op.clone()).await.is_err());
        let retry = asm.journal.submit(&asm, op).await;
        assert!(retry.is_err(), "{retry:?}");
    }

    /// The visas a disconnect that stopped the applier would have revoked are
    /// withheld from delivery until the visa service restarts: memory still
    /// holds them as live, and the store may already hold them revoked (local
    /// Codex review).
    #[tokio::test]
    async fn test_a_halted_disconnect_withholds_its_visas() {
        use crate::db::DbConnection;
        let (asm, db, node, id) = node_with_visa("fd5a:5052::357e").await;
        // The node index is a set; as a string, the node's removal fails in
        // the commit.
        db.del("nodes").await.unwrap();
        db.set("nodes", "a string, not a set").await.unwrap();
        assert!(!asm.visa_mgr.is_withheld(id));

        assert!(spawn_disconnect(&asm, node).await.unwrap().is_err());
        assert!(held(&asm, node, id).await.visa, "memory is not changed");
        assert!(asm.visa_mgr.is_withheld(id), "but the visa is withheld");
    }

    /// An applier that panics between an operation's commit and its apply
    /// has stopped as surely as one a store error stopped: the journal is
    /// halted, so no later submission is taken, and its failure signal is
    /// raised with the reason, which ends the visa service (PR review).
    #[tokio::test]
    async fn test_a_panic_in_the_applier_halts_and_raises_the_failure() {
        let (asm, _db, node, _id) = node_with_visa("fd5a:5052::3590").await;
        race_gate::arm_panic(node, race_gate::Point::AfterCommit);
        let result = tokio::time::timeout(Duration::from_secs(5), spawn_disconnect(&asm, node))
            .await
            .expect("the caller of a panicked applier is answered");
        race_gate::disarm(&node);
        assert!(
            result.unwrap().is_err(),
            "a panicked applier answers no one"
        );
        assert!(asm.journal.halted(), "a panicked applier halts the journal");
        let reason = tokio::time::timeout(Duration::from_secs(1), asm.journal.failed())
            .await
            .expect("a panicked applier raises the failure signal");
        assert!(reason.contains("panicked"), "{reason}");
    }

    /// Break the node index of `db` (a set, made a string), so the next
    /// disconnect of a node lands in part and stops the applier.
    async fn break_the_node_index(db: &FakeDb) {
        use crate::db::DbConnection;
        db.del("nodes").await.unwrap();
        db.set("nodes", "a string, not a set").await.unwrap();
    }

    /// A store error the applier cannot wait out raises the failure signal,
    /// with the reason.
    #[tokio::test]
    async fn test_a_store_error_that_stops_the_applier_raises_the_failure() {
        let (asm, db, node, _id) = node_with_visa("fd5a:5052::3591").await;
        break_the_node_index(&db).await;
        assert!(spawn_disconnect(&asm, node).await.unwrap().is_err());
        let reason = tokio::time::timeout(Duration::from_secs(1), asm.journal.failed())
            .await
            .expect("a store error that stops the applier raises the failure signal");
        assert!(reason.contains("store error"), "{reason}");
    }

    /// [Journal::stop] is a clean shutdown, not a failure: a signal's exit
    /// stays a success.
    #[tokio::test]
    async fn test_stop_raises_no_failure() {
        let (asm, _db, node, _id) = node_with_visa("fd5a:5052::3592").await;
        let outcome = spawn_disconnect(&asm, node).await.unwrap().unwrap();
        assert_eq!(outcome, Outcome::Applied, "the applier ran");
        asm.journal.stop().await;
        let failed = tokio::time::timeout(Duration::from_millis(200), asm.journal.failed()).await;
        assert!(failed.is_err(), "a stop is no failure: {failed:?}");
    }

    /// The instance lock of every test assembly is held under this key.
    const INSTANCE_LOCK_KEY: &str = "lock:vsinstance";

    /// Supervise `asm` as `main` does: one listener that never ends, its
    /// applier's failure signal and an endless other task, with
    /// [Assembly::shutdown] as the release. Returns the exit.
    async fn supervise_assembly(asm: &Arc<Assembly>) -> Option<listeners::CriticalExit> {
        let listener = tokio::spawn(std::future::pending::<Result<(), listeners::ListenerError>>());
        let mut others = tokio::task::JoinSet::new();
        others.spawn(std::future::pending::<()>());
        tokio::time::timeout(
            Duration::from_secs(5),
            listeners::supervise(
                vec![
                    listeners::CriticalTask::listener(listeners::ListenerRole::VsApi, listener),
                    listeners::CriticalTask::applier(asm.journal.failed()),
                ],
                &mut others,
                || asm.shutdown(),
            ),
        )
        .await
        .expect("supervise must return once the applier failed")
    }

    /// An applier that failed before supervision started (it starts at the
    /// first submission, during startup) still ends it: the exit names the
    /// applier, and the instance lock is released.
    #[tokio::test]
    async fn test_an_applier_failure_before_supervision_still_ends_it() {
        use crate::db::DbConnection;
        let (asm, db, node, _id) = node_with_visa("fd5a:5052::3593").await;
        break_the_node_index(&db).await;
        assert!(spawn_disconnect(&asm, node).await.unwrap().is_err());
        assert!(db.exists(INSTANCE_LOCK_KEY).await.unwrap());

        let exit = supervise_assembly(&asm)
            .await
            .expect("a failed applier is an exit");
        assert_eq!(exit.role, listeners::CriticalRole::Applier);
        assert!(exit.to_string().contains("store error"), "{exit}");
        assert!(
            !db.exists(INSTANCE_LOCK_KEY).await.unwrap(),
            "the instance lock is released"
        );
    }

    /// An applier that fails while the visa service is supervised ends it
    /// the same way, with the instance lock released.
    #[tokio::test]
    async fn test_an_applier_failing_under_supervision_ends_it() {
        use crate::db::DbConnection;
        let (asm, db, node, _id) = node_with_visa("fd5a:5052::3594").await;
        break_the_node_index(&db).await;
        let (exit, disconnected) =
            tokio::join!(supervise_assembly(&asm), spawn_disconnect(&asm, node));
        assert!(disconnected.unwrap().is_err());
        let exit = exit.expect("a failed applier is an exit");
        assert_eq!(exit.role, listeners::CriticalRole::Applier);
        assert!(
            !db.exists(INSTANCE_LOCK_KEY).await.unwrap(),
            "the instance lock is released"
        );
    }

    /// A restart after a commit that landed in part: once the store is
    /// repaired (the wrong-typed key removed), a new visa service on it
    /// loads, holds no visa the store holds as revoked, and applies a new
    /// operation.
    #[tokio::test]
    async fn test_a_restart_after_a_partial_commit_loads_and_applies() {
        use crate::db::DbConnection;
        let (asm, db, node, id) = node_with_visa("fd5a:5052::3595").await;
        break_the_node_index(&db).await;
        assert!(spawn_disconnect(&asm, node).await.unwrap().is_err());
        assert!(asm.journal.halted());
        asm.shutdown().await;
        drop(asm);

        // The operator repairs the store: the key of the wrong type goes.
        db.del("nodes").await.unwrap();
        let (restarted, _event_rx) = new_assembly_on_db(db.clone()).await;
        let restarted = Arc::new(restarted);
        assert!(
            restarted
                .visa_mgr
                .get_visa_by_id(id)
                .await
                .unwrap()
                .is_none(),
            "the visa the partial commit revoked in the store is not live"
        );

        let other: IpAddr = "fd5a:5052::3596".parse().unwrap();
        restarted
            .actor_mgr
            .add_node(
                &make_node_actor_defexp("fd5a:5052::3596", "node-other", "[fd5a:5052::1357]:1234"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        let outcome = spawn_disconnect(&restarted, other).await.unwrap().unwrap();
        assert_eq!(outcome, Outcome::Applied, "a new operation applies");
        assert!(
            restarted
                .actor_mgr
                .get_actor_by_zpr_addr(&other)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// The lost-reply twin of the test above: the commit runs in part (the
    /// wrong-typed key's command fails, the rest, the outcome record among
    /// them, lands) and its reply is lost. The outcome record alone would pass
    /// it as landed; the key-type check finds the broken key, and the applier
    /// stops without applying it.
    #[tokio::test]
    async fn test_a_partial_commit_whose_reply_is_lost_stops_the_applier() {
        use crate::db::DbConnection;
        let (asm, db, node, _id) = node_with_visa("fd5a:5052::357c").await;
        let adapter: IpAddr = "fd5a:5052::357d".parse().unwrap();
        dock_adapter(&asm, node, "fd5a:5052::357d").await;
        let key = docking_key(&db);
        db.del(&key).await.unwrap();
        db.set(&key, "a string, not a set").await.unwrap();
        db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            disconnect(
                &asm,
                adapter,
                DisconnectReason::Admin,
                Requester::Service("test"),
            ),
        )
        .await
        .expect("the applier does not wait on a broken store");
        assert!(result.is_err(), "{result:?}");
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&adapter)
                .await
                .unwrap()
                .is_some(),
            "memory is not changed"
        );
        assert!(
            spawn_disconnect(&asm, node).await.unwrap().is_err(),
            "the applier has stopped"
        );
    }

    /// A duplicate submitted while its first attempt is still pending gets
    /// the first attempt's outcome however long it waits, even once the
    /// outcome record has expired: it joins the pending attempt instead of
    /// being queued itself (PR review: one queued past the record's retention
    /// was planned again).
    #[tokio::test]
    async fn test_a_duplicate_of_a_pending_operation_outlives_the_outcome_record() {
        use crate::db::DbConnection;
        let (asm, db, node, _id) = node_with_visa("fd5a:5052::3583").await;
        let blocker = add_second_node(&asm, "fd5a:5052::3584").await;
        let op = Operation::new(
            OpKind::Disconnect(Disconnect::of(node, None, DisconnectReason::Admin)),
            Requester::Service("test"),
        );
        let submit = |op: Operation| {
            let asm = asm.clone();
            tokio::spawn(async move { asm.journal.submit(&asm, op).await })
        };
        let wait = |notify: Arc<tokio::sync::Notify>| async move {
            tokio::time::timeout(Duration::from_secs(5), notify.notified())
                .await
                .expect("the operation must reach its gate")
        };

        // The first attempt parks; an operation queues behind it, then the
        // duplicate behind that.
        let (first_parked, first_resume) = race_gate::arm(node, race_gate::Point::AfterPlan);
        let first = submit(op.clone());
        wait(first_parked).await;
        race_gate::disarm(&node);
        let (blocker_parked, blocker_resume) = race_gate::arm(blocker, race_gate::Point::AfterPlan);
        let blocking = spawn_disconnect(&asm, blocker);
        let duplicate = submit(op.clone());
        tokio::time::sleep(Duration::from_millis(50)).await;

        // The first attempt commits; the applier parks on the next operation
        // while the outcome record expires.
        first_resume.notify_one();
        let first = first.await.unwrap().unwrap();
        wait(blocker_parked).await;
        race_gate::disarm(&blocker);
        db.del(&format!("journal:outcome:{}", op.id)).await.unwrap();
        blocker_resume.notify_one();

        blocking.await.unwrap().unwrap();
        assert_eq!(duplicate.await.unwrap().unwrap(), first);
        assert_eq!(asm.journal.position(), 2, "planned once");
    }

    /// A duplicate that looked for its outcome before the first attempt
    /// committed, and then waited behind more operations than the applier
    /// remembers, still gets the first outcome: nothing is planned twice (PR
    /// review).
    #[tokio::test]
    async fn test_a_long_delayed_duplicate_gets_the_first_outcome() {
        const FILLERS: u32 = 2100;
        let (asm, _db, node, _id) = node_with_visa("fd5a:5052::3573").await;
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

        let fillers: Vec<_> = (0..FILLERS)
            .map(|i| {
                let addr: IpAddr = format!("fd5a:5052:9:{i:x}::1").parse().unwrap();
                let filler = Operation::new(
                    OpKind::Disconnect(Disconnect::of(addr, None, DisconnectReason::Admin)),
                    Requester::Service("test"),
                );
                submit(filler)
            })
            .collect();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while asm.journal.page(1, None).queued < QUEUE_BOUND as u64 {
            assert!(std::time::Instant::now() < deadline, "the queue fills");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let duplicate = submit(op);
        tokio::time::sleep(Duration::from_millis(50)).await;
        resume.notify_one();

        let first = first.await.unwrap().unwrap();
        for filler in fillers {
            filler.await.unwrap().unwrap();
        }
        assert_eq!(duplicate.await.unwrap().unwrap(), first);
        assert_eq!(asm.journal.position(), 1 + u64::from(FILLERS));
    }

    /// A second node at `addr`, beside the fixture's.
    async fn add_second_node(asm: &Assembly, addr: &str) -> IpAddr {
        let node: IpAddr = addr.parse().unwrap();
        asm.actor_mgr
            .add_node(
                &make_node_actor_defexp(addr, "node-356-b", "[fd5a:5052::2356]:1234"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        asm.topo_mgr.add_node(node).unwrap();
        node
    }

    /// The adapter at `adapter` leaves and docks again at `node`: a new
    /// docking at the same address.
    async fn redock(asm: &Assembly, node: IpAddr, adapter: &str) {
        asm.actor_mgr
            .remove_actor_by_zpr_addr(&adapter.parse().unwrap())
            .await
            .unwrap();
        dock_adapter(asm, node, adapter).await;
    }

    /// `caller`'s disconnect of `adapter`, under the authority it has now:
    /// what `notifyDisconnect` reads before it queues the disconnect.
    fn node_asks_to_disconnect(asm: &Assembly, caller: IpAddr, adapter: IpAddr) -> Disconnect {
        Disconnect {
            asked_by: Some(
                disconnect::AskedBy::now(
                    asm,
                    caller,
                    disconnect::session_of(asm, &caller),
                    adapter,
                )
                .expect("in scope"),
            ),
            ..Disconnect::of(adapter, None, DisconnectReason::Admin)
        }
    }

    /// Queue `request` as `caller` and wait for its outcome.
    async fn submit_as(asm: &Arc<Assembly>, caller: IpAddr, request: Disconnect) -> Outcome {
        disconnect_session(asm, request, Requester::Node(caller))
            .await
            .unwrap()
    }

    /// A node's disconnect of an adapter docked at it, decided before the
    /// adapter re-docked at another node, leaves the new docking alone: the
    /// applier checks the caller's authority again in its plan (PR review:
    /// `notifyDisconnect` checks it, then queues).
    #[tokio::test]
    async fn test_a_disconnect_decided_before_a_redock_elsewhere_is_superseded() {
        let (asm, _db, node_a, _id) = node_with_visa("fd5a:5052::3574").await;
        let node_b = add_second_node(&asm, "fd5a:5052::3575").await;
        let adapter: IpAddr = "fd5a:5052::3576".parse().unwrap();
        dock_adapter(&asm, node_a, "fd5a:5052::3576").await;
        let request = node_asks_to_disconnect(&asm, node_a, adapter);
        redock(&asm, node_b, "fd5a:5052::3576").await;

        let outcome = submit_as(&asm, node_a, request).await;
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert_eq!(
            asm.actor_mgr.get_docking_node_for_adapter(&adapter),
            Some(node_b)
        );
    }

    /// The same, for an adapter that re-docked at the same node: the new
    /// docking is a different one, though it has the same node and no session
    /// stamp to tell it apart.
    #[tokio::test]
    async fn test_a_disconnect_decided_before_a_redock_at_the_same_node_is_superseded() {
        let (asm, _db, node, _id) = node_with_visa("fd5a:5052::3577").await;
        let adapter: IpAddr = "fd5a:5052::3578".parse().unwrap();
        dock_adapter(&asm, node, "fd5a:5052::3578").await;
        let request = node_asks_to_disconnect(&asm, node, adapter);
        redock(&asm, node, "fd5a:5052::3578").await;

        let outcome = submit_as(&asm, node, request).await;
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert_eq!(
            asm.actor_mgr.get_docking_node_for_adapter(&adapter),
            Some(node)
        );
    }

    /// An adapter gone from the store and memory but still docked (what a
    /// removal cancelled after its detached actor write left behind, before
    /// actor writes became part of a journal operation): its disconnect
    /// clears that docking, in the store and in memory (PR review: the
    /// absent-actor plan left both behind).
    #[tokio::test]
    async fn test_a_disconnect_of_an_absent_docked_adapter_clears_its_docking() {
        let (asm, db, node, _id) = node_with_visa("fd5a:5052::3581").await;
        let adapter: IpAddr = "fd5a:5052::3582".parse().unwrap();
        dock_adapter(&asm, node, "fd5a:5052::3582").await;
        // What a removal cancelled after its detached actor write leaves:
        // the actor record gone, its docking not.
        {
            let actor_writes = asm.actor_mgr.hold_actor_writes().await;
            let removal = actor_writes.plan_removal(&[adapter]);
            db.atomic_pipeline(&actor_writes.ops(&removal).unwrap())
                .await
                .unwrap();
            actor_writes.apply(removal);
        }
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&adapter)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            asm.actor_mgr.get_docking_node_for_adapter(&adapter),
            Some(node)
        );

        let outcome = disconnect(
            &asm,
            adapter,
            DisconnectReason::Admin,
            Requester::Service("test"),
        )
        .await
        .unwrap();
        assert_eq!(outcome, Outcome::Applied);
        assert_eq!(asm.actor_mgr.get_docking_node_for_adapter(&adapter), None);
        assert!(
            !db.dump(&["node:"])
                .into_iter()
                .any(|(key, members)| key.ends_with(":connections") && members.contains("3582")),
            "the store's docking member is gone too"
        );
    }

    /// A node's disconnect asked in a session of the node that has since
    /// ended is superseded: the node's new session did not ask for it (local
    /// Codex review).
    #[tokio::test]
    async fn test_a_disconnect_asked_in_an_ended_session_of_the_node_is_superseded() {
        let (asm, _db, node, _id) = node_with_visa("fd5a:5052::357f").await;
        let adapter: IpAddr = "fd5a:5052::3580".parse().unwrap();
        dock_adapter(&asm, node, "fd5a:5052::3580").await;
        let mut request = node_asks_to_disconnect(&asm, node, adapter);
        if let Some(asked_by) = request.asked_by.as_mut() {
            asked_by.session = Some("1-ended".into());
        }

        let outcome = submit_as(&asm, node, request).await;
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert_eq!(
            asm.actor_mgr.get_docking_node_for_adapter(&adapter),
            Some(node)
        );
    }

    /// A node's disconnect of an adapter that is still docked at it as it was
    /// is carried out.
    #[tokio::test]
    async fn test_a_node_disconnects_the_adapter_docked_at_it() {
        let (asm, _db, node, _id) = node_with_visa("fd5a:5052::3579").await;
        let adapter: IpAddr = "fd5a:5052::357a".parse().unwrap();
        dock_adapter(&asm, node, "fd5a:5052::357a").await;
        let request = node_asks_to_disconnect(&asm, node, adapter);

        assert_eq!(submit_as(&asm, node, request).await, Outcome::Applied);
        assert_eq!(asm.actor_mgr.get_docking_node_for_adapter(&adapter), None);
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

    /// What "A commit lands whole or the applier stops"
    /// (docs/VS_CONTROL_JOURNAL.md) relies on, checked against a real ValKey:
    /// (a) a commit with a command on a key of the wrong kind comes back as an
    /// error the applier does not wait out; (b) a commit the server refuses
    /// for want of memory is refused whole, with none of its keys changed.
    ///
    /// Run with `cargo test -p vs --bin vs -- --ignored
    /// journal::tests::valkey_commit_errors --nocapture`.
    #[tokio::test]
    #[ignore = "needs valkey-server"]
    async fn valkey_commit_errors() {
        use redis::AsyncCommands;
        let valkey = start_valkey();
        let client = redis::Client::open(format!("redis://127.0.0.1:{}/", valkey.port)).unwrap();
        let mut conn = redis::aio::ConnectionManager::new(client.clone())
            .await
            .unwrap();
        let db = crate::db::RedisDb::new(client, conn.clone());
        let sadd = |key: &str| DbOp::SAdd {
            set_key: key.to_string(),
            member: "m".to_string(),
        };
        let hset = |key: &str| DbOp::HSet {
            hash_key: key.to_string(),
            field: "f".to_string(),
            value: "v".to_string(),
        };

        // (a) A key of the wrong kind.
        let _: () = conn.set("wrong", "a string").await.unwrap();
        let err = db
            .atomic_pipeline(&[sadd("before"), sadd("wrong"), hset("after")])
            .await
            .expect_err("a command on a key of the wrong kind fails the commit");
        println!("(a) error: {err:?}");
        assert!(!recoverable(&StoreError::from(err)), "not waited out");
        let types = db
            .key_types(&["before".into(), "wrong".into(), "after".into()])
            .await
            .unwrap();
        println!("(a) key kinds after: {types:?} (EXEC does not roll back)");

        // (b) No memory to write in.
        let _: () = redis::cmd("CONFIG")
            .arg("SET")
            .arg("maxmemory-policy")
            .arg("noeviction")
            .query_async(&mut conn)
            .await
            .unwrap();
        let _: () = redis::cmd("CONFIG")
            .arg("SET")
            .arg("maxmemory")
            .arg("1")
            .query_async(&mut conn)
            .await
            .unwrap();
        let err = db
            .atomic_pipeline(&[
                sadd("oom-set"),
                hset("oom-hash"),
                DbOp::SetBin {
                    key: "oom-bin".to_string(),
                    value: b"v".to_vec(),
                },
            ])
            .await
            .expect_err("a commit with no memory to write in fails");
        println!("(b) error: {err:?}");
        assert!(
            recoverable(&StoreError::from(err)),
            "a store out of memory is waited out"
        );
        let types = db
            .key_types(&["oom-set".into(), "oom-hash".into(), "oom-bin".into()])
            .await
            .unwrap();
        println!("(b) key kinds after: {types:?}");
        assert_eq!(types, ["none", "none", "none"], "refused whole");

        // (c) The same refusal of the applier's own commit, which goes out
        // under a watch and reads EXEC's answer itself (`exec_fenced`).
        let err = db
            .fenced_commit(
                &[("journal:position".to_string(), None)],
                &[],
                &[sadd("oom-fenced")],
            )
            .await
            .expect_err("a fenced commit with no memory to write in fails");
        println!("(c) error: {err:?}");
        assert!(
            recoverable(&StoreError::from(err)),
            "a fenced commit refused for want of memory is waited out"
        );
        assert_eq!(
            db.key_types(&["oom-fenced".into()]).await.unwrap(),
            ["none"]
        );
    }

    /// The commit fence of docs/VS_CONTROL_JOURNAL.md ("A commit is
    /// conditional on the state it expects"), against a real ValKey:
    /// (a) an EXEC still in flight on a connection the applier gave up on is
    /// aborted once a later attempt has landed; (b) a renewal of the instance
    /// lock between the read and the EXEC aborts it, and nothing applies;
    /// (c) a lock held by another instance stops the commit before anything is
    /// sent; (d) a connection that drops between the WATCH and the EXEC is not
    /// reconnected under the EXEC, which never runs unwatched; (e) a fenced
    /// key of the wrong kind fails the commit; (f) a late EXEC that names the
    /// record it writes is aborted by a later write of that record.
    ///
    /// Run with `cargo test -p vs --bin vs -- --ignored
    /// journal::tests::valkey_commit_fence --nocapture`.
    #[tokio::test]
    #[ignore = "needs valkey-server"]
    async fn valkey_commit_fence() {
        use crate::db::{Fenced, exec_fenced, watch_fence};
        use redis::AsyncCommands;
        let valkey = start_valkey();
        let client = redis::Client::open(format!("redis://127.0.0.1:{}/", valkey.port)).unwrap();
        let mut conn = redis::aio::ConnectionManager::new(client.clone())
            .await
            .unwrap();
        let db = crate::db::RedisDb::new(client, conn.clone());
        let _: () = conn.set("lock:vsinstance", "me").await.unwrap();
        let fence = |position: Option<&str>| {
            vec![
                ("journal:position".to_string(), position.map(str::to_string)),
                ("lock:vsinstance".to_string(), Some("me".to_string())),
            ]
        };
        let write = |key: &str, position: &str| {
            vec![
                DbOp::SetBin {
                    key: key.to_string(),
                    value: b"v".to_vec(),
                },
                DbOp::SetBin {
                    key: "journal:position".to_string(),
                    value: position.as_bytes().to_vec(),
                },
            ]
        };
        let reader = conn.clone();
        let exists = |key: &'static str| {
            let mut reader = reader.clone();
            async move { reader.exists::<_, bool>(key).await.unwrap() }
        };

        // (a) The old attempt has its watch set; the resend lands first.
        let mut old = db.open_applier_conn().await.unwrap();
        assert!(watch_fence(&mut old, &fence(None), &[]).await.unwrap());
        assert_eq!(
            db.fenced_commit(&fence(None), &[], &write("resent", "1"))
                .await
                .unwrap(),
            Fenced::Landed
        );
        assert_eq!(
            exec_fenced(&mut old, &write("late", "1")).await.unwrap(),
            Fenced::Aborted,
            "the late EXEC is aborted"
        );
        assert!(exists("resent").await && !exists("late").await);

        // (b) The lock is renewed between the read and the EXEC.
        let mut renewed = db.open_applier_conn().await.unwrap();
        assert!(
            watch_fence(&mut renewed, &fence(Some("1")), &[])
                .await
                .unwrap()
        );
        let _: () = conn.pexpire("lock:vsinstance", 90_000).await.unwrap();
        assert_eq!(
            exec_fenced(&mut renewed, &write("renewed", "2"))
                .await
                .unwrap(),
            Fenced::Aborted
        );
        assert!(!exists("renewed").await);

        // (c) Another instance holds the lock.
        let _: () = conn.set("lock:vsinstance", "another").await.unwrap();
        assert_eq!(
            db.fenced_commit(&fence(Some("1")), &[], &write("foreign", "2"))
                .await
                .unwrap(),
            Fenced::Moved
        );
        assert!(!exists("foreign").await);
        let _: () = conn.set("lock:vsinstance", "me").await.unwrap();

        // (d) The connection drops between the WATCH and the EXEC.
        let mut dropped = db.open_applier_conn().await.unwrap();
        let id: i64 = redis::cmd("CLIENT")
            .arg("ID")
            .query_async(&mut dropped)
            .await
            .unwrap();
        assert!(
            watch_fence(&mut dropped, &fence(Some("1")), &[])
                .await
                .unwrap()
        );
        let _: () = redis::cmd("CLIENT")
            .arg("KILL")
            .arg("ID")
            .arg(id)
            .query_async(&mut conn)
            .await
            .unwrap();
        let sent = exec_fenced(&mut dropped, &write("unwatched", "2")).await;
        println!("(d) EXEC on the dropped connection: {sent:?}");
        assert!(sent.is_err(), "not reconnected under the EXEC");
        assert!(!exists("unwatched").await);
        // The next commit opens a connection of its own, and lands.
        assert_eq!(
            db.fenced_commit(&fence(Some("1")), &[], &write("next", "2"))
                .await
                .unwrap(),
            Fenced::Landed
        );

        // (e) A fenced key of the wrong kind is not taken for an absent one.
        let _: () = conn.del("journal:position").await.unwrap();
        let _: () = conn.hset("journal:position", "f", "v").await.unwrap();
        let wrong = db
            .fenced_commit(&fence(None), &[], &write("wrong", "3"))
            .await;
        println!("(e) a hash at the position key: {wrong:?}");
        assert!(wrong.is_err(), "a wrong-kind fence key fails the commit");
        assert!(!exists("wrong").await);

        // (f) A write in flight on a connection given up on names the record
        // it writes: a later write of that record aborts it, though neither
        // the position nor the lock moved, and whether the record was
        // rewritten or deleted.
        let record = |value: &str| {
            [DbOp::SetBin {
                key: "record".to_string(),
                value: value.as_bytes().to_vec(),
            }]
        };
        let lock = &fence(None)[1..];
        for newer in [record("newer"), [DbOp::Del("record".to_string())]] {
            let _: () = conn.set("record", "older").await.unwrap();
            let mut late = db.open_applier_conn().await.unwrap();
            assert!(watch_fence(&mut late, lock, &["record"]).await.unwrap());
            assert_eq!(
                db.fenced_commit(lock, &["record"], &newer).await.unwrap(),
                Fenced::Landed
            );
            assert_eq!(
                exec_fenced(&mut late, &record("late")).await.unwrap(),
                Fenced::Aborted
            );
            let left: Option<String> = conn.get("record").await.unwrap();
            assert_ne!(left.as_deref(), Some("late"));
        }
    }

    /// The instance lock's scripts against a real ValKey: the value is per
    /// process; a startup acquire takes over a lock of the same identity and
    /// refuses another identity's; renewal and release act only on the full
    /// value, and renewal never takes a lock over; and a takeover between a
    /// commit's read and its EXEC aborts the EXEC.
    ///
    /// Run with `cargo test -p vs --bin vs -- --ignored
    /// journal::tests::valkey_instance_lock --nocapture`.
    #[tokio::test]
    #[ignore = "needs valkey-server"]
    async fn valkey_instance_lock() {
        use crate::db::{Fenced, LockAcquired, LockType, exec_fenced, watch_fence};
        use redis::AsyncCommands;
        let valkey = start_valkey();
        let client = redis::Client::open(format!("redis://127.0.0.1:{}/", valkey.port)).unwrap();
        let mut conn = redis::aio::ConnectionManager::new(client.clone())
            .await
            .unwrap();
        let db = crate::db::RedisDb::new(client, conn.clone());
        let lock = |ident: &str| {
            LockDescriptor::new(
                LockType::VsInstance,
                ident.to_string(),
                Duration::from_secs(60),
            )
        };
        let held = |conn: &mut redis::aio::ConnectionManager| {
            let mut conn = conn.clone();
            async move {
                conn.get::<_, Option<String>>("lock:vsinstance")
                    .await
                    .unwrap()
            }
        };

        // An absent lock is taken, with this process's value.
        let earlier = lock("vs-a");
        assert_eq!(
            db.acquire_lock(&earlier).await.unwrap(),
            LockAcquired::Taken
        );
        assert_eq!(held(&mut conn).await.as_deref(), Some(earlier.value()));
        assert!(db.renew_lock(&earlier).await.unwrap());

        // Another identity is refused.
        assert_eq!(
            db.acquire_lock(&lock("vs-b")).await.unwrap(),
            LockAcquired::Refused
        );

        // A same-identity start takes over, and fires a commit's WATCH.
        let fence = |lock: &LockDescriptor| {
            vec![
                ("journal:position".to_string(), None),
                (
                    "lock:vsinstance".to_string(),
                    Some(lock.value().to_string()),
                ),
            ]
        };
        let write = vec![DbOp::SetBin {
            key: "taken-over".to_string(),
            value: b"v".to_vec(),
        }];
        let mut old = db.open_applier_conn().await.unwrap();
        assert!(watch_fence(&mut old, &fence(&earlier), &[]).await.unwrap());
        let later = lock("vs-a");
        assert_eq!(
            db.acquire_lock(&later).await.unwrap(),
            LockAcquired::TakenOver
        );
        assert_eq!(
            exec_fenced(&mut old, &write).await.unwrap(),
            Fenced::Aborted,
            "the takeover aborts the earlier process's EXEC"
        );
        assert!(!conn.exists::<_, bool>("taken-over").await.unwrap());
        assert_eq!(
            db.fenced_commit(&fence(&earlier), &[], &write)
                .await
                .unwrap(),
            Fenced::Moved,
            "and its next commit is not sent"
        );

        // The earlier process can neither renew nor release the new lock.
        assert!(!db.renew_lock(&earlier).await.unwrap());
        assert!(!db.release_lock(&earlier).await.unwrap());
        assert_eq!(held(&mut conn).await.as_deref(), Some(later.value()));

        // A renewal never takes a lock: not an absent one either.
        assert!(db.release_lock(&later).await.unwrap());
        assert!(!db.renew_lock(&earlier).await.unwrap());
        assert_eq!(held(&mut conn).await, None);
    }

    /// The network the measurements run on, against a real ValKey (`valkey`),
    /// under the policy `policy` (a container): 10,000 actors -- 100 nodes
    /// with 99 adapters each, one visa per adapter -- stored the way the old
    /// paths store them. Returns the assembly, the nodes and the adapters.
    async fn measurement_network(
        valkey: &ValKey,
        policy: Vec<u8>,
    ) -> (Arc<Assembly>, Vec<libeval::actor::Actor>, Vec<IpAddr>) {
        use crate::assembly::tests::new_assembly_on;
        use crate::test_helpers::make_adapter_actor_defexp;
        use libeval::eval_result::{Direction, Hit};
        use libeval::route::Route;
        use std::time::SystemTime;
        use zpr::vsapi_types::PacketDesc;
        const NODES: u16 = 100;
        const ADAPTERS: u16 = 99;

        let client = redis::Client::open(format!("redis://127.0.0.1:{}/", valkey.port)).unwrap();
        let conn = redis::aio::ConnectionManager::new(client.clone())
            .await
            .unwrap();
        let db: Arc<dyn DbConnection> = Arc::new(crate::db::RedisDb::new(client, conn));
        let (asm, event_rx) =
            new_assembly_on(db, None, Some(policy), std::path::PathBuf::from(".")).await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);

        let mut nodes = Vec::new();
        let mut adapters = Vec::new();
        for n in 0..NODES {
            let node = format!("fd5a:5052:{:x}::1", 0x7000 + n);
            let node_addr: IpAddr = node.parse().unwrap();
            let substrate = format!("[fd5a:5052:{:x}::2]:1234", 0x8000 + n);
            let node_actor = make_node_actor_defexp(&node, &format!("node-{n}"), &substrate);
            asm.actor_mgr
                .add_node(&node_actor, false, &Default::default())
                .await
                .unwrap();
            nodes.push(node_actor);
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
                        asm.journal.mark.read().start(),
                    )
                    .await
                    .unwrap();
                adapters.push(adapter.parse::<IpAddr>().unwrap());
            }
        }
        (asm, nodes, adapters)
    }

    /// The policy the throughput and rejoin measurements run under: empty.
    fn measurement_policy() -> Vec<u8> {
        crate::assembly::tests::make_policy("2024-01-01T00:00:00Z", 1, Some("meta"))
    }

    /// A policy install on the 10,000-actor network ([measurement_network])
    /// against a real ValKey (zl-zipline#358, plan "Measurements"). The
    /// network runs under a policy that approves every node and allows no
    /// flow; the install replaces it with another version of the same rules.
    /// So the plan judges all 100 nodes and all 9,900 live visas, keeps every
    /// node and revokes every visa (none is allowed): the commit writes a
    /// revoke record for each. That is the costliest install that keeps the
    /// nodes. The install logs its plan, commit and apply times, printed
    /// here; the scope `All` mark is up from the start of its plan to the
    /// end of its apply. The target is the tightest node timeout on a call
    /// the applier carries out: a relay's `requestBootstrapVisas`, 5 s
    /// (`libnode::vsconn::BOOTSTRAP_VISAS_TIMEOUT`); a join's
    /// `authenticate` waits 30 s.
    ///
    /// Run with `cargo test --release -p vs --bin vs -- --ignored
    /// journal::tests::measure_policy_install --nocapture`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "measurement: needs valkey-server, run in release"]
    async fn measure_policy_install() {
        use crate::event_mgr::tests::make_node_join_policy_version;
        use std::time::Instant;
        const TARGET: Duration = Duration::from_secs(5);
        let valkey = start_valkey();
        let (asm, nodes, adapters) =
            measurement_network(&valkey, make_node_join_policy_version(None, 1)).await;
        // From here on, so the install's own lines are printed: its plan,
        // commit and apply times among them.
        let _log = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_test_writer()
            .try_init();
        let started = Instant::now();
        install::tests::install_policy(&asm, make_node_join_policy_version(None, 2)).await;
        let elapsed = started.elapsed();
        println!(
            "policy install: {} nodes, {} adapters, {} live visas judged in {elapsed:?}, prepare and queue included (target {TARGET:?})",
            nodes.len(),
            adapters.len(),
            adapters.len()
        );
        assert!(
            nodes.iter().all(|node| asm
                .actor_mgr
                .adapters_docked_at(node.get_zpr_addr().unwrap())
                .len()
                == 99),
            "the install keeps every node and its adapters"
        );
        let mut revoked = 0;
        for node in &nodes {
            let node = node.get_zpr_addr().unwrap();
            revoked += asm
                .visa_mgr
                .get_pending_revoke_visa_ids_for_node(node)
                .await
                .unwrap()
                .len();
        }
        assert_eq!(revoked, adapters.len(), "the install revokes every visa");
        assert!(elapsed < TARGET, "{elapsed:?} misses the target {TARGET:?}");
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
        use std::time::Instant;
        const OPS: usize = 3_000;
        const TARGET: f64 = 850.0;

        let valkey = start_valkey();
        let (asm, _nodes, mut adapters) = measurement_network(&valkey, measurement_policy()).await;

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
                        asked_by: None,
                        due: None,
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

    /// A rejoin storm against a real ValKey (zl-zipline#357, plan
    /// "Measurements"): every node of the 10,000-actor network
    /// ([measurement_network]) joins again at once, queued together. Each
    /// node rejoins with a fresh connect (`ctype=Reset`), the costliest kind:
    /// its plan tears down its 99 docked adapters and their visas, and its
    /// commit writes all of it. The applier runs one join at a time, so the
    /// mean is each join's plan, commit and apply.
    ///
    /// Run with `cargo test --release -p vs --bin vs -- --ignored
    /// journal::tests::measure_rejoin_storm --nocapture`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "measurement: needs valkey-server, run in release"]
    async fn measure_rejoin_storm() {
        use std::time::Instant;
        let valkey = start_valkey();
        let (asm, nodes, _adapters) = measurement_network(&valkey, measurement_policy()).await;
        let joins = nodes.len();
        let addrs: Vec<IpAddr> = nodes
            .iter()
            .map(|node| *node.get_zpr_addr().unwrap())
            .collect();
        let started = Instant::now();
        let tasks: Vec<_> = nodes
            .into_iter()
            .map(|node| {
                let asm = asm.clone();
                tokio::spawn(async move { join::tests::join_actor(&asm, &node, false).await })
            })
            .collect();
        for task in tasks {
            task.await.unwrap().unwrap().expect("the rejoin applies");
        }
        let elapsed = started.elapsed();
        println!(
            "rejoin storm: {joins} fresh joins of nodes with 99 adapters each in {elapsed:?}: {:?} per join",
            elapsed / joins as u32
        );
        assert_eq!(asm.journal.position(), joins as u64);
        assert!(
            addrs
                .iter()
                .all(|node| asm.actor_mgr.adapters_docked_at(node).is_empty()),
            "every rejoin tore its adapters down"
        );
    }

    /// An administrative request's identity is the caller's, scoped to its
    /// API key's owner: the same owner and name are the same operation, and
    /// another owner with the same name is another one, so no caller can
    /// read or replay another's outcome. The owner and the name are kept
    /// apart, so moving characters from one to the other names another
    /// operation, and no admin identity is a minted one.
    #[test]
    fn test_an_admin_identity_is_scoped_to_its_owner() {
        let ours = OpId::of_admin("alice", "retry-1");
        assert_eq!(ours, OpId::of_admin("alice", "retry-1"));
        assert_ne!(ours, OpId::of_admin("bob", "retry-1"));
        assert_ne!(
            OpId::of_admin("ab", "c"),
            OpId::of_admin("a", "bc"),
            "the owner and the name do not run together"
        );
        assert_ne!(ours.0.get_version_num(), OpId::mint().0.get_version_num());
    }

    /// A node's request identity is scoped to its CN: the same bytes from
    /// another node name another operation, and no node identity is an
    /// admin one with the same parts.
    #[test]
    fn test_a_node_identity_is_scoped_to_its_cn() {
        let wire = [7u8; 16];
        let ours = OpId::of_node("zode-a.zpr", &wire);
        assert_eq!(ours, OpId::of_node("zode-a.zpr", &wire));
        assert_ne!(ours, OpId::of_node("zode-b.zpr", &wire));
        assert_ne!(ours, OpId::of_node("zode-a.zpr", &[8u8; 16]));
        let wire_text = std::str::from_utf8(&wire).unwrap();
        assert_ne!(ours, OpId::of_admin("zode-a.zpr", wire_text));
    }

    /// An administrative request retried with the same identity gets the
    /// recorded outcome and is not applied again; the same identity under
    /// another owner is another operation.
    #[tokio::test]
    async fn test_an_admin_retry_gets_the_recorded_outcome() {
        let (asm, _db, node, _visa) = node_with_visa("fd5a:5052::3591").await;
        let op = |owner: &str| Operation {
            id: OpId::of_admin(owner, "retry-1"),
            by: Requester::Admin(owner.to_string()),
            kind: OpKind::Disconnect(Disconnect::of(node, None, DisconnectReason::Admin)),
        };
        let first = asm.journal.submit(&asm, op("alice")).await.unwrap();
        let again = asm.journal.submit(&asm, op("alice")).await.unwrap();
        assert_eq!(again, first, "the retry gets the recorded outcome");
        assert_eq!(asm.journal.position(), 1, "and is not applied again");
        let other = asm.journal.submit(&asm, op("bob")).await.unwrap();
        assert_eq!(other.position, 2, "another owner's is another operation");
        assert_eq!(
            asm.journal.page(1, None).operations[0].requested_by,
            "admin bob"
        );
    }
}
