//! The housekeeper (`docs/VS_CONTROL_JOURNAL.md`, "The housekeeper";
//! org-zpr/zl-zipline#360): the control path's background worker. It reads
//! state and queues operations, and writes nothing itself: even the removal
//! of a re-authentication obligation every connected actor has met is an
//! operation ([journal::PruneReauth]).
//!
//! It keeps two kinds of deadline:
//!
//! - **Authentication expiry** ([sweep_expired_auths]): an adapter whose
//!   authentication has expired is queued as a disconnect naming its session
//!   and the expiry it was found past ([journal::Due::AuthExpired]).
//! - **Re-authentication after a policy install** ([sweep_reauth_obligations],
//!   zipline#123): an actor that has not re-authenticated under the
//!   install's generation by its deadline is queued as a disconnect naming
//!   its session and the generation it owes ([journal::Due::Reauth]).
//!
//! - **Attribute change deadlines** ([sweep_change_deadlines]): what an
//!   actor holds from a trusted service still unknown past the deadline an
//!   invalidation stored ([crate::freshness]) is queued as an
//!   [journal::AttributesUnknown], which revokes the visas that relied on it.
//!
//! It also runs the attribute refresher ([crate::attr_refresh]) beside them.
//!
//! A renewal or a re-authentication that lands before such a disconnect is
//! applied supersedes it. An adapter's disconnect asks the node it was docked
//! at to drop its authentication. An actor that still owes a
//! re-authentication inside its window is asked again once per cadence by an
//! operation, one per node ([journal::AskReauth]), whose plan decides from
//! what is held which actors of the node's session the read named still owe
//! it. Both are desired state the node's VSS worker sends until the node acks it
//! ([crate::node_auth]), so the worker is the one sender of authentication
//! requests.
//!
//! One timer drives both: the housekeeper sleeps until the earliest deadline
//! still to come, or until its cadence, whichever is first
//! ([spawn_housekeeper]). Writes wake it at the write point ([Wake]): every
//! committed actor write that leaves an authentication expiry earlier than
//! that deadline, or that lands while a pass runs, wakes it from the actor
//! store itself, whichever path wrote the actor; a policy install wakes it
//! for its re-authentication deadline, and an invalidation for its change
//! deadlines. Each pass is a plain async fn, so tests drive single
//! passes directly. Expired nodes are out of scope (operator decision on
//! zipline#44): they are culled at startup by `actor_mgr::refresh_state`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use libeval::actor::Actor;
use libeval::attribute::key;
use zpr::vsapi::v1::DisconnectReason;

use crate::assembly::Assembly;
use crate::config;
use crate::connection_control::actor_session;
use crate::db;
use crate::error::ServiceError;
use crate::journal::{self, Disconnect, Due, Outcome, Requester};
use crate::logging::targets::ACTOR;
use crate::node_auth::AuthRequest;

/// How soon the housekeeper looks again at a deadline whose disconnect was
/// refused or could not be queued.
const RETRY_AFTER: Duration = Duration::from_secs(1);

/// Who the journal names as asking for the housekeeper's operations.
const REQUESTER: Requester = Requester::Service("housekeeper");

/// Wakes the housekeeper before its next deadline. Every committed actor
/// write passes the authentication expiry of each actor it sets to
/// [Wake::wake_if_before], at the one point the actor image changes (the
/// actor store's expiry hook, installed where the visa service is
/// assembled), so no writer has to remember to. A policy install, whose
/// re-authentication deadline is not an actor write, calls [Wake::wake].
/// One per visa service, in the [Assembly] as `housekeeper`.
#[derive(Default)]
pub struct Wake {
    notify: tokio::sync::Notify,
    /// The deadline the housekeeper sleeps until, in milliseconds since the
    /// Unix epoch, or [Wake::IN_PASS] while it is in a pass (and before its
    /// first one).
    sleeping_until: AtomicU64,
}

impl Wake {
    /// A wake for the housekeeper of `store`: every write to the store
    /// passes it the authentication expiries it set
    /// ([db::ActorRepo::on_auth_expiry]).
    pub fn for_store(store: &db::ActorRepo) -> Arc<Wake> {
        let wake = Arc::new(Wake::default());
        let hook = Arc::clone(&wake);
        store.on_auth_expiry(move |expiry| hook.wake_if_before(expiry));
        wake
    }

    /// [Wake::sleeping_until] while the housekeeper is in a pass: it may
    /// already have read an actor a write changes, so every write wakes it.
    const IN_PASS: u64 = 0;

    /// Wake the housekeeper to look at its deadlines now. A wake while it is
    /// in a pass is kept, so it looks again once that pass ends.
    pub fn wake(&self) {
        self.notify.notify_one();
    }

    /// Wake the housekeeper if `at` (an authentication expiry a write just
    /// set) is earlier than the deadline it sleeps until, or if it is in a
    /// pass. A later time needs no wake: the housekeeper reads every actor
    /// again at its deadline. Synchronous and memory only, as the actor
    /// store's hook must be.
    pub fn wake_if_before(&self, at: SystemTime) {
        let until = self.sleeping_until.load(Ordering::SeqCst);
        if until == Self::IN_PASS || millis_since_epoch(at) < until {
            self.wake();
        }
    }

    /// The housekeeper starts a pass: every write wakes it until it sleeps
    /// again.
    fn pass_started(&self) {
        self.sleeping_until.store(Self::IN_PASS, Ordering::SeqCst);
    }

    /// The housekeeper is about to sleep until `at`: only a write that sets
    /// an earlier expiry wakes it.
    pub(crate) fn sleeping_until(&self, at: SystemTime) {
        // Never IN_PASS: a deadline at the epoch itself is the first
        // millisecond after it.
        let at = millis_since_epoch(at).max(Self::IN_PASS + 1);
        self.sleeping_until.store(at, Ordering::SeqCst);
    }
}

/// `at` in whole milliseconds since the Unix epoch; 0 for an earlier time.
fn millis_since_epoch(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// What one expiry pass did, for logging and tests.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SweepStats {
    /// Actors examined.
    pub checked: usize,
    /// Expired actors disconnected.
    pub revoked: usize,
    /// Expired actors left for the next pass: their disconnect was refused
    /// or could not be queued.
    pub deferred: usize,
    /// When the pass should run again: the earliest expiry still to come, or
    /// a retry of a deferred one.
    pub next: Option<SystemTime>,
}

/// What one reauth-obligation pass did (zipline#123), for logging and tests.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ReauthSweepStats {
    /// Pending obligations considered.
    pub obligations: usize,
    /// Obligations pruned as satisfied (every connected actor at or past V).
    pub pruned: usize,
    /// Actors still inside their window the pass read as owing a re-auth,
    /// at the nodes whose ask applied (recorded to be asked again).
    pub requested: usize,
    /// Actors disconnected for missing the deadline (a node's disconnect
    /// also removes its docked adapters).
    pub revoked: usize,
    /// Overdue actors left for the next pass: their disconnect was refused
    /// or could not be queued.
    pub deferred: usize,
    /// When the pass should run again: the earliest deadline still to come,
    /// or a retry of a deferred actor.
    pub next: Option<SystemTime>,
}

/// The earlier of two optional times.
fn earliest(a: Option<SystemTime>, b: Option<SystemTime>) -> Option<SystemTime> {
    a.into_iter().chain(b).min()
}

/// Queue an [journal::AttributesUnknown] for each change deadline that has
/// passed ([crate::freshness::Freshness::due]), naming the actor's session as
/// read, and wait for each outcome. Its plan supersedes it if the
/// attributes are fresh by then. Returns the earliest deadline still to
/// come, or a retry after [RETRY_AFTER] if one passed could not be carried
/// out (refused, or not queued): it stays stored.
pub(crate) async fn sweep_change_deadlines(asm: &Arc<Assembly>) -> Option<SystemTime> {
    let (due, mut next) = asm.freshness.due(SystemTime::now());
    let reader = asm.actor_mgr.actor_reader();
    for (actor, deadline) in due {
        let session = reader
            .get_actor_by_zpr_addr(&actor)
            .ok()
            .and_then(|stored| actor_session(&stored).map(str::to_string));
        let request = journal::AttributesUnknown {
            actor,
            session,
            deadline,
        };
        let failed = match journal::attributes_unknown(asm, request, REQUESTER).await {
            Ok(Outcome::Rejected(why)) => why,
            // The session moved between the read and the plan: the deadline
            // stays, for the new session.
            Ok(Outcome::Superseded(why)) if why == journal::refresh::SESSION_MOVED => why,
            Ok(_) => continue,
            Err(e) => e.to_string(),
        };
        // The deadline stays stored: look at it again soon, not at the
        // cadence.
        warn!(target: ACTOR, "attribute change deadline of {actor}: not carried out: {failed}; retrying");
        next = earliest(next, Some(SystemTime::now() + RETRY_AFTER));
    }
    next
}

/// Store the change deadlines a start owes, before the housekeeper runs:
/// freshness is memory only, so what every actor holds from a trusted
/// service is unknown at a start. For each trusted service the policy
/// declares, the actors owed one are those a flush of it would owe
/// ([journal::notice::owed_deadlines]): for a queryable service every actor
/// behind a live visa, whatever it holds from it, nothing included (unknown
/// means no); for any service every actor holding something from it (a
/// credential-borne one's claims cannot be refreshed, only a renewal makes
/// them known again, and an actor holding none has no token to judge). The
/// read is taken under the held visa writes, as every operation that makes
/// actors unknown takes it, though nothing writes a visa yet at a start.
pub(crate) async fn start_change_deadlines(asm: &Assembly) {
    let declared: Vec<(String, bool)> = asm
        .policy_mgr
        .get_current_snapshot()
        .trusted_services()
        .iter()
        .map(|service| {
            let source = service.get_source_id().to_string();
            let queryable = asm.ts_mgr.source_is_queryable(&source) == Some(true);
            (source, queryable)
        })
        .collect();
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;
    let behind = journal::notice::behind_live_visas(&visa_writes);
    let mut stored = 0;
    for (source, queryable) in &declared {
        let owed = journal::notice::owed_deadlines(asm, source, *queryable, &behind);
        journal::notice::store_change_deadlines(asm, &owed);
        stored += owed.len();
    }
    drop(visa_writes);
    info!(target: ACTOR, "start: {stored} attribute change deadline(s) stored");
}

/// Queue the disconnect of the actor at `addr`, ending `session`, for
/// `reason`, superseded unless the actor is still past `due`, and wait for
/// its outcome.
async fn disconnect_due(
    asm: &Arc<Assembly>,
    addr: IpAddr,
    session: Option<String>,
    reason: DisconnectReason,
    due: Due,
) -> Result<Outcome, ServiceError> {
    let request = Disconnect {
        due: Some(due),
        ..Disconnect::of(addr, session, reason)
    };
    journal::disconnect_session(asm, request, REQUESTER).await
}

/// Enforce pending policy-install re-authentication obligations (zipline#123):
/// for every recorded `(V, T)`, an actor whose `zpr.vinst` is below `V` is
/// asked again to authenticate while `now <= T` if `resend` (once per
/// cadence) and no request is pending for it, and disconnected once `now > T`
/// ([journal::Due::Reauth]); a node's disconnect also removes its docked
/// adapters, and an adapter's asks its node to drop its authentication. With
/// several obligations the earliest unmet deadline applies (an actor is
/// disconnected as soon as ANY obligation it has not met is overdue),
/// authenticating under the newest generation satisfies all older ones (the
/// checks compare `zpr.vinst` against each obligation's own `V`), and
/// satisfied obligations are pruned.
pub(crate) async fn sweep_reauth_obligations(
    asm: &Arc<Assembly>,
    resend: bool,
) -> ReauthSweepStats {
    let mut stats = ReauthSweepStats::default();

    let repo = db::ReauthRepo::new(asm.state_db.clone());
    let (obligations, unparseable) = match repo.read_obligations().await {
        Ok(read) => read,
        Err(e) => {
            warn!(target: ACTOR, "reauth sweep: failed to list obligations: {e}");
            stats.next = Some(SystemTime::now() + RETRY_AFTER);
            return stats;
        }
    };
    if obligations.is_empty() && unparseable.is_empty() {
        return stats;
    }
    stats.obligations = obligations.len();

    /// A connected actor as the sweep sees it: its address and session, the
    /// policy generation it was last authenticated under, whether it is a
    /// node, and (for adapters) its docking node.
    struct Entry {
        addr: IpAddr,
        session: Option<String>,
        vinst: u64,
        is_node: bool,
        dock: Option<IpAddr>,
    }

    // Snapshot every connected actor (nodes and adapters) with its vinst.
    let listed = match asm.actor_mgr.list_actors(None).await {
        Ok(entries) => entries,
        Err(e) => {
            warn!(target: ACTOR, "reauth sweep: failed to list actors: {e}");
            stats.next = Some(SystemTime::now() + RETRY_AFTER);
            return stats;
        }
    };
    let mut entries: Vec<Entry> = Vec::new();
    for (addr, _cn) in listed {
        let actor = match asm.actor_mgr.get_actor_by_zpr_addr(&addr).await {
            Ok(Some(actor)) => actor,
            Ok(None) => continue, // Removed between list and fetch.
            Err(e) => {
                warn!(target: ACTOR, "reauth sweep: failed to load actor {addr}: {e}");
                continue;
            }
        };
        // The visa service's own adapter authenticates by construction at
        // startup (authenticate_visa_service), not through a node, so no
        // requestAuthentication can ever renew its vinst — enforcing the
        // obligation on it would make every install revoke the VS itself.
        // It is exempt for the same reason its authentication never expires.
        if actor.get_cn() == Some(config::VS_CN)
            && addr == std::net::IpAddr::V6(config::VS_ZPR_ADDR)
        {
            continue;
        }
        entries.push(Entry {
            addr,
            session: actor_session(&actor).map(str::to_string),
            vinst: actor_vinst(&actor),
            is_node: actor.is_node(),
            dock: asm.actor_mgr.get_docking_node_for_actor(&actor),
        });
    }

    // Prune obligations every connected actor already satisfies, and the
    // entries that do not parse, by an operation whose plan checks the first
    // again against what is held. With the stale actors gone (below), the
    // remaining obligations are pruned by a later pass.
    let (satisfied, unmet): (Vec<_>, Vec<_>) = obligations
        .into_iter()
        .partition(|ob| entries.iter().all(|e| e.vinst >= ob.vinst));
    if !satisfied.is_empty() || !unparseable.is_empty() {
        for ob in &satisfied {
            info!(target: ACTOR, "reauth sweep: obligation vinst={} satisfied by all connected actors, pruning", ob.vinst);
        }
        let request = journal::PruneReauth {
            satisfied: satisfied.iter().map(|ob| ob.vinst).collect(),
            unparseable,
        };
        match journal::prune_reauth(asm, request, REQUESTER).await {
            Ok(Outcome::Applied) => stats.pruned += satisfied.len(),
            Ok(outcome) => {
                info!(target: ACTOR, "reauth sweep: prune not applied: {outcome:?}")
            }
            Err(e) => warn!(target: ACTOR, "reauth sweep: failed to prune obligations: {e}"),
        }
    }

    // The generation each phase enforces: an actor owes a re-auth when its
    // vinst is below an unmet obligation's V; it is disconnected when that
    // obligation is also overdue. Taking the max V per phase implements both
    // rules at once — earliest unmet deadline (any overdue obligation
    // suffices) and newest-satisfies-older (one comparison per phase).
    let now = SystemTime::now();
    let overdue_v = unmet
        .iter()
        .filter(|ob| now > ob.deadline)
        .map(|ob| ob.vinst)
        .max();
    stats.next = unmet
        .iter()
        .map(|ob| ob.deadline)
        .filter(|deadline| *deadline >= now)
        .min();

    // Phase 1: disconnect actors that missed an overdue deadline. Nodes
    // first — a node's disconnect also removes its docked adapters, so those
    // adapters need no disconnect of their own.
    let mut disconnected_nodes: Vec<IpAddr> = Vec::new();
    if let Some(required_v) = overdue_v {
        // Nodes first, so the adapters of a node disconnected here are
        // skipped below.
        let mut overdue: Vec<&Entry> = entries.iter().filter(|e| e.vinst < required_v).collect();
        overdue.sort_by_key(|e| !e.is_node);
        for entry in overdue {
            if !entry.is_node
                && entry
                    .dock
                    .is_some_and(|dock| disconnected_nodes.contains(&dock))
            {
                continue;
            }
            if entry.is_node {
                info!(
                    target: ACTOR,
                    "reauth sweep: node {} did not re-authenticate under vinst {} by the deadline; disconnecting it (and its adapters)",
                    entry.addr, required_v
                );
            }
            let outcome = disconnect_due(
                asm,
                entry.addr,
                entry.session.clone(),
                DisconnectReason::Admin,
                Due::Reauth(required_v),
            )
            .await;
            match outcome {
                Ok(Outcome::Applied) => {
                    if entry.is_node {
                        disconnected_nodes.push(entry.addr);
                    } else {
                        info!(
                            target: ACTOR,
                            "reauth sweep: adapter {} did not re-authenticate under vinst {required_v} by the deadline; disconnected it",
                            entry.addr
                        );
                    }
                    stats.revoked += 1;
                }
                Ok(Outcome::Superseded(why)) => {
                    info!(target: ACTOR, "reauth sweep: actor {} kept: {why}", entry.addr);
                }
                Ok(Outcome::Rejected(why)) => {
                    warn!(target: ACTOR, "reauth sweep: failed to disconnect actor {}: {why}; deferring", entry.addr);
                    stats.deferred += 1;
                }
                Err(e) => {
                    warn!(target: ACTOR, "reauth sweep: failed to disconnect actor {}: {e}; deferring", entry.addr);
                    stats.deferred += 1;
                }
            }
        }
    }
    if stats.deferred > 0 {
        stats.next = earliest(stats.next, Some(SystemTime::now() + RETRY_AFTER));
    }

    // Phase 2, at the cadence only: ask each actor that still owes a
    // re-auth inside its window to re-authenticate, through its node's
    // pending requests, which its VSS worker sends until the node acks them
    // ([crate::node_auth]). One operation per node ([journal::AskReauth]),
    // naming the node's session as read here and the newest generation owed;
    // its plan, on the applier, decides from what is held which actors to
    // record, so a request never outlives the session it was about, nor goes
    // to an actor that re-authenticated or left since this read. It records
    // no actor already pending (the install's own request, or an earlier
    // pass's, not yet acked), so this only asks again once an earlier request
    // was acked, or lost to a restart, and nothing for a generation whose
    // policy is not published: a request recorded before the publish could
    // reach the node ahead of the new services list. The node dedups via
    // `renewal_in_flight`, and skips an address it does not know (K1). A
    // node whose owing actors all have a request pending as read here is not
    // asked: its operation would only commit an outcome that asks nothing.
    let owed_v = unmet.iter().map(|ob| ob.vinst).max();
    if let Some(required_v) = owed_v.filter(|_| resend) {
        let mut by_node: BTreeMap<IpAddr, usize> = BTreeMap::new();
        // The actors each node is already to ask, read once per node.
        let mut pending_at: BTreeMap<IpAddr, BTreeSet<IpAddr>> = BTreeMap::new();
        for entry in entries.iter().filter(|e| e.vinst < required_v) {
            let Some(dock) = entry.dock else {
                continue; // Nothing to send to.
            };
            if disconnected_nodes.contains(&dock) {
                continue;
            }
            let pending = pending_at.entry(dock).or_insert_with(|| {
                asm.auth_requests
                    .pending(AuthRequest::Reauthenticate, &dock)
                    .into_iter()
                    .map(|(actor, _)| actor)
                    .collect()
            });
            if pending.contains(&entry.addr) {
                continue;
            }
            *by_node.entry(dock).or_default() += 1;
        }
        for (node, owing) in by_node {
            // The node's session as this pass read it; a node it did not
            // read (gone, or not loaded) is asked by a later pass.
            let Some(session) = entries
                .iter()
                .find(|e| e.is_node && e.addr == node)
                .map(|e| e.session.clone())
            else {
                continue;
            };
            #[cfg(test)]
            crate::visareq_worker::race_gate::pause_if_gated(
                &node,
                crate::visareq_worker::race_gate::Point::BeforeReauthAsk,
            )
            .await;
            let request = journal::AskReauth {
                node,
                session,
                vinst: required_v,
            };
            match journal::ask_reauth(asm, request, REQUESTER).await {
                Ok(Outcome::Applied) => stats.requested += owing,
                Ok(_) => {}
                Err(e) => {
                    warn!(target: ACTOR, "reauth sweep: failed to ask node {node} again: {e}");
                }
            }
        }
    }

    if stats.revoked > 0 || stats.deferred > 0 || stats.requested > 0 || stats.pruned > 0 {
        debug!(
            target: ACTOR,
            "reauth sweep: obligations {}, pruned {}, requested {}, revoked {}, deferred {}",
            stats.obligations, stats.pruned, stats.requested, stats.revoked, stats.deferred
        );
    }
    stats
}

/// The policy generation the actor was last authenticated under: its
/// `zpr.vinst` attribute, stamped by `approve_connection` on connect and
/// reauthorize. A missing or unparseable value is 0 — such an actor owes a
/// re-auth against every obligation (fail closed).
pub(crate) fn actor_vinst(actor: &Actor) -> u64 {
    actor
        .get_attribute(key::VINST)
        .and_then(|a| a.get_single_value().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

/// One pass over the connected adapters: each whose authentication has
/// expired is queued as a disconnect naming its session and that expiry
/// ([journal::Due::AuthExpired]), so a renewal that lands first supersedes
/// it. The disconnect removes the adapter and asks its docking node to drop
/// its authentication, which the node's VSS worker sends until it is acked.
/// The pass waits for each outcome, and returns when it should run again.
pub(crate) async fn sweep_expired_auths(asm: &Arc<Assembly>) -> SweepStats {
    let mut stats = SweepStats::default();

    let entries = match asm.actor_mgr.list_actors(Some(db::Role::Adapter)).await {
        Ok(entries) => entries,
        Err(e) => {
            warn!(target: ACTOR, "auth sweep: failed to list actors: {e}");
            stats.next = Some(SystemTime::now() + RETRY_AFTER);
            return stats;
        }
    };

    let now = SystemTime::now();
    for (addr, _cn) in entries {
        let actor = match asm.actor_mgr.get_actor_by_zpr_addr(&addr).await {
            Ok(Some(actor)) => actor,
            Ok(None) => continue, // Removed between list and fetch.
            Err(e) => {
                warn!(target: ACTOR, "auth sweep: failed to load actor {addr}: {e}");
                continue;
            }
        };
        stats.checked += 1;

        // No expiration means no authentication to expire.
        let Some((expiry, gate)) = actor.get_authentication_expiration_with_gate() else {
            continue;
        };
        if expiry > now {
            stats.next = earliest(stats.next, Some(expiry));
            continue;
        }

        let session = actor_session(&actor).map(str::to_string);
        let outcome = disconnect_due(
            asm,
            addr,
            session,
            DisconnectReason::Timeout,
            Due::AuthExpired(expiry),
        )
        .await;
        match outcome {
            Ok(Outcome::Applied) => {
                info!(target: ACTOR, "authentication expired for actor {addr} (gate: {gate}); disconnected it");
                stats.revoked += 1;
            }
            Ok(Outcome::Superseded(why)) => {
                info!(target: ACTOR, "auth sweep: actor {addr} kept: {why}");
                // A renewal that superseded it set a new expiry, which may
                // come before the cadence: look again then, and no sooner
                // than a retry, in case it has passed too.
                let retry = SystemTime::now() + RETRY_AFTER;
                let renewed = stored_expiry(asm, &addr).await.map(|e| e.max(retry));
                stats.next = earliest(stats.next, renewed);
            }
            Ok(Outcome::Rejected(why)) => {
                warn!(target: ACTOR, "auth sweep: failed to disconnect expired actor {addr}: {why}; deferring");
                stats.deferred += 1;
            }
            Err(e) => {
                warn!(target: ACTOR, "auth sweep: failed to disconnect expired actor {addr}: {e}; deferring");
                stats.deferred += 1;
            }
        }
    }
    if stats.deferred > 0 {
        stats.next = earliest(stats.next, Some(SystemTime::now() + RETRY_AFTER));
    }

    if stats.revoked > 0 || stats.deferred > 0 {
        debug!(
            target: ACTOR,
            "auth sweep: checked {} actors, revoked {}, deferred {}",
            stats.checked, stats.revoked, stats.deferred
        );
    }
    stats
}

/// The authentication expiry of the actor at `addr` as stored now, if it has
/// one.
async fn stored_expiry(asm: &Assembly, addr: &IpAddr) -> Option<SystemTime> {
    let actor = asm.actor_mgr.get_actor_by_zpr_addr(addr).await.ok()??;
    let (expiry, _gate) = actor.get_authentication_expiration_with_gate()?;
    Some(expiry)
}

/// The instant of the wall-clock time `at`, for a timer: now if it has
/// passed.
fn instant_of(at: SystemTime) -> Instant {
    Instant::now() + at.duration_since(SystemTime::now()).unwrap_or_default()
}

/// Run the housekeeper in a background task: a pass of [sweep_expired_auths]
/// and [sweep_reauth_obligations] at once, as at a cadence, then again at the earliest time
/// either asks for (its next deadline), at the end of each `cadence`, or
/// when it is woken ([Wake]), whichever is first. A pass never fails as such:
/// per-actor trouble is logged and retried inside each sweep. Callers pass
/// [crate::config::MIN_VISA_LIFETIME]. At each cadence the housekeeper also
/// kicks the revocation reconciler (`event_mgr::reconcile_obligations`), the
/// retry path for obligations a pass left pending (zl-zipline#289).
pub(crate) fn spawn_housekeeper(asm: Arc<Assembly>, cadence: Duration) -> JoinHandle<()> {
    // The attribute refresher runs in the same task, so aborting the
    // housekeeper stops it too.
    let refresher = crate::attr_refresh::run(asm.clone());
    let deadlines = async move {
        // The first pass is a cadence pass: it asks again for the
        // re-authentications a restart lost.
        let mut next_cadence = Instant::now();
        loop {
            asm.housekeeper.pass_started();
            let expiry = sweep_expired_auths(&asm).await;
            let cadence_due = Instant::now() >= next_cadence;
            let reauth = sweep_reauth_obligations(&asm, cadence_due).await;
            let changes = sweep_change_deadlines(&asm).await;
            if cadence_due {
                next_cadence = Instant::now() + cadence;
            }
            let cadence_at =
                SystemTime::now() + next_cadence.saturating_duration_since(Instant::now());
            let wake_at = earliest(earliest(expiry.next, reauth.next), changes)
                .map_or(cadence_at, |next| next.min(cadence_at));
            // A write from here on that sets an earlier expiry wakes it; one
            // during the pass already left a wake, which ends this sleep at
            // once.
            asm.housekeeper.sleeping_until(wake_at);
            tokio::select! {
                () = tokio::time::sleep_until(instant_of(wake_at)) => {}
                () = asm.housekeeper.notify.notified() => {}
            }
        }
    };
    tokio::spawn(async move {
        tokio::join!(refresher, deadlines);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assembly::Assembly;
    use crate::assembly::tests::new_assembly_for_tests;
    use crate::config;
    use crate::node_auth::AuthRequest;
    use crate::test_helpers::make_adapter_actor;
    use libeval::attribute::{Attribute, key};
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::time::Duration;

    const NODE: &str = "fd5a:5052:3000::1";
    const ADAPTER: &str = "fd5a:5052:4000::a";

    /// Add an adapter docked at `node` whose device authority expires in
    /// `auth_expires_in` (zero = already expired by sweep time).
    async fn add_adapter_with_auth(
        asm: &Arc<Assembly>,
        zpr_addr: &str,
        node: &IpAddr,
        auth_expires_in: Duration,
    ) {
        let mut actor = make_adapter_actor(zpr_addr, "sweep-test", Duration::from_secs(3600));
        actor
            .add_attribute(
                Attribute::builder(key::DEVICE_AUTHORITY)
                    .expires_in(auth_expires_in)
                    .value(key::AUTHORITY_METHOD_BOOTSTRAP),
            )
            .unwrap();
        asm.actor_mgr
            .add_adapter_via_node(&actor, node, &Default::default())
            .await
            .unwrap();
    }

    /// The actors `node` is to be asked to drop the authentication of, in
    /// address order.
    fn revocations(asm: &Assembly, node: &IpAddr) -> Vec<IpAddr> {
        pending(asm, AuthRequest::Revoke, node)
    }

    /// The actors `node` is to be sent `kind` for, in address order.
    fn pending(asm: &Assembly, kind: AuthRequest, node: &IpAddr) -> Vec<IpAddr> {
        asm.auth_requests
            .pending(kind, node)
            .iter()
            .map(|(actor, _)| *actor)
            .collect()
    }

    /// A change deadline whose operation could not be carried out (here the
    /// journal has stopped) is looked at again after [RETRY_AFTER], not at
    /// the next cadence: the pass asks for a prompt retry.
    #[tokio::test]
    async fn test_a_change_deadline_not_carried_out_is_retried_promptly() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let adapter: IpAddr = ADAPTER.parse().unwrap();
        asm.freshness.set_deadline(adapter, SystemTime::now());
        asm.journal.stop().await;
        let before = SystemTime::now();
        let next = sweep_change_deadlines(&asm).await;
        let retry = next.expect("a retry is asked for");
        assert!(
            retry <= SystemTime::now() + RETRY_AFTER && retry >= before,
            "retried promptly, at {retry:?}"
        );
    }

    /// An adapter past its authentication expiry is disconnected by one
    /// pass, and its docking node is to be asked to drop its authentication.
    #[tokio::test]
    async fn test_sweep_disconnects_an_expired_actor_and_revokes_its_auth() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = ADAPTER.parse().unwrap();
        add_adapter_with_auth(&asm, ADAPTER, &node, Duration::ZERO).await;

        let stats = sweep_expired_auths(&asm).await;

        assert_eq!(stats.revoked, 1, "one expired actor must be disconnected");
        assert_eq!(stats.deferred, 0);
        assert!(
            !actor_exists(&asm, &adapter).await,
            "the actor must be gone"
        );
        assert_eq!(revocations(&asm, &node), [adapter]);
        let summary = &asm.journal.page(1, None).operations[0];
        assert_eq!(summary.kind, "disconnect");
        assert_eq!(summary.requested_by, "service housekeeper");
        assert_eq!(
            summary.cause.as_deref(),
            Some("Timeout: authentication expired")
        );
    }

    /// An adapter still inside its authentication window is untouched, and
    /// its expiry is the pass's next deadline.
    #[tokio::test]
    async fn test_sweep_leaves_in_window_actor_untouched() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = ADAPTER.parse().unwrap();
        add_adapter_with_auth(&asm, ADAPTER, &node, Duration::from_secs(3600)).await;

        let stats = sweep_expired_auths(&asm).await;

        assert_eq!(stats.revoked, 0);
        assert_eq!(stats.deferred, 0);
        assert!(
            revocations(&asm, &node).is_empty(),
            "no revocation may be recorded"
        );
        assert!(actor_exists(&asm, &adapter).await);
        let actor = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&adapter)
            .await
            .unwrap()
            .unwrap();
        let (expiry, _gate) = actor.get_authentication_expiration_with_gate().unwrap();
        assert_eq!(
            stats.next,
            Some(expiry),
            "the pass runs again at the expiry"
        );
    }

    /// The disconnect does not wait on the node: an adapter docked at a node
    /// with no VSS worker is disconnected all the same, and the revocation
    /// stays recorded for the node until a worker sends it.
    #[tokio::test]
    async fn test_sweep_disconnects_without_the_nodes_vss() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = ADAPTER.parse().unwrap();
        add_adapter_with_auth(&asm, ADAPTER, &node, Duration::ZERO).await;
        assert!(asm.node_topologies.worker(&node).is_none());

        let stats = sweep_expired_auths(&asm).await;

        assert_eq!(stats.revoked, 1);
        assert!(!actor_exists(&asm, &adapter).await);
        assert_eq!(revocations(&asm, &node), [adapter]);
    }

    /// zipline#119: an adapter whose device authority carries the far-future
    /// bootstrap stamp is NEVER revoked by the sweep — bootstrap
    /// authentication does not expire, so revocation is a policy change (key
    /// removal), not a timer.
    #[tokio::test]
    async fn test_sweep_never_revokes_bootstrap_far_future_actor() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = ADAPTER.parse().unwrap();
        add_adapter_with_auth(&asm, ADAPTER, &node, config::VS_AUTH_EXPIRATION).await;

        let stats = sweep_expired_auths(&asm).await;

        assert_eq!(
            stats.revoked, 0,
            "bootstrap authentication must never expire"
        );
        assert!(
            revocations(&asm, &node).is_empty(),
            "no revocation may be recorded"
        );
        assert!(actor_exists(&asm, &adapter).await);
    }

    /// An actor with no authentication expiration at all (no authority and no
    /// identity attributes) is skipped entirely.
    #[tokio::test]
    async fn test_sweep_skips_actor_without_expiration() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = ADAPTER.parse().unwrap();
        let actor = make_adapter_actor(ADAPTER, "sweep-test", Duration::from_secs(3600));
        asm.actor_mgr
            .add_adapter_via_node(&actor, &node, &Default::default())
            .await
            .unwrap();

        let stats = sweep_expired_auths(&asm).await;

        assert_eq!(stats.checked, 1);
        assert_eq!(stats.revoked, 0);
        assert_eq!(stats.next, None, "nothing is due");
        assert!(actor_exists(&asm, &adapter).await);
    }

    /// Two expired adapters docked at the same node are both disconnected,
    /// and the node is to be asked to drop both authentications, which its
    /// worker sends in one batch.
    #[tokio::test]
    async fn test_sweep_records_the_expired_actors_of_one_node_together() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter_a: IpAddr = ADAPTER.parse().unwrap();
        let adapter_b: IpAddr = "fd5a:5052:4000::b".parse().unwrap();
        add_adapter_with_auth(&asm, ADAPTER, &node, Duration::ZERO).await;
        add_adapter_with_auth(&asm, "fd5a:5052:4000::b", &node, Duration::ZERO).await;

        let stats = sweep_expired_auths(&asm).await;

        assert_eq!(stats.revoked, 2, "both expired actors must be disconnected");
        assert_eq!(revocations(&asm, &node), [adapter_a, adapter_b]);
        for addr in [adapter_a, adapter_b] {
            assert!(
                !actor_exists(&asm, &addr).await,
                "actor {addr} must be gone"
            );
        }
    }

    /// The spawned housekeeper removes an expired actor without any direct
    /// call to the sweep.
    #[tokio::test]
    async fn test_the_housekeeper_task_removes_an_expired_actor() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = ADAPTER.parse().unwrap();
        add_adapter_with_auth(&asm, ADAPTER, &node, Duration::ZERO).await;

        let handle = spawn_housekeeper(asm.clone(), Duration::from_millis(20));
        let removed = wait_gone(&asm, &adapter, Duration::from_secs(5)).await;
        handle.abort();
        assert!(
            removed,
            "the housekeeper must remove the expired actor within the timeout"
        );
    }

    // ---- policy-install reauth obligation sweep (zipline#123) ----

    use crate::db::{ReauthObligation, ReauthRepo};
    use crate::test_helpers::make_node_actor_defexp;
    use std::time::SystemTime;

    /// Add an adapter docked at `node` with far-future bootstrap auth (so the
    /// expiry sweep never touches it) and `zpr.vinst = vinst` — the shape of a
    /// bootstrap actor authenticated under policy generation `vinst`.
    async fn add_adapter_with_vinst(
        asm: &Arc<Assembly>,
        zpr_addr: &str,
        node: &IpAddr,
        vinst: u64,
    ) {
        let mut actor = make_adapter_actor(zpr_addr, "reauth-test", Duration::from_secs(3600));
        actor
            .add_attribute(
                Attribute::builder(key::DEVICE_AUTHORITY)
                    .expires_in(config::VS_AUTH_EXPIRATION)
                    .value(key::AUTHORITY_METHOD_BOOTSTRAP),
            )
            .unwrap();
        actor
            .add_attribute(Attribute::builder(key::VINST).value(vinst.to_string()))
            .unwrap();
        asm.actor_mgr
            .add_adapter_via_node(&actor, node, &Default::default())
            .await
            .unwrap();
    }

    /// Record the obligation `(vinst, now + offset)`; a negative offset is a
    /// deadline already in the past.
    async fn record_obligation(asm: &Arc<Assembly>, vinst: u64, offset_secs: i64) {
        let deadline = if offset_secs >= 0 {
            SystemTime::now() + Duration::from_secs(offset_secs as u64)
        } else {
            SystemTime::now() - Duration::from_secs((-offset_secs) as u64)
        };
        // Replace any obligation for `vinst`.
        let repo = ReauthRepo::new(asm.state_db.clone());
        repo.remove_obligation(vinst).await.unwrap();
        repo.add_obligation(&ReauthObligation { vinst, deadline })
            .await
            .unwrap();
    }

    /// The stored actor at `addr` exists.
    async fn actor_exists(asm: &Arc<Assembly>, addr: &IpAddr) -> bool {
        asm.actor_mgr
            .get_actor_by_zpr_addr(addr)
            .await
            .unwrap()
            .is_some()
    }

    /// STEP-1 end-to-end (zipline#123): an adapter whose bootstrap key was
    /// removed by a policy install — so it cannot re-authenticate and its
    /// `zpr.vinst` stays below the new generation — is disconnected once
    /// `reauth_deadline` has passed, and its docking node is to be asked to
    /// drop its authentication.
    #[tokio::test]
    async fn test_reauth_stale_actor_revoked_after_deadline() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = ADAPTER.parse().unwrap();
        // Authenticated under generation 1; obligation demands generation 2
        // and its deadline has already passed.
        add_adapter_with_vinst(&asm, ADAPTER, &node, 1).await;
        record_obligation(&asm, 2, -5).await;

        let stats = sweep_reauth_obligations(&asm, true).await;

        assert_eq!(stats.revoked, 1, "the stale actor must be disconnected");
        assert_eq!(revocations(&asm, &node), [adapter]);
        assert!(
            !actor_exists(&asm, &adapter).await,
            "the actor must be gone after the deadline"
        );
    }

    /// An actor already re-authenticated under V is never revoked and never
    /// re-asked, and the satisfied obligation is pruned from the store.
    #[tokio::test]
    async fn test_reauth_satisfied_actor_never_revoked_and_obligation_pruned() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = ADAPTER.parse().unwrap();
        add_adapter_with_vinst(&asm, ADAPTER, &node, 2).await;
        record_obligation(&asm, 2, -5).await; // Overdue, but already satisfied.
        let stats = sweep_reauth_obligations(&asm, true).await;

        assert_eq!(stats.revoked, 0, "a satisfied actor must never be revoked");
        assert_eq!(stats.pruned, 1, "the satisfied obligation must be pruned");
        assert!(
            revocations(&asm, &node).is_empty(),
            "no revocation may be recorded"
        );
        assert!(
            pending(&asm, AuthRequest::Reauthenticate, &node).is_empty(),
            "no re-ask may be recorded"
        );
        assert!(actor_exists(&asm, &adapter).await);
        assert!(
            ReauthRepo::new(asm.state_db.clone())
                .list_obligations()
                .await
                .unwrap()
                .is_empty(),
            "the obligation must be gone from the store"
        );
    }

    /// After a takeover (another process holds the instance lock) the sweep
    /// removes nothing from the store, neither a satisfied obligation nor an
    /// unparseable entry: the removal is an operation's commit, fenced on the
    /// lock as every commit is.
    #[tokio::test]
    async fn test_after_a_takeover_the_sweep_removes_no_obligation() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        add_adapter_with_vinst(&asm, ADAPTER, &node, 2).await;
        record_obligation(&asm, 2, -5).await; // Satisfied: pruned before a takeover.
        asm.state_db
            .hset("reauth:pending", "not-a-vinst", "not-a-deadline")
            .await
            .unwrap();
        let before = asm.state_db.hgetall("reauth:pending".into()).await.unwrap();

        asm.state_db
            .set("lock:vsinstance", "another-instance")
            .await
            .unwrap();
        sweep_reauth_obligations(&asm, true).await;

        assert_eq!(
            asm.state_db.hgetall("reauth:pending".into()).await.unwrap(),
            before,
            "nothing is removed after a takeover"
        );
    }

    /// A silent actor inside its window is asked again, through its node's
    /// pending requests, once the install is published, and not revoked; the
    /// deadline is the pass's next. Only once the deadline passes is it
    /// revoked.
    #[tokio::test]
    async fn test_reauth_silent_actor_revoked_after_deadline_not_before() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = ADAPTER.parse().unwrap();
        let published = asm.policy_mgr.get_current_snapshot().vinst();
        // The node, which the ask names in the session read, is current.
        add_node_in_session(&asm, NODE, "1", published).await;
        add_adapter_with_vinst(&asm, ADAPTER, &node, published - 1).await;
        record_obligation(&asm, published, 3600).await; // Deadline well in the future.

        let stats = sweep_reauth_obligations(&asm, true).await;
        assert_eq!(stats.revoked, 0, "inside the window no one is revoked");
        assert_eq!(stats.requested, 1, "the laggard must be re-asked");
        assert!(revocations(&asm, &node).is_empty());
        assert_eq!(
            pending(&asm, AuthRequest::Reauthenticate, &node),
            [adapter],
            "the docking node is to be asked to re-authenticate the laggard"
        );
        let deadline = ReauthRepo::new(asm.state_db.clone())
            .list_obligations()
            .await
            .unwrap()[0]
            .deadline;
        assert_eq!(
            stats.next,
            Some(deadline),
            "the pass runs again at the deadline"
        );
        assert!(
            actor_exists(&asm, &adapter).await,
            "still inside the window"
        );

        // The deadline passes (rewrite the obligation into the past).
        record_obligation(&asm, published, -5).await;
        let stats = sweep_reauth_obligations(&asm, true).await;
        assert_eq!(stats.revoked, 1, "past the deadline the laggard is revoked");
        assert!(!actor_exists(&asm, &adapter).await);
    }

    /// The housekeeper asks again only between the requests it is sent: not
    /// while a request is pending for the actor, not off the cadence, and not
    /// for an install whose policy is not published yet, whose services list
    /// the node may not hold.
    #[tokio::test]
    async fn test_reauth_is_asked_again_only_when_nothing_is_pending() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let published = asm.policy_mgr.get_current_snapshot().vinst();
        // The node, which the ask names in the session read, is current.
        add_node_in_session(&asm, NODE, "1", published).await;
        add_adapter_with_vinst(&asm, ADAPTER, &node, published - 1).await;

        record_obligation(&asm, published + 1, 3600).await;
        let stats = sweep_reauth_obligations(&asm, true).await;
        assert_eq!(stats.requested, 0, "asked for an install not yet published");

        // The ask names the newest generation owed, so the unpublished
        // obligation goes before the published one is asked for.
        ReauthRepo::new(asm.state_db.clone())
            .remove_obligation(published + 1)
            .await
            .unwrap();
        record_obligation(&asm, published, 3600).await;
        let stats = sweep_reauth_obligations(&asm, false).await;
        assert_eq!(stats.requested, 0, "asked off the cadence");

        let stats = sweep_reauth_obligations(&asm, true).await;
        assert_eq!(stats.requested, 1);
        let first = asm
            .auth_requests
            .pending(AuthRequest::Reauthenticate, &node);
        let stats = sweep_reauth_obligations(&asm, true).await;
        assert_eq!(stats.requested, 0, "asked again while a request is pending");
        assert_eq!(
            asm.auth_requests
                .pending(AuthRequest::Reauthenticate, &node),
            first,
            "the pending request was stamped again"
        );
    }

    /// A cadence pass queues no ask for a node whose owing actors all have a
    /// request pending (a node whose VSS has not acked the install's): it
    /// would only commit an outcome that asks nothing.
    #[tokio::test]
    async fn test_a_cadence_pass_queues_no_ask_while_every_request_is_pending() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let published = asm.policy_mgr.get_current_snapshot().vinst();
        add_node_in_session(&asm, NODE, "1", published).await;
        add_adapter_with_vinst(&asm, ADAPTER, &node, published - 1).await;
        record_obligation(&asm, published, 3600).await;
        let stats = sweep_reauth_obligations(&asm, true).await;
        assert_eq!(stats.requested, 1);

        let position = asm.journal.position();
        sweep_reauth_obligations(&asm, true).await;
        assert_eq!(
            asm.journal.position(),
            position,
            "the pass queued an ask with nothing to ask"
        );
    }

    /// Two installs V2 then V3: re-authenticating under V3 (the newest)
    /// satisfies both obligations, while a laggard still on V1 is revoked by
    /// the earlier deadline.
    #[tokio::test]
    async fn test_reauth_newest_generation_satisfies_older_obligations() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let good: IpAddr = ADAPTER.parse().unwrap();
        let laggard: IpAddr = "fd5a:5052:4000::b".parse().unwrap();
        // `good` re-authenticated under the newest generation; `laggard` never did.
        add_adapter_with_vinst(&asm, ADAPTER, &node, 3).await;
        add_adapter_with_vinst(&asm, "fd5a:5052:4000::b", &node, 1).await;
        // V2's deadline has passed; V3's is still open — the earliest unmet
        // deadline (V2's) applies to the laggard anyway.
        record_obligation(&asm, 2, -5).await;
        record_obligation(&asm, 3, 3600).await;

        let stats = sweep_reauth_obligations(&asm, true).await;

        assert_eq!(
            stats.revoked, 1,
            "only the laggard is revoked; newest-generation auth satisfies both"
        );
        assert_eq!(revocations(&asm, &node), [laggard]);
        assert!(actor_exists(&asm, &good).await, "the good actor is kept");
        assert!(!actor_exists(&asm, &laggard).await);
    }

    /// A node that re-authenticated is kept; a node that did not is
    /// disconnected past the deadline — and its docked adapters go with it
    /// (the disconnect cascade), with no separate adapter revoke needed.
    #[tokio::test]
    async fn test_reauth_stale_node_disconnected_with_its_adapters() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let good_node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let bad_node: IpAddr = "fd5a:5052:3000::2".parse().unwrap();
        let bad_adapter: IpAddr = ADAPTER.parse().unwrap();

        // Node actors: `good` re-authenticated under generation 2, `bad` did not.
        let mut good = make_node_actor_defexp(
            "fd5a:5052:3000::1",
            "node-good",
            "[fd5a:5052:3000::101]:1234",
        );
        good.add_attribute(Attribute::builder(key::VINST).value("2"))
            .unwrap();
        asm.actor_mgr
            .add_node(&good, false, &Default::default())
            .await
            .unwrap();
        let mut bad = make_node_actor_defexp(
            "fd5a:5052:3000::2",
            "node-bad",
            "[fd5a:5052:3000::102]:1234",
        );
        bad.add_attribute(Attribute::builder(key::VINST).value("1"))
            .unwrap();
        asm.actor_mgr
            .add_node(&bad, false, &Default::default())
            .await
            .unwrap();
        // An adapter docked at the bad node, also stale.
        add_adapter_with_vinst(&asm, ADAPTER, &bad_node, 1).await;

        record_obligation(&asm, 2, -5).await;

        let stats = sweep_reauth_obligations(&asm, true).await;

        assert_eq!(
            stats.revoked, 1,
            "one node disconnect counts as one revocation"
        );
        assert!(
            actor_exists(&asm, &good_node).await,
            "the node that answered must be kept"
        );
        assert!(
            !actor_exists(&asm, &bad_node).await,
            "the silent node must be disconnected"
        );
        assert!(
            !actor_exists(&asm, &bad_adapter).await,
            "the disconnected node's adapters must cascade away"
        );
        assert!(
            revocations(&asm, &bad_node).is_empty(),
            "no separate adapter revoke may be recorded for the disconnected node"
        );
        assert!(revocations(&asm, &good_node).is_empty());
    }

    /// A node that re-authenticates after the sweep found it overdue, but
    /// before its disconnect is applied, is kept: the disconnect names the
    /// generation it owed, and the re-authentication supersedes it.
    #[tokio::test]
    async fn test_a_reauth_that_lands_before_the_overdue_disconnect_supersedes_it() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = "fd5a:5052:3000::3".parse().unwrap();
        let mut actor = make_node_actor_defexp(
            "fd5a:5052:3000::3",
            "node-late",
            "[fd5a:5052:3000::103]:1234",
        );
        actor
            .add_attribute(Attribute::builder(key::VINST).value("1"))
            .unwrap();
        asm.actor_mgr
            .add_node(&actor, false, &Default::default())
            .await
            .unwrap();

        // It re-authenticates under generation 2 first.
        actor
            .add_attribute(Attribute::builder(key::VINST).value("2"))
            .unwrap();
        asm.actor_mgr
            .update_actor(&actor, &Default::default())
            .await
            .unwrap();

        let request = journal::Disconnect {
            due: Some(journal::Due::Reauth(2)),
            ..journal::Disconnect::of(node, None, DisconnectReason::Admin)
        };
        let outcome = journal::disconnect_session(&asm, request, Requester::Service("test"))
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert!(
            actor_exists(&asm, &node).await,
            "the node that re-authenticated was removed"
        );
    }

    /// Pending `(V, T)` survives a VS restart: a fresh repo over the same
    /// state DB — what a restarted VS constructs — still sees the obligation,
    /// and the sweep enforces it.
    #[tokio::test]
    async fn test_reauth_obligation_survives_restart() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = ADAPTER.parse().unwrap();
        add_adapter_with_vinst(&asm, ADAPTER, &node, 1).await;
        record_obligation(&asm, 2, -5).await;

        // "Restart": a brand-new repo instance over the same state DB reads
        // the persisted obligation back.
        let fresh = ReauthRepo::new(asm.state_db.clone());
        let obligations = fresh.list_obligations().await.unwrap();
        assert_eq!(obligations.len(), 1);
        assert_eq!(obligations[0].vinst, 2);

        // And the sweep — which builds its own repo from asm.state_db, as the
        // restarted process would — enforces it.
        let stats = sweep_reauth_obligations(&asm, true).await;
        assert_eq!(
            stats.revoked, 1,
            "the persisted obligation must be enforced"
        );
        assert_eq!(revocations(&asm, &node), [adapter]);
        assert!(!actor_exists(&asm, &adapter).await);
    }

    // ---- the housekeeper's timer and its deadlines as operations (zl-zipline#360) ----

    use crate::assembly::tests::{new_assembly_on_db, new_assembly_with_event_rx_and_db};
    use crate::db::FakeDb;
    use crate::visareq_worker::race_gate;

    /// Wait up to `within` for the actor at `addr` to be gone from the store;
    /// whether it went.
    async fn wait_gone(asm: &Arc<Assembly>, addr: &IpAddr, within: Duration) -> bool {
        tokio::time::timeout(within, async {
            while actor_exists(asm, addr).await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .is_ok()
    }

    /// The housekeeper sleeps until its next deadline, not for its cadence:
    /// an adapter whose authentication expires in a second is removed within
    /// the slack after that, while the cadence is 30 s.
    #[tokio::test]
    async fn test_an_expiry_is_enforced_at_its_deadline_not_at_the_cadence() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:4000::5a1".parse().unwrap();
        add_adapter_with_auth(&asm, "fd5a:5052:4000::5a1", &node, Duration::from_secs(1)).await;

        let housekeeper = spawn_housekeeper(asm.clone(), Duration::from_secs(30));
        let gone = wait_gone(&asm, &adapter, Duration::from_secs(3)).await;
        housekeeper.abort();
        assert!(
            gone,
            "the expired adapter was not removed within the slack of its deadline"
        );
    }

    /// An install's re-authentication deadline is enforced at the deadline,
    /// not at the cadence: an adapter that owes a re-authentication due in a
    /// second is removed within the slack after that, while the cadence is
    /// 30 s.
    #[tokio::test]
    async fn test_a_reauth_deadline_is_enforced_at_the_deadline_not_at_the_cadence() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:4000::5a2".parse().unwrap();
        add_adapter_with_vinst(&asm, "fd5a:5052:4000::5a2", &node, 1).await;
        record_obligation(&asm, 2, 1).await;

        let housekeeper = spawn_housekeeper(asm.clone(), Duration::from_secs(30));
        let gone = wait_gone(&asm, &adapter, Duration::from_secs(3)).await;
        housekeeper.abort();
        assert!(
            gone,
            "the overdue adapter was not removed within the slack of the deadline"
        );
    }

    /// An adapter added to a visa service whose housekeeper sleeps till its
    /// cadence (30 s, nothing due) is removed at its expiry: the actor write
    /// that added it woke the housekeeper.
    #[tokio::test]
    async fn test_a_deadline_set_while_the_housekeeper_sleeps_wakes_it() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:4000::5a3".parse().unwrap();
        let housekeeper = spawn_housekeeper(asm.clone(), Duration::from_secs(30));
        tokio::time::sleep(Duration::from_millis(200)).await;

        add_adapter_with_auth(&asm, "fd5a:5052:4000::5a3", &node, Duration::from_secs(1)).await;
        let gone = wait_gone(&asm, &adapter, Duration::from_secs(3)).await;
        housekeeper.abort();
        assert!(
            gone,
            "the housekeeper slept through a deadline it was woken for"
        );
    }

    /// A renewal that lands before the expiry's disconnect is applied
    /// supersedes it: the housekeeper decided on the expiry it read, and the
    /// renewal moved it.
    #[tokio::test]
    async fn test_an_expiry_that_races_a_renewal_is_superseded() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:4000::5a4".parse().unwrap();
        add_adapter_with_auth(&asm, "fd5a:5052:4000::5a4", &node, Duration::ZERO).await;
        let mut actor = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&adapter)
            .await
            .unwrap()
            .unwrap();
        let (expiry, _gate) = actor.get_authentication_expiration_with_gate().unwrap();

        // The renewal lands first.
        actor
            .add_attribute(
                Attribute::builder(key::DEVICE_AUTHORITY)
                    .expires_in(Duration::from_secs(3600))
                    .value(key::AUTHORITY_METHOD_BOOTSTRAP),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&actor, &Default::default())
            .await
            .unwrap();

        let request = journal::Disconnect {
            due: Some(journal::Due::AuthExpired(expiry)),
            ..journal::Disconnect::of(adapter, None, DisconnectReason::Timeout)
        };
        let outcome = journal::disconnect_session(&asm, request, Requester::Service("test"))
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert!(
            actor_exists(&asm, &adapter).await,
            "the renewed adapter was removed"
        );
        assert!(
            asm.auth_requests
                .pending(crate::node_auth::AuthRequest::Revoke, &node)
                .is_empty(),
            "the node was asked to drop a renewed adapter's authentication"
        );
    }

    /// A visa service on a fresh store, holding an adapter docked at [NODE]
    /// whose authentication has expired; the adapter's address is `addr`
    /// (unique per test: race gates are keyed by address).
    async fn expired_adapter(addr: &str) -> (Arc<Assembly>, Arc<FakeDb>, IpAddr) {
        let (asm, event_rx, db) = new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);
        add_adapter_with_auth(&asm, addr, &NODE.parse().unwrap(), Duration::ZERO).await;
        (asm, db, addr.parse().unwrap())
    }

    /// Park the expiry's disconnect of a fresh expired adapter at `point`,
    /// and "crash" there: restart on the same store. Returns the restarted
    /// service and the adapter.
    async fn crash_expiry_at(addr: &str, point: race_gate::Point) -> (Arc<Assembly>, IpAddr) {
        let (asm, db, adapter) = expired_adapter(addr).await;
        let (parked, _resume) = race_gate::arm(adapter, point);
        let pass = tokio::spawn({
            let asm = asm.clone();
            async move { sweep_expired_auths(&asm).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the expiry's disconnect must reach the gate");
        race_gate::disarm(&adapter);
        pass.abort();
        let (restarted, event_rx) = new_assembly_on_db(db).await;
        std::mem::forget(event_rx);
        (Arc::new(restarted), adapter)
    }

    /// A crash after the expiry's plan leaves the adapter, and the restarted
    /// housekeeper finds it expired again and removes it.
    #[tokio::test]
    async fn test_a_crash_after_the_expirys_plan_is_found_again_after_the_restart() {
        let (asm, adapter) =
            crash_expiry_at("fd5a:5052:4000::5a5", race_gate::Point::AfterPlan).await;
        assert!(
            actor_exists(&asm, &adapter).await,
            "nothing of the expiry landed"
        );
        sweep_expired_auths(&asm).await;
        assert!(
            !actor_exists(&asm, &adapter).await,
            "the restart did not find the expiry again"
        );
    }

    /// A crash after the expiry's commit, or after its apply, leaves the
    /// adapter removed.
    #[tokio::test]
    async fn test_a_crash_after_the_expirys_commit_or_apply_leaves_it_removed() {
        for (addr, point) in [
            ("fd5a:5052:4000::5a6", race_gate::Point::AfterCommit),
            ("fd5a:5052:4000::5a7", race_gate::Point::AfterApply),
        ] {
            let (asm, adapter) = crash_expiry_at(addr, point).await;
            assert!(
                !actor_exists(&asm, &adapter).await,
                "{point:?}: the expiry did not land whole"
            );
        }
    }

    /// An expiry whose commit reply is lost is applied once: one disconnect,
    /// at one position.
    #[tokio::test]
    async fn test_an_expiry_whose_reply_is_lost_is_applied_once() {
        let (asm, db, adapter) = expired_adapter("fd5a:5052:4000::5a8").await;
        db.set_key_fault("journal:", crate::db::FaultMode::ApplyThenErrorOnce);
        let stats = sweep_expired_auths(&asm).await;
        assert_eq!(stats.revoked, 1);
        assert!(!actor_exists(&asm, &adapter).await);
        assert_eq!(
            asm.journal.position(),
            1,
            "the expiry is one operation, applied once"
        );
    }

    /// A housekeeper pass cancelled while its expiry's disconnect is planned
    /// does not cancel the disconnect: it completes, once.
    #[tokio::test]
    async fn test_a_cancelled_pass_leaves_its_expiry_to_complete_once() {
        let (asm, _db, adapter) = expired_adapter("fd5a:5052:4000::5a9").await;
        let (parked, resume) = race_gate::arm(adapter, race_gate::Point::AfterPlan);
        let pass = tokio::spawn({
            let asm = asm.clone();
            async move { sweep_expired_auths(&asm).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the expiry's disconnect must reach the gate");
        pass.abort();
        race_gate::disarm(&adapter);
        resume.notify_one();
        assert!(wait_gone(&asm, &adapter, Duration::from_secs(5)).await);
        assert_eq!(asm.journal.position(), 1, "the expiry completed once");
    }

    /// A restart loses the pending re-authentication requests: the
    /// housekeeper's first pass asks again for an actor that still owes one,
    /// without waiting for its cadence (30 s here).
    #[tokio::test]
    async fn test_the_first_pass_asks_again_for_a_lost_reauth_request() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:4000::5aa".parse().unwrap();
        let published = asm.policy_mgr.get_current_snapshot().vinst();
        // The node, which the ask names in the session read, is current.
        add_node_in_session(&asm, NODE, "1", published).await;
        add_adapter_with_vinst(&asm, "fd5a:5052:4000::5aa", &node, published - 1).await;
        record_obligation(&asm, published, 3600).await;

        let housekeeper = spawn_housekeeper(asm.clone(), Duration::from_secs(30));
        let asked = tokio::time::timeout(Duration::from_secs(2), async {
            while pending(&asm, AuthRequest::Reauthenticate, &node) != [adapter] {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        housekeeper.abort();
        assert!(asked.is_ok(), "the first pass did not ask again");
    }

    /// Add the node at `addr`, in VS-API session `session`, authenticated
    /// under policy generation `vinst`.
    async fn add_node_in_session(asm: &Arc<Assembly>, addr: &str, session: &str, vinst: u64) {
        let mut node = make_node_actor_defexp(addr, "reauth-node", "[fd5a:5052:3000::1ff]:1234");
        node.add_attribute(Attribute::builder(key::VINST).value(vinst.to_string()))
            .unwrap();
        node.add_attribute(Attribute::builder(key::SESSION).value(session))
            .unwrap();
        asm.actor_mgr
            .add_node(&node, false, &Default::default())
            .await
            .unwrap();
    }

    /// Run one cadence pass of the re-authentication sweep, parked where it
    /// is about to ask `node` again; run `meanwhile` there, then let the pass
    /// finish.
    async fn race_the_reauth_ask<F: std::future::Future<Output = ()>>(
        asm: &Arc<Assembly>,
        node: IpAddr,
        meanwhile: F,
    ) {
        let (parked, resume) = race_gate::arm(node, race_gate::Point::BeforeReauthAsk);
        let pass = tokio::spawn({
            let asm = asm.clone();
            async move { sweep_reauth_obligations(&asm, true).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the pass must reach its ask");
        race_gate::disarm(&node);
        meanwhile.await;
        resume.notify_one();
        tokio::time::timeout(Duration::from_secs(5), pass)
            .await
            .expect("the pass must finish")
            .unwrap();
    }

    /// The pass reads node N in session s1; N's session ends (which forgets
    /// what was pending for it) and a new one starts before the pass asks
    /// again. The ask is about the old session, so nothing is left pending
    /// for N's new session.
    #[tokio::test]
    async fn test_a_reauth_ask_for_an_ended_session_records_nothing() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = "fd5a:5052:3000::5b1".parse().unwrap();
        let published = asm.policy_mgr.get_current_snapshot().vinst();
        add_node_in_session(&asm, "fd5a:5052:3000::5b1", "11", published - 1).await;
        add_adapter_with_vinst(&asm, "fd5a:5052:4000::5b1", &node, published - 1).await;
        record_obligation(&asm, published, 3600).await;

        race_the_reauth_ask(&asm, node, async {
            // Session 11 ends and session 12 starts, as a rejoin does.
            let mut actor = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .unwrap();
            actor
                .add_attribute(Attribute::builder(key::SESSION).value("12"))
                .unwrap();
            asm.actor_mgr
                .update_actor(&actor, &Default::default())
                .await
                .unwrap();
            asm.auth_requests.forget(&node);
        })
        .await;

        assert!(
            pending(&asm, AuthRequest::Reauthenticate, &node).is_empty(),
            "the new session inherited a request about the old one"
        );
    }

    /// An adapter that re-authenticated, and one that left, between the
    /// pass's read and its ask are not asked again; one that still owes is.
    #[tokio::test]
    async fn test_a_reauth_ask_skips_actors_that_moved_since_the_pass_read_them() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = "fd5a:5052:3000::5b2".parse().unwrap();
        let (renewed, left, owing): (IpAddr, IpAddr, IpAddr) = (
            "fd5a:5052:4000::5b2".parse().unwrap(),
            "fd5a:5052:4000::5b3".parse().unwrap(),
            "fd5a:5052:4000::5b4".parse().unwrap(),
        );
        let published = asm.policy_mgr.get_current_snapshot().vinst();
        add_node_in_session(&asm, "fd5a:5052:3000::5b2", "21", published).await;
        for adapter in [renewed, left, owing] {
            add_adapter_with_vinst(&asm, &adapter.to_string(), &node, published - 1).await;
        }
        record_obligation(&asm, published, 3600).await;

        race_the_reauth_ask(&asm, node, async {
            let mut actor = asm
                .actor_mgr
                .get_actor_by_zpr_addr(&renewed)
                .await
                .unwrap()
                .unwrap();
            actor
                .add_attribute(Attribute::builder(key::VINST).value(published.to_string()))
                .unwrap();
            asm.actor_mgr
                .update_actor(&actor, &Default::default())
                .await
                .unwrap();
            let outcome = journal::disconnect(
                &asm,
                left,
                DisconnectReason::Admin,
                Requester::Service("test"),
            )
            .await
            .unwrap();
            assert_eq!(outcome, Outcome::Applied);
        })
        .await;

        assert_eq!(
            pending(&asm, AuthRequest::Reauthenticate, &node),
            [owing],
            "only the adapter that still owes is asked again"
        );
    }

    // ---- the actor write point wakes the housekeeper (zl-zipline#360) ----

    /// The stored actor at `addr`.
    fn stored(asm: &Assembly, addr: &IpAddr) -> Actor {
        asm.actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(addr)
            .unwrap()
    }

    /// `actor` with its device authority now expiring in `expires_in`, as a
    /// renewal or an attribute refresh may leave it.
    fn with_auth_expiring_in(mut actor: Actor, expires_in: Duration) -> Actor {
        actor
            .add_attribute(
                Attribute::builder(key::DEVICE_AUTHORITY)
                    .expires_in(expires_in)
                    .value(key::AUTHORITY_METHOD_BOOTSTRAP),
            )
            .unwrap();
        actor
    }

    /// Whether the housekeeper has been woken since it last looked: takes
    /// the wake, as its sleep would.
    fn woken(asm: &Assembly) -> bool {
        use futures::FutureExt;
        asm.housekeeper.notify.notified().now_or_never().is_some()
    }

    /// An adapter's reauthorize that moves its authentication expiry earlier
    /// than the housekeeper's next deadline (its 30 s cadence) wakes it: the
    /// adapter is removed within the slack of its new expiry.
    #[tokio::test]
    async fn test_a_reauthorize_that_moves_an_expiry_earlier_wakes_the_housekeeper() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:4000::5c1".parse().unwrap();
        add_adapter_with_auth(
            &asm,
            "fd5a:5052:4000::5c1",
            &node,
            Duration::from_secs(3600),
        )
        .await;
        let housekeeper = spawn_housekeeper(asm.clone(), Duration::from_secs(30));
        tokio::time::sleep(Duration::from_millis(200)).await;

        let loaded = stored(&asm, &adapter);
        let renewed = with_auth_expiring_in(loaded.clone(), Duration::from_secs(1));
        let request = journal::Reauthorize::new(
            loaded,
            renewed,
            None,
            false,
            Some(crate::freshness::Enrichment::default()),
            false,
            asm.cc.ident.clone(),
        );
        let written = journal::reauthorize(&asm, journal::OpId::mint(), request, node, None)
            .await
            .unwrap();
        assert!(written.is_ok(), "the renewal must apply: {written:?}");
        let gone = wait_gone(&asm, &adapter, Duration::from_secs(3)).await;
        housekeeper.abort();
        assert!(
            gone,
            "the housekeeper slept through an expiry a reauthorize moved earlier"
        );
    }

    /// An attribute refresh persisted outside the applier
    /// (`ActorMgr::update_actor`) that moves an adapter's authentication
    /// expiry earlier than the housekeeper's next deadline wakes it.
    #[tokio::test]
    async fn test_a_refresh_that_moves_an_expiry_earlier_wakes_the_housekeeper() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:4000::5c2".parse().unwrap();
        add_adapter_with_auth(
            &asm,
            "fd5a:5052:4000::5c2",
            &node,
            Duration::from_secs(3600),
        )
        .await;
        let housekeeper = spawn_housekeeper(asm.clone(), Duration::from_secs(30));
        tokio::time::sleep(Duration::from_millis(200)).await;

        let refreshed = with_auth_expiring_in(stored(&asm, &adapter), Duration::from_secs(1));
        asm.actor_mgr
            .update_actor(&refreshed, &Default::default())
            .await
            .unwrap();
        let gone = wait_gone(&asm, &adapter, Duration::from_secs(3)).await;
        housekeeper.abort();
        assert!(
            gone,
            "the housekeeper slept through an expiry a refresh moved earlier"
        );
    }

    /// A write that lands while a pass runs, after the pass read the actor
    /// and before it sleeps, is not lost: the housekeeper looks again once
    /// the pass ends. The pass is parked at its re-authentication ask, after
    /// its expiry pass read the adapter.
    #[tokio::test]
    async fn test_a_write_during_a_pass_is_not_lost() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = "fd5a:5052:3000::5c3".parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:4000::5c3".parse().unwrap();
        let published = asm.policy_mgr.get_current_snapshot().vinst();
        add_node_in_session(&asm, "fd5a:5052:3000::5c3", "31", published - 1).await;
        add_adapter_with_vinst(&asm, "fd5a:5052:4000::5c4", &node, published - 1).await;
        record_obligation(&asm, published, 3600).await;
        add_adapter_with_auth(
            &asm,
            "fd5a:5052:4000::5c3",
            &node,
            Duration::from_secs(3600),
        )
        .await;

        // The first pass is a cadence pass, so it asks the node again.
        let (parked, resume) = race_gate::arm(node, race_gate::Point::BeforeReauthAsk);
        let housekeeper = spawn_housekeeper(asm.clone(), Duration::from_secs(30));
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the pass must reach its ask");
        race_gate::disarm(&node);
        let refreshed = with_auth_expiring_in(stored(&asm, &adapter), Duration::from_secs(1));
        asm.actor_mgr
            .update_actor(&refreshed, &Default::default())
            .await
            .unwrap();
        resume.notify_one();

        let gone = wait_gone(&asm, &adapter, Duration::from_secs(3)).await;
        housekeeper.abort();
        assert!(gone, "a write during the pass was lost");
    }

    /// A write whose authentication expiry is not earlier than the
    /// housekeeper's next deadline does not wake it; one whose expiry is
    /// earlier does.
    #[tokio::test]
    async fn test_a_later_expiry_does_not_wake_the_housekeeper() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = NODE.parse().unwrap();
        let adapter: IpAddr = "fd5a:5052:4000::5c5".parse().unwrap();
        add_adapter_with_auth(&asm, "fd5a:5052:4000::5c5", &node, Duration::from_secs(60)).await;
        asm.housekeeper
            .sleeping_until(SystemTime::now() + Duration::from_secs(600));
        woken(&asm); // The adds before it slept.

        let later = with_auth_expiring_in(stored(&asm, &adapter), Duration::from_secs(3600));
        asm.actor_mgr
            .update_actor(&later, &Default::default())
            .await
            .unwrap();
        assert!(!woken(&asm), "an expiry after the deadline woke it");

        let earlier = with_auth_expiring_in(later, Duration::from_secs(60));
        asm.actor_mgr
            .update_actor(&earlier, &Default::default())
            .await
            .unwrap();
        assert!(woken(&asm), "an expiry before the deadline did not wake it");
    }
}
