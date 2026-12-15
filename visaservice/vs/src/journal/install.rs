//! The policy install operation: an administrator's `POST /admin/policies`
//! (`docs/VS_CONTROL_JOURNAL.md`; zl-zipline#358).
//!
//! Before the queue, the policy is compiled and validated and its candidate
//! state built against the policy current then
//! ([crate::policy_mgr::PolicyMgr::prepare_install]). If the candidate changes
//! a trusted service's declaration, the attributes that service vouches for
//! are refreshed against its new store, for every actor with a live visa and
//! every connected node ([refresh_for_install]). All of that is network-bound
//! and writes nothing.
//!
//! On the applier, one commit writes everything the install changes: the
//! policy record and its re-authentication deadline, the refreshed actors and
//! the services each node is granted under the candidate, the hostname claims
//! the candidate's service names evict, the teardown of every node the
//! candidate no longer approves (composed from the disconnect's,
//! [super::disconnect::plan_teardown]), the router edges, and the revocation
//! of every live visa the candidate no longer allows. Only then is memory
//! brought in line and the candidate published, so a caller that goes away,
//! a lost reply or a crash leaves the install whole or absent.
//!
//! An install always puts up the mark over every visa ([Scope::All]): it can
//! revoke any. It is superseded if another install landed after its candidate
//! was built ([SUPERSEDED]).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use libeval::actor::Actor;
use libeval::eval::EvalContext;
use tracing::{debug, error, info, warn};
use zpr::vsapi::v1::DisconnectReason;

use super::disconnect::{
    Alongside, Teardown, apply_teardown, docked_adapters, log_disconnected, plan_teardown,
};
use super::mark::Scope;
use super::reauthorize::revokes;
use super::{About, Committed, Invalidated, OpId, OpKind, Operation, Outcome, Reply, Requester};
use crate::actor_attributes::{
    InstallRefresh, InstallRefreshOutcome, refresh_for_install, restamp_services,
};
use crate::assembly::Assembly;
use crate::connection_control::ConnectionControl;
use crate::core_visas::is_core_flow;
use crate::counters::CounterType;
use crate::db::{DbOp, HeldActorWrites, HeldVisaWrites, NodeRepo, ReauthObligation, ReauthRepo};
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;
use crate::policy_mgr::{PolicySnapshot, PreparedPolicy};
use crate::topology_mgr::{LinkPlan, TopoOps};
use crate::trusted_services::TrustedServiceInterface;
use crate::visa_bootstrap::BOOTSTRAP_VISA_ZPL;
use crate::visa_mgr::visa_verdict;

/// Why an install is superseded: another landed after its candidate was
/// built, so it would undo that one's. The caller prepares it again.
pub const SUPERSEDED: &str = "another policy install landed first; install again";

/// A policy install, prepared before the queue ([install]).
#[derive(Clone)]
pub struct Install {
    /// The prepared policy, which the applier takes. Shared only so the
    /// operation can be cloned.
    prepared: Arc<Mutex<Option<PreparedPolicy>>>,
    /// The vinst of the policy the candidate was built on.
    base_vinst: u64,
    /// The hash of the policy container it installs.
    phash: String,
    /// What the refresh before the queue found, by actor; `None` if the
    /// candidate changes no trusted service, so nothing was refreshed.
    refreshed: Option<Arc<HashMap<IpAddr, InstallRefresh>>>,
}

impl std::fmt::Debug for Install {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Install")
            .field("base_vinst", &self.base_vinst)
            .field("phash", &self.phash)
            .field("refreshed", &self.refreshed.as_ref().map(|r| r.len()))
            .finish()
    }
}

impl Reply {
    /// Whether this reply answers an install of the policy container whose
    /// hash is `phash`: the request a retry repeats. Every install outcome
    /// record carries a reply ([run]), so an identity used again for another
    /// policy is never mistaken for a retry.
    pub fn answers_install(&self, phash: &str) -> bool {
        matches!(self, Reply::PolicyInstall { phash: installed, .. } if installed == phash)
    }
}

/// Install the policy in `container` under the identity `id`, asked for by
/// `by`, and wait for its outcome. A retry with the same identity gets the
/// first attempt's outcome and reply, without preparing the policy again; one
/// made while the first attempt is still pending waits until it is applied
/// ([super::Journal::outcome_of]).
/// The caller must hold none of the locks the applier takes.
///
/// ## Errors
/// The container does not decode or validate, or its candidate state cannot
/// be built ([crate::policy_mgr::PolicyMgr::prepare_install]); see also
/// [super::Journal::submit].
pub async fn install(
    asm: &Arc<Assembly>,
    container: Vec<u8>,
    id: OpId,
    by: Requester,
) -> Result<Committed, ServiceError> {
    if let Some(committed) = asm.journal.outcome_of(&id).await? {
        return Ok(committed);
    }
    let prepared = prepare(asm, container).await?;
    let stores = prepared.changed_stores();
    let refreshed = refresh_before(asm, &prepared, &stores).await?;
    submit(asm, prepared, refreshed, id, by).await
}

/// Prepare the install of `container` before the queue
/// ([crate::policy_mgr::PolicyMgr::prepare_install]), noting how many flushes
/// of each trusted service had started before it began, so the apply can
/// tell which rebuilt stores to flush again once they are published.
///
/// ## Errors
/// See [crate::policy_mgr::PolicyMgr::prepare_install].
async fn prepare(asm: &Assembly, container: Vec<u8>) -> Result<PreparedPolicy, ServiceError> {
    let before = asm.ts_mgr.flush_counts();
    let mut prepared = asm.policy_mgr.prepare_install(container).await?;
    prepared.note_flushes(&before);
    Ok(prepared)
}

/// Queue the install of `prepared`, with what the refresh before the queue
/// found (`refreshed`), under the identity `id`, asked for by `by`, and wait
/// for its outcome.
///
/// ## Errors
/// See [super::Journal::submit].
async fn submit(
    asm: &Arc<Assembly>,
    prepared: PreparedPolicy,
    refreshed: Option<HashMap<IpAddr, InstallRefresh>>,
    id: OpId,
    by: Requester,
) -> Result<Committed, ServiceError> {
    asm.journal
        .submit(asm, operation(prepared, refreshed, id, by))
        .await
}

/// The install of `prepared`, with what the refresh before the queue found
/// (`refreshed`), as an operation under the identity `id`, asked for by `by`.
fn operation(
    prepared: PreparedPolicy,
    refreshed: Option<HashMap<IpAddr, InstallRefresh>>,
    id: OpId,
    by: Requester,
) -> Operation {
    let request = Install {
        base_vinst: prepared.base_vinst(),
        phash: prepared.phash().to_string(),
        prepared: Arc::new(Mutex::new(Some(prepared))),
        refreshed: refreshed.map(Arc::new),
    };
    Operation {
        id,
        by,
        kind: OpKind::Install(request),
    }
}

/// The refresh before the queue: the attributes `stores` vouch for (those of
/// the trusted services whose declaration `prepared` changes), refreshed
/// against them, for every actor with a live visa and every connected node.
/// `None`, if there are no such stores: nothing needs a refresh.
///
/// ## Errors
/// The connected nodes cannot be listed.
async fn refresh_before(
    asm: &Arc<Assembly>,
    prepared: &PreparedPolicy,
    stores: &[Arc<dyn TrustedServiceInterface>],
) -> Result<Option<HashMap<IpAddr, InstallRefresh>>, ServiceError> {
    if stores.is_empty() {
        return Ok(None);
    }
    let mut addrs: HashSet<IpAddr> = HashSet::new();
    for (_, metadata) in asm.visa_mgr.list_visa_metadata().await {
        addrs.insert(metadata.five_tuple.source_addr);
        addrs.insert(metadata.five_tuple.dest_addr);
    }
    addrs.extend(asm.actor_mgr.list_node_addrs().await?);
    let policy = prepared.snapshot().policy_arc();
    let refreshed = refresh_for_install(asm, stores, &policy.lookup_identity_keys(), addrs).await;
    let unknown = refreshed
        .values()
        .filter(|refresh| matches!(refresh.outcome, InstallRefreshOutcome::Unknown))
        .count();
    info!(target: JOURNAL, "policy install vinst={}: refreshed {} actor(s) against {} changed trusted service(s), {unknown} unknown", prepared.vinst(), refreshed.len(), stores.len());
    Ok(Some(refreshed))
}

/// What the install reads before its plan, under the applier's locks.
struct Reads {
    /// The connected nodes (`node:*` records).
    nodes: Vec<IpAddr>,
    /// The port each node registered its VSS at, for those that did.
    vss_ports: HashMap<IpAddr, u16>,
    /// The adapters docked at each node memory holds as one
    /// ([docked_adapters]): a node it does not hold is kept, never judged.
    docked: HashMap<IpAddr, Vec<IpAddr>>,
    /// The persisted router edges.
    edges: Vec<(IpAddr, IpAddr)>,
}

/// Read what the plan needs from the store: the connected nodes, their VSS
/// registrations and docked adapters, and the persisted router edges. Waits
/// while the store cannot be read.
///
/// ## Errors
/// A store error waiting cannot clear ([super::recoverable]).
async fn read(asm: &Assembly) -> Result<Reads, StoreError> {
    let nodes =
        super::until_answered("the connected nodes", || asm.actor_mgr.list_node_addrs()).await?;
    let repo = NodeRepo::new(asm.state_db.clone());
    let mut vss_ports = HashMap::new();
    let mut docked = HashMap::new();
    for node in &nodes {
        let vss = super::until_answered(&format!("the VSS registration of {node}"), || {
            repo.get_node_vss(node)
        })
        .await?;
        if let Some(vss) = vss {
            vss_ports.insert(*node, vss.port());
        }
        if let Some(adapters) = docked_adapters(asm, node).await? {
            docked.insert(*node, adapters);
        }
    }
    let edges =
        super::until_answered("the router edges", || asm.topo_mgr.persisted_edges()).await?;
    Ok(Reads {
        nodes,
        vss_ports,
        docked,
        edges,
    })
}

/// What an install's plan decided.
struct Plan {
    outcome: Outcome,
    /// What it changes, if it applies.
    applied: Option<Applied>,
}

impl Plan {
    /// A plan that changes nothing, ending as `outcome`.
    fn none(outcome: Outcome) -> Self {
        Plan {
            outcome,
            applied: None,
        }
    }
}

/// What an install that applies changes, as planned.
struct Applied {
    /// The nodes it tears down, the actor writes and the visa revocations.
    teardown: Teardown,
    /// The router links and transit set.
    links: LinkPlan,
    /// The trusted-service revisions to record for the refreshed actors it
    /// writes: (actor, source, revision, generation observed).
    revisions: Vec<(IpAddr, String, u64, u64)>,
    /// The nodes it keeps.
    kept: Vec<IpAddr>,
    /// How many visas it revokes, the teardown's included.
    revoked: u64,
    /// Every store key it changes beyond the teardown's.
    ops: Vec<DbOp>,
}

/// Carry out the install `op` asks for (`request`) on the applier: plan,
/// commit, apply. Takes the interim locks in the order the disconnect takes
/// them (`journal::disconnect::run`): the topology operation lock and the
/// node commit lock, then puts up the mark over every visa, reads what the
/// plan needs, and holds the actor and visa stores' writes. An install
/// another one overtook since it was prepared is answered Superseded before
/// the mark goes up or anything is read: it changes no visa.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &Install,
) -> Result<Committed, StoreError> {
    let topo = asm.topo_mgr.ops().await;
    let _node_commit = asm.policy_mgr.lock_node_commit().await;
    let prepared = request
        .prepared
        .lock()
        .expect("install prepared lock poisoned")
        .take();
    // The plan checks this again, under the same locks; checked here too, so
    // an overtaken install refuses no visa request and reads nothing.
    let overtaken = prepared.as_ref().is_some_and(|prepared| {
        asm.policy_mgr.get_current_snapshot().vinst() != prepared.base_vinst()
    });
    // An install can revoke any visa: the mark goes up over all of them before
    // the plan reads the visa set. From here until the operation ends, every
    // visa request that overlaps it is refused; the timings logged when it
    // is applied measure that window.
    let in_progress = (!overtaken).then(|| asm.journal.mark.begin(Scope::All));
    let started = Instant::now();
    let reads = match overtaken {
        true => None,
        false => Some(read(asm).await),
    };
    let actor_writes = asm.actor_mgr.hold_actor_writes().await;
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;

    let mut plan = match (&prepared, &reads) {
        (_, None) => Plan::none(Outcome::Superseded(SUPERSEDED.into())),
        (Some(prepared), Some(Ok(reads))) => plan(
            asm,
            &topo,
            prepared,
            request.refreshed.as_deref(),
            reads,
            &actor_writes,
            &visa_writes,
        ),
        // Not expected: the applier carries an operation out once.
        (None, _) => Plan::none(Outcome::Rejected(
            "the prepared policy was already taken".into(),
        )),
        // The reason is published (`GET /admin/journal`): the store's error
        // goes to the log only.
        (Some(_), Some(Err(e))) => {
            warn!(target: JOURNAL, "cannot read what a policy install needs: {e}");
            Plan::none(Outcome::Rejected(
                "the state the policy install needs cannot be read".into(),
            ))
        }
    };
    let planned = started.elapsed();
    let vinst = prepared.as_ref().map(PreparedPolicy::vinst);
    let reply = Reply::PolicyInstall {
        phash: request.phash.clone(),
        vinst: plan.applied.as_ref().and(vinst),
    };
    #[cfg(test)]
    let gate = op.id.gate_addr();
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;

    let about = About {
        kind: "policy-install",
        actors: plan
            .applied
            .as_ref()
            .map(|applied| applied.teardown.targets.clone())
            .unwrap_or_default(),
        epoch: None,
        cause: vinst.map(|vinst| format!("vinst {vinst}")),
        invalidated: plan
            .applied
            .as_ref()
            .map(|applied| Invalidated::All(applied.revoked)),
    };
    // The re-authentication deadline, stamped for each commit attempt: only
    // an install that applies records one.
    let stamp = plan
        .applied
        .as_ref()
        .and(vinst)
        .map(|vinst| move || reauth_obligation_op(asm, vinst));
    let ops = plan
        .applied
        .as_mut()
        .map(|applied| {
            let mut ops = std::mem::take(&mut applied.ops);
            ops.append(&mut applied.teardown.ops);
            ops
        })
        .unwrap_or_default();
    let committed = match asm
        .journal
        .commit_with_reply(
            op,
            plan.outcome.clone(),
            Some(reply),
            about,
            ops,
            stamp.as_ref().map(|stamp| stamp as _),
        )
        .await
    {
        Ok(committed) => committed,
        Err(e) => {
            // As for a disconnect: the store may hold part of the commit, so
            // the mark stays up over every visa and the visas it revokes are
            // withheld until the visa service restarts.
            std::mem::forget(in_progress);
            if let Some(applied) = &plan.applied {
                for visa_id in applied.teardown.visa_ids() {
                    asm.visa_mgr.quarantine(visa_id);
                }
            }
            return Err(e);
        }
    };
    let commit_done = started.elapsed();
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    match (plan.applied, prepared) {
        (Some(applied), Some(prepared)) => {
            let vinst = prepared.vinst();
            for node in &applied.teardown.targets {
                log_disconnected(node, DisconnectReason::Admin, committed.position);
            }
            apply(asm, &topo, applied, prepared, &actor_writes, &visa_writes);
            let applied = started.elapsed();
            info!(target: JOURNAL, "policy installed, vinst={vinst} (journal position {}): plan {planned:?}, commit {:?}, apply {:?}", committed.position, commit_done - planned, applied - commit_done);
        }
        _ => {
            debug!(target: JOURNAL, "policy install at position {}: {:?}", committed.position, committed.outcome);
        }
    }
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterApply,
    )
    .await;
    Ok(committed)
}

/// Decide the install from memory and `reads`, with no I/O: whether it still
/// applies and, if so, everything it changes. The caller holds the locks, the
/// mark and the held writes [run] takes.
///
/// - Superseded if the current policy is not the one `prepared` was built on.
/// - Each refresh in `refreshed` is written only while it still holds
///   ([still_current]): any write to the actor since, a change notice for
///   one of its sources since its lookup, or a refresh that left what the
///   changed services vouch for unknown, makes the actor unknown.
///   So does no refresh at all, for a stored actor with a live visa or a
///   connected node, when the candidate changes a trusted service; and,
///   for any install, a record that does not decode. An unknown actor is
///   not written.
/// - The services of each connected node and each refreshed actor are
///   recalculated under the candidate, except an unknown actor's.
/// - Each node is judged under the candidate, an unknown one on its held
///   attributes (one whose record does not decode is kept); one it no
///   longer approves is torn down.
/// - The router links are planned for the nodes it keeps.
/// - Every other live visa is judged ([judge_visas]).
fn plan(
    asm: &Assembly,
    topo: &TopoOps<'_>,
    prepared: &PreparedPolicy,
    refreshed: Option<&HashMap<IpAddr, InstallRefresh>>,
    reads: &Reads,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) -> Plan {
    if asm.policy_mgr.get_current_snapshot().vinst() != prepared.base_vinst() {
        return Plan::none(Outcome::Superseded(SUPERSEDED.into()));
    }
    let candidate = prepared.snapshot();
    let policy = candidate.policy_arc();
    let reader = asm.actor_mgr.actor_reader();
    // The stored actor at an address: `Ok(None)` if there is none, an error
    // if its record does not decode, which is not the same as absent.
    let read_actor = |addr: &IpAddr| match reader.get_actor_by_zpr_addr(addr) {
        Ok(actor) => Ok(Some(actor)),
        Err(StoreError::NotFound(_)) => Ok(None),
        Err(e) => Err(e),
    };
    let stored = |addr: &IpAddr| read_actor(addr).ok().flatten();

    // The refreshed actors still as they were refreshed, and the unknown ones.
    let mut updates: HashMap<IpAddr, Actor> = HashMap::new();
    let mut unknown: HashSet<IpAddr> = HashSet::new();
    let mut revisions = Vec::new();
    for (addr, refresh) in refreshed.into_iter().flatten() {
        let Some(current) = stored(addr) else {
            continue; // gone: nothing to write, and its visas are gone too
        };
        match &refresh.outcome {
            InstallRefreshOutcome::Fresh {
                actor,
                revisions: fresh,
            } if still_current(asm, &current, refresh, fresh) => {
                updates.insert(*addr, actor.clone());
                revisions.extend(
                    fresh.iter().map(|(source, rev, generation)| {
                        (*addr, source.clone(), *rev, *generation)
                    }),
                );
            }
            _ => {
                unknown.insert(*addr);
            }
        }
    }
    // An install that changes a trusted service needs a refresh of every
    // stored actor with a live visa and every connected node. One the
    // refresh did not cover (its first visa, or its node's connect, landed
    // while the refresh ran) has those attributes unknown as well. So, for
    // any install, has an actor whose record does not decode: nothing about
    // it can be judged.
    let live = visa_writes.live_visas();
    let ends = live
        .iter()
        .flat_map(|(_, metadata)| {
            [
                metadata.five_tuple.source_addr,
                metadata.five_tuple.dest_addr,
            ]
        })
        .chain(reads.nodes.iter().copied());
    for addr in ends {
        match read_actor(&addr) {
            Ok(None) => {}
            Ok(Some(_)) => {
                if refreshed.is_some_and(|refreshed| !refreshed.contains_key(&addr)) {
                    unknown.insert(addr);
                }
            }
            Err(e) => {
                if unknown.insert(addr) {
                    warn!(target: JOURNAL, "policy install vinst={}: the actor at {addr} cannot be read, its visas are revoked unjudged: {e}", prepared.vinst());
                }
            }
        }
    }
    // Services under the candidate, for every connected node and refreshed
    // actor that is not unknown (an unknown node is judged on what it holds).
    let restamped: Vec<IpAddr> = reads
        .nodes
        .iter()
        .chain(updates.keys())
        .copied()
        .filter(|addr| !unknown.contains(addr))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    for addr in restamped {
        let Some(current) = stored(&addr) else {
            continue;
        };
        let mut actor = updates.remove(&addr).unwrap_or_else(|| current.clone());
        restamp_services(&policy, &mut actor);
        if actor != current {
            updates.insert(addr, actor);
        }
    }

    // The nodes the candidate no longer approves, with their docked adapters.
    let ectx = EvalContext::new(policy.clone());
    // An actor whose record does not decode is an error here, never an
    // absent actor: a visa of it is revoked, not skipped as unresolved.
    let actor_at = |addr: &IpAddr| -> Result<Option<Actor>, ServiceError> {
        match updates.get(addr) {
            Some(actor) => Ok(Some(actor.clone())),
            None => Ok(read_actor(addr)?),
        }
    };
    // A node whose record does not decode cannot be judged, so is kept; its
    // visas are revoked unjudged (it is unknown).
    let invalid: Vec<IpAddr> = reads
        .docked
        .keys()
        .copied()
        .filter(|node| {
            actor_at(node)
                .ok()
                .flatten()
                .is_some_and(|actor| rejected_by(&ectx, &actor))
        })
        .collect();
    let vs_addr = asm.config.get_vs_addr();
    // As the teardown removes them: each node, and the adapters docked at it
    // but the visa service's own (zipline#167).
    let removed: HashSet<IpAddr> = invalid
        .iter()
        .copied()
        .chain(
            invalid
                .iter()
                .flat_map(|node| &reads.docked[node])
                .copied()
                .filter(|addr| *addr != vs_addr),
        )
        .collect();
    let kept: Vec<IpAddr> = reads
        .nodes
        .iter()
        .copied()
        .filter(|node| !removed.contains(node))
        .collect();
    for node in &invalid {
        info!(target: JOURNAL, "policy install vinst={}: connected node {node} is no longer approved by policy, disconnecting", prepared.vinst());
    }

    // With no node connected there is no link to judge: links come with the
    // nodes that connect later. The transit set applies all the same.
    let links = if kept.is_empty() {
        Ok(LinkPlan::transit_only(&candidate))
    } else {
        asm.topo_mgr
            .plan_policy_links(topo, &candidate, &kept, &reads.edges)
    };
    let mut links = match links {
        Ok(links) => links,
        Err(e) => return Plan::none(Outcome::Rejected(format!("{e}"))),
    };

    let revoke = judge_visas(
        asm,
        &candidate,
        visa_writes,
        &links,
        &removed,
        &unknown,
        &reads.vss_ports,
        &actor_at,
    );

    // Neither a removed actor's update nor its revisions are written. A
    // refresh that changed nothing of a kept actor still counts: its
    // revisions are recorded though there is nothing to write.
    let written: Vec<Actor> = updates
        .into_iter()
        .filter(|(addr, _)| !removed.contains(addr))
        .map(|(_, actor)| actor)
        .collect();
    revisions.retain(|(addr, ..)| !removed.contains(addr));
    let names: HashSet<String> = policy
        .list_services()
        .iter()
        .map(|svc| svc.id.clone())
        .collect();
    // The hostname claim pass runs again only if the service names changed:
    // only a newly named service can evict a held claim (zipline#53).
    let reclaim = names != asm.policy_service_names();
    let targets: Vec<(IpAddr, Option<&[IpAddr]>)> = invalid
        .iter()
        .map(|node| (*node, Some(reads.docked[node].as_slice())))
        .collect();
    let teardown = match plan_teardown(
        asm,
        topo,
        &targets,
        actor_writes,
        visa_writes,
        Alongside {
            updates: &written,
            names: Some((&names, reclaim)),
            revoke: &revoke,
        },
    ) {
        Ok(teardown) => teardown,
        Err(reason) => return Plan::none(Outcome::Rejected(reason)),
    };

    let mut ops = match prepared.record_ops() {
        Ok(ops) => ops,
        Err(e) => return Plan::none(Outcome::Rejected(format!("{e}"))),
    };
    ops.append(&mut links.ops);
    Plan {
        outcome: Outcome::Applied,
        applied: Some(Applied {
            revoked: teardown.revoked(),
            teardown,
            links,
            revisions,
            kept,
            ops,
        }),
    }
}

/// Whether a fresh refresh (`refresh`, with the trusted-service `revisions`
/// it saw: source, revision, invalidation generation observed) still holds
/// for the actor stored now (`current`): the actor is the one it read, and no
/// change notice for any of its sources came after its lookup (the source's
/// invalidation generation has not moved). Otherwise what it found may be out
/// of date, and the actor counts as unknown.
fn still_current(
    asm: &Assembly,
    current: &Actor,
    refresh: &InstallRefresh,
    revisions: &[(String, u64, u64)],
) -> bool {
    let Some(addr) = current.get_zpr_addr() else {
        return false;
    };
    *current == refresh.read
        && revisions.iter().all(|(source, _, generation)| {
            asm.ts_mgr.invalidation_generation(addr, source) == *generation
        })
}

/// The live visas an install revokes beside its teardown's, judged under the
/// `candidate` policy with the actors as the install writes them
/// (`actor_at`). Visas of a `removed` actor are the teardown's. Then, for each
/// visa:
///
/// - one whose recorded path the install's `links` sever is revoked: it
///   crosses a link taken down or removed, or a node no longer transit;
/// - a core visa of a node (`core_visas::is_core_flow`, its VSS visa only at
///   its registered port in `vss_ports`) is kept: it follows the node's join;
/// - a bootstrap visa is judged by its peering;
/// - any other visa of an `unknown` actor is revoked unjudged: unknown means
///   no;
/// - the rest by [visa_verdict]: revoked unless the candidate still allows
///   it, and on its stored route. Routes are those of the router as it is
///   before the install, so a visa whose route stays whole is kept, even if
///   the candidate's link costs would now choose another.
///
/// A visa that cannot be judged is revoked.
#[allow(clippy::too_many_arguments)]
fn judge_visas(
    asm: &Assembly,
    candidate: &PolicySnapshot,
    visa_writes: &HeldVisaWrites<'_>,
    links: &LinkPlan,
    removed: &HashSet<IpAddr>,
    unknown: &HashSet<IpAddr>,
    vss_ports: &HashMap<IpAddr, u16>,
    actor_at: &dyn Fn(&IpAddr) -> Result<Option<Actor>, ServiceError>,
) -> Vec<u64> {
    visa_writes
        .live_visas()
        .into_iter()
        .filter(|(id, metadata)| {
            let ends = [metadata.five_tuple.source_addr, metadata.five_tuple.dest_addr];
            if ends.iter().any(|end| removed.contains(end)) {
                return false; // the teardown revokes it
            }
            if metadata.path.as_deref().is_some_and(|path| links.severs(path)) {
                return true;
            }
            let bootstrap = metadata.zpl == BOOTSTRAP_VISA_ZPL;
            let core = ends.iter().any(|end| {
                is_core_flow(asm, end, vss_ports.get(end).copied(), &metadata.five_tuple)
            });
            let enriched = !ends.iter().any(|end| unknown.contains(end));
            revokes(bootstrap, core, enriched, || {
                match visa_verdict(asm, metadata, candidate, actor_at) {
                    Ok(verdict) => Some(verdict),
                    Err(e) => {
                        warn!(target: JOURNAL, "visa {id} cannot be judged under the new policy ({e}); revoking it");
                        None
                    }
                }
            })
        })
        .map(|(id, _)| id)
        .collect()
}

/// The store op recording the re-authentication obligation of the install
/// of `vinst` (zipline#123): every connected actor re-authenticates under it
/// by the configured deadline, or is revoked (`auth_sweep`). Built for each
/// commit attempt ([super::Journal::commit_with_reply]), so the window starts
/// when the install lands, however long the store held the commit back.
///
/// ## Errors
/// The deadline cannot be stored.
fn reauth_obligation_op(asm: &Assembly, vinst: u64) -> Result<DbOp, StoreError> {
    let deadline_secs = asm
        .config
        .core
        .reauth_deadline
        .unwrap_or(crate::config::DEFAULT_REAUTH_DEADLINE_SECS);
    ReauthRepo::obligation_op(&ReauthObligation {
        vinst,
        deadline: SystemTime::now() + Duration::from_secs(deadline_secs),
    })
}

/// Whether the policy in `ectx` affirmatively rejects the connected `actor`.
/// An evaluation error is logged and keeps the node, as before the journal.
fn rejected_by(ectx: &EvalContext, actor: &Actor) -> bool {
    match ectx.approve_connected(actor) {
        Ok(approved) => !approved,
        Err(e) => {
            warn!(target: JOURNAL, "failed to evaluate connected actor {:?} against policy: {e}", actor.get_zpr_addr());
            false
        }
    }
}

/// Bring memory in line with an install whose commit has landed: the
/// teardown (actor writes and visa revocations included), the candidate
/// published, the router links and transit set, and the trusted-service
/// revisions of the refreshed actors. Then the VSS workers of the nodes the
/// new links cut off from the visa service are stopped, and the others are
/// sent the new policy ([push_policy_to_nodes]), neither waiting on a node.
fn apply(
    asm: &Arc<Assembly>,
    topo: &TopoOps<'_>,
    applied: Applied,
    prepared: PreparedPolicy,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) {
    let vinst = prepared.vinst();
    let rejected = applied.teardown.rejected_claims();
    for _ in 0..rejected {
        asm.counters.incr(CounterType::HostnameClaimRejected);
    }
    apply_teardown(asm, topo, applied.teardown, actor_writes, visa_writes);
    let flushed = asm.policy_mgr.publish_prepared(prepared);
    reflush(asm, vinst, flushed);
    let links_down = applied.links.links_down.clone();
    let report = asm.topo_mgr.apply_policy_links(topo, applied.links);
    info!(target: JOURNAL, "policy install vinst={vinst}: links removed={} updated={} repaired={} orphaned={}, {} visa(s) revoked", report.links_removed, report.links_updated, report.links_repaired, report.orphaned_nodes.len(), applied.revoked);
    for (addr, source, revision, generation) in applied.revisions {
        asm.ts_mgr
            .record_revision_at_generation(&addr, &source, revision, generation);
    }
    let psnap = asm.policy_mgr.get_current_snapshot();
    // A node the new links cut off from the visa service gets nothing more
    // over them (g101): every call would wait out its RPC timeout. Its VSS
    // worker is stopped instead; its VS-API session ran over the same links,
    // so it rejoins, and the rejoin starts a new worker.
    let cut_off = nodes_cut_off(asm, &psnap, &links_down, &applied.kept);
    let mut reached = applied.kept;
    reached.retain(|node| {
        if !cut_off.contains(node) {
            return true;
        }
        info!(target: JOURNAL, "policy install vinst={vinst}: node {node} is cut off from the visa service, stopping its VSS worker");
        ConnectionControl::stop_vss_worker(asm.vss_mgr.get_handle(node), node);
        false
    });
    push_policy_to_nodes(asm, psnap, reached);
}

/// Flush again, now that they are published, the rebuilt stores in
/// `flushed`, whose trusted services were flushed while install `vinst` was
/// prepared or queued ([crate::policy_mgr::PolicyMgr::publish_prepared]), and
/// queue the reconcile, so a flush always reaches the store that is published
/// after it returns. Detached: a reload may wait on a remote service, and the
/// applier does not. A failed flush is retried, backing off, until it succeeds
/// or the store is no longer published: the flush it carries over has
/// already returned, so nothing else would reload the store before its data
/// expires. A later install that replaced the store (with an OIDC provider
/// under the same id, say) published data no flush carried over to. Each
/// store is flushed on its own task, so one that keeps failing holds up no
/// other.
fn reflush(asm: &Arc<Assembly>, vinst: u64, flushed: Vec<Arc<dyn TrustedServiceInterface>>) {
    for store in flushed {
        let asm = asm.clone();
        tokio::spawn(async move {
            let source = store.get_source_id();
            info!(target: JOURNAL, "policy install vinst={vinst}: trusted service {source} was flushed meanwhile, flushing its new store");
            let mut backoff = REFLUSH_FIRST_BACKOFF;
            loop {
                match crate::actor_attributes::flush_and_revalidate(
                    &asm,
                    asm.ts_mgr.flush_store(&store),
                )
                .await
                {
                    Ok(()) => return,
                    Err(ServiceError::TrustedServiceNotFound(_)) => {
                        info!(target: JOURNAL, "policy install vinst={vinst}: the new store of trusted service {source} is no longer published, not flushing it again");
                        return;
                    }
                    Err(e) => {
                        error!(target: JOURNAL, "policy install vinst={vinst}: could not flush the new store of trusted service {source}, retrying in {backoff:?}: {e}");
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(REFLUSH_MAX_BACKOFF);
                    }
                }
            }
        });
    }
}

/// The first and the longest wait before [reflush] tries a failed flush again.
const REFLUSH_FIRST_BACKOFF: Duration = Duration::from_secs(1);
const REFLUSH_MAX_BACKOFF: Duration = Duration::from_secs(60);

/// The connected nodes the visa service can no longer reach: those with no
/// route from the node it docks on (the relay). Candidates are the ends of
/// `links_down`, which the install just took down, and every node of
/// `connected` with a link up: a transit withdrawal (zl-zipline#255) cuts a
/// node off without taking any link down. A node with no link up is not a
/// candidate unless a link of it just went down: it is still joining, or
/// restored and not yet reported (R14). If the visa service is not docked, it
/// reaches no node and none is cut off.
fn nodes_cut_off(
    asm: &Assembly,
    psnap: &PolicySnapshot,
    links_down: &[(IpAddr, IpAddr)],
    connected: &[IpAddr],
) -> HashSet<IpAddr> {
    let Some(dock) = asm
        .actor_mgr
        .get_docking_node_for_adapter(&asm.config.get_vs_addr())
    else {
        return HashSet::new();
    };
    let has_link_up = |node: &IpAddr| {
        psnap
            .policy()
            .get_peers_for_node(node)
            .unwrap_or_default()
            .iter()
            .any(|peer| asm.topo_mgr.link_up(node, &peer.remote_zpr_addr))
    };
    links_down
        .iter()
        .flat_map(|&(a, b)| [a, b])
        .chain(connected.iter().copied().filter(has_link_up))
        .filter(|node| *node != dock && asm.topo_mgr.get_best_route(&dock, node).is_none())
        .collect()
}

/// Send each of `nodes` the installed policy over its VSS: its topology under
/// `psnap`, the auth-services list (OIDC providers are declared in policy),
/// and the request to re-authenticate the node and the adapters docked at it
/// under the new generation (zipline#123).
///
/// Detached, one task per node (g101): a node whose VSS is slow or
/// unreachable delays only its own calls, never the applier. A node without a
/// worker gets all of this when its worker starts. Failures are logged: the
/// deadline rule in `auth_sweep` asks again whoever still owes the
/// re-authentication.
fn push_policy_to_nodes(asm: &Arc<Assembly>, psnap: PolicySnapshot, nodes: Vec<IpAddr>) {
    if nodes.is_empty() {
        return;
    }
    let asm = asm.clone();
    tokio::spawn(async move {
        let services = match asm.actor_mgr.get_auth_services_list(asm.clone()).await {
            Ok(services) => Some(services),
            Err(e) => {
                error!(target: JOURNAL, "failed to list the auth services after a policy install: {e}");
                None
            }
        };
        for node in nodes {
            let Some(vss) = asm.vss_mgr.get_handle(&node) else {
                continue;
            };
            let mut actors = vec![node];
            actors.extend(asm.actor_mgr.adapters_docked_at(&node));
            let (asm, psnap, services) = (asm.clone(), psnap.clone(), services.clone());
            tokio::spawn(async move {
                // A newer install replaced this policy: its own push carries
                // the newer one, which this one, sent after it, would roll
                // back. The check and the send are not atomic; ordering the
                // sends per node is the deliverer's (zl-zipline#359).
                let current = asm.policy_mgr.get_current_snapshot().vinst();
                if current != psnap.vinst() {
                    debug!(target: JOURNAL, "policy vinst={} replaced by vinst={current}, not pushing it to node {node}", psnap.vinst());
                    return;
                }
                if let Err(e) = vss.set_topology(psnap).await {
                    error!(target: JOURNAL, "failed to set topology for node {node}: {e}");
                }
                if let Some(services) = services
                    && let Err(e) = vss.set_services(services).await
                {
                    error!(target: JOURNAL, "failed to set_services on node {node}: {e}");
                }
                let asked = actors.len();
                debug!(target: JOURNAL, "requesting re-authentication of {asked} actor(s) via node {node}");
                match vss.request_auths(actors).await {
                    Ok(accepted) if accepted == asked => {}
                    Ok(accepted) => {
                        warn!(target: JOURNAL, "node {node} accepted re-authentication of {accepted} of {asked} actor(s)");
                    }
                    Err(e) => {
                        error!(target: JOURNAL, "failed to request_auths on node {node}: {e}")
                    }
                }
            });
        }
    });
}

#[cfg(test)]
pub(crate) mod tests {
    //! The policy install on the applier: whole or absent across a crash at
    //! each step, a lost reply and a cancelled caller, one landing for a
    //! retried identity, refused when another install landed first, and the
    //! mark over every visa while it is planned. What it does in its one
    //! commit: the nodes it keeps and tears down, the services it grants
    //! them, the links, the transit set and the visas they carry, the
    //! attributes the trusted services it changes vouch for, and the hostname
    //! claims its service names evict; what it sends the nodes after.
    use super::*;
    use crate::assembly::tests::{
        new_assembly_for_tests, new_assembly_on_db, new_assembly_with_event_rx_and_db,
    };
    use crate::db::Obligation;
    use crate::db::{FakeDb, FaultMode};
    use crate::event_mgr::tests::make_node_join_policy;
    use crate::journal::join::tests::bootstrap_node;
    use crate::test_helpers::{
        TS_KEY, TrustedServiceSpec, build_sweep_asm, create_sweep_visa,
        make_actor_with_services_defexp, make_adapter_actor_defexp, make_node_actor_defexp,
        make_trusted_services_policy_allowing, policy_with_peerings_and_node_cns, register_ts,
        seed_source_attr, stored_attr,
    };
    use crate::visareq_worker::race_gate;
    use libeval::attribute::{Attribute, key};
    use std::path::{Path, PathBuf};
    use tokio::sync::mpsc;
    use zpr::policy_types::{Scope as PolicyScope, Service, ServiceType};

    /// Install `container` through the operation, as `POST /admin/policies`
    /// does, and return its outcome, which must be an applied install.
    pub(crate) async fn install_policy(asm: &Arc<Assembly>, container: Vec<u8>) -> Committed {
        let committed = install(asm, container, OpId::mint(), Requester::Service("test"))
            .await
            .expect("the install is carried out");
        assert_eq!(committed.outcome, Outcome::Applied, "the install applies");
        committed
    }

    /// Install `container` with `stores` taken for the trusted services it
    /// changes, so their attributes are refreshed before the queue.
    async fn install_refreshing(
        asm: &Arc<Assembly>,
        container: Vec<u8>,
        stores: &[Arc<dyn TrustedServiceInterface>],
    ) -> Committed {
        let prepared = prepare(asm, container).await.unwrap();
        let refreshed = refresh_before(asm, &prepared, stores).await.unwrap();
        submit(
            asm,
            prepared,
            refreshed,
            OpId::mint(),
            Requester::Service("test"),
        )
        .await
        .unwrap()
    }

    /// The install of `container`, prepared now against the current policy
    /// with what the refresh found taken as `refreshed`, as an operation under
    /// the identity `id`.
    async fn prepared_op(
        asm: &Arc<Assembly>,
        container: Vec<u8>,
        refreshed: Option<HashMap<IpAddr, InstallRefresh>>,
        id: OpId,
    ) -> Operation {
        let prepared = prepare(asm, container).await.unwrap();
        operation(prepared, refreshed, id, Requester::Service("test"))
    }

    /// A visa service whose policy admits any node, holding a node at `addr`
    /// with a visa. Returns the assembly, its store, the node and the visa.
    async fn fixture(addr: &str) -> (Arc<Assembly>, Arc<FakeDb>, IpAddr, u64) {
        let (asm, event_rx, db) = new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);
        asm.policy_mgr
            .update_policy_from_container_bytes(make_node_join_policy(None))
            .await
            .unwrap();
        let node: IpAddr = addr.parse().unwrap();
        asm.actor_mgr
            .add_node(
                &bootstrap_node(addr, "node-j3b"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        asm.topo_mgr.add_node(node).unwrap();
        let visa = create_sweep_visa(&asm, &node, 0).await;
        (asm, db, node, visa)
    }

    /// A policy that admits only another node: installed over [fixture], it
    /// tears the fixture's node down.
    fn rejecting_policy() -> Vec<u8> {
        let other: IpAddr = "fd5a:5052::2".parse().unwrap();
        policy_with_peerings_and_node_cns(&[], &[(other, "node-other")])
    }

    /// What a visa service holds of an install of [rejecting_policy] over
    /// [fixture]: the current vinst, and whether the node and its visa are
    /// still there.
    async fn held(asm: &Assembly, node: IpAddr, visa: u64) -> (u64, bool, bool) {
        (
            asm.policy_mgr.get_current_snapshot().vinst(),
            asm.actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_some(),
            asm.visa_mgr.get_visa_by_id(visa).await.unwrap().is_some(),
        )
    }

    /// Whether a re-authentication obligation for `vinst` is recorded.
    async fn reauth_recorded(asm: &Assembly, vinst: u64) -> bool {
        ReauthRepo::new(asm.state_db.clone())
            .list_obligations()
            .await
            .unwrap()
            .iter()
            .any(|ob| ob.vinst == vinst)
    }

    /// Park the install of [rejecting_policy] over [fixture] at `point` and
    /// "crash" there: restart on the same store. Returns what the restarted
    /// service holds, and the vinst before the install.
    async fn crash_install_at(addr: &str, point: race_gate::Point) -> ((u64, bool, bool), u64) {
        let (asm, db, node, visa) = fixture(addr).await;
        let before = asm.policy_mgr.get_current_snapshot().vinst();
        let id = OpId::mint();
        let (parked, _resume) = race_gate::arm(id.gate_addr(), point);
        let op = prepared_op(&asm, rejecting_policy(), None, id).await;
        let _parked_install = tokio::spawn({
            let asm = asm.clone();
            async move { asm.journal.submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the install must reach the gate");
        race_gate::disarm(&id.gate_addr());
        let (restarted, _rx) = new_assembly_on_db(db).await;
        (held(&restarted, node, visa).await, before)
    }

    /// A crash after the plan leaves nothing of the install: the policy, the
    /// node and its visa are as they were.
    #[tokio::test]
    async fn test_a_crash_after_the_install_plan_leaves_nothing() {
        let (held, before) = crash_install_at("fd5a:5052:3b::1", race_gate::Point::AfterPlan).await;
        assert_eq!(held, (before, true, true));
    }

    /// A crash after the commit leaves the whole install: the new policy, the
    /// node it no longer approves and its visa gone.
    #[tokio::test]
    async fn test_a_crash_after_the_install_commit_leaves_the_whole_install() {
        let (held, before) =
            crash_install_at("fd5a:5052:3b::2", race_gate::Point::AfterCommit).await;
        assert_eq!(held, (before + 1, false, false));
    }

    /// A crash after the apply leaves the whole install.
    #[tokio::test]
    async fn test_a_crash_after_the_install_apply_leaves_the_whole_install() {
        let (held, before) =
            crash_install_at("fd5a:5052:3b::3", race_gate::Point::AfterApply).await;
        assert_eq!(held, (before + 1, false, false));
    }

    /// An install tears down the node it no longer approves in its own
    /// commit, with the node's visas: one operation in the journal, no
    /// disconnect queued after it, no revocation obligation, and the
    /// re-authentication deadline recorded with the policy.
    #[tokio::test]
    async fn test_an_install_tears_down_a_node_in_its_own_commit() {
        let (asm, _db, node, visa) = fixture("fd5a:5052:3b::4").await;
        let committed = install_policy(&asm, rejecting_policy()).await;
        let vinst = asm.policy_mgr.get_current_snapshot().vinst();
        assert_eq!(held(&asm, node, visa).await, (vinst, false, false));
        assert!(!asm.topo_mgr.has_node(&node), "the node leaves the router");
        let page = asm.journal.page(10, None);
        assert_eq!(page.operations.len(), 1, "one operation: {page:?}");
        let entry = &page.operations[0];
        assert_eq!(entry.position, committed.position);
        assert_eq!(entry.kind, "policy-install");
        assert_eq!(entry.actors, vec![node.to_string()]);
        let invalidated = entry.invalidated.as_ref().expect("it revoked visas");
        assert_eq!(invalidated.scope, "all");
        assert_eq!(invalidated.visas, 1);
        assert!(
            crate::db::RevocationRepo::new(asm.state_db.clone())
                .list()
                .await
                .unwrap()
                .is_empty(),
            "no revocation obligation"
        );
        assert!(reauth_recorded(&asm, vinst).await);
        assert_eq!(
            committed.reply,
            Some(Reply::PolicyInstall {
                phash: crate::loaded_policy::hash_container(&rejecting_policy()).unwrap(),
                vinst: Some(vinst),
            })
        );
    }

    /// An install whose commit reply is lost is found landed by its outcome
    /// record and applied once; a retry with the same identity gets the same
    /// outcome and reply without preparing the policy again, and an identity
    /// reused for another policy is told apart by its reply.
    #[tokio::test]
    async fn test_an_install_with_a_lost_reply_lands_once_and_a_retry_gets_its_reply() {
        let (asm, db, node, visa) = fixture("fd5a:5052:3b::5").await;
        let before = asm.policy_mgr.get_current_snapshot().vinst();
        db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
        let id = OpId::mint();
        let by = || Requester::Service("test");
        let first = install(&asm, rejecting_policy(), id, by()).await.unwrap();
        assert_eq!(first.outcome, Outcome::Applied);
        assert_eq!(held(&asm, node, visa).await, (before + 1, false, false));
        // A container that does not even decode: the retry is not prepared.
        let again = install(&asm, b"not a policy".to_vec(), id, by())
            .await
            .unwrap();
        assert_eq!(again, first, "the same outcome and reply");
        assert_eq!(asm.journal.position(), 1, "one commit");
        let reply = first.reply.unwrap();
        assert!(
            reply.answers_install(
                &crate::loaded_policy::hash_container(&rejecting_policy()).unwrap()
            )
        );
        assert!(!reply.answers_install(&crate::loaded_policy::hash_container(b"another").unwrap()));
        let (restarted, _rx) = new_assembly_on_db(db).await;
        assert_eq!(
            held(&restarted, node, visa).await,
            (before + 1, false, false)
        );
    }

    /// An install whose caller goes away after it is queued is carried out.
    #[tokio::test]
    async fn test_a_cancelled_install_is_carried_out() {
        let (asm, _db, node, visa) = fixture("fd5a:5052:3b::6").await;
        let before = asm.policy_mgr.get_current_snapshot().vinst();
        let id = OpId::mint();
        let (parked, resume) = race_gate::arm(id.gate_addr(), race_gate::Point::AfterPlan);
        let op = prepared_op(&asm, rejecting_policy(), None, id).await;
        let caller = tokio::spawn({
            let asm = asm.clone();
            async move { asm.journal.submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the install must reach its plan");
        race_gate::disarm(&id.gate_addr());
        caller.abort();
        resume.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            while held(&asm, node, visa).await != (before + 1, false, false) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the install lands whole");
    }

    /// A retry of an install whose commit has landed but whose apply has not
    /// waits for the apply: it never answers that the policy is installed
    /// while the old one is still published.
    #[tokio::test]
    async fn test_a_retry_before_the_apply_waits_for_it() {
        let (asm, _db, _node, _visa) = fixture("fd5a:5052:3b::8").await;
        let before = asm.policy_mgr.get_current_snapshot().vinst();
        let id = OpId::mint();
        let (parked, resume) = race_gate::arm(id.gate_addr(), race_gate::Point::AfterCommit);
        let first = tokio::spawn({
            let asm = asm.clone();
            async move { install(&asm, rejecting_policy(), id, Requester::Service("test")).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the install must reach its commit");
        race_gate::disarm(&id.gate_addr());
        let retry = tokio::spawn({
            let asm = asm.clone();
            async move {
                let committed = install(&asm, rejecting_policy(), id, Requester::Service("test"))
                    .await
                    .unwrap();
                (committed, asm.policy_mgr.get_current_snapshot().vinst())
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!retry.is_finished(), "the retry waits for the apply");
        resume.notify_one();
        let first = first.await.unwrap().unwrap();
        let (again, published) = retry.await.unwrap();
        assert_eq!(again, first, "the retry gets the first attempt's outcome");
        assert_eq!(
            published,
            before + 1,
            "the policy was published before it answered"
        );
    }

    /// The re-authentication window starts when the install lands: a commit
    /// the store holds back is retried with a deadline stamped for each
    /// attempt, so the nodes still get the whole window.
    #[tokio::test]
    async fn test_a_retried_commit_still_gives_the_full_reauth_window() {
        let (asm, db, _node, _visa) = fixture("fd5a:5052:3b::9").await;
        let window = Duration::from_secs(
            asm.config
                .core
                .reauth_deadline
                .unwrap_or(crate::config::DEFAULT_REAUTH_DEADLINE_SECS),
        );
        db.set_key_fault("reauth:", FaultMode::Reject); // fails the commit
        let installing = tokio::spawn({
            let asm = asm.clone();
            async move { install_policy(&asm, rejecting_policy()).await }
        });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!installing.is_finished(), "the install waits for the store");
        let recovered = SystemTime::now();
        db.set_key_fault("reauth:", FaultMode::None);
        let committed = tokio::time::timeout(Duration::from_secs(10), installing)
            .await
            .expect("the install commits once the store recovers")
            .unwrap();
        assert_eq!(committed.outcome, Outcome::Applied);

        let obligations = ReauthRepo::new(asm.state_db.clone())
            .list_obligations()
            .await
            .unwrap();
        let deadline = obligations
            .iter()
            .map(|ob| ob.deadline)
            .max()
            .expect("the install records its deadline");
        assert!(
            deadline >= recovered + window,
            "the window starts when the commit lands, not when it was planned"
        );
    }

    /// The trusted service of [attr_policy]: a file store `attrfile` vending
    /// `color` as `user.color`, its records expiring after `secs`.
    fn attrfile_spec(secs: u32) -> TrustedServiceSpec<'static> {
        TrustedServiceSpec {
            id: "attrfile",
            api: "file",
            expiration_seconds: Some(secs),
            mappings: &["color -> user.color"],
            identity: &[],
            oidc: None,
            attr_query: None,
        }
    }

    /// The policy of [attr_visa_fixture]: [attrfile_spec] with `secs`, and
    /// `svc:web` (TCP 80) open to clients whose `user.color` is red.
    /// Installing it with another `secs` rebuilds the store.
    fn attr_policy(secs: u32) -> Vec<u8> {
        make_trusted_services_policy_allowing(
            &[attrfile_spec(secs)],
            &[("svc:web", 80)],
            Some(("user.color", "red")),
        )
    }

    /// A live visa that depends on an attribute a trusted service vends. Over
    /// `db`, the policy is [attr_policy], and the attribute file in `dir`
    /// gives the sweep's client adapter (cn `src`) the color red. Both sweep
    /// adapters dock at one node, the provider offers `svc:web`, and the
    /// client's visa to it has been through a pass, which kept it.
    /// Returns the assembly, the attribute file, the visa's requesting node
    /// and the visa.
    async fn attr_visa_fixture(
        db: Arc<FakeDb>,
        dir: &Path,
    ) -> (Arc<Assembly>, PathBuf, IpAddr, u64) {
        let attrs = dir.join("attrfile.json");
        std::fs::write(
            &attrs,
            r#"{"device.zpr.adapter.cn": {"src": {"color": ["red"]}}}"#,
        )
        .unwrap();
        let (asm, event_rx) = crate::assembly::tests::new_assembly_on(
            db,
            None,
            Some(attr_policy(3600)),
            dir.to_path_buf(),
        )
        .await;
        std::mem::forget(event_rx);
        let node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        asm.actor_mgr
            .add_node(
                &make_node_actor_defexp(&node.to_string(), "na", "10.0.0.1:1"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        asm.topo_mgr.add_node(node).unwrap();
        for adapter in [
            make_adapter_actor_defexp("fd5a:5052:4000::a", "src"),
            make_actor_with_services_defexp(
                libeval::attribute::ROLE_ADAPTER,
                "fd5a:5052:4000::b",
                &["svc:web"],
                "dst",
            ),
        ] {
            asm.actor_mgr
                .add_adapter_via_node(&adapter, &node, &Default::default())
                .await
                .unwrap();
        }
        let asm = Arc::new(asm);
        let vinst = asm.policy_mgr.get_current_snapshot().vinst();
        let visa = create_sweep_visa(&asm, &node, vinst).await;
        drop(
            asm.revocations
                .begin(Obligation::attributes(Vec::new()))
                .await
                .unwrap(),
        );
        crate::event_mgr::reconcile_obligations(&asm).await;
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("red".to_string()),
            "the pass gave the client its color"
        );
        assert!(!revoked(&asm, node, visa).await, "the pass kept the visa");
        (asm, attrs, node, visa)
    }

    /// Whether the visa `visa` held by `node` is revoked.
    async fn revoked(asm: &Assembly, node: IpAddr, visa: u64) -> bool {
        asm.visa_mgr
            .get_pending_revoke_visa_ids_for_node(&node)
            .await
            .unwrap()
            .contains(&visa)
    }

    /// Whether the published `attrfile` store has withdrawn the client's color.
    async fn color_withdrawn(asm: &Assembly) -> bool {
        let src = [("device.zpr.adapter.cn".to_string(), "src".to_string())];
        asm.ts_mgr
            .get_attributes_from_source_for_actor("attrfile", &src)
            .await
            .iter()
            .all(|r| r.as_ref().is_ok_and(|attrs| attrs.is_empty()))
    }

    /// A cache flush (or an empty change notice) of a trusted service that
    /// lands while an install rebuilds that service is not lost: the flush
    /// reached the store published then, not the install's rebuilt one, but
    /// once the install publishes, the rebuilt store is flushed too. So an
    /// attribute withdrawn before the flush is gone from the published store,
    /// and the pass the flush queues revokes the visa relying on it.
    /// Checked for a flush while the install prepares and for one between its
    /// plan and its apply.
    #[tokio::test]
    async fn test_a_flush_during_an_install_reaches_the_published_store() {
        for park in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (asm, attrs, node, visa) =
                attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
            let before = asm.policy_mgr.get_current_snapshot().vinst();

            // The install rebuilds the store, which reads the client's color;
            // then the color is withdrawn and the service flushed.
            let id = OpId::mint();
            let (parked, resume) = race_gate::arm(id.gate_addr(), race_gate::Point::AfterPlan);
            if !park {
                race_gate::disarm(&id.gate_addr());
            }
            let op = prepared_op(&asm, attr_policy(7200), None, id).await;
            std::fs::write(&attrs, r#"{"device.zpr.adapter.cn": {"src": {}}}"#).unwrap();
            let installing = tokio::spawn({
                let asm = asm.clone();
                async move { asm.journal.submit(&asm, op).await }
            });
            if park {
                tokio::time::timeout(Duration::from_secs(5), parked.notified())
                    .await
                    .expect("the install must reach its plan");
                race_gate::disarm(&id.gate_addr());
            }
            asm.ts_mgr.flush_one("attrfile").await.unwrap();
            resume.notify_one();
            let committed = installing.await.unwrap().unwrap();
            assert_eq!(committed.outcome, Outcome::Applied, "park={park}");
            assert_eq!(asm.policy_mgr.get_current_snapshot().vinst(), before + 1);
            assert!(
                !revoked(&asm, node, visa).await,
                "the install keeps the visa, park={park}"
            );

            tokio::time::timeout(Duration::from_secs(5), async {
                while !color_withdrawn(&asm).await {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!("the published store keeps a withdrawn attribute, park={park}")
            });
            crate::event_mgr::reconcile_obligations(&asm).await;
            assert!(
                revoked(&asm, node, visa).await,
                "the queued pass revokes the visa the withdrawn attribute allowed, park={park}"
            );
        }
    }

    /// A live visa whose actor's record does not decode cannot be judged:
    /// unknown means no, so the install revokes it unjudged, as for an actor
    /// whose refresh failed. It is never skipped as if its actor were gone.
    #[tokio::test]
    async fn test_an_install_revokes_a_visa_of_an_unreadable_actor() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(FakeDb::new());
        let (asm, _attrs, node, visa) = attr_visa_fixture(db.clone(), dir.path()).await;
        crate::test_helpers::make_actor_records_undecodable(&asm, &db).await;
        let committed = install_policy(&asm, attr_policy(7200)).await;
        assert_eq!(committed.outcome, Outcome::Applied);
        let kept = asm.visa_mgr.get_visa_by_id(visa).await.unwrap().is_some();
        assert!(
            !kept || revoked(&asm, node, visa).await,
            "the visa of an unreadable actor is revoked"
        );
    }

    /// An install another one overtook answers Superseded at once: it puts
    /// up no mark, so a visa request overlapping it is not refused.
    #[tokio::test]
    async fn test_a_superseded_install_puts_up_no_mark() {
        let (asm, _db, node, _visa) = fixture("fd5a:5052:3b::41").await;
        let first = prepared_op(&asm, make_node_join_policy(None), None, OpId::mint()).await;
        let second = prepared_op(&asm, make_node_join_policy(None), None, OpId::mint()).await;
        assert_eq!(
            asm.journal.submit(&asm, first).await.unwrap().outcome,
            Outcome::Applied
        );
        let reading = asm.journal.mark.read();
        let refused = asm.journal.submit(&asm, second).await.unwrap();
        assert_eq!(refused.outcome, Outcome::Superseded(SUPERSEDED.into()));
        assert!(
            !asm.journal.mark.overlapped(reading.start(), &[node]),
            "a superseded install marks nothing"
        );
    }

    /// A start trusts none of the freshness state a previous run held in
    /// memory. Here an install rebuilds a store, a flush reaches the old
    /// store meanwhile (its own obligation, if any, already complete), and
    /// the service stops after the install's commit, before its apply flushes
    /// the rebuilt store again and records that flush's obligation (the apply
    /// is memory only, so stopping before it leaves the same store). Nothing
    /// is pending, yet the visa the install kept relies on an attribute the
    /// reloaded store no longer vends: the start's own pass revokes it.
    #[tokio::test]
    async fn test_a_crash_before_the_reflush_is_recorded_is_rechecked_at_start() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(FakeDb::new());
        let (asm, attrs, node, visa) = attr_visa_fixture(db.clone(), dir.path()).await;

        let id = OpId::mint();
        let (parked, _resume) = race_gate::arm(id.gate_addr(), race_gate::Point::AfterCommit);
        let op = prepared_op(&asm, attr_policy(7200), None, id).await;
        std::fs::write(&attrs, r#"{"device.zpr.adapter.cn": {"src": {}}}"#).unwrap();
        asm.ts_mgr.flush_one("attrfile").await.unwrap();
        let _parked_install = tokio::spawn({
            let asm = asm.clone();
            async move { asm.journal.submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the install must reach its commit");
        race_gate::disarm(&id.gate_addr());

        let (restarted, _event_rx) =
            crate::assembly::tests::new_assembly_on(db, None, None, dir.path().to_path_buf()).await;
        let restarted = Arc::new(restarted);
        assert!(
            crate::db::RevocationRepo::new(restarted.state_db.clone())
                .list()
                .await
                .unwrap()
                .is_empty(),
            "nothing is left pending"
        );
        crate::event_mgr::begin_startup_pass(&restarted)
            .await
            .unwrap();
        crate::event_mgr::reconcile_obligations(&restarted).await;
        assert!(
            revoked(&restarted, node, visa).await,
            "the start's pass revokes the visa the withdrawn attribute allowed"
        );
    }

    /// The retry of a failed flush of a rebuilt store flushes that store
    /// only: once a later install has replaced it, the retry stops. Here the
    /// later install declares an OIDC provider under the same id, whose flush
    /// would strip every login made against it.
    #[tokio::test]
    async fn test_a_flush_retry_leaves_a_store_published_after_it_alone() {
        use crate::test_helpers::make_test_oidc_config;
        let dir = tempfile::tempdir().unwrap();
        let attrs = dir.path().join("attrfile.json");
        std::fs::write(
            &attrs,
            r#"{"device.zpr.adapter.cn": {"src": {"color": ["red"]}}}"#,
        )
        .unwrap();
        let (asm, event_rx) = crate::assembly::tests::new_assembly_on(
            Arc::new(FakeDb::new()),
            None,
            Some(make_trusted_services_policy_allowing(
                &[attrfile_spec(3600)],
                &[],
                None,
            )),
            dir.path().to_path_buf(),
        )
        .await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);

        // The rebuilt store's flush fails, so its retry backs off.
        let op = prepared_op(
            &asm,
            make_trusted_services_policy_allowing(&[attrfile_spec(7200)], &[], None),
            None,
            OpId::mint(),
        )
        .await;
        std::fs::write(&attrs, "not json").unwrap();
        assert!(asm.ts_mgr.flush_one("attrfile").await.is_err());
        let committed = asm.journal.submit(&asm, op).await.unwrap();
        assert_eq!(committed.outcome, Outcome::Applied);

        // A later install declares an OIDC provider under the same id.
        let oidc = TrustedServiceSpec {
            id: "attrfile",
            api: "oidc",
            expiration_seconds: Some(300),
            mappings: &["sub -> user.oidc-subject"],
            identity: &["sub"],
            oidc: Some(make_test_oidc_config()),
            attr_query: None,
        };
        install_policy(
            &asm,
            make_trusted_services_policy_allowing(&[oidc], &[], None),
        )
        .await;
        let revision = || {
            asm.ts_mgr
                .credential_sources()
                .into_iter()
                .find(|(id, _)| id == "attrfile")
                .map(|(_, revision)| revision)
                .expect("the OIDC provider is published")
        };
        let published = revision();

        // Past the retry's first backoff.
        tokio::time::sleep(REFLUSH_FIRST_BACKOFF * 3).await;
        assert_eq!(
            revision(),
            published,
            "the old retry must not flush the OIDC provider"
        );
    }

    /// A flush again of a rebuilt store that fails is retried until it
    /// succeeds: the flush it carries over already returned, so nothing else
    /// would reload the store before its data expires. Here the attribute file
    /// is unreadable when the flush lands and is fixed afterwards.
    #[tokio::test]
    async fn test_a_failed_flush_of_a_rebuilt_store_is_retried() {
        use crate::test_helpers::{TrustedServiceSpec, make_trusted_services_policy};
        let dir = tempfile::tempdir().unwrap();
        let attrs = dir.path().join("attrfile.json");
        std::fs::write(
            &attrs,
            r#"{"device.zpr.adapter.cn": {"alice": {"color": ["red"]}}}"#,
        )
        .unwrap();
        let file_spec = |secs: u32| TrustedServiceSpec {
            id: "attrfile",
            api: "file",
            expiration_seconds: Some(secs),
            mappings: &["color -> user.color"],
            identity: &[],
            oidc: None,
            attr_query: None,
        };
        let (asm, event_rx) = crate::assembly::tests::new_assembly_on(
            Arc::new(FakeDb::new()),
            None,
            Some(make_trusted_services_policy(&[file_spec(3600)])),
            dir.path().to_path_buf(),
        )
        .await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);

        let op = prepared_op(
            &asm,
            make_trusted_services_policy(&[file_spec(7200)]),
            None,
            OpId::mint(),
        )
        .await;
        std::fs::write(&attrs, "not json").unwrap();
        assert!(asm.ts_mgr.flush_one("attrfile").await.is_err());
        let committed = asm.journal.submit(&asm, op).await.unwrap();
        assert_eq!(committed.outcome, Outcome::Applied);
        std::fs::write(&attrs, r#"{"device.zpr.adapter.cn": {"alice": {}}}"#).unwrap();

        let alice = [("device.zpr.adapter.cn".to_string(), "alice".to_string())];
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let found = asm
                    .ts_mgr
                    .get_attributes_from_source_for_actor("attrfile", &alice)
                    .await;
                if found.iter().all(|r| r.as_ref().is_ok_and(|a| a.is_empty())) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the failed flush of the rebuilt store is retried");
    }

    /// A node push sends only the policy still published: a push whose
    /// policy a newer install replaced before the push got to the node sends
    /// nothing, so it cannot land after the newer install's push and roll the
    /// node back. A push of the current policy is sent.
    #[tokio::test]
    async fn test_a_push_of_a_replaced_policy_sends_nothing() {
        let (asm, _db, node, _visa) = fixture("fd5a:5052:3b::9").await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        asm.vss_mgr.insert_test_handle(node, tx);
        let replaced = asm.policy_mgr.get_current_snapshot();
        asm.policy_mgr
            .update_policy_from_container_bytes(rejecting_policy())
            .await
            .unwrap();

        push_policy_to_nodes(&asm, replaced, vec![node]);
        let sent = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await;
        assert!(sent.is_err(), "a replaced policy is not pushed");

        push_policy_to_nodes(&asm, asm.policy_mgr.get_current_snapshot(), vec![node]);
        let sent = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("the current policy is pushed");
        assert!(matches!(sent, Some(crate::vss::VssCmd::SetTopology(..))));
    }

    /// Two installs prepared against the same policy: the first lands, and
    /// the second, which would undo it, is superseded and changes nothing.
    #[tokio::test]
    async fn test_an_install_prepared_before_another_landed_is_superseded() {
        let (asm, _db, node, visa) = fixture("fd5a:5052:3b::7").await;
        let before = asm.policy_mgr.get_current_snapshot().vinst();
        let first = prepared_op(&asm, rejecting_policy(), None, OpId::mint()).await;
        let second = prepared_op(&asm, make_node_join_policy(None), None, OpId::mint()).await;
        let landed = asm.journal.submit(&asm, first).await.unwrap();
        assert_eq!(landed.outcome, Outcome::Applied);
        let refused = asm.journal.submit(&asm, second).await.unwrap();
        assert_eq!(refused.outcome, Outcome::Superseded(SUPERSEDED.into()));
        assert!(matches!(
            refused.reply,
            Some(Reply::PolicyInstall { vinst: None, .. })
        ));
        assert_eq!(held(&asm, node, visa).await, (before + 1, false, false));
        assert!(!reauth_recorded(&asm, before + 2).await);
    }

    /// An install parked after its plan has the mark up over every visa, so a
    /// visa decided across it, of any actor, is refused at its commit check.
    #[tokio::test]
    async fn test_a_visa_decided_across_an_install_is_refused() {
        let (asm, _db, node, _visa) = fixture("fd5a:5052:3b::8").await;
        let other: IpAddr = "fd5a:5052:3b::9".parse().unwrap();
        let start = asm.journal.mark.read().start();
        let id = OpId::mint();
        let (parked, resume) = race_gate::arm(id.gate_addr(), race_gate::Point::AfterPlan);
        let op = prepared_op(&asm, make_node_join_policy(None), None, id).await;
        let installing = tokio::spawn({
            let asm = asm.clone();
            async move { asm.journal.submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the install must reach its plan");
        race_gate::disarm(&id.gate_addr());
        assert!(asm.journal.mark.overlapped(start, &[node]));
        assert!(asm.journal.mark.overlapped(start, &[other]));
        resume.notify_one();
        installing.await.unwrap().unwrap();
    }

    /// Every connected node the policy approves is kept, and with no node
    /// connected the install applies all the same.
    #[tokio::test]
    async fn test_an_install_keeps_every_node_it_approves() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        install_policy(&asm, make_node_join_policy(None)).await;
        let mut nodes = Vec::new();
        for (addr, cn) in [("fd5a:5052::1", "node-a"), ("fd5a:5052::2", "node-b")] {
            asm.actor_mgr
                .add_node(
                    &make_node_actor_defexp(addr, cn, "[fd5a:5052::101]:1234"),
                    false,
                    &Default::default(),
                )
                .await
                .unwrap();
            nodes.push(addr.parse::<IpAddr>().unwrap());
        }
        install_policy(&asm, make_node_join_policy(None)).await;
        let mut kept = asm.actor_mgr.list_node_addrs().await.unwrap();
        kept.sort();
        assert_eq!(kept, nodes);
    }

    /// A policy with no join policy approves no node: every connected node is
    /// torn down.
    #[tokio::test]
    async fn test_an_install_tears_down_every_node_it_no_longer_approves() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        for (addr, cn) in [("fd5a:5052::1", "node-a"), ("fd5a:5052::2", "node-b")] {
            asm.actor_mgr
                .add_node(
                    &make_node_actor_defexp(addr, cn, "[fd5a:5052::101]:1234"),
                    false,
                    &Default::default(),
                )
                .await
                .unwrap();
        }
        // The default test policy has no join policy.
        let default_policy = asm.policy_mgr.get_current_container();
        install_policy(&asm, default_policy.as_bytes().to_vec()).await;
        assert!(asm.actor_mgr.list_node_addrs().await.unwrap().is_empty());
    }

    /// A single-endpoint regular [Service] with the given id, for a policy
    /// that grants it.
    fn svc(id: &str) -> Service {
        Service {
            id: id.to_string(),
            endpoints: vec![PolicyScope {
                protocol: 0,
                flag: None,
                port: Some(4000),
                port_range: None,
            }],
            kind: ServiceType::Regular,
        }
    }

    /// The set of service names in `names`.
    fn service_set(names: &[&str]) -> HashSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    /// Store a connected node at `addr` (CN `cn`) providing `services`, in both
    /// the actor store and the router: the state a connect leaves behind.
    async fn add_live_node_with_services(
        asm: &Assembly,
        addr: &str,
        cn: &str,
        services: &[&str],
    ) -> IpAddr {
        let mut node = make_node_actor_defexp(addr, cn, "[fd5a:5052::101]:1234");
        node.set_services(service_set(services));
        asm.actor_mgr
            .add_node(&node, false, &Default::default())
            .await
            .unwrap();
        let naddr: IpAddr = addr.parse().unwrap();
        asm.topo_mgr.add_node(naddr).unwrap();
        naddr
    }

    /// The services the stored actor at `naddr` provides.
    async fn stored_services(asm: &Assembly, naddr: &IpAddr) -> HashSet<String> {
        let actor = asm
            .actor_mgr
            .get_actor_by_zpr_addr(naddr)
            .await
            .unwrap()
            .expect("the actor must still be stored");
        actor.services_iter().map(str::to_string).collect()
    }

    /// Deleting a service a node hosts must not tear the node down
    /// (zl-zipline#273): the install recalculates the node's services under
    /// the new policy before judging it, so it stays connected, provides
    /// nothing, and no longer owns the service entry.
    #[tokio::test]
    async fn test_an_install_keeps_a_node_whose_hosted_service_was_deleted() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let a = add_live_node_with_services(&asm, "fd5a:5052::1", "node-a", &["svc-x"]).await;
        assert!(
            asm.actor_mgr
                .get_service_detail("svc-x")
                .await
                .unwrap()
                .is_some(),
            "setup: the node owns the svc-x entry"
        );
        // The new policy still admits the node but grants it no service.
        install_policy(&asm, make_node_join_policy(None)).await;

        assert_eq!(asm.actor_mgr.list_node_addrs().await.unwrap(), vec![a]);
        assert!(asm.topo_mgr.has_node(&a), "the node stays in the router");
        assert!(stored_services(&asm, &a).await.is_empty());
        assert!(
            asm.actor_mgr
                .get_service_detail("svc-x")
                .await
                .unwrap()
                .is_none(),
            "the deleted service's entry no longer names the node"
        );
    }

    /// Only the service the new policy dropped is removed; the one it still
    /// grants stays, and one it newly grants is added, as a connect under it
    /// would.
    #[tokio::test]
    async fn test_an_install_recalculates_the_services_of_each_node() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let a =
            add_live_node_with_services(&asm, "fd5a:5052::1", "node-a", &["svc-x", "svc-y"]).await;
        let b = add_live_node_with_services(&asm, "fd5a:5052::2", "node-b", &[]).await;
        install_policy(&asm, make_node_join_policy(Some(vec![svc("svc-x")]))).await;
        assert_eq!(stored_services(&asm, &a).await, service_set(&["svc-x"]));
        assert_eq!(stored_services(&asm, &b).await, service_set(&["svc-x"]));
    }

    /// A node whose refresh failed is not recalculated (Copilot on
    /// zl-zpr-visaservice#76): what the changed service vouches for it is
    /// unknown, and a policy condition a missing key satisfies must not grant
    /// it a service. It is judged on the services it holds, and not written.
    #[tokio::test]
    async fn test_an_install_does_not_recalculate_a_node_whose_refresh_failed() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let a = add_live_node_with_services(&asm, "fd5a:5052::1", "node-a", &[]).await;
        let ts = register_ts(&asm, &[]);
        ts.fail.store(true, std::sync::atomic::Ordering::SeqCst);

        let committed = install_refreshing(
            &asm,
            make_node_join_policy(Some(vec![svc("svc-x")])),
            &[ts.clone()],
        )
        .await;

        assert_eq!(committed.outcome, Outcome::Applied);
        assert_eq!(
            stored_services(&asm, &a).await,
            service_set(&[]),
            "unknown claims must not grant a service"
        );
        assert!(
            asm.topo_mgr.has_node(&a),
            "the node is judged on what it holds"
        );
    }

    /// The recalculation does not save a node the new policy no longer admits
    /// at all: one whose CN no join policy matches is torn down, and leaves
    /// the router.
    #[tokio::test]
    async fn test_an_install_tears_down_a_node_no_join_policy_matches() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let a = add_live_node_with_services(&asm, "fd5a:5052::1", "node-a", &["svc-x"]).await;
        install_policy(&asm, rejecting_policy()).await;
        assert!(asm.actor_mgr.list_node_addrs().await.unwrap().is_empty());
        assert!(!asm.topo_mgr.has_node(&a), "the node leaves the router");
    }

    /// The install that keeps a node whose hosted service was deleted revokes
    /// the visas to that service in the same commit: judged with the node's
    /// services as the install writes them.
    #[tokio::test]
    async fn test_an_install_revokes_visas_to_a_deleted_service() {
        use libeval::eval_result::{Direction, Hit};
        use libeval::route::Route;
        use zpr::vsapi_types::PacketDesc;

        let (asm, node_a) = build_sweep_asm(false).await;
        // Node B hosts "web" on TCP 80, and adapter `::4000::a` holds a visa to it.
        let node_b: IpAddr = "fd5a:5052:3000::2".parse().unwrap();
        let mut host = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&node_b)
            .await
            .unwrap()
            .unwrap();
        host.set_services(service_set(&["web"]));
        asm.actor_mgr
            .update_actor(&host, &Default::default())
            .await
            .unwrap();
        let pdesc =
            PacketDesc::new_tcp("fd5a:5052:4000::a", "fd5a:5052:3000::2", 1234, 80).unwrap();
        let id = asm
            .visa_mgr
            .create_visa(
                &asm,
                &node_a,
                &pdesc,
                &Hit::new_no_signal(0, Direction::Forward),
                &Route::new_direct(node_a.into()),
                "",
                0,
                0,
                SystemTime::now() + Duration::from_secs(3600),
                asm.journal.mark.read().start(),
            )
            .await
            .unwrap()
            .visa
            .issuer_id;

        // "web" is deleted: the new policy admits every node and grants no service.
        install_policy(&asm, make_node_join_policy(None)).await;

        assert!(
            asm.actor_mgr
                .list_node_addrs()
                .await
                .unwrap()
                .contains(&node_b),
            "the host stays connected"
        );
        assert!(stored_services(&asm, &node_b).await.is_empty());
        assert!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&node_a)
                .await
                .unwrap()
                .contains(&id),
            "the visa to the deleted service is revoked"
        );
    }

    /// zl-zipline#255: an install sets the router's transit set from the
    /// policy, and revokes in its commit a visa through a node that lost
    /// transit.
    #[tokio::test]
    async fn test_an_install_applies_transit_and_revokes_visas_through_lost_nodes() {
        use crate::test_helpers::{
            build_transit_asm, create_sweep_visa_on_route, report_transit_asm_links, transit_policy,
        };
        let (asm, a, b, c) = build_transit_asm().await;
        install_policy(&asm, transit_policy(&[c])).await;
        // Under R14 the links are up once both ends report them.
        report_transit_asm_links(&asm, true);
        let via_c = asm
            .topo_mgr
            .get_routes(&a, &b, None)
            .into_iter()
            .find(|r| r.links.len() == 2)
            .expect("the install made C transit-capable");
        let vinst = asm.policy_mgr.get_current_snapshot().vinst();
        let id = create_sweep_visa_on_route(&asm, &a, vinst, &via_c).await;

        // C loses transit.
        install_policy(&asm, transit_policy(&[])).await;

        assert!(
            asm.topo_mgr
                .get_routes(&a, &b, None)
                .iter()
                .all(|r| r.links.len() == 1),
            "no route through C any more"
        );
        assert!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&a)
                .await
                .unwrap()
                .contains(&id),
            "the visa through C is revoked"
        );
    }

    /// zl-zipline#255: an install applies the transit set even when no node
    /// is connected (it then judges no link), so nodes that connect later
    /// route under it.
    #[tokio::test]
    async fn test_an_install_applies_transit_without_connected_nodes() {
        use crate::test_helpers::{TRANSIT_NODE_C, transit_policy};
        use libeval::route::LinkId;
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let a: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let b: IpAddr = "fd5a:5052:3000::2".parse().unwrap();
        let c: IpAddr = TRANSIT_NODE_C.parse().unwrap();
        for n in [a, b, c] {
            asm.topo_mgr.add_node(n).unwrap();
        }
        asm.topo_mgr
            .add_link(a, c, LinkId("ac".into()), vec![], 1)
            .unwrap();
        asm.topo_mgr
            .add_link(c, b, LinkId("cb".into()), vec![], 1)
            .unwrap();
        assert!(asm.topo_mgr.get_best_route(&a, &b).is_none());

        install_policy(&asm, transit_policy(&[c])).await;
        assert!(asm.topo_mgr.get_best_route(&a, &b).is_some());
    }

    /// An install that changes a trusted service refreshes, against its new
    /// store, the actors behind live visas before it judges their visas, and
    /// the connected nodes, with a visa or not, before it judges them; and
    /// writes what it found in its commit.
    #[tokio::test]
    async fn test_an_install_refreshes_live_visa_actors_and_connected_nodes() {
        let (asm, node_a) = build_sweep_asm(false).await;
        // A policy the connected nodes still satisfy, so the install keeps them
        // (and their docked adapters).
        install_policy(&asm, make_node_join_policy(None)).await;
        create_sweep_visa(&asm, &node_a, 0).await;
        let ts = register_ts(&asm, &[(TS_KEY, "engineering")]);
        // What they hold from the previous store's data. Node B holds no visa.
        for actor in ["fd5a:5052:4000::a", "fd5a:5052:3000::2"] {
            seed_source_attr(&asm, actor, TS_KEY, "sales").await;
        }

        install_refreshing(&asm, make_node_join_policy(None), &[ts.clone()]).await;

        for actor in ["fd5a:5052:4000::a", "fd5a:5052:3000::2"] {
            assert_eq!(
                stored_attr(&asm, actor, TS_KEY).await,
                Some("engineering".to_string()),
                "{actor} is refreshed"
            );
        }
    }

    /// A refresh that changes nothing still counts: the revision it saw is
    /// recorded for the actor, though there is nothing of it to write, so the
    /// next visa request does not ask the store again.
    #[tokio::test]
    async fn test_an_unchanged_refresh_records_its_revision() {
        let (asm, node_a) = build_sweep_asm(false).await;
        install_policy(&asm, make_node_join_policy(None)).await;
        create_sweep_visa(&asm, &node_a, 0).await;
        // A store that vends nothing for the adapter, which holds nothing
        // from it: its refresh leaves the actor as it is.
        let ts = register_ts(&asm, &[]);
        let adapter: IpAddr = "fd5a:5052:4000::a".parse().unwrap();
        let source = ts.get_source_id().to_string();
        assert_eq!(asm.ts_mgr.recorded_revision(&adapter, &source), None);

        install_refreshing(&asm, make_node_join_policy(None), &[ts.clone()]).await;

        assert_eq!(
            asm.ts_mgr.recorded_revision(&adapter, &source),
            Some(ts.current_revision()),
            "the refresh's revision is recorded"
        );
    }

    /// zipline#53 (PR #24 review, finding 2): installing a policy that
    /// introduces a service ID matching an already-held hostname releases the
    /// claim -- `host:<name>` (policy services win, retroactively) -- while
    /// the actor's other names stay held, in the install's commit.
    #[tokio::test]
    async fn test_an_install_reconciles_hostname_claims() {
        let (asm, event_rx, db) = new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);
        let addr: IpAddr = "fd5a:5052::7".parse().unwrap();

        // A node whose device.hostname claims "svc-x" before any policy names it.
        let mut actor = make_node_actor_defexp("fd5a:5052::7", "node-h", "[fd5a:5052::107]:1234");
        actor
            .add_attribute(
                Attribute::builder("device.hostname")
                    .expires_in(Duration::from_secs(3600))
                    .values(&["svc-x", "keep-name"]),
            )
            .unwrap();
        asm.actor_mgr
            .add_node(&actor, false, &Default::default())
            .await
            .unwrap();
        asm.topo_mgr.add_node(addr).unwrap();
        assert_eq!(
            asm.actor_mgr
                .get_zpr_addr_for_hostname("svc-x")
                .await
                .unwrap(),
            Some(addr),
            "precondition: the hostname is held before the policy names it"
        );

        install_policy(&asm, make_node_join_policy(Some(vec![svc("svc-x")]))).await;

        assert_eq!(
            asm.actor_mgr
                .get_zpr_addr_for_hostname("svc-x")
                .await
                .unwrap(),
            None,
            "the install releases a held hostname matching a new policy service"
        );
        assert_eq!(
            asm.actor_mgr
                .get_zpr_addr_for_hostname("keep-name")
                .await
                .unwrap(),
            Some(addr),
            "the actor keeps its other names"
        );
        let (restarted, _rx) = new_assembly_on_db(db).await;
        assert_eq!(
            restarted
                .actor_mgr
                .get_zpr_addr_for_hostname("svc-x")
                .await
                .unwrap(),
            None,
            "the release is in the store"
        );
    }

    /// The next command a test VSS handle receives, or `None` if none arrives
    /// within a second (or the channel closed).
    async fn next_cmd(rx: &mut mpsc::Receiver<crate::vss::VssCmd>) -> Option<crate::vss::VssCmd> {
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .ok()
            .flatten()
    }

    /// g101 (zl-zipline#252): a node whose VSS never answers -- a test handle
    /// nobody serves, standing in for a node behind a dead link, whose every
    /// RPC waits out its timeout -- must not hold up an install, nor the next
    /// one queued behind it. Each still sends that node the policy, per node
    /// and off the applier.
    #[tokio::test]
    async fn test_an_install_does_not_wait_on_a_hung_vss() {
        let (asm, node_a) = build_sweep_asm(false).await;
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<crate::vss::VssCmd>(16);
        asm.vss_mgr.insert_test_handle(node_a, cmd_tx);

        let mut applied = Vec::new();
        for _ in 0..2 {
            tokio::time::timeout(
                Duration::from_secs(5),
                install_policy(&asm, make_node_join_policy(None)),
            )
            .await
            .expect("the install must not wait on a node's VSS");
            applied.push(asm.policy_mgr.get_current_snapshot().vinst());
        }

        for vinst in applied {
            assert!(reauth_recorded(&asm, vinst).await);
        }
        let first = tokio::time::timeout(Duration::from_secs(1), cmd_rx.recv())
            .await
            .expect("the node's push runs off the applier")
            .unwrap();
        assert!(matches!(first, crate::vss::VssCmd::SetTopology(..)));
    }

    /// g101 (zl-zipline#252): a policy that removes the only link between the
    /// node the visa service docks on (the relay) and a Zode cuts the Zode
    /// off from the visa service. The install sends it nothing over the link
    /// it just removed -- no topology, services or re-auth request -- and
    /// stops its VSS worker; the Zode rejoins (J10). The relay, still
    /// reachable, gets its pushes.
    #[tokio::test]
    async fn test_an_install_sends_nothing_to_a_node_it_cut_off() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let relay: IpAddr = "fd5a:5052::2".parse().unwrap();
        let zode: IpAddr = "fd5a:5052::3".parse().unwrap();
        let cns = [(relay, "relay"), (zode, "zb")];
        for (addr, cn) in cns {
            asm.actor_mgr
                .add_node(
                    &make_node_actor_defexp(&addr.to_string(), cn, "10.0.0.1:1"),
                    false,
                    &Default::default(),
                )
                .await
                .unwrap();
            asm.topo_mgr.add_node(addr).unwrap();
        }
        asm.actor_mgr
            .hack_set_vs_docking_node(&relay)
            .await
            .unwrap();
        // The link is up in the router; the new policy no longer describes it.
        asm.topo_mgr
            .add_link(
                relay,
                zode,
                libeval::route::LinkId("relay-zb".into()),
                vec![],
                1,
            )
            .unwrap();
        let (relay_tx, mut relay_rx) = mpsc::channel::<crate::vss::VssCmd>(16);
        asm.vss_mgr.insert_test_handle(relay, relay_tx);
        let (zode_tx, mut zode_rx) = mpsc::channel::<crate::vss::VssCmd>(16);
        asm.vss_mgr.insert_test_handle(zode, zode_tx);

        tokio::time::timeout(
            Duration::from_secs(5),
            install_policy(&asm, policy_with_peerings_and_node_cns(&[], &cns)),
        )
        .await
        .expect("the install must not wait on a node's VSS");

        assert!(
            matches!(
                next_cmd(&mut zode_rx).await,
                Some(crate::vss::VssCmd::Stop())
            ),
            "the cut-off Zode's VSS worker is stopped"
        );
        assert!(
            next_cmd(&mut zode_rx).await.is_none(),
            "and nothing is pushed to it over the removed link"
        );
        assert!(
            matches!(
                next_cmd(&mut relay_rx).await,
                Some(crate::vss::VssCmd::SetTopology(..))
            ),
            "the relay, still reachable, gets its topology"
        );
    }

    /// A relay (docking the visa service), a Zode `zb` and a node `zc`, all connected,
    /// with the links `relay_links` (pairs of indices into [relay, zb, zc]) in the
    /// router, reported up by both ends (R14). The Zode's VSS is captured. Returns
    /// (asm, [relay, zb, zc], the Zode's command receiver).
    async fn relay_zb_zc_asm(
        relay_links: &[(usize, usize)],
    ) -> (
        Arc<Assembly>,
        [IpAddr; 3],
        mpsc::Receiver<crate::vss::VssCmd>,
    ) {
        use libeval::route::LinkId;
        use zpr::vsapi_types::{LinkState, LinkStateReport};
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let nodes: [IpAddr; 3] =
            ["fd5a:5052::2", "fd5a:5052::3", "fd5a:5052::4"].map(|n| n.parse().unwrap());
        let cns = ["relay", "zb", "zc"];
        for (addr, cn) in nodes.iter().zip(cns) {
            asm.actor_mgr
                .add_node(
                    &make_node_actor_defexp(&addr.to_string(), cn, "10.0.0.1:1"),
                    false,
                    &Default::default(),
                )
                .await
                .unwrap();
            asm.topo_mgr.add_node(*addr).unwrap();
        }
        asm.actor_mgr
            .hack_set_vs_docking_node(&nodes[0])
            .await
            .unwrap();
        for &(i, j) in relay_links {
            let id = format!("{}-{}", cns[i], cns[j]);
            asm.topo_mgr
                .add_link(nodes[i], nodes[j], LinkId(id), vec![], 1)
                .unwrap();
        }
        // Under R14 a link is up while both ends report it up.
        let cn_of = move |n: &IpAddr| {
            nodes
                .iter()
                .position(|a| a == n)
                .map(|i| cns[i].to_string())
        };
        for (i, reporter) in nodes.iter().enumerate() {
            let peers = relay_links
                .iter()
                .filter_map(|&(a, b)| match (a == i, b == i) {
                    (true, _) => Some(b),
                    (_, true) => Some(a),
                    _ => None,
                })
                .map(|k| LinkStateReport {
                    peer_cn: cns[k].to_string(),
                    state: LinkState::Up,
                })
                .collect();
            asm.topo_mgr.record_link_states_with_cns(
                &asm.topo_mgr.ops_now(),
                reporter,
                None,
                peers,
                &cn_of,
            );
        }
        let (zode_tx, zode_rx) = mpsc::channel::<crate::vss::VssCmd>(16);
        asm.vss_mgr.insert_test_handle(nodes[1], zode_tx);
        (asm, nodes, zode_rx)
    }

    /// The policy for [relay_zb_zc_asm]: the peerings `links` (index pairs, link ids as
    /// there), a CN per node, and `transitNodes` = `transit`.
    fn relay_zb_zc_policy(
        nodes: [IpAddr; 3],
        links: &[(usize, usize)],
        transit: &[IpAddr],
    ) -> Vec<u8> {
        let cns = ["relay", "zb", "zc"];
        let peerings: Vec<_> = links
            .iter()
            .map(|&(i, j)| {
                crate::test_helpers::make_peering(
                    nodes[i],
                    nodes[j],
                    &format!("{}-{}", cns[i], cns[j]),
                    vec![],
                )
            })
            .collect();
        let node_cns: Vec<(IpAddr, &str)> = nodes.iter().copied().zip(cns).collect();
        crate::test_helpers::policy_with_peerings_cns_services_and_transit(
            &peerings,
            &node_cns,
            &[],
            transit,
        )
    }

    /// Local review (Codex P2) of visaservice#68 r3: a policy that removes the relay's
    /// link to a Zode while making C transit-capable, with relay-C and C-Zode up, does
    /// not cut the Zode off: the grant is applied before the install asks which nodes
    /// the removed links cut off, so the Zode is still reached through C.
    #[tokio::test]
    async fn test_a_transit_grant_counts_before_the_cut_off_check() {
        let (asm, nodes, mut zode_rx) = relay_zb_zc_asm(&[(0, 1), (0, 2), (2, 1)]).await;
        // The new policy drops relay-zb, keeps the other two, and makes C transit.
        install_policy(
            &asm,
            relay_zb_zc_policy(nodes, &[(0, 2), (2, 1)], &[nodes[2]]),
        )
        .await;

        assert!(
            matches!(
                next_cmd(&mut zode_rx).await,
                Some(crate::vss::VssCmd::SetTopology(..))
            ),
            "the Zode is still reached through C: it gets its topology, not a Stop"
        );
    }

    /// Local review (Codex P2): a policy that takes transit away from C, with the Zode
    /// reached only through C and no link changed, cuts the Zode off as surely as a
    /// removed link: its VSS worker is stopped and it is sent nothing more.
    #[tokio::test]
    async fn test_a_transit_withdrawal_can_cut_a_node_off() {
        let links = [(0, 2), (2, 1)];
        let (asm, nodes, mut zode_rx) = relay_zb_zc_asm(&links).await;
        asm.topo_mgr.set_transit_nodes(&[nodes[2]]);
        assert!(asm.topo_mgr.get_best_route(&nodes[0], &nodes[1]).is_some());
        install_policy(&asm, relay_zb_zc_policy(nodes, &links, &[])).await;

        assert!(
            matches!(
                next_cmd(&mut zode_rx).await,
                Some(crate::vss::VssCmd::Stop())
            ),
            "the cut-off Zode's VSS worker is stopped"
        );
        assert!(
            next_cmd(&mut zode_rx).await.is_none(),
            "and nothing is pushed to it"
        );
    }

    /// A Zode logged in under a policy whose `files` rule needs no trusted
    /// service, holding its `files` visa, its two core visas (its VS-API
    /// flow, its VSS flow at the port it registered) and a visa to the visa
    /// service's address that is not one. Returns the assembly, the Zode,
    /// its policy container and the visas: files, VS-API, VSS, other.
    async fn zode_with_core_visas(cn: &str) -> (Arc<Assembly>, IpAddr, Vec<u8>, [u64; 4]) {
        use crate::connection_control::tests::{
            OIDC_LIFETIME_SECS, create_zode_files_visa, create_zode_visa_read_at,
            make_zode_oidc_policy_full, zode_fixture_on, zode_login,
        };
        let (asm, event_rx, _db) = new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let (asm, cc, addr, privkey) = zode_fixture_on(Arc::new(asm), cn).await;
        let policy = make_zode_oidc_policy_full(
            cn,
            &privkey.public_key_to_der().unwrap(),
            None,
            OIDC_LIFETIME_SECS,
            None,
            None,
        );
        install_policy(&asm, policy.clone()).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let files = create_zode_files_visa(&asm, addr).await;
        let vss_port = 9877;
        asm.state_db
            .atomic_pipeline(&[
                NodeRepo::vss_op(&addr, &std::net::SocketAddr::new(addr, vss_port)).unwrap(),
            ])
            .await
            .unwrap();
        let vs_addr = asm.config.get_vs_addr();
        let vsapi_port = asm
            .config
            .core
            .vsapi_port
            .unwrap_or(crate::config::VSAPI_PORT);
        let generation = asm.journal.mark.read().start();
        let mut ids = vec![files];
        for (from, to) in [
            ((addr, 0), (vs_addr, vsapi_port)),
            ((vs_addr, 0), (addr, vss_port)),
            ((addr, 40000), (vs_addr, 5002)),
        ] {
            let stored = create_zode_visa_read_at(&asm, addr, from, to, "", generation)
                .await
                .expect("the visa is stored");
            ids.push(stored.visa.issuer_id);
        }
        (asm, addr, policy, ids.try_into().unwrap())
    }

    /// The visas revoked on `node`.
    async fn revoked_on(asm: &Assembly, node: &IpAddr) -> Vec<u64> {
        asm.visa_mgr
            .get_pending_revoke_visa_ids_for_node(node)
            .await
            .unwrap()
    }

    /// Unknown means no (zl-zipline#358): a Zode whose refresh against a
    /// changed trusted service failed is not written, and its visas are
    /// revoked unjudged -- here `files`, which the policy still allows, and
    /// the visa to the visa service's address -- except its core visas, which
    /// follow its join. The Zode stays connected, judged on what it holds.
    #[tokio::test]
    async fn test_an_unknown_refresh_revokes_the_actors_other_visas_and_keeps_its_core_ones() {
        let (asm, addr, policy, [files, vsapi, vss, other]) =
            zode_with_core_visas("zode-358i1.zpr").await;
        let read = asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&addr)
            .unwrap();
        let refreshed = Some(HashMap::from([(
            addr,
            InstallRefresh {
                read: read.clone(),
                outcome: InstallRefreshOutcome::Unknown,
            },
        )]));
        let op = prepared_op(&asm, policy, refreshed, OpId::mint()).await;
        let committed = asm.journal.submit(&asm, op).await.unwrap();
        assert_eq!(committed.outcome, Outcome::Applied);

        let revoked = revoked_on(&asm, &addr).await;
        assert!(revoked.contains(&files), "files kept");
        assert!(
            revoked.contains(&other),
            "the visa to the visa service kept"
        );
        assert!(!revoked.contains(&vsapi), "the VS-API visa revoked");
        assert!(!revoked.contains(&vss), "the VSS visa revoked");
        let stored = asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&addr)
            .unwrap();
        assert_eq!(stored, read, "an unknown actor is not written");
    }

    /// A refresh is written only over the actor it was refreshed from, and
    /// only if no change notice for its sources came after its lookup: if
    /// the actor was written since, or a notice came, what the changed
    /// service vouches for it is unknown, and unknown means no. The stored
    /// actor stays, and its visas other than the core ones are revoked. Over
    /// an unchanged actor, the same refresh is written and its visas judged.
    #[tokio::test]
    async fn test_a_refresh_over_an_actor_written_since_counts_as_unknown() {
        for (cn, moved, noticed) in [
            ("zode-358i2.zpr", true, false),
            ("zode-358i3.zpr", false, false),
            ("zode-358i5.zpr", false, true),
        ] {
            let (asm, addr, policy, [files, vsapi, vss, other]) = zode_with_core_visas(cn).await;
            let read = asm
                .actor_mgr
                .actor_reader()
                .get_actor_by_zpr_addr(&addr)
                .unwrap();
            let mut fresh = read.clone();
            fresh
                .add_attribute(
                    libeval::attribute::AttributeSource::new("hr")
                        .builder(TS_KEY)
                        .expires_in(Duration::from_secs(600))
                        .value("engineering"),
                )
                .unwrap();
            if moved {
                let mut since = read.clone();
                since
                    .add_attribute(Attribute::builder("device.clearance").value("secret"))
                    .unwrap();
                asm.actor_mgr
                    .update_actor(&since, &Default::default())
                    .await
                    .unwrap();
            }
            let refreshed = Some(HashMap::from([(
                addr,
                InstallRefresh {
                    read,
                    outcome: InstallRefreshOutcome::Fresh {
                        actor: fresh,
                        revisions: vec![("hr".into(), 1, 0)],
                    },
                },
            )]));
            if noticed {
                // A change notice for the refreshed source, after the lookup:
                // what the refresh read may predate it.
                asm.ts_mgr.forget_source_revision(&addr, "hr");
            }
            let op = prepared_op(&asm, policy, refreshed, OpId::mint()).await;
            asm.journal.submit(&asm, op).await.unwrap();
            let unknown = moved || noticed;

            let stored = asm
                .actor_mgr
                .actor_reader()
                .get_actor_by_zpr_addr(&addr)
                .unwrap();
            let written = stored.get_attribute(TS_KEY).is_some();
            assert_eq!(written, !unknown, "unknown: {unknown}: the refresh written");
            assert_eq!(
                stored.get_attribute("device.clearance").is_some(),
                moved,
                "moved: {moved}: the newer actor kept"
            );
            // The visa to the visa service's address: its other end is not
            // stored, so judged it is kept, and revoked only unjudged. The
            // files visa's other end, which the refresh did not cover, is
            // unknown either way.
            let revoked = revoked_on(&asm, &addr).await;
            assert_eq!(
                revoked.contains(&other),
                unknown,
                "unknown: {unknown}: other"
            );
            assert!(revoked.contains(&files), "unknown: {unknown}: files");
            assert!(
                !revoked.contains(&vsapi) && !revoked.contains(&vss),
                "moved: {moved}: core"
            );
        }
    }

    /// An actor that the refresh before the queue did not cover -- it got its
    /// first live visa, or its node connected, while the refresh ran -- has
    /// the changed services' attributes unknown too: its visas are revoked
    /// unjudged, and its core visas kept.
    #[tokio::test]
    async fn test_an_actor_the_refresh_missed_counts_as_unknown() {
        let (asm, addr, policy, [files, vsapi, vss, _other]) =
            zode_with_core_visas("zode-358i4.zpr").await;
        let op = prepared_op(&asm, policy, Some(HashMap::new()), OpId::mint()).await;
        asm.journal.submit(&asm, op).await.unwrap();

        let revoked = revoked_on(&asm, &addr).await;
        assert!(
            revoked.contains(&files),
            "the visa that relied on it is revoked"
        );
        assert!(
            !revoked.contains(&vsapi) && !revoked.contains(&vss),
            "the core visas are kept"
        );
    }

    /// The refresh before the queue asks a store about a bounded number of
    /// actors at once: an install on a large network does not send every
    /// lookup to the store together.
    #[tokio::test]
    async fn test_the_refresh_before_an_install_bounds_its_lookups() {
        use crate::actor_attributes::REFRESH_CONCURRENCY;
        let (asm, node_a) = build_sweep_asm(false).await;
        let ts = register_ts(&asm, &[(TS_KEY, "engineering")]);
        let mut addrs = Vec::new();
        for i in 0..(3 * REFRESH_CONCURRENCY) {
            let addr = format!("fd5a:5052:4100::{:x}", i + 1);
            asm.actor_mgr
                .add_adapter_via_node(
                    &crate::test_helpers::make_adapter_actor_defexp(&addr, &format!("a-{i}")),
                    &node_a,
                    &Default::default(),
                )
                .await
                .unwrap();
            addrs.push(addr.parse::<IpAddr>().unwrap());
        }
        let stores: Vec<Arc<dyn TrustedServiceInterface>> = vec![ts.clone()];
        let found = refresh_for_install(&asm, &stores, &[key::CN], addrs.clone()).await;
        assert_eq!(found.len(), addrs.len(), "every actor is refreshed");
        let max = ts.max_in_flight.load(std::sync::atomic::Ordering::SeqCst);
        assert!(max > 1, "the lookups run concurrently");
        assert!(max <= REFRESH_CONCURRENCY, "{max} lookups ran at once");
    }

    /// The refresh before the queue: an actor every changed store answered
    /// for gets their answers in place of what they vouched for before, an
    /// actor a store could not answer for is unknown, and an actor a
    /// credential-borne source (no lookup) vouched for is unknown too, since
    /// its rebuilt store no longer holds those claims current.
    #[tokio::test]
    async fn test_the_refresh_before_an_install_tells_fresh_from_unknown() {
        let (asm, _node_a) = build_sweep_asm(false).await;
        let ts = register_ts(&asm, &[(TS_KEY, "engineering")]);
        seed_source_attr(&asm, "fd5a:5052:4000::a", TS_KEY, "sales").await;
        seed_source_attr(&asm, "fd5a:5052:4000::a", "user.gone", "x").await;
        let adapter: IpAddr = "fd5a:5052:4000::a".parse().unwrap();
        let stores: Vec<Arc<dyn TrustedServiceInterface>> = vec![ts.clone()];
        let found = refresh_for_install(&asm, &stores, &[key::CN], [adapter]).await;
        let InstallRefreshOutcome::Fresh { actor, revisions } = &found[&adapter].outcome else {
            panic!("every store answered");
        };
        assert_eq!(
            actor.get_attribute(TS_KEY).unwrap().get_value(),
            &["engineering".to_string()]
        );
        assert!(
            actor.get_attribute("user.gone").is_none(),
            "no longer vended"
        );
        assert_eq!(revisions.len(), 1);

        ts.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let found = refresh_for_install(&asm, &stores, &[key::CN], [adapter]).await;
        assert!(matches!(
            found[&adapter].outcome,
            InstallRefreshOutcome::Unknown
        ));
    }
}
