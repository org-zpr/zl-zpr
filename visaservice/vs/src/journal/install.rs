//! The policy install operation: an administrator's `POST /admin/policies`
//! (`docs/VS_CONTROL_JOURNAL.md`; zl-zipline#358).
//!
//! Before the queue, the policy is compiled and validated and its candidate
//! state built against the policy current then
//! ([crate::policy_mgr::PolicyMgr::prepare_install]). That is network-bound
//! and writes nothing. The install reads no attributes: what a trusted
//! service the candidate rebuilds vouches for is unknown, and unknown means
//! no; what a service it drops vended is unvouched (see [plan]).
//!
//! On the applier, one commit writes everything the install changes: the
//! policy record and its re-authentication deadline, the services each node
//! whose attributes are known is granted under the candidate, the hostname
//! claims the candidate's service names evict, the teardown of every such
//! node the candidate no longer approves (composed from the disconnect's,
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
use tracing::{debug, info, warn};
use zpr::vsapi::v1::DisconnectReason;

use super::disconnect::{
    Alongside, Teardown, apply_teardown, docked_adapters, log_disconnected, plan_teardown,
};
use super::mark::Scope;
use super::reauthorize::revokes;
use super::{About, Committed, Invalidated, OpId, OpKind, Operation, Outcome, Reply, Requester};
use crate::actor_attributes::{holds_attributes_from, restamp_services};
use crate::assembly::Assembly;
use crate::core_visas::is_core_flow;
use crate::counters::CounterType;
use crate::db::{DbOp, HeldActorWrites, HeldVisaWrites, NodeRepo, ReauthObligation, ReauthRepo};
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;
use crate::node_auth::AuthRequest;
use crate::policy_mgr::{PolicySnapshot, PreparedPolicy, StartPolicy};
use crate::topology_mgr::LinkPlan;
use crate::visa_mgr::{BOOTSTRAP_VISA_ZPL, visa_verdict};

/// Why an install is superseded: another landed after its candidate was
/// built, so it would undo that one's. The caller prepares it again.
pub const SUPERSEDED: &str = "another policy install landed first; install again";

/// Why an install is superseded: a trusted service whose store it rebuilds
/// was flushed, or reported everything changed, after it began preparing.
/// The rebuilt store may hold data from before that, which a refresh would
/// then take as fresh. The caller prepares it again.
pub const FLUSHED: &str =
    "a trusted service the policy rebuilds was flushed while it was prepared; install again";

/// A policy install, prepared before the queue ([install]).
#[derive(Clone)]
pub struct Install {
    /// The prepared policy, which the applier takes. Shared only so the
    /// operation can be cloned.
    prepared: Arc<Mutex<Option<PreparedPolicy>>>,
    /// The vinst of the policy the candidate was built on.
    base_vinst: u64,
    /// The log position the journal had applied when the install began
    /// preparing ([super::Journal::applied]): its rebuilt stores hold data
    /// read after it.
    prepared_at: u64,
    /// The hash of the policy container it installs.
    phash: String,
}

impl std::fmt::Debug for Install {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Install")
            .field("base_vinst", &self.base_vinst)
            .field("prepared_at", &self.prepared_at)
            .field("phash", &self.phash)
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
    asm.journal.submit(asm, operation(prepared, id, by)).await
}

/// Prepare the install of `container` before the queue
/// ([crate::policy_mgr::PolicyMgr::prepare_install]), with the log position
/// the journal had applied before it began: a store the candidate rebuilds
/// holds data read after it.
///
/// ## Errors
/// See [crate::policy_mgr::PolicyMgr::prepare_install].
async fn prepare(
    asm: &Assembly,
    container: Vec<u8>,
) -> Result<(PreparedPolicy, u64), ServiceError> {
    let prepared_at = asm.journal.applied();
    let prepared = asm.policy_mgr.prepare_install(container, None).await?;
    Ok((prepared, prepared_at))
}

/// The install of `prepared` as an operation under the identity `id`, asked
/// for by `by`.
fn operation((prepared, prepared_at): (PreparedPolicy, u64), id: OpId, by: Requester) -> Operation {
    let request = Install {
        base_vinst: prepared.base_vinst(),
        prepared_at,
        phash: prepared.phash().to_string(),
        prepared: Arc::new(Mutex::new(Some(prepared))),
    };
    Operation {
        id,
        by,
        kind: OpKind::Install(request),
    }
}

/// Why the install of `prepared`, prepared from log position `prepared_at`
/// on, is superseded, if it is: another install landed after its candidate
/// was built ([SUPERSEDED]), or a queryable trusted service whose store it
/// rebuilds was invalidated as a whole since ([FLUSHED]).
fn superseded(asm: &Assembly, prepared: &PreparedPolicy, prepared_at: u64) -> Option<&'static str> {
    if asm.policy_mgr.get_current_snapshot().vinst() != prepared.base_vinst() {
        return Some(SUPERSEDED);
    }
    let flushed = prepared
        .changed_stores()
        .iter()
        .filter(|store| store.lookup().is_some())
        .any(|store| asm.freshness.source_invalidated_at(store.get_source_id()) > prepared_at);
    flushed.then_some(FLUSHED)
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
    /// The nodes it keeps.
    kept: Vec<IpAddr>,
    /// How many visas it revokes, the teardown's included.
    revoked: u64,
    /// The change deadlines it owes: by trusted service it rebuilds
    /// ([super::notice::owed_deadlines]), and to the actors not fresh under
    /// the candidate's inputs ([crate::attr_refresh::known_under]).
    deadlines: Vec<(String, Vec<IpAddr>)>,
    /// Every store key it changes beyond the teardown's.
    ops: Vec<DbOp>,
}

/// Carry out the install `op` asks for (`request`) on the applier: plan,
/// commit, apply. It puts up the mark over every visa, reads what the
/// plan needs, and holds the actor and visa stores' writes. An install
/// another one overtook since it was prepared is answered Superseded before
/// the mark goes up or anything is read, and holds no write: it changes no
/// visa.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &Install,
) -> Result<Committed, StoreError> {
    let prepared = request
        .prepared
        .lock()
        .expect("install prepared lock poisoned")
        .take();
    // The plan checks this again, under the same locks; checked here too, so
    // an overtaken install refuses no visa request and reads nothing.
    let overtaken = prepared
        .as_ref()
        .is_some_and(|prepared| superseded(asm, prepared, request.prepared_at).is_some());
    // An install can revoke any visa: the mark goes up over all of them before
    // the plan reads the visa set. From here until the operation ends, every
    // visa request that overlaps it is refused; the timings logged when it
    // is applied measure that window.
    let in_progress = (!overtaken).then(|| asm.journal.mark.begin(Scope::All));
    let started = Instant::now();
    // An overtaken install writes nothing but its outcome: it reads nothing
    // and holds no write across its commit.
    let reads = match overtaken {
        true => None,
        false => Some((
            read(asm).await,
            asm.actor_mgr.hold_actor_writes().await,
            asm.visa_mgr.hold_visa_writes().await,
        )),
    };

    let mut plan = match (&prepared, &reads) {
        (Some(prepared), None) => Plan::none(Outcome::Superseded(
            superseded(asm, prepared, request.prepared_at)
                .unwrap_or(SUPERSEDED)
                .into(),
        )),
        (None, None) => Plan::none(Outcome::Superseded(SUPERSEDED.into())),
        (Some(prepared), Some((Ok(reads), actor_writes, visa_writes))) => plan(
            asm,
            prepared,
            request.prepared_at,
            reads,
            actor_writes,
            visa_writes,
        ),
        // Not expected: the applier carries an operation out once.
        (None, _) => Plan::none(Outcome::Rejected(
            "the prepared policy was already taken".into(),
        )),
        // The reason is published (`GET /admin/journal`): the store's error
        // goes to the log only.
        (Some(_), Some((Err(e), _, _))) => {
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

    match (plan.applied, prepared, &reads) {
        (Some(applied), Some(prepared), Some((_, actor_writes, visa_writes))) => {
            let vinst = prepared.vinst();
            for node in &applied.teardown.targets {
                log_disconnected(node, DisconnectReason::Admin, committed.position);
            }
            apply(
                asm,
                applied,
                prepared,
                committed.position,
                actor_writes,
                visa_writes,
            );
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
/// - The install reads no attributes. What a queryable trusted service the
///   candidate rebuilds vouches for is unknown, so a stored actor with a live
///   visa, or a connected node, holding anything from such a service is
///   unknown; so,
///   for any install, is one that fails the one predicate of freshness on
///   the queryable services both policies declare
///   ([crate::attr_refresh::is_fresh_without]), and one whose record does
///   not decode. No actor's attributes are written. An end unknown for its
///   freshness is due for a refresh after the publish, which judges it, or,
///   if it cannot be enriched, is judged by its re-authentication.
/// - An actor behind a live visa that the install judges, and that is not
///   fresh under the candidate's inputs ([crate::attr_refresh::known_under]:
///   a queryable service it adds, lookup keys or credential-borne services
///   it changes), is owed a change deadline.
/// - A trusted service the candidate no longer declares is absent, not
///   unknown: what it vended is unvouched under the candidate
///   (zl-zipline#366), and nothing will refresh it, so its holders are
///   judged on it like any known actor, and owe no change deadline.
/// - A credential-borne service the candidate rebuilds leaves nothing to
///   refresh: the apply invalidates its claims at the install's position, so
///   their holders are judged with them expired.
/// - A service keeps its kind under one id: an install that changes it is
///   refused before it is queued
///   ([crate::policy_mgr::PolicyMgr::prepare_install]).
/// - The services of each connected node whose attributes are known are
///   recalculated under the candidate, on the attributes it holds as every
///   decision judges them ([crate::attr_refresh::judged]).
/// - Each node whose attributes are known is judged under the candidate on
///   the same judged attributes; one it no longer approves is torn down. An
///   unknown node (one whose record does not decode included) is neither
///   judged nor restamped: it keeps its join, and its next accepted refresh
///   judges it ([super::refresh]). Unknown means no for its visas, never for
///   its membership.
/// - The router links are planned for the nodes it keeps.
/// - Every other live visa is judged ([judge_visas]): an unknown actor's are
///   revoked unjudged, except those that follow the join.
#[allow(clippy::too_many_arguments)]
fn plan(
    asm: &Assembly,
    prepared: &PreparedPolicy,
    prepared_at: u64,
    reads: &Reads,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) -> Plan {
    if let Some(reason) = superseded(asm, prepared, prepared_at) {
        return Plan::none(Outcome::Superseded(reason.into()));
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

    // The unknown actors, among the ends of the live visas and the connected
    // nodes: those holding anything from a queryable trusted service the
    // candidate rebuilds, those that are not fresh now (every decision asks the one
    // predicate), and those whose record does not decode. A service the
    // candidate drops makes no one unknown: what it vended is unvouched under
    // the candidate and is never refreshed, so it is judged as held. Nor does
    // a credential-borne service it rebuilds: nothing refreshes its claims,
    // which the apply invalidates at the install's position, so their holder
    // is judged with them expired ([judged_of] below).
    //
    // The predicate is asked on the queryable services both policies
    // declare, so a dropped service is not asked about either. Invariant: an
    // end this leaves unknown holds from a rebuilt queryable service, which
    // stays queryable because a service keeps its kind under one id
    // ([crate::policy_mgr::PolicyMgr::prepare_install]), or was not fresh
    // for a queryable service both policies declare. Either way a queryable
    // service is still declared after the publish, so it is due for a
    // refresh ([crate::attr_refresh::due]) and the refresh's result judges
    // it. An actor that cannot be enriched ([crate::attr_refresh::can_enrich]:
    // a lookup identity is a credential-borne claim that expired or is not
    // fresh) is not due; it is judged by the install's re-authentication
    // obligation instead ([reauth_obligation_op]): it re-authenticates under
    // the candidate by the deadline, and its renewal judges it, or it is
    // disconnected. Until then it holds what any unknown actor holds: a
    // node its join and core visas.
    let rebuilt = prepared.rebuilt_queryable_sources();
    let dropped = prepared.removed_sources();
    let now = SystemTime::now();
    let mut unknown: HashSet<IpAddr> = HashSet::new();
    for addr in live_ends(visa_writes, &reads.nodes) {
        match read_actor(&addr) {
            Ok(None) => {}
            Ok(Some(actor)) => {
                if rebuilt
                    .iter()
                    .any(|source| holds_attributes_from(&actor, source))
                    || !crate::attr_refresh::is_fresh_without(asm, &actor, now, dropped)
                {
                    unknown.insert(addr);
                }
            }
            Err(e) => {
                warn!(target: JOURNAL, "policy install vinst={}: the actor at {addr} cannot be read, its visas are revoked unjudged: {e}", prepared.vinst());
                unknown.insert(addr);
            }
        }
    }
    if !unknown.is_empty() {
        info!(target: JOURNAL, "policy install vinst={}: {} actor(s) with unknown attributes ({} rebuilt queryable trusted service(s)), their visas are revoked unjudged", prepared.vinst(), unknown.len(), rebuilt.len());
    }

    // An actor as the install judges it, as every decision judges one
    // ([crate::attr_refresh::judged]): its credential-borne claims that are
    // not fresh marked expired, and so are those from a credential-borne
    // service the candidate rebuilds, which the apply invalidates. Only for
    // reading: the install writes no attribute, and the marks are derived
    // from freshness again by every later decision.
    let invalidated = prepared.rebuilt_credential_sources();
    let judged_of =
        |actor: &Actor| crate::attr_refresh::judged_invalidating(asm, actor, &invalidated);

    // Services under the candidate, for every connected node whose
    // attributes are known, on the attributes it holds as judged: a claim
    // marked expired grants no service. The stored record is written back
    // with only its services changed.
    let mut updates: HashMap<IpAddr, Actor> = HashMap::new();
    for addr in reads.nodes.iter().filter(|addr| !unknown.contains(addr)) {
        let Ok(Some(mut actor)) = read_actor(addr) else {
            continue;
        };
        let mut judged = judged_of(&actor);
        if restamp_services(&policy, &mut judged) {
            actor.set_services(judged.services_iter().map(str::to_string).collect());
            updates.insert(*addr, actor);
        }
    }

    // The nodes the candidate no longer approves, with their docked adapters.
    let ectx = EvalContext::new(policy.clone());
    // The actor at an address as the install judges it ([judged_of]): its
    // stored record, with the services restamped above if they changed. The
    // nodes' approval and the ends of every visa are judged on it alike. An
    // actor whose record does not decode is an error here, never an absent
    // actor. A visa of either is revoked.
    let judged_at = |addr: &IpAddr| -> Result<Option<Actor>, ServiceError> {
        let actor = match updates.get(addr) {
            Some(actor) => Some(actor.clone()),
            None => read_actor(addr)?,
        };
        Ok(actor.map(|actor| judged_of(&actor)))
    };
    // An unknown node, one whose record does not decode included, is not
    // judged, so is kept; its visas are revoked unjudged.
    let invalid: Vec<IpAddr> = reads
        .docked
        .keys()
        .copied()
        .filter(|node| !unknown.contains(node))
        .filter(|node| {
            judged_at(node)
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
            .plan_policy_links(&candidate, &kept, &reads.edges)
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
        &judged_at,
    );

    // A removed actor's update is not written.
    let written: Vec<Actor> = updates
        .into_iter()
        .filter(|(addr, _)| !removed.contains(addr))
        .map(|(_, actor)| actor)
        .collect();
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

    // What every actor holds from a service the candidate rebuilds is unknown
    // from the install's position on, holder or not, and is owed a change
    // deadline as a flush's is (invariant D), read under the mark and the
    // held visa writes. A service the candidate drops is owed none: the
    // candidate cannot name its keys, and every visa is judged under it here.
    let behind: HashSet<IpAddr> = super::notice::behind_live_visas(visa_writes)
        .into_iter()
        .filter(|addr| !removed.contains(addr))
        .collect();
    let mut deadlines: Vec<(String, Vec<IpAddr>)> = prepared
        .changed_stores()
        .iter()
        .map(|store| {
            let source = store.get_source_id();
            let queryable = store.lookup().is_some();
            let mut owed = super::notice::owed_deadlines(asm, source, queryable, &behind);
            owed.retain(|addr| !removed.contains(addr)); // the teardown forgets them
            (source.to_string(), owed)
        })
        .collect();
    // An actor behind a live visa that the install judged on what it holds
    // (not unknown) but that the one predicate finds not fresh under the
    // candidate's inputs is unknown once the candidate is published: a
    // queryable service it adds has not been asked (`NOT_DECLARED`), or the
    // actor's lookup identities change with the candidate's lookup keys or
    // its credential-borne services (`IDENTITIES_CHANGED`). It is owed a
    // change deadline, as a notice owes one, so the window in which another
    // answer could have judged it otherwise is bounded. A dropped service
    // owes nothing here: a held enrichment that asked it stays fresh.
    let mut changed_inputs: Vec<IpAddr> = behind
        .iter()
        .filter(|addr| !unknown.contains(addr))
        .filter(|addr| match read_actor(addr) {
            Ok(Some(actor)) => {
                crate::attr_refresh::known_under(asm, &candidate, &actor, now).is_err()
            }
            // Absent, or unreadable and so already unknown.
            _ => false,
        })
        .copied()
        .collect();
    changed_inputs.sort_unstable();
    deadlines.push(("the candidate's inputs".to_string(), changed_inputs));
    Plan {
        outcome: Outcome::Applied,
        applied: Some(Applied {
            deadlines,
            revoked: teardown.revoked(),
            teardown,
            links,
            kept,
            ops,
        }),
    }
}

/// The live visas an install revokes beside its teardown's, judged under the
/// `candidate` policy with the actors as the install writes them, as the
/// caller judges them (`actor_at`). Visas of a `removed` actor are the
/// teardown's. Then, for each visa:
///
/// - one whose recorded path the install's `links` sever is revoked: it
///   crosses a link taken down or removed, or a node no longer transit;
/// - a core visa of a node (`core_visas::is_core_flow`, those of its VSS
///   connection only at its registered port in `vss_ports`) is kept: it
///   follows the node's join;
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
                is_core_flow(asm, end, vss_ports.get(end).copied(), metadata)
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

/// The live visas restored from the store that the policy the visa service
/// started on no longer allows, judged as an install judges them
/// ([judge_visas]) with that policy as the candidate. Read before the visa
/// service listens, so none is used once it serves.
///
/// A start comes up on the stored policy, the one the visas were issued
/// under, or, under the fallback, on the policy file's; either way a policy
/// file that differs from the stored one is installed after this, by the
/// install operation, which judges them under it ([install_at_start]). So no
/// actor is taken as unknown here, and claims are judged as stored:
/// freshness is memory only, so at a start every actor is unknown and every
/// claim unfresh, and judged through it every attribute visa would be
/// revoked at every restart. The start's change deadlines bound what this
/// keeps (`auth_sweep::start_change_deadlines`).
///
/// ## Errors
/// A store error waiting cannot clear ([super::recoverable]).
pub(crate) async fn restored_visas_denied(asm: &Assembly) -> Result<Vec<u64>, StoreError> {
    let reads = read(asm).await?;
    let candidate = asm.policy_mgr.get_current_snapshot();
    let reader = asm.actor_mgr.actor_reader();
    let actor_at = |addr: &IpAddr| -> Result<Option<Actor>, ServiceError> {
        match reader.get_actor_by_zpr_addr(addr) {
            Ok(actor) => Ok(Some(actor)),
            Err(StoreError::NotFound(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    };
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;
    Ok(judge_visas(
        asm,
        &candidate,
        &visa_writes,
        &LinkPlan::transit_only(&candidate),
        &HashSet::new(),
        &HashSet::new(),
        &reads.vss_ports,
        &actor_at,
    ))
}

/// The ends of the live visas the held `visa_writes` hold, and the connected
/// `nodes`: the actors an install's unknown set is drawn from.
fn live_ends(visa_writes: &HeldVisaWrites<'_>, nodes: &[IpAddr]) -> HashSet<IpAddr> {
    super::notice::behind_live_visas(visa_writes)
        .into_iter()
        .chain(nodes.iter().copied())
        .collect()
}

/// The start's one policy change, after the restore and its judgment of the
/// restored visas, and before the start's change deadlines and listen
/// ([crate::policy_mgr::PolicyMgr::start]): the install the start prepared
/// is submitted, and its commit records the policy file. The applier starts
/// on this first submit.
/// - [StartPolicy::Install]: the file differs from the stored policy, which
///   the start came up on; the install was prepared as an admin install is.
/// - [StartPolicy::Fallback]: the stored policy could not be built and the
///   start came up on the file's at the next vinst, unrecorded. The install
///   was prepared over the stored policy's trusted-service declarations,
///   carrying no store over, so every service the file declares counts as
///   rebuilt; everything else (the kind refusal, the unknown set, the judge,
///   the teardown, the deadlines, the re-authentication obligation and the
///   record) is the install's. It installs the file again, at the vinst
///   after the one the start came up at. A start that stops before its
///   commit leaves the stored policy current, so the next one repeats the
///   fallback.
/// - [StartPolicy::Current] changes nothing.
///
/// Its log position is read here: before the applier's first submit nothing
/// has been applied and no source invalidated, so it is the position the
/// install was prepared at.
///
/// ## Errors
/// The install is not applied (its plan refuses it, or the store fails):
/// the start fails, and the stored policy stays current.
pub(crate) async fn install_at_start(
    asm: &Arc<Assembly>,
    start: StartPolicy,
) -> Result<(), ServiceError> {
    let prepared = match start {
        StartPolicy::Current => return Ok(()),
        StartPolicy::Install(prepared) => prepared,
        StartPolicy::Fallback { prepared, why } => {
            info!(target: JOURNAL, "{why}: installing the policy file with every trusted service it declares rebuilt");
            prepared
        }
    };
    let prepared_at = asm.journal.applied();
    let committed = asm
        .journal
        .submit(
            asm,
            operation(
                (prepared, prepared_at),
                OpId::mint(),
                Requester::Service("start"),
            ),
        )
        .await?;
    match committed.outcome {
        Outcome::Applied => Ok(()),
        outcome => Err(ServiceError::Internal(format!(
            "the policy file's install was not applied: {outcome:?}"
        ))),
    }
}

/// The store op recording the re-authentication obligation of the install
/// of `vinst` (zipline#123): every connected actor re-authenticates under it
/// by the configured deadline, or is revoked (`auth_sweep`). Built for each
/// commit attempt ([super::Journal::commit_with_reply]), so the window starts
/// when the install lands, however long the store held the commit back.
///
/// ## Errors
/// The deadline cannot be stamped or stored.
fn reauth_obligation_op(asm: &Assembly, vinst: u64) -> Result<DbOp, StoreError> {
    let deadline_secs = asm
        .config
        .core
        .reauth_deadline
        .unwrap_or(crate::config::DEFAULT_REAUTH_DEADLINE_SECS);
    // The config bounds the deadline (`config::MAX_REAUTH_DEADLINE_SECS`);
    // the arithmetic is checked for one set any other way.
    let deadline = SystemTime::now()
        .checked_add(Duration::from_secs(deadline_secs))
        .ok_or_else(|| StoreError::InvalidData("reauth deadline out of range".into()))?;
    ReauthRepo::obligation_op(&ReauthObligation { vinst, deadline })
}

/// Whether the policy in `ectx` affirmatively rejects the connected `actor`.
/// An evaluation error is logged and keeps the node, as before the journal.
pub(super) fn rejected_by(ectx: &EvalContext, actor: &Actor) -> bool {
    match ectx.approve_connected(actor) {
        Ok(approved) => !approved,
        Err(e) => {
            warn!(target: JOURNAL, "failed to evaluate connected actor {:?} against policy: {e}", actor.get_zpr_addr());
            false
        }
    }
}

/// Bring memory in line with an install whose commit has landed: the
/// teardown (actor writes and visa revocations included), the router links
/// and transit set, then the candidate published. The registrations of the
/// nodes the new links cut off from the visa service are forgotten, and
/// their workers stopped, before the candidate is published: a worker that
/// checked its registration before that reads the old policy, and one that
/// checks after finds it gone ([crate::node_topology::NodeTopologies::deliverable]),
/// so the install sends a cut-off node nothing of the new policy. The
/// others are sent the new policy ([push_policy_to_nodes]), neither waiting
/// on a node.
#[allow(clippy::too_many_arguments)]
fn apply(
    asm: &Arc<Assembly>,
    applied: Applied,
    prepared: PreparedPolicy,
    position: u64,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) {
    let vinst = prepared.vinst();
    let rejected = applied.teardown.rejected_claims();
    for _ in 0..rejected {
        asm.counters.incr(CounterType::HostnameClaimRejected);
    }
    apply_teardown(asm, applied.teardown, actor_writes, visa_writes);
    let links_down = applied.links.links_down.clone();
    let report = asm.topo_mgr.apply_policy_links(applied.links);
    info!(target: JOURNAL, "policy install vinst={vinst}: links removed={} updated={} repaired={} orphaned={}, {} visa(s) revoked", report.links_removed, report.links_updated, report.links_repaired, report.orphaned_nodes.len(), applied.revoked);
    // A node the new links cut off from the visa service gets nothing more
    // over them (zl-zipline#252): every call would wait out its RPC timeout. Its
    // registration is forgotten and its VSS worker stopped instead. Its
    // VS-API session ran over the same links, so it usually breaks and the
    // node rejoins, and the rejoin registers again. A ping that still
    // reaches the service before then resumes the VSS (`resumeVss`), and
    // that worker sends the current state, whose topology drops the links.
    // Judged by the candidate, before it is published.
    let cut_off = nodes_cut_off(asm, &prepared.snapshot(), &links_down, &applied.kept);
    let mut reached = applied.kept;
    reached.retain(|node| {
        if !cut_off.contains(node) {
            return true;
        }
        info!(target: JOURNAL, "policy install vinst={vinst}: node {node} is cut off from the visa service, stopping its VSS worker");
        asm.node_topologies.forget(node);
        false
    });
    // What actors hold from a trusted service the install rebuilds is
    // unknown from its position on ([crate::freshness]): its plan revoked the
    // visas that relied on it, and the refreshes that follow fetch from the
    // published store. The change deadlines it owes are stored with it. A
    // service it drops is invalidated too, which is harmless: its plan judged
    // what it vended as unvouched, and the next refresh fetches without it.
    for source in prepared.changed_sources() {
        asm.freshness.invalidate_source(&source, position);
    }
    for (_, actors) in &applied.deadlines {
        super::notice::store_change_deadlines(asm, actors);
    }
    asm.policy_mgr.publish_prepared(prepared);
    push_policy_to_nodes(asm, reached);
    // The housekeeper keeps the install's re-authentication deadline
    // ([crate::auth_sweep]).
    asm.housekeeper.wake();
}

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

/// Have each of `nodes` brought up to the installed policy over its VSS:
/// each is to be asked to re-authenticate itself and the adapters docked at
/// it under the new generation (zipline#123), which is recorded as pending
/// for it ([crate::node_auth]), and its worker is nudged. The worker builds
/// the node's auth-services list (OIDC providers are declared in policy) and
/// topology from current state when it sends, and sends what is pending
/// until the node acks it ([crate::vss_worker]), so a later install's state
/// is never overtaken by this one's.
///
/// Nothing here waits on a node (zl-zipline#252): a node whose VSS is slow or
/// unreachable delays only its own worker, never the applier. A node without
/// a worker gets all of this when its worker starts.
fn push_policy_to_nodes(asm: &Assembly, nodes: Vec<IpAddr>) {
    for node in nodes {
        let mut actors = vec![node];
        actors.extend(asm.actor_mgr.adapters_docked_at(&node));
        debug!(target: JOURNAL, "node {node} is to ask {} actor(s) to re-authenticate", actors.len());
        asm.auth_requests
            .add(AuthRequest::Reauthenticate, node, &actors);
        if let Some(vss) = asm.node_topologies.worker(&node) {
            vss.nudge();
        }
    }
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
    use crate::db::{FakeDb, FaultMode};
    use crate::event_mgr::tests::make_node_join_policy;
    use crate::journal::join::tests::bootstrap_node;
    use crate::test_helpers::{
        TrustedServiceSpec, build_ssh_and_web_asm, build_sweep_asm, create_sweep_visa,
        make_adapter_actor_defexp, make_node_actor_defexp, make_trusted_services_policy_allowing,
        policy_with_peerings_and_node_cns, stored_attr, web_to_ssh_packet,
    };
    use crate::visareq_worker::race_gate;
    use libeval::attribute::Attribute;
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

    /// The install of `container`, prepared now against the current policy,
    /// as an operation under the identity `id`.
    async fn prepared_op(asm: &Arc<Assembly>, container: Vec<u8>, id: OpId) -> Operation {
        let prepared = prepare(asm, container).await.unwrap();
        operation(prepared, id, Requester::Service("test"))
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
        let op = prepared_op(&asm, rejecting_policy(), id).await;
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
        let op = prepared_op(&asm, rejecting_policy(), id).await;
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
    pub(crate) fn attrfile_spec(secs: u32) -> TrustedServiceSpec<'static> {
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
    pub(crate) fn attr_policy(secs: u32) -> Vec<u8> {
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
    /// client's visa to it, holding for half an hour (within what the
    /// store's answer is valid for: a visa cannot outlive it), has been
    /// through a refresh, which kept it.
    /// Returns the assembly, the attribute file, the visa's requesting node
    /// and the visa.
    pub(crate) async fn attr_visa_fixture(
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
        for mut adapter in [
            make_adapter_actor_defexp("fd5a:5052:4000::a", "src"),
            make_adapter_actor_defexp("fd5a:5052:4000::b", "dst"),
        ] {
            // The services the policy grants, as connect stamps them: the
            // provider offers `svc:web` (and the trusted service ids the
            // unconditioned join grants every actor).
            crate::actor_attributes::restamp_services(&asm.policy_mgr.get_current(), &mut adapter);
            asm.actor_mgr
                .add_adapter_via_node(&adapter, &node, &Default::default())
                .await
                .unwrap();
        }
        let asm = Arc::new(asm);
        let vinst = asm.policy_mgr.get_current_snapshot().vinst();
        let visa = crate::test_helpers::create_sweep_visa_expiring(
            &asm,
            &node,
            vinst,
            SystemTime::now() + Duration::from_secs(1800),
        )
        .await;
        // The provider first: a recheck judges both ends of a visa through
        // the one predicate, so the client's refresh would revoke the visa
        // while the provider is unknown.
        assert!(crate::test_helpers::refresh_actor(&asm, fixture_provider()).await);
        assert!(crate::test_helpers::refresh_actor(&asm, fixture_client()).await);
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("red".to_string()),
            "the refresh gave the client its color"
        );
        assert!(
            !revoked(&asm, node, visa).await,
            "the refresh kept the visa"
        );
        (asm, attrs, node, visa)
    }

    /// Whether the visa `visa` held by `node` is revoked.
    pub(crate) async fn revoked(asm: &Assembly, node: IpAddr, visa: u64) -> bool {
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
    /// lands after an install began preparing, while it rebuilds that
    /// service's store, supersedes the install: the rebuilt store may hold
    /// data read before the flush, which a refresh would then take as fresh.
    /// Prepared again, the install rebuilds the store from the data the
    /// flush withdrew.
    #[tokio::test]
    async fn test_a_flush_after_an_install_began_preparing_supersedes_it() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, attrs, node, visa) = attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let before = asm.policy_mgr.get_current_snapshot().vinst();

        // The install rebuilds the store, which reads the client's color;
        // then the color is withdrawn and the service flushed.
        let op = prepared_op(&asm, attr_policy(7200), OpId::mint()).await;
        std::fs::write(&attrs, r#"{"device.zpr.adapter.cn": {"src": {}}}"#).unwrap();
        let flushed = crate::journal::notice::flush(&asm, "attrfile", Requester::Service("test"))
            .await
            .unwrap();
        assert_eq!(flushed, Outcome::Applied);
        let committed = asm.journal.submit(&asm, op).await.unwrap();
        assert_eq!(committed.outcome, Outcome::Superseded(FLUSHED.into()));
        assert_eq!(asm.policy_mgr.get_current_snapshot().vinst(), before);

        let committed = install_policy(&asm, attr_policy(7200)).await;
        assert_eq!(committed.outcome, Outcome::Applied);
        assert!(
            revoked(&asm, node, visa).await,
            "the install revokes, unjudged"
        );
        assert!(
            color_withdrawn(&asm).await,
            "the rebuilt store holds no withdrawn attribute"
        );
    }

    /// A cache flush of a trusted service that lands while an install parked
    /// after its plan rebuilds that service's store is not lost: it reloaded
    /// the store published then, so once the install publishes its rebuilt
    /// one, the flush reloads that one too and marks the service again.
    #[tokio::test]
    async fn test_a_flush_during_an_install_reaches_the_published_store() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, attrs, node, visa) = attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let before = asm.policy_mgr.get_current_snapshot().vinst();

        let id = OpId::mint();
        let (parked, resume) = race_gate::arm(id.gate_addr(), race_gate::Point::AfterPlan);
        let op = prepared_op(&asm, attr_policy(7200), id.clone()).await;
        let installing = tokio::spawn({
            let asm = asm.clone();
            async move { asm.journal.submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the install must reach its plan");
        race_gate::disarm(&id.gate_addr());
        std::fs::write(&attrs, r#"{"device.zpr.adapter.cn": {"src": {}}}"#).unwrap();
        let flushing = tokio::spawn({
            let asm = asm.clone();
            async move {
                crate::journal::notice::flush(&asm, "attrfile", Requester::Service("test")).await
            }
        });
        resume.notify_one();
        let committed = installing.await.unwrap().unwrap();
        assert_eq!(committed.outcome, Outcome::Applied);
        assert_eq!(asm.policy_mgr.get_current_snapshot().vinst(), before + 1);
        assert!(
            revoked(&asm, node, visa).await,
            "the install revokes, unjudged, the visa relying on the store it rebuilds"
        );
        let flushed = tokio::time::timeout(Duration::from_secs(5), flushing)
            .await
            .expect("the flush completes")
            .unwrap()
            .unwrap();
        assert_eq!(flushed, Outcome::Applied);
        assert!(
            color_withdrawn(&asm).await,
            "the published store keeps no withdrawn attribute"
        );
        assert!(
            asm.freshness.source_invalidated_at("attrfile") > committed.position,
            "the flush marked the service after the install"
        );
    }

    /// A live visa whose actor's record does not decode cannot be judged:
    /// unknown means no, so the install revokes it unjudged, though the
    /// install changes no trusted service. It is never skipped as if its
    /// actor were gone.
    #[tokio::test]
    async fn test_an_install_revokes_a_visa_of_an_unreadable_actor() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(FakeDb::new());
        let (asm, _attrs, node, visa) = attr_visa_fixture(db.clone(), dir.path()).await;
        crate::test_helpers::make_actor_records_undecodable(&asm, &db).await;
        let committed = install_policy(&asm, attr_policy(3600)).await;
        assert_eq!(committed.outcome, Outcome::Applied);
        let kept = asm.visa_mgr.get_visa_by_id(visa).await.unwrap().is_some();
        assert!(
            !kept || revoked(&asm, node, visa).await,
            "the visa of an unreadable actor is revoked"
        );
    }

    /// The client adapter of [attr_visa_fixture].
    pub(crate) fn fixture_client() -> IpAddr {
        "fd5a:5052:4000::a".parse().unwrap()
    }

    /// The provider of [attr_visa_fixture]'s visa, which holds nothing from
    /// the `attrfile` store.
    pub(crate) fn fixture_provider() -> IpAddr {
        "fd5a:5052:4000::b".parse().unwrap()
    }

    /// Give the stored actor at `addr` an attribute from the `attrfile`
    /// trusted service, as if a lookup had vended it.
    pub(crate) async fn give_attrfile_attr(asm: &Assembly, addr: IpAddr) {
        let mut actor = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        actor
            .add_attribute(
                libeval::attribute::AttributeSource::new("attrfile")
                    .builder("user.color")
                    .expires_in(Duration::from_secs(600))
                    .value("red"),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&actor, &Default::default())
            .await
            .unwrap();
    }

    /// A policy install reads no attributes: one that changes a trusted
    /// service's declaration leaves what that service vouches for unknown.
    /// It revokes, unjudged, the visa of an actor holding an attribute from
    /// that service, though the candidate would still allow it, writes the
    /// actor as it held it, and asks the rebuilt store nothing: what the
    /// actor holds from it stays unknown.
    #[tokio::test]
    async fn test_an_install_changing_a_trusted_service_revokes_its_actors_visas_unjudged() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        install_policy(&asm, attr_policy(7200)).await;
        assert!(revoked(&asm, node, visa).await, "the visa is revoked");
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("red".to_string()),
            "the actor is not refreshed"
        );
        assert!(
            !crate::test_helpers::fresh(&asm, &fixture_client()),
            "the rebuilt store is asked nothing"
        );
    }

    /// After such an install, the actor's next visa request finds what it
    /// holds from the rebuilt store unknown, so it is denied and the actor is
    /// nudged for a refresh; once the refreshes of both ends have applied,
    /// the request is granted as the policy allows: the re-grant path, end
    /// to end.
    #[tokio::test]
    async fn test_a_visa_request_after_an_install_is_granted_once_refreshed() {
        use crate::visareq_worker::{VisaDecision, process_visa_request_for_test};
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        install_policy(&asm, attr_policy(7200)).await;
        let client = fixture_client();
        assert!(
            !crate::test_helpers::fresh(&asm, &client),
            "unknown after the install"
        );

        let request = || {
            let pkt = zpr::vsapi_types::PacketDesc::new_tcp(
                "fd5a:5052:4000::a",
                "fd5a:5052:4000::b",
                1234,
                80,
            )
            .unwrap();
            process_visa_request_for_test(asm.clone(), node, pkt)
        };
        assert!(
            !matches!(request().await, Ok(VisaDecision::Allow(..))),
            "denied while the attribute is unknown"
        );
        assert!(crate::test_helpers::refresh_actor(&asm, client).await);
        assert!(crate::test_helpers::fresh(&asm, &client), "refreshed");
        assert!(
            !matches!(request().await, Ok(VisaDecision::Allow(..))),
            "denied while the provider's attributes are unknown"
        );
        let provider: IpAddr = "fd5a:5052:4000::b".parse().unwrap();
        assert!(crate::test_helpers::refresh_actor(&asm, provider).await);
        assert!(
            matches!(request().await, Ok(VisaDecision::Allow(..))),
            "granted again"
        );
    }

    /// The core and bootstrap visas of [attr_visa_fixture]'s node, beside one
    /// that is neither, with its VSS registered at a port. Returns the visas:
    /// VS-API, VSS, the node's replies on the VSS connection, bootstrap,
    /// other.
    pub(crate) async fn node_visas(asm: &Arc<Assembly>, node: IpAddr) -> [u64; 5] {
        use crate::connection_control::tests::create_zode_visa_as;
        use libeval::eval_result::Direction::{Forward, Reverse};
        let vss_port = 9877;
        asm.state_db
            .atomic_pipeline(&[
                NodeRepo::vss_op(&node, &std::net::SocketAddr::new(node, vss_port)).unwrap(),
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
        let mut ids = Vec::new();
        for (from, to, zpl, direction) in [
            ((node, 0), (vs_addr, vsapi_port), "", Forward),
            ((vs_addr, 0), (node, vss_port), "", Forward),
            // To the port the visa service dialed from.
            ((node, vss_port), (vs_addr, 38337), "", Reverse),
            (
                (node, 0),
                (vs_addr, vsapi_port),
                BOOTSTRAP_VISA_ZPL,
                Forward,
            ),
            ((node, 40000), (vs_addr, 5002), "", Forward),
        ] {
            let stored = create_zode_visa_as(asm, node, from, to, zpl, direction, generation)
                .await
                .expect("the visa is stored");
            ids.push(stored.visa.issuer_id);
        }
        ids.try_into().unwrap()
    }

    /// Unknown means no, for a node as for any actor: an install that changes
    /// a trusted service the node holds an attribute from revokes its visas
    /// unjudged -- here one the new policy allows, so judged it would be kept,
    /// and one to the visa service's address -- except its core visas,
    /// which follow its join, and its bootstrap visa, which its peering
    /// decides (none authorizes it here).
    #[tokio::test]
    async fn test_an_install_keeps_the_core_visas_of_a_node_with_unknown_attributes() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        give_attrfile_attr(&asm, node).await;
        let [vsapi, vss, reply, bootstrap, other] = node_visas(&asm, node).await;
        let web = visa_to_provider(&asm, node, node, 80).await;
        install_policy(&asm, attr_policy(7200)).await;

        let revoked = revoked_on(&asm, &node).await;
        assert!(revoked.contains(&web), "the allowed visa is revoked");
        assert!(revoked.contains(&other), "the other visa is revoked");
        assert!(!revoked.contains(&vsapi), "the VS-API visa is kept");
        assert!(!revoked.contains(&vss), "the VSS visa is kept");
        assert!(!revoked.contains(&reply), "the VSS reply visa is kept");
        assert!(
            revoked.contains(&bootstrap),
            "no peering keeps the bootstrap visa"
        );
        crate::test_helpers::assert_kept_unknown_node_is_due(&asm, &node);
    }

    /// A node holding an attribute from a trusted service the install changes
    /// has unknown attributes: the install neither judges it nor
    /// recalculates its services. It keeps its join and is written as it
    /// held it; its next accepted refresh judges it.
    #[tokio::test]
    async fn test_an_install_leaves_a_node_with_unknown_attributes_as_held() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        give_attrfile_attr(&asm, node).await;
        let mut stale = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&node)
            .await
            .unwrap()
            .unwrap();
        stale.set_services(service_set(&["svc-gone"]));
        asm.actor_mgr
            .update_actor(&stale, &Default::default())
            .await
            .unwrap();
        install_policy(&asm, attr_policy(7200)).await;

        assert!(asm.topo_mgr.has_node(&node), "the node is kept");
        let held = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&node)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(held, stale, "it is written as it held it");
        assert!(stored_services(&asm, &node).await.contains("svc-gone"));
        crate::test_helpers::assert_kept_unknown_node_is_due(&asm, &node);
    }

    /// A policy like [attr_policy] that no longer declares `attrfile`: another
    /// file store, `otherfile`, vends `user.color` instead, `svc:web` is
    /// still open to clients whose `user.color` is red, and `svc:mail` (TCP
    /// 25) is open to every client. Writes `otherfile`'s (empty) attribute
    /// file into `dir`.
    fn policy_without_attrfile(dir: &Path) -> Vec<u8> {
        std::fs::write(dir.join("otherfile.json"), "{}").unwrap();
        crate::test_helpers::make_trusted_services_policy_open(
            &[TrustedServiceSpec {
                id: "otherfile",
                ..attrfile_spec(3600)
            }],
            &[("svc:web", 80)],
            Some(("user.color", "red")),
            &[("svc:mail", 25)],
        )
    }

    /// Make the provider of [attr_visa_fixture] offer `svc:mail` too, and
    /// store a visa to it for `client`, docked at `node`. Returns the visa.
    async fn mail_visa(asm: &Arc<Assembly>, node: IpAddr, client: IpAddr) -> u64 {
        let mut provider = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&fixture_provider())
            .await
            .unwrap()
            .unwrap();
        provider.set_services(service_set(&["svc:web", "svc:mail"]));
        asm.actor_mgr
            .update_actor(&provider, &Default::default())
            .await
            .unwrap();
        visa_to_provider(asm, node, client, 25).await
    }

    /// Store a visa for `client`, docked at `node`, to TCP `port` of the
    /// provider of [attr_visa_fixture]. Returns the visa.
    async fn visa_to_provider(asm: &Arc<Assembly>, node: IpAddr, client: IpAddr, port: u16) -> u64 {
        use crate::test_helpers::try_create_visa_on_route;
        use libeval::route::Route;
        let vinst = asm.policy_mgr.get_current_snapshot().vinst();
        let pdesc = zpr::vsapi_types::PacketDesc::new_tcp(
            &client.to_string(),
            &fixture_provider().to_string(),
            1234,
            port,
        )
        .unwrap();
        try_create_visa_on_route(asm, &node, &pdesc, vinst, &Route::new_direct(node.into()))
            .await
            .unwrap()
    }

    /// A trusted service an install drops is absent, not unknown: nothing
    /// will refresh what it vouched for, and under the candidate that is
    /// unvouched (zl-zipline#366). So the install judges the visas of an
    /// actor holding an attribute from it, rather than revoking them
    /// unjudged: the visa whose allow keys on that attribute is revoked,
    /// though another declared service vends an attribute of the same name
    /// and the rule matches it, and one open to every client is kept.
    #[tokio::test]
    async fn test_an_install_dropping_a_trusted_service_judges_its_actors_visas() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, web) = attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let mail = mail_visa(&asm, node, fixture_client()).await;

        install_policy(&asm, policy_without_attrfile(dir.path())).await;
        assert!(
            revoked(&asm, node, web).await,
            "the visa that relied on the dropped attribute is revoked"
        );
        assert!(
            !revoked(&asm, node, mail).await,
            "the visa that did not is kept"
        );
    }

    /// After that install, the actor's next visa request is not granted on the
    /// attribute it still holds from the dropped service, though a declared
    /// service vends an attribute of the same name: only an attribute that
    /// service vends itself could grant it (none here).
    #[tokio::test]
    async fn test_a_visa_request_after_an_install_dropping_its_service_is_refused() {
        use crate::visareq_worker::{VisaDecision, process_visa_request_for_test};
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        install_policy(&asm, policy_without_attrfile(dir.path())).await;

        let pkt = zpr::vsapi_types::PacketDesc::new_tcp(
            "fd5a:5052:4000::a",
            "fd5a:5052:4000::b",
            1234,
            80,
        )
        .unwrap();
        let decision = process_visa_request_for_test(asm.clone(), node, pkt)
            .await
            .unwrap();
        assert!(matches!(decision, VisaDecision::Deny(..)), "refused");
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.color").await,
            Some("red".to_string()),
            "the actor still holds the dropped service's attribute"
        );
    }

    /// The same install judges a node holding an attribute from the dropped
    /// service, whose attributes were never fetched: the only queryable
    /// service the current policy declares is the one dropped, so on the
    /// services both policies declare the node is not unknown. It keeps the
    /// node's core visas, lets its peering decide its bootstrap visa (none
    /// authorizes it here), and judges its other visas: it keeps the one the
    /// candidate allows, which does not rest on the dropped attribute, and
    /// revokes the one whose far end has no actor (the fixture stores none
    /// for the visa service).
    #[tokio::test]
    async fn test_an_install_dropping_a_trusted_service_keeps_a_nodes_core_visas() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        give_attrfile_attr(&asm, node).await;
        let [vsapi, vss, reply, bootstrap, other] = node_visas(&asm, node).await;
        let mail = mail_visa(&asm, node, node).await;
        install_policy(&asm, policy_without_attrfile(dir.path())).await;

        let revoked = revoked_on(&asm, &node).await;
        assert!(!revoked.contains(&mail), "the allowed visa is judged, kept");
        assert!(
            revoked.contains(&other),
            "the visa without an actor is revoked"
        );
        assert!(!revoked.contains(&vsapi), "the VS-API visa is kept");
        assert!(!revoked.contains(&vss), "the VSS visa is kept");
        assert!(!revoked.contains(&reply), "the VSS reply visa is kept");
        assert!(
            revoked.contains(&bootstrap),
            "no peering keeps the bootstrap visa"
        );
    }

    /// An install that changes no trusted service revokes nothing on
    /// attribute grounds: the visa the policy still allows is kept.
    #[tokio::test]
    async fn test_an_install_changing_no_trusted_service_keeps_attribute_visas() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        install_policy(&asm, attr_policy(3600)).await;
        assert!(!revoked(&asm, node, visa).await, "the visa is kept");
    }

    /// An install that adds a queryable trusted service makes no actor
    /// unknown that was fresh before it: the install asks the one predicate
    /// with the services both policies declare, which here are the published
    /// ones, so the visa the candidate still allows is kept.
    #[tokio::test]
    async fn test_an_install_adding_a_trusted_service_keeps_attribute_visas() {
        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, node, visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        assert!(
            crate::test_helpers::fresh(&asm, &fixture_client()),
            "setup: fresh"
        );
        std::fs::write(dir.path().join("otherfile.json"), "{}").unwrap();
        let candidate = make_trusted_services_policy_allowing(
            &[
                attrfile_spec(3600),
                TrustedServiceSpec {
                    id: "otherfile",
                    mappings: &["shape -> user.shape"],
                    ..attrfile_spec(3600)
                },
            ],
            &[("svc:web", 80)],
            Some(("user.color", "red")),
        );
        install_policy(&asm, candidate).await;
        assert!(!revoked(&asm, node, visa).await, "the visa is kept");
    }

    /// An install another one overtook answers Superseded at once: it puts
    /// up no mark, so a visa request overlapping it is not refused.
    #[tokio::test]
    async fn test_a_superseded_install_puts_up_no_mark() {
        let (asm, _db, node, _visa) = fixture("fd5a:5052:3b::41").await;
        let first = prepared_op(&asm, make_node_join_policy(None), OpId::mint()).await;
        let second = prepared_op(&asm, make_node_join_policy(None), OpId::mint()).await;
        assert_eq!(
            asm.journal.submit(&asm, first).await.unwrap().outcome,
            Outcome::Applied
        );
        let reading = asm.journal.mark.read();
        let refused = asm.journal.submit(&asm, second).await.unwrap();
        assert_eq!(refused.outcome, Outcome::Superseded(SUPERSEDED.into()));
        assert!(
            !asm.journal
                .mark
                .overlapped_endpoints(reading.start(), &[node]),
            "a superseded install marks nothing"
        );
    }

    /// An install another one overtook holds no write across its commit: a
    /// visa write and an actor write wait for no such install.
    #[tokio::test]
    async fn test_a_superseded_install_holds_no_write() {
        let (asm, _db, _node, _visa) = fixture("fd5a:5052:3b::42").await;
        let first = prepared_op(&asm, make_node_join_policy(None), OpId::mint()).await;
        let id = OpId::mint();
        let second = prepared_op(&asm, make_node_join_policy(None), id).await;
        assert_eq!(
            asm.journal.submit(&asm, first).await.unwrap().outcome,
            Outcome::Applied
        );
        let (parked, resume) = race_gate::arm(id.gate_addr(), race_gate::Point::AfterPlan);
        let superseded = tokio::spawn({
            let asm = asm.clone();
            async move { asm.journal.submit(&asm, second).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the install must reach its plan");
        race_gate::disarm(&id.gate_addr());
        let wait = Duration::from_secs(1);
        let visa_free = tokio::time::timeout(wait, asm.visa_mgr.hold_visa_writes())
            .await
            .is_ok();
        let actor_free = tokio::time::timeout(wait, asm.actor_mgr.hold_actor_writes())
            .await
            .is_ok();
        resume.notify_one();
        assert_eq!(
            superseded.await.unwrap().unwrap().outcome,
            Outcome::Superseded(SUPERSEDED.into())
        );
        assert!(visa_free, "a visa write waited for a superseded install");
        assert!(actor_free, "an actor write waited for a superseded install");
    }

    /// Freshness is held in memory only, so a start trusts none of it. Here
    /// the attribute a live visa relies on is withdrawn from the file store's
    /// data with no flush or notice, and the visa is still live when the
    /// service starts again: the start gives every actor behind a live visa
    /// holding attributes from a declared service a change deadline, and its
    /// refresh, which reads the reloaded store, revokes the visa.
    #[tokio::test]
    async fn test_a_start_rechecks_a_live_visa_against_reloaded_stores() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(FakeDb::new());
        let (_asm, attrs, node, visa) = attr_visa_fixture(db.clone(), dir.path()).await;
        std::fs::write(&attrs, r#"{"device.zpr.adapter.cn": {"src": {}}}"#).unwrap();

        let (restarted, _event_rx) =
            crate::assembly::tests::new_assembly_on(db, None, None, dir.path().to_path_buf()).await;
        // Restore the dockings, as a start does, so the visa is judged on its
        // attributes and not on undocked ends.
        restarted.actor_mgr.refresh_state().await.unwrap();
        let restarted = Arc::new(restarted);
        assert!(
            !revoked(&restarted, node, visa).await,
            "the visa is live when the service starts"
        );
        crate::auth_sweep::start_change_deadlines(&restarted).await;
        let client = fixture_client();
        assert!(
            restarted.freshness.deadline(&client).is_some(),
            "the start gives the client a change deadline"
        );
        assert!(!crate::test_helpers::fresh(&restarted, &client));

        assert!(crate::test_helpers::refresh_actor(&restarted, client).await);
        assert!(
            revoked(&restarted, node, visa).await,
            "the refresh revokes the visa the withdrawn attribute allowed"
        );
        assert_eq!(
            stored_attr(&restarted, "fd5a:5052:4000::a", "user.color").await,
            None,
            "the refresh wrote the actor"
        );
        assert_eq!(
            restarted.freshness.deadline(&client),
            None,
            "the refresh met the deadline"
        );
    }

    /// Two installs prepared against the same policy: the first lands, and
    /// the second, which would undo it, is superseded and changes nothing.
    #[tokio::test]
    async fn test_an_install_prepared_before_another_landed_is_superseded() {
        let (asm, _db, node, visa) = fixture("fd5a:5052:3b::7").await;
        let before = asm.policy_mgr.get_current_snapshot().vinst();
        let first = prepared_op(&asm, rejecting_policy(), OpId::mint()).await;
        let second = prepared_op(&asm, make_node_join_policy(None), OpId::mint()).await;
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
        let reading = asm.journal.mark.read();
        let start = reading.start();
        let id = OpId::mint();
        let (parked, resume) = race_gate::arm(id.gate_addr(), race_gate::Point::AfterPlan);
        let op = prepared_op(&asm, make_node_join_policy(None), id).await;
        let installing = tokio::spawn({
            let asm = asm.clone();
            async move { asm.journal.submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the install must reach its plan");
        race_gate::disarm(&id.gate_addr());
        assert!(asm.journal.mark.overlapped_endpoints(start, &[node]));
        assert!(asm.journal.mark.overlapped_endpoints(start, &[other]));
        let stored = crate::test_helpers::store_across(&asm, node, reading);
        resume.notify_one();
        installing.await.unwrap().unwrap();
        crate::test_helpers::assert_refused_by_the_mark(stored.await.unwrap());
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

    /// The policy that opens these services (TCP), in this order, to every client.
    fn opening_services(services: &[(&str, u16)]) -> Vec<u8> {
        make_trusted_services_policy_allowing(&[], services, None)
    }

    /// Request a visa for `pdesc` from `node`, which policy must allow. Returns the
    /// visa's ID and the direction it was granted in.
    async fn granted(
        asm: &Arc<Assembly>,
        node: IpAddr,
        pdesc: zpr::vsapi_types::PacketDesc,
    ) -> (u64, libeval::eval_result::Direction) {
        use crate::visareq_worker::{VisaDecision, process_visa_request_for_test};
        let decision = process_visa_request_for_test(asm.clone(), node, pdesc).await;
        let visa = match decision {
            Ok(VisaDecision::Allow(visa, _)) => visa,
            Ok(VisaDecision::Deny(code)) => panic!("the visa request is denied: {code:?}"),
            Err(e) => panic!("the visa request failed: {e}"),
        };
        let metadata = asm
            .visa_mgr
            .get_visa_metadata_by_id(visa.issuer_id)
            .await
            .unwrap()
            .expect("the visa is stored");
        (visa.issuer_id, metadata.direction)
    }

    /// An install keeps a visa only if the new policy still allows it in the visa's
    /// own role. A reply visa stays while the rule on its service does, even if the
    /// packet it was issued for can by then also be a request, which comes first;
    /// once only a request rule covers that packet, the visa is revoked.
    #[tokio::test]
    async fn test_an_install_judges_a_reply_visa_as_a_reply() {
        use libeval::eval_result::Direction;
        let (web, ssh) = (("svc:web", 80), ("svc:ssh", 22));
        let (asm, node) = build_ssh_and_web_asm(None).await;
        install_policy(&asm, opening_services(&[web])).await;
        let (visa, direction) = granted(&asm, node, web_to_ssh_packet(false)).await;
        assert_eq!(direction, Direction::Reverse);

        install_policy(&asm, opening_services(&[ssh, web])).await;
        assert!(!revoked(&asm, node, visa).await, "still allowed as a reply");

        install_policy(&asm, opening_services(&[ssh])).await;
        assert!(revoked(&asm, node, visa).await, "allowed only as a request");
    }

    /// The two visas of an ordinary connection, for its requests and its replies,
    /// survive an install that keeps their rule.
    #[tokio::test]
    async fn test_an_install_keeps_both_visas_of_a_connection() {
        use libeval::eval_result::Direction;
        use zpr::vsapi_types::PacketDesc;
        let (client, server) = ("fd5a:5052:4000::a", "fd5a:5052:4000::b");
        let (asm, node) = build_ssh_and_web_asm(None).await;
        install_policy(&asm, opening_services(&[("svc:web", 80)])).await;
        let mut opening = PacketDesc::new_tcp(client, server, 40000, 80).unwrap();
        opening.opening = true;
        let (request, direction) = granted(&asm, node, opening).await;
        assert_eq!(direction, Direction::Forward);
        let answer = PacketDesc::new_tcp(server, client, 80, 40000).unwrap();
        let (reply, direction) = granted(&asm, node, answer).await;
        assert_eq!(direction, Direction::Reverse);

        install_policy(&asm, opening_services(&[("svc:ssh", 22), ("svc:web", 80)])).await;
        assert_eq!(revoked_on(&asm, &node).await, Vec::<u64>::new());
        for visa in [request, reply] {
            assert!(asm.visa_mgr.get_visa_by_id(visa).await.unwrap().is_some());
        }
    }

    /// A packet that can be a request or a reply gets a request visa, also if the
    /// rule that makes it a reply comes first in the policy.
    #[tokio::test]
    async fn test_a_request_visa_is_preferred_to_a_reply_visa() {
        use libeval::eval_result::Direction;
        let (asm, node) = build_ssh_and_web_asm(None).await;
        install_policy(&asm, opening_services(&[("svc:web", 80), ("svc:ssh", 22)])).await;
        for opening in [false, true] {
            let (_, direction) = granted(&asm, node, web_to_ssh_packet(opening)).await;
            assert_eq!(direction, Direction::Forward, "opening: {opening}");
        }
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

    /// Whether `cmd` is the first push of an install to a node
    /// ([push_policy_to_nodes]): the nudge to push what the node should hold.
    fn is_policy_push(cmd: &Option<crate::vss::VssCmd>) -> bool {
        matches!(cmd, Some(crate::vss::VssCmd::Push))
    }

    /// The next command a test VSS handle receives, or `None` if none arrives
    /// within a second (or the channel closed).
    async fn next_cmd(rx: &mut mpsc::Receiver<crate::vss::VssCmd>) -> Option<crate::vss::VssCmd> {
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .ok()
            .flatten()
    }

    /// Operator decision, 2026-11-13 (zl-zipline#252): a node whose VSS never answers -- a test handle
    /// nobody serves, standing in for a node behind a dead link, whose every
    /// RPC waits out its timeout -- must not hold up an install, nor the next
    /// one queued behind it. Each still sends that node the policy, per node
    /// and off the applier.
    #[tokio::test]
    async fn test_an_install_does_not_wait_on_a_hung_vss() {
        let (asm, node_a) = build_sweep_asm(false).await;
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<crate::vss::VssCmd>(16);
        asm.node_topologies.serve_for_test(&asm, node_a, cmd_tx);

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
        assert!(is_policy_push(&Some(first)));
    }

    /// Operator decision, 2026-11-13 (zl-zipline#252): a policy that removes the only link between the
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
        asm.node_topologies.serve_for_test(&asm, relay, relay_tx);
        let (zode_tx, mut zode_rx) = mpsc::channel::<crate::vss::VssCmd>(16);
        asm.node_topologies.serve_for_test(&asm, zode, zode_tx);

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
            is_policy_push(&next_cmd(&mut relay_rx).await),
            "the relay, still reachable, gets its pushes"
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
                    attempt: 0,
                    lost: 0,
                })
                .collect();
            asm.topo_mgr
                .record_link_states_with_cns(reporter, None, peers, &cn_of);
        }
        let (zode_tx, zode_rx) = mpsc::channel::<crate::vss::VssCmd>(16);
        asm.node_topologies.serve_for_test(&asm, nodes[1], zode_tx);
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
            is_policy_push(&next_cmd(&mut zode_rx).await),
            "the Zode is still reached through C: it gets its pushes, not a Stop"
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

    /// The visas revoked on `node`.
    pub(crate) async fn revoked_on(asm: &Assembly, node: &IpAddr) -> Vec<u64> {
        asm.visa_mgr
            .get_pending_revoke_visa_ids_for_node(node)
            .await
            .unwrap()
    }

    /// A re-authentication deadline that cannot be stamped is an error, not
    /// a panic (zl-zipline#365): the config refuses one at load, and the
    /// stamp's arithmetic is checked for one set any other way.
    #[tokio::test]
    async fn test_a_reauth_deadline_that_cannot_be_stamped_is_an_error() {
        let mut asm = new_assembly_for_tests(None).await;
        asm.config.core.reauth_deadline = Some(u64::MAX);
        let stamped = std::panic::AssertUnwindSafe(|| reauth_obligation_op(&asm, 2));
        let stamped = std::panic::catch_unwind(stamped);
        assert!(
            matches!(stamped, Ok(Err(_))),
            "the stamp panicked or succeeded"
        );
    }

    // ---- A policy change at start is an install (zl-zipline#361). ----

    /// What a start decided about the policy ([StartPolicy]), for a test
    /// to assert once the start has used it.
    #[derive(Debug, PartialEq)]
    enum Started {
        Current,
        Install,
        /// The fallback, with its reason.
        Fallback(String),
    }

    impl Started {
        /// What `start` decided.
        fn of(start: &StartPolicy) -> Self {
            match start {
                StartPolicy::Current => Started::Current,
                StartPolicy::Install(_) => Started::Install,
                StartPolicy::Fallback { why, .. } => Started::Fallback(why.clone()),
            }
        }
    }

    /// Start a visa service again over `db`, as `vs` starts, with
    /// `policy_file` if given and its trusted services' files in `dir`,
    /// through the policy steps of a start: bring the policy manager up,
    /// restore the dockings and the topology, judge the restored visas, then
    /// install the policy file if the start says so. Returns the restarted
    /// service and what the start decided about the policy, or the error
    /// that fails the start.
    async fn start_again(
        db: Arc<FakeDb>,
        dir: &Path,
        policy_file: Option<Vec<u8>>,
    ) -> Result<(Arc<Assembly>, Started), ServiceError> {
        let (asm, event_rx, start) =
            crate::assembly::tests::new_assembly_starting(db, policy_file, dir.to_path_buf())
                .await?;
        std::mem::forget(event_rx);
        asm.actor_mgr.refresh_state().await.unwrap();
        let asm = Arc::new(asm);
        let nodes = asm.actor_mgr.list_node_addrs().await.unwrap();
        crate::visa_reconciler::restore_topology(&asm, &nodes)
            .await
            .unwrap();
        let started = Started::of(&start);
        install_at_start(&asm, start).await?;
        Ok((asm, started))
    }

    /// The error a start as [start_again] fails with; it must fail.
    async fn start_refused(db: Arc<FakeDb>, dir: &Path, policy_file: Option<Vec<u8>>) -> String {
        match start_again(db, dir, policy_file).await {
            Ok((_, started)) => panic!("the start came up: {started:?}"),
            Err(e) => e.to_string(),
        }
    }

    /// The OIDC trusted service `idp1` with the issuer `issuer`, vending
    /// `team` as `user.team`.
    fn idp1_spec(issuer: &str) -> TrustedServiceSpec<'static> {
        TrustedServiceSpec {
            id: "idp1",
            api: "oidc",
            mappings: &["team -> user.team"],
            oidc: Some(zpr::policy_types::OidcConfig {
                issuer: issuer.to_string(),
                ..crate::test_helpers::make_test_oidc_config()
            }),
            ..attrfile_spec(3600)
        }
    }

    /// The queryable `attrfile` service of [attrfile_spec] declared as an
    /// OIDC one instead: a kind change.
    fn attrfile_as_oidc() -> TrustedServiceSpec<'static> {
        TrustedServiceSpec {
            api: "oidc",
            oidc: Some(zpr::policy_types::OidcConfig {
                issuer: "https://attrfile.example".to_string(),
                ..crate::test_helpers::make_test_oidc_config()
            }),
            ..attrfile_spec(3600)
        }
    }

    /// A policy declaring `specs`, with `svc:web` open to clients holding
    /// `allow`.
    fn allowing(specs: &[TrustedServiceSpec], allow: (&str, &str)) -> Vec<u8> {
        make_trusted_services_policy_allowing(specs, &[("svc:web", 80)], Some(allow))
    }

    /// Give the stored actor at `addr` the `user.team` claim blue from
    /// `idp1`, and, unless `keep_color`, take away the color it holds from
    /// `attrfile`.
    async fn give_team_claim(asm: &Assembly, addr: IpAddr, keep_color: bool) {
        let mut actor = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        if !keep_color {
            actor.remove_attribute("user.color");
        }
        actor
            .add_attribute(
                libeval::attribute::AttributeSource::new("idp1")
                    .builder("user.team")
                    .expires_in(Duration::from_secs(3600))
                    .value("blue"),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&actor, &Default::default())
            .await
            .unwrap();
    }

    /// A rebuild at start: the stored policy declares `idp1`, and the
    /// client's visa rests on its `idp1` claim. A start whose policy file
    /// redeclares `idp1` under another issuer installs it, and the install
    /// revokes the visa then, not at a change deadline.
    #[tokio::test]
    async fn test_a_start_rebuilding_a_service_revokes_the_visas_resting_on_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(FakeDb::new());
        let (asm, _attrs, node, visa) = attr_visa_fixture(db.clone(), dir.path()).await;
        let team = ("user.team", "blue");
        asm.policy_mgr
            .update_policy_from_container_bytes(allowing(
                &[attrfile_spec(3600), idp1_spec("https://idp1-a.example")],
                team,
            ))
            .await
            .unwrap();
        give_team_claim(&asm, fixture_client(), false).await;

        let file = allowing(
            &[attrfile_spec(3600), idp1_spec("https://idp1-b.example")],
            team,
        );
        let (restarted, start) = start_again(db, dir.path(), Some(file))
            .await
            .expect("the start installs the policy file");
        assert!(
            revoked(&restarted, node, visa).await,
            "revoked at the start"
        );
        assert_eq!(start, Started::Install);
    }

    /// A kind change at start is refused, as an install refuses it: the
    /// start fails with the install's error, and the stored policy, its
    /// vinst, the actors and the visas are as they were, as a plain restart
    /// then finds them.
    #[tokio::test]
    async fn test_a_start_changing_a_services_kind_fails() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(FakeDb::new());
        let (asm, _attrs, node, visa) = attr_visa_fixture(db.clone(), dir.path()).await;
        let vinst = asm.policy_mgr.get_current().vinst();
        let file = allowing(&[attrfile_as_oidc()], ("user.color", "red"));
        let error = start_refused(db.clone(), dir.path(), Some(file)).await;
        assert!(error.contains("credential-borne"), "{error}");
        let (restarted, _) = start_again(db, dir.path(), None).await.unwrap();
        assert_eq!(restarted.policy_mgr.get_current().vinst(), vinst);
        assert!(!crate::attr_refresh::credential(&restarted, "attrfile"));
        assert!(!revoked(&restarted, node, visa).await, "the visa is kept");
        assert_eq!(
            stored_attr(&restarted, "fd5a:5052:4000::a", "user.color").await,
            Some("red".to_string())
        );
    }

    /// One path: a start with a compatible policy file that differs from
    /// the stored policy installs it at the next vinst, and the install's
    /// re-authentication obligation for that vinst is stored.
    #[tokio::test]
    async fn test_a_start_with_another_policy_file_records_its_install() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(FakeDb::new());
        let (asm, _attrs, _node, _visa) = attr_visa_fixture(db.clone(), dir.path()).await;
        let vinst = asm.policy_mgr.get_current().vinst();
        let file = make_trusted_services_policy_allowing(
            &[attrfile_spec(3600)],
            &[("svc:web", 80), ("svc:mail", 25)],
            Some(("user.color", "red")),
        );
        let (restarted, _) = start_again(db, dir.path(), Some(file)).await.unwrap();
        assert_eq!(restarted.policy_mgr.get_current().vinst(), vinst + 1);
        assert!(
            reauth_recorded(&restarted, vinst + 1).await,
            "the install's re-authentication obligation"
        );
    }

    /// A store set up for the fallback: the stored policy declares
    /// `brokenfile`, whose file is then removed from this host, so its state
    /// cannot be built. The client's visa rests on a queryable service's
    /// attribute (`by_claim` false) or on an `idp1` claim; the node's `core`
    /// visa is its VS-API visa, which follows its join. The stored policy
    /// also describes a link from the node to a second node, whose edge is
    /// stored; `file` describes none. `file` is the policy file a start is
    /// given, and `stored` the policy record before it.
    struct FallbackFixture {
        dir: tempfile::TempDir,
        db: Arc<FakeDb>,
        node: IpAddr,
        visa: u64,
        core: u64,
        file: Vec<u8>,
        stored: (String, u64),
    }

    /// Set up a [FallbackFixture].
    async fn fallback_fixture(by_claim: bool) -> FallbackFixture {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(FakeDb::new());
        let (asm, _attrs, node, visa) = attr_visa_fixture(db.clone(), dir.path()).await;
        let allow = if by_claim {
            ("user.team", "blue")
        } else {
            ("user.color", "red")
        };
        let idp1 = || idp1_spec("https://idp1-a.example");
        let broken = dir.path().join("brokenfile.json");
        std::fs::write(&broken, "{}").unwrap();
        let peer: IpAddr = "fd5a:5052:3000::2".parse().unwrap();
        let stored_file = allowing(
            &[
                attrfile_spec(3600),
                TrustedServiceSpec {
                    id: "brokenfile",
                    ..attrfile_spec(3600)
                },
                idp1(),
            ],
            allow,
        );
        let link = crate::test_helpers::make_peering(node, peer, "link-np", Vec::new());
        asm.policy_mgr
            .update_policy_from_container_bytes(crate::test_helpers::with_peering(
                &stored_file,
                &link,
            ))
            .await
            .unwrap();
        asm.actor_mgr
            .add_node(
                &make_node_actor_defexp(&peer.to_string(), "nb", "10.0.0.2:1"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        crate::db::LinkRepo::new(db.clone())
            .add_edge(&node, &peer)
            .await
            .unwrap();
        give_team_claim(&asm, fixture_client(), !by_claim).await;
        let [core, _vss, _reply, _bootstrap, _other] = node_visas(&asm, node).await;
        std::fs::remove_file(&broken).unwrap();
        let stored = stored_policy(&db).await;
        FallbackFixture {
            file: allowing(&[attrfile_spec(3600), idp1()], allow),
            dir,
            db,
            node,
            visa,
            core,
            stored,
        }
    }

    /// The policy record in `db`: its hash and vinst.
    async fn stored_policy(db: &Arc<FakeDb>) -> (String, u64) {
        let stored = crate::db::PolicyRepo::new(db.clone())
            .get_current_identifier()
            .await
            .unwrap()
            .expect("a policy is stored");
        (stored.phash, stored.vinst)
    }

    /// A start over the fixture's store with its policy file that stops after
    /// the policy manager comes up, before the restore: it died in between.
    async fn start_dying_before_the_restore(fixture: &FallbackFixture) -> Started {
        let (asm, event_rx, start) = crate::assembly::tests::new_assembly_starting(
            fixture.db.clone(),
            Some(fixture.file.clone()),
            fixture.dir.path().to_path_buf(),
        )
        .await
        .expect("the policy manager comes up");
        std::mem::forget(event_rx);
        drop(asm);
        Started::of(&start)
    }

    /// The fallback: a start with a policy file over a stored policy that
    /// cannot be built comes up on the file's policy and installs it with
    /// every service it declares rebuilt: a visa resting on a queryable
    /// service's attribute (`by_claim` false) is revoked unjudged, one
    /// resting on a claim is revoked, and the node's core visa is kept. The
    /// start says which service failed.
    async fn assert_fallback(by_claim: bool) {
        let fixture = fallback_fixture(by_claim).await;
        let (restarted, start) = start_again(fixture.db, fixture.dir.path(), Some(fixture.file))
            .await
            .unwrap();
        assert!(
            revoked(&restarted, fixture.node, fixture.visa).await,
            "the attribute visa"
        );
        assert!(
            !revoked(&restarted, fixture.node, fixture.core).await,
            "the node's core visa"
        );
        let Started::Fallback(why) = start else {
            panic!("not the fallback: {start:?}");
        };
        assert!(why.contains("brokenfile"), "{why}");
    }

    /// A fallback start that dies before its install leaves nothing that
    /// says the fallback is done, so the next start repeats it: it is the
    /// fallback again and revokes what the fallback denies, for an
    /// attribute visa and a claim visa alike.
    #[tokio::test]
    async fn test_an_interrupted_fallback_repeats() {
        for by_claim in [false, true] {
            let fixture = fallback_fixture(by_claim).await;
            let first = start_dying_before_the_restore(&fixture).await;
            assert!(matches!(first, Started::Fallback(_)), "{first:?}");
            let (restarted, start) =
                start_again(fixture.db, fixture.dir.path(), Some(fixture.file))
                    .await
                    .unwrap();
            assert!(
                matches!(start, Started::Fallback(_)),
                "by_claim {by_claim}: {start:?}"
            );
            assert!(
                revoked(&restarted, fixture.node, fixture.visa).await,
                "by_claim {by_claim}: the attribute visa"
            );
            assert!(
                !revoked(&restarted, fixture.node, fixture.core).await,
                "by_claim {by_claim}: the node's core visa"
            );
        }
    }

    /// The fallback's policy record is written only by its install's
    /// commit: after the policy manager comes up on the file's policy, the
    /// stored record is still the old policy's; after the start completes,
    /// it is the file's, at the old vinst + 2 (the start came up at + 1).
    #[tokio::test]
    async fn test_the_fallback_records_its_policy_after_its_judgment() {
        let fixture = fallback_fixture(false).await;
        start_dying_before_the_restore(&fixture).await;
        assert_eq!(
            stored_policy(&fixture.db).await,
            fixture.stored,
            "the old policy"
        );

        start_again(
            fixture.db.clone(),
            fixture.dir.path(),
            Some(fixture.file.clone()),
        )
        .await
        .unwrap();
        let file_phash = crate::loaded_policy::hash_container(&fixture.file).unwrap();
        assert_eq!(
            stored_policy(&fixture.db).await,
            (file_phash, fixture.stored.1 + 2),
            "the file's policy"
        );
    }

    /// A revocation of the fallback's install that the store refuses holds
    /// the install's commit back, as it holds any commit: the record stays
    /// the old policy's while it waits, so a start that stops then repeats
    /// the fallback. Once the store accepts, the install lands, recording
    /// the file's policy, with the revocation.
    #[tokio::test]
    async fn test_a_refused_fallback_revocation_is_waited_out() {
        let fixture = fallback_fixture(false).await;
        let (asm, event_rx, start) = crate::assembly::tests::new_assembly_starting(
            fixture.db.clone(),
            Some(fixture.file.clone()),
            fixture.dir.path().to_path_buf(),
        )
        .await
        .expect("the policy manager comes up");
        std::mem::forget(event_rx);
        assert!(
            matches!(start, StartPolicy::Fallback { .. }),
            "{:?}",
            Started::of(&start)
        );
        asm.actor_mgr.refresh_state().await.unwrap();
        let asm = Arc::new(asm);
        let nodes = asm.actor_mgr.list_node_addrs().await.unwrap();
        crate::visa_reconciler::restore_topology(&asm, &nodes)
            .await
            .unwrap();
        fixture.db.set_key_fault("visa:", FaultMode::Reject);
        let installing = tokio::spawn({
            let asm = asm.clone();
            async move { install_at_start(&asm, start).await }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!installing.is_finished(), "the commit is held back");
        assert_eq!(
            stored_policy(&fixture.db).await,
            fixture.stored,
            "the old policy"
        );

        fixture.db.set_key_fault("visa:", FaultMode::None);
        tokio::time::timeout(Duration::from_secs(10), installing)
            .await
            .expect("the install lands once the store accepts")
            .unwrap()
            .unwrap();
        let file_phash = crate::loaded_policy::hash_container(&fixture.file).unwrap();
        assert_eq!(
            stored_policy(&fixture.db).await,
            (file_phash, fixture.stored.1 + 2),
            "the file's policy"
        );
        assert!(
            revoked(&asm, fixture.node, fixture.visa).await,
            "the attribute visa"
        );
    }

    /// A policy file for [fallback_fixture] that declares only `idp1` (no
    /// queryable service, so no actor is unknown for its freshness) and
    /// admits only a node holding `user.team` red: the fixture's node holds
    /// none, so the policy rejects it.
    fn rejecting_fallback_file() -> Vec<u8> {
        crate::test_helpers::make_trusted_services_policy_joining(
            &[idp1_spec("https://idp1-a.example")],
            &[("svc:web", 80)],
            Some(("user.team", "blue")),
            Some(("user.team", "red")),
        )
    }

    /// The fallback is an install: a connected node the policy file
    /// rejects is torn down at start, as an admin install of the file
    /// tears it down.
    #[tokio::test]
    async fn test_a_fallback_tears_down_a_node_the_file_rejects() {
        let fixture = fallback_fixture(true).await;
        let (restarted, start) = start_again(
            fixture.db,
            fixture.dir.path(),
            Some(rejecting_fallback_file()),
        )
        .await
        .unwrap();
        assert!(matches!(start, Started::Fallback(_)), "{start:?}");
        assert!(
            restarted
                .actor_mgr
                .get_actor_by_zpr_addr(&fixture.node)
                .await
                .unwrap()
                .is_none(),
            "the node is torn down"
        );
    }

    /// The fallback is an install: it records the re-authentication
    /// obligation of the vinst it installs, the stored one + 2 (the start
    /// came up at + 1).
    #[tokio::test]
    async fn test_a_fallback_records_its_reauth_obligation() {
        let fixture = fallback_fixture(false).await;
        let (restarted, _) = start_again(fixture.db, fixture.dir.path(), Some(fixture.file))
            .await
            .unwrap();
        let vinst = fixture.stored.1 + 2;
        assert_eq!(restarted.policy_mgr.get_current().vinst(), vinst);
        assert!(
            reauth_recorded(&restarted, vinst).await,
            "the install's re-authentication obligation"
        );
    }

    /// The fallback is an install, so it refuses a kind change against the
    /// stored policy's declarations, and it refuses it before the start
    /// writes anything. The stored policy declares the queryable `attrfile`
    /// and a service that cannot be built; the policy file declares
    /// `attrfile` as OIDC, describes no link between the fixture's nodes and
    /// denies the client's visa on what the client holds, so a restore under
    /// it would drop their edge and revoke the visa. The start fails with
    /// the kind error, and the stored policy, the edge, the visa and the
    /// actors are as they were, as a plain restart then finds them.
    #[tokio::test]
    async fn test_a_fallback_changing_a_services_kind_fails_before_it_writes() {
        let fixture = fallback_fixture(false).await;
        let file = allowing(
            &[attrfile_as_oidc(), idp1_spec("https://idp1-a.example")],
            ("user.team", "green"),
        );
        let error = start_refused(fixture.db.clone(), fixture.dir.path(), Some(file)).await;
        assert!(error.contains("credential-borne"), "{error}");
        assert_eq!(stored_policy(&fixture.db).await, fixture.stored);
        let edges = crate::db::LinkRepo::new(fixture.db.clone())
            .list_edges()
            .await
            .unwrap();
        assert_eq!(edges.len(), 1, "the edge is kept: {edges:?}");

        std::fs::write(fixture.dir.path().join("brokenfile.json"), "{}").unwrap();
        let (restarted, _) = start_again(fixture.db.clone(), fixture.dir.path(), None)
            .await
            .unwrap();
        assert!(
            !revoked(&restarted, fixture.node, fixture.visa).await,
            "the visa is kept"
        );
        assert_eq!(
            stored_attr(&restarted, "fd5a:5052:4000::a", "user.color").await,
            Some("red".to_string())
        );
    }

    /// The fallback's policy record is written by an install operation:
    /// the journal holds an install of the stored vinst + 2, and the record
    /// is the file's at that vinst.
    #[tokio::test]
    async fn test_a_fallbacks_record_is_an_install() {
        let fixture = fallback_fixture(false).await;
        let (restarted, _) = start_again(
            fixture.db.clone(),
            fixture.dir.path(),
            Some(fixture.file.clone()),
        )
        .await
        .unwrap();
        let vinst = fixture.stored.1 + 2;
        let page = restarted.journal.page(10, None);
        assert!(
            page.operations
                .iter()
                .any(|entry| entry.kind == "policy-install"
                    && entry.cause.as_deref() == Some(&format!("vinst {vinst}"))),
            "an install of vinst {vinst}: {page:?}"
        );
        let phash = crate::loaded_policy::hash_container(&fixture.file).unwrap();
        assert_eq!(stored_policy(&fixture.db).await, (phash, vinst));
    }

    #[tokio::test]
    async fn test_a_start_whose_stored_policy_cannot_be_built_revokes_attribute_visas() {
        assert_fallback(false).await;
    }

    #[tokio::test]
    async fn test_a_start_whose_stored_policy_cannot_be_built_revokes_claim_visas() {
        assert_fallback(true).await;
    }

    /// Guard: a plain restart, and a start with the stored container, run
    /// no install: the vinst and the journal position are as stored, and
    /// the restored visa is judged on what is stored and kept.
    #[tokio::test]
    async fn test_a_start_on_the_stored_policy_installs_nothing() {
        for file in [None, Some(attr_policy(3600))] {
            let dir = tempfile::tempdir().unwrap();
            let db = Arc::new(FakeDb::new());
            let (asm, _attrs, node, visa) = attr_visa_fixture(db.clone(), dir.path()).await;
            let vinst = asm.policy_mgr.get_current().vinst();
            let position = asm.journal.position();
            let (restarted, start) = start_again(db, dir.path(), file).await.unwrap();
            assert_eq!(start, Started::Current);
            assert_eq!(restarted.policy_mgr.get_current().vinst(), vinst);
            assert_eq!(restarted.journal.position(), position, "no install");
            assert!(!revoked(&restarted, node, visa).await, "the visa is kept");
        }
    }

    /// Guard: a start on a fresh store with a policy file comes up on it.
    #[tokio::test]
    async fn test_a_first_start_comes_up_on_the_policy_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("attrfile.json"), "{}").unwrap();
        let file = attr_policy(3600);
        let (restarted, start) =
            start_again(Arc::new(FakeDb::new()), dir.path(), Some(file.clone()))
                .await
                .unwrap();
        assert_eq!(start, Started::Current);
        assert_eq!(restarted.policy_mgr.get_current().vinst(), 1);
        assert_eq!(
            restarted.policy_mgr.get_current_container().as_bytes(),
            file.as_slice()
        );
    }
}
