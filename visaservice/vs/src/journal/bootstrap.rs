//! The bootstrap operation: a relay's `requestBootstrapVisas` for a joining
//! peer (`docs/VS_CONTROL_JOURNAL.md`, ZODE_LINKS.md J2-J8; zl-zipline#357).
//!
//! The request is the proof that the joiner's previous join is over (J6, R9),
//! so the plan ends it and mints the new join's pair: it checks the request
//! against the narrow rule ([crate::visa_bootstrap::admit]), revokes every
//! visa between the joiner and the visa service, ends the joiner's VS-API
//! session if it still has one (a new session, the request's log position,
//! and its substrate claim brought up to date from the observation), puts its
//! other installed visas back to pending install, and builds both directions
//! of its VS-API flow with visa ids reserved before the plan. One commit
//! writes all of it. Only then is memory brought in line: the observation is
//! recorded, and the joiner's pair state, link reports and VSS worker of the
//! old session go.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use libeval::actor::Actor;
use libeval::attribute::{Attribute, key};
use libeval::eval_result::Direction;
use tracing::{debug, info};
use zpr::vsapi_types::Visa;

use super::{About, Committed, Invalidated, OpKind, Operation, Outcome, Requester};
use crate::assembly::Assembly;
use crate::db::{ActorChange, DbOp, HeldActorWrites, HeldVisaWrites, VisaMint, VisaRevocation};
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;
use crate::policy_mgr::PolicySnapshot;

use crate::visa_bootstrap::Refusal;
use crate::visa_mgr::VisaMgr;

/// How many visas a bootstrap mints: one per direction of the joiner's
/// VS-API flow.
const PAIR: u64 = 2;

/// A relay's request for the bootstrap visas of a joining peer.
#[derive(Debug, Clone)]
pub struct Bootstrap {
    /// The relay that asks.
    pub relay: IpAddr,
    /// The VS-API session the relay asks under.
    pub relay_session: Option<String>,
    /// The joiner's CN as the relay verified it on the link, off the wire.
    pub peer_cn: Vec<u8>,
    /// The joiner's substrate address as the relay's socket saw it, if it
    /// parsed.
    pub observed: Option<SocketAddr>,
    /// Where the applier leaves how the request ended for the caller: the
    /// minted pair, or why it was refused. A retried request is a new one, so
    /// only the call that queued it reads this.
    decided: Arc<Mutex<Option<Result<Minted, Refusal>>>>,
}

/// A bootstrap that applied: the joiner's address and its pair, forward
/// first, as stored (not yet actualized for either node).
#[derive(Debug)]
pub struct Minted {
    pub peer: IpAddr,
    pub visas: Vec<Visa>,
}

impl Bootstrap {
    /// `relay`'s request, under its session `relay_session`, for the peer
    /// it verified as `peer_cn` and observed at `observed`.
    pub fn new(
        relay: IpAddr,
        relay_session: Option<&str>,
        peer_cn: &[u8],
        observed: Option<SocketAddr>,
    ) -> Self {
        Bootstrap {
            relay,
            relay_session: relay_session.map(str::to_string),
            peer_cn: peer_cn.to_vec(),
            observed,
            decided: Arc::default(),
        }
    }

    /// Leave how the request ended for the caller.
    fn decide(&self, decided: Result<Minted, Refusal>) {
        *self.decided.lock().unwrap() = Some(decided);
    }
}

/// Queue `request`, asked for by its relay, and wait for its outcome: the
/// minted pair, or why it was refused. Carried out once queued, whether or
/// not the caller still waits. The caller must hold none of the locks the
/// applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn bootstrap(
    asm: &Arc<Assembly>,
    request: Bootstrap,
) -> Result<Result<Minted, Refusal>, ServiceError> {
    let decided = request.decided.clone();
    let op = Operation::new(
        OpKind::Bootstrap(request.clone()),
        Requester::Node(request.relay),
    );
    let committed = asm.journal.submit(asm, op).await?;
    let decided = decided.lock().unwrap().take();
    match (committed.outcome, decided) {
        (Outcome::Applied, Some(Ok(minted))) => Ok(Ok(minted)),
        (_, Some(Err(refusal))) => Ok(Err(refusal)),
        (outcome, _) => Err(ServiceError::Internal(format!(
            "the bootstrap ended {outcome:?} without its visas"
        ))),
    }
}

/// What a bootstrap's plan decided.
struct Plan {
    outcome: Outcome,
    /// Why it was refused, for the caller.
    refusal: Option<Refusal>,
    /// The joiner and its observed substrate address.
    peer: Option<(IpAddr, SocketAddr)>,
    /// The joiner's node actor with its new session, if it still had one.
    session: Option<(Actor, ActorChange)>,
    /// The revocation of its previous join.
    visas: Option<VisaRevocation>,
    /// Its new pair.
    mint: Option<VisaMint>,
    /// Every store key it changes.
    ops: Vec<DbOp>,
}

impl Plan {
    /// A plan that changes nothing, refused for `refusal`.
    fn refused(refusal: Refusal) -> Self {
        let outcome = match &refusal {
            Refusal::StaleSession => Outcome::Superseded("the relay's session has ended".into()),
            Refusal::NotRelay => Outcome::Rejected("the caller is not the relay".into()),
            Refusal::UnknownPeer => {
                Outcome::Rejected("the CN names no peer in the relay's topology".into())
            }
            Refusal::UndialableAddr(_) => {
                Outcome::Rejected("the observed address names no place to dial".into())
            }
            // The reason is published (`GET /admin/journal`): the error goes
            // to the log only, with the caller.
            Refusal::Failed(_) => Outcome::Rejected("the visas cannot be planned".into()),
        };
        Plan {
            outcome,
            refusal: Some(refusal),
            peer: None,
            session: None,
            visas: None,
            mint: None,
            ops: Vec::new(),
        }
    }
}

/// Carry out the bootstrap `op` asks for (`request`) on the applier: plan,
/// commit, apply, holding the actor and visa stores' writes. It waits on
/// nothing core-visa issuance holds: an
/// issuance for the session it ends overlaps its mark over the joiner, and
/// the visa request's commit check refuses the visa (`core_visas`).
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &Bootstrap,
) -> Result<Committed, StoreError> {
    // Policy installs are operations on the applier too, so this snapshot
    // stays current until the commit; the visas record the generation the
    // peering was read from.
    let psnap = asm.policy_mgr.get_current_snapshot();
    let admitted = crate::visa_bootstrap::admit(
        asm,
        &psnap,
        &request.relay,
        request.relay_session.as_deref(),
        &request.peer_cn,
        request.observed,
    );
    // The pair's ids, reserved before the plan: INCR never enters a commit.
    // A store error that passes is waited out, as the applier's reads are; a
    // lost reply leaves a harmless gap of ids.
    let reserved = match admitted {
        Ok(target) => match super::until_answered("the bootstrap's visa ids", || {
            asm.visa_mgr.reserve_visa_ids(PAIR)
        })
        .await
        {
            Ok(ids) => Ok((target, ids)),
            Err(e) => Err(Refusal::Failed(e.into())),
        },
        Err(refusal) => Err(refusal),
    };
    // The mark goes up before the plan reads the visa set, over the joiner,
    // whose visas it revokes and whose session it ends, and its links.
    let scope: std::collections::HashSet<IpAddr> =
        reserved.iter().map(|((peer, _), _)| *peer).collect();
    let links = asm.topo_mgr.link_pairs_of(&scope);
    let in_progress = asm.journal.mark.begin_removal(scope, links);
    let actor_writes = asm.actor_mgr.hold_actor_writes().await;
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;

    let position = asm.journal.position() + 1;
    let mut plan = match reserved {
        Err(refusal) => Plan::refused(refusal),
        Ok((target, ids)) => plan(
            asm,
            &psnap,
            request,
            target,
            &ids,
            position,
            &actor_writes,
            &visa_writes,
        ),
    };
    let gate = plan.peer.map_or(request.relay, |(peer, _)| peer);
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;

    let about = About {
        kind: "bootstrap",
        actors: vec![gate],
        epoch: plan.session.is_some().then_some(position),
        cause: None,
        invalidated: plan
            .visas
            .as_ref()
            .filter(|visas| visas.count() > 0)
            .map(|visas| Invalidated::Actors(vec![gate], visas.count())),
    };
    let ops = std::mem::take(&mut plan.ops);
    let committed = match asm
        .journal
        .commit(op, plan.outcome.clone(), about, ops)
        .await
    {
        Ok(committed) => committed,
        Err(e) => {
            // As for a disconnect: the store may hold part of the commit, so
            // the mark stays up and the visas it revokes are withheld until
            // the visa service restarts.
            std::mem::forget(in_progress);
            for visa_id in plan.visas.iter().flat_map(|visas| visas.visa_ids()) {
                asm.visa_mgr.quarantine(visa_id);
            }
            return Err(e);
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    let Some((peer, _)) = plan.peer.filter(|_| plan.outcome == Outcome::Applied) else {
        debug!(target: JOURNAL, "bootstrap from {} at position {}: {:?}", request.relay, committed.position, committed.outcome);
        if let Some(refusal) = plan.refusal {
            request.decide(Err(refusal));
        }
        return Ok(committed);
    };
    let minted = apply(asm, peer, plan, &actor_writes, &visa_writes);
    info!(target: JOURNAL, "relay {}: joiner {peer} rejoins (journal position {})", request.relay, committed.position);
    drop((actor_writes, visa_writes));
    request.decide(Ok(minted));
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterApply,
    )
    .await;
    Ok(committed)
}

/// Decide the bootstrap of `peer`, observed at `observed`, from memory, with
/// no I/O: the new session of its node actor if it still has one, the
/// revocation of its previous join and its new pair, built with `ids`, at log
/// position `position`. The caller holds the locks and the held writes [run]
/// takes.
#[allow(clippy::too_many_arguments)]
fn plan(
    asm: &Assembly,
    psnap: &PolicySnapshot,
    request: &Bootstrap,
    (peer, observed): (IpAddr, SocketAddr),
    ids: &[u64],
    position: u64,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) -> Plan {
    let failed = |e: StoreError| Plan::refused(Refusal::Failed(e.into()));
    let mut ops = Vec::new();
    // If the joiner still has a VS-API session, it ends: a new session makes
    // every handle of the old one fail its liveness check. In the same write
    // its substrate claim is brought up to date, so the new join's address is
    // known before its next `connect` or `open` (zl-zipline#264). The actor
    // and its adapters stay, so it can still `reconnect` (R16).
    // A record that does not decode is not an absent one: the rejoin could
    // not end its session, so it is refused.
    let stored = match asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(&peer) {
        Ok(actor) => Some(actor).filter(|actor| actor.is_node()),
        Err(StoreError::NotFound(_)) => None,
        Err(e) => return failed(e),
    };
    let session = match stored {
        Some(mut actor) => {
            actor
                .add_attribute(Attribute::builder(key::SESSION).value(position.to_string()))
                .expect("session attribute is unvalidated and cannot fail");
            crate::vsapi_worker::set_substrate_claim(
                &mut actor,
                crate::connection_control::substrate_addr_observed(asm, &peer, observed),
            );
            let change =
                match actor_writes.plan_join(&[], &actor, &asm.policy_service_names(), false) {
                    Ok(change) => change,
                    Err(e) => return failed(e),
                };
            match actor_writes.ops(&change) {
                Ok(actor_ops) => ops.extend(actor_ops),
                Err(e) => return failed(e),
            }
            Some((actor, change))
        }
        None => None,
    };
    // Its links are gone with its previous join (R9): once its link reports
    // are forgotten at apply, every link of it that is up now is down (R14),
    // and the visas crossing those go with them, as a link-down report would
    // revoke them. A peer with no session has no reports to forget.
    let down = match &session {
        Some(_) => asm.topo_mgr.links_up(&peer),
        None => Vec::new(),
    };
    let visas =
        match visa_writes.plan_rejoin(peer, asm.config.get_vs_addr(), session.is_some(), &down) {
            Ok(visas) => visas,
            Err(e) => return failed(e),
        };
    let mut pair = Vec::with_capacity(ids.len());
    for (direction, id) in [Direction::Forward, Direction::Reverse]
        .into_iter()
        .zip(ids)
    {
        match VisaMgr::bootstrap_visa(asm, psnap.policy(), &peer, &request.relay, direction, *id) {
            Ok(built) => pair.push((built.visa, built.metadata)),
            Err(e) => return Plan::refused(Refusal::Failed(e)),
        }
    }
    let mint = match visa_writes.plan_mint(pair) {
        Ok(mint) => mint,
        Err(e) => return failed(e),
    };
    ops.extend(visa_writes.ops(&visas));
    ops.extend(visa_writes.mint_ops(&mint));
    Plan {
        outcome: Outcome::Applied,
        refusal: None,
        peer: Some((peer, observed)),
        session,
        visas: Some(visas),
        mint: Some(mint),
        ops,
    }
}

/// Bring memory in line with a bootstrap of `peer` whose commit has landed,
/// and return its pair. Synchronous: nothing can come between the store and
/// memory.
fn apply(
    asm: &Assembly,
    peer: IpAddr,
    plan: Plan,
    actor_writes: &HeldActorWrites,
    visa_writes: &HeldVisaWrites<'_>,
) -> Minted {
    let (_, observed) = plan.peer.expect("an applied bootstrap has its joiner");
    if let Some((_, change)) = plan.session {
        // The old session ends in memory before its registration is
        // forgotten, so a late ping of that session resumes nothing
        // (`journal::ResumeVss`). Its LAN candidate and pair
        // keys go before the new observation is recorded: a topology built
        // meanwhile (builds take no guard) must never pair the old site's
        // candidate with the new address (ZBOLT v1.1).
        actor_writes.apply(change);
        crate::vsapi_worker::session_end_pair_change(asm, &peer);
        // Its link reports go, so its links are down until it reports again;
        // the plan revoked the visas crossing those that were up.
        asm.topo_mgr
            .forget_link_states(&peer, &|| asm.policy_mgr.get_current_snapshot());
    }
    asm.observed_substrate.insert(peer, observed);
    if let Some(visas) = plan.visas {
        visa_writes.apply(visas);
    }
    let mint = plan.mint.expect("an applied bootstrap has its pair");
    let visas = mint.visas().cloned().collect();
    visa_writes.apply_mint(mint);
    // Any VSS registration and worker the joiner has belong to its previous
    // join.
    asm.node_topologies.forget(&peer);
    Minted { peer, visas }
}

#[cfg(test)]
mod tests {
    //! The bootstrap on the applier: whole or absent across a crash at each
    //! step, a lost reply and a cancelled caller; a retry with the same
    //! identity lands once; the mark covers the joiner; the session it ends
    //! gets no core visa.
    use super::*;
    use crate::assembly::tests::new_assembly_on_db;
    use crate::connection_control::actor_session;
    use crate::db::FaultMode;
    use crate::test_harness::{Harness, Net, NodeConn, local};
    use crate::visa_bootstrap::BOOTSTRAP_VISA_ZPL;
    use crate::visareq_worker::race_gate;
    use std::rc::Rc;
    use std::time::Duration;
    use zpr::vsapi_types::LinkState;

    /// A relay and a Zode linked to it, both joined, with addresses under
    /// `fd5a:5052:b5::/48`, which no other test uses (race gates are keyed by
    /// address); `n` tells the tests apart.
    async fn joined(n: u8) -> (Harness, Vec<NodeConn>) {
        let net = Net::new()
            .node("relay", &format!("fd5a:5052:b5:{n}::1"))
            .node("zode", &format!("fd5a:5052:b5:{n}::7"))
            .link("relay", "zode")
            .transit("relay");
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "zode"]).await;
        (h, nodes)
    }

    /// The relay's request for the Zode's bootstrap visas, under its current
    /// session.
    fn request(asm: &Assembly, relay: IpAddr) -> Bootstrap {
        let session = asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&relay)
            .ok()
            .and_then(|actor| actor_session(&actor).map(str::to_string));
        let observed = "192.0.2.7:5000".parse().unwrap();
        Bootstrap::new(relay, session.as_deref(), b"zode", Some(observed))
    }

    /// The bootstrap visas `asm` holds for `zode`, in id order.
    async fn bootstrap_visas(asm: &Assembly, zode: IpAddr) -> Vec<u64> {
        let mut out = Vec::new();
        for id in asm.visa_mgr.get_visa_ids_for_actors(&[zode]).await.unwrap() {
            let Some(vwm) = asm.visa_mgr.get_visa_with_metadata_by_id(id).await.unwrap() else {
                continue;
            };
            if vwm.metadata.zpl == BOOTSTRAP_VISA_ZPL {
                out.push(id);
            }
        }
        out.sort_unstable();
        out
    }

    /// The Zode's stored session.
    async fn session_of(asm: &Assembly, zode: IpAddr) -> Option<String> {
        let actor = asm.actor_mgr.get_actor_by_zpr_addr(&zode).await.unwrap()?;
        actor_session(&actor).map(str::to_string)
    }

    /// A bootstrap mints its pair in its commit, and ends the Zode's session
    /// with a new one, the bootstrap's log position.
    #[tokio::test]
    async fn test_a_bootstrap_mints_its_pair_and_ends_the_session() {
        local(async {
            let (h, nodes) = joined(1).await;
            let (relay, zode) = (nodes[0].addr, nodes[1].addr);
            let minted = bootstrap(&h.asm, request(&h.asm, relay))
                .await
                .unwrap()
                .unwrap();
            let ids: Vec<u64> = minted.visas.iter().map(|visa| visa.issuer_id).collect();
            assert_eq!(bootstrap_visas(&h.asm, zode).await, ids);
            let position = h.asm.journal.position();
            assert_eq!(session_of(&h.asm, zode).await, Some(position.to_string()));
            let (restarted, _rx) = new_assembly_on_db(h.db.clone()).await;
            assert_eq!(bootstrap_visas(&restarted, zode).await, ids, "in the store");
        })
        .await;
    }

    /// A crash after the plan leaves no bootstrap visa and the old session;
    /// a crash after the commit, or after the apply, leaves the whole
    /// bootstrap: its pair and its new session.
    #[tokio::test]
    async fn test_a_crash_leaves_the_bootstrap_whole_or_absent() {
        local(async {
            for (n, point, whole) in [
                (2, race_gate::Point::AfterPlan, false),
                (3, race_gate::Point::AfterCommit, true),
                (4, race_gate::Point::AfterApply, true),
            ] {
                let (h, nodes) = joined(n).await;
                let (relay, zode) = (nodes[0].addr, nodes[1].addr);
                let before = session_of(&h.asm, zode).await;
                let (parked, resume) = race_gate::arm(zode, point);
                let parked_bootstrap = tokio::task::spawn_local({
                    let asm = h.asm.clone();
                    let request = request(&asm, relay);
                    async move { bootstrap(&asm, request).await }
                });
                tokio::time::timeout(Duration::from_secs(5), parked.notified())
                    .await
                    .expect("the bootstrap must reach the gate");
                race_gate::disarm(&zode);
                let (restarted, _rx) = new_assembly_on_db(h.db.clone()).await;
                let visas = bootstrap_visas(&restarted, zode).await;
                let session = session_of(&restarted, zode).await;
                if whole {
                    assert_eq!(visas.len(), 2, "{point:?}");
                    assert_ne!(session, before, "{point:?}");
                } else {
                    assert!(visas.is_empty(), "{point:?}");
                    assert_eq!(session, before, "{point:?}");
                }
                // Let the crashed service's parked applier finish, so its task
                // ends with this round.
                resume.notify_one();
                let _ = parked_bootstrap.await;
            }
        })
        .await;
    }

    /// A bootstrap whose commit reply is lost lands once: its caller gets the
    /// pair the store holds.
    #[tokio::test]
    async fn test_a_bootstrap_with_a_lost_reply_lands_once() {
        local(async {
            let (h, nodes) = joined(5).await;
            let (relay, zode) = (nodes[0].addr, nodes[1].addr);
            let position = h.asm.journal.position();
            h.db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
            let minted = bootstrap(&h.asm, request(&h.asm, relay))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(h.asm.journal.position(), position + 1, "one commit");
            let ids: Vec<u64> = minted.visas.iter().map(|visa| visa.issuer_id).collect();
            let (restarted, _rx) = new_assembly_on_db(h.db.clone()).await;
            assert_eq!(bootstrap_visas(&restarted, zode).await, ids);
        })
        .await;
    }

    /// A bootstrap whose id reservation loses its reply waits it out, as
    /// the applier's other store reads do, and lands: a store error that
    /// passes does not refuse it. The lost ids are a harmless gap.
    #[tokio::test]
    async fn test_a_bootstrap_waits_out_a_lost_reservation_reply() {
        local(async {
            let (h, nodes) = joined(20).await;
            let (relay, zode) = (nodes[0].addr, nodes[1].addr);
            h.db.set_key_fault("visa:next_visa_id", FaultMode::ApplyThenErrorOnce);
            let minted = bootstrap(&h.asm, request(&h.asm, relay)).await.unwrap();
            let ids: Vec<u64> = minted
                .expect("the bootstrap lands")
                .visas
                .iter()
                .map(|visa| visa.issuer_id)
                .collect();
            assert_eq!(bootstrap_visas(&h.asm, zode).await, ids);
        })
        .await;
    }

    /// A caller that goes away once its bootstrap is queued does not stop
    /// it: the bootstrap lands whole.
    #[tokio::test]
    async fn test_a_cancelled_caller_leaves_the_bootstrap_whole() {
        local(async {
            let (h, nodes) = joined(6).await;
            let (relay, zode) = (nodes[0].addr, nodes[1].addr);
            let (parked, resume) = race_gate::arm(zode, race_gate::Point::AfterPlan);
            let caller = tokio::task::spawn_local({
                let asm = h.asm.clone();
                let request = request(&asm, relay);
                async move { bootstrap(&asm, request).await }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the bootstrap must reach its plan");
            race_gate::disarm(&zode);
            caller.abort();
            resume.notify_one();
            crate::test_harness::eventually("the bootstrap lands", || async {
                (bootstrap_visas(&h.asm, zode).await.len() == 2).then_some(())
            })
            .await;
        })
        .await;
    }

    /// A bootstrap retried with the same identity lands once, and the retry
    /// gets the first outcome.
    #[tokio::test]
    async fn test_a_bootstrap_retried_with_the_same_identity_lands_once() {
        local(async {
            let (h, nodes) = joined(7).await;
            let (relay, zode) = (nodes[0].addr, nodes[1].addr);
            let op = Operation::new(
                OpKind::Bootstrap(request(&h.asm, relay)),
                Requester::Node(relay),
            );
            let first = h.asm.journal.submit(&h.asm, op.clone()).await.unwrap();
            let again = h.asm.journal.submit(&h.asm, op).await.unwrap();
            assert_eq!(first.outcome, Outcome::Applied);
            assert_eq!(again, first, "the retry gets the first outcome");
            assert_eq!(bootstrap_visas(&h.asm, zode).await.len(), 2, "one pair");
        })
        .await;
    }

    /// While a bootstrap waits between its plan and its commit, the mark
    /// covers the joiner: a visa of the joiner requested meanwhile overlaps
    /// it, and is refused at its commit (#248); one of another actor does
    /// not.
    #[tokio::test]
    async fn test_a_bootstrap_parked_after_its_plan_sets_the_mark_for_the_joiner() {
        local(async {
            let (h, nodes) = joined(8).await;
            let (relay, zode) = (nodes[0].addr, nodes[1].addr);
            let reading = h.asm.journal.mark.read();
            let start = reading.start();
            let (parked, resume) = race_gate::arm(zode, race_gate::Point::AfterPlan);
            let bootstrapping = tokio::task::spawn_local({
                let asm = h.asm.clone();
                let request = request(&asm, relay);
                async move { bootstrap(&asm, request).await }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the bootstrap must reach its plan");
            race_gate::disarm(&zode);
            assert!(h.asm.journal.mark.overlapped_endpoints(start, &[zode]));
            assert!(!h.asm.journal.mark.overlapped_endpoints(start, &[relay]));
            let stored = crate::test_helpers::store_across(&h.asm, zode, reading);
            resume.notify_one();
            assert!(bootstrapping.await.unwrap().unwrap().is_ok());
            crate::test_helpers::assert_refused_by_the_mark(stored.await.unwrap());
        })
        .await;
    }

    /// The session a bootstrap ends gets no core visa: its VS-API pair and a
    /// VSS visa asked for under it are refused at the session check
    /// (`core_visas::require_current_session`), and mint nothing.
    #[tokio::test]
    async fn test_the_session_a_bootstrap_ends_gets_no_core_visa() {
        local(async {
            let (h, nodes) = joined(9).await;
            let (relay, zode) = (nodes[0].addr, nodes[1].addr);
            let old = session_of(&h.asm, zode).await;
            bootstrap(&h.asm, request(&h.asm, relay))
                .await
                .unwrap()
                .unwrap();
            let mut before = h
                .asm
                .visa_mgr
                .get_visa_ids_for_actors(&[zode])
                .await
                .unwrap();
            before.sort_unstable();
            assert!(
                crate::core_visas::issue_vsapi_visas(&h.asm, &zode, old.as_deref())
                    .await
                    .is_err()
            );
            assert!(
                crate::core_visas::issue_vss_visa(&h.asm, &zode, 8183, old.as_deref())
                    .await
                    .is_err()
            );
            let mut after = h
                .asm
                .visa_mgr
                .get_visa_ids_for_actors(&[zode])
                .await
                .unwrap();
            after.sort_unstable();
            assert_eq!(after, before, "nothing minted");
        })
        .await;
    }

    /// A relay and a Zode joined as in [joined], with the net they were
    /// built from, shared with the tasks a test spawns.
    async fn joined_shared(n: u8) -> (Rc<Harness>, Rc<Net>, Vec<Rc<NodeConn>>) {
        let net = Net::new()
            .node("relay", &format!("fd5a:5052:b5:{n}::1"))
            .node("zode", &format!("fd5a:5052:b5:{n}::7"))
            .link("relay", "zode")
            .transit("relay");
        let h = Harness::start(&net).await;
        let nodes = h.join_all(&net, &["relay", "zode"]).await;
        (
            Rc::new(h),
            Rc::new(net),
            nodes.into_iter().map(Rc::new).collect(),
        )
    }

    /// Run `issue`, a core-visa issuance or renewal of `zode`, parked after
    /// its session check, while `end` ends the session it read; return the
    /// visas it minted that `zode` may still be granted. The session end
    /// lands while the issuance waits, as a handler's mint can wait on the
    /// visa path, and never waits on the issuance; then the issuance goes on.
    /// What `end` returns (a new connection, say) is kept until then.
    async fn minted_across<I, E, T>(asm: &Arc<Assembly>, zode: IpAddr, issue: I, end: E) -> Vec<u64>
    where
        I: std::future::Future<Output = Result<Vec<u64>, ServiceError>> + 'static,
        E: std::future::Future<Output = T> + 'static,
        T: 'static,
    {
        let (parked, resume) = race_gate::arm(zode, race_gate::Point::BeforeCoreMint);
        let issuing = tokio::task::spawn_local(issue);
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the issuance must pass its session check");
        race_gate::disarm(&zode);
        let _kept = tokio::time::timeout(Duration::from_secs(10), end)
            .await
            .expect("the session end must not wait on the issuance");
        resume.notify_one();
        let minted = issuing.await.unwrap().unwrap_or_default();
        minted
            .into_iter()
            .filter(|id| asm.visa_mgr.still_grantable(*id, &zode))
            .collect()
    }

    /// The Zode's rejoin: the relay's bootstrap request ends its session,
    /// then it authenticates again and both ends report their link up, so it
    /// is routable once more. Returns the Zode's new connection.
    fn rejoin(
        h: &Rc<Harness>,
        net: &Rc<Net>,
        relay: &Rc<NodeConn>,
    ) -> impl std::future::Future<Output = NodeConn> + 'static {
        let (h, net, relay) = (h.clone(), net.clone(), relay.clone());
        async move {
            bootstrap(&h.asm, request(&h.asm, relay.addr))
                .await
                .unwrap()
                .unwrap();
            let zode = h.authenticate(net.n("zode"), false).await.unwrap();
            zode.report_links(&[("relay", LinkState::Up)])
                .await
                .unwrap();
            relay
                .report_links(&[("zode", LinkState::Up)])
                .await
                .unwrap();
            zode
        }
    }

    /// Core-visa issuance outside the applier (J6): a rejoin that ends the
    /// Zode's session between an `open` or `authenticate` handler's session
    /// check and its mint of the VS-API pair leaves no core visa of the
    /// ended session.
    #[tokio::test]
    async fn test_a_rejoin_between_the_session_check_and_the_vsapi_mint_leaves_no_core_visa() {
        local(async {
            let (h, net, nodes) = joined_shared(12).await;
            let zode = nodes[1].addr;
            let old = session_of(&h.asm, zode).await;
            let issue = {
                let asm = h.asm.clone();
                async move {
                    crate::core_visas::issue_vsapi_visas(&asm, &zode, old.as_deref())
                        .await
                        .map(Vec::from)
                }
            };
            let live = minted_across(&h.asm, zode, issue, rejoin(&h, &net, &nodes[0])).await;
            assert!(
                live.is_empty(),
                "the ended session kept core visas {live:?}"
            );
        })
        .await;
    }

    /// As above, for the VSS visa a `registerVss` handler mints.
    #[tokio::test]
    async fn test_a_rejoin_between_the_session_check_and_the_vss_mint_leaves_no_core_visa() {
        local(async {
            let (h, net, nodes) = joined_shared(13).await;
            let zode = nodes[1].addr;
            let old = session_of(&h.asm, zode).await;
            let issue = {
                let asm = h.asm.clone();
                async move {
                    crate::core_visas::issue_vss_visa(&asm, &zode, 8183, old.as_deref())
                        .await
                        .map(|id| vec![id])
                }
            };
            let live = minted_across(&h.asm, zode, issue, rejoin(&h, &net, &nodes[0])).await;
            assert!(
                live.is_empty(),
                "the ended session kept core visas {live:?}"
            );
        })
        .await;
    }

    /// As above, for the renewal the VSS worker's heartbeat runs: a rejoin
    /// between its read of what is due and its mint.
    #[tokio::test]
    async fn test_a_rejoin_between_the_renewal_read_and_its_mint_leaves_no_core_visa() {
        local(async {
            let (h, net, nodes) = joined_shared(14).await;
            let zode = nodes[1].addr;
            let at = std::time::SystemTime::now() + Duration::from_secs(365 * 24 * 3600);
            let issue = {
                let asm = h.asm.clone();
                async move { crate::core_visas::renew_core_visas(&asm, &zode, 8183, at).await }
            };
            let live = minted_across(&h.asm, zode, issue, rejoin(&h, &net, &nodes[0])).await;
            assert!(
                live.is_empty(),
                "the ended session kept core visas {live:?}"
            );
        })
        .await;
    }

    /// As above, with a disconnect as the session end.
    #[tokio::test]
    async fn test_a_disconnect_between_the_session_check_and_the_vsapi_mint_leaves_no_core_visa() {
        local(async {
            let (h, _net, nodes) = joined_shared(15).await;
            let zode = nodes[1].addr;
            let old = session_of(&h.asm, zode).await;
            let issue = {
                let asm = h.asm.clone();
                async move {
                    crate::core_visas::issue_vsapi_visas(&asm, &zode, old.as_deref())
                        .await
                        .map(Vec::from)
                }
            };
            let depart = {
                let asm = h.asm.clone();
                async move {
                    crate::journal::disconnect(
                        &asm,
                        zode,
                        zpr::vsapi::v1::DisconnectReason::Admin,
                        Requester::Service("test"),
                    )
                    .await
                    .unwrap();
                }
            };
            let live = minted_across(&h.asm, zode, issue, depart).await;
            assert!(
                live.is_empty(),
                "the ended session kept core visas {live:?}"
            );
        })
        .await;
    }

    /// As above, with a reconnect as the session end: an `open` between the
    /// session check and the VS-API mint starts a new session, and the
    /// handler of the old one mints nothing that stays live.
    #[tokio::test]
    async fn test_an_open_between_the_session_check_and_the_vsapi_mint_leaves_no_core_visa() {
        local(async {
            let (h, net, nodes) = joined_shared(16).await;
            let zode = nodes[1].addr;
            let old = session_of(&h.asm, zode).await;
            let issue = {
                let asm = h.asm.clone();
                async move {
                    crate::core_visas::issue_vsapi_visas(&asm, &zode, old.as_deref())
                        .await
                        .map(Vec::from)
                }
            };
            let reopen = {
                let (h, net) = (h.clone(), net.clone());
                async move { h.open(net.n("zode")).await.unwrap() }
            };
            let live = minted_across(&h.asm, zode, issue, reopen).await;
            assert!(
                live.is_empty(),
                "the ended session kept core visas {live:?}"
            );
        })
        .await;
    }

    /// The visas `asm` holds for `node` that it may still be granted, other
    /// than its bootstrap visas.
    async fn live_core_visas(asm: &Assembly, node: IpAddr) -> Vec<u64> {
        let mut out = Vec::new();
        for id in asm.visa_mgr.get_visa_ids_for_actors(&[node]).await.unwrap() {
            let Some(vwm) = asm.visa_mgr.get_visa_with_metadata_by_id(id).await.unwrap() else {
                continue;
            };
            if vwm.metadata.zpl != BOOTSTRAP_VISA_ZPL && asm.visa_mgr.still_grantable(id, &node) {
                out.push(id);
            }
        }
        out.sort_unstable();
        out
    }

    /// An abandoned caller: an issuance passes its session check and queues
    /// its mint, and its caller goes away (a capnp call cancelled, or a
    /// response timeout) while the visa request is still queued for a
    /// worker. A rejoin then ends the session and completes. The request,
    /// decided after that, leaves no live core visa of the ended session.
    #[tokio::test]
    async fn test_an_abandoned_issuance_leaves_no_core_visa_after_a_rejoin() {
        local(async {
            let (h, net, nodes) = joined_shared(17).await;
            let zode = nodes[1].addr;
            let old = session_of(&h.asm, zode).await;

            // The forward mint is requested by the Zode itself (its ingress):
            // park its request before the worker reads anything.
            let (parked, resume) = race_gate::arm(zode, race_gate::Point::BeforeRequest);
            let issuing = tokio::task::spawn_local({
                let asm = h.asm.clone();
                async move { crate::core_visas::issue_vsapi_visas(&asm, &zode, old.as_deref()).await }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the issuance must queue its mint");
            race_gate::disarm(&zode);
            issuing.abort();
            assert!(issuing.await.unwrap_err().is_cancelled());

            tokio::time::timeout(Duration::from_secs(10), rejoin(&h, &net, &nodes[0]))
                .await
                .expect("the rejoin must complete while the abandoned request waits");
            // The new session's pair is issued by its own retry once the link
            // is up again; wait for it, so what is live before the abandoned
            // request goes on is the new session's.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let before = loop {
                let live = live_core_visas(&h.asm, zode).await;
                if live.len() >= 2 {
                    break live;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the new session's pair is issued"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            };

            let (decided, finish) = race_gate::arm(zode, race_gate::Point::AfterDecision);
            resume.notify_one();
            tokio::time::timeout(Duration::from_secs(5), decided.notified())
                .await
                .expect("the abandoned request must be decided");
            race_gate::disarm(&zode);
            let after = live_core_visas(&h.asm, zode).await;
            finish.notify_one();
            assert_eq!(
                after, before,
                "the abandoned request of the ended session left a live core visa"
            );
        })
        .await;
    }

    /// A bootstrap queued while a handler's core-visa mint is parked in the
    /// visa path is applied without waiting for it: the applier never waits
    /// on a handler that is waiting on the store.
    #[tokio::test]
    async fn test_a_bootstrap_does_not_wait_for_a_parked_core_visa_mint() {
        local(async {
            let (h, _net, nodes) = joined_shared(18).await;
            let (relay, zode) = (nodes[0].addr, nodes[1].addr);
            let old = session_of(&h.asm, zode).await;
            let (parked, resume) = race_gate::arm(zode, race_gate::Point::BeforeRequest);
            let issuing = tokio::task::spawn_local({
                let asm = h.asm.clone();
                async move { crate::core_visas::issue_vsapi_visas(&asm, &zode, old.as_deref()).await }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the issuance must queue its mint");
            race_gate::disarm(&zode);
            // Well within the mint's own response timeout, after which a caller
            // holding a lock across the mint would let it go anyway.
            let applied = tokio::time::timeout(
                crate::config::DEFAULT_VISA_REQ_TIMEOUT / 2,
                bootstrap(&h.asm, request(&h.asm, relay)),
            )
            .await;
            resume.notify_one();
            let _ = issuing.await;
            assert!(
                applied.expect("the bootstrap must not wait for the mint").is_ok(),
                "the bootstrap is applied"
            );
        })
        .await;
    }

    /// Local review (Codex P1): a newer bootstrap that lands after this one
    /// applied, but before its caller handed the pair over, withdraws the
    /// pair; the older caller then hands nothing over and is refused.
    #[tokio::test]
    async fn test_a_pair_withdrawn_before_the_reply_is_not_handed_over() {
        local(async {
            let (h, nodes) = joined(11).await;
            let (relay, zode) = (nodes[0].addr, nodes[1].addr);
            let session = actor_session(
                &h.asm
                    .actor_mgr
                    .actor_reader()
                    .get_actor_by_zpr_addr(&relay)
                    .unwrap(),
            )
            .map(str::to_string);
            let observed = "192.0.2.7:5000".parse().unwrap();
            let (parked, resume) = race_gate::arm(zode, race_gate::Point::BeforeGrant);
            let older = tokio::task::spawn_local({
                let asm = h.asm.clone();
                let session = session.clone();
                async move {
                    crate::visa_bootstrap::request_bootstrap_visas(
                        &asm,
                        &relay,
                        session.as_deref(),
                        b"zode",
                        Some(observed),
                    )
                    .await
                }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the older request must reach its reply");
            race_gate::disarm(&zode);
            bootstrap(&h.asm, request(&h.asm, relay))
                .await
                .unwrap()
                .unwrap();
            resume.notify_one();
            let older = older.await.unwrap();
            assert!(
                matches!(older, Err(Refusal::Failed(_))),
                "the withdrawn pair is not handed over: {older:?}"
            );
        })
        .await;
    }

    /// A request the plan refuses changes nothing: no visa, no new session.
    #[tokio::test]
    async fn test_a_refused_bootstrap_changes_nothing() {
        local(async {
            let (h, nodes) = joined(10).await;
            let (relay, zode) = (nodes[0].addr, nodes[1].addr);
            let before = session_of(&h.asm, zode).await;
            let mut stale = request(&h.asm, relay);
            stale.relay_session = Some("0".into());
            let refused = bootstrap(&h.asm, stale).await.unwrap();
            assert!(matches!(refused, Err(Refusal::StaleSession)), "{refused:?}");
            assert!(bootstrap_visas(&h.asm, zode).await.is_empty());
            assert_eq!(session_of(&h.asm, zode).await, before);
        })
        .await;
    }
}
