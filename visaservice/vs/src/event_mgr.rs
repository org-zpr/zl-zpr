//! Event Manager handles high-level events that have repurcussions around the
//! visa service system such as actor joins/leaves. Operations in here
//! are not able to report back success/failure to the "caller".

use futures::future::join_all;

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use zpr::vsapi::v1::DisconnectReason;

use crate::actor_attributes::refresh_actors;
use crate::assembly::Assembly;
use crate::db::Obligation;
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::EVENT;
use crate::policy_mgr::PolicySnapshot;
use crate::visa_reconciler::revalidate_visas;

#[derive(Debug)]
pub enum VsEvent {
    /// Use _after_ actor has been authenticated and the datastore updated.
    ActorJoins(IpAddr),

    /// Use when we get a signal from remote that actor is disconnected/disconnecting.
    /// EventManager takes care of state updates.
    ActorLeaves(IpAddr, DisconnectReason),

    /// Revocation obligations may be pending (zl-zipline#289): run one reconciler pass,
    /// [reconcile_obligations]. Queued after every write that records an obligation, by
    /// the auth-expiry sweeper's loop and at startup. It carries nothing: the pass reads
    /// the obligations from the state DB, so a lost or duplicate kick is harmless.
    Reconcile,
}

#[derive(Clone)]
pub struct EventMgr {
    event_queue: mpsc::Sender<VsEvent>,
}

impl EventMgr {
    pub fn new(event_queue: mpsc::Sender<VsEvent>) -> Self {
        EventMgr { event_queue }
    }

    /// Non-blocking enqueue; false when the queue is full. Test-only: lets a
    /// test fill the bounded queue.
    #[cfg(test)]
    pub fn try_record_event_for_tests(&self, event: VsEvent) -> bool {
        self.event_queue.try_send(event).is_ok()
    }

    /// Ask the event worker for a reconciler pass ([VsEvent::Reconcile]) without
    /// waiting: safe under any lock and from the event worker itself. A full queue
    /// drops the kick, which is harmless -- the obligations stay in the state DB and
    /// the auth-expiry sweeper's loop kicks again.
    pub fn kick_reconcile(&self) {
        if self.event_queue.try_send(VsEvent::Reconcile).is_err() {
            debug!(target: EVENT, "event queue full; the next sweeper tick re-kicks the reconciler");
        }
    }

    pub async fn record_event(&self, event: VsEvent) -> Result<(), ServiceError> {
        if let Err(e) = self.event_queue.send(event).await {
            error!(target: EVENT, "failed to send to event-queue: {}", e);
            Err(ServiceError::QueueFull("event-queue".into()))
        } else {
            Ok(())
        }
    }
}

pub async fn launch(asm: Arc<Assembly>, mut event_rx: mpsc::Receiver<VsEvent>) {
    debug!(target: EVENT, "event manager worker started");
    while let Some(event) = event_rx.recv().await {
        match event {
            VsEvent::ActorJoins(actor) => {
                if let Err(e) = handle_actor_joins(&asm, actor).await {
                    error!(target: EVENT, "failed to handle actor join event: {}", e);
                }
            }
            VsEvent::ActorLeaves(actor, reason) => {
                if let Err(e) = handle_actor_leaves(&asm, actor, reason).await {
                    error!(target: EVENT, "failed to handle actor leave event: {}", e);
                }
            }
            VsEvent::Reconcile => reconcile_obligations(&asm).await,
        }
    }
    info!(target: EVENT, "event manager shutting down");
}

/// Record the attribute obligation every start owes, then queue the start's
/// first reconciler pass.
///
/// Freshness state is held in memory only, so a start trusts none of it: the
/// per-actor trusted-service revisions, the invalidation generations and the
/// flush counts of the previous run are gone, and the stores reload fresh. A
/// visa the previous run kept on data it would have rechecked (a flush whose
/// follow-up was still in memory when it stopped) has nothing pending to say
/// so. The obligation names no actor, so the pass refreshes every actor
/// behind a live visa and judges every live visa. It also satisfies whatever
/// the previous run left pending. The rule renews itself: a start that stops
/// before its pass completes leaves the obligation for the next one.
///
/// ## Errors
/// The obligation cannot be recorded. The start must then fail: without it,
/// such a visa stays live with nothing pending.
pub(crate) async fn begin_startup_pass(asm: &Assembly) -> Result<(), StoreError> {
    drop(
        asm.revocations
            .begin(Obligation::attributes(Vec::new()))
            .await?,
    );
    asm.event_mgr.kick_reconcile();
    Ok(())
}

/// One reconciler pass (zl-zipline#289; see [crate::revocation] for the invariant).
///
/// Starts a pass on the ledger (waiting out every writer holding an obligation
/// guard, so every listed obligation's write has landed), then satisfies the
/// listed obligations with one sweep under the current state, and deletes them only
/// if every step completed. Anything short of that leaves the work pending; the
/// auth-expiry sweeper's loop kicks the next pass. Runs on the event worker only,
/// so passes never overlap. The pass ends when `pending` drops, on every path out
/// (a panic included): only then does the generation turn even again
/// ([crate::revocation::Pass]), so a visa request overlapping any part of the pass
/// is refused at commit.
pub(crate) async fn reconcile_obligations(asm: &Arc<Assembly>) {
    let pending = match asm.revocations.start_pass().await {
        Ok(pending) => pending,
        Err(e) => {
            error!(target: EVENT, "failed to list revocation obligations: {e}");
            return;
        }
    };
    if pending.is_empty() {
        return;
    }
    let seqs: Vec<u64> = pending.iter().map(|(seq, _)| *seq).collect();
    if !satisfy_obligations(asm, &pending).await {
        warn!(target: EVENT, "{} revocation obligation(s) left pending; the next sweeper tick retries", pending.len());
        return;
    }
    if let Err(e) = asm.revocations.complete(&seqs).await {
        // Harmless: the next pass repeats the work and deletes them then.
        error!(target: EVENT, "failed to delete revocation obligations: {e}");
    }
}

/// The work of one pass over `pending`, in order; true if all of it completed:
/// 1. the attribute refresh of the actors behind live visas, then the sweep of every
///    live visa ([revalidate_visas]) -- an actor without a live visa is re-checked
///    lazily, by the revision check on its next visa request; every refresh must be
///    persisted and the sweep must record every verdict under a policy generation
///    that did not move meanwhile (a sweep under a superseded generation applies no
///    revocations; the install that superseded it judged every visa itself);
/// 2. every visa of an actor an obligation names that no longer exists is revoked:
///    the sweep skips visas whose actor it cannot resolve, and an actor is gone when
///    it disconnected or an undo removed it.
async fn satisfy_obligations(asm: &Arc<Assembly>, pending: &[(u64, Obligation)]) -> bool {
    // One snapshot for the refresh and the sweep. The refresh writes the actors'
    // attributes back before the sweep re-reads them.
    let psnap = asm.policy_mgr.get_current_snapshot();
    let (refreshed, unresolved, failed) =
        refresh_actors(asm, live_visa_actor_addrs(asm).await).await;
    info!(
        target: EVENT,
        "reconcile: actors refreshed={refreshed} unresolved={unresolved} failed={}",
        failed.len()
    );
    // ponytail: a full sweep of every live visa per pass; sweep only the visas
    // touching the obligations' actors if sweeps get costly.
    let failures = revalidate_visas(asm, &psnap).await;
    // A refresh that failed left that actor's old claims in the store, and the sweep
    // judged it on them: keep the work pending until the refresh lands.
    if failures > 0
        || !failed.is_empty()
        || asm.policy_mgr.get_current_snapshot().vinst() != psnap.vinst()
    {
        return false;
    }
    revoke_visas_of_vanished_actors(asm, pending).await
}

/// Step 2 of [satisfy_obligations]: revoke every visa of each actor named in
/// `pending` that no longer exists. False if an actor lookup or the visa listing
/// failed.
async fn revoke_visas_of_vanished_actors(
    asm: &Arc<Assembly>,
    pending: &[(u64, Obligation)],
) -> bool {
    let mut vanished = Vec::new();
    for addr in pending.iter().flat_map(|(_, ob)| ob.actors.iter()) {
        match asm.actor_mgr.get_actor_by_zpr_addr(addr).await {
            Ok(Some(_)) => {}
            Ok(None) => vanished.push(*addr),
            Err(e) => {
                warn!(target: EVENT, "reconcile: failed to look up actor {addr}: {e}");
                return false;
            }
        }
    }
    vanished.sort();
    vanished.dedup();
    if vanished.is_empty() {
        return true;
    }
    info!(target: EVENT, "reconcile: revoking the visas of vanished actors {vanished:?}");
    // A visa whose revoke cannot be recorded is quarantined in memory for retry
    // ([crate::visa_mgr::VisaMgr::revoke_visa_ids]), which a restart loses, and the
    // sweep skips it (its actor is gone): keep the obligation until it is persisted.
    match asm
        .visa_mgr
        .remove_visas_for_vanished_actors(&vanished)
        .await
    {
        Ok(0) => true,
        Ok(quarantined) => {
            warn!(target: EVENT, "reconcile: {quarantined} revoke(s) of vanished actors' visas not persisted; kept pending");
            false
        }
        Err(e) => {
            warn!(target: EVENT, "reconcile: failed to revoke the visas of vanished actors: {e}");
            false
        }
    }
}

/// TODO: Does not do anything yet.
async fn handle_actor_joins(_asm: &Arc<Assembly>, actor_addr: IpAddr) -> Result<(), ServiceError> {
    info!(target: EVENT, "actor joined: {}", actor_addr);
    Ok(())
}

/// TODO: Does not do anything yet.
async fn handle_actor_leaves(
    _asm: &Arc<Assembly>,
    actor_addr: IpAddr,
    _reason: DisconnectReason,
) -> Result<(), ServiceError> {
    info!(target: EVENT, "actor left: {}", actor_addr);
    Ok(())
}

/// Send `setTopology` from `psnap` to every node in `nodes` that has a VSS worker, in
/// parallel. A node without one is skipped (it gets topology when its worker starts).
/// Failures are logged. Never call this under a [crate::topology_mgr::TopoOps]: it
/// waits on node RPCs.
pub(crate) async fn send_topology_to(asm: &Assembly, psnap: &PolicySnapshot, nodes: &[IpAddr]) {
    let futs = nodes.iter().filter_map(|naddr| {
        asm.vss_mgr.get_handle(naddr).map(|vss_handle| async move {
            if let Err(e) = vss_handle.set_topology(psnap.clone()).await {
                error!(target: EVENT, "failed to set topology for node {}: {}", naddr, e);
            }
        })
    });
    join_all(futs).await;
}

/// The distinct actor addresses referenced by a live visa (both ends of every visa's
/// five-tuple). The reconcile set for a sweep that only re-checks visas.
async fn live_visa_actor_addrs(asm: &Arc<Assembly>) -> HashSet<IpAddr> {
    let mut zpr_addrs: HashSet<IpAddr> = HashSet::new();
    for (_, md) in asm.visa_mgr.list_visa_metadata().await {
        zpr_addrs.insert(md.five_tuple.source_addr);
        zpr_addrs.insert(md.five_tuple.dest_addr);
    }
    zpr_addrs
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use crate::assembly::tests::new_assembly_for_tests;
    use crate::config;
    use crate::test_helpers::{
        TS_KEY, TS_SOURCE, build_sweep_asm, create_routed_sweep_visa, create_sweep_visa,
        make_attr_hosted_service_policy, make_container_bytes, make_node_actor_defexp, register_ts,
        seed_source_attr, stored_attr,
    };
    use std::time::Duration;
    use zpr::policy::v1 as capnp_policy;
    use zpr::policy_types::{JoinPolicy, PFlags, Service};
    use zpr::write_to::WriteTo;

    /// The pending obligations, read without starting a pass.
    async fn pending(asm: &Assembly) -> Vec<crate::db::Obligation> {
        crate::db::RevocationRepo::new(asm.state_db.clone())
            .list()
            .await
            .unwrap()
            .into_iter()
            .map(|(_, ob)| ob)
            .collect()
    }

    /// What a trusted-service change sets off: an attribute obligation, then a pass.
    /// The obligations the test's setup left (its policy installs) are dropped first,
    /// so the pass runs the attribute step only.
    async fn attribute_pass(asm: &Arc<Assembly>) {
        let setup: Vec<u64> = asm
            .revocations
            .start_pass()
            .await
            .unwrap()
            .iter()
            .map(|(seq, _)| *seq)
            .collect();
        asm.revocations.complete(&setup).await.unwrap();
        record_attribute_obligation(asm, vec![]).await;
        reconcile_obligations(asm).await;
    }

    /// Record an attribute obligation for `actors`, as a writer does before its write.
    async fn record_attribute_obligation(asm: &Assembly, actors: Vec<IpAddr>) {
        drop(
            asm.revocations
                .begin(Obligation::attributes(actors))
                .await
                .unwrap(),
        );
    }

    /// zl-zipline#289, replacing p61's `test_failed_reconcile_sweep_is_retried`
    /// (#63 review, Copilot): a pass whose sweep could not record every verdict
    /// leaves the obligation pending, and the next pass completes it -- no
    /// in-memory retry task, nothing to lose on a restart.
    #[tokio::test]
    async fn test_failed_sweep_keeps_the_obligation() {
        let (asm, _event_rx, db) =
            crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        let (asm, node_a) = crate::test_helpers::build_sweep_asm_on(asm, false).await;
        let id = create_sweep_visa(&asm, &node_a, 0).await; // the empty policy denies it
        record_attribute_obligation(&asm, vec![]).await;

        db.set_set_ex_fault(crate::db::FaultMode::Reject);
        reconcile_obligations(&asm).await;
        db.set_set_ex_fault(crate::db::FaultMode::None);
        assert!(
            !pending(&asm).await.is_empty(),
            "a sweep that failed must leave its obligation pending"
        );

        reconcile_obligations(&asm).await;
        assert!(pending(&asm).await.is_empty(), "the retry completes it");
        assert!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&node_a)
                .await
                .unwrap()
                .contains(&id)
        );
    }

    /// zl-zipline#289 (VS#77 declined P2): an obligation names an actor that no
    /// longer exists -- a disconnect, or an undo -- so the sweep cannot judge its visas (it skips unresolved
    /// actors). The reconciler revokes every visa of that actor instead.
    #[tokio::test]
    async fn test_visas_of_a_vanished_actor_are_revoked() {
        use crate::connection_control::tests::{create_zode_files_visa, zode_fixture, zode_login};
        let cn = "zode-289a.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let id = create_zode_files_visa(&asm, addr).await;
        reconcile_obligations(&asm).await; // settle the fixture's own obligations

        record_attribute_obligation(&asm, vec![addr]).await;
        asm.actor_mgr.remove_actor_by_zpr_addr(&addr).await.unwrap();
        reconcile_obligations(&asm).await;

        assert_eq!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap(),
            vec![id],
            "the vanished actor's visa must be revoked"
        );
        assert!(pending(&asm).await.is_empty());
    }

    /// zl-zipline#289 (VS#79 Copilot): a vanished actor's visa whose revoke write
    /// fails is only quarantined in memory, which a restart loses; the sweep then
    /// skips the visa (its actor is unresolved). So the pass keeps the obligation
    /// until the revoke is persisted, and the next pass records it.
    #[tokio::test]
    async fn test_failed_revoke_of_a_vanished_actors_visa_keeps_the_obligation() {
        use crate::connection_control::tests::{
            create_zode_files_visa, zode_fixture_on, zode_login,
        };
        let (asm, _event_rx, db) =
            crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        let cn = "zode-289d.zpr";
        let (asm, cc, addr, privkey) = zode_fixture_on(Arc::new(asm), cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let id = create_zode_files_visa(&asm, addr).await;
        reconcile_obligations(&asm).await; // settle the fixture's own obligations

        record_attribute_obligation(&asm, vec![addr]).await;
        asm.actor_mgr.remove_actor_by_zpr_addr(&addr).await.unwrap();
        db.set_set_ex_fault(crate::db::FaultMode::Reject); // the revoke write fails
        reconcile_obligations(&asm).await;
        db.set_set_ex_fault(crate::db::FaultMode::None);
        assert!(
            !pending(&asm).await.is_empty(),
            "an unpersisted revoke must leave the obligation pending"
        );

        reconcile_obligations(&asm).await;
        assert!(pending(&asm).await.is_empty(), "the retry completes it");
        assert!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap()
                .contains(&id)
        );
    }

    /// zl-zipline#289 (VS#79 Copilot): an actor whose refreshed attributes could
    /// not be persisted keeps its old claims in the store, so the sweep judges it on
    /// them and may allow a visa that the refresh would have revoked. The pass keeps
    /// the obligation, so the refresh and sweep run again once the store recovers.
    #[tokio::test]
    async fn test_failed_refresh_keeps_the_obligation() {
        let (asm, _event_rx, db) =
            crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        let (asm, node_a) = crate::test_helpers::build_sweep_asm_on(asm, false).await;
        reconcile_obligations(&asm).await; // settle the setup's own obligations
        create_sweep_visa(&asm, &node_a, 0).await;
        let svc = register_ts(&asm, &[(TS_KEY, "engineering")]);
        seed_source_attr(&asm, "fd5a:5052:4000::a", TS_KEY, "sales").await;
        {
            use crate::trusted_services::TrustedServiceInterface;
            svc.flush().await.unwrap();
        }
        record_attribute_obligation(&asm, vec![]).await;

        db.set_key_fault("actor:", crate::db::FaultMode::Reject); // the refreshed actor's write fails
        reconcile_obligations(&asm).await;
        db.set_key_fault("actor:", crate::db::FaultMode::None);
        assert!(
            !pending(&asm).await.is_empty(),
            "a refresh that could not be persisted must leave the obligation pending"
        );

        reconcile_obligations(&asm).await;
        assert!(pending(&asm).await.is_empty(), "the retry completes it");
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", TS_KEY).await,
            Some("engineering".to_string())
        );
    }

    /// zl-zipline#289: obligations are durable. A change that recorded its
    /// obligation and wrote, then the visa service stopped before any pass: a new
    /// assembly over the same state DB (a restart) reconciles it.
    #[tokio::test]
    async fn test_restart_reconciles_a_pending_obligation() {
        use crate::connection_control::tests::{
            create_zode_files_visa, zode_fixture_on, zode_login,
        };
        let (asm, _event_rx, db) =
            crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        let cn = "zode-289b.zpr";
        let (asm, cc, addr, privkey) = zode_fixture_on(Arc::new(asm), cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let id = create_zode_files_visa(&asm, addr).await;
        reconcile_obligations(&asm).await;
        // A change that drops the login's attributes under an obligation, as
        // a trusted-service flush does (a logout revokes in its own commit).
        let obligation = asm
            .revocations
            .begin(crate::db::Obligation::attributes(vec![addr]))
            .await
            .unwrap();
        let stored = asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&addr)
            .unwrap();
        let reduced = crate::connection_control::logout_without_reauthorization(
            &stored,
            asm.policy_mgr.get_current_snapshot().policy(),
        );
        asm.actor_mgr
            .update_actor(&reduced, &Default::default())
            .await
            .unwrap();
        drop(obligation);
        drop(asm); // the "crash": no pass ran after the change

        let (restarted, _event_rx) = crate::assembly::tests::new_assembly_on_db(db).await;
        let restarted = Arc::new(restarted);
        assert!(
            !pending(&restarted).await.is_empty(),
            "the obligation survived"
        );
        reconcile_obligations(&restarted).await;
        assert!(pending(&restarted).await.is_empty());
        assert!(
            restarted
                .visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap()
                .contains(&id),
            "the restarted visa service must revoke the visa"
        );
    }

    /// Freshness state is held in memory only, so a start trusts none of it: a
    /// start with nothing pending still records one attribute obligation, and
    /// its first pass completes it.
    #[tokio::test]
    async fn test_a_clean_start_records_one_obligation_and_completes_one_pass() {
        let (asm, _addr, _id, db) = zode_with_visa("zode-start-a.zpr").await;
        drop(asm);
        let (restarted, _event_rx) = crate::assembly::tests::new_assembly_on_db(db).await;
        let restarted = Arc::new(restarted);
        assert!(
            pending(&restarted).await.is_empty(),
            "nothing was left pending"
        );

        begin_startup_pass(&restarted).await.unwrap();
        assert_eq!(
            pending(&restarted).await,
            vec![Obligation::attributes(Vec::new())],
            "the start records one obligation over every actor"
        );
        reconcile_obligations(&restarted).await;
        assert!(
            pending(&restarted).await.is_empty(),
            "its pass completes it"
        );
    }

    /// A start whose obligation cannot be recorded does not come up: without
    /// it, a visa kept on data the previous run never rechecked would stay live
    /// with nothing pending.
    #[tokio::test]
    async fn test_a_start_whose_obligation_write_fails_does_not_come_up() {
        let (asm, _addr, _id, db) = zode_with_visa("zode-start-b.zpr").await;
        drop(asm);
        let (restarted, _event_rx) = crate::assembly::tests::new_assembly_on_db(db.clone()).await;
        db.set_key_fault("revoke:", crate::db::FaultMode::Reject);
        let started = begin_startup_pass(&restarted).await;
        db.set_key_fault("revoke:", crate::db::FaultMode::None);
        assert!(started.is_err(), "the start must fail");
    }

    // ---- zl-zipline#290: durable disconnect revocation (changed by the control
    // journal, zl-zipline#356), policy catch-up ----

    /// The Zode fixture logged in, holding a visa to `files`, with every setup
    /// obligation settled. Returns the assembly, the Zode's address, the visa and
    /// the fake DB.
    async fn zode_with_visa(cn: &str) -> (Arc<Assembly>, IpAddr, u64, Arc<crate::db::FakeDb>) {
        use crate::connection_control::tests::{
            create_zode_files_visa, zode_fixture_on, zode_login,
        };
        let (asm, event_rx, db) =
            crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let (asm, cc, addr, privkey) = zode_fixture_on(Arc::new(asm), cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let id = create_zode_files_visa(&asm, addr).await;
        reconcile_obligations(&asm).await;
        assert!(pending(&asm).await.is_empty(), "setup settled");
        (asm, addr, id, db)
    }

    /// Whether the visa `id` is marked for revocation on `node`.
    async fn revoke_pending(asm: &Assembly, node: &IpAddr, id: u64) -> bool {
        asm.visa_mgr
            .get_pending_revoke_visa_ids_for_node(node)
            .await
            .unwrap()
            .contains(&id)
    }

    /// zl-zipline#290, changed by the control journal (zl-zipline#356): a disconnect
    /// whose store write fails changes nothing and waits; once the store recovers it
    /// commits whole -- the actor's removal and its visas' revocation in one
    /// transaction -- and records no obligation. A restart then finds both.
    #[tokio::test]
    async fn test_disconnect_with_a_failing_store_waits_then_commits_whole() {
        let (asm, addr, id, db) = zode_with_visa("zode-290a.zpr").await;

        db.set_key_fault("visa:", crate::db::FaultMode::Reject); // fails the commit
        let disconnect = tokio::spawn({
            let asm = asm.clone();
            async move {
                crate::journal::disconnect(
                    &asm,
                    addr,
                    DisconnectReason::Admin,
                    crate::journal::Requester::Service("test"),
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !disconnect.is_finished(),
            "the disconnect waits for the store"
        );
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&addr)
                .await
                .unwrap()
                .is_some(),
            "nothing is applied before the commit"
        );
        assert!(!revoke_pending(&asm, &addr, id).await);

        db.set_key_fault("visa:", crate::db::FaultMode::None);
        let outcome = tokio::time::timeout(Duration::from_secs(10), disconnect)
            .await
            .expect("the disconnect commits once the store recovers")
            .unwrap()
            .unwrap();
        assert_eq!(outcome, crate::journal::Outcome::Applied);
        assert!(pending(&asm).await.is_empty(), "no obligation is recorded");
        drop(asm);

        let (restarted, _event_rx) = crate::assembly::tests::new_assembly_on_db(db).await;
        assert!(
            restarted
                .actor_mgr
                .get_actor_by_zpr_addr(&addr)
                .await
                .unwrap()
                .is_none(),
            "the actor's removal was committed"
        );
        assert!(
            restarted
                .visa_mgr
                .get_visa_by_id(id)
                .await
                .unwrap()
                .is_none(),
            "the visa's revocation was committed with it"
        );
    }

    /// zl-zipline#248 (codex pass 3, P1, operator decision "persist the hold"): a request
    /// reads its state, a disconnect and its pass then finish, and the request stores its
    /// visa -- one no pass will see, as its actor is gone. The visa service crashes before
    /// the commit check, which would have refused it. After the restart the visa must not
    /// be deliverable.
    #[tokio::test]
    async fn test_uncommitted_visa_of_a_vanished_actor_is_not_delivered_after_a_restart() {
        use crate::connection_control::tests::{
            create_zode_files_visa_read_at, zode_fixture_on, zode_login,
        };
        use crate::visareq_worker::race_gate;
        let cn = "zode-248-crash.zpr";
        let (asm, event_rx, db) =
            crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let (asm, cc, addr, privkey) = zode_fixture_on(Arc::new(asm), cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        reconcile_obligations(&asm).await;

        // The request has read its state; the disconnect and its pass run.
        let generation = asm.journal.mark.read().start();
        crate::journal::disconnect(
            &asm,
            addr,
            DisconnectReason::Admin,
            crate::journal::Requester::Service("test"),
        )
        .await
        .unwrap();
        reconcile_obligations(&asm).await;
        assert!(
            pending(&asm).await.is_empty(),
            "the disconnect is satisfied"
        );

        // The request stores its visa, and the visa service crashes before the commit
        // check.
        let (parked, _resume) = race_gate::arm(addr, race_gate::Point::AfterStore);
        let request = tokio::spawn({
            let asm = asm.clone();
            async move { create_zode_files_visa_read_at(&asm, addr, generation).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the request reaches the store");
        race_gate::disarm(&addr);
        request.abort();
        let _ = request.await;
        let ids = asm.visa_mgr.list_all_visa_ids().await.unwrap();
        assert_eq!(ids.len(), 1, "precondition: the visa was stored");
        drop(asm); // the "crash"

        let (restarted, _event_rx) = crate::assembly::tests::new_assembly_on_db(db).await;
        let restarted = Arc::new(restarted);
        restarted.visa_mgr.revoke_uncommitted_visas().await;
        reconcile_obligations(&restarted).await;
        assert!(
            restarted
                .visa_mgr
                .get_pending_visas_for_node(&addr)
                .await
                .unwrap()
                .is_empty(),
            "the uncommitted visa must not be deliverable after the restart"
        );
    }

    /// zl-zipline#290, changed by the control journal (zl-zipline#356): a disconnect
    /// records no obligation, a reconciler pass judges the state either before or after
    /// it, and its mark covers the visa reads its plan makes. A visa request that read its state
    /// before the disconnect's mark went up, for an actor the disconnect removes, is
    /// refused at commit (zl-zipline#248).
    #[tokio::test]
    async fn test_disconnect_parked_after_its_plan_sets_the_mark_for_its_actor() {
        use crate::visareq_worker::race_gate;
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = "fd5a:5052::290".parse().unwrap();
        let other: IpAddr = "fd5a:5052::291".parse().unwrap();
        asm.actor_mgr
            .add_node(
                &make_node_actor_defexp("fd5a:5052::290", "node-290", "[fd5a:5052::1290]:1234"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        let start = asm.journal.mark.read().start();

        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterPlan);
        let disconnect = tokio::spawn({
            let asm = asm.clone();
            async move {
                crate::journal::disconnect(
                    &asm,
                    node,
                    DisconnectReason::Admin,
                    crate::journal::Requester::Service("test"),
                )
                .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the disconnect must reach its plan");
        race_gate::disarm(&node);
        assert!(
            asm.journal.mark.overlapped(start, &[node]),
            "a visa of the removed node overlaps"
        );
        assert!(
            !asm.journal.mark.overlapped(start, &[other]),
            "a visa of another actor does not"
        );
        // A pass settles the actor store, whose writes the disconnect holds until
        // it has applied: it judges the state after the disconnect, never between.
        let pass = tokio::spawn({
            let asm = asm.clone();
            async move { asm.revocations.start_pass().await.unwrap().to_vec() }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !pass.is_finished(),
            "a pass waits for the disconnect's apply"
        );

        resume.notify_one();
        assert_eq!(
            disconnect.await.unwrap().unwrap(),
            crate::journal::Outcome::Applied
        );
        let listed = tokio::time::timeout(Duration::from_secs(5), pass)
            .await
            .expect("the pass runs once the disconnect has applied")
            .unwrap();
        assert!(
            listed.iter().all(|(_, ob)| !ob.actors.contains(&node)),
            "the disconnect recorded no obligation"
        );
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_none()
        );
        assert!(pending(&asm).await.is_empty(), "no obligation is recorded");
    }

    /// zl-zipline#290 (local codex P1): a departed node can rejoin before the pass for
    /// its disconnect has run. Its new bootstrap visas are minted from the relay's
    /// peering before it has an actor, so the vanished-actor step leaves them alone
    /// (the sweep re-checks them against the peering) while it revokes the departed
    /// actor's own visas; revoking them would cut the joiner off from the visa
    /// service it is authenticating with.
    #[tokio::test]
    async fn test_vanished_actor_step_spares_a_rejoining_nodes_bootstrap_visas() {
        let (asm, addr, id, _db) = zode_with_visa("zode-290d.zpr").await;
        asm.actor_mgr.remove_actor_by_zpr_addr(&addr).await.unwrap();

        // The node rejoins through a relay: bootstrap visas, no actor yet.
        let relay: IpAddr = "fd5a:5052::1".parse().unwrap();
        let [forward, _] = crate::core_visas::tests::mint_bootstrap_pair(&asm, &relay, &addr).await;
        let bootstrap = forward.issuer_id;

        assert_eq!(
            asm.visa_mgr
                .remove_visas_for_vanished_actors(&[addr])
                .await
                .unwrap(),
            0
        );
        assert!(
            revoke_pending(&asm, &addr, id).await,
            "the old visa is revoked"
        );
        assert!(
            !revoke_pending(&asm, &relay, bootstrap).await
                && !revoke_pending(&asm, &addr, bootstrap).await,
            "the joiner's bootstrap visa must stay"
        );
    }

    /// Build a policy container whose single join policy marks connections as
    /// nodes. `provides` is the set of services a node must offer to stay valid
    /// (`None` = no service requirement). Conditions are empty, so the policy
    /// matches any actor's claims.
    pub(crate) fn make_node_join_policy(provides: Option<Vec<Service>>) -> Vec<u8> {
        make_node_join_policy_version(provides, 1)
    }

    /// As [make_node_join_policy], at policy `version`: a different container
    /// with the same rules.
    pub(crate) fn make_node_join_policy_version(
        provides: Option<Vec<Service>>,
        version: u64,
    ) -> Vec<u8> {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut policy_bldr = msg.init_root::<capnp_policy::policy::Builder>();
            policy_bldr.set_created("2024-01-01T00:00:00Z");
            policy_bldr.set_version(version);
            policy_bldr.set_metadata("");
            let mut jp_list = policy_bldr.reborrow().init_join_policies(1);
            let mut jp_bldr = jp_list.reborrow().get(0);
            let jp = JoinPolicy {
                conditions: Vec::new(),
                flags: PFlags::node(false),
                provides,
            };
            jp.write_to(&mut jp_bldr);
        }
        let mut bytes = Vec::new();
        capnp::serialize::write_message(&mut bytes, &msg).unwrap();
        make_container_bytes(
            config::POLICY_MIN_COMPILER_MAJOR,
            config::POLICY_MIN_COMPILER_MINOR,
            config::POLICY_MIN_COMPILER_PATCH,
            &bytes,
        )
    }

    /// Phase A: handling the event refreshes the stored actors behind live visas from the
    /// changed service -- replacing a changed value and dropping an attribute the service
    /// no longer vends.
    #[tokio::test]
    async fn test_trusted_service_change_refreshes_stored_actors() {
        let (asm, node_a) = build_sweep_asm(false).await;
        create_sweep_visa(&asm, &node_a, 0).await;
        let svc = register_ts(&asm, &[(TS_KEY, "engineering")]);
        // What the actor holds from the old data: one value that changes, one that goes away.
        seed_source_attr(&asm, "fd5a:5052:4000::a", TS_KEY, "sales").await;
        seed_source_attr(&asm, "fd5a:5052:4000::a", "user.badge", "b-1").await;

        // The external data changed and the service was reloaded.
        *svc.attrs.lock().unwrap() = vec![(TS_KEY.to_string(), "engineering".to_string())];
        {
            use crate::trusted_services::TrustedServiceInterface;
            svc.flush().await.unwrap();
        }

        attribute_pass(&asm).await;

        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", TS_KEY).await,
            Some("engineering".to_string()),
            "changed value must be refreshed in the store"
        );
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.badge").await,
            None,
            "attribute no longer vended must be pruned"
        );
    }

    /// Phase A fails closed: if the changed service cannot be reached, its attributes are
    /// stripped from the stored actor rather than left to satisfy a policy on their
    /// unexpired TTL.
    #[tokio::test]
    async fn test_trusted_service_change_strips_attrs_when_service_fails() {
        let (asm, node_a) = build_sweep_asm(false).await;
        create_sweep_visa(&asm, &node_a, 0).await;
        let svc = register_ts(&asm, &[(TS_KEY, "engineering")]);
        seed_source_attr(&asm, "fd5a:5052:4000::a", TS_KEY, "sales").await;

        svc.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        attribute_pass(&asm).await;

        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", TS_KEY).await,
            None,
            "unreachable service must not leave stale attributes in place"
        );
    }

    /// End-to-end for the targeted change notification (zipline#79): after
    /// `forget_source_revision(listed_actor, source)` — what
    /// `POST /admin/services/{id}/changed` with an identities body does — the
    /// event handler re-queries exactly the listed actor from the source,
    /// while an unlisted actor (whose recorded revision still matches) keeps
    /// its stored data untouched.
    #[tokio::test]
    async fn test_trusted_service_change_requeries_only_forgotten_actor() {
        let (asm, node_a) = build_sweep_asm(false).await;
        // A visa whose five-tuple covers both adapters, so BOTH are in the
        // handler's refresh set — what distinguishes them below is revision
        // staleness alone.
        create_sweep_visa(&asm, &node_a, 0).await;
        let svc = register_ts(&asm, &[(TS_KEY, "engineering")]);
        // Both actors hold unexpired data from the source's previous state.
        seed_source_attr(&asm, "fd5a:5052:4000::a", TS_KEY, "sales").await;
        seed_source_attr(&asm, "fd5a:5052:4000::b", TS_KEY, "sales").await;
        // Both are fully caught up on the source's current revision.
        let rev = {
            use crate::trusted_services::TrustedServiceInterface;
            svc.current_revision()
        };
        let listed: IpAddr = "fd5a:5052:4000::a".parse().unwrap();
        let unlisted: IpAddr = "fd5a:5052:4000::b".parse().unwrap();
        asm.ts_mgr.record_revision(&listed, TS_SOURCE, rev);
        asm.ts_mgr.record_revision(&unlisted, TS_SOURCE, rev);

        // The notification endpoint's targeted body does exactly this for
        // every connected actor carrying a listed identity pair.
        asm.ts_mgr.forget_source_revision(&listed, TS_SOURCE);

        attribute_pass(&asm).await;

        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", TS_KEY).await,
            Some("engineering".to_string()),
            "listed actor must be re-queried from the source"
        );
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::b", TS_KEY).await,
            Some("sales".to_string()),
            "unlisted actor must not be re-queried"
        );
    }

    /// An actor with no live visa is left alone: it reconciles lazily on its next visa
    /// request instead.
    #[tokio::test]
    async fn test_trusted_service_change_ignores_actors_without_visas() {
        let (asm, _node_a) = build_sweep_asm(false).await;
        register_ts(&asm, &[(TS_KEY, "engineering")]);
        seed_source_attr(&asm, "fd5a:5052:4000::a", TS_KEY, "sales").await;

        // No visa created, so no actor is in scope for the refresh.
        attribute_pass(&asm).await;

        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", TS_KEY).await,
            Some("sales".to_string())
        );
    }

    // ---- zipline#181: the services an actor provides follow its attributes. ----

    /// Service and port hosted by attribute in the zipline#181 tests; the flow
    /// `create_sweep_visa` makes (`::4000::a` -> `::4000::b`, TCP 80) targets it.
    const HOSTED_SVC: &str = "web";
    const HOSTED_PORT: u16 = 80;
    /// The hosting attribute: `::4000::b` hosts [HOSTED_SVC] while it holds it.
    const HOST_KEY: &str = "device.tags";
    const HOST_VALUE: &str = "server";
    const HOST_ADDR: &str = "fd5a:5052:4000::b";

    /// Install the attribute-hosted service policy and register a trusted service
    /// vending the hosting attribute, then give the stored host the attribute and the
    /// service it implies -- the state a connect under this policy leaves behind.
    async fn setup_attr_hosted_service(
        asm: &Arc<Assembly>,
    ) -> Arc<crate::test_helpers::MutableTrustedService> {
        asm.policy_mgr
            .update_policy_from_container_bytes(make_attr_hosted_service_policy(
                HOSTED_SVC,
                HOSTED_PORT,
                HOST_KEY,
                HOST_VALUE,
                PFlags::default(),
            ))
            .await
            .unwrap();
        let svc = register_ts(asm, &[(HOST_KEY, HOST_VALUE)]);
        seed_source_attr(asm, HOST_ADDR, HOST_KEY, HOST_VALUE).await;
        let addr: IpAddr = HOST_ADDR.parse().unwrap();
        let mut host = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        host.set_services(HashSet::from([HOSTED_SVC.to_string()]));
        asm.actor_mgr
            .update_actor(&host, &Default::default())
            .await
            .unwrap();
        assert!(
            stored_provides(asm, HOST_ADDR, HOSTED_SVC).await,
            "setup: host must provide"
        );
        svc
    }

    /// Whether the stored actor at `zpr_addr` provides `service_id`.
    async fn stored_provides(asm: &Arc<Assembly>, zpr_addr: &str, service_id: &str) -> bool {
        let addr: IpAddr = zpr_addr.parse().unwrap();
        let actor = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        actor.provides(service_id)
    }

    /// Change the hosting data the trusted service vends, and reload it.
    async fn change_host_attrs(
        svc: &crate::test_helpers::MutableTrustedService,
        attrs: &[(&str, &str)],
    ) {
        use crate::trusted_services::TrustedServiceInterface;
        *svc.attrs.lock().unwrap() = attrs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        svc.flush().await.unwrap();
    }

    /// While the host keeps its hosting attribute, a change sweep recomputes the same
    /// services and the visa to it survives.
    #[tokio::test]
    async fn test_trusted_service_change_keeps_visa_while_host_keeps_attr() {
        let (asm, node_a) = build_sweep_asm(true).await;
        let svc = setup_attr_hosted_service(&asm).await;
        create_routed_sweep_visa(&asm, &node_a, 0).await;

        change_host_attrs(&svc, &[(HOST_KEY, HOST_VALUE)]).await;
        attribute_pass(&asm).await;

        assert!(stored_provides(&asm, HOST_ADDR, HOSTED_SVC).await);
        assert!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&node_a)
                .await
                .unwrap()
                .is_empty(),
            "a host that keeps its attribute must keep its visas"
        );
    }

    /// A host that loses its hosting attribute stops providing the service, and the
    /// change sweep revokes the visa to it -- without a reconnect or a policy push.
    #[tokio::test]
    async fn test_trusted_service_change_revokes_visa_when_host_loses_attr() {
        let (asm, node_a) = build_sweep_asm(true).await;
        let svc = setup_attr_hosted_service(&asm).await;
        let id = create_routed_sweep_visa(&asm, &node_a, 0).await;

        change_host_attrs(&svc, &[]).await;
        attribute_pass(&asm).await;

        assert!(
            !stored_provides(&asm, HOST_ADDR, HOSTED_SVC).await,
            "losing the hosting attribute must drop the service"
        );
        assert_eq!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&node_a)
                .await
                .unwrap(),
            vec![id]
        );
    }

    /// An actor that gains the hosting attribute starts providing the service on its
    /// next refresh (the visa-request path refreshes the destination actor).
    #[tokio::test]
    async fn test_refresh_grants_service_when_host_gains_attr() {
        let (asm, _node_a) = build_sweep_asm(true).await;
        asm.policy_mgr
            .update_policy_from_container_bytes(make_attr_hosted_service_policy(
                HOSTED_SVC,
                HOSTED_PORT,
                HOST_KEY,
                HOST_VALUE,
                PFlags::default(),
            ))
            .await
            .unwrap();
        // The host connected before it had the attribute, so it provides nothing.
        let svc = register_ts(&asm, &[]);
        assert!(!stored_provides(&asm, HOST_ADDR, HOSTED_SVC).await);

        change_host_attrs(&svc, &[(HOST_KEY, HOST_VALUE)]).await;
        let addr: IpAddr = HOST_ADDR.parse().unwrap();
        refresh_actors(&asm, HashSet::from([addr])).await;

        assert!(stored_provides(&asm, HOST_ADDR, HOSTED_SVC).await);
    }

    /// An adapter that gains the attribute of a node-only hosting policy does not start
    /// providing that service: the refresh cannot make it a node, so it must not get a
    /// node's services either (Codex P1 on PR #50).
    #[tokio::test]
    async fn test_refresh_withholds_node_service_from_adapter() {
        let (asm, _node_a) = build_sweep_asm(true).await;
        asm.policy_mgr
            .update_policy_from_container_bytes(make_attr_hosted_service_policy(
                HOSTED_SVC,
                HOSTED_PORT,
                HOST_KEY,
                HOST_VALUE,
                PFlags::node(false),
            ))
            .await
            .unwrap();
        let svc = register_ts(&asm, &[]);

        change_host_attrs(&svc, &[(HOST_KEY, HOST_VALUE)]).await;
        let addr: IpAddr = HOST_ADDR.parse().unwrap();
        refresh_actors(&asm, HashSet::from([addr])).await;

        assert_eq!(
            stored_attr(&asm, HOST_ADDR, HOST_KEY).await,
            Some(HOST_VALUE.to_string()),
            "the attribute itself is refreshed"
        );
        assert!(
            !stored_provides(&asm, HOST_ADDR, HOSTED_SVC).await,
            "an adapter must not pick up a node-only service"
        );
    }
}
