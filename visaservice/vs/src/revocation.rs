//! Durable visa-revocation obligations and the barrier that orders them
//! against the reconciler (zl-zipline#289).
//!
//! # The invariant
//!
//! A state write that can make live visas unacceptable -- a policy install, an
//! actor losing attributes (logout, a session replacement, a lossy renewal), a
//! trusted-service change, a disconnect removing an actor (zl-zipline#290) --
//! records a revocation obligation durably ([RevocationLedger::begin]) BEFORE it
//! writes. A policy obligation names the vinst it installs, and the reconciler
//! completes it only once that vinst is published. One reconciler
//! (`event_mgr::reconcile_obligations`, on the event worker) satisfies the
//! obligations: it runs the sweep and deletes them only when the sweep
//! completed with no failure. The auth-expiry sweeper's loop re-kicks it
//! every `MIN_VISA_LIFETIME` until then, and startup kicks it, so a
//! cancelled RPC, a failed sweep or a VS crash never loses the revocation.
//! No RPC handler sweeps by itself.
//!
//! # The barrier
//!
//! A writer holds the barrier's read side ([ObligationGuard]) from recording
//! its obligation until its write has committed (or failed). A reconciler
//! pass takes the write side only to list the pending obligations and bump
//! the [generation](RevocationLedger::generation) ([RevocationLedger::start_pass]),
//! then releases it before it sweeps. So every obligation a pass lists has
//! its write already committed or abandoned: a pass never deletes an
//! obligation whose write lands after the pass read the state.
//!
//! # The generation
//!
//! The generation is a sequence lock over passes (zl-zipline#248): a pass that
//! lists obligations bumps it at its start, making it odd, and again when it
//! ends ([Pass] drops), making it even. A visa request reads it before it reads
//! anything its decision rests on, and commits its visa only if no pass
//! overlapped it ([RevocationLedger::no_pass_overlapped]): the generation was
//! even then and is unchanged after the store.
//!
//! # Lock rule
//!
//! The guard is always the innermost of the visa service's coordination
//! locks. Take it after the topology operation lock ([crate::topology_mgr::TopoOps])
//! and the node commit lock (`PolicyMgr::node_commit_lock`); while holding
//! it, take no other coordination lock, await no bounded queue and never
//! take a second guard. tokio's `RwLock` is fair: once a pass waits for the
//! write side, new readers queue behind it, so a guard holder waiting on a
//! lock whose holder is itself waiting in [RevocationLedger::begin] would
//! deadlock with the pass.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{RwLock, RwLockReadGuard};

use crate::db::{ActorReader, DbConnection, Obligation, RevocationRepo};
use crate::error::StoreError;

/// The durable obligation store plus the barrier and generation that order
/// writers against reconciler passes. Lives in the `Assembly` as
/// `revocations`.
pub struct RevocationLedger {
    repo: RevocationRepo,
    /// The actor store, settled by every pass before it lists (see
    /// [RevocationLedger::start_pass]).
    actors: ActorReader,
    barrier: RwLock<()>,
    generation: AtomicU64,
}

/// A reconciler pass in progress ([RevocationLedger::start_pass]): derefs to the
/// obligations it listed. Dropping it ends the pass -- on every exit, a panic
/// included -- by bumping the generation back to even, if the pass bumped it at
/// its start. Drop it only once the pass has recorded every revocation.
pub struct Pass<'ledger> {
    pending: Vec<(u64, Obligation)>,
    ledger: &'ledger RevocationLedger,
}

impl std::ops::Deref for Pass<'_> {
    type Target = Vec<(u64, Obligation)>;

    fn deref(&self) -> &Self::Target {
        &self.pending
    }
}

impl Drop for Pass<'_> {
    fn drop(&mut self) {
        // start_pass bumped only for a non-empty list.
        if !self.pending.is_empty() {
            self.ledger.generation.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Held by a writer from the moment its obligation is recorded until its
/// state write is done. Drop it right after the write, whatever the outcome
/// (success, error or cancellation all drop it).
pub struct ObligationGuard<'ledger> {
    _read: RwLockReadGuard<'ledger, ()>,
}

impl RevocationLedger {
    /// A ledger over `db`, whose passes settle the actor store `actors`.
    pub fn new(db: Arc<dyn DbConnection>, actors: ActorReader) -> Self {
        RevocationLedger {
            repo: RevocationRepo::new(db),
            actors,
            barrier: RwLock::new(()),
            generation: AtomicU64::new(0),
        }
    }

    /// Record `obligation` and return the guard the caller holds across its state
    /// write. A failed record is returned as an error: the caller must then not
    /// write (fail closed), because nothing would revoke what the write
    /// invalidates. The one exception is a disconnect, which tears down anyway
    /// (`ConnectionControl::teardown_actor`).
    pub async fn begin(&self, obligation: Obligation) -> Result<ObligationGuard<'_>, StoreError> {
        let read = self.barrier.read().await;
        self.repo.add(&obligation).await?;
        Ok(ObligationGuard { _read: read })
    }

    /// Start a reconciler pass: wait until no writer holds a guard, list the
    /// pending obligations and, if there are any, bump the generation (to odd),
    /// then release the barrier. Every listed obligation's write has committed or
    /// been abandoned by the time this returns. A writer cancelled mid-write
    /// drops its guard while its actor write, which runs detached, may still be
    /// in flight (zl-zipline#327), so the pass settles the actor store under the
    /// barrier first. The pass ends when the returned [Pass] is dropped.
    ///
    /// Settling also re-commits the actor keys a lost reply left unsure, so the
    /// pass judges state that ValKey holds too. If that repair fails the pass
    /// fails, and every obligation stays pending for the next pass: an
    /// obligation is deleted only by a completed pass ([Self::complete]), never
    /// while ValKey may hold actor state that memory does not.
    pub async fn start_pass(&self) -> Result<Pass<'_>, StoreError> {
        let _write = self.barrier.write().await;
        self.actors.settle().await?;
        let pending = self.repo.list().await?;
        if !pending.is_empty() {
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
        Ok(Pass {
            pending,
            ledger: self,
        })
    }

    /// Delete the obligations `seqs` once a pass has satisfied them.
    pub async fn complete(&self, seqs: &[u64]) -> Result<(), StoreError> {
        for seq in seqs {
            self.repo.remove(*seq).await?;
        }
        Ok(())
    }

    /// The revocation generation (SeqCst): bumped to odd under the exclusive
    /// barrier at the start of every reconciler pass that lists at least one
    /// obligation -- after every write whose obligation it lists has committed,
    /// and before the pass reads any state -- and back to even when that pass
    /// ends. Odd means a pass is in progress. A visa request reads it before it
    /// reads its actors and policy (zl-zipline#248, see
    /// [RevocationLedger::no_pass_overlapped]).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Whether no reconciler pass overlapped a visa request that read
    /// [RevocationLedger::generation] `start` before it read anything its decision
    /// rests on, called after its visa is stored: no pass was in progress then
    /// (`start` even) and none started since (unchanged). Then every pass for a
    /// write the request did not see starts after the store, and lists the visa.
    /// Otherwise a pass may have read the state, or listed the visas, before the
    /// visa was stored, and the request must not commit it (`VisaMgr::create_visa`).
    pub fn no_pass_overlapped(&self, start: u64) -> bool {
        start.is_multiple_of(2) && self.generation() == start
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::FakeDb;
    use std::time::Duration;

    /// The barrier: while a writer holds its guard a pass cannot start; once
    /// the guard is dropped the pass lists the obligation, and the generation
    /// is odd while the pass runs and even again once it ended. A request that
    /// read the generation before the pass sees it overlapped.
    #[tokio::test]
    async fn test_pass_waits_for_the_guard_and_bumps_the_generation() {
        let ledger = Arc::new(RevocationLedger::new(
            Arc::new(FakeDb::new()),
            test_actors().await,
        ));
        let guard = ledger.begin(Obligation::attributes(vec![])).await.unwrap();
        let before = ledger.generation();
        assert!(ledger.no_pass_overlapped(before));

        let pass = tokio::spawn({
            let ledger = ledger.clone();
            async move {
                let pass = ledger.start_pass().await.unwrap();
                let during = ledger.generation();
                (pass.to_vec(), during)
            }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !pass.is_finished(),
            "a pass must wait for the writer's guard"
        );
        assert_eq!(ledger.generation(), before);

        drop(guard);
        let (listed, during) = pass.await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(during, before + 1, "odd while the pass runs");
        assert!(
            !ledger.no_pass_overlapped(during),
            "a request starting meanwhile"
        );
        assert_eq!(ledger.generation(), before + 2, "even once it ended");
        assert!(!ledger.no_pass_overlapped(before), "a request spanning it");

        // Completing deletes it; the next pass lists nothing.
        ledger.complete(&[listed[0].0]).await.unwrap();
        assert!(ledger.start_pass().await.unwrap().is_empty());
    }

    /// zl-zipline#327: an actor write runs detached from its caller, so a writer
    /// cancelled mid-write drops its guard while the write is still in flight. A
    /// pass must not read the state before that write lands: it settles the
    /// actor store before it lists the obligations.
    #[tokio::test]
    async fn test_pass_waits_for_an_actor_write_in_flight() {
        let repo = crate::db::ActorRepo::new(Arc::new(FakeDb::new()))
            .await
            .unwrap();
        let ledger = RevocationLedger::new(Arc::new(FakeDb::new()), repo.reader());
        let actor = crate::test_helpers::make_adapter_actor_defexp("fd5a:5052::77", "late");
        let addr: std::net::IpAddr = "fd5a:5052::77".parse().unwrap();
        {
            let guard = ledger
                .begin(Obligation::attributes(vec![addr]))
                .await
                .unwrap();
            let (no_services, counters) = (Default::default(), Default::default());
            let write = repo.add_actor(&actor, &no_services, &counters);
            tokio::pin!(write);
            tokio::select! {
                biased;
                _ = &mut write => {}
                _ = std::future::ready(()) => {}
            }
            drop(guard); // the RPC is cancelled: guard and write future dropped
        }
        let pass = ledger.start_pass().await.unwrap();
        assert_eq!(pass.len(), 1);
        assert!(
            repo.get_actor_by_zpr_addr(&addr).is_ok(),
            "the pass starts only once the cancelled write has landed"
        );
    }

    /// zl-zipline#327: a pass first repairs the keys a lost
    /// reply left unsure. If that repair fails, the pass fails and every
    /// obligation stays pending, so none is cleared while ValKey may disagree
    /// with memory.
    #[tokio::test]
    async fn test_pass_fails_and_keeps_obligations_when_the_repair_fails() {
        let actor_db = Arc::new(FakeDb::new());
        let repo = crate::db::ActorRepo::new(actor_db.clone()).await.unwrap();
        let ledger = RevocationLedger::new(Arc::new(FakeDb::new()), repo.reader());
        let actor = crate::test_helpers::make_adapter_actor_defexp("fd5a:5052::78", "lost");
        let addr: std::net::IpAddr = "fd5a:5052::78".parse().unwrap();
        let (no_services, counters) = (Default::default(), Default::default());

        let guard = ledger
            .begin(Obligation::attributes(vec![addr]))
            .await
            .unwrap();
        actor_db.set_key_fault("actor:", crate::db::FaultMode::ApplyThenError);
        assert!(
            repo.add_actor(&actor, &no_services, &counters)
                .await
                .is_err()
        );
        drop(guard);

        actor_db.set_key_fault("actor:", crate::db::FaultMode::Reject);
        assert!(
            ledger.start_pass().await.is_err(),
            "a failed repair fails the pass"
        );
        actor_db.set_key_fault("actor:", crate::db::FaultMode::None);
        assert_eq!(
            ledger.start_pass().await.unwrap().len(),
            1,
            "the obligation is still pending"
        );
    }

    /// An empty actor store, for a ledger whose test writes no actor.
    async fn test_actors() -> ActorReader {
        crate::db::ActorRepo::new(Arc::new(FakeDb::new()))
            .await
            .unwrap()
            .reader()
    }

    /// A pass with nothing pending does not bump the generation.
    #[tokio::test]
    async fn test_empty_pass_keeps_the_generation() {
        let ledger = RevocationLedger::new(Arc::new(FakeDb::new()), test_actors().await);
        assert!(ledger.start_pass().await.unwrap().is_empty());
        assert_eq!(ledger.generation(), 0);
    }
}
