//! Durable visa-revocation obligations and the barrier that orders them
//! against the reconciler (zl-zipline#289).
//!
//! # The invariant
//!
//! A state write that can make live visas unacceptable -- a policy install, an
//! actor losing attributes (logout, a session replacement, a lossy renewal), a
//! trusted-service change -- records a revocation obligation durably ([RevocationLedger::begin]) BEFORE it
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
//! pass takes the write side only to list the pending obligations and set
//! the in-progress mark ([RevocationLedger::start_pass]), then releases it before it sweeps. So every obligation a pass lists has
//! its write already committed or abandoned: a pass never deletes an
//! obligation whose write lands after the pass read the state.
//!
//! # The in-progress mark
//!
//! A pass that lists at least one obligation marks itself in progress with
//! [Scope::All] in the journal's [InvalidationMark] at its start, before it
//! reads any state, and clears the mark when it ends ([Pass] drops). A visa
//! request checks the mark before it commits its visa (zl-zipline#248, see
//! `VisaMgr::check_commit_overlap`): a pass overlaps every request.
//!
//! A disconnect records no obligation: it runs on the journal's applier and
//! writes the revocation of its visas in its own commit
//! (`docs/VS_CONTROL_JOURNAL.md`).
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

use tokio::sync::{RwLock, RwLockReadGuard};

use crate::db::{ActorReader, DbConnection, DbOp, Obligation, RevocationRepo};
use crate::error::StoreError;
use crate::journal::mark::{InProgress, InvalidationMark, Scope};

/// The durable obligation store plus the barrier that orders writers against
/// reconciler passes, and the in-progress mark the passes set. Lives in the
/// `Assembly` as `revocations`.
pub struct RevocationLedger {
    repo: RevocationRepo,
    /// The actor store, settled by every pass before it lists (see
    /// [RevocationLedger::start_pass]).
    actors: ActorReader,
    barrier: RwLock<()>,
    /// The journal's in-progress mark, which every pass sets for its length.
    mark: Arc<InvalidationMark>,
}

/// A reconciler pass in progress ([RevocationLedger::start_pass]): derefs to the
/// obligations it listed. Dropping it ends the pass -- on every exit, a panic
/// included -- and clears the in-progress mark, if the pass set it at its
/// start. Drop it only once the pass has recorded every revocation.
pub struct Pass<'ledger> {
    pending: Vec<(u64, Obligation)>,
    _in_progress: Option<InProgress<'ledger>>,
}

impl std::ops::Deref for Pass<'_> {
    type Target = Vec<(u64, Obligation)>;

    fn deref(&self) -> &Self::Target {
        &self.pending
    }
}

/// A sequence number reserved for an obligation that a control operation on
/// the journal's applier writes in its own commit
/// ([RevocationLedger::reserve]). Holds the barrier's read side as an
/// [ObligationGuard] does, so a pass cannot list the obligations while that
/// commit may still land. Drop it once the commit is done, whatever its
/// outcome.
pub struct Reservation<'ledger> {
    seq: u64,
    _read: RwLockReadGuard<'ledger, ()>,
}

impl Reservation<'_> {
    /// The store op that records `obligation` under this reservation, for
    /// the operation's commit.
    ///
    /// ## Errors
    /// A serialization error.
    pub fn op(&self, obligation: &Obligation) -> Result<DbOp, StoreError> {
        RevocationRepo::record_op(self.seq, obligation)
    }
}

/// Held by a writer from the moment its obligation is recorded until its
/// state write is done. Drop it right after the write, whatever the outcome
/// (success, error or cancellation all drop it).
pub struct ObligationGuard<'ledger> {
    _read: RwLockReadGuard<'ledger, ()>,
}

impl RevocationLedger {
    /// A ledger over `db`, whose passes settle the actor store `actors` and
    /// set the in-progress mark `mark`.
    pub fn new(
        db: Arc<dyn DbConnection>,
        actors: ActorReader,
        mark: Arc<InvalidationMark>,
    ) -> Self {
        RevocationLedger {
            repo: RevocationRepo::new(db),
            actors,
            barrier: RwLock::new(()),
            mark,
        }
    }

    /// Record `obligation` and return the guard the caller holds across its state
    /// write. A failed record is returned as an error: the caller must then not
    /// write (fail closed), because nothing would revoke what the write
    /// invalidates.
    pub async fn begin(&self, obligation: Obligation) -> Result<ObligationGuard<'_>, StoreError> {
        let read = self.barrier.read().await;
        self.repo.add(&obligation).await?;
        Ok(ObligationGuard { _read: read })
    }

    /// Reserve a sequence number for an obligation that a control operation
    /// writes in its own commit, if its plan decides it needs one: the
    /// obligation then exists if and only if the operation landed. Taken
    /// where [Self::begin] would be, under the same lock rule.
    ///
    /// ## Errors
    /// A store error: the caller must then not write (fail closed).
    pub async fn reserve(&self) -> Result<Reservation<'_>, StoreError> {
        let read = self.barrier.read().await;
        let seq = self.repo.reserve().await?;
        Ok(Reservation { seq, _read: read })
    }

    /// Start a reconciler pass: wait until no writer holds a guard, list the
    /// pending obligations and, if there are any, set the in-progress mark for
    /// every visa ([Scope::All]), then release the barrier. Every listed
    /// obligation's write has committed or been abandoned by the time this
    /// returns. A writer cancelled mid-write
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
        let in_progress = (!pending.is_empty()).then(|| self.mark.begin(Scope::All));
        Ok(Pass {
            pending,
            _in_progress: in_progress,
        })
    }

    /// Delete the obligations `seqs` once a pass has satisfied them.
    pub async fn complete(&self, seqs: &[u64]) -> Result<(), StoreError> {
        for seq in seqs {
            self.repo.remove(*seq).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::FakeDb;
    use std::time::Duration;

    /// A ledger over an empty store whose passes set `mark`.
    async fn test_ledger(mark: Arc<InvalidationMark>) -> RevocationLedger {
        RevocationLedger::new(Arc::new(FakeDb::new()), test_actors().await, mark)
    }

    /// A reservation holds the barrier as a guard does: a pass waits until
    /// the operation that reserved is done, and then lists what its commit
    /// wrote.
    #[tokio::test]
    async fn test_a_pass_waits_for_a_reservation() {
        let db = Arc::new(FakeDb::new());
        let ledger = Arc::new(RevocationLedger::new(
            db.clone(),
            test_actors().await,
            Arc::new(InvalidationMark::default()),
        ));
        let reservation = ledger.reserve().await.unwrap();
        let pass = tokio::spawn({
            let ledger = ledger.clone();
            async move { ledger.start_pass().await.unwrap().to_vec() }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!pass.is_finished(), "a pass must wait for the reservation");
        let op = reservation.op(&Obligation::attributes(vec![])).unwrap();
        db.atomic_pipeline(&[op]).await.unwrap();
        drop(reservation);
        assert_eq!(pass.await.unwrap().len(), 1);
    }

    /// The barrier: while a writer holds its guard a pass cannot start; once
    /// the guard is dropped the pass lists the obligation, and the in-progress
    /// mark is set while the pass runs and cleared once it ended. A request
    /// that read the mark before the pass, or during it, sees it overlapped.
    #[tokio::test]
    async fn test_pass_waits_for_the_guard_and_sets_the_mark() {
        let mark = Arc::new(InvalidationMark::default());
        let ledger = Arc::new(test_ledger(mark.clone()).await);
        let visa = ["fd5a:5052::1".parse().unwrap()];
        let guard = ledger.begin(Obligation::attributes(vec![])).await.unwrap();
        let reading = mark.read();
        let before = reading.start();
        assert!(!mark.overlapped(before, &visa));

        let pass = tokio::spawn({
            let (ledger, mark) = (ledger.clone(), mark.clone());
            async move {
                let pass = ledger.start_pass().await.unwrap();
                let during = mark.read().start();
                (pass.to_vec(), during)
            }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !pass.is_finished(),
            "a pass must wait for the writer's guard"
        );
        assert_eq!(mark.read().start(), before);

        drop(guard);
        let (listed, during) = pass.await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(
            mark.overlapped(during, &visa),
            "a request starting meanwhile"
        );
        assert!(mark.overlapped(before, &visa), "a request spanning it");
        assert!(
            !mark.overlapped(mark.read().start(), &visa),
            "cleared once it ended"
        );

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
        let ledger =
            RevocationLedger::new(Arc::new(FakeDb::new()), repo.reader(), Default::default());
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
        let ledger =
            RevocationLedger::new(Arc::new(FakeDb::new()), repo.reader(), Default::default());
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

    /// A pass with nothing pending does not set the mark.
    #[tokio::test]
    async fn test_empty_pass_leaves_the_mark() {
        let mark = Arc::new(InvalidationMark::default());
        let ledger = test_ledger(mark.clone()).await;
        assert!(ledger.start_pass().await.unwrap().is_empty());
        assert_eq!(mark.read().start(), 0);
    }
}
