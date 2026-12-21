//! Attribute change notices and cache flushes on the applier
//! (`docs/VS_CONTROL_JOURNAL.md`, "Attribute change notices";
//! org-zpr/zl-zipline#360).
//!
//! `POST /admin/services/{id}/changed` and `DELETE /admin/services/{id}/cache`
//! queue a [ServiceChanged]. Its apply invalidates, at its own log position,
//! what the trusted service answers for the identities a notice names, and
//! what the actors carrying one hold from it, or what every actor holds from
//! it (a notice naming none, or a flush) ([crate::freshness]), and stores a
//! change deadline
//! ([CHANGE_DEADLINE]) for each actor it names, or else each holding
//! something from it and, for a queryable service, each behind a live
//! visa ([owed_deadlines]). It revokes nothing and writes nothing but its
//! outcome record and summary, but raises the mark over the visas it makes
//! unknown so that none is granted on what it invalidates without a deadline
//! (invariant D, [run]): the refresh results that follow revoke only what
//! the change invalidates, and a deadline that passes first revokes what
//! relied on it ([super::refresh]).
//!
//! A flush reloads the store before the operation is queued, both in one
//! task its caller cannot cancel ([flush]). The operation
//! names the store it reloaded, and is superseded if a policy install has
//! published another since: the caller flushes the new one and queues again.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

use libeval::actor::Actor;
use tracing::{debug, info};

use super::mark::Scope;
use super::{About, Committed, OpId, OpKind, Operation, Outcome, Requester};
use crate::actor_attributes::holds_attributes_from;
use crate::assembly::Assembly;
use crate::attr_refresh::never_looked_up;
use crate::db::HeldVisaWrites;
use crate::error::{ServiceError, StoreError};
use crate::freshness::CHANGE_DEADLINE;
use crate::logging::targets::JOURNAL;
use crate::trusted_services::TrustedServiceInterface;

/// A trusted service's report that attributes it vends changed, or an
/// administrator's flush of its cache.
#[derive(Clone)]
pub struct ServiceChanged {
    /// The trusted service, by source id.
    pub source: String,
    /// The identities whose attributes changed, each a set of (key, value)
    /// pairs an actor carries; `None` if everything may have.
    pub identities: Option<Vec<HashMap<String, String>>>,
    /// The store a flush reloaded before the operation was queued.
    pub flushed: Option<Arc<dyn TrustedServiceInterface>>,
}

impl std::fmt::Debug for ServiceChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceChanged")
            .field("source", &self.source)
            .field("identities", &self.identities)
            .field("flushed", &self.flushed.is_some())
            .finish()
    }
}

/// Why a change notice or a flush changes nothing, for the operation's
/// outcome.
pub const NOT_DECLARED: &str = "the policy does not declare the trusted service";
pub const STORE_REPLACED: &str = "a policy install replaced the store the flush reloaded";
pub const NOT_QUERYABLE: &str =
    "the trusted service cannot be queried, so it can only be invalidated as a whole";

/// Queue `request` under the identity `id`, asked for by `by`, and wait for
/// its outcome. Carried out once queued, whether or not the caller still
/// waits. The caller must hold none of the locks the applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn service_changed(
    asm: &Arc<Assembly>,
    id: OpId,
    request: ServiceChanged,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let op = Operation::named(id, OpKind::ServiceChanged(request), by);
    Ok(asm.journal.submit(asm, op).await?.outcome)
}

/// How many times [flush] reloads the service's store when a policy install
/// replaced the one it reloaded before its operation applied.
pub const FLUSH_ATTEMPTS: usize = 3;

/// Reload the published store of the trusted service `source` and queue the
/// [ServiceChanged] that invalidates what every actor holds from it, asked
/// for by `by`, and wait for its outcome. If a policy install published
/// another store meanwhile ([STORE_REPLACED]), that one is reloaded and the
/// operation queued again, up to [FLUSH_ATTEMPTS] times. Each attempt has an
/// identity of its own: the reload before it is not part of the operation,
/// so a retry by name could not tell which store it reloaded.
///
/// The reloads, the operations and the retries run in one spawned task that
/// the caller only awaits: a caller that goes away (an admin client that
/// disconnects) must not split a reload from its invalidation, or actors
/// would keep answers from the old store as fresh. Dropping the task's
/// handle does not cancel it. A crash between the two needs nothing here:
/// freshness lives only in memory, and at the start every actor is unknown
/// and owed a deadline.
///
/// ## Errors
/// [ServiceError::TrustedServiceNotFound] if the policy does not declare the
/// service; the reload's own error; an internal error if the task panicked;
/// see also [super::Journal::submit].
pub async fn flush(
    asm: &Arc<Assembly>,
    source: &str,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let asm = asm.clone();
    let source = source.to_string();
    tokio::spawn(async move {
        let mut outcome = Outcome::Superseded(STORE_REPLACED.into());
        for _ in 0..FLUSH_ATTEMPTS {
            let Some(store) = asm.ts_mgr.published(&source) else {
                return Err(ServiceError::TrustedServiceNotFound(source));
            };
            store.flush().await?;
            let request = ServiceChanged {
                source: source.clone(),
                identities: None,
                flushed: Some(store),
            };
            outcome = service_changed(&asm, OpId::mint(), request, by.clone()).await?;
            if outcome != Outcome::Superseded(STORE_REPLACED.into()) {
                break;
            }
        }
        Ok(outcome)
    })
    .await
    .map_err(|e| ServiceError::Internal(format!("the flush task failed: {e}")))?
}

/// Whether `actor` carries one of `identities`: an attribute holding one of
/// its (key, value) pairs.
fn carries(actor: &Actor, identities: &[HashMap<String, String>]) -> bool {
    actor.attrs_iter().any(|attr| {
        identities.iter().any(|pairs| {
            pairs
                .get(attr.get_key())
                .is_some_and(|value| attr.get_value().iter().any(|held| held == value))
        })
    })
}

/// What a notice or flush that applies is about, decided before the mark.
struct Decided {
    /// Whether the trusted service can be queried.
    queryable: bool,
    /// The actors a targeted notice names; `None` for one naming none, or a
    /// flush, which is about every actor.
    named: Option<Vec<IpAddr>>,
}

/// Carry out the notice or flush `op` asks for on the applier, in the order
/// every operation that makes actors unknown takes (`docs/VS_CONTROL_JOURNAL.md`,
/// invariant D): decide from memory whether it applies and which actors a
/// targeted notice names; raise the mark over the visas it can make unknown
/// (those of the named actors, or every visa); hold the visa writes; read
/// the actors behind live visas; commit; at the apply invalidate and store a
/// change deadline for each actor owed one ([owed_deadlines]). A visa
/// planned before the invalidation and stored after it is refused by the
/// mark check, and one stored before the hold is in the read. It revokes
/// nothing: the refresh results that follow revoke only what the change
/// invalidates, and a deadline that passes first revokes what relied on it
/// ([super::refresh]). The apply wakes the housekeeper and nudges the
/// refresher for each actor given a deadline.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &ServiceChanged,
) -> Result<Committed, StoreError> {
    let decided = decide(asm, request);
    let _in_progress = decided.as_ref().ok().map(|decided| {
        asm.journal.mark.begin(match &decided.named {
            Some(named) => Scope::Actors(named.iter().copied().collect()),
            None => Scope::All,
        })
    });
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;
    let (outcome, deadlined) = match decided {
        Ok(Decided {
            named: Some(named), ..
        }) => (Outcome::Applied, named),
        Ok(Decided {
            queryable,
            named: None,
        }) => {
            let behind = behind_live_visas(&visa_writes);
            let owed = owed_deadlines(asm, &request.source, queryable, &behind);
            (Outcome::Applied, owed)
        }
        Err(outcome) => (outcome, Vec::new()),
    };
    let about = About {
        kind: if request.flushed.is_some() {
            "serviceFlushed"
        } else {
            "serviceChanged"
        },
        actors: deadlined.clone(),
        epoch: None,
        cause: Some(request.source.clone()),
        invalidated: None,
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &op.id.gate_addr(),
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;
    let committed = asm.journal.commit(op, outcome, about, Vec::new()).await?;
    if committed.outcome == Outcome::Applied {
        let position = committed.position;
        match &request.identities {
            None => asm.freshness.invalidate_source(&request.source, position),
            Some(identities) => {
                // The input it names, for every enrichment asked by one of
                // its identities, stored or in flight; and the actors
                // carrying one, which may carry it as an attribute no lookup
                // was keyed on.
                asm.freshness.invalidate_identities(
                    &request.source,
                    identities.iter().flatten(),
                    position,
                    SystemTime::now(),
                );
                for actor in &deadlined {
                    asm.freshness.invalidate(*actor, &request.source, position);
                }
            }
        }
        store_change_deadlines(asm, &deadlined);
        asm.housekeeper.wake();
        info!(target: JOURNAL, "attributes from {} changed for {} actor(s), deadline in {}s (journal position {position})", request.source, if request.identities.is_some() { deadlined.len().to_string() } else { "every".into() }, CHANGE_DEADLINE.as_secs());
    } else {
        debug!(target: JOURNAL, "change of {} at position {}: {:?}", request.source, committed.position, committed.outcome);
    }
    drop(visa_writes);
    Ok(committed)
}

/// Decide the notice or flush from memory: whether it applies and, for a
/// targeted notice, the actors it names (those carrying a named identity),
/// in address order; or why it changes nothing. A targeted notice for a
/// service that cannot be queried changes nothing: the HTTP handler refused
/// one, but an install may have replaced a queryable service of that id
/// since. An actor never looked up ([never_looked_up]) is never named.
fn decide(asm: &Assembly, request: &ServiceChanged) -> Result<Decided, Outcome> {
    let Some(published) = asm.ts_mgr.published(&request.source) else {
        return Err(Outcome::Superseded(NOT_DECLARED.into()));
    };
    let queryable = published.lookup().is_some();
    if request.identities.is_some() && !queryable {
        return Err(Outcome::Superseded(NOT_QUERYABLE.into()));
    }
    if let Some(flushed) = &request.flushed
        && !Arc::ptr_eq(flushed, &published)
    {
        return Err(Outcome::Superseded(STORE_REPLACED.into()));
    }
    let named = request.identities.as_ref().map(|identities| {
        let reader = asm.actor_mgr.actor_reader();
        let mut named: Vec<IpAddr> = reader
            .list_actors(None)
            .into_iter()
            .map(|(addr, _)| addr)
            .filter(|addr| !never_looked_up(asm, addr))
            .filter(|addr| match reader.get_actor_by_zpr_addr(addr) {
                Ok(actor) => carries(&actor, identities),
                // A record that does not decode may carry anything: its
                // deadline revokes its visas unjudged. Unknown means no.
                Err(StoreError::NotFound(_)) => false,
                Err(_) => true,
            })
            .collect();
        named.sort_unstable();
        named
    });
    Ok(Decided { queryable, named })
}

/// The actors at either end of a live visa, as the held visa writes have
/// them: what an operation that makes actors unknown reads once it holds them
/// (invariant D).
pub(crate) fn behind_live_visas(visa_writes: &HeldVisaWrites<'_>) -> HashSet<IpAddr> {
    visa_writes
        .live_visas()
        .into_iter()
        .flat_map(|(_, metadata)| {
            [
                metadata.five_tuple.source_addr,
                metadata.five_tuple.dest_addr,
            ]
        })
        .collect()
}

/// The stored actors, in address order, that an operation making what every
/// actor holds from the trusted service `source` unknown (a flush, a notice
/// naming no actor, an install that rebuilds the service, the start) owes a
/// change deadline: for a `queryable` service every actor in `behind_visas`
/// (behind a live visa, [behind_live_visas]), holder or not, since unknown
/// means no whatever an actor holds; for any service every actor holding
/// something from it; and every actor whose record does not decode, whose
/// deadline revokes its visas unjudged. An actor never looked up
/// ([never_looked_up]) is owed none, nor is an address with no stored actor
/// (a fabricated AAA actor).
pub(crate) fn owed_deadlines(
    asm: &Assembly,
    source: &str,
    queryable: bool,
    behind_visas: &HashSet<IpAddr>,
) -> Vec<IpAddr> {
    let reader = asm.actor_mgr.actor_reader();
    let mut actors: Vec<IpAddr> = reader
        .list_actors(None)
        .into_iter()
        .map(|(addr, _)| addr)
        .filter(|addr| !never_looked_up(asm, addr))
        .filter(|addr| match reader.get_actor_by_zpr_addr(addr) {
            Ok(actor) => {
                (queryable && behind_visas.contains(addr)) || holds_attributes_from(&actor, source)
            }
            Err(StoreError::NotFound(_)) => false,
            Err(_) => true,
        })
        .collect();
    actors.sort_unstable();
    actors
}

/// Store a change deadline ([CHANGE_DEADLINE] from now) for each of
/// `actors`, and nudge the refresher for each: the one writer of the
/// deadlines an operation that makes actors unknown owes (invariant D). An
/// actor holds at most one; an earlier one stored is kept. Only the applier
/// calls this, at an apply, and the start before the applier runs; the
/// caller wakes the housekeeper.
pub(crate) fn store_change_deadlines(asm: &Assembly, actors: &[IpAddr]) {
    let deadline = SystemTime::now() + CHANGE_DEADLINE;
    for actor in actors {
        asm.freshness.set_deadline(*actor, deadline);
        asm.refresher.nudge(*actor);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assembly::tests::new_assembly_for_tests;
    use crate::test_helpers::make_node_actor_defexp;
    use crate::trusted_services::test_support::CredentialBorneService;

    /// A targeted notice for a trusted service whose attributes arrive with
    /// a credential (OIDC) changes nothing on the applier, though the HTTP
    /// handler checked the service when it queued it: an install may have
    /// replaced a queryable service of that id since. Such a service can
    /// only be invalidated as a whole.
    #[tokio::test]
    async fn test_a_targeted_notice_for_a_credential_borne_service_changes_nothing() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        asm.ts_mgr
            .update_services(vec![CredentialBorneService::new("google")]);
        let alice = make_node_actor_defexp("fd5a:5052::63", "alice", "[fd5a:5052::163]:1234");
        asm.actor_mgr
            .add_node(&alice, false, &Default::default())
            .await
            .unwrap();
        let alice_addr: IpAddr = "fd5a:5052::63".parse().unwrap();
        let request = ServiceChanged {
            source: "google".to_string(),
            identities: Some(vec![HashMap::from([(
                "device.zpr.adapter.cn".to_string(),
                "alice".to_string(),
            )])]),
            flushed: None,
        };
        let outcome = service_changed(&asm, OpId::mint(), request, Requester::Service("test"))
            .await
            .unwrap();
        assert!(matches!(outcome, Outcome::Superseded(_)), "{outcome:?}");
        assert_eq!(asm.freshness.deadline(&alice_addr), None);
    }

    /// A store whose reload is recorded and then parks until released, so a
    /// test can cancel a flush between its reload and its operation.
    struct GatedStore {
        /// The store it stands for: its lookups and its reload.
        inner: Arc<dyn TrustedServiceInterface>,
        /// Notified once the reload has run.
        reloaded: tokio::sync::Notify,
        /// Released by the test to let the reload return.
        gate: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl TrustedServiceInterface for GatedStore {
        async fn flush(&self) -> Result<(), ServiceError> {
            self.inner.flush().await?;
            self.reloaded.notify_one();
            self.gate.notified().await;
            Ok(())
        }

        fn get_source_id(&self) -> &str {
            self.inner.get_source_id()
        }

        fn lookup(&self) -> Option<&dyn crate::trusted_services::AttributeLookup> {
            self.inner.lookup()
        }
    }

    /// A flush whose caller goes away after the store reloaded, before the
    /// operation is queued (an admin client that disconnects), still
    /// invalidates what every actor holds from the store: the reload and its
    /// invalidation are never split, or actors would keep answers from the
    /// old store as fresh (org-zpr/zl-zipline#289).
    #[tokio::test]
    async fn test_a_cancelled_flush_still_invalidates_what_it_reloaded() {
        use crate::db::FakeDb;
        use crate::journal::install::tests::{attr_visa_fixture, fixture_client};
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let (asm, _attrs, _node, _visa) =
            attr_visa_fixture(Arc::new(FakeDb::new()), dir.path()).await;
        let gated = Arc::new(GatedStore {
            inner: asm.ts_mgr.published("attrfile").unwrap(),
            reloaded: tokio::sync::Notify::new(),
            gate: tokio::sync::Notify::new(),
        });
        let mut services: Vec<Arc<dyn TrustedServiceInterface>> = asm
            .ts_mgr
            .services()
            .iter()
            .filter(|service| service.get_source_id() != "attrfile")
            .cloned()
            .collect();
        services.push(gated.clone());
        asm.ts_mgr.update_services(services);
        let client = fixture_client();
        assert!(crate::test_helpers::fresh(&asm, &client), "fresh before");

        let flushing = tokio::spawn({
            let asm = asm.clone();
            async move { flush(&asm, "attrfile", Requester::Service("test")).await }
        });
        tokio::time::timeout(Duration::from_secs(5), gated.reloaded.notified())
            .await
            .expect("the flush must reload the store");
        flushing.abort();
        let _ = flushing.await;
        gated.gate.notify_one();

        let flushed = || {
            asm.journal
                .page(10, None)
                .operations
                .iter()
                .any(|entry| entry.kind == "serviceFlushed" && entry.outcome == "applied")
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            while !flushed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the flush's operation must apply though its caller went away");
        assert!(
            !crate::test_helpers::fresh(&asm, &client),
            "what the client holds from the reloaded store is unknown"
        );
    }
}
