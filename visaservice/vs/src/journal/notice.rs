//! Attribute change notices and cache flushes on the applier
//! (`docs/VS_CONTROL_JOURNAL.md`, "Attribute change notices";
//! org-zpr/zl-zipline#360).
//!
//! `POST /admin/services/{id}/changed` and `DELETE /admin/services/{id}/cache`
//! queue a [ServiceChanged]. Its apply invalidates, at its own log position,
//! what the actors it names hold from the trusted service (a notice naming
//! identities), or what every actor holds from it (a notice naming none, or
//! a flush) ([crate::freshness]), and stores a change deadline
//! ([CHANGE_DEADLINE]) for each actor holding something from it. It revokes
//! nothing, so it raises no mark and writes nothing but its outcome record
//! and summary: the refresh results that follow revoke only what the change
//! invalidates, and a deadline that passes first revokes what relied on it
//! ([super::refresh]).
//!
//! A flush reloads the store before the operation is queued. The operation
//! names the store it reloaded, and is superseded if a policy install has
//! published another since: the caller flushes the new one and queues again.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

use libeval::actor::Actor;
use tracing::{debug, info};

use super::{About, Committed, OpId, OpKind, Operation, Outcome, Requester};
use crate::assembly::Assembly;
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
/// ## Errors
/// [ServiceError::TrustedServiceNotFound] if the policy does not declare the
/// service; the reload's own error; see also [super::Journal::submit].
pub async fn flush(
    asm: &Arc<Assembly>,
    source: &str,
    by: Requester,
) -> Result<Outcome, ServiceError> {
    let mut outcome = Outcome::Superseded(STORE_REPLACED.into());
    for _ in 0..FLUSH_ATTEMPTS {
        let Some(store) = asm.ts_mgr.published(source) else {
            return Err(ServiceError::TrustedServiceNotFound(source.to_string()));
        };
        store.flush().await?;
        let request = ServiceChanged {
            source: source.to_string(),
            identities: None,
            flushed: Some(store),
        };
        outcome = service_changed(asm, OpId::mint(), request, by.clone()).await?;
        if outcome != Outcome::Superseded(STORE_REPLACED.into()) {
            break;
        }
    }
    Ok(outcome)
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

/// Carry out the notice or flush `op` asks for on the applier: plan, commit,
/// apply. The plan reads memory only: the actors it invalidates (those
/// carrying a named identity, or every actor for a notice naming none) and,
/// of those, the ones to give a deadline (those holding something from the
/// service, and for a targeted notice every actor it names, since the change
/// may give one something). The apply invalidates, stores the deadlines,
/// wakes the housekeeper and nudges the refresher for each of them.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &ServiceChanged,
) -> Result<Committed, StoreError> {
    let (outcome, deadlined) = match plan(asm, request) {
        Ok(actors) => (Outcome::Applied, actors),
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
    let committed = asm.journal.commit(op, outcome, about, Vec::new()).await?;
    if committed.outcome == Outcome::Applied {
        let position = committed.position;
        match &request.identities {
            None => asm.freshness.invalidate_source(&request.source, position),
            Some(_) => {
                for actor in &deadlined {
                    asm.freshness.invalidate(*actor, &request.source, position);
                }
            }
        }
        let deadline = SystemTime::now() + CHANGE_DEADLINE;
        for actor in &deadlined {
            asm.freshness
                .set_deadline(*actor, &request.source, deadline);
            asm.refresher.nudge(*actor);
        }
        asm.housekeeper.wake();
        info!(target: JOURNAL, "attributes from {} changed for {} actor(s), deadline in {}s (journal position {position})", request.source, if request.identities.is_some() { deadlined.len().to_string() } else { "every".into() }, CHANGE_DEADLINE.as_secs());
    } else {
        debug!(target: JOURNAL, "change of {} at position {}: {:?}", request.source, committed.position, committed.outcome);
    }
    Ok(committed)
}

/// Decide the notice or flush from memory: the actors that get a deadline,
/// in address order, or why it changes nothing.
fn plan(asm: &Assembly, request: &ServiceChanged) -> Result<Vec<IpAddr>, Outcome> {
    let Some(published) = asm.ts_mgr.published(&request.source) else {
        return Err(Outcome::Superseded(NOT_DECLARED.into()));
    };
    if let Some(flushed) = &request.flushed
        && !Arc::ptr_eq(flushed, &published)
    {
        return Err(Outcome::Superseded(STORE_REPLACED.into()));
    }
    let reader = asm.actor_mgr.actor_reader();
    let mut actors: Vec<IpAddr> = reader
        .list_actors(None)
        .into_iter()
        .map(|(addr, _)| addr)
        .filter(|addr| match reader.get_actor_by_zpr_addr(addr) {
            Ok(actor) => match &request.identities {
                Some(identities) => carries(&actor, identities),
                None => actor
                    .attrs_iter()
                    .any(|attr| attr.get_source() == request.source),
            },
            // A record that does not decode may hold anything: its deadline
            // revokes its visas unjudged. Unknown means no.
            Err(StoreError::NotFound(_)) => false,
            Err(_) => true,
        })
        .collect();
    actors.sort_unstable();
    Ok(actors)
}
