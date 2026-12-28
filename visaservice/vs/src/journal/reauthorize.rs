//! The reauthorize operation: a node's `reauthorize` of an actor, which logs
//! a user in or out of a node's own actor, or renews an actor's credentials
//! (`docs/VS_CONTROL_JOURNAL.md`; zl-zipline#357).
//!
//! The caller does everything that can wait on another service before it
//! queues the operation: it spends a login's nonce, validates the blobs and
//! re-runs policy with its trusted-service queries. The plan decides what
//! depends on the state: whether the actor and the policy are still the ones
//! the renewal was prepared against, the actor it writes with a fresh
//! identity token, and the revocation of the actor's own live visas that the
//! new actor no longer allows, judged one by one
//! ([crate::visa_mgr::visa_verdict]). One commit writes the actor and those
//! revoke records. So a login that changes what an actor may reach is as
//! durable as its revocations, and a login runs no revocation pass over every
//! visa: a visa request of another actor is not refused for it.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use libeval::actor::Actor;
use tracing::{debug, info, warn};

use super::mark::Scope;
use super::{About, Committed, Invalidated, OpId, OpKind, Operation, Outcome, Reply, Requester};
use crate::assembly::Assembly;
use crate::connection_control::{
    IdentIssuer, actor_session, attributes_dropped, logout_without_reauthorization,
};
use crate::core_visas::is_core_flow;
use crate::counters::CounterType;
use crate::db::{ActorChange, DbOp, HeldActorWrites, HeldVisaWrites, NodeRepo, VisaRevocation};
use crate::error::{ServiceError, StoreError};
use crate::freshness::Enrichment;
use crate::logging::targets::JOURNAL;
use crate::login_nonce::Reservation;
use crate::visa_bootstrap::BOOTSTRAP_VISA_ZPL;
use crate::visa_mgr::{VisaRecheck, visa_verdict};

/// Why a reauthorize is superseded when the actor's session has ended since
/// the caller loaded it (the node re-authenticated, or the actor left).
pub const SESSION_ENDED: &str = "the actor's session ended while it was prepared";

/// Why a login or renewal is superseded when the actor, or for a node's own
/// actor the policy, changed since the caller prepared it: the node retries
/// under the new state.
pub const STATE_MOVED: &str = "the actor or the policy changed while it was prepared";

/// Why a renewal of credential-borne claims is refused when what the actor
/// holds from that provider is no longer fresh: the endpoint authenticates
/// again.
pub const CLAIMS_UNKNOWN: &str = "the session's claims are no longer current";

/// A request to write the actor a `reauthorize` prepared.
#[derive(Debug, Clone)]
pub struct Reauthorize {
    /// The actor as the caller loaded it and prepared the renewal from.
    pub loaded: Actor,
    /// The actor the renewal writes, before its identity token is re-minted.
    pub renewed: Actor,
    /// For a node renewing its own actor: the policy instance (vinst) the
    /// renewal was authorized under. Another one current is
    /// [STATE_MOVED].
    pub prepared_vinst: Option<u64>,
    /// Whether it logs a user out. A logout is never refused for a changed
    /// actor or a moved policy, which would leave the login in place: it
    /// reduces the stored actor instead ([logout_without_reauthorization]).
    pub logout: bool,
    /// What the renewal enriched (`crate::freshness`), or `None` for a logout
    /// the caller reduced without re-enrichment (its policy re-run failed):
    /// every live visa of the actor is then revoked, and what it holds from
    /// every trusted service the policy declares is made unknown, so the
    /// next refresh fetches it again.
    pub enrichment: Option<Enrichment>,
    /// Whether the actor's namespace set changes (a login or a logout): its
    /// live visas are judged again. A renewal that keeps it has them judged
    /// only if it loses an attribute value ([attributes_dropped]).
    pub namespace_changed: bool,
    /// What the plan signs the actor's new identity token with.
    pub issuer: IdentIssuer,
    /// Where the applier leaves the written actor for the caller: the call
    /// that queued it. A node's retry of the same identity is answered from
    /// the outcome record instead ([super::Reply::Reauthorized]).
    written: Arc<OnceLock<Actor>>,
}

impl Reauthorize {
    /// A reauthorize that writes `renewed` over `loaded`; see the fields.
    pub fn new(
        loaded: Actor,
        renewed: Actor,
        prepared_vinst: Option<u64>,
        logout: bool,
        enrichment: Option<Enrichment>,
        namespace_changed: bool,
        issuer: IdentIssuer,
    ) -> Self {
        Reauthorize {
            loaded,
            renewed,
            prepared_vinst,
            logout,
            enrichment,
            namespace_changed,
            issuer,
            written: Arc::default(),
        }
    }

    /// Whether it judges the actor's live visas again ([no_longer_allowed]):
    /// a logout, a namespace change, an actor written without re-enrichment,
    /// or a renewal that loses an attribute value ([attributes_dropped]).
    /// Decided from the request alone, before the mark goes up. A login or
    /// renewal over a moved actor revokes nothing (it is superseded), and a
    /// logout over one is a logout.
    fn judges(&self) -> bool {
        self.logout
            || self.namespace_changed
            || self.enrichment.is_none()
            || attributes_dropped(&self.loaded, &self.renewed)
    }

    /// Whether its enrichment may shorten the validity the actor holds, so
    /// it revokes the live visas that would outlive the new one
    /// ([super::refresh::shortens]). Decided from memory before the mark
    /// goes up: only the applier writes freshness.
    fn shortens(&self, asm: &Assembly) -> bool {
        self.enrichment
            .as_ref()
            .is_some_and(|enrichment| super::refresh::shortens(asm, &self.addr(), enrichment))
    }

    /// The actor's address.
    fn addr(&self) -> IpAddr {
        *self
            .renewed
            .get_zpr_addr()
            .expect("a renewed actor keeps its address")
    }
}

/// Queue `request`, asked for by the node at `by`, and wait for its outcome:
/// the written actor if it applied, else how it ended. Carried out once
/// queued, whether or not the caller still waits. The caller must hold none
/// of the locks the applier takes.
///
/// `nonce` is a login's reserved nonce: spent once the request is in the
/// journal's hands, handed back if this is cancelled before that
/// ([crate::login_nonce]).
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn reauthorize(
    asm: &Arc<Assembly>,
    id: OpId,
    request: Reauthorize,
    by: IpAddr,
    nonce: Option<Reservation<'_>>,
) -> Result<Result<Actor, Outcome>, ServiceError> {
    let written = request.written.clone();
    let op = Operation::named(id, OpKind::Reauthorize(request), Requester::Node(by));
    let committed = asm
        .journal
        .submit_handing_over(asm, op, move || {
            if let Some(reserved) = nonce {
                reserved.spend();
            }
        })
        .await?;
    match (committed.outcome, written.get()) {
        (Outcome::Applied, Some(actor)) => Ok(Ok(actor.clone())),
        (Outcome::Applied, None) => Err(ServiceError::Internal(
            "the reauthorize applied without its actor".into(),
        )),
        (outcome, _) => Ok(Err(outcome)),
    }
}

/// What a reauthorize's plan decided.
struct Plan {
    outcome: Outcome,
    /// The actor it writes.
    actor: Option<Actor>,
    /// Whether that actor was reduced without re-enrichment.
    without_enrichment: bool,
    actors: Option<ActorChange>,
    /// The revocation of the actor's visas it no longer allows, if judged.
    visas: Option<VisaRevocation>,
    /// Every store key it changes.
    ops: Vec<DbOp>,
}

impl Plan {
    /// A plan that changes nothing, ending as `outcome`.
    fn none(outcome: Outcome) -> Self {
        Plan {
            outcome,
            actor: None,
            without_enrichment: false,
            actors: None,
            visas: None,
            ops: Vec::new(),
        }
    }
}

/// Carry out the reauthorize `op` asks for (`request`) on the applier: plan,
/// commit, apply, holding the actor and visa stores' writes. The mark covers the
/// actor's address, and goes up only if the reauthorize may revoke: it
/// judges the actor's visas again ([Reauthorize::judges]) or may shorten its
/// validity ([Reauthorize::shortens]). One that can revoke nothing puts up
/// no mark, so it refuses no overlapping visa request; it can revoke only
/// that actor's visas.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    request: &Reauthorize,
) -> Result<Committed, StoreError> {
    let addr = request.addr();
    let revisits = Revisits {
        judges: request.judges(),
        shortens: request.shortens(asm),
    };
    let may_revoke = revisits.judges || revisits.shortens;
    // Only a reauthorize that may revoke judges visas, so only it reads the
    // node's VSS registration.
    let vss_port = if may_revoke {
        registered_vss_port(asm, addr).await
    } else {
        None
    };
    let in_progress = may_revoke.then(|| asm.journal.mark.begin(Scope::Actors([addr].into())));
    let actor_writes = asm.actor_mgr.hold_actor_writes().await;
    // Only a reauthorize that may revoke writes visas, so only it holds the
    // visa writes across its commit: one that cannot leaves the visa path
    // free meanwhile.
    let visa_writes = match may_revoke {
        true => Some(asm.visa_mgr.hold_visa_writes().await),
        false => None,
    };

    let (actors, visas) = (&actor_writes, visa_writes.as_ref());
    let mut plan = plan(asm, request, revisits, vss_port, actors, visas);
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &addr,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;

    let about = About {
        kind: "reauthorize",
        actors: vec![addr],
        epoch: None,
        cause: None,
        invalidated: plan
            .visas
            .as_ref()
            .map(|visas| Invalidated::Actors(vec![addr], visas.count())),
    };
    let ops = std::mem::take(&mut plan.ops);
    // A retry of the same identity is answered with the expiry this one
    // grants (vsapi_worker's `reauthorize`).
    let reply = plan
        .actor
        .as_ref()
        .filter(|_| plan.outcome == Outcome::Applied)
        .map(|actor| Reply::Reauthorized {
            auth_expires: crate::vsapi_worker::connect_auth_expires_secs(actor),
        });
    let committed = match asm
        .journal
        .commit_with_reply(op, plan.outcome.clone(), reply, about, ops, None)
        .await
    {
        Ok(committed) => committed,
        Err(e) => {
            // As for a disconnect: the store may hold part of the commit, so
            // the mark stays up for the actor and the visas it revokes are
            // withheld until the visa service restarts.
            std::mem::forget(in_progress);
            for visa_id in plan.visas.iter().flat_map(|visas| visas.visa_ids()) {
                asm.visa_mgr.quarantine(visa_id);
            }
            return Err(e);
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &addr,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    if plan.outcome == Outcome::Applied {
        let revoked = plan.visas.as_ref().map_or(0, |visas| visas.count());
        let actor = apply(
            asm,
            request,
            plan,
            committed.position,
            &actor_writes,
            visa_writes.as_ref(),
        );
        info!(target: JOURNAL, "reauthorized {:?} at {addr}, {revoked} visas revoked (journal position {})", actor.get_cn(), committed.position);
        let _ = request.written.set(actor);
    } else {
        debug!(target: JOURNAL, "reauthorize of {addr} at position {}: {:?}", committed.position, committed.outcome);
    }
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &addr,
        crate::visareq_worker::race_gate::Point::AfterApply,
    )
    .await;
    Ok(committed)
}

/// The port the node at `addr` registered its VSS at, which tells its VSS
/// visa apart from any other flow from the visa service to it
/// ([no_longer_allowed]). Read on the applier, by an operation that judges
/// the node's visas: a `registerVss` is an applier operation too, so none
/// can land between this read and that operation's commit. A registration
/// that cannot be read counts as none, so nothing is kept as the VSS visa;
/// refusing the operation instead would leave in place what it removes (a
/// logout's login, a dropped attribute).
pub(super) async fn registered_vss_port(asm: &Assembly, addr: IpAddr) -> Option<u16> {
    registered_vss(asm, addr).await.map(|vss| vss.port())
}

/// The address the node at `addr` registered its VSS at, read on the
/// applier, so no `registerVss` lands between this read and the commit of the
/// operation that reads it. One that cannot be read counts as none.
pub(super) async fn registered_vss(asm: &Assembly, addr: IpAddr) -> Option<std::net::SocketAddr> {
    let nodes = NodeRepo::new(asm.state_db.clone());
    match super::until_answered("the node's registered VSS", || nodes.get_node_vss(&addr)).await {
        Ok(vss) => vss,
        Err(e) => {
            warn!(target: JOURNAL, "the VSS registration of {addr} cannot be read ({e}); counting it as none");
            None
        }
    }
}

/// Which of the actor's live visas a reauthorize's plan revokes from: all of
/// them, judged again, if it `judges` ([Reauthorize::judges]), and those
/// that would outlive its validity if it `shortens` the one held
/// ([Reauthorize::shortens]).
struct Revisits {
    judges: bool,
    shortens: bool,
}

/// Decide the reauthorize from memory, with no I/O: whether it still applies
/// and, if so, the actor it writes and every store key it changes. The caller
/// holds the held writes [run] takes, and, if it may revoke (`revisits`),
/// the visa writes and the mark over the actor: only then are the actor's
/// visas judged ([no_longer_allowed]) or checked against its new validity
/// ([super::refresh::and_outliving]). `vss_port` is the port the node
/// registered its VSS at, if any ([no_longer_allowed]).
fn plan(
    asm: &Assembly,
    request: &Reauthorize,
    revisits: Revisits,
    vss_port: Option<u16>,
    actor_writes: &HeldActorWrites,
    visa_writes: Option<&HeldVisaWrites<'_>>,
) -> Plan {
    let addr = request.addr();
    // The denylist, in memory, on the applier: an add queued before this
    // renewal refuses it, one queued after removes the actor it renews
    // (`journal::denylist`).
    if asm
        .denylist
        .refuses(&request.renewed, asm.config.get_vs_addr())
    {
        return Plan::none(Outcome::Rejected("not authorized".into()));
    }
    // The stored actor must still be in the session the renewal was prepared
    // in: otherwise the node re-authenticated, or the actor left, and the
    // write would put an old session or a removed actor back.
    let Ok(stored) = asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(&addr) else {
        return Plan::none(Outcome::Superseded(SESSION_ENDED.into()));
    };
    if actor_session(&stored) != actor_session(&request.loaded) {
        return Plan::none(Outcome::Superseded(SESSION_ENDED.into()));
    }
    // A renewal of credential-borne claims (OIDC) renews a session only while
    // the claims it holds from that provider are fresh: a flush, a rebuilt
    // store or a restart since ends the session, and the endpoint
    // authenticates again (zl-zipline#322). Checked again here, on the
    // applier, since one may have landed after the caller's check.
    if !request.namespace_changed
        && let Some(enrichment) = &request.enrichment
        && enrichment
            .credentials
            .iter()
            .any(|source| !asm.freshness.claims_are_fresh(&addr, source))
    {
        return Plan::none(Outcome::Rejected(CLAIMS_UNKNOWN.into()));
    }
    // A renewal prepares without the locks (zl-zipline#247): another write of
    // the actor, or a policy install, may have landed since. A login or
    // renewal is then retried under the new state; a logout reduces the
    // actor now stored under the current policy.
    let policy = asm.policy_mgr.get_current_snapshot();
    let moved = stored != request.loaded
        || request
            .prepared_vinst
            .is_some_and(|vinst| vinst != policy.vinst());
    // What the renewal enriched is written only if it makes the actor fresh
    // now, by the predicate every reader applies (`crate::freshness`): an
    // input invalidated since it began supersedes a renewal, and a logout
    // is then written without re-enrichment, as when the state moved.
    let stale = match &request.enrichment {
        Some(enrichment) if !moved => crate::attr_refresh::admits(
            asm,
            &request.renewed,
            enrichment,
            std::time::SystemTime::now(),
        )
        .err(),
        _ => None,
    };
    let (mut actor, without_enrichment) = match (moved || stale.is_some(), request.logout) {
        (false, _) => (request.renewed.clone(), request.enrichment.is_none()),
        (true, false) => {
            let why = stale.unwrap_or(STATE_MOVED);
            return Plan::none(Outcome::Superseded(why.into()));
        }
        (true, true) => {
            info!(target: JOURNAL, "logout of {addr}: policy, actor or its enrichment changed; writing it without re-enrichment");
            (
                logout_without_reauthorization(&stored, policy.policy()),
                true,
            )
        }
    };
    // A fresh identity token, minted for the actor that is written (#63
    // review, PR #19 review): the old one is capped by the authorities the
    // renewal replaced.
    if let Err(e) = request
        .issuer
        .stamp(&mut actor, stored.get_cn().unwrap_or_default())
    {
        return Plan::none(Outcome::Rejected(format!("{e}")));
    }
    let actors = match actor_writes.plan_update(&actor, &asm.policy_service_names()) {
        Ok(actors) => actors,
        Err(e) => return Plan::none(Outcome::Rejected(format!("{e}"))),
    };
    let mut ops = match actor_writes.ops(&actors) {
        Ok(ops) => ops,
        Err(e) => return Plan::none(Outcome::Rejected(format!("{e}"))),
    };
    // Visas follow a namespace change (operator decision, 2026-11-11): a logout revokes those that
    // needed user attributes, and a login can invalidate some through a
    // `never allow` on a user attribute. So does a renewal that lost an
    // attribute value (zl-zipline#265). A logout written without
    // re-enrichment dropped the actor's trusted-service attributes, so what
    // they are now is unknown, and a deny rule on one cannot be judged: it
    // revokes every live visa of the actor instead (unknown means no), and
    // the node asks again. Its core visas and bootstrap visas follow its
    // join, not its attributes ([no_longer_allowed]). An enrichment that
    // shortens the validity held revokes the visas that would outlive it.
    let revoking = visa_writes.filter(|_| revisits.judges || revisits.shortens);
    let visas = if let Some(visa_writes) = revoking {
        let mut revoked = if revisits.judges {
            // The actor as it is written, judged as every end is: the claims
            // it carries over from a provider it did not renew at their held
            // validation, those it renewed as of this renewal.
            let renewed = match &request.enrichment {
                Some(enrichment) if !without_enrichment => enrichment.credentials.as_slice(),
                _ => &[],
            };
            let judged = crate::attr_refresh::judged_renewing(asm, &actor, renewed);
            no_longer_allowed(asm, visa_writes, &judged, vss_port, !without_enrichment)
        } else {
            Vec::new()
        };
        if let Some(enrichment) = request.enrichment.as_ref().filter(|_| !without_enrichment)
            && revisits.shortens
        {
            revoked = super::refresh::and_outliving(
                asm,
                visa_writes,
                revoked,
                enrichment,
                addr,
                vss_port,
            );
        }
        match visa_writes.plan_revocation_of(&revoked) {
            Ok(visas) => Some(visas),
            Err(e) => return Plan::none(Outcome::Rejected(format!("{e}"))),
        }
    } else {
        None
    };
    if let (Some(visa_writes), Some(visas)) = (revoking, &visas) {
        ops.extend(visa_writes.ops(visas));
    }
    Plan {
        outcome: Outcome::Applied,
        actor: Some(actor),
        without_enrichment,
        actors: Some(actors),
        visas,
        ops,
    }
}

/// The live visas of `actor` (as its source or destination) that the current
/// policy no longer allows with `actor` as it is about to be written, and as
/// the caller judged it, and every other actor as memory holds it, judged
/// through the one predicate of freshness: the shape of every recheck of a
/// live visa (a reauthorize, a join, a refresh result, a deadline).
///
/// - The node's core visas (`core_visas::is_core_flow`; those of its VSS
///   connection only at `vss_port`, the port it registered, and none if it
///   registered none) are never revoked here: they follow its join, not its
///   attributes, and nothing renews one revoked.
/// - Unknown means no. When `actor` was not re-enriched (`enriched` false),
///   its trusted-service attributes are unknown; and another stored end that
///   fails the predicate ([crate::attr_refresh::is_fresh]) is unknown. Each
///   such visa is revoked unjudged, except a bootstrap visa, which its
///   peering decides ([revokes]).
/// - The rest are judged, every other end with its credential-borne claims
///   that are not fresh marked expired ([crate::attr_refresh::judged]). A
///   visa that cannot be judged is revoked. A visa whose other actor is not
///   stored (an anonymous AAA actor) is kept, as the sweep keeps it.
pub(super) fn no_longer_allowed(
    asm: &Assembly,
    visa_writes: &HeldVisaWrites<'_>,
    actor: &Actor,
    vss_port: Option<u16>,
    enriched: bool,
) -> Vec<u64> {
    let addr = *actor
        .get_zpr_addr()
        .expect("a written actor has an address");
    let policy = asm.policy_mgr.get_current_snapshot();
    let reader = asm.actor_mgr.actor_reader();
    let now = std::time::SystemTime::now();
    // Whether the stored actor at `at`, another end of a visa, is unknown.
    // One that is not stored, or does not decode, is left to the verdict.
    let unknown = |at: &IpAddr| {
        *at != addr
            && reader
                .get_actor_by_zpr_addr(at)
                .is_ok_and(|other| !crate::attr_refresh::is_fresh(asm, &other, now))
    };
    let actor_at = |at: &IpAddr| -> Result<Option<Actor>, ServiceError> {
        if *at == addr {
            return Ok(Some(actor.clone()));
        }
        match reader.get_actor_by_zpr_addr(at) {
            Ok(other) => Ok(Some(crate::attr_refresh::judged(asm, &other))),
            Err(StoreError::NotFound(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    };
    visa_writes
        .live_visas_of(&addr)
        .into_iter()
        .filter(|(id, metadata)| {
            let bootstrap = metadata.zpl == BOOTSTRAP_VISA_ZPL;
            let core = is_core_flow(asm, &addr, vss_port, metadata);
            let ft = &metadata.five_tuple;
            let known = enriched && !unknown(&ft.source_addr) && !unknown(&ft.dest_addr);
            revokes(bootstrap, core, known, || {
                match visa_verdict(asm, metadata, &policy, actor_at) {
                    Ok(verdict) => Some(verdict),
                    Err(e) => {
                        warn!(target: JOURNAL, "visa {id} of {addr} cannot be judged ({e}); revoking it");
                        None
                    }
                }
            })
        })
        .map(|(id, _)| id)
        .collect()
}

/// Whether a recheck revokes a live visa. A core visa (`core`: on a VS-API
/// or VSS flow) is kept, since it follows the join, unless it is a bootstrap
/// visa (`bootstrap`), which shares the VS-API flow and is decided by its
/// verdict (its peering). Any other visa with an end that is unknown
/// (`enriched` false: an actor written without re-enrichment, or an end
/// that fails the one predicate of freshness) is revoked unjudged: unknown
/// means no. The rest are decided by `verdict`, called only then; `None`
/// (it cannot be judged) revokes.
pub(super) fn revokes(
    bootstrap: bool,
    core: bool,
    enriched: bool,
    verdict: impl FnOnce() -> Option<VisaRecheck>,
) -> bool {
    if core && !bootstrap {
        return false; // it follows the join, not the actor's attributes
    }
    if !enriched && !bootstrap {
        return true; // unknown means no
    }
    !matches!(
        verdict(),
        Some(VisaRecheck::AllowSameRoute | VisaRecheck::SkipUnresolvedActor)
    )
}

/// Bring memory in line with a reauthorize whose commit has landed, and
/// return the written actor. Synchronous: nothing can come between the store
/// and memory.
fn apply(
    asm: &Assembly,
    request: &Reauthorize,
    plan: Plan,
    position: u64,
    actor_writes: &HeldActorWrites,
    visa_writes: Option<&HeldVisaWrites<'_>>,
) -> Actor {
    if let Some(actors) = plan.actors {
        for _ in 0..actors.rejected_claims() {
            asm.counters.incr(CounterType::HostnameClaimRejected);
        }
        actor_writes.apply(actors);
    }
    if let (Some(visa_writes), Some(visas)) = (visa_writes, plan.visas) {
        visa_writes.apply(visas);
    }
    let actor = plan.actor.expect("an applied reauthorize has its actor");
    let addr = *actor
        .get_zpr_addr()
        .expect("a reauthorized actor has an address");
    match (&request.enrichment, plan.without_enrichment) {
        // What it holds from the trusted services is the renewal's
        // enrichment (`crate::freshness`), which settles its deadline.
        (Some(enrichment), false) => {
            asm.freshness.accept(addr, enrichment);
            super::refresh::settle(asm, &actor);
        }
        // A logout written without re-enrichment kept what it held from
        // the trusted services, fetched for the identities it had before the
        // logout (#63 review). Its commit revoked every visa of the actor;
        // what it holds from them is unknown from this position on, until a
        // refresh fetches it again.
        _ => {
            for service in asm.policy_mgr.get_current_snapshot().trusted_services() {
                asm.freshness
                    .invalidate(addr, service.get_source_id(), position);
            }
        }
    }
    actor
}

#[cfg(test)]
mod tests {
    //! The reauthorize on the applier, for a Zode's own logout and a no-op
    //! renewal: whole or absent across a crash at each step, a lost reply, a
    //! cancelled caller, one landing for a retried identity, the mark over
    //! the actor while it is planned, and the plan's checks of the state the
    //! renewal was prepared against.
    use super::*;
    use crate::assembly::tests::{new_assembly_on_db, new_assembly_with_event_rx_and_db};
    use crate::connection_control::ConnectionControl;
    use crate::connection_control::tests::{
        OIDC_LIFETIME_SECS, create_zode_files_visa, create_zode_files_visa_read_at,
        create_zode_visa_as, create_zode_visa_read_at, has_user_attrs, make_zode_oidc_policy_full,
        zode_fixture_on, zode_login, zode_logout,
    };
    use crate::db::{FakeDb, FaultMode};
    use crate::visareq_worker::race_gate;
    use openssl::pkey::{PKey, Private};
    use std::net::SocketAddr;
    use std::time::Duration;

    /// A Zode logged in on a fake store, with a visa to `files` that its login
    /// allows: the visa service, its store, the Zode's connection control,
    /// address, key and CN, and the visa's id.
    struct LoggedIn {
        asm: Arc<Assembly>,
        db: Arc<FakeDb>,
        cc: Arc<ConnectionControl>,
        addr: IpAddr,
        privkey: PKey<Private>,
        cn: String,
        visa: u64,
    }

    impl LoggedIn {
        /// Log in the Zode `cn` and have it granted its `files` visa.
        async fn new(cn: &str) -> Self {
            let (asm, event_rx, db) = new_assembly_with_event_rx_and_db(None).await;
            std::mem::forget(event_rx);
            let (asm, cc, addr, privkey) = zode_fixture_on(Arc::new(asm), cn).await;
            zode_login(&asm, &cc, addr, &privkey, cn).await;
            let visa = create_zode_files_visa(&asm, addr).await;
            LoggedIn {
                asm,
                db,
                cc: Arc::new(cc),
                addr,
                privkey,
                cn: cn.to_string(),
                visa,
            }
        }

        /// Log the Zode out in a task of its own.
        fn spawn_logout(&self) -> tokio::task::JoinHandle<Actor> {
            let (asm, cc, privkey, cn) = (
                self.asm.clone(),
                self.cc.clone(),
                self.privkey.clone(),
                self.cn.clone(),
            );
            let addr = self.addr;
            tokio::spawn(async move { zode_logout(&asm, &cc, addr, &privkey, &cn).await })
        }

        /// Park the logout at `point` and return the gate's resume handle.
        async fn park_logout_at(
            &self,
            point: race_gate::Point,
        ) -> (tokio::task::JoinHandle<Actor>, Arc<tokio::sync::Notify>) {
            let (parked, resume) = race_gate::arm(self.addr, point);
            let logout = self.spawn_logout();
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the logout must reach the gate");
            race_gate::disarm(&self.addr);
            (logout, resume)
        }
    }

    /// What `asm` holds of the Zode's logout: whether its actor still has the
    /// user's attributes, and whether the `files` visa is revoked.
    async fn held(asm: &Assembly, addr: IpAddr, visa: u64) -> (bool, bool) {
        let actor = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .expect("the Zode stays connected");
        let revoked = asm
            .visa_mgr
            .get_pending_revoke_visa_ids_for_node(&addr)
            .await
            .unwrap();
        (has_user_attrs(&actor), revoked == vec![visa])
    }

    /// A logout "crashed" at each step and restarted on the same store is
    /// there whole (logged out, its visa revoked) or not at all.
    #[tokio::test]
    async fn test_a_crash_leaves_the_logout_whole_or_absent() {
        for (cn, point, expected) in [
            ("zode-357r1.zpr", race_gate::Point::AfterPlan, (true, false)),
            (
                "zode-357r2.zpr",
                race_gate::Point::AfterCommit,
                (false, true),
            ),
            (
                "zode-357r3.zpr",
                race_gate::Point::AfterApply,
                (false, true),
            ),
        ] {
            let z = LoggedIn::new(cn).await;
            let (_parked_logout, _resume) = z.park_logout_at(point).await;
            let (restarted, _rx) = new_assembly_on_db(z.db.clone()).await;
            assert_eq!(
                held(&restarted, z.addr, z.visa).await,
                expected,
                "{point:?}"
            );
        }
    }

    /// A logout whose commit reply is lost lands once: logged out with its
    /// visa revoked, in memory and after a restart.
    #[tokio::test]
    async fn test_a_logout_with_a_lost_reply_lands_once() {
        let z = LoggedIn::new("zode-357r4.zpr").await;
        let position = z.asm.journal.position();
        z.db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
        z.spawn_logout().await.unwrap();
        assert_eq!(z.asm.journal.position(), position + 1, "one commit");
        assert_eq!(held(&z.asm, z.addr, z.visa).await, (false, true));
        let (restarted, _rx) = new_assembly_on_db(z.db.clone()).await;
        assert_eq!(held(&restarted, z.addr, z.visa).await, (false, true));
    }

    /// A logout whose caller goes away once it is queued is carried out
    /// whole: the applier does not depend on the caller.
    #[tokio::test]
    async fn test_a_cancelled_logout_is_carried_out() {
        let z = LoggedIn::new("zode-357r5.zpr").await;
        let (logout, resume) = z.park_logout_at(race_gate::Point::AfterPlan).await;
        logout.abort();
        let _ = logout.await;
        resume.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            while held(&z.asm, z.addr, z.visa).await != (false, true) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the cancelled logout lands");
    }

    /// A logout on a Zode marks the Zode's own visas only: a visa between two
    /// other actors routed through the Zode as transit is not overlapped, so
    /// an actor's login or logout never refuses traffic it merely carries.
    #[tokio::test]
    async fn test_a_logout_on_a_transit_zode_refuses_no_visa_through_it() {
        let z = LoggedIn::new("zode-359t1.zpr").await;
        let reading = z.asm.journal.mark.read();
        let (x, y): (IpAddr, IpAddr) = (
            "fd5a:5052::3591".parse().unwrap(),
            "fd5a:5052::3592".parse().unwrap(),
        );
        let (logout, resume) = z.park_logout_at(race_gate::Point::AfterPlan).await;
        let path = [x, z.addr, y];
        let through = crate::journal::mark::VisaReach {
            endpoints: &[x, y],
            path: &path,
        };
        assert!(!z.asm.journal.mark.overlapped(reading.start(), through));
        let own = crate::journal::mark::VisaReach {
            endpoints: &[z.addr, y],
            path: &path[1..],
        };
        assert!(z.asm.journal.mark.overlapped(reading.start(), own));
        resume.notify_one();
        logout.await.unwrap();
    }

    /// A visa of the Zode decided before its logout's plan read the visa set,
    /// and stored once the logout has applied, is refused: the mark is up
    /// over the Zode's address from before that read until the apply. (It
    /// cannot be stored in between: the applier holds the visa writes.)
    #[tokio::test]
    async fn test_a_visa_decided_across_the_logout_is_refused() {
        let z = LoggedIn::new("zode-357r6.zpr").await;
        // Held as a visa request holds it: the mark remembers what ends meanwhile.
        let reading = z.asm.journal.mark.read();
        let start = reading.start();
        let (logout, resume) = z.park_logout_at(race_gate::Point::AfterPlan).await;
        let store = tokio::spawn({
            let asm = z.asm.clone();
            let addr = z.addr;
            async move { create_zode_files_visa_read_at(&asm, addr, start).await }
        });
        resume.notify_one();
        logout.await.unwrap();
        assert!(
            store.await.unwrap().is_err(),
            "the visa escaped the logout's revocation"
        );
        drop(reading);
    }

    /// A no-op renewal of the Zode's stored actor, prepared from it now.
    fn renewal_of(asm: &Assembly, addr: IpAddr) -> Reauthorize {
        let actor = asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&addr)
            .unwrap();
        Reauthorize::new(
            actor.clone(),
            actor,
            None,
            false,
            Some(Enrichment::default()),
            false,
            asm.cc.ident.clone(),
        )
    }

    /// A renewal whose enrichment was asked for other lookup identities than
    /// the actor's anchors give at its apply is refused and writes nothing:
    /// every operation that writes an enrichment applies the one predicate,
    /// not only the refresh.
    #[tokio::test]
    async fn test_a_renewal_enriched_for_other_identities_is_refused() {
        let z = LoggedIn::new("zode-g443r.zpr").await;
        crate::test_helpers::register_ts(&z.asm, &[]);
        let mut request = renewal_of(&z.asm, z.addr);
        request.enrichment = Some(crate::test_helpers::enriched_for_another(&z.asm));
        let outcome = reauthorize(&z.asm, OpId::mint(), request, z.addr, None)
            .await
            .unwrap();
        assert!(
            matches!(outcome, Err(Outcome::Superseded(_))),
            "{outcome:?}"
        );
        assert!(
            !crate::test_helpers::fresh(&z.asm, &z.addr),
            "an enrichment for other identities made the actor fresh"
        );
    }

    /// A retry with the same identity gets the first outcome and writes
    /// nothing more.
    #[tokio::test]
    async fn test_a_reauthorize_retried_with_the_same_identity_lands_once() {
        let z = LoggedIn::new("zode-357r7.zpr").await;
        let position = z.asm.journal.position();
        let op = Operation::new(
            OpKind::Reauthorize(renewal_of(&z.asm, z.addr)),
            Requester::Node(z.addr),
        );
        let first = z.asm.journal.submit(&z.asm, op.clone()).await.unwrap();
        let again = z.asm.journal.submit(&z.asm, op).await.unwrap();
        assert_eq!(first.outcome, Outcome::Applied);
        assert_eq!(again, first, "the retry gets the first outcome");
        assert_eq!(z.asm.journal.position(), position + 1, "one commit");
    }

    /// A renewal prepared in a session that has ended since is superseded
    /// and writes nothing.
    #[tokio::test]
    async fn test_a_renewal_of_an_ended_session_is_superseded() {
        let z = LoggedIn::new("zode-357r8.zpr").await;
        let mut request = renewal_of(&z.asm, z.addr);
        request
            .loaded
            .add_attribute(
                libeval::attribute::Attribute::builder(libeval::attribute::key::SESSION)
                    .value("an ended session"),
            )
            .unwrap();
        let before = z.db.dump(&["actor:"]);
        let outcome = reauthorize(&z.asm, OpId::mint(), request, z.addr, None)
            .await
            .unwrap();
        assert_eq!(
            outcome.unwrap_err(),
            Outcome::Superseded(SESSION_ENDED.into())
        );
        assert_eq!(z.db.dump(&["actor:"]), before);
    }

    /// A login or renewal prepared from an actor that changed since, or for a
    /// node's own actor under a policy no longer current, is superseded and
    /// writes nothing: the node retries under the new state (zl-zipline#247).
    #[tokio::test]
    async fn test_a_renewal_over_moved_state_is_superseded() {
        let z = LoggedIn::new("zode-357r9.zpr").await;
        let mut changed = renewal_of(&z.asm, z.addr);
        changed
            .loaded
            .add_attribute(
                libeval::attribute::Attribute::builder("device.clearance").value("secret"),
            )
            .unwrap();
        let mut moved = renewal_of(&z.asm, z.addr);
        moved.prepared_vinst = Some(z.asm.policy_mgr.get_current_snapshot().vinst() + 1);
        let before = z.db.dump(&["actor:"]);
        for request in [changed, moved] {
            let outcome = reauthorize(&z.asm, OpId::mint(), request, z.addr, None)
                .await
                .unwrap();
            assert_eq!(
                outcome.unwrap_err(),
                Outcome::Superseded(STATE_MOVED.into())
            );
        }
        assert_eq!(z.db.dump(&["actor:"]), before);
    }

    /// A logout prepared from an actor that changed since is never refused,
    /// which would leave the login in place: it writes the stored actor
    /// reduced, and revokes what the login allowed.
    #[tokio::test]
    async fn test_a_logout_over_a_changed_actor_reduces_the_stored_one() {
        let z = LoggedIn::new("zode-357r10.zpr").await;
        let mut request = renewal_of(&z.asm, z.addr);
        request
            .loaded
            .add_attribute(
                libeval::attribute::Attribute::builder("device.clearance").value("secret"),
            )
            .unwrap();
        request.logout = true;
        request.namespace_changed = true;
        reauthorize(&z.asm, OpId::mint(), request, z.addr, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(held(&z.asm, z.addr, z.visa).await, (false, true));
    }

    /// A logout written without re-enrichment (its policy re-run failed, or
    /// the actor or the policy moved) dropped the actor's trusted-service
    /// attributes, so what they are now is unknown. It revokes every live
    /// visa of the actor rather than judging them on the attributes left:
    /// unknown means no. Here the `files` visa is allowed only while the
    /// trusted-service attribute `device.quarantined` is not `true`; judged
    /// without that attribute it would be kept. The Zode's core visas (its
    /// VS-API flow, and its VSS flow at the port it registered) follow its
    /// join, not its attributes, and are kept, so the Zode keeps its control
    /// channel. Other flows to or from the visa service's address are not
    /// core visas, and are revoked: a VSS-shaped flow counts only at the
    /// registered port.
    #[tokio::test]
    async fn test_a_logout_without_re_enrichment_revokes_every_visa_of_the_actor() {
        use libeval::eval_result::Direction::{Forward, Reverse};
        for (cn, moved) in [("zode-357r11.zpr", true), ("zode-357r12.zpr", false)] {
            let (asm, event_rx, _db) = new_assembly_with_event_rx_and_db(None).await;
            std::mem::forget(event_rx);
            let (asm, _cc, addr, privkey) = zode_fixture_on(Arc::new(asm), cn).await;
            asm.policy_mgr
                .update_policy_from_container_bytes(make_zode_oidc_policy_full(
                    cn,
                    &privkey.public_key_to_der().unwrap(),
                    None,
                    OIDC_LIFETIME_SECS,
                    None,
                    Some("device.quarantined"),
                ))
                .await
                .expect("the policy installs");
            let mut stored = asm
                .actor_mgr
                .actor_reader()
                .get_actor_by_zpr_addr(&addr)
                .unwrap();
            stored
                .add_attribute(
                    libeval::attribute::AttributeSource::new("hr")
                        .builder("device.quarantined")
                        .expires_in(Duration::from_secs(600))
                        .value("false"),
                )
                .unwrap();
            asm.actor_mgr
                .update_actor(&stored, &Default::default())
                .await
                .unwrap();
            let visa = create_zode_files_visa(&asm, addr).await;
            // The Zode's VS-API request flow, its VSS flow at the port it
            // registered and its replies on that flow (core visas), and three
            // flows that are not: one to the visa service's address, one from
            // it to another port of the Zode, and replies from that port.
            let vss_port = 9877;
            let registered = SocketAddr::new(addr, vss_port);
            asm.state_db
                .atomic_pipeline(&[crate::db::NodeRepo::vss_op(&addr, &registered).unwrap()])
                .await
                .unwrap();
            let vs_addr = asm.config.get_vs_addr();
            let vsapi_port = asm
                .config
                .core
                .vsapi_port
                .unwrap_or(crate::config::VSAPI_PORT);
            let generation = asm.journal.mark.read().start();
            let mut to_vs = Vec::new();
            let flows = [
                ((addr, 0), (vs_addr, vsapi_port), Forward),
                ((vs_addr, 0), (addr, vss_port), Forward),
                ((addr, vss_port), (vs_addr, 38337), Reverse),
                ((addr, 40000), (vs_addr, 5002), Forward),
                ((vs_addr, 0), (addr, vss_port + 1), Forward),
                ((addr, vss_port + 1), (vs_addr, 38337), Reverse),
            ];
            for (from, to, direction) in flows {
                let stored = create_zode_visa_as(&asm, addr, from, to, "", direction, generation)
                    .await
                    .expect("the visa is stored");
                to_vs.push(stored.visa.issuer_id);
            }
            let [vsapi, vss, reply, other, not_vss, not_vss_reply] = to_vs[..] else {
                unreachable!()
            };

            let mut request = renewal_of(&asm, addr);
            request.logout = true;
            request.namespace_changed = true;
            if moved {
                // Prepared from an actor that changed since: the plan reduces
                // the stored one.
                request
                    .loaded
                    .add_attribute(
                        libeval::attribute::Attribute::builder("device.clearance").value("secret"),
                    )
                    .unwrap();
            } else {
                // The caller's policy re-run failed: it reduced the actor.
                request.renewed = logout_without_reauthorization(
                    &request.loaded,
                    asm.policy_mgr.get_current_snapshot().policy(),
                );
                request.enrichment = None;
            }
            reauthorize(&asm, OpId::mint(), request, addr, None)
                .await
                .unwrap()
                .unwrap();
            let revoked = asm
                .visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap();
            assert!(revoked.contains(&visa), "moved: {moved}: visa kept");
            assert!(
                !revoked.contains(&vsapi),
                "moved: {moved}: VS-API visa revoked"
            );
            assert!(!revoked.contains(&vss), "moved: {moved}: VSS visa revoked");
            assert!(
                !revoked.contains(&reply),
                "moved: {moved}: VSS reply visa revoked"
            );
            assert!(
                revoked.contains(&not_vss_reply),
                "moved: {moved}: reply visa of an unregistered port kept"
            );
            assert!(
                revoked.contains(&not_vss),
                "moved: {moved}: unregistered port kept"
            );
            assert!(
                revoked.contains(&other),
                "moved: {moved}: visa to the VS kept"
            );
        }
    }

    /// A renewal that keeps the actor's namespace and every attribute value
    /// can revoke nothing, so it puts up no mark: a visa request of the actor
    /// that overlaps it is not refused.
    #[tokio::test]
    async fn test_a_renewal_that_can_revoke_nothing_refuses_no_visa_request() {
        let z = LoggedIn::new("zode-357r13.zpr").await;
        let reading = z.asm.journal.mark.read();
        let start = reading.start();
        let renewal = renewal_of(&z.asm, z.addr);
        reauthorize(&z.asm, OpId::mint(), renewal, z.addr, None)
            .await
            .unwrap()
            .unwrap();
        assert!(
            create_zode_files_visa_read_at(&z.asm, z.addr, start)
                .await
                .is_ok(),
            "the renewal refused an overlapping visa request"
        );
        drop(reading);
    }

    /// A renewal that can revoke nothing holds no visa write across its
    /// commit: a visa write waits for no such renewal.
    #[tokio::test]
    async fn test_a_renewal_that_can_revoke_nothing_holds_no_visa_write() {
        let z = LoggedIn::new("zode-357r15.zpr").await;
        let renewal = renewal_of(&z.asm, z.addr);
        let (parked, resume) = race_gate::arm(z.addr, race_gate::Point::AfterPlan);
        let renewing = tokio::spawn({
            let (asm, addr) = (z.asm.clone(), z.addr);
            async move { reauthorize(&asm, OpId::mint(), renewal, addr, None).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the renewal must reach its plan");
        race_gate::disarm(&z.addr);
        let free = tokio::time::timeout(Duration::from_secs(1), z.asm.visa_mgr.hold_visa_writes())
            .await
            .is_ok();
        resume.notify_one();
        assert!(renewing.await.unwrap().unwrap().is_ok());
        assert!(
            free,
            "a visa write waited for a renewal that can revoke nothing"
        );
    }

    /// A bootstrap visa has the same flow as the VS-API pair. It is not kept
    /// as a core visa: a reauthorize that judges the actor's visas judges it
    /// by its peering, and revokes it when no peering authorizes it (this
    /// Zode's policy declares none).
    #[tokio::test]
    async fn test_a_bootstrap_visa_on_a_vsapi_flow_is_judged_by_its_peering() {
        let z = LoggedIn::new("zode-357r14.zpr").await;
        let vs_addr = z.asm.config.get_vs_addr();
        let vsapi_port = z
            .asm
            .config
            .core
            .vsapi_port
            .unwrap_or(crate::config::VSAPI_PORT);
        let generation = z.asm.journal.mark.read().start();
        let bootstrap = create_zode_visa_read_at(
            &z.asm,
            z.addr,
            (z.addr, 0),
            (vs_addr, vsapi_port),
            BOOTSTRAP_VISA_ZPL,
            generation,
        )
        .await
        .expect("the bootstrap visa is stored")
        .visa
        .issuer_id;
        z.spawn_logout().await.unwrap();
        let revoked = z
            .asm
            .visa_mgr
            .get_pending_revoke_visa_ids_for_node(&z.addr)
            .await
            .unwrap();
        assert!(revoked.contains(&bootstrap), "kept as a core visa");
    }

    /// The node's replies on the visa service's VSS connection to it travel
    /// under a visa the node asked for, `node:VSS -> vs:<port>`. A recheck
    /// keeps it as it keeps the VSS visa: revoked, the node could no longer
    /// acknowledge a push, nor receive the revocation if another node on the
    /// path handles it first. A visa for requests from the same port is no
    /// part of that connection, so it is revoked.
    #[tokio::test]
    async fn test_a_recheck_keeps_the_visa_for_replies_on_the_vss_connection() {
        use crate::core_visas::tests::{VSS_PORT, build_net};
        use crate::visareq_worker::{VisaDecision, request_visa_wait_response};
        use libeval::eval_result::Direction;

        let (asm, _relay, zode) = build_net().await;
        let vs_addr = asm.config.get_vs_addr();
        // The port the visa service dialed from: a visa's metadata keeps it.
        let dialed_from = 38337;
        let reply = zpr::vsapi_types::PacketDesc::new_tcp(
            &zode.to_string(),
            &vs_addr.to_string(),
            VSS_PORT,
            dialed_from,
        )
        .unwrap();
        let VisaDecision::Allow(reply, _) = request_visa_wait_response(
            &asm,
            &zode,
            reply,
            asm.journal.mark.read(),
            crate::config::DEFAULT_VISA_REQ_TIMEOUT,
        )
        .await
        .unwrap() else {
            panic!("policy allows the node's replies on the VSS connection");
        };
        let metadata = asm
            .visa_mgr
            .get_visa_metadata_by_id(reply.issuer_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(metadata.direction, Direction::Reverse, "a reply visa");
        assert_eq!(metadata.five_tuple.dest_port, dialed_from);
        let request = create_zode_visa_read_at(
            &asm,
            zode,
            (zode, VSS_PORT),
            (vs_addr, dialed_from),
            "",
            asm.journal.mark.read().start(),
        )
        .await
        .expect("the visa is stored");

        let actor = asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&zode)
            .unwrap();
        let writes = asm.visa_mgr.hold_visa_writes().await;
        let revoked = no_longer_allowed(&asm, &writes, &actor, Some(VSS_PORT), false);
        assert!(
            revoked.contains(&request.visa.issuer_id),
            "a visa for requests from the VSS port is kept"
        );
        assert!(
            !revoked.contains(&reply.issuer_id),
            "the visa for replies on the VSS connection is revoked"
        );
    }

    /// The decision per visa: a core visa is kept whatever its verdict, even
    /// one that would revoke it, and with or without re-enrichment, and its
    /// verdict is not asked for; a bootstrap visa on a core flow follows its
    /// verdict; without re-enrichment any other visa is revoked unjudged; a
    /// visa that cannot be judged is revoked.
    #[test]
    fn test_the_revoke_decision_keeps_core_visas_whatever_their_verdict() {
        use VisaRecheck::{AllowSameRoute, Revoke};
        let unasked = || -> Option<VisaRecheck> { panic!("the verdict was asked for") };
        for enriched in [true, false] {
            assert!(!revokes(false, true, enriched, unasked), "core kept");
            assert!(
                revokes(true, true, enriched, || Some(Revoke)),
                "bootstrap revoked"
            );
            assert!(
                !revokes(true, true, enriched, || Some(AllowSameRoute)),
                "bootstrap kept"
            );
        }
        assert!(revokes(false, false, false, unasked), "unknown means no");
        assert!(revokes(false, false, true, || Some(Revoke)));
        assert!(!revokes(false, false, true, || Some(AllowSameRoute)));
        assert!(revokes(false, false, true, || None), "cannot be judged");
    }

    /// A logout is never refused for an unreadable VSS registration: the
    /// node then counts as having registered no VSS, so nothing is exempt as
    /// its VSS visa, and the logout lands.
    #[tokio::test]
    async fn test_an_unreadable_vss_registration_does_not_refuse_a_logout() {
        let z = LoggedIn::new("zode-357r15.zpr").await;
        // The registration's key, with a value that does not decode.
        let any = SocketAddr::new(z.addr, 9877);
        let Ok(DbOp::SetBin { key, .. }) = NodeRepo::vss_op(&z.addr, &any) else {
            unreachable!("a VSS registration is a binary set")
        };
        let value = b"not a registration".to_vec();
        z.asm
            .state_db
            .atomic_pipeline(&[DbOp::SetBin { key, value }])
            .await
            .unwrap();
        let actor = z.spawn_logout().await.unwrap();
        assert!(!has_user_attrs(&actor), "the logout did not land");
    }

    /// The denylist race, on a renewal (zl-zipline#358): an add that lands
    /// while a renewal is prepared removes the actor, and the renewal is
    /// refused and puts nothing back. An entry the add finds no actor for (a
    /// restart loaded it with an actor it admitted) refuses the renewal in
    /// its plan.
    #[tokio::test]
    async fn test_a_denylist_add_before_a_renewal_refuses_it() {
        let z = LoggedIn::new("zode-358d1.zpr").await;
        let request = renewal_of(&z.asm, z.addr);
        crate::test_helpers::denylist(&z.asm, &z.cn).await;
        let outcome = reauthorize(&z.asm, OpId::mint(), request, z.addr, None)
            .await
            .unwrap();
        assert!(outcome.is_err(), "{outcome:?}");
        assert!(
            z.asm
                .actor_mgr
                .get_actor_by_zpr_addr(&z.addr)
                .await
                .unwrap()
                .is_none()
        );

        let z = LoggedIn::new("zode-358d2.zpr").await;
        z.asm.denylist.apply_add(&z.cn, 7);
        let outcome = reauthorize(
            &z.asm,
            OpId::mint(),
            renewal_of(&z.asm, z.addr),
            z.addr,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            outcome.unwrap_err(),
            Outcome::Rejected("not authorized".into())
        );
    }

    /// The denylist race, on a renewal: an add that comes after the renewal
    /// removes the actor in the add's own commit.
    #[tokio::test]
    async fn test_a_denylist_add_after_a_renewal_removes_the_actor_in_its_commit() {
        let z = LoggedIn::new("zode-358d3.zpr").await;
        reauthorize(
            &z.asm,
            OpId::mint(),
            renewal_of(&z.asm, z.addr),
            z.addr,
            None,
        )
        .await
        .unwrap()
        .unwrap();
        let before = z.asm.journal.position();
        let added = crate::test_helpers::denylist(&z.asm, &z.cn).await;
        assert_eq!(added.position, before + 1, "one commit");
        assert!(
            z.asm
                .actor_mgr
                .get_actor_by_zpr_addr(&z.addr)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            z.asm
                .visa_mgr
                .get_visa_by_id(z.visa)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// The denylist race, on a renewal: a renewal whose caller went away
    /// after its commit is still removed by a later add.
    #[tokio::test]
    async fn test_a_renewal_whose_caller_went_away_is_removed_by_a_later_add() {
        let z = LoggedIn::new("zode-358d4.zpr").await;
        let (parked, resume) = race_gate::arm(z.addr, race_gate::Point::AfterCommit);
        let caller = tokio::spawn({
            let (asm, addr) = (z.asm.clone(), z.addr);
            let request = renewal_of(&asm, addr);
            async move { reauthorize(&asm, OpId::mint(), request, addr, None).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the renewal must reach its commit");
        race_gate::disarm(&z.addr);
        caller.abort();
        resume.notify_one();
        // Queued behind the renewal: the applier finishes the renewal first.
        crate::test_helpers::denylist(&z.asm, &z.cn).await;
        assert!(
            z.asm
                .actor_mgr
                .get_actor_by_zpr_addr(&z.addr)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// A Zode under `fd5a:5052:b8:<n>::/64`, which no other test uses (race
    /// gates are keyed by address), joined with its relay and holding a
    /// login nonce: the harness, the nodes, and the nonce.
    async fn oidc_zode(
        n: u8,
    ) -> (
        crate::test_harness::Harness,
        crate::test_harness::Net,
        std::rc::Rc<Vec<crate::test_harness::NodeConn>>,
        String,
    ) {
        use crate::test_harness::{Harness, Net};
        let net = Net::new()
            .node("relay", &format!("fd5a:5052:b8:{n}::1"))
            .node("zode", &format!("fd5a:5052:b8:{n}::7"))
            .link("relay", "zode")
            .transit("relay")
            .oidc("google", &["hd -> user.domain"], &["sub"]);
        let h = Harness::start(&net).await;
        let nodes = std::rc::Rc::new(h.join_all(&net, &["relay", "zode"]).await);
        let nonce = nodes[1].login_nonce().await.unwrap().nonce;
        (h, net, nodes, nonce)
    }

    /// A login whose call is cancelled during its preparation (the node's
    /// timeout: its nonce reserved, its token not yet validated) hands the
    /// nonce back, so the node's retry with the same `opId` and the same
    /// blobs runs as a first try and lands, once.
    #[tokio::test]
    async fn test_a_login_cancelled_in_its_preparation_lands_on_retry() {
        use crate::test_harness::{local, new_op_id, oidc_claims, oidc_login_blob};
        local(async {
            let (h, net, nodes, nonce) = oidc_zode(1).await;
            let zode = nodes[1].addr;
            let blobs = || {
                vec![
                    net.n("zode").ss_blob(),
                    oidc_login_blob(oidc_claims("alice"), &nonce),
                ]
            };
            let op_id = new_op_id();
            let position = h.asm.journal.position();

            let (parked, _resume) = race_gate::arm(zode, race_gate::Point::BeforeReauthValidation);
            let first = tokio::task::spawn_local({
                let (nodes, blobs) = (nodes.clone(), blobs());
                async move { nodes[1].reauthorize_as(op_id, blobs).await }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the login must reach its validation");
            race_gate::disarm(&zode);
            first.abort(); // the node times out: its call is cancelled
            let _ = first.await;

            let answer = tokio::time::timeout(
                Duration::from_secs(10),
                nodes[1].reauthorize_as(op_id, blobs()),
            )
            .await
            .expect("the retry is answered")
            .expect("the retry logs in");
            assert_eq!(answer.zpr_addr, zode);
            assert_eq!(h.asm.journal.position(), position + 1, "one commit");
            assert_eq!(h.attr(zode, "user.domain").await, vec!["example.com"]);
        })
        .await;
    }

    /// A login refused in its preparation (a token that does not validate)
    /// spends its nonce: a retry with the same nonce, under the same `opId`
    /// or a new one, is refused, and neither commits.
    #[tokio::test]
    async fn test_a_login_refused_in_its_preparation_spends_its_nonce() {
        use crate::test_harness::{local, new_op_id, oidc_claims, oidc_login_blob};
        local(async {
            let (h, net, nodes, nonce) = oidc_zode(2).await;
            let mut expired = oidc_claims("alice");
            expired["exp"] = serde_json::json!(1);
            let position = h.asm.journal.position();
            let op_id = new_op_id();
            let refused = nodes[1]
                .reauthorize_as(
                    op_id,
                    vec![net.n("zode").ss_blob(), oidc_login_blob(expired, &nonce)],
                )
                .await;
            assert!(
                refused.is_err(),
                "the expired token is refused: {refused:?}"
            );

            for id in [op_id, new_op_id()] {
                let good = vec![
                    net.n("zode").ss_blob(),
                    oidc_login_blob(oidc_claims("alice"), &nonce),
                ];
                let retry = nodes[1].reauthorize_as(id, good).await;
                assert!(retry.is_err(), "the spent nonce is refused: {retry:?}");
            }
            assert_eq!(h.asm.journal.position(), position, "no commit");
        })
        .await;
    }

    /// A login whose call is cancelled after it was handed to the journal
    /// (its nonce spent, its operation parked after the plan), and which the
    /// node retries with the same `opId` and blobs, lands once: the retry
    /// joins the pending operation rather than checking its spent nonce
    /// again, and is answered with its outcome.
    #[tokio::test]
    async fn test_a_login_retried_with_the_same_op_id_lands_once() {
        use crate::test_harness::{local, new_op_id, oidc_claims, oidc_login_blob};
        local(async {
            let (h, net, nodes, nonce) = oidc_zode(3).await;
            let zode = nodes[1].addr;
            let blobs = || {
                vec![
                    net.n("zode").ss_blob(),
                    oidc_login_blob(oidc_claims("alice"), &nonce),
                ]
            };
            let op_id = new_op_id();
            let position = h.asm.journal.position();
            let send = || {
                let (nodes, blobs) = (nodes.clone(), blobs());
                tokio::task::spawn_local(async move { nodes[1].reauthorize_as(op_id, blobs).await })
            };

            let (parked, resume) = race_gate::arm(zode, race_gate::Point::AfterPlan);
            let first = send();
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the login must reach the journal's plan");
            race_gate::disarm(&zode);
            first.abort(); // the node times out: its call is cancelled
            let _ = first.await;

            let retry = send();
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(!retry.is_finished(), "the retry waits for the parked login");
            resume.notify_one();

            let answer = tokio::time::timeout(Duration::from_secs(10), retry)
                .await
                .expect("the retry is answered once the login applies")
                .unwrap()
                .expect("the retry gets the login's outcome");
            assert_eq!(answer.zpr_addr, zode);
            assert_eq!(h.asm.journal.position(), position + 1, "one commit");
            assert_eq!(h.attr(zode, "user.domain").await, vec!["example.com"]);

            let spent = nodes[1].reauthorize_as(new_op_id(), blobs()).await;
            assert!(
                spent.is_err(),
                "the nonce was spent at the handover: {spent:?}"
            );
            let again = nodes[1].reauthorize_as(op_id, Vec::new()).await.unwrap();
            assert_eq!(again.auth_expires, answer.auth_expires, "a later retry too");
            assert_eq!(h.asm.journal.position(), position + 1);
        })
        .await;
    }
}
