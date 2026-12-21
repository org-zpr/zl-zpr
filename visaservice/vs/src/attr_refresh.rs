//! The housekeeper's attribute refresh (`docs/VS_CONTROL_JOURNAL.md`,
//! "Attribute refresh"; org-zpr/zl-zipline#360), and the one predicate of
//! an actor's freshness ([is_fresh]).
//!
//! The only source of attribute refreshes. An actor is due for one when it
//! is not fresh ([crate::freshness]), or its enrichment holds for less than
//! [ATTRIBUTE_REFRESH_AHEAD] ([due]). The refresher enriches the actor
//! ([crate::trusted_services::enrich]): it asks every queryable trusted
//! service by the lookup identities of the actor's anchors, never with a
//! credential-borne one that is expired or not fresh, and queues the result
//! as an operation ([crate::journal::refresh]); it never writes an actor.
//! The visa service's own actor is never refreshed ([never_looked_up]). In
//! priority order it refreshes:
//!
//! 1. actors the visa path nudged ([Refresher::nudge]);
//! 2. actors with a live visa;
//! 3. idle actors.
//!
//! The last two come from a scan of every actor, every [SCAN_PERIOD]. An
//! actor's refresh takes a slot in each queryable service, and starts only
//! when each has one: at most the configured cap of refreshes per service is
//! in flight ([crate::config::VSConfig::refresh_cap]), and at most one per
//! actor, so a burst of nudges for an actor gives one refresh. A refresh
//! that fails is retried with backoff, from [BACKOFF_MIN] doubling to
//! [BACKOFF_MAX]; until a later one succeeds, the actor is unknown.
//!
//! OIDC claims are not refreshed here: they cannot be queried, and only a
//! renewal replaces them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use futures::FutureExt;
use libeval::actor::Actor;
use libeval::attribute::Attribute;
use libeval::policy::Policy;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::assembly::Assembly;
use crate::config::ATTRIBUTE_REFRESH_AHEAD;
use crate::connection_control::actor_session;
use crate::freshness::{Current, Enrichment, Identity, PAST_VALIDITY, UNDECLARED_CREDENTIALS};
use crate::journal::{self, Outcome, Refresh, Requester};
use crate::logging::targets::VREQ;
use crate::policy_mgr::PolicySnapshot;
use crate::trusted_services::{
    TrustedServiceInterface, anchor_identities, enrich, is_anchor, is_credential_borne,
};

/// How often the refresher reads every actor for refreshes due ahead of
/// expiry and for unknown actors nobody nudged.
pub const SCAN_PERIOD: Duration = Duration::from_secs(5);

/// The first retry delay of a failed refresh.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);

/// The longest retry delay of a refresh that keeps failing.
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// The visa path's handle on the refresher: the actors it nudged, in the
/// order it nudged them. One per visa service, in the [Assembly] as
/// `refresher`.
#[derive(Default)]
pub struct Refresher {
    nudged: Mutex<Nudged>,
    notify: tokio::sync::Notify,
}

/// The actors nudged and not yet settled: in the order they were nudged,
/// and as a set, so a nudge and a removal cost the same however many are
/// queued (a service-wide invalidation nudges every actor it owes a
/// deadline, on the applier).
#[derive(Default)]
struct Nudged {
    order: VecDeque<IpAddr>,
    members: HashSet<IpAddr>,
}

impl Refresher {
    /// Ask for the actor at `addr` to be refreshed before any other the
    /// refresher has not started: the visa path saw it unknown or due. A
    /// nudge for an actor already nudged is the same nudge.
    pub fn nudge(&self, addr: IpAddr) {
        let mut nudged = self.nudged.lock().expect("refresher lock poisoned");
        if nudged.members.insert(addr) {
            nudged.order.push_back(addr);
        }
        drop(nudged);
        self.notify.notify_one();
    }
}

/// Whether the actor at `addr` is never looked up from a trusted service, so
/// freshness, the unknown check and change deadlines do not apply to it: the
/// visa service's own actor, which it authenticates itself. (A fabricated
/// AAA actor is never stored, so nothing that reads stored actors reaches it;
/// the visa path exempts it by that.)
pub(crate) fn never_looked_up(asm: &Assembly, addr: &IpAddr) -> bool {
    *addr == asm.config.get_vs_addr()
}

/// Whether `source` is a credential-borne trusted service the current
/// policy declares (OIDC): one whose claims arrive with a login.
pub(crate) fn credential(asm: &Assembly, source: &str) -> bool {
    asm.ts_mgr.source_is_queryable(source) == Some(false)
}

/// What an enrichment of `actor` must have used to make it fresh now
/// ([crate::freshness::Current]), under the published policy and trusted
/// services ([current_of]).
pub(crate) fn current(asm: &Assembly, actor: &Actor) -> Current {
    current_of(
        &asm.policy_mgr.get_current(),
        asm.ts_mgr.queryable_sources(),
        |source| credential(asm, source),
        actor,
    )
}

/// [current] under the policy and trusted services of `snapshot`, read
/// together: what an install's candidate makes an enrichment of `actor`
/// need once it is published.
pub(crate) fn current_under(snapshot: &PolicySnapshot, actor: &Actor) -> Current {
    let services = snapshot.trusted_services();
    let queryable = services
        .iter()
        .filter(|service| service.lookup().is_some())
        .map(|service| service.get_source_id().to_string())
        .collect();
    current_of(
        snapshot.policy(),
        queryable,
        |source| is_credential_borne(services, source),
        actor,
    )
}

/// What an enrichment of `actor` must have used to make it fresh under
/// `policy`, which declares the queryable services `queryable` and the
/// credential-borne ones `credential` names: those services, the lookup
/// identities of the actor's anchors under the policy, and the
/// credential-borne services those identities came from.
fn current_of(
    policy: &Policy,
    mut queryable: Vec<String>,
    credential: impl Fn(&str) -> bool,
    actor: &Actor,
) -> Current {
    let identities = anchor_identities(
        &policy.lookup_identity_keys(),
        actor.attrs_iter(),
        &credential,
    );
    let mut credentials: Vec<String> = identity_claims(actor, &identities, &credential)
        .map(|attr| attr.get_source().to_string())
        .collect();
    credentials.sort_unstable();
    credentials.dedup();
    queryable.sort_unstable();
    Current {
        queryable,
        identities,
        credentials,
    }
}

/// The claims of `actor` from a credential-borne service (one `credential`
/// names) that are among its lookup `identities`.
fn identity_claims<'a>(
    actor: &'a Actor,
    identities: &'a [Identity],
    credential: impl Fn(&str) -> bool + 'a,
) -> impl Iterator<Item = &'a Attribute> {
    actor
        .attrs_iter()
        .filter(move |attr| credential(attr.get_source()))
        .filter(|attr| {
            identities
                .iter()
                .any(|(source, key, _)| source == attr.get_source() && key == attr.get_key())
        })
}

/// Whether `actor` is fresh at `now` ([crate::freshness]), and if so until
/// when its freshness bounds a visa granted on it: the one predicate of an
/// actor's freshness, which the visa path, the refresher, the settling of a
/// deadline and a deadline's plan all ask, here or through [is_fresh]. An
/// actor never looked up ([never_looked_up]) is fresh with no bound, as is
/// every actor while no queryable service is declared; one without an
/// address is not fresh.
pub(crate) fn known(
    asm: &Assembly,
    actor: &Actor,
    now: SystemTime,
) -> Result<Option<SystemTime>, &'static str> {
    known_without(asm, actor, now, &[])
}

/// [known], with the queryable services in `dropped` left out of what the
/// enrichment must have used ([Current::queryable]); identities and
/// credential-borne services are as [current] reads them.
fn known_without(
    asm: &Assembly,
    actor: &Actor,
    now: SystemTime,
    dropped: &[String],
) -> Result<Option<SystemTime>, &'static str> {
    known_against(asm, actor, now, |actor| {
        let mut current = current(asm, actor);
        current.queryable.retain(|source| !dropped.contains(source));
        current
    })
}

/// [known] under the policy and trusted services of `snapshot` ([current_under]):
/// whether the enrichment held for `actor` would make it fresh at `now` once
/// an install's candidate is published. An install owes a change deadline
/// to an actor behind a live visa it judged on held values that this finds
/// not fresh.
pub(crate) fn known_under(
    asm: &Assembly,
    snapshot: &PolicySnapshot,
    actor: &Actor,
    now: SystemTime,
) -> Result<Option<SystemTime>, &'static str> {
    known_against(asm, actor, now, |actor| current_under(snapshot, actor))
}

/// The body of [known], [known_without] and [known_under]: the predicate
/// asked of the enrichment held for `actor` with what `current` says it must
/// have used. An actor never looked up ([never_looked_up]) is fresh with no
/// bound; one without an address is not fresh.
fn known_against(
    asm: &Assembly,
    actor: &Actor,
    now: SystemTime,
    current: impl FnOnce(&Actor) -> Current,
) -> Result<Option<SystemTime>, &'static str> {
    let Some(addr) = actor.get_zpr_addr() else {
        return Err("the actor has no address");
    };
    if never_looked_up(asm, addr) {
        return Ok(None);
    }
    asm.freshness.known(addr, &current(actor), now)
}

/// Whether `actor` is fresh at `now` ([known]).
pub(crate) fn is_fresh(asm: &Assembly, actor: &Actor, now: SystemTime) -> bool {
    known(asm, actor, now).is_ok()
}

/// Whether `actor` is fresh at `now` on the queryable services both the
/// current policy and an install's candidate declare: the current ones but
/// those the candidate drops (`dropped`). An install asks this, not
/// [is_fresh]: a service it drops is absent after the publish, so it is not
/// asked about, and an actor this finds not fresh has a service still
/// declared after the publish, so it is due ([due]) and its refresh judges
/// it.
pub(crate) fn is_fresh_without(
    asm: &Assembly,
    actor: &Actor,
    now: SystemTime,
    dropped: &[String],
) -> bool {
    known_without(asm, actor, now, dropped).is_ok()
}

/// `actor` as every decision judges its claims from a credential-borne
/// service: those that are not fresh marked expired
/// ([crate::freshness::Freshness::judged]). The visa path, the deadline,
/// every recheck of a live visa and the install judge an actor's claims
/// through this, after the actor passed the one predicate ([known]).
pub(crate) fn judged(asm: &Assembly, actor: &Actor) -> Actor {
    judged_renewing(asm, actor, &[])
}

/// [judged] for an install, which invalidates what actors hold from the
/// credential-borne services in `invalidated` (those its candidate rebuilds)
/// at its own position, which the state does not hold yet: their claims are
/// marked expired too, as every decision after the publish judges them.
pub(crate) fn judged_invalidating(asm: &Assembly, actor: &Actor, invalidated: &[String]) -> Actor {
    crate::freshness::expired(&judged(asm, actor), |source| {
        invalidated.iter().any(|own| own == source)
    })
}

/// [judged] for an actor an operation is about to write, whose claims from
/// the credential-borne services `renewed` it validated itself
/// ([crate::freshness::Enrichment::credentials]): those are fresh as of its
/// position, which the state does not hold yet; the claims it carries over
/// are judged at their held validation.
pub(crate) fn judged_renewing(asm: &Assembly, actor: &Actor, renewed: &[String]) -> Actor {
    asm.freshness.judged(actor, |source| {
        credential(asm, source) && !renewed.iter().any(|own| own == source)
    })
}

/// Whether `enrichment`, carried by an operation that writes `actor`, makes
/// it fresh at `now`: the predicate [known] applies to the stamp held
/// ([crate::freshness::Freshness::admits]), and every credential-borne
/// service whose claims it validated ([Enrichment::credentials]) is one the
/// policy declares: claims of a provider an install dropped since the
/// operation began are not recorded as validated. An operation whose
/// enrichment it refuses writes nothing. An actor never looked up is
/// admitted.
pub(crate) fn admits(
    asm: &Assembly,
    actor: &Actor,
    enrichment: &Enrichment,
    now: SystemTime,
) -> Result<(), &'static str> {
    let Some(addr) = actor.get_zpr_addr() else {
        return Err("the actor has no address");
    };
    if never_looked_up(asm, addr) {
        return Ok(());
    }
    if !enrichment
        .credentials
        .iter()
        .all(|source| credential(asm, source))
    {
        return Err(UNDECLARED_CREDENTIALS);
    }
    asm.freshness
        .admits(addr, enrichment, &current(asm, actor), now)
}

/// Whether nothing `actor` holds is unknown at `now`: it is fresh
/// ([is_fresh]), and every claim it holds from a credential-borne service
/// is fresh ([crate::freshness::Freshness::claims_are_fresh]). A change
/// deadline is met when this holds.
pub(crate) fn settled(asm: &Assembly, actor: &Actor, now: SystemTime) -> bool {
    is_fresh(asm, actor, now)
        && actor.get_zpr_addr().is_some_and(|addr| {
            actor
                .attrs_iter()
                .filter(|attr| credential(asm, attr.get_source()))
                .all(|attr| asm.freshness.claims_are_fresh(addr, attr.get_source()))
        })
}

/// Whether `actor` can be enriched at `now`: no lookup identity of its
/// anchors is a credential-borne claim that has expired by `now` or is not
/// fresh. A key the service may no longer vouch for is no key to look the
/// actor up by, and the lookup is never made with the rest instead, whose
/// answer would be "nothing" for an actor that may have something.
pub(crate) fn can_enrich(asm: &Assembly, actor: &Actor, now: SystemTime) -> bool {
    let Some(addr) = actor.get_zpr_addr() else {
        return false;
    };
    let identities = current(asm, actor).identities;
    identity_claims(actor, &identities, |source| credential(asm, source)).all(|attr| {
        attr.get_expires() > now && asm.freshness.claims_are_fresh(addr, attr.get_source())
    })
}

/// Whether `actor` is due for a refresh at `now`: it is not fresh, or its
/// enrichment holds no longer than [ATTRIBUTE_REFRESH_AHEAD] (zl-zipline#275)
/// and a refresh can extend it, so a visa granted on it can still reach
/// [crate::config::MIN_VISA_LIFETIME]. An answer accepted with less than
/// that window to live (a store may vend an expiry that soon) is refreshed
/// from half its validity, or from when a visa granted on it could no
/// longer live that minimum if that comes first
/// ([crate::freshness::Freshness::paced_until]), not again as soon as it is
/// accepted. An actor that cannot be enriched
/// ([can_enrich]) is not due: a login makes it so, and an install that
/// keeps it unknown judges it by its re-authentication obligation instead
/// ([crate::journal::install]). Nor is one whose
/// credential-borne identity expires within the window: a refresh would end
/// at that expiry again. Nor is one never looked up ([never_looked_up]), one
/// without an address, or any while no queryable service is declared.
pub fn due(asm: &Assembly, actor: &Actor, now: SystemTime) -> bool {
    let Some(addr) = actor.get_zpr_addr() else {
        return false;
    };
    let ahead = now + ATTRIBUTE_REFRESH_AHEAD;
    let paced = asm
        .freshness
        .paced_until(
            addr,
            ATTRIBUTE_REFRESH_AHEAD,
            crate::config::MIN_VISA_LIFETIME,
        )
        .is_some_and(|until| now < until);
    !never_looked_up(asm, addr)
        && !asm.ts_mgr.queryable_sources().is_empty()
        && can_enrich(asm, actor, now)
        && (!is_fresh(asm, actor, now)
            || (!paced && !is_fresh(asm, actor, ahead) && can_enrich(asm, actor, ahead)))
}

/// A failed refresh's retry: not before `until`, and the delay after it.
struct Backoff {
    until: Instant,
    delay: Duration,
}

/// What the refresher's loop keeps between passes.
#[derive(Default)]
struct Dispatch {
    /// The actors with a refresh in flight.
    in_flight: HashSet<IpAddr>,
    /// How many refreshes are in flight in each trusted service.
    per_source: HashMap<String, usize>,
    /// The actors whose last refresh failed.
    backoff: HashMap<IpAddr, Backoff>,
    /// The last scan's actors with a refresh due, those with a live visa
    /// first.
    scanned: VecDeque<IpAddr>,
}

/// What a refresh task returns: the actor, the services whose slots it took,
/// and whether it succeeded.
type Finished = (IpAddr, Vec<String>, bool);

/// Run the refresher until dropped: the housekeeper runs it beside its
/// deadlines (`auth_sweep::spawn_housekeeper`). Its refreshes run in a
/// [JoinSet] it owns, so dropping it cancels them.
pub(crate) async fn run(asm: Arc<Assembly>) {
    let cap = asm.config.refresh_cap();
    let mut tasks: JoinSet<Finished> = JoinSet::new();
    let mut dispatch = Dispatch::default();
    let mut next_scan = Instant::now();
    loop {
        if Instant::now() >= next_scan {
            rescan(&asm, &mut dispatch).await;
            next_scan = Instant::now() + SCAN_PERIOD;
        }
        start_due(&asm, cap, &mut dispatch, &mut tasks);
        let wake = dispatch
            .backoff
            .values()
            .map(|backoff| backoff.until)
            .filter(|until| *until > Instant::now())
            .fold(next_scan, Instant::min);
        tokio::select! {
            Some(done) = tasks.join_next() => {
                match done {
                    Ok((addr, sources, ok)) => finished(&mut dispatch, addr, &sources, ok),
                    Err(e) => warn!(target: VREQ, "an attribute refresh task ended abnormally: {e}"),
                }
            }
            () = asm.refresher.notify.notified() => {}
            () = tokio::time::sleep_until(wake) => {}
        }
    }
}

/// Replace the queue of the last scan with a new [scan], and drop the
/// backoff of every actor neither in it nor in flight: one no longer due
/// needs no retry, so actors churning through an outage leave no entries
/// behind.
async fn rescan(asm: &Assembly, dispatch: &mut Dispatch) {
    dispatch.scanned = scan(asm).await;
    let queued: HashSet<IpAddr> = dispatch.scanned.iter().copied().collect();
    dispatch
        .backoff
        .retain(|addr, _| queued.contains(addr) || dispatch.in_flight.contains(addr));
}

/// The actors with a refresh due, those with a live visa first, each in
/// the order their answers run out: an actor never enriched first, then by
/// the validity of the enrichment it holds, then by address. A rescan
/// rebuilds the queue, so an actor waiting for a slot, whose answer runs
/// out before one that came due after it, keeps its place ahead of it
/// whatever its address (org-zpr/zl-zipline#375).
async fn scan(asm: &Assembly) -> VecDeque<IpAddr> {
    let live = asm.visa_mgr.actors_behind_live_visas().await;
    let reader = asm.actor_mgr.actor_reader();
    let now = SystemTime::now();
    let mut due_now: Vec<(bool, Option<SystemTime>, IpAddr)> = reader
        .list_actors(None)
        .into_iter()
        .map(|(addr, _)| addr)
        .filter(|addr| {
            reader
                .get_actor_by_zpr_addr(addr)
                .is_ok_and(|actor| due(asm, &actor, now))
        })
        .map(|addr| {
            (
                !live.contains(&addr),
                asm.freshness.valid_until(&addr),
                addr,
            )
        })
        .collect();
    due_now.sort_unstable();
    due_now.into_iter().map(|(_, _, addr)| addr).collect()
}

/// Start a refresh for each actor that is due one, in priority order (the
/// nudged, then the last scan's), while every queryable service has a slot
/// under its cap. An actor with nothing due (or gone) leaves the queues and
/// drops its backoff; one held back by a cap, its backoff or a refresh in
/// flight stays. The walk stops at the first service at its cap.
// ponytail: walks the queued actors per wake until a cap, O(actors); index
// the queues if a large scan makes this show.
fn start_due(
    asm: &Arc<Assembly>,
    cap: usize,
    dispatch: &mut Dispatch,
    tasks: &mut JoinSet<Finished>,
) {
    let nudged: Vec<IpAddr> = asm
        .refresher
        .nudged
        .lock()
        .expect("refresher lock poisoned")
        .order
        .iter()
        .copied()
        .collect();
    let reader = asm.actor_mgr.actor_reader();
    let now = SystemTime::now();
    // The position every refresh started here is stamped with, read before
    // the snapshot of the published services: an install that rebuilds a
    // store after this read is after the position, so an answer from the
    // store it replaced is not admitted.
    let fetched_at = asm.journal.applied();
    // One snapshot of the published services: a refresh takes its slots in
    // these and asks these, so an install publishing others meanwhile never
    // has a refresh ask a service it holds no slot in.
    let services = asm.ts_mgr.services();
    let sources: Vec<String> = services
        .iter()
        .filter(|service| service.lookup().is_some())
        .map(|service| service.get_source_id().to_string())
        .collect();
    let mut settled = HashSet::new();
    for addr in nudged.iter().chain(dispatch.scanned.iter()) {
        // Every refresh takes a slot in every queryable service, so once
        // one is at its cap none can start: the rest wait for a slot.
        if sources
            .iter()
            .any(|source| dispatch.per_source.get(source).copied().unwrap_or(0) >= cap)
        {
            break;
        }
        if dispatch.in_flight.contains(addr) || settled.contains(addr) {
            continue;
        }
        let Ok(actor) = reader.get_actor_by_zpr_addr(addr) else {
            settled.insert(*addr);
            continue;
        };
        if !due(asm, &actor, now) {
            settled.insert(*addr);
            continue;
        }
        // An actor backing off stays queued: the loop wakes when its backoff
        // ends.
        if dispatch
            .backoff
            .get(addr)
            .is_some_and(|backoff| backoff.until > Instant::now())
        {
            continue;
        }
        dispatch.in_flight.insert(*addr);
        for source in &sources {
            *dispatch.per_source.entry(source.clone()).or_default() += 1;
        }
        let (asm, addr, sources, services) =
            (asm.clone(), *addr, sources.clone(), services.clone());
        tasks.spawn(async move {
            // A panic is a failed refresh, so it gives back its slots and its
            // actor like any other. Unwind safe: a refresh writes no state of
            // its own, it only queues its result on the journal.
            let refresh = AssertUnwindSafe(refresh_one(&asm, addr, fetched_at, &services));
            let ok = refresh.catch_unwind().await.unwrap_or_else(|_| {
                warn!(target: VREQ, "attribute refresh of {addr} panicked");
                false
            });
            (addr, sources, ok)
        });
    }
    let mut queued = asm
        .refresher
        .nudged
        .lock()
        .expect("refresher lock poisoned");
    queued.order.retain(|addr| !settled.contains(addr));
    queued.members.retain(|addr| !settled.contains(addr));
    drop(queued);
    dispatch.scanned.retain(|addr| !settled.contains(addr));
    dispatch.backoff.retain(|addr, _| !settled.contains(addr));
}

/// Record that the refresh of `addr`, which took a slot in each of
/// `sources`, ended, `ok` or not: a failure backs the actor off, a success
/// clears its backoff.
fn finished(dispatch: &mut Dispatch, addr: IpAddr, sources: &[String], ok: bool) {
    dispatch.in_flight.remove(&addr);
    for source in sources {
        if let Some(count) = dispatch.per_source.get_mut(source) {
            *count = count.saturating_sub(1);
        }
    }
    if ok {
        dispatch.backoff.remove(&addr);
        return;
    }
    let delay = dispatch
        .backoff
        .get(&addr)
        .map_or(BACKOFF_MIN, |backoff| (backoff.delay * 2).min(BACKOFF_MAX));
    dispatch.backoff.insert(
        addr,
        Backoff {
            until: Instant::now() + delay,
            delay,
        },
    );
}

/// Enrich the actor at `addr` ([enrich]) by `services`, the published
/// trusted services the refresher took its slots in, and queue the result
/// ([journal::refresh]). The enrichment is stamped with `fetched_at`, the
/// position the journal had applied before the refresher took that snapshot
/// ([crate::journal::Journal::applied]), and records the validations of the
/// actor's credential-borne claims as read before the actor
/// ([crate::freshness::Enrichment::vouched]). Returns false if the enrichment or
/// the queueing failed, or the result was past its validity when it applied,
/// for a retry with backoff; true if the result was queued, whatever else
/// its outcome, or there is nothing to enrich (the actor is gone, or cannot
/// be enriched, [can_enrich]).
pub(crate) async fn refresh_one(
    asm: &Arc<Assembly>,
    addr: IpAddr,
    fetched_at: u64,
    services: &[Arc<dyn TrustedServiceInterface>],
) -> bool {
    let policy = asm.policy_mgr.get_current();
    let vouched = asm.freshness.validations(&addr);
    let Ok(actor) = asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(&addr) else {
        return true;
    };
    if !can_enrich(asm, &actor, SystemTime::now()) {
        debug!(target: VREQ, "attribute refresh of {addr}: a lookup identity is unknown, no lookup");
        return true;
    }
    let anchors: Vec<_> = actor
        .attrs_iter()
        .filter(|attr| is_anchor(attr, |s| credential(asm, s)))
        .cloned()
        .collect();
    let enrichment = match enrich(
        services,
        &policy.lookup_identity_keys(),
        &anchors,
        fetched_at,
    )
    .await
    {
        Ok(enrichment) => Enrichment {
            vouched,
            ..enrichment
        },
        Err(e) => {
            warn!(target: VREQ, "attribute refresh of {addr} failed: {e}");
            return false;
        }
    };
    let request = Refresh {
        actor: addr,
        session: actor_session(&actor).map(str::to_string),
        enrichment,
    };
    match journal::refresh(asm, request, Requester::Service("housekeeper")).await {
        // A refusal is retried with backoff like a failed enrichment: the
        // state that refused it may not have moved.
        Ok(Outcome::Rejected(reason)) => {
            warn!(target: VREQ, "attribute refresh of {addr} was refused: {reason}");
            false
        }
        // A service vending what has already expired would otherwise be
        // asked again at once, and again.
        Ok(Outcome::Superseded(reason)) if reason == PAST_VALIDITY => {
            warn!(target: VREQ, "attribute refresh of {addr} was past its validity when it applied");
            false
        }
        Ok(outcome) => {
            debug!(target: VREQ, "attribute refresh of {addr}: {outcome:?}");
            true
        }
        Err(e) => {
            warn!(target: VREQ, "attribute refresh of {addr} was not carried out: {e}");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    //! The refresher's loop over a trusted service that counts its lookups:
    //! a burst of nudges gives one refresh, and the cap per service is never
    //! exceeded.
    use super::*;
    use crate::error::ServiceError;
    use crate::test_helpers::{TS_SOURCE, build_sweep_asm, make_adapter_actor_defexp, register_ts};
    use libeval::attribute::{Attribute, AttributeSource};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The actors of `build_sweep_asm`, nodes and adapters.
    const SWEEP_ACTORS: [&str; 4] = [
        "fd5a:5052:3000::1",
        "fd5a:5052:3000::2",
        "fd5a:5052:4000::a",
        "fd5a:5052:4000::b",
    ];

    /// Give every actor of `build_sweep_asm` but `except` an enrichment from
    /// [TS_SOURCE], so only the actors a test adds are due. (A refresh of a
    /// sweep node would re-run its approval, which the test policy does not
    /// grant, and tear it down.)
    fn fetched_but(asm: &Assembly, except: Option<IpAddr>) {
        for addr in SWEEP_ACTORS.map(|a| a.parse::<IpAddr>().unwrap()) {
            if Some(addr) != except {
                crate::test_helpers::stamp_fresh(asm, addr, 0);
            }
        }
    }

    /// Wait until `done` holds, or fail after a few seconds.
    async fn until(what: &str, done: impl Fn() -> bool) {
        crate::test_harness::eventually(what, || {
            let held = done();
            async move { held.then_some(()) }
        })
        .await;
    }

    /// A burst of nudges for one actor gives one refresh: at most one is in
    /// flight per actor, and once it applied the actor is fresh, so nothing
    /// is due any more.
    #[tokio::test]
    async fn test_a_burst_of_nudges_gives_one_refresh() {
        let (asm, _node) = build_sweep_asm(false).await;
        let svc = register_ts(&asm, &[("user.dept", "eng")]);
        let client: IpAddr = "fd5a:5052:4000::a".parse().unwrap();
        // Only the client is due: every other actor holds a fetch.
        fetched_but(&asm, Some(client));
        let lookups_before = svc.lookups.load(Ordering::SeqCst);
        for _ in 0..50 {
            asm.refresher.nudge(client);
        }
        let refresher = tokio::spawn(run(asm.clone()));
        until("the client refreshed", || {
            crate::test_helpers::fresh(&asm, &client)
        })
        .await;
        for _ in 0..50 {
            asm.refresher.nudge(client);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        refresher.abort();
        assert_eq!(svc.lookups.load(Ordering::SeqCst) - lookups_before, 1);
    }

    /// A fetch that failed is retried once its backoff ends, without a new
    /// nudge and before the next scan: an actor backing off stays queued.
    #[tokio::test]
    async fn test_a_failed_fetch_is_retried_when_its_backoff_ends() {
        let (asm, _node) = build_sweep_asm(false).await;
        let svc = register_ts(&asm, &[("user.dept", "eng")]);
        let client: IpAddr = "fd5a:5052:4000::a".parse().unwrap();
        fetched_but(&asm, Some(client));
        svc.fail.store(true, Ordering::SeqCst);
        let lookups_before = svc.lookups.load(Ordering::SeqCst);
        asm.refresher.nudge(client);
        let refresher = tokio::spawn(run(asm.clone()));
        until("the first fetch failed", || {
            svc.lookups.load(Ordering::SeqCst) > lookups_before
        })
        .await;
        let failed = Instant::now();
        svc.fail.store(false, Ordering::SeqCst);
        until("the client refreshed", || {
            crate::test_helpers::fresh(&asm, &client)
        })
        .await;
        refresher.abort();
        let waited = failed.elapsed();
        assert!(
            waited < SCAN_PERIOD - BACKOFF_MIN,
            "retried after {waited:?}, not at its backoff"
        );
    }

    /// The backoff of an actor that left the queues (gone, or no longer due)
    /// is dropped with it, so actors churning through an outage leave no
    /// entries behind; a backoff for an actor still queued is kept.
    #[tokio::test]
    async fn test_an_actor_leaving_the_queues_drops_its_backoff() {
        let (asm, _node) = build_sweep_asm(false).await;
        let svc = register_ts(&asm, &[("user.dept", "eng")]);
        svc.fail.store(true, Ordering::SeqCst);
        let client: IpAddr = "fd5a:5052:4000::a".parse().unwrap();
        let gone: IpAddr = "fd5a:5052:4000::99".parse().unwrap();
        let fresh: IpAddr = "fd5a:5052:4000::b".parse().unwrap();
        // Only the client is due.
        fetched_but(&asm, Some(client));
        let backing_off = || Backoff {
            until: Instant::now() + BACKOFF_MAX,
            delay: BACKOFF_MAX,
        };
        let mut dispatch = Dispatch {
            scanned: [client, gone, fresh].into(),
            ..Dispatch::default()
        };
        for addr in [client, gone, fresh] {
            dispatch.backoff.insert(addr, backing_off());
        }
        let mut tasks = JoinSet::new();
        start_due(&asm, 8, &mut dispatch, &mut tasks);
        assert!(tasks.is_empty(), "the client is still backing off");
        let mut kept: Vec<IpAddr> = dispatch.backoff.keys().copied().collect();
        kept.sort_unstable();
        assert_eq!(kept, vec![client]);

        // A scan that no longer finds the client due drops its backoff too.
        crate::test_helpers::stamp_fresh(&asm, client, 0);
        rescan(&asm, &mut dispatch).await;
        assert!(dispatch.backoff.is_empty());
    }

    /// A trusted service whose lookups take a while, counting how many are
    /// in flight at once.
    struct SlowService {
        id: &'static str,
        in_flight: AtomicUsize,
        most: AtomicUsize,
        done: AtomicUsize,
        /// How many of the next lookups panic.
        panics: AtomicUsize,
    }

    impl SlowService {
        /// A slow service whose source id is `id`.
        fn new(id: &'static str) -> Arc<Self> {
            Arc::new(SlowService {
                id,
                in_flight: AtomicUsize::new(0),
                most: AtomicUsize::new(0),
                done: AtomicUsize::new(0),
                panics: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::AttributeLookup for SlowService {
        async fn get_attributes_for_actor(
            &self,
            _identities: &[(String, String)],
        ) -> Result<Vec<Attribute>, ServiceError> {
            let panics = self
                .panics
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                    left.checked_sub(1)
                });
            assert!(panics.is_err(), "a lookup that panics");
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.done.fetch_add(1, Ordering::SeqCst);
            Ok(vec![
                AttributeSource::new(self.id)
                    .builder("user.dept")
                    .expires_in(Duration::from_secs(600))
                    .value("eng"),
            ])
        }
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::TrustedServiceInterface for SlowService {
        async fn flush(&self) -> Result<(), ServiceError> {
            Ok(())
        }

        fn get_source_id(&self) -> &str {
            self.id
        }

        fn lookup(&self) -> Option<&dyn crate::trusted_services::AttributeLookup> {
            Some(self)
        }
    }

    /// With more actors due than the cap, at most the cap of refreshes from
    /// one service is in flight at once, and every actor is refreshed.
    #[tokio::test]
    async fn test_the_cap_per_service_is_never_exceeded() {
        let (asm, node) = build_sweep_asm(false).await;
        let svc = SlowService::new(TS_SOURCE);
        asm.ts_mgr.update_services(vec![svc.clone()]);
        asm.policy_mgr.add_trusted_service_for_tests(svc.clone());
        fetched_but(&asm, None);
        let adapters: Vec<IpAddr> = (0..30u16)
            .map(|i| format!("fd5a:5052:4100::{:x}", i + 1).parse().unwrap())
            .collect();
        for (i, addr) in adapters.iter().enumerate() {
            let actor = make_adapter_actor_defexp(&addr.to_string(), &format!("cap-{i}"));
            asm.actor_mgr
                .add_adapter_via_node(&actor, &node, &Default::default())
                .await
                .unwrap();
            asm.refresher.nudge(*addr);
        }
        let refresher = tokio::spawn(run(asm.clone()));
        until("every adapter refreshed", || {
            adapters
                .iter()
                .all(|addr| crate::test_helpers::fresh(&asm, addr))
        })
        .await;
        refresher.abort();
        let cap = asm.config.refresh_cap();
        let most = svc.most.load(Ordering::SeqCst);
        assert!(most <= cap, "{most} in flight, cap {cap}");
        assert!(most > 1, "refreshes run side by side");
    }

    /// A refresh that panics is a failed refresh: it gives back its slots and
    /// its actor, which is retried after its backoff. As many refreshes panic
    /// as the cap allows at once, so were any slot or actor kept, one of the
    /// actors would never be refreshed.
    #[tokio::test]
    async fn test_a_refresh_that_panics_is_retried_and_keeps_no_slot() {
        let (asm, node) = build_sweep_asm(false).await;
        let svc = SlowService::new(TS_SOURCE);
        asm.ts_mgr.update_services(vec![svc.clone()]);
        asm.policy_mgr.add_trusted_service_for_tests(svc.clone());
        fetched_but(&asm, None);
        let cap = asm.config.refresh_cap();
        svc.panics.store(cap, Ordering::SeqCst);
        let adapters: Vec<IpAddr> = (0..cap + 1)
            .map(|i| format!("fd5a:5052:4400::{:x}", i + 1).parse().unwrap())
            .collect();
        for (i, addr) in adapters.iter().enumerate() {
            let actor = make_adapter_actor_defexp(&addr.to_string(), &format!("panic-{i}"));
            asm.actor_mgr
                .add_adapter_via_node(&actor, &node, &Default::default())
                .await
                .unwrap();
            asm.refresher.nudge(*addr);
        }
        let refresher = tokio::spawn(run(asm.clone()));
        until("every adapter refreshed", || {
            adapters
                .iter()
                .all(|addr| crate::test_helpers::fresh(&asm, addr))
        })
        .await;
        refresher.abort();
        assert_eq!(svc.panics.load(Ordering::SeqCst), 0, "the lookups panicked");
    }

    /// The rescan cannot starve an actor by its address
    /// (org-zpr/zl-zipline#375): with more actors due than the cap, the one
    /// whose answer ran out first is started in the first pass, though it
    /// has the highest address and every other is due too.
    #[tokio::test]
    async fn test_the_actor_whose_answer_ran_out_first_is_refreshed_first() {
        let (asm, node) = build_sweep_asm(false).await;
        register_ts(&asm, &[("user.dept", "eng")]);
        fetched_but(&asm, None);
        let cap = asm.config.refresh_cap();
        let adapters: Vec<IpAddr> = (0..3 * cap)
            .map(|i| format!("fd5a:5052:4300::{:x}", i + 1).parse().unwrap())
            .collect();
        let highest = *adapters.last().unwrap();
        let now = SystemTime::now();
        for (i, addr) in adapters.iter().enumerate() {
            let actor = make_adapter_actor_defexp(&addr.to_string(), &format!("fair-{i}"));
            asm.actor_mgr
                .add_adapter_via_node(&actor, &node, &Default::default())
                .await
                .unwrap();
            // Every answer has run out; the highest address's first.
            let ran_out = if *addr == highest { 10 } else { 1 };
            let mut enrichment = crate::test_helpers::enrichment_of(&asm, addr, 0);
            enrichment.valid_until = Some(now - Duration::from_secs(ran_out));
            asm.freshness.accept(*addr, &enrichment);
        }
        let mut dispatch = Dispatch::default();
        rescan(&asm, &mut dispatch).await;
        let mut tasks = JoinSet::new();
        start_due(&asm, cap, &mut dispatch, &mut tasks);
        assert_eq!(tasks.len(), cap, "one pass starts the cap");
        assert!(
            dispatch.in_flight.contains(&highest),
            "the actor waiting longest is started first"
        );
        tasks.abort_all();
    }

    /// A refresh asks the trusted services whose slots it holds: those of the
    /// snapshot the refresher reserved them in, even if an install publishes
    /// others before the refresh starts. Were it to read the services again,
    /// the refreshes started before the install would ask the new service
    /// without a slot in it, beside those the refresher then starts there,
    /// and the cap per service would be exceeded.
    #[tokio::test]
    async fn test_a_refresh_asks_the_services_whose_slots_it_holds() {
        use std::future::Future;
        use std::task::{Context, Waker};
        let (asm, node) = build_sweep_asm(false).await;
        let old = SlowService::new(TS_SOURCE);
        asm.ts_mgr.update_services(vec![old.clone()]);
        asm.policy_mgr.add_trusted_service_for_tests(old.clone());
        fetched_but(&asm, None);
        let cap = asm.config.refresh_cap();
        for i in 0..3 * cap {
            let addr: IpAddr = format!("fd5a:5052:4200::{:x}", i + 1).parse().unwrap();
            let actor = make_adapter_actor_defexp(&addr.to_string(), &format!("slot-{i}"));
            asm.actor_mgr
                .add_adapter_via_node(&actor, &node, &Default::default())
                .await
                .unwrap();
            asm.refresher.nudge(addr);
        }
        // One pass of the refresher, driven here: it reserves a slot in the
        // old service for each refresh it starts, up to the cap, and waits.
        let mut refresher = Box::pin(run(asm.clone()));
        assert!(
            refresher
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        // An install publishes another service before those refreshes run.
        let new = SlowService::new("other");
        asm.ts_mgr.update_services(vec![new.clone()]);
        let refresher = tokio::spawn(refresher);
        // Wake it while they are in flight, so it starts more in the new one.
        asm.refresher.nudge(node);
        until("refreshes ran in the new service", || {
            new.done.load(Ordering::SeqCst) >= 2 * cap
        })
        .await;
        refresher.abort();
        let most = new.most.load(Ordering::SeqCst);
        assert!(
            most <= cap,
            "{most} in flight in the new service, cap {cap}"
        );
    }
}
