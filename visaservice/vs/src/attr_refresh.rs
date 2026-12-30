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
//! [BACKOFF_MAX]; until a later one succeeds, the actor is unknown. A retry
//! goes before the other nudged actors if its own was nudged, else before
//! the rest of the scan's, until the next scan.
//!
//! An entry leaves its queue before its actor is judged, and an actor that
//! still needs a refresh is always in a place that will act on it: a queue,
//! in flight, or backing off. So each entry is paid for once, however many
//! are queued, and a nudge made while its actor is judged is a new entry
//! (org-zpr/zl-zipline#376).
//!
//! OIDC claims are not refreshed here: they cannot be queried, and only a
//! renewal replaces them.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex, MutexGuard};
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
#[cfg(verus_only)]
use crate::freshness::State;
use crate::freshness::{
    Current, Enrichment, Freshness, Identity, PAST_VALIDITY, UNDECLARED_CREDENTIALS, lists,
};
use crate::journal::{self, Outcome, Refresh, Requester};
use crate::logging::targets::VREQ;
use crate::policy_mgr::PolicySnapshot;
use crate::trusted_services::{
    TrustedServiceInterface, anchor_identities, enrich, is_anchor, is_credential_borne,
};
#[cfg(verus_only)]
use crate::verus_specs::*;
#[cfg(verus_only)]
use libeval::verus_specs::*;
use vstd::prelude::*;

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

/// The actors nudged and not yet taken by the refresher: in the order they
/// were nudged, and as a set, so a nudge costs the same however many are
/// queued (a service-wide invalidation nudges every actor it owes a
/// deadline, on the applier). Only the methods below change the two
/// fields, which hold the same actors, each once.
#[derive(Default)]
struct Nudged {
    order: VecDeque<IpAddr>,
    members: HashSet<IpAddr>,
}

impl Nudged {
    /// Queue `addr` last, unless it is queued already.
    fn push_back(&mut self, addr: IpAddr) {
        if self.members.insert(addr) {
            self.order.push_back(addr);
        }
    }

    /// Take the first actor from the queue.
    fn pop_front(&mut self) -> Option<IpAddr> {
        let addr = self.order.pop_front()?;
        self.members.remove(&addr);
        Some(addr)
    }
}

impl Refresher {
    /// Ask for the actor at `addr` to be refreshed before any other the
    /// refresher has not started: the visa path saw it unknown or due. A
    /// nudge for an actor already nudged is the same nudge.
    pub fn nudge(&self, addr: IpAddr) {
        self.lock().push_back(addr);
        self.notify.notify_one();
    }

    /// Lock the nudged queue. The visa path and the applier wait for this
    /// lock, so it is held for one push or pop, never while an actor is
    /// judged.
    fn lock(&self) -> MutexGuard<'_, Nudged> {
        self.nudged.lock().expect("refresher lock poisoned")
    }
}

verus! {

/// Whether the actor at `addr` is never looked up from a trusted service, so
/// freshness, the unknown check and change deadlines do not apply to it: the
/// visa service's own actor, which it authenticates itself. (A fabricated
/// AAA actor is never stored, so nothing that reads stored actors reaches it;
/// the visa path exempts it by that.)
// TRUSTED: compares the address with the configured one; the contract only names the answer.
#[verifier::external_body]
pub(crate) fn never_looked_up(asm: &Assembly, addr: &IpAddr) -> (own: bool)
    ensures own ==> own_address(*addr),
{
    *addr == asm.config.get_vs_addr()
}

/// Whether `source` is a credential-borne trusted service the current
/// policy declares (OIDC): one whose claims arrive with a login.
// TRUSTED: asks the manager of the trusted services; the contract only names the answer.
#[verifier::external_body]
pub(crate) fn credential(asm: &Assembly, source: &str) -> (borne: bool)
    ensures login_borne(source@, borne),
{
    asm.ts_mgr.source_is_queryable(source) == Some(false)
}

/// What an enrichment of `actor` must have used to make it fresh now
/// ([crate::freshness::Current]), under the published policy and trusted
/// services ([current_of]).
// TRUSTED: reads the policy in force and its trusted services; the contract only names what was read.
#[verifier::external_body]
pub(crate) fn current(asm: &Assembly, actor: &Actor) -> (needed: Current)
    ensures needs(*actor, needed),
{
    current_of(
        &asm.policy_mgr.get_current(),
        asm.ts_mgr.queryable_sources(),
        |source| credential(asm, source),
        actor,
    )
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
) -> (result: Result<Option<SystemTime>, &'static str>)
    ensures
        // The actor is known only if it is fresh, and until that ends.
        result matches Ok(until) ==> known_fresh(*actor, instant(now), until),
{
    known_against(asm, actor, now, |actor: &Actor| -> (needed: Current)
        ensures needs(*actor, needed),
    { current(asm, actor) })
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
) -> (result: Result<Option<SystemTime>, &'static str>)
    requires current.requires((actor,)),
    ensures
        // The actor is known only if it is never looked up, or the enrichment held for it makes it fresh by what `current` says.
        result matches Ok(until) ==> cached_addr(*actor) matches Some(addr) && {
            ||| own_address(addr) && until is None
            ||| exists|state: State, needed: Current| #[trigger] freshness_was(state) && #[trigger] current.ensures((actor,), needed)
                    && is_fresh_until(state, addr, needed, instant(now), until)
        },
{
    let Some(addr) = actor.get_zpr_addr() else {
        return Err("the actor has no address");
    };
    if never_looked_up(asm, addr) {
        return Ok(None);
    }
    let needed = current(actor);
    freshness(asm).known(addr, &needed, now)
}

/// `actor` as every decision judges its claims from a credential-borne
/// service: those that are not fresh marked expired
/// ([crate::freshness::Freshness::judged]). The visa path, the deadline,
/// every recheck of a live visa and the install judge an actor's claims
/// through this, after the actor passed the one predicate ([known]).
pub(crate) fn judged(asm: &Assembly, actor: &Actor) -> (judged: Actor)
    ensures
        // Claims that are not fresh are marked expired, and nothing else differs.
        claims_judged(judged, *actor),
{
    judged_renewing(asm, actor, &[])
}

/// [judged] for an actor an operation is about to write, whose claims from
/// the credential-borne services `renewed` it validated itself
/// ([crate::freshness::Enrichment::credentials]): those are fresh as of its
/// position, which the state does not hold yet; the claims it carries over
/// are judged at their held validation.
pub(crate) fn judged_renewing(asm: &Assembly, actor: &Actor, renewed: &[String]) -> (judged: Actor)
    ensures
        // With no service renewed, claims that are not fresh are marked expired, and nothing else differs.
        renewed@.len() == 0 ==> claims_judged(judged, *actor),
{
    freshness(asm).judged(actor, |source: &str| -> (borne: bool)
        ensures
            borne ==> login_borne(source@, true),
            !borne && renewed@.len() == 0 ==> login_borne(source@, false),
    { credential(asm, source) && !lists(renewed, source) })
}

/// The service's freshness state.
// TRUSTED: returns a field.
#[verifier::external_body]
fn freshness(asm: &Assembly) -> &Freshness {
    &asm.freshness
}

} // verus!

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

/// [judged] for an install, which invalidates what actors hold from the
/// credential-borne services in `invalidated` (those its candidate rebuilds)
/// at its own position, which the state does not hold yet: their claims are
/// marked expired too, as every decision after the publish judges them.
pub(crate) fn judged_invalidating(asm: &Assembly, actor: &Actor, invalidated: &[String]) -> Actor {
    crate::freshness::expired(&judged(asm, actor), |source| {
        invalidated.iter().any(|own| own == source)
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

/// The queue an actor belongs in. An actor keeps it while its refresh is in
/// flight or backing off, so a retry goes back to the actor's own queue, and
/// an idle actor's retry never passes a nudged one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Priority {
    /// The visa path or the applier nudged it ([Refresher::nudge]).
    Nudged,
    /// Only a scan found it due ([scan]).
    Scanned,
}

impl Priority {
    /// Raise this to [Priority::Nudged] if `entry`, the priority of another
    /// entry for the same actor, is that; nothing lowers it.
    fn raise(&mut self, entry: Priority) {
        if entry == Priority::Nudged {
            *self = Priority::Nudged;
        }
    }
}

/// A failed refresh's retry: not before `until`, in the queue `priority`
/// names. The next failure doubles `delay`.
struct Backoff {
    until: Instant,
    delay: Duration,
    priority: Priority,
}

/// The backoffs of the actors whose last refresh failed. Only the methods
/// below touch the two fields, so they cannot disagree.
#[derive(Default)]
struct Backoffs {
    /// Each actor's backoff. It outlives its own end, because the next
    /// failure doubles its delay.
    records: HashMap<IpAddr, Backoff>,
    /// The backoffs that have not been taken as ended ([Self::take_ended]),
    /// the first to end first: each record's `until` and its actor.
    waiting: BTreeSet<(Instant, IpAddr)>,
}

impl Backoffs {
    /// Back the actor at `addr` off as `backoff` says, instead of as before.
    fn insert(&mut self, addr: IpAddr, backoff: Backoff) {
        self.remove(&addr);
        self.waiting.insert((backoff.until, addr));
        self.records.insert(addr, backoff);
    }

    /// Back the actor at `addr` off after a failed refresh, for
    /// [BACKOFF_MIN], or twice as long as the last time up to [BACKOFF_MAX].
    fn failed(&mut self, addr: IpAddr, priority: Priority) {
        let delay = self
            .records
            .get(&addr)
            .map_or(BACKOFF_MIN, |last| (last.delay * 2).min(BACKOFF_MAX));
        let until = Instant::now() + delay;
        self.insert(
            addr,
            Backoff {
                until,
                delay,
                priority,
            },
        );
    }

    /// Forget the backoff of the actor at `addr`, if it has one.
    fn remove(&mut self, addr: &IpAddr) {
        if let Some(backoff) = self.records.remove(addr) {
            self.waiting.remove(&(backoff.until, *addr));
        }
    }

    /// Forget the backoff of every actor `keep` does not hold for.
    fn retain(&mut self, keep: impl Fn(&IpAddr) -> bool) {
        self.records.retain(|addr, _| keep(addr));
        self.waiting.retain(|(_, addr)| keep(addr));
    }

    /// Whether the actor at `addr` is backing off; if so, its retry has at
    /// least the priority of `entry`, a queue entry the caller drops for it.
    fn holds_back(&mut self, addr: &IpAddr, entry: Priority) -> bool {
        let Some(backoff) = self.records.get_mut(addr) else {
            return false;
        };
        if !self.waiting.contains(&(backoff.until, *addr)) {
            return false;
        }
        backoff.priority.raise(entry);
        true
    }

    /// Take the actors whose backoff has ended by `now`, the earliest first.
    /// The caller queues them: they are no longer backing off.
    fn take_ended(&mut self, now: Instant) -> Vec<(IpAddr, Priority)> {
        let mut ended = Vec::new();
        while let Some(&(until, addr)) = self.waiting.first()
            && until <= now
        {
            self.waiting.pop_first();
            ended.push((addr, self.records[&addr].priority));
        }
        ended
    }

    /// When the next backoff ends, if any actor is backing off.
    fn next_end(&self) -> Option<Instant> {
        self.waiting.first().map(|(until, _)| *until)
    }
}

/// What the refresher's loop keeps between passes. An actor that still needs
/// a refresh is in the nudged queue ([Refresher]) or one of these; one that
/// left them all was judged gone or not due after its entry was taken, or by
/// a scan.
#[derive(Default)]
struct Dispatch {
    /// The actors with a refresh in flight, and the queue each goes back to.
    in_flight: HashMap<IpAddr, Priority>,
    /// How many refreshes are in flight in each trusted service.
    per_source: HashMap<String, usize>,
    /// The actors whose last refresh failed.
    backoff: Backoffs,
    /// The nudged actors to judge again, before those in the nudged queue: a
    /// refresh of each succeeded, or its backoff ended. In the order they
    /// got here, so a later retry never passes an earlier one.
    nudged_again: VecDeque<IpAddr>,
    /// The scanned actors to judge again, before `scanned`; as
    /// `nudged_again`.
    scanned_again: VecDeque<IpAddr>,
    /// The last scan's actors with a refresh due, those with a live visa
    /// first, less those taken since. It may list an actor that is also
    /// nudged, in flight or backing off.
    scanned: VecDeque<IpAddr>,
}

impl Dispatch {
    /// How many entries are queued, those of the nudged queue (`refresher`
    /// holds it) included.
    fn queued(&self, refresher: &Refresher) -> usize {
        refresher.lock().order.len()
            + self.nudged_again.len()
            + self.scanned_again.len()
            + self.scanned.len()
    }

    /// Take the next entry from the queues: a nudged actor before a scanned
    /// one, and of each those to judge again first.
    fn take_next(&mut self, refresher: &Refresher) -> Option<(IpAddr, Priority)> {
        if let Some(addr) = self
            .nudged_again
            .pop_front()
            .or_else(|| refresher.lock().pop_front())
        {
            return Some((addr, Priority::Nudged));
        }
        let addr = self
            .scanned_again
            .pop_front()
            .or_else(|| self.scanned.pop_front())?;
        Some((addr, Priority::Scanned))
    }

    /// Queue `addr` to be judged again, before the actors of its `priority`
    /// not judged yet.
    fn requeue(&mut self, addr: IpAddr, priority: Priority) {
        match priority {
            Priority::Nudged => self.nudged_again.push_back(addr),
            Priority::Scanned => self.scanned_again.push_back(addr),
        }
    }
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
            .next_end()
            .map_or(next_scan, |end| end.min(next_scan));
        tokio::select! {
            Some(done) = tasks.join_next() => {
                match done {
                    Ok((addr, sources, ok)) => {
                        finished(&mut dispatch, addr, &sources, ok);
                    }
                    Err(e) => warn!(target: VREQ, "an attribute refresh task ended abnormally: {e}"),
                }
            }
            () = asm.refresher.notify.notified() => {}
            () = tokio::time::sleep_until(wake) => {}
        }
    }
}

/// Replace the scanned queues with a new [scan], which lists every actor in
/// them that is still due, and drop the backoff of every actor neither in it
/// nor in flight: one no longer due needs no retry, so actors churning
/// through an outage leave no entries behind.
async fn rescan(asm: &Assembly, dispatch: &mut Dispatch) {
    dispatch.scanned = scan(asm).await;
    dispatch.scanned_again.clear();
    let queued: HashSet<IpAddr> = dispatch.scanned.iter().copied().collect();
    dispatch
        .backoff
        .retain(|addr| queued.contains(addr) || dispatch.in_flight.contains_key(addr));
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

/// Start a refresh for each queued actor that is due one, in priority order
/// (the nudged, then the last scan's), while every queryable service has a
/// slot under its cap. An actor whose backoff has ended goes before those of
/// its priority not judged yet, the first to end first.
///
/// Each entry is taken before its actor is judged, and only when a refresh
/// could start, so none is put back. It is then dropped, unless it is
/// started: an actor with a refresh in flight or backing off is acted on
/// when that ends, by the queue of the higher of its priorities, and one
/// with nothing due (or gone) needs nothing. A call costs the refreshes it
/// starts and the entries it drops, not what stays queued or backing off. It
/// takes no more entries than were queued when it began.
fn start_due(
    asm: &Arc<Assembly>,
    cap: usize,
    dispatch: &mut Dispatch,
    tasks: &mut JoinSet<Finished>,
) {
    for (addr, priority) in dispatch.backoff.take_ended(Instant::now()) {
        dispatch.requeue(addr, priority);
    }
    let reader = asm.actor_mgr.actor_reader();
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
    // At most as many entries as are queued now, so that a pass ends however
    // fast nudges arrive. Any entry this leaves behind is taken by the next
    // pass, which the notification of the nudge that arrived starts at once.
    let queued = dispatch.queued(&asm.refresher);
    for _ in 0..queued {
        // Every refresh takes a slot in every queryable service, so once one
        // is at its cap none can start: the entries left wait for a slot.
        let has_slot = |source| dispatch.per_source.get(source).copied().unwrap_or(0) < cap;
        if !sources.iter().all(has_slot) {
            break;
        }
        let Some((addr, priority)) = dispatch.take_next(&asm.refresher) else {
            break;
        };
        if let Some(flight) = dispatch.in_flight.get_mut(&addr) {
            flight.raise(priority);
            continue;
        }
        // Judged as of now, not as of the start of the pass: the entry may be
        // a nudge made since, for an answer that has just run out.
        let is_due = reader
            .get_actor_by_zpr_addr(&addr)
            .is_ok_and(|actor| due(asm, &actor, SystemTime::now()));
        if !is_due {
            dispatch.backoff.remove(&addr);
            continue;
        }
        if dispatch.backoff.holds_back(&addr, priority) {
            continue;
        }
        dispatch.in_flight.insert(addr, priority);
        for source in &sources {
            *dispatch.per_source.entry(source.clone()).or_default() += 1;
        }
        let (asm, sources, services) = (asm.clone(), sources.clone(), services.clone());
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
}

/// Record that the refresh of `addr`, which took a slot in each of
/// `sources`, ended, `ok` or not. A failure backs the actor off. A success
/// clears its backoff and queues it to be judged again
/// ([Dispatch::requeue]): it may have been invalidated in flight.
fn finished(dispatch: &mut Dispatch, addr: IpAddr, sources: &[String], ok: bool) {
    let priority = dispatch
        .in_flight
        .remove(&addr)
        .expect("a refresh that ends was in flight");
    for source in sources {
        if let Some(count) = dispatch.per_source.get_mut(source) {
            *count = count.saturating_sub(1);
        }
    }
    if ok {
        dispatch.backoff.remove(&addr);
        dispatch.requeue(addr, priority);
    } else {
        dispatch.backoff.failed(addr, priority);
    }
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
            priority: Priority::Scanned,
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
        let mut kept: Vec<IpAddr> = dispatch.backoff.records.keys().copied().collect();
        kept.sort_unstable();
        assert_eq!(kept, vec![client]);

        // A scan that no longer finds the client due drops its backoff too.
        crate::test_helpers::stamp_fresh(&asm, client, 0);
        rescan(&asm, &mut dispatch).await;
        assert!(dispatch.backoff.records.is_empty());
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
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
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
            dispatch.in_flight.contains_key(&highest),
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

    /// The refresher's loop driven one step at a time: a test makes each
    /// pass, and says how each refresh ended instead of running it. Time is
    /// paused, so a backoff ends only when the test advances it.
    struct Stepped {
        asm: Arc<Assembly>,
        node: IpAddr,
        svc: Arc<HookedService>,
        dispatch: Dispatch,
        cap: usize,
    }

    impl Stepped {
        /// An assembly with one queryable service, where no actor is due, and
        /// a refresher that starts at most `cap` refreshes at once.
        async fn new(cap: usize) -> Self {
            let (asm, node) = build_sweep_asm(false).await;
            let svc = Arc::new(HookedService::default());
            asm.ts_mgr.update_services(vec![svc.clone()]);
            asm.policy_mgr.add_trusted_service_for_tests(svc.clone());
            fetched_but(&asm, None);
            tokio::time::pause();
            Stepped {
                asm,
                node,
                svc,
                dispatch: Dispatch::default(),
                cap,
            }
        }

        /// Add `count` adapters, each due for a refresh. Their addresses
        /// descend, so no order below is address order by accident.
        async fn add_due(&self, count: usize) -> Vec<IpAddr> {
            let mut adapters = Vec::with_capacity(count);
            for i in (1..=count).rev() {
                let addr: IpAddr = format!("fd5a:5052:4500::{i:x}").parse().unwrap();
                let actor = make_adapter_actor_defexp(&addr.to_string(), &format!("step-{i}"));
                self.asm
                    .actor_mgr
                    .add_adapter_via_node(&actor, &self.node, &Default::default())
                    .await
                    .unwrap();
                adapters.push(addr);
            }
            adapters
        }

        /// Nudge every actor of `addrs`, in order.
        fn nudge(&self, addrs: &[IpAddr]) {
            for addr in addrs {
                self.asm.refresher.nudge(*addr);
            }
        }

        /// The nudged queue, in order.
        fn queued(&self) -> Vec<IpAddr> {
            let nudged = self.asm.refresher.nudged.lock().unwrap();
            assert_eq!(nudged.order.len(), nudged.members.len());
            nudged.order.iter().copied().collect()
        }

        /// Make one pass, and return the actors it started, by address. The
        /// refreshes themselves never run.
        fn pass(&mut self) -> Vec<IpAddr> {
            let before: HashSet<IpAddr> = self.in_flight().into_iter().collect();
            let mut tasks = JoinSet::new();
            start_due(&self.asm, self.cap, &mut self.dispatch, &mut tasks);
            let mut started = self.in_flight();
            started.retain(|addr| !before.contains(addr));
            assert_eq!(started.len(), tasks.len(), "one refresh per actor");
            started
        }

        /// The actors with a refresh in flight, by address.
        fn in_flight(&self) -> Vec<IpAddr> {
            let mut addrs: Vec<IpAddr> = self.dispatch.in_flight.keys().copied().collect();
            addrs.sort_unstable();
            addrs
        }

        /// End the refresh of `addr`, `ok` or not, without changing the actor.
        fn end(&mut self, addr: IpAddr, ok: bool) {
            let sources = [TS_SOURCE.to_string()];
            finished(&mut self.dispatch, addr, &sources, ok);
        }

        /// End the refresh of `addr` with an answer that makes it fresh.
        fn refreshed(&mut self, addr: IpAddr) {
            crate::test_helpers::stamp_fresh(&self.asm, addr, 0);
            self.end(addr, true);
        }

        /// Make passes until one starts nothing, ending each refresh with an
        /// answer, and return the actors in the order they were started. For
        /// a cap of one, so that each pass starts one.
        fn drain(&mut self) -> Vec<IpAddr> {
            assert_eq!(self.cap, 1, "one start per pass gives the order");
            let mut order = Vec::new();
            while let [addr] = self.pass()[..] {
                self.refreshed(addr);
                order.push(addr);
            }
            order
        }
    }

    impl Drop for Stepped {
        /// Let time run again, so a test can step more than one refresher.
        fn drop(&mut self) {
            tokio::time::resume();
        }
    }

    /// What [HookedService] runs once, at a lookup handle the test chose.
    type Hook = Box<dyn FnOnce() + Send>;

    /// A queryable service that counts the times its lookup handle is asked
    /// for, which judging an actor does, and runs a hook at one of them. It
    /// is never looked up.
    #[derive(Default)]
    struct HookedService {
        asked: AtomicUsize,
        /// The hook, and the count at which it runs.
        hook: Mutex<Option<(usize, Hook)>>,
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::AttributeLookup for HookedService {
        async fn get_attributes_for_actor(
            &self,
            _identities: &[(String, String)],
        ) -> Result<Vec<Attribute>, ServiceError> {
            unreachable!("a stepped refresh never runs")
        }
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::TrustedServiceInterface for HookedService {
        async fn flush(&self) -> Result<(), ServiceError> {
            Ok(())
        }

        fn get_source_id(&self) -> &str {
            TS_SOURCE
        }

        fn lookup(&self) -> Option<&dyn crate::trusted_services::AttributeLookup> {
            let asked = self.asked.fetch_add(1, Ordering::SeqCst) + 1;
            // Taken before it runs: the hook may ask for the handle itself.
            let hook = self
                .hook
                .lock()
                .unwrap()
                .take_if(|(at, _)| *at == asked)
                .map(|(_, hook)| hook);
            if let Some(hook) = hook {
                hook();
            }
            Some(self)
        }
    }

    /// `addrs`, by address.
    fn by_address(addrs: &[IpAddr]) -> Vec<IpAddr> {
        let mut addrs = addrs.to_vec();
        addrs.sort_unstable();
        addrs
    }

    /// One wake takes from the queue what it starts and nothing else: with
    /// many more actors nudged than the cap, the rest keep their order
    /// (org-zpr/zl-zipline#376).
    #[tokio::test]
    async fn test_a_wake_takes_only_the_entries_it_starts() {
        const CAP: usize = 8;
        let mut stepped = Stepped::new(CAP).await;
        let adapters = stepped.add_due(500).await;
        stepped.nudge(&adapters);
        assert_eq!(stepped.pass(), by_address(&adapters[..CAP]));
        assert_eq!(stepped.queued(), adapters[CAP..]);
        // With no slot free, another wake takes nothing.
        assert!(stepped.pass().is_empty());
        assert_eq!(stepped.queued(), adapters[CAP..]);
    }

    /// Draining the queue refreshes every nudged actor exactly once, in the
    /// order they were nudged, and leaves nothing behind.
    #[tokio::test]
    async fn test_a_drain_refreshes_each_nudged_actor_once_in_order() {
        let mut stepped = Stepped::new(1).await;
        let adapters = stepped.add_due(100).await;
        stepped.nudge(&adapters);
        assert_eq!(stepped.drain(), adapters);
        assert!(stepped.queued().is_empty());
        assert!(stepped.in_flight().is_empty());
    }

    /// A nudge is not lost when it comes after its actor was judged not due
    /// and before the pass ends: it is a new entry, which stays queued.
    #[tokio::test]
    async fn test_a_nudge_during_a_pass_is_not_lost() {
        let mut stepped = Stepped::new(1).await;
        let [nudged_late, due_now] = stepped.add_due(2).await[..] else {
            unreachable!("two adapters");
        };
        let asm = stepped.asm.clone();
        crate::test_helpers::stamp_fresh(&asm, nudged_late, 0);
        // How often a pass that judges only the fresh actor asks for the
        // lookup handle: the next time is while the other one is judged.
        stepped.nudge(&[nudged_late]);
        let asked = stepped.svc.asked.load(Ordering::SeqCst);
        assert!(stepped.pass().is_empty());
        let one_judged = stepped.svc.asked.load(Ordering::SeqCst) - asked;

        stepped.nudge(&[nudged_late, due_now]);
        let at = stepped.svc.asked.load(Ordering::SeqCst) + one_judged + 1;
        let hook = move || {
            asm.freshness.invalidate(nudged_late, TS_SOURCE, 1);
            asm.refresher.nudge(nudged_late);
        };
        *stepped.svc.hook.lock().unwrap() = Some((at, Box::new(hook)));
        assert_eq!(stepped.pass(), [due_now]);
        assert!(stepped.svc.hook.lock().unwrap().is_none(), "the hook ran");
        assert_eq!(stepped.queued(), [nudged_late]);
    }

    /// A pass ends though nudges keep coming: one that arrives during it is
    /// left for the next, which its own notification starts at once.
    #[tokio::test]
    async fn test_a_pass_leaves_the_nudges_that_arrive_during_it() {
        let mut stepped = Stepped::new(1).await;
        let addr = stepped.add_due(1).await[0];
        let asm = stepped.asm.clone();
        crate::test_helpers::stamp_fresh(&asm, addr, 0);
        // The last time a pass that judges only `addr` asks for the lookup
        // handle is while it judges it.
        stepped.nudge(&[addr]);
        let asked = stepped.svc.asked.load(Ordering::SeqCst);
        assert!(stepped.pass().is_empty());
        let at = 2 * stepped.svc.asked.load(Ordering::SeqCst) - asked;

        stepped.nudge(&[addr]);
        let hook = move || asm.refresher.nudge(addr);
        *stepped.svc.hook.lock().unwrap() = Some((at, Box::new(hook)));
        assert!(stepped.pass().is_empty());
        assert!(stepped.svc.hook.lock().unwrap().is_none(), "the hook ran");
        assert_eq!(stepped.queued(), [addr]);
    }

    /// Actors backing off are in no queue, so a wake does not pass them: a
    /// nudged actor starts and every backoff stays. Once the backoffs end
    /// they are retried, the first to end first.
    #[tokio::test]
    async fn test_actors_backing_off_are_not_walked_and_are_retried_in_order() {
        const FAILING: usize = 20;
        let mut stepped = Stepped::new(FAILING).await;
        let adapters = stepped.add_due(FAILING + 1).await;
        let (other, failing) = adapters.split_first().unwrap();
        stepped.nudge(failing);
        assert_eq!(stepped.pass().len(), FAILING);
        // They fail one after the other, the last nudged first.
        for addr in failing.iter().rev() {
            stepped.end(*addr, false);
            tokio::time::advance(Duration::from_millis(10)).await;
        }
        assert!(stepped.pass().is_empty());
        assert!(stepped.queued().is_empty(), "no entry is kept for them");

        // A nudge starts at once, and shortens no backoff.
        stepped.nudge(failing);
        stepped.nudge(&[*other]);
        assert_eq!(stepped.pass(), [*other]);
        assert!(stepped.queued().is_empty());
        assert_eq!(stepped.dispatch.backoff.waiting.len(), FAILING);
        stepped.refreshed(*other);

        tokio::time::advance(BACKOFF_MIN).await;
        stepped.cap = 1;
        let first_to_fail: Vec<IpAddr> = failing.iter().rev().copied().collect();
        assert_eq!(stepped.drain(), first_to_fail);
        assert!(stepped.dispatch.backoff.records.is_empty());
    }

    /// Retries keep their order across passes: with every slot taken while
    /// one backoff ends after another, the first to end is still retried
    /// first, in either queue. Were a later one to pass it, the first could
    /// wait for as long as an outage lasts.
    #[tokio::test]
    async fn test_retries_keep_their_order_while_no_slot_is_free() {
        for priority in [Priority::Nudged, Priority::Scanned] {
            let mut stepped = Stepped::new(4).await;
            let adapters = stepped.add_due(4).await;
            let (busy, failing) = adapters.split_first().unwrap();
            match priority {
                Priority::Nudged => stepped.nudge(&adapters),
                Priority::Scanned => stepped.dispatch.scanned = adapters.clone().into(),
            }
            assert_eq!(stepped.pass(), by_address(&adapters));
            for addr in failing {
                stepped.end(*addr, false);
                tokio::time::advance(Duration::from_millis(10)).await;
            }
            // The one slot left is taken while each backoff ends, one a pass.
            stepped.cap = 1;
            tokio::time::advance(BACKOFF_MIN - Duration::from_millis(30)).await;
            for _ in failing {
                assert!(stepped.pass().is_empty());
                tokio::time::advance(Duration::from_millis(10)).await;
            }
            stepped.refreshed(*busy);
            assert_eq!(stepped.drain(), failing, "{priority:?}");
        }
    }

    /// A retry goes back to the queue its actor came from: a scanned actor
    /// whose backoff has ended waits for the nudged ones.
    #[tokio::test]
    async fn test_a_scanned_actors_retry_waits_for_the_nudged() {
        let mut stepped = Stepped::new(1).await;
        let [scanned, nudged] = stepped.add_due(2).await[..] else {
            unreachable!("two adapters");
        };
        stepped.dispatch.scanned = [scanned].into();
        assert_eq!(stepped.pass(), [scanned]);
        stepped.end(scanned, false);
        tokio::time::advance(BACKOFF_MIN).await;
        stepped.nudge(&[nudged]);
        assert_eq!(stepped.drain(), [nudged, scanned]);
    }

    /// A scanned actor nudged while its refresh is in flight, or while it
    /// backs off, is retried as a nudged one, though the nudge's own entry
    /// was dropped: ahead of an actor nudged after it.
    #[tokio::test]
    async fn test_an_actor_nudged_in_flight_or_backing_off_is_retried_as_nudged() {
        for nudged_in_flight in [true, false] {
            // Two slots, so a pass has one free to take the nudge with.
            let mut stepped = Stepped::new(2).await;
            let [raised, other] = stepped.add_due(2).await[..] else {
                unreachable!("two adapters");
            };
            stepped.dispatch.scanned = [raised].into();
            assert_eq!(stepped.pass(), [raised]);
            if nudged_in_flight {
                stepped.nudge(&[raised]);
                assert!(stepped.pass().is_empty(), "one refresh per actor");
                stepped.end(raised, false);
            } else {
                stepped.end(raised, false);
                stepped.nudge(&[raised]);
                assert!(stepped.pass().is_empty(), "a nudge shortens no backoff");
            }
            assert!(stepped.queued().is_empty());

            tokio::time::advance(BACKOFF_MIN).await;
            stepped.nudge(&[other]);
            stepped.cap = 1;
            assert_eq!(stepped.drain(), [raised, other]);
        }
    }

    /// An actor invalidated while its refresh is in flight is refreshed again
    /// at once, without waiting for a scan or another nudge, whichever queue
    /// it came from.
    #[tokio::test]
    async fn test_an_actor_invalidated_in_flight_is_refreshed_again() {
        for priority in [Priority::Nudged, Priority::Scanned] {
            let mut stepped = Stepped::new(1).await;
            let addr = stepped.add_due(1).await[0];
            match priority {
                Priority::Nudged => stepped.nudge(&[addr]),
                Priority::Scanned => stepped.dispatch.scanned = [addr].into(),
            }
            assert_eq!(stepped.pass(), [addr]);
            // The answer is from before the invalidation, so it leaves the
            // actor unknown.
            stepped.asm.freshness.invalidate(addr, TS_SOURCE, 1);
            stepped.end(addr, true);
            assert_eq!(stepped.pass(), [addr], "{priority:?}");
        }
    }
}
