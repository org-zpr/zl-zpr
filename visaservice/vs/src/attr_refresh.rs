//! The housekeeper's attribute refresh (`docs/VS_CONTROL_JOURNAL.md`,
//! "Attribute refresh"; org-zpr/zl-zipline#360).
//!
//! The only source of attribute refreshes. An actor is due for a refresh
//! from a queryable trusted service the policy declares when what it holds
//! from it is not current: not fresh ([crate::freshness]), or the answer it
//! came from holds for less than [ATTRIBUTE_REFRESH_AHEAD] ([due_sources],
//! [is_current]). The refresher fetches from the service by the actor's
//! lookup identities, never with one that is not current
//! ([lookup_identities_for]), and queues the result as an operation
//! ([crate::journal::refresh]); it never writes an actor. The visa service's
//! own actor is never refreshed ([never_looked_up]). In priority order it
//! refreshes:
//!
//! 1. actors the visa path nudged ([Refresher::nudge]);
//! 2. actors with a live visa;
//! 3. idle actors.
//!
//! The last two come from a scan of every actor, every [SCAN_PERIOD]. At most
//! the configured cap of refreshes per trusted service is in flight
//! ([crate::config::VSConfig::refresh_cap]), and at most one per actor, so a
//! burst of nudges for an actor gives one refresh. A fetch that fails is
//! retried with backoff, from [BACKOFF_MIN] doubling to [BACKOFF_MAX]; until
//! a later one succeeds, the visa path treats what the actor holds from the
//! service as unknown, and expiry caps the visas granted on it.
//!
//! OIDC claims are not refreshed here: they cannot be queried, and only a
//! renewal replaces them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use libeval::actor::Actor;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, warn};

use crate::assembly::Assembly;
use crate::config::ATTRIBUTE_REFRESH_AHEAD;
use crate::connection_control::actor_session;
use crate::journal::{self, Outcome, Refresh, Requester};
use crate::logging::targets::VREQ;
use crate::trusted_services::{answer_valid_until, lookup_identities};

/// How often the refresher reads every actor for refreshes due ahead of
/// expiry and for unknown attributes nobody nudged.
pub const SCAN_PERIOD: Duration = Duration::from_secs(5);

/// The first retry delay of a failed fetch.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);

/// The longest retry delay of a fetch that keeps failing.
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// The visa path's handle on the refresher: the actors it nudged, in the
/// order it nudged them. One per visa service, in the [Assembly] as
/// `refresher`.
#[derive(Default)]
pub struct Refresher {
    nudged: Mutex<VecDeque<IpAddr>>,
    notify: tokio::sync::Notify,
}

impl Refresher {
    /// Ask for the actor at `addr` to be refreshed before any other the
    /// refresher has not started: the visa path saw attributes it holds
    /// unknown or due. A nudge for an actor already nudged is the same nudge.
    pub fn nudge(&self, addr: IpAddr) {
        let mut nudged = self.nudged.lock().expect("refresher lock poisoned");
        if !nudged.contains(&addr) {
            nudged.push_back(addr);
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

/// Whether what the actor at `addr` holds from the trusted service `source`
/// is current at `now`: fresh by positions ([crate::freshness]) and, for a
/// queryable service, within the validity of the answer it came from (the
/// soonest expiry of what it returned, or the store's answer lifetime for an
/// empty answer, [crate::trusted_services::answer_valid_until]). A queryable
/// pair whose fetch recorded no validity is not current.
pub(crate) fn is_current(asm: &Assembly, addr: &IpAddr, source: &str, now: SystemTime) -> bool {
    if !asm.freshness.is_fresh(addr, source) {
        return false;
    }
    match asm.ts_mgr.source_is_queryable(source) {
        Some(true) => asm
            .freshness
            .valid_until(addr, source)
            .is_some_and(|valid_until| valid_until > now),
        _ => true,
    }
}

/// The lookup identities to ask the queryable trusted service `source` for
/// `actor` by under `policy` ([lookup_identities]), sorted, or `None` if one
/// of them comes from another trusted service the current policy declares
/// that is not current for the actor ([is_current]): a key that service may
/// no longer vouch for is no key to look the actor up by, and the lookup is
/// never made with the rest instead, whose answer would be "nothing" for an
/// actor that may have something. An identity `source` vended itself (the
/// user authority it derived) is its own to ask by.
pub(crate) fn lookup_identities_for(
    asm: &Assembly,
    policy: &libeval::policy::Policy,
    actor: &Actor,
    source: &str,
    now: SystemTime,
) -> Option<Vec<(String, String)>> {
    let addr = actor.get_zpr_addr()?;
    let mut identities = lookup_identities(&policy.lookup_identity_keys(), actor.attrs_iter());
    let unknown = identities
        .iter()
        .filter_map(|(key, _)| actor.get_attribute(key))
        .map(|attr| attr.get_source())
        .filter(|vouched_by| {
            *vouched_by != source && asm.ts_mgr.source_is_queryable(vouched_by).is_some()
        })
        .any(|vouched_by| !is_current(asm, addr, vouched_by, now));
    if unknown {
        return None;
    }
    identities.sort_unstable();
    Some(identities)
}

/// The queryable trusted services the current policy declares that `actor`
/// is due for a refresh from at `now`: what it holds from one is not fresh,
/// or the answer it came from holds no longer than [ATTRIBUTE_REFRESH_AHEAD]
/// (zl-zipline#275), so a visa granted on it can still reach
/// [crate::config::MIN_VISA_LIFETIME]. A service it holds nothing from is
/// due the same way: a change notice may have given it something, and an
/// empty answer holds only for the store's answer lifetime. A service the
/// actor cannot be looked up in yet ([lookup_identities_for]) is not due:
/// the refresh of the service its identity comes from is. An actor without
/// an address, or one never looked up ([never_looked_up]), has nothing to
/// refresh.
pub fn due_sources(asm: &Assembly, actor: &Actor, now: SystemTime) -> Vec<String> {
    let Some(addr) = actor.get_zpr_addr() else {
        return Vec::new();
    };
    if never_looked_up(asm, addr) {
        return Vec::new();
    }
    let policy = asm.policy_mgr.get_current();
    asm.ts_mgr
        .queryable_sources()
        .into_iter()
        .filter(|source| !is_current(asm, addr, source, now + ATTRIBUTE_REFRESH_AHEAD))
        .filter(|source| lookup_identities_for(asm, &policy, actor, source, now).is_some())
        .collect()
}

/// The queryable trusted services the current policy declares that what
/// `actor` holds from is unknown: not current ([is_current]), whatever it
/// holds from them, nothing included. An actor without an address has
/// nothing current; one never looked up ([never_looked_up]) is never
/// unknown. The visa path refuses a request while this is not empty for
/// either actor.
pub fn unknown_sources(asm: &Assembly, actor: &Actor) -> Vec<String> {
    let addr = actor.get_zpr_addr();
    if addr.is_some_and(|addr| never_looked_up(asm, addr)) {
        return Vec::new();
    }
    let now = SystemTime::now();
    asm.ts_mgr
        .queryable_sources()
        .into_iter()
        .filter(|source| addr.is_none_or(|addr| !is_current(asm, addr, source, now)))
        .collect()
}

/// A failed fetch's retry: not before `until`, and the delay after it.
struct Backoff {
    until: Instant,
    delay: Duration,
}

/// What the refresher's loop keeps between passes.
#[derive(Default)]
struct Dispatch {
    /// The actors with a refresh in flight.
    in_flight: HashSet<IpAddr>,
    /// How many refreshes are in flight from each trusted service.
    per_source: HashMap<String, usize>,
    /// The (actor, service) pairs whose last fetch failed.
    backoff: HashMap<(IpAddr, String), Backoff>,
    /// The last scan's actors with a refresh due, those with a live visa
    /// first.
    scanned: VecDeque<IpAddr>,
}

/// Run the refresher until dropped: the housekeeper runs it beside its
/// deadlines (`auth_sweep::spawn_housekeeper`). Its refreshes run in a
/// [JoinSet] it owns, so dropping it cancels them.
pub(crate) async fn run(asm: Arc<Assembly>) {
    let cap = asm.config.refresh_cap();
    let mut tasks: JoinSet<(IpAddr, String, bool)> = JoinSet::new();
    let mut dispatch = Dispatch::default();
    let mut next_scan = Instant::now();
    loop {
        if Instant::now() >= next_scan {
            dispatch.scanned = scan(&asm).await;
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
                    Ok((addr, source, ok)) => finished(&mut dispatch, addr, source, ok),
                    Err(e) => warn!(target: VREQ, "an attribute refresh task ended abnormally: {e}"),
                }
            }
            () = asm.refresher.notify.notified() => {}
            () = tokio::time::sleep_until(wake) => {}
        }
    }
}

/// The actors with a refresh due, those with a live visa first, each in
/// address order.
async fn scan(asm: &Assembly) -> VecDeque<IpAddr> {
    let live = asm.visa_mgr.actors_behind_live_visas().await;
    let reader = asm.actor_mgr.actor_reader();
    let now = SystemTime::now();
    let mut due: Vec<(bool, IpAddr)> = reader
        .list_actors(None)
        .into_iter()
        .map(|(addr, _)| addr)
        .filter(|addr| {
            reader
                .get_actor_by_zpr_addr(addr)
                .is_ok_and(|actor| !due_sources(asm, &actor, now).is_empty())
        })
        .map(|addr| (!live.contains(&addr), addr))
        .collect();
    due.sort_unstable();
    due.into_iter().map(|(_, addr)| addr).collect()
}

/// Start a refresh for each actor that is due one, in priority order (the
/// nudged, then the last scan's), while the cap of its trusted service
/// allows: one per actor, from the first service due that is neither
/// backing off nor at its cap. An actor with nothing left due leaves the
/// queues; one held back by a cap, a backoff or a refresh in flight stays.
// ponytail: walks every queued actor per wake, O(actors); index the queues by
// service if a large scan makes this show.
fn start_due(
    asm: &Arc<Assembly>,
    cap: usize,
    dispatch: &mut Dispatch,
    tasks: &mut JoinSet<(IpAddr, String, bool)>,
) {
    let nudged: Vec<IpAddr> = asm
        .refresher
        .nudged
        .lock()
        .expect("refresher lock poisoned")
        .iter()
        .copied()
        .collect();
    let reader = asm.actor_mgr.actor_reader();
    let now = SystemTime::now();
    let mut settled = HashSet::new();
    for addr in nudged.iter().chain(dispatch.scanned.iter()) {
        if dispatch.in_flight.contains(addr) || settled.contains(addr) {
            continue;
        }
        let Ok(actor) = reader.get_actor_by_zpr_addr(addr) else {
            settled.insert(*addr);
            continue;
        };
        let due = due_sources(asm, &actor, now);
        if due.is_empty() {
            settled.insert(*addr);
            continue;
        }
        // An actor whose due services all back off stays queued: the loop
        // wakes when the first backoff ends.
        let Some(source) = due.into_iter().find(|source| {
            let backing_off = dispatch
                .backoff
                .get(&(*addr, source.clone()))
                .is_some_and(|backoff| backoff.until > Instant::now());
            !backing_off && dispatch.per_source.get(source).copied().unwrap_or(0) < cap
        }) else {
            continue;
        };
        dispatch.in_flight.insert(*addr);
        *dispatch.per_source.entry(source.clone()).or_default() += 1;
        let (asm, addr) = (asm.clone(), *addr);
        tasks.spawn(async move {
            let ok = refresh_one(&asm, addr, &source).await;
            (addr, source, ok)
        });
    }
    asm.refresher
        .nudged
        .lock()
        .expect("refresher lock poisoned")
        .retain(|addr| !settled.contains(addr));
    dispatch.scanned.retain(|addr| !settled.contains(addr));
}

/// Record that the refresh of `addr` from `source` ended, `ok` or not: a
/// failure backs the pair off, a success clears its backoff.
fn finished(dispatch: &mut Dispatch, addr: IpAddr, source: String, ok: bool) {
    dispatch.in_flight.remove(&addr);
    if let Some(count) = dispatch.per_source.get_mut(&source) {
        *count = count.saturating_sub(1);
    }
    let key = (addr, source);
    if ok {
        dispatch.backoff.remove(&key);
        return;
    }
    let delay = dispatch
        .backoff
        .get(&key)
        .map_or(BACKOFF_MIN, |backoff| (backoff.delay * 2).min(BACKOFF_MAX));
    dispatch.backoff.insert(
        key,
        Backoff {
            until: Instant::now() + delay,
            delay,
        },
    );
}

/// Fetch the attributes of the actor at `addr` from `source` and queue the
/// result ([journal::refresh]). The fetch is stamped with the position the
/// journal had applied before it read the policy and the actor
/// ([crate::journal::Journal::applied]). Returns false if the fetch or the
/// queueing failed, for a retry; true if the result was queued, whatever
/// its outcome, or there is nothing to fetch (the actor or the service is
/// gone).
pub(crate) async fn refresh_one(asm: &Arc<Assembly>, addr: IpAddr, source: &str) -> bool {
    let fetched_at = asm.journal.applied();
    let psnap = asm.policy_mgr.get_current_snapshot();
    let Ok(actor) = asm.actor_mgr.actor_reader().get_actor_by_zpr_addr(&addr) else {
        return true;
    };
    // The store the refresh op checks the service against: the published one.
    let Some(store) = asm.ts_mgr.published(source) else {
        return true;
    };
    let Some(lookup) = store.lookup() else {
        return true;
    };
    let asked = SystemTime::now();
    // No lookup is made with an identity that is not current; the refresh of
    // the service it comes from, or a login, makes it current.
    let Some(identities) = lookup_identities_for(asm, psnap.policy(), &actor, source, asked) else {
        debug!(target: VREQ, "attribute refresh of {addr} from {source}: an identity is unknown, no lookup");
        return true;
    };
    let attrs = match lookup.get_attributes_for_actor(&identities).await {
        Ok(attrs) => attrs,
        Err(e) => {
            warn!(target: VREQ, "attribute refresh of {addr} from {source} failed: {e}");
            return false;
        }
    };
    let request = Refresh {
        actor: addr,
        source: source.to_string(),
        session: actor_session(&actor).map(str::to_string),
        fetched_at,
        identities,
        valid_until: answer_valid_until(lookup, &attrs, asked),
        attrs,
    };
    match journal::refresh(asm, request, Requester::Service("housekeeper")).await {
        // A refusal is retried with backoff like a failed fetch: the state
        // that refused it may not have moved.
        Ok(Outcome::Rejected(reason)) => {
            warn!(target: VREQ, "attribute refresh of {addr} from {source} was refused: {reason}");
            false
        }
        Ok(outcome) => {
            debug!(target: VREQ, "attribute refresh of {addr} from {source}: {outcome:?}");
            true
        }
        Err(e) => {
            warn!(target: VREQ, "attribute refresh of {addr} from {source} was not carried out: {e}");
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

    /// Give every actor of `build_sweep_asm` but `except` a fetch from
    /// [TS_SOURCE], so only the actors a test adds are due. (A refresh of a
    /// sweep node would re-run its approval, which the test policy does not
    /// grant, and tear it down.)
    fn fetched_but(asm: &Assembly, except: Option<IpAddr>) {
        for addr in SWEEP_ACTORS.map(|a| a.parse::<IpAddr>().unwrap()) {
            if Some(addr) != except {
                asm.freshness
                    .accept(addr, TS_SOURCE, 0, crate::test_helpers::valid_hour());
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
            asm.freshness.is_fresh(&client, TS_SOURCE)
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
            asm.freshness.is_fresh(&client, TS_SOURCE)
        })
        .await;
        refresher.abort();
        let waited = failed.elapsed();
        assert!(
            waited < SCAN_PERIOD - BACKOFF_MIN,
            "retried after {waited:?}, not at its backoff"
        );
    }

    /// A trusted service whose lookups take a while, counting how many are
    /// in flight at once.
    #[derive(Default)]
    struct SlowService {
        in_flight: AtomicUsize,
        most: AtomicUsize,
        done: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::AttributeLookup for SlowService {
        async fn get_attributes_for_actor(
            &self,
            _identities: &[(String, String)],
        ) -> Result<Vec<Attribute>, ServiceError> {
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            self.done.fetch_add(1, Ordering::SeqCst);
            Ok(vec![
                AttributeSource::new(TS_SOURCE)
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
            TS_SOURCE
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
        let svc = Arc::new(SlowService::default());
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
                .all(|addr| asm.freshness.is_fresh(addr, TS_SOURCE))
        })
        .await;
        refresher.abort();
        let cap = asm.config.refresh_cap();
        let most = svc.most.load(Ordering::SeqCst);
        assert!(most <= cap, "{most} in flight, cap {cap}");
        assert!(most > 1, "refreshes run side by side");
    }
}
