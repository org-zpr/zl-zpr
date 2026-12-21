//! Attribute freshness as log positions, per actor (`docs/VS_CONTROL_JOURNAL.md`,
//! "Freshness is log positions"; org-zpr/zl-zipline#360).
//!
//! The unit of freshness is an actor's **enrichment**: one ask of every
//! queryable trusted service the policy declares, by the lookup identities
//! of the actor's anchors ([crate::trusted_services::enrich]). An actor's
//! **anchors** are the attributes no queryable service vended: the visa
//! service's own (certificate CN, address, configuration) and the claims a
//! credential-borne service (OIDC) vouched for with a login
//! ([crate::trusted_services::is_anchor]). A queryable service's answer
//! never keys another's lookup.
//!
//! **An enrichment is fresh only if it began at or after the latest
//! invalidation of every input it used.** Its inputs are each queryable
//! service the policy declares, each lookup identity it asked by with the
//! service that identity came from, and time. Both sides are log positions
//! of the control journal:
//!
//! - **An enrichment is stamped** with the position the journal had applied
//!   when it began ([crate::journal::Journal::applied]). The operation that
//!   writes what it returned (a connect, a join, a reauthorize, a refresh
//!   result) carries it as an [Enrichment].
//! - **An invalidation is recorded against the input it names**, at the
//!   position of the operation that made it, never only against the actors
//!   stored when it applies: a flush, a notice naming no actor, and a policy
//!   install that rebuilds or drops the service name a service
//!   ([Freshness::invalidate_source]); a targeted notice names
//!   `(service, identity)` ([Freshness::invalidate_identities]), so an
//!   enrichment in flight for an actor not yet stored is ordered against it
//!   too; a provider flush names a credential-borne service, whose claims
//!   then need a new validation; and a logout written without re-enrichment
//!   names the actor ([Freshness::invalidate]).
//!
//! An enrichment makes its actor fresh (`State::check`) if:
//!
//! 1. it asked every queryable service the policy declares, by the lookup
//!    identities the actor's **current** anchors give under the current
//!    policy ([Current]): a change to the anchors or to the lookup keys by
//!    any writer that brings no accepted enrichment leaves the actor
//!    unknown. An enrichment is admitted only if it asked no other
//!    queryable service ([Freshness::admits]), so a held stamp's extra
//!    sources are exactly the services dropped since it was accepted, whose
//!    answers are unvouched under the policy: it stays fresh;
//! 2. the claims each credential-borne identity came from, as the
//!    enrichment read them, were validated at or after every invalidation of
//!    their service for the actor ([Enrichment::vouched]);
//! 3. it began at or after every invalidation of each service it asked, of
//!    each `(service, identity)` it asked by, and of the actor;
//! 4. `now` is within its validity: the soonest of its answers' expiries
//!    (for an empty answer, the store's answer lifetime) and of the expiries
//!    of the credential-borne identities it asked by.
//!
//! The same predicate decides at an apply and at every read: an operation
//! whose enrichment fails it is refused or superseded and writes nothing
//! ([Freshness::admits]); one that passes records it ([Freshness::accept]),
//! the one writer of an actor's [Stamp]; and every reader asks it of the
//! stamp held ([Freshness::known]).
//!
//! Anything else is unknown, and unknown means no, never absent: the visa
//! path refuses a request while either actor is unknown, and a change
//! deadline that passes with the actor unknown revokes its visas unjudged
//! ([crate::journal::refresh]). An actor no queryable service is declared
//! for is fresh. The visa service's own actor and a fabricated AAA actor
//! are never looked up, so none of this applies to them
//! ([crate::attr_refresh::never_looked_up]).
//!
//! **Credential-borne claims** cannot be queried: only a login or renewal
//! validates them again. Each is fresh while the validation is at or after
//! every invalidation of its service for the actor
//! ([Freshness::claims_are_fresh]), and claims that are not are judged
//! marked expired ([Freshness::judged]): they satisfy no allow and fail a
//! deny closed.
//!
//! The journal's applier is the only writer, at the apply of an operation;
//! readers take the lock briefly. Everything here is memory only: a start
//! trusts none of it, so every actor starts unknown, and the start stores
//! the change deadlines it owes as a flush would (`main`).
//!
//! The change deadlines live here too, at most one per actor: an operation
//! that makes actors unknown stores one for each it owes one, ten seconds
//! out (`docs/VS_CONTROL_JOURNAL.md`, invariant D;
//! [crate::journal::notice::owed_deadlines]), and the housekeeper queues an
//! `AttributesUnknown` operation for each that passes while the actor is
//! still unknown ([crate::journal::refresh]).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libeval::actor::Actor;
use libeval::attribute::Attribute;

/// How long after an invalidation an actor it made unknown may stay so
/// before the visas that rely on it are judged with it unknown
/// (`docs/VS_CONTROL_JOURNAL.md`, "Attribute change notices").
pub const CHANGE_DEADLINE: Duration = Duration::from_secs(10);

/// A lookup identity with the source that issued it, `(source, key,
/// value)`: the visa service's own (`zpr`) or a credential-borne service.
/// The same key and value from another issuer is another input.
pub type Identity = (String, String, String);

/// One enrichment of an actor: what every queryable trusted service the
/// policy declares returned for it, asked by the lookup identities of its
/// anchors ([crate::trusted_services::enrich]). Carried by the operation
/// that writes it, whose apply records it ([Freshness::accept]).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Enrichment {
    /// The position the journal had applied when the enrichment began.
    pub fetched_at: u64,
    /// The queryable trusted services it asked, by source id, sorted.
    pub sources: Vec<String>,
    /// The lookup identities it asked them by, with their issuers, sorted.
    pub identities: Vec<Identity>,
    /// What they returned, and the user authority it derives.
    pub attrs: Vec<Attribute>,
    /// Until when the answer holds: the soonest validity of the services'
    /// answers ([crate::trusted_services::Answer]). `None` if it asked none.
    pub valid_until: Option<SystemTime>,
    /// The credential-borne services whose claims the operation validated
    /// at the same position (a connect's or login's), by source id: none for
    /// a refresh. Their claims count as validated at `fetched_at`.
    pub credentials: Vec<String>,
    /// For each other credential-borne service, by source id, the position
    /// the claims the actor held from it were validated at when the
    /// enrichment read the actor ([Freshness::validations], read before the
    /// actor): those its lookup identities came from.
    pub vouched: Vec<(String, u64)>,
}

impl Enrichment {
    /// For each credential-borne service, the position the claims this
    /// enrichment used were validated at: its own position for those it
    /// validated itself ([Self::credentials]), else as it read them
    /// ([Self::vouched]).
    fn validations(&self) -> Vec<(String, u64)> {
        let mut validations: Vec<(String, u64)> = self
            .vouched
            .iter()
            .filter(|(source, _)| !self.credentials.contains(source))
            .cloned()
            .chain(
                self.credentials
                    .iter()
                    .map(|source| (source.clone(), self.fetched_at)),
            )
            .collect();
        validations.sort_unstable();
        validations
    }
}

/// An actor's accepted enrichment, as [Freshness] keeps it.
#[derive(Debug, Clone)]
struct Stamp {
    fetched_at: u64,
    sources: Vec<String>,
    identities: Vec<Identity>,
    valid_until: Option<SystemTime>,
    /// Per credential-borne service, the position the claims it used were
    /// validated at ([Enrichment::validations]).
    validations: Vec<(String, u64)>,
    /// When it was made: the wall clock at its accept (or at the admission
    /// check of the operation carrying it). It paces the refresh of a
    /// short-lived answer ([Freshness::paced_until]).
    made: SystemTime,
}

impl Stamp {
    /// The stamp `enrichment` leaves once accepted.
    fn of(enrichment: &Enrichment) -> Self {
        Stamp {
            fetched_at: enrichment.fetched_at,
            sources: enrichment.sources.clone(),
            identities: enrichment.identities.clone(),
            valid_until: enrichment.valid_until,
            validations: enrichment.validations(),
            made: SystemTime::now(),
        }
    }
}

/// What an enrichment must have used to make an actor fresh now, read from
/// the actor as it is and the current policy
/// ([crate::attr_refresh::current]).
#[derive(Debug, Clone, Default)]
pub struct Current {
    /// The queryable trusted services the policy declares, sorted.
    pub queryable: Vec<String>,
    /// The lookup identities of the actor's anchors, with their issuers,
    /// sorted.
    pub identities: Vec<Identity>,
    /// The credential-borne services whose claims among those identities
    /// came from.
    pub credentials: Vec<String>,
}

/// Why an enrichment does not make an actor fresh ([Freshness::check]), for
/// an operation's outcome.
pub const NOT_ENRICHED: &str = "the actor holds no enrichment";
pub const NOT_DECLARED: &str = "the enrichment did not ask every queryable trusted service the \
     policy declares, or asked one it does not declare";
pub const IDENTITIES_CHANGED: &str = "the actor's lookup identities are not those the enrichment \
     asked by, or one is a claim that is not fresh; enrich again";
pub const FETCHED_BEFORE_CHANGE: &str =
    "an input of the enrichment was invalidated after it began; enrich again";
pub const PAST_VALIDITY: &str = "the enrichment is past its validity; enrich again";
pub const UNDECLARED_CREDENTIALS: &str = "the operation validated claims of a service the policy \
     does not declare as credential-borne; authenticate again";

/// What [Freshness] holds, under its one lock.
#[derive(Debug, Default)]
struct State {
    /// Per actor (by ZPR address), its accepted enrichment.
    stamps: HashMap<IpAddr, Stamp>,
    /// Per actor and credential-borne service, the position the claims it
    /// holds were last validated at: what judges claims that are not lookup
    /// identities ([Freshness::claims_are_fresh]), and what a refresh reads
    /// before the actor ([Freshness::validations]).
    claims: HashMap<IpAddr, HashMap<String, u64>>,
    /// Per actor and service, the position of the latest invalidation naming
    /// the actor.
    invalidated: HashMap<IpAddr, HashMap<String, u64>>,
    /// Per service, the position of the latest invalidation of every actor.
    sources: HashMap<String, u64>,
    /// Per `(service, key, value)`, the position of the latest change notice
    /// naming that identity, while some held enrichment that can still be
    /// fresh may have begun before it ([Freshness::invalidate_identities]
    /// drops the rest).
    identities: HashMap<(String, String, String), u64>,
    /// The latest position of an entry dropped from `identities`: every
    /// identity counts as invalidated at it, so an enrichment that began
    /// before a dropped entry, in flight when it was dropped, is still not
    /// admitted. No held enrichment that can still be fresh began before it.
    identities_floor: u64,
    /// Per actor, the change deadline it is to be fresh by.
    deadlines: HashMap<IpAddr, SystemTime>,
}

impl State {
    /// The position of the latest invalidation of what `actor` holds from
    /// `source`, by a change naming it or one naming the whole service; 0 if
    /// none.
    fn invalidated_at(&self, actor: &IpAddr, source: &str) -> u64 {
        self.invalidated
            .get(actor)
            .and_then(|sources| sources.get(source))
            .copied()
            .unwrap_or(0)
            .max(self.sources.get(source).copied().unwrap_or(0))
    }

    /// The position of the latest change notice naming the identity `(key,
    /// value)` at `source`; 0 if none.
    fn identity_invalidated_at(&self, source: &str, key: &str, value: &str) -> u64 {
        self.identities
            .get(&(source.to_string(), key.to_string(), value.to_string()))
            .copied()
            .unwrap_or(0)
            .max(self.identities_floor)
    }

    /// The position the claims `actor` holds from the credential-borne
    /// `source` were last validated at, if ever.
    fn validated_at(&self, actor: &IpAddr, source: &str) -> Option<u64> {
        self.claims
            .get(actor)
            .and_then(|claims| claims.get(source))
            .copied()
    }

    /// The one predicate of freshness (module doc): whether `stamp`, an
    /// enrichment of `actor`, makes it fresh at `now` given `current`. The
    /// claims its credential-borne identities came from are judged at the
    /// validation of the copy it used (`Stamp::validations`), never at that
    /// of the claims the actor holds now. Its validity if so (`None` while no
    /// queryable service is declared), or why not.
    fn check(
        &self,
        actor: &IpAddr,
        stamp: &Stamp,
        current: &Current,
        now: SystemTime,
    ) -> Result<Option<SystemTime>, &'static str> {
        if current.queryable.is_empty() {
            return Ok(None);
        }
        if !current
            .queryable
            .iter()
            .all(|source| stamp.sources.contains(source))
        {
            return Err(NOT_DECLARED);
        }
        let vouched = current.credentials.iter().all(|source| {
            stamp
                .validations
                .iter()
                .any(|(used, at)| used == source && *at >= self.invalidated_at(actor, source))
        });
        if stamp.identities != current.identities || !vouched {
            return Err(IDENTITIES_CHANGED);
        }
        let unchanged = current.queryable.iter().all(|source| {
            stamp.fetched_at >= self.invalidated_at(actor, source)
                && stamp.identities.iter().all(|(_, key, value)| {
                    stamp.fetched_at >= self.identity_invalidated_at(source, key, value)
                })
        });
        if !unchanged {
            return Err(FETCHED_BEFORE_CHANGE);
        }
        match stamp.valid_until {
            Some(valid_until) if now < valid_until => Ok(Some(valid_until)),
            _ => Err(PAST_VALIDITY),
        }
    }
}

/// The freshness of every actor's attributes and the change deadlines
/// (module doc). One per visa service, in the [crate::assembly::Assembly]
/// as `freshness`.
#[derive(Debug, Default)]
pub struct Freshness {
    state: RwLock<State>,
}

impl Freshness {
    /// Read the state. Never held across an `.await`.
    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().expect("freshness lock poisoned")
    }

    /// Write the state. Never held across an `.await`.
    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state.write().expect("freshness lock poisoned")
    }

    /// Record that what `actor` holds from the queryable services is what
    /// `enrichment` returned, whatever enrichment was held: the operation
    /// writing it replaced every attribute they vended. The claims of the
    /// credential-borne services it names are recorded as validated at its
    /// position. Invalidations are kept. The one writer of a [Stamp]; only
    /// the applier calls this, at the apply of an operation whose plan found
    /// the enrichment fresh ([Self::admits]), and then settles the actor's
    /// deadline ([crate::journal::refresh::settle]).
    pub fn accept(&self, actor: IpAddr, enrichment: &Enrichment) {
        let mut state = self.write();
        state.stamps.insert(actor, Stamp::of(enrichment));
        let claims = state.claims.entry(actor).or_default();
        for source in &enrichment.credentials {
            claims.insert(source.clone(), enrichment.fetched_at);
        }
    }

    /// Whether `enrichment`, carried by an operation that writes `actor`,
    /// makes it fresh at `now` given `current` (`State::check`, the
    /// predicate [Self::known] applies to the stamp held), having asked no
    /// queryable service `current` does not declare (module doc, condition
    /// 1). Why not, if not: the operation is then refused or superseded and
    /// writes nothing.
    pub fn admits(
        &self,
        actor: &IpAddr,
        enrichment: &Enrichment,
        current: &Current,
        now: SystemTime,
    ) -> Result<(), &'static str> {
        // Checked apart from the predicate, which holds for every stamp
        // while no queryable service is declared: an install dropping the
        // last one must still refuse an answer from it.
        if !enrichment
            .sources
            .iter()
            .all(|source| current.queryable.contains(source))
        {
            return Err(NOT_DECLARED);
        }
        self.read()
            .check(actor, &Stamp::of(enrichment), current, now)
            .map(|_| ())
    }

    /// The position the claims `actor` holds from each credential-borne
    /// service were last validated at, by source id, sorted: what an
    /// enrichment that reads the actor next used ([Enrichment::vouched]),
    /// read before the actor so its claims are validated at or after these.
    pub fn validations(&self, actor: &IpAddr) -> Vec<(String, u64)> {
        let mut validations: Vec<(String, u64)> = self
            .read()
            .claims
            .get(actor)
            .map(|claims| claims.iter().map(|(s, at)| (s.clone(), *at)).collect())
            .unwrap_or_default();
        validations.sort_unstable();
        validations
    }

    /// The position of the enrichment held for `actor`, if any.
    pub fn fetched_at(&self, actor: &IpAddr) -> Option<u64> {
        self.read().stamps.get(actor).map(|stamp| stamp.fetched_at)
    }

    /// Until when the enrichment held for `actor` holds, if one asked any
    /// service.
    pub fn valid_until(&self, actor: &IpAddr) -> Option<SystemTime> {
        self.read()
            .stamps
            .get(actor)
            .and_then(|stamp| stamp.valid_until)
    }

    /// When a refresh of the enrichment held for `actor` is due again, if
    /// the validity it was accepted with was shorter than `window`: an
    /// answer that short is refreshed from there, not again at once
    /// ([crate::attr_refresh::due]). That is the middle of its validity, or,
    /// for an answer that a visa of `floor` could use, the point from which
    /// a visa granted on it could no longer live `floor`, if that comes
    /// first.
    pub fn paced_until(
        &self,
        actor: &IpAddr,
        window: Duration,
        floor: Duration,
    ) -> Option<SystemTime> {
        let state = self.read();
        let stamp = state.stamps.get(actor)?;
        let held = stamp
            .valid_until?
            .duration_since(stamp.made)
            .unwrap_or_default();
        let paced = match held.checked_sub(floor) {
            Some(usable) if !usable.is_zero() => usable.min(held / 2),
            _ => held / 2,
        };
        (held < window).then(|| stamp.made + paced)
    }

    /// Whether the enrichment held for `actor` makes it fresh at `now`
    /// given `current` (module doc, `State::check`), and if so its validity,
    /// read under one lock: `None` while no queryable service is declared.
    /// Every reader of an actor's freshness goes through
    /// [crate::attr_refresh::known], which supplies `current`.
    pub fn known(
        &self,
        actor: &IpAddr,
        current: &Current,
        now: SystemTime,
    ) -> Result<Option<SystemTime>, &'static str> {
        if current.queryable.is_empty() {
            return Ok(None);
        }
        let state = self.read();
        let stamp = state.stamps.get(actor).ok_or(NOT_ENRICHED)?;
        state.check(actor, stamp, current, now)
    }

    /// Whether the claims `actor` holds from the credential-borne `source`
    /// are fresh: validated at or after every invalidation of them.
    pub fn claims_are_fresh(&self, actor: &IpAddr, source: &str) -> bool {
        let state = self.read();
        state
            .validated_at(actor, source)
            .is_some_and(|validated| validated >= state.invalidated_at(actor, source))
    }

    /// Invalidate what `actor` holds from `source` at log position `at`: a
    /// change notice naming it, or a logout written without re-enrichment.
    /// Kept for an actor with no enrichment yet, so one that began before it
    /// stays unknown. Only the applier calls this, at an apply.
    pub fn invalidate(&self, actor: IpAddr, source: &str, at: u64) {
        let mut state = self.write();
        let held = state
            .invalidated
            .entry(actor)
            .or_default()
            .entry(source.to_string())
            .or_default();
        *held = (*held).max(at);
    }

    /// Invalidate what `source` answers for each identity `(key, value)` of
    /// `identities` at log position `at`: a change notice naming them. Every
    /// enrichment that asked `source` by one and began before `at` is not
    /// fresh, whether its actor was stored when the notice applied or not.
    /// Only the applier calls this, at an apply.
    ///
    /// Then, once per notice, the entries at or below the lowest position a
    /// held enrichment that can still be fresh began at are dropped: they
    /// change no held stamp's verdict. A stamp past its validity at `now`, or
    /// with none, can never be fresh again ([State::check] ends in
    /// [PAST_VALIDITY] whatever the invalidations), and nothing extends one,
    /// so it holds nothing. The dropped entries' latest position becomes the
    /// floor every identity is invalidated at, so an enrichment in flight
    /// that began before one is still refused (and enriched again); a stale
    /// stamp's verdict can move from [PAST_VALIDITY] to
    /// [FETCHED_BEFORE_CHANGE], and both say "enrich again".
    ///
    /// The map then holds only the notices since the oldest held enrichment
    /// that can still be fresh, and none while there is none. An actor that
    /// cannot be refreshed (an expired credential identity) holds the map
    /// for at most its stamp's remaining validity.
    // ponytail: scans every stamp and entry per notice, O(actors); a notice
    // already reads every stored actor for its deadlines.
    pub fn invalidate_identities<'a>(
        &self,
        source: &str,
        identities: impl IntoIterator<Item = (&'a String, &'a String)>,
        at: u64,
        now: SystemTime,
    ) {
        let mut state = self.write();
        for (key, value) in identities {
            let held = state
                .identities
                .entry((source.to_string(), key.clone(), value.clone()))
                .or_default();
            *held = (*held).max(at);
        }
        // With no enrichment held that can still be fresh, no entry changes
        // a verdict: all of them go.
        let lowest = state
            .stamps
            .values()
            .filter(|stamp| stamp.valid_until.is_some_and(|until| now < until))
            .map(|stamp| stamp.fetched_at)
            .min()
            .unwrap_or(u64::MAX);
        let dropped = state
            .identities
            .values()
            .filter(|at| **at <= lowest)
            .max()
            .copied();
        if let Some(dropped) = dropped {
            state.identities.retain(|_, at| *at > lowest);
            state.identities_floor = state.identities_floor.max(dropped);
        }
    }

    /// Invalidate what every actor holds from `source` at log position `at`.
    /// Only the applier calls this, at an apply.
    pub fn invalidate_source(&self, source: &str, at: u64) {
        let mut state = self.write();
        let held = state.sources.entry(source.to_string()).or_default();
        *held = (*held).max(at);
    }

    /// The position of the latest invalidation of what every actor holds
    /// from `source`; 0 if none.
    pub fn source_invalidated_at(&self, source: &str) -> u64 {
        self.read().sources.get(source).copied().unwrap_or(0)
    }

    /// Forget everything held for `actor`, its deadline included: its address
    /// goes back to the pool, and the next actor there starts unknown. Only
    /// the applier calls this, at the apply of an operation that removes the
    /// actor.
    pub fn forget(&self, actor: &IpAddr) {
        let mut state = self.write();
        state.stamps.remove(actor);
        state.claims.remove(actor);
        state.invalidated.remove(actor);
        state.deadlines.remove(actor);
    }

    /// Store a change deadline for `actor`, unless an earlier one is
    /// stored: a later notice never postpones an earlier deadline. Only the
    /// applier calls this, at an apply, and the start before the applier
    /// runs, both through `journal::notice::store_change_deadlines`.
    pub fn set_deadline(&self, actor: IpAddr, at: SystemTime) {
        let mut state = self.write();
        let held = state.deadlines.entry(actor).or_insert(at);
        *held = (*held).min(at);
    }

    /// The change deadline stored for `actor`.
    pub fn deadline(&self, actor: &IpAddr) -> Option<SystemTime> {
        self.read().deadlines.get(actor).copied()
    }

    /// Clear the change deadline `at` stored for `actor`; another deadline
    /// stored since is kept. Only the applier calls this, at an apply: an
    /// accept that left the actor fresh, or the deadline's own operation
    /// ([crate::journal::refresh]).
    pub fn clear_deadline(&self, actor: IpAddr, at: SystemTime) {
        let mut state = self.write();
        if state.deadlines.get(&actor) == Some(&at) {
            state.deadlines.remove(&actor);
        }
    }

    /// The change deadlines passed by `now`, each with its actor, in time
    /// order, and the earliest still to come.
    pub fn due(&self, now: SystemTime) -> (Vec<(IpAddr, SystemTime)>, Option<SystemTime>) {
        let state = self.read();
        let mut due: Vec<(IpAddr, SystemTime)> = state
            .deadlines
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(actor, at)| (*actor, *at))
            .collect();
        due.sort_by_key(|(actor, at)| (*at, *actor));
        let next = state
            .deadlines
            .values()
            .filter(|at| **at > now)
            .min()
            .copied();
        (due, next)
    }

    /// `actor` as the evaluator is to judge it: every claim it holds from a
    /// service `credential` names (a credential-borne service the current
    /// policy declares) that is not fresh ([Self::claims_are_fresh]) marked
    /// expired, so it satisfies no allow and fails a deny closed, as an
    /// expired attribute does. Everything else is left as it is: what a
    /// queryable service vended is decided for the actor as a whole
    /// ([crate::attr_refresh::is_fresh]). An actor without an address has no
    /// fresh claims.
    pub fn judged(&self, actor: &Actor, credential: impl Fn(&str) -> bool) -> Actor {
        let addr = actor.get_zpr_addr().copied();
        expired(actor, |source| {
            credential(source) && addr.is_none_or(|addr| !self.claims_are_fresh(&addr, source))
        })
    }
}

/// `actor` with every attribute it holds from a source `stale` names marked
/// expired, so it satisfies no allow and fails a deny closed; everything else
/// is left as it is. A copy: nothing is written.
pub fn expired(actor: &Actor, stale: impl Fn(&str) -> bool) -> Actor {
    let stale: Vec<Attribute> = actor
        .attrs_iter()
        .filter(|attr| stale(attr.get_source()))
        .map(|attr| {
            Attribute::new(
                attr.get_key().to_string(),
                attr.get_value(),
                UNIX_EPOCH,
                attr.get_source().to_string(),
            )
        })
        .collect();
    let mut judged = actor.clone();
    for attr in stale {
        // Replacing an attribute with a copy of itself cannot fail: its key
        // and value passed the same checks when it was added.
        let _ = judged.add_attribute(attr);
    }
    judged
}

#[cfg(test)]
mod tests {
    use super::*;
    use libeval::attribute::{Attribute, AttributeSource};
    use std::time::{Duration, SystemTime};

    const HR: &str = "hr";

    fn addr(last: u16) -> IpAddr {
        IpAddr::V6(std::net::Ipv6Addr::new(0xfd5a, 0x5052, 0, 0, 0, 0, 0, last))
    }

    /// The lookup identities of an actor whose CN is `cn`.
    fn ids(cn: &str) -> Vec<Identity> {
        vec![(
            libeval::attribute::SOURCE_ZPR.to_string(),
            "device.zpr.adapter.cn".to_string(),
            cn.to_string(),
        )]
    }

    /// An enrichment that asked [HR] at log position `at` by the identities
    /// of `cn`, holding until `valid_until`.
    fn enriched(at: u64, cn: &str, valid_until: SystemTime) -> Enrichment {
        Enrichment {
            fetched_at: at,
            sources: vec![HR.to_string()],
            identities: ids(cn),
            valid_until: Some(valid_until),
            ..Default::default()
        }
    }

    /// What an actor whose CN is `cn` must have been enriched by, with
    /// `queryable` declared and no credential-borne identity.
    fn current(queryable: &[&str], cn: &str) -> Current {
        Current {
            queryable: queryable.iter().map(|s| s.to_string()).collect(),
            identities: ids(cn),
            credentials: Vec::new(),
        }
    }

    /// The matrix of [Freshness::accept] and [Freshness::known]: an actor
    /// never enriched is unknown; an enrichment makes it fresh; an
    /// invalidation after it makes it unknown again, whether it names the
    /// actor, an identity it was asked by, or the whole service; an
    /// enrichment that began before an invalidation stays unknown, one at or
    /// after it is fresh; an accept replaces what is held, older or not, and
    /// keeps the invalidations.
    #[test]
    fn test_freshness_is_decided_by_positions() {
        let freshness = Freshness::default();
        let now = SystemTime::now();
        let hour = now + Duration::from_secs(3600);
        let fresh =
            |actor: &IpAddr, cn: &str| freshness.known(actor, &current(&[HR], cn), now).is_ok();
        let (a, b) = (addr(1), addr(2));
        assert!(!fresh(&a, "a"), "never enriched");
        assert_eq!(
            freshness.known(&a, &current(&[], "a"), now),
            Ok(None),
            "nothing is queryable"
        );

        freshness.accept(a, &enriched(10, "a", hour));
        assert!(fresh(&a, "a"));
        assert_eq!(freshness.fetched_at(&a), Some(10));

        // A targeted invalidation names one actor and one service.
        freshness.invalidate(a, HR, 12);
        assert!(!fresh(&a, "a"));
        freshness.accept(a, &enriched(11, "a", hour));
        assert!(!fresh(&a, "a"), "enriched before the invalidation");
        freshness.accept(a, &enriched(12, "a", hour));
        assert!(fresh(&a, "a"), "enriched at the invalidation");
        freshness.invalidate(a, "other", 20);
        assert!(fresh(&a, "a"), "a service not declared as queryable");

        // An untargeted one invalidates every actor's enrichment.
        freshness.accept(b, &enriched(12, "b", hour));
        freshness.invalidate_source(HR, 13);
        assert!(!fresh(&a, "a"));
        assert!(!fresh(&b, "b"));
        freshness.accept(b, &enriched(14, "b", hour));
        assert!(fresh(&b, "b"));

        // An invalidation of an identity names no actor: every enrichment
        // asked by it, stored or in flight, that began before it is
        // unknown, and no other is.
        let identity = &ids("b")[0];
        freshness.invalidate_identities(HR, [(&identity.1, &identity.2)], 15, now);
        assert!(!fresh(&b, "b"));
        let c = addr(3);
        assert_eq!(
            freshness.admits(&c, &enriched(14, "b", hour), &current(&[HR], "b"), now),
            Err(FETCHED_BEFORE_CHANGE),
            "an enrichment in flight is ordered against it"
        );
        freshness.accept(c, &enriched(14, "c", hour));
        assert!(fresh(&c, "c"), "asked by another identity");
        assert!(
            freshness
                .admits(&b, &enriched(15, "b", hour), &current(&[HR], "b"), now)
                .is_ok()
        );

        // An invalidation of an actor never enriched is kept: an enrichment
        // that began before it, applied after it, stays unknown.
        let d = addr(4);
        freshness.invalidate(d, HR, 20);
        freshness.accept(d, &enriched(19, "d", hour));
        assert!(!fresh(&d, "d"));
        assert_eq!(
            freshness.admits(&d, &enriched(19, "d", hour), &current(&[HR], "d"), now),
            Err(FETCHED_BEFORE_CHANGE),
            "an apply sees it"
        );

        // Forgetting an actor forgets its enrichment and invalidations: its
        // address may go to another actor.
        freshness.forget(&a);
        assert_eq!(freshness.fetched_at(&a), None);
        assert!(!fresh(&a, "a"));
    }

    /// An enrichment makes the actor fresh only for the lookup identities it
    /// was asked by, within its validity, and if it asked every queryable
    /// service declared now; its validity is what a reader is told.
    #[test]
    fn test_freshness_is_bound_to_identities_validity_and_services() {
        let freshness = Freshness::default();
        let a = addr(1);
        let now = SystemTime::now();
        let minute = now + Duration::from_secs(60);
        freshness.accept(a, &enriched(1, "a", minute));
        assert_eq!(
            freshness.known(&a, &current(&[HR], "a"), now),
            Ok(Some(minute))
        );
        assert_eq!(
            freshness.known(&a, &current(&[HR], "someone-else"), now),
            Err(IDENTITIES_CHANGED)
        );
        assert_eq!(
            freshness.known(&a, &current(&[HR], "a"), minute),
            Err(PAST_VALIDITY)
        );
        assert_eq!(
            freshness.known(&a, &current(&[HR, "new"], "a"), now),
            Err(NOT_DECLARED)
        );
    }

    /// A credential-borne identity is an input too: an enrichment asked by
    /// one is fresh only while the claims it came from were validated at or
    /// after every invalidation of their service, whatever the queryable
    /// services did. An enrichment that validates them itself (a login's)
    /// counts its own position.
    #[test]
    fn test_a_credential_identity_is_an_input() {
        let freshness = Freshness::default();
        let a = addr(1);
        let now = SystemTime::now();
        let current = Current {
            credentials: vec!["idp".to_string()],
            ..current(&[HR], "a")
        };
        let login = Enrichment {
            credentials: vec!["idp".to_string()],
            ..enriched(5, "a", now + Duration::from_secs(60))
        };
        assert_eq!(
            freshness.admits(
                &a,
                &enriched(5, "a", now + Duration::from_secs(60)),
                &current,
                now
            ),
            Err(IDENTITIES_CHANGED),
            "never validated"
        );
        assert!(freshness.admits(&a, &login, &current, now).is_ok());
        freshness.accept(a, &login);
        assert!(freshness.known(&a, &current, now).is_ok());
        freshness.invalidate_source("idp", 6);
        assert_eq!(
            freshness.known(&a, &current, now),
            Err(IDENTITIES_CHANGED),
            "the provider was flushed"
        );
    }

    /// An enrichment is bound to the claims it read: a refresh that read
    /// the actor while its identity claims were validated as of before a
    /// provider flush is not admitted after a re-login validated the
    /// actor's claims again, though the claims the actor holds now are
    /// fresh and its identities are the same.
    #[test]
    fn test_an_enrichment_is_bound_to_the_claims_it_read() {
        let freshness = Freshness::default();
        let a = addr(1);
        let now = SystemTime::now();
        let hour = now + Duration::from_secs(3600);
        let current = Current {
            credentials: vec!["idp".to_string()],
            ..current(&[HR], "a")
        };
        let login = |at| Enrichment {
            credentials: vec!["idp".to_string()],
            ..enriched(at, "a", hour)
        };
        freshness.accept(a, &login(1));
        // The refresh reads the actor at 5, its claims validated at 1.
        let refresh = Enrichment {
            vouched: vec![("idp".to_string(), 1)],
            ..enriched(5, "a", hour)
        };
        assert!(freshness.admits(&a, &refresh, &current, now).is_ok());
        freshness.invalidate_source("idp", 6);
        freshness.accept(a, &login(7));
        assert!(freshness.known(&a, &current, now).is_ok(), "the re-login");
        assert_eq!(
            freshness.admits(&a, &refresh, &current, now),
            Err(IDENTITIES_CHANGED),
            "the refresh borrowed the re-login's validation"
        );
    }

    /// The claims of a credential-borne service are fresh from the
    /// validation an accepted enrichment names on, until an invalidation of
    /// them.
    #[test]
    fn test_claims_are_fresh_from_their_validation() {
        let freshness = Freshness::default();
        let a = addr(1);
        assert!(!freshness.claims_are_fresh(&a, "google"), "never validated");
        freshness.accept(
            a,
            &Enrichment {
                fetched_at: 5,
                credentials: vec!["google".to_string()],
                ..Default::default()
            },
        );
        assert!(freshness.claims_are_fresh(&a, "google"));
        assert!(!freshness.claims_are_fresh(&a, "other"));
        freshness.invalidate_source("google", 6);
        assert!(!freshness.claims_are_fresh(&a, "google"));
        freshness.accept(
            a,
            &Enrichment {
                fetched_at: 7,
                ..Default::default()
            },
        );
        assert!(
            !freshness.claims_are_fresh(&a, "google"),
            "a refresh validates no claims"
        );
    }

    /// An actor's change deadline keeps the earliest of those stored, is
    /// cleared only by the deadline it names, and is due once passed.
    #[test]
    fn test_a_change_deadline_keeps_the_earliest() {
        let freshness = Freshness::default();
        let a = addr(1);
        let now = SystemTime::now();
        let (early, late) = (now + Duration::from_secs(5), now + Duration::from_secs(10));
        freshness.set_deadline(a, late);
        freshness.set_deadline(a, early);
        freshness.set_deadline(a, late);
        assert_eq!(freshness.deadline(&a), Some(early));
        assert_eq!(freshness.due(now), (Vec::new(), Some(early)));
        assert_eq!(freshness.due(early), (vec![(a, early)], None));
        freshness.clear_deadline(a, late);
        assert_eq!(freshness.deadline(&a), Some(early), "another deadline");
        freshness.clear_deadline(a, early);
        assert_eq!(freshness.deadline(&a), None);
        freshness.set_deadline(a, late);
        freshness.forget(&a);
        assert_eq!(freshness.deadline(&a), None);
    }

    /// A stale claim is never treated as absent: the view the evaluator gets
    /// keeps every claim of a credential-borne service that is not fresh,
    /// marked expired, and leaves fresh claims and everything else alone.
    #[test]
    fn test_a_stale_attribute_is_marked_expired_never_removed() {
        let freshness = Freshness::default();
        let a = addr(1);
        let later = SystemTime::now() + Duration::from_secs(600);
        let mut actor = libeval::actor::Actor::new();
        actor
            .add_attribute(
                Attribute::builder(libeval::attribute::key::ZPR_ADDR).value(a.to_string()),
            )
            .unwrap();
        for (source, key) in [
            (HR, "device.dept"),
            ("ops", "device.team"),
            ("zpr", "zpr.x"),
        ] {
            actor
                .add_attribute(
                    AttributeSource::new(source)
                        .builder(key)
                        .expires(later)
                        .value("v"),
                )
                .unwrap();
        }
        let credential = |source: &str| source != "zpr";
        freshness.accept(
            a,
            &Enrichment {
                fetched_at: 1,
                credentials: vec!["ops".to_string()],
                ..Default::default()
            },
        );
        let judged = freshness.judged(&actor, credential);
        let dept = judged.get_attribute("device.dept").expect("kept");
        assert!(dept.is_expired(), "an unknown claim is marked expired");
        assert_eq!(dept.get_value(), ["v"], "and keeps its value");
        assert!(!judged.get_attribute("device.team").unwrap().is_expired());
        assert!(!judged.get_attribute("zpr.x").unwrap().is_expired());
    }

    /// The verdict of libeval's `basic.bin2` policy (it declares the trusted
    /// service `hr`; red users may reach red content, green users never) on
    /// the judged view of a user holding `tags` from `hr`, fetched or not.
    fn basic_verdict(tags: &[&str], fetched: bool) -> libeval::eval_result::PartialEvalResult {
        use libeval::attribute::key;
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../libeval/tests/zpl/basic.bin2");
        let container = zpr::policy_types::PolicyContainerBytes::from(std::fs::read(path).unwrap());
        let policy = crate::loaded_policy::LoadedPolicy::from_container(
            container,
            // The compiler version libeval's fixtures were built with.
            &libeval::pio::Version(0, 20, 0),
        )
        .unwrap()
        .policy();
        let freshness = Freshness::default();
        let a = addr(1);
        if fetched {
            freshness.accept(
                a,
                &Enrichment {
                    fetched_at: 1,
                    credentials: vec![HR.to_string()],
                    ..Default::default()
                },
            );
        }
        let mut user = libeval::actor::Actor::new();
        user.add_attribute(Attribute::builder(key::ZPR_ADDR).value(a.to_string()))
            .unwrap();
        user.add_attribute(Attribute::builder(key::USER_AUTHORITY).value(HR))
            .unwrap();
        for tag in tags {
            user.add_attribute(
                AttributeSource::new(HR)
                    .builder(*tag)
                    .expires_in(Duration::from_secs(60))
                    .value(""),
            )
            .unwrap();
        }
        let user = freshness.judged(&user, |source| source == HR);
        let mut service = libeval::actor::Actor::new();
        service
            .add_attribute(Attribute::builder(key::SERVICES).value("database"))
            .unwrap();
        service
            .add_attribute(Attribute::builder("service.content").value("red"))
            .unwrap();
        let packet = zpr::vsapi_types::PacketDesc::new_tcp(
            "fd5a:5052:3000::1",
            "fd5a:5052:3000::2",
            12345,
            80,
        )
        .unwrap();
        libeval::eval::EvalContext::new(policy)
            .eval_request(&user, &service, &packet)
            .unwrap()
    }

    /// A stale attribute is never absent: a `never` rule keyed on a value
    /// held from a service that is not fresh still denies, and the value
    /// cannot satisfy an allow until a fetch makes it fresh.
    #[test]
    fn test_a_stale_value_still_denies_and_cannot_allow() {
        use libeval::eval_result::{FinalDeny, PartialEvalResult};
        assert!(matches!(
            basic_verdict(&["user.zpr.tag.green", "user.zpr.tag.red"], false),
            PartialEvalResult::Deny(FinalDeny::Deny(_))
        ));
        assert!(matches!(
            basic_verdict(&["user.zpr.tag.red"], false),
            PartialEvalResult::Deny(FinalDeny::NoMatch(_))
        ));
        assert!(matches!(
            basic_verdict(&["user.zpr.tag.red"], true),
            PartialEvalResult::AllowWithoutRoute(..) | PartialEvalResult::NeedsRoute(..)
        ));
    }

    /// The invalidations of identities do not pile up: over repeated
    /// notices while the actors' enrichments move on, an entry no live
    /// enrichment began before is dropped. An enrichment in flight that
    /// began before a dropped entry is still refused.
    #[test]
    fn test_identity_invalidations_do_not_pile_up() {
        let freshness = Freshness::default();
        let a = addr(1);
        let now = SystemTime::now();
        let hour = now + Duration::from_secs(3600);
        let identity = &ids("a")[0];
        freshness.invalidate_identities(HR, [(&identity.1, &identity.2)], 2, now);
        freshness.accept(a, &enriched(3, "a", hour));
        for round in 2..=100u64 {
            let at = 2 * round;
            let badge = ("user.badge".to_string(), format!("b-{round}"));
            freshness.invalidate_identities(HR, [(&badge.0, &badge.1)], at, now);
            freshness.accept(a, &enriched(at + 1, "a", hour));
        }
        let held = freshness.read().identities.len();
        assert!(held <= 2, "{held} identity invalidations held");
        assert!(freshness.known(&a, &current(&[HR], "a"), now).is_ok());
        assert_eq!(
            freshness.admits(&a, &enriched(1, "a", hour), &current(&[HR], "a"), now),
            Err(FETCHED_BEFORE_CHANGE),
            "an enrichment that began before a dropped invalidation"
        );
    }

    /// The invalidations of identities do not pile up while no enrichment is
    /// held either (before any is accepted, or once every actor is gone):
    /// every entry is dropped into the floor, and an enrichment in flight
    /// that began before the last notice is still refused.
    #[test]
    fn test_identity_invalidations_do_not_pile_up_with_no_enrichment() {
        let freshness = Freshness::default();
        let a = addr(1);
        let now = SystemTime::now();
        let hour = now + Duration::from_secs(3600);
        for round in 1..=100u64 {
            let badge = ("user.badge".to_string(), format!("b-{round}"));
            freshness.invalidate_identities(HR, [(&badge.0, &badge.1)], 2 * round, now);
        }
        let held = freshness.read().identities.len();
        assert!(held <= 1, "{held} identity invalidations held");
        assert_eq!(
            freshness.admits(&a, &enriched(199, "a", hour), &current(&[HR], "a"), now),
            Err(FETCHED_BEFORE_CHANGE),
            "an enrichment that began before the last notice"
        );
    }

    /// A stamp past its validity can never be fresh again, whatever the
    /// invalidations, so it does not hold the identity invalidations: with
    /// it the only stamp held, a notice's entry is dropped into the floor.
    #[test]
    fn test_a_stale_stamp_does_not_hold_identity_invalidations() {
        let freshness = Freshness::default();
        let a = addr(1);
        let now = SystemTime::now();
        freshness.accept(a, &enriched(3, "a", now - Duration::from_secs(1)));
        let badge = ("user.badge".to_string(), "b-1".to_string());
        freshness.invalidate_identities(HR, [(&badge.0, &badge.1)], 10, now);
        let state = freshness.read();
        assert!(state.identities.is_empty(), "{:?}", state.identities);
        assert!(state.identities_floor >= 10, "{}", state.identities_floor);
    }

    /// Guard: a stamp still valid holds the identity invalidations made
    /// after it began, and its enrichment is not fresh after one naming its
    /// identity.
    #[test]
    fn test_a_valid_stamp_holds_identity_invalidations() {
        let freshness = Freshness::default();
        let a = addr(1);
        let now = SystemTime::now();
        freshness.accept(a, &enriched(3, "a", now + Duration::from_secs(3600)));
        let identity = &ids("a")[0];
        freshness.invalidate_identities(HR, [(&identity.1, &identity.2)], 10, now);
        assert_eq!(freshness.read().identities.len(), 1);
        assert_eq!(
            freshness.known(&a, &current(&[HR], "a"), now),
            Err(FETCHED_BEFORE_CHANGE)
        );
    }

    /// One enrichment path: outside the tests, a queryable trusted service
    /// is asked only by the enrichment and the manager's fan-out it uses, so
    /// no caller can look an actor up by anything but its anchors.
    #[test]
    fn test_one_enrichment_path() {
        let mut callers: Vec<&str> = Vec::new();
        let sources = crate::test_helpers::production_sources();
        // A module only the tests compile (its name says so) is no caller.
        for (path, code) in sources.iter().filter(|(path, _)| !path.contains("test")) {
            let calls = code.lines().any(|line| {
                [
                    "get_attributes_for_actor(",
                    "get_attributes_for_actor_from(",
                    "get_answer_for_actor(",
                ]
                .iter()
                .any(|call| line.contains(call))
                    && !line.contains("fn ")
            });
            if calls {
                callers.push(path);
            }
        }
        assert_eq!(
            callers,
            ["trusted_services/manager.rs", "trusted_services/mod.rs"],
            "a queryable trusted service is asked outside the enrichment"
        );
    }

    /// Freshness has one writer, the applier: outside the test code, only
    /// code under `journal/` writes it, at an operation's apply -- and the
    /// start, which stores the change deadlines it owes before any operation
    /// runs through the same helper the operations use
    /// (`journal::notice::store_change_deadlines`), and writes nothing else.
    #[test]
    fn test_only_the_applier_writes_freshness() {
        let writes = [
            "freshness.accept(",
            "freshness.invalidate(",
            "freshness.invalidate_source(",
            "freshness.forget(",
            "freshness.set_deadline(",
            "freshness.clear_deadline(",
        ];
        let sources = crate::test_helpers::production_sources();
        let writers: Vec<&str> = sources
            .iter()
            .filter(|(path, code)| {
                !path.starts_with("journal/") && writes.iter().any(|w| code.contains(w))
            })
            .map(|(path, _)| path.as_str())
            .collect();
        assert!(writers.is_empty(), "freshness is written in {writers:?}");
        let calls = |helper: &str| -> Vec<&str> {
            sources
                .iter()
                .filter(|(path, code)| !path.starts_with("journal/") && code.contains(helper))
                .map(|(path, _)| path.as_str())
                .collect()
        };
        assert_eq!(
            calls("notice::store_change_deadlines("),
            ["auth_sweep.rs"],
            "only the start stores deadlines outside an apply"
        );
    }
}
