//! Attribute freshness as log positions (`docs/VS_CONTROL_JOURNAL.md`,
//! "Attribute freshness is log positions"; org-zpr/zl-zipline#360).
//!
//! What an actor holds from a trusted service is fresh only while nothing
//! has said it may have changed since it was fetched. Both sides are log
//! positions of the control journal:
//!
//! - **A fetch is stamped** with the position the journal had applied when
//!   the fetch began ([crate::journal::Journal::applied]): an attribute
//!   service's answer, a join's, connect's or reauthorize's enrichment, a
//!   login's validated claims. The operation that writes the result carries
//!   that position, and its apply records it ([Freshness::accept]) if it is
//!   newer than the one held.
//! - **An invalidation is the position of the operation that made it**: a
//!   change notice naming the actor ([Freshness::invalidate]), or one that
//!   names no actor, a cache flush, and a policy install that rebuilds or
//!   drops the source ([Freshness::invalidate_source]).
//!
//! A pair (actor, source) is fresh if its fetch is at or after both
//! ([Freshness::is_fresh]). For a queryable source it is also bound to the
//! lookup identities the fetch used (checked at the refresh result's apply,
//! [crate::journal::refresh]) and current only within its answer's validity
//! ([crate::attr_refresh::is_current]): `docs/VS_CONTROL_JOURNAL.md`,
//! invariant F. Anything else is unknown, and unknown means no,
//! never absent: some policy conditions are satisfied by a missing
//! attribute, and a deny keyed on a value the actor holds can miss the value
//! it has now, so judging what is held could grant what policy refuses.
//!
//! - **A queryable trusted service** (an attribute store) is decided per
//!   pair, whatever the actor holds from it, nothing included: the visa path
//!   refuses a request while either actor's pair is unknown, and a change
//!   deadline that passes with the pair unknown revokes the actor's visas
//!   unjudged ([crate::journal::refresh]).
//! - **A credential-borne one** (OIDC), which cannot be queried and from
//!   which an actor that holds nothing has no token, is judged on what the
//!   actor holds from it marked expired ([Freshness::judged]): it satisfies
//!   no allow and fails a deny closed.
//!
//! The journal's applier is the only writer, at the apply of an operation;
//! readers take the lock briefly. Everything here is memory only: a start
//! trusts none of it, so every pair starts unknown, and the start stores the
//! change deadlines it owes as a flush would (`main`). The visa service's
//! own actor is never looked up, so none of this applies to it
//! ([crate::attr_refresh::never_looked_up]).
//!
//! The change deadlines live here too: an operation that makes pairs
//! unknown stores one for each actor it owes one, ten seconds out
//! (`docs/VS_CONTROL_JOURNAL.md`, invariant D;
//! [crate::journal::notice::owed_deadlines]), and the housekeeper queues an
//! `AttributesUnknown` operation for each that passes while its pair is
//! still unknown ([crate::journal::refresh]).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use libeval::actor::Actor;
use libeval::attribute::Attribute;

/// How long after an invalidation a pair it made unknown may stay so before
/// the visas that rely on it are judged with it unknown
/// (`docs/VS_CONTROL_JOURNAL.md`, "Attribute change notices").
pub const CHANGE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// One actor's fetch from one source, and the last invalidation naming that
/// pair.
#[derive(Debug, Default, Clone, Copy)]
struct Stamp {
    /// The position the latest accepted fetch was stamped with, if any.
    fetched_at: Option<u64>,
    /// Until when that fetch's answer holds, for a queryable source: the
    /// soonest expiry of what it returned or, for an empty answer, the
    /// store's answer lifetime ([crate::trusted_services::answer_valid_until]).
    /// `None` for a credential-borne source, whose claims carry their own
    /// expiry, and for a queryable one whose fetch recorded none, which is
    /// then never current ([crate::attr_refresh::is_current]).
    valid_until: Option<SystemTime>,
    /// The position of the latest invalidation naming this actor and source.
    invalidated_at: u64,
}

/// What [Freshness] holds, under its one lock.
#[derive(Debug, Default)]
struct State {
    /// Per actor (by ZPR address) and source.
    pairs: HashMap<IpAddr, HashMap<String, Stamp>>,
    /// Per source, the position of the latest invalidation of every actor's
    /// fetch from it.
    sources: HashMap<String, u64>,
    /// Per pair, the change deadline it is to be fresh by.
    deadlines: HashMap<(IpAddr, String), SystemTime>,
}

impl State {
    /// The position of the latest invalidation of `actor`'s fetch from
    /// `source`, by a change naming it or one naming the whole source; 0 if
    /// none.
    fn invalidated_at(&self, actor: &IpAddr, source: &str) -> u64 {
        self.pairs
            .get(actor)
            .and_then(|sources| sources.get(source))
            .map_or(0, |stamp| stamp.invalidated_at)
            .max(self.sources.get(source).copied().unwrap_or(0))
    }

    /// Whether what `actor` holds from `source` is fresh: it was fetched,
    /// and at or after every invalidation of it.
    fn is_fresh(&self, actor: &IpAddr, source: &str) -> bool {
        self.pairs
            .get(actor)
            .and_then(|sources| sources.get(source))
            .and_then(|stamp| stamp.fetched_at)
            .is_some_and(|fetched| fetched >= self.invalidated_at(actor, source))
    }
}

/// The freshness of every actor's attributes, by trusted service, and the
/// change deadlines (module doc). One per visa service, in the
/// [crate::assembly::Assembly] as `freshness`.
#[derive(Debug, Default)]
pub struct Freshness {
    state: RwLock<State>,
}

/// One fetch of an actor's attributes: the log position it began at
/// ([crate::journal::Journal::applied]), the trusted services it covered,
/// and how long each queryable one's answer holds. Carried by the operation
/// that writes what the fetch returned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fetched {
    /// The position the journal had applied when the fetch began.
    pub at: u64,
    /// The trusted services (by source id) the fetch asked or that vouched
    /// for the credentials it validated.
    pub sources: Vec<String>,
    /// Until when the answer of each queryable service it asked holds
    /// ([crate::trusted_services::answer_valid_until]).
    pub valid_until: BTreeMap<String, SystemTime>,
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

    /// Record a fetch of `actor`'s attributes from the queryable `source`
    /// that began at log position `at` and whose answer holds until
    /// `valid_until`, if it is newer than the fetch held. Returns whether it
    /// was. Only the applier calls this, at an apply.
    pub fn accept(&self, actor: IpAddr, source: &str, at: u64, valid_until: SystemTime) -> bool {
        let mut state = self.write();
        let stamp = state
            .pairs
            .entry(actor)
            .or_default()
            .entry(source.to_string())
            .or_default();
        if stamp.fetched_at.is_some_and(|held| held >= at) {
            return false;
        }
        stamp.fetched_at = Some(at);
        stamp.valid_until = Some(valid_until);
        true
    }

    /// Record that what `actor` holds from `source` is what a fetch that
    /// began at log position `at` returned, whatever fetch was held: an
    /// operation that writes the actor's attributes from its own fetch (a
    /// join, a connect, a reauthorize) replaces what any earlier one
    /// fetched. Invalidations are kept. A pair it makes fresh has its
    /// change deadline met, as a refresh result's does ([Self::settle]).
    /// Only the applier calls this, at an apply.
    pub fn restamp(&self, actor: IpAddr, fetched: &Fetched) {
        let mut state = self.write();
        for source in &fetched.sources {
            let stamp = state
                .pairs
                .entry(actor)
                .or_default()
                .entry(source.clone())
                .or_default();
            stamp.fetched_at = Some(fetched.at);
            stamp.valid_until = fetched.valid_until.get(source).copied();
            if state.is_fresh(&actor, source) {
                state.deadlines.remove(&(actor, source.clone()));
            }
        }
    }

    /// The position of the fetch held for `actor` from `source`, if any.
    pub fn fetched_at(&self, actor: &IpAddr, source: &str) -> Option<u64> {
        self.read()
            .pairs
            .get(actor)
            .and_then(|sources| sources.get(source))
            .and_then(|stamp| stamp.fetched_at)
    }

    /// Whether what `actor` holds from `source` is fresh: it was fetched,
    /// and at or after every invalidation of it.
    pub fn is_fresh(&self, actor: &IpAddr, source: &str) -> bool {
        self.read().is_fresh(actor, source)
    }

    /// Until when the answer of the fetch held for `actor` from `source`
    /// holds, if one was recorded.
    pub fn valid_until(&self, actor: &IpAddr, source: &str) -> Option<SystemTime> {
        self.read()
            .pairs
            .get(actor)
            .and_then(|sources| sources.get(source))
            .and_then(|stamp| stamp.valid_until)
    }

    /// Whether what `actor` holds from `source` would be fresh if it were
    /// fetched at log position `at`: at or after every invalidation of it.
    /// A refresh result's plan applies only a fetch this holds for.
    pub fn fresh_if_fetched_at(&self, actor: &IpAddr, source: &str, at: u64) -> bool {
        at >= self.read().invalidated_at(actor, source)
    }

    /// Invalidate `actor`'s fetch from `source` at log position `at`: a
    /// change notice naming it, or an actor written without re-enrichment.
    /// Kept for an actor with no fetch yet, so a fetch that began before it
    /// stays unknown. Only the applier calls this, at an apply.
    pub fn invalidate(&self, actor: IpAddr, source: &str, at: u64) {
        let mut state = self.write();
        let stamp = state
            .pairs
            .entry(actor)
            .or_default()
            .entry(source.to_string())
            .or_default();
        stamp.invalidated_at = stamp.invalidated_at.max(at);
    }

    /// Invalidate every actor's fetch from `source` at log position `at`.
    /// Only the applier calls this, at an apply.
    pub fn invalidate_source(&self, source: &str, at: u64) {
        let mut state = self.write();
        let held = state.sources.entry(source.to_string()).or_default();
        *held = (*held).max(at);
    }

    /// The position of the latest invalidation of every actor's fetch from
    /// `source`; 0 if none.
    pub fn source_invalidated_at(&self, source: &str) -> u64 {
        self.read().sources.get(source).copied().unwrap_or(0)
    }

    /// Forget everything held for `actor`: its address goes back to the
    /// pool, and the next actor there starts unknown. Only the applier calls
    /// this, at the apply of an operation that removes the actor.
    pub fn forget(&self, actor: &IpAddr) {
        let mut state = self.write();
        state.pairs.remove(actor);
        state.deadlines.retain(|(addr, _), _| addr != actor);
    }

    /// Store a change deadline for `actor`'s attributes from `source`,
    /// unless an earlier one is stored: a later notice never postpones an
    /// earlier deadline. Only the applier calls this, at an apply, and the
    /// start before the applier runs.
    pub fn set_deadline(&self, actor: IpAddr, source: &str, at: SystemTime) {
        let mut state = self.write();
        let held = state
            .deadlines
            .entry((actor, source.to_string()))
            .or_insert(at);
        *held = (*held).min(at);
    }

    /// The change deadline stored for `actor`'s attributes from `source`.
    pub fn deadline(&self, actor: &IpAddr, source: &str) -> Option<SystemTime> {
        self.read()
            .deadlines
            .get(&(*actor, source.to_string()))
            .copied()
    }

    /// Clear the change deadline `at` stored for `actor`'s attributes from
    /// `source`; another deadline stored since is kept. Only the applier
    /// calls this, at an apply.
    pub fn clear_deadline(&self, actor: IpAddr, source: &str, at: SystemTime) {
        let mut state = self.write();
        let key = (actor, source.to_string());
        if state.deadlines.get(&key) == Some(&at) {
            state.deadlines.remove(&key);
        }
    }

    /// Clear the change deadline stored for `actor`'s attributes from
    /// `source` if they are fresh: a refresh landed in time. Only the
    /// applier calls this, at an apply.
    pub fn settle(&self, actor: IpAddr, source: &str) {
        let mut state = self.write();
        if state.is_fresh(&actor, source) {
            state.deadlines.remove(&(actor, source.to_string()));
        }
    }

    /// The change deadlines passed by `now`, each with its pair, in time
    /// order, and the earliest still to come.
    pub fn due(&self, now: SystemTime) -> (Vec<(IpAddr, String, SystemTime)>, Option<SystemTime>) {
        let state = self.read();
        let mut due: Vec<(IpAddr, String, SystemTime)> = state
            .deadlines
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|((actor, source), at)| (*actor, source.clone(), *at))
            .collect();
        due.sort_by_key(|(actor, source, at)| (*at, *actor, source.clone()));
        let next = state
            .deadlines
            .values()
            .filter(|at| **at > now)
            .min()
            .copied();
        (due, next)
    }

    /// `actor` as the evaluator is to judge it: every attribute it holds
    /// from a source `declared` names (a trusted service of the current
    /// policy) that is not fresh marked expired, so it satisfies no allow
    /// and fails a deny closed, as an expired attribute does. The visa path
    /// and a deadline judge so only what a credential-borne service vouches
    /// for: a queryable one unknown refuses or revokes unjudged (module
    /// doc). A refresh result judges so what the actor holds from the
    /// services it did not fetch from, each of which has a deadline of its
    /// own. Attributes
    /// from other sources (the visa service's own, or a trusted service the
    /// policy no longer declares, which the evaluator does not vouch for)
    /// are left as they are. An actor without an address has nothing fresh.
    pub fn judged(&self, actor: &Actor, declared: impl Fn(&str) -> bool) -> Actor {
        let addr = actor.get_zpr_addr().copied();
        let mut unknown: Vec<String> = actor
            .attrs_iter()
            .map(Attribute::get_source)
            .filter(|source| declared(source))
            .filter(|source| addr.is_none_or(|addr| !self.is_fresh(&addr, source)))
            .map(str::to_string)
            .collect();
        unknown.sort_unstable();
        unknown.dedup();
        let mut judged = actor.clone();
        let stale: Vec<Attribute> = actor
            .attrs_iter()
            .filter(|attr| unknown.iter().any(|source| source == attr.get_source()))
            .map(|attr| {
                Attribute::new(
                    attr.get_key().to_string(),
                    attr.get_value(),
                    UNIX_EPOCH,
                    attr.get_source().to_string(),
                )
            })
            .collect();
        for attr in stale {
            // Replacing an attribute with a copy of itself cannot fail: its
            // key and value passed the same checks when it was added.
            let _ = judged.add_attribute(attr);
        }
        judged
    }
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

    /// A fetch from the one `source` at log position `at`.
    fn fetch(source: &str, at: u64) -> Fetched {
        Fetched {
            at,
            sources: vec![source.to_string()],
            ..Default::default()
        }
    }

    /// The matrix of [Freshness::accept] and [Freshness::is_fresh]: a pair
    /// never fetched is unknown; a fetch makes it fresh; an invalidation at
    /// or after the fetch's position makes it unknown again, whether it
    /// names the actor or the whole source; a fetch stamped before an
    /// invalidation stays unknown; one stamped at or after it is fresh; a
    /// lower or equal position is ignored.
    #[test]
    fn test_freshness_is_decided_by_positions() {
        let freshness = Freshness::default();
        let (a, b) = (addr(1), addr(2));
        assert!(!freshness.is_fresh(&a, HR), "never fetched");

        assert!(freshness.accept(a, HR, 10, crate::test_helpers::valid_hour()));
        assert!(freshness.is_fresh(&a, HR));
        assert!(
            !freshness.accept(a, HR, 10, crate::test_helpers::valid_hour()),
            "an equal position is not newer"
        );
        assert!(
            !freshness.accept(a, HR, 9, crate::test_helpers::valid_hour()),
            "a lower position is ignored"
        );
        assert_eq!(freshness.fetched_at(&a, HR), Some(10));

        // A targeted invalidation names one actor and one source.
        freshness.invalidate(a, HR, 12);
        assert!(!freshness.is_fresh(&a, HR));
        assert!(
            freshness.accept(a, HR, 11, crate::test_helpers::valid_hour()),
            "newer than what is held"
        );
        assert!(
            !freshness.is_fresh(&a, HR),
            "fetched before the invalidation"
        );
        assert!(freshness.accept(a, HR, 12, crate::test_helpers::valid_hour()));
        assert!(freshness.is_fresh(&a, HR), "fetched at the invalidation");

        // An untargeted one invalidates every actor's fetch from the source.
        assert!(freshness.accept(b, HR, 12, crate::test_helpers::valid_hour()));
        freshness.invalidate_source(HR, 13);
        assert!(!freshness.is_fresh(&a, HR));
        assert!(!freshness.is_fresh(&b, HR));
        assert!(!freshness.is_fresh(&a, "other"));
        assert!(freshness.accept(b, HR, 14, crate::test_helpers::valid_hour()));
        assert!(freshness.is_fresh(&b, HR));
        assert!(!freshness.is_fresh(&a, HR));

        // An invalidation of an actor never fetched is kept: a fetch read
        // before it, applied after it, stays unknown.
        let c = addr(3);
        freshness.invalidate(c, HR, 20);
        assert!(freshness.accept(c, HR, 19, crate::test_helpers::valid_hour()));
        assert!(!freshness.is_fresh(&c, HR));

        // A restamp replaces the fetch held, newer or not, and keeps the
        // invalidations.
        freshness.restamp(c, &fetch(HR, 25));
        freshness.restamp(c, &fetch(HR, 18));
        assert_eq!(freshness.fetched_at(&c, HR), Some(18));
        assert!(!freshness.is_fresh(&c, HR));

        // Forgetting an actor forgets its fetches and invalidations: its
        // address may go to another actor.
        freshness.forget(&a);
        assert_eq!(freshness.fetched_at(&a, HR), None);
        assert!(!freshness.is_fresh(&a, HR));
    }

    /// A change deadline keeps the earliest of those stored for a pair, is
    /// cleared only by the deadline it names, and is due once passed.
    #[test]
    fn test_a_change_deadline_keeps_the_earliest() {
        let freshness = Freshness::default();
        let a = addr(1);
        let now = SystemTime::now();
        let (early, late) = (now + Duration::from_secs(5), now + Duration::from_secs(10));
        freshness.set_deadline(a, HR, late);
        freshness.set_deadline(a, HR, early);
        freshness.set_deadline(a, HR, late);
        assert_eq!(freshness.deadline(&a, HR), Some(early));
        assert_eq!(freshness.due(now), (Vec::new(), Some(early)));
        assert_eq!(
            freshness.due(early),
            (vec![(a, HR.to_string(), early)], None)
        );
        freshness.clear_deadline(a, HR, late);
        assert_eq!(freshness.deadline(&a, HR), Some(early), "another deadline");
        freshness.clear_deadline(a, HR, early);
        assert_eq!(freshness.deadline(&a, HR), None);
        freshness.set_deadline(a, HR, late);
        freshness.forget(&a);
        assert_eq!(freshness.deadline(&a, HR), None);
    }

    /// A restamp that makes a pair fresh settles its change deadline, as a
    /// refresh result does: an operation that writes the actor from its own
    /// fetch, at or after the invalidation, meets it. One that leaves the
    /// pair unknown keeps it.
    #[test]
    fn test_a_restamp_that_makes_a_pair_fresh_settles_its_deadline() {
        let freshness = Freshness::default();
        let a = addr(1);
        let deadline = SystemTime::now() + Duration::from_secs(10);
        freshness.invalidate(a, HR, 5);
        freshness.set_deadline(a, HR, deadline);
        freshness.restamp(a, &fetch(HR, 4));
        assert_eq!(freshness.deadline(&a, HR), Some(deadline), "still unknown");
        freshness.restamp(a, &fetch(HR, 5));
        assert!(freshness.is_fresh(&a, HR));
        assert_eq!(freshness.deadline(&a, HR), None, "met by the restamp");
    }

    /// A stale attribute is never treated as absent: the view the evaluator
    /// gets keeps every attribute of a source that is not fresh, marked
    /// expired, and leaves the fresh sources and the sources that are not
    /// trusted services alone.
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
        let declared = |source: &str| source != "zpr";
        assert!(freshness.accept(a, "ops", 1, crate::test_helpers::valid_hour()));
        let judged = freshness.judged(&actor, declared);
        let dept = judged.get_attribute("device.dept").expect("kept");
        assert!(dept.is_expired(), "an unknown attribute is marked expired");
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
            assert!(freshness.accept(a, HR, 1, crate::test_helpers::valid_hour()));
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

    /// Freshness has one writer, the applier: outside the test code, only
    /// code under `journal/` writes it, at an operation's apply -- and the
    /// start, which stores the change deadlines it owes before any operation
    /// runs through the same helper the operations use
    /// (`journal::notice::store_change_deadlines`), and writes nothing else.
    #[test]
    fn test_only_the_applier_writes_freshness() {
        let writes = [
            "freshness.accept(",
            "freshness.restamp(",
            "freshness.invalidate(",
            "freshness.invalidate_source(",
            "freshness.forget(",
            "freshness.set_deadline(",
            "freshness.clear_deadline(",
            "freshness.settle(",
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
