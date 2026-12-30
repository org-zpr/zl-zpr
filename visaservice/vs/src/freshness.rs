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
use vstd::prelude::*;

#[cfg(verus_only)]
use crate::verus_specs::*;
#[cfg(verus_only)]
use libeval::verus_specs::*;
#[cfg(verus_only)]
use vstd::{laws_eq::group_laws_eq, std_specs::hash::*};

/// How long after an invalidation an actor it made unknown may stay so
/// before the visas that rely on it are judged with it unknown
/// (`docs/VS_CONTROL_JOURNAL.md`, "Attribute change notices").
pub const CHANGE_DEADLINE: Duration = Duration::from_secs(10);

/// A lookup identity with the source that issued it, `(source, key,
/// value)`: the visa service's own (`zpr`) or a credential-borne service.
/// The same key and value from another issuer is another input.
pub type Identity = (String, String, String);

verus! {

broadcast use {group_hash_axioms, group_laws_eq, axiom_address_is_key, axiom_identity_is_key, lemma_text_keys, lemma_identity_keys, lemma_no_entries};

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

/// An actor's accepted enrichment, as [Freshness] keeps it.
#[derive(Debug, Clone)]
pub struct Stamp {
    pub fetched_at: u64,
    pub sources: Vec<String>,
    pub identities: Vec<Identity>,
    pub valid_until: Option<SystemTime>,
    /// Per credential-borne service, the position the claims it used were
    /// validated at ([Enrichment::validations]).
    pub validations: Vec<(String, u64)>,
    /// When it was made: the wall clock at its accept (or at the admission
    /// check of the operation carrying it). It paces the refresh of a
    /// short-lived answer ([Freshness::paced_until]).
    pub made: SystemTime,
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

/// What a recorded change says may be different now.
#[allow(dead_code)]
pub ghost enum Input {
    /// What the actor holds from the service.
    Actor(IpAddr, Seq<char>),
    /// What anyone holds from the service.
    Service(Seq<char>),
    /// What the service answers for the identity: the service, then the identity's key and value.
    Identity(Seq<char>, Seq<char>, Seq<char>),
}

/// A recorded change, as the proofs keep it: what may be different, and the log position of the operation that said so.
#[allow(dead_code)]
pub ghost struct Change {
    pub input: Input,
    pub at: u64,
}

/// What [Freshness] holds, under its one lock.
pub struct State {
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
    identities: HashMap<Identity, u64>,
    /// The latest position of an entry dropped from `identities`: every
    /// identity counts as invalidated at it, so an enrichment that began
    /// before a dropped entry, in flight when it was dropped, is still not
    /// admitted. No held enrichment that can still be fresh began before it.
    identities_floor: u64,
    /// Per actor, the change deadline it is to be fresh by.
    deadlines: HashMap<IpAddr, SystemTime>,
    /// Every change recorded, but those naming an actor that has left since. For the proofs only: it is erased from the
    /// build.
    changes: Ghost<Seq<Change>>,
}

/// Whether `text` is among `texts`.
pub(crate) fn lists(texts: &[String], text: &str) -> (listed: bool)
    ensures listed == has_text(texts@, text@),
{
    for i in 0..texts.len()
        invariant forall|j: int| 0 <= j < i ==> #[trigger] texts@[j]@ != text@,
    {
        if texts[i].as_str() == text {
            return true;
        }
    }
    false
}

/// Whether both lists hold the same identities, in the same order.
fn same_identities(a: &Vec<Identity>, b: &Vec<Identity>) -> (same: bool)
    ensures same == (identity_texts(a@) == identity_texts(b@)),
{
    if a.len() != b.len() {
        assert(identity_texts(a@).len() != identity_texts(b@).len());
        return false;
    }
    for i in 0..a.len()
        invariant
            a@.len() == b@.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] identity_texts(a@)[j] == identity_texts(b@)[j],
    {
        if a[i].0 != b[i].0 || a[i].1 != b[i].1 || a[i].2 != b[i].2 {
            assert(identity_texts(a@)[i as int] != identity_texts(b@)[i as int]);
            return false;
        }
    }
    assert(identity_texts(a@) =~= identity_texts(b@));
    true
}

/// A lookup by a borrowed text finds the position whose key reads the same.
proof fn lemma_position_by_text(positions: &HashMap<String, u64>, source: &str, held: Option<&u64>)
    requires hash_map_inv(positions), hash_map_get_ensures(positions, source, held),
    ensures
        held is Some == positions.deep_view().contains_key(source@),
        held matches Some(at) ==> *at == positions.deep_view()[source@],
{
    match held {
        Some(at) => {
            let key = choose|key: String| #[trigger] positions@.contains_key(key) && key@ == source@ && positions@[key] == *at;
            lemma_entry_by_text(*positions, key);
        },
        None => {
            if positions.deep_view().contains_key(source@) {
                lemma_text_of_entry(*positions, source@);
            }
        },
    }
}

/// The position held for `source`, if any.
fn position(positions: &HashMap<String, u64>, source: &str) -> (at: Option<u64>)
    requires hash_map_inv(positions),
    ensures at == positions.deep_view().get(source@),
{
    let held = positions.get(source);
    proof { lemma_position_by_text(positions, source, held); }
    match held { Some(at) => Some(*at), None => None }
}

/// Hold the position `at` for `source`.
fn set_position(positions: &mut HashMap<String, u64>, source: &str, at: u64)
    requires hash_map_inv(old(positions)),
    ensures
        hash_map_inv(final(positions)),
        final(positions).deep_view() == old(positions).deep_view().insert(source@, at),
{
    positions.insert(source.to_string(), at);
}

/// Make the position held for `source` at least `at`.
fn raise_position(positions: &mut HashMap<String, u64>, source: &str, at: u64)
    requires hash_map_inv(old(positions)),
    ensures
        hash_map_inv(final(positions)),
        final(positions).deep_view() == old(positions).deep_view().insert(
            source@, if position_in(*old(positions), source@) < at { at } else { position_in(*old(positions), source@) }),
{
    let held = match position(positions, source) { Some(held) => held, None => 0 };
    set_position(positions, source, later_of(held, at));
}

/// The position `positions` holds for `source`, 0 if none.
spec fn position_in(positions: HashMap<String, u64>, source: Seq<char>) -> u64 {
    if positions.deep_view().contains_key(source) { positions.deep_view()[source] } else { 0 }
}

/// The position `held` holds for the actor and `source`, if any.
spec fn position_of(held: HashMap<IpAddr, HashMap<String, u64>>, actor: IpAddr, source: Seq<char>) -> Option<u64> {
    if held@.contains_key(actor) { held@[actor].deep_view().get(source) } else { None }
}

/// The same identities again.
fn copy_identities(identities: &Vec<Identity>) -> (copy: Vec<Identity>)
    ensures identity_texts(copy@) == identity_texts(identities@),
{
    let mut copy: Vec<Identity> = Vec::new();
    for i in 0..identities.len()
        invariant copy@.len() == i, identity_texts(copy@) =~= identity_texts(identities@.take(i as int)),
    {
        let id = &identities[i];
        copy.push((id.0.clone(), id.1.clone(), id.2.clone()));
        proof {
            let seen = identities@.take(i as int);
            assert(identities@.take(i + 1) =~= seen.push(identities@[i as int]));
            assert(identity_texts(copy@) =~= identity_texts(seen).push(identity_texts(copy@)[i as int]));
            assert(identity_texts(identities@.take(i + 1)) =~= identity_texts(seen).push(identity_texts(identities@)[i as int]));
        }
    }
    proof { assert(identities@.take(identities@.len() as int) =~= identities@); }
    copy
}

/// The later of two positions.
fn later_of(a: u64, b: u64) -> (later: u64)
    ensures later == if a < b { b } else { a },
{
    if a < b { b } else { a }
}

impl Enrichment {
    /// For each credential-borne service, the position the claims this
    /// enrichment used were validated at: its own position for those it
    /// validated itself ([Self::credentials]), else as it read them
    /// ([Self::vouched]).
    fn validations(&self) -> (validations: Vec<(String, u64)>)
        ensures
            // A service is listed with a position exactly if the enrichment used its claims as validated there.
            forall|source: Seq<char>, at: u64| #[trigger] listed_at(validations@, source, at) <==> used_claims(*self, source, at),
    {
        let mut validations: Vec<(String, u64)> = Vec::new();
        for i in 0..self.credentials.len()
            invariant
                forall|source: Seq<char>, at: u64| #[trigger] listed_at(validations@, source, at)
                    <==> at == self.fetched_at && has_text(self.credentials@.take(i as int), source),
        {
            let ghost was = validations@;
            validations.push((self.credentials[i].clone(), self.fetched_at));
            proof {
                let now = validations@;
                let seen = self.credentials@.take(i as int);
                let more = self.credentials@.take(i + 1);
                assert(more =~= seen.push(self.credentials@[i as int]));
                assert forall|source: Seq<char>, at: u64| #[trigger] listed_at(now, source, at)
                    <==> at == self.fetched_at && has_text(more, source) by {
                    lemma_listed_push(was, now.last(), source, at);
                    lemma_has_text_push(seen, more.last(), source);
                    assert(listed_at(was, source, at) <==> at == self.fetched_at && has_text(seen, source));
                }
            }
        }
        proof { assert(self.credentials@.take(self.credentials@.len() as int) =~= self.credentials@); }
        for i in 0..self.vouched.len()
            invariant
                forall|source: Seq<char>, at: u64| #[trigger] listed_at(validations@, source, at) <==> {
                    ||| at == self.fetched_at && has_text(self.credentials@, source)
                    ||| !has_text(self.credentials@, source) && listed_at(self.vouched@.take(i as int), source, at)
                },
        {
            let ghost was = validations@;
            let ghost seen = self.vouched@.take(i as int);
            let own = lists(&self.credentials, self.vouched[i].0.as_str());
            if !own {
                validations.push((self.vouched[i].0.clone(), self.vouched[i].1));
            }
            proof {
                let more = self.vouched@.take(i + 1);
                assert(more =~= seen.push(self.vouched@[i as int]));
                assert forall|source: Seq<char>, at: u64| #[trigger] listed_at(validations@, source, at) <==> {
                    ||| at == self.fetched_at && has_text(self.credentials@, source)
                    ||| !has_text(self.credentials@, source) && listed_at(more, source, at)
                } by {
                    lemma_listed_push(seen, more.last(), source, at);
                    if !own { lemma_listed_push(was, validations@.last(), source, at); }
                    assert(listed_at(was, source, at) <==> {
                        ||| at == self.fetched_at && has_text(self.credentials@, source)
                        ||| !has_text(self.credentials@, source) && listed_at(seen, source, at)
                    });
                }
            }
        }
        proof { assert(self.vouched@.take(self.vouched@.len() as int) =~= self.vouched@); }
        validations
    }
}

impl Stamp {
    /// The stamp `enrichment` leaves once accepted.
    fn of(enrichment: &Enrichment) -> (stamp: Self)
        ensures
            // The stamp says what the enrichment used.
            stamps_enrichment(stamp, *enrichment),
    {
        let sources = enrichment.sources.clone();
        proof { assert(sources@ =~= enrichment.sources@); }
        Stamp {
            fetched_at: enrichment.fetched_at,
            sources,
            identities: copy_identities(&enrichment.identities),
            valid_until: enrichment.valid_until,
            validations: enrichment.validations(),
            made: SystemTime::now(),
        }
    }
}

impl State {
    /// The changes recorded, but those naming an actor that has left since.
    pub closed spec fn recorded(self) -> Seq<Change> {
        self.changes@
    }

    /// The enrichments held, by actor.
    pub closed spec fn held(self) -> Map<IpAddr, Stamp> {
        self.stamps@
    }

    /// The position the claims the actor holds from `source` were last validated at, if ever.
    pub closed spec fn validated(self, actor: IpAddr, source: Seq<char>) -> Option<u64> {
        position_of(self.claims, actor, source)
    }

    /// The latest change of an identity that is no longer remembered by itself: every identity counts as changed there.
    pub closed spec fn floor(self) -> u64 {
        self.identities_floor
    }

    /// The change is one of those recorded.
    spec fn has(self, input: Input, at: u64) -> bool {
        self.changes@.contains(Change { input, at })
    }

    /// The position up to which the state remembers changes of the input.
    spec fn remembered(self, input: Input) -> u64 {
        match input {
            Input::Actor(actor, source) => match position_of(self.invalidated, actor, source) { Some(at) => at, None => 0 },
            Input::Service(source) => position_in(self.sources, source),
            Input::Identity(source, key, value) => if self.identities.deep_view().contains_key((source, key, value)) {
                self.identities.deep_view()[(source, key, value)]
            } else {
                0
            },
        }
    }

    /// The maps are sound, no recorded change is later than what is remembered of its input, and every position
    /// remembered is that of a recorded change.
    pub closed spec fn inv(self) -> bool {
        &&& hash_map_inv(&self.stamps) && hash_map_inv(&self.claims) && hash_map_inv(&self.invalidated)
        &&& hash_map_inv(&self.sources) && hash_map_inv(&self.identities)
        &&& forall|a: IpAddr| #[trigger] self.claims@.contains_key(a) ==> hash_map_inv(&self.claims@[a])
        &&& forall|a: IpAddr| #[trigger] self.invalidated@.contains_key(a) ==> hash_map_inv(&self.invalidated@[a])
        &&& forall|i: int| 0 <= i < self.changes@.len() ==> self.covers(#[trigger] self.changes@[i])
        &&& forall|input: Input| #[trigger] self.remembered(input) > 0 ==> self.has(input, self.remembered(input))
    }

    /// The change is not later than what is remembered of its input; one of an identity may be under the floor instead.
    spec fn covers(self, change: Change) -> bool {
        change.at <= self.remembered(change.input) || (change.input is Identity && change.at <= self.identities_floor)
    }

    /// A state in which nothing was enriched or changed.
    fn new() -> (state: State)
        ensures
            state.inv(),
            // Nothing is held or recorded.
            state.recorded() == Seq::<Change>::empty(),
            state.held() == Map::<IpAddr, Stamp>::empty(),
            state.floor() == 0,
            forall|actor: IpAddr, source: Seq<char>| #[trigger] state.validated(actor, source) is None,
    {
        State {
            stamps: HashMap::new(),
            claims: HashMap::new(),
            invalidated: HashMap::new(),
            sources: HashMap::new(),
            identities: HashMap::new(),
            identities_floor: 0,
            deadlines: HashMap::new(),
            changes: Ghost(Seq::empty()),
        }
    }

    /// The position of the latest invalidation of what `actor` holds from
    /// `source`, by a change naming it or one naming the whole service; 0 if
    /// none.
    fn invalidated_at(&self, actor: &IpAddr, source: &str) -> (at: u64)
        requires self.inv(),
        ensures
            // No change that withdraws what the actor holds from the service is later.
            stands(self.recorded(), *actor, source@, at),
            // The position is that of such a change, or 0.
            at > 0 ==> exists|i: int| 0 <= i < self.recorded().len() && (#[trigger] self.recorded()[i]).at == at
                && withdraws(self.recorded()[i], *actor, source@),
    {
        let own = match self.invalidated.get(actor) {
            Some(sources) => match position(sources, source) { Some(at) => at, None => 0 },
            None => 0,
        };
        let all = match position(&self.sources, source) { Some(at) => at, None => 0 };
        proof {
            assert(own == self.remembered(Input::Actor(*actor, source@)));
            assert(all == self.remembered(Input::Service(source@)));
        }
        later_of(own, all)
    }

    /// The position of the latest change notice naming the identity `(key,
    /// value)` at `source`; 0 if none.
    fn identity_invalidated_at(&self, source: &str, key: &str, value: &str) -> (at: u64)
        requires self.inv(),
        ensures
            // No change of what the service answers for the identity is later.
            forall|i: int| 0 <= i < self.recorded().len()
                && (#[trigger] self.recorded()[i]).input == Input::Identity(source@, key@, value@) ==> self.recorded()[i].at <= at,
            // The position is that of such a change, or the floor.
            at > self.floor() ==> exists|i: int| 0 <= i < self.recorded().len() && (#[trigger] self.recorded()[i]).at == at
                && self.recorded()[i].input == Input::Identity(source@, key@, value@),
    {
        let named = (source.to_string(), key.to_string(), value.to_string());
        let own = match self.identities.get(&named) { Some(at) => *at, None => 0 };
        proof { assert(own == self.remembered(Input::Identity(source@, key@, value@))); }
        later_of(own, self.identities_floor)
    }

    /// Whether the claims `actor` holds from the credential-borne `source`
    /// are fresh ([Freshness::claims_are_fresh]).
    fn claims_are_fresh(&self, actor: &IpAddr, source: &str) -> (fresh: bool)
        requires self.inv(),
        ensures
            // The claims are fresh exactly if they were validated at or after every change that withdraws them.
            fresh == claims_stand(*self, *actor, source@),
    {
        let validated = match self.claims.get(actor) {
            Some(claims) => position(claims, source),
            None => None,
        };
        proof { assert(validated == self.validated(*actor, source@)); }
        match validated {
            Some(validated) => validated >= self.invalidated_at(actor, source),
            None => false,
        }
    }

    /// The one predicate of freshness (module doc): whether `stamp`, an
    /// enrichment of `actor`, makes it fresh at `now` given `current`. The
    /// claims its credential-borne identities came from are judged at the
    /// validation of the copy it used (`Stamp::validations`), never at that
    /// of the claims the actor holds now. Its validity if so (`None` while no
    /// queryable service is declared), or why not.
    fn check(&self, actor: &IpAddr, stamp: &Stamp, current: &Current, now: SystemTime) -> (result: Result<Option<SystemTime>, &'static str>)
        requires self.inv(),
        ensures
            // An enrichment makes its actor fresh only if no recorded change of anything it used is later than it, and it
            // asked every service by the actor's identities and is still valid.
            result is Ok ==> current.queryable@.len() == 0 || makes_fresh(*stamp, *actor, *current, self.recorded(), instant(now)),
            // The end of its validity is the enrichment's own.
            result matches Ok(until) ==> until == if current.queryable@.len() == 0 { None } else { stamp.valid_until },
            // One is refused only if it doesn't make its actor fresh, or began before a change no longer remembered by itself.
            result is Err ==> current.queryable@.len() > 0 && (
                !makes_fresh(*stamp, *actor, *current, self.recorded(), instant(now)) || stamp.fetched_at < self.floor()),
    {
        if current.queryable.is_empty() {
            return Ok(None);
        }
        for i in 0..current.queryable.len()
            invariant current.queryable@.len() > 0, forall|j: int| 0 <= j < i ==> has_text(stamp.sources@, #[trigger] current.queryable@[j]@),
        {
            if !lists(&stamp.sources, current.queryable[i].as_str()) {
                return Err(NOT_DECLARED);
            }
        }
        if !same_identities(&stamp.identities, &current.identities) {
            return Err(IDENTITIES_CHANGED);
        }
        for i in 0..current.credentials.len()
            invariant
                self.inv(), current.queryable@.len() > 0,
                forall|j: int| 0 <= j < i ==> claims_used_stand(*stamp, *actor, self.recorded(), #[trigger] current.credentials@[j]@),
        {
            if !self.vouched(actor, stamp, current.credentials[i].as_str()) {
                assert(!claims_used_stand(*stamp, *actor, self.recorded(), current.credentials@[i as int]@));
                return Err(IDENTITIES_CHANGED);
            }
        }
        for i in 0..current.queryable.len()
            invariant
                self.inv(), current.queryable@.len() > 0,
                forall|j: int, k: int| 0 <= j < i && 0 <= k < self.recorded().len()
                    ==> !outdates(#[trigger] self.recorded()[k], *stamp, *actor, #[trigger] current.queryable@[j]@),
        {
            if !self.unchanged(actor, stamp, current.queryable[i].as_str()) {
                return Err(FETCHED_BEFORE_CHANGE);
            }
        }
        match stamp.valid_until {
            Some(valid_until) if now < valid_until => Ok(Some(valid_until)),
            _ => Err(PAST_VALIDITY),
        }
    }

    /// Whether `stamp` used claims from the credential-borne `source` that
    /// were validated at or after every invalidation of them.
    fn vouched(&self, actor: &IpAddr, stamp: &Stamp, source: &str) -> (vouched: bool)
        requires self.inv(),
        ensures vouched == claims_used_stand(*stamp, *actor, self.recorded(), source@),
    {
        let since = self.invalidated_at(actor, source);
        for i in 0..stamp.validations.len()
            invariant
                stands(self.recorded(), *actor, source@, since),
                since > 0 ==> exists|k: int| 0 <= k < self.recorded().len() && (#[trigger] self.recorded()[k]).at == since
                    && withdraws(self.recorded()[k], *actor, source@),
                forall|j: int| 0 <= j < i ==> !((#[trigger] stamp.validations@[j]).0@ == source@ && stamp.validations@[j].1 >= since),
        {
            if stamp.validations[i].0.as_str() == source && stamp.validations[i].1 >= since {
                assert(stands(self.recorded(), *actor, source@, stamp.validations@[i as int].1));
                return true;
            }
        }
        false
    }

    /// Whether `stamp` began at or after every invalidation of what the
    /// queryable `source` answers for the actor and for the identities it
    /// asked by.
    fn unchanged(&self, actor: &IpAddr, stamp: &Stamp, source: &str) -> (unchanged: bool)
        requires self.inv(),
        ensures
            unchanged ==> forall|k: int| 0 <= k < self.recorded().len()
                ==> !outdates(#[trigger] self.recorded()[k], *stamp, *actor, source@),
            !unchanged ==> stamp.fetched_at < self.floor() || exists|k: int| 0 <= k < self.recorded().len()
                && outdates(#[trigger] self.recorded()[k], *stamp, *actor, source@),
    {
        if stamp.fetched_at < self.invalidated_at(actor, source) {
            return false;
        }
        for i in 0..stamp.identities.len()
            invariant
                self.inv(),
                forall|j: int, k: int| 0 <= j < i && 0 <= k < self.recorded().len()
                    && (#[trigger] self.recorded()[k]).input
                        == Input::Identity(source@, (#[trigger] stamp.identities@[j]).1@, stamp.identities@[j].2@)
                    ==> self.recorded()[k].at <= stamp.fetched_at,
        {
            let (_, key, value) = &stamp.identities[i];
            if stamp.fetched_at < self.identity_invalidated_at(source, key.as_str(), value.as_str()) {
                return false;
            }
        }
        true
    }

    /// [Freshness::known], under the lock.
    fn known(&self, actor: &IpAddr, current: &Current, now: SystemTime) -> (result: Result<Option<SystemTime>, &'static str>)
        requires self.inv(),
        ensures
            // The actor is known only if the enrichment held for it makes it fresh, and until that ends.
            result matches Ok(until) ==> is_fresh_until(*self, *actor, *current, instant(now), until),
            // It is refused only if that enrichment doesn't, or began before a change no longer remembered by itself.
            result is Err ==> current.queryable@.len() > 0 && (self.held().contains_key(*actor) ==> {
                let stamp = self.held()[*actor];
                !makes_fresh(stamp, *actor, *current, self.recorded(), instant(now)) || stamp.fetched_at < self.floor()
            }),
    {
        if current.queryable.is_empty() {
            return Ok(None);
        }
        match self.stamps.get(actor) {
            Some(stamp) => self.check(actor, stamp, current, now),
            None => Err(NOT_ENRICHED),
        }
    }

    /// [Freshness::admits], under the lock.
    fn admits(&self, actor: &IpAddr, enrichment: &Enrichment, current: &Current, now: SystemTime) -> (result: Result<(), &'static str>)
        requires self.inv(),
        ensures
            // An enrichment is admitted only if it asked no service that isn't declared, and makes its actor fresh.
            result is Ok ==> {
                &&& forall|i: int| 0 <= i < enrichment.sources@.len() ==> has_text(current.queryable@, #[trigger] enrichment.sources@[i]@)
                &&& current.queryable@.len() == 0 || exists|stamp: Stamp| #[trigger] stamps_enrichment(stamp, *enrichment)
                        && makes_fresh(stamp, *actor, *current, self.recorded(), instant(now))
            },
    {
        // Checked apart from the predicate, which holds for every stamp
        // while no queryable service is declared: an install dropping the
        // last one must still refuse an answer from it.
        for i in 0..enrichment.sources.len()
            invariant forall|j: int| 0 <= j < i ==> has_text(current.queryable@, #[trigger] enrichment.sources@[j]@),
        {
            if !lists(&current.queryable, enrichment.sources[i].as_str()) {
                return Err(NOT_DECLARED);
            }
        }
        let stamp = Stamp::of(enrichment);
        match self.check(actor, &stamp, current, now) {
            Ok(_) => Ok(()),
            Err(why) => Err(why),
        }
    }

    /// [Freshness::accept], under the lock.
    fn accept(&mut self, actor: IpAddr, enrichment: &Enrichment)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            // No recorded change is lost.
            final(self).recorded() == old(self).recorded() && final(self).floor() == old(self).floor(),
            // The actor holds this enrichment, and every other actor what it held.
            exists|stamp: Stamp| #[trigger] stamps_enrichment(stamp, *enrichment) && final(self).held() == old(self).held().insert(actor, stamp),
            // The claims the enrichment validated itself count from its own position; no other validation changes.
            forall|who: IpAddr, source: Seq<char>| #[trigger] final(self).validated(who, source)
                == if who == actor && has_text(enrichment.credentials@, source) { Some(enrichment.fetched_at) } else { old(self).validated(who, source) },
    {
        self.stamps.insert(actor, Stamp::of(enrichment));
        let mut claims = match self.claims.remove(&actor) { Some(claims) => claims, None => HashMap::new() };
        let ghost was = claims;
        proof {
            assert forall|source: Seq<char>| #[trigger] was.deep_view().get(source) == old(self).validated(actor, source) by {}
        }
        for i in 0..enrichment.credentials.len()
            invariant
                hash_map_inv(&claims),
                forall|source: Seq<char>| #[trigger] claims.deep_view().get(source)
                    == if has_text(enrichment.credentials@.take(i as int), source) { Some(enrichment.fetched_at) } else { was.deep_view().get(source) },
        {
            let ghost before = claims;
            set_position(&mut claims, enrichment.credentials[i].as_str(), enrichment.fetched_at);
            proof {
                let seen = enrichment.credentials@.take(i as int);
                let more = enrichment.credentials@.take(i + 1);
                assert(more =~= seen.push(enrichment.credentials@[i as int]));
                assert forall|source: Seq<char>| #[trigger] claims.deep_view().get(source)
                    == if has_text(more, source) { Some(enrichment.fetched_at) } else { was.deep_view().get(source) } by {
                    lemma_has_text_push(seen, more.last(), source);
                    assert(before.deep_view().get(source) == if has_text(seen, source) { Some(enrichment.fetched_at) } else { was.deep_view().get(source) });
                }
            }
        }
        proof { assert(enrichment.credentials@.take(enrichment.credentials@.len() as int) =~= enrichment.credentials@); }
        self.claims.insert(actor, claims);
        proof { self.same_changes(*old(self)); }
    }

    /// The invariant holds on if nothing about the changes differs.
    proof fn same_changes(self, was: State)
        requires
            was.inv(), self.changes == was.changes, self.invalidated == was.invalidated, self.sources == was.sources,
            self.identities == was.identities, self.identities_floor == was.identities_floor,
            hash_map_inv(&self.stamps), hash_map_inv(&self.claims),
            forall|a: IpAddr| #[trigger] self.claims@.contains_key(a) ==> hash_map_inv(&self.claims@[a]),
        ensures self.inv(),
    {
        assert forall|i: int| 0 <= i < self.changes@.len() implies self.covers(#[trigger] self.changes@[i]) by { assert(was.covers(was.changes@[i])); }
        assert forall|input: Input| #[trigger] self.remembered(input) > 0 implies self.has(input, self.remembered(input)) by {
            assert(was.remembered(input) == self.remembered(input));
        }
    }

    /// The invariant holds on if a change was recorded, and is remembered of its input, or an earlier one is.
    proof fn one_more(self, was: State, change: Change)
        requires
            was.inv(), self.changes@ == was.changes@.push(change), self.identities_floor == was.identities_floor,
            hash_map_inv(&self.stamps), hash_map_inv(&self.claims), hash_map_inv(&self.invalidated), hash_map_inv(&self.sources), hash_map_inv(&self.identities),
            forall|a: IpAddr| #[trigger] self.claims@.contains_key(a) ==> hash_map_inv(&self.claims@[a]),
            forall|a: IpAddr| #[trigger] self.invalidated@.contains_key(a) ==> hash_map_inv(&self.invalidated@[a]),
            forall|input: Input| #[trigger] self.remembered(input) == if input == change.input && was.remembered(input) < change.at { change.at } else { was.remembered(input) },
        ensures self.inv(),
    {
        let n = was.changes@.len() as int;
        assert(self.changes@[n] == change);
        assert forall|i: int| 0 <= i < self.changes@.len() implies self.covers(#[trigger] self.changes@[i]) by {
            if i < n { assert(was.covers(was.changes@[i])); assert(self.remembered(was.changes@[i].input) >= was.remembered(was.changes@[i].input)); }
            else { assert(self.remembered(change.input) >= change.at); }
        }
        assert forall|input: Input| #[trigger] self.remembered(input) > 0 implies self.has(input, self.remembered(input)) by {
            if self.remembered(input) == was.remembered(input) {
                assert(was.has(input, was.remembered(input)));
                let i = choose|i: int| 0 <= i < n && was.changes@[i] == (Change { input, at: was.remembered(input) });
                assert(self.changes@[i] == was.changes@[i]);
            }
        }
    }

    /// [Freshness::invalidate], under the lock.
    fn invalidate(&mut self, actor: IpAddr, source: &str, at: u64)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            // The change is recorded, and nothing else differs.
            final(self).recorded() == old(self).recorded().push(Change { input: Input::Actor(actor, source@), at }),
            final(self).held() == old(self).held() && final(self).floor() == old(self).floor(),
            forall|who: IpAddr, from: Seq<char>| #[trigger] final(self).validated(who, from) == old(self).validated(who, from),
    {
        let mut sources = match self.invalidated.remove(&actor) { Some(sources) => sources, None => HashMap::new() };
        raise_position(&mut sources, source, at);
        self.invalidated.insert(actor, sources);
        let ghost change = Change { input: Input::Actor(actor, source@), at };
        self.changes = Ghost(self.changes@.push(change));
        proof { self.one_more(*old(self), change); }
    }

    /// [Freshness::invalidate_source], under the lock.
    fn invalidate_source(&mut self, source: &str, at: u64)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            // The change is recorded, and nothing else differs.
            final(self).recorded() == old(self).recorded().push(Change { input: Input::Service(source@), at }),
            final(self).held() == old(self).held() && final(self).floor() == old(self).floor(),
            forall|who: IpAddr, from: Seq<char>| #[trigger] final(self).validated(who, from) == old(self).validated(who, from),
    {
        raise_position(&mut self.sources, source, at);
        let ghost change = Change { input: Input::Service(source@), at };
        self.changes = Ghost(self.changes@.push(change));
        proof { self.one_more(*old(self), change); }
    }

    /// Record that `source` may answer otherwise for the identity `(key,
    /// value)` since log position `at`.
    fn invalidate_identity(&mut self, source: &str, key: &str, value: &str, at: u64)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            // The change is recorded, and nothing else differs.
            final(self).recorded() == old(self).recorded().push(Change { input: Input::Identity(source@, key@, value@), at }),
            final(self).held() == old(self).held() && final(self).floor() == old(self).floor(),
            forall|who: IpAddr, from: Seq<char>| #[trigger] final(self).validated(who, from) == old(self).validated(who, from),
    {
        let named = (source.to_string(), key.to_string(), value.to_string());
        let held = match self.identities.get(&named) { Some(held) => *held, None => 0 };
        self.identities.insert(named, later_of(held, at));
        let ghost change = Change { input: Input::Identity(source@, key@, value@), at };
        self.changes = Ghost(self.changes@.push(change));
        proof { self.one_more(*old(self), change); }
    }

    /// Drop the changes of identities that no held enrichment that can still
    /// be fresh began before ([Freshness::invalidate_identities]).
    fn drop_identities(&mut self, now: SystemTime)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            // No recorded change is lost to the predicate: what is dropped is under the floor.
            final(self).recorded() == old(self).recorded() && final(self).held() == old(self).held(),
            final(self).floor() >= old(self).floor(),
            // The floor passes no held enrichment that is still valid, so the cleanup makes no fresh actor unknown.
            final(self).floor() == old(self).floor() || forall|actor: IpAddr| #[trigger] old(self).held().contains_key(actor)
                && still_valid(old(self).held()[actor], instant(now)) ==> final(self).floor() <= old(self).held()[actor].fetched_at,
            forall|who: IpAddr, from: Seq<char>| #[trigger] final(self).validated(who, from) == old(self).validated(who, from),
    {
        // With no enrichment held that can still be fresh, no entry changes
        // a verdict: all of them go.
        let mut lowest = u64::MAX;
        for stamp in it: self.stamps.values()
            invariant
                self.stamps == old(self).stamps,
                it.seq().unref().to_set() == self.stamps@.values(),
                forall|j: int| 0 <= j < it.index() && still_valid(*#[trigger] it.seq()[j], instant(now)) ==> lowest <= it.seq()[j].fetched_at,
        {
            let valid = match stamp.valid_until { Some(until) => now < until, None => false };
            if valid && stamp.fetched_at < lowest {
                lowest = stamp.fetched_at;
            }
        }
        // Most notices leave nothing to drop, so look before copying what stays.
        if !holds_until(&self.identities, lowest) {
            return;
        }
        let (kept, dropped) = split_at_position(&self.identities, lowest);
        proof {
            assert forall|actor: IpAddr| #[trigger] old(self).held().contains_key(actor)
                && still_valid(old(self).held()[actor], instant(now)) implies lowest <= old(self).held()[actor].fetched_at by {
                assert(self.stamps@.values().contains(self.stamps@[actor]));
            }
        }
        if let Some(dropped) = dropped {
            self.identities = kept;
            self.identities_floor = later_of(self.identities_floor, dropped);
        }
        proof {
            assert forall|i: int| 0 <= i < self.changes@.len() implies self.covers(#[trigger] self.changes@[i]) by { assert(old(self).covers(old(self).changes@[i])); }
            assert forall|input: Input| #[trigger] self.remembered(input) > 0 implies self.has(input, self.remembered(input)) by {
                assert(self.remembered(input) == old(self).remembered(input));
                assert(old(self).has(input, old(self).remembered(input)));
            }
        }
    }

    /// [Freshness::invalidate_identities], under the lock.
    fn invalidate_identities(&mut self, source: &str, named: &Vec<(String, String)>, at: u64, now: SystemTime)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            // Every named identity's change is recorded, and no recorded change is lost.
            final(self).recorded() == old(self).recorded() + identity_changes(source@, named@, at),
            final(self).held() == old(self).held(),
            final(self).floor() >= old(self).floor(),
            // The floor passes no held enrichment that is still valid, so the cleanup makes no fresh actor unknown.
            final(self).floor() == old(self).floor() || forall|actor: IpAddr| #[trigger] old(self).held().contains_key(actor)
                && still_valid(old(self).held()[actor], instant(now)) ==> final(self).floor() <= old(self).held()[actor].fetched_at,
            forall|who: IpAddr, from: Seq<char>| #[trigger] final(self).validated(who, from) == old(self).validated(who, from),
    {
        for i in 0..named.len()
            invariant
                self.inv(),
                self.recorded() =~= old(self).recorded() + identity_changes(source@, named@.take(i as int), at),
                self.held() == old(self).held() && self.floor() == old(self).floor(),
                forall|who: IpAddr, from: Seq<char>| #[trigger] self.validated(who, from) == old(self).validated(who, from),
        {
            proof { assert(named@.take(i + 1) =~= named@.take(i as int).push(named@[i as int])); }
            self.invalidate_identity(source, named[i].0.as_str(), named[i].1.as_str(), at);
        }
        proof { assert(named@.take(named@.len() as int) =~= named@); }
        self.drop_identities(now);
    }

    /// [Freshness::forget], under the lock.
    fn forget(&mut self, actor: &IpAddr)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            // The actor holds nothing, so the next one at its address starts unknown; only changes naming it are gone.
            final(self).recorded() == old(self).recorded().filter(|change: Change| !names_actor(change, *actor)),
            final(self).held() == old(self).held().remove(*actor),
            final(self).floor() == old(self).floor(),
            forall|who: IpAddr, source: Seq<char>| #[trigger] final(self).validated(who, source)
                == if who == *actor { None } else { old(self).validated(who, source) },
    {
        self.stamps.remove(actor);
        self.claims.remove(actor);
        self.invalidated.remove(actor);
        self.deadlines.remove(actor);
        let ghost keeps = |change: Change| !names_actor(change, *actor);
        self.changes = Ghost(self.changes@.filter(keeps));
        proof {
            let was = old(self).changes@;
            assert forall|i: int| 0 <= i < self.changes@.len() implies self.covers(#[trigger] self.changes@[i]) by {
                was.lemma_filter_contains_rev(keeps, self.changes@[i]);
                broadcast use vstd::seq_lib::group_filter_ensures;
                let change = self.changes@[i];
                assert(self.changes@.contains(change));
                assert(keeps(change) && was.contains(change));
                let j = choose|j: int| 0 <= j < was.len() && was[j] == change;
                assert(old(self).covers(was[j]));
                assert(self.remembered(change.input) == old(self).remembered(change.input));
            }
            assert forall|input: Input| #[trigger] self.remembered(input) > 0 implies self.has(input, self.remembered(input)) by {
                assert(self.remembered(input) == old(self).remembered(input));
                let change = Change { input, at: self.remembered(input) };
                assert(old(self).has(input, change.at));
                assert(keeps(change));
                let j = choose|j: int| 0 <= j < was.len() && was[j] == change;
                was.lemma_filter_contains(keeps, j);
            }
        }
    }
}

/// Whether an identity's latest change is at log position `lowest` or before.
fn holds_until(identities: &HashMap<Identity, u64>, lowest: u64) -> (some: bool)
    requires hash_map_inv(identities),
    ensures some == exists|id: Identity| #[trigger] identities@.contains_key(id) && identities@[id] <= lowest,
{
    for entry in it: identities.iter()
        invariant
            forall|id: Identity| #[trigger] identities@.contains_key(id) ==> it.seq().contains((&id, &identities@[id])),
            forall|j: int| 0 <= j < it.seq().len() ==> identities@.contains_key(*(#[trigger] it.seq()[j]).0) && identities@[*it.seq()[j].0] == *it.seq()[j].1,
            // Those looked at so far are all later.
            forall|j: int| 0 <= j < it.index() ==> *(#[trigger] it.seq()[j]).1 > lowest,
    {
        if *entry.1 <= lowest {
            return true;
        }
    }
    false
}

/// The identities changed after log position `lowest`, and the latest
/// position of the others, if there are any.
fn split_at_position(identities: &HashMap<Identity, u64>, lowest: u64) -> (split: (HashMap<Identity, u64>, Option<u64>))
    requires hash_map_inv(identities),
    ensures
        hash_map_inv(&split.0),
        // Every later one is kept, and nothing else.
        forall|id: (Seq<char>, Seq<char>, Seq<char>)| #[trigger] split.0.deep_view().contains_key(id)
            <==> identities.deep_view().contains_key(id) && identities.deep_view()[id] > lowest,
        forall|id: (Seq<char>, Seq<char>, Seq<char>)| #[trigger] split.0.deep_view().contains_key(id) ==> split.0.deep_view()[id] == identities.deep_view()[id],
        // The position is not before any that is left out, and not after `lowest`.
        forall|id: (Seq<char>, Seq<char>, Seq<char>)| #[trigger] identities.deep_view().contains_key(id) && identities.deep_view()[id] <= lowest
            ==> split.1 is Some && identities.deep_view()[id] <= split.1->0,
        split.1 matches Some(dropped) ==> dropped <= lowest,
{
    let mut kept: HashMap<Identity, u64> = HashMap::new();
    let mut dropped: Option<u64> = None;
    for entry in it: identities.iter()
        invariant
            hash_map_inv(identities), hash_map_inv(&kept),
            forall|id: Identity| #[trigger] identities@.contains_key(id) ==> it.seq().contains((&id, &identities@[id])),
            it.seq().unref().to_set() == identities@.kv_pairs(),
            forall|j: int| 0 <= j < it.seq().len() ==> identities@.contains_key(*(#[trigger] it.seq()[j]).0) && identities@[*it.seq()[j].0] == *it.seq()[j].1,
            // Of the entries looked at so far, the later ones are kept, and the others are not after `dropped`.
            forall|j: int| 0 <= j < it.index() ==> if *(#[trigger] it.seq()[j]).1 > lowest {
                kept.deep_view().contains_key(it.seq()[j].0.deep_view())
            } else {
                dropped is Some && *it.seq()[j].1 <= dropped->0
            },
            forall|id: (Seq<char>, Seq<char>, Seq<char>)| #[trigger] kept.deep_view().contains_key(id) ==>
                identities.deep_view().contains_key(id) && identities.deep_view()[id] > lowest && kept.deep_view()[id] == identities.deep_view()[id],
            dropped matches Some(latest) ==> latest <= lowest,
    {
        let (id, at) = entry;
        proof { lemma_entry_by_text(*identities, *id); }
        if *at > lowest {
            kept.insert((id.0.clone(), id.1.clone(), id.2.clone()), *at);
        } else {
            dropped = Some(match dropped { Some(latest) => later_of(latest, *at), None => *at });
        }
    }
    proof {
        assert forall|text: (Seq<char>, Seq<char>, Seq<char>)| #[trigger] identities.deep_view().contains_key(text) implies {
            if identities.deep_view()[text] > lowest { kept.deep_view().contains_key(text) }
            else { dropped is Some && identities.deep_view()[text] <= dropped->0 }
        } by {
            lemma_text_of_entry(*identities, text);
            let id = choose|id: Identity| #[trigger] identities@.contains_key(id) && id.deep_view() == text;
            lemma_entry_by_text(*identities, id);
        }
    }
    (kept, dropped)
}

/// The attributes the actor holds.
// TRUSTED: copies the values of the actor's hash map, each stored under its own key by the functions that check it on
// the way in; test_attributes_of_contract in this file checks it.
#[verifier::external_body]
fn attributes_of(actor: &Actor) -> (held: Vec<Attribute>)
    ensures lists_attributes(held@, attrs(*actor)),
{
    actor.attrs_iter().cloned().collect()
}

/// The attribute, marked expired.
// TRUSTED: builds an attribute from the fields of another; test_expired_copy_contract in this file checks each field.
#[verifier::external_body]
fn expired_copy(attr: &Attribute) -> (copy: Attribute)
    ensures is_expired_copy(copy, *attr),
{
    Attribute::new(
        attr.get_key().to_string(),
        attr.get_value(),
        UNIX_EPOCH,
        attr.get_source().to_string(),
    )
}

/// `actor` with every attribute it holds from a source `stale` names marked
/// expired, so it satisfies no allow and fails a deny closed; everything else
/// is left as it is. A copy: nothing is written.
pub fn expired(actor: &Actor, stale: impl Fn(&str) -> bool) -> (judged: Actor)
    requires forall|source: &str| #[trigger] stale.requires((source,)),
    ensures
        // The actor holds the same attributes, and is identified by the same ones.
        identity_keys(judged) == identity_keys(*actor),
        attrs(judged).dom() == attrs(*actor).dom(),
        // Each is marked expired if `stale` named its source, and is left as it was if not.
        forall|key: Seq<char>| #[trigger] attrs(*actor).contains_key(key) ==> {
            ||| attrs(judged)[key] == attrs(*actor)[key] && answered(stale, attr_source(attrs(*actor)[key]), false)
            ||| is_expired_copy(attrs(judged)[key], attrs(*actor)[key]) && answered(stale, attr_source(attrs(*actor)[key]), true)
        },
{
    let held = attributes_of(actor);
    let mut judged = actor.clone();
    for i in 0..held.len()
        invariant
            lists_attributes(held@, attrs(*actor)),
            forall|source: &str| #[trigger] stale.requires((source,)),
            identity_keys(judged) == identity_keys(*actor),
            attrs(judged).dom() == attrs(*actor).dom(),
            // Those not looked at yet are as they were.
            forall|j: int| i <= j < held@.len() ==> attrs(judged)[attr_key(#[trigger] held@[j])] == held@[j],
            forall|j: int| 0 <= j < i ==> {
                let key = attr_key(#[trigger] held@[j]);
                ||| attrs(judged)[key] == held@[j] && answered(stale, attr_source(held@[j]), false)
                ||| is_expired_copy(attrs(judged)[key], held@[j]) && answered(stale, attr_source(held@[j]), true)
            },
    {
        if stale(held[i].get_source()) {
            let copy = expired_copy(&held[i]);
            // Replacing an attribute with a copy of itself cannot fail: its key
            // and value passed the same checks when it was added.
            proof { lemma_expired_copy_acceptable(copy, held@[i as int]); }
            let _added = judged.add_attribute(copy);
            assert(_added is Ok);
        }
        proof { assert(attrs(judged).dom() =~= attrs(*actor).dom()); }
    }
    judged
}

} // verus!

impl Default for State {
    /// A state in which nothing was enriched or changed.
    fn default() -> Self {
        State::new()
    }
}

/// The freshness of every actor's attributes and the change deadlines
/// (module doc). One per visa service, in the [crate::assembly::Assembly]
/// as `freshness`.
///
/// The verifier can't read a lock, so this type only takes it and calls
/// [State], which is proven.
#[derive(Default)]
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
        self.write().accept(actor, enrichment);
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
        self.read().admits(actor, enrichment, current, now)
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
        self.read().known(actor, current, now)
    }

    /// Whether the claims `actor` holds from the credential-borne `source`
    /// are fresh: validated at or after every invalidation of them.
    pub fn claims_are_fresh(&self, actor: &IpAddr, source: &str) -> bool {
        self.read().claims_are_fresh(actor, source)
    }

    /// Invalidate what `actor` holds from `source` at log position `at`: a
    /// change notice naming it, or a logout written without re-enrichment.
    /// Kept for an actor with no enrichment yet, so one that began before it
    /// stays unknown. Only the applier calls this, at an apply.
    pub fn invalidate(&self, actor: IpAddr, source: &str, at: u64) {
        self.write().invalidate(actor, source, at);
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
        let named = identities
            .into_iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        self.write().invalidate_identities(source, &named, at, now);
    }

    /// Invalidate what every actor holds from `source` at log position `at`.
    /// Only the applier calls this, at an apply.
    pub fn invalidate_source(&self, source: &str, at: u64) {
        self.write().invalidate_source(source, at);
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
        self.write().forget(actor);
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
}

verus! {

impl Freshness {
    /// `actor` as the evaluator is to judge it: every claim it holds from a
    /// service `credential` names (a credential-borne service the current
    /// policy declares) that is not fresh ([Self::claims_are_fresh]) marked
    /// expired, so it satisfies no allow and fails a deny closed, as an
    /// expired attribute does. Everything else is left as it is: what a
    /// queryable service vended is decided for the actor as a whole
    /// ([crate::attr_refresh::is_fresh]). An actor without an address has no
    /// fresh claims.
    pub fn judged(&self, actor: &Actor, credential: impl Fn(&str) -> bool) -> (judged: Actor)
        requires forall|source: &str| #[trigger] credential.requires((source,)),
        ensures
            // The actor holds the same attributes, and is identified by the same ones.
            identity_keys(judged) == identity_keys(*actor),
            attrs(judged).dom() == attrs(*actor).dom(),
            // Each is marked expired if it is a claim that is not fresh, and is left as it was if not.
            forall|key: Seq<char>| #[trigger] attrs(*actor).contains_key(key) ==> {
                let source = attr_source(attrs(*actor)[key]);
                ||| attrs(judged)[key] == attrs(*actor)[key] && (answered(credential, source, false) || claims_were(cached_addr(*actor), source, true))
                ||| is_expired_copy(attrs(judged)[key], attrs(*actor)[key]) && answered(credential, source, true) && claims_were(cached_addr(*actor), source, false)
            },
    {
        let addr = actor.get_zpr_addr();
        let judged = expired(actor, |source: &str| -> (stale: bool)
            requires credential.requires((source,)),
            ensures
                stale ==> credential.ensures((source,), true) && claims_were(cached_addr(*actor), source@, false),
                !stale ==> credential.ensures((source,), false) || claims_were(cached_addr(*actor), source@, true),
        {
            credential(source) && match addr { Some(addr) => !self.claims_are_fresh(addr, source), None => true }
        });
        judged
    }
}

} // verus!

/// Concrete answers of [State], and of [expired]. The verifier derives each one from the contracts alone, and `cargo test`
/// checks the real code gives it.
#[cfg(test)]
mod spots {
    use super::*;
    use crate::visa_mgr::spots::address;
    use crate::visareq_worker::expiry_spots::at;
    use vstd::pervasive::runtime_assert;

    verus! {

    /// The identity of the actor in the examples: its CN, `cn`.
    fn cn(name: &str) -> (id: Identity)
        ensures id.0@ == "zpr"@, id.1@ == "cn"@, id.2@ == name@,
    {
        ("zpr".to_string(), "cn".to_string(), name.to_string())
    }

    /// An enrichment that asked `hr` by the CN `a` at position 10, using claims `idp` vouched for at position 5, and that
    /// is valid until second 100.
    fn enriched() -> (enrichment: Enrichment)
        ensures
            enrichment.fetched_at == 10,
            enrichment.sources@.len() == 1 && enrichment.sources@[0]@ == "hr"@,
            enrichment.identities@.len() == 1 && enrichment.identities@[0].1@ == "cn"@ && enrichment.identities@[0].2@ == "a"@,
            enrichment.identities@[0].0@ == "zpr"@,
            enrichment.valid_until matches Some(until) && instant(until) == 100 * 1_000_000_000,
            enrichment.credentials@.len() == 0,
            enrichment.vouched@.len() == 1 && enrichment.vouched@[0].0@ == "idp"@ && enrichment.vouched@[0].1 == 5,
    {
        Enrichment {
            fetched_at: 10,
            sources: vec!["hr".to_string()],
            identities: vec![cn("a")],
            attrs: Vec::new(),
            valid_until: Some(at(100)),
            credentials: Vec::new(),
            vouched: vec![("idp".to_string(), 5)],
        }
    }

    /// What an actor with the CN `name` must have been enriched by, if policy declares `source`; its CN is a claim of
    /// `idp`.
    fn needed(source: &str, name: &str) -> (current: Current)
        ensures
            current.queryable@.len() == 1 && current.queryable@[0]@ == source@,
            current.identities@.len() == 1 && current.identities@[0].1@ == "cn"@ && current.identities@[0].2@ == name@,
            current.identities@[0].0@ == "zpr"@,
            current.credentials@.len() == 1 && current.credentials@[0]@ == "idp"@,
    {
        Current { queryable: vec![source.to_string()], identities: vec![cn(name)], credentials: vec!["idp".to_string()] }
    }

    /// The texts of the examples differ.
    proof fn lemma_texts_differ()
        ensures "a"@ != "b"@, "hr"@ != "idp"@, "hr"@ != "ops"@, "idp"@ != "ops"@,
    {
        reveal_strlit("a"); reveal_strlit("b"); reveal_strlit("hr"); reveal_strlit("idp"); reveal_strlit("ops");
        assert("a"@[0] != "b"@[0]);
        assert("hr"@.len() == 2 && "idp"@.len() == 3 && "ops"@.len() == 3);
        assert("idp"@[0] != "ops"@[0]);
    }

    /// A state that holds the enrichment `enriched()` for the actor at `address()`.
    fn holding(actor: IpAddr) -> (state: State)
        ensures
            state.inv(), state.floor() == 0, state.recorded().len() == 0,
            state.held().contains_key(actor) && is_example(state.held()[actor]),
    {
        let mut state = State::new();
        let enrichment = enriched();
        state.accept(actor, &enrichment);
        proof {
            let stamp = choose|stamp: Stamp| #[trigger] stamps_enrichment(stamp, enrichment)
                && state.held() == Map::<IpAddr, Stamp>::empty().insert(actor, stamp);
            lemma_example(stamp, enrichment);
        }
        state
    }

    /// The stamp says what `enriched()` does.
    spec fn is_example(stamp: Stamp) -> bool {
        &&& stamp.fetched_at == 10
        &&& forall|source: Seq<char>| #[trigger] has_text(stamp.sources@, source) == (source == "hr"@)
        &&& identity_texts(stamp.identities@) == seq![("zpr"@, "cn"@, "a"@)]
        &&& stamp.valid_until matches Some(until) && instant(until) == 100 * 1_000_000_000
        &&& forall|source: Seq<char>, at: u64| #[trigger] listed_at(stamp.validations@, source, at) <==> source == "idp"@ && at == 5
    }

    proof fn lemma_example(stamp: Stamp, enrichment: Enrichment)
        requires
            stamps_enrichment(stamp, enrichment),
            enrichment.fetched_at == 10,
            enrichment.sources@.len() == 1 && enrichment.sources@[0]@ == "hr"@,
            enrichment.identities@.len() == 1 && enrichment.identities@[0].1@ == "cn"@ && enrichment.identities@[0].2@ == "a"@,
            enrichment.identities@[0].0@ == "zpr"@,
            enrichment.valid_until matches Some(until) && instant(until) == 100 * 1_000_000_000,
            enrichment.credentials@.len() == 0,
            enrichment.vouched@.len() == 1 && enrichment.vouched@[0].0@ == "idp"@ && enrichment.vouched@[0].1 == 5,
        ensures is_example(stamp),
    {
        assert(identity_texts(enrichment.identities@) =~= seq![("zpr"@, "cn"@, "a"@)]);
        assert(!exists|i: int| 0 <= i < enrichment.credentials@.len() && #[trigger] enrichment.credentials@[i]@ == "idp"@);
        assert forall|source: Seq<char>, at: u64| #[trigger] listed_at(stamp.validations@, source, at) <==> source == "idp"@ && at == 5 by {
            assert(!has_text(enrichment.credentials@, source));
            assert(enrichment.vouched@[0].1 == 5);
        }
        assert forall|source: Seq<char>| #[trigger] has_text(stamp.sources@, source) == (source == "hr"@) by {
            assert(has_text(enrichment.sources@, source) == (source == "hr"@)) by { assert(enrichment.sources@[0]@ == "hr"@); }
        }
    }

    /// With no change recorded that matters, the example's enrichment makes its actor fresh before second 100.
    proof fn lemma_fresh(stamp: Stamp, actor: IpAddr, needed: Current, changes: Seq<Change>, now: int)
        requires
            is_example(stamp), now < 100 * 1_000_000_000,
            needed.queryable@.len() == 1 && needed.queryable@[0]@ == "hr"@,
            identity_texts(needed.identities@) == seq![("zpr"@, "cn"@, "a"@)],
            needed.credentials@.len() == 1 && needed.credentials@[0]@ == "idp"@,
            forall|i: int| 0 <= i < changes.len() ==> !outdates(#[trigger] changes[i], stamp, actor, "hr"@),
            forall|i: int| 0 <= i < changes.len() ==> !withdraws(#[trigger] changes[i], actor, "idp"@),
        ensures makes_fresh(stamp, actor, needed, changes, now),
    {
        assert(listed_at(stamp.validations@, "idp"@, 5));
        assert(claims_used_stand(stamp, actor, changes, "idp"@));
        assert(has_text(stamp.sources@, "hr"@));
    }

    /// The identities of an example, as texts.
    proof fn lemma_identities(current: Current, name: Seq<char>)
        requires
            current.identities@.len() == 1 && current.identities@[0].0@ == "zpr"@ && current.identities@[0].1@ == "cn"@
                && current.identities@[0].2@ == name,
        ensures identity_texts(current.identities@) == seq![("zpr"@, "cn"@, name)],
    {
        assert(identity_texts(current.identities@) =~= seq![("zpr"@, "cn"@, name)]);
    }

    /// Whether the example's actor is known at second `secs`, after `hr` changed at position `changed`.
    fn known_after_service_change(changed: u64, secs: u32) -> (known: bool)
        ensures known == (changed <= 10 && secs < 100),
    {
        let actor = address();
        let mut state = holding(actor);
        state.invalidate_source("hr", changed);
        let current = needed("hr", "a");
        let now = at(secs);
        let result = state.known(&actor, &current, now);
        proof {
            lemma_texts_differ();
            lemma_identities(current, "a"@);
            let stamp = state.held()[actor];
            assert(state.recorded()[0] == (Change { input: Input::Service("hr"@), at: changed }));
            if changed <= 10 && secs < 100 { lemma_fresh(stamp, actor, current, state.recorded(), instant(now)); }
            if makes_fresh(stamp, actor, current, state.recorded(), instant(now)) {
                assert(!outdates(state.recorded()[0], stamp, actor, current.queryable@[0]@));
            }
        }
        result.is_ok()
    }

    /// pdd_spot: an actor fetched at position 10 is fresh after a change at 10, and unknown after one at 11, or once its
    /// answer has ended.
    #[test]
    fn spot_service_change_makes_unknown() {
        runtime_assert(known_after_service_change(10, 99));
        runtime_assert(!known_after_service_change(11, 99));
        runtime_assert(!known_after_service_change(10, 100));
    }

    /// pdd_refute: an actor fetched before its service changed is not still known.
    #[cfg(pdd_refute = "known_despite_change")]
    #[test]
    fn refute_known_despite_change() {
        runtime_assert(known_after_service_change(11, 99)); // must fail: known_despite_change
    }

    /// pdd_refute: an answer is no longer good at the moment it ends.
    #[cfg(pdd_refute = "known_past_validity")]
    #[test]
    fn refute_known_past_validity() {
        runtime_assert(known_after_service_change(10, 100)); // must fail: known_past_validity
    }

    /// Whether the example's actor is known after a notice at position 11 that names the CN `name`, and its cleanup.
    fn known_after_notice(name: &str) -> (known: bool)
        ensures known == (name@ != "a"@),
    {
        let actor = address();
        let mut state = holding(actor);
        let named = vec![("cn".to_string(), name.to_string())];
        let ghost stamp = state.held()[actor];
        let now = at(50);
        proof { assert(still_valid(stamp, instant(now))); }
        state.invalidate_identities("hr", &named, 11, now);
        let current = needed("hr", "a");
        let result = state.known(&actor, &current, now);
        proof {
            lemma_texts_differ();
            lemma_identities(current, "a"@);
            let change = Change { input: Input::Identity("hr"@, "cn"@, name@), at: 11 };
            assert(state.recorded().len() == 1 && state.recorded()[0] == change);
            let texts = identity_texts(stamp.identities@);
            assert(texts.len() == stamp.identities@.len() && texts[0] == ("zpr"@, "cn"@, "a"@));
            assert(stamp.identities@[0].1@ == "cn"@ && stamp.identities@[0].2@ == "a"@);
            if name@ != "a"@ {
                assert(!outdates(change, stamp, actor, "hr"@));
                lemma_fresh(stamp, actor, current, state.recorded(), instant(now));
            } else {
                assert(outdates(change, stamp, actor, "hr"@));
            }
            if makes_fresh(stamp, actor, current, state.recorded(), instant(now)) {
                assert(!outdates(state.recorded()[0], stamp, actor, current.queryable@[0]@));
            }
        }
        result.is_ok()
    }

    /// pdd_spot: a notice makes unknown an actor looked up by the identity it names, and no other; its cleanup changes
    /// neither.
    #[test]
    fn spot_notice_names_an_identity() {
        proof { lemma_texts_differ(); }
        runtime_assert(!known_after_notice("a"));
        runtime_assert(known_after_notice("b"));
    }

    /// pdd_refute: a notice about another identity doesn't make the actor unknown.
    #[cfg(pdd_refute = "notice_hits_everyone")]
    #[test]
    fn refute_notice_hits_everyone() {
        proof { lemma_texts_differ(); }
        runtime_assert(!known_after_notice("b")); // must fail: notice_hits_everyone
    }

    /// Whether the example's enrichment, in flight since position 10, is admitted after a notice at `changed` that names
    /// its identity. No enrichment is held, so the cleanup drops the notice's own entry.
    fn admitted_after_cleanup(changed: u64) -> (admitted: bool)
        ensures changed > 10 ==> !admitted,
    {
        let actor = address();
        let mut state = State::new();
        let named = vec![("cn".to_string(), "a".to_string())];
        let now = at(50);
        state.invalidate_identities("hr", &named, changed, now);
        let current = needed("hr", "a");
        let enrichment = enriched();
        let result = state.admits(&actor, &enrichment, &current, now);
        proof {
            let change = Change { input: Input::Identity("hr"@, "cn"@, "a"@), at: changed };
            assert(state.recorded().len() == 1 && state.recorded()[0] == change);
            assert forall|stamp: Stamp| #[trigger] stamps_enrichment(stamp, enrichment) && changed > 10
                implies !makes_fresh(stamp, actor, current, state.recorded(), instant(now)) by {
                lemma_example(stamp, enrichment);
                let texts = identity_texts(stamp.identities@);
                assert(texts.len() == stamp.identities@.len() && texts[0] == ("zpr"@, "cn"@, "a"@));
                assert(stamp.identities@[0].1@ == "cn"@ && stamp.identities@[0].2@ == "a"@);
                assert(outdates(state.recorded()[0], stamp, actor, current.queryable@[0]@));
            }
        }
        result.is_ok()
    }

    /// pdd_spot: a fetch in flight that began before a notice is refused, though the notice was cleaned up meanwhile.
    #[test]
    fn spot_cleanup_hides_no_change() {
        runtime_assert(!admitted_after_cleanup(11));
    }

    /// pdd_refute: the cleanup doesn't let through a fetch from before the notice.
    #[cfg(pdd_refute = "cleanup_hides_change")]
    #[test]
    fn refute_cleanup_hides_change() {
        runtime_assert(admitted_after_cleanup(11)); // must fail: cleanup_hides_change
    }

    /// Whether the example's actor is known if policy declares `source`, and its CN is `name` now.
    fn known_if_needed(source: &str, name: &str) -> (known: bool)
        ensures known == (source@ == "hr"@ && name@ == "a"@),
    {
        let actor = address();
        let state = holding(actor);
        let current = needed(source, name);
        let now = at(50);
        let result = state.known(&actor, &current, now);
        proof {
            lemma_identities(current, name@);
            let stamp = state.held()[actor];
            if source@ == "hr"@ && name@ == "a"@ { lemma_fresh(stamp, actor, current, state.recorded(), instant(now)); }
            if makes_fresh(stamp, actor, current, state.recorded(), instant(now)) {
                assert(has_text(stamp.sources@, current.queryable@[0]@));
                assert(seq![("zpr"@, "cn"@, "a"@)][0] == seq![("zpr"@, "cn"@, name@)][0]);
            }
        }
        result.is_ok()
    }

    /// pdd_spot: an actor is known only if the services policy declares now were asked, by the identity it has now.
    #[test]
    fn spot_other_service_or_identity_is_unknown() {
        proof { lemma_texts_differ(); }
        runtime_assert(known_if_needed("hr", "a"));
        runtime_assert(!known_if_needed("ops", "a"));
        runtime_assert(!known_if_needed("hr", "b"));
    }

    /// pdd_refute: a service that wasn't asked isn't taken as having no answer.
    #[cfg(pdd_refute = "unasked_service_ignored")]
    #[test]
    fn refute_unasked_service_ignored() {
        proof { lemma_texts_differ(); }
        runtime_assert(known_if_needed("ops", "a")); // must fail: unasked_service_ignored
    }

    /// Whether the example's actor is known after the login service `idp` changed at `changed`: its CN came from there, and
    /// was vouched for at position 5.
    fn known_after_login_change(changed: u64) -> (known: bool)
        ensures known == (changed <= 5),
    {
        let actor = address();
        let mut state = holding(actor);
        state.invalidate(actor, "idp", changed);
        let current = needed("hr", "a");
        let now = at(50);
        let result = state.known(&actor, &current, now);
        proof {
            lemma_texts_differ();
            lemma_identities(current, "a"@);
            let stamp = state.held()[actor];
            let change = Change { input: Input::Actor(actor, "idp"@), at: changed };
            assert(state.recorded().len() == 1 && state.recorded()[0] == change);
            assert(withdraws(change, actor, "idp"@) && !withdraws(change, actor, "hr"@));
            if claims_used_stand(stamp, actor, state.recorded(), "idp"@) {
                let i = choose|i: int| 0 <= i < stamp.validations@.len() && (#[trigger] stamp.validations@[i]).0@ == "idp"@
                    && stands(state.recorded(), actor, "idp"@, stamp.validations@[i].1);
                assert(listed_at(stamp.validations@, "idp"@, stamp.validations@[i].1));
                assert(changed <= 5);
            }
            if changed <= 5 {
                assert(listed_at(stamp.validations@, "idp"@, 5));
                assert(stands(state.recorded(), actor, "idp"@, 5));
                assert(claims_used_stand(stamp, actor, state.recorded(), "idp"@));
                assert(has_text(stamp.sources@, "hr"@));
                assert(makes_fresh(stamp, actor, current, state.recorded(), instant(now)));
            }
            if makes_fresh(stamp, actor, current, state.recorded(), instant(now)) {
                assert(claims_used_stand(stamp, actor, state.recorded(), current.credentials@[0]@));
            }
        }
        result.is_ok()
    }

    /// pdd_spot: an actor looked up by a login's claim is unknown once that login no longer counts.
    #[test]
    fn spot_login_change_makes_unknown() {
        runtime_assert(known_after_login_change(5));
        runtime_assert(!known_after_login_change(6));
    }

    /// pdd_refute: a claim withdrawn after it was vouched for is no key to look an actor up by.
    #[cfg(pdd_refute = "withdrawn_claim_counts")]
    #[test]
    fn refute_withdrawn_claim_counts() {
        runtime_assert(known_after_login_change(6)); // must fail: withdrawn_claim_counts
    }

    /// pdd_spot: an actor that left leaves nothing: the next one at its address starts unknown.
    #[test]
    fn spot_next_actor_starts_unknown() {
        let actor = address();
        let mut state = holding(actor);
        state.forget(&actor);
        let current = needed("hr", "a");
        runtime_assert(state.known(&actor, &current, at(50)).is_err());
    }

    /// pdd_refute: the enrichment of an actor that left doesn't count for the next one.
    #[cfg(pdd_refute = "forgotten_actor_known")]
    #[test]
    fn refute_forgotten_actor_known() {
        let actor = address();
        let mut state = holding(actor);
        state.forget(&actor);
        let current = needed("hr", "a");
        runtime_assert(state.known(&actor, &current, at(50)).is_ok()); // must fail: forgotten_actor_known
    }

    /// Whether claims of `idp` that a login at position 10 validated are fresh, after they were withdrawn at `changed`.
    fn claims_after(changed: u64) -> (fresh: bool)
        ensures fresh == (changed <= 10),
    {
        let actor = address();
        let mut login = enriched();
        login.credentials = vec!["idp".to_string()];
        let mut state = State::new();
        state.accept(actor, &login);
        state.invalidate(actor, "idp", changed);
        proof {
            assert(login.credentials@[0]@ == "idp"@);
            assert(has_text(login.credentials@, "idp"@));
            assert(state.validated(actor, "idp"@) == Some(10u64));
            assert(state.recorded()[0] == (Change { input: Input::Actor(actor, "idp"@), at: changed }));
        }
        state.claims_are_fresh(&actor, "idp")
    }

    /// pdd_spot: a login's claims are fresh until they are withdrawn.
    #[test]
    fn spot_claims_follow_the_login() {
        runtime_assert(claims_after(10));
        runtime_assert(!claims_after(11));
    }

    /// pdd_refute: withdrawn claims are not fresh.
    #[cfg(pdd_refute = "withdrawn_claims_fresh")]
    #[test]
    fn refute_withdrawn_claims_fresh() {
        runtime_assert(claims_after(11)); // must fail: withdrawn_claims_fresh
    }

    /// Whether the actor's attribute `role`, which it holds until second 100, is expired at second 50 once judged, if its
    /// source is `stale`.
    fn role_expires(stale: bool) -> (expired: bool)
        ensures expired == stale,
    {
        let actor = crate::visareq_worker::expiry_spots::holding("role", at(100), None).actor;
        let judged = super::expired(&actor, |_source: &str| -> (answer: bool) ensures answer == stale { stale });
        proof {
            assert(attrs(actor).dom().contains("role"@));
            assert(attrs(actor).contains_key("role"@));
            assert(attrs(judged).dom().contains("role"@));
        }
        match judged.get_attribute("role") {
            Some(role) => role.is_expired_at(at(50)),
            None => { proof { assert(false); } false },
        }
    }

    /// pdd_spot: a stale attribute is kept but expired, and another one is left as it was.
    #[test]
    fn spot_stale_attribute_is_expired() {
        runtime_assert(role_expires(true));
        runtime_assert(!role_expires(false));
    }

    /// pdd_refute: a stale attribute doesn't stay good.
    #[cfg(pdd_refute = "stale_attribute_stays")]
    #[test]
    fn refute_stale_attribute_stays() {
        runtime_assert(!role_expires(true)); // must fail: stale_attribute_stays
    }

    } // verus!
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

    /// [attributes_of] lists each attribute once, and every one could be added again.
    #[test]
    fn test_attributes_of_contract() {
        use libeval::attribute::{ROLE_NODE, key};
        let mut actor = Actor::new();
        assert!(attributes_of(&actor).is_empty());
        for (key, value) in [
            (key::ZPR_ADDR, "fd5a::1"),
            (key::ROLE, ROLE_NODE),
            ("a", "1"),
        ] {
            actor
                .add_attribute(Attribute::builder(key).value(value))
                .unwrap();
        }
        actor.set_services(["web".to_string()].into());
        let held = attributes_of(&actor);
        assert_eq!(held.len(), 4);
        let mut again = Actor::new();
        for attr in &held {
            assert_eq!(actor.get_attribute(attr.get_key()), Some(attr));
            again.add_attribute(attr.clone()).unwrap();
        }
        assert_eq!(again, actor);
    }

    /// [expired_copy] changes the expiry and nothing else.
    #[test]
    fn test_expired_copy_contract() {
        for values in [vec![], vec!["v"], vec!["v", "w"]] {
            let attr = AttributeSource::new(HR)
                .builder("device.dept")
                .expires(SystemTime::now() + Duration::from_secs(600))
                .values(values);
            let copy = expired_copy(&attr);
            assert_eq!(copy.get_key(), attr.get_key());
            assert_eq!(copy.get_value(), attr.get_value());
            assert_eq!(copy.get_source(), attr.get_source());
            assert_eq!(copy.get_expires(), UNIX_EPOCH);
        }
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
