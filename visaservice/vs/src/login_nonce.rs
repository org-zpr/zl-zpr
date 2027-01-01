//! Visa-service-minted OIDC login nonces for a Zode's own login (zl-zipline#232).
//!
//! On the adapter connect path the docking node mints the OIDC `nonce`, and an
//! honest docking node therefore defeats a replayed `id_token`. On a Zode the
//! endpoint is its own docking node, so a node-minted nonce proves nothing: a
//! subverted Zode could replay a stolen `id_token` together with its nonce. The
//! visa service therefore mints the nonce itself (`VSHandle.getLoginNonce`) and
//! accepts a login (a `user` namespace gain through `reauthorize`) only when the
//! token's nonce is one it issued:
//!
//! - **bound** to the calling node's actor address AND its VS-API session
//!   epoch (`zpr.session`, the log position of the operation that started the
//!   session), so it can never serve another actor, nor the
//!   same node after it re-authenticates;
//! - **one-use**: a nonce that passes [LoginNonceStore::consume] is reserved
//!   ([Reservation]): it stays in the store, marked reserved, and a second
//!   presentation is refused while the first is under way. A nonce that
//!   fails the check is removed. A reserved nonce is spent (removed) once the
//!   login reaches a verdict (a failed token validation included) or is
//!   handed to the journal, and handed back (unmarked) only if the call is
//!   cancelled before either -- a node whose call timed out can then retry
//!   the same login. A caller that cancels learns no verdict, so the
//!   hand-back is no oracle, and the nonce stays bound to its actor and
//!   session;
//! - **short-lived**: usable until its expiry ([config::LOGIN_NONCE_TTL_SECS]);
//! - **bounded**: at most [config::LOGIN_NONCE_MAX_PER_ACTOR] unexpired
//!   outstanding nonces per actor session, reserved ones included; minting
//!   past that is refused (`quotaExceeded` on the wire, per the vs.capnp
//!   contract).
//!
//! The store is in memory only. After a visa service restart no nonce survives
//! and the node simply asks for a new one. Expired and stale-session entries are
//! swept opportunistically on every mint and consume, so no background task and
//! no disconnect hook is needed.
//!
//! What the store holds is [State], whose functions are proven with Verus; the
//! store itself only takes the lock, which the verifier can't read.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use vstd::prelude::*;

use crate::config;
use crate::link_state::session_epoch;
#[cfg(verus_only)]
use crate::verus_specs::*;
use crate::visareq_worker::later;
#[cfg(verus_only)]
use libeval::verus_specs::*;
#[cfg(verus_only)]
use vstd::{
    laws_eq::group_laws_eq,
    std_specs::{cmp::PartialEqSpec, hash::*},
};

/// Number of random bytes in a nonce (encoded as unpadded base64url on the wire).
const NONCE_LEN: usize = 32;

verus! {

broadcast use {group_hash_axioms, group_laws_eq, axiom_address_is_key, lemma_text_keys, lemma_no_entries};

/// Why a nonce could not be minted.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MintError {
    /// The actor session already holds the maximum number of unexpired nonces.
    QuotaExceeded,
    /// The OS random source failed; no nonce was issued.
    Random(String),
    /// The calling handle's session is no longer the node's current one: the
    /// `getLoginNonce` handler's check found another session stored, or the
    /// store holds nonces of the node under a later session.
    StaleSession,
}

/// One outstanding nonce: whom it was issued to and until when it is usable.
pub struct Entry {
    /// ZPR address of the node actor the nonce was issued to.
    actor: IpAddr,
    /// VS-API session epoch (`zpr.session`) of that actor at mint time.
    session: String,
    /// Last instant at which the nonce is still usable (whole seconds).
    expires: SystemTime,
    /// Whether a login holds the nonce ([Reservation]): presented again, it
    /// is refused and left as it is.
    reserved: bool,
}

/// An outstanding nonce, as the contracts see it.
#[allow(dead_code)]
pub ghost struct Issued {
    /// The actor and the session it was issued to.
    pub actor: IpAddr,
    pub session: Seq<char>,
    /// The last instant at which it is usable.
    pub expires: int,
    /// Whether a login holds it.
    pub held: bool,
}

impl DeepView for Entry {
    type V = Issued;

    closed spec fn deep_view(&self) -> Issued {
        Issued { actor: self.actor, session: self.session@, expires: instant(self.expires), held: self.reserved }
    }
}

/// The outstanding login nonces, by the nonce text: what [LoginNonceStore]
/// holds under its lock.
pub struct State {
    entries: HashMap<String, Entry>,
}

impl State {
    /// The outstanding nonces, by their text.
    pub closed spec fn nonces(self) -> Map<Seq<char>, Issued> {
        self.entries.deep_view()
    }

    /// The map is sound.
    pub closed spec fn inv(self) -> bool {
        hash_map_inv(&self.entries)
    }

    /// A state without nonces.
    fn new() -> (state: State)
        ensures
            state.inv(),
            // No nonce is outstanding.
            state.nonces() == Map::<Seq<char>, Issued>::empty(),
    {
        State { entries: HashMap::new() }
    }

    /// Issue a fresh nonce ([LoginNonceStore::mint]), usable for `ttl` from
    /// `now`, unless the actor session holds `max` already.
    fn mint(&mut self, actor: IpAddr, session: &str, now: SystemTime, ttl: Duration, max: usize) -> (result: Result<(String, SystemTime), MintError>)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            // The new nonce is for this actor and session, free, and expires at most `ttl` from now. The actor's nonces
            // of other sessions are gone; nobody else's change, unless expired.
            result matches Ok((nonce, expires)) ==> instant(expires) <= instant(now) + nanos(ttl)
                && final(self).nonces() == current_nonces(old(self).nonces(), actor, session@, instant(now)).insert(
                    nonce@, Issued { actor, session: session@, expires: instant(expires), held: false }),
            // An older session gets none, and takes none from the newer one.
            result matches Err(MintError::StaleSession) <==> newer_session(unexpired(old(self).nonces(), instant(now)), actor, session@),
            result matches Err(MintError::StaleSession) ==> final(self).nonces() == unexpired(old(self).nonces(), instant(now)),
            // Any other refusal issues none.
            result matches Err(why) ==> why is StaleSession
                || final(self).nonces() == current_nonces(old(self).nonces(), actor, session@, instant(now)),
    {
        self.sweep(now);
        if self.has_newer(&actor, session) {
            return Err(MintError::StaleSession);
        }
        // Entries this actor holds under an older session can never be used
        // again (`reserve` checks the session), so drop them rather than let
        // them count against the new session's quota.
        self.drop_other_sessions(&actor, session);
        if self.outstanding(&actor) >= max {
            return Err(MintError::QuotaExceeded);
        }
        let nonce = random_nonce()?;
        let expires = whole_seconds(later(now, ttl));
        self.put(nonce.clone(), Entry { actor, session: session.to_string(), expires, reserved: false });
        Ok((nonce, expires))
    }

    /// Mark `nonce` as held by a login ([LoginNonceStore::consume]), if it
    /// may be used by `actor` in `session` at `now`.
    fn reserve(&mut self, nonce: &str, actor: &IpAddr, session: &str, now: SystemTime) -> (reserved: bool)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            // A login gets the nonce exactly if it was issued to this actor and session, has not expired, and no login holds it.
            reserved == is_usable(old(self).nonces(), nonce@, *actor, session@, instant(now)),
            // It is then held. One that another login holds stays as it is. Any other refused one is gone.
            final(self).nonces() == unexpired(after_presenting(old(self).nonces(), nonce@, reserved), instant(now)),
    {
        let reserved = match self.take(nonce) {
            // Held by another login: refused, and left to it.
            Some(entry) if entry.reserved => {
                self.put(nonce.to_string(), entry);
                proof { assert(self.nonces() =~= old(self).nonces()); }
                false
            }
            Some(entry) => {
                let usable = entry.actor == *actor && entry.session.as_str() == session && now <= entry.expires;
                if usable {
                    self.put(nonce.to_string(), Entry { reserved: true, ..entry });
                    proof { assert(self.nonces() =~= with_held(old(self).nonces(), nonce@, true)); }
                }
                usable
            }
            None => {
                proof { assert(old(self).nonces().remove(nonce@) =~= old(self).nonces()); }
                false
            }
        };
        self.sweep(now);
        reserved
    }

    /// Remove a nonce for good ([Reservation::spend]).
    fn spend(&mut self, nonce: &str)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            // A spent nonce is gone, and nothing else changes.
            final(self).nonces() == old(self).nonces().remove(nonce@),
    {
        let _spent = self.take(nonce);
    }

    /// Clear a nonce's mark, if it is still stored: the login that held it
    /// was cancelled.
    fn hand_back(&mut self, nonce: &str)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            // A nonce handed back is no longer held, and keeps its actor, session and expiry. One that is gone stays gone.
            final(self).nonces() == if old(self).nonces().contains_key(nonce@) {
                with_held(old(self).nonces(), nonce@, false)
            } else {
                old(self).nonces()
            },
    {
        if let Some(entry) = self.take(nonce) {
            self.put(nonce.to_string(), Entry { reserved: false, ..entry });
            proof { assert(self.nonces() =~= with_held(old(self).nonces(), nonce@, false)); }
        } else {
            proof { assert(old(self).nonces().remove(nonce@) =~= old(self).nonces()); }
        }
    }

    /// Store an entry.
    fn put(&mut self, nonce: String, entry: Entry)
        requires old(self).inv(),
        ensures final(self).inv(), final(self).nonces() == old(self).nonces().insert(nonce@, entry.deep_view()),
    {
        self.entries.insert(nonce, entry);
    }

    /// Remove an entry, and return it.
    fn take(&mut self, nonce: &str) -> (entry: Option<Entry>)
        requires old(self).inv(),
        ensures
            final(self).inv(),
            final(self).nonces() == old(self).nonces().remove(nonce@),
            entry is Some == old(self).nonces().contains_key(nonce@),
            entry matches Some(entry) ==> entry.deep_view() == old(self).nonces()[nonce@],
    {
        let entry = self.entries.remove(nonce);
        proof { lemma_removed_by_text(old(self).entries, self.entries, nonce, entry); }
        entry
    }

    /// Drop every entry whose expiry has passed.
    fn sweep(&mut self, now: SystemTime)
        requires old(self).inv(),
        ensures final(self).inv(), final(self).nonces() == unexpired(old(self).nonces(), instant(now)),
    {
        let ghost keeps = |n: Issued| instant(now) <= n.expires;
        self.keep(|entry: &Entry| -> (kept: bool) ensures kept == keeps(entry.deep_view()) { now <= entry.expires }, Ghost(keeps));
    }

    /// Drop every entry the actor holds under another session.
    fn drop_other_sessions(&mut self, actor: &IpAddr, session: &str)
        requires old(self).inv(),
        ensures final(self).inv(), final(self).nonces() == of_session(old(self).nonces(), *actor, session@),
    {
        let ghost keeps = |n: Issued| n.actor != *actor || n.session == session@;
        self.keep(|entry: &Entry| -> (kept: bool) ensures kept == keeps(entry.deep_view()) {
            entry.actor != *actor || entry.session.as_str() == session
        }, Ghost(keeps));
    }

    /// Keep the entries that `wanted` names, and drop the others. The verifier
    /// has no contract for `HashMap::retain`, so the map is built again.
    fn keep(&mut self, wanted: impl Fn(&Entry) -> bool, keeps: Ghost<spec_fn(Issued) -> bool>)
        requires
            old(self).inv(),
            forall|entry: &Entry| #[trigger] wanted.requires((entry,)),
            forall|entry: &Entry, kept: bool| #[trigger] wanted.ensures((entry,), kept) ==> kept == keeps@(entry.deep_view()),
        ensures final(self).inv(), final(self).nonces() == kept_nonces(old(self).nonces(), keeps@),
    {
        let mut held: HashMap<String, Entry> = HashMap::new();
        std::mem::swap(&mut self.entries, &mut held);
        let ghost was = held;
        for pair in it: held.into_iter()
            invariant
                self.inv(), hash_map_inv(&was), was == old(self).entries,
                it.seq().to_set() == was@.kv_pairs(),
                forall|entry: &Entry| #[trigger] wanted.requires((entry,)),
                forall|entry: &Entry, kept: bool| #[trigger] wanted.ensures((entry,), kept) ==> kept == keeps@(entry.deep_view()),
                // Of the entries looked at so far, exactly the wanted ones are kept, as they were.
                forall|j: int| 0 <= j < it.index() && keeps@((#[trigger] it.seq()[j]).1.deep_view()) ==> self.nonces().contains_key(it.seq()[j].0@),
                forall|text: Seq<char>| #[trigger] self.nonces().contains_key(text) ==> was.deep_view().contains_key(text)
                    && self.nonces()[text] == was.deep_view()[text] && keeps@(was.deep_view()[text]),
        {
            let (nonce, entry) = pair;
            proof {
                assert(it.seq().to_set().contains(it.seq()[it.index() as int]));
                lemma_entry_of_text(was, nonce);
            }
            if wanted(&entry) {
                self.put(nonce, entry);
            }
        }
        proof {
            assert forall|text: Seq<char>| #[trigger] was.deep_view().contains_key(text) && keeps@(was.deep_view()[text])
                implies self.nonces().contains_key(text) by {
                lemma_text_of_nonce(was, text);
                let nonce = choose|nonce: String| #[trigger] was@.contains_key(nonce) && nonce@ == text;
                lemma_entry_of_text(was, nonce);
                assert(was@.kv_pairs().contains((nonce, was@[nonce])));
            }
            assert(self.nonces() =~= kept_nonces(was.deep_view(), keeps@));
        }
    }

    /// Whether the actor holds a nonce under a later session than `session`.
    fn has_newer(&self, actor: &IpAddr, session: &str) -> (newer: bool)
        requires self.inv(),
        ensures newer == newer_session(self.nonces(), *actor, session@),
    {
        let epoch = session_epoch(Some(session));
        for pair in it: self.entries.iter()
            invariant
                self.inv(), epoch == epoch_of(session@),
                forall|nonce: String| #[trigger] self.entries@.contains_key(nonce) ==> it.seq().contains((&nonce, &self.entries@[nonce])),
                forall|j: int| 0 <= j < it.seq().len() ==> self.entries@.contains_key(*(#[trigger] it.seq()[j]).0) && self.entries@[*it.seq()[j].0] == *it.seq()[j].1,
                // None of those looked at so far is the actor's under a later session.
                forall|j: int| 0 <= j < it.index() ==> !is_newer((#[trigger] it.seq()[j]).1.deep_view(), *actor, session@),
        {
            if pair.1.actor == *actor && session_epoch(Some(pair.1.session.as_str())) > epoch {
                proof {
                    lemma_entry_of_text(self.entries, *pair.0);
                    assert(is_newer(self.nonces()[pair.0@], *actor, session@));
                }
                return true;
            }
        }
        proof {
            assert forall|text: Seq<char>| #[trigger] self.nonces().contains_key(text) implies !is_newer(self.nonces()[text], *actor, session@) by {
                lemma_text_of_nonce(self.entries, text);
                let nonce = choose|nonce: String| #[trigger] self.entries@.contains_key(nonce) && nonce@ == text;
                lemma_entry_of_text(self.entries, nonce);
            }
        }
        false
    }

    /// How many nonces the actor holds.
    // TRUSTED: counts the actor's entries; no contract mentions the quota, which
    // cap_refuses_mint_and_frees_on_consume_or_expiry tests.
    #[verifier::external_body]
    fn outstanding(&self, actor: &IpAddr) -> usize {
        self.entries.values().filter(|e| e.actor == *actor).count()
    }
}

/// An entry is found by the text of its nonce.
proof fn lemma_entry_of_text(entries: HashMap<String, Entry>, nonce: String)
    requires hash_map_inv(&entries), entries@.contains_key(nonce),
    ensures entries.deep_view().contains_key(nonce@), entries.deep_view()[nonce@] == entries@[nonce].deep_view(),
{
    broadcast use lemma_hashmap_deepview_dom;
    reveal(hash_map_deep_view_impl);
    reveal(vstd::laws_eq::obeys_deep_eq);
    assert(entries@.dom().map(|k: String| k.deep_view()).contains(nonce.deep_view()));
    let found = choose|k: String| entries@.contains_key(k) && #[trigger] k.deep_view() == nonce.deep_view();
    assert(found.eq_spec(&nonce));
}

/// Each text is that of an entry's nonce.
proof fn lemma_text_of_nonce(entries: HashMap<String, Entry>, text: Seq<char>)
    requires entries.deep_view().contains_key(text),
    ensures exists|nonce: String| #[trigger] entries@.contains_key(nonce) && nonce@ == text,
{
    broadcast use lemma_hashmap_deepview_dom;
    assert(entries@.dom().map(|k: String| k.deep_view()).contains(text));
}

/// Removing by a borrowed text removes the entry whose nonce reads the same.
proof fn lemma_removed_by_text(before: HashMap<String, Entry>, after: HashMap<String, Entry>, nonce: &str, entry: Option<Entry>)
    requires hash_map_inv(&before), hash_map_inv(&after), hash_map_remove_ensures(&before, &after, nonce, entry),
    ensures
        after.deep_view() == before.deep_view().remove(nonce@),
        entry is Some == before.deep_view().contains_key(nonce@),
        entry matches Some(entry) ==> entry.deep_view() == before.deep_view()[nonce@],
{
    if before.deep_view().contains_key(nonce@) {
        lemma_text_of_nonce(before, nonce@);
    }
    if let Some(removed) = entry {
        let key = choose|key: String| #[trigger] before@.contains_key(key) && key@ == nonce@ && before@[key] == removed
            && after@ == before@.remove(key);
        lemma_entry_of_text(before, key);
    }
    assert forall|text: Seq<char>| #[trigger] after.deep_view().contains_key(text)
        == before.deep_view().remove(nonce@).contains_key(text)
        && (after.deep_view().contains_key(text) ==> after.deep_view()[text] == before.deep_view()[text]) by {
        if after.deep_view().contains_key(text) {
            lemma_text_of_nonce(after, text);
            let held = choose|held: String| #[trigger] after@.contains_key(held) && held@ == text;
            lemma_entry_of_text(after, held);
            lemma_entry_of_text(before, held);
        }
        if before.deep_view().contains_key(text) && text != nonce@ {
            lemma_text_of_nonce(before, text);
            let held = choose|held: String| #[trigger] before@.contains_key(held) && held@ == text;
            assert(after@.contains_key(held));
            lemma_entry_of_text(after, held);
        }
    }
    assert(after.deep_view() =~= before.deep_view().remove(nonce@));
}

/// A new nonce: [NONCE_LEN] random bytes as base64url.
///
/// ## Errors
/// The OS random source failed.
// TRUSTED: OpenSSL's random bytes. No contract says that nobody can guess the text, or that no two are the same.
#[verifier::external_body]
fn random_nonce() -> (nonce: Result<String, MintError>)
    ensures nonce matches Err(why) ==> why is Random,
{
    let mut bytes = [0u8; NONCE_LEN];
    openssl::rand::rand_bytes(&mut bytes).map_err(|e| MintError::Random(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Truncate `t` to whole seconds since the unix epoch. A time before it, which
/// no working clock shows, stays as it is.
// TRUSTED: the standard library's arithmetic; whole_seconds_is_never_later checks it.
#[verifier::external_body]
fn whole_seconds(t: SystemTime) -> (whole: SystemTime)
    ensures instant(whole) <= instant(t),
{
    match t.duration_since(UNIX_EPOCH) {
        Ok(since) => UNIX_EPOCH + Duration::from_secs(since.as_secs()),
        Err(_) => t,
    }
}

} // verus!

/// The set of outstanding login nonces ([State]), and their lifetime and limit.
pub(crate) struct LoginNonceStore {
    state: Mutex<State>,
    ttl: Duration,
    max_per_actor: usize,
}

impl Default for LoginNonceStore {
    /// A store with the production lifetime and per-actor limit.
    fn default() -> Self {
        Self::new(
            Duration::from_secs(config::LOGIN_NONCE_TTL_SECS),
            config::LOGIN_NONCE_MAX_PER_ACTOR,
        )
    }
}

impl LoginNonceStore {
    /// A store with an explicit lifetime and per-actor limit (tests use small values).
    pub(crate) fn new(ttl: Duration, max_per_actor: usize) -> Self {
        Self {
            state: Mutex::new(State::new()),
            ttl,
            max_per_actor,
        }
    }

    /// Issue a fresh nonce to `actor` in VS-API session `session`.
    ///
    /// Returns the nonce text and its expiry. The expiry is truncated to whole
    /// seconds so the `LoginNonce.expiresAt` the caller sends (unix seconds)
    /// names exactly the instant the store enforces. Fails with
    /// [MintError::QuotaExceeded] when this actor session already holds
    /// `max_per_actor` unexpired nonces, and with [MintError::StaleSession] when
    /// `actor` holds nonces under a later session (session epochs are log
    /// positions, so they only go up): the caller's handle was superseded by a
    /// reconnect, and its mint sweeps nothing of the new session's.
    pub(crate) fn mint(
        &self,
        actor: IpAddr,
        session: &str,
        now: SystemTime,
    ) -> Result<(String, SystemTime), MintError> {
        self.lock()
            .mint(actor, session, now, self.ttl, self.max_per_actor)
    }

    /// Reserve `nonce` for a login by `actor` in VS-API session `session`.
    ///
    /// Returns its [Reservation] only when the nonce was issued to exactly
    /// this actor and session, is not yet expired (`now <= expires`), and no
    /// other login holds it. A reserved nonce is refused and left reserved;
    /// any other refused nonce is removed, so it can never be presented
    /// again -- not after a refused presentation, and not by a different
    /// actor that learned it.
    pub(crate) fn consume(
        &self,
        nonce: &str,
        actor: IpAddr,
        session: &str,
        now: SystemTime,
    ) -> Option<Reservation<'_>> {
        self.lock()
            .reserve(nonce, &actor, session, now)
            .then(|| Reservation {
                store: self,
                nonce: nonce.to_string(),
            })
    }

    /// Lock the state. A poisoned lock only means another thread panicked while
    /// holding it. That can lose nonces, whose nodes then ask for new ones, but
    /// never brings a used one back, so recover it rather than propagate.
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// A nonce a login that passed its check holds ([LoginNonceStore::consume]).
/// [Reservation::spend] removes it from the store for good; dropped unspent
/// -- the login's call was cancelled before a verdict or the handover to the
/// journal -- its mark is cleared, and it is usable again with its original
/// actor, session and expiry. A sweep may drop the entry meanwhile: spending
/// or dropping the reservation then finds nothing.
pub(crate) struct Reservation<'a> {
    store: &'a LoginNonceStore,
    nonce: String,
}

impl Reservation<'_> {
    /// Spend the nonce: the login reached a verdict, or was handed to the
    /// journal. Its drop then finds nothing to hand back.
    pub(crate) fn spend(self) {
        self.store.lock().spend(&self.nonce);
    }
}

impl Drop for Reservation<'_> {
    /// Hand an unspent nonce back: clear its mark, if it is still stored.
    fn drop(&mut self) {
        self.store.lock().hand_back(&self.nonce);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    const A: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd5a, 0x5052, 0, 0, 0, 0, 0, 0x10));
    const B: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfd5a, 0x5052, 0, 0, 0, 0, 0, 0x11));

    /// A fixed, whole-second clock so expiry boundaries are exact.
    fn t0() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn store() -> LoginNonceStore {
        LoginNonceStore::new(Duration::from_secs(300), 4)
    }

    /// Consume `nonce` and spend it at once, as a login that reaches its
    /// verdict does: whether it passed the check.
    fn spend(
        s: &LoginNonceStore,
        nonce: &str,
        actor: IpAddr,
        session: &str,
        now: SystemTime,
    ) -> bool {
        s.consume(nonce, actor, session, now)
            .map(Reservation::spend)
            .is_some()
    }

    /// A mint for a session older than one the actor already holds nonces
    /// under -- from a handle a reconnect superseded after its session check --
    /// is refused and sweeps nothing: the new session's nonces stay usable.
    #[test]
    fn a_mint_for_an_older_session_is_refused_and_keeps_the_newer_nonces() {
        let s = store();
        let (newer, _) = s.mint(A, "8", t0()).unwrap();
        assert_eq!(s.mint(A, "7", t0()), Err(MintError::StaleSession));
        assert!(
            spend(&s, &newer, A, "8", t0()),
            "the new session's nonce survives"
        );
    }

    #[test]
    fn a_reservation_dropped_unspent_hands_the_nonce_back() {
        let s = store();
        let (n, _) = s.mint(A, "s1", t0()).unwrap();
        let reserved = s.consume(&n, A, "s1", t0()).expect("a fresh nonce passes");
        assert!(
            s.consume(&n, A, "s1", t0()).is_none(),
            "a reserved nonce cannot be presented again"
        );
        drop(reserved); // the login's call was cancelled
        assert!(!spend(&s, &n, B, "s1", t0()), "still bound to its actor");
        let (n, _) = s.mint(A, "s1", t0()).unwrap();
        drop(s.consume(&n, A, "s1", t0()));
        assert!(!spend(&s, &n, A, "s2", t0()), "and to its session");
        let (n, exp) = s.mint(A, "s1", t0()).unwrap();
        drop(s.consume(&n, A, "s1", t0()));
        assert!(
            !spend(&s, &n, A, "s1", exp + Duration::from_secs(1)),
            "and keeps its expiry"
        );
        let (n, _) = s.mint(A, "s1", t0()).unwrap();
        drop(s.consume(&n, A, "s1", t0()));
        assert!(spend(&s, &n, A, "s1", t0()), "the retry gets it");
    }

    /// A reserved nonce stays in the store until spent, so it counts
    /// against the mint quota.
    #[test]
    fn a_reserved_nonce_counts_against_the_quota() {
        let s = store();
        let mut minted = Vec::new();
        for _ in 0..4 {
            minted.push(s.mint(A, "s1", t0()).unwrap().0);
        }
        let _reserved = s.consume(&minted[0], A, "s1", t0()).unwrap();
        assert_eq!(s.mint(A, "s1", t0()), Err(MintError::QuotaExceeded));
    }

    /// A reserved nonce presented again is refused and left reserved; once
    /// the first reservation is dropped the nonce is usable again.
    #[test]
    fn a_reserved_nonce_presented_again_is_refused_and_kept() {
        let s = store();
        let (n, _) = s.mint(A, "s1", t0()).unwrap();
        let first = s.consume(&n, A, "s1", t0()).unwrap();
        assert!(
            s.consume(&n, A, "s1", t0()).is_none(),
            "refused while reserved"
        );
        assert!(s.consume(&n, A, "s1", t0()).is_none(), "and still reserved");
        assert!(
            s.lock().entries.contains_key(&n),
            "a reserved nonce stays in the store"
        );
        drop(first);
        assert!(spend(&s, &n, A, "s1", t0()), "usable once handed back");
    }

    /// A spent nonce is gone from the store.
    #[test]
    fn a_spent_nonce_is_gone() {
        let s = store();
        let (n, _) = s.mint(A, "s1", t0()).unwrap();
        assert!(spend(&s, &n, A, "s1", t0()));
        assert!(s.lock().entries.is_empty());
    }

    #[test]
    fn a_spent_reservation_is_not_handed_back() {
        let s = store();
        let (n, _) = s.mint(A, "s1", t0()).unwrap();
        s.consume(&n, A, "s1", t0()).unwrap().spend();
        assert!(
            !spend(&s, &n, A, "s1", t0()),
            "spent at a verdict or handover"
        );
    }

    #[test]
    fn minted_nonce_is_consumed_once() {
        let s = store();
        let (n, _) = s.mint(A, "s1", t0()).unwrap();
        assert!(spend(&s, &n, A, "s1", t0()), "fresh nonce must be accepted");
        assert!(!spend(&s, &n, A, "s1", t0()), "a nonce is one-use");
    }

    #[test]
    fn nonces_are_unique_and_unpadded_base64url() {
        let s = LoginNonceStore::new(Duration::from_secs(300), 100);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..50 {
            let (n, _) = s.mint(A, "s1", t0()).unwrap();
            assert_eq!(URL_SAFE_NO_PAD.decode(&n).unwrap().len(), NONCE_LEN);
            assert!(seen.insert(n), "nonces must not repeat");
        }
    }

    #[test]
    fn wrong_actor_rejected_and_spends_the_nonce() {
        let s = store();
        let (n, _) = s.mint(A, "s1", t0()).unwrap();
        assert!(
            !spend(&s, &n, B, "s1", t0()),
            "nonce issued to A must not serve B"
        );
        assert!(
            !spend(&s, &n, A, "s1", t0()),
            "a presented nonce is spent even on failure"
        );
    }

    #[test]
    fn wrong_session_rejected() {
        let s = store();
        let (n, _) = s.mint(A, "s1", t0()).unwrap();
        assert!(
            !spend(&s, &n, A, "s2", t0()),
            "nonce is bound to the VS-API session"
        );
    }

    #[test]
    fn not_issued_rejected() {
        let s = store();
        assert!(!spend(&s, "node-minted-nonce", A, "s1", t0()));
    }

    #[test]
    fn expiry_boundary_is_inclusive() {
        let s = store();
        let (n1, exp) = s.mint(A, "s1", t0()).unwrap();
        assert_eq!(exp, t0() + Duration::from_secs(300));
        assert!(spend(&s, &n1, A, "s1", exp), "usable at exactly expiresAt");
        let (n2, exp2) = s.mint(A, "s1", t0()).unwrap();
        assert!(
            !spend(&s, &n2, A, "s1", exp2 + Duration::from_secs(1)),
            "unusable after expiresAt"
        );
    }

    /// Checks the contract of [whole_seconds], before the epoch too.
    #[test]
    fn whole_seconds_is_never_later() {
        let half = Duration::from_millis(500);
        assert_eq!(whole_seconds(t0()), t0());
        assert_eq!(whole_seconds(t0() + half), t0());
        assert_eq!(whole_seconds(UNIX_EPOCH - half), UNIX_EPOCH - half);
    }

    #[test]
    fn expiry_is_whole_seconds() {
        let s = store();
        let (_, exp) = s.mint(A, "s1", t0() + Duration::from_millis(700)).unwrap();
        assert_eq!(exp, t0() + Duration::from_secs(300));
    }

    #[test]
    fn cap_refuses_mint_and_frees_on_consume_or_expiry() {
        let s = store();
        let mut minted = Vec::new();
        for _ in 0..4 {
            minted.push(s.mint(A, "s1", t0()).unwrap().0);
        }
        assert_eq!(s.mint(A, "s1", t0()), Err(MintError::QuotaExceeded));
        // Another actor has its own quota.
        assert!(s.mint(B, "s1", t0()).is_ok());
        // Consuming one frees a slot.
        assert!(spend(&s, &minted[0], A, "s1", t0()));
        assert!(s.mint(A, "s1", t0()).is_ok());
        // After expiry every slot is free again.
        let later = t0() + Duration::from_secs(301);
        for _ in 0..4 {
            assert!(s.mint(A, "s1", later).is_ok());
        }
    }

    #[test]
    fn new_session_does_not_inherit_old_quota() {
        let s = store();
        for _ in 0..4 {
            s.mint(A, "s1", t0()).unwrap();
        }
        assert!(
            s.mint(A, "s2", t0()).is_ok(),
            "a re-authenticated node starts fresh"
        );
    }

    #[test]
    fn sweeps_expired_entries() {
        let s = store();
        s.mint(A, "s1", t0()).unwrap();
        s.mint(B, "s1", t0()).unwrap();
        let later = t0() + Duration::from_secs(301);
        assert!(!spend(&s, "nothing", A, "s1", later));
        assert!(
            s.lock().entries.is_empty(),
            "expired entries are swept on consume"
        );
    }
}

/// Examples of what login nonces are good for (see `libeval/AGENTS.md`).
#[cfg(test)]
mod nonce_spots {
    use super::*;
    use std::net::Ipv6Addr;
    use vstd::pervasive::runtime_assert;

    verus! {

    // TRUSTED: test fixture; this many seconds.
    #[verifier::external_body]
    fn seconds(secs: u32) -> (span: Duration)
        ensures nanos(span) == secs * 1_000_000_000,
    {
        Duration::from_secs(secs.into())
    }

    /// A state with one nonce, for [first] in session "7", and the nonce's text and expiry.
    fn one_nonce() -> (issued: (State, String, SystemTime))
        ensures
            issued.0.inv(),
            forall|actor: IpAddr| #[trigger] is_usable(issued.0.nonces(), issued.1@, actor, "7"@, instant(issued.2)) == is_first(actor),
            issued.0.nonces().contains_key(issued.1@),
            issued.0.nonces()[issued.1@].expires == instant(issued.2),
            issued.0.nonces()[issued.1@].session == "7"@,
            is_first(issued.0.nonces()[issued.1@].actor),
            !issued.0.nonces()[issued.1@].held,
    {
        let mut state = State::new();
        match state.mint(first(), "7", SystemTime::now(), seconds(300), 4) {
            Ok((nonce, expires)) => (state, nonce, expires),
            Err(_) => no_nonce(),
        }
    }

    // TRUSTED: test fixture; ends the test, as a fresh state always has room for a nonce.
    #[verifier::external_body]
    fn no_nonce() -> (never: (State, String, SystemTime))
        ensures false,
    {
        panic!("a fresh state mints")
    }

    /// The address that [first] returns.
    uninterp spec fn first_address() -> IpAddr;

    /// The actor is the one that [first] returns.
    spec fn is_first(actor: IpAddr) -> bool {
        actor == first_address()
    }

    // TRUSTED: test fixture; always the same address.
    #[verifier::external_body]
    fn first() -> (actor: IpAddr)
        ensures is_first(actor),
    {
        IpAddr::V6(Ipv6Addr::new(0xfd5a, 0x5052, 0, 0, 0, 0, 0, 0x10))
    }

    // TRUSTED: test fixture; another address than [first]'s.
    #[verifier::external_body]
    fn other() -> (actor: IpAddr)
        ensures !is_first(actor),
    {
        IpAddr::V6(Ipv6Addr::new(0xfd5a, 0x5052, 0, 0, 0, 0, 0, 0x11))
    }

    /// pdd_spot: a nonce works once: not while a login holds it, and not once it is spent.
    #[test]
    fn spot_works_once() {
        let (mut state, nonce, at) = one_nonce();
        runtime_assert(state.reserve(nonce.as_str(), &first(), "7", at));
        runtime_assert(!state.reserve(nonce.as_str(), &first(), "7", at));
        state.spend(nonce.as_str());
        runtime_assert(!state.reserve(nonce.as_str(), &first(), "7", at));
        state.hand_back(nonce.as_str());
        runtime_assert(!state.reserve(nonce.as_str(), &first(), "7", at));
    }

    /// pdd_spot: a nonce presented by another actor or in another session is refused, and gone for its owner too.
    #[test]
    fn spot_bound_to_actor_and_session() {
        proof { reveal_strlit("7"); reveal_strlit("8"); }
        let (mut state, nonce, at) = one_nonce();
        runtime_assert(!state.reserve(nonce.as_str(), &other(), "7", at));
        runtime_assert(!state.reserve(nonce.as_str(), &first(), "7", at));
        let (mut state, nonce, at) = one_nonce();
        runtime_assert(!state.reserve(nonce.as_str(), &first(), "8", at));
        runtime_assert(!state.reserve(nonce.as_str(), &first(), "7", at));
    }

    /// pdd_spot: a nonce handed back works again, and one whose time has passed doesn't.
    #[test]
    fn spot_handed_back_until_expiry() {
        let (mut state, nonce, at) = one_nonce();
        runtime_assert(state.reserve(nonce.as_str(), &first(), "7", at));
        state.hand_back(nonce.as_str());
        runtime_assert(state.reserve(nonce.as_str(), &first(), "7", at));
        state.hand_back(nonce.as_str());
        runtime_assert(!state.reserve(nonce.as_str(), &first(), "7", later(at, seconds(1))));
    }

    /// pdd_spot: another actor's guess at a nonce that a login holds takes nothing from that login.
    #[test]
    fn spot_held_nonce_stays() {
        let (mut state, nonce, at) = one_nonce();
        runtime_assert(state.reserve(nonce.as_str(), &first(), "7", at));
        runtime_assert(!state.reserve(nonce.as_str(), &other(), "7", at));
        state.hand_back(nonce.as_str());
        runtime_assert(state.reserve(nonce.as_str(), &first(), "7", at));
    }

    /// pdd_refute: a held nonce doesn't work a second time.
    #[cfg(pdd_refute = "nonce_works_twice")]
    #[test]
    fn refute_nonce_works_twice() {
        let (mut state, nonce, at) = one_nonce();
        let _held = state.reserve(nonce.as_str(), &first(), "7", at);
        runtime_assert(state.reserve(nonce.as_str(), &first(), "7", at)); // must fail: nonce_works_twice
    }

    /// pdd_refute: a spent nonce can't be handed back.
    #[cfg(pdd_refute = "spent_nonce_returns")]
    #[test]
    fn refute_spent_nonce_returns() {
        let (mut state, nonce, at) = one_nonce();
        state.spend(nonce.as_str());
        state.hand_back(nonce.as_str());
        runtime_assert(state.reserve(nonce.as_str(), &first(), "7", at)); // must fail: spent_nonce_returns
    }

    /// pdd_refute: a nonce doesn't work for another actor.
    #[cfg(pdd_refute = "nonce_for_another")]
    #[test]
    fn refute_nonce_for_another() {
        let (mut state, nonce, at) = one_nonce();
        runtime_assert(state.reserve(nonce.as_str(), &other(), "7", at)); // must fail: nonce_for_another
    }

    /// pdd_refute: a nonce doesn't work after its expiry.
    #[cfg(pdd_refute = "late_nonce_works")]
    #[test]
    fn refute_late_nonce_works() {
        let (mut state, nonce, at) = one_nonce();
        runtime_assert(state.reserve(nonce.as_str(), &first(), "7", later(at, seconds(1)))); // must fail: late_nonce_works
    }

    /// pdd_spot: what each part of the contract of `mint` says, spelled out: the new nonce is free and for its actor and
    /// session, nobody else's is touched, and an older session gets none.
    proof fn spot_mint_says(before: Map<Seq<char>, Issued>, new: Seq<char>, others: Seq<char>, actor: IpAddr, now: int, until: int)
        requires
            before.contains_key(others), others != new, before[others].actor != actor, now <= before[others].expires,
            now <= until,
    {
        let after = current_nonces(before, actor, "7"@, now).insert(new, Issued { actor, session: "7"@, expires: until, held: false });
        assert(is_usable(after, new, actor, "7"@, now));
        assert(after.contains_key(others) && after[others] == before[others]);
        let old = before.insert(new, Issued { actor, session: "8"@, expires: until, held: false });
        assert(epoch_of("8"@) > epoch_of("7"@) ==> newer_session(unexpired(old, now), actor, "7"@)) by {
            assert(unexpired(old, now).contains_key(new));
        }
        reveal_strlit("7");
        reveal_strlit("8");
        assert("7"@[0] != "8"@[0]);
        assert(!current_nonces(old, actor, "7"@, now).contains_key(new));
        assert(!unexpired(old, until + 1).contains_key(new));
    }

    } // verus!
}
