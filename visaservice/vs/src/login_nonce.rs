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

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::config;

/// Number of random bytes in a nonce (encoded as unpadded base64url on the wire).
const NONCE_LEN: usize = 32;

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
struct Entry {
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

/// The set of outstanding login nonces, keyed by the nonce text.
pub(crate) struct LoginNonceStore {
    entries: Mutex<HashMap<String, Entry>>,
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
            entries: Mutex::new(HashMap::new()),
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
        let mut entries = self.lock();
        Self::sweep(&mut entries, now);
        let epoch = crate::link_state::session_epoch(Some(session));
        if entries
            .values()
            .any(|e| e.actor == actor && crate::link_state::session_epoch(Some(&e.session)) > epoch)
        {
            return Err(MintError::StaleSession);
        }
        // Entries this actor holds under an older session can never be used
        // again (consume checks the session), so drop them rather than let
        // them count against the new session's quota.
        entries.retain(|_, e| e.actor != actor || e.session == session);

        let outstanding = entries.values().filter(|e| e.actor == actor).count();
        if outstanding >= self.max_per_actor {
            return Err(MintError::QuotaExceeded);
        }

        let mut bytes = [0u8; NONCE_LEN];
        openssl::rand::rand_bytes(&mut bytes).map_err(|e| MintError::Random(e.to_string()))?;
        let nonce = URL_SAFE_NO_PAD.encode(bytes);
        let expires = whole_seconds(now + self.ttl);
        entries.insert(
            nonce.clone(),
            Entry {
                actor,
                session: session.to_string(),
                expires,
                reserved: false,
            },
        );
        Ok((nonce, expires))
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
        let mut entries = self.lock();
        let reserved = match entries.get_mut(nonce) {
            Some(entry) if entry.reserved => false,
            Some(entry)
                if entry.actor == actor && entry.session == session && now <= entry.expires =>
            {
                entry.reserved = true;
                true
            }
            Some(_) => {
                entries.remove(nonce);
                false
            }
            None => false,
        };
        Self::sweep(&mut entries, now);
        reserved.then(|| Reservation {
            store: self,
            nonce: nonce.to_string(),
        })
    }

    /// Drop every entry whose expiry has passed.
    fn sweep(entries: &mut HashMap<String, Entry>, now: SystemTime) {
        entries.retain(|_, e| now <= e.expires);
    }

    /// Lock the map. A poisoned lock only means another thread panicked while
    /// holding it; the map itself is always left consistent (every mutation is
    /// a single insert/remove/retain), so recover it rather than propagate.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.entries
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
        self.store.lock().remove(&self.nonce);
    }
}

impl Drop for Reservation<'_> {
    /// Hand an unspent nonce back: clear its mark, if it is still stored.
    fn drop(&mut self) {
        if let Some(entry) = self.store.lock().get_mut(&self.nonce) {
            entry.reserved = false;
        }
    }
}

/// Truncate `t` to whole seconds since the unix epoch.
fn whole_seconds(t: SystemTime) -> SystemTime {
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    UNIX_EPOCH + Duration::from_secs(secs)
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
            s.lock().contains_key(&n),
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
        assert!(s.lock().is_empty());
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
        assert!(s.lock().is_empty(), "expired entries are swept on consume");
    }
}
