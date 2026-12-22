//! ZBOLT probe authentication (docs/ZBOLT.md, "Wire format" and
//! "Receiving"): pair keys, key ids, tags and nonces, the answering
//! windows with their replay caches (rule L3 in docs/ZBOLT.md, "LAN candidates"), and
//! the probe runs whose replies this Zode verifies (the mechanics of L4).
//!
//! A Probe proves its sender holds the pair key the visa service gave both
//! Zodes of a pair; a ProbeReply proves the same of the answerer. With `K`
//! the 32-byte pair key:
//!
//! | Value | Computation |
//! |---|---|
//! | key id | `blake3::derive_key(KEY_ID_CONTEXT, K)[..8]` |
//! | probe tag key `Kp` | `blake3::derive_key(PROBE_TAG_CONTEXT, K)` |
//! | reply tag key `Kr` | `blake3::derive_key(REPLY_TAG_CONTEXT, K)` |
//! | Probe tag | `blake3::keyed_hash(Kp, nonce)[..16]` |
//! | ProbeReply tag | `blake3::keyed_hash(Kr, nonce)[..16]` |
//!
//! Three distinct derive-key contexts give three independent keys, so a
//! probe's tag is never a valid reply tag for the same nonce: a reflected
//! probe cannot pass as a reply. Tags are compared in constant time; the
//! key id is public and compared with `==`.
//!
//! This module knows keys, not sockets. The state here is shared by every
//! fastpath worker and uses `std::time::Instant`: the fastpath runs on
//! plain OS threads, not in a tokio runtime.

use super::wire::{self, KEY_ID_LEN, NONCE_LEN, ProbeFields, TAG_LEN};
use crate::zode_link_record::LINK_UP_WINDOW;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::watch;

/// The derive-key context of a pair key's key id.
const KEY_ID_CONTEXT: &str = "org-zpr zpr-core 2026-12-08 zbolt probe key id";

/// The derive-key context of the key that tags Probes.
const PROBE_TAG_CONTEXT: &str = "org-zpr zpr-core 2026-12-08 zbolt probe tag";

/// The derive-key context of the key that tags ProbeReplies.
const REPLY_TAG_CONTEXT: &str = "org-zpr zpr-core 2026-12-08 zbolt probe reply tag";

/// How many distinct nonces one answering window answers. A peer sends
/// `PROBES_PER_RUN` (3) per run; 64 leaves room for retries. It bounds the
/// replay cache against a key holder minting nonces.
pub const ANSWERED_NONCES_MAX: usize = 64;

/// A pair key, held only as its three derived values; the raw key is not
/// kept. `Debug` prints the key id only. There is no `Display`, no
/// `Serialize` and no `PartialEq`: compare keys by [PairKey::key_id].
#[derive(Clone)]
pub struct PairKey {
    /// Names the key on the wire.
    key_id: [u8; KEY_ID_LEN],
    /// Tags Probes (`Kp`).
    probe_key: [u8; 32],
    /// Tags ProbeReplies (`Kr`).
    reply_key: [u8; 32],
}

impl PairKey {
    /// Derive a pair key's key id and tag keys from the 32-byte key the
    /// visa service gave the pair.
    pub fn from_bytes(key: &[u8; 32]) -> PairKey {
        let derived_id = blake3::derive_key(KEY_ID_CONTEXT, key);
        let mut key_id = [0u8; KEY_ID_LEN];
        key_id.copy_from_slice(&derived_id[..KEY_ID_LEN]);
        PairKey {
            key_id,
            probe_key: blake3::derive_key(PROBE_TAG_CONTEXT, key),
            reply_key: blake3::derive_key(REPLY_TAG_CONTEXT, key),
        }
    }

    /// The key id: public, the same for both Zodes of the pair, different
    /// for a different key.
    pub fn key_id(&self) -> [u8; KEY_ID_LEN] {
        self.key_id
    }
}

impl fmt::Debug for PairKey {
    /// Prints the key id only, as `PairKey { key_id: <16 hex digits> }`:
    /// the tag keys never appear in a log (H2).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex: String = self.key_id.iter().map(|b| format!("{b:02x}")).collect();
        f.debug_struct("PairKey")
            .field("key_id", &format_args!("{hex}"))
            .finish()
    }
}

/// The tag of `nonce` under the 32-byte tag key `tag_key`: keyed BLAKE3,
/// truncated to [TAG_LEN] bytes.
fn tag(tag_key: &[u8; 32], nonce: &[u8; NONCE_LEN]) -> [u8; TAG_LEN] {
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&blake3::keyed_hash(tag_key, nonce).as_bytes()[..TAG_LEN]);
    tag
}

/// The ProbeReply that answers `probe` under `key`: the same key id and
/// nonce, tagged with the reply key.
fn reply(key: &PairKey, probe: &ProbeFields) -> ProbeFields {
    ProbeFields {
        key_id: key.key_id,
        nonce: probe.nonce,
        tag: tag(&key.reply_key, &probe.nonce),
    }
}

/// Whether `fields` is a Probe under `key`: its key id names the key and
/// its tag is the probe tag of its nonce (compared in constant time).
fn verify_probe(key: &PairKey, fields: &ProbeFields) -> bool {
    fields.key_id == key.key_id
        && crate::zode_check::is_equal(&fields.tag, &tag(&key.probe_key, &fields.nonce))
}

/// Why a received Probe or ProbeReply gets nothing. Each maps to one
/// counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeRejected {
    /// No key it could be under, or its tag does not verify (counted as
    /// `Dropped (Bad Tag)`).
    NotAuthentic,
    /// Its nonce was already answered, or is not one this Zode awaits
    /// (`Dropped (Replay)`).
    Replay,
    /// The window's replay cache is full (`Dropped (Budget)`).
    CacheFull,
}

/// An authenticated, first-time Probe: the reply's fields and the CN of
/// the peer whose window answered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answered {
    /// The fields of the ProbeReply to send back.
    pub reply: ProbeFields,
    /// The peer whose answering window holds the key.
    pub peer_cn: String,
}

/// One peer's answering window: open until `until`, under `key`. A window
/// that has expired or been closed answers nothing but keeps its replay
/// cache, so reopening it under the same key never answers a nonce twice
/// (H3). Only a different key for the peer, or [Answering::retire],
/// discards the window and its cache.
#[derive(Debug)]
struct Window {
    /// The peer the window is for.
    peer_cn: String,
    /// The pair key probes must be under.
    key: PairKey,
    /// When the window closes (exclusive); `None` once closed.
    until: Option<Instant>,
    /// The nonces already answered in this window, at most
    /// [ANSWERED_NONCES_MAX].
    answered: Vec<[u8; NONCE_LEN]>,
}

/// The answering windows (rule L3): this Zode answers a Probe only under
/// the key of a peer whose window is open, and only once per nonce. At most
/// one window per peer.
///
/// The windows are keyed by key id, so answering a probe is one lookup
/// however many windows there are; opening, closing and retiring, which are
/// rare, find a peer's window by its CN.
///
/// **Lifetime invariant** (planner ruling, 2026-12-08): a pair key's window and its
/// replay cache live exactly as long as that key is current for its peer.
/// They survive expiry, [Self::close] and a reopen under the same key, so
/// no nonce is answered twice under one key (H3). Only two things discard
/// them, and both retire the key: [Self::open_at] under a different key for
/// the peer, and [Self::retire]. Discarding is safe because a retired key
/// never returns: pair keys are 32 bytes from the visa service's CSPRNG,
/// rotated at every session start of either end, dropped when the pair
/// leaves the topology, and minted fresh after a visa-service restart. If a
/// visa service ever re-sent a retired key, a replayed probe under it would
/// be answered once more; that reply is still metered by the probe budget
/// (H1), and still goes only to the probe's source, at the probe's size.
/// The map therefore holds one window (about 1 KiB at most) per peer whose
/// key is current, that is per peer in the topology.
#[derive(Debug, Default)]
pub struct Answering {
    /// The windows, open or shut, by key id.
    windows: Mutex<HashMap<[u8; KEY_ID_LEN], Window>>,
}

impl Answering {
    /// Open (or reopen) the window for `peer_cn` until now +
    /// `LINK_UP_WINDOW`. See [Self::open_at].
    pub fn open(&self, peer_cn: &str, key: PairKey) {
        self.open_at(peer_cn, key, Instant::now());
    }

    /// Open (or reopen) the window for `peer_cn` until `now +
    /// LINK_UP_WINDOW`. Reopening under the same key (the same key id),
    /// whether the window is open, expired or closed, extends it and keeps
    /// its replay cache, so this is idempotent and a replayed probe gets no
    /// second reply after a reopen; a different key retires the old one and
    /// replaces the window and its cache (see the lifetime invariant on
    /// [Answering]).
    pub(crate) fn open_at(&self, peer_cn: &str, key: PairKey, now: Instant) {
        let until = Some(now + LINK_UP_WINDOW);
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        // A window for this peer under another key is replaced, cache and
        // all.
        windows.retain(|key_id, window| window.peer_cn != peer_cn || *key_id == key.key_id);
        let window = windows.entry(key.key_id).or_insert_with(|| Window {
            peer_cn: peer_cn.to_string(),
            key,
            until,
            answered: Vec::new(),
        });
        // Two peers never share a pair key; were one reused, the latest
        // peer to open it would own the window.
        window.peer_cn = peer_cn.to_string();
        window.until = until;
    }

    /// Close the window for `peer_cn`, if any: it answers nothing more
    /// until reopened, and keeps its replay cache, because the key may
    /// still come back (see the lifetime invariant on [Answering]). An
    /// unknown CN is a no-op.
    pub fn close(&self, peer_cn: &str) {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        for window in windows
            .values_mut()
            .filter(|window| window.peer_cn == peer_cn)
        {
            window.until = None;
        }
    }

    /// Retire `peer_cn`'s key: drop its window and replay cache, for a
    /// peer that has left the topology. Only safe because a retired key
    /// never returns (see the lifetime invariant on [Answering]). An
    /// unknown CN is a no-op.
    pub fn retire(&self, peer_cn: &str) {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        windows.retain(|_, window| window.peer_cn != peer_cn);
    }

    /// Answer `probe`, now. See [Self::answer_at].
    pub fn answer(&self, probe: &ProbeFields) -> Result<Answered, ProbeRejected> {
        self.answer_at(probe, Instant::now())
    }

    /// Answer `probe` at `now`: it is answered if its key id names the key
    /// of a window open at `now`, its tag verifies under that key, and its
    /// nonce was not answered in that window; the nonce is then recorded.
    ///
    /// [ProbeRejected::NotAuthentic]: no open window has that key, or the
    /// tag fails. [ProbeRejected::Replay]: the nonce was answered in this
    /// window. [ProbeRejected::CacheFull]: the window has answered
    /// [ANSWERED_NONCES_MAX] nonces; a new one is refused and nothing is
    /// evicted (fail closed). An expired or closed window answers nothing
    /// and keeps its cache.
    fn answer_at(&self, probe: &ProbeFields, now: Instant) -> Result<Answered, ProbeRejected> {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        let window = windows
            .get_mut(&probe.key_id)
            .filter(|window| window.until.is_some_and(|until| now < until))
            .filter(|window| verify_probe(&window.key, probe))
            .ok_or(ProbeRejected::NotAuthentic)?;
        if window.answered.contains(&probe.nonce) {
            return Err(ProbeRejected::Replay);
        }
        if window.answered.len() >= ANSWERED_NONCES_MAX {
            return Err(ProbeRejected::CacheFull);
        }
        window.answered.push(probe.nonce);
        Ok(Answered {
            reply: reply(&window.key, probe),
            peer_cn: window.peer_cn.clone(),
        })
    }
}

/// How many Probes one run sends. [ProbeRun] enforces it: a run cannot
/// mint more nonces, whatever its caller does.
pub const PROBES_PER_RUN: usize = 3;

/// A fresh Probe under `key`: a random nonce, tagged with the probe key.
fn probe(key: &PairKey) -> ProbeFields {
    let mut nonce = [0u8; NONCE_LEN];
    aws_lc_rs::rand::fill(&mut nonce).expect("OS RNG failed");
    ProbeFields {
        key_id: key.key_id,
        nonce,
        tag: tag(&key.probe_key, &nonce),
    }
}

/// Whether `fields` is a ProbeReply under `key`: its key id names the key
/// and its tag is the reply tag of its nonce (compared in constant time).
fn verify_reply(key: &PairKey, fields: &ProbeFields) -> bool {
    fields.key_id == key.key_id
        && crate::zode_check::is_equal(&fields.tag, &tag(&key.reply_key, &fields.nonce))
}

/// One live probe run, as the registry keeps it.
#[derive(Debug)]
struct RunEntry {
    /// Which [ProbeRun] owns this entry; a replaced run's id no longer
    /// matches.
    id: u64,
    /// The peer the run is for.
    peer_cn: String,
    /// The pair key the run's probes are under.
    key: PairKey,
    /// The address the run probes, and the only source a reply may come
    /// from.
    lan_peer: SocketAddr,
    /// The nonces sent and not yet answered.
    pending: Vec<[u8; NONCE_LEN]>,
    /// Set to `true` when a reply verifies.
    verified: watch::Sender<bool>,
}

/// The live runs, by the key id of their pair key.
type RunMap = HashMap<[u8; KEY_ID_LEN], RunEntry>;

/// The probe runs (the mechanics of rule L4): which nonces this Zode
/// awaits replies to, and from where. At most one run per peer CN.
///
/// The runs are keyed by key id, mirroring [Answering]: verifying a reply
/// is one lookup by its key id. Starting a run, which is rare, finds the
/// peer's old run by its CN. Two peers never share a pair key; were one
/// reused, the latest run started under it would own it.
#[derive(Debug, Default)]
pub struct ProbeRuns {
    /// The live runs, by key id. Shared with each [ProbeRun] so dropping
    /// it can end its run.
    runs: Arc<Mutex<RunMap>>,
    /// The id the next run gets.
    next_id: AtomicU64,
}

impl ProbeRuns {
    /// Start the run for `peer_cn` toward `lan_peer` under `key`,
    /// replacing any run for that CN: the old run's nonces stop verifying
    /// and its [ProbeRun::verified] resolves `false`.
    pub fn start(&self, peer_cn: &str, key: PairKey, lan_peer: SocketAddr) -> ProbeRun {
        self.start_locked(&mut lock(&self.runs), peer_cn, key, lan_peer)
    }

    /// As [Self::start], unless a reply has already verified the run for
    /// `peer_cn`: then that run is kept, so its task still publishes the
    /// verification, and `None` is returned. The A2 triggered run starts
    /// this way. The check and the start hold the registry lock, which
    /// [Self::verify_reply] takes too, so no verification falls between.
    pub fn start_unless_verified(
        &self,
        peer_cn: &str,
        key: PairKey,
        lan_peer: SocketAddr,
    ) -> Option<ProbeRun> {
        let mut runs = lock(&self.runs);
        let verified = runs
            .values()
            .any(|run| run.peer_cn == peer_cn && *run.verified.borrow());
        (!verified).then(|| self.start_locked(&mut runs, peer_cn, key, lan_peer))
    }

    /// [Self::start], with the registry already locked as `runs`.
    fn start_locked(
        &self,
        runs: &mut RunMap,
        peer_cn: &str,
        key: PairKey,
        lan_peer: SocketAddr,
    ) -> ProbeRun {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let key_id = key.key_id;
        let (verified, verified_rx) = watch::channel(false);
        let entry = RunEntry {
            id,
            peer_cn: peer_cn.to_string(),
            key,
            lan_peer,
            pending: Vec::new(),
            verified,
        };
        // A replaced entry, under this CN or this key, drops here, and with
        // it its sender.
        runs.retain(|_, run| run.peer_cn != peer_cn);
        runs.insert(key_id, entry);
        ProbeRun {
            runs: self.runs.clone(),
            id,
            key_id,
            sent: 0,
            verified: verified_rx,
        }
    }

    /// Verify a received ProbeReply from `src`: its key id names a run,
    /// its nonce is pending in that run, its tag verifies under the run's
    /// key, and `src` is the run's LAN peer (IPs compared after
    /// `to_canonical()`, ports equal). On success the run's pending nonces
    /// are dropped and it is marked verified.
    ///
    /// [ProbeRejected::Replay]: no run has that key id, or its nonce is not
    /// pending in it (stale, replaced, already verified, or never sent):
    /// not one this Zode awaits.
    /// [ProbeRejected::NotAuthentic]: a pending nonce with a wrong tag, or
    /// from the wrong source.
    pub fn verify_reply(&self, reply: &ProbeFields, src: SocketAddr) -> Result<(), ProbeRejected> {
        let mut runs = lock(&self.runs);
        let run = runs
            .get_mut(&reply.key_id)
            .filter(|run| run.pending.contains(&reply.nonce))
            .ok_or(ProbeRejected::Replay)?;
        let same_source = src.ip().to_canonical() == run.lan_peer.ip().to_canonical()
            && src.port() == run.lan_peer.port();
        if !verify_reply(&run.key, reply) || !same_source {
            return Err(ProbeRejected::NotAuthentic);
        }
        run.pending.clear();
        run.verified.send_replace(true);
        Ok(())
    }
}

/// Lock the run registry. A poisoned lock is recovered: every update
/// under it completes before anything that can panic.
fn lock(runs: &Mutex<RunMap>) -> std::sync::MutexGuard<'_, RunMap> {
    runs.lock().unwrap_or_else(|e| e.into_inner())
}

/// A live probe run, from [ProbeRuns::start]. Dropping it ends the run:
/// its pending nonces are forgotten.
pub struct ProbeRun {
    /// The registry the run lives in.
    runs: Arc<Mutex<RunMap>>,
    /// This run's id in the registry.
    id: u64,
    /// The key id the run is filed under.
    key_id: [u8; KEY_ID_LEN],
    /// How many probes this run has minted.
    sent: usize,
    /// Becomes `true` when a reply to this run verifies.
    verified: watch::Receiver<bool>,
}

impl ProbeRun {
    /// A fresh Probe for this run, its nonce remembered as pending. `None`
    /// once [PROBES_PER_RUN] have been minted, or once the run has been
    /// replaced or verified.
    pub fn next_probe(&mut self) -> Option<wire::Message> {
        if self.sent >= PROBES_PER_RUN {
            return None;
        }
        let mut runs = lock(&self.runs);
        let run = runs.get_mut(&self.key_id).filter(|run| run.id == self.id)?;
        if *run.verified.borrow() {
            return None;
        }
        let fields = probe(&run.key);
        run.pending.push(fields.nonce);
        self.sent += 1;
        Some(wire::Message::Probe(fields))
    }

    /// Resolves `true` once a reply to this run verifies, `false` if the
    /// run was replaced first. Safe to await again.
    pub async fn verified(&mut self) -> bool {
        loop {
            if *self.verified.borrow_and_update() {
                return true;
            }
            if self.verified.changed().await.is_err() {
                // The run was replaced: its sender is gone.
                return *self.verified.borrow();
            }
        }
    }

    /// Whether a reply to this run has verified. The link layer awaits
    /// [Self::verified] instead; the tests and the fuzz target check it
    /// directly.
    ///
    /// The `ph` binary compiles its modules itself (`main.rs` declares them),
    /// and a workspace build turns `fuzzing` on for it through `core/fuzz`, so
    /// there the method exists but is unused: allow that, not a warning.
    #[cfg(any(test, feature = "fuzzing"))]
    #[cfg_attr(feature = "fuzzing", allow(dead_code))]
    pub fn is_verified(&self) -> bool {
        *self.verified.borrow()
    }
}

impl Drop for ProbeRun {
    /// End the run: remove its entry, unless a newer run has replaced it.
    fn drop(&mut self) {
        let mut runs = lock(&self.runs);
        if runs.get(&self.key_id).is_some_and(|run| run.id == self.id) {
            runs.remove(&self.key_id);
        }
    }
}

/// A Probe under `key` with `nonce`, as its peer would send it: for tests
/// outside this module, which cannot compute a tag.
#[cfg(test)]
pub(crate) fn test_probe(key: &PairKey, nonce: [u8; NONCE_LEN]) -> ProbeFields {
    ProbeFields {
        key_id: key.key_id,
        nonce,
        tag: tag(&key.probe_key, &nonce),
    }
}

/// Whether `fields` is the ProbeReply to a probe with its nonce under
/// `key`: for tests outside this module.
#[cfg(test)]
pub(crate) fn test_is_reply(key: &PairKey, fields: &ProbeFields) -> bool {
    fields.key_id == key.key_id && fields.tag == tag(&key.reply_key, &fields.nonce)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// The pair key the tests use, from the raw key `[1; 32]`.
    fn key() -> PairKey {
        PairKey::from_bytes(&[1; 32])
    }

    /// A different pair key.
    fn other_key() -> PairKey {
        PairKey::from_bytes(&[9; 32])
    }

    /// A Probe under `key` with nonce `[n; 16]`.
    fn probe_under(key: &PairKey, n: u8) -> ProbeFields {
        let nonce = [n; NONCE_LEN];
        ProbeFields {
            key_id: key.key_id,
            nonce,
            tag: tag(&key.probe_key, &nonce),
        }
    }

    /// Lowercase hex of `bytes`.
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The construction is pinned: for `K = [1; 32]` and nonce `[2; 16]`,
    /// the key id, the probe tag and the reply tag are these values,
    /// computed once from the construction and pasted in. A change to a
    /// context string or to the construction fails here.
    #[test]
    fn test_probe_tags_known_answer() {
        let key = key();
        let probe = probe_under(&key, 2);
        let reply = reply(&key, &probe);
        assert_eq!(hex(&key.key_id()), "d8603ff11d471307");
        assert_eq!(hex(&probe.tag), "df1ea3e8e3826088e526a6a34c8b8c61");
        assert_eq!(hex(&reply.tag), "5cbd8c2afd5ee4db729d38600152132d");
        assert_eq!(reply.nonce, [2; NONCE_LEN]);
        assert_eq!(reply.key_id, key.key_id());
    }

    /// A ProbeReply's fields do not verify as a Probe: the reply tag is
    /// under a different derived key.
    #[test]
    fn test_probe_tag_is_not_a_reply_tag() {
        let key = key();
        let probe = probe_under(&key, 2);
        assert!(verify_probe(&key, &probe));
        assert!(!verify_probe(&key, &reply(&key, &probe)));
    }

    /// A Probe under one key does not verify under another.
    #[test]
    fn test_wrong_key_does_not_verify() {
        let probe = probe_under(&key(), 2);
        assert!(!verify_probe(&other_key(), &probe));
        let forged = ProbeFields {
            key_id: other_key().key_id(),
            ..probe
        };
        assert!(!verify_probe(&other_key(), &forged));
    }

    /// Different keys have different key ids.
    #[test]
    fn test_key_ids_differ_between_keys() {
        assert_ne!(key().key_id(), other_key().key_id());
    }

    /// H2: a pair key's `Debug` prints its key id and nothing else: neither
    /// the raw key nor either derived tag key, in hex or as a byte list.
    #[test]
    fn test_pair_key_debug_never_prints_key() {
        let raw = [0xA7u8; 32];
        let key = PairKey::from_bytes(&raw);
        for printed in [format!("{key:?}"), format!("{key:#?}")] {
            assert!(printed.contains(&hex(&key.key_id())), "{printed}");
            for secret in [&raw, &key.probe_key, &key.reply_key] {
                assert!(!printed.contains(&hex(secret)), "{printed}");
                assert!(!printed.contains(&hex(&secret[..4])), "{printed}");
                assert!(
                    !printed.contains(&format!("{:?}", &secret[..4])),
                    "{printed}"
                );
            }
        }
    }

    /// A window opened at `t0` for "peer-b" under [key].
    fn open_window() -> (Answering, Instant) {
        let answering = Answering::default();
        let t0 = Instant::now();
        answering.open_at("peer-b", key(), t0);
        (answering, t0)
    }

    /// A valid probe in an open window is answered once: with the window's
    /// peer CN and a reply that carries the probe's nonce and a reply tag.
    /// The same probe again is a replay.
    #[test]
    fn test_answers_a_valid_probe_once() {
        let (answering, t0) = open_window();
        let probe = probe_under(&key(), 2);
        let answered = answering.answer_at(&probe, t0).expect("answered");
        assert_eq!(answered.peer_cn, "peer-b");
        assert_eq!(answered.reply.nonce, probe.nonce);
        assert_eq!(answered.reply.key_id, key().key_id());
        assert!(is_reply_tag(&key(), &answered.reply));
        assert_eq!(answering.answer_at(&probe, t0), Err(ProbeRejected::Replay));
    }

    /// Whether `fields` carries the reply tag of its nonce under `key`.
    fn is_reply_tag(key: &PairKey, fields: &ProbeFields) -> bool {
        fields.tag == tag(&key.reply_key, &fields.nonce)
    }

    /// Opening twice with the same key leaves one window, extended, with
    /// its replay cache intact.
    #[test]
    fn test_open_is_idempotent() {
        let (answering, t0) = open_window();
        let probe = probe_under(&key(), 2);
        answering.answer_at(&probe, t0).unwrap();
        let t1 = t0 + Duration::from_secs(5);
        answering.open_at("peer-b", key(), t1);
        assert_eq!(answering.windows.lock().unwrap().len(), 1);
        assert_eq!(answering.answer_at(&probe, t1), Err(ProbeRejected::Replay));
        let late = t0 + LINK_UP_WINDOW + Duration::from_secs(1);
        assert!(answering.answer_at(&probe_under(&key(), 3), late).is_ok());
    }

    /// A probe with a wrong tag is not authentic.
    #[test]
    fn test_wrong_tag_is_not_authentic() {
        let (answering, t0) = open_window();
        let mut probe = probe_under(&key(), 2);
        probe.tag[0] ^= 1;
        assert_eq!(
            answering.answer_at(&probe, t0),
            Err(ProbeRejected::NotAuthentic)
        );
    }

    /// A probe under a key no window holds is not authentic.
    #[test]
    fn test_unknown_key_id_is_not_authentic() {
        let (answering, t0) = open_window();
        let probe = probe_under(&other_key(), 2);
        assert_eq!(
            answering.answer_at(&probe, t0),
            Err(ProbeRejected::NotAuthentic)
        );
    }

    /// With no window open, nothing is answered.
    #[test]
    fn test_no_window_no_answer() {
        let answering = Answering::default();
        let probe = probe_under(&key(), 2);
        assert_eq!(answering.answer(&probe), Err(ProbeRejected::NotAuthentic));
    }

    /// The window answers until just before `LINK_UP_WINDOW` has passed,
    /// and not at it.
    #[test]
    fn test_window_ends_after_link_up_window() {
        let (answering, t0) = open_window();
        let almost = t0 + LINK_UP_WINDOW - Duration::from_millis(1);
        assert!(answering.answer_at(&probe_under(&key(), 2), almost).is_ok());
        let at = t0 + LINK_UP_WINDOW;
        assert_eq!(
            answering.answer_at(&probe_under(&key(), 3), at),
            Err(ProbeRejected::NotAuthentic)
        );
    }

    /// Closing the window ends it; closing an unknown CN is a no-op.
    #[test]
    fn test_close_ends_the_window() {
        let (answering, t0) = open_window();
        answering.close("nobody");
        answering.close("peer-b");
        assert_eq!(
            answering.answer_at(&probe_under(&key(), 2), t0),
            Err(ProbeRejected::NotAuthentic)
        );
    }

    /// Reopening under the same key keeps the replay cache: a probe
    /// answered before the reopen is still a replay after it.
    #[test]
    fn test_reopen_same_key_keeps_replay_cache() {
        let (answering, t0) = open_window();
        let probe = probe_under(&key(), 2);
        answering.answer_at(&probe, t0).unwrap();
        answering.open_at("peer-b", key(), t0);
        assert_eq!(answering.answer_at(&probe, t0), Err(ProbeRejected::Replay));
    }

    /// Codex review: a window that expires, or is closed, stops answering
    /// but keeps its replay cache, whatever traffic arrives meanwhile: a
    /// same-key reopen still treats an answered nonce as a replay (H3: once
    /// per nonce).
    #[test]
    fn test_reopen_after_expiry_or_close_keeps_replay_cache() {
        for close in [false, true] {
            let (answering, t0) = open_window();
            let probe = probe_under(&key(), 2);
            answering.answer_at(&probe, t0).unwrap();
            let later = t0 + LINK_UP_WINDOW + Duration::from_secs(1);
            if close {
                answering.close("peer-b");
            }
            // Unrelated traffic while the window is shut.
            let check = if close { t0 } else { later };
            assert_eq!(
                answering.answer_at(&probe_under(&key(), 3), check),
                Err(ProbeRejected::NotAuthentic),
                "close: {close}"
            );
            answering.open_at("peer-b", key(), later);
            assert_eq!(
                answering.answer_at(&probe, later),
                Err(ProbeRejected::Replay),
                "close: {close}"
            );
        }
    }

    /// Planner ruling, 2026-12-08: `retire` means the key is gone. After it a
    /// valid probe is not authentic, and a reopen under the same key starts
    /// a fresh replay cache, so a nonce answered before `retire` is answered
    /// again.
    #[test]
    fn test_retire_drops_window_and_cache() {
        let (answering, t0) = open_window();
        let probe = probe_under(&key(), 2);
        answering.answer_at(&probe, t0).unwrap();
        answering.retire("peer-b");
        assert_eq!(
            answering.answer_at(&probe_under(&key(), 3), t0),
            Err(ProbeRejected::NotAuthentic)
        );
        assert!(answering.windows.lock().unwrap().is_empty());
        answering.open_at("peer-b", key(), t0);
        assert!(answering.answer_at(&probe, t0).is_ok());
    }

    /// Retiring a CN with no window is a no-op.
    #[test]
    fn test_retire_unknown_cn_is_noop() {
        let (answering, t0) = open_window();
        answering.retire("nobody");
        assert!(answering.answer_at(&probe_under(&key(), 2), t0).is_ok());
    }

    /// Retiring one peer leaves every other peer's window, and its replay
    /// cache, as it was.
    #[test]
    fn test_retire_leaves_other_peers_windows() {
        let (answering, t0) = open_window();
        answering.open_at("peer-c", other_key(), t0);
        let probe = probe_under(&key(), 2);
        answering.answer_at(&probe, t0).unwrap();
        answering.retire("peer-c");
        assert_eq!(answering.answer_at(&probe, t0), Err(ProbeRejected::Replay));
        assert!(answering.answer_at(&probe_under(&key(), 3), t0).is_ok());
        assert_eq!(
            answering.answer_at(&probe_under(&other_key(), 2), t0),
            Err(ProbeRejected::NotAuthentic)
        );
    }

    /// Reopening under a new key replaces the window: probes under the old
    /// key are no longer authentic, probes under the new one are answered.
    #[test]
    fn test_reopen_new_key_replaces_window() {
        let (answering, t0) = open_window();
        answering.open_at("peer-b", other_key(), t0);
        assert_eq!(
            answering.windows.lock().unwrap().len(),
            1,
            "replaced, not kept beside"
        );
        assert_eq!(
            answering.answer_at(&probe_under(&key(), 2), t0),
            Err(ProbeRejected::NotAuthentic)
        );
        assert!(
            answering
                .answer_at(&probe_under(&other_key(), 2), t0)
                .is_ok()
        );
    }

    /// The replay cache is bounded: after [ANSWERED_NONCES_MAX] distinct
    /// nonces the next new one is refused as `CacheFull`, and the earlier
    /// ones are still replays.
    #[test]
    fn test_replay_cache_is_bounded() {
        let (answering, t0) = open_window();
        for n in 0..ANSWERED_NONCES_MAX as u8 {
            assert!(
                answering.answer_at(&probe_under(&key(), n), t0).is_ok(),
                "nonce {n}"
            );
        }
        let next = probe_under(&key(), ANSWERED_NONCES_MAX as u8);
        assert_eq!(
            answering.answer_at(&next, t0),
            Err(ProbeRejected::CacheFull)
        );
        for n in 0..ANSWERED_NONCES_MAX as u8 {
            assert_eq!(
                answering.answer_at(&probe_under(&key(), n), t0),
                Err(ProbeRejected::Replay),
                "nonce {n}"
            );
        }
    }
    /// A Probe's fields do not verify as a ProbeReply (a reflected probe
    /// cannot pass as a reply).
    #[test]
    fn test_probe_fields_are_not_a_reply() {
        let key = key();
        let probe = probe_under(&key, 2);
        assert!(verify_reply(&key, &reply(&key, &probe)));
        assert!(!verify_reply(&key, &probe));
    }

    /// The LAN peer the run tests probe.
    fn lan_peer() -> SocketAddr {
        SocketAddr::from(([10, 2, 0, 7], 5000))
    }

    /// A run for "peer-c" toward [lan_peer] under [key], with its first
    /// probe minted, and that probe's fields.
    fn started_run(runs: &ProbeRuns) -> (ProbeRun, ProbeFields) {
        let mut run = runs.start("peer-c", key(), lan_peer());
        let Some(wire::Message::Probe(fields)) = run.next_probe() else {
            panic!("no probe");
        };
        (run, fields)
    }

    /// A run mints `PROBES_PER_RUN` probes with distinct nonces, each a
    /// valid Probe under the key, then no more.
    #[test]
    fn test_run_mints_at_most_probes_per_run() {
        let runs = ProbeRuns::default();
        let mut run = runs.start("peer-c", key(), lan_peer());
        let mut nonces = Vec::new();
        for _ in 0..PROBES_PER_RUN {
            let Some(wire::Message::Probe(fields)) = run.next_probe() else {
                panic!("no probe");
            };
            assert!(verify_probe(&key(), &fields));
            assert!(!nonces.contains(&fields.nonce));
            nonces.push(fields.nonce);
        }
        assert_eq!(run.next_probe(), None);
    }

    /// A reply from the LAN peer verifies the run.
    #[tokio::test]
    async fn test_reply_from_lan_peer_verifies() {
        let runs = ProbeRuns::default();
        let (mut run, probe) = started_run(&runs);
        assert!(!run.is_verified());
        assert_eq!(
            runs.verify_reply(&reply(&key(), &probe), lan_peer()),
            Ok(())
        );
        assert!(run.verified().await);
        assert!(run.verified().await, "safe to await again");
        assert!(run.is_verified());
    }

    /// A reply from the LAN peer's IPv4 address in its IPv4-mapped IPv6
    /// form is from the LAN peer.
    #[test]
    fn test_reply_from_v4_mapped_lan_peer_verifies() {
        let runs = ProbeRuns::default();
        let (run, probe) = started_run(&runs);
        let SocketAddr::V4(v4) = lan_peer() else {
            unreachable!()
        };
        let mapped = SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port()));
        assert_eq!(runs.verify_reply(&reply(&key(), &probe), mapped), Ok(()));
        assert!(run.is_verified());
    }

    /// A valid reply from another IP or another port is not authentic and
    /// does not verify the run.
    #[test]
    fn test_reply_from_other_source_does_not_verify() {
        let runs = ProbeRuns::default();
        let (run, probe) = started_run(&runs);
        let reply = reply(&key(), &probe);
        for src in [
            SocketAddr::from(([10, 2, 0, 8], 5000)),
            SocketAddr::from(([10, 2, 0, 7], 5001)),
        ] {
            assert_eq!(
                runs.verify_reply(&reply, src),
                Err(ProbeRejected::NotAuthentic),
                "{src}"
            );
        }
        assert!(!run.is_verified());
    }

    /// A reply with a wrong tag, or a probe tag, does not verify.
    #[test]
    fn test_reply_with_wrong_tag_does_not_verify() {
        let runs = ProbeRuns::default();
        let (run, probe) = started_run(&runs);
        let mut bad = reply(&key(), &probe);
        bad.tag[0] ^= 1;
        assert_eq!(
            runs.verify_reply(&bad, lan_peer()),
            Err(ProbeRejected::NotAuthentic)
        );
        assert_eq!(
            runs.verify_reply(&probe, lan_peer()),
            Err(ProbeRejected::NotAuthentic)
        );
        assert!(!run.is_verified());
    }

    /// A reply whose nonce this Zode never sent is a replay.
    #[test]
    fn test_reply_with_unknown_nonce_is_replay() {
        let runs = ProbeRuns::default();
        let (run, _) = started_run(&runs);
        let stranger = reply(&key(), &probe_under(&key(), 7));
        assert_eq!(
            runs.verify_reply(&stranger, lan_peer()),
            Err(ProbeRejected::Replay)
        );
        assert!(!run.is_verified());
    }

    /// Once a run is verified its nonces are gone: the same reply again,
    /// or a reply to its other probes, is a replay.
    #[test]
    fn test_reply_after_verification_is_replay() {
        let runs = ProbeRuns::default();
        let (mut run, first) = started_run(&runs);
        let Some(wire::Message::Probe(second)) = run.next_probe() else {
            panic!("no probe");
        };
        assert_eq!(
            runs.verify_reply(&reply(&key(), &first), lan_peer()),
            Ok(())
        );
        for probe in [first, second] {
            assert_eq!(
                runs.verify_reply(&reply(&key(), &probe), lan_peer()),
                Err(ProbeRejected::Replay)
            );
        }
        assert_eq!(run.next_probe(), None, "a verified run mints no more");
    }

    /// Starting a run for a CN replaces its old run: the old run's nonces
    /// are replays, its `verified()` resolves `false`, and it mints no
    /// more. Dropping the old run leaves the new one alone.
    #[tokio::test]
    async fn test_start_replaces_the_run_for_a_cn() {
        let runs = ProbeRuns::default();
        let (mut old, old_probe) = started_run(&runs);
        let (new, new_probe) = started_run(&runs);
        assert_eq!(
            runs.verify_reply(&reply(&key(), &old_probe), lan_peer()),
            Err(ProbeRejected::Replay)
        );
        assert!(!old.verified().await);
        assert_eq!(old.next_probe(), None);
        drop(old);
        assert_eq!(
            runs.verify_reply(&reply(&key(), &new_probe), lan_peer()),
            Ok(())
        );
        assert!(new.is_verified());
    }

    /// A2's replacing start: a run that a reply has verified is kept (its
    /// task has yet to publish the verification), and nothing new starts;
    /// a run that has not verified is replaced, as by [ProbeRuns::start].
    #[tokio::test]
    async fn test_start_unless_verified_keeps_a_verified_run() {
        let runs = ProbeRuns::default();
        let (mut verified_run, probe) = started_run(&runs);
        assert_eq!(
            runs.verify_reply(&reply(&key(), &probe), lan_peer()),
            Ok(())
        );
        assert!(
            runs.start_unless_verified("peer-c", key(), lan_peer())
                .is_none()
        );
        assert!(verified_run.verified().await, "still verified");
        drop(verified_run);

        let (mut old, _) = started_run(&runs);
        let mut new = runs
            .start_unless_verified("peer-c", key(), lan_peer())
            .expect("replaced");
        assert!(!old.verified().await);
        assert!(new.next_probe().is_some());
    }

    /// Planner ruling, 2026-12-08: starting a run for a CN under a new key
    /// replaces the old run, found by its CN: the old key's replies are
    /// replays, the old run's `verified()` resolves `false`, and the new
    /// run verifies.
    #[tokio::test]
    async fn test_start_replaces_a_run_found_by_cn_under_a_new_key() {
        let runs = ProbeRuns::default();
        let (mut old, old_probe) = started_run(&runs);
        let mut new = runs.start("peer-c", other_key(), lan_peer());
        let Some(wire::Message::Probe(new_probe)) = new.next_probe() else {
            panic!("no probe");
        };
        assert_eq!(lock(&runs.runs).len(), 1, "replaced, not kept beside");
        assert_eq!(
            runs.verify_reply(&reply(&key(), &old_probe), lan_peer()),
            Err(ProbeRejected::Replay)
        );
        assert!(!old.verified().await);
        drop(old);
        assert_eq!(
            runs.verify_reply(&reply(&other_key(), &new_probe), lan_peer()),
            Ok(())
        );
        assert!(new.is_verified());
    }

    /// Planner ruling, 2026-12-08: runs are found by key id, so a reply to a
    /// pending nonce under a key id no run has is a replay ("not one this
    /// Zode awaits"), not a bad tag, and the run stays unverified.
    #[test]
    fn test_reply_under_unknown_key_id_is_replay() {
        let runs = ProbeRuns::default();
        let (run, probe) = started_run(&runs);
        let forged = reply(&other_key(), &probe);
        assert_eq!(
            runs.verify_reply(&forged, lan_peer()),
            Err(ProbeRejected::Replay)
        );
        assert!(!run.is_verified());
    }

    /// Dropping a run forgets its nonces.
    #[test]
    fn test_dropping_a_run_forgets_its_nonces() {
        let runs = ProbeRuns::default();
        let (run, probe) = started_run(&runs);
        drop(run);
        assert_eq!(
            runs.verify_reply(&reply(&key(), &probe), lan_peer()),
            Err(ProbeRejected::Replay)
        );
        assert!(lock(&runs.runs).is_empty());
    }
}
