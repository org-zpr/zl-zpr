//! ZBOLT probe authentication (docs/ZBOLT.md, "Wire format" and
//! "Receiving"): pair keys, key ids, tags and nonces, and the answering
//! windows with their replay caches (rule L3 of the ZBOLT v1.1 plan).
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

use super::wire::{KEY_ID_LEN, NONCE_LEN, ProbeFields, TAG_LEN};
use crate::zode_link_record::LINK_UP_WINDOW;
use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::Instant;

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
    #[allow(dead_code)] // first caller: org-zpr/zl-zipline#342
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
    #[allow(dead_code)] // first caller: org-zpr/zl-zipline#342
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

/// One peer's answering window: open until `until`, under `key`.
#[derive(Debug)]
struct Window {
    /// The pair key probes must be under.
    key: PairKey,
    /// When the window closes (exclusive).
    until: Instant,
    /// The nonces already answered in this window, at most
    /// [ANSWERED_NONCES_MAX].
    answered: Vec<[u8; NONCE_LEN]>,
}

/// The answering windows (rule L3): this Zode answers a Probe only under
/// the key of a peer whose window is open, and only once per nonce. Keyed
/// by peer CN; at most one window per peer.
#[derive(Debug, Default)]
pub struct Answering {
    /// The open windows, by peer CN.
    windows: Mutex<HashMap<String, Window>>,
}

impl Answering {
    /// Open (or reopen) the window for `peer_cn` until now +
    /// `LINK_UP_WINDOW`. See [Self::open_at].
    #[allow(dead_code)] // first caller: org-zpr/zl-zipline#342
    pub fn open(&self, peer_cn: &str, key: PairKey) {
        self.open_at(peer_cn, key, Instant::now());
    }

    /// Open (or reopen) the window for `peer_cn` until `now +
    /// LINK_UP_WINDOW`. Reopening under the same key (the same key id)
    /// extends the window and keeps its replay cache, so this is
    /// idempotent and a replayed probe gets no second reply after a
    /// reopen; a different key replaces the window and its cache.
    pub(crate) fn open_at(&self, peer_cn: &str, key: PairKey, now: Instant) {
        let until = now + LINK_UP_WINDOW;
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        match windows.get_mut(peer_cn) {
            Some(window) if window.key.key_id == key.key_id => window.until = until,
            _ => {
                let window = Window {
                    key,
                    until,
                    answered: Vec::new(),
                };
                windows.insert(peer_cn.to_string(), window);
            }
        }
    }

    /// Close the window for `peer_cn`, if any. An unknown CN is a no-op.
    #[allow(dead_code)] // first caller: org-zpr/zl-zipline#342
    pub fn close(&self, peer_cn: &str) {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        windows.remove(peer_cn);
    }

    /// Answer `probe`, now. See [Self::answer_at].
    pub fn answer(&self, probe: &ProbeFields) -> Result<Answered, ProbeRejected> {
        self.answer_at(probe, Instant::now())
    }

    /// Answer `probe` at `now`: it is answered if its key id names the key
    /// of a window open at `now`, its tag verifies under that key, and its
    /// nonce was not answered in that window; the nonce is then recorded.
    /// Expired windows are removed here.
    ///
    /// [ProbeRejected::NotAuthentic]: no open window has that key, or the
    /// tag fails. [ProbeRejected::Replay]: the nonce was answered in this
    /// window. [ProbeRejected::CacheFull]: the window has answered
    /// [ANSWERED_NONCES_MAX] nonces; a new one is refused and nothing is
    /// evicted (fail closed).
    fn answer_at(&self, probe: &ProbeFields, now: Instant) -> Result<Answered, ProbeRejected> {
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        windows.retain(|_, window| now < window.until);
        let (peer_cn, window) = windows
            .iter_mut()
            .find(|(_, window)| verify_probe(&window.key, probe))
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
            peer_cn: peer_cn.clone(),
        })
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

    /// Reopening under a new key replaces the window: probes under the old
    /// key are no longer authentic, probes under the new one are answered.
    #[test]
    fn test_reopen_new_key_replaces_window() {
        let (answering, t0) = open_window();
        answering.open_at("peer-b", other_key(), t0);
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
}
