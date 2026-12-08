//! ZBOLT (ZPR Bootstrap and Overlay Link Traversal): the substrate-level
//! protocol that opens a NAT's return path so two Zodes behind NATs can bring
//! up the direct link policy says they should have (docs/ZBOLT.md).
//!
//! ZBOLT shares the ZDP socket. Every ZBOLT datagram starts with the reserved
//! ZPI [ZPI_ZBOLT](zpr::packet_info::ZPI_ZBOLT), so substrate ingress can
//! tell it from ZDP by its first byte alone, before any ZDP processing.
//!
//! The module keeps its concerns apart:
//!
//! - [wire]: encoding and decoding ZBOLT datagrams. Pure functions, no I/O.
//! - Receiving ([receive]): classifying and counting a received datagram,
//!   and answering a Probe under an open answering window
//!   ([probe::Answering]).
//! - Probe authentication ([probe]): pair keys, tags, nonces, windows.
//! - Checking a datagram about to be sent ([check_egress]): the ZBOLT
//!   egress is unencrypted, so it sends nothing but ZBOLT messages, and
//!   every Probe and ProbeReply must fit the probe [budget] (H1).
//! - Opening a path ([puncher]): punch runs, their cadence and window.
//!   [punch_sender] is how a running Zode's Puncher sends.
//! - Per-CN tasks ([runs]): the one registry the Puncher's runs and the
//!   link layer's probe tasks live in.
//!
//! Whether a path should be opened is the link layer's decision, not
//! ZBOLT's.

pub mod budget;
pub mod probe;
pub mod puncher;
pub mod runs;
pub mod wire;

use crate::counters::{FastpathCounterType, FastpathCounters};
use crate::prelude::*;
use crate::queues::MgmtSubstrateEgress;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::mpsc;

/// Capacity of the [Probes::incoming] channel. A full channel drops a
/// report; it never blocks the fastpath.
pub const INCOMING_PROBES_MAX: usize = 64;

/// A Probe this Zode answered: authenticated under the answering window of
/// `peer_cn`, from `src`. The link layer uses it as an ICE-style triggered
/// check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingProbe {
    /// The peer whose window answered the probe.
    #[allow(dead_code)] // first caller: org-zpr/zl-zipline#342
    pub peer_cn: String,
    /// Where the probe came from (where its reply went).
    #[allow(dead_code)] // first caller: org-zpr/zl-zipline#342
    pub src: SocketAddr,
}

/// ZBOLT probe state a Zode keeps for its whole life, on the `Assembly`.
/// Fastpath workers share it: a probe or reply is steered to whichever
/// worker its hash picks, so nothing here may be per worker.
#[derive(Debug)]
pub struct Probes {
    /// The budget every Probe and ProbeReply sent passes ([check_egress]).
    pub budget: budget::ProbeBudget,
    /// The answering windows (rule L3): which probes this Zode answers.
    pub answering: probe::Answering,
    /// The probe runs: which replies this Zode awaits, and from where.
    pub runs: probe::ProbeRuns,
    /// Every answered Probe is reported here, for the link layer.
    pub incoming: mpsc::Sender<IncomingProbe>,
    /// The receiving end of `incoming` until [Probes::take_incoming] hands
    /// it out.
    incoming_rx: Mutex<Option<mpsc::Receiver<IncomingProbe>>>,
}

impl Default for Probes {
    /// Fresh probe state: the compiled-in budget, no window open, and the
    /// incoming channel with its receiver waiting to be taken.
    fn default() -> Self {
        let (incoming, incoming_rx) = mpsc::channel(INCOMING_PROBES_MAX);
        Probes {
            budget: Default::default(),
            answering: Default::default(),
            runs: Default::default(),
            incoming,
            incoming_rx: Mutex::new(Some(incoming_rx)),
        }
    }
}

impl Probes {
    /// The receiving end of [Probes::incoming], once: `Some` on the first
    /// call, `None` after. The link layer takes it at startup.
    #[allow(dead_code)] // first caller: org-zpr/zl-zipline#342
    pub fn take_incoming(&self) -> Option<mpsc::Receiver<IncomingProbe>> {
        self.incoming_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }
}

/// Receive a ZBOLT datagram from `src`: substrate ingress hands over every
/// datagram whose first byte is `ZPI_ZBOLT`, before any ZDP processing. It
/// is counted, and returns the one datagram to send back to `src`, if any:
///
/// - a Punch is dropped: it has done its job on the sender's NAT before it
///   arrives;
/// - a Probe that `probes.answering` answers gets a ProbeReply of the same
///   length (H3), and is reported on `probes.incoming` (a full or closed
///   channel drops the report; the reply is still sent);
/// - a ProbeReply that `probes.runs` verifies marks its run verified (a LAN
///   candidate verified); a reply is never answered;
/// - anything else is dropped, counted by why.
///
/// Nothing here creates a link. The reply still has to pass
/// [check_egress], and its budget, on the way out.
pub fn receive(
    datagram: &[u8],
    src: SocketAddr,
    probes: &Probes,
    counters: &FastpathCounters,
) -> Option<wire::Message> {
    let count = |counter: FastpathCounterType| counters[counter].increment();
    match wire::decode(datagram) {
        Ok(wire::Message::Punch) => count(FastpathCounterType::ZboltPunchesReceived),
        Ok(wire::Message::Probe(fields)) => {
            count(FastpathCounterType::ZboltProbesReceived);
            match probes.answering.answer(&fields) {
                Ok(answered) => {
                    let report = IncomingProbe {
                        peer_cn: answered.peer_cn,
                        src,
                    };
                    // A full or closed channel loses only the report.
                    let _ = probes.incoming.try_send(report);
                    return Some(wire::Message::ProbeReply(answered.reply));
                }
                Err(rejected) => count(rejected_counter(rejected)),
            }
        }
        Ok(wire::Message::ProbeReply(fields)) => {
            count(FastpathCounterType::ZboltProbeRepliesReceived);
            match probes.runs.verify_reply(&fields, src) {
                Ok(()) => count(FastpathCounterType::ZboltLanCandidatesVerified),
                Err(rejected) => count(rejected_counter(rejected)),
            }
        }
        Err(wire::WireError::Malformed) => count(FastpathCounterType::ZboltDroppedMalformed),
        Err(wire::WireError::UnknownType) => count(FastpathCounterType::ZboltDroppedUnknownType),
    }
    None
}

/// The counter a rejected Probe or ProbeReply moves.
fn rejected_counter(rejected: probe::ProbeRejected) -> FastpathCounterType {
    match rejected {
        probe::ProbeRejected::NotAuthentic => FastpathCounterType::ZboltProbesDroppedBadTag,
        probe::ProbeRejected::Replay => FastpathCounterType::ZboltProbesDroppedReplay,
        probe::ProbeRejected::CacheFull => FastpathCounterType::ZboltProbesDroppedBudget,
    }
}

/// Check a datagram about to go out on the ZBOLT egress to `dst`, which
/// sends it verbatim and unencrypted. This is the one point every ZBOLT
/// datagram that leaves a Zode passes, so it is where the probe budget
/// (H1) applies:
///
/// - a Punch passes unmetered (punches go only to visa-service addresses);
/// - a Probe or ProbeReply passes only if `budget` admits it to `dst`, and
///   otherwise is dropped and counted as `Dropped (Budget)`;
/// - anything else, ZDP bytes in particular, is refused before it can spend
///   budget.
///
/// Counts the outcome and returns whether the datagram may be sent.
pub fn check_egress(
    datagram: &[u8],
    dst: IpAddr,
    budget: &budget::ProbeBudget,
    counters: &FastpathCounters,
) -> bool {
    check_egress_at(datagram, dst, budget, counters, Instant::now())
}

/// [check_egress] at `now`: the H1 property test and the link layer's
/// tests drive the guard itself with explicit instants.
pub(crate) fn check_egress_at(
    datagram: &[u8],
    dst: IpAddr,
    budget: &budget::ProbeBudget,
    counters: &FastpathCounters,
    now: Instant,
) -> bool {
    let metered = |sent: FastpathCounterType| match budget.admit_at(dst, now) {
        Ok(()) => (sent, true),
        Err(_) => (FastpathCounterType::ZboltProbesDroppedBudget, false),
    };
    let (counter, allowed) = match wire::decode(datagram) {
        Ok(wire::Message::Punch) => (FastpathCounterType::ZboltPunchesSent, true),
        Ok(wire::Message::Probe(_)) => metered(FastpathCounterType::ZboltProbesSent),
        Ok(wire::Message::ProbeReply(_)) => metered(FastpathCounterType::ZboltProbeRepliesSent),
        Err(_) => (FastpathCounterType::ZboltEgressRefused, false),
    };
    counters[counter].increment();
    allowed
}

/// This Zode's LAN candidate (docs/ZBOLT.md, "LAN candidates", H4): the
/// local address its OS uses to reach the relay, with the substrate port.
/// It is `ph`'s own observation: no config key or CLI option sets it.
///
/// `None` for a relay, for a Zode with no initial link, when there is no
/// route to the relay ([dial_interface](crate::assembly::dial_interface)
/// fails: no route, or another address family), and when the address is
/// not a private one ([is_lan_candidate](zpr::addrs::is_lan_candidate)).
/// A concrete `self_addr` is its own answer (the substrate sockets are
/// bound there); a wildcard one asks the kernel. Why there is none is
/// logged at `debug`.
///
/// The caller computes it afresh at every VS-API `connect`, so a host that
/// moved networks reports its new address at its next session.
pub fn lan_candidate(config: &crate::config::Config) -> Option<SocketAddr> {
    if config.relay {
        debug!(target: LINK_STATE, "no LAN candidate: this Zode is a relay");
        return None;
    }
    let Some(initial_link) = &config.initial_link else {
        debug!(target: LINK_STATE, "no LAN candidate: no initial link");
        return None;
    };
    let local = match crate::assembly::dial_interface(config.self_addr, initial_link.addr) {
        Ok(local) => local,
        Err(e) => {
            debug!(target: LINK_STATE, "no LAN candidate: no route to {}: {e}", initial_link.addr);
            return None;
        }
    };
    let candidate = SocketAddr::new(local.ip().to_canonical(), config.self_addr.port());
    if !zpr::addrs::is_lan_candidate(&candidate) {
        debug!(target: LINK_STATE, "no LAN candidate: {candidate} is not a private address");
        return None;
    }
    Some(candidate)
}

/// The send function a running Zode gives its [puncher::Puncher]: each call
/// enqueues one `Punch` to `dst` on the substrate egress `egress`, from the
/// local address a dial from `self_addr` to `dst` would use. It holds the
/// egress queue and the address, never the `Assembly` that owns the
/// Puncher.
pub fn punch_sender(egress: MgmtSubstrateEgress, self_addr: SocketAddr) -> puncher::SendPunch {
    Arc::new(move |dst| send(&egress, self_addr, dst, wire::Message::Punch))
}

/// Enqueue `message` to `dst` on `egress`, sent from the interface a dial
/// from `self_addr` to `dst` would use (`dial_interface`). Nothing is
/// metered or counted here: the fastpath's [check_egress] does both when
/// the datagram goes out. A datagram that cannot be sent (no route, a full
/// queue) is logged and dropped; a run's next punch or probe is a second
/// chance.
pub fn send(
    egress: &MgmtSubstrateEgress,
    self_addr: SocketAddr,
    dst: SocketAddr,
    message: wire::Message,
) {
    let src = match crate::assembly::dial_interface(self_addr, dst) {
        Ok(src) => src,
        Err(e) => {
            debug!(target: LINK_STATE, "ZBOLT datagram to {dst} not sent: no route: {e}");
            return;
        }
    };
    let mut packet = crate::mgmt::core::new_heap_packet();
    packet.put(&wire::encode(message)[..]);
    if !egress.try_enqueue_zbolt_to_addr(&dst, &src, &mut packet) {
        debug!(target: LINK_STATE, "ZBOLT datagram to {dst} not sent: substrate egress queue full");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use zpr::packet_info::ZPI_ZBOLT;

    /// H4: the LAN candidate is the address toward the relay with the
    /// substrate port, only when it is private; a relay, a Zode with no
    /// initial link, and a Zode with no route to its relay have none.
    #[test]
    fn test_lan_candidate() {
        use crate::config::{Config, InitialLink};
        let config = |self_addr: &str, relay: Option<&str>, is_relay: bool| Config {
            self_addr: self_addr.parse().unwrap(),
            initial_link: relay.map(|addr| InitialLink::new("relay", addr).unwrap()),
            relay: is_relay,
            ..Config::default()
        };
        let relay = Some("192.0.2.1:5000");
        let cases = [
            (config("10.1.0.5:6123", relay, false), Some("10.1.0.5:6123")),
            (config("198.51.100.5:5000", relay, false), None),
            (config("100.64.1.5:5000", relay, false), None),
            (config("10.1.0.5:6123", relay, true), None),
            (config("10.1.0.5:6123", None, false), None),
            (
                config("10.1.0.5:6123", Some("[2001:db8::1]:5000"), false),
                None,
            ),
            // The route lookup runs, and finds loopback: not private.
            (config("0.0.0.0:5000", Some("127.0.0.1:5000"), false), None),
        ];
        for (config, expected) in cases {
            let expected = expected.map(|a| a.parse::<SocketAddr>().unwrap());
            assert_eq!(
                lan_candidate(&config),
                expected,
                "self_addr {}, initial link {:?}, relay {}",
                config.self_addr,
                config.initial_link.as_ref().map(|l| l.addr),
                config.relay
            );
        }
    }

    /// A Probe and a ProbeReply with arbitrary fields.
    fn probe_messages() -> [wire::Message; 2] {
        let fields = wire::ProbeFields {
            key_id: [1; wire::KEY_ID_LEN],
            nonce: [2; wire::NONCE_LEN],
            tag: [3; wire::TAG_LEN],
        };
        [
            wire::Message::Probe(fields),
            wire::Message::ProbeReply(fields),
        ]
    }

    /// The egress guard meters Probes and ProbeReplies, not punches: with
    /// X's destination allowance spent, a Probe and a ProbeReply to X are
    /// refused and counted as `Dropped (Budget)`, a Punch to X still goes
    /// (counted as a punch sent), and a Probe to Y goes (a probe sent). A
    /// ProbeReply to Y counts as a reply sent.
    #[test]
    fn test_check_egress_meters_probes_and_replies_not_punches() {
        let x: IpAddr = [192, 0, 2, 9].into();
        let y: IpAddr = [192, 0, 2, 10].into();
        let budget = budget::ProbeBudget::default();
        for _ in 0..budget::PROBE_DEST_MAX {
            budget.admit_at(x, Instant::now()).unwrap();
        }
        let [probe, reply] = probe_messages();
        let cases = [
            (
                probe,
                x,
                false,
                FastpathCounterType::ZboltProbesDroppedBudget,
            ),
            (
                reply,
                x,
                false,
                FastpathCounterType::ZboltProbesDroppedBudget,
            ),
            (
                wire::Message::Punch,
                x,
                true,
                FastpathCounterType::ZboltPunchesSent,
            ),
            (probe, y, true, FastpathCounterType::ZboltProbesSent),
            (reply, y, true, FastpathCounterType::ZboltProbeRepliesSent),
        ];
        for (message, dst, allowed, expected) in cases {
            let counters = FastpathCounters::default();
            let what = format!("{message:?} to {dst}");
            assert_eq!(
                check_egress(&wire::encode(message), dst, &budget, &counters),
                allowed,
                "{what}"
            );
            for (counter, value) in counters.iter() {
                let want = u64::from(counter == expected);
                assert_eq!(value.get_count(), want, "{counter} for {what}");
            }
        }
    }

    /// A datagram that is not a ZBOLT message is refused before it can
    /// spend budget.
    #[test]
    fn test_a_refused_datagram_spends_no_budget() {
        let x: IpAddr = [192, 0, 2, 9].into();
        let budget = budget::ProbeBudget::default();
        let counters = FastpathCounters::default();
        for _ in 0..1000 {
            assert!(!check_egress(&[ZPI_ZBOLT, 0x81], x, &budget, &counters));
        }
        for _ in 0..budget::PROBE_DEST_MAX {
            assert!(check_egress(
                &wire::encode(probe_messages()[0]),
                x,
                &budget,
                &counters
            ));
        }
    }

    /// Probes with a window open for "peer-b" under the key `[1; 32]`.
    fn probes_with_window() -> (Probes, probe::PairKey) {
        let probes = Probes::default();
        let key = probe::PairKey::from_bytes(&[1; 32]);
        probes.answering.open("peer-b", key.clone());
        (probes, key)
    }

    /// The source the receive tests' datagrams come from.
    fn source() -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 9], 5000))
    }

    /// The bytes of a Probe under `key` with nonce `[n; 16]`.
    fn probe_bytes(key: &probe::PairKey, n: u8) -> Vec<u8> {
        wire::encode(wire::Message::Probe(probe::test_probe(
            key,
            [n; wire::NONCE_LEN],
        )))
    }

    /// An answered probe is reported once on the incoming channel, with
    /// its window's CN and its source; a replay, an unauthentic probe, a
    /// ProbeReply and a punch report nothing.
    #[test]
    fn test_an_answered_probe_is_reported_once() {
        let (probes, key) = probes_with_window();
        let mut incoming = probes.take_incoming().expect("the receiver");
        let counters = FastpathCounters::default();
        let probe = probe_bytes(&key, 2);
        let reply = receive(&probe, source(), &probes, &counters);
        let Some(wire::Message::ProbeReply(fields)) = reply else {
            panic!("no reply: {reply:?}");
        };
        assert_eq!(fields.nonce, [2; wire::NONCE_LEN]);
        assert!(probe::test_is_reply(&key, &fields));
        let reported = incoming.try_recv().expect("reported");
        assert_eq!(
            (reported.peer_cn.as_str(), reported.src),
            ("peer-b", source())
        );

        let other = probe::PairKey::from_bytes(&[9; 32]);
        let reply_bytes = wire::encode(wire::Message::ProbeReply(fields));
        for datagram in [
            probe.clone(),
            probe_bytes(&other, 3),
            reply_bytes,
            wire::encode(wire::Message::Punch),
        ] {
            assert_eq!(
                receive(&datagram, source(), &probes, &counters),
                None,
                "{datagram:02x?}"
            );
        }
        assert!(incoming.try_recv().is_err(), "nothing else is reported");
    }

    /// The incoming channel never blocks receive: with its receiver never
    /// drained, 65 answered probes all get replies and the channel holds
    /// 64; with the receiver dropped, probes are still answered.
    #[test]
    fn test_a_full_incoming_channel_drops_silently() {
        let (probes, key) = probes_with_window();
        let other = probe::PairKey::from_bytes(&[9; 32]);
        probes.answering.open("peer-c", other.clone());
        let mut incoming = probes.take_incoming().expect("the receiver");
        let counters = FastpathCounters::default();
        for n in 0..65u8 {
            let key = if n < 40 { &key } else { &other };
            assert!(
                receive(&probe_bytes(key, n), source(), &probes, &counters).is_some(),
                "probe {n}"
            );
        }
        let mut held = 0;
        while incoming.try_recv().is_ok() {
            held += 1;
        }
        assert_eq!(held, INCOMING_PROBES_MAX);

        drop(incoming);
        assert!(receive(&probe_bytes(&other, 200), source(), &probes, &counters).is_some());
    }

    /// The incoming receiver is handed out once.
    #[test]
    fn test_take_incoming_returns_the_receiver_once() {
        let probes = Probes::default();
        assert!(probes.take_incoming().is_some());
        assert!(probes.take_incoming().is_none());
    }

    /// Each reason a probe gets no answer moves its counter: a bad tag or
    /// unknown key (Bad Tag), a replay (Replay) and a full replay cache
    /// (Budget). Every well-formed probe counts as received.
    #[test]
    fn test_a_rejected_probe_is_counted_by_reason() {
        let (probes, key) = probes_with_window();
        let counters = FastpathCounters::default();
        let mut bad = probe::test_probe(&key, [1; wire::NONCE_LEN]);
        bad.tag[0] ^= 1;
        assert_eq!(
            receive(
                &wire::encode(wire::Message::Probe(bad)),
                source(),
                &probes,
                &counters
            ),
            None
        );
        for n in 0..probe::ANSWERED_NONCES_MAX as u8 {
            assert!(receive(&probe_bytes(&key, n), source(), &probes, &counters).is_some());
        }
        assert_eq!(
            receive(&probe_bytes(&key, 0), source(), &probes, &counters),
            None
        );
        assert_eq!(
            receive(&probe_bytes(&key, 250), source(), &probes, &counters),
            None
        );
        let count = |counter: FastpathCounterType| counters[counter].get_count();
        assert_eq!(count(FastpathCounterType::ZboltProbesReceived), 67);
        assert_eq!(count(FastpathCounterType::ZboltProbesDroppedBadTag), 1);
        assert_eq!(count(FastpathCounterType::ZboltProbesDroppedReplay), 1);
        assert_eq!(count(FastpathCounterType::ZboltProbesDroppedBudget), 1);
    }
}
