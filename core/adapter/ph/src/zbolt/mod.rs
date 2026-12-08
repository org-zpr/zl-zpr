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
//! - Receiving ([receive]): classifying, counting and dropping a received
//!   datagram.
//! - Checking a datagram about to be sent ([check_egress]): the ZBOLT
//!   egress is unencrypted, so it sends nothing but ZBOLT messages, and
//!   every Probe and ProbeReply must fit the probe [budget] (H1).
//! - Opening a path ([puncher]): punch runs, their cadence and window.
//!   [punch_sender] is how a running Zode's Puncher sends.
//!
//! Whether a path should be opened is the link layer's decision, not
//! ZBOLT's.

pub mod budget;
pub mod puncher;
pub mod wire;

use crate::counters::{FastpathCounterType, FastpathCounters};
use crate::prelude::*;
use crate::queues::MgmtSubstrateEgress;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Receive a ZBOLT datagram: substrate ingress hands over every datagram
/// whose first byte is `ZPI_ZBOLT`, before any ZDP processing. It is counted
/// and dropped. Nothing here answers it, creates state or starts a link: a
/// punch has done its job on the sender's NAT before it arrives, and
/// probes are not answered yet.
pub fn receive(datagram: &[u8], counters: &FastpathCounters) {
    let counter = match wire::decode(datagram) {
        Ok(wire::Message::Punch) => FastpathCounterType::ZboltPunchesReceived,
        Ok(wire::Message::Probe(_)) => FastpathCounterType::ZboltProbesReceived,
        Ok(wire::Message::ProbeReply(_)) => FastpathCounterType::ZboltProbeRepliesReceived,
        Err(wire::WireError::Malformed) => FastpathCounterType::ZboltDroppedMalformed,
        Err(wire::WireError::UnknownType) => FastpathCounterType::ZboltDroppedUnknownType,
    };
    counters[counter].increment();
}

/// ZBOLT probe state a Zode keeps for its whole life, on the `Assembly`.
/// Fastpath workers share it: a probe reply is steered to whichever worker
/// its hash picks, so nothing here may be per worker.
#[derive(Debug, Default)]
pub struct Probes {
    /// The budget every Probe and ProbeReply sent passes ([check_egress]).
    pub budget: budget::ProbeBudget,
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
    let metered = |sent: FastpathCounterType| match budget.admit(dst) {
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

/// The send function a running Zode gives its [puncher::Puncher]: each call
/// enqueues one `Punch` to `dst` on the substrate egress `egress`, from the
/// local address a dial from `self_addr` to `dst` would use. It holds the
/// egress queue and the address, never the `Assembly` that owns the
/// Puncher.
pub fn punch_sender(egress: MgmtSubstrateEgress, self_addr: SocketAddr) -> puncher::SendPunch {
    Arc::new(move |dst| send_punch(&egress, self_addr, dst))
}

/// Enqueue one `Punch` to `dst` on `egress`, sent from the interface a dial
/// from `self_addr` to `dst` would use (`dial_interface`). Nothing is
/// counted here: the fastpath's [check_egress] counts the punch when it goes
/// out. A punch that cannot be sent (no route, a full queue) is logged and
/// dropped; the run's next punch is a second chance.
fn send_punch(egress: &MgmtSubstrateEgress, self_addr: SocketAddr, dst: SocketAddr) {
    let src = match crate::assembly::dial_interface(self_addr, dst) {
        Ok(src) => src,
        Err(e) => {
            debug!(target: LINK_STATE, "ZBOLT punch to {dst} not sent: no route: {e}");
            return;
        }
    };
    let mut packet = crate::mgmt::core::new_heap_packet();
    packet.put(&wire::encode(wire::Message::Punch)[..]);
    if !egress.try_enqueue_zbolt_to_addr(&dst, &src, &mut packet) {
        debug!(target: LINK_STATE, "ZBOLT punch to {dst} not sent: substrate egress queue full");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use zpr::packet_info::ZPI_ZBOLT;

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
            budget.admit(x).unwrap();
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
}
