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
//!   egress is unencrypted, so it sends nothing but ZBOLT messages.
//! - Opening a path ([puncher]): punch runs, their cadence and window.
//!   [punch_sender] is how a running Zode's Puncher sends.
//!
//! Whether a path should be opened is the link layer's decision, not
//! ZBOLT's.

pub mod puncher;
pub mod wire;

use crate::counters::{FastpathCounterType, FastpathCounters};
use crate::prelude::*;
use crate::queues::MgmtSubstrateEgress;
use std::net::SocketAddr;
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

/// Check a datagram about to go out on the ZBOLT egress, which sends it
/// verbatim and unencrypted. Only a well-formed ZBOLT message may go: anything
/// else, ZDP bytes in particular, is refused. A Probe or ProbeReply is
/// refused too until probes are metered: the egress fails closed. Counts the
/// outcome (a punch sent, or a refusal) and returns whether the datagram may
/// be sent.
pub fn check_egress(datagram: &[u8], counters: &FastpathCounters) -> bool {
    let (counter, allowed) = match wire::decode(datagram) {
        Ok(wire::Message::Punch) => (FastpathCounterType::ZboltPunchesSent, true),
        Ok(wire::Message::Probe(_) | wire::Message::ProbeReply(_)) | Err(_) => {
            (FastpathCounterType::ZboltEgressRefused, false)
        }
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

    /// Until probes are metered, the ZBOLT egress refuses a well-formed
    /// Probe or ProbeReply: it fails closed and counts `ZBOLT Egress
    /// Refused`.
    #[test]
    fn test_check_egress_refuses_unmetered_probes() {
        for message in probe_messages() {
            let counters = FastpathCounters::default();
            assert!(
                !check_egress(&wire::encode(message), &counters),
                "{message:?}"
            );
            for (counter, value) in counters.iter() {
                let want = u64::from(counter == FastpathCounterType::ZboltEgressRefused);
                assert_eq!(value.get_count(), want, "{counter} for {message:?}");
            }
        }
    }
}
