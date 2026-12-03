//! Code which handles dispatching management packets from fastpath.

use super::core;
use crate::counters::{ManagementCounterType, ManagementCounters};
use crate::km_multiplexor;
use crate::link_state::{LinkType, ZodeEnd};
use crate::prelude::*;
use crate::queues;
use crate::zdp;
use crate::zdpr;
use strum::IntoEnumIterator;
use zpr_ext::std::num::NonZeroExt;
use zpr_ext::zerocopy::FromBytesExt;
use zpr_utils::net_defs;

/// Dispatch a management packet for a link that hasn't been established yet
///
/// This function does not block, and does not perform significant processing.
/// It merely dispatches the management packet to the correct queue.
pub fn dispatch_mgmt_packet_with_addr(
    asm: &Arc<Assembly>,
    peer_sa: SubstrateAddr,
    interface_addr: net_defs::ScopedIpAddr,
    pkt: &mut Packet,
) {
    match zdp::ZdpBaseHeader::ref_from_prefix(pkt.body()) {
        Ok((base_hdr, _)) if base_hdr.packet_type == zdp::ZdpPacketType::KeyManagement => {
            pkt.advance(std::mem::size_of::<zdp::ZdpBaseHeader>());

            // Only a Zode opens a link (zl-zipline#234), and a dialing Zode
            // marks its first handshake message (zl-zipline#250). That
            // message is answered by the return-address check
            // (zl-zipline#291) and never goes to a link already there.
            if let Some(first) = FirstMessage::parse(pkt.body(), asm.config.get().km_impl) {
                let on_link = asm
                    .peer_table
                    .lookup_peer(&peer_sa, &interface_addr)
                    .map(|id| id.get());
                return answer_first_message(asm, &peer_sa, &interface_addr, on_link, first, pkt);
            }

            // It is possible we are processing a queue of messages and we
            // have already set up a link for this source, so look it up first.
            let mut ingress_link_id = asm
                .peer_table
                .lookup_peer(&peer_sa, &interface_addr)
                .unwrap_or_zero();

            // A same-address Zode handshake whose established link has gone
            // keeps reaching its own link (gate g78 q5).
            if ingress_link_id == LINK_ID_UNKNOWN {
                ingress_link_id =
                    keying_zode_link_at(asm, &peer_sa, &interface_addr, None).unwrap_or_zero();
            }

            // Anything else from an address with no link, an adapter's dock
            // included, is refused.
            if ingress_link_id == LINK_ID_UNKNOWN {
                core::count_event(asm, ManagementCounterType::UnknownPeer);
                return;
            }

            pkt.metadata_mut().ingress_link_id = ingress_link_id;
            handle_key_management(asm, pkt);
        }

        _ => {
            core::count_event(asm, ManagementCounterType::UnknownPeer);
            return;
        }
    }
}

/// The Noise message carried in `km_body` (a KM header and its payload), or
/// an empty slice if the header is malformed or declares more bytes than
/// follow it. Both the Noise and the null KM header carry a Noise handshake:
/// `--km-impl null` only changes the label.
fn km_noise_message(km_body: &[u8]) -> &[u8] {
    match zdp::ZdpKeyManagementHeader::ref_from_prefix(km_body) {
        Ok((hdr, rest)) if hdr.is_noise() || hdr.is_null() => rest
            .get(..usize::from(hdr.message_length.get()))
            .unwrap_or(&[]),
        _ => &[],
    }
}

/// The length of a Key Management message carrying a handshake check: its
/// header and the check.
const HANDSHAKE_CHECK_MSG_LEN: usize =
    size_of::<zdp::ZdpKeyManagementHeader>() + size_of::<zdp::ZdpHandshakeCheck>();

/// The handshake check at the start of `km_body` (KM header first), if the
/// first Key Management message there is one of exactly the right length
/// (zl-zipline#291).
fn leading_handshake_check(km_body: &[u8]) -> Option<zdp::ZdpHandshakeCheck> {
    let (hdr, rest) = zdp::ZdpKeyManagementHeader::ref_from_prefix(km_body).ok()?;
    if !hdr.is_handshake_check()
        || usize::from(hdr.message_length.get()) != size_of::<zdp::ZdpHandshakeCheck>()
    {
        return None;
    }
    zdp::ZdpHandshakeCheck::read_from_prefix(rest)
        .ok()
        .map(|(check, _)| check)
}

/// What dispatch needs of a first Zode handshake message (zl-zipline#250,
/// #291): the Noise message is the dialer's ephemeral key followed by the
/// Zode marker, and may come with a handshake check in front of it.
struct FirstMessage {
    /// The handshake check in front of the Noise message, if any.
    check: Option<zdp::ZdpHandshakeCheck>,
    /// The dialer's ephemeral key, the start of the Noise message.
    ephemeral: [u8; crate::pki::NOISE_KEY_LEN],
}

impl FirstMessage {
    /// Read `km_body` (KM header first) as a first Zode handshake message:
    /// an optional handshake check, then a KM message of this Zode's type
    /// `km_impl` (Noise or null) that
    /// [crate::km_noise::starts_zode_handshake]. `None` if it is not one, so
    /// a message of another type starts no link (zl-zipline#291).
    fn parse(km_body: &[u8], km_impl: KmId) -> Option<FirstMessage> {
        let check = leading_handshake_check(km_body);
        let after_check = match check {
            Some(_) => &km_body[HANDSHAKE_CHECK_MSG_LEN..],
            None => km_body,
        };
        let (hdr, _) = zdp::ZdpKeyManagementHeader::ref_from_prefix(after_check).ok()?;
        if hdr.message_type.get() != km_impl {
            return None;
        }
        let noise = km_noise_message(after_check);
        if !crate::km_noise::starts_zode_handshake(noise) {
            return None;
        }
        Some(FirstMessage {
            check,
            ephemeral: noise[..crate::pki::NOISE_KEY_LEN].try_into().ok()?,
        })
    }
}

/// Answer a first Zode handshake message `first` in `pkt` (KM header
/// first) from substrate address `sa` on `iface` (zl-zipline#250, #291;
/// docs/ZDP.md, "Keying"). `on_link` is the link `sa` maps to, if any.
///
/// - Without a valid check, it gets a check reply and nothing else: no
///   peer-table entry, no keying work, no timer.
/// - With one, the sender has shown it receives at `sa`. The message is
///   dropped if a Zode link from `sa` is already keying (one handshake per
///   address), and refused if `sa`'s source already has
///   [config::MAX_HALF_OPEN_ZODE_LINKS_PER_SOURCE] answering links keying.
///   Otherwise the check is taken off and the Noise message starts an
///   answering link: alongside `on_link` if there is one (a redial from the
///   address of an established link, ZODE_LINKS.md rule 5, gate g78 q5),
///   or a new link.
fn answer_first_message(
    asm: &Arc<Assembly>,
    sa: &SubstrateAddr,
    iface: &net_defs::ScopedIpAddr,
    on_link: Option<LinkId>,
    first: FirstMessage,
    pkt: &mut Packet,
) {
    static REFUSAL_LOG: crate::logging::LogLimiter =
        crate::logging::LogLimiter::new(std::time::Duration::from_secs(1));

    let checked = first
        .check
        .is_some_and(|c| asm.zode_check.verify(sa, iface, &first.ephemeral, &c.check));
    if !checked {
        let reply = zdp::ZdpHandshakeCheck {
            check: asm.zode_check.make(sa, iface, &first.ephemeral),
            echo: crate::zode_check::echo(&first.ephemeral),
        };
        let event = if super::requests::send_check_reply(asm, sa, iface, &reply) {
            ManagementCounterType::ZodeCheckReplySent
        } else {
            ManagementCounterType::QueueBackpressure
        };
        core::count_event(asm, event);
        return;
    }

    if keying_zode_link_at(asm, sa, iface, None).is_some() {
        core::count_event(asm, ManagementCounterType::ZodeHandshakeAlreadyKeying);
        return;
    }
    if half_open_zode_links_from(asm, sa.ip()) >= config::MAX_HALF_OPEN_ZODE_LINKS_PER_SOURCE {
        core::count_event(asm, ManagementCounterType::ZodeHalfOpenCapRefused);
        if REFUSAL_LOG.allow() {
            warn!(target: KEY_MGMT, "refusing a Zode handshake from {sa}: its source already has {} handshakes under way (logged at most once per second, counted in ZodeHalfOpenCapRefused)", config::MAX_HALF_OPEN_ZODE_LINKS_PER_SOURCE);
        }
        return;
    }

    let started = match on_link {
        Some(link_id) => asm.answer_zode_redial(link_id),
        None => asm.start_zode_link(sa, iface, ZodeEnd::Answerer),
    };
    let link_id = match started {
        Ok(id) => id.get(),
        Err(e) => {
            core::count_event(asm, ManagementCounterType::OtherError);
            if REFUSAL_LOG.allow() {
                warn!(target: KEY_MGMT, "cannot answer a Zode handshake from {sa}: {e} (logged at most once per second)");
            }
            return;
        }
    };
    if first.check.is_some() {
        pkt.advance(HANDSHAKE_CHECK_MSG_LEN);
    }
    pkt.metadata_mut().ingress_link_id = link_id;
    handle_key_management(asm, pkt);
}

/// The link a key-management message `pkt` that arrived on `link_id`
/// belongs to (ZODE_LINKS.md rule 5, gate g78 q5), after a first Zode
/// handshake message has been answered ([answer_first_message]).
///
/// An established Zode link never re-keys, so a handshake from its address
/// is a new one: the peer restarted on its fixed port and dialed again.
/// That handshake keys on a link of its own, and while it does, later
/// messages from the address go to it, whatever has become of `link_id`
/// meanwhile (it may be closing). Anything else stays on `link_id`.
fn zode_handshake_link(
    asm: &Arc<Assembly>,
    link_id: LinkId,
    sa: &SubstrateAddr,
    iface: &net_defs::ScopedIpAddr,
) -> LinkId {
    keying_zode_link_at(asm, sa, iface, Some(link_id)).map_or(link_id, |id| id.get())
}

/// A Zode link still keying at substrate address `sa` on interface `iface`,
/// other than `except`: a same-address handshake keyed alongside an
/// established link (gate g78 q5).
fn keying_zode_link_at(
    asm: &Assembly,
    sa: &SubstrateAddr,
    iface: &net_defs::ScopedIpAddr,
    except: Option<LinkId>,
) -> Option<std::num::NonZero<LinkId>> {
    asm.peer_table
        .find(|(id, p)| {
            Some(id.get()) != except
                && p.substrate_addr == *sa
                && p.interface_addr == *iface
                && p.link_state_machine.get_link_type() == LinkType::NodeToNode
                && p.link_state_machine.get_state() == crate::link_state::LinkState::Keying
        })
        .map(|(id, _)| id)
}

/// How many Zode links this Zode is answering that are still keying from
/// the source of `ip`: its IPv4 address, or its IPv6 /64
/// ([crate::zode_check::same_source]).
// ponytail: a scan of the peer table (at most MAX_ACTIVE_LINKS entries) for
// each checked first message only, as keying_zode_link_at does; keep a
// per-source count in step with link state if it ever shows in a profile.
fn half_open_zode_links_from(asm: &Assembly, ip: std::net::IpAddr) -> usize {
    let mut count = 0;
    asm.peer_table.for_each(|(_, p)| {
        let fsm = &p.link_state_machine;
        if fsm.get_link_type() == LinkType::NodeToNode
            && fsm.zode_end() == Some(&ZodeEnd::Answerer)
            && fsm.get_state() == crate::link_state::LinkState::Keying
            && crate::zode_check::same_source(p.substrate_addr.ip(), ip)
        {
            count += 1;
        }
    });
    count
}

/// Dispatch a key-management packet `pkt` (KM header first) that arrived
/// on its ingress link, a link the source address maps to. A first Zode
/// handshake message on a Zode link is answered by [answer_first_message];
/// anything else goes to [handle_key_management] on the link
/// [zode_handshake_link] picks.
fn dispatch_km_on_link(asm: &Arc<Assembly>, pkt: &mut Packet) {
    let link_id = pkt.metadata().ingress_link_id;
    let zode_link = asm.peer_table.inspect(link_id, |p| {
        (p.link_state_machine.get_link_type() == LinkType::NodeToNode)
            .then_some((p.substrate_addr, p.interface_addr))
    });
    if let Some(Some((sa, iface))) = zode_link {
        if let Some(first) = FirstMessage::parse(pkt.body(), asm.config.get().km_impl) {
            return answer_first_message(asm, &sa, &iface, Some(link_id), first, pkt);
        }
        pkt.metadata_mut().ingress_link_id = zode_handshake_link(asm, link_id, &sa, &iface);
    }
    handle_key_management(asm, pkt);
}

/// Dispatch the given management packet.
///
/// This function does not block, and does not perform significant processing.
/// It merely dispatches the management packet to the correct queue.
pub fn dispatch_mgmt_packet_with_link(asm: &Arc<Assembly>, pkt: &mut Packet) {
    let Ok((base_hdr, rest)) = zdp::ZdpBaseHeader::ref_from_prefix(pkt.body()) else {
        core::count_event(asm, ManagementCounterType::BadStructure);
        return;
    };

    match base_hdr.packet_type {
        zdp::ZdpPacketType::KeyManagement => {
            pkt.advance(std::mem::size_of::<zdp::ZdpBaseHeader>());
            return dispatch_km_on_link(asm, pkt);
        }

        zdp::ZdpPacketType::Acknowledgement => {
            pkt.advance(std::mem::size_of::<zdp::ZdpBaseHeader>());
            return handle_acknowledgement(asm, pkt);
        }

        zdp::ZdpPacketType::Cancel => {
            pkt.advance(std::mem::size_of::<zdp::ZdpBaseHeader>());
            return handle_cancel(asm, pkt);
        }

        zdp::ZdpPacketType::Canceled => {
            pkt.advance(std::mem::size_of::<zdp::ZdpBaseHeader>());
            return handle_canceled(asm, pkt);
        }

        _ => (),
    }

    let (mgmt_hdr, _) = zdp::ZdpMgmtHeader::ref_from_prefix(rest).unwrap();

    let Some(peer_state) = asm.peer_table.get(pkt.metadata().ingress_link_id) else {
        core::count_event(asm, ManagementCounterType::PeerRemoved);
        return;
    };

    // expand sequence number and store in packet metadata
    let mut receiver = peer_state.zdpr_recv.lock().unwrap();
    let seq_num = mgmt_hdr.sequence_number.get();
    pkt.metadata_mut().seq_num = seq_num;

    // attempt to queue packet if processing is indicated by ZDPR
    if receiver.should_process_packet(seq_num) {
        let mgmt_pkt = Packet::new_with_existing_metadata(pkt.buffer().clone());
        match peer_state.mgmt_processor.try_enqueue_packet(mgmt_pkt) {
            Ok(()) => (),
            Err(queues::TryEnqueueError::Full(_mgmt_pkt)) => {
                // we were unable to queue the packet; treat it as if
                // we never received it (so, no ACK or updating ZDPR)
                core::count_event(asm, ManagementCounterType::QueueBackpressure);
                return;
            }
        }
    }

    // update ZDPR that we've accepted the packet
    let disp = receiver.process_packet(seq_num);
    count_zdpr_receiver_stats(&asm.counters.management, &mut receiver);
    drop(receiver);

    if disp.should_ack() {
        if disp.ack_is_canceled() {
            core::send_canceled(&asm, pkt.metadata().ingress_link_id, seq_num);
        } else {
            core::send_acknowledgement(&asm, pkt.metadata().ingress_link_id, seq_num);
        }
    }
}

fn handle_cancel(asm: &Assembly, pkt: &mut Packet) {
    let Ok(mgmt_hdr) = zdp::ZdpMgmtHeader::read_from_buf(pkt) else {
        core::count_event(asm, ManagementCounterType::BadStructure);
        return;
    };

    let seq_num = mgmt_hdr.sequence_number.get();
    let ingress_link_id = pkt.metadata().ingress_link_id;

    let Some(peer_state) = asm.peer_table.get(ingress_link_id) else {
        core::count_event(asm, ManagementCounterType::PeerRemoved);
        return;
    };

    let mut receiver = peer_state.zdpr_recv.lock().unwrap();
    let disp = receiver.process_cancel(seq_num);
    count_zdpr_receiver_stats(&asm.counters.management, &mut receiver);

    if disp.should_ack() {
        if disp.ack_is_canceled() {
            core::send_canceled(&asm, pkt.metadata().ingress_link_id, seq_num);
        } else {
            core::send_acknowledgement(&asm, pkt.metadata().ingress_link_id, seq_num);
        }
    }
}

fn handle_acknowledgement(asm: &Assembly, pkt: &mut Packet) {
    handle_acknowledgement_canceled_common(asm, pkt, false)
}

fn handle_canceled(asm: &Assembly, pkt: &mut Packet) {
    handle_acknowledgement_canceled_common(asm, pkt, true)
}

fn handle_acknowledgement_canceled_common(asm: &Assembly, pkt: &mut Packet, is_canceled: bool) {
    // From dispatch's point of view, acknowledgement and cancellation of a packet are
    // identical; either way, we don't care about the referenced packet any more.
    // The only difference is ultimately to the sender/canceller, who must learn whether
    // the remote canceled or processed the packet.

    let Ok(mgmt_hdr) = zdp::ZdpMgmtHeader::read_from_buf(pkt) else {
        core::count_event(asm, ManagementCounterType::BadStructure);
        return;
    };

    let seq_num = mgmt_hdr.sequence_number.get();
    let ingress_link_id = pkt.metadata().ingress_link_id;

    let Some(peer_state) = asm.peer_table.get(ingress_link_id) else {
        core::count_event(asm, ManagementCounterType::PeerRemoved);
        return;
    };
    let mut sender = peer_state.zdpr_send.lock().unwrap();

    if is_canceled {
        sender.process_canceled(seq_num);
    } else {
        sender.process_ack(seq_num);
    }
    count_zdpr_sender_stats(&asm.counters.management, &mut sender);

    // If at this point (after processing the ACK) we should not have our
    // retry timer running (because all outstanding packets have been
    // ACKed), we may be liable to restart the timer after possibly sending
    // unblocked packets.
    let old_retry_needed = sender.retry_needed();

    // We may now be unblocked and may have been blocked before;
    // try to send queued packets.
    while sender.unblock_needed() {
        let sn_pkt = sender.enqueue_next_blocked_packet();
        core::build_and_egress_packets(asm, ingress_link_id, std::iter::once(sn_pkt));
    }

    if sender.retry_needed() && !old_retry_needed {
        // We should activate / restart our retry timer.
        peer_state.zdpr_retry_timer_reset.notify_one();
    }
}

// ZPI and Base header is already gone by the time we get here.  So we expect
// to parse starting from the KeyManagement header.
fn handle_key_management(asm: &Assembly, pkt: &mut Packet) {
    let Ok(km_hdr) = zdp::ZdpKeyManagementHeader::read_from_buf(pkt) else {
        error!(target: ZDP, "KeyManagement packet arrived with unparseable header");
        core::count_event(asm, ManagementCounterType::BadStructure);
        return;
    };

    if km_hdr.is_handshake_check() {
        let body = pkt.body().get(..usize::from(km_hdr.message_length));
        return handle_check_reply(asm, pkt.metadata().ingress_link_id, body.unwrap_or(&[]));
    }

    if (km_hdr.is_noise() && asm.config.get().km_impl != KM_ID_NOISE)
        || (km_hdr.is_null() && asm.config.get().km_impl != KM_ID_NULL)
    {
        error!(
            target: KEY_MGMT,
            "KeyManagement packet type does not match KM implementation - type is {}",
            km_hdr.message_type
        );
        core::count_event(asm, ManagementCounterType::OtherError);
        return;
    }

    let km_msg_len = usize::from(km_hdr.message_length);
    if pkt.remaining() < km_msg_len {
        error!(target: KEY_MGMT, "KeyManagement packet arrived with truncated payload");
        core::count_event(asm, ManagementCounterType::BadStructure);
        return;
    }

    match km_multiplexor::handle_inbound_km_msg(
        asm,
        pkt.metadata().ingress_link_id,
        &pkt.body()[..km_msg_len],
    ) {
        Ok(()) => (),
        Err(e) => {
            error!(
                target: KEY_MGMT,
                "key management handling failed on {}: {e:?}",
                asm.formatted_link_id(pkt.metadata().ingress_link_id),
            );
            core::count_event(asm, ManagementCounterType::OtherError);
            return;
        }
    };
    return;
}

/// A Zode handshake check reply `body` (the check message's body) that
/// arrived on `link_id` (zl-zipline#291). If the link's key manager is a
/// dialer waiting for its reply to this very first message, it sends that
/// message again with the check in front
/// ([crate::km::KeyManagerStateMachine::answer_handshake_check] decides).
/// Anything else is ignored and counted.
fn handle_check_reply(asm: &Assembly, link_id: LinkId, body: &[u8]) {
    let resend = zdp::ZdpHandshakeCheck::read_from_bytes(body)
        .ok()
        .and_then(|reply| {
            let km = asm.peer_table.clone_km_manager(link_id)?;
            let first = km.answer_handshake_check(&reply.echo)?;
            Some((reply, first))
        });
    let km_impl = asm.config.get().km_impl;
    let event = match resend {
        Some((reply, first)) => {
            if super::requests::send_checked_first_message(asm, link_id, km_impl, &reply, &first) {
                return;
            }
            // ponytail: the reply is spent; the attempt ends at the keying
            // timeout and the owner redials.
            ManagementCounterType::QueueBackpressure
        }
        None => ManagementCounterType::ZodeCheckReplyIgnored,
    };
    core::count_event(asm, event);
}

/// Maps a `zdpr::SenderStat` to a `CounterType`.
fn zdpr_sender_stat_to_counter(sn_stat: zdpr::SenderStat) -> ManagementCounterType {
    match sn_stat {
        zdpr::SenderStat::InvalidAck => ManagementCounterType::BadMgmtResponse,
        zdpr::SenderStat::TooOldAck => ManagementCounterType::DroppedTooOld,
        zdpr::SenderStat::DuplicateAck => ManagementCounterType::DroppedDuplicate,
        zdpr::SenderStat::TooNewAck => ManagementCounterType::DroppedTooNew,
    }
}

/// Maps a `zdpr::ReceiverStat` to a `CounterType`.
fn zdpr_receiver_stat_to_counter(sn_stat: zdpr::ReceiverStat) -> ManagementCounterType {
    match sn_stat {
        zdpr::ReceiverStat::TooOld => ManagementCounterType::DroppedTooOld,
        zdpr::ReceiverStat::Duplicate => ManagementCounterType::DroppedDuplicate,
        zdpr::ReceiverStat::TooNew => ManagementCounterType::DroppedTooNew,
        zdpr::ReceiverStat::OutOfOrder => ManagementCounterType::OutOfOrderPacket,
    }
}

/// Pulls stats delta from `zdpr::Sender` and feeds them into the global counters.
fn count_zdpr_sender_stats<Pkt>(
    mgmt_counters: &ManagementCounters,
    sender: &mut zdpr::Sender<Pkt>,
) {
    for stat in zdpr::SenderStat::iter() {
        mgmt_counters[zdpr_sender_stat_to_counter(stat)].increase_by(sender.fetch_reset_stat(stat));
    }
}

/// Pulls stats delta from `zdpr::Receiver` and feeds them into the global counters.
fn count_zdpr_receiver_stats(mgmt_counters: &ManagementCounters, receiver: &mut zdpr::Receiver) {
    for stat in zdpr::ReceiverStat::iter() {
        mgmt_counters[zdpr_receiver_stat_to_counter(stat)]
            .increase_by(receiver.fetch_reset_stat(stat));
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
    use crate::config::PACKET_BUFFER_SIZE;
    use crate::km_cert_exchange::KmCertExchange;
    use crate::km_noise::NoiseKeypair;
    use crate::km_testdata::test::*;
    use crate::link_state::LinkType;
    use crate::peer_table::PeerState;
    use std::net::Ipv4Addr;
    use std::num::NonZero;
    use std::sync::Arc;

    /// A key-management packet carrying the Noise message `km_msg`, as the
    /// fastpath hands it to the dispatcher (ZDP base header first).
    fn km_packet(km_msg: &[u8]) -> Packet {
        let mut pkt = core::new_heap_packet();
        let km_hdr = pkt.alloc_zeroed_header::<zdp::ZdpKeyManagementHeader>();
        km_hdr.message_type = KM_ID_NOISE.into();
        km_hdr.message_length = (km_msg.len() as u16).into();
        pkt.put(km_msg);
        pkt.alloc_zeroed_header::<zdp::ZdpBaseHeader>().packet_type =
            zdp::ZdpPacketType::KeyManagement;
        pkt
    }

    /// The first Noise message of a Zode's handshake and of an adapter's.
    fn first_messages() -> (bytes::Bytes, bytes::Bytes) {
        use crate::km::KeyManagerStateMachine;
        let ca = crate::pki::TestCa::new("zode-ca");
        let (kp, certx) = crate::assembly::test::zode_link_keys(&ca, "a.zpr");
        let mut zode =
            crate::km_noise::KmNoise::new_zode(true, kp, crate::km::ZPIPair::new(1, 2), certx)
                .unwrap();
        let mut adapter = crate::km_noise::KmNoise::new(
            true,
            true,
            None,
            crate::km::ZPIPair::new(1, 2),
            KmCertExchange::new(None, Some(ca.cert.clone())),
        )
        .unwrap();
        (
            zode.reset().unwrap().unwrap(),
            adapter.reset().unwrap().unwrap(),
        )
    }

    /// zl-zipline#250, #234: only a first handshake message that carries
    /// the Zode marker opens a link; an adapter's unmarked handshake, and
    /// a message that is not a handshake at all, open nothing.
    #[test]
    fn test_only_a_first_zode_handshake_message_is_marked() {
        let (zode_msg0, adapter_msg0) = first_messages();
        assert!(crate::km_noise::starts_zode_handshake(&zode_msg0));
        assert!(!crate::km_noise::starts_zode_handshake(&adapter_msg0));
        assert!(!crate::km_noise::starts_zode_handshake(&[]));
    }

    /// Review round 2: with `--km-impl null` the Noise handshake goes out
    /// under a null KM header; the Zode marker is still recognised.
    #[test]
    fn test_zode_marker_is_found_under_a_null_km_header() {
        let (zode_msg0, _) = first_messages();
        let mut body = Vec::new();
        body.extend_from_slice(&KM_ID_NULL.to_be_bytes());
        body.extend_from_slice(&(zode_msg0.len() as u16).to_be_bytes());
        body.extend_from_slice(&zode_msg0);
        assert!(crate::km_noise::starts_zode_handshake(km_noise_message(
            &body
        )));
    }

    /// zl-zipline#250, #234: dispatching a marked first message from an
    /// unknown address creates a NodeToNode link with this Zode as the
    /// answerer. An unmarked one (an adapter's dock) is refused: no link is
    /// created and the packet is counted as from an unknown peer.
    #[tokio::test(flavor = "local")]
    async fn test_unknown_peer_marked_handshake_creates_zode_link_unmarked_is_refused() {
        let ca = crate::pki::TestCa::new("zode-ca");
        let (kp, certx) = crate::assembly::test::zode_link_keys(&ca, "relay.zpr");
        let asm = Arc::new(create_assembly(TestAssemblyBuilder {
            self_noise_keypair: Some(kp),
            certx: Some(certx),
            ..TestAssemblyBuilder::new()
        }));
        let (zode_msg0, adapter_msg0) = first_messages();
        let intf_addr = net_defs::ScopedIpAddr::V4(Ipv4Addr::new(127, 0, 0, 1).into());
        let zode_sa = SubstrateAddr::from(([127, 0, 0, 1], 4001));
        let adapter_sa = SubstrateAddr::from(([127, 0, 0, 1], 4002));

        dispatch_mgmt_packet_with_addr(
            &asm,
            zode_sa,
            intf_addr,
            &mut checked_first_message(&asm, zode_sa, intf_addr, &zode_msg0),
        );
        dispatch_mgmt_packet_with_addr(&asm, adapter_sa, intf_addr, &mut km_packet(&adapter_msg0));

        let link_type_at = |sa| {
            let id = asm.peer_table.lookup_peer(&sa, &intf_addr).unwrap();
            asm.peer_table
                .get(id.get())
                .unwrap()
                .link_state_machine
                .get_link_type()
        };
        assert_eq!(link_type_at(zode_sa), LinkType::NodeToNode);
        assert!(
            asm.peer_table
                .lookup_peer(&adapter_sa, &intf_addr)
                .is_none()
        );
        assert_eq!(
            asm.counters.management[ManagementCounterType::UnknownPeer].get_count(),
            1
        );
        let id = asm.peer_table.lookup_peer(&zode_sa, &intf_addr).unwrap();
        assert_eq!(
            asm.peer_table
                .get(id.get())
                .unwrap()
                .link_state_machine
                .zode_end(),
            Some(&crate::link_state::ZodeEnd::Answerer)
        );
    }

    /// A Zode `a.zpr` at fd5a:5052::10 with CA-signed link keys and an
    /// empty topology. Returns the assembly and the egress queue its links
    /// send through.
    fn zode_a() -> (
        Arc<Assembly>,
        crate::packet_queue::Receiver<{ PACKET_BUFFER_SIZE }>,
    ) {
        let (egress_tx, egress_rx) = crate::packet_queue::packet_queue(64);
        let ca = crate::pki::TestCa::new("zode-ca");
        let (kp, certx) = crate::assembly::test::zode_link_keys(&ca, "a.zpr");
        let mut cfg = crate::config::Config::default();
        cfg.zpr_addr = vec!["fd5a:5052::10".parse().unwrap()];
        let asm = Arc::new(create_assembly(TestAssemblyBuilder {
            self_noise_keypair: Some(kp),
            certx: Some(certx),
            config: Some(rcu::RcuBox::new(cfg)),
            mgmt_substrate_egress: Some(crate::queues::MgmtSubstrateEgress::new(egress_tx)),
            ..TestAssemblyBuilder::new()
        }));
        (asm, egress_rx)
    }

    /// [zode_a] with a topology in which `b.zpr` (fd5a:5052::9) owns its
    /// link to this Zode, plus an established Active link from b.zpr.
    /// Returns the assembly, the established link id and the egress queue
    /// the links send through.
    fn zode_with_established_link() -> (
        Arc<Assembly>,
        LinkId,
        crate::packet_queue::Receiver<{ PACKET_BUFFER_SIZE }>,
    ) {
        let (asm, egress_rx) = zode_a();
        *asm.topology.write().unwrap() = vec![crate::peer_table::test::topology_link("b.zpr")];
        let old = crate::peer_table::test::insert_zode_peer_with_verified_cn(
            &asm,
            "b.zpr",
            crate::link_state::LinkState::Active,
        );
        {
            let peer = asm.peer_table.get(old).unwrap();
            peer.link_state_machine
                .set_zode_end(ZodeEnd::Answerer)
                .unwrap();
            peer.link_state_machine.test_set_active();
        }
        (asm, old, egress_rx)
    }

    /// Deliver `km_msg` as a key-management packet that arrived on `link_id`.
    fn deliver_km_on_link(asm: &Arc<Assembly>, link_id: LinkId, km_msg: &[u8]) {
        deliver_on_link(asm, link_id, km_packet(km_msg));
    }

    /// Deliver `pkt` (ZDP base header first) as a packet that arrived on
    /// `link_id`.
    fn deliver_on_link(asm: &Arc<Assembly>, link_id: LinkId, mut pkt: Packet) {
        pkt.metadata_mut().ingress_link_id = link_id;
        dispatch_mgmt_packet_with_link(asm, &mut pkt);
    }

    /// p90 (zl-zipline#291): the first handshake message `msg0` as a dialer
    /// sends it from `sa` after a check reply from `asm` on `iface`, with
    /// the valid check in front (ZDP base header first).
    fn checked_first_message(
        asm: &Assembly,
        sa: SubstrateAddr,
        iface: net_defs::ScopedIpAddr,
        msg0: &[u8],
    ) -> Packet {
        let ephemeral = msg0[..crate::pki::NOISE_KEY_LEN].try_into().unwrap();
        let check = zdp::ZdpHandshakeCheck {
            check: asm.zode_check.make(&sa, &iface, &ephemeral),
            echo: crate::zode_check::echo(&ephemeral),
        };
        crate::mgmt::requests::checked_first_message_packet(KM_ID_NOISE, &check, msg0)
    }

    /// The links whose substrate address is that of `link_id`, other than
    /// `link_id` itself.
    fn other_links_at_same_address(asm: &Assembly, link_id: LinkId) -> Vec<LinkId> {
        let peer = asm.peer_table.get(link_id).unwrap();
        let (sa, iface) = (peer.substrate_addr, peer.interface_addr);
        drop(peer);
        let mut ids = Vec::new();
        asm.peer_table.for_each(|(id, p)| {
            if id.get() != link_id && p.substrate_addr == sa && p.interface_addr == iface {
                ids.push(id.get());
            }
        });
        ids
    }

    /// Gate g78 q5 (ZODE_LINKS.md rule 5): the owner restarted on its fixed
    /// address and dials again. The new handshake keys on a link of its own
    /// while the established link stays untouched; once the new peer's CN
    /// is verified, the new link takes over the address and the old one is
    /// dropped.
    #[tokio::test(start_paused = true)]
    async fn test_same_address_redial_replaces_link_after_cn_check() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, old, _egress) = zode_with_established_link();
                let sa = asm.peer_table.get(old).unwrap().substrate_addr;
                let iface = asm.peer_table.get(old).unwrap().interface_addr;
                let (zode_msg0, _) = first_messages();

                deliver_on_link(
                    &asm,
                    old,
                    checked_first_message(&asm, sa, iface, &zode_msg0),
                );
                let candidates = other_links_at_same_address(&asm, old);
                assert_eq!(candidates.len(), 1, "the new handshake gets its own link");
                let new = candidates[0];
                let new_fsm = || {
                    asm.peer_table
                        .get(new)
                        .unwrap()
                        .link_state_machine
                        .get_state()
                };
                assert_eq!(new_fsm(), crate::link_state::LinkState::Keying);
                assert_eq!(
                    asm.peer_table.lookup_peer(&sa, &iface).map(|id| id.get()),
                    Some(old),
                    "an unauthenticated packet must not move the address"
                );
                assert!(asm.is_link_ready(old), "the established link stays up");

                // Later handshake messages from that address reach the new link.
                deliver_km_on_link(&asm, old, &[0u8; 48]);
                assert_eq!(other_links_at_same_address(&asm, old), vec![new]);

                // Keying completes with b.zpr's verified certificate.
                crate::peer_table::test::set_verified_peer_cn(&asm, new, "b.zpr");
                asm.process_link_state_event(new, crate::link_state::LinkEvent::KeyingDone)
                    .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                assert!(asm.peer_table.get(old).is_none(), "the old link is dropped");
                assert_eq!(
                    asm.peer_table.lookup_peer(&sa, &iface).map(|id| id.get()),
                    Some(new),
                    "the new link owns the address"
                );
            })
            .await
    }

    /// Review round 1: a same-address handshake accepted for a different
    /// peer (also an owner in the topology) displaces the established link
    /// from the address, so that link is dropped rather than left Active
    /// with its packets going to the new link.
    #[tokio::test(start_paused = true)]
    async fn test_same_address_handshake_for_another_peer_drops_the_displaced_link() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, old, _egress) = zode_with_established_link();
                asm.topology
                    .write()
                    .unwrap()
                    .push(crate::peer_table::test::topology_link("c.zpr"));
                let sa = asm.peer_table.get(old).unwrap().substrate_addr;
                let iface = asm.peer_table.get(old).unwrap().interface_addr;
                let (zode_msg0, _) = first_messages();
                deliver_on_link(
                    &asm,
                    old,
                    checked_first_message(&asm, sa, iface, &zode_msg0),
                );
                let new = other_links_at_same_address(&asm, old)[0];

                crate::peer_table::test::set_verified_peer_cn(&asm, new, "c.zpr");
                asm.process_link_state_event(new, crate::link_state::LinkEvent::KeyingDone)
                    .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                assert!(
                    asm.peer_table.get(old).is_none(),
                    "the displaced link is dropped"
                );
                assert_eq!(
                    asm.peer_table.lookup_peer(&sa, &iface).map(|id| id.get()),
                    Some(new)
                );
            })
            .await
    }

    /// Review round 3 (core#105): the established link closing while the
    /// new handshake from its address is still keying does not lose the
    /// handshake. While the old link is closing (its SA cleared) and after
    /// its peer entry is gone, messages from that address reach the keying
    /// link; no adapter dock is created.
    #[tokio::test(start_paused = true)]
    async fn test_same_address_handshake_survives_the_old_link_closing() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, old, _egress) = zode_with_established_link();
                let sa = asm.peer_table.get(old).unwrap().substrate_addr;
                let iface = asm.peer_table.get(old).unwrap().interface_addr;
                let (zode_msg0, _) = first_messages();
                deliver_on_link(
                    &asm,
                    old,
                    checked_first_message(&asm, sa, iface, &zode_msg0),
                );
                let new = other_links_at_same_address(&asm, old)[0];

                // The old link starts closing: its SA is cleared first.
                asm.peer_table.clear_security_association(old).unwrap();
                deliver_km_on_link(&asm, old, &[0u8; 48]);
                assert_eq!(other_links_at_same_address(&asm, old), vec![new]);

                // Its peer entry goes; the address is unmapped.
                asm.drop_peer(old);
                assert!(asm.peer_table.lookup_peer(&sa, &iface).is_none());
                let mut pkt = km_packet(&[0u8; 48]);
                dispatch_mgmt_packet_with_addr(&asm, sa, iface, &mut pkt);
                let mut at_address = Vec::new();
                asm.peer_table.for_each(|(id, p)| {
                    if p.substrate_addr == sa && p.interface_addr == iface {
                        at_address.push(id.get());
                    }
                });
                assert_eq!(at_address, vec![new], "no adapter dock appears");
                assert_eq!(pkt.metadata().ingress_link_id, new);
            })
            .await
    }

    /// Gate g78 q5: a same-address handshake whose CN fails the acceptance
    /// check is closed, and the established link keeps the address.
    #[tokio::test(start_paused = true)]
    async fn test_same_address_refused_handshake_leaves_established_link() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, old, _egress) = zode_with_established_link();
                let sa = asm.peer_table.get(old).unwrap().substrate_addr;
                let iface = asm.peer_table.get(old).unwrap().interface_addr;
                let (zode_msg0, _) = first_messages();
                deliver_on_link(
                    &asm,
                    old,
                    checked_first_message(&asm, sa, iface, &zode_msg0),
                );
                let new = other_links_at_same_address(&asm, old)[0];

                crate::peer_table::test::set_verified_peer_cn(&asm, new, "stranger.zpr");
                asm.process_link_state_event(new, crate::link_state::LinkEvent::KeyingDone)
                    .unwrap();
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                assert!(
                    asm.peer_table.get(new).is_none(),
                    "the refused link is dropped"
                );
                assert!(asm.is_link_ready(old));
                assert_eq!(
                    asm.peer_table.lookup_peer(&sa, &iface).map(|id| id.get()),
                    Some(old)
                );
            })
            .await
    }

    /// Deliver `km_msg` as a key-management packet from substrate address
    /// `sa` on `iface`, routed as the fastpath routes it: to the link the
    /// address maps to, or as a packet from an unknown peer.
    fn deliver_km_from(
        asm: &Arc<Assembly>,
        sa: SubstrateAddr,
        iface: net_defs::ScopedIpAddr,
        km_msg: &[u8],
    ) {
        deliver_packet_from(asm, sa, iface, km_packet(km_msg));
    }

    /// Deliver `pkt` (ZDP base header first) from substrate address `sa` on
    /// `iface`, routed as the fastpath routes a packet under ZPI 0: to the
    /// link the address maps to, or as a packet from an unknown peer.
    fn deliver_packet_from(
        asm: &Arc<Assembly>,
        sa: SubstrateAddr,
        iface: net_defs::ScopedIpAddr,
        mut pkt: Packet,
    ) {
        match asm.peer_table.lookup_peer(&sa, &iface) {
            Some(link_id) => {
                pkt.metadata_mut().ingress_link_id = link_id.get();
                dispatch_mgmt_packet_with_link(asm, &mut pkt);
            }
            None => dispatch_mgmt_packet_with_addr(asm, sa, iface, &mut pkt),
        }
    }

    /// One Zode of a [dial_completes] test: its assembly, with live key
    /// managers, its substrate address and the egress queue its packets
    /// leave through.
    struct PairEnd {
        cn: &'static str,
        asm: Arc<Assembly>,
        sa: SubstrateAddr,
        egress: crate::packet_queue::Receiver<{ PACKET_BUFFER_SIZE }>,
    }

    impl PairEnd {
        /// A Zode named `cn` at ZPR address `zpr_addr` and substrate
        /// address `sa`, with link keys from `ca`, whose key-management
        /// workers run on the current `LocalSet`.
        fn start(
            ca: &crate::pki::TestCa,
            cn: &'static str,
            zpr_addr: &str,
            sa: SubstrateAddr,
        ) -> PairEnd {
            let (egress_tx, egress) = crate::packet_queue::packet_queue(4096);
            let (km_tx, km_rx) = tokio::sync::mpsc::channel(4096);
            let (sig_tx, sig_rx) = tokio::sync::mpsc::channel(4096);
            let (kp, certx) = crate::assembly::test::zode_link_keys(ca, cn);
            let cfg = crate::config::Config {
                zpr_addr: vec![zpr_addr.parse().unwrap()],
                ..Default::default()
            };
            let asm = Arc::new(create_assembly(TestAssemblyBuilder {
                self_noise_keypair: Some(kp),
                certx: Some(certx),
                config: Some(rcu::RcuBox::new(cfg)),
                mgmt_substrate_egress: Some(crate::queues::MgmtSubstrateEgress::new(egress_tx)),
                km_state: Some(km_multiplexor::KmState::new(km_tx, sig_tx)),
                ..TestAssemblyBuilder::new()
            }));
            tokio::task::spawn_local(km_multiplexor::launch_message_worker(asm.clone(), km_rx));
            tokio::task::spawn_local(km_multiplexor::launch_signal_worker(asm.clone(), sig_rx));
            PairEnd {
                cn,
                asm,
                sa,
                egress,
            }
        }

        /// The interface address this Zode receives on.
        fn iface(&self) -> net_defs::ScopedIpAddr {
            self.sa.ip().into()
        }

        /// Whether this Zode holds a keyed Zode link to substrate address
        /// `peer`.
        fn keyed_with(&self, peer: SubstrateAddr) -> bool {
            self.asm
                .peer_table
                .find(|(id, p)| {
                    p.substrate_addr == peer
                        && self
                            .asm
                            .peer_table
                            .is_security_association_established(id.get())
                })
                .is_some()
        }
    }

    /// Deliver to `to` every packet `from` has sent toward `to`'s substrate
    /// address, as the fastpath would. Packets toward any other address are
    /// discarded. Only key-management packets are delivered: once a link has
    /// keyed its packets are encrypted, which these tests do not model.
    fn forward(from: &mut PairEnd, to: &PairEnd) {
        while let Ok(mut pkt) = from.egress.try_recv(Box::new([0u8; PACKET_BUFFER_SIZE])) {
            let dst = take_egress_addr(&mut pkt).or_else(|| {
                from.asm
                    .peer_table
                    .inspect(pkt.metadata().egress_link_id, |p| p.substrate_addr)
            });
            let is_km = matches!(zdp::ZdpBaseHeader::ref_from_prefix(pkt.body()),
                Ok((hdr, _)) if hdr.packet_type == zdp::ZdpPacketType::KeyManagement);
            if dst == Some(to.sa) && is_km {
                deliver_packet_from(&to.asm, from.sa, to.iface(), pkt);
            }
        }
    }

    /// The Zode `b.zpr` (fd5a:5052::9), which owns its link to `a.zpr`
    /// (fd5a:5052::10), and `a.zpr`, whose topology names that link, both
    /// with link keys from one CA. Returns (dialer, answerer).
    fn zode_pair() -> (PairEnd, PairEnd) {
        let ca = crate::pki::TestCa::new("zode-ca");
        let dialer = PairEnd::start(
            &ca,
            "b.zpr",
            "fd5a:5052::9",
            SubstrateAddr::from(([127, 0, 0, 9], 5000)),
        );
        let answerer = PairEnd::start(
            &ca,
            "a.zpr",
            "fd5a:5052::10",
            SubstrateAddr::from(([127, 0, 0, 10], 5000)),
        );
        *answerer.asm.topology.write().unwrap() =
            vec![crate::peer_table::test::topology_link("b.zpr")];
        (dialer, answerer)
    }

    /// `dialer` dials `answerer`, and packets are moved between them in
    /// 1 ms steps of (paused) time, for at most ZODE_KEYING_TIMEOUT.
    /// `each_ms(ms, dialer, answerer)` runs before each step. True once
    /// both ends hold a keyed link to each other.
    async fn dial_completes(
        dialer: &mut PairEnd,
        answerer: &mut PairEnd,
        mut each_ms: impl FnMut(u64, &PairEnd, &PairEnd),
    ) -> bool {
        let end = ZodeEnd::Dialer {
            peer_cn: answerer.cn.to_owned(),
        };
        dialer
            .asm
            .start_zode_link(&answerer.sa, &dialer.iface(), end)
            .expect("the dialer starts its link");
        for ms in 0..crate::config::ZODE_KEYING_TIMEOUT.as_millis() as u64 {
            each_ms(ms, dialer, answerer);
            forward(dialer, answerer);
            forward(answerer, dialer);
            if dialer.keyed_with(answerer.sa) && answerer.keyed_with(dialer.sa) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        false
    }

    /// The destination of a packet sent to an address rather than on a
    /// link, taken off the packet as the fastpath takes it, or `None` for a
    /// packet on a link.
    fn take_egress_addr(pkt: &mut Packet) -> Option<SubstrateAddr> {
        if pkt.metadata().flags & crate::packet::flags::TO_ADDR == 0 {
            return None;
        }
        let addrs = crate::queues::EgressAddrs::read_from_buf(pkt).unwrap();
        Some(addrs.dst())
    }

    /// The packets queued on `egress`, as the fastpath would send them (ZDP
    /// base header first; any destination header taken off).
    fn drain(egress: &mut crate::packet_queue::Receiver<{ PACKET_BUFFER_SIZE }>) -> Vec<Packet> {
        let mut pkts = Vec::new();
        while let Ok(mut pkt) = egress.try_recv(Box::new([0u8; PACKET_BUFFER_SIZE])) {
            take_egress_addr(&mut pkt);
            pkts.push(pkt);
        }
        pkts
    }

    /// p90 (zl-zipline#291, #286): a marked first message from an unknown
    /// address, without a check, creates no link and no key-management
    /// state. Its only answer is a check reply no larger than itself.
    #[tokio::test(start_paused = true)]
    async fn test_unchecked_first_message_gets_only_a_small_reply() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, mut egress) = zode_a();
                let sa = SubstrateAddr::from(([127, 0, 0, 1], 4001));
                let iface = net_defs::ScopedIpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
                let (zode_msg0, _) = first_messages();
                let first = km_packet(&zode_msg0);
                let first_len = first.body().len();

                deliver_packet_from(&asm, sa, iface, first);
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;

                assert_eq!(asm.peer_table.len(), 0, "no link is created");
                let replies = drain(&mut egress);
                assert_eq!(replies.len(), 1, "exactly one reply");
                assert!(replies[0].body().len() <= first_len);
            })
            .await
    }

    /// p90 (zl-zipline#291): a check reply counts as sent only when it is
    /// queued; one that finds the egress queue full counts as backpressure.
    #[tokio::test(start_paused = true)]
    async fn test_check_reply_counts_only_when_queued() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, mut egress) = zode_a();
                let iface = net_defs::ScopedIpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
                let (zode_msg0, _) = first_messages();
                let mut senders =
                    (0..65u16).map(|i| SubstrateAddr::from(([127, 0, 0, 1], 4000 + i)));
                for sa in senders.by_ref().take(64) {
                    deliver_km_from(&asm, sa, iface, &zode_msg0);
                }
                let backpressure = count(&asm, ManagementCounterType::QueueBackpressure);
                deliver_km_from(&asm, senders.next().unwrap(), iface, &zode_msg0);

                assert_eq!(drain(&mut egress).len(), 64, "the queue holds 64");
                assert_eq!(count(&asm, ManagementCounterType::ZodeCheckReplySent), 64);
                assert_eq!(
                    count(&asm, ManagementCounterType::QueueBackpressure),
                    backpressure + 1
                );
            })
            .await
    }

    /// p90 (zl-zipline#291): marked first messages without a check, each
    /// from its own address, leave the peer table unchanged, and a dial
    /// still completes afterwards.
    #[tokio::test(start_paused = true)]
    async fn test_unchecked_first_messages_leave_the_peer_table_unchanged() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut dialer, mut answerer) = zode_pair();
                let (zode_msg0, _) = first_messages();
                let before = answerer.asm.peer_table.len();
                for i in 0..2000u32 {
                    let [_, _, hi, lo] = i.to_be_bytes();
                    let sa = SubstrateAddr::from(([10, 0, hi, lo], 4000));
                    deliver_km_from(&answerer.asm, sa, answerer.iface(), &zode_msg0);
                }
                assert_eq!(answerer.asm.peer_table.len(), before);
                drain(&mut answerer.egress);

                assert!(dial_completes(&mut dialer, &mut answerer, |_, _, _| {}).await);
            })
            .await
    }

    /// p90 (zl-zipline#291): a marked first message from a peer's own
    /// substrate address that the peer did not send, arriving again every
    /// second, does not stop the peer's dial from completing.
    #[tokio::test(start_paused = true)]
    async fn test_first_messages_the_peer_did_not_send_do_not_stop_its_dial() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut dialer, mut answerer) = zode_pair();
                let dialer_sa = dialer.sa;
                let completed = dial_completes(&mut dialer, &mut answerer, |ms, _, answerer| {
                    if ms % 1000 == 0 {
                        let (other_msg0, _) = first_messages();
                        deliver_km_from(&answerer.asm, dialer_sa, answerer.iface(), &other_msg0);
                    }
                })
                .await;
                assert!(completed);
            })
            .await
    }

    /// The count of management counter `counter` on `asm`.
    fn count(asm: &Assembly, counter: ManagementCounterType) -> u64 {
        asm.counters.management[counter].get_count()
    }

    /// p90 (zl-zipline#291): a dial completes through the check round trip.
    /// The answerer answers the first message with one check reply and
    /// starts its link only for the first message sent again with the
    /// check.
    #[tokio::test(start_paused = true)]
    async fn test_dial_completes_through_the_check_round_trip() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut dialer, mut answerer) = zode_pair();
                assert!(dial_completes(&mut dialer, &mut answerer, |_, _, _| {}).await);
                let replies = ManagementCounterType::ZodeCheckReplySent;
                assert_eq!(count(&answerer.asm, replies), 1);
                let ignored = ManagementCounterType::ZodeCheckReplyIgnored;
                assert_eq!(count(&dialer.asm, ignored), 0);
            })
            .await
    }

    /// p90 (zl-zipline#291): handshake messages that cannot be read,
    /// arriving from the peer's own substrate address at both ends
    /// throughout a dial, are dropped and counted, and the dial completes.
    #[tokio::test(start_paused = true)]
    async fn test_unreadable_handshake_messages_do_not_stop_a_dial() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut dialer, mut answerer) = zode_pair();
                let completed =
                    dial_completes(&mut dialer, &mut answerer, |_, dialer, answerer| {
                        deliver_km_from(&dialer.asm, answerer.sa, dialer.iface(), &[7u8; 64]);
                        deliver_km_from(&answerer.asm, dialer.sa, answerer.iface(), &[7u8; 64]);
                    })
                    .await;
                assert!(completed);
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                let unreadable = ManagementCounterType::KmMessageUnreadable;
                assert!(count(&dialer.asm, unreadable) > 0);
                assert!(count(&answerer.asm, unreadable) > 0);
            })
            .await
    }

    /// p90 (zl-zipline#291, #286): a first message whose check was made
    /// for another source port (or is otherwise not valid here) starts
    /// nothing and gets a fresh check reply, no larger than itself.
    #[tokio::test(start_paused = true)]
    async fn test_first_message_with_a_wrong_check_gets_a_new_check_reply() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, mut egress) = zode_a();
                let sa = SubstrateAddr::from(([127, 0, 0, 1], 4001));
                let other_port = SubstrateAddr::from(([127, 0, 0, 1], 4002));
                let iface = net_defs::ScopedIpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
                let (zode_msg0, _) = first_messages();
                let first = checked_first_message(&asm, other_port, iface, &zode_msg0);
                let first_len = first.body().len();

                deliver_packet_from(&asm, sa, iface, first);

                assert_eq!(asm.peer_table.len(), 0, "no link is created");
                let replies = drain(&mut egress);
                assert_eq!(replies.len(), 1);
                assert!(replies[0].body().len() <= first_len);
                let reply = check_in(&replies[0]).expect("a check reply");
                let ephemeral = zode_msg0[..crate::pki::NOISE_KEY_LEN].try_into().unwrap();
                assert!(asm.zode_check.verify(&sa, &iface, &ephemeral, &reply.check));
                assert_eq!(reply.echo, crate::zode_check::echo(&ephemeral));
            })
            .await
    }

    /// The handshake check `pkt` (ZDP base header first) starts with, if
    /// any.
    fn check_in(pkt: &Packet) -> Option<zdp::ZdpHandshakeCheck> {
        leading_handshake_check(&pkt.body()[size_of::<zdp::ZdpBaseHeader>()..])
    }

    /// p90 (zl-zipline#291): a first message from the address of an
    /// established Zode link (a redial) needs the check too. Without one it
    /// gets a check reply, starts no link, and the established link keeps
    /// its address.
    #[tokio::test(start_paused = true)]
    async fn test_redial_from_an_established_address_needs_the_check() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, old, mut egress) = zode_with_established_link();
                let (sa, iface) = {
                    let peer = asm.peer_table.get(old).unwrap();
                    (peer.substrate_addr, peer.interface_addr)
                };
                let (zode_msg0, _) = first_messages();
                deliver_km_on_link(&asm, old, &zode_msg0);

                assert!(other_links_at_same_address(&asm, old).is_empty());
                let replies = drain(&mut egress);
                assert_eq!(replies.len(), 1);
                assert!(check_in(&replies[0]).is_some());
                assert!(asm.is_link_ready(old), "the established link stays up");
                assert_eq!(
                    asm.peer_table.lookup_peer(&sa, &iface).map(|id| id.get()),
                    Some(old)
                );
            })
            .await
    }

    /// p90 (zl-zipline#291): a checked first message from an address whose
    /// handshake is already keying is dropped, never fed to that link.
    #[tokio::test(start_paused = true)]
    async fn test_checked_first_message_to_a_keying_address_is_dropped() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, _egress) = zode_a();
                let sa = SubstrateAddr::from(([127, 0, 0, 1], 4001));
                let iface = net_defs::ScopedIpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
                let (msg0, _) = first_messages();
                deliver_packet_from(
                    &asm,
                    sa,
                    iface,
                    checked_first_message(&asm, sa, iface, &msg0),
                );
                assert_eq!(asm.peer_table.len(), 1);

                let (again, _) = first_messages();
                deliver_packet_from(
                    &asm,
                    sa,
                    iface,
                    checked_first_message(&asm, sa, iface, &again),
                );
                assert_eq!(asm.peer_table.len(), 1);
                let already = ManagementCounterType::ZodeHandshakeAlreadyKeying;
                assert_eq!(count(&asm, already), 1);
            })
            .await
    }

    /// p90 (zl-zipline#291): a checked first message under another key
    /// management type than this Zode's (`--km-impl`) starts no link, so it
    /// takes no slot under the per-source cap.
    #[tokio::test(start_paused = true)]
    async fn test_first_message_of_another_km_type_starts_no_link() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, _egress) = zode_a();
                let sa = SubstrateAddr::from(([127, 0, 0, 1], 4001));
                let iface = net_defs::ScopedIpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
                let (msg0, _) = first_messages();
                let ephemeral = msg0[..crate::pki::NOISE_KEY_LEN].try_into().unwrap();
                let check = zdp::ZdpHandshakeCheck {
                    check: asm.zode_check.make(&sa, &iface, &ephemeral),
                    echo: crate::zode_check::echo(&ephemeral),
                };
                let null_km =
                    crate::mgmt::requests::checked_first_message_packet(KM_ID_NULL, &check, &msg0);
                deliver_packet_from(&asm, sa, iface, null_km);
                assert_eq!(asm.peer_table.len(), 0);
            })
            .await
    }

    /// p90 (zl-zipline#291): a checked first message whose Noise message is
    /// shorter than its header declares starts no link, so the message
    /// sent again whole from the same address still does.
    #[tokio::test(start_paused = true)]
    async fn test_truncated_checked_first_message_starts_no_link() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, _egress) = zode_a();
                let sa = SubstrateAddr::from(([127, 0, 0, 1], 4001));
                let iface = net_defs::ScopedIpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
                let (msg0, _) = first_messages();
                let mut truncated = checked_first_message(&asm, sa, iface, &msg0);
                let noise_at = size_of::<zdp::ZdpBaseHeader>() + HANDSHAKE_CHECK_MSG_LEN;
                let (noise_hdr, _) = zdp::ZdpKeyManagementHeader::mut_from_prefix(
                    &mut truncated.body_mut()[noise_at..],
                )
                .unwrap();
                noise_hdr.message_length = (msg0.len() as u16 + 1).into();
                deliver_packet_from(&asm, sa, iface, truncated);
                assert_eq!(asm.peer_table.len(), 0, "no link for a truncated message");

                deliver_packet_from(
                    &asm,
                    sa,
                    iface,
                    checked_first_message(&asm, sa, iface, &msg0),
                );
                assert_eq!(asm.peer_table.len(), 1, "the whole message starts a link");
            })
            .await
    }

    /// Deliver a checked first message from each of `sources` (one port
    /// apiece) to `asm` on `iface`. Returns the links that start.
    fn checked_dials(
        asm: &Arc<Assembly>,
        iface: net_defs::ScopedIpAddr,
        sources: &[SubstrateAddr],
    ) -> Vec<LinkId> {
        let mut started = Vec::new();
        for sa in sources {
            let (msg0, _) = first_messages();
            deliver_packet_from(
                asm,
                *sa,
                iface,
                checked_first_message(asm, *sa, iface, &msg0),
            );
            if let Some(id) = asm.peer_table.lookup_peer(sa, &iface) {
                started.push(id.get());
            }
        }
        started
    }

    /// p90 (zl-zipline#291): one IPv4 source keeps at most
    /// MAX_HALF_OPEN_ZODE_LINKS_PER_SOURCE answering links keying, whatever
    /// its ports; one more is refused. Another source is unaffected, and a
    /// slot frees when one of the links leaves `Keying`.
    #[tokio::test(start_paused = true)]
    async fn test_half_open_links_per_ipv4_source_are_capped() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, _egress) = zode_a();
                let iface = net_defs::ScopedIpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
                let cap = config::MAX_HALF_OPEN_ZODE_LINKS_PER_SOURCE;
                let ports: Vec<SubstrateAddr> = (0..=cap as u16)
                    .map(|i| SubstrateAddr::from(([192, 0, 2, 7], 5000 + i)))
                    .collect();

                let started = checked_dials(&asm, iface, &ports);
                assert_eq!(started.len(), cap, "the one over the cap is refused");
                let refused = ManagementCounterType::ZodeHalfOpenCapRefused;
                assert_eq!(count(&asm, refused), 1);

                let other = SubstrateAddr::from(([192, 0, 2, 8], 5000));
                assert_eq!(checked_dials(&asm, iface, &[other]).len(), 1);

                asm.peer_table
                    .get(started[0])
                    .unwrap()
                    .link_state_machine
                    .test_set_active();
                let last = ports[cap];
                assert_eq!(checked_dials(&asm, iface, &[last]).len(), 1, "a slot freed");
            })
            .await
    }

    /// p90 (zl-zipline#291): one IPv6 /64 is one source, whatever the
    /// addresses in it.
    #[tokio::test(start_paused = true)]
    async fn test_half_open_links_per_ipv6_64_are_capped() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, _egress) = zode_a();
                let iface = net_defs::ScopedIpAddr::from(
                    "2001:db8:9::1".parse::<std::net::Ipv6Addr>().unwrap(),
                );
                let cap = config::MAX_HALF_OPEN_ZODE_LINKS_PER_SOURCE;
                let in_64: Vec<SubstrateAddr> = (0..=cap as u16)
                    .map(|i| SubstrateAddr::from(([0x2001, 0xdb8, 1, 2, 0, 0, i, 1], 5000)))
                    .collect();
                assert_eq!(checked_dials(&asm, iface, &in_64).len(), cap);

                let next_64 = SubstrateAddr::from(([0x2001, 0xdb8, 1, 3, 0, 0, 0, 1], 5000));
                assert_eq!(checked_dials(&asm, iface, &[next_64]).len(), 1);
            })
            .await
    }

    /// p90 (zl-zipline#291): a dialer's checked first message that finds
    /// its egress queue full counts as backpressure.
    #[tokio::test(start_paused = true)]
    async fn test_checked_first_message_dropped_by_a_full_queue_is_counted() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut dialer, answerer) = zode_pair();
                let end = ZodeEnd::Dialer {
                    peer_cn: answerer.cn.to_owned(),
                };
                dialer
                    .asm
                    .start_zode_link(&answerer.sa, &dialer.iface(), end)
                    .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                let sent = drain(&mut dialer.egress);
                let msg0 = km_noise_message(&sent[0].body()[size_of::<zdp::ZdpBaseHeader>()..]);
                let ephemeral = msg0[..crate::pki::NOISE_KEY_LEN].try_into().unwrap();

                let egress = &dialer.asm.mgmt_substrate_egress;
                while egress.try_enqueue_packet(LINK_ID_UNKNOWN, &mut core::new_heap_packet()) {}
                let backpressure = count(&dialer.asm, ManagementCounterType::QueueBackpressure);
                let reply = zdp::ZdpHandshakeCheck {
                    check: [1; 16],
                    echo: crate::zode_check::echo(&ephemeral),
                };
                deliver_packet_from(
                    &dialer.asm,
                    answerer.sa,
                    dialer.iface(),
                    crate::mgmt::requests::check_reply_packet(&reply),
                );
                assert_eq!(
                    count(&dialer.asm, ManagementCounterType::QueueBackpressure),
                    backpressure + 1
                );
            })
            .await
    }

    /// p90 (zl-zipline#291): a dialer answers a check reply for its first
    /// message by sending that message again, unchanged, with the check in
    /// front. A reply whose echo is not its own is ignored and counted.
    #[tokio::test(start_paused = true)]
    async fn test_dialer_answers_a_check_reply_with_its_first_message() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (mut dialer, answerer) = zode_pair();
                let end = ZodeEnd::Dialer {
                    peer_cn: answerer.cn.to_owned(),
                };
                dialer
                    .asm
                    .start_zode_link(&answerer.sa, &dialer.iface(), end)
                    .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                let sent = drain(&mut dialer.egress);
                let msg0 =
                    km_noise_message(&sent[0].body()[size_of::<zdp::ZdpBaseHeader>()..]).to_vec();
                let ephemeral = msg0[..crate::pki::NOISE_KEY_LEN].try_into().unwrap();

                let stray = zdp::ZdpHandshakeCheck {
                    check: [1; 16],
                    echo: [2; 16],
                };
                let check_reply = crate::mgmt::requests::check_reply_packet;
                deliver_packet_from(
                    &dialer.asm,
                    answerer.sa,
                    dialer.iface(),
                    check_reply(&stray),
                );
                assert!(drain(&mut dialer.egress).is_empty());
                let ignored = ManagementCounterType::ZodeCheckReplyIgnored;
                assert_eq!(count(&dialer.asm, ignored), 1);

                let reply = zdp::ZdpHandshakeCheck {
                    check: [1; 16],
                    echo: crate::zode_check::echo(&ephemeral),
                };
                deliver_packet_from(
                    &dialer.asm,
                    answerer.sa,
                    dialer.iface(),
                    check_reply(&reply),
                );
                let resent = drain(&mut dialer.egress);
                assert_eq!(resent.len(), 1);
                let km_body = &resent[0].body()[size_of::<zdp::ZdpBaseHeader>()..];
                let first = FirstMessage::parse(km_body, KM_ID_NOISE).expect("a first message");
                assert_eq!(first.check.map(|c| c.check), Some(reply.check));
                assert_eq!(
                    km_noise_message(&km_body[HANDSHAKE_CHECK_MSG_LEN..]),
                    &msg0[..]
                );
            })
            .await
    }

    /// Gate g120 (ZODE_LINKS.md rules 3 and 6): the owner b.zpr dials
    /// before this Zode's topology names the link, so the link is refused
    /// at KeyingDone. The refused link stays Closing until its Terminate
    /// ack wait ends, and its cleanup clears its SA before its peer entry
    /// goes. The owner's redial from the same address, in that window,
    /// must start a link of its own rather than reach the dying link.
    #[tokio::test(start_paused = true)]
    async fn test_redial_after_refusal_starts_a_new_link() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, _egress) = zode_a();
                let sa = SubstrateAddr::from(([127, 0, 0, 1], 4001));
                let iface = net_defs::ScopedIpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
                let state_of = |id: LinkId| {
                    asm.peer_table
                        .get(id)
                        .unwrap()
                        .link_state_machine
                        .get_state()
                };

                let (dial0, _) = first_messages();
                deliver_packet_from(
                    &asm,
                    sa,
                    iface,
                    checked_first_message(&asm, sa, iface, &dial0),
                );
                let refused = asm.peer_table.lookup_peer(&sa, &iface).unwrap().get();
                crate::peer_table::test::set_verified_peer_cn(&asm, refused, "b.zpr");
                asm.process_link_state_event(refused, crate::link_state::LinkEvent::KeyingDone)
                    .unwrap();
                assert_eq!(state_of(refused), crate::link_state::LinkState::Closing);
                asm.peer_table.clear_security_association(refused).unwrap();

                // The topology now names the link, and b.zpr redials.
                *asm.topology.write().unwrap() =
                    vec![crate::peer_table::test::topology_link("b.zpr")];
                let (redial0, _) = first_messages();
                deliver_packet_from(
                    &asm,
                    sa,
                    iface,
                    checked_first_message(&asm, sa, iface, &redial0),
                );
                let redial = asm.peer_table.lookup_peer(&sa, &iface).map(|id| id.get());
                assert_ne!(redial, Some(refused), "the redial reaches the refused link");
                let redial = redial.expect("the redial starts a link");
                assert_eq!(state_of(redial), crate::link_state::LinkState::Keying);
            })
            .await
    }

    /// zl-zipline#264 "No roaming": a link's peer substrate address is the
    /// one it keyed with. A handshake from another source address, even one
    /// for the same peer, does not move the established link there: it
    /// starts a link of its own at the new address, which has to key and
    /// pass its own CN check, and the established link keeps its address.
    #[tokio::test(start_paused = true)]
    async fn test_a_packet_from_another_address_never_moves_a_link() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, old, _egress) = zode_with_established_link();
                let (sa, iface) = {
                    let peer = asm.peer_table.get(old).unwrap();
                    (peer.substrate_addr, peer.interface_addr)
                };
                let moved = SubstrateAddr::new(sa.ip(), sa.port() + 1);

                let (zode_msg0, adapter_msg0) = first_messages();
                deliver_km_from(&asm, moved, iface, &adapter_msg0);
                assert!(
                    asm.peer_table.lookup_peer(&moved, &iface).is_none(),
                    "an unmarked message from the new address opens nothing"
                );
                deliver_packet_from(
                    &asm,
                    moved,
                    iface,
                    checked_first_message(&asm, moved, iface, &zode_msg0),
                );
                let new = asm
                    .peer_table
                    .lookup_peer(&moved, &iface)
                    .expect("the new address gets a link of its own")
                    .get();
                assert_ne!(new, old);
                assert_eq!(
                    asm.peer_table
                        .get(new)
                        .unwrap()
                        .link_state_machine
                        .get_state(),
                    crate::link_state::LinkState::Keying
                );

                assert_eq!(asm.peer_table.get(old).unwrap().substrate_addr, sa);
                assert_eq!(
                    asm.peer_table.lookup_peer(&sa, &iface).map(|id| id.get()),
                    Some(old),
                    "the established link still owns its address"
                );
            })
            .await
    }

    /// An unmarked key-management message on an established Zode link
    /// opens no new handshake.
    #[tokio::test(start_paused = true)]
    async fn test_unmarked_km_on_established_zode_link_opens_nothing() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (asm, old, _egress) = zode_with_established_link();
                let (_, adapter_msg0) = first_messages();
                deliver_km_on_link(&asm, old, &adapter_msg0);
                assert!(other_links_at_same_address(&asm, old).is_empty());
            })
            .await
    }

    // Ensure that this old issue is fixed:
    // https://github.com/org-zpr/zpr-core/issues/929
    #[tokio::test(flavor = "local")]
    async fn test_duplicate_no_tether_packet_no_crash() {
        let mut asm = create_assembly(TestAssemblyBuilder::new());
        asm.self_noise_keypair = Some(NoiseKeypair::generate());
        asm.certx = Some(KmCertExchange::new_from_pem(ADAPTER_CERT_DATA, CA_CERT_DATA).unwrap());
        let aasm = Arc::new(asm);

        let buf1 = Box::new([0u8; PACKET_BUFFER_SIZE]);
        let mut pkt1 = Packet::new(buf1, 64);

        // write ZDP base header
        let hdr = pkt1.alloc_zeroed_header::<zdp::ZdpBaseHeader>();
        hdr.packet_type = zdp::ZdpPacketType::KeyManagement;

        let buf2 = Box::new([0u8; PACKET_BUFFER_SIZE]);
        let mut pkt2 = Packet::new(buf2, 64);

        let hdr = pkt2.alloc_zeroed_header::<zdp::ZdpBaseHeader>();
        hdr.packet_type = zdp::ZdpPacketType::KeyManagement;

        let peer_sa = SubstrateAddr::from(([127, 0, 0, 1], 1234));
        let intf_addr = net_defs::ScopedIpAddr::V4(Ipv4Addr::new(127, 0, 0, 1).into());

        dispatch_mgmt_packet_with_addr(&aasm, peer_sa, intf_addr, &mut pkt1);
        dispatch_mgmt_packet_with_addr(&aasm, peer_sa, intf_addr, &mut pkt2);

        // If we get here we didn't crash!
        assert!(true);
    }

    // Ensure we don't drop mgmt packets due to a full internal queue
    // after ZDPR-acking them.  (Old bug)
    #[tokio::test(flavor = "local")]
    async fn test_no_post_ack_queue_drops() {
        let mut tab = TestAssemblyBuilder::new();
        let (egress_send, mut egress_recv) = crate::packet_queue::packet_queue(1);
        tab.mgmt_substrate_egress = Some(crate::queues::MgmtSubstrateEgress::new(egress_send));
        let asm = Arc::new(create_assembly(tab));

        let peer_sa = SubstrateAddr::from(([127, 0, 0, 1], 1234));
        let intf_addr = net_defs::ScopedIpAddr::V4(Ipv4Addr::new(127, 0, 0, 1).into());
        let peer_entry = asm.peer_table.vacant_entry().unwrap();
        let (mp_outq_out, mut mp_outq_in) = tokio::sync::oneshot::channel();
        let peer_state = PeerState::new(
            peer_entry.key(),
            LinkType::NodeToNode,
            peer_sa,
            intf_addr,
            move |q| {
                mp_outq_out.send(q).unwrap();
                std::future::pending()
            },
        );
        let mut mp_outq = mp_outq_in.try_recv().unwrap();
        let link_id = peer_entry.insert(peer_state);

        let mut num_acked = 0;

        let peer_state = asm.peer_table.get(link_id.get()).unwrap();
        let mut zdpr_send = peer_state.zdpr_send.lock().unwrap();

        // first, check that all packets we get acks for get placed in the mgmt queue
        loop {
            // we expect not to be blocked here; we exit the loop once we no longer receive an ACK
            let zdpr::EnqueueResult::Sent(sn, pkt) =
                zdpr_send.enqueue_packet(build_discard_packet(link_id))
            else {
                panic!("test error; ZDPR window full");
            };
            set_sequence_number(sn, pkt);
            dispatch_mgmt_packet_with_link(&asm, pkt);

            // we should keep getting ACKs until the mgmt queue gets full
            let Ok(ack_pkt) = egress_recv.try_recv(Box::new([0u8; 256])) else {
                // once we're blocked, no need to keep sending packets, the test is done!
                break;
            };

            validate_packet(&ack_pkt, zdp::ZdpPacketType::Acknowledgement, sn);
            num_acked += 1;
            zdpr_send.process_ack(sn);

            // if the bug is present, we'll always get ACKs and never block
            // despite the mgmt queue filling up
            assert_eq!(
                num_acked,
                mp_outq.len(),
                "packet was acknowledged but never sent to mgmt"
            );
        }

        assert_eq!(
            num_acked,
            mp_outq.max_capacity(),
            "test error; didn't fill mgmt queue"
        );

        // drain the queue
        while let Ok(_) = mp_outq.try_recv() {}

        // finally, confirm that retrying the blocked packet results in it ending up on the queue
        assert!(zdpr_send.retry_needed());
        zdpr_send.age_retries().for_each(drop);
        for (sn, pkt) in zdpr_send.retry_packets() {
            set_sequence_number(sn, pkt);
            dispatch_mgmt_packet_with_link(&asm, pkt);
            mp_outq
                .try_recv()
                .expect("should have received retried packet on mgmt queue");
        }
    }

    fn build_discard_packet(ingress_link_id: NonZero<LinkId>) -> Packet {
        let mut pkt = core::new_heap_packet();
        pkt.metadata_mut().ingress_link_id = ingress_link_id.get();
        let _mgmt_hdr = pkt.alloc_zeroed_header::<zdp::ZdpMgmtHeader>();
        let base_hdr = pkt.alloc_zeroed_header::<zdp::ZdpBaseHeader>();
        base_hdr.packet_type = zdp::ZdpPacketType::Discard;
        pkt
    }

    fn set_sequence_number(sn: SeqNum, pkt: &mut Packet) {
        let (_base_hdr, rest) = zdp::ZdpBaseHeader::mut_from_prefix(pkt.body_mut()).unwrap();
        let (mgmt_hdr, _) = zdp::ZdpMgmtHeader::mut_from_prefix(rest).unwrap();
        mgmt_hdr.sequence_number = sn.into();
    }

    fn validate_packet(pkt: &Packet, expected_type: zdp::ZdpPacketType, expected_sn: SeqNum) {
        let (base_hdr, rest) = zdp::ZdpBaseHeader::ref_from_prefix(pkt.body()).unwrap();
        assert_eq!(base_hdr.packet_type, expected_type);
        let (mgmt_hdr, _) = zdp::ZdpMgmtHeader::read_from_prefix(rest).unwrap();
        assert_eq!(mgmt_hdr.sequence_number.get(), expected_sn);
    }
}
