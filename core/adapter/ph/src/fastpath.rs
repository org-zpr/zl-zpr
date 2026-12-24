//! Fastpath operations.
//!
//! General rule: no fastpath operation may block.
//! This implies that all functions here must be non-async.

use crate::adapter_tables::EltEntry;
use crate::batch_io::BatchIoEngine;
use crate::classifier::{self, ClassifierResult};
use crate::counters::{Aggregate, FastpathCounterType, FastpathCounters};
use crate::defs::Direction;
use crate::forwarding_tables;
use crate::km::{Codec, KmTransportSA};
use crate::km_noise::NOISE_PADLEN;
use crate::prelude::*;
use crate::queues::{AdapterManager, MgmtDispatch, TryEnqueueError};
use crate::two_way_queue;
use crate::zdp;
use crate::zdp_ll;
use crate::{compress, km};
use blake3;
use classifier::{IPv4Header, IPv6Header};
use ip4sum;
use std::net::SocketAddr;
use std::time::SystemTime;
use zpr_ext::std::num::NonZeroExt;
use zpr_ext::zerocopy::*;
use zpr_utils::net_defs;

#[cfg(debug_assertions)]
/// This table is used to track whether a flow ever switches from one worker
/// to another (indicating potential for out-of-order packets) -- meaning
/// our packet steerer isn't steering correctly.  This is used only in debug mode.
const ACTOR_PACKET_FLOW_TRACKER: std::sync::LazyLock<dashmap::DashMap<(LinkId, StreamId), usize>> =
    std::sync::LazyLock::new(|| dashmap::DashMap::new());

#[derive(Clone, Copy)]
pub struct FastpathWorkerConfig {
    pub batch_io_engine: &'static BatchIoEngine,
    pub buffer_count: usize,
    pub batch_size: usize,

    /// Security Testing: node corrupts forwarded ICMP echo requests.
    #[cfg(feature = "enable-security-testing")]
    pub mangle_forwarded_pings: bool,

    /// Security Testing: force old-style unkeyed A2A MICVs.
    #[cfg(feature = "enable-security-testing")]
    pub unkeyed_a2a_micv: bool,

    /// Security Testing: recompute the A2A MICV after mangling (vs. reuse it).
    #[cfg(feature = "enable-security-testing")]
    pub recompute_micvs: bool,
}

pub struct QueuedEgressPacket {
    pub pkt: Packet,
    pub dst: std::net::SocketAddr,
    pub src: net_defs::ScopedIpAddr,
}

pub struct FastpathWorker {
    pub config: FastpathWorkerConfig,
    pub worker_index: usize,
    pub asm: Arc<Assembly>,
    pub buffers: Vec<PacketBuffer>,
    pub batch_counters: FastpathCounters,

    pub return_q: two_way_queue::ReturnQueue<PacketBuffer>,
    pub adapter_manager: AdapterManager,
    pub mgmt_dispatch: MgmtDispatch,

    pub actor_input_q: Vec<Packet>,
    pub substrate_egress_q: Vec<QueuedEgressPacket>,

    /// The visa service's clock as this Zode estimates it
    /// (`Assembly::vs_clock`), in milliseconds since the UNIX epoch
    /// ([forwarding_tables::unix_ms]), read once per wakeup
    /// ([FastpathWorker::refresh_clock]) for the per-packet visa-expiry
    /// check (zl-zipline#274). A visa's expiry is an absolute time on the
    /// visa service's clock, so it is compared with that clock, not this
    /// Zode's own (zl-zipline#281).
    pub now_ms: u64,
}

impl FastpathWorker {
    pub fn new(config: FastpathWorkerConfig, worker_index: usize, asm: Arc<Assembly>) -> Self {
        let buffers =
            vec![Box::new([0u8; config::PACKET_BUFFER_SIZE]) as Box<[_]>; config.buffer_count];

        let return_q = two_way_queue::ReturnQueue::new();
        let adapter_manager = asm.adapter_manager_factory.make(&return_q);
        let mgmt_dispatch = asm.mgmt_dispatch_factory.make(&return_q);
        let batch_counters = Default::default();
        let now_ms = forwarding_tables::unix_ms(asm.vs_clock.now());

        {
            let mut fastpaths_vec = asm.counters.fastpaths.lock().unwrap();
            while fastpaths_vec.len() <= worker_index {
                fastpaths_vec.push(FastpathCounters::default());
            }
        }

        Self {
            config,
            worker_index,
            asm,
            buffers,
            batch_counters,

            return_q,
            adapter_manager,
            mgmt_dispatch,

            actor_input_q: Vec::with_capacity(config.buffer_count),
            substrate_egress_q: Vec::with_capacity(config.buffer_count),

            now_ms,
        }
    }

    /// Read the visa service's clock, as this Zode estimates it
    /// (`Assembly::vs_clock`, zl-zipline#281), into
    /// [FastpathWorker::now_ms]. Called once per wakeup, so the clock is
    /// read once per batch, not once per packet; the expiry check is late
    /// by at most one loop iteration.
    pub fn refresh_clock(&mut self) {
        self.now_ms = forwarding_tables::unix_ms(self.asm.vs_clock.now());
    }

    /// Drop a packet and count the drop with the given reason.
    pub fn drop_and_count(&mut self, pkt: Packet, reason: impl Into<FastpathCounterType>) {
        let reason = reason.into();
        debug!(target: DATAPATH, "dropping packet because {reason}");
        self.buffers.push(pkt.destroy());
        self.batch_counters[reason].increment();
    }

    pub fn get_fresh_packets(&mut self, n: usize, dest: &mut Vec<Packet>) -> usize {
        let nbufs = std::cmp::min(self.buffers.len(), n);

        dest.extend(
            self.buffers
                .drain(self.buffers.len() - nbufs..)
                .rev()
                .map(|buf| Packet::new(buf, config::DEFAULT_MESSAGE_HEADROOM)),
        );

        nbufs
    }

    /// Process packet ingressing from the specified address.
    pub fn substrate_ingress(
        &mut self,
        peer_sa: &SubstrateAddr,
        interface_addr: &net_defs::ScopedIpAddr,
        mut pkt: Packet,
    ) {
        // A datagram under the ZPI reserved for ZBOLT is not ZDP: it goes to
        // ZBOLT before the peer lookup, and ZDP never sees it (docs/ZBOLT.md).
        if pkt.body().first() == Some(&ZPI_ZBOLT) {
            return self.zbolt_ingress(peer_sa, interface_addr, pkt);
        }

        // Lookup peer by its substrate address.
        pkt.metadata_mut().ingress_link_id = self
            .asm
            .peer_table
            .lookup_peer(peer_sa, interface_addr)
            .unwrap_or_zero();

        // Read, but do not remove the ZPI header
        let Ok((zpi_hdr, _)) = zdp::ZdpZpiHeader::read_from_prefix(&pkt.body()) else {
            self.drop_and_count(pkt, FastpathCounterType::BadStructure);
            return;
        };

        // Decrypt the packet, per its ZPI header and security association (if any)
        if let Err(err) = decrypt(&self.asm, zpi_hdr, &mut pkt) {
            self.drop_and_count(pkt, err);
            return;
        }

        // Watch out -- may not be secure
        maybe_capture(
            &self.asm,
            Direction::Inbound,
            &mut pkt,
            &self.batch_counters,
        );

        // now pop the ZPI off the packet. We've already checked it.
        if zdp::ZdpZpiHeader::read_from_buf(&mut pkt).is_err() {
            self.drop_and_count(pkt, FastpathCounterType::BadStructure);
            return;
        }

        // If we weren't able to match this packet to an existing link,
        // send it off to be processed as a potential new link.
        if pkt.metadata().ingress_link_id == LINK_ID_UNKNOWN {
            match self.mgmt_dispatch.try_dispatch_mgmt_packet_with_addr(
                peer_sa,
                interface_addr,
                pkt,
            ) {
                Ok(()) => self.batch_counters[FastpathCounterType::DispatchedToMgmt].increment(),
                Err(TryEnqueueError::Full(pkt)) => {
                    self.drop_and_count(pkt, FastpathCounterType::QueueBackpressure)
                }
            }
            return;
        }

        let Ok(base_hdr) = zdp::ZdpBaseHeader::read_from_buf(&mut pkt) else {
            return self.drop_and_count(pkt, FastpathCounterType::BadStructure);
        };

        // In ZPI zero only KM messages are allowed (well, and ZPR ARP which we don't support yet)
        // Can be overridden (FOR TESTING ONLY) in the flags.
        if zpi_hdr.zpi == ZPI_0 && base_hdr.packet_type != zdp::ZdpPacketType::KeyManagement {
            warn!(
                target: DATAPATH,
                "ingress: {}: ZPI 0 only allows key management messages, not {:?}",
                self.asm.formatted_link_id(pkt.metadata().ingress_link_id),
                base_hdr.packet_type
            );
            self.drop_and_count(pkt, FastpathCounterType::OtherError);
            return;
        }

        // enqueue non-transit packets with the management processor
        if base_hdr.packet_type != zdp::ZdpPacketType::TransitPacket {
            // TODO: should we peel off the ZDP header here??
            // (instead of this silly code to restore it?)
            *pkt.alloc_zeroed_header() = base_hdr;
            match self.mgmt_dispatch.try_dispatch_mgmt_packet_with_link(pkt) {
                Ok(()) => self.batch_counters[FastpathCounterType::DispatchedToMgmt].increment(),
                Err(TryEnqueueError::Full(pkt)) => {
                    self.drop_and_count(pkt, FastpathCounterType::QueueBackpressure)
                }
            }
            return;
        }

        let Ok(per_flow_hdr) = zdp::ZdpPerFlowHeader::read_from_buf(&mut pkt) else {
            return self.drop_and_count(pkt, FastpathCounterType::BadStructure);
        };

        let ingress_stream_id: StreamId = per_flow_hdr.stream_id.into();
        pkt.metadata_mut().ingress_stream_id = ingress_stream_id;

        // in debug builds, track which worker this actor traffic came in on
        // ensure a given flow isn't hopping between workers (potentially
        // resulting in out-of-order packets)
        #[cfg(debug_assertions)]
        if let Some(old_index) = ACTOR_PACKET_FLOW_TRACKER.insert(
            (
                pkt.metadata().ingress_link_id,
                pkt.metadata().ingress_stream_id,
            ),
            self.worker_index,
        ) {
            if old_index != self.worker_index {
                self.batch_counters[FastpathCounterType::ActorPacketsOutOfOrder].increment();
            }
        }

        self.forward(pkt);
    }

    /// Process uncompressed packet from the actor.
    /// The packet will be compressed, or trigger a Bind request.
    pub fn actor_output(&mut self, mut pkt: Packet) {
        pkt.metadata_mut().ingress_link_id = LOCAL_ACTOR_LINK_ID;
        pkt.metadata_mut().ingress_lane_id = self.worker_index as u8;

        // determine five tuple
        let (metadata, body) = pkt.metadata_mut_and_body_mut();
        let classification = match classifier::classify(metadata.five_tuple_mut(), body) {
            Ok(cls) => cls,
            Err(_why) => {
                self.drop_and_count(pkt, FastpathCounterType::InPacksDrop);
                return;
            }
        };

        match classification {
            ClassifierResult::OK { .. } | ClassifierResult::UnclassifiedL4 => (),

            ClassifierResult::FirstFragment | ClassifierResult::SubsequentFragment => {
                // TODO: handle fragments!
                self.drop_and_count(pkt, FastpathCounterType::InPacksDrop);
                return;
            }

            ClassifierResult::NonIP => {
                // should never happen; TUN doesn't deal in non-IP
                self.drop_and_count(pkt, FastpathCounterType::InPacksDrop);
                return;
            }
        }

        let ttl_expired = decrement_ttl(&mut pkt);
        if ttl_expired == true {
            error!(target: DATAPATH,"Packet dropped becuase TTL reached 0");
            self.drop_and_count(pkt, FastpathCounterType::TtlExpired);
            return;
        }

        // The receiving Zode drops a packet that opens a TCP connection on a
        // stream for replies. So such a packet ends a reply entry left by an
        // earlier connection with the same addresses and ports, finds no
        // entry below, and is bound as a new flow (zl-zipline#384). If a
        // reply's pending bind completes between this step and the lookup
        // below, this one packet is still lost, and TCP's retry ends the entry.
        if classification.is_opening() {
            let five_tuple = pkt.metadata().five_tuple();
            if self.asm.elt.remove_active_reply(five_tuple) {
                debug!(target: DATAPATH, "TCP opening ends the reply stream entry for {five_tuple}");
            }
        }

        self.actor_output_post_classify(pkt, /* allow_bind_request */ true);
    }

    /// Post-classification portion of `actor_output` function.  Used for
    /// re-injecting already-classified packets e.g.  which were held
    /// awaiting bind.  `allow_bind_request` should be `true` for "real"
    /// packets; `false` for packets re-injected from mgmt plane after
    /// fulfilling a bind request (so as to prevent the theoretical
    /// possibility of a packet loop).
    pub fn actor_output_post_classify(&mut self, mut pkt: Packet, allow_bind_request: bool) {
        // lookup five tuple in ELT
        let five_tuple = *pkt.metadata().five_tuple(); // TODO: convince borrow checker we don't need to copy this out
        let Some(entry) = self.asm.elt.get(&five_tuple) else {
            if !allow_bind_request {
                // avoid the (all-but purely theoretical) chance of a packet loop,
                // when this is initiated due to a requeue from bind setup code
                self.drop_and_count(pkt, FastpathCounterType::OtherError);
                return;
            }

            // issue bind request
            match self.adapter_manager.try_request_tether_id(pkt) {
                Ok(()) => self.batch_counters[FastpathCounterType::ActorSlowpath].increment(),
                Err(TryEnqueueError::Full(pkt)) => {
                    self.drop_and_count(pkt, FastpathCounterType::QueueBackpressure)
                }
            }

            return;
        };

        match &*entry {
            EltEntry::Active(pep) => {
                // compute A2A MAC
                // TODO: use actual A2A SAID
                let a2a_said: A2aSaid = 0;
                let a2a_mac_size = zdp::ZDP_A2A_MAC_SIZE; // TODO: may be smaller depending on A2A SAID
                let mut a2a_mac = [0u8; zdp::ZDP_A2A_MAC_SIZE];

                // Compute a2a_micv
                // If the a2a_micv_key is present, use it to compute the keyed hash of the packet body
                // If not present, use the unkeyed hash of the packet body
                let a2a_micv = match pep.a2a_micv_key {
                    #[cfg(feature = "enable-security-testing")]
                    Some(_) if self.config.unkeyed_a2a_micv => blake3::hash(pkt.body()),
                    Some(micv_key) => blake3::keyed_hash(&micv_key, pkt.body()),
                    None => blake3::hash(pkt.body()),
                };
                // SECURITY: truncating BLAKE3 is safe
                a2a_mac[..a2a_mac_size].copy_from_slice(&a2a_micv.as_bytes()[..a2a_mac_size]);

                // compress packet
                compress::compress(
                    pep.compression_mode,
                    five_tuple.l3_type,
                    five_tuple.l4_protocol,
                    &mut pkt,
                );

                // append A2A MAC
                pkt.put(&a2a_mac[..a2a_mac_size]);
                pkt.alloc_zeroed_header::<zdp::ZdpA2aHeader>().a2a_said = a2a_said;

                pkt.metadata_mut().ingress_stream_id = pep.tether_id;

                drop(entry);

                // forward packet on
                self.forward(pkt);
            }

            EltEntry::Pending(..) => {
                drop(entry);

                // Bind request pending; drop this packet
                self.drop_and_count(pkt, FastpathCounterType::DroppedAwaitingBind);
            }
        }
    }

    /// Forward compressed packet.
    pub fn forward(&mut self, mut pkt: Packet) {
        let egress_link_id;
        let egress_stream_id;

        // Scoped so the peer-table and stream-table guards are released
        // before the packet moves on.
        {
            let Some(ingress_peer_state) = self.asm.peer_table.get(pkt.metadata().ingress_link_id)
            else {
                self.drop_and_count(pkt, FastpathCounterType::UnknownPeer);
                return;
            };

            let Some(pep) = ingress_peer_state.pft.get(pkt.metadata().ingress_stream_id) else {
                drop(ingress_peer_state);
                self.drop_and_count(pkt, FastpathCounterType::UnknownStreamId);
                return;
            };

            // TODO: policy enforcement

            // A J11 rebind may swap the entry's target at any moment:
            // `target` reads the expiry and the next hop of one binding.
            let (expires_ms, next_hop) = pep.target();
            egress_link_id = next_hop.0;
            egress_stream_id = next_hop.1;

            // A quarantined entry (zl-zipline#282) has an expiry at the
            // UNIX epoch, which no granted visa has: its stream was
            // removed while this packet looked it up, so it is unknown
            // now, not expired.
            if expires_ms == 0 {
                drop(pep);
                drop(ingress_peer_state);
                self.drop_and_count(pkt, FastpathCounterType::UnknownStreamId);
                return;
            }

            // Visa expiry, on every packet at every hop (zl-zipline#274):
            // a stream stops when its visa does, whenever it was bound.
            // Dropped silently, like an unknown stream ID.
            if self.now_ms >= expires_ms {
                drop(pep);
                drop(ingress_peer_state);
                self.drop_and_count(pkt, FastpathCounterType::VisaExpired);
                return;
            }

            // Security Testing: if this is a transit stream (in from one
            // peer and out to another, neither of them this node's own
            // actor), corrupt forwarded ICMP echo requests to prove the
            // A2A MICV catches a malicious node. Both are Zode links.
            #[cfg(feature = "enable-security-testing")]
            if self.config.mangle_forwarded_pings
                && !ingress_peer_state.is_internal()
                && self
                    .asm
                    .peer_table
                    .get(egress_link_id)
                    .is_some_and(|p| !p.is_internal())
            {
                self.security_testing_mangle_ping(&mut pkt, pep.visa_id());
            }
        }

        if egress_link_id == LOCAL_ACTOR_LINK_ID {
            self.actor_input(egress_stream_id, pkt);
        } else {
            let per_flow_hdr = pkt.alloc_zeroed_header::<zdp::ZdpPerFlowHeader>();
            per_flow_hdr.stream_id = egress_stream_id.into();

            let base_hdr = pkt.alloc_zeroed_header::<zdp::ZdpBaseHeader>();
            base_hdr.packet_type = zdp::ZdpPacketType::TransitPacket;

            pkt.metadata_mut().egress_link_id = egress_link_id;

            self.substrate_egress(pkt);
        }
    }

    /// Security Testing: acting as a malicious node, corrupt the payload of
    /// a forwarded ICMP echo request and recompute its A2A MICV using a key we
    /// (the node) are not supposed to possess. If the receiving adapter enforces
    /// a real keyed MICV, our forged key will not match and it will drop the
    /// packet; with an unkeyed MICV the forgery succeeds.
    #[cfg(feature = "enable-security-testing")]
    fn security_testing_mangle_ping(&self, pkt: &mut Packet, visa_id: VisaId) {
        const PWNED: &[u8] = b"YOU HAVE BEEN PWNED";

        let a2a_hdr_len = std::mem::size_of::<zdp::ZdpA2aHeader>();
        let mac_len = zdp::ZDP_A2A_MAC_SIZE;

        // Pull the five-tuple, compression mode, and the egress adapter's A2A
        // public key out of the visa. (Either adapter's key would do.)
        let (five_tuple, compression_mode, peer_a2a_pubkey) = {
            let visa_table = self.asm.visa_table.read().unwrap();
            let Some(visa) = visa_table.get(visa_id) else {
                return;
            };
            match visa.get_tc() {
                Some(tc) => (
                    *tc.five_tuple(),
                    tc.compression_mode(),
                    visa.get_egress_a2a_dh_pubkey(),
                ),
                // A forward-only visa (a Zode relay's) names no flow and no
                // A2A key, so guess the flow as an attacker on the path
                // could: a ping from the visa's previous hop to its next
                // hop. That holds when both are the endpoint Zodes (zb -
                // relay - zc); if the guess is wrong, the ping is left alone.
                // ICMP has no port compression, so the mode is 0.
                None => {
                    let (Some(prev_hop), Ok(next_hop)) =
                        (visa.prev_hop(), visa_table.get_visa_next_hop_addr(visa_id))
                    else {
                        return;
                    };
                    let l3_type = L3Type::new_from_addr(&prev_hop);
                    let l4_protocol = match l3_type {
                        L3Type::Ipv4 => net_defs::ip_number::ICMP,
                        _ => net_defs::ip_number::IPV6_ICMP,
                    };
                    (
                        crate::defs::FiveTuple::new(
                            l3_type,
                            prev_hop.into(),
                            next_hop,
                            l4_protocol,
                            0,
                            0,
                        ),
                        0,
                        None,
                    )
                }
            }
        };

        // We only handle ICMP echo requests (IPv4 or IPv6).
        let is_v4_icmp = five_tuple.l3_type == L3Type::Ipv4
            && five_tuple.l4_protocol == net_defs::ip_number::ICMP;
        let is_v6_icmp = five_tuple.l3_type == L3Type::Ipv6
            && five_tuple.l4_protocol == net_defs::ip_number::IPV6_ICMP;
        if !is_v4_icmp && !is_v6_icmp {
            return;
        }

        let body_len = pkt.body().len();
        if body_len < a2a_hdr_len + mac_len {
            return;
        }
        let compressed = &pkt.body()[a2a_hdr_len..body_len - mac_len];

        // Expand a throwaway copy so we can (a) confirm it's an echo request and
        // (b) compute the MICV over the same bytes the receiver will.
        let mut temp = Packet::new(
            Box::new([0u8; config::PACKET_BUFFER_SIZE]) as PacketBuffer,
            config::DEFAULT_MESSAGE_HEADROOM,
        );
        temp.put(compressed);
        if compress::expand(compression_mode, &five_tuple, &mut temp).is_err() {
            return; // not a well-formed packet; leave it alone
        }

        // Locate the ICMP header in the expanded packet and pick the echo-request
        // type for this family. (IPv4 header length is variable; the IPv6 header
        // is a fixed 40 bytes, and our ping carries no extension headers.)
        let (icmp_off, echo_type) = if is_v4_icmp {
            (((temp.body()[0] & 0x0f) as usize) * 4, 8u8)
        } else {
            (40, 128u8)
        };
        let echo_data_off = icmp_off + 8; // ICMP echo header: type/code/csum/id/seq
        if temp.body().len() < echo_data_off {
            return;
        }
        // Echo Request is type 8 (v4) / 128 (v6), code 0.
        if temp.body()[icmp_off] != echo_type || temp.body()[icmp_off + 1] != 0 {
            return;
        }
        let echo_data_len = temp.body().len() - echo_data_off;
        if echo_data_len < PWNED.len() {
            return; // not enough room; leave the packet alone
        }

        // Overwrite the echo payload in the real packet -- this is the mangle.
        let mac_start = body_len - mac_len;
        let echo_start = mac_start - echo_data_len;
        pkt.body_mut()[echo_start..echo_start + PWNED.len()].copy_from_slice(PWNED);

        if !self.config.recompute_micvs {
            // Leave the original MICV in place. A receiver whose MICV actually
            // covers the payload will reject this regardless of keying -- which
            // is what proves the MICV covers the payload and not just a prefix.
            warn!(
                target: DATAPATH,
                "SECURITY TESTING: mangled forwarded ping (visa {visa_id}, kept original MICV)"
            );
            return;
        }

        // Recompute the MICV over the mangled packet and forge the trailer.
        // With --security-testing-unkeyed-a2a-micv, forge with the unkeyed hash
        // (which needs no secret and will pass an unkeyed verifier).
        temp.body_mut()[echo_data_off..echo_data_off + PWNED.len()].copy_from_slice(PWNED);
        let keyed = peer_a2a_pubkey.is_some() && !self.config.unkeyed_a2a_micv;
        let forged_micv = if keyed {
            let pubkey = peer_a2a_pubkey.unwrap();
            // DH between our node key and the adapter's public key, which
            // yields the WRONG shared secret.
            let shared = self.asm.a2a_dh_keypair.diffie_hellman(&pubkey);
            let micv_key = blake3::derive_key(zdp::ZDP_A2A_MICV_KEY_CONTEXT, shared.as_bytes());
            blake3::keyed_hash(&micv_key, temp.body())
        } else {
            blake3::hash(temp.body())
        };
        pkt.body_mut()[mac_start..].copy_from_slice(&forged_micv.as_bytes()[..mac_len]);

        warn!(
            target: DATAPATH,
            "SECURITY TESTING: mangled forwarded ping (visa {visa_id}, recomputed MICV, keyed={keyed})"
        );
    }

    /// Send a compressed actor packet to the actor.
    /// The packet will be decompressed according to the given stream ID.
    pub fn actor_input(
        &mut self,
        tether_id: StreamId, // TODO: should we keep this in metadata? or per-flow header?
        mut pkt: Packet,
    ) {
        // extract A2A MAC
        let Ok(a2a_hdr) = zdp::ZdpA2aHeader::read_from_buf(&mut pkt) else {
            self.drop_and_count(pkt, FastpathCounterType::BadStructure);
            return;
        };

        if a2a_hdr.a2a_said != 0 {
            todo!("A2A SAID");
        }

        let a2a_mac_size = zdp::ZDP_A2A_MAC_SIZE; // TODO: checksum may be shorter depending on A2A SA

        if pkt.body().len() < a2a_mac_size {
            self.drop_and_count(pkt, FastpathCounterType::BadStructure);
            return;
        }
        let mut a2a_mac = [0u8; zdp::ZDP_A2A_MAC_SIZE];
        a2a_mac[..a2a_mac_size].copy_from_slice(&pkt.body()[pkt.body().len() - a2a_mac_size..]);
        pkt.shrink_by(a2a_mac_size);

        // Look up the PEP in the DLT and expand the compressed packet.
        //
        // The DLT ID can be stale by now. `forward` copied it out of the PFT
        // before this lookup, and in between the node can unbind the stream
        // (type 13) and a new bind can reuse the freed slot; DLT IDs have no
        // quarantine. The reused slot has a new ID, so a stale ID misses the
        // table and the packet is dropped as `UnknownStreamId`
        // (zl-zipline#367).
        //
        // Only once the slot's generation has wrapped (see `SlotIds`) does a
        // stale ID name another flow (zl-zipline#283). Then the packet is
        // expanded with the other flow's classifier and checked with its
        // key. That is safe: `expand` refuses a body too short for that
        // classifier (dropped as `BadStructure`), and a body it does expand
        // fails the MICV check below unless it expands to exactly the
        // original packet, because the MICV covers the original flow's
        // addresses and ports and is keyed with its A2A key. A packet that
        // passes both is then checked against the new flow's classifier,
        // because compression does not rebuild everything a classifier
        // names: an ICMP type or code stays in the body, so a stale ICMP
        // packet for the same A2A peer and addresses expands unchanged and
        // passes the MICV. Any failure drops the packet, so it is never
        // delivered unless the new flow's classifier admits it.
        let Some(pep) = self.asm.dlt.get(tether_id) else {
            self.drop_and_count(pkt, FastpathCounterType::UnknownStreamId);
            return;
        };

        if compress::expand(pep.tc.compression_mode(), pep.tc.five_tuple(), &mut pkt).is_err() {
            drop(pep);
            return self.drop_and_count(pkt, FastpathCounterType::BadStructure);
        }

        // check A2A MAC
        // TODO: use actual A2A SAID
        // Compute a2a_micv
        // If the a2a_micv_key is present, use it to compute the keyed hash of the packet body
        // If not present, use the unkeyed hash of the packet body
        let a2a_micv = match pep.a2a_micv_key {
            #[cfg(feature = "enable-security-testing")]
            Some(_) if self.config.unkeyed_a2a_micv => blake3::hash(pkt.body()),
            Some(micv_key) => blake3::keyed_hash(&micv_key, pkt.body()),
            None => blake3::hash(pkt.body()),
        };
        if a2a_micv.as_bytes()[..a2a_mac_size] != a2a_mac[..a2a_mac_size] {
            drop(pep);
            return self.drop_and_count(pkt, FastpathCounterType::MicvFailure);
        }

        // Deliver only what this stream's classifier admits (see above).
        let Some((five_tuple, classification)) = pep
            .tc
            .classify_packet(pep.tc.five_tuple().l3_type, pkt.body())
        else {
            drop(pep);
            return self.drop_and_count(pkt, FastpathCounterType::ClassifierMismatch);
        };

        // Lock order: the DLT guard is released before `reply_refusal` takes
        // an ELT guard, so the two are never held together.
        let is_request = pep.tc.is_request();
        drop(pep);

        // Every stream not marked as for requests gets the reply checks.
        if !is_request && let Some(reason) = self.reply_refusal(&five_tuple, &classification) {
            return self.drop_and_count(pkt, reason);
        }

        // Every check has passed. Record a UDP request before it is delivered,
        // so that the bind of its reply finds it (zl-zipline#384). Keep this
        // last: a dropped packet must never be recorded.
        if is_request && five_tuple.l4_protocol == net_defs::ip_number::UDP {
            self.asm.received_udp_requests.record(&five_tuple);
        }

        // queue decapsulated packet for send to actor
        self.actor_input_q.push(pkt);
    }

    /// Why a packet from a stream for replies must not be delivered, or
    /// `None` if it may be.  `five_tuple` and `classification` are the
    /// packet's own ([crate::tc::Ip5TupleTc::classify_packet]).
    ///
    /// A visa for replies lets a service answer its clients, on any client
    /// port.  This check, on the receiving host, is what limits it to
    /// answers, whatever the sending Zode does:
    /// - TCP: a packet that opens a connection is refused.  No state is
    ///   kept, so an idle connection is not affected.
    /// - UDP: a packet is refused unless this host has a stream bound under
    ///   an unexpired visa for requests for exactly the reverse flow
    ///   ([FastpathWorker::has_live_request]).
    ///
    /// Other protocols, ICMP among them, have no role and are not checked.
    fn reply_refusal(
        &self,
        five_tuple: &crate::defs::FiveTuple,
        classification: &ClassifierResult,
    ) -> Option<FastpathCounterType> {
        match five_tuple.l4_protocol {
            net_defs::ip_number::TCP if classification.is_opening() => {
                Some(FastpathCounterType::ReplyStreamTcpOpening)
            }
            net_defs::ip_number::UDP if !self.has_live_request(&five_tuple.reverse()) => {
                Some(FastpathCounterType::ReplyStreamUdpUnrequested)
            }
            _ => None,
        }
    }

    /// Whether this host has a stream bound under an unexpired visa for
    /// requests for exactly the flow `five_tuple`.
    ///
    /// The expiry is read from the stream's PFT entry, as
    /// [FastpathWorker::forward] does for each packet sent on it: an ELT entry
    /// outlives its visa until the sweep withdraws the stream, and the sweep
    /// enforces nothing (zl-zipline#274).
    fn has_live_request(&self, five_tuple: &crate::defs::FiveTuple) -> bool {
        // No ELT guard is held past this line.
        let Some(stream_id) = self.asm.elt.active_request_stream(five_tuple) else {
            return false;
        };
        self.asm
            .peer_table
            .get(LOCAL_ACTOR_LINK_ID)
            .is_some_and(|actor| {
                actor
                    .pft
                    .get(stream_id)
                    .is_some_and(|pep| self.now_ms < pep.target().0)
            })
    }

    /// Egress a ZDP packet on the given link ID, according to the given ZPI.
    /// The ZPI header will be added to the packet. A packet marked
    /// `TO_ADDR` goes to the address it names instead
    /// ([Self::substrate_egress_to_addr]), and one also marked `ZBOLT` is a
    /// ZBOLT datagram, sent verbatim ([Self::zbolt_egress]).
    pub fn substrate_egress(&mut self, mut pkt: Packet) {
        if pkt.metadata().flags & crate::packet::flags::TO_ADDR != 0 {
            return self.substrate_egress_to_addr(pkt);
        }
        let link_id = pkt.metadata().egress_link_id;

        let (dest_sa, src_intf) = match substrate_egress_common(
            &self.asm,
            link_id,
            &mut pkt,
            &self.batch_counters,
        ) {
            Ok(Some((dest_sa, src_intf))) => (dest_sa, src_intf),
            Ok(None) => {
                self.drop_and_count(pkt, FastpathCounterType::PeerRemoved);
                return;
            }
            Err(err) => {
                error!(target: DATAPATH, "egress: {}: encryption error: {err}", self.asm.formatted_link_id(link_id));
                self.drop_and_count(pkt, FastpathCounterType::EncryptionFailure);
                return;
            }
        };

        assert!(!dest_sa.ip().is_unspecified());
        assert!(!src_intf.ip().is_unspecified());

        // queue packet for send via substrate
        self.substrate_egress_q.push(QueuedEgressPacket {
            pkt,
            dst: dest_sa,
            src: src_intf,
        });
    }

    /// Egress a packet that names its own destination in an
    /// [crate::queues::EgressAddrs] header and belongs to no link. A ZBOLT
    /// datagram ([crate::queues::MgmtSubstrateEgress::try_enqueue_zbolt_to_addr])
    /// goes to [Self::zbolt_egress]. Anything else must be key management
    /// ([crate::queues::MgmtSubstrateEgress::try_enqueue_to_addr]): it goes
    /// out under ZPI 0 with the null checksum, as key management on a link
    /// does, and anything but key management is dropped, since ZPI 0 carries
    /// nothing else.
    fn substrate_egress_to_addr(&mut self, mut pkt: Packet) {
        let Ok(addrs) = crate::queues::EgressAddrs::read_from_buf(&mut pkt) else {
            return self.drop_and_count(pkt, FastpathCounterType::BadStructure);
        };
        if pkt.metadata().flags & crate::packet::flags::ZBOLT != 0 {
            return self.zbolt_egress(pkt, addrs.dst(), addrs.src());
        }
        let is_km = matches!(zdp::ZdpBaseHeader::ref_from_prefix(pkt.body()),
            Ok((hdr, _)) if hdr.packet_type == zdp::ZdpPacketType::KeyManagement);
        if !is_km {
            return self.drop_and_count(pkt, FastpathCounterType::BadStructure);
        }
        encap_zpi(&self.asm, LINK_ID_UNKNOWN, ZPI_0, &mut pkt);
        maybe_capture(
            &self.asm,
            Direction::Outbound,
            &mut pkt,
            &self.batch_counters,
        );
        encrypt_null(&mut pkt);
        self.substrate_egress_q.push(QueuedEgressPacket {
            pkt,
            dst: addrs.dst(),
            src: addrs.src(),
        });
    }

    /// Receive a ZBOLT datagram from `peer_sa` that arrived on
    /// `interface_addr`. If ZBOLT answers it (a ProbeReply to a Probe), the
    /// reply overwrites the datagram in its own buffer, which is the same
    /// length by construction, and goes back to `peer_sa` from
    /// `interface_addr` through [Self::zbolt_egress], the same guard and
    /// budget as every probe. Otherwise the buffer returns to the pool.
    fn zbolt_ingress(
        &mut self,
        peer_sa: &SubstrateAddr,
        interface_addr: &net_defs::ScopedIpAddr,
        mut pkt: Packet,
    ) {
        let reply =
            crate::zbolt::receive(pkt.body(), *peer_sa, &self.asm.probes, &self.batch_counters);
        let Some(reply) = reply else {
            self.buffers.push(pkt.destroy());
            return;
        };
        let reply = crate::zbolt::wire::encode(reply);
        if reply.len() != pkt.body().len() {
            // Never happens (a reply is a probe's size); drop, never panic.
            return self.drop_and_count(pkt, FastpathCounterType::ZboltEgressRefused);
        }
        pkt.body_mut().copy_from_slice(&reply);
        self.zbolt_egress(pkt, *peer_sa, *interface_addr);
    }

    /// Egress a ZBOLT datagram to `dst`, from `src`
    /// ([crate::queues::MgmtSubstrateEgress::try_enqueue_zbolt_to_addr]). It
    /// goes out verbatim: no ZPI header, no encryption or checksum, and no
    /// capture, which assumes ZDP. This is the one unencrypted send path that
    /// carries no ZDP, so ZBOLT checks the bytes first: anything that is not
    /// a ZBOLT message is refused, and a Probe or ProbeReply must fit the
    /// probe budget (docs/ZBOLT.md).
    fn zbolt_egress(&mut self, pkt: Packet, dst: SubstrateAddr, src: net_defs::ScopedIpAddr) {
        let allowed = crate::zbolt::check_egress(
            pkt.body(),
            dst.ip(),
            &self.asm.probes.budget,
            &self.batch_counters,
        );
        if !allowed {
            debug!(target: DATAPATH, "refusing a ZBOLT egress packet: not a ZBOLT message, or over the probe budget");
            self.buffers.push(pkt.destroy());
            return;
        }
        self.substrate_egress_q
            .push(QueuedEgressPacket { pkt, dst, src });
    }

    pub fn substrate_egress_packets_queued(&self) -> bool {
        !self.substrate_egress_q.is_empty()
    }

    pub fn aggregate(&mut self) {
        self.asm.counters.fastpaths.lock().unwrap()[self.worker_index]
            .aggregate(&self.batch_counters);
        self.batch_counters.clear();
    }
}

/// Add the ZPI header to a packet.
pub fn encap_zpi(_asm: &Assembly, _link_id: LinkId, zpi: Zpi, pkt: &mut Packet) {
    pkt.alloc_zeroed_header::<zdp::ZdpZpiHeader>().zpi = zpi;
}

/// Offer a packet to be captured by the packet capture facility.
/// The packet must be a complete ZDP message.
/// Despite the &mut borrow, the packet will return materially unchanged.
/// (It will have a link-layer header temporarily added to it.)
pub fn maybe_capture(
    asm: &Assembly,
    dir: Direction,
    pkt: &mut Packet,
    batch_counters: &FastpathCounters,
) {
    maybe_capture_batch(asm, dir, [pkt], batch_counters)
}

/// Batch packet capture.
pub fn maybe_capture_batch<'a>(
    asm: &'a Assembly,
    dir: Direction,
    pkts: impl IntoIterator<Item = &'a mut Packet>,
    batch_counters: &FastpathCounters,
) {
    if !asm.flow_control.program_exists() {
        return;
    }

    let capture_time = SystemTime::now();

    let mut num_captured: usize = 0;
    let mut num_filtered: usize = 0;

    let mut pkts_iter = pkts.into_iter();

    for pkt in &mut pkts_iter {
        // Copies packet body into capture queue after adding direction to beginning of packet
        let ll_hdr = pkt.alloc_zeroed_header::<zdp_ll::ZdpLinkP2P>();
        ll_hdr.direction = zdp_ll::encode_direction(dir);

        // FIXME: ideally, take an RCU reference to the program once on function entry
        let caplen = asm.flow_control.check_packet(pkt.body()) as usize;
        if caplen > 0 {
            let res = asm
                .capture_queue
                .try_enqueue_packet(pkt, capture_time, caplen);

            // remove direction indicator from beginning of packet
            pkt.advance(std::mem::size_of::<zdp_ll::ZdpLinkP2P>());

            // Checks to see if the packet enqueue was successful
            match res {
                Ok(()) => num_captured += 1,

                // No sense to try enqueuing more packets; exit the loop early.
                Err(TryEnqueueError::Full(())) => break,
            }
        } else {
            num_filtered += 1;
            // remove direction indicator from beginning of packet
            pkt.advance(std::mem::size_of::<zdp_ll::ZdpLinkP2P>());
        }
    }

    // If we exited early, there are remaining packets we won't be capturing.
    let num_dropped = pkts_iter.count();

    match dir {
        Direction::Inbound => {
            batch_counters[FastpathCounterType::InCapPacksWrite].increase_by(num_captured as u64);
            batch_counters[FastpathCounterType::InCapPacksDrop].increase_by(num_dropped as u64);
            batch_counters[FastpathCounterType::InCapPacksFilt].increase_by(num_filtered as u64);
        }

        Direction::Outbound => {
            batch_counters[FastpathCounterType::OutCapPacksWrite].increase_by(num_captured as u64);
            batch_counters[FastpathCounterType::OutCapPacksDrop].increase_by(num_dropped as u64);
            batch_counters[FastpathCounterType::OutCapPacksFilt].increase_by(num_filtered as u64);
        }
    }
}

/// Encrypt a ZDP packet according to its ZPI header (which is not encrypted).
pub fn encrypt_null(pkt: &mut Packet) {
    let mut csum =
        ip4sum::checksum(&pkt.body()[std::mem::size_of::<zdp::ZdpZpiHeader>()..]).to_be_bytes();

    if (pkt.body().len() - std::mem::size_of::<zdp::ZdpZpiHeader>()) % 2 != 0 {
        // TODO: this is hack to allow misaligned checksum to still pass validation...
        // I have an outstanding Q to Frank on how we actually want to deal with this
        csum.swap(0, 1);
    }

    pkt.put(csum.as_slice());
}

/// Slap an HMAC onto the end of the packet.
pub fn encrypt_hmac(send_hmac_key: [u8; 32], pkt: &mut Packet) {
    let mut link_mac = [0u8; zdp::ZDP_PACKET_MAC_SIZE];
    link_mac[..zdp::ZDP_PACKET_MAC_SIZE].copy_from_slice(
        &blake3::keyed_hash(&send_hmac_key, pkt.body()).as_bytes()[..zdp::ZDP_PACKET_MAC_SIZE],
    );
    pkt.put(&link_mac[..zdp::ZDP_PACKET_MAC_SIZE]);
}

/// Encrypt the body of a ZDP packet in place, leaving the ZPI header intact.
///
/// The ciphertext is written into the packet's own tailroom rather than into a
/// scratch buffer, which avoids both a `PACKET_BUFFER_SIZE` stack zeroing and a
/// copy of the ciphertext back into the packet:
///
/// ```text
/// before:  [ metadata ][ headroom ][ ZPI ][ plaintext ][ tailroom ........... ]
/// after:   [ metadata ][ ....... dead .........][ ZPI ][ ciphertext ][ tail.. ]
/// ```
///
/// The ciphertext starts exactly where the old tailroom started, the relocated
/// ZPI byte overwrites the tail of the old plaintext, and whatever tailroom the
/// ciphertext (plaintext + AEAD overhead) does not consume remains after it.
///
/// Only the one-byte ZPI header is moved.  Packets too large for their own
/// tailroom to hold the ciphertext fall back to the scratch-buffer path; for
/// the packet sizes seen in practice the fast path always applies.
pub fn encrypt_full(codec: &dyn Codec, pkt: &mut Packet) -> Result<(), km::EncryptionError> {
    // TODO: Could do some length checks here on the packet body.  Is it too short? Too long? Etc.

    let zpi_hdr_len = std::mem::size_of::<zdp::ZdpZpiHeader>(); // = 1

    if pkt.body().len() < zpi_hdr_len {
        return Err(km::EncryptionError::ParseError);
    }

    let encr_len = pkt.body().len() - zpi_hdr_len; // Everything except the ZPI byte

    // Can the ciphertext fit in this packet's own tailroom?  If so we can
    // encrypt straight into the backing buffer.
    if pkt.tailroom_available() >= encr_len + codec.max_overhead() {
        let len = {
            let (body, tailroom) = pkt.body_and_tailroom_mut();
            codec.encrypt_transport_stateless(&body[zpi_hdr_len..], tailroom)?
        };

        // The ciphertext sits where the tailroom was; move the ZPI header down
        // in front of it and make that the new body.
        pkt.adopt_tailroom_with_header(zpi_hdr_len, len);

        return Ok(());
    }

    // Fallback: the packet is too big to encrypt into its own tailroom.
    let mut enc_buf = [0u8; config::PACKET_BUFFER_SIZE];

    match codec.encrypt_transport_stateless(
        &pkt.body()[zpi_hdr_len..encr_len + zpi_hdr_len],
        &mut enc_buf,
    ) {
        Ok(len) => {
            pkt.shrink_by(encr_len); // remove cleartext body, leavign ZPI
            pkt.put(&enc_buf[0..len]); // copy ciphertext body over
            Ok(())
        }
        Err(e) => Err(e),
    }
}

enum DecryptError {
    BadStructure,
    UnknownZpi,
    DecryptionFailure,
    MicvFailure,
    BadChecksum,
}

impl From<DecryptError> for FastpathCounterType {
    fn from(value: DecryptError) -> Self {
        match value {
            DecryptError::BadStructure => Self::BadStructure,
            DecryptError::UnknownZpi => Self::UnknownZpi,
            DecryptError::DecryptionFailure => Self::DecryptionFailure,
            DecryptError::MicvFailure => Self::MicvFailure,
            DecryptError::BadChecksum => Self::BadChecksum,
        }
    }
}

/// "Decrypt" a packet using NULL encryption.
fn decrypt_null(pkt: &mut Packet) -> Result<(), DecryptError> {
    // RFC 6.5 § 5.25.2
    let zpi_hdr_len = std::mem::size_of::<zdp::ZdpZpiHeader>();
    if pkt.body().len() < zpi_hdr_len + 2 {
        return Err(DecryptError::BadStructure);
    }

    if ip4sum::checksum(&pkt.body()[zpi_hdr_len..]) != 0 {
        return Err(DecryptError::BadChecksum);
    }

    pkt.shrink_by(2); // remove checksum

    Ok(())
}

/// Check and remove the link-2-link HMAC on the (presumed) transit packet.
fn decrypt_hmac(recv_hmac_key: [u8; 32], pkt: &mut Packet) -> Result<(), DecryptError> {
    if pkt.body().len() < zdp::ZDP_PACKET_MAC_SIZE {
        return Err(DecryptError::BadStructure);
    }

    let mut link_mac = [0u8; zdp::ZDP_PACKET_MAC_SIZE];

    link_mac.copy_from_slice(&pkt.body()[pkt.body().len() - zdp::ZDP_PACKET_MAC_SIZE..]);
    pkt.shrink_by(zdp::ZDP_PACKET_MAC_SIZE);

    if &blake3::keyed_hash(&recv_hmac_key, &pkt.body()).as_bytes()[..zdp::ZDP_PACKET_MAC_SIZE]
        != &link_mac[..zdp::ZDP_PACKET_MAC_SIZE]
    {
        return Err(DecryptError::MicvFailure);
    }

    Ok(())
}

/// Decrypt a packet using the given encryption codec, leaving the ZPI header
/// intact.
///
/// Mirrors `encrypt_full()`: the plaintext is written into the packet's own
/// tailroom rather than into a scratch buffer, which avoids both a
/// `PACKET_BUFFER_SIZE` stack zeroing and a copy of the plaintext back into
/// the packet:
///
/// ```text
/// before:  [ metadata ][ headroom ][ ZPI ][ ciphertext ][ tailroom ......... ]
/// after:   [ metadata ][ ........ dead .........][ ZPI ][ plaintext ][ tail. ]
/// ```
///
/// Decryption never expands (plaintext = ciphertext - overhead), so the
/// ciphertext length bounds the output and `encr_len` bytes of tailroom are
/// always sufficient.  Packets without that much tailroom fall back to the
/// scratch-buffer path; for the packet sizes seen in practice the fast path
/// always applies.
fn decrypt_full(codec: &dyn Codec, padlen: usize, pkt: &mut Packet) -> Result<(), DecryptError> {
    let zpi_hdr_len = std::mem::size_of::<zdp::ZdpZpiHeader>(); // = 1

    if pkt.body().len() < zpi_hdr_len {
        return Err(DecryptError::BadStructure);
    }
    let encr_len = pkt.body().len() - zpi_hdr_len;
    if encr_len < padlen {
        return Err(DecryptError::BadStructure);
    }

    // Can the plaintext fit in this packet's own tailroom?  If so we can
    // decrypt straight into the backing buffer.
    if pkt.tailroom_available() >= encr_len {
        let res = {
            let (body, tailroom) = pkt.body_and_tailroom_mut();
            codec.decrypt_transport_stateless(&body[zpi_hdr_len..], tailroom)
        };
        match res {
            Ok(len) => {
                // The plaintext sits where the tailroom was; move the ZPI
                // header down in front of it and make that the new body.
                pkt.adopt_tailroom_with_header(zpi_hdr_len, len);
                return Ok(());
            }
            Err(e) => {
                error!(target: DATAPATH, "decryption failed: {}", e);
                return Err(DecryptError::DecryptionFailure);
            }
        }
    }

    // Fallback: the packet is too big to decrypt into its own tailroom.
    let mut decr_buf = [0u8; config::PACKET_BUFFER_SIZE];

    match codec.decrypt_transport_stateless(&pkt.body()[zpi_hdr_len..], &mut decr_buf) {
        Ok(len) => {
            // Copy the decrypted data back into the message -- do not overwrite ZPI.
            pkt.shrink_by(encr_len); // remove ciphertext body, leave ZPI
            pkt.put(&decr_buf[0..len]); // copy over cleartext body
        }
        Err(e) => {
            error!(target: DATAPATH, "decryption failed: {}", e);
            return Err(DecryptError::DecryptionFailure);
        }
    }
    Ok(())
}

/// Decrypt a ZDP packet according to its ZPI header (which is not removed) and known security association.
fn decrypt_with_sa(
    asm: &Assembly,
    zpi_hdr: zdp::ZdpZpiHeader,
    transport_sa: &KmTransportSA,
    pkt: &mut Packet,
) -> Result<(), DecryptError> {
    if zpi_hdr.zpi == transport_sa.recv_zpis.hmac {
        return decrypt_hmac(transport_sa.recv_hmac_key, pkt);
    } else if zpi_hdr.zpi == transport_sa.recv_zpis.encr {
        // TODO: Put padlen in state somewhere too
        if asm.config.get().km_impl == KM_ID_NOISE {
            return decrypt_full(&*transport_sa.codec, NOISE_PADLEN, pkt);
        } else {
            return decrypt_full(&*transport_sa.codec, 0, pkt);
        }
    } else {
        // We have an SA and ZPI does not match.
        warn!(
            target: DATAPATH,
            "ingress: {}: unexpected ZPI value {} (expected {:?})",
            asm.formatted_link_id(pkt.metadata().ingress_link_id),
            zpi_hdr.zpi,
            transport_sa.recv_zpis
        );
        return Err(DecryptError::UnknownZpi);
    }
}

/// Decrypt a ZDP packet according to its ZPI header (which is not removed).
fn decrypt(
    asm: &Assembly,
    zpi_hdr: zdp::ZdpZpiHeader,
    pkt: &mut Packet,
) -> Result<(), DecryptError> {
    let peer_state = asm.peer_table.get(pkt.metadata().ingress_link_id);

    // If a ZPI is setup on this link, then we expect the message to use one of the valid
    // ZPI values.
    match peer_state {
        Some(state) => {
            match state.get_established_transport_association() {
                Some(ref transport_sa) => {
                    // A Zode link never re-keys, so ZPI 0 on an established
                    // one can only be a new handshake from the same address:
                    // the peer restarted on its fixed port (ZODE_LINKS.md
                    // rule 5, zl-zipline#250). Let it through as a null
                    // packet. ZPI 0 may carry only key management (checked
                    // by the caller), and the dispatcher keys it on a link
                    // of its own, leaving this one untouched.
                    if zpi_hdr.zpi == ZPI_0
                        && state.link_state_machine.get_link_type()
                            == crate::link_state::LinkType::NodeToNode
                    {
                        return decrypt_null(pkt);
                    }
                    // We've found a matching security association; use it to decrypt.
                    return decrypt_with_sa(asm, zpi_hdr, &transport_sa, pkt);
                }
                None => {
                    // Either no security association on link, or it is not yet established.
                    debug!(target: DATAPATH, "INSECURE, no SA on {}", asm.formatted_link_id(pkt.metadata().ingress_link_id));
                }
            }
        }
        None => {
            // No link in peer table
            debug!(
                target: DATAPATH,
                "INSECURE, no link in peer table for {}",
                asm.formatted_link_id(pkt.metadata().ingress_link_id)
            );
        }
    }

    // If we got here, it's because we couldn't find a security association.
    // This means only ZPI 0 is allowed.
    if zpi_hdr.zpi != ZPI_0 && pkt.metadata().ingress_link_id != LINK_ID_UNKNOWN {
        warn!(
            target: DATAPATH,
            "ingress: {}: ZPI {} not allowed on unestablished SA",
            asm.formatted_link_id(pkt.metadata().ingress_link_id),
            zpi_hdr.zpi
        );
        return Err(DecryptError::UnknownZpi);
    }

    debug!(
        target: DATAPATH,
        "INSECURE, decrypting null packet from {}",
        asm.formatted_link_id(pkt.metadata().ingress_link_id)
    );

    return decrypt_null(pkt);
}

fn substrate_egress_common(
    asm: &Assembly,
    link_id: LinkId,
    pkt: &mut Packet,
    batch_counters: &FastpathCounters,
) -> Result<Option<(SubstrateAddr, net_defs::ScopedIpAddr)>, km::EncryptionError> {
    // TODO: should we add ZDP header here also??

    let zdp_hdr = match zdp::ZdpBaseHeader::ref_from_prefix(&pkt.body()) {
        Ok((zdp_hdr, _)) => zdp_hdr,
        Err(_) => {
            error!(target: DATAPATH, "egress: {}: failed to parse the ZDP header", asm.formatted_link_id(link_id));
            return Err(km::EncryptionError::ParseError);
        }
    };

    let transit = zdp_hdr.packet_type == zdp::ZdpPacketType::TransitPacket;

    // Get the security association for this link and extrant the correct ZPI.
    let Some(peer_state) = asm.peer_table.get(link_id) else {
        return Ok(None);
    };

    // If this is key management we do not use transport security.
    // TODO: Not quite correct.  We ought to be able to use an existing
    //       security association for re-keying.  But for the intitial
    //       SA exchange, the node goes into transport mode as it consumes
    //       the message from the adapter.  But we need to send that initial
    //       message back under ZIP-0.
    //
    //       See https://github.com/org-zpr/zpr-core/issues/444
    let transport_sa;
    if zdp_hdr.packet_type == zdp::ZdpPacketType::KeyManagement {
        debug!(target: DATAPATH, "{}: KM message detected, using ZPI=0 ignoring security association", asm.formatted_link_id(link_id));
        transport_sa = None;
    } else {
        transport_sa = peer_state.get_established_transport_association();
    }

    let real_zpi;
    match transport_sa {
        Some(ref transport_sa) => {
            if transit {
                real_zpi = transport_sa.send_zpis.hmac;
            } else {
                real_zpi = transport_sa.send_zpis.encr;
            }
            assert!(real_zpi != ZPI_0);
        }
        None => {
            real_zpi = ZPI_0;
        }
    }

    encap_zpi(asm, link_id, real_zpi, pkt);
    maybe_capture(asm, Direction::Outbound, pkt, batch_counters);

    match transport_sa {
        Some(ref transport_sa) => {
            if transit {
                encrypt_hmac(transport_sa.send_hmac_key, pkt);
            } else {
                match encrypt_full(&*transport_sa.codec, pkt) {
                    Ok(()) => (),
                    Err(err) => return Err(err),
                }
            }
        }
        None => {
            encrypt_null(pkt);
        }
    }

    let mut dest_sa = peer_state.substrate_addr;

    // Set substrate flowinfo from our flowhash.
    set_flowinfo(&mut dest_sa, pkt.flowhash());

    Ok(Some((dest_sa, peer_state.interface_addr)))
}

/// If substrate supports flow info, set it to the specified value.
fn set_flowinfo(substrate_addr: &mut SubstrateAddr, flowinfo: u32) {
    match substrate_addr {
        SocketAddr::V4(_) => (),
        SocketAddr::V6(sa) => sa.set_flowinfo(flowinfo),
    }
}

/// Decrement the ttl of a ZDP packet, if the ZDP packet is an IP packet
/// Returns true if ttl reaches zero and false otherwise, to indicate whether
/// the packet should be discarded
fn decrement_ttl(pkt: &mut Packet) -> bool {
    // decrement TTL
    match pkt.metadata().get_l3_type() {
        L3Type::Ipv4 => {
            let body = pkt.body_mut();

            let header_bytes = &mut body[..size_of::<IPv4Header>()];
            let ipv4_header = IPv4Header::mut_from_bytes(header_bytes).unwrap();
            // TODO remove when conditional decrement
            if ipv4_header.ttl > 0 {
                ipv4_header.ttl -= 1;
            }
            match ipv4_header.ttl {
                0 => true,
                _ => false,
            }
        }
        L3Type::Ipv6 => {
            let body = pkt.body_mut();

            let header_bytes = &mut body[..size_of::<IPv6Header>()];
            let ipv6_header = IPv6Header::mut_from_bytes(header_bytes).unwrap();
            // TODO remove when conditional decrement
            if ipv6_header.hop_limit > 0 {
                ipv6_header.hop_limit -= 1;
            }
            match ipv6_header.hop_limit {
                0 => true,
                _ => false,
            }
        }
        _ => false,
    }
}

#[cfg(test)]
mod test {

    use super::*;
    use crate::config::PACKET_BUFFER_SIZE;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn test_encrypt_decrypt_null() {
        let buf = Box::new([0u8; PACKET_BUFFER_SIZE]);
        let mut pkt = Packet::new(buf, 64);

        // Note odd length! catches bugs
        pkt.put(&b"this is a test of encrypt zero"[..]);

        let orig_len = pkt.body().len();

        encrypt_null(&mut pkt);

        assert!(pkt.body().len() == orig_len + 2); // did add checksum

        let res = decrypt_null(&mut pkt);
        assert!(res.is_ok());

        assert!(pkt.body().len() == orig_len); // did remove checksum
    }

    /// A ZPI 0 (null) packet arriving on `link_id`, as the fastpath sees it.
    fn null_packet_on(link_id: LinkId) -> Packet {
        let mut pkt = Packet::new(Box::new([0u8; PACKET_BUFFER_SIZE]), 64);
        pkt.put(&[ZPI_0][..]);
        pkt.put(&b"a key-management message"[..]);
        encrypt_null(&mut pkt);
        pkt.metadata_mut().ingress_link_id = link_id;
        pkt
    }

    /// zl-zipline#250, operator decision, 2026-11-12: a Zode link never re-keys, so a ZPI 0
    /// packet arriving on an established Zode link is a new handshake from
    /// the same address and passes the fastpath (as a null packet, which
    /// may only carry key management). On any other link with an SA (an
    /// internal link here; no other link type exists), ZPI 0 is still
    /// refused.
    #[tokio::test(flavor = "local")]
    async fn test_zpi_0_on_established_link_passes_only_for_zode_links() {
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        let asm = create_assembly(TestAssemblyBuilder::new());
        let zode = crate::peer_table::test::insert_zode_peer_with_verified_cn(
            &asm,
            "b.zpr",
            crate::link_state::LinkState::Active,
        );
        let other = crate::peer_table::test::insert_peer_with_verified_cn(
            &asm,
            crate::link_state::LinkType::Internal,
            "c.zpr",
            crate::link_state::LinkState::Active,
        );
        let zpi = zdp::ZdpZpiHeader { zpi: ZPI_0 };

        assert!(decrypt(&asm, zpi, &mut null_packet_on(zode)).is_ok());
        assert!(matches!(
            decrypt(&asm, zpi, &mut null_packet_on(other)),
            Err(DecryptError::UnknownZpi)
        ));
    }

    /// F7 (zl-zipline#251): a transit packet arriving on a Zode link with a
    /// stream ID that has no PFT entry is dropped silently and counted as
    /// `UnknownStreamId`. Nothing is forwarded, and nothing goes back
    /// upstream: no `Destination Unreachable`, which would let a peer probe
    /// which stream IDs are live.
    #[tokio::test(flavor = "local")]
    async fn test_unknown_stream_id_on_zode_link_is_dropped_silently() {
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        let (mgmt_tx, mut mgmt_rx) = crate::packet_queue::packet_queue(8);
        let asm = Arc::new(create_assembly(TestAssemblyBuilder {
            mgmt_substrate_egress: Some(crate::queues::MgmtSubstrateEgress::new(mgmt_tx)),
            ..TestAssemblyBuilder::new()
        }));
        let zode = crate::peer_table::test::insert_zode_peer_with_verified_cn(
            &asm,
            "b.zpr",
            crate::link_state::LinkState::Active,
        );
        let mut worker = test_worker(asm.clone());

        worker.forward(transit_packet(zode, 77));

        assert_eq!(
            worker.batch_counters[FastpathCounterType::UnknownStreamId].get_count(),
            1
        );
        assert!(worker.substrate_egress_q.is_empty(), "nothing is forwarded");
        assert!(worker.actor_input_q.is_empty(), "nothing is delivered");
        let buf = vec![0u8; PACKET_BUFFER_SIZE].into_boxed_slice();
        assert!(
            matches!(
                mgmt_rx.try_recv(buf),
                Err(crate::packet_queue::TryRecvError::Empty(_))
            ),
            "nothing is sent upstream"
        );
    }

    /// (zl-zipline#291): a key-management packet enqueued to an address
    /// goes out to that address, from the given interface, under ZPI 0 with
    /// the null checksum, though no link exists. Anything else enqueued so
    /// is dropped: ZPI 0 carries key management only.
    #[tokio::test(flavor = "local")]
    async fn test_a_packet_to_an_address_goes_out_under_zpi_0() {
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        let (mgmt_tx, mut mgmt_rx) = crate::packet_queue::packet_queue(8);
        let asm = Arc::new(create_assembly(TestAssemblyBuilder {
            mgmt_substrate_egress: Some(crate::queues::MgmtSubstrateEgress::new(mgmt_tx)),
            ..TestAssemblyBuilder::new()
        }));
        let mut worker = test_worker(asm.clone());
        let dst = SubstrateAddr::from(([192, 0, 2, 9], 5000));
        let src = net_defs::ScopedIpAddr::V4([192, 0, 2, 1].into());
        let reply = zdp::ZdpHandshakeCheck {
            check: [1; 16],
            echo: [2; 16],
        };
        let mut recv = || {
            mgmt_rx
                .try_recv(vec![0u8; PACKET_BUFFER_SIZE].into_boxed_slice())
                .unwrap()
        };

        crate::mgmt::requests::send_check_reply(&asm, &dst, &src, &reply);
        let sent = crate::mgmt::requests::check_reply_packet(&reply);
        worker.substrate_egress(recv());
        let out = worker.substrate_egress_q.pop().expect("sent");
        assert_eq!((out.dst, out.src), (dst, src));
        let mut pkt = out.pkt;
        assert_eq!(pkt.body()[0], ZPI_0);
        assert!(decrypt_null(&mut pkt).is_ok(), "the null checksum is valid");
        assert_eq!(&pkt.body()[1..], sent.body());

        let mut not_km = crate::mgmt::core::new_heap_packet();
        not_km
            .alloc_zeroed_header::<zdp::ZdpBaseHeader>()
            .packet_type = zdp::ZdpPacketType::Echo;
        assert!(
            asm.mgmt_substrate_egress
                .try_enqueue_to_addr(&dst, &src, &mut not_km)
        );
        worker.substrate_egress(recv());
        assert!(worker.substrate_egress_q.is_empty());
    }

    /// What a ZBOLT ingress test sends from: an address with no link, or
    /// the address of a link that is still keying (no established SA).
    #[derive(Debug, Clone, Copy)]
    enum ZboltSender {
        UnknownAddress,
        KeyingLink,
    }

    /// Feed `datagram` to substrate ingress from `sender` on a fresh
    /// worker. Returns the worker's counters, whether anything was queued
    /// for management dispatch, and whether the packet's buffer went back
    /// to the worker's pool.
    fn zbolt_ingress(sender: ZboltSender, datagram: &[u8]) -> (FastpathCounters, bool, bool) {
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        let (dispatch_factory, mut dispatch_rx) = two_way_queue::two_way_queue(8);
        let asm = Arc::new(create_assembly(TestAssemblyBuilder {
            mgmt_dispatch_factory: Some(crate::queues::MgmtDispatchFactory::new(dispatch_factory)),
            ..TestAssemblyBuilder::new()
        }));
        let peer_sa = SubstrateAddr::from(([192, 0, 2, 9], 5000));
        let interface = net_defs::ScopedIpAddr::V4([192, 0, 2, 1].into());
        if let ZboltSender::KeyingLink = sender {
            let link_id = crate::peer_table::test::insert_dummy_peer(
                &asm.peer_table,
                crate::link_state::LinkType::NodeToNode,
                peer_sa,
                interface,
            );
            asm.peer_table
                .get(link_id)
                .unwrap()
                .link_state_machine
                .test_set_state(crate::link_state::LinkState::Keying);
        }
        let mut worker = test_worker(asm);
        let pool = worker.buffers.len();
        let mut pkts = Vec::new();
        worker.get_fresh_packets(1, &mut pkts);
        let mut pkt = pkts.pop().unwrap();
        pkt.put(datagram);

        worker.substrate_ingress(&peer_sa, &interface, pkt);

        let dispatched = dispatch_rx.try_recv().is_some();
        let returned = worker.buffers.len() == pool;
        (
            std::mem::take(&mut worker.batch_counters),
            dispatched,
            returned,
        )
    }

    /// A datagram that starts with `ZPI_ZBOLT` followed by `body` and a
    /// valid null checksum: today's ZDP would read it as a ZPI 0-style null
    /// packet from an unknown address and hand it to management dispatch.
    fn zbolt_marked_null_packet(body: &[u8]) -> Vec<u8> {
        let mut pkt = Packet::new(Box::new([0u8; PACKET_BUFFER_SIZE]), 64);
        pkt.put(&[ZPI_ZBOLT][..]);
        pkt.put(body);
        encrypt_null(&mut pkt);
        pkt.body().to_vec()
    }

    /// A well-formed 42-byte Probe (`msg_type` 0x81) or ProbeReply (0x82)
    /// under no key in particular.
    fn zbolt_probe_bytes(msg_type: u8) -> Vec<u8> {
        let mut bytes = vec![ZPI_ZBOLT, msg_type];
        bytes.resize(crate::zbolt::wire::PROBE_LEN, 0x42);
        bytes
    }

    /// zl-zipline#330: a datagram that starts with `ZPI_ZBOLT` goes to ZBOLT
    /// before the peer lookup, and moves only its ZBOLT counter: ZDP's
    /// `BadStructure`, `UnknownZpi`, `BadChecksum` and `DispatchedToMgmt`
    /// stay flat and nothing reaches management dispatch. That holds from
    /// an address with no link and from one whose link is keying, including
    /// a longer datagram with a valid null checksum that ZDP would otherwise
    /// dispatch. The buffer goes back to the pool.
    #[tokio::test(flavor = "local")]
    async fn test_a_zbolt_datagram_moves_only_zbolt_counters() {
        let null_marked = zbolt_marked_null_packet(b"a key-management message");
        let probe = zbolt_probe_bytes(0x81);
        let reply = zbolt_probe_bytes(0x82);
        use FastpathCounterType::*;
        let cases: [(&[u8], &[FastpathCounterType]); 7] = [
            (&[0x5A, 0x80], &[ZboltPunchesReceived]),
            (&[0x5A, 0x83], &[ZboltDroppedUnknownType]),
            (&[0x5A, 0x00], &[ZboltDroppedMalformed]),
            (&[0x5A, 0x81], &[ZboltDroppedMalformed]),
            (&null_marked, &[ZboltDroppedMalformed]),
            (&probe, &[ZboltProbesReceived, ZboltProbesDroppedBadTag]),
            (
                &reply,
                &[ZboltProbeRepliesReceived, ZboltProbesDroppedReplay],
            ),
        ];
        for sender in [ZboltSender::UnknownAddress, ZboltSender::KeyingLink] {
            for (datagram, expected) in cases {
                let what = format!("{datagram:02x?} from {sender:?}");
                let (counters, dispatched, returned) = zbolt_ingress(sender, datagram);
                for (counter, value) in counters.iter() {
                    let want = u64::from(expected.contains(&counter));
                    assert_eq!(value.get_count(), want, "{counter} for {what}");
                }
                assert!(!dispatched, "nothing is dispatched for {what}");
                assert!(returned, "the buffer is returned for {what}");
            }
        }
    }

    /// zl-zipline#330: a ZBOLT punch enqueued to an address goes out to that
    /// address, from the given interface, exactly as the two bytes it is: no
    /// ZPI byte in front, no null checksum behind. It counts as a punch sent.
    #[tokio::test(flavor = "local")]
    async fn test_a_zbolt_punch_to_an_address_goes_out_verbatim() {
        let (asm, mut worker, mut recv) = zbolt_egress_worker();
        let (dst, src) = zbolt_egress_addrs();
        let mut punch = crate::mgmt::core::new_heap_packet();
        punch.put(&crate::zbolt::wire::encode(crate::zbolt::wire::Message::Punch)[..]);
        assert!(
            asm.mgmt_substrate_egress
                .try_enqueue_zbolt_to_addr(&dst, &src, &mut punch)
        );

        worker.substrate_egress(recv());

        let out = worker.substrate_egress_q.pop().expect("sent");
        assert_eq!((out.dst, out.src), (dst, src));
        assert_eq!(out.pkt.body(), [ZPI_ZBOLT, 0x80]);
        for (counter, value) in worker.batch_counters.iter() {
            let want = u64::from(counter == FastpathCounterType::ZboltPunchesSent);
            assert_eq!(value.get_count(), want, "{counter}");
        }
    }

    /// zl-zipline#330: the ZBOLT egress is the one path that sends without
    /// encryption, so it refuses anything that is not a ZBOLT message: ZDP
    /// bytes (a key-management packet under ZPI 0), a `ZPI_ZBOLT` byte with
    /// a malformed or unknown message behind it, and an empty packet. Each
    /// is dropped, counted as `ZBOLT Egress Refused`, and nothing is sent.
    #[tokio::test(flavor = "local")]
    async fn test_the_zbolt_egress_refuses_anything_but_a_zbolt_message() {
        let not_zbolt: [&[u8]; 5] = [
            &[ZPI_0, 0x01, 0x02],
            &[ZPI_ZBOLT],
            &[ZPI_ZBOLT, 0x80, 0x00],
            &[ZPI_ZBOLT, 0x81],
            &[],
        ];
        for bytes in not_zbolt {
            let (asm, mut worker, mut recv) = zbolt_egress_worker();
            let (dst, src) = zbolt_egress_addrs();
            let mut pkt = crate::mgmt::core::new_heap_packet();
            pkt.put(bytes);
            assert!(
                asm.mgmt_substrate_egress
                    .try_enqueue_zbolt_to_addr(&dst, &src, &mut pkt)
            );
            let pool = worker.buffers.len();

            worker.substrate_egress(recv());

            assert!(worker.substrate_egress_q.is_empty(), "{bytes:02x?} is sent");
            assert_eq!(worker.buffers.len(), pool + 1, "{bytes:02x?}: buffer kept");
            for (counter, value) in worker.batch_counters.iter() {
                let want = u64::from(counter == FastpathCounterType::ZboltEgressRefused);
                assert_eq!(value.get_count(), want, "{counter} for {bytes:02x?}");
            }
        }
    }

    /// zl-zipline#341: a Probe queued for the ZBOLT egress passes the probe
    /// budget there. Probes to one destination go out until its allowance
    /// (`PROBE_DEST_MAX`) is spent; the next is dropped and counted as
    /// `Dropped (Budget)`.
    #[tokio::test(flavor = "local")]
    async fn test_a_queued_probe_passes_the_budget() {
        let (asm, mut worker, mut recv) = zbolt_egress_worker();
        let (dst, src) = zbolt_egress_addrs();
        let probe = zbolt_probe_bytes(0x81);
        let max = crate::zbolt::budget::PROBE_DEST_MAX;
        for n in 0..=max {
            let mut pkt = crate::mgmt::core::new_heap_packet();
            pkt.put(&probe[..]);
            assert!(
                asm.mgmt_substrate_egress
                    .try_enqueue_zbolt_to_addr(&dst, &src, &mut pkt)
            );
            worker.substrate_egress(recv());
            let sent = worker.substrate_egress_q.pop();
            if n < max {
                let out = sent.unwrap_or_else(|| panic!("probe {n} is sent"));
                assert_eq!((out.dst, out.src), (dst, src));
                assert_eq!(out.pkt.body(), &probe[..]);
                worker.buffers.push(out.pkt.destroy());
            } else {
                assert!(sent.is_none(), "probe {n} is dropped");
            }
        }
        let count = |counter: FastpathCounterType| worker.batch_counters[counter].get_count();
        assert_eq!(count(FastpathCounterType::ZboltProbesSent), max as u64);
        assert_eq!(count(FastpathCounterType::ZboltProbesDroppedBudget), 1);
        assert_eq!(count(FastpathCounterType::ZboltEgressRefused), 0);
    }

    /// A worker whose assembly has a ZBOLT answering window open for
    /// "peer-b" under the key `[1; 32]`, and that key.
    fn zbolt_answering_worker() -> (FastpathWorker, crate::zbolt::probe::PairKey) {
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        let key = crate::zbolt::probe::PairKey::from_bytes(&[1; 32]);
        asm.probes.answering.open("peer-b", key.clone());
        (test_worker(asm), key)
    }

    /// Feed `datagram` to `worker`'s substrate ingress from `peer_sa` on
    /// `interface` (the [zbolt_egress_addrs] pair).
    fn zbolt_ingress_on(worker: &mut FastpathWorker, datagram: &[u8]) {
        let (peer_sa, interface) = zbolt_egress_addrs();
        let mut pkts = Vec::new();
        assert_eq!(worker.get_fresh_packets(1, &mut pkts), 1, "a free buffer");
        let mut pkt = pkts.pop().unwrap();
        pkt.put(datagram);
        worker.substrate_ingress(&peer_sa, &interface, pkt);
    }

    /// The bytes of a Probe under `key` with nonce `[n; 16]`.
    fn zbolt_valid_probe(key: &crate::zbolt::probe::PairKey, n: u8) -> Vec<u8> {
        let fields = crate::zbolt::probe::test_probe(key, [n; crate::zbolt::wire::NONCE_LEN]);
        crate::zbolt::wire::encode(crate::zbolt::wire::Message::Probe(fields))
    }

    /// zl-zipline#341 (H3): a valid probe in an open window is answered
    /// once, to its source, from the address it arrived at, with a
    /// ProbeReply of the same length carrying its nonce. The same datagram
    /// again gets nothing. ZDP's counters do not move.
    #[tokio::test(flavor = "local")]
    async fn test_a_probe_in_an_open_window_is_answered_once_to_its_source() {
        use crate::zbolt::wire;
        let (mut worker, key) = zbolt_answering_worker();
        let (peer_sa, interface) = zbolt_egress_addrs();
        let probe = zbolt_valid_probe(&key, 2);

        zbolt_ingress_on(&mut worker, &probe);
        let out = worker.substrate_egress_q.pop().expect("a reply");
        assert!(worker.substrate_egress_q.is_empty(), "exactly one reply");
        assert_eq!((out.dst, out.src), (peer_sa, interface));
        assert_eq!(out.pkt.body().len(), probe.len());
        let Ok(wire::Message::ProbeReply(fields)) = wire::decode(out.pkt.body()) else {
            panic!("not a ProbeReply: {:02x?}", out.pkt.body());
        };
        assert_eq!(fields.nonce, [2; wire::NONCE_LEN]);
        assert!(crate::zbolt::probe::test_is_reply(&key, &fields));
        worker.buffers.push(out.pkt.destroy());

        zbolt_ingress_on(&mut worker, &probe);
        assert!(
            worker.substrate_egress_q.is_empty(),
            "a replay gets nothing"
        );

        let count = |counter: FastpathCounterType| worker.batch_counters[counter].get_count();
        assert_eq!(count(FastpathCounterType::ZboltProbesReceived), 2);
        assert_eq!(count(FastpathCounterType::ZboltProbeRepliesSent), 1);
        assert_eq!(count(FastpathCounterType::ZboltProbesDroppedReplay), 1);
        for flat in [
            FastpathCounterType::BadStructure,
            FastpathCounterType::UnknownZpi,
            FastpathCounterType::DispatchedToMgmt,
        ] {
            assert_eq!(count(flat), 0, "{flat}");
        }
    }

    /// zl-zipline#341: a probe that is not authentic gets no reply: a wrong
    /// tag, an unknown key, no open window, and an expired window. Its
    /// buffer goes back to the pool and it counts as `Dropped (Bad Tag)`.
    #[tokio::test(flavor = "local")]
    async fn test_an_unauthentic_probe_gets_no_reply() {
        use crate::zbolt::probe::PairKey;
        let mut wrong_tag = zbolt_valid_probe(&PairKey::from_bytes(&[1; 32]), 2);
        *wrong_tag.last_mut().unwrap() ^= 1;
        let unknown_key = zbolt_valid_probe(&PairKey::from_bytes(&[9; 32]), 2);
        let valid = zbolt_valid_probe(&PairKey::from_bytes(&[1; 32]), 2);
        let long_ago = std::time::Instant::now()
            .checked_sub(crate::zode_link_record::LINK_UP_WINDOW + Duration::from_secs(1));
        for case in ["wrong tag", "unknown key", "no window", "expired window"] {
            let (mut worker, key) = zbolt_answering_worker();
            let datagram = match case {
                "wrong tag" => &wrong_tag,
                "unknown key" => &unknown_key,
                _ => &valid,
            };
            if case == "no window" {
                worker.asm.probes.answering.close("peer-b");
            }
            if case == "expired window" {
                let Some(long_ago) = long_ago else { continue };
                worker.asm.probes.answering.open_at("peer-b", key, long_ago);
            }
            let pool = worker.buffers.len();
            zbolt_ingress_on(&mut worker, datagram);
            assert!(worker.substrate_egress_q.is_empty(), "{case}: no reply");
            assert_eq!(worker.buffers.len(), pool, "{case}: buffer returned");
            let bad_tag =
                worker.batch_counters[FastpathCounterType::ZboltProbesDroppedBadTag].get_count();
            assert_eq!(bad_tag, 1, "{case}");
        }
    }

    /// zl-zipline#341: a ProbeReply is never answered, even one valid under
    /// an open window's key.
    #[tokio::test(flavor = "local")]
    async fn test_a_reply_is_never_answered() {
        use crate::zbolt::wire;
        let (mut worker, key) = zbolt_answering_worker();
        let probe = crate::zbolt::probe::test_probe(&key, [2; wire::NONCE_LEN]);
        let answered = worker.asm.probes.answering.answer(&probe).unwrap();
        zbolt_ingress_on(
            &mut worker,
            &wire::encode(wire::Message::ProbeReply(answered.reply)),
        );
        assert!(worker.substrate_egress_q.is_empty());
        assert_eq!(
            worker.batch_counters[FastpathCounterType::ZboltProbeRepliesSent].get_count(),
            0
        );
    }

    /// zl-zipline#341: an answer goes through the probe budget like any
    /// probe. With the source's destination allowance spent, a valid probe
    /// gets no reply and counts as `Dropped (Budget)`; its nonce is still
    /// recorded, so a second copy is a replay.
    #[tokio::test(flavor = "local")]
    async fn test_an_answer_over_budget_is_not_sent() {
        let (mut worker, key) = zbolt_answering_worker();
        let (peer_sa, _) = zbolt_egress_addrs();
        for _ in 0..crate::zbolt::budget::PROBE_DEST_MAX {
            worker
                .asm
                .probes
                .budget
                .admit_at(peer_sa.ip(), std::time::Instant::now())
                .unwrap();
        }
        let probe = zbolt_valid_probe(&key, 2);
        let pool = worker.buffers.len();
        zbolt_ingress_on(&mut worker, &probe);
        assert!(worker.substrate_egress_q.is_empty());
        assert_eq!(worker.buffers.len(), pool, "buffer returned");
        zbolt_ingress_on(&mut worker, &probe);
        let count = |counter: FastpathCounterType| worker.batch_counters[counter].get_count();
        assert_eq!(count(FastpathCounterType::ZboltProbesDroppedBudget), 1);
        assert_eq!(count(FastpathCounterType::ZboltProbeRepliesSent), 0);
        assert_eq!(count(FastpathCounterType::ZboltProbesDroppedReplay), 1);
    }

    /// zl-zipline#341: a ProbeReply from the LAN peer of a started run, to
    /// one of its probes, verifies the run through substrate ingress: it
    /// counts as a reply received and a LAN candidate verified, and nothing
    /// is sent back.
    #[tokio::test(flavor = "local")]
    async fn test_a_verified_reply_counts_a_lan_candidate() {
        use crate::zbolt::wire;
        let (mut worker, key) = zbolt_answering_worker();
        let (peer_sa, _) = zbolt_egress_addrs();
        let mut run = worker.asm.probes.runs.start("peer-c", key.clone(), peer_sa);
        let Some(wire::Message::Probe(probe)) = run.next_probe() else {
            panic!("no probe");
        };
        // The peer answers the probe with its own window under the key.
        let peer = crate::zbolt::probe::Answering::default();
        peer.open("peer-a", key);
        let reply = peer.answer(&probe).expect("answered").reply;

        zbolt_ingress_on(&mut worker, &wire::encode(wire::Message::ProbeReply(reply)));

        assert!(worker.substrate_egress_q.is_empty());
        assert!(run.is_verified());
        let count = |counter: FastpathCounterType| worker.batch_counters[counter].get_count();
        assert_eq!(count(FastpathCounterType::ZboltProbeRepliesReceived), 1);
        assert_eq!(count(FastpathCounterType::ZboltLanCandidatesVerified), 1);
    }

    /// PR #26 review: a ZBOLT packet's buffer goes back to the worker's pool
    /// still marked `TO_ADDR` and `ZBOLT`. The next packet the worker builds
    /// on it must not be: a stale `TO_ADDR` would send an ordinary packet
    /// down the to-address path, where it is dropped.
    #[tokio::test(flavor = "local")]
    async fn test_a_recycled_zbolt_buffer_does_not_mark_the_next_packet() {
        let (asm, mut worker, mut recv) = zbolt_egress_worker();
        let (dst, src) = zbolt_egress_addrs();
        let mut refused = crate::mgmt::core::new_heap_packet();
        refused.put(&[ZPI_0][..]);
        assert!(
            asm.mgmt_substrate_egress
                .try_enqueue_zbolt_to_addr(&dst, &src, &mut refused)
        );
        worker.substrate_egress(recv());
        assert!(worker.substrate_egress_q.is_empty(), "refused");

        let mut pkts = Vec::new();
        while worker.get_fresh_packets(1, &mut pkts) > 0 {}
        for pkt in &pkts {
            assert_eq!(pkt.metadata().flags, 0);
        }
    }

    /// A worker whose assembly's management egress queue the test can read,
    /// with a function that takes the next packet off that queue, as the
    /// fastpath does before [FastpathWorker::substrate_egress].
    fn zbolt_egress_worker() -> (Arc<Assembly>, FastpathWorker, impl FnMut() -> Packet) {
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        let (mgmt_tx, mut mgmt_rx) = crate::packet_queue::packet_queue(8);
        let asm = Arc::new(create_assembly(TestAssemblyBuilder {
            mgmt_substrate_egress: Some(crate::queues::MgmtSubstrateEgress::new(mgmt_tx)),
            ..TestAssemblyBuilder::new()
        }));
        let worker = test_worker(asm.clone());
        let recv = move || {
            mgmt_rx
                .try_recv(vec![0u8; PACKET_BUFFER_SIZE].into_boxed_slice())
                .unwrap()
        };
        (asm, worker, recv)
    }

    /// The destination and source the ZBOLT egress tests send with.
    fn zbolt_egress_addrs() -> (SubstrateAddr, net_defs::ScopedIpAddr) {
        (
            SubstrateAddr::from(([192, 0, 2, 9], 5000)),
            net_defs::ScopedIpAddr::V4([192, 0, 2, 1].into()),
        )
    }

    /// A fastpath worker on `asm` with a few buffers and no security
    /// testing.
    fn test_worker(asm: Arc<Assembly>) -> FastpathWorker {
        FastpathWorker::new(
            FastpathWorkerConfig {
                batch_io_engine: crate::batch_io::auto_select_engine(),
                buffer_count: 4,
                batch_size: 4,
                #[cfg(feature = "enable-security-testing")]
                mangle_forwarded_pings: false,
                #[cfg(feature = "enable-security-testing")]
                unkeyed_a2a_micv: false,
                #[cfg(feature = "enable-security-testing")]
                recompute_micvs: false,
            },
            0,
            asm,
        )
    }

    /// A worker on a fresh assembly with two up Zode links, A and B, and a
    /// PFT entry on A forwarding to stream 9 on B under a visa expiring at
    /// `expires`. Returns the worker, link A and the entry's stream ID.
    fn worker_with_transit_stream(expires: SystemTime) -> (FastpathWorker, LinkId, StreamId) {
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        use crate::forwarding_tables::PftPep;
        use crate::link_state::LinkState;
        use crate::peer_table::test::insert_zode_peer_with_verified_cn;
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        let link_a = insert_zode_peer_with_verified_cn(&asm, "a.zpr", LinkState::Active);
        let link_b = insert_zode_peer_with_verified_cn(&asm, "b.zpr", LinkState::Active);
        let stream = asm
            .peer_table
            .get(link_a)
            .unwrap()
            .pft
            .insert(PftPep::new(ForwardingEntry(link_b, 9), 7000, expires))
            .unwrap();
        (test_worker(asm), link_a, stream)
    }

    /// A transit packet arriving on `link` with the stream ID `stream`.
    fn transit_packet(link: LinkId, stream: StreamId) -> Packet {
        let mut pkt = Packet::new(Box::new([0u8; PACKET_BUFFER_SIZE]), 64);
        pkt.put(&b"a transit payload"[..]);
        pkt.metadata_mut().ingress_link_id = link;
        pkt.metadata_mut().ingress_stream_id = stream;
        pkt
    }

    /// zl-zipline#274 (D1): visa expiry is enforced on every packet. A
    /// packet on a stream whose visa expired, by the worker's clock, is
    /// dropped silently and counted as `VisaExpired`; nothing is forwarded.
    /// This holds at every hop, as `forward` is the one path every bound
    /// packet takes.
    #[tokio::test(flavor = "local")]
    async fn test_a_packet_on_an_expired_stream_is_dropped_and_counted() {
        let expires = UNIX_EPOCH + Duration::from_secs(1_000);
        let (mut worker, link_a, stream) = worker_with_transit_stream(expires);
        worker.now_ms = 1_000_000; // the visa's expiry instant

        worker.forward(transit_packet(link_a, stream));

        assert_eq!(
            worker.batch_counters[FastpathCounterType::VisaExpired].get_count(),
            1
        );
        assert!(worker.substrate_egress_q.is_empty(), "nothing is forwarded");
        assert!(worker.actor_input_q.is_empty(), "nothing is delivered");
    }

    /// The other side of [test_a_packet_on_an_expired_stream_is_dropped_and_counted]:
    /// the same stream, a millisecond before the expiry, forwards.
    #[tokio::test(flavor = "local")]
    async fn test_a_packet_on_a_live_stream_is_forwarded() {
        let expires = UNIX_EPOCH + Duration::from_secs(1_000);
        let (mut worker, link_a, stream) = worker_with_transit_stream(expires);
        worker.now_ms = 999_999;

        worker.forward(transit_packet(link_a, stream));

        assert_eq!(
            worker.batch_counters[FastpathCounterType::VisaExpired].get_count(),
            0
        );
        assert_eq!(worker.substrate_egress_q.len(), 1, "forwarded to link B");
    }

    /// zl-zipline#281, a fast Zode: its clock runs 60 s ahead of the visa
    /// service's. After `refresh_clock`, a packet on a stream whose visa has
    /// 30 s left by the visa service's clock, though by the Zode's own clock
    /// it expired 30 s ago, is forwarded.
    #[tokio::test(flavor = "local")]
    async fn test_a_fast_zode_forwards_on_a_stream_live_by_the_vs_clock() {
        let expires = SystemTime::now() - Duration::from_secs(30);
        let (mut worker, link_a, stream) = worker_with_transit_stream(expires);
        crate::assembly::test::skew_vs_clock(&worker.asm, -60);
        worker.refresh_clock();

        worker.forward(transit_packet(link_a, stream));

        assert_eq!(
            worker.batch_counters[FastpathCounterType::VisaExpired].get_count(),
            0
        );
        assert_eq!(worker.substrate_egress_q.len(), 1, "forwarded to link B");
    }

    /// zl-zipline#281, a slow Zode: its clock runs 60 s behind the visa
    /// service's. After `refresh_clock`, a packet on a stream whose visa
    /// expired 10 s ago by the visa service's clock, with 50 s left by the
    /// Zode's own, is dropped as `VisaExpired`.
    #[tokio::test(flavor = "local")]
    async fn test_a_slow_zode_drops_on_a_stream_expired_by_the_vs_clock() {
        let expires = SystemTime::now() + Duration::from_secs(50);
        let (mut worker, link_a, stream) = worker_with_transit_stream(expires);
        crate::assembly::test::skew_vs_clock(&worker.asm, 60);
        worker.refresh_clock();

        worker.forward(transit_packet(link_a, stream));

        assert_eq!(
            worker.batch_counters[FastpathCounterType::VisaExpired].get_count(),
            1
        );
        assert!(worker.substrate_egress_q.is_empty(), "nothing is forwarded");
    }

    /// zl-zipline#282: a packet on a stream ID in quarantine (its stream
    /// was removed, its slot is not reused yet) is dropped silently and
    /// counted as `UnknownStreamId`: the stream does not exist anymore.
    #[tokio::test(flavor = "local")]
    async fn test_a_packet_on_a_quarantined_stream_id_is_dropped_as_unknown() {
        let expires = SystemTime::now() + Duration::from_secs(3600);
        let (mut worker, link_a, stream) = worker_with_transit_stream(expires);
        worker
            .asm
            .peer_table
            .remove_route(ForwardingEntry(link_a, stream));

        worker.forward(transit_packet(link_a, stream));

        assert_eq!(
            worker.batch_counters[FastpathCounterType::UnknownStreamId].get_count(),
            1
        );
        assert_eq!(
            worker.batch_counters[FastpathCounterType::VisaExpired].get_count(),
            0
        );
        assert!(worker.substrate_egress_q.is_empty(), "nothing is forwarded");
        assert!(worker.actor_input_q.is_empty(), "nothing is delivered");
    }

    /// zl-zipline#282: a reader that found an entry just before it was
    /// quarantined reads its tombstone, an expiry at the UNIX epoch,
    /// which no granted visa has. Its packet is dropped as
    /// `UnknownStreamId`, like any packet on a removed stream, not as
    /// `VisaExpired`. Built here as an entry with that expiry, the state
    /// such a reader sees.
    #[tokio::test(flavor = "local")]
    async fn test_a_packet_on_a_tombstoned_entry_is_dropped_as_unknown() {
        let (mut worker, link_a, stream) = worker_with_transit_stream(UNIX_EPOCH);

        worker.forward(transit_packet(link_a, stream));

        assert_eq!(
            worker.batch_counters[FastpathCounterType::UnknownStreamId].get_count(),
            1
        );
        assert_eq!(
            worker.batch_counters[FastpathCounterType::VisaExpired].get_count(),
            0
        );
        assert!(worker.substrate_egress_q.is_empty(), "nothing is forwarded");
    }

    /// zl-zipline#283: a compressed body too short for the headers its DLT
    /// classifier says it carries is dropped and counted as
    /// `BadStructure`, not a panic. A peer Zode can send one on a valid
    /// stream, and a packet whose DLT ID was reused for another flow is
    /// expanded with that flow's classifier.
    #[tokio::test(flavor = "local")]
    async fn test_actor_input_drops_a_short_body_as_bad_structure() {
        use crate::adapter_tables::DltPep;
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        let tcp = crate::defs::FiveTuple {
            l3_type: L3Type::Ipv4,
            l4_protocol: net_defs::ip_number::TCP,
            ..Default::default()
        };
        let tether_id = asm
            .dlt
            .insert(DltPep::new(crate::tc::Ip5TupleTc::new(tcp, false), None))
            .unwrap();
        let mut worker = test_worker(asm);

        // An A2A header (SAID 0), a compressed IPv4 header (header length
        // 5, no fragment info, TTL 64) and no TCP header, then the A2A MAC.
        let mut pkt = Packet::new(Box::new([0u8; PACKET_BUFFER_SIZE]), 64);
        pkt.put(&[0u8][..]);
        pkt.put(&[0x50u8, 0, 0, 0, 64][..]);
        pkt.put(&[0u8; zdp::ZDP_A2A_MAC_SIZE][..]);

        worker.actor_input(tether_id, pkt);

        assert_eq!(
            worker.batch_counters[FastpathCounterType::BadStructure].get_count(),
            1
        );
        assert!(worker.actor_input_q.is_empty(), "nothing is delivered");
    }

    /// zl-zipline#367: a packet on a stale DLT ID, whose slot was freed and
    /// bound again, misses the table and is dropped and counted as
    /// `UnknownStreamId`. It never reaches the slot's new binding.
    #[tokio::test(flavor = "local")]
    async fn test_actor_input_drops_a_packet_on_a_stale_dlt_id_as_unknown() {
        use crate::adapter_tables::DltPep;
        use crate::adapter_tables::test::remove_and_free_slot;
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        let pep = || DltPep::new(crate::tc::Ip5TupleTc::new(Default::default(), false), None);
        let stale_id = asm.dlt.insert(pep()).unwrap();
        remove_and_free_slot(&asm.dlt, stale_id);
        let new_id = asm.dlt.insert(pep()).unwrap();
        assert_ne!(new_id, stale_id);
        let mut worker = test_worker(asm);

        // An A2A header (SAID 0), a body and the A2A MAC.
        let mut pkt = Packet::new(Box::new([0u8; PACKET_BUFFER_SIZE]), 64);
        pkt.put(&[0u8][..]);
        pkt.put(&[0u8; 8][..]);
        pkt.put(&[0u8; zdp::ZDP_A2A_MAC_SIZE][..]);

        worker.actor_input(stale_id, pkt);

        assert_eq!(
            worker.batch_counters[FastpathCounterType::UnknownStreamId].get_count(),
            1
        );
        assert!(worker.actor_input_q.is_empty(), "nothing is delivered");
    }

    /// The packet `body` of flow `five_tuple` as the sending adapter seals it
    /// (`actor_output_post_classify`): the MICV over the uncompressed packet,
    /// then compression, the MAC and the A2A header.
    fn seal(
        body: &[u8],
        five_tuple: &crate::defs::FiveTuple,
        compression_mode: zpr::packet_info::CompressionMode,
        micv_key: &[u8; blake3::KEY_LEN],
    ) -> Packet {
        let mut pkt = Packet::new(
            Box::new([0u8; PACKET_BUFFER_SIZE]),
            config::DEFAULT_MESSAGE_HEADROOM,
        );
        pkt.put(body);
        let micv = blake3::keyed_hash(micv_key, pkt.body());
        compress::compress(
            compression_mode,
            five_tuple.l3_type,
            five_tuple.l4_protocol,
            &mut pkt,
        );
        pkt.put(&micv.as_bytes()[..zdp::ZDP_A2A_MAC_SIZE]);
        pkt.alloc_zeroed_header::<zdp::ZdpA2aHeader>().a2a_said = 0;
        pkt
    }

    /// zl-zipline#283: DLT IDs have no quarantine, so a packet sent on a
    /// stream whose DLT ID was unbound and reused can reach the new
    /// binding. Since zl-zipline#367 a reused slot gets a new ID, so this
    /// happens only once the slot's generation has wrapped. This seals the
    /// `desc` test packet for a binding whose classifier is that packet's
    /// own five-tuple, checks that it is delivered there (the control),
    /// then unbinds that binding with the slot's generation set to wrap,
    /// and sends the same packet on the same ID to a new binding in that
    /// slot with the same A2A peer (so the same MICV key) and the
    /// classifier `new_tuple` makes from the old one. Returns the worker,
    /// so the caller can check what happened to the second packet.
    fn send_on_reused_dlt_id(
        desc: &str,
        new_tuple: impl FnOnce(&crate::defs::FiveTuple) -> crate::defs::FiveTuple,
    ) -> FastpathWorker {
        use crate::adapter_tables::test::remove_and_free_slot;
        use crate::adapter_tables::{DltPep, DltSlotIds};
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        use crate::tc::Ip5TupleTc;
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));

        // The original flow's packet and its five-tuple.
        let (_, body) = compress::tests::TEST_CASES
            .iter()
            .find(|(d, _)| *d == desc)
            .unwrap();
        let mut original = Packet::new(
            Box::new([0u8; PACKET_BUFFER_SIZE]),
            config::DEFAULT_MESSAGE_HEADROOM,
        );
        original.put(*body);
        let (metadata, pkt_body) = original.metadata_mut_and_body_mut();
        classifier::classify(metadata.five_tuple_mut(), pkt_body).unwrap();
        let old_tuple = *original.metadata().five_tuple();

        // Both bindings have the same A2A peer, so the same MICV key.
        let peer = x25519_dalek::PublicKey::from(&x25519_dalek::ReusableSecret::random());
        let old_pep = DltPep::new(
            Ip5TupleTc::new(old_tuple, false),
            Some(asm.a2a_dh_keypair.diffie_hellman(&peer)),
        );
        let micv_key = old_pep.a2a_micv_key.unwrap();
        let compression_mode = old_pep.tc.compression_mode();
        let tether_id = asm.dlt.insert(old_pep).unwrap();

        let sealed = || seal(body, &old_tuple, compression_mode, &micv_key);

        // Control: on its own binding the packet is delivered.
        let mut worker = test_worker(asm.clone());
        worker.actor_input(tether_id, sealed());
        assert_eq!(
            worker.actor_input_q.len(),
            1,
            "{desc}: delivered on its own binding"
        );
        worker.actor_input_q.clear();

        // The old binding is unbound with its slot's generation at the
        // wrap, so the slot's next binding gets the same DLT ID.
        let slot = DltSlotIds::slot_of(tether_id).unwrap();
        asm.dlt
            .test_set_generation(slot, DltSlotIds::MAX_GENERATION);
        remove_and_free_slot(&asm.dlt, tether_id);
        let new_pep = DltPep::new(
            Ip5TupleTc::new(new_tuple(&old_tuple), false),
            Some(asm.a2a_dh_keypair.diffie_hellman(&peer)),
        );
        assert_eq!(
            new_pep.a2a_micv_key,
            Some(micv_key),
            "same A2A peer, same key"
        );
        let reused_id = asm.dlt.insert(new_pep).unwrap();
        assert_eq!(reused_id, tether_id, "test precondition: the ID wrapped");

        worker.actor_input(tether_id, sealed());
        worker
    }

    /// zl-zipline#283: a packet on a reused DLT ID whose new binding has
    /// the same A2A peer and addresses but other ports expands with the
    /// new binding's ports and fails the MICV check, so it is dropped and
    /// counted as `MicvFailure`, never delivered.
    #[tokio::test(flavor = "local")]
    async fn test_actor_input_drops_a_packet_on_a_reused_dlt_id_as_micv_failure() {
        let worker = send_on_reused_dlt_id("TCP mid-stream (TLS)", |old| crate::defs::FiveTuple {
            src_port: old.src_port.wrapping_add(1),
            dst_port: old.dst_port.wrapping_add(1),
            ..*old
        });

        assert_eq!(
            worker.batch_counters[FastpathCounterType::MicvFailure].get_count(),
            1
        );
        assert_eq!(
            worker.batch_counters[FastpathCounterType::BadStructure].get_count(),
            0
        );
        assert!(worker.actor_input_q.is_empty(), "nothing is delivered");
    }

    /// zl-zipline#283: an ICMP or ICMPv6 classifier keeps the type in its
    /// source port and the code in its destination port, but compression
    /// leaves ICMP alone, so `expand` does not rebuild them and the MICV
    /// still matches when a reused DLT ID's new binding has the same A2A
    /// peer and addresses. The new binding's classifier must still refuse
    /// a type it does not admit: the packet is dropped and counted as
    /// `ClassifierMismatch`, never delivered.
    #[tokio::test(flavor = "local")]
    async fn test_actor_input_drops_an_icmp_packet_the_reused_dlt_id_does_not_admit() {
        // Echo Request (type 8) on a binding for Timestamp (type 13), and
        // Neighbor Solicitation (type 135) on one for Neighbor
        // Advertisement (type 136).
        for (desc, new_type) in [
            ("ICMP Echo (ping) request", 13),
            ("ICMPv6 Neighbor Soliciation", 136),
        ] {
            let worker = send_on_reused_dlt_id(desc, |old| crate::defs::FiveTuple {
                src_port: new_type,
                ..*old
            });

            assert_eq!(
                worker.batch_counters[FastpathCounterType::ClassifierMismatch].get_count(),
                1,
                "{desc}"
            );
            assert_eq!(
                worker.batch_counters[FastpathCounterType::MicvFailure].get_count(),
                0,
                "{desc}: the MICV still matches"
            );
            assert!(
                worker.actor_input_q.is_empty(),
                "{desc}: nothing is delivered"
            );
        }
    }

    /// zl-zipline#283 (Copilot round 4): the classifier check runs on a
    /// packet whose MICV has passed, but the A2A peer that computed that
    /// MICV chose the body. An ICMP or ICMPv6 body shorter than its 4-byte
    /// header, sealed with a valid MICV, is dropped and counted as
    /// `ClassifierMismatch`, never a panic.
    #[tokio::test(flavor = "local")]
    async fn test_actor_input_drops_a_truncated_icmp_body_with_a_valid_micv() {
        use crate::adapter_tables::DltPep;
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        use crate::tc::Ip5TupleTc;
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        let peer = x25519_dalek::PublicKey::from(&x25519_dalek::ReusableSecret::random());
        let packet_of = |bytes: &[u8]| {
            let mut pkt = Packet::new(
                Box::new([0u8; PACKET_BUFFER_SIZE]),
                config::DEFAULT_MESSAGE_HEADROOM,
            );
            pkt.put(bytes);
            pkt
        };

        for desc in ["ICMP Echo (ping) request", "ICMPv6 Neighbor Soliciation"] {
            // The test packet, its five-tuple and a binding for it.
            let (_, body) = compress::tests::TEST_CASES
                .iter()
                .find(|(d, _)| *d == desc)
                .unwrap();
            let mut pkt = packet_of(body);
            let (metadata, pkt_body) = pkt.metadata_mut_and_body_mut();
            classifier::classify(metadata.five_tuple_mut(), pkt_body).unwrap();
            let tuple = *pkt.metadata().five_tuple();
            let pep = DltPep::new(
                Ip5TupleTc::new(tuple, false),
                Some(asm.a2a_dh_keypair.diffie_hellman(&peer)),
            );
            let micv_key = pep.a2a_micv_key.unwrap();
            let compression_mode = pep.tc.compression_mode();
            let tether_id = asm.dlt.insert(pep).unwrap();

            // Compression keeps ICMP as is, so the ICMP header starts where
            // the compressed packet has as many bytes left as the original
            // has after its IP header.
            let ip_header_len = match tuple.l3_type {
                L3Type::Ipv4 => usize::from(body[0] & 0x0f) * 4,
                _ => size_of::<IPv6Header>(),
            };
            compress::compress(compression_mode, tuple.l3_type, tuple.l4_protocol, &mut pkt);
            let icmp_start = pkt.body().len() - (body.len() - ip_header_len);

            let mut worker = test_worker(asm.clone());
            for icmp_len in 0..4 {
                let compressed = &pkt.body()[..icmp_start + icmp_len];
                // The MICV over the packet as the receiver expands it, so
                // it passes.
                let mut expanded = packet_of(compressed);
                compress::expand(compression_mode, &tuple, &mut expanded).unwrap();
                let micv = blake3::keyed_hash(&micv_key, expanded.body());
                let mut sealed = packet_of(compressed);
                sealed.put(&micv.as_bytes()[..zdp::ZDP_A2A_MAC_SIZE]);
                sealed.alloc_zeroed_header::<zdp::ZdpA2aHeader>().a2a_said = 0;

                worker.actor_input(tether_id, sealed);
            }

            assert_eq!(
                worker.batch_counters[FastpathCounterType::ClassifierMismatch].get_count(),
                4,
                "{desc}"
            );
            assert_eq!(
                worker.batch_counters[FastpathCounterType::MicvFailure].get_count(),
                0,
                "{desc}: the MICV is valid"
            );
            assert!(
                worker.actor_input_q.is_empty(),
                "{desc}: nothing is delivered"
            );
        }
    }

    // ---- A visa's role: replies only on a stream for replies (zl-zipline#384) ----

    /// The TCP flag bits the role tests use.
    mod tcp_flags {
        pub const FIN: u8 = 0x01;
        pub const SYN: u8 = 0x02;
        pub const RST: u8 = 0x04;
        pub const PSH: u8 = 0x08;
        pub const ACK: u8 = 0x10;
    }

    /// The port of the service in the role tests, and the port its client
    /// sends from.
    const SERVICE_PORT: u16 = 53;
    const CLIENT_PORT: u16 = 40000;

    /// A flow from the service to its client, the direction of a reply.
    fn service_to_client(
        l3_type: L3Type,
        l4_protocol: net_defs::IpProtocol,
    ) -> crate::defs::FiveTuple {
        let (service, client) = match l3_type {
            L3Type::Ipv4 => ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
            _ => ([0xfd; 16].into(), [0xfc; 16].into()),
        };
        crate::defs::FiveTuple::new(
            l3_type,
            service,
            client,
            l4_protocol,
            SERVICE_PORT,
            CLIENT_PORT,
        )
    }

    /// An IP packet of the flow `ft`, with valid checksums. `tcp_flags` is
    /// used only if the flow is TCP; a UDP packet has a 4-byte payload.
    fn packet_of_flow(ft: &crate::defs::FiveTuple, tcp_flags: u8) -> Vec<u8> {
        let mut l4 = Vec::new();
        l4.extend_from_slice(&ft.src_port.to_be_bytes());
        l4.extend_from_slice(&ft.dst_port.to_be_bytes());
        let checksum_at = if ft.l4_protocol == net_defs::ip_number::TCP {
            // Sequence and acknowledgement numbers, a 20-byte header, flags,
            // window, checksum, urgent pointer.
            l4.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 0x50, tcp_flags]);
            l4.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
            16
        } else {
            // Length, checksum, payload.
            l4.extend_from_slice(&[0, 12, 0, 0, 1, 2, 3, 4]);
            6
        };
        let l4_len = l4.len() as u8;

        let is_v4 = ft.l3_type == L3Type::Ipv4;
        let addresses = if is_v4 {
            [ft.src_address.read_as_v4(), ft.dst_address.read_as_v4()].concat()
        } else {
            [ft.src_address.v6, ft.dst_address.v6].concat()
        };
        // The pseudo-header sums to the same value for IPv4 and IPv6.
        let pseudo_header = [&addresses[..], &[0, ft.l4_protocol, 0, l4_len], &l4].concat();
        let checksum = ip4sum::checksum(&pseudo_header).to_be_bytes();
        l4[checksum_at..checksum_at + 2].copy_from_slice(&checksum);

        let mut header = if is_v4 {
            vec![
                0x45,
                0,
                0,
                20 + l4_len,
                0,
                1,
                0,
                0,
                64,
                ft.l4_protocol,
                0,
                0,
            ]
        } else {
            vec![0x60, 0, 0, 0, 0, l4_len, ft.l4_protocol, 64]
        };
        header.extend_from_slice(&addresses);
        if is_v4 {
            let checksum = ip4sum::checksum(&header).to_be_bytes();
            header[10..12].copy_from_slice(&checksum);
        }
        [header, l4].concat()
    }

    /// A fresh assembly for the role tests, with the local actor's link.
    fn role_test_assembly() -> Arc<Assembly> {
        use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
        let asm = Arc::new(create_assembly(TestAssemblyBuilder::new()));
        asm.peer_table
            .insert_internal_peer_pair(|_, _| std::future::pending::<()>());
        asm
    }

    /// Bind `flow` as a stream the local actor of `asm` sends on, under a
    /// visa for requests if `is_request`, which expires at `expires`. Returns
    /// the stream's ID.
    fn bind_sending_stream(
        asm: &Assembly,
        txn_mgr: &Arc<crate::mgmt::txn_mgr::TxnMgr>,
        flow: crate::defs::FiveTuple,
        is_request: bool,
        expires: SystemTime,
    ) -> StreamId {
        let pep = crate::forwarding_tables::PftPep::new(ForwardingEntry(9, 9), 7000, expires);
        let actor = asm.peer_table.get(LOCAL_ACTOR_LINK_ID).unwrap();
        let stream = actor.pft.insert(pep).ok().unwrap();
        crate::adapter_tables::test::insert_active(&asm.elt, txn_mgr, flow, is_request, stream);
        stream
    }

    /// An hour from now: the expiry of a live visa in the role tests.
    fn in_an_hour() -> SystemTime {
        SystemTime::now() + Duration::from_secs(3600)
    }

    /// Bind a stream with the classifier `tc` on `asm`, and send it `body`
    /// through `actor_input`, sealed as the A2A peer seals it. `Ok` if the
    /// packet is delivered unchanged, else `Err` with every counter the drop
    /// ticked.
    fn receive(
        asm: &Arc<Assembly>,
        tc: crate::tc::Ip5TupleTc,
        body: &[u8],
    ) -> Result<(), Vec<FastpathCounterType>> {
        use crate::adapter_tables::DltPep;
        let peer = x25519_dalek::PublicKey::from(&x25519_dalek::ReusableSecret::random());
        let compression_mode = tc.compression_mode();
        let flow = *tc.five_tuple();
        let pep = DltPep::new(tc, Some(asm.a2a_dh_keypair.diffie_hellman(&peer)));
        let micv_key = pep.a2a_micv_key.unwrap();
        let tether_id = asm.dlt.insert(pep).unwrap();
        let mut worker = test_worker(asm.clone());

        worker.actor_input(tether_id, seal(body, &flow, compression_mode, &micv_key));

        let ticked: Vec<_> = worker
            .batch_counters
            .iter()
            .filter(|(_, counter)| counter.get_count() != 0)
            .map(|(counter_type, _)| counter_type)
            .collect();
        if worker.actor_input_q.is_empty() {
            return Err(ticked);
        }
        assert!(ticked.is_empty(), "delivered, but counted as {ticked:?}");
        assert_eq!(worker.actor_input_q[0].body(), body);
        Ok(())
    }

    /// The classifiers a visa for replies to `packet_flow`'s client can have:
    /// any client port, and exact ports (a visa may name both).
    fn reply_classifiers(packet_flow: &crate::defs::FiveTuple) -> [crate::tc::Ip5TupleTc; 2] {
        let any_client_port = crate::defs::FiveTuple {
            dst_port: 0,
            ..*packet_flow
        };
        [any_client_port, *packet_flow].map(|ft| crate::tc::Ip5TupleTc::new(ft, false))
    }

    /// On a stream for replies, a TCP packet that opens a connection is
    /// dropped and counted; every other TCP packet is delivered. No sending
    /// stream is needed: TCP keeps no state here.
    #[tokio::test(flavor = "local")]
    async fn test_reply_stream_drops_only_tcp_openings() {
        use tcp_flags::*;
        let asm = role_test_assembly();
        for l3_type in [L3Type::Ipv4, L3Type::Ipv6] {
            let flow = service_to_client(l3_type, net_defs::ip_number::TCP);
            for tc in reply_classifiers(&flow) {
                for (name, flags, delivered) in [
                    ("SYN", SYN, false),
                    ("SYN+FIN", SYN | FIN, false),
                    ("SYN+ACK", SYN | ACK, true),
                    ("ACK", ACK, true),
                    ("data", PSH | ACK, true),
                    ("FIN", FIN | ACK, true),
                    ("RST", RST, true),
                ] {
                    let expected = if delivered {
                        Ok(())
                    } else {
                        Err(vec![FastpathCounterType::ReplyStreamTcpOpening])
                    };
                    assert_eq!(
                        receive(&asm, tc.clone(), &packet_of_flow(&flow, flags)),
                        expected,
                        "{name} on {tc}"
                    );
                }
            }
        }
    }

    /// On a stream for requests, a SYN is delivered, and so is a UDP packet
    /// with no sending stream to match it.
    #[tokio::test(flavor = "local")]
    async fn test_request_stream_delivers_openings_and_unrequested_udp() {
        let asm = role_test_assembly();
        for l3_type in [L3Type::Ipv4, L3Type::Ipv6] {
            for protocol in [net_defs::ip_number::TCP, net_defs::ip_number::UDP] {
                let flow = service_to_client(l3_type, protocol).reverse();
                let tc = crate::tc::Ip5TupleTc::new(
                    crate::defs::FiveTuple {
                        src_port: 0,
                        ..flow
                    },
                    true,
                );
                let packet = packet_of_flow(&flow, tcp_flags::SYN);
                assert_eq!(receive(&asm, tc, &packet), Ok(()), "{flow}");
            }
        }
    }

    /// On a stream for replies, a UDP packet is delivered only while this
    /// host has a stream bound under a visa for requests for exactly the
    /// reverse flow. Anything less is dropped and counted.
    #[tokio::test(flavor = "local")]
    async fn test_reply_stream_delivers_only_requested_udp() {
        use crate::mgmt::core::new_heap_packet;
        let txn_mgr = Arc::new(crate::mgmt::txn_mgr::TxnMgr::new());
        let dropped = || Err(vec![FastpathCounterType::ReplyStreamUdpUnrequested]);

        for l3_type in [L3Type::Ipv4, L3Type::Ipv6] {
            let flow = service_to_client(l3_type, net_defs::ip_number::UDP);
            let request = flow.reverse();
            let packet = packet_of_flow(&flow, 0);
            for tc in reply_classifiers(&flow) {
                let asm = role_test_assembly();
                let receive = || receive(&asm, tc.clone(), &packet);
                assert_eq!(receive(), dropped(), "no entry: {tc}");

                // A request from another client port, to another service
                // port, over TCP, and the reply's own flow, not reversed.
                for other in [
                    crate::defs::FiveTuple {
                        src_port: CLIENT_PORT + 1,
                        ..request
                    },
                    crate::defs::FiveTuple {
                        dst_port: SERVICE_PORT + 1,
                        ..request
                    },
                    crate::defs::FiveTuple {
                        l4_protocol: net_defs::ip_number::TCP,
                        ..request
                    },
                    flow,
                ] {
                    bind_sending_stream(&asm, &txn_mgr, other, true, in_an_hour());
                    assert_eq!(receive(), dropped(), "only {other} is bound: {tc}");
                }

                let txn = txn_mgr.try_open().unwrap();
                asm.elt
                    .insert_pending(request, new_heap_packet(), &txn)
                    .unwrap();
                assert_eq!(receive(), dropped(), "pending: {tc}");
                asm.elt.remove(&request).unwrap();

                let stream = bind_sending_stream(&asm, &txn_mgr, request, false, in_an_hour());
                assert_eq!(receive(), dropped(), "bound for replies: {tc}");
                assert_eq!(asm.elt.remove_by_tether_id(stream), Some(request));

                let stream = bind_sending_stream(&asm, &txn_mgr, request, true, in_an_hour());
                assert_eq!(receive(), Ok(()), "bound for requests: {tc}");

                assert_eq!(asm.elt.remove_by_tether_id(stream), Some(request));
                assert_eq!(receive(), dropped(), "withdrawn: {tc}");
            }
        }
    }

    /// A UDP reply is refused from the moment the visa of this host's request
    /// stream expires, not only once the sweep has withdrawn the stream. If a
    /// newer visa takes the stream over (J11), its expiry counts.
    #[tokio::test(flavor = "local")]
    async fn test_reply_is_refused_once_the_request_visa_expired() {
        let txn_mgr = Arc::new(crate::mgmt::txn_mgr::TxnMgr::new());
        let asm = role_test_assembly();
        let flow = service_to_client(L3Type::Ipv6, net_defs::ip_number::UDP);
        let packet = packet_of_flow(&flow, 0);
        let receive = || receive(&asm, crate::tc::Ip5TupleTc::new(flow, false), &packet);

        let expired = SystemTime::now() - Duration::from_secs(1);
        let stream = bind_sending_stream(&asm, &txn_mgr, flow.reverse(), true, expired);
        let refused = Err(vec![FastpathCounterType::ReplyStreamUdpUnrequested]);
        assert_eq!(receive(), refused);

        let actor = asm.peer_table.get(LOCAL_ACTOR_LINK_ID).unwrap();
        let pep = actor.pft.get(stream).unwrap();
        pep.rebind(ForwardingEntry(9, 9), 7001, in_an_hour());
        assert_eq!(receive(), Ok(()));
    }

    /// A visa that does not say which end is the client gets the checks of a
    /// stream for replies.
    #[tokio::test(flavor = "local")]
    async fn test_a_visa_with_no_role_gets_the_reply_checks() {
        use zpr::vsapi_types::{DockPepType, EndpointT, TcpUdpPep};
        let asm = role_test_assembly();
        for (protocol, counter) in [
            (
                net_defs::ip_number::TCP,
                FastpathCounterType::ReplyStreamTcpOpening,
            ),
            (
                net_defs::ip_number::UDP,
                FastpathCounterType::ReplyStreamUdpUnrequested,
            ),
        ] {
            let flow = service_to_client(L3Type::Ipv6, protocol);
            let mut visa = crate::visa_table::tests::make_tcp_visa(
                1,
                &flow.src_address.into(),
                flow.src_port,
                &flow.dst_address.into(),
                flow.dst_port,
                100,
                4_000_000_000_000,
            );
            let ports = TcpUdpPep::new(flow.src_port, flow.dst_port, EndpointT::Any);
            visa.dock_pep.as_mut().unwrap().pep = if protocol == net_defs::ip_number::TCP {
                DockPepType::TCP(ports)
            } else {
                DockPepType::UDP(ports)
            };
            let tc = crate::visa_table::Visa::new(visa)
                .unwrap()
                .get_tc()
                .unwrap();

            let packet = packet_of_flow(&flow, tcp_flags::SYN);
            assert_eq!(receive(&asm, tc, &packet), Err(vec![counter]), "{flow}");
        }
    }

    /// ICMP and ICMPv6 streams have no role and get no reply checks: a
    /// packet the classifier admits is delivered with no sending stream.
    #[tokio::test(flavor = "local")]
    async fn test_icmp_gets_no_reply_checks() {
        let asm = role_test_assembly();
        for desc in ["ICMP Echo (ping) request", "ICMPv6 Neighbor Soliciation"] {
            let (_, body) = compress::tests::TEST_CASES
                .iter()
                .find(|(d, _)| *d == desc)
                .unwrap();
            let mut flow = crate::defs::FiveTuple::default();
            classifier::classify(&mut flow, body).unwrap();
            let tc = crate::tc::Ip5TupleTc::new(flow, false);
            assert_eq!(receive(&asm, tc, body), Ok(()), "{desc}");
        }
    }

    /// A UDP packet delivered on a request stream is recorded
    /// ([crate::request_record]) under its exact reply, with the client's
    /// real port even where the stream's classifier has a wildcard. Nothing
    /// else is: not a TCP packet, not a dropped one, and not one delivered on
    /// a reply stream.
    #[tokio::test(flavor = "local")]
    async fn test_actor_input_records_only_delivered_udp_requests() {
        use crate::defs::FiveTuple;
        use crate::tc::Ip5TupleTc;
        let txn_mgr = Arc::new(crate::mgmt::txn_mgr::TxnMgr::new());

        for l3_type in [L3Type::Ipv4, L3Type::Ipv6] {
            let request = service_to_client(l3_type, net_defs::ip_number::UDP).reverse();
            let any_client_port = FiveTuple {
                src_port: 0,
                ..request
            };
            let other_client_port = FiveTuple {
                src_port: CLIENT_PORT + 1,
                ..request
            };
            let packet = packet_of_flow(&request, 0);
            let asm = role_test_assembly();
            let recorded = |flow: &FiveTuple| asm.received_udp_requests.take(&flow.reverse());

            for admitted in [any_client_port, request] {
                let tc = Ip5TupleTc::new(admitted, true);
                assert_eq!(receive(&asm, tc, &packet), Ok(()));
                assert!(recorded(&request), "on {admitted}");
            }

            let wrong_port = Ip5TupleTc::new(other_client_port, true);
            let dropped = Err(vec![FastpathCounterType::MicvFailure]);
            assert_eq!(receive(&asm, wrong_port, &packet), dropped);
            assert!(!recorded(&request) && !recorded(&other_client_port));

            let tcp = service_to_client(l3_type, net_defs::ip_number::TCP).reverse();
            let tcp_packet = packet_of_flow(&tcp, tcp_flags::SYN);
            let tc = Ip5TupleTc::new(tcp, true);
            assert_eq!(receive(&asm, tc, &tcp_packet), Ok(()));
            assert!(!recorded(&tcp));

            // The same packet on a reply stream: refused, then delivered
            // once this host has a request stream for the reverse flow.
            let on_reply_stream = || receive(&asm, Ip5TupleTc::new(request, false), &packet);
            let refused = Err(vec![FastpathCounterType::ReplyStreamUdpUnrequested]);
            assert_eq!(on_reply_stream(), refused);
            assert!(!recorded(&request));
            bind_sending_stream(&asm, &txn_mgr, request.reverse(), true, in_an_hour());
            assert_eq!(on_reply_stream(), Ok(()));
            assert!(!recorded(&request));
        }
    }

    /// The stream IDs the actor-output tests bind: the one their entry
    /// starts with, and one bound for the same flow later.
    const OLD_STREAM: StreamId = 1;
    const NEW_STREAM: StreamId = 2;

    /// A Zode whose local actor can send on [OLD_STREAM] and [NEW_STREAM],
    /// both bound to a Zode link.
    struct ActorOutput {
        worker: FastpathWorker,
        /// The bind requests the worker makes.
        bind_requests: crate::two_way_queue::Receiver<
            crate::queues::AdapterManagerMessage,
            crate::packet::PacketBuffer,
        >,
        txn_mgr: Arc<crate::mgmt::txn_mgr::TxnMgr>,
    }

    /// What became of a packet of the local actor's.
    #[derive(Debug, PartialEq)]
    enum Output {
        /// Sent on the stream its flow is bound to.
        Sent,
        /// A bind was asked for with it.
        BindRequested,
        /// Dropped, and counted with this counter.
        Dropped(FastpathCounterType),
    }

    impl ActorOutput {
        fn new() -> Self {
            use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
            use crate::forwarding_tables::PftPep;
            use crate::link_state::LinkState;
            use crate::peer_table::test::insert_zode_peer_with_verified_cn;
            let (bind_tx, bind_requests) = crate::two_way_queue::two_way_queue(8);
            let asm = Arc::new(create_assembly(TestAssemblyBuilder {
                adapter_manager_factory: Some(crate::queues::AdapterManagerFactory::new(bind_tx)),
                ..TestAssemblyBuilder::new()
            }));
            // The local actor's link must be the first in the table.
            let (actor, _dock) = asm
                .peer_table
                .insert_internal_peer_pair(|_, _| std::future::pending::<()>());
            let zode_link = insert_zode_peer_with_verified_cn(&asm, "peer.zpr", LinkState::Active);
            let expires = SystemTime::now() + Duration::from_secs(3600);
            for stream in [OLD_STREAM, NEW_STREAM] {
                let pep = PftPep::new(ForwardingEntry(zode_link, 100 + stream), 7000, expires);
                let actor = asm.peer_table.get(actor.get()).unwrap();
                assert_eq!(actor.pft.insert(pep).ok(), Some(stream));
            }
            Self {
                worker: test_worker(asm),
                bind_requests,
                txn_mgr: Arc::new(crate::mgmt::txn_mgr::TxnMgr::new()),
            }
        }

        /// The sending table.
        fn elt(&self) -> &crate::adapter_tables::EndpointLookupTable {
            &self.worker.asm.elt
        }

        /// Bind `flow` to `stream`, under a visa for requests if
        /// `is_request`.
        fn bind(&self, flow: &crate::defs::FiveTuple, is_request: bool, stream: StreamId) {
            crate::adapter_tables::test::insert_active(
                self.elt(),
                &self.txn_mgr,
                *flow,
                is_request,
                stream,
            );
        }

        /// Mark `flow` as waiting for a bind, as the adapter manager does.
        fn bind_pending(&self, flow: &crate::defs::FiveTuple) -> crate::mgmt::txn_mgr::TxnHandle {
            let txn = self.txn_mgr.try_open().unwrap();
            self.elt()
                .insert_pending(*flow, crate::mgmt::core::new_heap_packet(), &txn)
                .unwrap();
            txn
        }

        /// The stream `flow` is bound to, if any.
        fn stream_of(&self, flow: &crate::defs::FiveTuple) -> Option<StreamId> {
            self.elt()
                .inspect(flow, |entry| match entry {
                    EltEntry::Active(pep) => Some(pep.tether_id),
                    EltEntry::Pending(..) => None,
                })
                .flatten()
        }

        /// Send a packet of `flow` from the local actor. `tcp_flags` is used
        /// only if the flow is TCP. The packet must have exactly one outcome.
        fn send(&mut self, flow: &crate::defs::FiveTuple, tcp_flags: u8) -> Output {
            self.worker.batch_counters = Default::default();
            let mut pkt = Packet::new(Box::new([0u8; PACKET_BUFFER_SIZE]), 64);
            pkt.put(&packet_of_flow(flow, tcp_flags)[..]);

            self.worker.actor_output(pkt);

            let mut outcomes = Vec::new();
            while self.bind_requests.try_recv().is_some() {
                outcomes.push(Output::BindRequested);
            }
            for _ in self.worker.substrate_egress_q.drain(..) {
                outcomes.push(Output::Sent);
            }
            for (counter_type, counter) in self.worker.batch_counters.iter() {
                // Counts a requested bind, which is no drop.
                if counter.get_count() != 0 && counter_type != FastpathCounterType::ActorSlowpath {
                    outcomes.push(Output::Dropped(counter_type));
                }
            }
            assert_eq!(outcomes.len(), 1, "{outcomes:?}");
            outcomes.pop().unwrap()
        }
    }

    /// The TCP packets that do not open a connection.
    const NOT_OPENING: [u8; 5] = {
        use tcp_flags::*;
        [SYN | ACK, ACK, PSH | ACK, FIN | ACK, RST]
    };

    /// A TCP packet that opens a connection is not sent on a reply stream
    /// already bound for its five-tuple: it ends the entry and asks for a
    /// bind. Every other TCP packet uses the entry and leaves it.
    #[tokio::test(flavor = "local")]
    async fn test_only_a_tcp_opening_ends_a_reply_entry() {
        for l3_type in [L3Type::Ipv4, L3Type::Ipv6] {
            let flow = service_to_client(l3_type, net_defs::ip_number::TCP);
            let mut zode = ActorOutput::new();
            zode.bind(&flow, false, OLD_STREAM);
            for flags in NOT_OPENING {
                assert_eq!(zode.send(&flow, flags), Output::Sent, "flags {flags:#x}");
                assert_eq!(zode.stream_of(&flow), Some(OLD_STREAM));
            }

            let syn = zode.send(&flow, tcp_flags::SYN);

            assert_eq!(syn, Output::BindRequested, "{flow}");
            assert!(zode.elt().get(&flow).is_none());
        }
    }

    /// An opening uses an entry bound for requests, and leaves it.
    #[tokio::test(flavor = "local")]
    async fn test_a_tcp_opening_uses_a_request_entry() {
        let flow = service_to_client(L3Type::Ipv6, net_defs::ip_number::TCP);
        let mut zode = ActorOutput::new();
        zode.bind(&flow, true, OLD_STREAM);

        for _ in 0..2 {
            assert_eq!(zode.send(&flow, tcp_flags::SYN), Output::Sent);
            assert_eq!(zode.stream_of(&flow), Some(OLD_STREAM));
        }
    }

    /// While a bind is pending, an opening is dropped and counted, and asks
    /// for no second bind.
    #[tokio::test(flavor = "local")]
    async fn test_a_tcp_opening_leaves_a_pending_entry() {
        let flow = service_to_client(L3Type::Ipv6, net_defs::ip_number::TCP);
        let mut zode = ActorOutput::new();
        let txn = zode.bind_pending(&flow);

        assert_eq!(
            zode.send(&flow, tcp_flags::SYN),
            Output::Dropped(FastpathCounterType::DroppedAwaitingBind)
        );
        assert_eq!(zode.elt().lookup_pending(&txn).unwrap(), flow);
        assert!(zode.elt().get(&flow).is_some());
    }

    /// UDP has no opening packet: it uses a reply entry and leaves it.
    #[tokio::test(flavor = "local")]
    async fn test_udp_uses_a_reply_entry() {
        let flow = service_to_client(L3Type::Ipv6, net_defs::ip_number::UDP);
        let mut zode = ActorOutput::new();
        zode.bind(&flow, false, OLD_STREAM);

        assert_eq!(zode.send(&flow, 0), Output::Sent);
        assert_eq!(zode.stream_of(&flow), Some(OLD_STREAM));
    }

    /// The withdrawal of the reply stream an opening left behind finds no
    /// entry: neither before the opening's own bind is done, nor after, when
    /// the same five-tuple is bound to another stream.
    #[tokio::test(flavor = "local")]
    async fn test_a_late_withdrawal_spares_the_entry_an_opening_bound() {
        let flow = service_to_client(L3Type::Ipv6, net_defs::ip_number::TCP);
        let mut zode = ActorOutput::new();
        zode.bind(&flow, false, OLD_STREAM);
        assert_eq!(zode.send(&flow, tcp_flags::SYN), Output::BindRequested);
        assert_eq!(zode.elt().remove_by_tether_id(OLD_STREAM), None);

        zode.bind(&flow, true, NEW_STREAM);

        assert_eq!(zode.elt().remove_by_tether_id(OLD_STREAM), None);
        assert_eq!(zode.stream_of(&flow), Some(NEW_STREAM));
        assert_eq!(zode.send(&flow, tcp_flags::SYN), Output::Sent);
    }

    /// A refused opening does not end the replies on its five-tuple: the next
    /// packet that is not an opening asks for a bind again, and so does a
    /// retry of the opening.
    #[tokio::test(flavor = "local")]
    async fn test_a_refused_opening_lets_the_flow_bind_again() {
        let flow = service_to_client(L3Type::Ipv6, net_defs::ip_number::TCP);
        let mut zode = ActorOutput::new();
        for next in NOT_OPENING.into_iter().chain([tcp_flags::SYN]) {
            zode.bind(&flow, false, OLD_STREAM);
            assert_eq!(zode.send(&flow, tcp_flags::SYN), Output::BindRequested);
            let txn = zode.bind_pending(&flow);
            crate::mgmt::adapter::deny_tether(&zode.worker.asm, &txn, "policy error").unwrap();

            let sent = zode.send(&flow, next);

            assert_eq!(sent, Output::BindRequested, "flags {next:#x}");
        }
    }

    #[test]
    fn test_decrypt_null_rejects_short_packet() {
        for body in [&[][..], &[0u8][..], &[0u8, 0][..]] {
            let mut pkt = packet_with_body(PACKET_BUFFER_SIZE, 64, body);

            assert!(matches!(
                decrypt_null(&mut pkt),
                Err(DecryptError::BadStructure)
            ));
        }
    }

    #[test]
    fn test_decrypt_null_rejects_bad_checksum_without_overflow() {
        let body = [0xff; 230];
        let mut pkt = packet_with_body(PACKET_BUFFER_SIZE, 64, &body);

        assert!(matches!(
            decrypt_null(&mut pkt),
            Err(DecryptError::BadChecksum)
        ));
    }

    /// A codec that expands its input, like a real AEAD does: an 8-byte
    /// counter prefix, the (trivially transformed) body, and a 16-byte trailing
    /// tag.  Enough to catch offset and overlap mistakes that a copy codec
    /// would hide.
    struct ExpandingCodec;

    impl ExpandingCodec {
        const NONCE: usize = 8;
        const TAG: usize = 16;
    }

    impl km::Codec for ExpandingCodec {
        fn max_overhead(&self) -> usize {
            Self::NONCE + Self::TAG
        }

        fn encrypt_transport_stateless(
            &self,
            payload: &[u8],
            message: &mut [u8],
        ) -> Result<usize, km::EncryptionError> {
            let out_len = payload.len() + self.max_overhead();
            if message.len() < out_len {
                return Err(km::EncryptionError::MessageTooLarge);
            }
            message[..Self::NONCE].copy_from_slice(&[0x5a_u8; ExpandingCodec::NONCE]);
            for (i, b) in payload.iter().enumerate() {
                message[Self::NONCE + i] = b ^ 0xa5;
            }
            message[Self::NONCE + payload.len()..out_len].fill(0xee);
            Ok(out_len)
        }

        fn decrypt_transport_stateless(
            &self,
            payload: &[u8],
            message: &mut [u8],
        ) -> Result<usize, km::DecryptionError> {
            if payload.len() < self.max_overhead() {
                return Err(km::DecryptionError::MessageTooShort);
            }
            let body = &payload[Self::NONCE..payload.len() - Self::TAG];
            if message.len() < body.len() {
                return Err(km::DecryptionError::ParseError);
            }
            for (i, b) in body.iter().enumerate() {
                message[i] = b ^ 0xa5;
            }
            Ok(body.len())
        }
    }

    /// What `encrypt_full` should produce for a given cleartext body,
    /// independent of which code path it took.
    fn expected_ciphertext(body: &[u8]) -> Vec<u8> {
        let mut out = vec![body[0]]; // ZPI byte, unencrypted
        out.extend_from_slice(&[0x5a_u8; ExpandingCodec::NONCE]);
        out.extend(body[1..].iter().map(|b| b ^ 0xa5));
        out.extend_from_slice(&[0xee_u8; ExpandingCodec::TAG]);
        out
    }

    fn packet_with_body(buf_size: usize, headroom: usize, body: &[u8]) -> Packet {
        let mut pkt = Packet::new(vec![0u8; buf_size].into_boxed_slice(), headroom);
        pkt.put(body);
        pkt
    }

    #[test]
    fn test_encrypt_full_uses_tailroom_in_place() {
        let body: Vec<u8> = (0..60u8).collect(); // body[0] is the ZPI byte
        let mut pkt = packet_with_body(config::PACKET_BUFFER_SIZE, 64, &body);

        let cleartext_end = pkt.body_offset() + pkt.len();

        assert!(encrypt_full(&ExpandingCodec, &mut pkt).is_ok());

        assert_eq!(pkt.body(), expected_ciphertext(&body).as_slice());

        // The ciphertext must live in what used to be tailroom -- that is the
        // whole point -- with only the one-byte ZPI header relocated.
        assert_eq!(pkt.body_offset(), cleartext_end - 1);
    }

    #[test]
    fn test_encrypt_full_falls_back_when_tailroom_too_small() {
        let body: Vec<u8> = (0..60u8).collect();
        // Tailroom of 40 bytes cannot hold 59 + 24 bytes of ciphertext.
        let buf_size = Packet::MIN_BODY_OFFSET + body.len() + 40;
        let mut pkt = packet_with_body(buf_size, 0, &body);

        let cleartext_offset = pkt.body_offset();

        assert!(encrypt_full(&ExpandingCodec, &mut pkt).is_ok());

        // Same bytes as the in-place path, but written back over the original
        // body rather than into the tailroom.
        assert_eq!(pkt.body(), expected_ciphertext(&body).as_slice());
        assert_eq!(pkt.body_offset(), cleartext_offset);
    }

    #[test]
    fn test_encrypt_full_decrypt_full_round_trip() {
        let body: Vec<u8> = (0..60u8).collect();
        let mut pkt = packet_with_body(config::PACKET_BUFFER_SIZE, 64, &body);

        assert!(encrypt_full(&ExpandingCodec, &mut pkt).is_ok());
        assert_ne!(pkt.body(), body.as_slice());

        assert!(decrypt_full(&ExpandingCodec, ExpandingCodec.max_overhead(), &mut pkt).is_ok());
        assert_eq!(pkt.body(), body.as_slice());
    }

    #[test]
    fn test_decrypt_full_uses_tailroom_in_place() {
        let body: Vec<u8> = (0..60u8).collect(); // body[0] is the ZPI byte
        let ciphertext = expected_ciphertext(&body);
        let mut pkt = packet_with_body(config::PACKET_BUFFER_SIZE, 64, &ciphertext);

        let ciphertext_end = pkt.body_offset() + pkt.len();

        assert!(decrypt_full(&ExpandingCodec, ExpandingCodec.max_overhead(), &mut pkt).is_ok());

        assert_eq!(pkt.body(), body.as_slice());

        // The plaintext must live in what used to be tailroom -- that is the
        // whole point -- with only the one-byte ZPI header relocated.
        assert_eq!(pkt.body_offset(), ciphertext_end - 1);
    }

    #[test]
    fn test_decrypt_full_falls_back_when_tailroom_too_small() {
        let body: Vec<u8> = (0..60u8).collect();
        // 84 bytes of ciphertext; tailroom of 40 bytes cannot hold the 83
        // bytes decryption may emit, so this must take the scratch-buffer
        // path.
        let ciphertext = expected_ciphertext(&body);
        let buf_size = Packet::MIN_BODY_OFFSET + ciphertext.len() + 40;
        let mut pkt = packet_with_body(buf_size, 0, &ciphertext);

        let ciphertext_offset = pkt.body_offset();

        assert!(decrypt_full(&ExpandingCodec, ExpandingCodec.max_overhead(), &mut pkt).is_ok());

        // Same bytes as the in-place path, but written back over the original
        // body rather than into the tailroom.
        assert_eq!(pkt.body(), body.as_slice());
        assert_eq!(pkt.body_offset(), ciphertext_offset);
    }

    #[test]
    fn test_decrypt_full_rejects_short_packet() {
        // Body shorter than ZPI + padlen must be rejected on both counts.
        let mut pkt = packet_with_body(config::PACKET_BUFFER_SIZE, 64, &[]);
        assert!(decrypt_full(&ExpandingCodec, 0, &mut pkt).is_err());

        let mut pkt = packet_with_body(config::PACKET_BUFFER_SIZE, 64, &[0x07u8; 5]);
        assert!(decrypt_full(&ExpandingCodec, ExpandingCodec.max_overhead(), &mut pkt).is_err());
    }

    #[test]
    fn test_decrypt_full_codec_failure_is_reported() {
        // ExpandingCodec rejects ciphertexts shorter than its overhead; long
        // enough to pass the padlen==0 structure check, short enough to fail
        // inside the codec on the in-place path.
        let mut pkt = packet_with_body(config::PACKET_BUFFER_SIZE, 64, &[0x07u8; 5]);
        assert!(decrypt_full(&ExpandingCodec, 0, &mut pkt).is_err());
    }

    /// The pre-#385 implementation, kept in the test module so the benchmark
    /// below compares old and new on identical packets.
    fn encrypt_full_via_scratch_buffer(
        codec: &dyn Codec,
        pkt: &mut Packet,
    ) -> Result<(), km::EncryptionError> {
        let zpi_hdr_len = std::mem::size_of::<zdp::ZdpZpiHeader>();
        let mut enc_buf = [0u8; config::PACKET_BUFFER_SIZE];
        let encr_len = pkt.body().len() - zpi_hdr_len;

        match codec.encrypt_transport_stateless(
            &pkt.body()[zpi_hdr_len..encr_len + zpi_hdr_len],
            &mut enc_buf,
        ) {
            Ok(len) => {
                pkt.shrink_by(encr_len);
                pkt.put(&enc_buf[0..len]);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    #[test]
    #[ignore]
    fn bench_encrypt_full_paths() {
        use std::time::Instant;

        const ITERS: u32 = 500_000;
        let body: Vec<u8> = (0..64u8).collect();

        // One buffer, reused, so buffer allocation is not part of either
        // measurement.
        let mut buf = vec![0u8; config::PACKET_BUFFER_SIZE].into_boxed_slice();

        let run = |f: &dyn Fn(&dyn Codec, &mut Packet) -> Result<(), km::EncryptionError>,
                   buf: &mut Box<[u8]>| {
            let t = Instant::now();
            for _ in 0..ITERS {
                let owned = std::mem::replace(buf, Box::new([]));
                let mut pkt = Packet::new(owned, 64);
                pkt.put(body.as_slice());
                f(&ExpandingCodec, &mut pkt).unwrap();
                std::hint::black_box(pkt.body()[0]);
                *buf = pkt.destroy();
            }
            t.elapsed()
        };

        // Warm up, then measure each twice and keep the faster run.
        run(&encrypt_full, &mut buf);
        run(&encrypt_full_via_scratch_buffer, &mut buf);

        let new = run(&encrypt_full, &mut buf).min(run(&encrypt_full, &mut buf));
        let old = run(&encrypt_full_via_scratch_buffer, &mut buf)
            .min(run(&encrypt_full_via_scratch_buffer, &mut buf));

        println!(
            "encrypt_full 64B body: in-place {:?}/pkt, scratch-buffer {:?}/pkt",
            new / ITERS,
            old / ITERS
        );
    }

    #[test]
    fn test_encrypt_full_rejects_empty_packet() {
        let mut pkt = packet_with_body(config::PACKET_BUFFER_SIZE, 64, &[]);
        assert!(encrypt_full(&ExpandingCodec, &mut pkt).is_err());
    }

    #[test]
    fn test_encrypt_full_zpi_only_packet() {
        // Degenerate case: body is nothing but the ZPI byte, so the header
        // relocation is a self-copy.
        let body = [0x07u8];
        let mut pkt = packet_with_body(config::PACKET_BUFFER_SIZE, 64, &body);

        assert!(encrypt_full(&ExpandingCodec, &mut pkt).is_ok());
        assert_eq!(pkt.body(), expected_ciphertext(&body).as_slice());
    }

    #[test]
    fn test_add_and_check_hmac() {
        let buf = Box::new([0u8; PACKET_BUFFER_SIZE]);
        let mut pkt = Packet::new(buf, 64);

        pkt.put(&b"this is a test of hmac"[..]);
        let key: [u8; 32] = [6u8; 32];

        let orig_len = pkt.body().len();

        encrypt_hmac(key, &mut pkt);

        assert!(pkt.body().len() == orig_len + zdp::ZDP_PACKET_MAC_SIZE); // did add hmac

        let res = decrypt_hmac(key, &mut pkt);
        assert!(res.is_ok());

        assert!(pkt.body().len() == orig_len); // did remove hmac
    }

    #[test]
    fn test_add_and_check_hmac_fail() {
        let buf = Box::new([0u8; PACKET_BUFFER_SIZE]);
        let mut pkt = Packet::new(buf, 64);

        pkt.put(&b"this is a test of hmac"[..]);
        let key: [u8; 32] = [6u8; 32];

        let orig_len = pkt.body().len();

        encrypt_hmac(key, &mut pkt);

        assert!(pkt.body().len() == orig_len + zdp::ZDP_PACKET_MAC_SIZE); // did add hmac

        let wrong_key: [u8; 32] = [7u8; 32];

        let res = decrypt_hmac(wrong_key, &mut pkt);
        assert!(res.is_err());
    }

    #[test]
    fn test_ipv4_ttl_reduction() {
        let mut buf = Box::new([0u8; config::PACKET_BUFFER_SIZE]);
        let offset = Packet::MIN_BODY_OFFSET + 123;
        let data = [5; 50].as_slice();
        buf[offset..offset + 50].copy_from_slice(data);
        let mut pkt = Packet::new_with_existing_data(buf, Packet::MIN_BODY_OFFSET + 123, 50);

        pkt.metadata_mut().set_l3_type(L3Type::Ipv4);
        let body = pkt.body_mut();

        let header_bytes = &mut body[..size_of::<IPv4Header>()];
        let ipv4_header = IPv4Header::mut_from_bytes(header_bytes).unwrap();
        ipv4_header.ttl = 3;

        assert!(ipv4_header.ttl == 3);

        let result = decrement_ttl(&mut pkt);

        let new_body = pkt.body_mut();
        let new_header_bytes = &mut new_body[..size_of::<IPv4Header>()];
        let new_ipv4_header = IPv4Header::mut_from_bytes(new_header_bytes).unwrap();

        assert!(result == false);
        assert!(new_ipv4_header.ttl == 2);
    }

    #[test]
    fn test_ipv4_ttl_reduction_with_destroy() {
        let mut buf = Box::new([0u8; config::PACKET_BUFFER_SIZE]);
        let offset = Packet::MIN_BODY_OFFSET + 123;
        let data = [5; 50].as_slice();
        buf[offset..offset + 50].copy_from_slice(data);
        let mut pkt = Packet::new_with_existing_data(buf, Packet::MIN_BODY_OFFSET + 123, 50);

        pkt.metadata_mut().set_l3_type(L3Type::Ipv4);
        let body = pkt.body_mut();

        let header_bytes = &mut body[..size_of::<IPv4Header>()];
        let ipv4_header = IPv4Header::mut_from_bytes(header_bytes).unwrap();
        ipv4_header.ttl = 1;

        assert!(ipv4_header.ttl == 1);

        let result = decrement_ttl(&mut pkt);

        let new_body = pkt.body_mut();
        let new_header_bytes = &mut new_body[..size_of::<IPv4Header>()];
        let new_ipv4_header = IPv4Header::mut_from_bytes(new_header_bytes).unwrap();

        assert!(result == true);
        assert!(new_ipv4_header.ttl == 0);
    }

    #[test]
    fn test_ipv6_ttl_reduction() {
        let mut buf = Box::new([0u8; config::PACKET_BUFFER_SIZE]);
        let offset = Packet::MIN_BODY_OFFSET + 123;
        let data = [5; 50].as_slice();
        buf[offset..offset + 50].copy_from_slice(data);
        let mut pkt = Packet::new_with_existing_data(buf, Packet::MIN_BODY_OFFSET + 123, 50);

        pkt.metadata_mut().set_l3_type(L3Type::Ipv6);
        let body = pkt.body_mut();

        let header_bytes = &mut body[..size_of::<IPv6Header>()];
        let ipv6_header = IPv6Header::mut_from_bytes(header_bytes).unwrap();
        ipv6_header.hop_limit = 3;

        assert!(ipv6_header.hop_limit == 3);

        let result = decrement_ttl(&mut pkt);

        let new_body = pkt.body_mut();
        let new_header_bytes = &mut new_body[..size_of::<IPv6Header>()];
        let new_ipv6_header = IPv6Header::mut_from_bytes(new_header_bytes).unwrap();

        assert!(result == false);
        assert!(new_ipv6_header.hop_limit == 2);
    }

    #[test]
    fn test_ipv6_ttl_reduction_with_destroy() {
        let mut buf = Box::new([0u8; config::PACKET_BUFFER_SIZE]);
        let offset = Packet::MIN_BODY_OFFSET + 123;
        let data = [5; 50].as_slice();
        buf[offset..offset + 50].copy_from_slice(data);
        let mut pkt = Packet::new_with_existing_data(buf, Packet::MIN_BODY_OFFSET + 123, 50);

        pkt.metadata_mut().set_l3_type(L3Type::Ipv6);
        let body = pkt.body_mut();

        let header_bytes = &mut body[..size_of::<IPv6Header>()];
        let ipv6_header = IPv6Header::mut_from_bytes(header_bytes).unwrap();
        ipv6_header.hop_limit = 1;

        assert!(ipv6_header.hop_limit == 1);

        let result = decrement_ttl(&mut pkt);

        let new_body = pkt.body_mut();
        let new_header_bytes = &mut new_body[..size_of::<IPv6Header>()];
        let new_ipv6_header = IPv6Header::mut_from_bytes(new_header_bytes).unwrap();

        assert!(result == true);
        assert!(new_ipv6_header.hop_limit == 0);
    }
}
