//! ZPR Traffic Classifiers
//!
//! Probably, most of this functionality should live in the zpr crate,
//! and the serialization/deserialization should move into the zdp module.
//! For now, it's all here together.

use crate::classifier::{self, ClassifierResult};
use crate::defs;
use crate::zdp;
use bytes::{Buf, BufMut};
use zpr::packet_info::{CompressionMode, L3Type, compression_mode};
use zpr_ext::zerocopy::{FromBytesExt, IntoBytesExt};
use zpr_utils::net_defs;

/// IP 5-Tuple Traffic Classifier, and the role of the stream it is for.
#[derive(Clone)]
pub struct Ip5TupleTc {
    five_tuple: defs::FiveTuple,
    /// See [Self::is_request].
    is_request: bool,
}

impl Ip5TupleTc {
    /// Interpret a five-tuple as a traffic classifier.  Ports specified as 0
    /// are interpreted as wildcards.  `is_request` is the role of the visa the
    /// stream is bound under ([Self::is_request]).
    pub fn new(five_tuple: defs::FiveTuple, is_request: bool) -> Self {
        Self {
            five_tuple,
            is_request,
        }
    }

    /// Whether the stream is for requests, from a client to a server.  If
    /// not, a TCP or UDP stream is for replies.  ICMP streams have no role,
    /// and are never for requests.
    ///
    /// This comes from the visa, and is never guessed from which port is a
    /// wildcard: a visa may name both ports.  It plays no part in matching a
    /// packet ([Self::classify_5t]).
    pub fn is_request(&self) -> bool {
        self.is_request
    }

    /// Represent the classifier as a five-tuple.  Wildcard ports are
    /// represented as 0.
    pub fn five_tuple(&self) -> &defs::FiveTuple {
        &self.five_tuple
    }

    /// TEMPORARY: Return compression mode flags indicating whether ports are wildcarded.
    pub fn compression_mode(&self) -> CompressionMode {
        let mut mode: CompressionMode = 0;

        if self.five_tuple.src_port != 0 {
            mode |= compression_mode::SOURCE_PORT_PRESENT;
        }

        if self.five_tuple.dst_port != 0 {
            mode |= compression_mode::DESTINATION_PORT_PRESENT;
        }

        mode
    }

    /// Serialize the classifier to a buffer.
    pub fn serialize(&self, buf: &mut impl BufMut) {
        let mut flags = 0;

        match self.five_tuple.l3_type {
            L3Type::Ipv4 => flags |= zdp::traffic_classifier_flags::IPV4,
            L3Type::Ipv6 => (), // default is IPv6
            _ => panic!("must be IPv4 or IPv6"),
        }

        if self.five_tuple.src_port != 0 {
            flags |= zdp::traffic_classifier_flags::SOURCE_PORT_PRESENT;
        }

        if self.five_tuple.dst_port != 0 {
            flags |= zdp::traffic_classifier_flags::DESTINATION_PORT_PRESENT;
        }

        if self.is_request {
            flags |= zdp::traffic_classifier_flags::REQUEST;
        }

        zdp::ZdpTrafficClassifierHeader {
            flags,
            ip_protocol: self.five_tuple.l4_protocol,
        }
        .write_to_buf(buf)
        .unwrap();

        match self.five_tuple.l3_type {
            L3Type::Ipv4 => {
                buf.put(self.five_tuple.src_address.read_as_v4().as_slice());
                buf.put(self.five_tuple.dst_address.read_as_v4().as_slice());
            }

            L3Type::Ipv6 => {
                buf.put(self.five_tuple.src_address.v6.as_slice());
                buf.put(self.five_tuple.dst_address.v6.as_slice());
            }

            _ => panic!("must be IPv4 or IPv6"),
        }

        if self.five_tuple.src_port != 0 {
            buf.put_u16(self.five_tuple.src_port);
        }

        if self.five_tuple.dst_port != 0 {
            buf.put_u16(self.five_tuple.dst_port);
        }
    }

    /// Deserialize the classifier from a buffer.
    pub fn deserialize(buf: &mut impl Buf) -> Result<Self, ()> {
        let Ok(hdr) = zdp::ZdpTrafficClassifierHeader::read_from_buf(buf) else {
            return Err(());
        };

        let l3_type;
        let src_address;
        let dst_address;

        if hdr.flags & zdp::traffic_classifier_flags::IPV4 != 0 {
            l3_type = L3Type::Ipv4;

            if buf.remaining() < 2 * net_defs::IPV4_ADDRESS_SIZE {
                return Err(());
            }

            src_address = buf_get_ipv4(buf);
            dst_address = buf_get_ipv4(buf);
        } else {
            l3_type = L3Type::Ipv6;

            if buf.remaining() < 2 * net_defs::IPV6_ADDRESS_SIZE {
                return Err(());
            }

            src_address = buf_get_ipv6(buf);
            dst_address = buf_get_ipv6(buf);
        }

        let mut src_port = 0;
        let mut dst_port = 0;

        if hdr.flags & zdp::traffic_classifier_flags::SOURCE_PORT_PRESENT != 0 {
            src_port = buf.try_get_u16().map_err(|_| ())?;
        }

        if hdr.flags & zdp::traffic_classifier_flags::DESTINATION_PORT_PRESENT != 0 {
            dst_port = buf.try_get_u16().map_err(|_| ())?;
        }

        let five_tuple = defs::FiveTuple {
            l3_type,
            l4_protocol: hdr.ip_protocol,
            src_address,
            dst_address,
            src_port,
            dst_port,
        };
        let is_request = hdr.flags & zdp::traffic_classifier_flags::REQUEST != 0;

        Ok(Self::new(five_tuple, is_request))
    }

    /// If the specified packet body matches this classifier, the packet's own
    /// five-tuple, with no wildcards, and what the classifier found.  `None`
    /// if it does not match, or is malformed.  Both come from one pass over
    /// the headers, so further checks of the packet need no other parser.
    pub fn classify_packet(
        &self,
        l3_type: L3Type,
        body: &[u8],
    ) -> Option<(defs::FiveTuple, ClassifierResult)> {
        // Derive the 5-tuple from the packet body.  Reject if packet is malformed.
        let mut ft = defs::FiveTuple::default();
        let classification = classifier::classify(&mut ft, body).ok()?;

        // We do not accept fragments non-IP packets.
        if !matches!(
            classification,
            ClassifierResult::OK { .. } | ClassifierResult::UnclassifiedL4
        ) {
            return None;
        }

        // The classifier guesses the L3 type from the packet body; confirm it matches
        // the claimed L3 type from the upper layer.
        if ft.l3_type != l3_type {
            return None;
        }

        self.classify_5t(&ft).then_some((ft, classification))
    }

    /// Does a packet with the specified 5-tuple match this classifier.
    pub fn classify_5t(&self, five_tuple: &defs::FiveTuple) -> bool {
        if five_tuple.l3_type != self.five_tuple.l3_type {
            return false;
        }

        if five_tuple.src_address != self.five_tuple.src_address
            || five_tuple.dst_address != self.five_tuple.dst_address
        {
            return false;
        }

        if five_tuple.l4_protocol != self.five_tuple.l4_protocol {
            return false;
        }

        if self.five_tuple.src_port != 0 && five_tuple.src_port != self.five_tuple.src_port {
            return false;
        }

        if self.five_tuple.dst_port != 0 && five_tuple.dst_port != self.five_tuple.dst_port {
            return false;
        }

        true
    }
}

impl std::fmt::Display for Ip5TupleTc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        write!(f, "{}", self.five_tuple)
    }
}

fn buf_get_ipv4(buf: &mut impl Buf) -> net_defs::IpAddress {
    <[u8; net_defs::IPV4_ADDRESS_SIZE]>::try_from(&*buf.copy_to_bytes(net_defs::IPV4_ADDRESS_SIZE))
        .unwrap()
        .into()
}

fn buf_get_ipv6(buf: &mut impl Buf) -> net_defs::IpAddress {
    <[u8; net_defs::IPV6_ADDRESS_SIZE]>::try_from(&*buf.copy_to_bytes(net_defs::IPV6_ADDRESS_SIZE))
        .unwrap()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TCP or UDP five-tuple, with 0 for a wildcard port.
    fn five_tuple(
        l3_type: L3Type,
        l4_protocol: net_defs::IpProtocol,
        src_port: u16,
        dst_port: u16,
    ) -> defs::FiveTuple {
        let (src_address, dst_address) = match l3_type {
            L3Type::Ipv4 => ([10, 0, 0, 1].into(), [10, 0, 0, 2].into()),
            _ => ([0xfd; 16].into(), [0xfe; 16].into()),
        };
        defs::FiveTuple {
            l3_type,
            l4_protocol,
            src_address,
            dst_address,
            src_port,
            dst_port,
        }
    }

    /// The role and the five-tuple survive serialization, whichever ports
    /// are wildcards.
    #[test]
    fn test_each_role_round_trips() {
        for l3_type in [L3Type::Ipv4, L3Type::Ipv6] {
            for protocol in [net_defs::ip_number::TCP, net_defs::ip_number::UDP] {
                for (src_port, dst_port) in [(0, 80), (80, 0), (40000, 80), (0, 0)] {
                    for is_request in [false, true] {
                        let ft = five_tuple(l3_type, protocol, src_port, dst_port);
                        let mut buf = Vec::new();
                        Ip5TupleTc::new(ft, is_request).serialize(&mut buf);

                        let tc = Ip5TupleTc::deserialize(&mut buf.as_slice()).unwrap();

                        assert_eq!(tc.is_request(), is_request, "{ft}");
                        assert!(tc.five_tuple() == &ft, "{ft}");
                    }
                }
            }
        }
    }

    /// A classifier whose request bit is not set is for replies, whatever
    /// other bits and ports it has.
    #[test]
    fn test_a_classifier_without_the_request_bit_is_a_reply() {
        use zdp::traffic_classifier_flags::{DESTINATION_PORT_PRESENT, IPV4};

        // The bytes of 10.0.0.1:any -> 10.0.0.2:80 over TCP.
        let mut bytes = vec![IPV4 | DESTINATION_PORT_PRESENT, net_defs::ip_number::TCP];
        bytes.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2, 0, 80]);

        let tc = Ip5TupleTc::deserialize(&mut bytes.as_slice()).unwrap();

        assert!(!tc.is_request());
        assert!(tc.five_tuple() == &five_tuple(L3Type::Ipv4, net_defs::ip_number::TCP, 0, 80));
    }
}
