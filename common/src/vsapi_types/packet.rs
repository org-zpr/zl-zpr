use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::packet_info::L3Type;
use crate::vsapi::v1;
use crate::vsapi_types::VsapiTypeError;

pub trait HasFiveTuple {
    fn get_five_tuple(&self) -> VsapiFiveTuple;
}

/// A description of a packet between a sender and reciever.
#[derive(Debug)]
pub struct PacketDesc {
    pub five_tuple: VsapiFiveTuple,
    /// TODO: Can multiple flags be passed with the PacketDesc?
    pub comm_flags: CommFlag,
    /// See [PacketDesc::opening].
    pub opening: bool,
}

/// Special hint that is passed with a [PacketDesc].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommFlag {
    /// TODO: document this
    BiDirectional,
    /// TODO: document this
    UniDirectional,
    /// Is-a re-request, includes previous visa id.
    ReRequest(u64),
}

/// FiveTuple representation
#[derive(Copy, Clone, Debug, Serialize, Deserialize)]
pub struct VsapiFiveTuple {
    pub source_addr: IpAddr,
    pub dest_addr: IpAddr,
    pub l3_type: L3Type,
    pub l4_protocol: VsapiIpProtocol,
    pub source_port: u16,
    pub dest_port: u16,
}

/// In conjunction with vsapi_ip_number, represents the protocol the traffic is running on
pub type VsapiIpProtocol = u8;

/// In conjunction with VsapiIpProtocol, represents the protocol the traffic is running on
pub mod vsapi_ip_number {
    use super::VsapiIpProtocol;

    pub const HOPOPT: VsapiIpProtocol = 0;
    pub const ICMP: VsapiIpProtocol = 1;
    pub const IPINIP: VsapiIpProtocol = 4;
    pub const TCP: VsapiIpProtocol = 6;
    pub const UDP: VsapiIpProtocol = 17;
    pub const IPV6_ROUTE: VsapiIpProtocol = 43;
    pub const IPV6_FRAG: VsapiIpProtocol = 44;
    pub const AH: VsapiIpProtocol = 51;
    pub const IPV6_ICMP: VsapiIpProtocol = 58;
    pub const IPV6_OPTS: VsapiIpProtocol = 60;
}

impl HasFiveTuple for VsapiFiveTuple {
    fn get_five_tuple(&self) -> VsapiFiveTuple {
        *self
    }
}

impl VsapiFiveTuple {
    pub fn new(
        l3_type: L3Type,
        source_addr: IpAddr,
        dest_addr: IpAddr,
        l4_protocol: VsapiIpProtocol,
        source_port: u16,
        dest_port: u16,
    ) -> Self {
        Self {
            source_addr,
            dest_addr,
            l3_type,
            l4_protocol,
            source_port,
            dest_port,
        }
    }
}

impl PacketDesc {
    pub fn new_tcp(
        source_addr: &str,
        dest_addr: &str,
        source_port: u16,
        dest_port: u16,
    ) -> Result<Self, VsapiTypeError> {
        let saddr: IpAddr = source_addr.parse()?;
        Ok(PacketDesc {
            five_tuple: VsapiFiveTuple::new(
                L3Type::new_from_addr(&saddr),
                saddr,
                dest_addr.parse()?,
                vsapi_ip_number::TCP,
                source_port,
                dest_port,
            ),
            comm_flags: CommFlag::BiDirectional,
            opening: false,
        })
    }

    pub fn new_udp(
        source_addr: &str,
        dest_addr: &str,
        source_port: u16,
        dest_port: u16,
    ) -> Result<Self, VsapiTypeError> {
        let saddr: IpAddr = source_addr.parse()?;
        Ok(PacketDesc {
            five_tuple: VsapiFiveTuple::new(
                L3Type::new_from_addr(&saddr),
                saddr,
                dest_addr.parse()?,
                vsapi_ip_number::UDP,
                source_port,
                dest_port,
            ),
            comm_flags: CommFlag::BiDirectional,
            opening: false,
        })
    }

    pub fn new_icmp(
        source_addr: &str,
        dest_addr: &str,
        icmp_type: u8,
        icmp_code: u8,
    ) -> Result<Self, VsapiTypeError> {
        let saddr: IpAddr = source_addr.parse()?;
        Ok(PacketDesc {
            five_tuple: VsapiFiveTuple::new(
                L3Type::new_from_addr(&saddr),
                saddr,
                dest_addr.parse()?,
                if saddr.is_ipv4() {
                    vsapi_ip_number::ICMP
                } else {
                    vsapi_ip_number::IPV6_ICMP
                },
                icmp_type as u16,
                icmp_code as u16,
            ),
            comm_flags: CommFlag::UniDirectional,
            opening: false,
        })
    }

    pub fn new_tcp_with_addr(
        source_addr: IpAddr,
        dest_addr: IpAddr,
        source_port: u16,
        dest_port: u16,
    ) -> Result<Self, VsapiTypeError> {
        Ok(PacketDesc {
            five_tuple: VsapiFiveTuple::new(
                L3Type::new_from_addr(&source_addr),
                source_addr,
                dest_addr,
                vsapi_ip_number::TCP,
                source_port,
                dest_port,
            ),
            comm_flags: CommFlag::BiDirectional,
            opening: false,
        })
    }

    pub fn new_udp_with_addr(
        source_addr: IpAddr,
        dest_addr: IpAddr,
        source_port: u16,
        dest_port: u16,
    ) -> Result<Self, VsapiTypeError> {
        Ok(PacketDesc {
            five_tuple: VsapiFiveTuple::new(
                L3Type::new_from_addr(&source_addr),
                source_addr,
                dest_addr,
                vsapi_ip_number::UDP,
                source_port,
                dest_port,
            ),
            comm_flags: CommFlag::BiDirectional,
            opening: false,
        })
    }

    pub fn new_icmp_with_addr(
        source_addr: IpAddr,
        dest_addr: IpAddr,
        icmp_type: u8,
        icmp_code: u8,
    ) -> Result<Self, VsapiTypeError> {
        Ok(PacketDesc {
            five_tuple: VsapiFiveTuple::new(
                L3Type::new_from_addr(&source_addr),
                source_addr,
                dest_addr,
                if source_addr.is_ipv4() {
                    vsapi_ip_number::ICMP
                } else {
                    vsapi_ip_number::IPV6_ICMP
                },
                icmp_type as u16,
                icmp_code as u16,
            ),
            comm_flags: CommFlag::UniDirectional,
            opening: false,
        })
    }

    pub fn is_tcpudp(&self) -> bool {
        self.five_tuple.l4_protocol == vsapi_ip_number::TCP
            || self.five_tuple.l4_protocol == vsapi_ip_number::UDP
    }

    /// Get a reference to the five_tuple source addr.
    pub fn source_addr(&self) -> &IpAddr {
        &self.five_tuple.source_addr
    }
    /// Get a reference to the five_tuple destination addr.
    pub fn dest_addr(&self) -> &IpAddr {
        &self.five_tuple.dest_addr
    }
    /// Get the source port (or icmp TYPE)
    pub fn source_port(&self) -> u16 {
        self.five_tuple.source_port
    }
    /// Get the destination port (or icmp CODE)
    pub fn dest_port(&self) -> u16 {
        self.five_tuple.dest_port
    }
    /// Get the L4 protocol number.
    pub fn protocol(&self) -> VsapiIpProtocol {
        self.five_tuple.l4_protocol
    }
    /// Whether the packet opens a TCP connection: protocol TCP, SYN set, ACK
    /// not set. The requesting node reports this from the packet's own
    /// headers. The constructors set it to false.
    pub fn opening(&self) -> bool {
        self.opening
    }
}

impl TryFrom<v1::packet_desc::Reader<'_>> for PacketDesc {
    type Error = VsapiTypeError;

    /// Returns error if fields are not set or if IP addres are badly formatted
    fn try_from(reader: v1::packet_desc::Reader<'_>) -> Result<Self, Self::Error> {
        let source_ip = reader.get_source_addr()?;
        let source = match source_ip.which()? {
            v1::ip_addr::V4(ipv4) => {
                let octets: [u8; 4] = ipv4?.try_into()?;
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            v1::ip_addr::V6(ipv6) => {
                let octets: [u8; 16] = ipv6?.try_into()?;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
        };
        let dest_ip = reader.get_dest_addr()?;
        let dest = match dest_ip.which()? {
            v1::ip_addr::V4(ipv4) => {
                let octets: [u8; 4] = ipv4?.try_into()?;
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            v1::ip_addr::V6(ipv6) => {
                let octets: [u8; 16] = ipv6?.try_into()?;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
        };
        let source_port = reader.get_source_port();
        let dest_port = reader.get_dest_port();
        let protocol = reader.get_protocol();
        let comm_flags = match reader.get_comm_type()? {
            v1::CommType::Bidirectional => CommFlag::BiDirectional,
            v1::CommType::Unidirectional => CommFlag::UniDirectional,
            v1::CommType::Rerequest => CommFlag::ReRequest(0), // TODO
        };

        Ok(PacketDesc {
            five_tuple: VsapiFiveTuple::new(
                L3Type::new_from_addr(&source),
                source,
                dest,
                protocol,
                source_port,
                dest_port,
            ),
            comm_flags,
            opening: reader.get_opening(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::write_to::WriteTo;

    /// Encode a PacketDesc with the production writer and decode it with the
    /// production reader.
    fn round_trip(pdesc: &PacketDesc) -> PacketDesc {
        let mut msg = capnp::message::Builder::new_default();
        pdesc.write_to(&mut msg.init_root::<v1::packet_desc::Builder<'_>>());
        let reader: v1::packet_desc::Reader<'_> = msg.get_root_as_reader().unwrap();
        PacketDesc::try_from(reader).expect("a written packet description must decode")
    }

    /// Both values of `opening` survive the trip, and the other fields are
    /// not disturbed by it.
    #[test]
    fn test_opening_round_trips() {
        for opening in [false, true] {
            let mut pdesc = PacketDesc::new_tcp("fd5a::1", "fd5a::2", 40000, 443).unwrap();
            pdesc.opening = opening;

            let decoded = round_trip(&pdesc);

            assert_eq!(decoded.opening(), opening);
            assert_eq!(decoded.source_addr(), pdesc.source_addr());
            assert_eq!(decoded.dest_addr(), pdesc.dest_addr());
            assert_eq!(decoded.protocol(), vsapi_ip_number::TCP);
            assert_eq!(decoded.source_port(), 40000);
            assert_eq!(decoded.dest_port(), 443);
            assert_eq!(decoded.comm_flags, CommFlag::BiDirectional);
        }
    }

    /// A message whose sender never set the field decodes as not opening.
    #[test]
    fn test_unset_opening_decodes_as_false() {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut root: v1::packet_desc::Builder<'_> = msg.init_root();
            let addr: IpAddr = "fd5a::1".parse().unwrap();
            addr.write_to(&mut root.reborrow().init_source_addr());
            addr.write_to(&mut root.reborrow().init_dest_addr());
        }
        let reader: v1::packet_desc::Reader<'_> = msg.get_root_as_reader().unwrap();
        assert!(!PacketDesc::try_from(reader).unwrap().opening());
    }

    /// No constructor claims that its packet opens a connection.
    #[test]
    fn test_constructors_default_to_not_opening() {
        let (src, dst) = ("fd5a::1", "fd5a::2");
        let (src_addr, dst_addr) = (src.parse().unwrap(), dst.parse().unwrap());
        for pdesc in [
            PacketDesc::new_tcp(src, dst, 1, 2),
            PacketDesc::new_udp(src, dst, 1, 2),
            PacketDesc::new_icmp(src, dst, 128, 0),
            PacketDesc::new_tcp_with_addr(src_addr, dst_addr, 1, 2),
            PacketDesc::new_udp_with_addr(src_addr, dst_addr, 1, 2),
            PacketDesc::new_icmp_with_addr(src_addr, dst_addr, 128, 0),
        ] {
            assert!(!pdesc.unwrap().opening());
        }
    }
}
