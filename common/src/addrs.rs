use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Default prefix length for local tun IPv6 ZPR addresses.
pub const ZPRNET_PREFIX_LEN: u8 = 32;

// Well-known addresses.

pub const ZPR_INTERNAL_NETWORK: Ipv6Addr = Ipv6Addr::new(0xfd5a, 0x5052, 0, 0, 0, 0, 0, 0);
pub const ZPR_TEMP_LOCAL_ADDRESS: Ipv6Addr = Ipv6Addr::new(0xfc00, 0x5a, 0x50, 0x52, 0, 0, 0, 1);

pub const DEFAULT_TETHER_PORT: u16 = 5000;
pub const DEFAULT_LINK_PORT: u16 = 5001;

pub const VISA_SERVICE_ADDR: IpAddr =
    IpAddr::V6(Ipv6Addr::from_bits(ZPR_INTERNAL_NETWORK.to_bits() | 1));
pub const VISA_SERVICE_PROTO: u8 = 6 /* TCP */;
pub const VISA_SERVICE_PORT: u16 = 5002;

/// True if `addr` is a ZPR address: inside `ZPR_INTERNAL_NETWORK/ZPRNET_PREFIX_LEN`
/// (`fd5a:5052::/32`). A peer at such an address reached us over ZPR rather than
/// over the substrate. No IPv4 address is a ZPR address.
pub fn is_zpr_addr(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V6(v6) => {
            // Compare the top ZPRNET_PREFIX_LEN bits with the ZPR network's.
            let mask = u128::MAX << (128 - u32::from(ZPRNET_PREFIX_LEN));
            v6.to_bits() & mask == ZPR_INTERNAL_NETWORK.to_bits() & mask
        }
        IpAddr::V4(_) => false,
    }
}

/// True if `addr` may be a Zode's LAN candidate (ZBOLT v1.1, hard requirement H4
/// in `docs/ZBOLT.md`, "LAN candidates", org-zpr/zl-zipline#338): a private
/// address a peer behind the same NAT may probe.
///
/// Accepted are exactly the private ranges, with a nonzero port:
/// - IPv4 `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16` (RFC 1918);
/// - IPv6 unique local addresses `fc00::/7` (RFC 4193) with no scope id, except
///   ZPR space (`is_zpr_addr`) and the macOS TUN placeholder
///   (`ZPR_TEMP_LOCAL_ADDRESS`), which are never a host's LAN address.
///
/// Everything else is refused by construction: public addresses, shared address
/// space `100.64.0.0/10` (RFC 6598, carrier-grade NAT, which spans sites),
/// loopback, link-local, unspecified, multicast and broadcast. There is no
/// canonicalization: an IPv4-mapped IPv6 address is not a candidate.
///
/// This is the one predicate for a LAN candidate: the visa service, the `Link`
/// decoder and the Zode's own reporting all call it.
pub fn is_lan_candidate(addr: &SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr {
        SocketAddr::V4(v4) => v4.ip().is_private(),
        SocketAddr::V6(v6) => {
            let ip = v6.ip();
            v6.scope_id() == 0
                && ip.is_unique_local()
                && !is_zpr_addr(&IpAddr::V6(*ip))
                && *ip != ZPR_TEMP_LOCAL_ADDRESS
        }
    }
}

/// Whether the Zode at ZPR address `own` is the end that dials its direct link
/// to the Zode at `peer` (docs/ZODE_LINKS.md, "Who dials"). `None` when the
/// addresses are equal: such a link is invalid and nobody dials it.
///
/// The lower address dials, or the higher one if `reverse_dial`
/// (vs.capnp `Link.reverseDial`) is set. Addresses compare as 128-bit unsigned
/// integers, an IPv4 address as its IPv4-mapped IPv6 form.
///
/// This is the one address rule for who dials: the Zodes and the visa service
/// both call it. It knows nothing of relays or initial links; the caller decides
/// those first, and they ignore `reverse_dial`.
pub fn dials(own: IpAddr, peer: IpAddr, reverse_dial: bool) -> Option<bool> {
    // The 128-bit integer an address is ordered by.
    let order_key = |addr| match addr {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().to_bits(),
        IpAddr::V6(v6) => v6.to_bits(),
    };
    let (own, peer) = (order_key(own), order_key(peer));
    (own != peer).then_some((own < peer) != reverse_dial)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    /// Parse each of `addrs` as a `SocketAddr`.
    fn sock_addrs(addrs: &[&str]) -> Vec<SocketAddr> {
        addrs.iter().map(|a| a.parse().unwrap()).collect()
    }

    /// Only ZPRnet addresses are ZPR addresses: a substrate address (of either family) is
    /// not, which is what distinguishes a node arriving over a link from the first node.
    #[test]
    fn test_is_zpr_addr() {
        assert!(is_zpr_addr(&"fd5a:5052:90de:1::1".parse().unwrap()));
        assert!(is_zpr_addr(&"fd5a:5052::1".parse().unwrap()));
        assert!(is_zpr_addr(&"fd5a:5052:ffff:ffff::1".parse().unwrap()));
        assert!(!is_zpr_addr(&"fd5a:5053::1".parse().unwrap()));
        assert!(!is_zpr_addr(&"fd00:1234::1".parse().unwrap()));
        assert!(!is_zpr_addr(&"10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn lan_candidate_accepts_private_ranges() {
        for addr in sock_addrs(&[
            "10.1.2.3:5001",
            "172.16.0.1:1",
            "172.31.255.254:1",
            "192.168.1.1:1",
            "[fd00::1]:5001",
            "[fc00::1]:1",
        ]) {
            assert!(is_lan_candidate(&addr), "{addr} must be a candidate");
        }
    }

    #[test]
    fn lan_candidate_refuses_everything_else() {
        for addr in sock_addrs(&[
            "8.8.8.8:1",
            "172.32.0.1:1",
            "100.64.0.1:1",
            "100.127.255.254:1",
            "127.0.0.1:1",
            "169.254.1.1:1",
            "0.0.0.0:1",
            "[::]:1",
            "[::1]:1",
            "[fe80::1]:1",
            "[2001:db8::1]:1",
            "[::ffff:10.0.0.1]:1",
            "[fd5a:5052::1]:1",
            "[fd5a:5052:90de:1::1]:1",
            "10.0.0.1:0",
            "[fd00::1%3]:1",
        ]) {
            assert!(!is_lan_candidate(&addr), "{addr} must not be a candidate");
        }
    }

    /// The macOS TUN placeholder is in fc00::/7 but outside ZPR space; it is
    /// never a host's LAN address.
    #[test]
    fn lan_candidate_refuses_the_temp_local_address() {
        let addr = SocketAddr::new(ZPR_TEMP_LOCAL_ADDRESS.into(), 5001);
        assert!(!is_lan_candidate(&addr));
    }

    /// Without `reverse_dial` the lower address dials, with it the higher. IPv4
    /// orders as its IPv4-mapped IPv6 form: `::ffff:10.0.0.1` is below
    /// `fd5a::1` and above `::1`. For either flag value exactly one end dials.
    #[test]
    fn exactly_one_end_dials() {
        for (lower, higher) in [
            ("fd5a::1", "fd5a::2"),
            ("10.0.0.1", "10.0.0.2"),
            ("10.0.0.1", "fd5a::1"),
            ("::1", "10.0.0.1"),
        ] {
            let (low, high) = (lower.parse().unwrap(), higher.parse().unwrap());
            for reverse_dial in [false, true] {
                let what = format!("{lower}, {higher}, reverse_dial {reverse_dial}");
                assert_eq!(
                    dials(low, high, reverse_dial),
                    Some(!reverse_dial),
                    "{what}"
                );
                assert_eq!(dials(high, low, reverse_dial), Some(reverse_dial), "{what}");
            }
        }
    }

    /// Equal addresses decide nothing: neither end dials, whatever the flag. An
    /// IPv4 address equals its IPv4-mapped IPv6 form.
    #[test]
    fn nobody_dials_between_equal_addresses() {
        for (own, peer) in [("fd5a::1", "fd5a::1"), ("10.0.0.1", "::ffff:10.0.0.1")] {
            let (own, peer) = (own.parse().unwrap(), peer.parse().unwrap());
            for reverse_dial in [false, true] {
                assert_eq!(dials(own, peer, reverse_dial), None);
                assert_eq!(dials(peer, own, reverse_dial), None);
            }
        }
    }
}
