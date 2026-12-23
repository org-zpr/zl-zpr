use crate::addrs;
use crate::vsapi::v1;
use crate::vsapi_types::{SockAddr, VsapiTypeError};
use std::net::{IpAddr, SocketAddr};

/// Length in bytes of a ZBOLT pair key (`Link.zboltKey`).
pub const ZBOLT_KEY_LEN: usize = 32;

/// A ZBOLT pair key (vs.capnp `Link.zboltKey`): 32 random bytes the visa
/// service mints for one pair of Zodes and sends to both ends. The Zodes
/// authenticate their ZBOLT probes with keys derived from it.
///
/// It is a secret (hard requirement H2 in `docs/ZBOLT.md`, "LAN candidates"):
/// never logged, never shown, never written to disk. So `Debug` prints
/// `ZboltKey(..)` and nothing of the key, and there is no `Display` and no serde.
#[derive(Clone, PartialEq, Eq)]
pub struct ZboltKey([u8; ZBOLT_KEY_LEN]);

impl ZboltKey {
    /// Wrap `bytes` as a pair key.
    pub fn from_bytes(bytes: [u8; ZBOLT_KEY_LEN]) -> Self {
        ZboltKey(bytes)
    }

    /// The key's bytes, for writing it to the wire and deriving subkeys from it.
    pub fn as_bytes(&self) -> &[u8; ZBOLT_KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for ZboltKey {
    /// Redacted: the key is a secret and must never reach a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ZboltKey(..)")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkRole {
    Active,
    Backup,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    pub link_id: String,
    /// Substrate address of the peer, which the end that dials this link dials and
    /// the other end punches (vs.capnp `Link.peer`). May be `None` when the
    /// receiving Zode never dials it (the relay, or a peer reached through the
    /// receiving Zode's initial link), and is `None` for an owner that must not
    /// dial yet: it waits, or skips a link it has no record of. When set, it is a
    /// concrete IP and a nonzero port: the decoder rejects a link whose peer is
    /// not (ZODE_LINKS.md rule 13b).
    pub peer: Option<SockAddr>,
    pub role: LinkRole,
    /// ZPR address of the peer. Required: the node compares it with its own, and
    /// reads `reverse_dial`, to decide who dials (ZODE_LINKS.md). The decoder
    /// rejects a link without it.
    pub zpr_addr: IpAddr,
    /// CN the peer's CA-signed link certificate must carry. Required and non-empty:
    /// the decoder rejects a link without it.
    pub peer_cn: String,
    /// The peer's LAN candidate (vs.capnp `Link.lanPeer`, ZBOLT v1.1): a private
    /// address the peer reported for itself. Set only when both ends are
    /// observed at the same public IP and neither has a policy address, never on
    /// a relay link, and only when the peer reported one. Unverified, never a
    /// claim: the receiving Zode may send it only metered ZBOLT probes. The
    /// decoder guarantees it passes `addrs::is_lan_candidate` and comes with
    /// `zbolt_key`.
    pub lan_peer: Option<SockAddr>,
    /// The pair key (vs.capnp `Link.zboltKey`), set whenever either end of the
    /// link has a LAN candidate. The same at both ends in steady state; a stale
    /// key is possible across races and fails closed.
    pub zbolt_key: Option<ZboltKey>,
    /// Which end dials a direct link (vs.capnp `Link.reverseDial`): `false`, the
    /// lower ZPR address; `true`, the higher ([addrs::dials]). Binding, the same
    /// at both ends, and always `false` on a relay link.
    pub reverse_dial: bool,
}

/// State of one link as a node reports it (vs.capnp `LinkState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Established, and the peer's certificate verified with the expected CN.
    /// Reported by both ends.
    Up,
    /// Was up, and is now lost or closed. Reported by both ends.
    Down,
    /// Reported only by the link's owner, after the link-up window passed without
    /// the link coming up. The non-owner never reports it.
    Failed,
}

/// One entry of a node's link-state snapshot (vs.capnp `LinkStateReport`), sent
/// with `VSHandle.reportLinkStates`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkStateReport {
    /// The peer's link-certificate CN, as in `Link::peer_cn`.
    pub peer_cn: String,
    pub state: LinkState,
    /// The link attempt the entry reports on (vs.capnp `LinkStateReport.attempt`):
    /// the topology version that opened the owner's link-up window, or 0 when no
    /// topology opened one.
    pub attempt: u64,
    /// The node's loss epoch when it last lost the link while up (vs.capnp
    /// `LinkStateReport.lost`); 0 when it has not lost it.
    pub lost: u64,
}

impl From<v1::LinkRole> for LinkRole {
    fn from(r: v1::LinkRole) -> Self {
        match r {
            v1::LinkRole::Active => LinkRole::Active,
            v1::LinkRole::Backup => LinkRole::Backup,
        }
    }
}

impl From<v1::LinkState> for LinkState {
    fn from(s: v1::LinkState) -> Self {
        match s {
            v1::LinkState::Up => LinkState::Up,
            v1::LinkState::Down => LinkState::Down,
            v1::LinkState::Failed => LinkState::Failed,
        }
    }
}

impl From<LinkState> for v1::LinkState {
    fn from(s: LinkState) -> Self {
        match s {
            LinkState::Up => v1::LinkState::Up,
            LinkState::Down => v1::LinkState::Down,
            LinkState::Failed => v1::LinkState::Failed,
        }
    }
}

impl TryFrom<v1::link_state_report::Reader<'_>> for LinkStateReport {
    type Error = VsapiTypeError;

    fn try_from(reader: v1::link_state_report::Reader<'_>) -> Result<Self, Self::Error> {
        Ok(LinkStateReport {
            peer_cn: reader.get_peer_cn()?.to_string()?,
            state: LinkState::from(reader.get_state()?),
            attempt: reader.get_attempt(),
            lost: reader.get_lost(),
        })
    }
}

impl TryFrom<v1::link::Reader<'_>> for Link {
    type Error = VsapiTypeError;

    fn try_from(reader: v1::link::Reader<'_>) -> Result<Self, Self::Error> {
        let link_id = reader.get_link_id()?.to_string()?;
        // Unset means the receiving Zode never dials this link. Set, it must be an
        // address a Zode can dial: no unspecified IP or port 0 as a sentinel.
        let peer = if reader.has_peer() {
            let peer = SockAddr::try_from(reader.get_peer()?)?;
            if peer.addr.is_unspecified() || peer.port == 0 {
                return Err(VsapiTypeError::DeserializationError(
                    "link peer must be a concrete IP and a nonzero port",
                ));
            }
            Some(peer)
        } else {
            None
        };
        let role = LinkRole::from(reader.get_role()?);
        if !reader.has_zpr_addr() {
            return Err(VsapiTypeError::DeserializationError(
                "link is missing zprAddr",
            ));
        }
        let zpr_addr = IpAddr::try_from(reader.get_zpr_addr()?)?;
        // A missing peerCn reads as empty; both are rejected (required, non-empty).
        let peer_cn = reader.get_peer_cn()?.to_string()?;
        if peer_cn.is_empty() {
            return Err(VsapiTypeError::DeserializationError(
                "link is missing peerCn",
            ));
        }

        // ZBOLT v1.1 LAN fields, both optional. A key must be exactly
        // ZBOLT_KEY_LEN bytes; a LAN peer must be a LAN candidate and needs a key.
        let zbolt_key = if reader.has_zbolt_key() {
            let bytes: [u8; ZBOLT_KEY_LEN] = reader.get_zbolt_key()?.try_into().map_err(|_| {
                VsapiTypeError::DeserializationError("link zboltKey must be 32 bytes")
            })?;
            Some(ZboltKey::from_bytes(bytes))
        } else {
            None
        };
        let lan_peer = if reader.has_lan_peer() {
            let lan_peer = SockAddr::try_from(reader.get_lan_peer()?)?;
            if !addrs::is_lan_candidate(&SocketAddr::from(lan_peer.clone())) {
                return Err(VsapiTypeError::DeserializationError(
                    "link lanPeer must be a private LAN address",
                ));
            }
            if zbolt_key.is_none() {
                return Err(VsapiTypeError::DeserializationError(
                    "link lanPeer needs a zboltKey",
                ));
            }
            Some(lan_peer)
        } else {
            None
        };

        Ok(Link {
            link_id,
            peer,
            role,
            zpr_addr,
            peer_cn,
            lan_peer,
            zbolt_key,
            reverse_dial: reader.get_reverse_dial(),
        })
    }
}

impl Link {
    pub fn is_active(&self) -> bool {
        matches!(self.role, LinkRole::Active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vsapi::v1;
    use crate::vsapi_types::SockAddr;
    use crate::write_to::WriteTo;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    const TEST_ZPR_ADDR: &str = "fd5a:5052::42";
    const TEST_PEER_CN: &str = "peer.zpr";

    /// A wire `Link` with both required fields (`zprAddr`, `peerCn`) set.
    fn make_link_msg(
        link_id: &str,
        peer_ip: IpAddr,
        peer_port: u16,
        role: v1::LinkRole,
    ) -> capnp::message::Builder<capnp::message::HeapAllocator> {
        make_link_msg_with(
            link_id,
            Some((peer_ip, peer_port)),
            role,
            Some(TEST_ZPR_ADDR),
            Some(TEST_PEER_CN),
        )
    }

    /// A wire `Link`; `peer`, `zpr_addr` and `peer_cn` are left unset when `None`,
    /// to build the messages the decoder must accept as optional or reject.
    fn make_link_msg_with(
        link_id: &str,
        peer: Option<(IpAddr, u16)>,
        role: v1::LinkRole,
        zpr_addr: Option<&str>,
        peer_cn: Option<&str>,
    ) -> capnp::message::Builder<capnp::message::HeapAllocator> {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut root: v1::link::Builder<'_> = msg.init_root();
            root.set_link_id(link_id);
            root.set_role(role);
            if let Some(cn) = peer_cn {
                root.set_peer_cn(cn);
            }
            if let Some(zpr) = zpr_addr {
                let ip: IpAddr = zpr.parse().unwrap();
                let mut zpr_bldr = root.reborrow().init_zpr_addr();
                match ip {
                    IpAddr::V4(ipv4) => {
                        let buf = zpr_bldr.reborrow().init_v4(4);
                        buf.copy_from_slice(&ipv4.octets());
                    }
                    IpAddr::V6(ipv6) => {
                        let buf = zpr_bldr.reborrow().init_v6(16);
                        buf.copy_from_slice(&ipv6.octets());
                    }
                }
            }
            if let Some((peer_ip, peer_port)) = peer {
                let mut peer = root.reborrow().init_peer();
                peer.set_port(peer_port);
                let mut addr_bldr = peer.reborrow().init_addr();
                match peer_ip {
                    IpAddr::V4(ipv4) => {
                        let buf = addr_bldr.reborrow().init_v4(4);
                        buf.copy_from_slice(&ipv4.octets());
                    }
                    IpAddr::V6(ipv6) => {
                        let buf = addr_bldr.reborrow().init_v6(16);
                        buf.copy_from_slice(&ipv6.octets());
                    }
                }
            }
        }
        msg
    }

    fn roundtrip_link(link: &Link) -> Link {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut root: v1::link::Builder<'_> = msg.init_root();
            link.write_to(&mut root);
        }
        let reader: v1::link::Reader<'_> = msg.get_root_as_reader().unwrap();
        Link::try_from(reader).unwrap()
    }

    fn roundtrip_sock_addr(sa: &SockAddr) -> SockAddr {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut root: v1::sock_addr::Builder<'_> = msg.init_root();
            sa.write_to(&mut root);
        }
        let reader: v1::sock_addr::Reader<'_> = msg.get_root_as_reader().unwrap();
        SockAddr::try_from(reader).unwrap()
    }

    #[test]
    fn test_link_role_active() {
        let role = LinkRole::try_from(v1::LinkRole::Active).unwrap();
        assert_eq!(role, LinkRole::Active);
    }

    #[test]
    fn test_link_role_backup() {
        let role = LinkRole::try_from(v1::LinkRole::Backup).unwrap();
        assert_eq!(role, LinkRole::Backup);
    }

    #[test]
    fn test_link_tryfrom_active_ipv4() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let msg = make_link_msg("link-v4-active", ip, 4500, v1::LinkRole::Active);
        let reader: v1::link::Reader<'_> = msg.get_root_as_reader().unwrap();
        let link = Link::try_from(reader).unwrap();
        assert_eq!(link.link_id, "link-v4-active");
        assert_eq!(
            link.peer,
            Some(SockAddr {
                addr: ip,
                port: 4500
            })
        );
        assert_eq!(link.role, LinkRole::Active);
    }

    #[test]
    fn test_link_tryfrom_backup_ipv6() {
        let ip = IpAddr::V6("2001:db8::1".parse().unwrap());
        let msg = make_link_msg("link-v6-backup", ip, 6000, v1::LinkRole::Backup);
        let reader: v1::link::Reader<'_> = msg.get_root_as_reader().unwrap();
        let link = Link::try_from(reader).unwrap();
        assert_eq!(link.link_id, "link-v6-backup");
        assert_eq!(
            link.peer,
            Some(SockAddr {
                addr: ip,
                port: 6000
            })
        );
        assert_eq!(link.role, LinkRole::Backup);
    }

    #[test]
    fn test_link_roundtrip_active_ipv4() {
        let original = Link {
            link_id: "rt-v4-active".to_string(),
            peer: Some(SockAddr {
                addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                port: 8080,
            }),
            role: LinkRole::Active,
            zpr_addr: TEST_ZPR_ADDR.parse().unwrap(),
            peer_cn: "relay.zpr".to_string(),
            lan_peer: None,
            zbolt_key: None,
            reverse_dial: false,
        };
        let result = roundtrip_link(&original);
        assert_eq!(result, original);
    }

    #[test]
    fn test_link_roundtrip_backup_ipv6() {
        let original = Link {
            link_id: "rt-v6-backup".to_string(),
            peer: Some(SockAddr {
                addr: IpAddr::V6(Ipv6Addr::from([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ])),
                port: 9000,
            }),
            role: LinkRole::Backup,
            zpr_addr: IpAddr::V6("fd5a:5052::7".parse().unwrap()),
            peer_cn: "host-b.zpr".to_string(),
            lan_peer: None,
            zbolt_key: None,
            reverse_dial: false,
        };
        let result = roundtrip_link(&original);
        assert_eq!(result, original);
    }

    // The zpr_addr must carry through a capnp write/read roundtrip.
    #[test]
    fn test_link_roundtrip_zpr_addr_present() {
        let zpr_ip: IpAddr = "fd5a:5052::42".parse().unwrap();
        let original = Link {
            link_id: "rt-zpr-addr".to_string(),
            peer: Some(SockAddr {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
                port: 4500,
            }),
            role: LinkRole::Active,
            zpr_addr: zpr_ip,
            peer_cn: TEST_PEER_CN.to_string(),
            lan_peer: None,
            zbolt_key: None,
            reverse_dial: false,
        };
        let result = roundtrip_link(&original);
        assert_eq!(result.zpr_addr, zpr_ip);
        assert_eq!(result, original);
    }

    // A message built without zprAddr must fail to deserialize: the field is required.
    #[test]
    fn test_link_tryfrom_zpr_addr_absent() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let msg = make_link_msg_with(
            "link-no-zpr-addr",
            Some((ip, 4500)),
            v1::LinkRole::Active,
            None,
            Some(TEST_PEER_CN),
        );
        let reader: v1::link::Reader<'_> = msg.get_root_as_reader().unwrap();
        assert!(Link::try_from(reader).is_err());
    }

    // peerCn must carry through a capnp write/read roundtrip.
    #[test]
    fn test_link_roundtrip_peer_cn() {
        let original = Link {
            link_id: "rt-peer-cn".to_string(),
            peer: Some(SockAddr {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
                port: 5000,
            }),
            role: LinkRole::Active,
            zpr_addr: TEST_ZPR_ADDR.parse().unwrap(),
            peer_cn: "endpoint-a.zpr".to_string(),
            lan_peer: None,
            zbolt_key: None,
            reverse_dial: false,
        };
        let result = roundtrip_link(&original);
        assert_eq!(result.peer_cn, "endpoint-a.zpr");
        assert_eq!(result, original);
    }

    // peerCn is required (ZODE_LINKS.md "Kinds of link"): a link without it must fail
    // to deserialize.
    #[test]
    fn test_link_tryfrom_peer_cn_absent_is_rejected() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let msg = make_link_msg_with(
            "link-no-cn",
            Some((ip, 4500)),
            v1::LinkRole::Active,
            Some(TEST_ZPR_ADDR),
            None,
        );
        let reader: v1::link::Reader<'_> = msg.get_root_as_reader().unwrap();
        assert!(Link::try_from(reader).is_err());
    }

    // An empty peerCn is the same as a missing one: rejected.
    #[test]
    fn test_link_tryfrom_peer_cn_empty_is_rejected() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let msg = make_link_msg_with(
            "link-empty-cn",
            Some((ip, 4500)),
            v1::LinkRole::Active,
            Some(TEST_ZPR_ADDR),
            Some(""),
        );
        let reader: v1::link::Reader<'_> = msg.get_root_as_reader().unwrap();
        assert!(Link::try_from(reader).is_err());
    }

    /// Decode a wire `Link` whose `peer` is `peer` and whose other fields are valid.
    fn decode_link_with_peer(peer: Option<(IpAddr, u16)>) -> Result<Link, VsapiTypeError> {
        let msg = make_link_msg_with(
            "link-peer",
            peer,
            v1::LinkRole::Active,
            Some(TEST_ZPR_ADDR),
            Some(TEST_PEER_CN),
        );
        let reader: v1::link::Reader<'_> = msg.get_root_as_reader().unwrap();
        Link::try_from(reader)
    }

    // An unset peer decodes to `None`: the receiving Zode never dials this link
    // (the relay; a peer reached through the receiving Zode's initial link).
    #[test]
    fn test_link_tryfrom_peer_unset_is_none() {
        let link = decode_link_with_peer(None).unwrap();
        assert_eq!(link.peer, None);
    }

    // A set, concrete peer decodes to `Some` with that address.
    #[test]
    fn test_link_tryfrom_peer_set_is_some() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let link = decode_link_with_peer(Some((ip, 5000))).unwrap();
        assert_eq!(
            link.peer,
            Some(SockAddr {
                addr: ip,
                port: 5000
            })
        );
    }

    // A link with no peer round-trips as `None`: the writer leaves `peer` unset.
    #[test]
    fn test_link_roundtrip_peer_none() {
        let original = Link {
            link_id: "rt-no-peer".to_string(),
            peer: None,
            role: LinkRole::Active,
            zpr_addr: TEST_ZPR_ADDR.parse().unwrap(),
            peer_cn: TEST_PEER_CN.to_string(),
            lan_peer: None,
            zbolt_key: None,
            reverse_dial: false,
        };
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut root: v1::link::Builder<'_> = msg.init_root();
            original.write_to(&mut root);
        }
        let reader: v1::link::Reader<'_> = msg.get_root_as_reader().unwrap();
        assert!(!reader.has_peer());
        assert_eq!(Link::try_from(reader).unwrap(), original);
    }

    // A set peer of `[::]:0` is no address at all: rejected, never a sentinel.
    #[test]
    fn test_link_tryfrom_peer_unspecified_v6_port_0_is_rejected() {
        let peer = (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        assert!(decode_link_with_peer(Some(peer)).is_err());
    }

    // A set peer with an unspecified IP is rejected even with a real port.
    #[test]
    fn test_link_tryfrom_peer_unspecified_v4_is_rejected() {
        let peer = (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 5000);
        assert!(decode_link_with_peer(Some(peer)).is_err());
    }

    // A set peer with port 0 is rejected even with a concrete IP.
    #[test]
    fn test_link_tryfrom_peer_port_0_is_rejected() {
        let peer = (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 0);
        assert!(decode_link_with_peer(Some(peer)).is_err());
    }

    /// A distinctive test key: every byte differs, so a leak of any byte is visible.
    fn test_zbolt_key() -> ZboltKey {
        let mut bytes = [0u8; ZBOLT_KEY_LEN];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = 0xa0 + i as u8;
        }
        ZboltKey::from_bytes(bytes)
    }

    /// A valid link with the given LAN fields.
    fn link_with_lan(lan_peer: Option<SockAddr>, zbolt_key: Option<ZboltKey>) -> Link {
        Link {
            link_id: "rt-lan".to_string(),
            peer: Some(SockAddr {
                addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                port: 40002,
            }),
            role: LinkRole::Active,
            zpr_addr: TEST_ZPR_ADDR.parse().unwrap(),
            peer_cn: TEST_PEER_CN.to_string(),
            lan_peer,
            zbolt_key,
            reverse_dial: false,
        }
    }

    /// Write `link` with the writer, then set or clear the raw LAN fields on the
    /// wire as given (so the decoder sees what no well-formed writer produces),
    /// and decode it.
    fn decode_with_raw_lan(
        lan_peer: Option<(IpAddr, u16)>,
        zbolt_key: Option<&[u8]>,
    ) -> Result<Link, VsapiTypeError> {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut root: v1::link::Builder<'_> = msg.init_root();
            link_with_lan(None, None).write_to(&mut root);
            if let Some((ip, port)) = lan_peer {
                let mut bldr = root.reborrow().init_lan_peer();
                SockAddr { addr: ip, port }.write_to(&mut bldr);
            }
            if let Some(key) = zbolt_key {
                root.set_zbolt_key(key);
            }
        }
        let reader: v1::link::Reader<'_> = msg.get_root_as_reader().unwrap();
        Link::try_from(reader)
    }

    /// True if `text` shows any two consecutive bytes of `key`: in hex (either
    /// case, as a hex dump prints them) or in decimal (as `Debug` of a byte array
    /// prints them). Single bytes are not checked: two hex digits such as `ad`
    /// occur in ordinary words.
    fn leaks_key_bytes(text: &str, key: &ZboltKey) -> bool {
        key.as_bytes().windows(2).any(|w| {
            text.contains(&format!("{:02x}{:02x}", w[0], w[1]))
                || text.contains(&format!("{:02X}{:02X}", w[0], w[1]))
                || text.contains(&format!("{}, {}", w[0], w[1]))
        })
    }

    /// Either value of `reverse_dial` round-trips.
    #[test]
    fn test_link_roundtrip_reverse_dial() {
        for reverse_dial in [false, true] {
            let mut original = link_with_lan(None, None);
            original.reverse_dial = reverse_dial;
            assert_eq!(roundtrip_link(&original), original);
        }
    }

    /// A sender that never sets `reverseDial` (one built before the field) gives
    /// `false`: the lower address dials.
    #[test]
    fn test_link_tryfrom_reverse_dial_unset_is_false() {
        assert!(!decode_link_with_peer(None).unwrap().reverse_dial);
    }

    #[test]
    fn test_link_roundtrip_lan_fields() {
        for lan in ["10.1.0.5:5001", "[fd00::5]:5001"] {
            let lan: std::net::SocketAddr = lan.parse().unwrap();
            let original = link_with_lan(
                Some(SockAddr {
                    addr: lan.ip(),
                    port: lan.port(),
                }),
                Some(test_zbolt_key()),
            );
            assert_eq!(roundtrip_link(&original), original);
        }
    }

    // A message without the LAN fields, as a v1 visa service sends it, decodes
    // to `None` for both.
    #[test]
    fn test_link_lan_fields_unset_decode_to_none() {
        let link = decode_with_raw_lan(None, None).unwrap();
        assert_eq!(link.lan_peer, None);
        assert_eq!(link.zbolt_key, None);
    }

    // The end without a candidate of its own still gets the key: it answers probes.
    #[test]
    fn test_link_key_without_lan_peer_is_accepted() {
        let key = test_zbolt_key();
        let link = decode_with_raw_lan(None, Some(key.as_bytes())).unwrap();
        assert_eq!(link.lan_peer, None);
        assert_eq!(link.zbolt_key, Some(key));
    }

    #[test]
    fn test_link_lan_peer_without_key_is_rejected() {
        let lan = (IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5)), 5001);
        assert!(decode_with_raw_lan(Some(lan), None).is_err());
    }

    #[test]
    fn test_link_key_of_wrong_length_is_rejected() {
        for len in [0, 31, 33] {
            let bytes = vec![7u8; len];
            assert!(
                decode_with_raw_lan(None, Some(&bytes)).is_err(),
                "a {len}-byte key must be rejected"
            );
        }
    }

    #[test]
    fn test_link_public_lan_peer_is_rejected() {
        let key = test_zbolt_key();
        let lan = (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 5001);
        assert!(decode_with_raw_lan(Some(lan), Some(key.as_bytes())).is_err());
    }

    #[test]
    fn test_zbolt_key_debug_is_redacted() {
        let key = test_zbolt_key();
        let text = format!("{key:?}");
        assert_eq!(text, "ZboltKey(..)");
        assert!(!leaks_key_bytes(&text, &key));
    }

    #[test]
    fn test_link_debug_hides_the_key() {
        let key = test_zbolt_key();
        let link = link_with_lan(None, Some(key.clone()));
        let text = format!("{link:?}");
        assert!(text.contains("ZboltKey(..)"));
        assert!(!leaks_key_bytes(&text, &key));
    }

    /// Every pairing between the capnp link state and ours, asserted as explicit
    /// pairs so two swapped variants cannot pass a roundtrip.
    const LINK_STATE_PAIRS: [(v1::LinkState, LinkState); 3] = [
        (v1::LinkState::Up, LinkState::Up),
        (v1::LinkState::Down, LinkState::Down),
        (v1::LinkState::Failed, LinkState::Failed),
    ];

    #[test]
    fn test_link_state_maps_both_ways() {
        for (wire, ours) in LINK_STATE_PAIRS {
            assert_eq!(LinkState::from(wire), ours);
            assert_eq!(v1::LinkState::from(ours), wire);
        }
    }

    fn roundtrip_link_state_report(report: &LinkStateReport) -> LinkStateReport {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut root: v1::link_state_report::Builder<'_> = msg.init_root();
            report.write_to(&mut root);
        }
        let reader: v1::link_state_report::Reader<'_> = msg.get_root_as_reader().unwrap();
        LinkStateReport::try_from(reader).unwrap()
    }

    /// Each state, the link attempt the entry names and its loss epoch survive
    /// the wire.
    #[test]
    fn test_link_state_report_roundtrip_each_state() {
        for (_, state) in LINK_STATE_PAIRS {
            let original = LinkStateReport {
                peer_cn: "relay.zpr".to_string(),
                state,
                attempt: 42,
                lost: 7,
            };
            assert_eq!(roundtrip_link_state_report(&original), original);
        }
    }

    #[test]
    fn test_sock_addr_roundtrip_ipv4() {
        let original = SockAddr {
            addr: IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)),
            port: 1234,
        };
        let result = roundtrip_sock_addr(&original);
        assert_eq!(result.addr, original.addr);
        assert_eq!(result.port, original.port);
    }

    #[test]
    fn test_sock_addr_roundtrip_ipv6() {
        let original = SockAddr {
            addr: IpAddr::V6(Ipv6Addr::from([0u8; 16])),
            port: 5678,
        };
        let result = roundtrip_sock_addr(&original);
        assert_eq!(result.addr, original.addr);
        assert_eq!(result.port, original.port);
    }
}
