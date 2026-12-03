//! The return-address check an answering Zode runs before it does any
//! keying work for a Zode handshake (zl-zipline#291, #286; docs/ZDP.md,
//! "Keying").
//!
//! A first handshake message that carries no valid check gets a check reply
//! and nothing else: no peer-table entry, no Diffie-Hellman, no certificate
//! and no timer. The check is a keyed MAC over where the message came from
//! and the dialer's ephemeral key, so the answerer needs no state to verify
//! it later. Only a sender that receives at its source address sees the
//! reply, and only it can send the first message again with the check in
//! front. This is the mechanism of IKEv2's COOKIE (RFC 7296 2.6), DTLS's
//! HelloVerifyRequest and QUIC's Retry.
//!
//! The reply also carries an echo: a hash of the dialer's ephemeral key. The
//! dialer answers only a reply whose echo matches its own first message,
//! which a sender that never saw that message cannot produce.

use crate::config::ZODE_CHECK_SECRET_LIFETIME;
use crate::pki::NOISE_KEY_LEN;
use crate::zdp::{HANDSHAKE_CHECK_LEN, HANDSHAKE_ECHO_LEN};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;
use zpr::packet_info::SubstrateAddr;
use zpr_utils::net_defs::{IpAddress, ScopedIpAddr};

/// The derive-key context of the echo, which keeps it apart from any other
/// BLAKE3 use of the same key bytes.
const ECHO_CONTEXT: &str = "ZPR ZDP Zode handshake check echo v1";

/// An answering Zode's check secrets and the code that makes and verifies
/// checks with them.
///
/// The secrets are random, held in memory only and never logged: this type
/// deliberately has no `Debug`.
pub struct ZodeCheck {
    secrets: Mutex<Secrets>,
}

/// The current secret, the one before it, and when the current one was
/// drawn.
struct Secrets {
    current: [u8; 32],
    previous: Option<[u8; 32]>,
    drawn_at: Instant,
}

impl Default for ZodeCheck {
    /// A check with a freshly drawn secret.
    fn default() -> Self {
        ZodeCheck::new_at(Instant::now())
    }
}

impl ZodeCheck {
    /// A check whose first secret was drawn at `now`.
    fn new_at(now: Instant) -> Self {
        ZodeCheck {
            secrets: Mutex::new(Secrets {
                current: random_secret(),
                previous: None,
                drawn_at: now,
            }),
        }
    }

    /// The check for a first handshake message with ephemeral key
    /// `ephemeral`, from substrate address `src`, received on `iface`.
    pub fn make(
        &self,
        src: &SubstrateAddr,
        iface: &ScopedIpAddr,
        ephemeral: &[u8; NOISE_KEY_LEN],
    ) -> [u8; HANDSHAKE_CHECK_LEN] {
        self.make_at(Instant::now(), src, iface, ephemeral)
    }

    /// Whether `check` is a check this Zode made, with its current or its
    /// previous secret, for a first message with ephemeral key `ephemeral`
    /// from `src` received on `iface`.
    pub fn verify(
        &self,
        src: &SubstrateAddr,
        iface: &ScopedIpAddr,
        ephemeral: &[u8; NOISE_KEY_LEN],
        check: &[u8; HANDSHAKE_CHECK_LEN],
    ) -> bool {
        self.verify_at(Instant::now(), src, iface, ephemeral, check)
    }

    /// [ZodeCheck::make] at time `now`.
    fn make_at(
        &self,
        now: Instant,
        src: &SubstrateAddr,
        iface: &ScopedIpAddr,
        ephemeral: &[u8; NOISE_KEY_LEN],
    ) -> [u8; HANDSHAKE_CHECK_LEN] {
        let mut secrets = self.secrets.lock().unwrap();
        secrets.rotate(now);
        mac(&secrets.current, src, iface, ephemeral)
    }

    /// [ZodeCheck::verify] at time `now`. Both candidate checks are always
    /// computed and compared, in constant time, so the time taken does not
    /// tell which secret, if any, matched.
    fn verify_at(
        &self,
        now: Instant,
        src: &SubstrateAddr,
        iface: &ScopedIpAddr,
        ephemeral: &[u8; NOISE_KEY_LEN],
        check: &[u8; HANDSHAKE_CHECK_LEN],
    ) -> bool {
        let mut secrets = self.secrets.lock().unwrap();
        secrets.rotate(now);
        let current = is_equal(&mac(&secrets.current, src, iface, ephemeral), check);
        let previous = secrets
            .previous
            .is_some_and(|secret| is_equal(&mac(&secret, src, iface, ephemeral), check));
        current | previous
    }
}

impl Secrets {
    /// Draw a new secret if the current one is older than
    /// [ZODE_CHECK_SECRET_LIFETIME]. The current one becomes the previous
    /// one, and its lifetime runs on from when it was due to end, so a
    /// check is never accepted for more than twice the lifetime. After two
    /// lifetimes or more with no use, both secrets are replaced.
    fn rotate(&mut self, now: Instant) {
        let age = now.saturating_duration_since(self.drawn_at);
        if age < ZODE_CHECK_SECRET_LIFETIME {
            return;
        }
        if age < 2 * ZODE_CHECK_SECRET_LIFETIME {
            self.previous = Some(self.current);
            self.drawn_at += ZODE_CHECK_SECRET_LIFETIME;
        } else {
            self.previous = None;
            self.drawn_at = now;
        }
        self.current = random_secret();
    }
}

/// 32 random bytes from the system's RNG.
fn random_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    aws_lc_rs::rand::fill(&mut secret).expect("OS RNG failed");
    secret
}

/// The check under `secret`: BLAKE3 keyed with `secret` over the source
/// address and port, the receiving interface and the ephemeral key, each at
/// a fixed length so no two inputs encode alike, truncated to
/// [HANDSHAKE_CHECK_LEN] bytes.
fn mac(
    secret: &[u8; 32],
    src: &SubstrateAddr,
    iface: &ScopedIpAddr,
    ephemeral: &[u8; NOISE_KEY_LEN],
) -> [u8; HANDSHAKE_CHECK_LEN] {
    let (src_scope, iface_scope) = (
        match src {
            SubstrateAddr::V4(_) => 0,
            SubstrateAddr::V6(v6) => v6.scope_id(),
        },
        match iface {
            ScopedIpAddr::V4(_) => 0,
            ScopedIpAddr::V6(v6) => v6.scope_id(),
        },
    );
    let mut hasher = blake3::Hasher::new_keyed(secret);
    hasher.update(&[family(&src.ip())]);
    hasher.update(&IpAddress::new_from_std(&src.ip()).v6);
    hasher.update(&src.port().to_be_bytes());
    hasher.update(&src_scope.to_be_bytes());
    hasher.update(&[family(&iface.ip())]);
    hasher.update(&IpAddress::new_from_std(&iface.ip()).v6);
    hasher.update(&iface_scope.to_be_bytes());
    hasher.update(ephemeral);
    let mut check = [0u8; HANDSHAKE_CHECK_LEN];
    check.copy_from_slice(&hasher.finalize().as_bytes()[..HANDSHAKE_CHECK_LEN]);
    check
}

/// 4 for an IPv4 address, 6 for IPv6: tells an IPv4 address from its
/// IPv4-mapped IPv6 form in the MAC input.
fn family(ip: &IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 6,
    }
}

/// The echo of a first handshake message with ephemeral key `ephemeral`:
/// BLAKE3 in derive-key mode, truncated to [HANDSHAKE_ECHO_LEN] bytes. Not
/// secret; it shows the dialer that a check reply answers its own message.
pub fn echo(ephemeral: &[u8; NOISE_KEY_LEN]) -> [u8; HANDSHAKE_ECHO_LEN] {
    let mut hasher = blake3::Hasher::new_derive_key(ECHO_CONTEXT);
    hasher.update(ephemeral);
    let mut echo = [0u8; HANDSHAKE_ECHO_LEN];
    echo.copy_from_slice(&hasher.finalize().as_bytes()[..HANDSHAKE_ECHO_LEN]);
    echo
}

/// Whether `a` and `b` are equal, compared in constant time
/// (`aws_lc_rs::constant_time::verify_slices_are_equal`). A truncated MAC
/// cannot use `blake3::Hash`'s constant-time equality, which needs all 32
/// bytes.
pub fn is_equal(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

/// Whether `a` and `b` are the same source for
/// [crate::config::MAX_HALF_OPEN_ZODE_LINKS_PER_SOURCE]: the same IPv4
/// address, or the same IPv6 /64, which one host may hold whole. An
/// IPv4-mapped IPv6 address counts as its IPv4 address.
pub fn same_source(a: IpAddr, b: IpAddr) -> bool {
    match (a.to_canonical(), b.to_canonical()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a == b,
        (IpAddr::V6(a), IpAddr::V6(b)) => a.segments()[..4] == b.segments()[..4],
        _ => false,
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::time::Duration;

    const EPHEMERAL: [u8; NOISE_KEY_LEN] = [5; NOISE_KEY_LEN];

    /// The dialer's address and the answerer's interface the tests use.
    fn src() -> SubstrateAddr {
        SubstrateAddr::from(([192, 0, 2, 7], 5000))
    }
    fn iface() -> ScopedIpAddr {
        ScopedIpAddr::V4([192, 0, 2, 1].into())
    }

    /// p90 (zl-zipline#291): a check verifies only for the source IP,
    /// port, interface and ephemeral key it was made for.
    #[test]
    fn test_check_is_bound_to_source_interface_and_key() {
        let at = Instant::now();
        let zc = ZodeCheck::new_at(at);
        let check = zc.make_at(at, &src(), &iface(), &EPHEMERAL);
        assert!(zc.verify_at(at, &src(), &iface(), &EPHEMERAL, &check));

        let other_ip = SubstrateAddr::from(([192, 0, 2, 8], 5000));
        let other_port = SubstrateAddr::from(([192, 0, 2, 7], 5001));
        let mapped =
            SubstrateAddr::from((std::net::Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped(), 5000));
        let other_iface = ScopedIpAddr::V4([192, 0, 2, 2].into());
        assert!(!zc.verify_at(at, &other_ip, &iface(), &EPHEMERAL, &check));
        assert!(!zc.verify_at(at, &other_port, &iface(), &EPHEMERAL, &check));
        assert!(!zc.verify_at(at, &mapped, &iface(), &EPHEMERAL, &check));
        assert!(!zc.verify_at(at, &src(), &other_iface, &EPHEMERAL, &check));
        assert!(!zc.verify_at(at, &src(), &iface(), &[6; NOISE_KEY_LEN], &check));
        assert!(!zc.verify_at(at, &src(), &iface(), &EPHEMERAL, &[0; 16]));
    }

    /// p90 (zl-zipline#291): a check made with the previous secret is
    /// accepted; one made with a secret two rotations old is not. Checks
    /// from another Zode (another secret) are never accepted.
    #[test]
    fn test_check_lives_two_secret_lifetimes_at_most() {
        let at = Instant::now();
        let zc = ZodeCheck::new_at(at);
        let check = zc.make_at(at, &src(), &iface(), &EPHEMERAL);
        let one_rotation = at + ZODE_CHECK_SECRET_LIFETIME + Duration::from_secs(1);
        assert!(zc.verify_at(one_rotation, &src(), &iface(), &EPHEMERAL, &check));
        let two_rotations = at + 2 * ZODE_CHECK_SECRET_LIFETIME + Duration::from_secs(1);
        assert!(!zc.verify_at(two_rotations, &src(), &iface(), &EPHEMERAL, &check));

        let other = ZodeCheck::new_at(at);
        assert!(!other.verify_at(at, &src(), &iface(), &EPHEMERAL, &check));
    }

    /// A check made with a secret unused for two lifetimes or more is
    /// refused at once: both secrets are replaced.
    #[test]
    fn test_idle_secrets_are_both_replaced() {
        let at = Instant::now();
        let zc = ZodeCheck::new_at(at);
        let check = zc.make_at(at, &src(), &iface(), &EPHEMERAL);
        let later = at + 5 * ZODE_CHECK_SECRET_LIFETIME;
        assert!(!zc.verify_at(later, &src(), &iface(), &EPHEMERAL, &check));
        let fresh = zc.make_at(later, &src(), &iface(), &EPHEMERAL);
        assert!(zc.verify_at(later, &src(), &iface(), &EPHEMERAL, &fresh));
    }

    /// The echo depends on the ephemeral key only.
    #[test]
    fn test_echo_is_bound_to_the_key() {
        assert_eq!(echo(&EPHEMERAL), echo(&EPHEMERAL));
        assert_ne!(echo(&EPHEMERAL), echo(&[6; NOISE_KEY_LEN]));
    }

    /// One source is one IPv4 address or one IPv6 /64.
    #[test]
    fn test_same_source() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(same_source(ip("192.0.2.7"), ip("192.0.2.7")));
        assert!(!same_source(ip("192.0.2.7"), ip("192.0.2.8")));
        assert!(same_source(ip("192.0.2.7"), ip("::ffff:192.0.2.7")));
        assert!(same_source(
            ip("2001:db8:1:2::1"),
            ip("2001:db8:1:2:ffff::9")
        ));
        assert!(!same_source(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1")));
        assert!(!same_source(ip("192.0.2.7"), ip("2001:db8::1")));
    }
}
