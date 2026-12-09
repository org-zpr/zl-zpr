//! LAN candidates of Zodes (ZBOLT v1.1, org-zpr/zl-zipline#340; `docs/ZBOLT.md`,
//! "LAN candidates", hard requirements H4 and H5, and `docs/VISA_SERVICE.md`,
//! "LAN candidates and pair keys").
//!
//! A Zode may report one LAN candidate, its own private address, as the
//! `lan_addr` param of `connect` or `open`. The visa service passes it to a peer
//! only under the same-public-IP gate (`vss_worker::proposed_links`), as
//! `Link.lanPeer`. The peer may send it only metered ZBOLT probes.
//!
//! A candidate is **not** a claim and **not** an actor attribute: it lives only
//! in [LanCandidates], in memory. A visa-service restart loses it; the Zode
//! reports it again on its next `connect` or `open`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::Instant;

use tracing::{info, warn};
use zpr::vsapi_types::{Param, ParamValue, pname};

use crate::config::LAN_CANDIDATE_MIN_CHANGE;
use crate::logging::targets::API;

/// The LAN candidate the node `node_cn` reported in its `connect` or `open`
/// params, if it is one.
///
/// `Some` only for exactly one `lan_addr` param that is a string, parses as a
/// `SocketAddr` and passes [zpr::addrs::is_lan_candidate]. Anything else (wrong
/// param type, unparsable text, an address outside the private ranges, two
/// `lan_addr` params) is logged at `warn` and gives `None`: a bad candidate is
/// never a `paramError` and never fails the session, the node just has no
/// candidate. Params with other names are ignored here.
pub fn lan_addr_from_params(params: &[Param], node_cn: &str) -> Option<SocketAddr> {
    let mut lan_params = params.iter().filter(|p| p.name == pname::LAN_ADDR);
    let param = lan_params.next()?;
    if lan_params.next().is_some() {
        warn!(target: API, "node {node_cn} sent more than one {} param: no LAN candidate", pname::LAN_ADDR);
        return None;
    }
    let ParamValue::StrParam(text) = &param.value else {
        warn!(target: API, "node {node_cn} sent a {} param that is not a string: no LAN candidate", pname::LAN_ADDR);
        return None;
    };
    let Ok(addr) = text.parse::<SocketAddr>() else {
        // Only its length: the text is the caller's, unbounded, and arrives before the
        // node has authenticated, so it never goes into the log.
        warn!(target: API, "node {node_cn} sent an unparsable {} param ({} bytes): no LAN candidate", pname::LAN_ADDR, text.len());
        return None;
    };
    if !zpr::addrs::is_lan_candidate(&addr) {
        warn!(target: API, "node {node_cn} sent {} {addr}, which is not a private LAN address: no LAN candidate", pname::LAN_ADDR);
        return None;
    }
    Some(addr)
}

/// Every node's LAN candidate, and the change history that limits how often a
/// node may change it (H5).
///
/// In memory only, keyed by the node's ZPR address. Not a claim and not an
/// actor attribute; lost on restart, and the Zode reports again on its next
/// `open` or `connect`. One mutex guards both maps, so the H5 check and the
/// update are one step.
#[derive(Default)]
pub struct LanCandidates {
    inner: Mutex<Inner>,
}

/// The state behind [LanCandidates]' lock.
#[derive(Default)]
struct Inner {
    /// The candidate of each node's current VS-API session. Dropped when the
    /// session ends ([LanCandidates::forget]).
    current: HashMap<IpAddr, SocketAddr>,
    /// Each node's last accepted candidate and when it was accepted. Survives
    /// [LanCandidates::forget], so a disconnect and rejoin loop cannot sweep a
    /// peer's network (H5). Entries older than [LAN_CANDIDATE_MIN_CHANGE] are
    /// pruned at each session start.
    accepted: HashMap<IpAddr, (SocketAddr, Instant)>,
}

impl LanCandidates {
    /// A VS-API session of `node` starts at `now`, and the node reported
    /// `reported` (already validated by [lan_addr_from_params]). Returns the
    /// session's candidate.
    ///
    /// - Nothing reported: the node has no candidate this session; its change
    ///   history is untouched.
    /// - A candidate that differs from one accepted within
    ///   [LAN_CANDIDATE_MIN_CHANGE] is refused (H5): no candidate this session,
    ///   history untouched.
    /// - Otherwise it is accepted and becomes the node's current candidate, and
    ///   its acceptance time is recorded (re-reporting the same address
    ///   refreshes it).
    ///
    /// Every accepted and refused candidate is logged at `info`: the audit
    /// trail of every address a Zode asked its peers to probe.
    pub fn start_session(
        &self,
        node: IpAddr,
        reported: Option<SocketAddr>,
        now: Instant,
    ) -> Option<SocketAddr> {
        let mut inner = self.inner.lock().unwrap();
        inner
            .accepted
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < LAN_CANDIDATE_MIN_CHANGE);
        let Some(addr) = reported else {
            inner.current.remove(&node);
            return None;
        };
        if let Some((previous, _)) = inner.accepted.get(&node)
            && *previous != addr
        {
            info!(target: API, "node {node} reported LAN candidate {addr} within {} s of {previous}: no candidate this session", LAN_CANDIDATE_MIN_CHANGE.as_secs());
            inner.current.remove(&node);
            return None;
        }
        info!(target: API, "node {node} LAN candidate {addr} accepted for this session");
        inner.current.insert(node, addr);
        inner.accepted.insert(node, (addr, now));
        Some(addr)
    }

    /// The LAN candidate of `node`'s current VS-API session, if it has one.
    pub fn get(&self, node: &IpAddr) -> Option<SocketAddr> {
        self.inner.lock().unwrap().current.get(node).copied()
    }

    /// `node`'s session ended or was rolled back: it has no current candidate.
    /// Its change history is kept (H5).
    pub fn forget(&self, node: &IpAddr) {
        self.inner.lock().unwrap().current.remove(node);
    }

    /// The number of change-history entries, for the pruning test.
    #[cfg(test)]
    fn history_len(&self) -> usize {
        self.inner.lock().unwrap().accepted.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const NODE: &str = "fd5a:5052:3000::a";
    const FIRST: &str = "10.1.0.5:5001";
    const SECOND: &str = "192.168.7.9:5001";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn lan_param(text: &str) -> Param {
        Param::new_str(pname::LAN_ADDR.into(), text.into())
    }

    #[test]
    fn one_valid_lan_addr_is_the_candidate() {
        for text in [FIRST, "[fd00::5]:5001"] {
            assert_eq!(
                lan_addr_from_params(&[lan_param(text)], "a.zpr"),
                Some(sa(text))
            );
        }
    }

    #[test]
    fn other_params_are_not_its_business() {
        let params = [
            Param::new(
                pname::ZPR_ADDR.into(),
                ParamValue::IpParam(ip("fd5a:5052::1")),
            ),
            lan_param(FIRST),
        ];
        assert_eq!(lan_addr_from_params(&params, "a.zpr"), Some(sa(FIRST)));
        assert_eq!(lan_addr_from_params(&params[..1], "a.zpr"), None);
    }

    #[test]
    fn an_address_outside_the_private_ranges_is_no_candidate() {
        for text in [
            "203.0.113.7:5001",
            "127.0.0.1:5001",
            "169.254.1.1:5001",
            "[fe80::1]:5001",
            "100.64.0.1:5001",
            "[fd5a:5052::9]:5001",
            "0.0.0.0:5001",
            "10.1.0.5:0",
        ] {
            assert_eq!(
                lan_addr_from_params(&[lan_param(text)], "a.zpr"),
                None,
                "{text}"
            );
        }
    }

    #[test]
    fn a_lan_addr_of_the_wrong_type_is_no_candidate() {
        let params = [
            Param::new(pname::LAN_ADDR.into(), ParamValue::U64Param(5001)),
            Param::new(pname::LAN_ADDR.into(), ParamValue::IpParam(ip("10.1.0.5"))),
        ];
        for param in params {
            assert_eq!(lan_addr_from_params(&[param], "a.zpr"), None);
        }
    }

    #[test]
    fn unparsable_text_is_no_candidate() {
        for text in ["", "10.1.0.5", "not an address", "10.1.0.5:99999"] {
            assert_eq!(
                lan_addr_from_params(&[lan_param(text)], "a.zpr"),
                None,
                "{text}"
            );
        }
    }

    #[test]
    fn two_lan_addr_params_are_no_candidate() {
        let params = [lan_param(FIRST), lan_param(FIRST)];
        assert_eq!(lan_addr_from_params(&params, "a.zpr"), None);
    }

    #[test]
    fn a_first_report_is_accepted() {
        let store = LanCandidates::default();
        let now = Instant::now();
        assert_eq!(
            store.start_session(ip(NODE), Some(sa(FIRST)), now),
            Some(sa(FIRST))
        );
        assert_eq!(store.get(&ip(NODE)), Some(sa(FIRST)));
    }

    #[test]
    fn a_different_report_within_min_change_leaves_none() {
        let store = LanCandidates::default();
        let t0 = Instant::now();
        store.start_session(ip(NODE), Some(sa(FIRST)), t0);
        let t1 = t0 + LAN_CANDIDATE_MIN_CHANGE - Duration::from_secs(1);
        assert_eq!(store.start_session(ip(NODE), Some(sa(SECOND)), t1), None);
        assert_eq!(store.get(&ip(NODE)), None);
    }

    #[test]
    fn the_same_report_within_min_change_is_accepted() {
        let store = LanCandidates::default();
        let t0 = Instant::now();
        store.start_session(ip(NODE), Some(sa(FIRST)), t0);
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(
            store.start_session(ip(NODE), Some(sa(FIRST)), t1),
            Some(sa(FIRST))
        );
        assert_eq!(store.get(&ip(NODE)), Some(sa(FIRST)));
    }

    #[test]
    fn a_different_report_after_min_change_is_accepted() {
        let store = LanCandidates::default();
        let t0 = Instant::now();
        store.start_session(ip(NODE), Some(sa(FIRST)), t0);
        let t1 = t0 + LAN_CANDIDATE_MIN_CHANGE;
        assert_eq!(
            store.start_session(ip(NODE), Some(sa(SECOND)), t1),
            Some(sa(SECOND))
        );
        assert_eq!(store.get(&ip(NODE)), Some(sa(SECOND)));
    }

    #[test]
    fn the_change_history_survives_forget() {
        let store = LanCandidates::default();
        let t0 = Instant::now();
        store.start_session(ip(NODE), Some(sa(FIRST)), t0);
        store.forget(&ip(NODE));
        assert_eq!(store.get(&ip(NODE)), None);
        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(store.start_session(ip(NODE), Some(sa(SECOND)), t1), None);
    }

    #[test]
    fn a_session_with_no_report_has_no_candidate_and_keeps_the_history() {
        let store = LanCandidates::default();
        let t0 = Instant::now();
        store.start_session(ip(NODE), Some(sa(FIRST)), t0);
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(store.start_session(ip(NODE), None, t1), None);
        assert_eq!(store.get(&ip(NODE)), None);
        let t2 = t0 + Duration::from_secs(2);
        assert_eq!(store.start_session(ip(NODE), Some(sa(SECOND)), t2), None);
    }

    #[test]
    fn history_older_than_min_change_is_pruned() {
        let store = LanCandidates::default();
        let t0 = Instant::now();
        store.start_session(ip(NODE), Some(sa(FIRST)), t0);
        store.start_session(ip("fd5a:5052:3000::b"), Some(sa(SECOND)), t0);
        assert_eq!(store.history_len(), 2);
        let t1 = t0 + LAN_CANDIDATE_MIN_CHANGE;
        store.start_session(ip("fd5a:5052:3000::c"), None, t1);
        assert_eq!(store.history_len(), 0);
    }
}
