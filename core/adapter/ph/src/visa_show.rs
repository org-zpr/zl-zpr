//! `ph-cli visa show` (zl-zipline#321): the text a Zode prints about the
//! visas it holds.
//!
//! Pure formatters over one visa and what the visa table keeps beside it
//! (its stream bindings and its successor). The admin handlers
//! (`admin_worker.rs`) collect those under the visa-table read lock, release
//! it, and only then call these, so no formatting runs under the lock.
//!
//! **Key material never reaches the output.** Anyone who can reach the
//! control socket can run `visa show`, so the A2A session keys
//! (`KeySet.ingress_key` and `egress_key`) must not appear in it. Every
//! printed field is named below, one by one; nothing here formats a `Visa`,
//! `DockPep` or `KeySet` with `Debug`, which would print the keys. Of the
//! key set only its format is shown.

use crate::visa_table::{StreamBinding, Visa, VisaTable, expiry_as_utc};
use chrono::SecondsFormat;
use std::fmt::Write;
use std::net::IpAddr;
use std::time::SystemTime;
use zpr::packet_info::{LinkId, VisaId};
use zpr::vsapi_types::{
    Constraints, DockPep, DockPepType, EndpointT, FwdPepStyle, KeyFormat, TcpUdpPep, VisaType,
    ip_addr_from_vec,
};

/// What this Zode does with a visa, as `visa show` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VisaRole {
    /// It carries this Zode's own VS-API session.
    VsApi,
    /// A forward-only visa: this Zode only carries the stream between two
    /// node links.
    Transit,
    /// The flow starts at this Zode: its source is a local ZPR address.
    Ingress,
    /// The flow ends at this Zode: its destination is a local ZPR address.
    Egress,
    /// A full visa whose flow neither starts nor ends at a local address.
    Full,
}

impl VisaRole {
    /// The role as the ROLE column spells it.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            VisaRole::VsApi => "vs-api",
            VisaRole::Transit => "transit",
            VisaRole::Ingress => "ingress",
            VisaRole::Egress => "egress",
            VisaRole::Full => "full",
        }
    }
}

/// Where a visa stands for its flow (J11), as the detail prints it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FlowStatus {
    /// A newer visa for the same flow, `successor`, supersedes it, and
    /// `still_current` says whether the lookup still serves it: at the
    /// ingress until the first rebind onto the successor commits, at other
    /// hops (which bind the successor beside it) until it is removed.
    SupersededBy {
        successor: VisaId,
        still_current: bool,
    },
    /// The lookup holds this visa for its exact five-tuple (see
    /// [VisaTable::is_current]).
    Current,
    /// Neither: the lookup does not answer it (its successor was revoked,
    /// or it is the newest visa and its predecessor still holds the place),
    /// it has expired, or it is forward-only and has no flow.
    NotCurrent,
}

impl FlowStatus {
    /// The status at `now`, on the visa service's clock, of the held visa
    /// `visa_id` in `table`. An expired visa is never current: the lookup
    /// may still hold it until the expiry sweep, but new traffic no longer
    /// matches it.
    pub(crate) fn of(table: &VisaTable, visa_id: VisaId, now: SystemTime) -> Self {
        let expired = table
            .get(visa_id)
            .is_none_or(|visa| visa.has_expired_at(now));
        let serves_its_flow = table.is_current(visa_id) && !expired;
        match table.successor_of(visa_id) {
            Some(successor) => FlowStatus::SupersededBy {
                successor,
                still_current: serves_its_flow,
            },
            None if serves_its_flow => FlowStatus::Current,
            None => FlowStatus::NotCurrent,
        }
    }
}

/// The role of `visa` on this Zode, whose dock address is `dock_addr` and
/// whose ZPR addresses are `local_addrs`. The first rule that holds wins:
/// VS-API (the visa carries a VS-API flow of `dock_addr`), transit
/// (forward-only), ingress (the source is local), egress (the destination
/// is local), else full.
pub(crate) fn visa_role(visa: &Visa, dock_addr: &IpAddr, local_addrs: &[IpAddr]) -> VisaRole {
    if visa.carries_vs_api(dock_addr) {
        return VisaRole::VsApi;
    }
    let granted = visa.visa();
    if granted.visa_type == VisaType::ForwardOnly {
        return VisaRole::Transit;
    }
    match granted.dock_pep.as_ref() {
        Some(dock) if local_addrs.contains(&dock.source_addr) => VisaRole::Ingress,
        Some(dock) if local_addrs.contains(&dock.dest_addr) => VisaRole::Egress,
        _ => VisaRole::Full,
    }
}

/// One row of the summary table. The header and every visa line go through
/// it, so the columns line up.
fn summary_row(
    id: &str,
    role: &str,
    flow: &str,
    next_hop: &str,
    streams: &str,
    expires: &str,
) -> String {
    format!("{id:<10} {role:<8} {flow:<58} {next_hop:<24} {streams:<7} {expires}")
}

/// The header line of the summary table, without a newline.
pub(crate) fn summary_header() -> String {
    summary_row("ID", "ROLE", "FLOW", "NEXT HOP", "STREAMS", "EXPIRES")
}

/// One summary line for `visa`, without a newline: its ID, `role`, flow,
/// next hop, the number of `streams` bound under it, and the time left at
/// `now` on the visa service's clock; then `superseded by N` if `successor`
/// names the visa that supersedes it.
pub(crate) fn visa_summary_line(
    visa: &Visa,
    role: VisaRole,
    streams: usize,
    successor: Option<VisaId>,
    now: SystemTime,
) -> String {
    let granted = visa.visa();
    let mut line = summary_row(
        &granted.issuer_id.to_string(),
        role.as_str(),
        &flow_text(granted.dock_pep.as_ref()),
        &next_hop_text(visa),
        &streams.to_string(),
        &expires_text(visa, now),
    );
    if let Some(successor) = successor {
        let _ = write!(line, "  superseded by {successor}");
    }
    line
}

/// `visa` in detail, one field per line, ending in a newline. `role` is as
/// for [visa_summary_line], `bindings` the streams bound under the visa,
/// and `status` where it stands for its flow; `now` is the
/// visa service's clock and `vs_offset_ms` its offset from this Zode's
/// clock ([libnode::vs_clock::VsClock::offset_ms]). `link_name` names a
/// link ID for the stream bindings.
pub(crate) fn visa_detail(
    visa: &Visa,
    role: VisaRole,
    bindings: &[StreamBinding],
    status: FlowStatus,
    now: SystemTime,
    vs_offset_ms: Option<i64>,
    link_name: impl Fn(LinkId) -> String,
) -> String {
    let granted = visa.visa();
    let mut text = String::new();
    // `write!` to a String cannot fail.
    let _ = writeln!(text, "Visa {}", granted.issuer_id);
    let _ = writeln!(text, "Role: {}", role.as_str());
    let _ = writeln!(text, "Type: {}", visa_type_text(&granted.visa_type));
    let _ = writeln!(text, "Config: {}", granted.config);
    let _ = writeln!(text, "Flow: {}", flow_text(granted.dock_pep.as_ref()));
    let _ = writeln!(text, "Previous hop: {}", addr_or_dash(granted.prev_hop));
    let _ = writeln!(text, "Next hop: {}", next_hop_text(visa));
    let style = granted.fwd_pep.as_ref().map_or("-", |pep| match pep.style {
        FwdPepStyle::OneWay => "one-way",
        FwdPepStyle::Symmetric => "symmetric",
    });
    let _ = writeln!(text, "Forwarding style: {style}");
    text.push_str(&constraints_text(granted.cons.as_ref()));
    // Of the key set, only its format: never the keys.
    let key_format = granted
        .dock_pep
        .as_ref()
        .map_or("-", |dock| match dock.session_key.format {
            KeyFormat::ZprKF01 => "ZprKF01",
        });
    let _ = writeln!(text, "Key format: {key_format}");
    let expiry = expiry_as_utc(granted.expires).map_or_else(
        || "out of range".to_string(),
        |utc| utc.to_rfc3339_opts(SecondsFormat::Millis, true),
    );
    let _ = writeln!(text, "Expires: {expiry} ({})", expires_text(visa, now));
    let offset =
        vs_offset_ms.map_or_else(|| "no sample yet".to_string(), |ms| format!("{ms:+} ms"));
    let _ = writeln!(text, "Visa service clock offset: {offset}");
    let _ = writeln!(text, "Streams: {}", bindings.len());
    for binding in bindings {
        let _ = writeln!(
            text,
            "  {} stream {} -> {} stream {}",
            link_name(binding.ingress.0),
            binding.ingress.1,
            link_name(binding.egress.0),
            binding.egress.1
        );
    }
    // A forward-only visa has no flow to stand for.
    if granted.dock_pep.is_some() {
        match status {
            FlowStatus::SupersededBy {
                successor,
                still_current,
            } => {
                let note = if still_current {
                    " (still current in the lookup)"
                } else {
                    ""
                };
                let _ = writeln!(text, "Superseded by {successor}{note}");
            }
            FlowStatus::Current => text.push_str("Current for its flow\n"),
            FlowStatus::NotCurrent => text.push_str("Not current for its flow\n"),
        }
    }
    text
}

/// The visa type as the detail spells it.
fn visa_type_text(visa_type: &VisaType) -> &'static str {
    match visa_type {
        VisaType::Full => "full",
        VisaType::ForwardOnly => "forward-only",
    }
}

/// The flow a visa admits, from its dock PEP: `tcp|udp src -> dst`, each
/// end `addr:port` with `*` for a wildcard port, and `(server)` or
/// `(client)` after the source when the PEP names its endpoint role (the
/// visa service grants `Client` for client-to-server traffic); `icmp src
/// -> dst type T code C`; `-` for a forward-only visa, which has no flow.
fn flow_text(dock: Option<&DockPep>) -> String {
    let Some(dock) = dock else {
        return "-".to_string();
    };
    match &dock.pep {
        DockPepType::TCP(pep) => tcp_udp_flow_text("tcp", dock, pep),
        DockPepType::UDP(pep) => tcp_udp_flow_text("udp", dock, pep),
        DockPepType::ICMP(pep) => format!(
            "icmp {} -> {} type {} code {}",
            dock.source_addr, dock.dest_addr, pep.icmp_type, pep.icmp_code
        ),
    }
}

/// [flow_text] for a TCP or UDP dock PEP, `protocol` naming which.
fn tcp_udp_flow_text(protocol: &str, dock: &DockPep, pep: &TcpUdpPep) -> String {
    let endpoint = match pep.endpoint {
        EndpointT::Any => "",
        EndpointT::Server => " (server)",
        EndpointT::Client => " (client)",
    };
    format!(
        "{protocol} {}{endpoint} -> {}",
        socket_text(dock.source_addr, pep.source_port),
        socket_text(dock.dest_addr, pep.dest_port)
    )
}

/// `addr:port`, an IPv6 address in brackets, and `*` for the wildcard
/// port 0.
fn socket_text(addr: IpAddr, port: u16) -> String {
    let port = if port == 0 {
        "*".to_string()
    } else {
        port.to_string()
    };
    match addr {
        IpAddr::V4(addr) => format!("{addr}:{port}"),
        IpAddr::V6(addr) => format!("[{addr}]:{port}"),
    }
}

/// The forwarding PEP's next hop, or `-` if the visa has none.
fn next_hop_text(visa: &Visa) -> String {
    addr_or_dash(visa.visa().fwd_pep.as_ref().map(|pep| pep.next_hop))
}

/// `addr`, or `-` for none.
fn addr_or_dash(addr: Option<IpAddr>) -> String {
    addr.map_or_else(|| "-".to_string(), |addr| addr.to_string())
}

/// The time left on a visa at `now`, in whole seconds (`in 252s`), or
/// `expired` from its expiry instant on.
fn expires_text(visa: &Visa, now: SystemTime) -> String {
    if visa.has_expired_at(now) {
        return "expired".to_string();
    }
    let left = visa.visa().expires.duration_since(now).unwrap_or_default();
    format!("in {}s", left.as_secs())
}

/// The detail lines for a visa's constraints, each ending in a newline:
/// the bandwidth limit, the data cap and its affinity address.
///
/// `Visa::try_from` does not decode `config` or the constraints from
/// VS-API yet (the TODO in `common/src/vsapi_types/visa.rs`), so today a
/// visa shows `Config: 0` and `Constraints: none`. Both are printed anyway,
/// so the output is right once the decoder fills them.
fn constraints_text(cons: Option<&Constraints>) -> String {
    let Some(cons) = cons else {
        return "Constraints: none\n".to_string();
    };
    let bandwidth = if cons.bw {
        format!("{} bps", cons.bw_limit_bps)
    } else {
        "unlimited".to_string()
    };
    let data_cap = if cons.data_cap_id.is_empty() {
        "none".to_string()
    } else {
        format!("{} ({} bytes)", cons.data_cap_id, cons.data_cap_bytes)
    };
    let affinity = if cons.data_cap_affinity_addr.is_empty() {
        "-".to_string()
    } else {
        ip_addr_from_vec(cons.data_cap_affinity_addr.clone()).map_or_else(
            |_| format!("malformed ({} bytes)", cons.data_cap_affinity_addr.len()),
            |addr| addr.to_string(),
        )
    };
    format!("Bandwidth: {bandwidth}\nData cap: {data_cap}\nData cap affinity address: {affinity}\n")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::visa_table::tests::{
        binding_on, never_expires, new_vsapi_visa_forward_only, new_vsapi_visa_forward_only_from,
        new_vsapi_visa_tcp_default,
    };
    use std::time::{Duration, UNIX_EPOCH};
    use zpr::addrs::{VISA_SERVICE_ADDR, VISA_SERVICE_PORT};
    use zpr::packet_info::ForwardingEntry;
    use zpr::vsapi_types::{self, IcmpPep, KeySet};

    /// This Zode's dock address in these tests.
    pub(crate) fn zb() -> IpAddr {
        "fd5a:5052::2".parse().unwrap()
    }

    /// The far end of the flows in these tests.
    pub(crate) fn zc() -> IpAddr {
        "fd5a:5052::3".parse().unwrap()
    }

    /// Distinctive A2A session keys: [assert_no_key_material] looks for
    /// them in every spelling a formatter could leak them in.
    pub(crate) const INGRESS_KEY: [u8; 32] = [0xd7; 32];
    pub(crate) const EGRESS_KEY: [u8; 32] = [0xe9; 32];

    /// A full TCP or UDP visa `id` for `src:sport -> dst:dport` with
    /// `endpoint`, carrying [INGRESS_KEY] and [EGRESS_KEY], expiring at
    /// `expires`.
    pub(crate) fn port_visa(
        id: VisaId,
        pep: fn(TcpUdpPep) -> DockPepType,
        (src, sport): (IpAddr, u16),
        (dst, dport): (IpAddr, u16),
        endpoint: EndpointT,
        expires: SystemTime,
    ) -> Visa {
        Visa::new(vsapi_types::Visa::new(
            id,
            1,
            expires,
            src,
            dst,
            pep(TcpUdpPep::new(sport, dport, endpoint)),
            KeySet::new(&INGRESS_KEY, &EGRESS_KEY),
            None,
        ))
        .unwrap()
    }

    /// Fail if `text` holds either test key in any spelling a formatter
    /// could produce: `Debug` of the byte vector (decimal), hex in either
    /// case, or base64.
    pub(crate) fn assert_no_key_material(text: &str) {
        use base64::Engine;
        for key in [INGRESS_KEY, EGRESS_KEY] {
            let decimal = format!("{}, {}, {}", key[0], key[1], key[2]);
            let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
            let base64 = base64::engine::general_purpose::STANDARD.encode(key);
            for spelling in [decimal, hex.clone(), hex.to_uppercase(), base64] {
                assert!(
                    !text.contains(&spelling),
                    "key material {spelling:?} in:\n{text}"
                );
            }
        }
    }

    /// The local addresses of the tests' Zode: only its dock address.
    fn local() -> Vec<IpAddr> {
        vec![zb()]
    }

    /// A fixed "now" for the tests, and a visa expiring 252 s after it.
    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    /// The summary line of `visa`, with no streams and no successor.
    fn line(visa: &Visa) -> String {
        let role = visa_role(visa, &zb(), &local());
        visa_summary_line(visa, role, 0, None, now())
    }

    /// Each role, by the first rule that holds.
    #[test]
    fn roles() {
        let role = |visa: &Visa| visa_role(visa, &zb(), &local());
        // As the visa service mints them: the client has the wildcard port.
        let tcp = |src: (IpAddr, u16), dst| {
            let endpoint = if src.1 == 0 {
                EndpointT::Client
            } else {
                EndpointT::Server
            };
            port_visa(1, DockPepType::TCP, src, dst, endpoint, never_expires())
        };
        // Both VS-API flows of the dock address; the source is local too,
        // for the request, but vs-api comes first.
        let vs = VISA_SERVICE_ADDR;
        assert_eq!(
            role(&tcp((zb(), 0), (vs, VISA_SERVICE_PORT))),
            VisaRole::VsApi
        );
        assert_eq!(
            role(&tcp((vs, VISA_SERVICE_PORT), (zb(), 0))),
            VisaRole::VsApi
        );
        // Another port to the visa service is plain ingress.
        assert_eq!(role(&tcp((zb(), 0), (vs, 80))), VisaRole::Ingress);
        let transit = Visa::new(new_vsapi_visa_forward_only(2, never_expires(), zc())).unwrap();
        assert_eq!(role(&transit), VisaRole::Transit);
        assert_eq!(role(&tcp((zb(), 0), (zc(), 80))), VisaRole::Ingress);
        assert_eq!(role(&tcp((zc(), 0), (zb(), 80))), VisaRole::Egress);
        let full = Visa::new(new_vsapi_visa_tcp_default(3, never_expires())).unwrap();
        assert_eq!(role(&full), VisaRole::Full);
    }

    /// The summary columns of an ingress TCP visa with a wildcard source
    /// port: ID, role, flow, next hop, streams, time left.
    #[test]
    fn summary_line_columns() {
        let visa = port_visa(
            7000,
            DockPepType::TCP,
            (zb(), 0),
            (zc(), 80),
            EndpointT::Any,
            now() + Duration::from_millis(252_900),
        );
        let text = visa_summary_line(&visa, VisaRole::Ingress, 2, None, now());
        let columns: Vec<&str> = text.split_whitespace().collect();
        assert_eq!(
            columns,
            [
                "7000",
                "ingress",
                "tcp",
                "[fd5a:5052::2]:*",
                "->",
                "[fd5a:5052::3]:80",
                "-",
                "2",
                "in",
                "252s"
            ],
            "{text}"
        );
        assert!(!text.contains("superseded"), "{text}");
        // The header has the same columns, aligned with the line.
        let header = summary_header();
        assert_eq!(
            header.find("ROLE"),
            text.find("ingress"),
            "{header}\n{text}"
        );
        assert_eq!(header.find("FLOW"), text.find("tcp"), "{header}\n{text}");
        assert_eq!(
            header.find("EXPIRES"),
            text.find("in 252s"),
            "{header}\n{text}"
        );
    }

    /// UDP, IPv4, the endpoint role, and both ports set. The role is the
    /// source's: the visa service grants `Client` for client-to-server
    /// traffic and `Server` for its replies (`ep_from_dir`).
    #[test]
    fn flow_endpoint_role_and_ipv4() {
        let v4 = |s: &str| s.parse::<IpAddr>().unwrap();
        let server = port_visa(
            1,
            DockPepType::UDP,
            (v4("10.0.0.1"), 5000),
            (v4("10.0.0.2"), 53),
            EndpointT::Server,
            never_expires(),
        );
        assert!(
            line(&server).contains("udp 10.0.0.1:5000 (server) -> 10.0.0.2:53"),
            "{}",
            line(&server)
        );
        let client = port_visa(
            2,
            DockPepType::TCP,
            (zb(), 443),
            (zc(), 0),
            EndpointT::Client,
            never_expires(),
        );
        assert!(
            line(&client).contains("tcp [fd5a:5052::2]:443 (client) -> [fd5a:5052::3]:*"),
            "{}",
            line(&client)
        );
    }

    /// An ICMP flow names its type and code.
    #[test]
    fn icmp_flow() {
        let visa = Visa::new(vsapi_types::Visa::new(
            9,
            1,
            never_expires(),
            zb(),
            zc(),
            DockPepType::ICMP(IcmpPep::new(128, 0)),
            KeySet::default(),
            None,
        ))
        .unwrap();
        assert!(
            line(&visa).contains("icmp fd5a:5052::2 -> fd5a:5052::3 type 128 code 0"),
            "{}",
            line(&visa)
        );
    }

    /// A forward-only visa has no flow (`-`) and shows its next hop.
    #[test]
    fn transit_flow_and_next_hop() {
        let visa = Visa::new(new_vsapi_visa_forward_only(5, never_expires(), zc())).unwrap();
        let columns: Vec<String> = line(&visa).split_whitespace().map(str::to_string).collect();
        assert_eq!(columns[..4], ["5", "transit", "-", "fd5a:5052::3"]);
    }

    /// The time left is whole seconds; from the expiry instant on, the
    /// visa is `expired`.
    #[test]
    fn expired_versus_seconds_left() {
        let expiring_at = |at| {
            port_visa(
                1,
                DockPepType::TCP,
                (zb(), 0),
                (zc(), 80),
                EndpointT::Any,
                at,
            )
        };
        assert!(line(&expiring_at(now() + Duration::from_millis(999))).ends_with("in 0s"));
        assert!(line(&expiring_at(now())).ends_with("expired"));
        assert!(line(&expiring_at(now() - Duration::from_secs(1))).ends_with("expired"));
    }

    /// A superseded visa names its successor, in the summary and the
    /// detail; a visa that is not says it is current, except a
    /// forward-only one.
    #[test]
    fn superseded_by_n() {
        let visa = port_visa(
            7000,
            DockPepType::TCP,
            (zb(), 0),
            (zc(), 80),
            EndpointT::Any,
            never_expires(),
        );
        let text = visa_summary_line(&visa, VisaRole::Ingress, 1, Some(7001), now());
        assert!(text.ends_with("  superseded by 7001"), "{text}");
        let detail = |visa: &Visa, status| {
            visa_detail(visa, VisaRole::Ingress, &[], status, now(), None, |l| {
                l.to_string()
            })
        };
        let superseded = |still_current| FlowStatus::SupersededBy {
            successor: 7001,
            still_current,
        };
        assert!(detail(&visa, superseded(false)).ends_with("\nSuperseded by 7001\n"));
        assert!(
            detail(&visa, superseded(true))
                .ends_with("\nSuperseded by 7001 (still current in the lookup)\n")
        );
        assert!(detail(&visa, FlowStatus::Current).ends_with("\nCurrent for its flow\n"));
        assert!(detail(&visa, FlowStatus::NotCurrent).ends_with("\nNot current for its flow\n"));
        let transit = Visa::new(new_vsapi_visa_forward_only(5, never_expires(), zc())).unwrap();
        let text = detail(&transit, FlowStatus::NotCurrent);
        assert!(
            !text.contains("urrent") && !text.contains("Superseded"),
            "{text}"
        );
    }

    /// `FlowStatus::of` through J11: the first visa for a flow is current;
    /// a second one supersedes it; and when the second is revoked, the
    /// first has no successor but is not current either (the table state
    /// of test_successor_of_an_unbound_visa_takes_over_at_once).
    #[test]
    fn flow_status_of_a_superseded_visa_whose_successor_is_revoked() {
        let tcp = |id| {
            port_visa(
                id,
                DockPepType::TCP,
                (zb(), 0),
                (zc(), 80),
                EndpointT::Any,
                never_expires(),
            )
        };
        let mut table = VisaTable::new();
        table.insert_visa(tcp(7200).visa().clone()).unwrap();
        assert_eq!(FlowStatus::of(&table, 7200, now()), FlowStatus::Current);
        table.insert_visa(tcp(7201).visa().clone()).unwrap();
        assert_eq!(
            FlowStatus::of(&table, 7200, now()),
            FlowStatus::SupersededBy {
                successor: 7201,
                still_current: false
            }
        );
        assert_eq!(FlowStatus::of(&table, 7201, now()), FlowStatus::Current);
        table
            .revoke(&crate::peer_table::PeerTable::new(), 7201)
            .unwrap();
        assert_eq!(FlowStatus::of(&table, 7200, now()), FlowStatus::NotCurrent);
    }

    /// Mid-J11 handover: the old visa has a live stream when its successor
    /// arrives, so the lookup keeps serving it for now. It is superseded
    /// and still current, and the detail says both (operator, PR #17
    /// review).
    #[test]
    fn flow_status_of_a_superseded_visa_that_still_serves_its_flow() {
        let tcp = |id| {
            port_visa(
                id,
                DockPepType::TCP,
                (zb(), 0),
                (zc(), 80),
                EndpointT::Any,
                never_expires(),
            )
        };
        let mut table = VisaTable::new();
        table.insert_visa(tcp(7200).visa().clone()).unwrap();
        table
            .bind(7200, binding_on(5, 17), SystemTime::now())
            .unwrap();
        table.insert_visa(tcp(7201).visa().clone()).unwrap();
        assert_eq!(table.successor_of(7200), Some(7201));
        assert!(table.is_current(7200), "the handover has not committed");

        let status = FlowStatus::of(&table, 7200, now());
        assert_eq!(
            status,
            FlowStatus::SupersededBy {
                successor: 7201,
                still_current: true
            }
        );
        assert_eq!(FlowStatus::of(&table, 7201, now()), FlowStatus::NotCurrent);
        let text = visa_detail(
            table.get(7200).unwrap(),
            VisaRole::Ingress,
            table.bindings(7200),
            status,
            now(),
            None,
            |l| l.to_string(),
        );
        assert!(
            text.ends_with("\nSuperseded by 7201 (still current in the lookup)\n"),
            "{text}"
        );
    }

    /// An expired visa the sweep has not removed yet is still in the
    /// lookup, but new traffic does not match it (`match_traffic` ejects
    /// it), so it is not current.
    #[test]
    fn flow_status_of_an_expired_visa_is_not_current() {
        let visa = port_visa(
            7300,
            DockPepType::TCP,
            (zb(), 0),
            (zc(), 80),
            EndpointT::Any,
            now(),
        );
        let mut table = VisaTable::new();
        table.insert_visa(visa.visa().clone()).unwrap();
        assert!(table.is_current(7300));
        let before = now() - Duration::from_secs(1);
        assert_eq!(FlowStatus::of(&table, 7300, before), FlowStatus::Current);
        assert_eq!(FlowStatus::of(&table, 7300, now()), FlowStatus::NotCurrent);
    }

    /// The detail of a transit visa with a previous hop, constraints and
    /// two bound streams, line by line.
    #[test]
    fn detail_fields() {
        let mut granted = new_vsapi_visa_forward_only_from(
            42,
            UNIX_EPOCH + Duration::from_millis(1_800_000_252_900),
            Some(zb()),
            zc(),
        );
        granted.config = 17;
        granted.cons = Some(Constraints {
            bw: true,
            bw_limit_bps: 1_000_000,
            data_cap_id: "cap-1".to_string(),
            data_cap_bytes: 5_000,
            data_cap_affinity_addr: vec![10, 0, 0, 9],
        });
        let visa = Visa::new(granted).unwrap();
        let bindings = [
            StreamBinding {
                ingress: ForwardingEntry(3, 17),
                egress: ForwardingEntry(4, 9),
            },
            StreamBinding {
                ingress: ForwardingEntry(3, 18),
                egress: ForwardingEntry(4, 10),
            },
        ];
        let text = visa_detail(
            &visa,
            VisaRole::Transit,
            &bindings,
            FlowStatus::NotCurrent,
            now(),
            Some(-1_500),
            |link| format!("link {link}"),
        );
        assert_eq!(
            text,
            "Visa 42\n\
             Role: transit\n\
             Type: forward-only\n\
             Config: 17\n\
             Flow: -\n\
             Previous hop: fd5a:5052::2\n\
             Next hop: fd5a:5052::3\n\
             Forwarding style: one-way\n\
             Bandwidth: 1000000 bps\n\
             Data cap: cap-1 (5000 bytes)\n\
             Data cap affinity address: 10.0.0.9\n\
             Key format: -\n\
             Expires: 2027-01-15T08:04:12.900Z (in 252s)\n\
             Visa service clock offset: -1500 ms\n\
             Streams: 2\n  \
             link 3 stream 17 -> link 4 stream 9\n  \
             link 3 stream 18 -> link 4 stream 10\n"
        );
    }

    /// A full visa's detail: no constraints, its key format, and no clock
    /// sample yet.
    #[test]
    fn detail_of_a_full_visa() {
        let visa = port_visa(
            7,
            DockPepType::TCP,
            (zb(), 0),
            (zc(), 80),
            EndpointT::Any,
            now() - Duration::from_secs(1),
        );
        let text = visa_detail(
            &visa,
            VisaRole::Ingress,
            &[],
            FlowStatus::Current,
            now(),
            None,
            |l| l.to_string(),
        );
        for want in [
            "\nType: full\n",
            "\nFlow: tcp [fd5a:5052::2]:* -> [fd5a:5052::3]:80\n",
            "\nPrevious hop: -\n",
            "\nNext hop: -\n",
            "\nForwarding style: -\n",
            "\nConstraints: none\n",
            "\nKey format: ZprKF01\n",
            "(expired)\n",
            "\nVisa service clock offset: no sample yet\n",
            "\nStreams: 0\n",
        ] {
            assert!(text.contains(want), "{want:?} missing from:\n{text}");
        }
    }

    /// Security (zl-zipline#321): neither the summary nor the detail
    /// carries the A2A session keys, in any spelling.
    #[test]
    fn key_bytes_never_appear() {
        let visa = port_visa(
            7000,
            DockPepType::TCP,
            (zb(), 0),
            (zc(), 80),
            EndpointT::Any,
            never_expires(),
        );
        // The check is not vacuous: Debug of the visa does show them.
        let debug = format!("{visa:?}");
        assert!(
            std::panic::catch_unwind(|| assert_no_key_material(&debug)).is_err(),
            "the key spellings must be found in Debug of the visa"
        );
        assert_no_key_material(&visa_summary_line(&visa, VisaRole::Ingress, 0, None, now()));
        assert_no_key_material(&visa_detail(
            &visa,
            VisaRole::Ingress,
            &[],
            FlowStatus::Current,
            now(),
            Some(5),
            |l| l.to_string(),
        ));
    }
}
