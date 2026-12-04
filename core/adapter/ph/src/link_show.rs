//! `ph-cli link show` (zl-zipline#321): the text a Zode prints about its
//! Zode links, one row per peer.
//!
//! Pure formatters over copies of the link records
//! ([crate::zode_links::ZodeLinkTable::records]), the facts about the
//! connection serving each, and the refused links
//! ([crate::zode_links::ZodeLinkTable::refusals]). The admin handler
//! (`admin_worker.rs`) collects those, releases every lock, and only then
//! calls these.

use crate::link_state::ZodeEnd;
use crate::zode_link_record::{Kind, LinkRecord, RecordState};
use crate::zode_links::{Owner, RefusedLink};
use std::fmt::Write;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// What the connection serving a link says about it, read from its
/// peer-table entry and the visa table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConnectionFacts {
    /// The peer's substrate address, as the connection sees it.
    pub substrate_addr: SocketAddr,
    /// The average keep-alive round trip, once there is one.
    pub rtt: Option<Duration>,
    /// How many streams are bound over the connection.
    pub streams: usize,
}

/// One row of the table. The header and every link go through it, so the
/// columns line up.
#[allow(clippy::too_many_arguments)]
fn row(
    peer: &str,
    kind: &str,
    dials: &str,
    state: &str,
    link: &str,
    address: &str,
    since: &str,
    rtt: &str,
    streams: &str,
) -> String {
    format!(
        "{peer:<16} {kind:<9} {dials:<5} {state:<8} {link:<6} {address:<24} {since:<7} {rtt:<9} {streams}"
    )
}

/// The header line of the table, without a newline.
pub(crate) fn header() -> String {
    row(
        "PEER", "KIND", "DIALS", "STATE", "LINK", "ADDRESS", "SINCE", "RTT", "STREAMS",
    )
}

/// The STATE column: the record's state, with an idle non-owner shown as
/// `waiting` for its peer to dial.
fn state_text(record: &LinkRecord) -> &'static str {
    match record.state {
        RecordState::Idle if record.owner == Owner::Peer => "waiting",
        RecordState::Idle => "idle",
        RecordState::Dialing { .. } => "dialing",
        RecordState::Up => "up",
        RecordState::Failed => "failed",
        RecordState::Down => "down",
    }
}

/// Whole seconds from `then` to `now`, as `12s`.
fn ago(then: Instant, now: Instant) -> String {
    format!("{}s", now.saturating_duration_since(then).as_secs())
}

/// A certificate CN as `link show` prints it, or `-` for none: control
/// characters, line breaks and quotes escaped as Rust does (`\n`,
/// `\u{1b}`), so every CN stays on its own row as printable text.
pub(crate) fn cn_text(cn: Option<&str>) -> String {
    cn.map_or_else(|| "-".to_owned(), |cn| cn.escape_debug().to_string())
}

/// Which end of a Zode link this Zode is, as `link show` spells it.
pub(crate) fn end_text(end: &ZodeEnd) -> &'static str {
    match end {
        ZodeEnd::Dialer { .. } => "dialer",
        ZodeEnd::Answerer => "answerer",
    }
}

/// The lines for the link to `peer_cn`, each ending in a newline: its row,
/// then its last failure if it has one. `facts` describes the connection
/// serving it, if there is one; `now` is on the records' clock
/// ([crate::zode_links::now]).
pub(crate) fn link_lines(
    peer_cn: &str,
    record: &LinkRecord,
    facts: Option<&ConnectionFacts>,
    now: Instant,
) -> String {
    let kind = match record.kind {
        Kind::Initial => "initial",
        Kind::Topology => "topology",
    };
    let dials = match record.owner {
        Owner::ThisZode => "us",
        Owner::Peer => "peer",
    };
    let link = record
        .link_id
        .map_or_else(|| "-".to_owned(), |id| id.to_string());
    // The live connection's address first: a topology update leaves an up
    // link alone even when it moves the dial address.
    let address = facts
        .map(|f| f.substrate_addr)
        .or(record.dial_addr)
        .map_or_else(|| "-".to_owned(), |addr| addr.to_string());
    let rtt = facts
        .and_then(|f| f.rtt)
        .filter(|_| record.state == RecordState::Up)
        .map_or_else(|| "-".to_owned(), |rtt| format!("{rtt:.1?}"));
    let streams = facts.map_or_else(|| "-".to_owned(), |f| f.streams.to_string());
    let mut text = row(
        &cn_text(Some(peer_cn)),
        kind,
        dials,
        state_text(record),
        &link,
        &address,
        &ago(record.since, now),
        &rtt,
        &streams,
    );
    text.push('\n');
    if let Some((at, why)) = &record.last_failure {
        let _ = writeln!(text, "  last failure {} ago: {why}", ago(*at, now));
    }
    text
}

/// The refused links, oldest first, under a `Refused (last N):` line, with
/// a blank line before it; empty when there are none. Times are this
/// Zode's local wall clock.
pub(crate) fn refusals_text(refusals: &[RefusedLink]) -> String {
    if refusals.is_empty() {
        return String::new();
    }
    let mut text = format!("\nRefused (last {}):\n", refusals.len());
    for refused in refusals {
        let at = chrono::DateTime::<chrono::Local>::from(refused.at).format("%Y-%m-%d %H:%M:%S");
        let _ = writeln!(
            text,
            "  {at}  {:<24} {:<16} {:<8} {}",
            refused.substrate_addr.to_string(),
            cn_text(refused.peer_cn.as_deref()),
            end_text(&refused.end),
            refused.reason,
        );
    }
    text
}

/// The whole `link show` text: the header and one row per link, in the
/// order given (the table sorts them by peer CN), or `No Zode links`; then
/// the refused links. Each link comes with the facts of its connection, if
/// it has one.
pub(crate) fn zode_links_text(
    links: &[(String, LinkRecord, Option<ConnectionFacts>)],
    refusals: &[RefusedLink],
    now: Instant,
) -> String {
    let mut text = if links.is_empty() {
        "No Zode links\n".to_owned()
    } else {
        header() + "\n"
    };
    for (peer_cn, record, facts) in links {
        text.push_str(&link_lines(peer_cn, record, facts.as_ref(), now));
    }
    text.push_str(&refusals_text(refusals));
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    /// A fixed jitter source; formatting never redials.
    fn no_jitter() -> f64 {
        0.0
    }

    /// A record of `kind` owned by `owner` in `state`, dialed at
    /// `dial_addr`, served by `link_id`, in that state since `since`.
    fn record(
        kind: Kind,
        owner: Owner,
        state: RecordState,
        dial_addr: Option<&str>,
        link_id: Option<u32>,
        since: Instant,
    ) -> LinkRecord {
        let mut record = LinkRecord::new(
            kind,
            owner,
            dial_addr.map(|a| a.parse().unwrap()),
            no_jitter,
            since,
        );
        record.state = state;
        record.link_id = link_id;
        record
    }

    /// The columns of a row, split on whitespace.
    fn columns(line: &str) -> Vec<&str> {
        line.split_whitespace().collect()
    }

    /// An up link this Zode dials: every column filled, RTT and streams
    /// from its connection.
    #[test]
    fn up_link_we_dial() {
        let now = Instant::now();
        let r = record(
            Kind::Topology,
            Owner::ThisZode,
            RecordState::Up,
            Some("10.0.0.9:5000"),
            Some(3),
            now - Duration::from_secs(42),
        );
        let facts = ConnectionFacts {
            substrate_addr: "10.0.0.9:5000".parse().unwrap(),
            rtt: Some(Duration::from_micros(1250)),
            streams: 2,
        };
        let text = link_lines("zb", &r, Some(&facts), now);
        assert_eq!(
            columns(&text),
            [
                "zb",
                "topology",
                "us",
                "up",
                "3",
                "10.0.0.9:5000",
                "42s",
                "1.2ms",
                "2"
            ],
            "{text}"
        );
        assert_eq!(text.lines().count(), 1, "no last failure: {text}");
    }

    /// The initial link, dialing with no connection yet: `-` for the link,
    /// RTT and streams.
    #[test]
    fn initial_link_dialing_without_a_connection() {
        let now = Instant::now();
        let r = record(
            Kind::Initial,
            Owner::ThisZode,
            RecordState::Dialing { window_ends: None },
            Some("10.0.0.1:5000"),
            None,
            now,
        );
        assert_eq!(
            columns(&link_lines("relay", &r, None, now)),
            [
                "relay",
                "initial",
                "us",
                "dialing",
                "-",
                "10.0.0.1:5000",
                "0s",
                "-",
                "-"
            ]
        );
    }

    /// An idle non-owner waits for its peer, and with no address to dial
    /// and no connection its address is `-`.
    #[test]
    fn idle_non_owner_is_waiting() {
        let now = Instant::now();
        let r = record(
            Kind::Topology,
            Owner::Peer,
            RecordState::Idle,
            None,
            None,
            now,
        );
        assert_eq!(
            columns(&link_lines("zc", &r, None, now)),
            [
                "zc", "topology", "peer", "waiting", "-", "-", "0s", "-", "-"
            ]
        );
        let owned = record(
            Kind::Topology,
            Owner::ThisZode,
            RecordState::Idle,
            Some("10.0.0.9:5000"),
            None,
            now,
        );
        assert_eq!(columns(&link_lines("zc", &owned, None, now))[3], "idle");
    }

    /// A link with a connection shows the connection's substrate address,
    /// even when the topology names another, and RTT only while it is up.
    #[test]
    fn a_connection_shows_its_own_address() {
        let now = Instant::now();
        let facts = ConnectionFacts {
            substrate_addr: "10.0.0.7:41000".parse().unwrap(),
            rtt: Some(Duration::from_millis(3)),
            streams: 0,
        };
        let up = record(
            Kind::Topology,
            Owner::Peer,
            RecordState::Up,
            Some("10.0.0.8:5000"),
            Some(5),
            now,
        );
        let cols = link_lines("zd", &up, Some(&facts), now);
        assert_eq!(
            columns(&cols)[2..],
            ["peer", "up", "5", "10.0.0.7:41000", "0s", "3.0ms", "0"]
        );
        // A connection that is not up yet shows no RTT.
        let dialing = record(
            Kind::Topology,
            Owner::ThisZode,
            RecordState::Dialing { window_ends: None },
            Some("10.0.0.7:5000"),
            Some(6),
            now,
        );
        let cols = link_lines("zd", &dialing, Some(&facts), now);
        assert_eq!(columns(&cols)[5..], ["10.0.0.7:41000", "0s", "-", "0"]);
    }

    /// Failed and down links print their last failure under the row, with
    /// how long ago it was.
    #[test]
    fn failed_and_down_show_the_last_failure() {
        let now = Instant::now();
        for (state, word, why) in [
            (
                RecordState::Failed,
                "failed",
                "the link-up window ended; last attempt: refused: unknown CN",
            ),
            (RecordState::Down, "down", "lost"),
        ] {
            let mut r = record(
                Kind::Topology,
                Owner::ThisZode,
                state,
                Some("10.0.0.9:5000"),
                None,
                now - Duration::from_secs(7),
            );
            r.last_failure = Some((now - Duration::from_secs(7), why.to_owned()));
            let text = link_lines("zb", &r, None, now);
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(columns(lines[0])[3], word, "{text}");
            assert_eq!(lines[1], format!("  last failure 7s ago: {why}"), "{text}");
        }
    }

    /// The refusal section lists each refusal, oldest first, with its local
    /// time, address, CN (or `-`), end and reason.
    #[test]
    fn refusal_section() {
        let at = SystemTime::now();
        let refusals = [
            RefusedLink {
                at,
                substrate_addr: "10.0.0.3:5000".parse().unwrap(),
                peer_cn: Some("zc".to_owned()),
                end: ZodeEnd::Answerer,
                reason: "unknown CN".to_owned(),
            },
            RefusedLink {
                at,
                substrate_addr: "10.0.0.4:5000".parse().unwrap(),
                peer_cn: None,
                end: ZodeEnd::Dialer {
                    peer_cn: "relay".to_owned(),
                },
                reason: "no verified certificate CN".to_owned(),
            },
        ];
        let text = refusals_text(&refusals);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[..2], ["", "Refused (last 2):"], "{text}");
        let time = chrono::DateTime::<chrono::Local>::from(at)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        assert_eq!(
            columns(lines[2]),
            [
                &time[..10],
                &time[11..],
                "10.0.0.3:5000",
                "zc",
                "answerer",
                "unknown",
                "CN"
            ],
            "{text}"
        );
        assert_eq!(columns(lines[3])[2..5], ["10.0.0.4:5000", "-", "dialer"]);
        assert!(lines[3].ends_with("no verified certificate CN"), "{text}");
        assert_eq!(refusals_text(&[]), "");
    }

    /// The whole text: header and rows in the order given, then refusals;
    /// with no links and no refusals, just `No Zode links`.
    #[test]
    fn whole_text_and_the_empty_table() {
        let now = Instant::now();
        assert_eq!(zode_links_text(&[], &[], now), "No Zode links\n");
        let links = [
            (
                "a".to_owned(),
                record(
                    Kind::Topology,
                    Owner::Peer,
                    RecordState::Idle,
                    None,
                    None,
                    now,
                ),
                None,
            ),
            (
                "b".to_owned(),
                record(
                    Kind::Initial,
                    Owner::ThisZode,
                    RecordState::Up,
                    Some("10.0.0.1:5000"),
                    Some(2),
                    now,
                ),
                None,
            ),
        ];
        let text = zode_links_text(&links, &[], now);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert_eq!(lines[0], header());
        assert!(lines[1].starts_with("a "), "{text}");
        assert!(lines[2].starts_with("b "), "{text}");
    }

    /// Every CN prints escaped, on its own row: in the PEER column and in
    /// the refusal section.
    #[test]
    fn cns_print_escaped() {
        let cn = "evil\n\u{1b}[2Jzb\t";
        let escaped = "evil\\n\\u{1b}[2Jzb\\t";
        assert_eq!(cn_text(Some(cn)), escaped);
        assert_eq!(cn_text(None), "-");
        let now = Instant::now();
        let r = record(
            Kind::Topology,
            Owner::Peer,
            RecordState::Idle,
            None,
            None,
            now,
        );
        let text = link_lines(cn, &r, None, now);
        assert_eq!(text.lines().count(), 1, "{text:?}");
        assert!(text.starts_with(escaped), "{text:?}");
        let refused = [RefusedLink {
            at: SystemTime::now(),
            substrate_addr: "10.0.0.3:5000".parse().unwrap(),
            peer_cn: Some(cn.to_owned()),
            end: ZodeEnd::Answerer,
            reason: "unknown CN".to_owned(),
        }];
        let text = refusals_text(&refused);
        assert_eq!(text.lines().count(), 3, "{text:?}");
        assert!(
            text.contains(escaped) && !text.contains('\u{1b}'),
            "{text:?}"
        );
    }
}
