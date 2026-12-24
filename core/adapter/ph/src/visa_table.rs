//! Visa Table

#![allow(dead_code)]

use crate::defs::FiveTuple;
use crate::peer_table;
use crate::prelude::*;
use crate::tc;

use chrono::{DateTime, Utc};
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zpr::addrs::{VISA_SERVICE_ADDR, VISA_SERVICE_PORT};
use zpr::five_tuple_lookup_table::FiveTupleLookupTable;
use zpr::vsapi_types;
use zpr::vsapi_types::{HasFiveTuple, VsapiFiveTuple, vsapi_ip_number};
use zpr_utils::net_defs::IpAddress;

#[derive(Debug, Error)]
pub enum VisaTableError {
    #[error("Visa {0} Not Found")]
    NotFound(VisaId),
    #[error("Failed to parse visa field {0}")]
    ParseError(&'static str),
    #[error("Could not find destination {0}")]
    DestNotFound(IpAddress),
    #[error("Failed to insert visa into table")]
    InsertError,
    #[error("Visa {0} is forward-only and forwarding is off on this node")]
    ForwardingDisabled(VisaId),
    #[error("Visa {1} is not the newest visa superseding visa {0}")]
    NotSuccessor(VisaId, VisaId),
    #[error("Visa {0} has no stream bound from link {1} stream {2}")]
    NoSuchBinding(VisaId, LinkId, StreamId),
    #[error("Visa {0} has expired")]
    Expired(VisaId),
}

/// A granted visa as this Zode holds it.
///
/// **Visas are immutable** (core tenet, ZODE_LINKS.md): once inserted, a
/// visa is never changed. Every field is private and set once in
/// [Visa::new], and nothing hands out `&mut Visa`: the visa table keeps its
/// visas in a private map and gives out only shared references. State that
/// belongs to a stream binding lives beside the visa, in
/// [VisaTable]'s binding table.
#[derive(Clone, Debug)]
pub struct Visa {
    /// The visa exactly as the visa service granted it.
    visa: vsapi_types::Visa,
    /// The flow the visa admits, from its dock PEP. `None` for a
    /// forward-only visa, which has no dock PEP: it only carries an
    /// already-bound stream from one node link to the next, so it must
    /// never match a new flow (zl-zipline#219).
    ftuple: Option<VsapiFiveTuple>,
    /// The forwarding PEP's next hop, or UNSPECIFIED if the visa has none.
    next_hop: IpAddress,
}

/// One stream bound over this Zode under a visa (F3, zl-zipline#251).
///
/// `ingress` is the link the requestor bound over and the stream ID this
/// Zode gave it, which is also the key of the PFT entry on that link.
/// `egress` is the next hop's link and the stream ID the next hop gave this
/// Zode, which is where that PFT entry forwards to. Recording both sides
/// lets the loss of either link find, and revoke, every visa bound over it.
#[derive(Clone, PartialEq, Eq)]
pub struct StreamBinding {
    pub ingress: ForwardingEntry,
    pub egress: ForwardingEntry,
}

impl StreamBinding {
    /// Whether the stream enters or leaves this Zode over `link_id`.
    pub fn runs_over(&self, link_id: LinkId) -> bool {
        self.ingress.0 == link_id || self.egress.0 == link_id
    }
}

impl std::fmt::Debug for StreamBinding {
    /// `link:stream -> link:stream`, ingress first.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{} -> {}:{}",
            self.ingress.0, self.ingress.1, self.egress.0, self.egress.1
        )
    }
}

/// Struct for the visa timeout queue
pub struct VisaTimeout {
    pub id: VisaId,
    pub expiration: DateTime<Utc>,
}

// Visas should sort with soonest expiration first
impl Ord for VisaTimeout {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .expiration
            .cmp(&self.expiration)
            .then_with(|| other.id.cmp(&self.id))
    }
}

impl PartialOrd for VisaTimeout {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for VisaTimeout {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && self.expiration == other.expiration
    }
}

impl Eq for VisaTimeout {}

impl Visa {
    /// Wrap a visa from the visa service, checking that its shape matches
    /// its type. The visa service is a trust boundary, so a malformed visa
    /// is an error, never a panic:
    ///
    /// - a full visa must have a dock PEP; its forwarding PEP is optional
    ///   (an ingress node has one, an egress node does not);
    /// - a forward-only visa must have no dock PEP, and a forwarding PEP
    ///   with a specified next hop.
    pub fn new(visa: vsapi_types::Visa) -> Result<Self, VisaTableError> {
        let ftuple = match visa.visa_type {
            vsapi_types::VisaType::Full => {
                let Some(dock_pep) = visa.dock_pep.as_ref() else {
                    return Err(VisaTableError::ParseError("dock_pep"));
                };
                Some(dock_pep.get_five_tuple())
            }
            vsapi_types::VisaType::ForwardOnly => {
                if visa.dock_pep.is_some() {
                    return Err(VisaTableError::ParseError("dock_pep"));
                }
                match visa.fwd_pep.as_ref() {
                    Some(fwd_pep) if !fwd_pep.next_hop.is_unspecified() => None,
                    _ => return Err(VisaTableError::ParseError("fwd_pep")),
                }
            }
        };
        let next_hop = visa
            .fwd_pep
            .as_ref()
            .map(|p| p.next_hop.into())
            .unwrap_or_default();
        Ok(Self {
            visa,
            ftuple,
            next_hop,
        })
    }

    /// The visa exactly as the visa service granted it.
    pub fn visa(&self) -> &vsapi_types::Visa {
        &self.visa
    }

    /// Whether this visa's lifetime has run out at `now`, by this Zode's
    /// clock: from its expiry instant on, as on the fast path
    /// ([crate::forwarding_tables::PftPep::target]).
    pub fn has_expired_at(&self, now: SystemTime) -> bool {
        self.visa.expires <= now
    }

    // Return true if the visa matches the given traffic description (given in the
    // form of a FiveTuple).
    //
    // Visa may have wildcards.  Eg, a visa with zero for a source port will match
    // any traffic five_tuple source port value.
    //
    // A forward-only visa matches no traffic.
    pub fn match_traffic(&self, five_tuple: &FiveTuple) -> bool {
        self.get_tc().is_some_and(|tc| tc.classify_5t(five_tuple))
    }

    /// The traffic classifier for the flow this visa admits, which an
    /// adapter needs to bind it, with the visa's role
    /// ([tc::Ip5TupleTc::is_request]). `None` for a forward-only visa: it has
    /// no flow, so it can only join two node links.
    pub fn get_tc(&self) -> Option<tc::Ip5TupleTc> {
        let is_request = self.visa.dock_pep.as_ref()?.is_request();
        self.ftuple
            .map(|ftuple| tc::Ip5TupleTc::new(ftuple.into(), is_request))
    }

    /// Whether this visa is only for replies, from a server to its client: a
    /// TCP or UDP visa that is not for requests. An ICMP visa has no role, so
    /// it is not a reply visa, and neither is a forward-only one, which has no
    /// flow.
    pub fn is_reply(&self) -> bool {
        self.visa.dock_pep.as_ref().is_some_and(|pep| {
            let has_role = matches!(
                pep.pep,
                vsapi_types::DockPepType::TCP(_) | vsapi_types::DockPepType::UDP(_)
            );
            has_role && !pep.is_request()
        })
    }

    /// The visa's previous hop: the ZPR address of the Zode the visa
    /// service put just before this one on the visa's path, or `None` for
    /// an ingress copy (or a path of fewer than two nodes). Read-only, like
    /// the rest of the visa: a visa is never edited once granted.
    ///
    /// A Zode binds the visa only for a `Stream ID Request` from this hop
    /// (gap 7, zl-zipline#253; see `mgmt::node::check_prev_hop`).
    pub fn prev_hop(&self) -> Option<IpAddr> {
        self.visa.prev_hop
    }

    /// Whether this visa carries one of the two VS-API flows of the node at
    /// `node_addr` ([vs_api_flow_keys]): its bootstrap and J5a visas.
    pub fn carries_vs_api(&self, node_addr: &IpAddr) -> bool {
        self.flow_key()
            .is_some_and(|key| vs_api_flow_keys(node_addr).contains(&key))
    }

    /// The visa's dock-PEP five-tuple and role as a key (J11). `None` for a
    /// forward-only visa, which has no flow.
    fn flow_key(&self) -> Option<FlowKey> {
        self.ftuple
            .as_ref()
            .map(|ftuple| FlowKey::new(ftuple, self.is_reply()))
    }

    /// Whether this visa and `other` carry the same A2A session keys (J11):
    /// a stream rebound from one onto the other keeps the keys its
    /// requestor and the far adapter got at bind time, so they must match.
    pub fn has_same_session_keys(&self, other: &Visa) -> bool {
        let keys = |visa: &Visa| {
            visa.visa
                .dock_pep
                .as_ref()
                .map(|pep| pep.session_key.clone())
        };
        keys(self) == keys(other)
    }

    /// Get the ingress A2A DH public key from the visa, if present.
    /// Keys are 32 bytes long, so we attempt to convert the key slice to a 32-byte array
    pub fn get_ingress_a2a_dh_pubkey(&self) -> Option<x25519_dalek::PublicKey> {
        let key = &self.visa.dock_pep.as_ref()?.session_key.ingress_key;
        <[u8; 32]>::try_from(key.as_slice())
            .ok()
            .map(x25519_dalek::PublicKey::from)
    }

    /// Get the egress A2A DH public key from the visa, if present
    /// Keys are 32 bytes long, so we attempt to convert the key slice to a 32-byte array
    pub fn get_egress_a2a_dh_pubkey(&self) -> Option<x25519_dalek::PublicKey> {
        let key = &self.visa.dock_pep.as_ref()?.session_key.egress_key;
        <[u8; 32]>::try_from(key.as_slice())
            .ok()
            .map(x25519_dalek::PublicKey::from)
    }
}

/// The visas this Zode holds, and the streams bound under them.
///
/// The binding table exists for the core tenet that **visas are
/// immutable** (ZODE_LINKS.md): what a bind records goes in `bindings`,
/// beside the visa, never in it. [VisaTable::bind] is the only writer that
/// adds a binding, and [VisaTable::revoke_no_rebuild] (behind revocation,
/// expiry and link loss) the only one that removes bindings, together with
/// their PFT entries. Both run under the one visa-table lock.
///
/// J11 (supersede and rebind, zl-zipline#252) adds one more writer under
/// that same lock: [VisaTable::commit_supersede] moves a binding from an
/// old visa ID to the visa that supersedes it, and swaps the target of its
/// ingress PFT entry. It replaces the visa by a new one; it never edits
/// either. Which visa the five-tuple lookup answers, and which visa is the
/// newest for its five-tuple, is likewise kept beside the visas, in
/// `current` and `newest`.
pub struct VisaTable {
    /// Granted visas by ID. Private, so no `&mut Visa` escapes.
    table: HashMap<VisaId, Visa>,
    /// Stream bindings by visa ID (F3, zl-zipline#251).
    bindings: HashMap<VisaId, Vec<StreamBinding>>,
    /// J11: for each dock-PEP five-tuple and role ([FlowKey]), as in the
    /// two maps below, the one visa the lookup answers for it: the newest, or an older one whose live streams have not all
    /// moved yet. It only ever moves to the newest visa, never back, and a
    /// removal never puts another visa here.
    current: HashMap<FlowKey, VisaId>,
    /// J11: for each dock-PEP five-tuple, the newest visa that arrived for
    /// it, while it is held. Every other held visa with that five-tuple is
    /// superseded: its live streams move onto this one
    /// ([VisaTable::commit_supersede]), and nothing ever moves onto it
    /// again. When the newest visa goes, the five-tuple has none until the
    /// next one arrives; an older visa never becomes the newest again.
    newest: HashMap<FlowKey, VisaId>,
    /// J11 (operator decision, 2026-11-13): for each dock-PEP five-tuple, how many held visas have
    /// it. A new visa can supersede a live stream only if another visa
    /// with its five-tuple is held, so an insert that finds no count here
    /// skips the scan of the bindings in O(1).
    held_per_flow: HashMap<FlowKey, usize>,
    pub timeout_queue: BinaryHeap<VisaTimeout>,
    /// The five-tuple lookup of the visas in `current` that are not reply
    /// visas: request visas, and ICMP visas, which have no role.
    request_lookup: FiveTupleLookupTable,
    /// The five-tuple lookup of the reply visas in `current`
    /// ([Visa::is_reply]). Apart from `request_lookup`, because a new flow
    /// takes a reply visa only if no request visa fits
    /// ([VisaTable::match_traffic]).
    reply_lookup: FiveTupleLookupTable,
    /// Tests only: how many times [VisaTable::superseded_bindings] scanned
    /// the bindings, so a test can tell an insert that skipped the scan.
    #[cfg(test)]
    binding_scans: std::sync::atomic::AtomicUsize,
}

/// A dock-PEP five-tuple and role as a map key (J11): two visas supersede one
/// another only if every field is identical. A wildcard port (0) is equal
/// only to another wildcard, and swapping source and destination gives a
/// different key, so the two directions of a flow never supersede each
/// other.
///
/// The visa's role is part of the key ([Visa::is_reply]): the adapters at
/// both ends learn a stream's role when it is bound, and a rebind does not
/// tell them a new one, so a stream never moves onto a visa of the other role.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    is_reply: bool,
    l3_type: L3Type,
    source_addr: IpAddr,
    dest_addr: IpAddr,
    l4_protocol: u8,
    source_port: u16,
    dest_port: u16,
}

impl FlowKey {
    /// The key of a visa for the five-tuple `ft` with the role `is_reply`.
    fn new(ft: &VsapiFiveTuple, is_reply: bool) -> Self {
        Self {
            is_reply,
            l3_type: ft.l3_type,
            source_addr: ft.source_addr,
            dest_addr: ft.dest_addr,
            l4_protocol: ft.l4_protocol,
            source_port: ft.source_port,
            dest_port: ft.dest_port,
        }
    }
}

impl VisaTable {
    /// An empty visa table. Every node starts with one (ZODE_LINKS.md J1):
    /// a joiner's VS-API visas come from its relay's hand-off, and the
    /// relay needs none, as it reaches the visa service over `lo`
    /// (zl-zipline#279).
    pub fn new() -> Self {
        Self {
            table: HashMap::new(),
            bindings: HashMap::new(),
            current: HashMap::new(),
            newest: HashMap::new(),
            held_per_flow: HashMap::new(),
            timeout_queue: BinaryHeap::new(),
            request_lookup: FiveTupleLookupTable::new(),
            reply_lookup: FiveTupleLookupTable::new(),
            #[cfg(test)]
            binding_scans: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// R16 (zl-zipline#252): this node is about to connect to the visa
    /// service as `reset`, declaring that it holds no state. Revoke every
    /// visa except those for its own VS-API flows ([vs_api_flow_keys]),
    /// which carry the reset itself: nothing the visa service granted it
    /// earlier may stay usable here once the service no longer counts it
    /// as installed. Returns the removed bindings; the caller handles them
    /// after it releases the visa-table lock (zipline#9).
    pub fn retain_vs_api_visas(
        &mut self,
        peer_table: &peer_table::PeerTable,
        node_addr: &IpAddr,
    ) -> Vec<StreamBinding> {
        let doomed: Vec<VisaId> = self
            .table
            .iter()
            .filter(|(_, visa)| !visa.carries_vs_api(node_addr))
            .map(|(id, _)| *id)
            .collect();
        let mut withdrawn = Vec::new();
        for visa_id in doomed {
            withdrawn.extend(
                self.revoke_no_rebuild(peer_table, visa_id)
                    .unwrap_or_default(),
            );
        }
        self.rebuild_lookup_table();
        withdrawn
    }

    /// Insert a visa from the visa service into the table.
    ///
    /// A visa ID always names the same visa (operator decision, 2026-11-13): if this
    /// Zode already holds `visa.issuer_id`, the incoming visa is dropped and
    /// the insert succeeds, idempotently. The two visas' contents are never
    /// compared. That check comes first, so a duplicate leaves no side
    /// effects: no parse, no lookup-table rewrite, no second timeout entry,
    /// and the held visa keeps its bindings (the tenet: visas are immutable).
    pub fn insert_visa(&mut self, visa: vsapi_types::Visa) -> Result<VisaId, VisaTableError> {
        self.insert(visa).map(|(visa_id, _)| visa_id)
    }

    /// Insert a visa from the visa service, as [VisaTable::insert_visa],
    /// and return with its ID the live streams of the visas it supersedes
    /// (J11, zl-zipline#252), as `(old visa, ingress entry)`: the streams
    /// to rebind onto it. A visa ID already held supersedes nothing:
    /// installing it again is a no-op, and must not start a second rebind.
    pub fn insert_superseding(
        &mut self,
        visa: vsapi_types::Visa,
    ) -> Result<(VisaId, Vec<(VisaId, ForwardingEntry)>), VisaTableError> {
        let (visa_id, may_supersede) = self.insert(visa)?;
        // Most inserts are for a five-tuple this Zode holds no other visa
        // for, and skip the scan of the bindings in O(1) (operator decision, 2026-11-13).
        // ponytail: when a supersede is possible, the scan is linear in the
        // bound visas. An index by five-tuple would not make a renewal
        // cheaper: the same renewal rebuilds the whole five-tuple lookup
        // (`rebuild_lookup_table`), linear in the current visas and far
        // dearer. If visa-table lock hold time ever matters, make the
        // lookup update incrementally first (zl-zipline#258).
        let superseded = if may_supersede {
            self.superseded_bindings(visa_id)
        } else {
            Vec::new()
        };
        Ok((visa_id, superseded))
    }

    /// The insert behind [VisaTable::insert_visa]. Returns the visa's ID,
    /// and whether it may supersede a live stream: true only for a fresh
    /// visa whose five-tuple another held visa has (see
    /// [VisaTable::supersede_on_insert]).
    fn insert(&mut self, visa: vsapi_types::Visa) -> Result<(VisaId, bool), VisaTableError> {
        let visa_id = visa.issuer_id;
        if self.table.contains_key(&visa_id) {
            debug!(target: VISA_MGMT, "visa {visa_id} is already held; dropping the duplicate");
            return Ok((visa_id, false));
        }

        // `DateTime::from` panics past chrono's range, so convert checked.
        // Refusing here covers every insert path at once.
        let expiration =
            expiry_as_utc(visa.expires).ok_or(VisaTableError::ParseError("expiration"))?;

        info!(target: VISA_MGMT,
            "Visa inserted into VisaTable ID: {visa_id}, Type: {:?}, Expiration: {}",
            visa.visa_type, expiration.format("%y-%m-%d %H:%M:%S"));

        let visa = Visa::new(visa)?;

        let timeout = VisaTimeout {
            id: visa_id,
            expiration: expiration,
        };
        // Only a visa with a five-tuple goes in the lookup table: a
        // forward-only visa must never match a new flow.
        let flow = visa.ftuple.zip(visa.flow_key());
        self.table.insert(visa_id, visa);
        self.timeout_queue.push(timeout);
        let may_supersede = match flow {
            Some((ftuple, key)) => self.supersede_on_insert(visa_id, ftuple, key),
            None => false,
        };

        Ok((visa_id, may_supersede))
    }

    /// J11 (zl-zipline#252): the newly inserted visa `new`, whose dock-PEP
    /// five-tuple is `ftuple` and whose key is `key`, is the newest for that
    /// five-tuple and role, and supersedes every other visa held for them.
    /// "Its five-tuple" below, and in the other J11 functions, always means
    /// the five-tuple and the role ([FlowKey]).
    ///
    /// - No visa answers the lookup for that five-tuple, or the one that
    ///   does has no live binding here: `new` takes over the lookup at once.
    ///   A superseded visa stays held, out of the lookup, until it expires
    ///   or is revoked.
    /// - The visa answering has a live binding: the lookup keeps answering
    ///   it, so packets never lose a binding. At this Zode's ingress the
    ///   caller now rebinds the superseded visas' streams onto `new`
    ///   ([VisaTable::superseded_bindings]). Elsewhere the old binding stays
    ///   until its visa goes.
    ///
    /// Returns whether `new` may supersede a live stream: whether another
    /// visa with its five-tuple is held. If none is, no scan of the
    /// bindings is needed.
    fn supersede_on_insert(&mut self, new: VisaId, ftuple: VsapiFiveTuple, key: FlowKey) -> bool {
        let held = self.held_per_flow.entry(key).or_insert(0);
        let others_held = *held > 0;
        *held += 1;
        if let Some(earlier) = self.newest.insert(key, new) {
            info!(target: VISA_MGMT, "visa {new} supersedes visa {earlier}");
        }
        match self.current.get(&key).copied() {
            None => {
                self.current.insert(key, new);
                self.lookup_for(key.is_reply).insert_visa(new, ftuple);
            }
            Some(current) if self.bindings(current).is_empty() => {
                self.current.insert(key, new);
                self.rebuild_lookup_table();
            }
            Some(current) => {
                info!(target: VISA_MGMT, "the lookup keeps visa {current} until its live streams move onto visa {new}");
            }
        }
        others_held
    }

    /// The key of the visa `visa_id` ([Visa::flow_key]), if it is held and
    /// has one.
    fn flow_key(&self, visa_id: VisaId) -> Option<FlowKey> {
        self.table.get(&visa_id)?.flow_key()
    }

    /// J11: the newest visa for the five-tuple of the visa `old`, if that
    /// is not `old` itself: the visa `old`'s live streams must move onto.
    pub fn successor_of(&self, old: VisaId) -> Option<VisaId> {
        let newest = *self.newest.get(&self.flow_key(old)?)?;
        (newest != old).then_some(newest)
    }

    /// J11: whether the five-tuple lookup holds the visa `visa_id` for its
    /// exact dock-PEP five-tuple. Where visas with wildcard ports overlap,
    /// several can be current, and the lookup picks one of them for traffic
    /// in the overlap. False for a visa that is not held, a forward-only
    /// visa (it has no flow), and a visa whose place another visa for its
    /// five-tuple holds. A superseded visa can still be current during a
    /// handover: at the ingress until the first rebind onto its successor
    /// commits, at other hops until it is removed.
    pub fn is_current(&self, visa_id: VisaId) -> bool {
        self.flow_key(visa_id)
            .is_some_and(|key| self.current.get(&key) == Some(&visa_id))
    }

    /// J11: if `new` is the newest visa for its five-tuple, every live
    /// stream of the visas it supersedes, as `(old visa, ingress entry)`:
    /// the streams to rebind onto `new`. A scan of every bound visa:
    /// [VisaTable::insert_superseding] calls it only when a supersede is
    /// possible.
    pub fn superseded_bindings(&self, new: VisaId) -> Vec<(VisaId, ForwardingEntry)> {
        let Some(key) = self.flow_key(new) else {
            return Vec::new();
        };
        if self.newest.get(&key) != Some(&new) {
            return Vec::new();
        }
        #[cfg(test)]
        self.binding_scans
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.bindings
            .iter()
            .filter(|(old, _)| **old != new && self.flow_key(**old) == Some(key))
            .flat_map(|(old, bindings)| {
                bindings
                    .iter()
                    .map(|binding| (*old, binding.ingress.clone()))
            })
            .collect()
    }

    /// J11: commit the rebind of one live stream from the visa `old` onto
    /// `new`, the newest visa for its five-tuple, once the next hop has granted the stream
    /// `new_egress` for `new`. In one step under the visa-table lock:
    ///
    /// - the PFT entry of the stream at `ingress` forwards to `new_egress`
    ///   under `new`, keeping its stream ID, so the requestor notices
    ///   nothing and its next packet takes the new path;
    /// - the binding moves from `old` to `new`, with its new egress;
    /// - the five-tuple lookup answers `new`. `old` stays held, out of the
    ///   lookup, until it expires or is revoked; with no binding left, its
    ///   removal touches nothing live.
    ///
    /// Neither visa is edited. Refused, with nothing changed, unless `new`
    /// is still the newest visa for `old`'s five-tuple (so a late commit
    /// never moves a stream or the lookup back onto a visa a newer one has
    /// superseded meanwhile; that newer visa's own rebind moves the stream)
    /// and `old` still has a stream bound from `ingress` with its PFT entry
    /// in place. The old binding then stays until the old visa goes.
    ///
    /// Refused as well if `new` has expired at `now` (zl-zipline#274): a
    /// stream is never moved onto a visa that no longer admits it. It then
    /// stops at the old visa's expiry. A commit moves the PFT entry onto
    /// `new`'s expiry with its target, so the stream lives as long as `new`.
    ///
    /// Returns the egress the commit replaced, for the caller to release
    /// once it has dropped the visa-table lock: if it is this Zode's own
    /// adapter, its DLT entry is unbound (zl-zipline#283).
    pub fn commit_supersede(
        &mut self,
        peer_table: &peer_table::PeerTable,
        old: VisaId,
        new: VisaId,
        ingress: ForwardingEntry,
        new_egress: ForwardingEntry,
        now: SystemTime,
    ) -> Result<ForwardingEntry, VisaTableError> {
        if self.successor_of(old) != Some(new) {
            return Err(VisaTableError::NotSuccessor(old, new));
        }
        let Some(new_visa) = self.table.get(&new) else {
            // `successor_of` only names held visas.
            return Err(VisaTableError::NotFound(new));
        };
        if new_visa.has_expired_at(now) {
            return Err(VisaTableError::Expired(new));
        }
        let new_expires = new_visa.visa.expires;
        let Some(position) = self
            .bindings(old)
            .iter()
            .position(|binding| binding.ingress == ingress)
        else {
            return Err(VisaTableError::NoSuchBinding(old, ingress.0, ingress.1));
        };
        let Some(key) = self.flow_key(new) else {
            // `newest` only names held visas with a five-tuple.
            return Err(VisaTableError::NotFound(new));
        };
        // A binding is only ever created together with its PFT entry, so
        // this is the last check; nothing has changed yet.
        let Some(peer) = peer_table.get(ingress.0) else {
            return Err(VisaTableError::NoSuchBinding(old, ingress.0, ingress.1));
        };
        let Some(pep) = peer.pft.get(ingress.1) else {
            return Err(VisaTableError::NoSuchBinding(old, ingress.0, ingress.1));
        };

        // Swap the stream's target: from the next packet on, it takes the
        // new path. Until this store it took the old one, so it never
        // lacks a binding.
        pep.rebind(new_egress.clone(), new, new_expires);
        drop(pep);
        drop(peer);

        // Move the binding.
        let old_bindings = self
            .bindings
            .get_mut(&old)
            .expect("the binding was found above");
        let replaced = old_bindings.remove(position).egress;
        if old_bindings.is_empty() {
            self.bindings.remove(&old);
        }
        self.bindings.entry(new).or_default().push(StreamBinding {
            ingress,
            egress: new_egress,
        });

        // The first commit moves the lookup onto the newest visa.
        if self.current.get(&key) != Some(&new) {
            self.current.insert(key, new);
            self.rebuild_lookup_table();
        }
        info!(target: VISA_MGMT, "rebound a stream from visa {old} onto visa {new}");
        Ok(replaced)
    }

    /// The visa with ID `visa_id`, if this Zode holds it. Read-only: a
    /// granted visa is never changed.
    pub fn get(&self, visa_id: VisaId) -> Option<&Visa> {
        self.table.get(&visa_id)
    }

    /// Every held visa with its ID, in no particular order. Read-only, like
    /// [VisaTable::get].
    pub fn iter(&self) -> impl Iterator<Item = (VisaId, &Visa)> {
        self.table.iter().map(|(visa_id, visa)| (*visa_id, visa))
    }

    /// Whether this Zode holds the visa `visa_id`.
    pub fn contains(&self, visa_id: VisaId) -> bool {
        self.table.contains_key(&visa_id)
    }

    /// How many visas this Zode holds.
    pub fn len(&self) -> usize {
        self.table.len()
    }

    /// Whether this Zode holds no visa.
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }

    /// Record a stream bound under the visa `visa_id` (F3, zl-zipline#251).
    /// The only writer that adds a binding; the visa itself is untouched.
    /// Fails with [VisaTableError::NotFound] if the visa is not held, and
    /// with [VisaTableError::Expired] if it has expired at `now`
    /// (zl-zipline#274): a visa admits a stream only for its lifetime, so
    /// one that expired while its bind was on its way, or that was fetched
    /// by ID for it, binds nothing.
    ///
    /// Returns the visa that supersedes `visa_id`, if one already does
    /// (J11): the stream must be rebound onto it, at its ingress.
    pub fn bind(
        &mut self,
        visa_id: VisaId,
        binding: StreamBinding,
        now: SystemTime,
    ) -> Result<Option<VisaId>, VisaTableError> {
        let Some(visa) = self.table.get(&visa_id) else {
            error!(target: VISA_MGMT, "cannot bind a stream to visa {visa_id}, which is not held");
            return Err(VisaTableError::NotFound(visa_id));
        };
        if visa.has_expired_at(now) {
            info!(target: VISA_MGMT, "cannot bind a stream to visa {visa_id}, which has expired");
            return Err(VisaTableError::Expired(visa_id));
        }
        self.bindings.entry(visa_id).or_default().push(binding);
        // Its bind may have been on its way when a newer visa arrived, so
        // the rebinds started then did not include it.
        let successor = self.successor_of(visa_id);
        if successor.is_none() {
            self.fill_empty_lookup_place(visa_id);
        }
        Ok(successor)
    }

    /// J11 (core#112 review): `visa_id`, the newest visa for its
    /// five-tuple, just had a stream bound, which proves its route. If the
    /// lookup has no visa for that five-tuple (its last one was removed,
    /// and removal never promotes), `visa_id` takes the place, so new flows
    /// stop asking the visa service for a visa this Zode already uses.
    fn fill_empty_lookup_place(&mut self, visa_id: VisaId) {
        let Some(key) = self.flow_key(visa_id) else {
            return;
        };
        // Having no successor is not enough: a superseded visa whose newer
        // visa is gone has none either, and must never come back.
        if self.newest.get(&key) != Some(&visa_id) || self.current.contains_key(&key) {
            return;
        }
        self.current.insert(key, visa_id);
        self.rebuild_lookup_table();
    }

    /// The streams bound under the visa `visa_id`, if any.
    pub fn bindings(&self, visa_id: VisaId) -> &[StreamBinding] {
        self.bindings.get(&visa_id).map_or(&[], Vec::as_slice)
    }

    /// The visas with a stream bound over `link_id`, on either side.
    ///
    /// ponytail: a scan of every binding; a by-link index if link loss
    /// with very many bindings shows up in profiles.
    pub fn visas_bound_over(&self, link_id: LinkId) -> Vec<VisaId> {
        self.bindings
            .iter()
            .filter(|(_, bindings)| bindings.iter().any(|b| b.runs_over(link_id)))
            .map(|(visa_id, _)| *visa_id)
            .collect()
    }

    /// How many streams are bound over each link, on either side, in one
    /// pass over every binding. A stream that enters and leaves over the
    /// same link counts once for it.
    pub fn streams_by_link(&self) -> HashMap<LinkId, usize> {
        let mut counts = HashMap::new();
        for binding in self.bindings.values().flatten() {
            *counts.entry(binding.ingress.0).or_insert(0) += 1;
            if binding.egress.0 != binding.ingress.0 {
                *counts.entry(binding.egress.0).or_insert(0) += 1;
            }
        }
        counts
    }

    /// The visa a new flow, whose first packet has `five_tuple`, may be
    /// bound under, if this Zode holds one. `opening` says whether that
    /// packet opens a TCP connection
    /// ([crate::classifier::ClassifierResult::is_opening]).
    ///
    /// A request visa (or an ICMP visa) comes first, and a reply visa only if
    /// none matches. An opening packet never gets a reply visa: the receiving
    /// Zode would drop it. A reply visa for a UDP packet needs one more check,
    /// which is the caller's: see `held_visa_for` in [crate::mgmt::node].
    /// Among visas of one role that match, the lookup answers the one with
    /// the highest ID.
    ///
    /// Expiry is enforced here, when a flow is matched (zl-zipline#271).
    /// An expired visa the lookup answers is ejected
    /// ([VisaTable::eject_if_expired]) and the lookup is asked again, so the
    /// flow is handled exactly as if that visa had never been held: with
    /// no live match, the caller asks the visa service for a new visa.
    ///
    /// Returns the match, and the bindings of the visas it ejected: the
    /// caller withdraws their streams from this Zode's own actor and unbinds
    /// their DLT entries ([crate::assembly::Assembly::withdraw_streams])
    /// once it has released the visa-table lock.
    ///
    /// `now` is the visa service's clock as this Zode estimates it
    /// (`Assembly::vs_clock`, zl-zipline#281): a visa's expiry is on it.
    ///
    /// Security: a visa is the visa service's permission for a flow, and
    /// only for its lifetime. Matching an expired one would admit a new
    /// flow the policy may no longer allow. It also breaks the flow: the
    /// visa service forgets a visa when it expires, so no revocation ever
    /// reaches it, and a next hop that has lost its copy refuses the bind
    /// for good ("visa N not found").
    pub fn match_traffic(
        &mut self,
        peer_table: &peer_table::PeerTable,
        five_tuple: &FiveTuple,
        opening: bool,
        now: SystemTime,
    ) -> (Option<VisaId>, Vec<StreamBinding>) {
        let five_tuple = VsapiFiveTuple::from(*five_tuple);
        let mut withdrawn = Vec::new();
        // Each pass either returns or ejects one visa, so this ends.
        loop {
            let mut found = self.request_lookup.find_match(five_tuple);
            if found.is_none() && !opening {
                found = self.reply_lookup.find_match(five_tuple);
            }
            let Some(visa_id) = found else {
                return (None, withdrawn);
            };
            match self.eject_if_expired(peer_table, visa_id, now) {
                Some(bindings) => withdrawn.extend(bindings),
                None => return (Some(visa_id), withdrawn),
            }
        }
    }

    /// If this Zode holds the visa `visa_id` and it has expired at `now`,
    /// the visa service's clock as this Zode estimates it, eject it,
    /// with its bindings and their PFT entries, through the one removal
    /// path ([VisaTable::revoke]). Returns its bindings if it did, for the
    /// caller to tear down at this Zode's own actor and adapter: on expiry
    /// a node tears down the tethers to its adapters, so their next packet
    /// binds afresh (VISA_SERVICE.md). Zode links get nothing (F5): every
    /// Zode on the path stops the stream at the same expiry, on its own
    /// estimate of the visa service's clock (zl-zipline#281).
    ///
    /// A match ejects at once, so a new flow never waits for the expiry
    /// sweep ([VisaTable::handle_expirations], zl-zipline#274), which frees
    /// every other expired visa.
    fn eject_if_expired(
        &mut self,
        peer_table: &peer_table::PeerTable,
        visa_id: VisaId,
        now: SystemTime,
    ) -> Option<Vec<StreamBinding>> {
        let expired = self
            .table
            .get(&visa_id)
            .is_some_and(|visa| visa.has_expired_at(now));
        if !expired {
            return None;
        }
        info!(target: VISA_MGMT, "visa {visa_id} has expired: ejecting it");
        // `revoke` never fails: a visa already gone withdraws nothing.
        self.revoke(peer_table, visa_id).ok()
    }

    /// Revoke (or otherwise remove) a visa.
    ///
    /// Returns the removed bindings (empty if the visa was already gone) so
    /// callers may tear their streams down at this Zode's own actor and
    /// adapter ([crate::assembly::Assembly::withdraw_streams]).
    pub fn revoke(
        &mut self,
        peer_table: &peer_table::PeerTable,
        visa_id: VisaId,
    ) -> Result<Vec<StreamBinding>, VisaTableError> {
        // The only error from `revoke_no_rebuild` is a HashMap::remove miss. If the visa
        // is gone we consider it "revoked".
        let withdrawn = self
            .revoke_no_rebuild(peer_table, visa_id)
            .unwrap_or_default();
        self.rebuild_lookup_table();

        Ok(withdrawn)
    }

    /// The expiry sweep (zl-zipline#274): free the visas that have expired
    /// at `now`, with their bindings and PFT entries, and drain their
    /// entries from `timeout_queue`.
    ///
    /// The sweep enforces nothing: from its expiry on the fast path drops
    /// every packet of a visa's streams. It reclaims, and when to free a
    /// visa depends on where its streams enter this Zode (D3, D4):
    ///
    /// - No stream enters over a Zode link (this Zode is the ingress, from
    ///   its own actor, or the visa has no stream left, such as a visa a
    ///   J11 commit moved its streams off): freed at its expiry. The
    ///   returned bindings' streams are withdrawn from the actor, so its
    ///   next packet binds afresh, under a new visa or not at all.
    /// - A stream enters over a Zode link (transit, or egress from an
    ///   upstream Zode): freed only [config::STREAM_ID_REUSE_GRACE] after
    ///   its expiry. Until then its PFT slot stays occupied, so its stream
    ///   ID is not handed to a new stream while the upstream may still send
    ///   on it.
    ///
    /// Either way, a freed visa's PFT slots then go into quarantine for
    /// [config::STREAM_ID_REUSE_GRACE] (zl-zipline#282), like those of
    /// every other removal ([peer_table::PeerTable::remove_route]).
    ///
    /// Returns the removed bindings. Expiry notifies no peer over a Zode
    /// link: every Zode on the path holds the same expiry and stops on its
    /// own estimate of the visa service's clock, `now` (zl-zipline#281)
    /// ([crate::assembly::Assembly::withdraw_streams] sends only
    /// to this Zode's own actor and adapter). At a destination Zode the
    /// stream enters over a Zode link, so its DLT entry is unbound when the
    /// grace ends and the visa is freed (zl-zipline#283).
    ///
    /// The lookup table is rebuilt only if a visa was freed: this runs
    /// every [config::VISA_EXPIRY_SWEEP_INTERVAL].
    pub fn handle_expirations(
        &mut self,
        peer_table: &peer_table::PeerTable,
        now: SystemTime,
    ) -> Vec<StreamBinding> {
        let now_utc = DateTime::<Utc>::from(now);
        let mut withdrawn = Vec::new();
        let mut in_grace = Vec::new();
        let mut freed_any = false;
        while self
            .timeout_queue
            .peek()
            .is_some_and(|entry| entry.expiration <= now_utc)
        {
            let timeout_entry = self.timeout_queue.pop().unwrap();
            // An entry is stale if its visa was revoked, or revoked and
            // installed again with an entry of its own: only the held
            // visa's own expiry removes it.
            let held_expiry = self
                .table
                .get(&timeout_entry.id)
                .and_then(|visa| expiry_as_utc(visa.visa().expires));
            if held_expiry != Some(timeout_entry.expiration) {
                continue;
            }
            let grace_ends = timeout_entry.expiration + config::STREAM_ID_REUSE_GRACE;
            if now_utc < grace_ends
                && self.has_stream_from_a_zode_link(peer_table, timeout_entry.id)
            {
                in_grace.push(timeout_entry);
                continue;
            }
            info!(target: VISA_MGMT, "visa {} has expired: ejecting it", timeout_entry.id);
            if let Ok(bindings) = self.revoke_no_rebuild(peer_table, timeout_entry.id) {
                withdrawn.extend(bindings);
                freed_any = true;
            }
        }
        // ponytail: a visa in its grace is looked at again by every sweep
        // until the grace ends, O(visas in their grace) per sweep; requeue
        // it at the grace's end if that ever shows up in profiles.
        self.timeout_queue.extend(in_grace);
        if freed_any {
            self.rebuild_lookup_table();
        }
        withdrawn
    }

    /// Whether a stream bound under the visa `visa_id` enters this Zode
    /// over a Zode link (D4): its ingress is an upstream Zode, which may
    /// still send on the stream's ID.
    fn has_stream_from_a_zode_link(
        &self,
        peer_table: &peer_table::PeerTable,
        visa_id: VisaId,
    ) -> bool {
        self.bindings(visa_id).iter().any(|binding| {
            peer_table
                .get(binding.ingress.0)
                .is_some_and(|peer| peer.is_zode_link())
        })
    }

    /// Revoke every visa with a stream bound over `link_id`, on the ingress
    /// **or** the egress side (F3, zl-zipline#251): losing either side of
    /// a binding revokes the visa locally, so no PFT entry is left pointing
    /// at the dead link ID, which the slab may hand out again. At the Zode
    /// where a flow starts, the next packet then finds no visa and asks for
    /// one (F6).
    ///
    /// Returns every revoked binding (on surviving links too) so the caller
    /// can withdraw those streams from this Zode's own actor and unbind
    /// their DLT entries (`Assembly::withdraw_streams`, which skips the
    /// lost link and Zode links, F5). The caller sends OUTSIDE the
    /// visa-table lock: this runs
    /// under the table's write lock, and the send path takes the peer's
    /// `zdpr_send` mutex, which must never nest under it (zipline#9).
    ///
    /// The whole visa is revoked even if it has bindings on other links: a
    /// partly cleaned visa could forward traffic over a stale route.
    pub fn revoke_for_link(
        &mut self,
        link_id: LinkId,
        peer_table: &peer_table::PeerTable,
    ) -> Vec<StreamBinding> {
        let to_revoke = self.visas_bound_over(link_id);
        let mut withdrawn = Vec::new();
        if !to_revoke.is_empty() {
            info!(target: VISA_MGMT, "ejecting {} visa(s) for removed link {link_id}", to_revoke.len());
            for visa_id in to_revoke {
                if let Ok(bindings) = self.revoke_no_rebuild(peer_table, visa_id) {
                    withdrawn.extend(bindings);
                }
            }
            self.rebuild_lookup_table();
        }
        withdrawn
    }

    /// The five-tuple lookup that holds the visas of the role `is_reply`.
    fn lookup_for(&self, is_reply: bool) -> &FiveTupleLookupTable {
        if is_reply {
            &self.reply_lookup
        } else {
            &self.request_lookup
        }
    }

    /// Rebuild both five-tuple lookup tables from the visas in `current`, the
    /// one visa per five-tuple and role that is not superseded (J11).
    ///
    /// Only visas with a five-tuple are ever there: a forward-only visa has
    /// none and must never match a new flow (zl-zipline#219).
    fn rebuild_lookup_table(&mut self) {
        self.request_lookup = self.build_lookup(false);
        self.reply_lookup = self.build_lookup(true);
    }

    /// A five-tuple lookup table of the visas in `current` with the role
    /// `is_reply`.
    fn build_lookup(&self, is_reply: bool) -> FiveTupleLookupTable {
        let five_tuples: HashMap<VisaId, VsapiFiveTuple> = self
            .current
            .iter()
            .filter(|(key, _)| key.is_reply == is_reply)
            .filter_map(|(_, visa_id)| {
                let ftuple = self.table.get(visa_id)?.ftuple?;
                Some((*visa_id, ftuple))
            })
            .collect();
        let lookup = FiveTupleLookupTable::new();
        lookup.add_hash_to_table(&five_tuples);
        lookup
    }

    /// Remove the visa `visa_id` and its bindings, and the PFT entry of each
    /// binding, whose stream ID goes into quarantine (zl-zipline#282). The
    /// only path that removes bindings: revocation, expiry and link loss
    /// all come here.
    ///
    /// Returns the removed bindings, both sides of each: the ingress is
    /// the link the requestor bound over and the stream ID it sends with,
    /// which a withdrawal to that requestor needs; the egress, at a
    /// destination Zode, is the DLT entry this Zode's own adapter granted,
    /// which an unbind needs (zl-zipline#283).
    fn revoke_no_rebuild(
        &mut self,
        peer_table: &peer_table::PeerTable,
        visa_id: VisaId,
    ) -> Result<Vec<StreamBinding>, VisaTableError> {
        let Some(visa) = self.table.remove(&visa_id) else {
            return Err(VisaTableError::NotFound(visa_id));
        };
        self.forget_supersede_state(visa_id, &visa);
        let withdrawn = self.bindings.remove(&visa_id).unwrap_or_default();
        for binding in &withdrawn {
            peer_table.remove_route(binding.ingress.clone());
        }
        info!(target: VISA_MGMT, "Revoked visa {visa_id}");
        Ok(withdrawn)
    }

    /// J11: drop the supersede state of the visa `visa_id`, which is being
    /// removed. If it was the newest for its five-tuple, the five-tuple has
    /// no newest visa until another arrives, so a rebind onto it in flight
    /// cannot commit. If it answered the lookup, the five-tuple has no visa
    /// there: nothing is promoted, because the other visas' routes may be
    /// dead too, and a stale visa would refuse the next bind instead of
    /// letting it ask for a new visa (F6). It no longer counts as held for
    /// its five-tuple. The caller rebuilds the lookup table.
    fn forget_supersede_state(&mut self, visa_id: VisaId, visa: &Visa) {
        let Some(key) = visa.flow_key() else {
            return;
        };
        if self.newest.get(&key) == Some(&visa_id) {
            self.newest.remove(&key);
        }
        if self.current.get(&key) == Some(&visa_id) {
            self.current.remove(&key);
        }
        if let Some(held) = self.held_per_flow.get_mut(&key) {
            *held -= 1;
            if *held == 0 {
                self.held_per_flow.remove(&key);
            }
        }
    }

    /// Given a visa ID, look up the visa and return the next hop address.
    /// If visa is not found or does not have a next hop address, return an error.
    pub fn get_visa_next_hop_addr(&self, visa_id: VisaId) -> Result<IpAddress, VisaTableError> {
        let visa = self
            .table
            .get(&visa_id)
            .ok_or(VisaTableError::NotFound(visa_id))?;

        if visa.next_hop != IpAddress::UNSPECIFIED {
            return Ok(visa.next_hop);
        }
        // No forwarding PEP: the flow ends at its destination. `Visa::new`
        // guarantees a forward-only visa has a next hop, so only a full
        // visa (which always has a five-tuple) gets here.
        visa.ftuple
            .map(|ftuple| IpAddress::from(ftuple.dest_addr))
            .ok_or(VisaTableError::ParseError("fwd_pep"))
    }
}

/// The two VS-API flows of the node at `node_addr`, as the dock-PEP
/// five-tuples of the visas that carry them (its bootstrap and J5a visas):
/// its requests `node:any -> vs:VSAPI`, then the visa service's replies
/// `vs:VSAPI -> node:any`. The node's port is the wildcard: it is the
/// client, so the first visa is a request visa and the second a reply visa.
fn vs_api_flow_keys(node_addr: &IpAddr) -> [FlowKey; 2] {
    let flow = |is_reply, source_addr, source_port, dest_addr, dest_port| FlowKey {
        is_reply,
        l3_type: L3Type::new_from_addr(&source_addr),
        source_addr,
        dest_addr,
        l4_protocol: vsapi_ip_number::TCP,
        source_port,
        dest_port,
    };
    [
        flow(false, *node_addr, 0, VISA_SERVICE_ADDR, VISA_SERVICE_PORT),
        flow(true, VISA_SERVICE_ADDR, VISA_SERVICE_PORT, *node_addr, 0),
    ]
}

/// `expires` as a chrono timestamp, or `None` if chrono cannot represent it
/// or it lies before the Unix epoch (no visa service issues either).
pub(crate) fn expiry_as_utc(expires: SystemTime) -> Option<DateTime<Utc>> {
    let since_epoch = expires.duration_since(UNIX_EPOCH).ok()?;
    let secs = i64::try_from(since_epoch.as_secs()).ok()?;
    DateTime::from_timestamp(secs, since_epoch.subsec_nanos())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    use crate::assembly::test::{TestAssemblyBuilder, create_assembly};
    use crate::forwarding_tables::{PftPep, unix_ms};
    use crate::link_state::LinkType;
    use crate::peer_table::test::insert_dummy_peer;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::time::Duration;
    use zpr::packet_info::{L3Type, SubstrateAddr};
    use zpr_utils::net_defs;
    use zpr_utils::net_defs::ip_number;

    /// A full TCP request visa `visa_id` for
    /// `source:source_port -> dest:dest_port` (0 is the wildcard port; see
    /// [with_role] for a reply visa), with no forwarding PEP and no previous hop,
    /// expiring at `expiration_ms` after the Unix epoch.
    pub(crate) fn make_tcp_visa(
        visa_id: u64,
        source: &Ipv6Addr,
        source_port: u16,
        dest: &Ipv6Addr,
        dest_port: u16,
        configuration: i64,
        expiration_ms: i64,
    ) -> vsapi_types::Visa {
        let tcp_pepargs = vsapi_types::TcpUdpPep {
            source_port,
            dest_port,
            endpoint: vsapi_types::EndpointT::Client,
        };
        let dur = Duration::from_millis(expiration_ms as u64);

        let dock_pep = vsapi_types::DockPep {
            source_addr: (*source).into(),
            dest_addr: (*dest).into(),
            session_key: vsapi_types::KeySet::default(),
            pep: vsapi_types::DockPepType::TCP(tcp_pepargs),
        };

        vsapi_types::Visa {
            issuer_id: visa_id,
            config: configuration,
            expires: UNIX_EPOCH + dur,
            visa_type: vsapi_types::VisaType::Full,
            dock_pep: Some(dock_pep),
            fwd_pep: None,
            cons: None,
            prev_hop: None,
        }
    }

    /// The TCP or UDP visa `visa` with its role changed to `endpoint`: the
    /// client's for a request visa, the server's for a reply visa.
    pub fn with_role(
        mut visa: vsapi_types::Visa,
        endpoint: vsapi_types::EndpointT,
    ) -> vsapi_types::Visa {
        match &mut visa.dock_pep.as_mut().unwrap().pep {
            vsapi_types::DockPepType::TCP(pep) | vsapi_types::DockPepType::UDP(pep) => {
                pep.endpoint = endpoint;
            }
            vsapi_types::DockPepType::ICMP(_) => panic!("an ICMP visa has no role"),
        }
        visa
    }

    /// A visa expiry that will not arrive during a test run.  Deliberately
    /// not `DateTime::<Utc>::MAX_UTC`: Windows `SystemTime` (a FILETIME) cannot
    /// represent that, and the conversion panics.
    pub fn never_expires() -> SystemTime {
        SystemTime::now() + Duration::from_secs(100 * 365 * 24 * 60 * 60)
    }

    /// A visa expiry already in the past.  `UNIX_EPOCH` rather than
    /// `DateTime::<Utc>::MIN_UTC`, for the same Windows reason as `never_expires`.
    pub const ALREADY_EXPIRED: SystemTime = UNIX_EPOCH;

    /// A moment before [ALREADY_EXPIRED], and so before every visa expiry
    /// in the tests: when a test binds a stream under a visa that has
    /// expired since. A bind at or after the expiry is refused
    /// (zl-zipline#274).
    pub fn before_the_expiry() -> SystemTime {
        ALREADY_EXPIRED - Duration::from_secs(60)
    }

    /// Create a new vsapi_types::Visa, only having to specify the id and the expiration
    pub fn new_vsapi_visa_tcp_default(issuer_id: u64, expires: SystemTime) -> vsapi_types::Visa {
        vsapi_types::Visa::new(
            issuer_id,
            1,
            expires,
            [0; 4].into(),
            [0; 4].into(),
            vsapi_types::DockPepType::TCP(vsapi_types::TcpUdpPep {
                source_port: 0,
                dest_port: 0,
                endpoint: vsapi_types::EndpointT::Any,
            }),
            vsapi_types::KeySet::default(),
            None,
        )
    }

    /// Create a forward-only vsapi_types::Visa, as the visa service issues to
    /// an intermediary node on a path: no dock PEP, and a forwarding PEP
    /// naming the next node (zl-zipline#219).
    pub fn new_vsapi_visa_forward_only(
        issuer_id: u64,
        expires: SystemTime,
        next_hop: IpAddr,
    ) -> vsapi_types::Visa {
        new_vsapi_visa_forward_only_from(issuer_id, expires, None, next_hop)
    }

    /// [new_vsapi_visa_forward_only], with `prev_hop` as its previous hop,
    /// as the visa service fills it for every copy but the ingress copy
    /// (gap 7, zl-zipline#253). The previous hop is set here, at creation:
    /// a test never edits a visa after it is installed.
    pub fn new_vsapi_visa_forward_only_from(
        issuer_id: u64,
        expires: SystemTime,
        prev_hop: Option<IpAddr>,
        next_hop: IpAddr,
    ) -> vsapi_types::Visa {
        vsapi_types::Visa {
            issuer_id,
            config: 1,
            expires,
            visa_type: vsapi_types::VisaType::ForwardOnly,
            dock_pep: None,
            fwd_pep: Some(vsapi_types::FwdPep {
                next_hop,
                style: vsapi_types::FwdPepStyle::OneWay,
            }),
            cons: None,
            prev_hop,
        }
    }

    /// A binding whose ingress is stream `tether` on `link`, forwarding to
    /// stream 1 on the same link: the tests that use it care about one
    /// link only.
    pub fn binding_on(link: LinkId, tether: StreamId) -> StreamBinding {
        StreamBinding {
            ingress: ForwardingEntry(link, tether),
            egress: ForwardingEntry(link, 1),
        }
    }

    /// zl-zipline#321: streams are counted per link in one pass, on either
    /// side, and a stream in and out over the same link counts once.
    #[test]
    fn test_streams_by_link() {
        let mut table = VisaTable::new();
        for (visa_id, bindings) in [
            (7000, vec![binding_on(5, 17), binding_on(5, 18)]),
            (
                7001,
                vec![StreamBinding {
                    ingress: ForwardingEntry(5, 19),
                    egress: ForwardingEntry(6, 2),
                }],
            ),
        ] {
            table.bindings.insert(visa_id, bindings);
        }
        let counts = table.streams_by_link();
        assert_eq!(counts.get(&5), Some(&3));
        assert_eq!(counts.get(&6), Some(&1));
        assert_eq!(counts.len(), 2);
    }

    /// The ingress entries of the removed `bindings`: the streams a
    /// withdrawal names.
    fn ingresses(bindings: Vec<StreamBinding>) -> Vec<ForwardingEntry> {
        bindings
            .into_iter()
            .map(|binding| binding.ingress)
            .collect()
    }

    /// A ZPR address used as the next hop of forward-only visas in tests.
    fn next_hop_addr() -> IpAddr {
        "fd5a:5052:8::99".parse().unwrap()
    }

    /// A five-tuple for a TCP flow, used to probe the lookup table.
    fn tcp_tuple(src: &str, dst: &str, dst_port: u16) -> FiveTuple {
        FiveTuple {
            src_address: IpAddress::new_from_std_v6(&src.parse().unwrap()),
            dst_address: IpAddress::new_from_std_v6(&dst.parse().unwrap()),
            l3_type: L3Type::Ipv6,
            l4_protocol: ip_number::TCP,
            src_port: 20345,
            dst_port,
        }
    }

    /// Add a dummy peer to the assembly's peer table and return its link ID.
    fn add_dummy_peer(asm: &Assembly, last_octet: u8) -> LinkId {
        add_dummy_peer_of_type(asm, LinkType::Internal, last_octet)
    }

    /// [add_dummy_peer], with a link of type `link_type`.
    fn add_dummy_peer_of_type(asm: &Assembly, link_type: LinkType, last_octet: u8) -> LinkId {
        insert_dummy_peer(
            &asm.peer_table,
            link_type,
            SubstrateAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, last_octet)), 443),
            net_defs::ScopedIpAddr::V4(Ipv4Addr::new(1, 2, 4, last_octet)),
        )
    }

    /// Insert a full TCP visa client -> service:80 that the lookup table
    /// must keep matching while forward-only visas come and go.
    fn insert_full_visa(visa_table: &mut VisaTable, visa_id: u64) -> FiveTuple {
        let client: Ipv6Addr = "fd5a:5052:8::1".parse().unwrap();
        let service: Ipv6Addr = "fd5a:5052:8::10".parse().unwrap();
        let expires_ms = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
            + Duration::from_secs(3600))
        .as_millis() as i64;
        let visa = make_tcp_visa(visa_id, &client, 0, &service, 80, 100, expires_ms);
        visa_table.insert_visa(visa).unwrap();
        tcp_tuple("fd5a:5052:8::1", "fd5a:5052:8::10", 80)
    }

    /// A forward-only visa is stored and resolves to its forwarding PEP's
    /// next hop, but it has no five-tuple, so it must never match a new
    /// flow -- not even one that would match an all-wildcard visa.
    #[test]
    fn test_forward_only_visa_is_stored_but_never_matches_traffic() {
        let mut visa_table = VisaTable::new();
        let visa_id = visa_table
            .insert_visa(new_vsapi_visa_forward_only(
                5000,
                never_expires(),
                next_hop_addr(),
            ))
            .expect("a well-formed forward-only visa must be accepted");

        assert!(visa_table.table.contains_key(&visa_id));
        assert_eq!(
            visa_table.get_visa_next_hop_addr(visa_id).unwrap(),
            IpAddress::new_from_std(&next_hop_addr())
        );
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm_less_peer_table(),
                    &FiveTuple::default(),
                    false,
                    SystemTime::now()
                )
                .0,
            None
        );
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm_less_peer_table(),
                    &tcp_tuple("fd5a:5052:8::1", "fd5a:5052:8::99", 80),
                    false,
                    SystemTime::now()
                )
                .0,
            None
        );
        assert!(visa_table.table[&visa_id].get_tc().is_none());
    }

    /// Revocation, expiry and link loss remove a forward-only visa and
    /// withdraw its forwarding entries. Each removal rebuilds the lookup
    /// table, which must still match the surviving full visa.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_forward_only_visa_removal_paths() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));
        let link_a = add_dummy_peer(&asm, 1);
        let peer_a = asm.peer_table.get(link_a).unwrap();
        let mut visa_table = asm.visa_table.write().unwrap();
        let full_tuple = insert_full_visa(&mut visa_table, 4000);

        // Insert a forward-only visa with one forwarding entry on link A.
        let mut add_fwd_only = |visa_id: VisaId, expires: SystemTime| {
            visa_table
                .insert_visa(new_vsapi_visa_forward_only(
                    visa_id,
                    expires,
                    next_hop_addr(),
                ))
                .unwrap();
            let tether = peer_a
                .pft
                .insert(PftPep::new(
                    ForwardingEntry(link_a, 1),
                    visa_id,
                    never_expires(),
                ))
                .unwrap();
            visa_table
                .bind(visa_id, binding_on(link_a, tether), before_the_expiry())
                .unwrap();
            tether
        };
        let tether_revoked = add_fwd_only(5001, never_expires());
        let _ = add_fwd_only(5002, ALREADY_EXPIRED);
        let _ = add_fwd_only(5003, never_expires());
        assert_eq!(peer_a.pft.len(), 3);

        // Revocation returns the withdrawn entry.
        let withdrawn = ingresses(visa_table.revoke(&asm.peer_table, 5001).unwrap());
        assert!(withdrawn == vec![ForwardingEntry(link_a, tether_revoked)]);
        assert!(!visa_table.table.contains_key(&5001));
        assert_eq!(
            visa_table
                .match_traffic(&asm.peer_table, &full_tuple, false, SystemTime::now())
                .0,
            Some(4000)
        );

        // Expiry.
        visa_table.handle_expirations(&asm.peer_table, SystemTime::now());
        assert!(!visa_table.table.contains_key(&5002));
        assert_eq!(
            visa_table
                .match_traffic(&asm.peer_table, &full_tuple, false, SystemTime::now())
                .0,
            Some(4000)
        );

        // Link loss.
        visa_table.revoke_for_link(link_a, &asm.peer_table);
        assert!(!visa_table.table.contains_key(&5003));
        assert_eq!(
            visa_table
                .match_traffic(&asm.peer_table, &full_tuple, false, SystemTime::now())
                .0,
            Some(4000)
        );
        assert_eq!(peer_a.pft.len(), 0);
    }

    /// A visa whose shape does not match its type is refused with an error,
    /// never a panic: these come from the visa service, a trust boundary.
    #[test]
    fn test_malformed_visas_are_refused() {
        let mut visa_table = VisaTable::new();

        let mut full_without_dock = new_vsapi_visa_tcp_default(6001, never_expires());
        full_without_dock.dock_pep = None;

        let mut fwd_only_without_fwd =
            new_vsapi_visa_forward_only(6002, never_expires(), next_hop_addr());
        fwd_only_without_fwd.fwd_pep = None;

        let fwd_only_unspecified_next_hop =
            new_vsapi_visa_forward_only(6003, never_expires(), IpAddr::V6(Ipv6Addr::UNSPECIFIED));

        let mut fwd_only_with_dock = new_vsapi_visa_tcp_default(6004, never_expires());
        fwd_only_with_dock.visa_type = vsapi_types::VisaType::ForwardOnly;
        fwd_only_with_dock.fwd_pep = Some(vsapi_types::FwdPep {
            next_hop: next_hop_addr(),
            style: vsapi_types::FwdPepStyle::OneWay,
        });

        for visa in [
            full_without_dock,
            fwd_only_without_fwd,
            fwd_only_unspecified_next_hop,
            fwd_only_with_dock,
        ] {
            let id = visa.issuer_id;
            assert!(
                matches!(
                    visa_table.insert_visa(visa),
                    Err(VisaTableError::ParseError(_))
                ),
                "visa {id} must be refused"
            );
        }
        assert!(visa_table.table.is_empty());
        assert!(visa_table.timeout_queue.is_empty());
    }

    #[test]
    fn test_timeouts() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));

        let in_a_second = SystemTime::now() + Duration::from_secs(1);
        let visa1 = 12345;
        let visa2 = 67890;
        let visa3 = 234;
        let mut visa_table = asm.visa_table.write().unwrap();
        let v1 = new_vsapi_visa_tcp_default(visa1 as u64, ALREADY_EXPIRED); // An element that will timeout immediately
        let v2 = new_vsapi_visa_tcp_default(visa2 as u64, never_expires()); // An element that won't timeout
        let v3 = new_vsapi_visa_tcp_default(visa3 as u64, in_a_second); // An element that will time out in a second
        let _ = visa_table.insert_visa(v1);
        let _ = visa_table.insert_visa(v2);
        let _ = visa_table.insert_visa(v3); // An element that will time out in a second

        assert_eq!(3, visa_table.table.len());
        assert_eq!(3, visa_table.timeout_queue.len());
        assert_eq!(true, visa_table.table.contains_key(&visa1));
        assert_eq!(true, visa_table.table.contains_key(&visa2));
        assert_eq!(true, visa_table.table.contains_key(&visa3));

        visa_table.handle_expirations(&asm.peer_table, SystemTime::now());

        assert_eq!(2, visa_table.table.len());
        assert_eq!(2, visa_table.timeout_queue.len());
        assert_eq!(false, visa_table.table.contains_key(&visa1));
        assert_eq!(true, visa_table.table.contains_key(&visa2));
        assert_eq!(true, visa_table.table.contains_key(&visa3));

        visa_table.handle_expirations(&asm.peer_table, in_a_second);

        assert_eq!(1, visa_table.table.len());
        assert_eq!(1, visa_table.timeout_queue.len());
        assert_eq!(false, visa_table.table.contains_key(&visa1));
        assert_eq!(true, visa_table.table.contains_key(&visa2));
        assert_eq!(false, visa_table.table.contains_key(&visa3));

        assert!(visa_table.revoke(&asm.peer_table, visa2).is_ok());

        assert_eq!(0, visa_table.table.len());
        assert_eq!(1, visa_table.timeout_queue.len());
        assert_eq!(false, visa_table.table.contains_key(&visa1));
        assert_eq!(false, visa_table.table.contains_key(&visa2));
        assert_eq!(false, visa_table.table.contains_key(&visa3));
    }

    #[tokio::test] // must be tokio::test because we create a dummy task in create_dummy_peer_state()
    async fn test_remove_forwarding_entries() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));
        let link_id = insert_dummy_peer(
            &asm.peer_table,
            LinkType::Internal,
            SubstrateAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443),
            net_defs::ScopedIpAddr::V4(Ipv4Addr::new(1, 2, 3, 5)),
        );

        let one_second = std::time::Duration::from_secs(1);
        let visa1 = 12345;
        let visa2 = 986;
        let pep1 = PftPep::new(ForwardingEntry(link_id, 1), visa1, never_expires());

        let pep2 = PftPep::new(ForwardingEntry(link_id, 2), visa2, never_expires());

        let peer_state = asm
            .peer_table
            .get(link_id)
            .expect("Failed to get peer_state");

        let tether_id1 = peer_state.pft.insert(pep1).expect("Failed to insert PEP");

        let tether_id2 = peer_state.pft.insert(pep2).expect("Failed to insert PEP");
        assert_eq!(2, peer_state.pft.len());

        let mut visa_table = asm.visa_table.write().unwrap();
        let v1 = new_vsapi_visa_tcp_default(visa1 as u64, never_expires()); // An element that won't timeout
        let v2 = new_vsapi_visa_tcp_default(visa2 as u64, (Utc::now() + one_second).into()); // An element that will time out in a second
        let _ = visa_table.insert_visa(v1);
        let _ = visa_table.insert_visa(v2);
        assert!(
            visa_table
                .bind(visa1, binding_on(link_id, tether_id1), SystemTime::now())
                .is_ok()
        );
        assert!(
            visa_table
                .bind(visa2, binding_on(link_id, tether_id2), SystemTime::now())
                .is_ok()
        );

        std::thread::sleep(one_second);

        visa_table.handle_expirations(&asm.peer_table, SystemTime::now());
        assert_eq!(1, peer_state.pft.len());

        assert!(visa_table.revoke(&asm.peer_table, visa1).is_ok());
        assert_eq!(0, peer_state.pft.len());
    }

    #[tokio::test]
    async fn test_revoke_for_link_revokes_matching_visa() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));

        let link_a = insert_dummy_peer(
            &asm.peer_table,
            LinkType::Internal,
            SubstrateAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443),
            net_defs::ScopedIpAddr::V4(Ipv4Addr::new(1, 2, 3, 5)),
        );

        let visa_id = 1000;
        let mut visa_table = asm.visa_table.write().unwrap();
        let v = new_vsapi_visa_tcp_default(visa_id as u64, never_expires());
        let _ = visa_table.insert_visa(v);

        let peer_state = asm.peer_table.get(link_a).unwrap();
        let pep = PftPep::new(ForwardingEntry(link_a, 1), visa_id, never_expires());
        let tether_id = peer_state.pft.insert(pep).unwrap();
        visa_table
            .bind(visa_id, binding_on(link_a, tether_id), SystemTime::now())
            .unwrap();

        visa_table.revoke_for_link(link_a, &asm.peer_table);

        assert!(!visa_table.table.contains_key(&visa_id));
        assert_eq!(peer_state.pft.len(), 0);
    }

    #[tokio::test]
    async fn test_revoke_for_link_spares_unrelated_visa() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));

        let link_a = insert_dummy_peer(
            &asm.peer_table,
            LinkType::Internal,
            SubstrateAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443),
            net_defs::ScopedIpAddr::V4(Ipv4Addr::new(1, 2, 3, 5)),
        );

        let link_b = insert_dummy_peer(
            &asm.peer_table,
            LinkType::Internal,
            SubstrateAddr::new(IpAddr::V4(Ipv4Addr::new(2, 2, 3, 4)), 443),
            net_defs::ScopedIpAddr::V4(Ipv4Addr::new(2, 2, 3, 5)),
        );

        let visa_id = 200;
        let mut visa_table = asm.visa_table.write().unwrap();
        let v = new_vsapi_visa_tcp_default(visa_id as u64, never_expires());
        let _ = visa_table.insert_visa(v);

        let peer_b = asm.peer_table.get(link_b).unwrap();
        let pep = PftPep::new(ForwardingEntry(link_b, 1), visa_id, never_expires());
        let tether_id = peer_b.pft.insert(pep).unwrap();
        visa_table
            .bind(visa_id, binding_on(link_b, tether_id), SystemTime::now())
            .unwrap();

        visa_table.revoke_for_link(link_a, &asm.peer_table);

        assert!(visa_table.table.contains_key(&visa_id));
        assert_eq!(peer_b.pft.len(), 1);
    }

    #[tokio::test]
    async fn test_revoke_for_link_full_revocation_across_links() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));

        let link_a = insert_dummy_peer(
            &asm.peer_table,
            LinkType::Internal,
            SubstrateAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443),
            net_defs::ScopedIpAddr::V4(Ipv4Addr::new(1, 2, 3, 5)),
        );

        let link_b = insert_dummy_peer(
            &asm.peer_table,
            LinkType::Internal,
            SubstrateAddr::new(IpAddr::V4(Ipv4Addr::new(2, 2, 3, 4)), 443),
            net_defs::ScopedIpAddr::V4(Ipv4Addr::new(2, 2, 3, 5)),
        );

        let visa_id = 3000;
        let mut visa_table = asm.visa_table.write().unwrap();
        let v = new_vsapi_visa_tcp_default(visa_id as u64, never_expires());
        let _ = visa_table.insert_visa(v);

        let peer_a = asm.peer_table.get(link_a).unwrap();
        let pep_a = PftPep::new(ForwardingEntry(link_a, 1), visa_id, never_expires());
        let tether_a = peer_a.pft.insert(pep_a).unwrap();
        visa_table
            .bind(visa_id, binding_on(link_a, tether_a), SystemTime::now())
            .unwrap();

        let peer_b = asm.peer_table.get(link_b).unwrap();
        let pep_b = PftPep::new(ForwardingEntry(link_b, 1), visa_id, never_expires());
        let tether_b = peer_b.pft.insert(pep_b).unwrap();
        visa_table
            .bind(visa_id, binding_on(link_b, tether_b), SystemTime::now())
            .unwrap();

        visa_table.revoke_for_link(link_a, &asm.peer_table);

        assert!(!visa_table.table.contains_key(&visa_id));
        assert_eq!(peer_a.pft.len(), 0);
        assert_eq!(peer_b.pft.len(), 0);
    }

    /// Revoking for a link must hand back every withdrawn forwarding entry —
    /// including those on *surviving* links — so the caller can notify those
    /// peers (zipline#21). The caller filters out the dying link's own entry.
    #[tokio::test]
    async fn test_revoke_for_link_returns_surviving_link_entries() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));

        let link_a = insert_dummy_peer(
            &asm.peer_table,
            LinkType::Internal,
            SubstrateAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443),
            net_defs::ScopedIpAddr::V4(Ipv4Addr::new(1, 2, 3, 5)),
        );

        let link_b = insert_dummy_peer(
            &asm.peer_table,
            LinkType::Internal,
            SubstrateAddr::new(IpAddr::V4(Ipv4Addr::new(2, 2, 3, 4)), 443),
            net_defs::ScopedIpAddr::V4(Ipv4Addr::new(2, 2, 3, 5)),
        );

        let visa_id = 3000;
        let mut visa_table = asm.visa_table.write().unwrap();
        let v = new_vsapi_visa_tcp_default(visa_id as u64, never_expires());
        let _ = visa_table.insert_visa(v);

        let peer_a = asm.peer_table.get(link_a).unwrap();
        let pep_a = PftPep::new(ForwardingEntry(link_a, 1), visa_id, never_expires());
        let tether_a = peer_a.pft.insert(pep_a).unwrap();
        visa_table
            .bind(visa_id, binding_on(link_a, tether_a), SystemTime::now())
            .unwrap();

        let peer_b = asm.peer_table.get(link_b).unwrap();
        let pep_b = PftPep::new(ForwardingEntry(link_b, 1), visa_id, never_expires());
        let tether_b = peer_b.pft.insert(pep_b).unwrap();
        visa_table
            .bind(visa_id, binding_on(link_b, tether_b), SystemTime::now())
            .unwrap();

        let withdrawn = ingresses(visa_table.revoke_for_link(link_a, &asm.peer_table));

        assert_eq!(withdrawn.len(), 2);
        assert!(withdrawn.contains(&ForwardingEntry(link_a, tether_a)));
        assert!(
            withdrawn.contains(&ForwardingEntry(link_b, tether_b)),
            "the surviving link's entry must be returned so its peer can be notified"
        );
    }

    #[tokio::test]
    async fn test_revoke_for_link_rebuilds_lookup_table() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));

        let link_a = insert_dummy_peer(
            &asm.peer_table,
            LinkType::Internal,
            SubstrateAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443),
            net_defs::ScopedIpAddr::V4(Ipv4Addr::new(1, 2, 3, 5)),
        );

        let link_b = insert_dummy_peer(
            &asm.peer_table,
            LinkType::Internal,
            SubstrateAddr::new(IpAddr::V4(Ipv4Addr::new(2, 2, 3, 4)), 443),
            net_defs::ScopedIpAddr::V4(Ipv4Addr::new(2, 2, 3, 5)),
        );

        let client1_addr: Ipv6Addr = "fd5a:5052:8::1".parse().unwrap();
        let client2_addr: Ipv6Addr = "fd5a:5052:8::2".parse().unwrap();
        let service_addr: Ipv6Addr = "fd5a:5052:8::10".parse().unwrap();

        let expires_ms = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
            + Duration::from_secs(3600))
        .as_millis() as i64;

        let visa1_raw = make_tcp_visa(4000, &client1_addr, 0, &service_addr, 80, 100, expires_ms);
        let visa2_raw = make_tcp_visa(4001, &client2_addr, 0, &service_addr, 80, 100, expires_ms);

        let mut visa_table = asm.visa_table.write().unwrap();
        let visa1_id = visa_table.insert_visa(visa1_raw).unwrap();
        let visa2_id = visa_table.insert_visa(visa2_raw).unwrap();

        let peer_a = asm.peer_table.get(link_a).unwrap();
        let pep_a = PftPep::new(ForwardingEntry(link_a, 1), visa1_id, never_expires());
        let tether_a = peer_a.pft.insert(pep_a).unwrap();
        visa_table
            .bind(visa1_id, binding_on(link_a, tether_a), SystemTime::now())
            .unwrap();

        let peer_b = asm.peer_table.get(link_b).unwrap();
        let pep_b = PftPep::new(ForwardingEntry(link_b, 1), visa2_id, never_expires());
        let tether_b = peer_b.pft.insert(pep_b).unwrap();
        visa_table
            .bind(visa2_id, binding_on(link_b, tether_b), SystemTime::now())
            .unwrap();

        visa_table.revoke_for_link(link_a, &asm.peer_table);

        let visa1_tuple = FiveTuple {
            src_address: IpAddress::new_from_std_v6(&client1_addr),
            dst_address: IpAddress::new_from_std_v6(&service_addr),
            l3_type: L3Type::Ipv6,
            l4_protocol: ip_number::TCP,
            src_port: 20345,
            dst_port: 80,
        };
        let visa2_tuple = FiveTuple {
            src_address: IpAddress::new_from_std_v6(&client2_addr),
            dst_address: IpAddress::new_from_std_v6(&service_addr),
            l3_type: L3Type::Ipv6,
            l4_protocol: ip_number::TCP,
            src_port: 20346,
            dst_port: 80,
        };

        assert_eq!(
            visa_table
                .match_traffic(&asm.peer_table, &visa1_tuple, false, SystemTime::now())
                .0,
            None
        );
        assert_eq!(
            visa_table
                .match_traffic(&asm.peer_table, &visa2_tuple, false, SystemTime::now())
                .0,
            Some(visa2_id)
        );
    }

    /// Tenet (ZODE_LINKS.md): visas are immutable. Binding streams under a
    /// visa leaves the stored visa exactly as granted; the bindings live
    /// beside it.
    #[test]
    fn test_binding_leaves_the_visa_unchanged() {
        let mut visa_table = VisaTable::new();
        let granted = new_vsapi_visa_forward_only(5100, never_expires(), next_hop_addr());
        visa_table.insert_visa(granted.clone()).unwrap();
        let bindings = [
            StreamBinding {
                ingress: ForwardingEntry(1, 10),
                egress: ForwardingEntry(2, 20),
            },
            StreamBinding {
                ingress: ForwardingEntry(3, 30),
                egress: ForwardingEntry(2, 21),
            },
        ];
        for binding in &bindings {
            visa_table
                .bind(5100, binding.clone(), SystemTime::now())
                .unwrap();
        }

        assert_eq!(visa_table.get(5100).unwrap().visa(), &granted);
        assert_eq!(visa_table.bindings(5100), &bindings);
    }

    /// A binding needs a held visa.
    #[test]
    fn test_bind_to_an_unknown_visa_is_refused() {
        let mut visa_table = VisaTable::new();
        let binding = StreamBinding {
            ingress: ForwardingEntry(1, 10),
            egress: ForwardingEntry(2, 20),
        };
        assert!(matches!(
            visa_table.bind(5101, binding, SystemTime::now()),
            Err(VisaTableError::NotFound(5101))
        ));
        assert!(visa_table.bindings(5101).is_empty());
    }

    /// Operator decision, 2026-11-13: a visa ID always names the same visa. Inserting
    /// an ID already held succeeds and drops the incoming visa unread: the
    /// held visa, its bindings, its lookup entry and its single timeout
    /// entry are unchanged, even when the incoming visa differs or would
    /// not even parse.
    #[test]
    fn test_inserting_a_held_visa_id_is_an_idempotent_no_op() {
        let mut visa_table = VisaTable::new();
        let full_tuple = insert_full_visa(&mut visa_table, 5200);
        let granted = visa_table.get(5200).unwrap().visa().clone();
        let binding = StreamBinding {
            ingress: ForwardingEntry(1, 10),
            egress: ForwardingEntry(2, 20),
        };
        visa_table
            .bind(5200, binding.clone(), SystemTime::now())
            .unwrap();

        let mut malformed = new_vsapi_visa_tcp_default(5200, ALREADY_EXPIRED);
        malformed.dock_pep = None;
        let different = new_vsapi_visa_forward_only(5200, ALREADY_EXPIRED, next_hop_addr());
        for incoming in [different, malformed] {
            assert_eq!(visa_table.insert_visa(incoming).unwrap(), 5200);
        }

        assert_eq!(visa_table.get(5200).unwrap().visa(), &granted);
        assert_eq!(visa_table.bindings(5200), &[binding]);
        assert_eq!(visa_table.timeout_queue.len(), 1);
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm_less_peer_table(),
                    &full_tuple,
                    false,
                    SystemTime::now()
                )
                .0,
            Some(5200)
        );
    }

    /// A VS-API packet from the node at `addr` to the visa service.
    fn vs_api_packet(addr: &IpAddr) -> crate::defs::FiveTuple {
        crate::defs::FiveTuple {
            src_address: IpAddress::new_from_std(addr),
            dst_address: IpAddress::new_from_std(&VISA_SERVICE_ADDR),
            l3_type: zpr::packet_info::L3Type::Ipv6,
            l4_protocol: net_defs::ip_number::TCP,
            src_port: 40000,
            dst_port: VISA_SERVICE_PORT,
        }
    }

    /// Hosted review (Codex): before connecting as `reset` (R16), a node
    /// keeps only the visas for its own VS-API flows, which carry the
    /// reset; every other visa the visa service granted before is revoked.
    #[test]
    fn test_a_reset_keeps_only_the_vs_api_visas() {
        let addr: IpAddr = "fd5a:5052::3".parse().unwrap();
        let peer_table = crate::peer_table::PeerTable::new();
        let mut visa_table = VisaTable::new();
        let IpAddr::V6(node) = addr else {
            unreachable!("a ZPR address")
        };
        let IpAddr::V6(vs) = VISA_SERVICE_ADDR else {
            unreachable!("a ZPR address")
        };
        let expires_ms = unix_ms(never_expires()) as i64;
        for visa in [
            make_tcp_visa(1500, &node, 0, &vs, VISA_SERVICE_PORT, 100, expires_ms),
            with_role(
                make_tcp_visa(1501, &vs, VISA_SERVICE_PORT, &node, 0, 100, expires_ms),
                vsapi_types::EndpointT::Server,
            ),
        ] {
            visa_table.insert_visa(visa).unwrap();
        }
        insert_full_visa(&mut visa_table, 5200);
        visa_table
            .bind(5200, binding_on(4, 9), SystemTime::now())
            .unwrap();
        visa_table
            .insert_visa(new_vsapi_visa_forward_only(
                5201,
                never_expires(),
                next_hop_addr(),
            ))
            .unwrap();

        let withdrawn = ingresses(visa_table.retain_vs_api_visas(&peer_table, &addr));
        assert!(
            withdrawn == vec![ForwardingEntry(4, 9)],
            "the bound visa's stream is withdrawn"
        );
        assert!(!visa_table.contains(5200) && !visa_table.contains(5201));
        assert!(visa_table.contains(1500) && visa_table.contains(1501));
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm_less_peer_table(),
                    &vs_api_packet(&addr),
                    false,
                    SystemTime::now()
                )
                .0,
            Some(1500)
        );
        // The pair still answers both ways: the reset opens the connection
        // under the first visa, and the replies come under the second.
        let request = vs_api_packet(&addr);
        for (five_tuple, opening, expected) in [
            (request, true, Some(1500)),
            (request.reverse(), false, Some(1501)),
            (request.reverse(), true, None),
        ] {
            let matched = visa_table.match_traffic(
                &asm_less_peer_table(),
                &five_tuple,
                opening,
                SystemTime::now(),
            );
            assert_eq!(matched.0, expected, "{five_tuple:?} opening={opening}");
        }
    }

    /// A visa whose expiry chrono cannot represent (a visa service bug, or
    /// a hostile push) is refused, not a panic, and leaves nothing behind.
    /// Every insert path (VSS push, `visaRequest`, fetch by ID, hand-off)
    /// goes through this insert, so one guard covers them all.
    #[test]
    fn test_insert_refuses_an_expiry_out_of_chrono_range() {
        // About 317,000 years after 1970: past chrono's year 262,143. Windows'
        // `SystemTime` cannot hold it at all, so there is nothing to test there.
        let Some(far_future) = UNIX_EPOCH.checked_add(Duration::from_secs(10_000_000_000_000))
        else {
            return;
        };
        let mut visa_table = VisaTable::new();
        let visa = new_vsapi_visa_tcp_default(5300, far_future);

        assert!(matches!(
            visa_table.insert_visa(visa),
            Err(VisaTableError::ParseError(_))
        ));
        assert!(!visa_table.contains(5300));
        assert!(visa_table.timeout_queue.is_empty());
    }

    /// F3 (zl-zipline#251): losing the egress side of a binding revokes the
    /// visa too, and removes the ingress PFT entry that forwarded to the
    /// lost link. The ingress entry is returned so its requestor can be
    /// told.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_revoke_for_link_revokes_on_the_egress_side() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));
        let link_a = add_dummy_peer(&asm, 1);
        let link_b = add_dummy_peer(&asm, 2);
        let mut visa_table = asm.visa_table.write().unwrap();
        visa_table
            .insert_visa(new_vsapi_visa_forward_only(
                5300,
                never_expires(),
                next_hop_addr(),
            ))
            .unwrap();
        let peer_a = asm.peer_table.get(link_a).unwrap();
        let tether = peer_a
            .pft
            .insert(PftPep::new(
                ForwardingEntry(link_b, 42),
                5300,
                never_expires(),
            ))
            .unwrap();
        visa_table
            .bind(
                5300,
                StreamBinding {
                    ingress: ForwardingEntry(link_a, tether),
                    egress: ForwardingEntry(link_b, 42),
                },
                SystemTime::now(),
            )
            .unwrap();

        let withdrawn = ingresses(visa_table.revoke_for_link(link_b, &asm.peer_table));

        assert!(withdrawn == vec![ForwardingEntry(link_a, tether)]);
        assert!(!visa_table.contains(5300));
        assert!(visa_table.bindings(5300).is_empty());
        assert_eq!(peer_a.pft.len(), 0);
    }

    /// zl-zipline#283: a revocation returns each removed binding whole. At
    /// a destination Zode the egress is the DLT entry this Zode's own
    /// adapter granted on the local actor link, which the caller unbinds,
    /// so it must not be dropped here.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_revoke_returns_the_removed_bindings_egress() {
        use zpr::packet_info::LOCAL_ACTOR_LINK_ID;

        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));
        let zode = add_dummy_peer_of_type(&asm, LinkType::NodeToNode, 1);
        let mut visa_table = asm.visa_table.write().unwrap();
        visa_table
            .insert_visa(new_vsapi_visa_tcp_default(5310, never_expires()))
            .unwrap();
        let egress = ForwardingEntry(LOCAL_ACTOR_LINK_ID, 42);
        let stream = asm
            .peer_table
            .get(zode)
            .unwrap()
            .pft
            .insert(PftPep::new(egress.clone(), 5310, never_expires()))
            .unwrap();
        let binding = StreamBinding {
            ingress: ForwardingEntry(zode, stream),
            egress,
        };
        visa_table
            .bind(5310, binding.clone(), SystemTime::now())
            .unwrap();

        let removed = visa_table.revoke(&asm.peer_table, 5310).unwrap();

        assert!(removed == vec![binding]);
    }

    /// Revocation and expiry remove a visa's bindings with it, so a visa
    /// granted again later under the same ID starts with none.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_revoke_and_expiry_remove_bindings() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));
        let link = add_dummy_peer(&asm, 1);
        let mut visa_table = asm.visa_table.write().unwrap();
        for (visa_id, expires) in [(5400, never_expires()), (5401, ALREADY_EXPIRED)] {
            visa_table
                .insert_visa(new_vsapi_visa_tcp_default(visa_id, expires))
                .unwrap();
            let tether = asm
                .peer_table
                .get(link)
                .unwrap()
                .pft
                .insert(PftPep::new(ForwardingEntry(link, 1), visa_id, expires))
                .unwrap();
            visa_table
                .bind(visa_id, binding_on(link, tether), before_the_expiry())
                .unwrap();
        }

        visa_table.revoke(&asm.peer_table, 5400).unwrap();
        visa_table.handle_expirations(&asm.peer_table, SystemTime::now());

        for visa_id in [5400, 5401] {
            assert!(visa_table.bindings(visa_id).is_empty());
            visa_table
                .insert_visa(new_vsapi_visa_tcp_default(visa_id, never_expires()))
                .unwrap();
            assert!(visa_table.bindings(visa_id).is_empty());
        }
    }

    /// zl-zipline#271: a visa past its expiry must never match a new flow.
    ///
    /// The visa service forgets a visa when it expires, so from then on no
    /// revocation can reach it (link down, rejoin): a Zode that still
    /// matches it binds every new flow under a visa its next hop can no
    /// longer fetch ("visa N not found", Stream ID Request refused), and
    /// never asks for a new one. On real hosts the DNS Zode kept matching
    /// its reply visa `dns:53 -> zode:*` (120 s lifetime, from
    /// `device.hostname`) minutes after it expired, so after the endpoint
    /// rejoined every DNS reply was dropped.
    #[test]
    fn test_an_expired_visa_never_matches_a_new_flow() {
        let mut visa_table = VisaTable::new();
        let expired_a_minute_ago_ms = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
            - Duration::from_secs(60))
        .as_millis() as i64;
        let visa = make_tcp_visa(
            5500,
            &CLIENT.parse().unwrap(),
            0,
            &SERVICE.parse().unwrap(),
            80,
            100,
            expired_a_minute_ago_ms,
        );
        visa_table.insert_visa(visa).unwrap();

        assert_eq!(
            visa_table
                .match_traffic(
                    &asm_less_peer_table(),
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            None
        );
    }

    /// zl-zipline#271: the match that finds a visa expired ejects it at
    /// once, cleanly: the visa, its live stream's binding and PFT entry,
    /// and its place in the J11 indexes all go, through the one removal
    /// path. The five-tuple is then exactly as if the visa had never been
    /// held, so the next visa for it is installed and matched as a first.
    /// The stream's ingress entry is returned, for the caller to withdraw.
    #[tokio::test] // a dummy peer spawns a task
    async fn test_matching_an_expired_visa_ejects_it_cleanly() {
        let mut expired = tcp_visa(7600, CLIENT, 0, SERVICE, 80);
        expired.expires = ALREADY_EXPIRED; // built expired; never edited once held
        let (asm, link_a, _link_b, tether) = bound_visa(expired);

        let mut visa_table = asm.visa_table.write().unwrap();
        let (matched, withdrawn) = visa_table.match_traffic(
            &asm.peer_table,
            &client_to_service(),
            false,
            SystemTime::now(),
        );
        assert_eq!(matched, None);
        assert!(
            ingresses(withdrawn) == vec![ForwardingEntry(link_a, tether)],
            "the live stream is handed back, to be withdrawn from its adapter"
        );
        assert!(!visa_table.contains(7600));
        assert!(visa_table.bindings(7600).is_empty());
        assert!(visa_table.current.is_empty());
        assert!(visa_table.newest.is_empty());
        assert!(visa_table.held_per_flow.is_empty());
        assert!(pft_entry(&asm, link_a, tether).is_none());

        let (fresh, superseded) = visa_table
            .insert_superseding(tcp_visa(7601, CLIENT, 0, SERVICE, 80))
            .unwrap();
        assert!(superseded.is_empty(), "nothing is left to supersede");
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm.peer_table,
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            Some(fresh)
        );
    }

    // ---- J11: a newer same-five-tuple visa supersedes (zl-zipline#252) ----

    const CLIENT: &str = "fd5a:5052:8::1";
    const SERVICE: &str = "fd5a:5052:8::10";

    /// A full TCP visa `src:src_port -> dst:dst_port` (port 0 is any port)
    /// that expires in an hour.
    fn tcp_visa(
        visa_id: VisaId,
        src: &str,
        src_port: u16,
        dst: &str,
        dst_port: u16,
    ) -> vsapi_types::Visa {
        let expires_ms = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
            + Duration::from_secs(3600))
        .as_millis() as i64;
        make_tcp_visa(
            visa_id,
            &src.parse().unwrap(),
            src_port,
            &dst.parse().unwrap(),
            dst_port,
            100,
            expires_ms,
        )
    }

    /// The flow CLIENT:20345 -> SERVICE:80 over TCP.
    fn client_to_service() -> FiveTuple {
        tcp_tuple(CLIENT, SERVICE, 80)
    }

    /// A visa table with the visa `old` (CLIENT:any -> SERVICE:80) bound at
    /// this Zode's ingress: its stream arrives on link A and leaves on link
    /// B as stream 42, with a PFT entry on A. Returns the assembly, links A
    /// and B, and A's stream.
    fn bound_old_visa(old: VisaId) -> (Arc<Assembly>, LinkId, LinkId, StreamId) {
        bound_visa(tcp_visa(old, CLIENT, 0, SERVICE, 80))
    }

    /// [bound_old_visa], for any visa.
    fn bound_visa(visa: vsapi_types::Visa) -> (Arc<Assembly>, LinkId, LinkId, StreamId) {
        let old = visa.issuer_id;
        let expires = visa.expires;
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));
        let link_a = add_dummy_peer(&asm, 1);
        let link_b = add_dummy_peer(&asm, 2);
        let mut visa_table = asm.visa_table.write().unwrap();
        visa_table.insert_visa(visa).unwrap();
        let tether = asm
            .peer_table
            .get(link_a)
            .unwrap()
            .pft
            .insert(PftPep::new(ForwardingEntry(link_b, 42), old, expires))
            .unwrap();
        visa_table
            .bind(
                old,
                StreamBinding {
                    ingress: ForwardingEntry(link_a, tether),
                    egress: ForwardingEntry(link_b, 42),
                },
                before_the_expiry(),
            )
            .unwrap();
        drop(visa_table);
        (asm, link_a, link_b, tether)
    }

    /// Where the PFT entry for `stream` on `link` forwards, and under which
    /// visa.
    fn pft_entry(
        asm: &Assembly,
        link: LinkId,
        stream: StreamId,
    ) -> Option<(ForwardingEntry, VisaId)> {
        asm.peer_table
            .get(link)
            .unwrap()
            .pft
            .inspect(stream, |pep| (pep.next_hop(), pep.visa_id()))
    }

    /// A visa's classifier says whether the visa is for requests. The role
    /// comes from the dock PEP alone: the same ports, with or without a
    /// wildcard, can be either. No role is not a request.
    #[test]
    fn test_classifier_carries_the_visas_role() {
        use vsapi_types::{DockPepType, EndpointT, IcmpPep, TcpUdpPep};

        let is_request = |pep: DockPepType| {
            let mut visa = tcp_visa(7000, CLIENT, 0, SERVICE, 80);
            visa.dock_pep.as_mut().unwrap().pep = pep;
            Visa::new(visa).unwrap().get_tc().unwrap().is_request()
        };
        for (src_port, dst_port) in [(0, 80), (80, 0), (40000, 80)] {
            for (endpoint, expected) in [
                (EndpointT::Client, true),
                (EndpointT::Server, false),
                (EndpointT::Any, false),
            ] {
                let pep = TcpUdpPep::new(src_port, dst_port, endpoint);
                assert_eq!(
                    is_request(DockPepType::TCP(pep.clone())),
                    expected,
                    "{pep:?}"
                );
                assert_eq!(
                    is_request(DockPepType::UDP(pep.clone())),
                    expected,
                    "{pep:?}"
                );
            }
        }
        assert!(!is_request(DockPepType::ICMP(IcmpPep::new(128, 0))));
    }

    /// J11: a visa supersedes a held one only if its dock-PEP five-tuple is
    /// identical: the same addresses, the same ports (a wildcard matches
    /// only a wildcard), the same protocol, and so the same direction.
    #[test]
    fn test_supersede_needs_an_identical_five_tuple() {
        let mut visa_table = VisaTable::new();
        visa_table
            .insert_visa(tcp_visa(7000, CLIENT, 0, SERVICE, 80))
            .unwrap();
        visa_table
            .bind(7000, binding_on(1, 10), SystemTime::now())
            .unwrap();

        let mut udp = tcp_visa(7004, CLIENT, 0, SERVICE, 80);
        if let Some(dock_pep) = udp.dock_pep.as_mut() {
            dock_pep.pep = vsapi_types::DockPepType::UDP(vsapi_types::TcpUdpPep {
                source_port: 0,
                dest_port: 80,
                endpoint: vsapi_types::EndpointT::Client,
            });
        }
        let not_identical = [
            tcp_visa(7001, CLIENT, 0, SERVICE, 81),     // other port
            tcp_visa(7002, CLIENT, 20345, SERVICE, 80), // a port where the old has a wildcard
            tcp_visa(7003, SERVICE, 80, CLIENT, 0),     // the reverse direction
            udp,                                        // other protocol
        ];
        for visa in not_identical {
            let visa_id = visa_table.insert_visa(visa).unwrap();
            assert!(
                visa_table.superseded_bindings(visa_id).is_empty(),
                "visa {visa_id}"
            );
        }
        assert_eq!(visa_table.successor_of(7000), None);

        // Identical, wildcard source port and all.
        visa_table
            .insert_visa(tcp_visa(7005, CLIENT, 0, SERVICE, 80))
            .unwrap();
        assert!(visa_table.superseded_bindings(7005) == vec![(7000, ForwardingEntry(1, 10))]);
        assert_eq!(visa_table.successor_of(7000), Some(7005));
    }

    /// Operator decision, 2026-11-13 (core#112 review): an insert for a five-tuple this Zode holds no
    /// other visa for cannot supersede anything, so it never scans the
    /// bindings, however many there are. A visa that can supersede still
    /// scans, and finds the stream to rebind.
    #[test]
    fn test_an_unrelated_insert_skips_the_binding_scan() {
        let scans = |visa_table: &VisaTable| {
            visa_table
                .binding_scans
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let mut visa_table = VisaTable::new();
        visa_table
            .insert_visa(tcp_visa(7400, CLIENT, 0, SERVICE, 80))
            .unwrap();
        visa_table
            .bind(7400, binding_on(1, 10), SystemTime::now())
            .unwrap();

        // Bound visas for other five-tuples (other ports), each a fresh
        // five-tuple when it arrives.
        for (visa_id, port) in (7401..7411).zip(81..) {
            let (_, superseded) = visa_table
                .insert_superseding(tcp_visa(visa_id, CLIENT, 0, SERVICE, port))
                .unwrap();
            assert!(superseded.is_empty(), "visa {visa_id}");
            visa_table
                .bind(visa_id, binding_on(1, port.into()), SystemTime::now())
                .unwrap();
        }
        assert_eq!(scans(&visa_table), 0, "no unrelated insert scans");

        // The same five-tuple as visa 7400: one scan, which finds its stream.
        let (_, superseded) = visa_table
            .insert_superseding(tcp_visa(7411, CLIENT, 0, SERVICE, 80))
            .unwrap();
        assert!(superseded == vec![(7400, ForwardingEntry(1, 10))]);
        assert_eq!(scans(&visa_table), 1);

        // A visa ID already held is a no-op, and scans nothing.
        let (_, superseded) = visa_table
            .insert_superseding(tcp_visa(7411, CLIENT, 0, SERVICE, 80))
            .unwrap();
        assert!(superseded.is_empty());
        assert_eq!(scans(&visa_table), 1);
    }

    /// Operator decision, 2026-11-13 (local review): the scan is skipped only when no other visa
    /// with the five-tuple is held, not merely when the five-tuple has no
    /// newest visa and no visa in the lookup. Here visa 7421 keeps a
    /// stream (a late bind whose rebind onto 7422 did not happen) after
    /// both maps lost their entries: 7420 and then 7422 were revoked. The
    /// next visa for the five-tuple, 7423, still supersedes 7421.
    #[test]
    fn test_a_new_visa_supersedes_a_bound_visa_no_map_names() {
        let peer_table = asm_less_peer_table();
        let mut visa_table = VisaTable::new();
        for visa_id in [7420, 7421] {
            visa_table
                .insert_visa(tcp_visa(visa_id, CLIENT, 0, SERVICE, 80))
                .unwrap();
        }
        visa_table.revoke(&peer_table, 7420).unwrap();
        visa_table
            .insert_visa(tcp_visa(7422, CLIENT, 0, SERVICE, 80))
            .unwrap();
        assert_eq!(
            visa_table
                .bind(7421, binding_on(1, 10), SystemTime::now())
                .unwrap(),
            Some(7422)
        );
        visa_table.revoke(&peer_table, 7422).unwrap();

        let (_, superseded) = visa_table
            .insert_superseding(tcp_visa(7423, CLIENT, 0, SERVICE, 80))
            .unwrap();
        assert!(superseded == vec![(7421, ForwardingEntry(1, 10))]);
    }

    /// J11: while the old visa has a live binding, the lookup keeps
    /// answering it. `commit_supersede` moves the binding and the lookup in
    /// one step, swapping the ingress PFT entry onto the new visa's next-hop
    /// stream under the same stream ID. The old visa stays held until it
    /// expires; removing it then leaves the moved binding alone. Neither
    /// visa's stored fields ever change (tenet).
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_lookup_moves_to_the_successor_only_on_commit() {
        let (asm, link_a, link_b, tether) = bound_old_visa(7100);
        let mut visa_table = asm.visa_table.write().unwrap();
        let granted_old = visa_table.get(7100).unwrap().visa().clone();
        let new_visa = tcp_visa(7101, CLIENT, 0, SERVICE, 80);
        visa_table.insert_visa(new_visa.clone()).unwrap();

        // Before the commit: everything still on the old visa.
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm.peer_table,
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            Some(7100)
        );
        assert!(pft_entry(&asm, link_a, tether) == Some((ForwardingEntry(link_b, 42), 7100)));

        visa_table
            .commit_supersede(
                &asm.peer_table,
                7100,
                7101,
                ForwardingEntry(link_a, tether),
                ForwardingEntry(link_b, 43),
                SystemTime::now(),
            )
            .unwrap();

        let moved = StreamBinding {
            ingress: ForwardingEntry(link_a, tether),
            egress: ForwardingEntry(link_b, 43),
        };
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm.peer_table,
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            Some(7101)
        );
        assert!(visa_table.bindings(7100).is_empty());
        assert_eq!(visa_table.bindings(7101), std::slice::from_ref(&moved));
        assert!(pft_entry(&asm, link_a, tether) == Some((ForwardingEntry(link_b, 43), 7101)));
        assert_eq!(asm.peer_table.get(link_a).unwrap().pft.len(), 1);
        assert!(
            visa_table.contains(7100),
            "the old visa is kept until it expires"
        );
        assert_eq!(
            visa_table.successor_of(7100),
            Some(7101),
            "still superseded"
        );
        // Tenet: both visas exactly as granted.
        assert_eq!(visa_table.get(7100).unwrap().visa(), &granted_old);
        assert_eq!(visa_table.get(7101).unwrap().visa(), &new_visa);

        // The old visa going away touches nothing that moved.
        let withdrawn = visa_table.revoke(&asm.peer_table, 7100).unwrap();
        assert!(withdrawn.is_empty());
        assert_eq!(visa_table.bindings(7101), &[moved]);
        assert!(pft_entry(&asm, link_a, tether) == Some((ForwardingEntry(link_b, 43), 7101)));
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm.peer_table,
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            Some(7101)
        );
        assert_eq!(visa_table.get(7101).unwrap().visa(), &new_visa);
    }

    /// J11: the successor of a visa with no live binding takes over the
    /// lookup at once; there is nothing to rebind. The old visa is kept.
    #[test]
    fn test_successor_of_an_unbound_visa_takes_over_at_once() {
        let mut visa_table = VisaTable::new();
        visa_table
            .insert_visa(tcp_visa(7200, CLIENT, 0, SERVICE, 80))
            .unwrap();
        let granted_old = visa_table.get(7200).unwrap().visa().clone();
        visa_table
            .insert_visa(tcp_visa(7201, CLIENT, 0, SERVICE, 80))
            .unwrap();

        assert_eq!(
            visa_table
                .match_traffic(
                    &asm_less_peer_table(),
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            Some(7201)
        );
        assert!(
            visa_table.superseded_bindings(7201).is_empty(),
            "nothing to rebind"
        );
        assert!(visa_table.contains(7200));
        assert_eq!(visa_table.get(7200).unwrap().visa(), &granted_old);

        // The superseded visa never comes back into the lookup, even when
        // its successor goes first.
        visa_table.revoke(&asm_less_peer_table(), 7201).unwrap();
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm_less_peer_table(),
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            None
        );
    }

    /// zl-zipline#321: `is_current` names the visa the lookup answers for
    /// its flow. A superseded visa is not current, and stays so when its
    /// successor is revoked (the table state of
    /// test_successor_of_an_unbound_visa_takes_over_at_once), though it then
    /// has no successor either.
    #[test]
    fn test_is_current_follows_the_lookup() {
        let mut visa_table = VisaTable::new();
        visa_table
            .insert_visa(tcp_visa(7200, CLIENT, 0, SERVICE, 80))
            .unwrap();
        assert!(visa_table.is_current(7200));
        visa_table
            .insert_visa(tcp_visa(7201, CLIENT, 0, SERVICE, 80))
            .unwrap();
        assert!(visa_table.is_current(7201));
        assert!(!visa_table.is_current(7200));

        visa_table.revoke(&asm_less_peer_table(), 7201).unwrap();
        assert_eq!(visa_table.successor_of(7200), None);
        assert!(
            !visa_table.is_current(7200),
            "a superseded visa never returns"
        );
        assert!(!visa_table.is_current(7201), "not held");

        visa_table
            .insert_visa(new_vsapi_visa_forward_only(
                7202,
                never_expires(),
                next_hop_addr(),
            ))
            .unwrap();
        assert!(
            !visa_table.is_current(7202),
            "a forward-only visa has no flow"
        );
    }

    /// An empty peer table, for removals that touch no PFT entry.
    fn asm_less_peer_table() -> peer_table::PeerTable {
        peer_table::PeerTable::new()
    }

    /// J11: a commit that does not name the newest visa and a live
    /// binding of the old visa is refused, and changes nothing: the old
    /// binding, its PFT entry and the lookup stay on the old visa. That
    /// includes a successor revoked while its rebind was in flight.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_a_refused_commit_leaves_the_old_binding() {
        let (asm, link_a, link_b, tether) = bound_old_visa(7300);
        let mut visa_table = asm.visa_table.write().unwrap();
        visa_table
            .insert_visa(tcp_visa(7301, CLIENT, 0, SERVICE, 80))
            .unwrap();
        let old_binding = visa_table.bindings(7300).to_vec();
        let unchanged = |visa_table: &mut VisaTable| {
            assert_eq!(visa_table.bindings(7300), old_binding.as_slice());
            assert!(visa_table.bindings(7301).is_empty());
            assert!(pft_entry(&asm, link_a, tether) == Some((ForwardingEntry(link_b, 42), 7300)));
            assert_eq!(
                visa_table
                    .match_traffic(
                        &asm.peer_table,
                        &client_to_service(),
                        false,
                        SystemTime::now()
                    )
                    .0,
                Some(7300)
            );
        };

        let new_egress = ForwardingEntry(link_b, 43);
        let ingress = ForwardingEntry(link_a, tether);
        // Not the successor.
        assert!(
            visa_table
                .commit_supersede(
                    &asm.peer_table,
                    7300,
                    7399,
                    ingress.clone(),
                    new_egress.clone(),
                    SystemTime::now()
                )
                .is_err()
        );
        unchanged(&mut visa_table);
        // No such binding of the old visa.
        assert!(
            visa_table
                .commit_supersede(
                    &asm.peer_table,
                    7300,
                    7301,
                    ForwardingEntry(link_a, tether + 1),
                    new_egress.clone(),
                    SystemTime::now()
                )
                .is_err()
        );
        unchanged(&mut visa_table);
        // The successor was revoked meanwhile.
        visa_table.revoke(&asm.peer_table, 7301).unwrap();
        assert_eq!(visa_table.successor_of(7300), None);
        assert!(
            visa_table
                .commit_supersede(
                    &asm.peer_table,
                    7300,
                    7301,
                    ingress,
                    new_egress,
                    SystemTime::now()
                )
                .is_err()
        );
        unchanged(&mut visa_table);
    }

    /// J11: when the old visa goes (expiry, revocation or link loss)
    /// while its successor still waits, nothing is promoted into the lookup
    /// (core#112 review): the successor's route may have died with the old
    /// one, and a cached visa without an egress would refuse the next
    /// packet's bind instead of letting it ask for a new visa (F6). The
    /// five-tuple has no visa in the lookup until a newer one arrives or a
    /// rebind commits.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_removing_the_old_visa_never_promotes_its_successor() {
        let (asm, link_a, _link_b, _tether) = bound_old_visa(7400);
        let mut visa_table = asm.visa_table.write().unwrap();
        visa_table
            .insert_visa(tcp_visa(7401, CLIENT, 0, SERVICE, 80))
            .unwrap();

        visa_table.revoke(&asm.peer_table, 7400).unwrap();

        assert_eq!(
            visa_table
                .match_traffic(
                    &asm.peer_table,
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            None
        );
        assert!(visa_table.contains(7401));
        assert_eq!(asm.peer_table.get(link_a).unwrap().pft.len(), 0);

        // A bind of the newest visa then proves its route (core#112
        // review), so it takes the empty place in the lookup.
        assert_eq!(
            visa_table
                .bind(7401, binding_on(link_a, 9), SystemTime::now())
                .unwrap(),
            None
        );
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm.peer_table,
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            Some(7401)
        );
    }

    /// J11 with overlapping successors (local Codex review): a late commit
    /// of an older generation never moves the lookup backward. Streams 1
    /// and 2 run under A; B supersedes A and stream 1 moves; C supersedes
    /// B and stream 1 moves again; then stream 2's late A -> B grant must be
    /// refused, leaving the lookup on C and stream 2 on A.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_a_late_commit_never_restores_an_older_visa() {
        let (asm, link_a, link_b, stream_1) = bound_old_visa(7500);
        let stream_2 = asm
            .peer_table
            .get(link_a)
            .unwrap()
            .pft
            .insert(PftPep::new(
                ForwardingEntry(link_b, 50),
                7500,
                never_expires(),
            ))
            .unwrap();
        let mut visa_table = asm.visa_table.write().unwrap();
        visa_table
            .bind(
                7500,
                StreamBinding {
                    ingress: ForwardingEntry(link_a, stream_2),
                    egress: ForwardingEntry(link_b, 50),
                },
                SystemTime::now(),
            )
            .unwrap();
        visa_table
            .insert_visa(tcp_visa(7501, CLIENT, 0, SERVICE, 80))
            .unwrap();
        visa_table
            .commit_supersede(
                &asm.peer_table,
                7500,
                7501,
                ForwardingEntry(link_a, stream_1),
                ForwardingEntry(link_b, 43),
                SystemTime::now(),
            )
            .unwrap();
        visa_table
            .insert_visa(tcp_visa(7502, CLIENT, 0, SERVICE, 80))
            .unwrap();
        visa_table
            .commit_supersede(
                &asm.peer_table,
                7501,
                7502,
                ForwardingEntry(link_a, stream_1),
                ForwardingEntry(link_b, 44),
                SystemTime::now(),
            )
            .unwrap();

        assert!(
            visa_table
                .commit_supersede(
                    &asm.peer_table,
                    7500,
                    7501,
                    ForwardingEntry(link_a, stream_2),
                    ForwardingEntry(link_b, 45),
                    SystemTime::now()
                )
                .is_err()
        );

        assert_eq!(
            visa_table
                .match_traffic(
                    &asm.peer_table,
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            Some(7502)
        );
        assert!(pft_entry(&asm, link_a, stream_2) == Some((ForwardingEntry(link_b, 50), 7500)));
        assert_eq!(visa_table.bindings(7500).len(), 1);
    }

    /// J11 (local Codex review): a stream bound under a visa that is
    /// already superseded, because its bind was still on its way when the
    /// successor arrived, is told which visa to move onto, whether the old
    /// visa still had other bindings or none.
    #[test]
    fn test_binding_a_superseded_visa_names_its_successor() {
        let mut visa_table = VisaTable::new();
        // Unbound when superseded: the successor took over at once.
        visa_table
            .insert_visa(tcp_visa(7600, CLIENT, 0, SERVICE, 80))
            .unwrap();
        visa_table
            .insert_visa(tcp_visa(7601, CLIENT, 0, SERVICE, 80))
            .unwrap();
        assert_eq!(
            visa_table
                .bind(7600, binding_on(1, 10), SystemTime::now())
                .unwrap(),
            Some(7601)
        );
        assert_eq!(visa_table.successor_of(7600), Some(7601));
        // Not superseded: nothing to move onto.
        assert_eq!(
            visa_table
                .bind(7601, binding_on(1, 11), SystemTime::now())
                .unwrap(),
            None
        );
    }

    /// J11 (core#112 review): once the newest visa for a five-tuple is
    /// gone, no older one becomes a rebind target again. Streams 1 and 2
    /// run under A; stream 1 moves A -> B -> C; C is revoked; stream 2's
    /// late A -> B grant is refused, and the lookup stays empty.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_a_late_commit_after_the_newest_is_revoked_is_refused() {
        let (asm, link_a, link_b, stream_1) = bound_old_visa(7700);
        let stream_2 = asm
            .peer_table
            .get(link_a)
            .unwrap()
            .pft
            .insert(PftPep::new(
                ForwardingEntry(link_b, 50),
                7700,
                never_expires(),
            ))
            .unwrap();
        let mut visa_table = asm.visa_table.write().unwrap();
        visa_table
            .bind(
                7700,
                StreamBinding {
                    ingress: ForwardingEntry(link_a, stream_2),
                    egress: ForwardingEntry(link_b, 50),
                },
                SystemTime::now(),
            )
            .unwrap();
        for (old, new, egress) in [(7700, 7701, 43), (7701, 7702, 44)] {
            visa_table
                .insert_visa(tcp_visa(new, CLIENT, 0, SERVICE, 80))
                .unwrap();
            visa_table
                .commit_supersede(
                    &asm.peer_table,
                    old,
                    new,
                    ForwardingEntry(link_a, stream_1),
                    ForwardingEntry(link_b, egress),
                    SystemTime::now(),
                )
                .unwrap();
        }
        visa_table.revoke(&asm.peer_table, 7702).unwrap();

        assert!(
            visa_table
                .commit_supersede(
                    &asm.peer_table,
                    7700,
                    7701,
                    ForwardingEntry(link_a, stream_2),
                    ForwardingEntry(link_b, 45),
                    SystemTime::now()
                )
                .is_err()
        );
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm.peer_table,
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            None
        );
        assert!(pft_entry(&asm, link_a, stream_2) == Some((ForwardingEntry(link_b, 50), 7700)));
    }

    /// J11 (core#112 review): a stream bound under the newest visa while
    /// an older one still has streams to move is not superseded: no
    /// backward rebind onto the older visa is ever named.
    #[test]
    fn test_binding_the_newest_visa_names_no_successor() {
        let mut visa_table = VisaTable::new();
        visa_table
            .insert_visa(tcp_visa(7800, CLIENT, 0, SERVICE, 80))
            .unwrap();
        visa_table
            .bind(7800, binding_on(1, 10), SystemTime::now())
            .unwrap();
        visa_table
            .insert_visa(tcp_visa(7801, CLIENT, 0, SERVICE, 80))
            .unwrap();

        assert_eq!(
            visa_table
                .bind(7801, binding_on(1, 11), SystemTime::now())
                .unwrap(),
            None
        );
        assert_eq!(visa_table.successor_of(7801), None);
        assert_eq!(visa_table.successor_of(7800), Some(7801));
    }

    /// J11 (local Codex review): a late bind of a superseded visa whose
    /// newer visa was revoked meanwhile does not bring it back into the
    /// lookup: only the newest visa ever fills an empty place.
    #[test]
    fn test_a_late_bind_of_a_superseded_visa_does_not_restore_it() {
        let mut visa_table = VisaTable::new();
        visa_table
            .insert_visa(tcp_visa(7900, CLIENT, 0, SERVICE, 80))
            .unwrap();
        visa_table
            .insert_visa(tcp_visa(7901, CLIENT, 0, SERVICE, 80))
            .unwrap();
        visa_table.revoke(&asm_less_peer_table(), 7901).unwrap();

        assert_eq!(
            visa_table
                .bind(7900, binding_on(1, 10), SystemTime::now())
                .unwrap(),
            None
        );
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm_less_peer_table(),
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            None
        );
    }

    // ---- Visa expiry on every use (zl-zipline#274) ----

    /// The expiry of the PFT entry for `stream` on `link`, in milliseconds
    /// since the UNIX epoch.
    fn pft_expiry(asm: &Assembly, link: LinkId, stream: StreamId) -> Option<u64> {
        asm.peer_table
            .get(link)
            .unwrap()
            .pft
            .inspect(stream, |pep| pep.target().0)
    }

    /// zl-zipline#274 (D2): no stream is bound under a visa that has
    /// expired, from its last instant on, and the refusal records nothing.
    /// This covers a visa fetched by ID for a Stream ID Request as well: it
    /// is bound through the same function.
    #[test]
    fn test_bind_refuses_an_expired_visa() {
        let mut visa_table = VisaTable::new();
        let expires = UNIX_EPOCH + Duration::from_secs(1_000);
        let mut visa = tcp_visa(7600, CLIENT, 0, SERVICE, 80);
        visa.expires = expires; // built expiring then; never edited once held
        visa_table.insert_visa(visa).unwrap();

        assert!(matches!(
            visa_table.bind(7600, binding_on(1, 10), expires),
            Err(VisaTableError::Expired(7600))
        ));
        assert!(visa_table.bindings(7600).is_empty(), "nothing is recorded");

        // A millisecond earlier the same bind goes ahead.
        let just_before = expires - Duration::from_millis(1);
        assert_eq!(
            visa_table
                .bind(7600, binding_on(1, 10), just_before)
                .unwrap(),
            None
        );
        assert_eq!(visa_table.bindings(7600), &[binding_on(1, 10)]);
    }

    /// zl-zipline#274 (D2): a J11 commit onto a successor that has expired
    /// is refused, and nothing changes: the stream keeps its old target,
    /// visa and expiry. It then stops at the old visa's expiry.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_commit_supersede_refuses_an_expired_successor() {
        let (asm, link_a, link_b, tether) = bound_old_visa(7700);
        let mut visa_table = asm.visa_table.write().unwrap();
        let old_expiry = pft_expiry(&asm, link_a, tether);
        let new_expiry = SystemTime::now() + Duration::from_secs(1800);
        let mut new_visa = tcp_visa(7701, CLIENT, 0, SERVICE, 80);
        new_visa.expires = new_expiry;
        visa_table.insert_visa(new_visa).unwrap();

        let refused = visa_table.commit_supersede(
            &asm.peer_table,
            7700,
            7701,
            ForwardingEntry(link_a, tether),
            ForwardingEntry(link_b, 43),
            new_expiry,
        );

        assert!(matches!(refused, Err(VisaTableError::Expired(7701))));
        assert!(pft_entry(&asm, link_a, tether) == Some((ForwardingEntry(link_b, 42), 7700)));
        assert_eq!(pft_expiry(&asm, link_a, tether), old_expiry);
        assert_eq!(visa_table.bindings(7700).len(), 1, "the binding stays");
        assert!(visa_table.bindings(7701).is_empty());
    }

    /// zl-zipline#274 (D5): a J11 commit moves the stream's PFT entry onto
    /// the successor's expiry with its target, so a renewed stream forwards
    /// past the old visa's expiry, until the new one's.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_commit_supersede_moves_the_expiry() {
        let (asm, link_a, link_b, tether) = bound_old_visa(7710);
        let mut visa_table = asm.visa_table.write().unwrap();
        let new_expiry = SystemTime::now() + Duration::from_secs(7200);
        let mut new_visa = tcp_visa(7711, CLIENT, 0, SERVICE, 80);
        new_visa.expires = new_expiry;
        visa_table.insert_visa(new_visa).unwrap();
        assert_ne!(pft_expiry(&asm, link_a, tether), Some(unix_ms(new_expiry)));

        visa_table
            .commit_supersede(
                &asm.peer_table,
                7710,
                7711,
                ForwardingEntry(link_a, tether),
                ForwardingEntry(link_b, 43),
                SystemTime::now(),
            )
            .unwrap();

        assert!(pft_entry(&asm, link_a, tether) == Some((ForwardingEntry(link_b, 43), 7711)));
        assert_eq!(pft_expiry(&asm, link_a, tether), Some(unix_ms(new_expiry)));
    }

    // ---- The expiry sweep (zl-zipline#274, D3 and D4) ----

    /// The expiry of the held visa `visa_id`.
    fn held_expiry(visa_table: &VisaTable, visa_id: VisaId) -> SystemTime {
        visa_table.table[&visa_id].visa().expires
    }

    /// zl-zipline#274 (D3): at the ingress, where the stream enters from
    /// this Zode's own actor, the sweep ejects an expired visa at its
    /// expiry, and not a moment before. Its stream's ingress entry is
    /// handed back to be withdrawn from the actor, so its next packet
    /// binds afresh, and the expiry queue is drained.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_the_sweep_ejects_an_expired_ingress_visa_at_once() {
        let (asm, link_a, _link_b, tether) = bound_old_visa(7800);
        let mut visa_table = asm.visa_table.write().unwrap();
        let expires = held_expiry(&visa_table, 7800);

        let withdrawn =
            visa_table.handle_expirations(&asm.peer_table, expires - Duration::from_millis(1));
        assert!(withdrawn.is_empty());
        assert!(visa_table.contains(7800), "held until its expiry");

        let withdrawn = ingresses(visa_table.handle_expirations(&asm.peer_table, expires));
        assert!(withdrawn == vec![ForwardingEntry(link_a, tether)]);
        assert!(!visa_table.contains(7800));
        assert!(pft_entry(&asm, link_a, tether).is_none());
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm.peer_table,
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            None,
            "the lookup no longer answers it"
        );
        assert!(visa_table.timeout_queue.is_empty());
    }

    /// zl-zipline#274 (D4): a visa with a stream entering over a Zode link
    /// (transit, or egress from an upstream Zode) is held past its expiry
    /// for the stream-ID reuse grace. Its PFT slot stays occupied, so the
    /// stream ID is not handed to a new stream while the upstream may
    /// still send on it (the fast path drops those packets). After the
    /// grace it goes, and the queue is drained.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_the_sweep_keeps_an_expired_transit_visa_until_the_grace_passes() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));
        let upstream = add_dummy_peer_of_type(&asm, LinkType::NodeToNode, 1);
        let downstream = add_dummy_peer_of_type(&asm, LinkType::NodeToNode, 2);
        let expires = UNIX_EPOCH + Duration::from_secs(1_000);
        let mut visa_table = asm.visa_table.write().unwrap();
        visa_table
            .insert_visa(new_vsapi_visa_forward_only(7810, expires, next_hop_addr()))
            .unwrap();
        let egress = ForwardingEntry(downstream, 42);
        let tether = asm
            .peer_table
            .get(upstream)
            .unwrap()
            .pft
            .insert(PftPep::new(egress.clone(), 7810, expires))
            .unwrap();
        let ingress = ForwardingEntry(upstream, tether);
        visa_table
            .bind(
                7810,
                StreamBinding {
                    ingress: ingress.clone(),
                    egress,
                },
                before_the_expiry(),
            )
            .unwrap();

        let in_the_grace = expires + Duration::from_secs(1);
        assert!(
            visa_table
                .handle_expirations(&asm.peer_table, in_the_grace)
                .is_empty()
        );
        assert!(visa_table.contains(7810), "held for the grace");
        assert!(
            pft_entry(&asm, upstream, tether).is_some(),
            "the slot stays"
        );
        assert_eq!(visa_table.timeout_queue.len(), 1, "looked at again");

        let after_the_grace = expires + config::STREAM_ID_REUSE_GRACE + Duration::from_secs(1);
        let withdrawn = ingresses(visa_table.handle_expirations(&asm.peer_table, after_the_grace));
        assert!(withdrawn == vec![ingress]);
        assert!(!visa_table.contains(7810));
        assert!(pft_entry(&asm, upstream, tether).is_none());
        assert!(visa_table.timeout_queue.is_empty());
    }

    /// zl-zipline#274 (D3): a visa a J11 commit moved its stream off has no
    /// binding left, and the sweep ejects it at its expiry. The stream,
    /// now under its successor, is untouched and withdraws nothing.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_the_sweep_ejects_a_superseded_visa_with_no_binding_at_expiry() {
        let (asm, link_a, link_b, tether) = bound_old_visa(7820);
        let mut visa_table = asm.visa_table.write().unwrap();
        let old_expiry = held_expiry(&visa_table, 7820);
        let mut new_visa = tcp_visa(7821, CLIENT, 0, SERVICE, 80);
        new_visa.expires = old_expiry + Duration::from_secs(3600);
        visa_table.insert_visa(new_visa).unwrap();
        visa_table
            .commit_supersede(
                &asm.peer_table,
                7820,
                7821,
                ForwardingEntry(link_a, tether),
                ForwardingEntry(link_b, 43),
                SystemTime::now(),
            )
            .unwrap();

        let withdrawn = visa_table.handle_expirations(&asm.peer_table, old_expiry);

        assert!(withdrawn.is_empty());
        assert!(!visa_table.contains(7820));
        assert!(visa_table.contains(7821));
        assert!(pft_entry(&asm, link_a, tether) == Some((ForwardingEntry(link_b, 43), 7821)));
        assert_eq!(
            visa_table
                .match_traffic(
                    &asm.peer_table,
                    &client_to_service(),
                    false,
                    SystemTime::now()
                )
                .0,
            Some(7821)
        );
        assert_eq!(visa_table.timeout_queue.len(), 1, "only the successor's");
    }

    // ---- Stream-ID quarantine on every removal path (zl-zipline#282) ----

    /// zl-zipline#282: the stream `stream` on `link` was removed and its
    /// slot is in quarantine: the stream is gone, its ID is the one slot
    /// quarantined on the link, and the next stream bound on the link
    /// gets another ID.
    fn assert_quarantined(asm: &Assembly, link: LinkId, stream: StreamId) {
        let peer = asm.peer_table.get(link).unwrap();
        assert!(pft_entry(asm, link, stream).is_none(), "the stream is gone");
        assert_eq!(peer.pft.quarantined_len(), 1, "its slot is quarantined");
        assert_ne!(
            peer.pft.vacant_entry().unwrap().key(),
            stream,
            "the ID is not handed out again"
        );
    }

    /// zl-zipline#282: a revocation quarantines the stream's ID.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_revoke_quarantines_the_stream_id() {
        let (asm, link_a, _link_b, tether) = bound_old_visa(7900);
        let mut visa_table = asm.visa_table.write().unwrap();

        visa_table.revoke(&asm.peer_table, 7900).unwrap();

        assert_quarantined(&asm, link_a, tether);
    }

    /// zl-zipline#282: the match that finds a visa expired and ejects it
    /// (zl-zipline#271) quarantines the stream's ID.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_the_match_eject_quarantines_the_stream_id() {
        let mut expired = tcp_visa(7910, CLIENT, 0, SERVICE, 80);
        expired.expires = ALREADY_EXPIRED;
        let (asm, link_a, _link_b, tether) = bound_visa(expired);
        let mut visa_table = asm.visa_table.write().unwrap();

        let (matched, _withdrawn) = visa_table.match_traffic(
            &asm.peer_table,
            &client_to_service(),
            false,
            SystemTime::now(),
        );

        assert_eq!(matched, None);
        assert_quarantined(&asm, link_a, tether);
    }

    /// zl-zipline#282: the expiry sweep frees a visa whose stream enters
    /// from this Zode's own actor at its expiry (D3), and quarantines the
    /// stream's ID.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_the_expiry_sweep_quarantines_the_stream_id() {
        let (asm, link_a, _link_b, tether) = bound_old_visa(7920);
        let mut visa_table = asm.visa_table.write().unwrap();
        let expires = held_expiry(&visa_table, 7920);

        visa_table.handle_expirations(&asm.peer_table, expires);

        assert!(!visa_table.contains(7920));
        assert_quarantined(&asm, link_a, tether);
    }

    /// zl-zipline#282: losing one link revokes a visa with a stream on
    /// another, surviving link (F3), and quarantines that stream's ID.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_revoke_for_link_quarantines_the_surviving_link_stream_id() {
        let (asm, link_a, link_b, tether) = bound_old_visa(7930);
        let mut visa_table = asm.visa_table.write().unwrap();

        visa_table.revoke_for_link(link_b, &asm.peer_table);

        assert!(!visa_table.contains(7930));
        assert_quarantined(&asm, link_a, tether);
    }

    /// zl-zipline#282: a J11 rebind finds a stream through its binding,
    /// and a removal drops the binding before it quarantines the entry,
    /// so a quarantined entry is never rebound.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_a_quarantined_stream_is_never_rebound() {
        let (asm, link_a, link_b, tether) = bound_old_visa(7940);
        let mut visa_table = asm.visa_table.write().unwrap();
        let mut new_visa = tcp_visa(7941, CLIENT, 0, SERVICE, 80);
        new_visa.expires = held_expiry(&visa_table, 7940) + Duration::from_secs(3600);
        visa_table.insert_visa(new_visa).unwrap();
        visa_table.revoke(&asm.peer_table, 7940).unwrap();

        let rebound = visa_table.commit_supersede(
            &asm.peer_table,
            7940,
            7941,
            ForwardingEntry(link_a, tether),
            ForwardingEntry(link_b, 43),
            SystemTime::now(),
        );

        assert!(rebound.is_err());
        assert_quarantined(&asm, link_a, tether);
    }

    #[test]
    fn test_match_traffic() {
        let mut builder = TestAssemblyBuilder::new();
        builder.visa_table = Some(VisaTable::new());
        let asm = Arc::new(create_assembly(builder));

        let mut visa_table = asm.visa_table.write().unwrap();

        let client1_addr: Ipv6Addr = "fd5a:5052:8::1".parse().unwrap();
        let client2_addr: Ipv6Addr = "fd5a:5052:8::2".parse().unwrap();
        let service_addr: Ipv6Addr = "fd5a:5052:8::10".parse().unwrap();

        let expires_ms = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
            + Duration::from_millis(10000))
        .as_millis() as i64;

        let visa1 = make_tcp_visa(1000, &client1_addr, 0, &service_addr, 80, 100, expires_ms);
        let visa2 = make_tcp_visa(1001, &client2_addr, 0, &service_addr, 80, 100, expires_ms);
        let v1 = new_vsapi_visa_tcp_default(12345, never_expires());
        let _ = visa_table.insert_visa(v1);

        let vid = visa_table.insert_visa(visa1).unwrap();
        assert_eq!(vid, 1000);
        let vid = visa_table.insert_visa(visa2).unwrap();
        assert_eq!(vid, 1001);

        let traffic = FiveTuple {
            src_address: IpAddress::new_from_std_v6(&client1_addr),
            dst_address: IpAddress::new_from_std_v6(&service_addr),
            l3_type: L3Type::Ipv6,
            l4_protocol: ip_number::TCP,
            src_port: 20345,
            dst_port: 80,
        };
        let matched = visa_table
            .match_traffic(&asm.peer_table, &traffic, false, SystemTime::now())
            .0;
        assert!(matched.is_some());
        assert_eq!(matched.unwrap(), 1000);
    }

    // ---- The role of a visa chosen for a new flow (zl-zipline#384) ----

    use vsapi_types::EndpointT;

    /// [tcp_visa] as a reply visa.
    fn tcp_reply_visa(
        visa_id: VisaId,
        src: &str,
        src_port: u16,
        dst: &str,
        dst_port: u16,
    ) -> vsapi_types::Visa {
        with_role(
            tcp_visa(visa_id, src, src_port, dst, dst_port),
            EndpointT::Server,
        )
    }

    /// The flow CLIENT:80 -> SERVICE:22 over TCP. Both [requests_to_22] and
    /// [replies_from_80] admit it.
    fn from_80_to_22() -> FiveTuple {
        FiveTuple {
            src_port: 80,
            ..tcp_tuple(CLIENT, SERVICE, 22)
        }
    }

    /// A request visa CLIENT:any -> SERVICE:22.
    fn requests_to_22(visa_id: VisaId) -> vsapi_types::Visa {
        tcp_visa(visa_id, CLIENT, 0, SERVICE, 22)
    }

    /// A reply visa CLIENT:80 -> SERVICE:any.
    fn replies_from_80(visa_id: VisaId) -> vsapi_types::Visa {
        tcp_reply_visa(visa_id, CLIENT, 80, SERVICE, 0)
    }

    /// The visa `visa_table` answers for a new flow, on a Zode with no peers.
    fn matched(
        visa_table: &mut VisaTable,
        five_tuple: &FiveTuple,
        opening: bool,
    ) -> Option<VisaId> {
        visa_table
            .match_traffic(
                &asm_less_peer_table(),
                five_tuple,
                opening,
                SystemTime::now(),
            )
            .0
    }

    /// When a request visa and a reply visa both match, the request visa
    /// wins, whichever came first and whichever has the higher ID, also after
    /// a rebuild of the lookup.
    #[test]
    fn test_a_request_visa_wins_over_a_reply_visa() {
        for visas in [
            [requests_to_22(8000), replies_from_80(8001)],
            [replies_from_80(8001), requests_to_22(8000)],
            [requests_to_22(8001), replies_from_80(8000)],
            [replies_from_80(8000), requests_to_22(8001)],
        ] {
            let request = visas
                .iter()
                .find(|visa| visa.dock_pep.as_ref().unwrap().is_request())
                .unwrap()
                .issuer_id;
            let mut visa_table = VisaTable::new();
            for visa in visas {
                visa_table.insert_visa(visa).unwrap();
            }
            for opening in [true, false] {
                assert_eq!(
                    matched(&mut visa_table, &from_80_to_22(), opening),
                    Some(request)
                );
            }
            visa_table.rebuild_lookup_table();
            for opening in [true, false] {
                assert_eq!(
                    matched(&mut visa_table, &from_80_to_22(), opening),
                    Some(request)
                );
            }
        }
    }

    /// With only a reply visa held, a packet that opens a TCP connection
    /// finds nothing, and any other packet of the flow finds it. A visa with
    /// no role counts as a reply visa.
    #[test]
    fn test_an_opening_packet_never_finds_a_reply_visa() {
        for endpoint in [EndpointT::Server, EndpointT::Any] {
            let mut visa_table = VisaTable::new();
            visa_table
                .insert_visa(with_role(replies_from_80(8010), endpoint))
                .unwrap();

            assert_eq!(matched(&mut visa_table, &from_80_to_22(), true), None);
            assert_eq!(
                matched(&mut visa_table, &from_80_to_22(), false),
                Some(8010)
            );
        }
    }

    /// An expired request visa is ejected by the match, which then finds the
    /// live reply visa, unless the packet opens a connection.
    #[test]
    fn test_an_expired_request_visa_gives_way_to_a_reply_visa() {
        for (opening, expected) in [(false, Some(8021)), (true, None)] {
            let mut visa_table = VisaTable::new();
            let mut expired = requests_to_22(8020);
            expired.expires = ALREADY_EXPIRED;
            visa_table.insert_visa(expired).unwrap();
            visa_table.insert_visa(replies_from_80(8021)).unwrap();

            assert_eq!(
                matched(&mut visa_table, &from_80_to_22(), opening),
                expected
            );
            assert!(!visa_table.contains(8020), "ejected");
            assert!(visa_table.contains(8021));
        }
    }

    /// ICMP visas have no role and are looked up with the requests: one is
    /// never a reply visa.
    #[test]
    fn test_an_icmp_visa_is_not_a_reply_visa() {
        let mut visa = tcp_visa(8030, CLIENT, 0, SERVICE, 0);
        visa.dock_pep.as_mut().unwrap().pep =
            vsapi_types::DockPepType::ICMP(vsapi_types::IcmpPep::new(128, 0));
        let mut visa_table = VisaTable::new();
        visa_table.insert_visa(visa).unwrap();
        assert!(!visa_table.get(8030).unwrap().is_reply());

        let echo_request = FiveTuple {
            l4_protocol: ip_number::IPV6_ICMP,
            src_port: 128,
            ..tcp_tuple(CLIENT, SERVICE, 0)
        };
        assert_eq!(matched(&mut visa_table, &echo_request, false), Some(8030));
    }

    /// Two visas of the same role that both match a flow, one with an exact
    /// port and one with a wildcard: the one with the higher ID, which the
    /// visa service issued later, is chosen, in every insert order and after
    /// a rebuild.
    #[test]
    fn test_overlapping_visas_of_one_role_are_chosen_by_id() {
        let exact = |id| tcp_visa(id, CLIENT, 20345, SERVICE, 80);
        let wildcard = |id| tcp_visa(id, CLIENT, 0, SERVICE, 80);
        for visas in [
            [exact(8040), wildcard(8041)],
            [wildcard(8041), exact(8040)],
            [exact(8041), wildcard(8040)],
            [wildcard(8040), exact(8041)],
        ] {
            let mut visa_table = VisaTable::new();
            for visa in visas {
                visa_table.insert_visa(visa).unwrap();
            }
            for _ in 0..8 {
                assert_eq!(
                    matched(&mut visa_table, &client_to_service(), true),
                    Some(8041)
                );
                visa_table.rebuild_lookup_table();
            }
        }
    }

    /// Two visas with the same exact five-tuple but different roles never
    /// supersede one another, in either insert order: each keeps its own
    /// streams and its own place in the lookup, and removing one leaves the
    /// other.
    #[test]
    fn test_visas_of_different_roles_never_supersede_one_another() {
        let request = || tcp_visa(8050, CLIENT, 20345, SERVICE, 80);
        let reply = || tcp_reply_visa(8051, CLIENT, 20345, SERVICE, 80);
        for (first, second) in [(request(), reply()), (reply(), request())] {
            for removed in [8050, 8051] {
                let (first_id, second_id) = (first.issuer_id, second.issuer_id);
                let mut visa_table = VisaTable::new();
                visa_table.insert_visa(first.clone()).unwrap();
                visa_table
                    .bind(first_id, binding_on(1, 10), SystemTime::now())
                    .unwrap();

                let (_, superseded) = visa_table.insert_superseding(second.clone()).unwrap();

                assert!(superseded.is_empty(), "no stream changes role");
                assert!(visa_table.superseded_bindings(second_id).is_empty());
                assert_eq!(visa_table.successor_of(first_id), None);
                assert_eq!(visa_table.successor_of(second_id), None);
                assert!(visa_table.is_current(first_id) && visa_table.is_current(second_id));
                let successor = visa_table
                    .bind(second_id, binding_on(1, 11), SystemTime::now())
                    .unwrap();
                assert_eq!(successor, None);
                assert_eq!(visa_table.bindings(first_id), &[binding_on(1, 10)]);
                assert_eq!(
                    matched(&mut visa_table, &client_to_service(), true),
                    Some(8050)
                );

                visa_table.revoke(&asm_less_peer_table(), removed).unwrap();
                let (opening, not_opening) = match removed {
                    8050 => (None, Some(8051)),
                    _ => (Some(8050), Some(8050)),
                };
                assert_eq!(
                    matched(&mut visa_table, &client_to_service(), true),
                    opening
                );
                assert_eq!(
                    matched(&mut visa_table, &client_to_service(), false),
                    not_opening
                );
            }
        }
    }

    /// J11 is the same for both roles: a newer visa with the same five-tuple
    /// and role supersedes a bound one, the lookup moves only on the commit,
    /// and the commit moves the stream.
    #[tokio::test] // tokio: create_dummy_peer_state spawns a dummy task
    async fn test_a_visa_supersedes_one_of_its_own_role() {
        for endpoint in [EndpointT::Client, EndpointT::Server] {
            let visa = |id| with_role(tcp_visa(id, CLIENT, 0, SERVICE, 80), endpoint.clone());
            let (asm, link_a, link_b, tether) = bound_visa(visa(8060));
            let ingress = ForwardingEntry(link_a, tether);
            let mut visa_table = asm.visa_table.write().unwrap();

            let (_, superseded) = visa_table.insert_superseding(visa(8061)).unwrap();
            assert!(superseded == vec![(8060, ingress.clone())]);
            assert_eq!(visa_table.successor_of(8060), Some(8061));
            assert_eq!(
                matched(&mut visa_table, &client_to_service(), false),
                Some(8060)
            );

            visa_table
                .commit_supersede(
                    &asm.peer_table,
                    8060,
                    8061,
                    ingress,
                    ForwardingEntry(link_b, 43),
                    SystemTime::now(),
                )
                .unwrap();
            assert_eq!(
                matched(&mut visa_table, &client_to_service(), false),
                Some(8061)
            );
            assert!(pft_entry(&asm, link_a, tether) == Some((ForwardingEntry(link_b, 43), 8061)));
        }
    }
}
