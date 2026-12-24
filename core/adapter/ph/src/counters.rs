//! Atomic performance counters.

use enum_map::{Enum, EnumMap};
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

// Counters used in the fastpath
pub type FastpathCounters = EnumMap<FastpathCounterType, Counter>;
pub type ManagementCounters = EnumMap<ManagementCounterType, Counter>;

/// Struct of the system's performance counters. Broken into
/// counters used in fastpath and those used for management
// TODO the only way I could figure out to allow the fastpaths
// to be able to push a new FastpathCounters to the asm was
// to make fastpaths a mutex, but it is less efficient, and I
// don't think it is necessary, but had to do to appease the compiler
#[derive(Default)]
pub struct Counters {
    pub fastpaths: Mutex<Vec<FastpathCounters>>,
    pub management: ManagementCounters,
}

/// Implement counter type. Uses Atomic values, ensuring saftey for values in
/// multi-thread environment.
pub struct Counter {
    number: AtomicU64,
}

#[allow(dead_code)]
impl Counter {
    pub fn new() -> Self {
        Self {
            number: AtomicU64::new(0),
        }
    }

    pub fn reset(&self) {
        self.number.store(0, Ordering::Relaxed);
    }

    pub fn set(&self, value: u64) {
        self.number.store(value, Ordering::Relaxed);
    }

    pub fn increment(&self) {
        self.number.fetch_add(1, Ordering::Relaxed);
    }

    pub fn decrement(&self) {
        self.number.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn increase_by(&self, amount: u64) {
        self.number.fetch_add(amount, Ordering::Relaxed);
    }

    pub fn decrease_by(&self, amount: u64) {
        self.number.fetch_sub(amount, Ordering::Relaxed);
    }

    pub fn get_count(&self) -> u64 {
        self.number.load(Ordering::Relaxed)
    }
}

impl Default for Counter {
    fn default() -> Self {
        Self::new()
    }
}
#[derive(Debug, Enum, Copy, Clone, Eq, Hash, PartialEq)]
pub enum FastpathCounterType {
    InPacksRec,
    InPacksDrop,
    InPacksSent,
    OutPacksRec,
    OutPacksDrop,
    OutPacksSent,
    RequeuedPacketsReceived,
    MgmtPacketsSent,
    InCapPacksWrite,
    OutCapPacksWrite,
    InCapPacksDrop,
    OutCapPacksDrop,
    InCapPacksFilt,
    OutCapPacksFilt,
    DroppedOversize,

    QueueBackpressure,
    DroppedAwaitingBind,

    DispatchedToMgmt, // exited fastpath from substrate ingress, sent to mgmt
    ActorSlowpath,    // exited fastpath from actor output, sent to mgmt

    UnknownPeer,
    PeerRemoved,

    UnknownZpi,
    MicvFailure,
    BadChecksum,
    DecryptionFailure,
    EncryptionFailure,
    UnknownStreamId,
    BadStructure,
    ClassifierMismatch, // the packet does not match its stream's classifier (zl-zipline#283)
    ReplyStreamTcpOpening, // a packet that opens a TCP connection, on a stream for replies (zl-zipline#384)
    ReplyStreamUdpUnrequested, // a UDP packet that answers no request, on a stream for replies (zl-zipline#384)
    OtherError,

    TtlExpired,
    VisaExpired, // the stream's visa has expired (zl-zipline#274)

    // ZBOLT, the NAT traversal protocol on the ZDP socket (docs/ZBOLT.md)
    ZboltPunchesSent,
    ZboltPunchesReceived,
    ZboltDroppedMalformed,
    ZboltDroppedUnknownType,
    ZboltEgressRefused, // a ZBOLT egress packet that is not a ZBOLT message
    ZboltProbesReceived,
    ZboltProbeRepliesReceived,
    ZboltProbesSent,
    ZboltProbeRepliesSent,
    ZboltProbesDroppedBudget, // over the probe budget, or a full replay cache
    ZboltProbesDroppedBadTag, // no key it could be under, a bad tag, or (a reply) the wrong source
    ZboltProbesDroppedReplay, // a nonce already answered, or not awaited
    ZboltLanCandidatesVerified,

    #[cfg(debug_assertions)]
    ActorPacketsOutOfOrder,
}
/// Allows for easy access to name of each counter as well as index in
/// counters array
#[derive(Debug, Enum, Copy, Clone, Eq, Hash, PartialEq)]
pub enum ManagementCounterType {
    QueueBackpressure,
    DroppedAwaitingBind,
    DroppedNop,           // normal, not an error drop
    DroppedTooOld,        // "old" management packet received (possible duplicate)
    DroppedTooNew,        // "too new" management packet received (likely protocol error)
    DroppedDuplicate,     // duplicate management packet detected
    DroppedNoSA,          // no security association on link
    InternalRoutingError, // a packet ended up somewhere it shouldn't have due to a coding error

    BadMgmtResponse,
    UnknownTransaction,
    OutOfOrderPacket, // out-of-order management packet detected (and processed)
    ResentPacket,

    UnknownPeer,
    PeerRemoved,
    PeerHandshakeSuccess,
    PeerHandshakeFailure,
    ActorAuthorizationSuccess,
    ActorAuthorizationRejected,
    ActorAuthorizationRetry,

    // RFC 6.5 § 8.2.1
    SequenceError,
    UnknownType,
    BadStructure,
    OtherError,

    VisaRequested,
    VisaByIdRequested,
    VisaRequestSuccess,
    VisaRequestDenied,
    VisaRequestError,

    /// J11 (zl-zipline#252): a live stream could not be moved onto the
    /// visa that supersedes its own, and stays on the old visa.
    RebindFailed,
    /// A bootstrap-visa hand-off (ZDP 146) refused (zl-zipline#252, J4).
    BootstrapHandoffRefused,
    /// A `Stream ID Request` from a Zode link answered with an error, for
    /// any reason: not from the visa's previous hop (gap 7,
    /// zl-zipline#253), an F2 guard, no visa or no egress, a visa denial,
    /// or a pending bind whose next hop was lost (rule 9). The log line of
    /// each refusal names its reason.
    StreamIdRequestRejected,

    // Zode handshakes (zl-zipline#291, #286; docs/ZDP.md, "Keying")
    /// A first Zode handshake message without a valid check, answered with
    /// a check reply and nothing else. A reply the egress queue has no room
    /// for counts as `QueueBackpressure` instead.
    ZodeCheckReplySent,
    /// A checked first Zode handshake message refused because its source
    /// already has `MAX_HALF_OPEN_ZODE_LINKS_PER_SOURCE` links keying.
    ZodeHalfOpenCapRefused,
    /// A checked first Zode handshake message dropped because a link from
    /// its address is already keying.
    ZodeHandshakeAlreadyKeying,
    /// A check reply this dialer did not answer: not for its own first
    /// message, not while waiting for the reply, or over the per-attempt
    /// limit.
    ZodeCheckReplyIgnored,
    /// A handshake message that could not be read, dropped while the
    /// handshake goes on.
    KmMessageUnreadable,
}

impl FastpathCounterType {
    pub fn name(&self) -> &'static str {
        match *self {
            // Basic RX/TX
            Self::InPacksRec => "Inbound Packets Received",
            Self::InPacksDrop => "Inbound Packets Dropped",
            Self::InPacksSent => "Inbound Packets Sent",
            Self::OutPacksRec => "Outbound Packets Received",
            Self::RequeuedPacketsReceived => "Requeued Packets Received",
            Self::MgmtPacketsSent => "Mgmt Packets Sent",
            Self::OutPacksDrop => "Outbound Packets Dropped",
            Self::OutPacksSent => "Outbound Packets Sent",
            Self::InCapPacksWrite => "Inbound Capture Packets Written",
            Self::OutCapPacksWrite => "Outbound Capture Packets Written",
            Self::InCapPacksDrop => "Inbound Capture Packets Dropped",
            Self::OutCapPacksDrop => "Outbound Capture Packets Dropped",
            Self::InCapPacksFilt => "Inbound Capture Packets Filtered",
            Self::OutCapPacksFilt => "Outbound Capture Packets Filtered",
            Self::DroppedOversize => "Inbound Oversize Packets Dropped",

            // Packet drops
            Self::QueueBackpressure => "Fastpath QueueBackpressure",
            Self::DroppedAwaitingBind => "Fastpath Dropped Awaiting Bind",

            // Management packets
            Self::DispatchedToMgmt => "Dispatched to Management",
            Self::ActorSlowpath => "Actor Slowpath",

            // Peer operation failures
            Self::UnknownPeer => "Fastpath Unknown Peer",
            Self::PeerRemoved => "Fastpath Peer Removed",

            // § 8.2.1 ZDP errors
            Self::UnknownZpi => "Unknown ZPI",
            Self::MicvFailure => "MICV Failure",
            Self::BadChecksum => "Bad Checksum",
            Self::DecryptionFailure => "Decryption Failure",
            Self::EncryptionFailure => "Encryption Failure",
            Self::UnknownStreamId => "Unknown Stream ID",
            Self::BadStructure => "Fastpath Bad Structure",
            Self::ClassifierMismatch => "Classifier Mismatch",
            Self::ReplyStreamTcpOpening => "TCP Openings Dropped (Reply Stream)",
            Self::ReplyStreamUdpUnrequested => "Unrequested UDP Dropped (Reply Stream)",
            Self::OtherError => "Fastpath Other Error",

            Self::TtlExpired => "TTL Reached 0",
            Self::VisaExpired => "Visa Expired",

            // ZBOLT
            Self::ZboltPunchesSent => "ZBOLT Punches Sent",
            Self::ZboltPunchesReceived => "ZBOLT Punches Received",
            Self::ZboltDroppedMalformed => "ZBOLT Packets Dropped (Malformed)",
            Self::ZboltDroppedUnknownType => "ZBOLT Packets Dropped (Unknown Type)",
            Self::ZboltEgressRefused => "ZBOLT Egress Refused",
            Self::ZboltProbesReceived => "ZBOLT Probes Received",
            Self::ZboltProbeRepliesReceived => "ZBOLT Probe Replies Received",
            Self::ZboltProbesSent => "ZBOLT Probes Sent",
            Self::ZboltProbeRepliesSent => "ZBOLT Probe Replies Sent",
            Self::ZboltProbesDroppedBudget => "ZBOLT Probes Dropped (Budget)",
            Self::ZboltProbesDroppedBadTag => "ZBOLT Probes Dropped (Bad Tag)",
            Self::ZboltProbesDroppedReplay => "ZBOLT Probes Dropped (Replay)",
            Self::ZboltLanCandidatesVerified => "ZBOLT LAN Candidates Verified",

            #[cfg(debug_assertions)]
            Self::ActorPacketsOutOfOrder => "Actor Packets Out-Of-Order",
        }
    }
}

impl ManagementCounterType {
    pub fn name(&self) -> &'static str {
        match *self {
            // Packet drops
            Self::QueueBackpressure => "Management QueueBackpressure",
            Self::DroppedAwaitingBind => "Management Dropped Awaiting Bind",
            Self::DroppedTooOld => "Dropped Too Old",
            Self::DroppedTooNew => "Dropped Too New",
            Self::DroppedDuplicate => "Dropped Duplicate",
            Self::DroppedNop => "Dropped No Operation",
            Self::DroppedNoSA => "Dropped No Security Association",
            Self::InternalRoutingError => "Internal Routing Error",

            // Management packets
            Self::BadMgmtResponse => "Bad Management Response",
            Self::UnknownTransaction => "Unknown Transaction",
            Self::OutOfOrderPacket => "Out Of Order Packet",
            Self::ResentPacket => "Resent Packet",

            // Peer operation failures
            Self::UnknownPeer => "Management Unknown Peer",
            Self::PeerRemoved => "Management Peer Removed",
            Self::PeerHandshakeSuccess => "Peer Handshake Success",
            Self::PeerHandshakeFailure => "Peer Handshake Failure",
            Self::ActorAuthorizationSuccess => "Actor Authorization Success",
            Self::ActorAuthorizationRejected => "Actor Authorization Rejected",
            Self::ActorAuthorizationRetry => "Actor Authorization Retry",

            // § 8.2.1 ZDP errors
            Self::SequenceError => "Sequence Error",
            Self::UnknownType => "Unknown Type",
            Self::BadStructure => "Management Bad Structure",
            Self::OtherError => "Management Other Error",

            // Visa counters (Node only)
            Self::VisaRequested => "Visa Requested",
            Self::VisaByIdRequested => "Visa By Id Requested",
            Self::VisaRequestSuccess => "Visa Request Success",
            Self::VisaRequestDenied => "Visa Request Denied",
            Self::VisaRequestError => "Visa Request Error",
            Self::RebindFailed => "Rebind Failed",
            Self::BootstrapHandoffRefused => "Bootstrap Hand-offs Refused",
            Self::StreamIdRequestRejected => "Stream ID Request Rejected",

            // Zode handshakes
            Self::ZodeCheckReplySent => "Zode Check Replies Sent",
            Self::ZodeHalfOpenCapRefused => "Zode Handshakes Refused by Per-Source Cap",
            Self::ZodeHandshakeAlreadyKeying => "Zode Handshakes Already Keying",
            Self::ZodeCheckReplyIgnored => "Zode Check Replies Ignored",
            Self::KmMessageUnreadable => "Unreadable Handshake Messages Dropped",
        }
    }
}
impl fmt::Display for FastpathCounterType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

impl fmt::Display for ManagementCounterType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name())
    }
}

// TODO could also impl aggregate as a function of Counters
pub trait Aggregate {
    fn aggregate(&self, batches: &FastpathCounters);
}

impl Aggregate for FastpathCounters {
    fn aggregate(&self, batches: &FastpathCounters) {
        for (key, value) in batches.iter() {
            self[key].increase_by(value.get_count())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_get_count() {
        let counter = Counter::new();
        assert_eq!(counter.get_count(), 0);
    }

    #[test]
    fn test_set() {
        let counter = Counter::new();
        counter.set(10);
        assert_eq!(counter.get_count(), 10);
    }

    #[test]
    fn test_increment() {
        let counter = Counter::new();
        counter.set(10);
        counter.increment();
        assert_eq!(counter.get_count(), 11);
        counter.increment();
        assert_eq!(counter.get_count(), 12);
    }

    #[test]
    fn test_decrement() {
        let counter = Counter::new();
        counter.set(10);
        counter.decrement();
        assert_eq!(counter.get_count(), 9);
        counter.decrement();
        assert_eq!(counter.get_count(), 8);
    }

    #[test]
    fn test_reset() {
        let counter = Counter::new();
        counter.set(7543);
        assert_eq!(counter.get_count(), 7543);
        counter.reset();
        assert_eq!(counter.get_count(), 0);
    }

    #[test]
    fn test_increase() {
        let counter = Counter::new();
        assert_eq!(counter.get_count(), 0);
        counter.increase_by(653546);
        assert_eq!(counter.get_count(), 653546);
    }

    #[test]
    fn test_decrease() {
        let counter = Counter::new();
        counter.set(975467);
        assert_eq!(counter.get_count(), 975467);
        counter.decrease_by(4543);
        assert_eq!(counter.get_count(), 970924);
    }

    #[test]
    fn test_aggregate_increment() {
        let counters: Counters = Default::default();
        counters
            .fastpaths
            .lock()
            .unwrap()
            .push(FastpathCounters::default());

        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].get_count(),
            0
        );

        let mut counters_batch: FastpathCounters = Default::default();
        counters_batch[FastpathCounterType::InPacksRec].increment();
        assert_eq!(
            counters_batch[FastpathCounterType::InPacksRec].get_count(),
            1
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].get_count(),
            0
        );

        counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].increment();
        counters.fastpaths.lock().unwrap()[0].aggregate(&counters_batch);
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].get_count(),
            2
        );
        assert_eq!(
            counters_batch[FastpathCounterType::InPacksRec].get_count(),
            1
        );

        counters_batch.clear();
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].get_count(),
            2
        );
        assert_eq!(
            counters_batch[FastpathCounterType::InPacksRec].get_count(),
            0
        );
    }

    #[test]
    fn test_aggregate_increase_by() {
        let counters: Counters = Default::default();
        counters
            .fastpaths
            .lock()
            .unwrap()
            .push(FastpathCounters::default());
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].get_count(),
            0
        );

        let mut counters_batch: FastpathCounters = Default::default();
        counters_batch[FastpathCounterType::InPacksRec].increase_by(53);
        assert_eq!(
            counters_batch[FastpathCounterType::InPacksRec].get_count(),
            53
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].get_count(),
            0
        );

        counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].increase_by(654);
        counters.fastpaths.lock().unwrap()[0].aggregate(&counters_batch);
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].get_count(),
            707
        );
        assert_eq!(
            counters_batch[FastpathCounterType::InPacksRec].get_count(),
            53
        );

        counters_batch.clear();
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].get_count(),
            707
        );
        assert_eq!(
            counters_batch[FastpathCounterType::InPacksRec].get_count(),
            0
        );
    }

    #[test]
    fn test_aggregate_multiples() {
        let counters: Counters = Default::default();
        counters
            .fastpaths
            .lock()
            .unwrap()
            .push(FastpathCounters::default());
        let mut counters_batch: FastpathCounters = Default::default();

        counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].increase_by(2);
        counters.fastpaths.lock().unwrap()[0][FastpathCounterType::QueueBackpressure]
            .increase_by(8);
        counters.fastpaths.lock().unwrap()[0][FastpathCounterType::DispatchedToMgmt]
            .increase_by(75);
        counters.fastpaths.lock().unwrap()[0][FastpathCounterType::UnknownZpi].increase_by(4);
        counters.fastpaths.lock().unwrap()[0][FastpathCounterType::TtlExpired].increase_by(2);
        counters.management[ManagementCounterType::QueueBackpressure].increase_by(432);
        counters.management[ManagementCounterType::UnknownTransaction].increase_by(54);

        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].get_count(),
            2
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::QueueBackpressure]
                .get_count(),
            8
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::DispatchedToMgmt]
                .get_count(),
            75
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::UnknownZpi].get_count(),
            4
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::TtlExpired].get_count(),
            2
        );
        assert_eq!(
            counters.management[ManagementCounterType::QueueBackpressure].get_count(),
            432
        );
        assert_eq!(
            counters.management[ManagementCounterType::UnknownTransaction].get_count(),
            54
        );

        counters_batch[FastpathCounterType::DroppedOversize].increase_by(28);
        counters_batch[FastpathCounterType::QueueBackpressure].increase_by(12);
        counters_batch[FastpathCounterType::DispatchedToMgmt].increase_by(65);
        counters_batch[FastpathCounterType::UnknownPeer].increase_by(4);
        counters_batch[FastpathCounterType::OtherError].increase_by(1);

        assert_eq!(
            counters_batch[FastpathCounterType::DroppedOversize].get_count(),
            28
        );
        assert_eq!(
            counters_batch[FastpathCounterType::QueueBackpressure].get_count(),
            12
        );
        assert_eq!(
            counters_batch[FastpathCounterType::DispatchedToMgmt].get_count(),
            65
        );
        assert_eq!(
            counters_batch[FastpathCounterType::UnknownPeer].get_count(),
            4
        );
        assert_eq!(
            counters_batch[FastpathCounterType::OtherError].get_count(),
            1
        );

        counters.fastpaths.lock().unwrap()[0].aggregate(&counters_batch);
        counters_batch.clear();

        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::InPacksRec].get_count(),
            2
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::QueueBackpressure]
                .get_count(),
            20
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::DispatchedToMgmt]
                .get_count(),
            140
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::UnknownZpi].get_count(),
            4
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::TtlExpired].get_count(),
            2
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::DroppedOversize].get_count(),
            28
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::UnknownPeer].get_count(),
            4
        );
        assert_eq!(
            counters.fastpaths.lock().unwrap()[0][FastpathCounterType::OtherError].get_count(),
            1
        );
        assert_eq!(
            counters.management[ManagementCounterType::QueueBackpressure].get_count(),
            432
        );
        assert_eq!(
            counters.management[ManagementCounterType::UnknownTransaction].get_count(),
            54
        );
        assert_eq!(
            counters_batch[FastpathCounterType::DroppedOversize].get_count(),
            0
        );
        assert_eq!(
            counters_batch[FastpathCounterType::QueueBackpressure].get_count(),
            0
        );
        assert_eq!(
            counters_batch[FastpathCounterType::DispatchedToMgmt].get_count(),
            0
        );
        assert_eq!(
            counters_batch[FastpathCounterType::UnknownPeer].get_count(),
            0
        );
        assert_eq!(
            counters_batch[FastpathCounterType::OtherError].get_count(),
            0
        );
    }
}
