//! Adapter lookup tables
//!
//! These tables hold the state of all tethers on an adapter, outbound (ELT) or inbound (DLT).
//!
//! RFC 6.5 § 5.1

#![allow(dead_code)]

use crate::defs::FiveTuple;
use crate::mgmt::txn_mgr::TxnHandle;
use crate::packet::Packet;
use crate::slot_ids::SlotIds;
use crate::tc;
use crate::zdp;
use cslab::{RcuCslab, RcuCslabReader};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry as DashMapEntry;
use dashmap::mapref::one::Ref as DashMapRef;
use rcu::{RcuBox, RcuCslabEntryGuard};
use std::sync::Mutex;
use zpr::packet_info::{CompressionMode, StreamId};

const DOCK_LOOKUP_TABLE_SIZE: usize = 1 << 20; // 1 million

pub struct EltPep {
    pub compression_mode: CompressionMode,
    /// Whether the stream is bound under a visa for requests
    /// ([tc::Ip5TupleTc::is_request]).
    pub is_request: bool,
    pub tether_id: StreamId,
    pub a2a_shared_secret: Option<x25519_dalek::SharedSecret>,
    pub a2a_micv_key: Option<[u8; blake3::KEY_LEN]>,
}

impl EltPep {
    /// Constructor for an EltPep. The a2a_micv_key is derived from the a2a_shared_secret, if present.
    pub fn new(
        compression_mode: CompressionMode,
        is_request: bool,
        tether_id: StreamId,
        a2a_shared_secret: Option<x25519_dalek::SharedSecret>,
    ) -> Self {
        let a2a_micv_key = a2a_shared_secret
            .as_ref()
            .map(|secret| blake3::derive_key(zdp::ZDP_A2A_MICV_KEY_CONTEXT, secret.as_bytes()));
        Self {
            compression_mode,
            is_request,
            tether_id,
            a2a_shared_secret,
            a2a_micv_key,
        }
    }
}

pub enum EltEntry {
    /// We've requested a tether ID for this flow, but haven't received one yet.
    Pending(Packet, TxnHandle),
    /// There is currently a tether allocated for this flow.
    Active(EltPep),
}

/// The Endpoint Lookup Table (ELT) holds all state of outbound tethers.
///
/// It is used to map five-tuples (from the endpoint) to compression
/// specifications and tether IDs (for the dock).
pub struct EndpointLookupTable {
    table: DashMap<FiveTuple, EltEntry>,
    pending: DashMap<TxnHandle, FiveTuple>,
}

pub struct EltEntryGuard<'a>(DashMapRef<'a, FiveTuple, EltEntry>);

impl std::ops::Deref for EltEntryGuard<'_> {
    type Target = EltEntry;

    fn deref(&self) -> &Self::Target {
        self.0.deref()
    }
}

pub enum InsertPendingError {
    AlreadyPending(Packet),
    DuplicateTransaction(Packet),
}

impl std::fmt::Debug for InsertPendingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        match self {
            Self::AlreadyPending(_) => write!(f, "AlreadyPending"),
            Self::DuplicateTransaction(_) => write!(f, "DuplicateTransaction"),
        }
    }
}

#[derive(Debug)]
pub enum LookupPendingError {
    NotFound,
    NotPending,
}

#[derive(Debug)]
pub enum RemoveError {
    NotFound,
}

pub enum SetActiveError {
    NotFound(EltPep),
    NotPending(EltPep),
}

impl std::fmt::Debug for SetActiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        match self {
            Self::NotFound(_) => write!(f, "NotFound"),
            Self::NotPending(_) => write!(f, "NotPending"),
        }
    }
}

impl EndpointLookupTable {
    pub fn new() -> Self {
        Self {
            table: DashMap::new(),
            pending: DashMap::new(),
        }
    }

    pub fn insert_pending(
        &self,
        five_tuple: FiveTuple,
        init_packet: Packet,
        txn: &TxnHandle,
    ) -> Result<(), InsertPendingError> {
        match self.table.entry(five_tuple) {
            DashMapEntry::Occupied(_) => Err(InsertPendingError::AlreadyPending(init_packet)),

            DashMapEntry::Vacant(entry) => {
                if self.pending.insert(txn.clone(), five_tuple).is_some() {
                    return Err(InsertPendingError::DuplicateTransaction(init_packet));
                }
                entry.insert(EltEntry::Pending(init_packet, txn.clone()));
                Ok(())
            }
        }
    }

    pub fn lookup_pending(&self, txn: &TxnHandle) -> Result<FiveTuple, LookupPendingError> {
        Ok(*self.pending.get(txn).ok_or(LookupPendingError::NotFound)?)
    }

    pub fn set_active(
        &self,
        five_tuple: &FiveTuple,
        pep: EltPep,
    ) -> Result<Packet, SetActiveError> {
        let Some(mut entry) = self.table.get_mut(five_tuple) else {
            return Err(SetActiveError::NotFound(pep));
        };

        if !matches!(entry.value(), EltEntry::Pending(..)) {
            return Err(SetActiveError::NotPending(pep));
        }

        let EltEntry::Pending(packet, txn) =
            std::mem::replace(entry.value_mut(), EltEntry::Active(pep))
        else {
            unreachable!();
        };

        assert!(
            matches!(self.pending.remove(&txn), Some((_txn, ft)) if &ft == five_tuple),
            "ELT consistency error"
        );

        Ok(packet)
    }

    // TODO: figure out whether we want to perform partial matching
    pub fn inspect<T>(
        &self,
        five_tuple: &FiveTuple,
        inspector: impl FnOnce(&EltEntry) -> T,
    ) -> Option<T> {
        self.table.get(five_tuple).map(|entry| inspector(&*entry))
    }

    pub fn get(&self, five_tuple: &FiveTuple) -> Option<EltEntryGuard<'_>> {
        self.table.get(five_tuple).map(EltEntryGuard)
    }

    /// The ID of the stream bound under a visa for requests for exactly this
    /// five-tuple, if there is one.  A pending stream does not count, nor does
    /// one bound under a visa for replies.  The visa may have expired: the
    /// stream's PFT entry has its expiry.
    pub fn active_request_stream(&self, five_tuple: &FiveTuple) -> Option<StreamId> {
        self.inspect(five_tuple, |entry| match entry {
            EltEntry::Active(pep) if pep.is_request => Some(pep.tether_id),
            _ => None,
        })
        .flatten()
    }

    pub fn remove(&self, five_tuple: &FiveTuple) -> Result<EltEntry, RemoveError> {
        let (_, entry) = self.table.remove(five_tuple).ok_or(RemoveError::NotFound)?;

        match &entry {
            EltEntry::Pending(_, txn) => assert!(
                matches!(self.pending.remove(&txn), Some((_txn, ft)) if &ft == five_tuple),
                "ELT consistency error"
            ),
            EltEntry::Active(_) => (),
        }

        Ok(entry)
    }

    /// Remove the entry for `five_tuple` if it is a stream bound under a visa
    /// for replies, and return whether it was. A pending entry and one bound
    /// for requests stay. The check and the removal are one atomic step, so
    /// this never removes an entry that another worker or the management
    /// plane has just put in place of the reply entry.
    ///
    /// Do not call it while holding an entry of this table: that can
    /// deadlock ([DashMap::remove_if]).
    ///
    /// The stream itself stays bound, unused, until its visa ends. Like any
    /// idle stream, it moves onto a visa that supersedes that one (J11).
    // ponytail: a refused opening that alternates with replies on one
    // five-tuple leaves one unused stream per round, until the reply visa
    // or its last successor ends. A link's stream table holds about a
    // million, and only a program on this host can do it. If that matters:
    // keep the reply entry beside the pending one, and restore it when the
    // bind is refused.
    pub fn remove_active_reply(&self, five_tuple: &FiveTuple) -> bool {
        self.table
            .remove_if(
                five_tuple,
                |_, entry| matches!(entry, EltEntry::Active(pep) if !pep.is_request),
            )
            .is_some()
    }

    /// Remove the Active entry whose tether id matches `tether_id`, if any,
    /// returning its five-tuple. Used when a peer withdraws a stream id
    /// (`StreamIdWithdrawal`): the withdrawn id is the tether id we send
    /// with, so it identifies an *outbound* (ELT) entry, keyed here by
    /// five-tuple rather than by id. Pending entries have no tether id yet
    /// and never match (zipline#21).
    pub fn remove_by_tether_id(&self, tether_id: StreamId) -> Option<FiveTuple> {
        // Find the key first and drop the iterator before removing:
        // removing while holding a DashMap ref deadlocks.
        let five_tuple = self.find_by_tether_id(tether_id)?;
        self.remove_active_tether(&five_tuple, tether_id)
            .then_some(five_tuple)
    }

    /// The five-tuple of the Active entry whose tether id is `tether_id`.
    fn find_by_tether_id(&self, tether_id: StreamId) -> Option<FiveTuple> {
        self.table.iter().find_map(|entry| match entry.value() {
            EltEntry::Active(pep) if pep.tether_id == tether_id => Some(*entry.key()),
            _ => None,
        })
    }

    /// Remove the entry for `five_tuple` if it is Active with the tether id
    /// `tether_id`, and return whether it was. The check and the removal are
    /// one atomic step: since [Self::find_by_tether_id] returned the
    /// five-tuple, a TCP opening may have put a new entry in place of the old
    /// one ([Self::remove_active_reply]), and that entry must stay.
    fn remove_active_tether(&self, five_tuple: &FiveTuple, tether_id: StreamId) -> bool {
        self.table
            .remove_if(
                five_tuple,
                |_, entry| matches!(entry, EltEntry::Active(pep) if pep.tether_id == tether_id),
            )
            .is_some()
    }
}

pub struct DltPep {
    /// The flow the stream admits, and whether it is for requests
    /// ([tc::Ip5TupleTc::is_request]).
    pub tc: tc::Ip5TupleTc,
    pub a2a_shared_secret: Option<x25519_dalek::SharedSecret>,
    pub a2a_micv_key: Option<[u8; blake3::KEY_LEN]>,
    /// The tether ID [DockLookupTable::insert] gave this entry; 0, which
    /// names no slot, until then. Lookups check it (zl-zipline#367).
    tether_id: StreamId,
}

impl DltPep {
    /// Constructor for a DltPep. The a2a_micv_key is derived from the a2a_shared_secret, if present.
    pub fn new(tc: tc::Ip5TupleTc, a2a_shared_secret: Option<x25519_dalek::SharedSecret>) -> Self {
        let a2a_micv_key = a2a_shared_secret
            .as_ref()
            .map(|secret| blake3::derive_key(zdp::ZDP_A2A_MICV_KEY_CONTEXT, secret.as_bytes()));
        Self {
            tc,
            a2a_shared_secret,
            a2a_micv_key,
            tether_id: 0,
        }
    }
}

/// The tether IDs of the DLT's slots.
pub(crate) type DltSlotIds = SlotIds<DOCK_LOOKUP_TABLE_SIZE>;

/// The writer side of the DLT: the slab, and each slot's current tether ID
/// ([SlotIds]). Both change only under one mutex.
struct DltSlab {
    slab: RcuCslab<DltPep>,
    ids: DltSlotIds,
}

/// The Dock Lookup Table (DLT) holds all state of inbound tethers.
///
/// It is used to map tether IDs (from the dock) to decompression
/// specifications and five-tuples (for the endpoint).
///
/// A freed slot is reused at once ("No DLT ID quarantine" in
/// `docs/ZODE_LINKS.md`), but under a new tether ID: IDs encode a per-slot
/// generation ([SlotIds]), and a lookup or removal by a stale ID finds
/// nothing. So a late or duplicate unbind cannot remove the slot's next
/// binding (zl-zipline#367).
pub struct DockLookupTable {
    table: Mutex<DltSlab>,
    reader: RcuBox<RcuCslabReader<DltPep>>,
}

pub type DltPepGuard<'a> = RcuCslabEntryGuard<'a, DltPep>;

impl DockLookupTable {
    pub fn new() -> Self {
        let slab = RcuCslab::with_fixed_capacity(DOCK_LOOKUP_TABLE_SIZE);
        let reader = slab.reader();

        Self {
            table: Mutex::new(DltSlab {
                slab,
                ids: DltSlotIds::new(),
            }),
            reader: RcuBox::new(reader),
        }
    }

    /// Apply `inspector` to the entry for `tether_id`, if it is still in the
    /// table. A stale ID, whose slot now holds a newer entry, finds nothing.
    pub fn inspect<T>(
        &self,
        tether_id: StreamId,
        inspector: impl FnOnce(&DltPep) -> T,
    ) -> Option<T> {
        let slot = DltSlotIds::slot_of(tether_id)?;
        self.reader.inspect(|reader| {
            reader
                .get(slot)
                .filter(|pep| pep.tether_id == tether_id)
                .map(inspector)
        })
    }

    /// The entry for `tether_id`, if it is still in the table. A stale ID,
    /// whose slot now holds a newer entry, finds nothing.
    pub fn get(&self, tether_id: StreamId) -> Option<DltPepGuard<'_>> {
        let guard = self.reader.get_guarded(DltSlotIds::slot_of(tether_id)?)?;
        (guard.tether_id == tether_id).then_some(guard)
    }

    /// Insert `pep` and return its tether ID, or `Err` if the table is full.
    ///
    /// The ID is computed and the entry inserted under one writer guard:
    /// the table mutex, and the slab's own writer lock, which
    /// [RcuCslab::vacant_entry] holds until the insert. A removal is
    /// finalized (its slot put back on the free list) under that writer
    /// lock, on whichever thread drops the last reader of the removing
    /// generation, so without it a lower slot could be freed between
    /// computing the ID and inserting, and the entry would land in a slot
    /// its ID does not name (see `PeerTable::insert_with`).
    pub fn insert(&self, mut pep: DltPep) -> Result<StreamId, ()> {
        let mut table = self.table.lock().unwrap();
        let DltSlab { slab, ids } = &mut *table;
        let entry = slab.vacant_entry()?;
        let slot = entry.key();
        pep.tether_id = ids.id(slot).get();
        let tether_id = pep.tether_id;
        // The writer lock has been held since `slot` was read, so the
        // insert cannot go anywhere else.
        assert_eq!(entry.insert(pep), slot);
        Ok(tether_id)
    }

    /// Remove the entry for `tether_id`, and advance its slot's generation
    /// so the slot's next entry gets a new ID. An ID with no entry, or a
    /// stale one whose slot now holds a newer entry, is ignored: the ID
    /// comes from the node (an Unbind Egress Stream Indication,
    /// zl-zipline#283), and a late or duplicate unbind must neither remove
    /// another binding (zl-zipline#367) nor reach the underlying slab, which
    /// panics on removing an empty slot.
    pub fn remove(&self, tether_id: StreamId) {
        let Some(slot) = DltSlotIds::slot_of(tether_id) else {
            return;
        };
        let mut table = self.table.lock().unwrap();
        if table
            .slab
            .get(slot)
            .is_none_or(|pep| pep.tether_id != tether_id)
        {
            return;
        }
        table.ids.advance(slot);
        let new_reader = table.slab.remove(slot);
        // Keep writers serialized through publication so an older reader cannot win.
        self.reader.write(new_reader);
        std::mem::drop(table);
    }

    /// Test-only: set `slot`'s generation, to reach the wrap without
    /// thousands of reuses.
    #[cfg(test)]
    pub fn test_set_generation(&self, slot: usize, generation: u32) {
        self.table
            .lock()
            .unwrap()
            .ids
            .set_generation(slot, generation);
    }
}

#[cfg(test)]
pub mod test {
    use super::*;
    use crate::mgmt::core::new_heap_packet;
    use crate::mgmt::txn_mgr::TxnMgr;
    use std::sync::Arc;

    /// A five-tuple distinguished by source port (everything else default).
    fn five_tuple(src_port: u16) -> FiveTuple {
        FiveTuple {
            src_port,
            ..FiveTuple::default()
        }
    }

    /// Insert an Active ELT entry for `five_tuple` bound to `tether_id`,
    /// under a visa for requests if `is_request`, going through the real
    /// Pending -> Active lifecycle.
    pub fn insert_active(
        elt: &EndpointLookupTable,
        txn_mgr: &Arc<TxnMgr>,
        five_tuple: FiveTuple,
        is_request: bool,
        tether_id: StreamId,
    ) {
        let txn = txn_mgr.try_open().unwrap();
        elt.insert_pending(five_tuple, new_heap_packet(), &txn)
            .unwrap();
        elt.set_active(
            &five_tuple,
            EltPep::new(CompressionMode::default(), is_request, tether_id, None),
        )
        .unwrap();
    }

    /// Removing by tether id must remove exactly the Active entry bound to
    /// that tether, return its five-tuple, and leave other entries alone
    /// (zipline#21).
    #[test]
    fn test_remove_by_tether_id_removes_matching_active_entry() {
        let elt = EndpointLookupTable::new();
        let txn_mgr = Arc::new(TxnMgr::new());
        let ft_a = five_tuple(1000);
        let ft_b = five_tuple(2000);
        insert_active(&elt, &txn_mgr, ft_a, false, 10);
        insert_active(&elt, &txn_mgr, ft_b, false, 20);

        assert_eq!(elt.remove_by_tether_id(10), Some(ft_a));
        assert!(elt.get(&ft_a).is_none(), "matched entry must be removed");
        assert!(elt.get(&ft_b).is_some(), "other entries must survive");
    }

    /// An unknown tether id must remove nothing and return None.
    #[test]
    fn test_remove_by_tether_id_returns_none_on_miss() {
        let elt = EndpointLookupTable::new();
        let txn_mgr = Arc::new(TxnMgr::new());
        let ft = five_tuple(1000);
        insert_active(&elt, &txn_mgr, ft, false, 10);

        assert_eq!(elt.remove_by_tether_id(99), None);
        assert!(elt.get(&ft).is_some(), "non-matching entry must survive");
    }

    /// Pending entries have no tether id yet and must never match — even if
    /// a numeric value collides with an unrelated id.
    #[test]
    fn test_remove_by_tether_id_ignores_pending_entries() {
        let elt = EndpointLookupTable::new();
        let txn_mgr = Arc::new(TxnMgr::new());
        let ft = five_tuple(1000);
        let txn = txn_mgr.try_open().unwrap();
        elt.insert_pending(ft, new_heap_packet(), &txn).unwrap();

        assert_eq!(elt.remove_by_tether_id(10), None);
        assert!(elt.get(&ft).is_some(), "pending entry must survive");
    }

    /// A withdrawal finds the entry and then removes it. If a TCP opening
    /// replaces the entry between the two steps, the new entry stays, both
    /// while its bind is pending and once it is active.
    #[test]
    fn test_withdrawal_keeps_an_entry_that_replaced_the_withdrawn_one() {
        let elt = EndpointLookupTable::new();
        let txn_mgr = Arc::new(TxnMgr::new());
        let ft = five_tuple(1000);
        insert_active(&elt, &txn_mgr, ft, false, 10);
        assert_eq!(elt.find_by_tether_id(10), Some(ft));

        // The opening ends the reply entry and starts a new bind.
        assert!(elt.remove_active_reply(&ft));
        let txn = txn_mgr.try_open().unwrap();
        elt.insert_pending(ft, new_heap_packet(), &txn).unwrap();
        assert!(!elt.remove_active_tether(&ft, 10));
        assert_eq!(elt.lookup_pending(&txn).unwrap(), ft);

        // The bind completes with another tether id.
        let pep = EltPep::new(CompressionMode::default(), true, 11, None);
        elt.set_active(&ft, pep).unwrap();
        assert!(!elt.remove_active_tether(&ft, 10));
        assert_eq!(elt.active_request_stream(&ft), Some(11));

        // The entry's own withdrawal still removes it.
        assert_eq!(elt.remove_by_tether_id(11), Some(ft));
    }

    /// A removal must hide only its own entry, and an insert after it must
    /// be visible through both guarded and inspecting reads. From upstream
    /// #1413. Sequential only: it does not reproduce the concurrent
    /// publication race that #1413 fixed.
    #[test]
    fn test_dlt_remove_then_insert_is_visible() {
        let dlt = DockLookupTable::new();
        let pep = || DltPep::new(tc::Ip5TupleTc::new(five_tuple(1000), false), None);
        let removed = dlt.insert(pep()).unwrap();
        let retained = dlt.insert(pep()).unwrap();

        assert!(dlt.get(removed).is_some());
        dlt.remove(removed);
        assert!(dlt.get(removed).is_none());
        assert!(dlt.inspect(removed, |_| ()).is_none());

        let inserted = dlt.insert(pep()).unwrap();
        for id in [retained, inserted] {
            assert!(dlt.get(id).is_some());
            assert!(dlt.inspect(id, |_| ()).is_some());
        }
    }

    /// A guard taken before `remove()` must stay valid after it: removing
    /// publishes a fresh reader, and readers still holding the old one keep
    /// reading the entry until they drop it (RCU). From upstream #1410.
    #[test]
    fn test_dlt_remove_keeps_old_guards_valid() {
        let dlt = DockLookupTable::new();
        let id = dlt
            .insert(DltPep::new(
                tc::Ip5TupleTc::new(five_tuple(1000), false),
                None,
            ))
            .unwrap();
        let old_guard = dlt.get(id).unwrap();

        dlt.remove(id);

        assert!(dlt.get(id).is_none(), "entry must be gone for new readers");
        assert_eq!(old_guard.tc.five_tuple(), &five_tuple(1000));
        drop(old_guard);
    }

    /// A DLT entry for the five-tuple with source port `src_port`.
    fn dlt_pep(src_port: u16) -> DltPep {
        DltPep::new(tc::Ip5TupleTc::new(five_tuple(src_port), false), None)
    }

    /// Remove `tether_id`'s entry and wait until its slot is free again,
    /// so the next insert reuses it. The slab frees a removed slot only
    /// once the last RCU reader of the removing generation is gone.
    pub fn remove_and_free_slot(dlt: &DockLookupTable, tether_id: StreamId) {
        dlt.remove(tether_id);
        let slot = DltSlotIds::slot_of(tether_id);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::time::Instant::now() < deadline {
            if dlt.table.lock().unwrap().slab.vacant_key().ok() == slot {
                return;
            }
            crossbeam_epoch::pin().flush();
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        panic!("the slot of tether {tether_id} was never freed");
    }

    /// Until a slot is reused, a tether ID is its slot plus one
    /// (zl-zipline#367).
    #[test]
    fn test_dlt_first_generation_ids_are_slot_plus_one() {
        let dlt = DockLookupTable::new();
        for expected in 1..=3 {
            assert_eq!(dlt.insert(dlt_pep(1000)).unwrap(), expected);
        }
    }

    /// A reused slot gets a new tether ID, and the old ID finds nothing:
    /// not through `get` or `inspect`, and a late or duplicate unbind of it
    /// (`remove`) leaves the new entry in place (zl-zipline#367).
    #[test]
    fn test_dlt_reused_slot_gets_a_new_id_and_old_id_is_stale() {
        let dlt = DockLookupTable::new();
        let old = dlt.insert(dlt_pep(1000)).unwrap();
        let kept = dlt.insert(dlt_pep(2000)).unwrap();
        remove_and_free_slot(&dlt, old);
        let new = dlt.insert(dlt_pep(3000)).unwrap();

        assert_eq!(
            DltSlotIds::slot_of(new),
            DltSlotIds::slot_of(old),
            "test precondition: same slot"
        );
        assert_ne!(new, old);
        assert!(dlt.get(old).is_none());
        assert!(dlt.inspect(old, |_| ()).is_none());

        dlt.remove(old);
        assert_eq!(dlt.get(new).unwrap().tc.five_tuple(), &five_tuple(3000));
        assert_eq!(dlt.get(kept).unwrap().tc.five_tuple(), &five_tuple(2000));
    }

    /// A slot's generation wraps to 0 rather than overflowing a tether ID,
    /// and never gives ID 0 or an ID that names another slot
    /// (zl-zipline#367).
    #[test]
    fn test_dlt_generation_wraps_without_overflow_or_zero() {
        let dlt = DockLookupTable::new();
        let last = DOCK_LOOKUP_TABLE_SIZE - 1;
        dlt.test_set_generation(0, DltSlotIds::MAX_GENERATION);
        dlt.test_set_generation(last, DltSlotIds::MAX_GENERATION);
        let at_max = dlt.insert(dlt_pep(1000)).unwrap();
        assert_eq!(
            at_max,
            DltSlotIds::encode(DltSlotIds::MAX_GENERATION, 0).get()
        );
        assert!(dlt.get(at_max).is_some());

        // The last slot's largest ID still fits and names that slot.
        let last_id = DltSlotIds::encode(DltSlotIds::MAX_GENERATION, last).get();
        assert!(last_id > StreamId::MAX - DOCK_LOOKUP_TABLE_SIZE as StreamId);
        assert_eq!(DltSlotIds::slot_of(last_id), Some(last));

        remove_and_free_slot(&dlt, at_max);
        let wrapped = dlt.insert(dlt_pep(2000)).unwrap();
        assert_eq!(wrapped, 1, "generation wrapped to 0");
        assert!(dlt.get(wrapped).is_some());
    }

    /// Removing a tether id that is not in the DLT must be a no-op, not a
    /// panic: the id comes from the node (`unbind_stream`), and a late or
    /// duplicate unbind must not take the adapter down.
    #[test]
    fn test_dlt_remove_absent_id_is_noop() {
        let dlt = DockLookupTable::new();
        let id = dlt
            .insert(DltPep::new(
                tc::Ip5TupleTc::new(five_tuple(1000), false),
                None,
            ))
            .unwrap();
        dlt.remove(id);

        dlt.remove(id); // already removed
        dlt.remove(id + 100); // never allocated
        dlt.remove(0); // below the 1-based id range
    }
}
