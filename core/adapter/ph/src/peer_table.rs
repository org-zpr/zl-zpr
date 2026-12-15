#![allow(dead_code)]
use crate::config;
use crate::forwarding_tables::PeerForwardingTable;
use crate::km::{KeyManager, KmTransportSA};
use crate::link_state::{LinkStateWrapper, LinkType};
use crate::mgmt::{self, txn_mgr};
use crate::prelude::*;
use crate::queues;
use crate::zdpr;
use bytes::Bytes;
use cslab::{RcuCslab, RcuCslabReader};
use dashmap::DashMap;
use rcu::{RcuBox, RcuCslabEntryGuard, RcuOptionGuard};
use std::future::Future;
use std::num::NonZero;
use std::sync::atomic::{self, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use strum;
use thiserror::Error;
use tokio::sync::{Notify, mpsc};
use tokio::task;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use zpr::packet_info::{ForwardingEntry, LinkId, SubstrateAddr};
use zpr_utils::net_defs::{ScopedIpAddr, ScopedIpv6Addr};

const PEER_TABLE_SIZE: usize = config::MAX_ACTIVE_LINKS;

// Link IDs are never reused within a process (zl-zipline#351). Per-link work
// (timers, echo and Terminate tasks, queued key-management and management
// messages) holds a bare link ID and is not stopped when its peer is removed,
// so a new peer must never answer to an old peer's ID. Each slot of the peer
// table has a generation, advanced when the slot's peer is removed, and a
// link ID encodes both:
//
//     id = generation * PEER_TABLE_SIZE + slot + 1
//
// Generation 0 gives `slot + 1`, so IDs are unchanged until a slot is first
// reused, and the internal links keep IDs 1 and 2. A lookup by ID returns the
// slot's occupant only if its stored ID is the requested one.

/// The largest slot generation: the last slot's ID at this generation still
/// fits in a [LinkId]. The generation wraps to 0 after it, so a slot reused
/// more than about 4.19 million times hands out an old ID again. That is
/// acceptable: stale per-link work ends when the old [PeerState] is reclaimed
/// (its sender and queues are dropped), long before one slot is reused that
/// many times.
const MAX_GENERATION: u32 = (LinkId::MAX - PEER_TABLE_SIZE as LinkId) / PEER_TABLE_SIZE as LinkId;

/// The link ID of `slot` at `generation`.
fn encode_link_id(generation: u32, slot: usize) -> NonZero<LinkId> {
    debug_assert!(generation <= MAX_GENERATION && slot < PEER_TABLE_SIZE);
    NonZero::new(generation * PEER_TABLE_SIZE as LinkId + slot as LinkId + 1).unwrap()
}

/// The peer-table slot that `link_id` names, or `None` for ID 0, which
/// names no peer. Whether the slot's occupant still has this ID is up to
/// the caller to check.
fn slot_of(link_id: LinkId) -> Option<usize> {
    let slot = (link_id.checked_sub(1)? as usize) % PEER_TABLE_SIZE;
    Some(slot)
}

#[cfg(debug_assertions)]
thread_local! {
    /// Set while a [PeerTable::insert_with] closure runs on this thread.
    static IN_INSERT_CLOSURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Clears [IN_INSERT_CLOSURE] when the closure returns or unwinds.
#[cfg(debug_assertions)]
struct InsertClosureScope;

#[cfg(debug_assertions)]
impl Drop for InsertClosureScope {
    fn drop(&mut self) {
        IN_INSERT_CLOSURE.set(false);
    }
}

/// Run a [PeerTable::insert_with] closure, marking this thread as inside
/// it (debug builds only).
fn run_insert_closure<T>(f: impl FnOnce() -> T) -> T {
    #[cfg(debug_assertions)]
    let _scope = {
        IN_INSERT_CLOSURE.set(true);
        InsertClosureScope
    };
    f()
}

/// Debug builds: panic if this thread is inside a [PeerTable::insert_with]
/// closure, which runs under the table's writer locks, so using the table
/// there would deadlock. Every peer-table entry point calls this.
fn debug_assert_outside_insert_closure() {
    #[cfg(debug_assertions)]
    assert!(
        !IN_INSERT_CLOSURE.get(),
        "the peer table must not be used inside an insert_with closure"
    );
}

pub struct PeerState {
    pub substrate_addr: SubstrateAddr,
    pub interface_addr: ScopedIpAddr,
    pub link_state_machine: LinkStateWrapper,
    // Shared with the actor worker and detached VS completion tasks, which outlive peer-table guards.
    pub actor_auth: Arc<crate::actor_auth::ActorAuthorization>,
    pub pft: PeerForwardingTable,
    pub node_state: mgmt::node::NodePeerState,
    pub mgmt_processor: queues::MgmtProcessor,
    pub mgmt_processor_worker: task::JoinHandle<()>,
    pub a2a_dh_pubkey: RcuBox<Option<x25519_dalek::PublicKey>>,
    pub zdpr_send: Mutex<zdpr::Sender<crate::packet::Packet>>,
    pub zdpr_recv: Mutex<zdpr::Receiver>,
    /// Wakes this link's ZDP-R worker to reset its retry timer. Shared, so
    /// the worker can wait on it without holding a peer-table guard
    /// ([crate::zdpr_worker::launch]).
    pub zdpr_retry_timer_reset: Arc<Notify>,
    pub txn_mgr: Arc<txn_mgr::TxnMgr>,
    km_state: PeerKmState,
    /// The bootstrap visas installed for this Zode link (zl-zipline#252,
    /// ZODE_LINKS.md J4): on a joiner, the ones its relay handed over; on a
    /// relay, its own copies for the joiner. `Assembly::drop_peer` revokes
    /// them with the link (rule 9). See [crate::bootstrap_handoff].
    pub bootstrap_handoff: Mutex<Option<crate::bootstrap_handoff::HandoffRecord>>,
}

// Key Management state per peer.
struct PeerKmState {
    handle: Mutex<Option<KmHandle>>, // Once the KM state machine starts, its join handle and related info is stashed here.
    transport_sa: RcuBox<Option<KmTransportSA>>,
}

/// The Key Management "handle" is used by the km_multiplexor to hold per-link
/// state for the key manager state machine.
pub struct KmHandle {
    pub join_handle: JoinHandle<()>,
    pub ctok: CancellationToken, // for this KeyManager
    pub mgr: KeyManager,
    pub km_tx: mpsc::Sender<Bytes>, // for sending in KM payloads
}

impl PeerKmState {
    /// Create a new, empty state.  This is what is attached to a new PeerTable entry.
    fn new() -> Self {
        Self {
            handle: Mutex::new(None),
            transport_sa: RcuBox::new(None),
        }
    }
}

#[derive(Debug, strum::Display)]
#[strum(serialize_all = "snake_case")]
pub enum PeerType {
    Node,
    Adapter,
    Dock,
    Unknown,
}

const MGMT_PROCESSOR_QUEUE_SIZE: usize = 16;

impl PeerState {
    pub fn new<Worker>(
        link_id: NonZero<LinkId>,
        link_type: LinkType,
        substrate_addr: SubstrateAddr,
        interface_addr: ScopedIpAddr,
        launch_mgmt_processor_worker: impl FnOnce(
            mpsc::Receiver<queues::MgmtProcessorMessage>,
        ) -> Worker,
    ) -> Self
    where
        Worker: Future<Output = ()> + 'static,
    {
        let (mp_inq, mp_outq) = mpsc::channel(MGMT_PROCESSOR_QUEUE_SIZE);
        let mgmt_processor = queues::MgmtProcessor::new(mp_inq);

        let mgmt_processor_worker = task::spawn_local(launch_mgmt_processor_worker(mp_outq));

        Self {
            substrate_addr,
            interface_addr,
            link_state_machine: LinkStateWrapper::new(link_id.get(), link_type),
            actor_auth: Arc::new(crate::actor_auth::ActorAuthorization::new(link_type)),
            pft: PeerForwardingTable::new(),
            node_state: mgmt::node::NodePeerState::new(),
            mgmt_processor,
            mgmt_processor_worker,
            a2a_dh_pubkey: RcuBox::new(None),
            zdpr_send: Mutex::new(zdpr::Sender::new()),
            zdpr_recv: Mutex::new(zdpr::Receiver::new(
                config::DEFAULT_ZDPR_RECEIVE_WINDOW_SIZE,
            )),
            zdpr_retry_timer_reset: Arc::new(Notify::new()),
            txn_mgr: Arc::new(txn_mgr::TxnMgr::new()),
            km_state: PeerKmState::new(),
            bootstrap_handoff: Mutex::new(None),
        }
    }

    /// Begin a fresh ZDP-R session on this link, discarding the previous
    /// session's sender and receiver state.
    ///
    /// Called whenever the link starts.  A peer treats every link bringup as
    /// a new session -- a node allocates a whole new link, and so a whole new
    /// ZDP-R session, for a re-docking adapter -- and restarts its sequence
    /// numbers at 0.  An endpoint that instead carried its previous session
    /// forward would silently discard the new session's traffic: inbound
    /// packets as already-seen duplicates, and its own outbound packets
    /// would fall outside the peer's fresh receive window.
    ///
    /// Resetting the sender advances its session number, which lets send
    /// futures left over from the previous session recognize that their
    /// packet is gone rather than polling for a sequence number the new
    /// sender knows nothing about (see `mgmt::core::Sent`).
    pub fn reset_zdpr_session(&self) {
        self.zdpr_send.lock().unwrap().reset();
        self.zdpr_recv.lock().unwrap().reset();
    }

    /// Return a reference to the transport SA if there is an SA on the link, and if it is established.
    /// The CN of the peer's certificate if keying verified it against our CA,
    /// else `None` (zl-zipline#220).
    pub fn verified_peer_cn(&self) -> Option<String> {
        let sa = self.get_established_transport_association()?;
        let cert = sa.peer_cert.as_ref().filter(|c| c.is_verified())?;
        cert.common_name()
    }

    pub fn get_established_transport_association(
        &self,
    ) -> Option<RcuOptionGuard<'_, KmTransportSA>> {
        self.km_state.transport_sa.get().into()
    }

    /// Creates a "dummy" peer for referencing internal links.
    pub fn new_internal_peer<Worker>(
        link_id: NonZero<LinkId>,
        peer_id: Option<NonZero<LinkId>>,
        launch_mgmt_processor_worker: impl FnOnce(
            mpsc::Receiver<queues::MgmtProcessorMessage>,
        ) -> Worker,
    ) -> Self
    where
        Worker: Future<Output = ()> + 'static,
    {
        let mut ps = PeerState::new(
            link_id,
            LinkType::Internal,
            std::net::SocketAddrV6::new(std::net::Ipv6Addr::from_bits(0), 0, 0, 0).into(),
            ScopedIpv6Addr::new(std::net::Ipv6Addr::from_bits(0), 0).into(),
            launch_mgmt_processor_worker,
        );
        ps.link_state_machine.internal_peer_id = peer_id;
        ps
    }

    pub fn is_internal(&self) -> bool {
        self.link_state_machine.is_internal()
    }

    /// Whether this peer's link is a Zode-to-Zode link (`NodeToNode`),
    /// rather than an internal link to this Zode's own actor or dock.
    pub fn is_zode_link(&self) -> bool {
        self.link_state_machine.get_link_type() == LinkType::NodeToNode
    }

    /// What type of peer is this.  Accounts for well-known internal links
    /// (local actor and dock).
    pub fn peer_type(&self) -> PeerType {
        match self.link_state_machine.get_link_type() {
            LinkType::Internal => match self.link_state_machine.id {
                LOCAL_ACTOR_LINK_ID => PeerType::Adapter,
                DOCK_LINK_ID => PeerType::Dock,
                _ => PeerType::Unknown,
            },

            LinkType::NodeToNode => PeerType::Node,
        }
    }
}

type AtomicLinkId = atomic::AtomicU32;
const _: () = assert!(std::mem::size_of::<AtomicLinkId>() == std::mem::size_of::<LinkId>());

/// The writer side of the peer table: the slab, and each slot's current
/// generation (see [encode_link_id]). Both change only under one mutex.
struct PeerSlab {
    slab: RcuCslab<PeerState>,
    generations: Box<[u32]>,
}

impl PeerSlab {
    /// The occupant of `link_id`'s slot, if it still has that ID.
    fn get(&self, link_id: LinkId) -> Option<&PeerState> {
        self.slab
            .get(slot_of(link_id)?)
            .filter(|peer| peer.link_state_machine.id == link_id)
    }
}

pub struct PeerTable {
    peer_slab: Mutex<PeerSlab>,
    peer_slab_reader: RcuBox<RcuCslabReader<PeerState>>,
    sa_to_link: DashMap<(SubstrateAddr, ScopedIpAddr), NonZero<LinkId>>,
}

pub type PeerTableEntryGuard<'a> = RcuCslabEntryGuard<'a, PeerState>;

#[derive(Error, Debug)]
pub enum PeerInsertError {
    #[error("The peer table is full")]
    TableFull,
    #[error("Failed to start link with error: {0}")]
    FailedToStart(String),
}

#[derive(Debug)]
pub enum PeerUpdateError {
    NoAssociationForLink,
}

impl PeerTable {
    pub fn new() -> Self {
        let slab = RcuCslab::with_fixed_capacity(PEER_TABLE_SIZE);
        let peer_slab_reader = RcuBox::new(slab.reader());
        Self {
            peer_slab: Mutex::new(PeerSlab {
                slab,
                generations: vec![0; PEER_TABLE_SIZE].into_boxed_slice(),
            }),
            peer_slab_reader,
            sa_to_link: DashMap::with_capacity(PEER_TABLE_SIZE),
        }
    }

    /// Insert this Zode's two internal links, the local actor and the dock,
    /// each naming the other as its internal peer, and return their IDs.
    /// ph does this first, on an empty table, so they get IDs 1 and 2
    /// ([LOCAL_ACTOR_LINK_ID], [DOCK_LINK_ID]).
    ///
    /// The first peer must name the second before the second is inserted,
    /// so it names the next slot. That holds as long as no peer has been
    /// removed from the table yet: slots are then taken in order, and no
    /// finalization can free a lower slot between the two inserts. The
    /// second insert asserts it.
    pub fn insert_internal_peer_pair<Worker>(
        &self,
        launch_mgmt_processor_worker: impl Fn(
            NonZero<LinkId>,
            mpsc::Receiver<queues::MgmtProcessorMessage>,
        ) -> Worker,
    ) -> (NonZero<LinkId>, NonZero<LinkId>)
    where
        Worker: Future<Output = ()> + 'static,
    {
        let link_id1 = self
            .insert_with(false, |link_id| {
                let next_slot = link_id.checked_add(1).unwrap();
                PeerState::new_internal_peer(link_id, Some(next_slot), |q| {
                    launch_mgmt_processor_worker(link_id, q)
                })
            })
            .unwrap();
        let link_id2 = self
            .insert_with(false, |link_id| {
                PeerState::new_internal_peer(link_id, Some(link_id1), |q| {
                    launch_mgmt_processor_worker(link_id, q)
                })
            })
            .unwrap();
        assert_eq!(
            link_id2.get(),
            link_id1.get() + 1,
            "the internal pair must take consecutive slots"
        );
        (link_id1, link_id2)
    }

    /// Insert a new peer, built by `make_peer` from the link ID it gets, and
    /// return that ID. If `map`, the peer's substrate address is mapped to
    /// it ([PeerTable::lookup_peer]); see [Self::map_substrate_addr] for the
    /// one case that inserts unmapped.
    ///
    /// The ID is computed and the peer inserted under one writer guard: the
    /// `peer_slab` mutex, and the slab's own writer lock, which
    /// [RcuCslab::vacant_entry] holds until the insert. The writer lock is
    /// what keeps them in step. A removal is finalized (its slot put back on
    /// the free list) under that lock, on whichever thread drops the last
    /// reader of the removing generation, so without it a lower slot could
    /// be freed between computing the ID and inserting, and the peer would
    /// land in a slot its ID does not name.
    ///
    /// `make_peer` runs under both locks, and neither is reentrant, so it
    /// must only build the [PeerState]:
    /// - it must not use this peer table: that deadlocks. Debug builds
    ///   check this ([debug_assert_outside_insert_closure]);
    /// - it must not create or drop a peer-table reader handle or a peer
    ///   guard, or pin the RCU epoch: dropping the last reader of an old
    ///   generation finalizes it, which takes the writer lock on this
    ///   thread and deadlocks. Nothing checks this.
    pub fn insert_with(
        &self,
        map: bool,
        make_peer: impl FnOnce(NonZero<LinkId>) -> PeerState,
    ) -> Result<NonZero<LinkId>, PeerInsertError> {
        debug_assert_outside_insert_closure();
        let mut peer_slab = self.peer_slab.lock().unwrap();
        let PeerSlab { slab, generations } = &mut *peer_slab;
        let entry = slab
            .vacant_entry()
            .map_err(|()| PeerInsertError::TableFull)?;
        let slot = entry.key();
        let link_id = encode_link_id(generations[slot], slot);

        let peer_state = run_insert_closure(|| make_peer(link_id));
        // Every lookup checks the occupant's stored ID against the
        // requested one, so the two must agree.
        assert_eq!(
            peer_state.link_state_machine.id,
            link_id.get(),
            "a peer must be created with the ID it is given"
        );
        let addr_key = (peer_state.substrate_addr, peer_state.interface_addr);
        // The writer lock has been held since `slot` was read, so the
        // insert cannot go anywhere else.
        assert_eq!(entry.insert(peer_state), slot);

        // synchronizes with the Acquire in PeerTable::lookup_*();
        // ensures the peer slab entry is visible to anyone who first reads from
        // the "reverse" table with Acquire ordering
        atomic::fence(Ordering::Release);

        if map && !addr_key.0.ip().is_unspecified() {
            if let Some(other) = self.sa_to_link.insert(addr_key, link_id) {
                panic!(
                    "duplicate peer substrate address: {link_id} and {other} share {} on dock {}",
                    addr_key.0, addr_key.1,
                );
            }
        }

        Ok(link_id)
    }

    /// Remove `link_id`'s peer, if it is still in the table. A stale ID,
    /// whose slot now holds a newer peer, removes nothing. The slot's
    /// generation advances, so its next peer gets a new link ID.
    pub fn remove(&self, link_id: LinkId) {
        debug_assert_outside_insert_closure();
        let mut peer_slab = self.peer_slab.lock().unwrap();
        let Some(peer_state) = peer_slab.get(link_id) else {
            return;
        };
        self.unmap_key(
            &(peer_state.substrate_addr, peer_state.interface_addr),
            link_id,
        );

        // `get` found the peer, so the slot is valid.
        let slot = slot_of(link_id).unwrap();
        let generation = &mut peer_slab.generations[slot];
        *generation = if *generation == MAX_GENERATION {
            0
        } else {
            *generation + 1
        };
        let new_reader = peer_slab.slab.remove(slot);
        // Keep writers serialized through publication so an older reader cannot win.
        self.peer_slab_reader.write(new_reader);
        std::mem::drop(peer_slab);
    }

    pub fn inspect_sync<T>(
        &self,
        link_id: LinkId,
        inspector: impl FnOnce(&PeerState) -> T,
    ) -> Option<T> {
        debug_assert_outside_insert_closure();
        self.peer_slab.lock().unwrap().get(link_id).map(inspector)
    }

    pub fn lookup_peer(
        &self,
        substrate_addr: &SubstrateAddr,
        interface_addr: &ScopedIpAddr,
    ) -> Option<NonZero<LinkId>> {
        let id = self
            .sa_to_link
            .get(&(*substrate_addr, *interface_addr))
            .map(|id| *id);

        // synchronizes with the Release in PeerTable::insert_with();
        // ensures anyone who reads from the slab following this sees the peer
        // (assuming of course it hasn't been removed!)
        atomic::fence(Ordering::Acquire);

        id
    }

    /// Point `link_id`'s substrate address at `link_id`, taking it over from
    /// any other link. Used when a Zode link keyed from the same address as
    /// an established link replaces it (ZODE_LINKS.md rule 5, zl-zipline#250);
    /// a link keyed from such an address is inserted unmapped
    /// ([Self::insert_with]): the established link keeps the address until
    /// the new link's peer CN is verified, so an unauthenticated packet
    /// cannot end a link. Inbound packets reach the new link only by link
    /// ID until this is called.
    pub fn map_substrate_addr(&self, link_id: LinkId) {
        let Some(key) = self.inspect(link_id, |p| (p.substrate_addr, p.interface_addr)) else {
            return;
        };
        if let Some(id) = NonZero::new(link_id) {
            self.sa_to_link.insert(key, id);
        }
    }

    /// Stop routing packets from `link_id`'s substrate address to
    /// `link_id`, leaving the peer entry in place. A Zode link refused at
    /// `KeyingDone` does this while it finishes closing, so its owner's
    /// redial from the same address starts a new link (ZODE_LINKS.md rules
    /// 3 and 6, gate g120).
    pub fn unmap_substrate_addr(&self, link_id: LinkId) {
        if let Some(key) = self.inspect(link_id, |p| (p.substrate_addr, p.interface_addr)) {
            self.unmap_key(&key, link_id);
        }
    }

    /// Remove the address mapping `key`, but only if it still leads to
    /// `link_id`: a Zode link that replaced this one at the same address
    /// may own it now (rule 5).
    fn unmap_key(&self, key: &(SubstrateAddr, ScopedIpAddr), link_id: LinkId) {
        self.sa_to_link
            .remove_if(key, |_, mapped| mapped.get() == link_id);
    }

    pub fn inspect<T>(
        &self,
        link_id: LinkId,
        inspector: impl FnOnce(&PeerState) -> T,
    ) -> Option<T> {
        debug_assert_outside_insert_closure();
        let slot = slot_of(link_id)?;
        self.peer_slab_reader.inspect(|r| {
            r.get(slot)
                .filter(|peer| peer.link_state_machine.id == link_id)
                .map(inspector)
        })
    }

    /// The peer with ID `link_id`, if it is still in the table. A stale ID,
    /// whose slot now holds a newer peer, finds nothing.
    pub fn get(&self, link_id: LinkId) -> Option<PeerTableEntryGuard<'_>> {
        debug_assert_outside_insert_closure();
        let guard = self.peer_slab_reader.get_guarded(slot_of(link_id)?)?;
        (guard.link_state_machine.id == link_id).then_some(guard)
    }

    /// Apply the given function to all peers.
    pub fn for_each(&self, mut f: impl FnMut((NonZero<LinkId>, &PeerState))) {
        debug_assert_outside_insert_closure();
        self.peer_slab_reader
            .inspect(|r| r.iter().for_each(|(_, peer)| f((peer_link_id(peer), peer))))
    }

    /// Find and return the first peer matching the given predicate, if any.
    pub fn find(
        &self,
        mut predicate: impl FnMut((NonZero<LinkId>, &PeerState)) -> bool,
    ) -> Option<(NonZero<LinkId>, PeerTableEntryGuard<'_>)> {
        debug_assert_outside_insert_closure();
        let (_, guard) = self
            .peer_slab_reader
            .find_guarded(|(_, peer)| predicate((peer_link_id(peer), peer)))?;
        Some((peer_link_id(&guard), guard))
    }

    /// Test-only: set `slot`'s generation, to reach the wrap without
    /// millions of reuses.
    #[cfg(test)]
    fn test_set_generation(&self, slot: usize, generation: u32) {
        self.peer_slab.lock().unwrap().generations[slot] = generation;
    }

    /// Gets the number of peers; synchronizes with insert/remove.
    pub fn len(&self) -> usize {
        debug_assert_outside_insert_closure();
        self.peer_slab.lock().unwrap().slab.len()
    }

    /// Sets an established security association on the link.
    pub fn set_security_association(
        &self,
        link_id: LinkId,
        sa: KmTransportSA,
    ) -> Result<(), PeerUpdateError> {
        let entry = self
            .get(link_id)
            .ok_or(PeerUpdateError::NoAssociationForLink)?;
        entry.km_state.transport_sa.write(Some(sa));
        Ok(())
    }

    /// At some point shortly after the link security association is initialized, the [crate::km_multiplexor] will
    /// stash its handle in here.
    ///
    /// Only possible error is if there is no entry in the table under the `link_id`.
    pub fn set_km_handle(&self, link_id: LinkId, handle: KmHandle) -> Result<(), PeerUpdateError> {
        let entry = self
            .get(link_id)
            .ok_or(PeerUpdateError::NoAssociationForLink)?;
        entry.km_state.handle.lock().unwrap().replace(handle);
        Ok(())
    }

    /// After this, [PeerTable::is_security_association_established] will return false for the link until
    /// a call to [PeerTable::set_security_association].
    pub fn clear_security_association(&self, link_id: LinkId) -> Result<(), PeerUpdateError> {
        let entry = self
            .get(link_id)
            .ok_or(PeerUpdateError::NoAssociationForLink)?;
        entry.km_state.transport_sa.write(None);
        Ok(())
    }

    /// Check if a security association is estabolished for the link.
    /// False returned here means that either the association is not established, or
    /// that there is no link found under the ID.
    pub fn is_security_association_established(&self, link_id: LinkId) -> bool {
        if let Some(entry) = self.get(link_id) {
            return entry.km_state.transport_sa.get().is_some();
        }
        false
    }

    /// Clone the Key Manager on the link if link exists, and if there is a handle set.
    /// See [PeerTable::set_km_handle].
    pub fn clone_km_manager(&self, link_id: LinkId) -> Option<KeyManager> {
        let entry = self.get(link_id)?;
        let handle = entry.km_state.handle.lock().unwrap();
        handle.as_ref().map(|h| h.mgr.clone())
    }

    /// Clone the key message sender channel on the link if link exists, and if there is a handle set.
    /// See [PeerTable::set_km_handle].
    pub fn clone_km_tx_chan(&self, link_id: LinkId) -> Option<mpsc::Sender<Bytes>> {
        let entry = self.get(link_id)?;
        let handle = entry.km_state.handle.lock().unwrap();
        handle.as_ref().map(|h| h.km_tx.clone())
    }

    /// Remove the key manager state from the link, returning the optional KmHandle that was set.
    /// Doesn't really _remove_ the state, but does invalidate the security assocation and wipes
    /// the reference to the handle.
    pub fn remove_km_state(&self, link_id: LinkId) -> Option<KmHandle> {
        // If SA is set, un-set it - don't care about errors.
        let _ = self.clear_security_association(link_id);

        let entry = self.get(link_id)?;

        // If there is a handle, remove it and return it.
        let mut handle = entry.km_state.handle.lock().unwrap();
        if handle.is_none() {
            return None;
        }
        handle.take()
    }

    /// Clear out peer state upon link close/reset
    /// This does not remove the peer, but it clears any relevant tables
    pub fn clear_peer_state(&self, link_id: LinkId) {
        let Some(entry) = self.get(link_id) else {
            // If the entry being cleared is gone, who cares?
            return;
        };
        entry.pft.clear();
    }

    /// Remove a route from a peer forwarding table. The route's stream ID
    /// goes into quarantine and is not handed out again before
    /// [crate::config::STREAM_ID_REUSE_GRACE] has passed (zl-zipline#282):
    /// every visa removal path (revocation, the expiry sweep, the match
    /// eject, link loss) comes here.
    pub fn remove_route(&self, route: ForwardingEntry) {
        let Some(entry) = self.get(route.0) else {
            // If the peer is gone, nothing to be done
            return;
        };
        entry.pft.quarantine(route.1, Instant::now());
    }
}

/// The link ID a peer in the table was inserted under.
fn peer_link_id(peer: &PeerState) -> NonZero<LinkId> {
    // Every ID handed out is non-zero (see `encode_link_id`).
    NonZero::new(peer.link_state_machine.id).unwrap()
}

#[cfg(test)]
pub mod test {

    use super::*;
    use std::sync::Mutex;

    /// A removal must hide only its own entry, and an insert after it must
    /// be visible through both guarded and inspecting reads. From upstream
    /// #1413. Sequential only: it does not reproduce the concurrent
    /// publication race that #1413 fixed.
    #[tokio::test]
    async fn remove_then_insert_is_visible() {
        let table = PeerTable::new();
        let removed = insert_dummy(&table);
        let retained = insert_dummy(&table);

        assert!(table.get(removed).is_some());
        table.remove(removed);
        assert!(table.get(removed).is_none());
        assert!(table.inspect(removed, |_| ()).is_none());

        let inserted = insert_dummy(&table);
        assert_eq!(table.len(), 2);
        for id in [retained, inserted] {
            assert!(table.get(id).is_some());
            assert!(table.inspect(id, |_| ()).is_some());
            assert!(table.inspect_sync(id, |_| ()).is_some());
        }
    }

    /// Remove `link_id`'s peer, then advance the RCU epoch until its slot
    /// is free again, so the next insert reuses that slot. In ph the slot
    /// is freed at some later, arbitrary time; tests force it now. The
    /// epoch is global, so other tests' threads can hold it back for a
    /// while: retry for up to 30 seconds.
    pub fn remove_and_free_slot(table: &PeerTable, link_id: LinkId) {
        table.remove(link_id);
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        while Instant::now() < deadline {
            if table.peer_slab.lock().unwrap().slab.vacant_key().ok() == slot_of(link_id) {
                return;
            }
            crossbeam_epoch::pin().flush();
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        panic!("the slot of link {link_id} was never freed");
    }

    /// An internal dummy peer with ID `link_id`.
    fn dummy_peer(link_id: NonZero<LinkId>) -> PeerState {
        create_dummy_peer_state(
            link_id,
            LinkType::Internal,
            "[::]:0".parse().unwrap(),
            ScopedIpv6Addr::new(std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        )
    }

    /// Insert an internal dummy peer into the next vacant slot of `table`.
    fn insert_dummy(table: &PeerTable) -> LinkId {
        table.insert_with(true, dummy_peer).unwrap().get()
    }

    /// Insert a dummy peer ([create_dummy_peer_state]) into the next vacant
    /// slot of `table`, with its substrate address mapped, and return its
    /// link ID.
    pub fn insert_dummy_peer(
        table: &PeerTable,
        link_type: LinkType,
        substrate_addr: SubstrateAddr,
        interface_addr: ScopedIpAddr,
    ) -> LinkId {
        table
            .insert_with(true, |link_id| {
                create_dummy_peer_state(link_id, link_type, substrate_addr, interface_addr)
            })
            .unwrap()
            .get()
    }

    /// A removal finalized while a peer is being inserted cannot make the
    /// peer's ID and slot disagree (zl-zipline#351). Finalization puts the
    /// freed slot at the head of the free list, under the slab's writer
    /// lock, on whichever thread drops the last reader of the removing
    /// generation. Here another thread drops that reader while the insert
    /// closure runs, so the finalization must wait for the insert. With the
    /// ID computed outside the writer lock, the peer went into the freed
    /// slot 0 under the ID of slot 2.
    #[tokio::test]
    async fn finalization_during_insert_keeps_id_and_slot_in_step() {
        // The epoch decides when the table's own reader of the removing
        // generation is reclaimed, so a try may not reach the race: retry
        // until one does.
        for _ in 0..50 {
            if try_finalization_during_insert() {
                return;
            }
        }
        panic!("no try finalized the removal during the insert");
    }

    /// One try of [finalization_during_insert_keeps_id_and_slot_in_step], on
    /// a fresh table. Asserts that the inserted peer's ID names its slot, and
    /// returns whether the removal was finalized by the drop made during the
    /// insert, that is, whether the try reached the race.
    fn try_finalization_during_insert() -> bool {
        let table = PeerTable::new();
        let removed = insert_dummy(&table);
        let _kept = insert_dummy(&table);
        // Dies when the removed peer is dropped, which finalization does.
        let removed_alive = Arc::downgrade(&table.get(removed).unwrap().zdpr_retry_timer_reset);
        // The last reader of the generation that removes slot 0, once the
        // epoch has reclaimed the table's own reader of it.
        let last_reader = table.peer_slab_reader.get().clone();
        table.remove(removed);
        for _ in 0..10 {
            crossbeam_epoch::pin().flush();
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        // The closure starts the dropper only once the insert holds the
        // writer lock with slot 2 reserved, and waits for it to start the
        // drop. Only a drop that starts inside the closure and finalizes
        // the removal reaches the race. (Whether the dropper then reaches
        // the writer lock within the sleep is not observable without a
        // hook in cslab; the retries cover a slow scheduler.)
        let (go_tx, go_rx) = std::sync::mpsc::channel();
        let (dropping_tx, dropping_rx) = std::sync::mpsc::channel();
        let dropper = std::thread::spawn(move || {
            go_rx.recv().unwrap();
            dropping_tx.send(()).unwrap();
            drop(last_reader);
            // Dead now only if this drop finalized the removal.
            removed_alive.upgrade().is_none()
        });
        let mut dropped_during_insert = false;
        let link_id = table
            .insert_with(false, |link_id| {
                go_tx.send(()).unwrap();
                dropped_during_insert = dropping_rx
                    .recv_timeout(std::time::Duration::from_secs(1))
                    .is_ok();
                // Give the dropper time to reach the finalization, which
                // must wait until this insert releases the writer lock.
                std::thread::sleep(std::time::Duration::from_millis(100));
                dummy_peer(link_id)
            })
            .unwrap();
        let finalized_by_drop = dropper.join().unwrap();

        assert_eq!(
            slot_of(link_id.get()),
            Some(2),
            "the peer went into another slot"
        );
        assert_eq!(
            table.get(link_id.get()).unwrap().link_state_machine.id,
            link_id.get()
        );
        dropped_during_insert && finalized_by_drop
    }

    /// Using the peer table inside an `insert_with` closure, which would
    /// deadlock, panics in debug builds.
    #[cfg(debug_assertions)]
    #[tokio::test]
    #[should_panic(expected = "must not be used inside an insert_with closure")]
    async fn table_use_inside_insert_closure_panics() {
        // Leaked: the panic poisons the slab's locks, and dropping the
        // table while unwinding would then panic again and abort.
        let table: &'static PeerTable = Box::leak(Box::new(PeerTable::new()));
        let _ = table.insert_with(false, |link_id| {
            table.get(link_id.get());
            dummy_peer(link_id)
        });
    }

    /// Until a slot is reused, a link ID is its slot plus one, and the
    /// internal pair stays at 1 and 2 (zl-zipline#351).
    #[tokio::test(flavor = "local")]
    async fn first_generation_ids_are_slot_plus_one() {
        let table = PeerTable::new();
        let pair = table.insert_internal_peer_pair(|_, _| async {});
        assert_eq!((pair.0.get(), pair.1.get()), (1, 2));
        assert_eq!(insert_dummy(&table), 3);
    }

    /// A reused slot gets a new link ID, and the old ID finds nothing:
    /// not through any lookup, and `remove` of it leaves the new peer in
    /// place (zl-zipline#351).
    #[tokio::test]
    async fn reused_slot_gets_a_new_id_and_old_id_is_stale() {
        let table = PeerTable::new();
        let old = insert_dummy(&table);
        let kept = insert_dummy(&table);
        remove_and_free_slot(&table, old);
        let new = insert_dummy(&table);

        assert_eq!(slot_of(new), slot_of(old), "test precondition: same slot");
        assert_ne!(new, old);
        assert!(table.get(old).is_none());
        assert!(table.inspect(old, |_| ()).is_none());
        assert!(table.inspect_sync(old, |_| ()).is_none());

        table.remove(old);
        assert!(table.get(new).is_some());
        assert_eq!(table.len(), 2);

        // Iteration yields the full IDs.
        let mut ids = Vec::new();
        table.for_each(|(id, peer)| {
            assert_eq!(id.get(), peer.link_state_machine.id);
            ids.push(id.get());
        });
        ids.sort();
        assert_eq!(ids, [kept, new]);
        let (found, guard) = table.find(|(id, _)| id.get() == new).unwrap();
        assert_eq!(found.get(), new);
        assert_eq!(guard.link_state_machine.id, new);
    }

    /// A slot's generation wraps to 0 rather than overflowing a link ID,
    /// and never produces ID 0 (zl-zipline#351).
    #[tokio::test]
    async fn generation_wraps_without_overflow_or_zero() {
        // The largest ID, for the last slot, fits in a LinkId.
        let last = encode_link_id(MAX_GENERATION, PEER_TABLE_SIZE - 1);
        assert_eq!(slot_of(last.get()), Some(PEER_TABLE_SIZE - 1));
        assert!(last.get() > LinkId::MAX - PEER_TABLE_SIZE as LinkId);

        let table = PeerTable::new();
        table.test_set_generation(0, MAX_GENERATION);
        let at_max = insert_dummy(&table);
        assert_eq!(at_max, encode_link_id(MAX_GENERATION, 0).get());
        remove_and_free_slot(&table, at_max);
        let wrapped = insert_dummy(&table);
        assert_eq!(wrapped, 1, "generation wrapped to 0");
        assert!(table.get(at_max).is_none());
    }

    #[allow(dead_code)]
    pub fn create_dummy_peer_state(
        link_id: NonZero<LinkId>,
        link_type: LinkType,
        substrate_addr: SubstrateAddr,
        interface_addr: ScopedIpAddr,
    ) -> PeerState {
        let (mp_inq, _mp_outq) = mpsc::channel(MGMT_PROCESSOR_QUEUE_SIZE);
        let mgmt_processor = queues::MgmtProcessor::new(mp_inq);

        PeerState {
            substrate_addr,
            interface_addr,
            link_state_machine: LinkStateWrapper::new(link_id.get(), link_type),
            actor_auth: Arc::new(crate::actor_auth::ActorAuthorization::new(link_type)),
            pft: PeerForwardingTable::new(),
            node_state: mgmt::node::NodePeerState::new(),
            mgmt_processor,
            mgmt_processor_worker: task::spawn(async {}),
            a2a_dh_pubkey: RcuBox::new(None),
            zdpr_send: Mutex::new(zdpr::Sender::new()),
            zdpr_recv: Mutex::new(zdpr::Receiver::new(
                config::DEFAULT_ZDPR_RECEIVE_WINDOW_SIZE,
            )),
            zdpr_retry_timer_reset: Arc::new(Notify::new()),
            txn_mgr: Arc::new(txn_mgr::TxnMgr::new()),
            km_state: PeerKmState::new(),
            bootstrap_handoff: Mutex::new(None),
        }
    }

    /// Insert a Zode-to-Zode (NodeToNode) peer whose established SA holds a
    /// verified certificate with common name `cn`, with its link in `state`
    /// (zl-zipline#220 tests).
    #[allow(dead_code)]
    pub fn insert_zode_peer_with_verified_cn(
        asm: &crate::assembly::Assembly,
        cn: &str,
        state: crate::link_state::LinkState,
    ) -> LinkId {
        insert_peer_with_verified_cn(asm, LinkType::NodeToNode, cn, state)
    }

    /// [insert_zode_peer_with_verified_cn] for a peer of any `link_type`.
    pub fn insert_peer_with_verified_cn(
        asm: &crate::assembly::Assembly,
        link_type: LinkType,
        cn: &str,
        state: crate::link_state::LinkState,
    ) -> LinkId {
        let link_id = asm
            .peer_table
            .insert_with(true, |link_id| {
                create_dummy_peer_state(
                    link_id,
                    link_type,
                    SubstrateAddr::from(([127, 0, 0, 1], 9700 + link_id.get() as u16)),
                    ScopedIpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)),
                )
            })
            .unwrap()
            .get();
        set_verified_peer_cn(asm, link_id, cn);
        asm.peer_table
            .get(link_id)
            .unwrap()
            .link_state_machine
            .test_set_state(state);
        link_id
    }

    /// A Zode link that is up to the Zode `cn` at topology ZPR address
    /// `zpr_addr`, as F1 finds it (zl-zipline#251): an Active NodeToNode
    /// peer whose verified CN is `cn`, a topology entry for `cn` at
    /// `zpr_addr`, and an up link record for `cn` served by that peer.
    /// Returns the peer's link ID.
    #[allow(dead_code)]
    pub fn insert_up_zode_link(
        asm: &crate::assembly::Assembly,
        cn: &str,
        zpr_addr: std::net::IpAddr,
    ) -> LinkId {
        let link_id =
            insert_zode_peer_with_verified_cn(asm, cn, crate::link_state::LinkState::Active);
        asm.topology
            .write()
            .unwrap()
            .push(topology_link_at(cn, zpr_addr));
        asm.zode_links
            .test_put(cn, crate::zode_link_record::RecordState::Up, Some(link_id));
        link_id
    }

    /// Give `link_id` an established SA whose peer certificate is verified
    /// and carries CN `cn`, as keying does.
    pub fn set_verified_peer_cn(asm: &crate::assembly::Assembly, link_id: LinkId, cn: &str) {
        use crate::km::{PeerCertificate, ZPIPair};
        let keypair = crate::km_noise::NoiseKeypair::generate();
        let cert = crate::pki::generate_self_signed_noise_cert(cn, &keypair).unwrap();
        let mut sa = KmTransportSA::new_with_zpis(ZPIPair::new(1, 2), ZPIPair::new(3, 4));
        sa.peer_cert = Some(PeerCertificate::Verified(cert));
        asm.peer_table
            .set_security_association(link_id, sa)
            .unwrap();
    }

    /// A topology link to a peer Zode whose certificate must carry `peer_cn`,
    /// at ZPR address `fd5a:5052::9`.
    #[allow(dead_code)]
    pub fn topology_link(peer_cn: &str) -> zpr::vsapi_types::Link {
        topology_link_at(
            peer_cn,
            std::net::IpAddr::from([0xfd5a, 0x5052, 0, 0, 0, 0, 0, 9]),
        )
    }

    /// A topology link to the peer Zode `peer_cn` at ZPR address `zpr_addr`.
    pub fn topology_link_at(peer_cn: &str, zpr_addr: std::net::IpAddr) -> zpr::vsapi_types::Link {
        zpr::vsapi_types::Link {
            link_id: format!("link-{peer_cn}"),
            peer: Some(zpr::vsapi_types::SockAddr {
                addr: std::net::IpAddr::from([127, 0, 0, 9]),
                port: 5000,
            }),
            role: zpr::vsapi_types::LinkRole::Active,
            zpr_addr,
            peer_cn: peer_cn.to_owned(),
            lan_peer: None,
            zbolt_key: None,
        }
    }
}
