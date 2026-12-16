//! Each node's topology as the visa service wants it, and as the node
//! acknowledged it (`docs/VS_CONTROL_JOURNAL.md`, "Messages to nodes";
//! org-zpr/zl-zipline#359).
//!
//! A node with a registered VSS has a **desired version**: the log position of
//! the operation whose apply last changed the links the visa service computes
//! for it, or re-proposed a pair to it. Its VSS worker sends the links at that
//! version while it is above the **acked version**, and the node echoes the
//! version back. The ack is an operation of its own
//! ([crate::journal::TopologyAck]), fenced by the VSS registration it was sent
//! under: an ack from a worker that a later registration replaced changes
//! nothing.
//!
//! Every operation that can change a node's links is followed, on the applier,
//! by [NodeTopologies::refresh], which recomputes the links of every registered
//! node and bumps only those that changed. A node acks nothing it was not
//! sent, and a version is sent only while it is above the acked one, so an
//! idle network commits no topology operation.
//!
//! **Delivery condition** (org-zpr/zl-zipline#323, the re-proposal before the
//! corrected topology). The owner of a direct link (the lower address; a relay
//! never owns, ZODE_LINKS.md rule 2) is given the link's `peer` only once the
//! answering end has acked a topology, under its current registration, that
//! holds the link, or while the link is up. Until then the owner skips the link
//! (rule 13b), so it never dials an end that would refuse it. The answering
//! end's ack bumps the owner through the refresh.
//!
//! In memory only. A restart starts empty, at the current position: a node is
//! registered again by its next `registerVss`, or by the `ping` that starts its
//! VSS worker.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;

use tracing::{debug, warn};
use zpr::vsapi_types::Link;

use crate::assembly::Assembly;
use crate::logging::targets::VSS;
use crate::policy_mgr::PolicySnapshot;

/// The topology state of every node with a registered VSS, and the version at
/// which each pair was last proposed to its owner. One per visa service, in
/// the [Assembly] as `node_topologies`.
#[derive(Default)]
pub struct NodeTopologies {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    nodes: HashMap<IpAddr, Registered>,
    /// `(owner, peer)` to the owner's version at which the link was last
    /// proposed to it: given a dialable `peer`, by a change of its links or a
    /// re-proposal. A link attempt names the version that opened its window,
    /// so a `failed` naming an older one answers an earlier proposal.
    proposed: HashMap<(IpAddr, IpAddr), u64>,
}

/// One node's topology under one VSS registration.
struct Registered {
    /// The log position of the registration ([crate::journal::RegisterVss]),
    /// or of the `ping` that started a worker for a node not registered since
    /// the visa service started.
    registration: u64,
    /// The desired version, and the links at it.
    desired: u64,
    links: Vec<Link>,
    /// The newest version the node acked under this registration (0: none),
    /// and the peers of the links at that version that every desired topology
    /// since that version holds unchanged ([NodeTopologies::refresh] drops
    /// a peer when it removes or changes the link, and
    /// [NodeTopologies::record_ack] leaves out one whose link a later
    /// version removed or changed).
    acked: u64,
    acked_peers: HashSet<IpAddr>,
    /// Peer to the desired version that last took the link to it out of
    /// this node's topology, or changed it: an ack of an older version,
    /// though it lists the peer, does not count for the link.
    removed: HashMap<IpAddr, u64>,
}

/// Why a topology ack changes nothing, for the operation's outcome.
pub const ACK_OF_OLD_REGISTRATION: &str =
    "the ack is from a VSS registration that is not the node's current one";
pub const ACK_NOT_NEWER: &str = "the node already acked this topology version or a newer one";

impl NodeTopologies {
    /// Register `node`'s VSS at log position `registration`: its links are
    /// computed now and sent at that version (each one it may dial is proposed
    /// at it), and nothing is acked yet. A registration replaces the
    /// previous one, whose worker's acks are then superseded.
    pub fn register(&self, asm: &Assembly, node: IpAddr, registration: u64) {
        let psnap = asm.policy_mgr.get_current_snapshot();
        let mut inner = self.inner.lock().unwrap();
        register_locked(asm, &psnap, &mut inner, node, registration);
    }

    /// The registration of `node`, registering it at the current log position
    /// if it has none: for a VSS worker started by a `ping` after a restart,
    /// which no registration preceded. Looked up and registered under one
    /// lock, so a registration the applier installs meanwhile is never
    /// overwritten: it is returned instead.
    pub fn ensure_registered(&self, asm: &Assembly, node: IpAddr) -> u64 {
        let psnap = asm.policy_mgr.get_current_snapshot();
        let mut inner = self.inner.lock().unwrap();
        if let Some(state) = inner.nodes.get(&node) {
            return state.registration;
        }
        let registration = asm.journal.position();
        register_locked(asm, &psnap, &mut inner, node, registration);
        registration
    }

    /// The current registration of `node`, if it has one.
    pub fn registration(&self, node: &IpAddr) -> Option<u64> {
        let inner = self.inner.lock().unwrap();
        inner.nodes.get(node).map(|node| node.registration)
    }

    /// Forget `node`: its VS-API session started or ended, so whatever its
    /// previous VSS acked may be gone with it. Its pairs' proposals go too.
    /// Its worker, if still running, sends nothing more and its acks are
    /// superseded; its next registration starts afresh.
    pub fn forget(&self, node: &IpAddr) {
        let mut inner = self.inner.lock().unwrap();
        inner.nodes.remove(node);
        inner
            .proposed
            .retain(|(owner, peer), _| owner != node && peer != node);
    }

    /// The version and links the worker of `node` under `registration` should
    /// send: the desired ones while they are above the acked version, and
    /// nothing for a registration that is not the current one.
    pub fn to_send(&self, node: &IpAddr, registration: u64) -> Option<(u64, Vec<Link>)> {
        let inner = self.inner.lock().unwrap();
        let state = inner.nodes.get(node)?;
        (state.registration == registration && state.desired > state.acked)
            .then(|| (state.desired, state.links.clone()))
    }

    /// Judge an ack of `version` by `node` under `registration`: `Ok` if it
    /// would be recorded, or why it is superseded.
    pub fn check_ack(
        &self,
        node: &IpAddr,
        registration: u64,
        version: u64,
    ) -> Result<(), &'static str> {
        let inner = self.inner.lock().unwrap();
        match inner.nodes.get(node) {
            Some(state) if state.registration == registration => {
                if version > state.acked {
                    Ok(())
                } else {
                    Err(ACK_NOT_NEWER)
                }
            }
            _ => Err(ACK_OF_OLD_REGISTRATION),
        }
    }

    /// Record an ack that [Self::check_ack] passed: the node holds the links
    /// to `peers` at `version`. A peer whose link a later version removed is
    /// not recorded: the node may hold that removal. Returns true if it is
    /// the first ack under the registration.
    pub fn record_ack(
        &self,
        node: &IpAddr,
        registration: u64,
        version: u64,
        peers: &[IpAddr],
    ) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let Some(state) = inner
            .nodes
            .get_mut(node)
            .filter(|state| state.registration == registration && version > state.acked)
        else {
            return false;
        };
        let first = state.acked == 0;
        state.acked = version;
        let removed = &state.removed;
        state.acked_peers = peers
            .iter()
            .copied()
            .filter(|peer| removed.get(peer).is_none_or(|at| version >= *at))
            .collect();
        first
    }

    /// The desired topology version of `node`, if it is registered.
    pub fn desired_version(&self, node: &IpAddr) -> Option<u64> {
        let inner = self.inner.lock().unwrap();
        inner.nodes.get(node).map(|state| state.desired)
    }

    /// The version at which the link of `owner` to `peer` was last proposed
    /// to `owner`, if it was under the owner's current registration.
    pub fn proposed(&self, owner: &IpAddr, peer: &IpAddr) -> Option<u64> {
        let inner = self.inner.lock().unwrap();
        inner.proposed.get(&(*owner, *peer)).copied()
    }

    /// Re-propose the link of `owner` to `peer` at log position `position`:
    /// both ends' desired versions move to `position` ([bumped]), so the
    /// owner's next topology opens a new dial window (rule 6), and the
    /// answering end applies a new topology too, though its links did not
    /// change, which re-arms its side of the link (a ZBOLT punch run and
    /// answering window restart on every topology a Zode applies). The pair,
    /// with every other link either end owns and may dial ([propose_owned]),
    /// is recorded as proposed then. Returns the bumped nodes, whose workers
    /// the caller nudges: none, changing nothing, if `owner` is not
    /// registered; the owner alone if `peer` is not.
    pub fn repropose(
        &self,
        asm: &Assembly,
        owner: &IpAddr,
        peer: &IpAddr,
        position: u64,
    ) -> Vec<IpAddr> {
        let mut inner = self.inner.lock().unwrap();
        let Inner { nodes, proposed } = &mut *inner;
        if !nodes.contains_key(owner) {
            return Vec::new();
        }
        let mut bumped_nodes = Vec::new();
        for node in [owner, peer] {
            if let Some(state) = nodes.get_mut(node) {
                state.desired = bumped(state.desired, position);
                propose_owned(asm, proposed, *node, &state.links, state.desired);
                bumped_nodes.push(*node);
            }
        }
        let owner_version = nodes.get(owner).expect("checked above").desired;
        proposed.insert((*owner, *peer), owner_version);
        bumped_nodes
    }

    /// Recompute the links of every registered node after the operation at
    /// log position `position` applied, and bump each node whose links
    /// changed to `position` ([bumped]). Each link a bumped node owns and may
    /// dial is recorded as proposed at its new version ([propose_owned]).
    /// Returns the bumped nodes, whose workers the caller nudges.
    ///
    /// A changed link takes back the answering end's ack of it, and an
    /// owner's link reads that ack (the delivery condition), so the nodes are
    /// recomputed until a pass changes none: an owner computed before its
    /// answering end in one pass is computed again in the next. This ends,
    /// as a refresh only ever takes acks back, and the answering end's entry
    /// for a link does not depend on acks. A node changed twice keeps the
    /// version of its first change.
    ///
    /// A node whose links cannot be computed (a store record that does not
    /// decode) keeps its previous ones, and the error is logged.
    ///
    /// ponytail: every registered node is recomputed after every operation
    /// that can change topology, an O(nodes x links) pass on the applier
    /// (two when an ack is taken back); track the nodes an operation touches
    /// if the applier's rate needs it.
    pub fn refresh(&self, asm: &Assembly, position: u64) -> Vec<IpAddr> {
        let psnap = asm.policy_mgr.get_current_snapshot();
        let mut inner = self.inner.lock().unwrap();
        let mut nodes: Vec<IpAddr> = inner.nodes.keys().copied().collect();
        nodes.sort();
        let mut changed = Vec::new();
        loop {
            let mut again = false;
            for node in &nodes {
                if refresh_node(asm, &psnap, &mut inner, *node, position, &changed) {
                    again = true;
                    if !changed.contains(node) {
                        changed.push(*node);
                    }
                }
            }
            if !again {
                return changed;
            }
        }
    }

    /// Register `node` at `registration` as [Self::register] does, and record
    /// that it acked the topology it was given: a node whose worker has
    /// delivered everything.
    #[cfg(test)]
    pub fn register_acked(&self, asm: &Assembly, node: IpAddr, registration: u64) {
        self.register(asm, node, registration);
        let (version, links) = self.desired(&node).expect("just registered");
        let peers: Vec<IpAddr> = links.iter().map(|link| link.zpr_addr).collect();
        self.record_ack(&node, registration, version, &peers);
    }

    /// Whether every registered node has acked its desired version: nothing
    /// is left to send.
    #[cfg(test)]
    pub fn settled(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner
            .nodes
            .values()
            .all(|state| state.acked == state.desired)
    }

    /// The desired version and links of `node`, if it is registered.
    #[cfg(test)]
    pub fn desired(&self, node: &IpAddr) -> Option<(u64, Vec<Link>)> {
        let inner = self.inner.lock().unwrap();
        inner
            .nodes
            .get(node)
            .map(|state| (state.desired, state.links.clone()))
    }
}

/// Register `node`'s VSS at log position `registration` in `inner`, as
/// [NodeTopologies::register] describes, with its links computed under
/// `psnap`.
fn register_locked(
    asm: &Assembly,
    psnap: &PolicySnapshot,
    inner: &mut Inner,
    node: IpAddr,
    registration: u64,
) {
    let links = match node_links(asm, psnap, inner, &node) {
        Ok(links) => links,
        Err(e) => {
            warn!(target: VSS, "topology of node {node} at its registration: {e}; it gets its links at the next change");
            Vec::new()
        }
    };
    debug!(target: VSS, "node {node}: VSS registered at position {registration}, {} link(s)", links.len());
    // Version 0 means "none" to a Zode, so a registration at position 0
    // (nothing committed yet) still sends version 1.
    let desired = registration.max(1);
    propose_owned(asm, &mut inner.proposed, node, &links, desired);
    inner.nodes.insert(
        node,
        Registered {
            registration,
            desired,
            links,
            acked: 0,
            acked_peers: HashSet::new(),
            removed: HashMap::new(),
        },
    );
}

/// Recompute the links of `node` under `psnap` for [NodeTopologies::refresh]
/// after the operation at log position `position`, and record them if they
/// changed: the node's desired version is bumped ([bumped]), unless it is in
/// `changed`, bumped already by this refresh. Returns whether they changed.
///
/// An ack counts for a link only as it was sent: a link the node held that
/// is gone or differs in any field is removed (a changed one is also added),
/// and its peer must ack the link again before the link's owner may dial it
/// (the node's ack of the removal may have been lost, and the node refuses a
/// changed link until it holds it).
fn refresh_node(
    asm: &Assembly,
    psnap: &PolicySnapshot,
    inner: &mut Inner,
    node: IpAddr,
    position: u64,
    changed: &[IpAddr],
) -> bool {
    let links = match node_links(asm, psnap, inner, &node) {
        Ok(links) => links,
        Err(e) => {
            warn!(target: VSS, "topology of node {node} after position {position}: {e}; keeping its previous links");
            return false;
        }
    };
    let state = inner.nodes.get(&node).expect("a registered node");
    if state.links == links {
        return false;
    }
    let version = if changed.contains(&node) {
        state.desired
    } else {
        bumped(state.desired, position)
    };
    propose_owned(asm, &mut inner.proposed, node, &links, version);
    let state = inner.nodes.get_mut(&node).expect("a registered node");
    let gone: HashSet<IpAddr> = state
        .links
        .iter()
        .filter(|old| !links.contains(old))
        .map(|old| old.zpr_addr)
        .collect();
    for peer in &gone {
        state.removed.insert(*peer, version);
    }
    state.acked_peers.retain(|peer| !gone.contains(peer));
    state.links = links;
    state.desired = version;
    true
}

/// The desired version a bump at log position `position` moves `desired` to:
/// the position, or one more than `desired` if that is not below it, so a
/// bump always gives the node a version it has not seen. (A version at or
/// below one already applied is acked without being applied.)
fn bumped(desired: u64, position: u64) -> u64 {
    position.max(desired + 1)
}

/// Whether `node` owns its direct link to `peer`, by the Zodes' rule
/// (ZODE_LINKS.md rule 2): neither end is the relay, and `node` has the lower
/// address (IPv4 ordered as its IPv4-mapped IPv6 form).
pub(crate) fn owns(asm: &Assembly, node: &IpAddr, peer: &IpAddr) -> bool {
    let order = |addr: &IpAddr| match addr {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(*v6),
    };
    order(node) < order(peer)
        && !crate::visa_bootstrap::is_relay(asm, node)
        && !crate::visa_bootstrap::is_relay(asm, peer)
}

/// Record every link in `links` that `node` owns as proposed to it at
/// `version`, with or without its `peer`: a Zode restarts each owned link
/// that is `failed` or `down` on every new topology version (ZODE_LINKS.md
/// rule 13), and forgets the record of one held back (rule 13b), so a
/// `failed` from an attempt before `version` is stale.
fn propose_owned(
    asm: &Assembly,
    proposed: &mut HashMap<(IpAddr, IpAddr), u64>,
    node: IpAddr,
    links: &[Link],
    version: u64,
) {
    for link in links {
        if owns(asm, &node, &link.zpr_addr) {
            proposed.insert((node, link.zpr_addr), version);
        }
    }
}

/// The links the visa service gives `node` now: [crate::vss_worker::proposed_links]
/// under `psnap`, with the delivery condition applied: a direct link `node`
/// owns keeps its `peer` only while the link is up, or once the answering end
/// acked a topology holding it under its current registration.
fn node_links(
    asm: &Assembly,
    psnap: &PolicySnapshot,
    inner: &Inner,
    node: &IpAddr,
) -> Result<Vec<Link>, crate::error::ServiceError> {
    let mut links = crate::vss_worker::proposed_links(asm, psnap, node)?;
    for link in &mut links {
        let peer = link.zpr_addr;
        let answered = inner
            .nodes
            .get(&peer)
            .is_some_and(|state| state.acked_peers.contains(node));
        if link.peer.is_some()
            && owns(asm, node, &peer)
            && !answered
            && !asm.topo_mgr.link_up(node, &peer)
        {
            debug!(target: VSS, "link {} of {node} to {peer}: held back until {peer} holds it", link.link_id);
            link.peer = None;
        }
    }
    Ok(links)
}
