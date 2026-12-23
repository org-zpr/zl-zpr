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
//! corrected topology). The owner of a direct link (the end that dials it, which
//! changes when an attempt fails; a relay never owns: [owns]) is given the link's `peer` only while the
//! link is up, or once the answering end, under its current registration,
//! acked a version at or above the one at which its entry for the link (any
//! field) last changed: every change bumps, a version names one link list, and
//! acks only rise, so that ack means the answering end holds its current entry,
//! whatever was removed, re-added, changed or lost in between. That version is
//! kept per answering end and peer (`since`): a node has at most one link to a
//! peer, so `since` is kept per peer. Until then the owner waits, without
//! dialing (rule 13b), so it never dials an end that would refuse it. The
//! answering end's ack bumps the owner through the refresh.
//!
//! **Attempts.** Every link a node owns is recorded as proposed at each bump of
//! the node, with or without its `peer`: a new version restarts its owned
//! links that are not up, and one held back has its window ended (the Zode
//! keeps the link's record and waits), so a `failed` naming an older attempt
//! is stale.
//!
//! **One delivery record per node.** A node's registration, the address of its
//! VSS and the handle of the VSS worker that serves it are one entry, created,
//! replaced and removed in one locked step: a registration has exactly one
//! worker, whose endpoint is the registration's. Only the journal's applier
//! writes registrations ([NodeTopologies::register], [NodeTopologies::forget]),
//! each at the log position of the operation that sets it, so a later
//! registration always has another number, and a replaced worker's sends and
//! acks are told apart from its replacement's by number alone. A worker reads
//! its right to send and what it sends in one locked step
//! ([NodeTopologies::deliverable]).
//!
//! In memory only. A restart starts empty, at the current position: a node is
//! registered again by its next `registerVss`, or by the operation a `ping`
//! queues for a node with no live worker ([crate::journal::ResumeVss]).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tracing::{debug, info, warn};
use zpr::vsapi_types::Link;

use crate::assembly::Assembly;
use crate::logging::targets::VSS;
use crate::policy_mgr::PolicySnapshot;
use crate::vss_mgr::VssHandle;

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
    /// proposed to it, with or without its `peer`: by a change of its links or a
    /// re-proposal ([propose_owned]). A link attempt names the version that opened its window,
    /// so a `failed` naming an older one answers an earlier proposal.
    proposed: HashMap<(IpAddr, IpAddr), u64>,
}

/// One node's delivery record: its VSS registration, the worker that serves
/// it, and its topology under it.
struct Registered {
    /// The log position of the operation that registered the node
    /// ([crate::journal::RegisterVss], [crate::journal::ResumeVss]).
    registration: u64,
    /// Where the node's VSS listens, as the registration recorded it.
    vss: SocketAddr,
    /// The worker that serves this registration, and no other.
    worker: VssHandle,
    /// The desired version, and the links at it.
    desired: u64,
    links: Vec<Link>,
    /// The newest version the node acked under this registration (0: none).
    acked: u64,
    /// For every link this node does not own, its peer to the desired
    /// version at which the link's entry (any field) took its current value.
    /// The delivery condition never touches such an entry, so this depends on
    /// no ack: the node holds its current entry for the peer once it acked
    /// that version or a newer one.
    since: HashMap<IpAddr, u64>,
}

/// Why a topology ack changes nothing, for the operation's outcome.
pub const ACK_OF_OLD_REGISTRATION: &str =
    "the ack is from a VSS registration that is not the node's current one";
pub const ACK_NOT_NEWER: &str = "the node already acked this topology version or a newer one";

impl NodeTopologies {
    /// Register `node`'s VSS at `vss` at log position `registration`, the
    /// position of the operation whose apply calls this, and start the worker
    /// that serves it after `delay`, in one locked step. Its links are
    /// computed now and sent at that version (each one it owns is proposed at
    /// it), and nothing is acked yet. The entry replaces the node's previous
    /// one whole: that registration's worker is told to stop, and in any case
    /// sends nothing more and has its acks superseded, as its registration is
    /// no longer current. Called only by the journal's applier.
    pub fn register(
        &self,
        asm: &Arc<Assembly>,
        node: IpAddr,
        registration: u64,
        vss: SocketAddr,
        delay: Duration,
    ) {
        let replaced = self.register_served_by(asm, node, registration, vss, || {
            asm.vss_mgr
                .queue_worker(asm.clone(), &node, &vss, registration, delay)
        });
        if let Some(old) = replaced {
            old.tell_stop();
        }
    }

    /// [Self::register], with the worker `start` returns, started under the
    /// lock: queuing a worker never waits. Returns the worker of the entry it
    /// replaced, for the caller to stop.
    fn register_served_by(
        &self,
        asm: &Assembly,
        node: IpAddr,
        registration: u64,
        vss: SocketAddr,
        start: impl FnOnce() -> VssHandle,
    ) -> Option<VssHandle> {
        let psnap = asm.policy_mgr.get_current_snapshot();
        let mut inner = self.inner.lock().unwrap();
        let worker = start();
        let old = register_locked(asm, &psnap, &mut inner, node, registration, vss, worker)?;
        info!(target: VSS, "VSS worker of node {node} at {} under registration {} replaced by one at {vss} under registration {registration}", old.vss, old.registration);
        Some(old.worker)
    }

    /// The current registration of `node`, if it has one.
    pub fn registration(&self, node: &IpAddr) -> Option<u64> {
        let inner = self.inner.lock().unwrap();
        inner.nodes.get(node).map(|node| node.registration)
    }

    /// The worker that serves `node`'s current registration, if it has one:
    /// to nudge it or hand it visas. It may have exited
    /// ([Self::has_live_worker]); a command to it then fails.
    pub fn worker(&self, node: &IpAddr) -> Option<VssHandle> {
        let inner = self.inner.lock().unwrap();
        inner.nodes.get(node).map(|state| state.worker.clone())
    }

    /// Whether `node` has a registration whose worker has not exited. A
    /// worker still in its start delay, or still connecting, is live.
    pub fn has_live_worker(&self, node: &IpAddr) -> bool {
        let inner = self.inner.lock().unwrap();
        inner
            .nodes
            .get(node)
            .is_some_and(|state| state.worker.is_live())
    }

    /// Forget `node`: its VS-API session started or ended, or it is cut off
    /// from the visa service, so whatever its previous VSS acked may be gone
    /// with it. Its entry goes in one step, its worker is told to stop, and its
    /// pairs' proposals go too. The worker, if still running, sends nothing
    /// more and its acks are superseded; the node's next registration starts
    /// afresh. Never waits on the worker (zl-zipline#252). Called only by the
    /// journal's applier, after the actor change of the operation it applies,
    /// and before anything it publishes that the node must not be sent.
    pub fn forget(&self, node: &IpAddr) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(old) = inner.nodes.remove(node) {
            old.worker.tell_stop();
        }
        inner
            .proposed
            .retain(|(owner, peer), _| owner != node && peer != node);
    }

    /// What the worker of `node` under `registration` may send, read in one
    /// locked step with the check that the registration is the node's current
    /// one: `None` if it is not. A worker that builds and sends from it,
    /// outside the lock, sends only what its node was entitled to when it
    /// checked: an operation that ends a registration forgets it before it
    /// publishes anything the node must not get ([Self::forget]). The pending
    /// authentication requests are not read here: their lock is taken before
    /// this one ([crate::node_auth::AuthRequests::acked]), and the worker
    /// reads them before calling this, so the policy it gets is never older
    /// than the install that recorded them ([crate::vss_worker]).
    pub fn deliverable(
        &self,
        asm: &Assembly,
        node: &IpAddr,
        registration: u64,
    ) -> Option<Deliverable> {
        let inner = self.inner.lock().unwrap();
        let state = inner
            .nodes
            .get(node)
            .filter(|state| state.registration == registration)?;
        Some(Deliverable {
            policy: asm.policy_mgr.get_current_snapshot(),
            topology: topology_to_send(state),
        })
    }

    /// The version and links the worker of `node` under `registration` should
    /// send ([Self::deliverable]).
    #[cfg(test)]
    pub fn to_send(&self, node: &IpAddr, registration: u64) -> Option<(u64, Vec<Link>)> {
        let inner = self.inner.lock().unwrap();
        let state = inner.nodes.get(node)?;
        (state.registration == registration)
            .then(|| topology_to_send(state))
            .flatten()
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

    /// Record an ack that [Self::check_ack] passed: the node holds its
    /// topology at `version`. Returns true if it is the first ack under the
    /// registration.
    pub fn record_ack(&self, node: &IpAddr, registration: u64, version: u64) -> bool {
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
    /// with every other link either end owns ([propose_owned]),
    /// is recorded as proposed then. The answering end's entry for the link
    /// does not change, so its `since` stays and the owner is not held back.
    /// Returns the bumped nodes, whose workers the caller nudges: none,
    /// changing nothing, if `owner` is not registered; the owner alone if
    /// `peer` is not.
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
    /// log position `position`, and bump each node whose links changed to
    /// `position` ([bumped]). Each link a bumped node owns is recorded as
    /// proposed at its new version ([propose_owned]). Returns the bumped
    /// nodes, whose workers the caller nudges.
    ///
    /// Two passes, as an owner's link reads the answering end's state (the
    /// delivery condition):
    /// 1. Every node's links are computed ([crate::vss_worker::proposed_links]),
    ///    and a node whose entry for a link it does not own is new or differs
    ///    from the one it was last sent is bumped, its `since` for that peer
    ///    set to the new version ([refresh_since]).
    /// 2. The delivery condition is applied to every node's owned links,
    ///    reading only the `acked` and `since` pass 1 left, and a node whose
    ///    resulting links differ is bumped (once per refresh) and stores them.
    ///
    /// A node whose links cannot be computed (a store record that does not
    /// decode) keeps its previous state and is skipped in pass 2, and the
    /// error is logged.
    ///
    /// ponytail: every registered node is recomputed after every operation
    /// that can change topology, an O(nodes x links) pass on the applier
    /// (`proposed_links` once per node); track the nodes an operation touches
    /// if the applier's rate needs it.
    pub fn refresh(&self, asm: &Assembly, position: u64) -> Vec<IpAddr> {
        let psnap = asm.policy_mgr.get_current_snapshot();
        let mut inner = self.inner.lock().unwrap();
        let mut nodes: Vec<IpAddr> = inner.nodes.keys().copied().collect();
        nodes.sort();

        // Pass 1: compute, and move `since` for the entries that changed.
        let mut computed: HashMap<IpAddr, (Vec<Link>, bool)> = HashMap::new();
        for node in &nodes {
            match crate::vss_worker::proposed_links(asm, &psnap, node) {
                Ok(links) => {
                    let state = inner.nodes.get_mut(node).expect("a registered node");
                    let bumped_now = refresh_since(asm, state, *node, &links, position);
                    computed.insert(*node, (links, bumped_now));
                }
                Err(e) => {
                    warn!(target: VSS, "topology of node {node} after position {position}: {e}; keeping its previous links");
                }
            }
        }

        // Pass 2: the delivery condition, against pass 1's state.
        let mut changed = Vec::new();
        for node in &nodes {
            let Some((mut links, bumped_now)) = computed.remove(node) else {
                continue;
            };
            hold_back_unanswered(asm, &inner, *node, &mut links);
            let Inner { nodes, proposed } = &mut *inner;
            let state = nodes.get_mut(node).expect("a registered node");
            if state.links == links {
                continue;
            }
            if !bumped_now {
                state.desired = bumped(state.desired, position);
            }
            propose_owned(asm, proposed, *node, &links, state.desired);
            state.links = links;
            changed.push(*node);
        }
        changed
    }

    /// Register `node` at `registration` as [Self::register] does, served by
    /// a worker whose commands go to `cmd_tx` instead of a VSS: a test answers
    /// them itself. With no `cmd_tx`, the node keeps the commands channel of
    /// the worker it has, if any, or gets one that is closed, as a worker
    /// that exited.
    #[cfg(test)]
    pub fn register_for_test(
        &self,
        asm: &Assembly,
        node: IpAddr,
        registration: u64,
        cmd_tx: Option<tokio::sync::mpsc::Sender<crate::vss::VssCmd>>,
    ) {
        let worker = match cmd_tx {
            Some(cmd_tx) => VssHandle::for_test(cmd_tx),
            None => self
                .worker(&node)
                .unwrap_or_else(|| VssHandle::for_test(tokio::sync::mpsc::channel(1).0)),
        };
        let vss = SocketAddr::new(node, crate::test_harness::VSS_PORT);
        let kept = worker.clone();
        let replaced = self.register_served_by(asm, node, registration, vss, || worker);
        if let Some(old) = replaced.filter(|old| !old.same_worker(&kept)) {
            old.tell_stop();
        }
    }

    /// Register `node` as [Self::register_for_test] does, at the position
    /// after the journal's last, served by a worker whose commands go to
    /// `cmd_tx`.
    #[cfg(test)]
    pub fn serve_for_test(
        &self,
        asm: &Assembly,
        node: IpAddr,
        cmd_tx: tokio::sync::mpsc::Sender<crate::vss::VssCmd>,
    ) {
        self.register_for_test(asm, node, asm.journal.position() + 1, Some(cmd_tx));
    }

    /// Register `node` at `registration` as [Self::register_for_test] does,
    /// and record that it acked the topology it was given: a node whose
    /// worker has delivered everything.
    #[cfg(test)]
    pub fn register_acked(&self, asm: &Assembly, node: IpAddr, registration: u64) {
        self.register_for_test(asm, node, registration, None);
        let (version, _) = self.desired(&node).expect("just registered");
        self.record_ack(&node, registration, version);
    }

    /// Tell every node's worker to stop, without waiting: a worker holds the
    /// [Assembly], so the decision-test harness stops them when it is dropped.
    #[cfg(test)]
    pub fn stop_all_for_test(&self) {
        let inner = self.inner.lock().unwrap();
        for state in inner.nodes.values() {
            state.worker.tell_stop();
        }
    }

    /// The VSS address the worker of `node` connects to, if it is registered.
    #[cfg(test)]
    pub fn vss(&self, node: &IpAddr) -> Option<SocketAddr> {
        let inner = self.inner.lock().unwrap();
        inner.nodes.get(node).map(|state| state.vss)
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

/// What a worker may send its node, read in one locked step with its
/// registration check ([NodeTopologies::deliverable]).
pub struct Deliverable {
    /// The policy the node's services list is built from.
    pub policy: PolicySnapshot,
    /// The topology version and links to send, while the version is above
    /// the acked one.
    pub topology: Option<(u64, Vec<Link>)>,
}

/// The desired version and links of the node whose entry is `state`, while
/// they are above the version it acked.
fn topology_to_send(state: &Registered) -> Option<(u64, Vec<Link>)> {
    (state.desired > state.acked).then(|| (state.desired, state.links.clone()))
}

/// Register `node`'s VSS at `vss` at log position `registration` in `inner`,
/// served by `worker`, as [NodeTopologies::register] describes, with its
/// links computed under `psnap`. Its entry for every link it does not own
/// takes its value at the registration's version (its `since`). Returns the
/// entry it replaced, if any.
fn register_locked(
    asm: &Assembly,
    psnap: &PolicySnapshot,
    inner: &mut Inner,
    node: IpAddr,
    registration: u64,
    vss: SocketAddr,
    worker: VssHandle,
) -> Option<Registered> {
    let mut links = match crate::vss_worker::proposed_links(asm, psnap, &node) {
        Ok(links) => links,
        Err(e) => {
            warn!(target: VSS, "topology of node {node} at its registration: {e}; it gets its links at the next change");
            Vec::new()
        }
    };
    hold_back_unanswered(asm, inner, node, &mut links);
    debug!(target: VSS, "node {node}: VSS registered at position {registration}, {} link(s)", links.len());
    // Version 0 means "none" to a Zode, so a registration at position 0
    // (nothing committed yet) still sends version 1.
    let desired = registration.max(1);
    propose_owned(asm, &mut inner.proposed, node, &links, desired);
    let since = links
        .iter()
        .filter(|link| !owns(asm, &node, &link.zpr_addr))
        .map(|link| (link.zpr_addr, desired))
        .collect();
    inner.nodes.insert(
        node,
        Registered {
            registration,
            vss,
            worker,
            desired,
            links,
            acked: 0,
            since,
        },
    )
}

/// Pass 1 of [NodeTopologies::refresh] for `node`, whose links computed after
/// the operation at log position `position` are `links` (before the delivery
/// condition): if its entry for any link it does not own is new or differs
/// from the one it was last sent, bump its desired version ([bumped]) once,
/// and set its `since` for each such peer to that version. A peer it no
/// longer has a link to, or now owns the link to, leaves `since`. Returns
/// whether the node was bumped.
fn refresh_since(
    asm: &Assembly,
    state: &mut Registered,
    node: IpAddr,
    links: &[Link],
    position: u64,
) -> bool {
    let answered: Vec<&Link> = links
        .iter()
        .filter(|link| !owns(asm, &node, &link.zpr_addr))
        .collect();
    let changed = |link: &Link| !state.links.contains(link);
    let bumped_now = answered.iter().any(|link| changed(link));
    let desired = if bumped_now {
        bumped(state.desired, position)
    } else {
        state.desired
    };
    // An unchanged entry keeps its version; one it owned until now (a relay
    // change; a flipped dialer changes the entry) was sent at the current
    // version at the latest.
    let since = answered
        .iter()
        .map(|link| {
            let at = match state.since.get(&link.zpr_addr) {
                Some(at) if !changed(link) => *at,
                _ => desired,
            };
            (link.zpr_addr, at)
        })
        .collect();
    state.since = since;
    state.desired = desired;
    bumped_now
}

/// The desired version a bump at log position `position` moves `desired` to:
/// the position, or one more than `desired` if that is not below it, so a
/// bump always gives the node a version it has not seen. (A version at or
/// below one already applied is acked without being applied.)
fn bumped(desired: u64, position: u64) -> u64 {
    position.max(desired + 1)
}

/// Whether `node` owns its direct link to `peer`, by the Zodes' rule
/// (ZODE_LINKS.md rule 2): neither end is the relay, and `node` is the end that
/// dials ([zpr::addrs::dials]) in the pair's current direction
/// ([crate::topology_mgr::TopologyMgr::is_reversed_pair]). Changes only on the
/// journal's applier.
///
/// Takes the link-state lock, inside the [NodeTopologies] lock where the caller
/// holds that one. Never call it with the link-state lock held.
pub(crate) fn owns(asm: &Assembly, node: &IpAddr, peer: &IpAddr) -> bool {
    let reversed = asm.topo_mgr.is_reversed_pair(node, peer);
    zpr::addrs::dials(*node, *peer, reversed) == Some(true)
        && !crate::visa_bootstrap::is_relay(asm, node)
        && !crate::visa_bootstrap::is_relay(asm, peer)
}

/// Record every link in `links` that `node` owns as proposed to it at
/// `version`, with or without its `peer`: a Zode restarts each owned link
/// that is `failed` or `down` on every new topology version (ZODE_LINKS.md
/// rule 13), and holding a link back ends the owner's window (rule 13b), so
/// either way a `failed` from an attempt before `version` is stale.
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

/// Apply the delivery condition to `links`, those computed for `node`: a
/// direct link `node` owns keeps its `peer` only while the link is up, or
/// once the answering end, registered, acked a version at or above the one
/// at which its entry for `node` took its current value (its `since`).
fn hold_back_unanswered(asm: &Assembly, inner: &Inner, node: IpAddr, links: &mut [Link]) {
    for link in links {
        let peer = link.zpr_addr;
        if link.peer.is_none() || !owns(asm, &node, &peer) {
            continue;
        }
        let answered = inner.nodes.get(&peer).is_some_and(|state| {
            state
                .since
                .get(&node)
                .is_some_and(|since| state.acked >= *since)
        });
        if !answered && !asm.topo_mgr.link_up(&node, &peer) {
            debug!(target: VSS, "link {} of {node} to {peer}: held back until {peer} holds it", link.link_id);
            link.peer = None;
        }
    }
}
