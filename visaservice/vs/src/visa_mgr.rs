//! Manage the creating, storage and retrieval of visas for the visa service.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::time::Instant;
use tracing::{debug, error, warn};

use crate::assembly::Assembly;
use crate::config;
use crate::db;
use crate::db::VisaMetadata;
use crate::error::{ServiceError, StoreError};
use crate::journal::mark::VisaReach;
use crate::logging::targets::VISA;
use crate::packet::make_fivetuple_tcp;
use crate::policy_mgr::PolicySnapshot;
use crate::visa_bootstrap::BOOTSTRAP_VISA_LIFETIME;
use crate::visa_policy::{
    PolicyOutcome, docking_node_for_addr, evaluate_against_policy, route_for_allow,
};

use libeval::actor::Actor;
use libeval::eval::{IPV6_ICMP, TCP, UDP};
use libeval::eval_result::{Direction, Hit};
use libeval::policy::Policy;
use libeval::route::{LinkId, NodeId, Route};
use zpr::vsapi_types::{
    CommFlag, DockPep, DockPepType, EndpointT, FwdPep, FwdPepStyle, IcmpPep, KeySet, PacketDesc,
    TcpUdpPep, Visa, VisaType, VsapiFiveTuple,
};

use tracing::info;
use vstd::prelude::*;

#[cfg(verus_only)]
use crate::verus_specs::*;
#[cfg(verus_only)]
use libeval::verus_specs::{dest_port, protocol, source_port};

verus! {

/// Why [VisaMgr::check_commit_overlap] refuses a visa: an operation that can invalidate it
/// overlapped its request ([crate::journal::mark]).
pub(crate) const OVERLAPPED_AT_COMMIT: &str =
    "an operation that can revoke it ran while it was issued";

/// Stands in for the ZPL source on a bootstrap visa, which has no matching com policy.
/// The core-visa code reads it to tell a bootstrap visa from a core visa (J5c).
pub const BOOTSTRAP_VISA_ZPL: &str = "<bootstrap: policy peering>";

} // verus!

#[derive(Clone)]
pub struct VisaMgr {
    repo: db::VisaRepo,
    /// Visas whose revocation write failed, at commit ([VisaMgr::revoke_if_route_down])
    /// or when a link went down (`revoke_visas_over_link`). They are never handed out,
    /// and their revocation is retried on every [VisaMgr::get_pending_visas_for_node].
    quarantine: Arc<Mutex<HashSet<u64>>>,
    /// When each node's copy of a visa may still land (zl-zipline#248), see
    /// [GrantHorizons].
    horizons: Arc<Mutex<GrantHorizons>>,
}

/// The visa service's in-memory record of grants that may still be in flight to a node
/// (zl-zipline#248; the contract is at [config::GRANT_HORIZON]).
///
/// A node treats a revoke of a visa it does not hold as done, so a revoke that overtakes
/// its grant is acked and the late grant then installs. The visa service keeps the
/// revoke record instead: an ack that arrives while the copy may still land is held
/// back, and the revoke is sent once more after the horizon, when the grant can no
/// longer arrive. Not persisted: for [config::GRANT_HORIZON] after start, every copy
/// counts as inside its horizon (the startup floor).
struct GrantHorizons {
    /// The end of the startup floor.
    floor: Instant,
    /// `(visa_id, node)` -> until when the copy last built for `node` may still land.
    /// Kept for one more [config::GRANT_HORIZON] after that ([GrantHorizons::prune]).
    handed_out: HashMap<(u64, IpAddr), Instant>,
    /// `(visa_id, node)` -> a revoke `node` acked inside the horizon: kept
    /// `PendingRevoke`, held back from the node's revokes until this time, then sent once
    /// more.
    held: HashMap<(u64, IpAddr), Instant>,
    /// When [GrantHorizons::prune] last scanned; `None` until it first does.
    last_prune: Option<Instant>,
}

impl GrantHorizons {
    fn new() -> Self {
        GrantHorizons {
            floor: Instant::now() + config::GRANT_HORIZON,
            handed_out: HashMap::new(),
            held: HashMap::new(),
            last_prune: None,
        }
    }

    /// Until when a copy of `visa_id` handed out to `node` may still land there: its
    /// recorded horizon, and never before the end of the startup floor.
    fn may_land_until(&self, visa_id: u64, node: &IpAddr) -> Instant {
        match self.handed_out.get(&(visa_id, *node)) {
            Some(horizon) => (*horizon).max(self.floor),
            None => self.floor,
        }
    }

    /// Whether a revoke of `visa_id` for `node` is held back now.
    fn is_held(&self, visa_id: u64, node: &IpAddr, now: Instant) -> bool {
        self.held
            .get(&(visa_id, *node))
            .is_some_and(|until| now < *until)
    }

    /// Drop every entry that no longer changes any decision. A held revoke goes once its
    /// time has passed. A copy's horizon is kept for one more [config::GRANT_HORIZON]: the
    /// ack of a revoke sent inside the horizon may be processed after it, and
    /// [VisaMgr::revoke_acked] must still find it then; that ack arrives within the
    /// node's RPC timeout, well inside one horizon.
    ///
    /// Every node's heartbeat calls this, so, like the visa store's own purge, it scans
    /// at most once per [db::PURGE_MIN_INTERVAL].
    fn prune(&mut self, now: Instant) {
        if self
            .last_prune
            .is_some_and(|t| now.saturating_duration_since(t) < db::PURGE_MIN_INTERVAL)
        {
            return;
        }
        self.last_prune = Some(now);
        self.handed_out
            .retain(|_, until| now < *until + config::GRANT_HORIZON);
        self.held.retain(|_, until| now < *until);
    }
}

verus! {

pub struct VisaWithMetadata {
    pub visa: Visa,
    pub metadata: db::VisaMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VCtx {
    Ingress,
    Intermediary,
    Egress,
}

/// Build the visa `visa_id` for `pdesc` as `hit` allows it, requested by `requesting_node`,
/// with its metadata: its dock PEP (any client port for a bidirectional flow), `path`, the
/// policy generation and ZPL that allowed it, and its expiry. Pure: the caller stores it
/// ([VisaMgr::create_visa], or a bootstrap operation's commit, [VisaMgr::bootstrap_visa]).
#[allow(clippy::too_many_arguments)]
fn build_visa(
    visa_id: u64,
    session_key: KeySet,
    requesting_node: &IpAddr,
    pdesc: &PacketDesc,
    hit: &Hit,
    path: Option<Vec<IpAddr>>,
    source_zpl: String,
    policy_version: u64,
    vinst: u64,
    expiration_time: SystemTime,
) -> (result: Result<VisaWithMetadata, ServiceError>)
    ensures
        // A visa is built exactly for the packets a visa can express.
        result is Ok == expressible(*pdesc, hit.direction),
        // The visa grants the packet in the hit's direction, between its two addresses, and no more.
        result matches Ok(built) ==> {
            &&& built.visa.dock_pep matches Some(dock)
            &&& pep_grants(dock.pep, *pdesc, hit.direction)
            &&& dock.source_addr == pdesc.five_tuple.source_addr
            &&& dock.dest_addr == pdesc.five_tuple.dest_addr
            &&& dock.session_key == session_key
        },
        // It has the id and the expiry it was given, and no hops: those are set for each node.
        result matches Ok(built) ==> {
            &&& built.visa.issuer_id == visa_id
            &&& built.visa.expires == expiration_time
            &&& built.visa.visa_type is Full
            &&& built.visa.fwd_pep is None
            &&& built.visa.prev_hop is None
            &&& built.visa.cons is None
        },
        // Its record says who asked, for which packet and role, over which path, and what policy allowed it.
        result matches Ok(built) ==> {
            &&& built.metadata.requesting_node == *requesting_node
            &&& built.metadata.five_tuple == pdesc.five_tuple
            &&& built.metadata.direction == hit.direction
            &&& built.metadata.path == path
            &&& built.metadata.zpl == source_zpl
            &&& built.metadata.policy_version == policy_version
            &&& built.metadata.created_vinst == vinst
        },
        // Its record holds the hit's signal, if there is one.
        result matches Ok(built) ==> match hit.signal {
            Some(signal) => built.metadata.signal_msgs@.len() == 1
                && built.metadata.signal_msgs@[0]@ == signal.message@,
            None => built.metadata.signal_msgs@.len() == 0,
        },
{
    proof {
        reveal(protocol);
        reveal(source_port);
        reveal(dest_port);
    }
    let (from, to) = (pdesc.five_tuple.source_port, pdesc.five_tuple.dest_port);
    let number = pdesc.five_tuple.l4_protocol;
    // In a visa 0 is any port, or any ICMPv6 type. So the server's port and the type
    // can't be 0: the visa would grant more than policy matched.
    let server_port = match hit.direction {
        Direction::Forward => to,
        Direction::Reverse => from,
    };
    let is_ipv6 = matches!(pdesc.five_tuple.source_addr, IpAddr::V6(_))
        && matches!(pdesc.five_tuple.dest_addr, IpAddr::V6(_));
    let pep = if (number == TCP || number == UDP) && server_port != 0 {
        let any_client = matches!(pdesc.comm_flags, CommFlag::BiDirectional);
        // The sender is the client of a request, and the server of a reply. Only the
        // client's port may be left open (0): a bidirectional flow always does, a one-way
        // flow keeps the packet's own ports.
        // TODO: What is ReRequest flag?
        let ports = match hit.direction {
            Direction::Forward => TcpUdpPep {
                source_port: if any_client { 0 } else { from },
                dest_port: to,
                endpoint: EndpointT::Client,
            },
            Direction::Reverse => TcpUdpPep {
                source_port: from,
                dest_port: if any_client { 0 } else { to },
                endpoint: EndpointT::Server,
            },
        };
        if number == TCP {
            DockPepType::TCP(ports)
        } else {
            DockPepType::UDP(ports)
        }
    } else if number == IPV6_ICMP && is_ipv6 && from != 0 && from <= 0xff && to <= 0xff {
        // icmp type/code in ports
        DockPepType::ICMP(IcmpPep {
            icmp_type: from as u8,
            icmp_code: to as u8,
        })
    } else {
        return Err(unsupported_packet(pdesc));
    };

    let mut metadata = db::VisaMetadata::new(
        *requesting_node,
        policy_version,
        vinst,
        source_zpl,
        hit.direction,
        path,
        pdesc,
    );
    if let Some(sig) = hit.signal.as_ref() {
        metadata.signal_msgs.push(sig.message.clone());
    }

    let visa = Visa {
        issuer_id: visa_id,
        config: 0,
        expires: expiration_time,
        visa_type: VisaType::Full,
        dock_pep: Some(DockPep {
            pep,
            source_addr: pdesc.five_tuple.source_addr,
            dest_addr: pdesc.five_tuple.dest_addr,
            session_key,
        }),
        fwd_pep: None,
        cons: None,
        // Per node: set when the visa is actualized for each node on its path
        // (see [VisaMgr::actualize_visa_for_target_node]).
        prev_hop: None,
    };

    Ok(VisaWithMetadata { visa, metadata })
}

/// The error for a packet no visa can express.
// TRUSTED: formats a message; the contract promises nothing about it.
#[verifier::external_body]
fn unsupported_packet(pdesc: &PacketDesc) -> ServiceError {
    ServiceError::Internal(format!(
        "unsupported packet for visa: {}",
        crate::packet::describe_five_tuple(&pdesc.five_tuple)
    ))
}

/// Outcome of re-checking an existing visa against a newer policy snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisaRecheck {
    /// An actor could not be resolved; skip the visa.
    SkipUnresolvedActor,
    /// Still allowed and the selected route is unchanged.
    AllowSameRoute,
    /// Denied, allowed only in the other role, or allowed but the selected route
    /// changed -- revoke.
    Revoke,
}

/// Node path for `route` in flow order: the node the packets enter the fabric at first,
/// then every node they traverse, ending at the node serving the destination. `None` for a
/// direct route -- nothing is forwarded, so there is no path worth recording.
///
/// Anchored on the docking node of `source_addr` (the actor sending the packets this visa
/// authorizes), NOT on the node that asked for the visa. Those coincide for an ordinary
/// request -- a node asks about a packet its own docked actor sent -- but not for visas the
/// visa service mints pre-emptively on another node's behalf, e.g.
/// [VisaMgr::post_register_vss_visas_for_node]. Actualization reads each node's role
/// straight off this ordering, so getting the anchor wrong hands the destination node a
/// next hop pointing back the way the packets came.
///
/// Mirrors exactly what `create_visa` stores in `metadata.path`, so a re-derived path can
/// be compared against a stored one.
// TRUSTED: asks the router; nothing is assumed about the path.
#[verifier::external_body]
async fn path_for_flow(
    asm: &Assembly,
    source_addr: &IpAddr,
    route: &Route,
) -> Result<Option<Vec<IpAddr>>, ServiceError> {
    if !matches!(route.kind, libeval::route::RouteKind::Multihop) {
        return Ok(None);
    }
    let Some(ingress) = docking_node_for_addr(asm, source_addr).await else {
        return Err(ServiceError::Internal(format!(
            "cannot orient visa path: source {source_addr} is not docked to any node"
        )));
    };
    path_from_ingress(asm, ingress, route)
}

/// [path_for_flow] for a source whose docking node `ingress` the caller has
/// resolved already. Reads memory only.
// TRUSTED: asks the router; the contract only names what was read.
#[verifier::external_body]
fn path_from_ingress(
    asm: &Assembly,
    ingress: IpAddr,
    route: &Route,
) -> (result: Result<Option<Vec<IpAddr>>, ServiceError>)
    ensures result matches Ok(path) ==> leads_along(*route, ingress, nodes_of(path)),
{
    if !matches!(route.kind, libeval::route::RouteKind::Multihop) {
        return Ok(None);
    }
    let node_id_path = asm.topo_mgr.route_to_path(route, &NodeId(ingress))?;
    Ok(Some(node_id_path.into_iter().map(|id| id.into()).collect()))
}

/// Judge one live visa against `psnap` with the actors as held, and no I/O:
/// the per-visa verdict of a journal plan that revokes the visas its own
/// change invalidates (`journal::reauthorize`, `journal::refresh`). `actor_at` gives the actor at an address as the
/// caller judges it, so a plan can put the actor it is about to write in
/// place of the one memory holds; `None` is an address with no actor.
///
/// Attributes are never refreshed here. An expired one is indeterminate to
/// the evaluator: it matches no allow, and fails a deny closed
/// (`docs/VS_CONTROL_JOURNAL.md`, "The visa path: decide on what is held").
///
/// A bootstrap visa ([BOOTSTRAP_VISA_ZPL]) is judged against the relay's
/// peering alone (`visa_bootstrap::bootstrap_visa_authorized`). Any other is
/// kept only if policy still allows its packet in the visa's own role
/// (`metadata.direction`: for requests or for replies), and on its stored
/// path. An allow in the other role does not count: it would give another visa.
///
/// ## Errors
/// An evaluation error, or the error of `actor_at`.
pub(crate) fn visa_verdict(
    asm: &Assembly,
    metadata: &VisaMetadata,
    psnap: &PolicySnapshot,
    actor_at: impl Fn(&IpAddr) -> Result<Option<Actor>, ServiceError>,
) -> (result: Result<VisaRecheck, ServiceError>)
    requires
        // The caller can say which actor is at any address.
        forall|addr: IpAddr| #[trigger] actor_at.requires((&addr,)),
    ensures
        // A bootstrap visa is always judged, and is kept only while the relay's peering authorizes it.
        metadata.zpl@ == BOOTSTRAP_VISA_ZPL@ ==> {
            &&& result matches Ok(verdict) && !(verdict is SkipUnresolvedActor)
            &&& result matches Ok(VisaRecheck::AllowSameRoute) ==> peering_authorizes(*psnap, *metadata)
        },
        // Any other visa is kept only if policy still allows its packet in the visa's own role, between the actors at its
        // two addresses, and on its stored path.
        (metadata.zpl@ != BOOTSTRAP_VISA_ZPL@ && result == Ok::<_, ServiceError>(VisaRecheck::AllowSameRoute)) ==>
            exists|src: Actor, dst: Actor| {
                &&& actor_at.ensures((&metadata.five_tuple.source_addr,), Ok(Some(src)))
                &&& actor_at.ensures((&metadata.five_tuple.dest_addr,), Ok(Some(dst)))
                &&& #[trigger] still_allowed(*metadata, src, dst, snapshot_policy(*psnap))
            },
        // A visa is left unjudged only if there is no actor at one of its addresses.
        result matches Ok(VisaRecheck::SkipUnresolvedActor) ==> {
            ||| actor_at.ensures((&metadata.five_tuple.source_addr,), Ok(None))
            ||| actor_at.ensures((&metadata.five_tuple.dest_addr,), Ok(None))
        },
{
    if metadata.zpl.as_str() == BOOTSTRAP_VISA_ZPL {
        // Its path is stitched from the peering and never moves, so "same route" holds
        // for as long as the peering does.
        return Ok(
            if crate::visa_bootstrap::bootstrap_visa_authorized(asm, psnap, metadata) {
                VisaRecheck::AllowSameRoute
            } else {
                VisaRecheck::Revoke
            },
        );
    }
    // TODO: comm_flags is not persisted; for now default to BiDirectional.
    // Nor is `opening`: it is a fact of one packet, and the visa covers a whole
    // flow. The visa's direction, checked below, decides instead.
    let pkt = PacketDesc {
        five_tuple: metadata.five_tuple,
        comm_flags: CommFlag::BiDirectional,
        opening: false,
    };
    let src_zpr = metadata.five_tuple.source_addr;
    let dst_zpr = metadata.five_tuple.dest_addr;
    let (Some(src), Some(dst)) = (actor_at(&src_zpr)?, actor_at(&dst_zpr)?) else {
        return Ok(VisaRecheck::SkipUnresolvedActor);
    };

    let policy = psnap.policy_arc();
    let (mut hits, default_route, src_dock) =
        match evaluate_against_policy(asm, &src, &dst, &src_zpr, &dst_zpr, &pkt, &policy)? {
            PolicyOutcome::Allow {
                hits,
                default_route,
                src_dock,
                // Requester binding was enforced when the visa was issued
                // (zipline#183), so the destination's dock is not re-checked.
                ..
            } => (hits, default_route, src_dock),
            PolicyOutcome::Deny(_) => return Ok(VisaRecheck::Revoke),
        };
    let ghost all_hits = hits@;

    // Only a rule that allows the packet in the visa's own role keeps the visa.
    let Some(own) = first_in_role(&hits, metadata.direction) else {
        return Ok(VisaRecheck::Revoke);
    };
    let own_hit = hits.swap_remove(own);

    // Still allowed: revoke iff the newly-selected route differs from the
    // stored path. Derive the new path exactly as create_visa did so the
    // comparison is apples-to-apples.
    let route = route_for_allow(&[own_hit], default_route)?;
    match path_from_ingress(asm, src_dock, &route) {
        Ok(new_path) if same_path(&new_path, &metadata.path) => {
            proof {
                assert(allowed_by(all_hits, src, dst, pkt, *policy));
                assert(all_hits[own as int].direction == metadata.direction);
                assert(leads_along(route, src_dock, nodes_of(metadata.path)));
                assert(still_allowed(*metadata, src, dst, snapshot_policy(*psnap)));
            }
            Ok(VisaRecheck::AllowSameRoute)
        }
        Ok(_) => Ok(VisaRecheck::Revoke),
        // The source's docking node is no longer on the new route (topology
        // moved under us) -- the route definitely changed, so revoke.
        Err(_) => Ok(VisaRecheck::Revoke),
    }
}

/// The first of `hits` that allows its packet in `role`: for requests or for replies.
fn first_in_role(hits: &Vec<Hit>, role: Direction) -> (found: Option<usize>)
    ensures
        // It is one of the hits, and has that role.
        found matches Some(i) ==> i < hits@.len() && hits@[i as int].direction == role,
        // There is none only if no hit has that role.
        found is None ==> forall|i: int| 0 <= i < hits@.len() ==> (#[trigger] hits@[i]).direction != role,
{
    for i in 0..hits.len()
        invariant forall|j: int| 0 <= j < i ==> (#[trigger] hits@[j]).direction != role,
    {
        if matches!(
            (hits[i].direction, role),
            (Direction::Forward, Direction::Forward) | (Direction::Reverse, Direction::Reverse)
        ) {
            return Some(i);
        }
    }
    None
}

/// Whether two recorded paths name the same nodes in the same order, or are both absent.
// TRUSTED: the standard library's comparison of lists of addresses.
#[verifier::external_body]
fn same_path(a: &Option<Vec<IpAddr>>, b: &Option<Vec<IpAddr>>) -> (same: bool)
    ensures same == (nodes_of(*a) == nodes_of(*b)),
{
    a == b
}

} // verus!

/// True if the visa's dock PEP is for exactly this five-tuple: both addresses and both TCP
/// ports. A visa with no dock PEP cannot match -- only full visas are stored, so that is a bug
/// worth logging.
pub(crate) fn dock_pep_matches_five_tuple(visa: &Visa, ft: &VsapiFiveTuple) -> bool {
    let Some(dock_pep) = visa.dock_pep.as_ref() else {
        warn!(target: VISA, "found visa in store with no dock_pep ID={}", visa.issuer_id);
        return false;
    };
    if dock_pep.source_addr != ft.source_addr || dock_pep.dest_addr != ft.dest_addr {
        return false;
    }
    match &dock_pep.pep {
        DockPepType::TCP(tpep) => {
            tpep.dest_port == ft.dest_port && tpep.source_port == ft.source_port
        }
        _ => false,
    }
}

impl VisaMgr {
    pub fn new(db: db::VisaRepo) -> Self {
        VisaMgr {
            repo: db,
            quarantine: Arc::new(Mutex::new(HashSet::new())),
            horizons: Arc::new(Mutex::new(GrantHorizons::new())),
        }
    }
}

verus! {

impl VisaMgr {
    /// To "actualize" a visa means to adjust it for the context in which it is deployed.
    /// The contexts are:
    /// - On an ingress node we send a full visa which may also have forwarding instuctions
    ///   when there are links that need to be traversed.
    /// - On an intermediary node we send a very truncated visa: just the ID and forwarding
    ///   instructions.
    /// - On an egress node we send a full visa, no forwarding info.
    ///
    /// In every context the copy's `prev_hop` names the node before `target_node` on the
    /// path, and is unset on the ingress node and for a visa with no path of two or more
    /// nodes (zl-zipline#245).
    ///
    /// Every path that delivers a copy to a node builds it here, so this is also where its
    /// grant horizon is recorded ([GrantHorizons], zl-zipline#248).
    pub async fn actualize_visa_for_target_node(
        &self,
        mut visa: Visa,
        target_node: &IpAddr,
    ) -> (result: Result<Visa, ServiceError>)
        ensures
            // The copy has the visa's id and expiry, and grants the same or, on a node that only forwards, nothing.
            result matches Ok(copy) ==> {
                &&& copy.issuer_id == visa.issuer_id
                &&& copy.expires == visa.expires
                &&& copy.dock_pep == visa.dock_pep || copy.dock_pep is None
            },
    {
        self.record_grant_horizon(visa.issuer_id, target_node);
        let Some(path) = self.path_of(visa.issuer_id)? else {
            return Ok(visa);
        };
        if path.len() < 2 {
            // should not happen but just in case, treat as no path.
            return Ok(visa);
        }

        // The path is in flow order (see [path_for_flow]), so a node's role is its position
        // on it: packets enter at the front and leave at the back. Deliberately NOT keyed off
        // `md.requesting_node` -- the requester is not always the ingress node, and treating
        // it as one told the destination node to forward the flow back towards its source.
        let vctx = if path[0] == *target_node {
            VCtx::Ingress
        } else if path[path.len() - 1] == *target_node {
            VCtx::Egress
        } else {
            VCtx::Intermediary
        };

        // Every node's copy names the node before it on the path: the only node it may accept
        // a StreamIdRequest for this visa from (zl-zipline#245). The ingress node is first on
        // the path, so its copy has none -- the flow starts there.
        visa.prev_hop = prev_hop(&path, target_node);

        match vctx {
            // The flow terminates here, so there is nothing to forward: the full visa, with
            // only its previous hop set above.
            VCtx::Egress => Ok(visa),

            // Both other roles forward one hop further along the path -- given [A, B, C, D],
            // A forwards to B, B to C, C to D. Only the visa contents differ: the ingress
            // node also docks the flow, an intermediary purely relays it.
            VCtx::Ingress | VCtx::Intermediary => {
                let Some(next_hop) = next_hop(&path, target_node) else {
                    return Err(no_next_hop(&path, target_node));
                };
                let fpep = forward_to(next_hop);
                if matches!(vctx, VCtx::Ingress) {
                    visa.fwd_pep = Some(fpep);
                    Ok(visa)
                } else {
                    Ok(to_forwarding_visa(visa, fpep))
                }
            }
        }
    }

    /// Record that a copy of `visa_id` for `node` may land there until one
    /// [config::GRANT_HORIZON] from now ([GrantHorizons]). A path that decides whether a
    /// copy goes out must record this before it decides: a revoke acked between the
    /// decision and the record would otherwise find no horizon and be torn down, while
    /// the copy still goes out after it.
    // TRUSTED: records a time in memory; no contract mentions it.
    #[verifier::external_body]
    fn record_grant_horizon(&self, visa_id: u64, node: &IpAddr) {
        self.horizons
            .lock()
            .unwrap()
            .handed_out
            .insert((visa_id, *node), Instant::now() + config::GRANT_HORIZON);
    }

    /// The recorded path of a live visa, in flow order; `None` if it is not forwarded.
    // TRUSTED: reads the store; nothing is assumed about the path.
    #[verifier::external_body]
    fn path_of(&self, visa_id: u64) -> Result<Option<Vec<IpAddr>>, ServiceError> {
        Ok(self.repo.get_visa_metadata_by_id(visa_id)?.path)
    }
}

// TRUSTED: searches a list; nothing is assumed about the result.
#[verifier::external_body]
fn prev_hop(path: &[IpAddr], target_node: &IpAddr) -> Option<IpAddr> {
    prev_hop_in_path(path, target_node).copied()
}

// TRUSTED: searches a list; nothing is assumed about the result.
#[verifier::external_body]
fn next_hop(path: &[IpAddr], target_node: &IpAddr) -> Option<IpAddr> {
    next_hop_in_path(path, target_node).copied()
}

// TRUSTED: a struct literal; no contract mentions it.
#[verifier::external_body]
fn forward_to(next_hop: IpAddr) -> FwdPep {
    FwdPep {
        next_hop,
        style: FwdPepStyle::OneWay, // TODO: Not sure when to set this to symmetric.
    }
}

// TRUSTED: writes to the log and builds the error, whose text no proof depends on.
#[verifier::external_body]
fn no_next_hop(path: &[IpAddr], target_node: &IpAddr) -> ServiceError {
    error!(target: VISA, "error actualizing visa for node {target_node} on path {path:?}: no next_hop found");
    ServiceError::Internal("failed to actualize visa".into())
}

} // verus!

impl VisaMgr {
    /// The visas for the `register_vss` reply of `node_addr`, which has just registered
    /// its VSS at `vss_addr`: only the node's copy of a NEW VS->VSS visa (J5b, see
    /// [crate::core_visas::issue_vss_visa]).
    ///
    /// The relay, the node the visa service docks on, gets an empty reply: the visa service
    /// reaches its VSS over `lo` ([crate::visa_bootstrap::is_relay], zl-zipline#279).
    ///
    /// That copy has to ride in the reply: it is what lets the visa service open the VSS
    /// connection, so it cannot be pushed over it. Everything else pending for the node --
    /// its J5a VSAPI pair included -- is pushed over VSS once that connection is up, in
    /// ingress-last order (operator decision, 2026-11-13, see [VisaMgr::deliverable_visas_for_node]).
    pub async fn post_register_vss_visas_for_node(
        &self,
        asm: Arc<Assembly>,
        node_addr: &IpAddr,
        vss_addr: &SocketAddr,
        session: Option<&str>,
    ) -> Result<Vec<Visa>, ServiceError> {
        if crate::visa_bootstrap::is_relay(&asm, node_addr) {
            info!(target: VISA, "node {node_addr} hosts the visa service: its VSS is reached over lo, so no VSS visa (J5b)");
            return Ok(Vec::new());
        }
        let visa_id =
            crate::core_visas::issue_vss_visa(&asm, node_addr, vss_addr.port(), session).await?;
        self.vss_visas_by_id(node_addr, Some(visa_id)).await
    }

    /// The VSS visa `visa_id` of `node_addr`, read from the store and made
    /// ready to grant to the node, or none if `visa_id` is none (the relay
    /// gets no VSS visa): what a `registerVss` answers with, the first time
    /// and on a retry.
    ///
    /// ## Errors
    /// The visa cannot be read, or is gone (revoked or purged).
    pub async fn vss_visas_by_id(
        &self,
        node_addr: &IpAddr,
        visa_id: Option<u64>,
    ) -> Result<Vec<Visa>, ServiceError> {
        let Some(visa_id) = visa_id else {
            return Ok(Vec::new());
        };
        let visa = self.repo.get_visa_by_id(visa_id)?;
        Ok(vec![
            self.actualize_visa_for_target_node(visa, node_addr).await?,
        ])
    }

    /// Build one direction of a joining peer's bootstrap flow, with the id `visa_id` its
    /// plan reserved: the visa that lets `peer`
    /// reach the visa service's VSAPI port through `relay` before it has a VS-API session
    /// (ZODE_LINKS.md J3). Only the bootstrap operation's plan (`journal::bootstrap`) calls
    /// this, after checking the narrow rule; its commit stores the visa
    /// (`HeldVisaWrites::plan_mint`). Pure: no I/O.
    ///
    /// `direction` picks which half of the flow this visa is for. A visa carries exactly one
    /// dock PEP and one path orientation, so the two halves cannot share one:
    /// - [Direction::Forward] is the peer's own requests, `peer:any -> vs:VSAPI`, ingressing
    ///   at the peer and forwarded to the relay, where the visa service docks.
    /// - [Direction::Reverse] is the visa service's replies, `vs:VSAPI -> peer:any`,
    ///   ingressing at the relay and forwarded to the peer.
    ///
    /// This deliberately bypasses policy evaluation: the peer has no actor until it has
    /// authenticated, and a peering declared in policy *is* the authorization (J3). `policy`
    /// is the caller's view, the one the peering was selected from, so the generation
    /// recorded on the visa is the one that authorized it.
    ///
    /// The path is stitched from the peering, `[peer, relay]` (reversed for the reverse
    /// half), never routed: the peer's link may not be in the router yet, and for a peer
    /// that is still connected a routed path could run back through the peer itself. In v1
    /// the relay is the node the visa service docks on (J3), so the path ends there.
    ///
    /// The visa carries no session keys. The peer's DH public key may still be stored from
    /// its previous join, but it may have restarted with a new one, and nothing it holds now
    /// has been authenticated: it authenticates over these visas.
    ///
    /// Every request builds a NEW visa, valid for [BOOTSTRAP_VISA_LIFETIME] (J6). Its commit
    /// records it installed on both nodes at once, never pending: the relay hands both
    /// copies over itself (installing its own, passing the peer's on in ZDP message 146), so
    /// nothing may push them.
    pub fn bootstrap_visa(
        asm: &Assembly,
        policy: &Policy,
        peer: &IpAddr,
        relay: &IpAddr,
        direction: Direction,
        visa_id: u64,
    ) -> Result<VisaWithMetadata, ServiceError> {
        let vs_addr = asm.config.get_vs_addr();
        let vsapi_port = asm.config.core.vsapi_port.unwrap_or(config::VSAPI_PORT);
        // The wildcard port sits on the peer's side in both directions: it is the client,
        // so its port is unknown until it picks one. [build_visa] derives the same for a
        // BiDirectional packet in each direction.
        let (ft, path) = match direction {
            Direction::Forward => (
                make_fivetuple_tcp(*peer, vs_addr, 0, vsapi_port)?,
                vec![*peer, *relay],
            ),
            Direction::Reverse => (
                make_fivetuple_tcp(vs_addr, *peer, vsapi_port, 0)?,
                vec![*relay, *peer],
            ),
        };
        let pkt_data = PacketDesc {
            five_tuple: ft,
            comm_flags: CommFlag::BiDirectional,
            opening: false,
        };
        build_visa(
            visa_id,
            // No session keys (see above).
            KeySet::new(&[], &[]),
            relay,
            &pkt_data,
            &Hit::new_no_signal(0, direction),
            Some(path),
            BOOTSTRAP_VISA_ZPL.to_string(),
            policy.get_version().unwrap_or(0),
            policy.vinst(),
            SystemTime::now() + BOOTSTRAP_VISA_LIFETIME,
        )
    }
}

verus! {

impl VisaMgr {
    /// Placeholder implementation, called concurrently.
    /// Called after making use of libeval to check policy.
    /// No checking to see if visa already exists.
    /// Fake keys.
    ///
    /// Note that visa state with respect to the requesting node is set to PENDING_INSTALL.
    ///
    /// A path is created from the route using the direction inforation in the hit.
    ///
    /// Once stored, the visa passes two commit checks before it is returned: the route
    /// check ([VisaMgr::revoke_if_route_down]) and, given the in-progress mark the
    /// request read before it read its actors and policy (`commit_generation`), the check
    /// against concurrent revocation ([VisaMgr::check_commit_overlap]). The visa is
    /// stored [db::CommitState::Pending], and so withheld from delivery, until both have
    /// passed, when it is marked committed; one refused is revoked, left pending, and an
    /// error returned. The mark is persisted: a visa the visa service crashed before
    /// checking is revoked at the next start ([VisaMgr::revoke_uncommitted_visas]).
    ///
    /// This returns a FULL visa.
    pub async fn create_visa(
        &self,
        asm: &Assembly,
        requesting_node: &IpAddr,
        pdesc: &PacketDesc,
        hit: &Hit,
        route: &Route,
        source_zpl: impl Into<String>,
        policy_version: u64,
        vinst: u64,
        expiration_time: SystemTime,
        commit_generation: u64,
    ) -> (result: Result<VisaWithMetadata, ServiceError>)
        ensures
            // The visa grants the packet in the hit's direction and no more, until the time it was given.
            result matches Ok(created) ==> grants_packet(created.visa, *pdesc, hit.direction)
                && created.visa.dock_pep is Some && created.visa.expires == expiration_time,
            // Its record says who asked, for which packet and role, and under which policy.
            result matches Ok(created) ==> {
                &&& created.metadata.requesting_node == *requesting_node
                &&& created.metadata.five_tuple == pdesc.five_tuple
                &&& created.metadata.direction == hit.direction
                &&& created.metadata.policy_version == policy_version
                &&& created.metadata.created_vinst == vinst
            },
            // It passed the checks that follow its storing: its route is up and no revocation overlapped the request.
            result matches Ok(created) ==> passed_commit_checks(created, *route, commit_generation),
    {
        let path = path_for_flow(asm, &pdesc.five_tuple.source_addr, route).await?;
        let visa_id = self.next_visa_id().await?;
        let vwmd = build_visa(
            visa_id,
            session_key_for(asm, pdesc).await?,
            requesting_node,
            pdesc,
            hit,
            path,
            source_zpl.into(),
            policy_version,
            vinst,
            expiration_time,
        )?;
        self.store_pending(&vwmd).await?;
        self.run_commit_checks(asm, &vwmd, route, commit_generation).await?;
        Ok(vwmd)
    }

    // TRUSTED: a counter in the store; no contract mentions the number.
    #[verifier::external_body]
    async fn next_visa_id(&self) -> Result<u64, ServiceError> {
        Ok(self.repo.get_next_visa_id().await?)
    }

    /// Store a new visa pending its commit checks, so withheld from delivery until they
    /// pass; every node on the path, the requesting one too, starts pending install.
    // TRUSTED: writes to the store; nothing is assumed about it.
    #[verifier::external_body]
    async fn store_pending(&self, vwmd: &VisaWithMetadata) -> Result<(), ServiceError> {
        self.repo
            .store_visa(
                &vwmd.visa,
                vwmd.metadata.clone(),
                db::NodeVisaState::PendingInstall,
                db::CommitState::Pending,
            )
            .await?;
        info!("created visa {}", vwmd.visa.issuer_id);
        Ok(())
    }

    /// Check a visa that was just stored, and make it deliverable if it passes: its route
    /// is up, and no control operation since `commit_generation` may have missed it. If
    /// not, it is revoked (or quarantined), stays pending, and its request fails.
    async fn run_commit_checks(
        &self,
        asm: &Assembly,
        vwmd: &VisaWithMetadata,
        route: &Route,
        commit_generation: u64,
    ) -> (result: Result<(), ServiceError>)
        ensures
            // It succeeds only for a visa that passed every check.
            result is Ok ==> passed_commit_checks(*vwmd, *route, commit_generation),
    {
        // Test seam (zl-zipline#248): a revocation landing right after the store.
        // Compiled out of release.
        #[cfg(test)]
        crate::visareq_worker::race_gate::pause_if_gated(
            &vwmd.metadata.requesting_node,
            crate::visareq_worker::race_gate::Point::AfterStore,
        )
        .await;

        // The path was derived from the live router after the route was chosen, so it
        // must also still end where the destination is docked now.
        let path = recorded_path(&vwmd.metadata);
        let egress = match path {
            Some(_) => docking_node_now(asm, &vwmd.metadata.five_tuple.dest_addr).await,
            None => None,
        };
        self.revoke_if_route_down(asm, vwmd.visa.issuer_id, links_of(route), path, egress)
            .await?;
        self.check_commit_overlap(asm, vwmd, commit_generation).await?;
        self.mark_committed(vwmd, Ghost((*route, commit_generation))).await
    }

    /// Mark a visa that passed its commit checks committed ([db::CommitState]), making it
    /// deliverable. A visa that cannot be marked stays withheld, so its request is
    /// refused and the visa revoked ([VisaMgr::refuse_at_commit]).
    // TRUSTED: writes to the store; nothing is assumed about it. The verifier checks the precondition at each call.
    #[verifier::external_body]
    async fn mark_committed(
        &self,
        vwmd: &VisaWithMetadata,
        _checked: Ghost<(Route, u64)>,
    ) -> Result<(), ServiceError>
        requires
            // No visa becomes deliverable before it passed every check, for its route and the value its request read.
            passed_commit_checks(*vwmd, _checked@.0, _checked@.1),
    {
        let visa_id = vwmd.visa.issuer_id;
        let why = match self.repo.mark_visa_committed(visa_id).await {
            Ok(true) => return Ok(()),
            Ok(false) => "it expired before it was committed".to_string(),
            Err(e) => format!("marking it committed failed: {e}"),
        };
        Err(self.refuse_at_commit(visa_id, &why).await)
    }
}

/// The nodes on the visa's path, if it records one.
fn recorded_path(metadata: &VisaMetadata) -> (path: Option<&[IpAddr]>)
    ensures
        path is Some == metadata.path is Some,
        path matches Some(nodes) ==> nodes@ == metadata.path->0@,
{
    match &metadata.path {
        Some(path) => Some(path.as_slice()),
        None => None,
    }
}

// TRUSTED: returns a field.
#[verifier::external_body]
fn links_of(route: &Route) -> (links: &[LinkId])
    ensures links@ == route_links(*route),
{
    &route.links
}

/// The node that the actor at `addr` docks at now.
// TRUSTED: reads the docking table; the contract only names what was read.
#[verifier::external_body]
async fn docking_node_now(asm: &Assembly, addr: &IpAddr) -> (dock: Option<IpAddr>)
    ensures dock matches Some(node) ==> traffic_enters_at(*addr, node),
{
    docking_node_for_addr(asm, addr).await
}

// TRUSTED: asks the router; the contract only names what was read.
#[verifier::external_body]
fn route_still_valid(asm: &Assembly, links: &[LinkId], path: Option<&[IpAddr]>) -> (valid: bool)
    ensures valid ==> route_up(links@, match path { Some(nodes) => Some(nodes@), None => None }),
{
    asm.topo_mgr.route_still_valid(links, path)
}

/// Whether an operation that can invalidate the visa overlapped its request.
// TRUSTED: asks the mark, whose answer is proven (MarkState::overlapped); the contract only names what it was asked.
#[verifier::external_body]
fn mark_overlapped(asm: &Assembly, start: u64, visa: VisaReach<'_>) -> (overlapped: bool)
    ensures !overlapped ==> none_overlapped(start, visa.endpoints@, visa.path@),
{
    asm.journal.mark.overlapped(start, visa)
}

// TRUSTED: builds the error, whose text no proof depends on.
#[verifier::external_body]
fn revoked_meanwhile(visa_id: u64) -> ServiceError {
    ServiceError::Internal(format!("visa {visa_id}: revoked while it was issued"))
}

} // verus!

impl VisaMgr {
    /// Revoke every visa still [db::CommitState::Pending] its commit check: the visa
    /// service stopped between such a visa's store and its check, so the check never
    /// decided it (zl-zipline#248). Startup calls this before the workers and the VS-API
    /// listener start. Such a visa is never delivered anyway; revoking it also takes it
    /// off its nodes' pending lists. Returns the number quarantined, as
    /// [VisaMgr::revoke_visa_ids] does; those stay pending, so withheld, and the next
    /// start revokes them again.
    pub async fn revoke_uncommitted_visas(&self) -> u32 {
        let ids = self.repo.list_uncommitted_visa_ids();
        if !ids.is_empty() {
            info!(target: VISA, "revoking {} visa(s) left uncommitted by the previous run", ids.len());
        }
        self.revoke_visa_ids(&ids).await
    }
}

verus! {

impl VisaMgr {
    /// Commit-time check for a just-stored visa (zl-zipline#224). A link on its route
    /// may have gone down, or its id moved to another edge, after the route was chosen
    /// and before the visa was stored; `path` is the visa's recorded node path, against
    /// which each route link's endpoints are checked, and `egress` the destination's
    /// docking node, at which that path must end;
    /// the link-down revocation pass lists the visas stored when it ran, so it can miss
    /// this one. Called once the visa is committed: if the link went down before this
    /// check, the check catches it; if it goes down after, the pass finds the visa.
    ///
    /// A stale visa is marked `PendingRevoke` and an error is returned either way, so
    /// `create_visa` never hands it out. If the revocation write fails, the visa is also
    /// quarantined -- never handed out by [VisaMgr::get_pending_visas_for_node], which
    /// also retries the revocation -- and an error is returned so `create_visa` does not
    /// return it either. This works whether a route link went down or was removed.
    pub(crate) async fn revoke_if_route_down(
        &self,
        asm: &Assembly,
        visa_id: u64,
        links: &[LinkId],
        path: Option<&[IpAddr]>,
        egress: Option<IpAddr>,
    ) -> (result: Result<(), ServiceError>)
        ensures
            // The route is up now, and the visa is not revoked.
            result is Ok ==> route_up(links@, match path { Some(nodes) => Some(nodes@), None => None }) && unrevoked(visa_id),
            // A recorded path ends at the egress node.
            result is Ok && path is Some ==> egress is Some && path->0@.len() > 0 && path->0@.last() == egress->0,
    {
        // With a recorded path, it must end at the destination's docking node
        // (`egress`, looked up afresh): the path itself was derived from the mutable
        // router after the route was chosen, so a link id moved in between would
        // otherwise validate against a path to the wrong node.
        let ends_ok = match (path, egress) {
            (Some(p), Some(e)) => p.len() > 0 && p[p.len() - 1] == e,
            (Some(_), None) => false,
            (None, _) => true,
        };
        if ends_ok && route_still_valid(asm, links, path) {
            // The route looks valid now, but a link may have gone down and come back
            // up since the visa was stored: its revocation pass then revoked the visa
            // already, and link recovery must not make it issuable again.
            if !self.is_issuable(visa_id) {
                return Err(revoked_meanwhile(visa_id));
            }
            return Ok(());
        }
        // Revoked, but never hand it out: the requester would otherwise get an Allow
        // and a visa on a route that is already down.
        Err(self
            .refuse_at_commit(visa_id, "a link on its route went down while it was issued")
            .await)
    }

    /// Commit check against concurrent revocation (zl-zipline#248), for the visa `vwmd`
    /// that [VisaMgr::create_visa] just stored from a request that read the in-progress
    /// mark ([crate::journal::mark::InvalidationMark::read]) as `start` before it read
    /// its actors and policy.
    ///
    /// If no operation that can invalidate this visa overlapped the request
    /// ([crate::journal::mark::InvalidationMark::overlapped]), every such operation the
    /// request did not see reads the visa set after this one was stored, and revokes it
    /// if it must. Otherwise one may have read the state or the visa set before this
    /// visa was stored: the visa is revoked and the request refused, whatever the state
    /// now says -- the state the visa service holds may not show the change yet (a
    /// trusted service's new attributes are refreshed only for actors behind live
    /// visas). The node re-requests. An operation that cannot touch this visa (a
    /// disconnect of an actor that is not one of its endpoints or its requester, and
    /// declares no link on its path) does not refuse it.
    async fn check_commit_overlap(
        &self,
        asm: &Assembly,
        vwmd: &VisaWithMetadata,
        start: u64,
    ) -> (result: Result<(), ServiceError>)
        ensures
            // No operation that covers the visa's source, destination, requesting node or path overlapped the request.
            result is Ok ==> none_overlapped(start, ends_of(vwmd.metadata), path_or_none(vwmd.metadata)),
    {
        let metadata = &vwmd.metadata;
        let endpoints = [
            metadata.five_tuple.source_addr,
            metadata.five_tuple.dest_addr,
            metadata.requesting_node,
        ];
        let path = match recorded_path(metadata) {
            Some(path) => path,
            None => &[],
        };
        let reach = VisaReach {
            endpoints: &endpoints,
            path,
        };
        proof {
            assert(endpoints@ =~= ends_of(*metadata));
            assert(path@ =~= path_or_none(*metadata));
        }
        if !mark_overlapped(asm, start, reach) {
            return Ok(());
        }
        Err(self
            .refuse_at_commit(vwmd.visa.issuer_id, OVERLAPPED_AT_COMMIT)
            .await)
    }

    /// Revoke a just-stored visa that must not be handed out, and return the error its
    /// request is refused with. `why` names the cause in the logs and the error. If the
    /// revocation write fails, the visa is also quarantined ([VisaMgr::quarantine]): it
    /// is never handed out, and its revocation is retried.
    // TRUSTED: writes to the store or the quarantine, and builds the error; nothing is assumed about it.
    #[verifier::external_body]
    async fn refuse_at_commit(&self, visa_id: u64, why: &str) -> ServiceError {
        warn!(target: VISA, "visa {visa_id}: {why}; revoking it");
        if let Err(e) = self.mark_visa_revoked(visa_id).await {
            self.quarantine(visa_id);
            return ServiceError::Internal(format!(
                "visa {visa_id}: {why}, and revoking it failed: {e}"
            ));
        }
        ServiceError::Internal(format!("visa {visa_id}: {why}; revoked"))
    }

    /// Whether the visa can still be handed out ([db::VisaRepo::is_issuable]).
    // TRUSTED: reads the store; the contract only names what was read.
    #[verifier::external_body]
    fn is_issuable(&self, visa_id: u64) -> (issuable: bool)
        ensures issuable ==> unrevoked(visa_id),
    {
        self.repo.is_issuable(visa_id)
    }

}

} // verus!

impl VisaMgr {
    /// Visas waiting to be installed on `node_addr`. Quarantined visas (see
    /// [VisaMgr::revoke_if_route_down]) are never returned; this call also retries
    /// their revocation, so housekeeping drives the retry.
    pub async fn get_pending_visas_for_node(
        &self,
        node_addr: &IpAddr,
    ) -> Result<Vec<Visa>, ServiceError> {
        self.retry_quarantined_revocations().await;
        let snapshot = self
            .repo
            .get_visas_for_node_by_state(node_addr, db::NodeVisaState::PendingInstall)?;
        // Test seam (zl-zipline#248): a commit check finishing after the rows were read.
        // Compiled out of release.
        #[cfg(test)]
        crate::visareq_worker::race_gate::pause_if_gated(
            node_addr,
            crate::visareq_worker::race_gate::Point::AfterPendingSnapshot,
        )
        .await;
        // The copy's state is read again: a revoke written after the rows were read
        // leaves it no longer `PendingInstall` here. A copy refused at commit stays
        // uncommitted, so withheld.
        let visas = snapshot
            .into_iter()
            .filter(|v| {
                !self.is_withheld(v.issuer_id)
                    && self.repo.get_node_visa_state(v.issuer_id, node_addr)
                        == Some(db::NodeVisaState::PendingInstall)
            })
            .collect();
        Ok(visas)
    }

    /// The visas pending on `node_addr` that may be pushed to it now: those from
    /// [VisaMgr::get_pending_visas_for_node], minus any copy for the *ingress* of a visa's
    /// path (its first node) while another node on the path has not yet acknowledged its
    /// own copy.
    ///
    /// This is the "ingress last" rule (operator decision, 2026-11-13, ZODE_LINKS.md J11). The ingress is
    /// where a flow enters the fabric, and installing a visa there is what makes the node
    /// use it -- for a visa superseding one with the same five-tuple, it starts the rebind.
    /// Holding the ingress copy back until every other hop holds its copy means the rebind
    /// never reaches a hop that cannot bind it. The VSS worker's push goes through here, so
    /// the rule holds whichever order the acknowledgements arrive in. A visa with no path
    /// has one node and no ordering.
    pub async fn deliverable_visas_for_node(
        &self,
        node_addr: &IpAddr,
    ) -> Result<Vec<Visa>, ServiceError> {
        let pending = self.get_pending_visas_for_node(node_addr).await?;
        Ok(pending
            .into_iter()
            .filter(|v| self.other_hops_installed_if_ingress(v.issuer_id, node_addr))
            .collect())
    }

    /// True unless `node_addr` is the first node of the visa's path and some other node on
    /// the path has not acknowledged its copy (is not `Installed`). See
    /// [VisaMgr::deliverable_visas_for_node].
    fn other_hops_installed_if_ingress(&self, visa_id: u64, node_addr: &IpAddr) -> bool {
        let Ok(md) = self.repo.get_visa_metadata_by_id(visa_id) else {
            return false; // gone meanwhile: nothing to deliver
        };
        match md.path.as_deref() {
            Some([ingress, rest @ ..]) if ingress == node_addr => rest.iter().all(|hop| {
                self.repo.get_node_visa_state(visa_id, hop) == Some(db::NodeVisaState::Installed)
            }),
            _ => true,
        }
    }

    /// Whether `visa_id` may still be granted to `node_addr`: staged there as
    /// `PendingInstall` or `Installed`, and not withheld ([VisaMgr::is_withheld]). For visas prepared before
    /// the operation that hands them out (`register_vss`): one revoked, acknowledged or
    /// quarantined meanwhile must not be granted again.
    ///
    /// The hold is checked before the state is read (see
    /// [VisaMgr::get_pending_visas_for_node]).
    pub fn still_grantable(&self, visa_id: u64, node_addr: &IpAddr) -> bool {
        !self.is_withheld(visa_id)
            && matches!(
                self.repo.get_node_visa_state(visa_id, node_addr),
                Some(db::NodeVisaState::PendingInstall | db::NodeVisaState::Installed)
            )
    }

    /// The visas among `ids` that `node_addr` may fetch by ID (`visaRequestById`), each
    /// actualized for `node_addr` ([VisaMgr::actualize_visa_for_target_node]). An ID the
    /// node may not have is left out: the schema reads a missing visa as "does not exist
    /// for that node". See [VisaMgr::fetchable_by_node] for the rule (zl-zipline#262).
    ///
    /// A node fetches a visa by ID only when it does not hold it, typically on a Stream ID
    /// Request from its previous hop. Its copy is then usually still waiting for the VSS
    /// push, which cannot reach it yet (no VSS connection during a join, or a restart).
    /// So the fetch hands out every copy the push would deliver now, or already has.
    ///
    /// The fetch is read-only (operator decision, 2026-11-13): it never marks a copy `Installed`. The VSS
    /// push stays the only acknowledged delivery, so ingress last waits on real
    /// acknowledgements; the push of a copy already fetched is a no-op on the node.
    pub async fn visas_for_node_by_ids(
        &self,
        node_addr: &IpAddr,
        ids: &[u64],
    ) -> Result<Vec<Visa>, ServiceError> {
        let mut visas = Vec::with_capacity(ids.len());
        for &id in ids {
            // The horizon goes first ([VisaMgr::record_grant_horizon]); building the copy
            // records it again, later. Only for a copy staged on the node, so a node
            // asking for arbitrary IDs cannot grow the horizon map.
            if self.repo.get_node_visa_state(id, node_addr).is_some() {
                self.record_grant_horizon(id, node_addr);
            }
            if !self.fetchable_by_node(id, node_addr) {
                debug!(target: VISA, "node {node_addr} requested visa {id}: not deliverable to it");
                continue;
            }
            // Test seam (zl-zipline#248): a revoke sent and acked while the fetched copy
            // is being built. Compiled out of release.
            #[cfg(test)]
            crate::visareq_worker::race_gate::pause_if_gated(
                node_addr,
                crate::visareq_worker::race_gate::Point::AfterFetchCheck,
            )
            .await;
            match self.get_visa_with_metadata_by_id(id).await? {
                Some(vwm) => match self
                    .actualize_visa_for_target_node(vwm.visa, node_addr)
                    .await
                {
                    Ok(v) => visas.push(v),
                    Err(_) => {
                        debug!(target: VISA, "node {node_addr} requested visa {id} but actualization failed")
                    }
                },
                None => debug!(target: VISA, "node {node_addr} requested visa {id} but not found"),
            }
        }
        Ok(visas)
    }

    /// Whether `node_addr` may fetch its copy of `visa_id` by ID: the copy is
    /// `Installed` (already delivered), or `PendingInstall` and the VSS push would deliver
    /// it now -- the push holds back only the ingress copy, until every other hop has
    /// acknowledged its own ([VisaMgr::deliverable_visas_for_node]). A quarantined copy is
    /// never fetchable. These are [VisaMgr::still_grantable]'s states, but the node state
    /// is read once here: a copy turned `PendingRevoke` by a concurrent sweep or link-down
    /// between two reads must not pass as delivered.
    ///
    /// The hold is checked before the state is read (see
    /// [VisaMgr::get_pending_visas_for_node]).
    fn fetchable_by_node(&self, visa_id: u64, node_addr: &IpAddr) -> bool {
        if self.is_withheld(visa_id) {
            return false;
        }
        match self.repo.get_node_visa_state(visa_id, node_addr) {
            Some(db::NodeVisaState::Installed) => true,
            Some(db::NodeVisaState::PendingInstall) => {
                self.other_hops_installed_if_ingress(visa_id, node_addr)
            }
            _ => false,
        }
    }

    /// Whether `visa_id` must not be delivered now: not committed ([db::CommitState]) or
    /// quarantined ([VisaMgr::quarantine]). The commit state is read first: a visa
    /// refused at commit is quarantined while it stays uncommitted, so reading in this
    /// order can never miss both.
    pub(crate) fn is_withheld(&self, visa_id: u64) -> bool {
        self.repo.is_uncommitted(visa_id) || self.quarantine.lock().unwrap().contains(&visa_id)
    }

    /// Quarantine a visa whose revocation write failed: it is never handed out by
    /// [VisaMgr::get_pending_visas_for_node], which also retries the revocation until
    /// it succeeds. Covers visas installed or pending on any route, whatever later
    /// happens to the link that made them stale.
    pub(crate) fn quarantine(&self, visa_id: u64) {
        self.quarantine.lock().unwrap().insert(visa_id);
    }

    /// Try again to revoke every quarantined visa; drop each one whose revocation
    /// now succeeds (or that no longer exists).
    async fn retry_quarantined_revocations(&self) {
        let ids: Vec<u64> = self.quarantine.lock().unwrap().iter().copied().collect();
        for visa_id in ids {
            match self.mark_visa_revoked(visa_id).await {
                Ok(_) => {
                    self.quarantine.lock().unwrap().remove(&visa_id);
                    info!(target: VISA, "visa {visa_id}: quarantined stale visa revoked on retry");
                }
                Err(e) => {
                    warn!(target: VISA, "visa {visa_id}: quarantined stale visa still not revoked: {e}")
                }
            }
        }
    }

    pub async fn get_pending_visa_ids_for_node(
        &self,
        node_addr: &IpAddr,
    ) -> Result<Vec<u64>, ServiceError> {
        let visa_ids = self
            .repo
            .get_visa_ids_for_node_by_state(node_addr, db::NodeVisaState::PendingInstall)?;
        Ok(visa_ids)
    }

    pub async fn get_installed_visa_ids_for_node(
        &self,
        node_addr: &IpAddr,
    ) -> Result<Vec<u64>, ServiceError> {
        let visa_ids = self
            .repo
            .get_visa_ids_for_node_by_state(node_addr, db::NodeVisaState::Installed)?;
        Ok(visa_ids)
    }

    pub async fn get_num_pending_install_visas(
        &self,
        node_addr: &IpAddr,
    ) -> Result<u32, ServiceError> {
        let pending_revokes = self
            .repo
            .get_count_visas_for_node_by_state(node_addr, db::NodeVisaState::PendingInstall)?;
        Ok(pending_revokes)
    }

    pub async fn get_num_pending_revoked_visas(
        &self,
        node_addr: &IpAddr,
    ) -> Result<u32, ServiceError> {
        let pending_revokes = self
            .repo
            .get_count_visas_for_node_by_state(node_addr, db::NodeVisaState::PendingRevoke)?;
        Ok(pending_revokes)
    }

    /// Register that visa `visa_id` has been installed on node at ZPR address
    /// `node_addr`, after the node acknowledged a push.
    ///
    /// This is a CAS (Compare And Swap) `PendingInstall -> Installed`: if the
    /// check-all-visas-due-to-new-policy sweep marked the node `PendingRevoke`
    /// while the push RPC was in flight the transition misses and we leave the
    /// state... so PendingRevoke wins, and housekeeping sends the revoke.
    pub async fn visa_installed(
        &self,
        visa_id: u64,
        node_addr: &IpAddr,
    ) -> Result<(), ServiceError> {
        self.install_cas(visa_id, node_addr).await?;
        Ok(())
    }

    /// Decide, in one store step, whether `node_addr`'s copy of `visa_id` is handed out
    /// in a VS-API reply (zl-zipline#248): the `PendingInstall -> Installed` CAS, run
    /// before the reply is built. `false` -- the copy was revoked, acknowledged or never
    /// staged, or the visa is quarantined -- means it must not go out. A revoke after the
    /// CAS moves the copy to `PendingRevoke` and goes out over VSS; if it overtakes the
    /// reply, the grant horizon ([VisaMgr::revoke_acked]) sends it once more.
    pub async fn grant_copy(&self, visa_id: u64, node_addr: &IpAddr) -> Result<bool, ServiceError> {
        if self.is_withheld(visa_id) {
            return Ok(false);
        }
        // Test seam (zl-zipline#248): a revocation landing while the grant waits for the
        // store. Compiled out of release.
        #[cfg(test)]
        crate::visareq_worker::race_gate::pause_if_gated(
            node_addr,
            crate::visareq_worker::race_gate::Point::InsideGrant,
        )
        .await;
        let installed = self.install_cas(visa_id, node_addr).await?
            // Already `Installed`: a VSS push delivered the copy first, so handing it out
            // again grants nothing new.
            || self.repo.get_node_visa_state(visa_id, node_addr)
                == Some(db::NodeVisaState::Installed);
        // Checked again after the CAS (codex pass 4): a revocation whose write failed
        // while the grant waited for the store quarantines the visa but leaves the copy
        // `PendingInstall`, so the CAS still applies. The copy then stays `Installed`
        // without going out; the quarantine retry marks it `PendingRevoke`, and the node,
        // not holding it, acks the revoke.
        Ok(installed && !self.is_withheld(visa_id))
    }

    /// The `PendingInstall -> Installed` CAS behind [VisaMgr::visa_installed] and
    /// [VisaMgr::grant_copy]. Returns whether it applied, logging why when it did not.
    async fn install_cas(&self, visa_id: u64, node_addr: &IpAddr) -> Result<bool, ServiceError> {
        let applied = self
            .repo
            .transition_node_visa_state(
                *node_addr,
                visa_id,
                db::NodeVisaState::PendingInstall,
                db::NodeVisaState::Installed,
            )
            .await?;
        if !applied {
            // The CAS misses for two very different reasons; say which. An already-Installed
            // or PendingRevoke state is expected (a re-ack, or the sweep won the race), but a
            // node with no entry at all means the visa was never staged for it -- e.g. the
            // node is not on the visa's path, or the stored visa predates it being there.
            match self.repo.get_node_visa_state(visa_id, node_addr) {
                Some(state) => {
                    debug!(target: VISA, "visa {visa_id} install ack for node {node_addr} did not apply: state is {state:?}, not PendingInstall; leaving it")
                }
                None => {
                    warn!(target: VISA, "visa {visa_id} install ack for node {node_addr} did not apply: the visa is not staged for that node at all")
                }
            }
        }
        Ok(applied)
    }

    /// Snapshot of `(visa_id, metadata)` for all live visas — for the sweep.
    pub async fn list_visa_metadata(&self) -> Vec<(u64, VisaMetadata)> {
        self.repo.list_visa_metadata().await
    }

    /// The actors at either end of a live visa: those a change to what they
    /// hold can revoke a visa of.
    pub async fn actors_behind_live_visas(&self) -> HashSet<IpAddr> {
        self.list_visa_metadata()
            .await
            .into_iter()
            .flat_map(|(_, md)| [md.five_tuple.source_addr, md.five_tuple.dest_addr])
            .collect()
    }

    /// Mark every node of a visa `PendingRevoke`. Used by the visa sweep. See
    /// [db::VisaRepo::mark_visa_revoked].
    pub async fn mark_visa_revoked(&self, visa_id: u64) -> Result<bool, ServiceError> {
        Ok(self.repo.mark_visa_revoked(visa_id).await?)
    }

    /// Remove a visa entirely (Redis + memory). See [db::VisaRepo::remove_visa].
    pub async fn remove_visa(&self, visa_id: u64) -> Result<(), ServiceError> {
        self.repo.remove_visa(visa_id).await?;
        Ok(())
    }

    /// Check whether a live visa still references any node.
    pub async fn visa_has_node_refs(&self, visa_id: u64) -> bool {
        self.repo.visa_has_node_refs(visa_id).await
    }

    /// The visa IDs for a node currently marked `PendingRevoke`, minus those whose revoke
    /// the node acked inside the grant horizon and that wait to be sent once more
    /// ([VisaMgr::revoke_acked]).
    pub async fn get_pending_revoke_visa_ids_for_node(
        &self,
        node_addr: &IpAddr,
    ) -> Result<Vec<u64>, ServiceError> {
        let ids = self
            .repo
            .get_visa_ids_for_node_by_state(node_addr, db::NodeVisaState::PendingRevoke)?;
        let horizons = self.horizons.lock().unwrap();
        let now = Instant::now();
        Ok(ids
            .into_iter()
            .filter(|id| !horizons.is_held(*id, node_addr, now))
            .collect())
    }

    /// Post-ack VSS revoke teardown, keeping the two-step ordering in one place: drop
    /// the node from the record if it is still `PendingRevoke`, then remove the
    /// whole visa once no node references remain.
    ///
    /// The ack of a revoke sent (`sent_at`, taken before the RPC) while the node's copy
    /// may still land ([GrantHorizons], zl-zipline#248) tears nothing down: the revoke may
    /// have overtaken the grant, however late its ack is processed. The copy stays
    /// `PendingRevoke`, held back until the horizon has passed, and the next heartbeat
    /// after it sends the revoke once more; that ack tears it down.
    pub async fn revoke_acked(&self, node_addr: IpAddr, visa_id: u64, sent_at: Instant) {
        let may_still_land = {
            let mut horizons = self.horizons.lock().unwrap();
            let until = horizons.may_land_until(visa_id, &node_addr);
            let may_still_land = sent_at < until;
            if may_still_land {
                horizons.held.insert((visa_id, node_addr), until);
            }
            may_still_land
        };
        if may_still_land {
            debug!(target: VISA, "visa {visa_id}: revoke acked by {node_addr} while its grant may still land; sending it once more after the grant horizon");
            return;
        }
        if let Err(e) = self
            .repo
            .remove_node_if_pending_revoke(node_addr, visa_id)
            .await
        {
            warn!(target: VISA, "error tearing down revoked node {node_addr} on visa {visa_id}: {e}");
            return;
        }
        if !self.visa_has_node_refs(visa_id).await {
            if let Err(e) = self.remove_visa(visa_id).await {
                warn!(target: VISA, "error removing orphaned visa {visa_id}: {e}");
            }
        }
    }

    /// Re-evaluate an existing visa against the given policy snapshot, with the
    /// actors as held ([visa_verdict]). Test-only. Rebuilds
    /// the packet from the stored five-tuple, resolves both actors, and
    /// delegates the eval to the shared `evaluate_against_policy` function.
    ///
    /// Note that AAA-related visas are not re-evaluated by this function.
    /// TODO: Possibly needs more thought for how to deal with cases where an auth service
    /// is removed by policy.
    ///
    /// A bootstrap visa ([BOOTSTRAP_VISA_ZPL]) is not evaluated either: it was minted from
    /// the relay's policy peering with the joiner, so it is rechecked against that alone
    /// (`visa_bootstrap::bootstrap_visa_authorized`), whatever the route or link state.
    ///
    /// ### returns
    /// - `SkipUnresolvedActor` = an actor could not be resolved (skip, don't bump)
    /// - `AllowSameRoute` = still allowed on the same route
    /// - `Revoke` = denied, allowed only in the other role, or allowed but the
    ///   selected route changed. Denial already folds in an undocked endpoint or
    ///   missing route.
    ///
    /// A still-allowed visa whose newly-selected route differs from the stored
    /// `metadata.path` is treated as a revoke: rather than migrate a single visa
    /// id between paths in place, we revoke it and let the next actor comm
    /// install a fresh visa on the current route.
    #[cfg(test)]
    pub async fn recheck_visa_allowed(
        &self,
        asm: &Assembly,
        metadata: &VisaMetadata,
        psnap: &PolicySnapshot,
    ) -> Result<VisaRecheck, ServiceError> {
        // A genuinely absent actor is unresolved (skipped); a store read error
        // is propagated, so a sweep counts it as a failure and keeps the work
        // for a retry instead of treating the visa as settled (#63 review).
        let reader = asm.actor_mgr.actor_reader();
        visa_verdict(asm, metadata, psnap, |addr| {
            match reader.get_actor_by_zpr_addr(addr) {
                Ok(actor) => Ok(Some(actor)),
                Err(StoreError::NotFound(_)) => Ok(None),
                Err(e) => Err(e.into()),
            }
        })
    }

    /// Reserve `count` visa ids for a control operation's plan to mint visas
    /// with ([db::VisaRepo::reserve_visa_ids]).
    ///
    /// ## Errors
    /// A store error.
    pub async fn reserve_visa_ids(&self, count: u64) -> Result<Vec<u64>, StoreError> {
        self.repo.reserve_visa_ids(count).await
    }

    /// Hold off every other visa write, for a transaction the caller commits
    /// itself ([db::HeldVisaWrites]): the journal's applier.
    pub async fn hold_visa_writes(&self) -> db::HeldVisaWrites<'_> {
        self.repo.hold().await
    }

    /// Designed to be used to setup database in clean state as we prepare for a
    /// fresh node joining.
    pub async fn clear_node_state(&self, node_addr: &IpAddr) -> Result<(), ServiceError> {
        self.repo.clear_node_state(node_addr).await?;
        Ok(())
    }

    /// Remove all visas tied to the listed actors, assumes the actors have departed.
    ///
    /// For each visa with a departed endpoint we mark every node `PendingRevoke`
    /// so VSS housekeeping revokes it from the nodes still holding it, then
    /// removes the visa on ack. A visa left with no node refs (its only node was
    /// already dropped by a node disconnect) is dropped here instead of
    /// waiting for TTL.
    ///
    /// Returns the number of visas whose revocation could not be persisted (quarantined
    /// in memory only, see [VisaMgr::revoke_visa_ids]). A caller that must know the
    /// revocation is durable records an obligation instead, or as well: the reconciler
    /// keeps it until this returns 0.
    pub async fn remove_visas_for_actors(
        &self,
        actor_addrs: &[IpAddr],
    ) -> Result<u32, ServiceError> {
        if actor_addrs.is_empty() {
            return Ok(0);
        }
        let ids = self.get_visa_ids_for_actors(actor_addrs).await?;
        Ok(self.revoke_visa_ids(&ids).await)
    }

    /// Revoke each of `ids` everywhere: mark every node holding it `PendingRevoke`, so VSS
    /// housekeeping revokes it from those nodes and removes it on their acks. A visa with
    /// no node left to revoke from is removed at once instead of waiting for its TTL.
    /// A visa whose revocation write fails is quarantined ([VisaMgr::quarantine]): never
    /// handed out, and its revocation retried by housekeeping. The rest carry on. The visas
    /// themselves are never changed.
    ///
    /// Returns the number of visas quarantined: a caller that must know the revocation
    /// is durable (the reconciler, zl-zipline#289) treats any as a failure, because a
    /// restart loses the in-memory quarantine. A caller that only revokes as a fast
    /// path, such as a disconnect, records an obligation first (zl-zipline#290).
    pub async fn revoke_visa_ids(&self, ids: &[u64]) -> u32 {
        let mut quarantined = 0u32;
        for &id in ids {
            // Log-and-continue: one failure must not strand the remaining visas.
            match self.repo.mark_visa_revoked(id).await {
                Ok(true) => {}
                Ok(false) => continue, // vanished/expired between query and mark
                Err(e) => {
                    self.quarantine(id);
                    quarantined += 1;
                    warn!(target: VISA, "failed to mark visa {id} revoked, quarantined for retry: {e}");
                    continue;
                }
            }
            // No node left to revoke to (purely-local visa already cleared) -> drop now.
            if !self.visa_has_node_refs(id).await {
                if let Err(e) = self.remove_visa(id).await {
                    warn!(target: VISA, "failed to remove orphaned visa {id}: {e}");
                }
            }
        }
        quarantined
    }

    /// Drop expired visas from the in-memory store, and grant horizons that have passed.
    /// Called by housekeeping.
    pub fn purge_expired_visas(&self) -> Result<(), ServiceError> {
        self.horizons.lock().unwrap().prune(Instant::now());
        self.repo.purge_expired()?;
        Ok(())
    }

    /// Get all the visa IDs (non-expired).
    pub async fn list_all_visa_ids(&self) -> Result<Vec<u64>, ServiceError> {
        let visa_ids = self.repo.list_visa_ids()?;
        Ok(visa_ids)
    }

    /// Live visa IDs referencing any of the given actor endpoint addresses.
    pub async fn get_visa_ids_for_actors(
        &self,
        actor_addrs: &[IpAddr],
    ) -> Result<Vec<u64>, ServiceError> {
        Ok(self.repo.get_visa_ids_for_actors(actor_addrs)?)
    }

    /// Shorthand and slightly more race-condition safe way of calling `get_visa_by_id` and `get_visa_metadata_by_id`.
    /// Returns None if either the visa or the metadata is not found.
    pub async fn get_visa_with_metadata_by_id(
        &self,
        visa_id: u64,
    ) -> Result<Option<VisaWithMetadata>, ServiceError> {
        match self.repo.get_visa_by_id(visa_id) {
            Ok(visa) => match self.repo.get_visa_metadata_by_id(visa_id) {
                Ok(md) => Ok(Some(VisaWithMetadata { visa, metadata: md })),
                Err(StoreError::NotFound(_)) => Ok(None),
                Err(e) => Err(ServiceError::from(e)),
            },
            Err(StoreError::NotFound(_)) => Ok(None),
            Err(e) => Err(ServiceError::from(e)),
        }
    }

    /// Get just the visa (no metadata) using the visa ID.
    /// Returns None if not found.
    #[allow(dead_code)]
    pub async fn get_visa_by_id(&self, visa_id: u64) -> Result<Option<Visa>, ServiceError> {
        match self.repo.get_visa_by_id(visa_id) {
            Ok(visa) => Ok(Some(visa)),
            Err(StoreError::NotFound(_)) => Ok(None),
            Err(e) => Err(ServiceError::from(e)),
        }
    }

    /// Get just the visa metadata using the visa ID.
    /// Returns None if not found.
    #[allow(dead_code)]
    pub async fn get_visa_metadata_by_id(
        &self,
        visa_id: u64,
    ) -> Result<Option<VisaMetadata>, ServiceError> {
        match self.repo.get_visa_metadata_by_id(visa_id) {
            Ok(md) => Ok(Some(md)),
            Err(StoreError::NotFound(_)) => Ok(None),
            Err(e) => Err(ServiceError::from(e)),
        }
    }
}

verus! {

/// The session key for a visa on `pdesc`: the source actor's A2A DH public key as the ingress
/// key and the destination actor's as the egress key, or no keys at all unless both actors
/// sent one.
///
/// A flow between a node and the visa service gets no keys either (operator decision, 2026-11-13). Those are a
/// node's core visas -- its VSAPI pair (J5a), its VSS visa (J5b) and their renewals (J9) --
/// and they must carry exactly the session keys of the visas they supersede, because a node
/// refuses to rebind a live stream onto a visa whose session keys differ (J11). The first of
/// them, the bootstrap pair, cannot carry keys: the joiner has not authenticated, so it has
/// no authenticated key yet ([VisaMgr::bootstrap_visa]). So none of them does. The
/// traffic on these flows is the VS-API and VSS connections, which run over TLS of their
/// own. (Neither TLS client verifies the server's certificate yet: see `vss_worker`.)
// TRUSTED: reads the actors' public keys; nothing is assumed about the keys.
#[verifier::external_body]
async fn session_key_for(asm: &Assembly, pdesc: &PacketDesc) -> Result<KeySet, ServiceError> {
    if is_node_vs_flow(asm, pdesc).await? {
        return Ok(KeySet::new(&[], &[]));
    }
    let ingress_key = a2a_dh_pubkey_bytes(asm, &pdesc.five_tuple.source_addr).await?;
    let egress_key = a2a_dh_pubkey_bytes(asm, &pdesc.five_tuple.dest_addr).await?;
    if ingress_key.is_empty() || egress_key.is_empty() {
        return Ok(KeySet::new(&[], &[]));
    }
    Ok(KeySet::new(&ingress_key, &egress_key))
}

} // verus!

/// True if `pdesc` runs between the visa service and a node, in either direction: the flows
/// of a node's core visas (`core_visas`).
async fn is_node_vs_flow(asm: &Assembly, pdesc: &PacketDesc) -> Result<bool, ServiceError> {
    let vs = asm.config.get_vs_addr();
    let ft = &pdesc.five_tuple;
    let other = if ft.source_addr == vs {
        ft.dest_addr
    } else if ft.dest_addr == vs {
        ft.source_addr
    } else {
        return Ok(false);
    };
    let actor = asm.actor_mgr.get_actor_by_zpr_addr(&other).await?;
    Ok(actor.is_some_and(|a| a.is_node()))
}

/// Gets public key as bytes.
/// Returns empty bytes when the actor's key is not found.
async fn a2a_dh_pubkey_bytes(asm: &Assembly, addr: &IpAddr) -> Result<Vec<u8>, ServiceError> {
    match asm.actor_mgr.get_a2a_dh_pubkey_by_zpr_addr(addr).await? {
        Some(key) => Ok(key.public_key),
        None => {
            debug!(target: VISA, "actor {addr} sent no A2A DH public key; visa session key will be empty");
            Ok(Vec::new())
        }
    }
}

verus! {

/// `visa` as a node gets it that only forwards the flow: without what it grants.
fn to_forwarding_visa(mut visa: Visa, fwd_pep: FwdPep) -> (forwarding: Visa)
    ensures
        forwarding.issuer_id == visa.issuer_id,
        forwarding.expires == visa.expires,
        forwarding.dock_pep is None,
{
    visa.visa_type = VisaType::ForwardOnly;
    visa.dock_pep = None;
    visa.fwd_pep = Some(fwd_pep);
    visa
}

} // verus!

/// The node that hands off to `target_node` on `path`: the one before it, since the path runs
/// in flow order. `None` if `target_node` is the ingress node or is not on the path at all.
fn prev_hop_in_path<'a>(path: &'a [IpAddr], target_node: &IpAddr) -> Option<&'a IpAddr> {
    let pos = path.iter().position(|n| n == target_node)?;
    path.get(pos.checked_sub(1)?)
}

/// The node `target_node` hands off to on `path`: the next one along, since the path runs in
/// flow order. `None` if `target_node` is the egress node or is not on the path at all.
fn next_hop_in_path<'a>(path: &'a [IpAddr], target_node: &IpAddr) -> Option<&'a IpAddr> {
    let pos = path.iter().position(|n| n == target_node)?;
    path.get(pos + 1)
}

/// Concrete answers of [build_visa]. The verifier derives each one from the function's contract alone, and `cargo test`
/// checks the real code gives it.
#[cfg(test)]
mod spots {
    use super::*;
    use vstd::pervasive::runtime_assert;
    use zpr::packet_info::L3Type;

    verus! {

    // TRUSTED: test fixture; a constant.
    #[verifier::external_body]
    fn address() -> (addr: IpAddr)
        ensures addr is V6,
    {
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    }

    // TRUSTED: test fixture; a constant.
    #[verifier::external_body]
    fn ipv4_address() -> (addr: IpAddr)
        ensures addr is V4,
    {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    }

    // TRUSTED: test fixture; no keys, and the contract states nothing about them.
    #[verifier::external_body]
    fn no_keys() -> KeySet {
        KeySet::default()
    }

    // TRUSTED: test fixture; it fills in the fields its contract states.
    #[verifier::external_body]
    fn packet(number: u8, from: u16, to: u16, flag: CommFlag) -> (request: PacketDesc)
        ensures
            protocol(request) == number, source_port(request) == from, dest_port(request) == to,
            request.comm_flags == flag, request.five_tuple.source_addr is V6, request.five_tuple.dest_addr is V6,
    {
        PacketDesc {
            five_tuple: VsapiFiveTuple::new(L3Type::Ipv6, address(), address(), number, from, to),
            comm_flags: flag,
            opening: false,
        }
    }

    /// What the visa for `request`, matched in direction `direction`, grants; `None` if there is no visa.
    fn grant(request: &PacketDesc, direction: Direction) -> (pep: Option<DockPepType>)
        ensures
            pep is Some == expressible(*request, direction),
            pep matches Some(granted) ==> pep_grants(granted, *request, direction),
    {
        let hit = Hit { match_idx: 0, direction, signal: None, route_predicate: None, route: None };
        match build_visa(1, no_keys(), &address(), request, &hit, None, String::new(), 1, 1, SystemTime::now()) {
            Ok(built) => match built.visa.dock_pep {
                Some(dock) => Some(dock.pep),
                None => None,
            },
            Err(_) => None,
        }
    }

    /// pdd_spot: a request to port 443 gets a visa for port 443 from any client port, sent by the client.
    #[test]
    fn spot_request_opens_client_port() {
        let request = packet(TCP, 4242, 443, CommFlag::BiDirectional);
        match grant(&request, Direction::Forward) {
            Some(DockPepType::TCP(ports)) => {
                runtime_assert(ports.source_port == 0);
                runtime_assert(ports.dest_port == 443);
                runtime_assert(matches!(ports.endpoint, EndpointT::Client));
            },
            _ => runtime_assert(false),
        }
    }

    /// pdd_refute: a request's visa doesn't open every port of the server.
    #[cfg(pdd_refute = "request_opens_server_port")]
    #[test]
    fn refute_request_opens_server_port() {
        let request = packet(TCP, 4242, 443, CommFlag::BiDirectional);
        match grant(&request, Direction::Forward) {
            Some(DockPepType::TCP(ports)) => {
                runtime_assert(ports.dest_port == 0); // must fail: request_opens_server_port
            },
            _ => runtime_assert(false),
        }
    }

    /// pdd_spot: a reply from port 443 gets a visa from port 443 to any client port, sent by the server.
    #[test]
    fn spot_reply_opens_client_port() {
        let request = packet(TCP, 443, 4242, CommFlag::BiDirectional);
        match grant(&request, Direction::Reverse) {
            Some(DockPepType::TCP(ports)) => {
                runtime_assert(ports.source_port == 443);
                runtime_assert(ports.dest_port == 0);
                runtime_assert(matches!(ports.endpoint, EndpointT::Server));
            },
            _ => runtime_assert(false),
        }
    }

    /// pdd_refute: a reply's visa doesn't let the server send requests.
    #[cfg(pdd_refute = "reply_sent_as_client")]
    #[test]
    fn refute_reply_sent_as_client() {
        let request = packet(TCP, 443, 4242, CommFlag::BiDirectional);
        match grant(&request, Direction::Reverse) {
            Some(DockPepType::TCP(ports)) => {
                runtime_assert(matches!(ports.endpoint, EndpointT::Client)); // must fail: reply_sent_as_client
            },
            _ => runtime_assert(false),
        }
    }

    /// pdd_spot: a visa for a one-way flow has the packet's exact ports.
    #[test]
    fn spot_one_way_keeps_both_ports() {
        let request = packet(TCP, 4242, 443, CommFlag::UniDirectional);
        match grant(&request, Direction::Forward) {
            Some(DockPepType::TCP(ports)) => {
                runtime_assert(ports.source_port == 4242);
                runtime_assert(ports.dest_port == 443);
            },
            _ => runtime_assert(false),
        }
    }

    /// pdd_refute: a one-way flow's visa doesn't open the client's port.
    #[cfg(pdd_refute = "one_way_opens_client_port")]
    #[test]
    fn refute_one_way_opens_client_port() {
        let request = packet(TCP, 4242, 443, CommFlag::UniDirectional);
        match grant(&request, Direction::Forward) {
            Some(DockPepType::TCP(ports)) => {
                runtime_assert(ports.source_port == 0); // must fail: one_way_opens_client_port
            },
            _ => runtime_assert(false),
        }
    }

    /// pdd_spot: an ICMPv6 type and code of one byte each get a visa. A larger one gets none, as does ICMPv4.
    #[test]
    fn spot_only_expressible_packets_get_a_visa() {
        let largest = packet(IPV6_ICMP, 255, 255, CommFlag::UniDirectional);
        runtime_assert(grant(&largest, Direction::Forward).is_some());
        let large_type = packet(IPV6_ICMP, 256, 0, CommFlag::UniDirectional);
        runtime_assert(grant(&large_type, Direction::Forward).is_none());
        let large_code = packet(IPV6_ICMP, 128, 256, CommFlag::UniDirectional);
        runtime_assert(grant(&large_code, Direction::Forward).is_none());
        let icmp_v4 = packet(1, 8, 0, CommFlag::UniDirectional);
        runtime_assert(grant(&icmp_v4, Direction::Forward).is_none());
    }

    /// pdd_spot: a packet to or from server port 0 gets no visa, since 0 in a visa is any port. Port 0 of the client is
    /// no problem.
    #[test]
    fn spot_server_port_zero_gets_no_visa() {
        let request = packet(TCP, 4242, 0, CommFlag::BiDirectional);
        runtime_assert(grant(&request, Direction::Forward).is_none());
        let reply = packet(UDP, 0, 4242, CommFlag::BiDirectional);
        runtime_assert(grant(&reply, Direction::Reverse).is_none());
        let from_any_client = packet(TCP, 0, 443, CommFlag::BiDirectional);
        runtime_assert(grant(&from_any_client, Direction::Forward).is_some());
    }

    /// pdd_refute: server port 0 gets no visa for UDP either.
    #[cfg(pdd_refute = "server_port_zero_granted")]
    #[test]
    fn refute_server_port_zero_granted() {
        let request = packet(UDP, 4242, 0, CommFlag::BiDirectional);
        runtime_assert(grant(&request, Direction::Forward).is_some()); // must fail: server_port_zero_granted
    }

    /// pdd_spot: ICMPv6 type 0 gets no visa, and neither does ICMPv6 between IPv4 addresses.
    #[test]
    fn spot_icmp_needs_a_type_and_ipv6() {
        let no_type = packet(IPV6_ICMP, 0, 0, CommFlag::UniDirectional);
        runtime_assert(grant(&no_type, Direction::Forward).is_none());
        // The contract is about the protocol, which the changed addresses leave alone.
        proof { reveal(protocol); }
        let mut over_ipv4 = packet(IPV6_ICMP, 128, 0, CommFlag::UniDirectional);
        over_ipv4.five_tuple.source_addr = ipv4_address();
        over_ipv4.five_tuple.dest_addr = ipv4_address();
        runtime_assert(grant(&over_ipv4, Direction::Forward).is_none());
    }

    /// A rule's hit in direction `direction`.
    fn hit_in(direction: Direction) -> (hit: Hit)
        ensures hit.direction == direction,
    {
        Hit { match_idx: 0, direction, signal: None, route_predicate: None, route: None }
    }

    /// pdd_spot: a visa for replies is kept by the first rule that allows replies, and not by one that allows requests.
    #[test]
    fn spot_role_of_a_kept_visa() {
        let both = vec![hit_in(Direction::Forward), hit_in(Direction::Reverse)];
        runtime_assert(matches!(first_in_role(&both, Direction::Reverse), Some(1)));
        let requests = vec![hit_in(Direction::Forward)];
        runtime_assert(first_in_role(&requests, Direction::Reverse).is_none());
    }

    /// pdd_refute: a rule that allows only requests doesn't keep a visa for replies.
    #[cfg(pdd_refute = "other_role_keeps_visa")]
    #[test]
    fn refute_other_role_keeps_visa() {
        let requests = vec![hit_in(Direction::Forward)];
        runtime_assert(first_in_role(&requests, Direction::Reverse).is_some()); // must fail: other_role_keeps_visa
    }

    /// pdd_refute: an ICMPv6 code isn't cut to one byte.
    #[cfg(pdd_refute = "icmp_code_cut")]
    #[test]
    fn refute_icmp_code_cut() {
        let large_code = packet(IPV6_ICMP, 128, 256, CommFlag::UniDirectional);
        runtime_assert(grant(&large_code, Direction::Forward).is_some()); // must fail: icmp_code_cut
    }

    } // verus!
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{FakeDb, VisaRepo};
    use crate::test_helpers::{
        make_adapter_actor_defexp, make_node_actor_defexp, make_pdesc, make_visa,
    };
    use std::sync::Arc;
    use std::time::Duration;

    async fn make_mgr() -> VisaMgr {
        make_mgr_with_db().await.0
    }

    /// A [VisaMgr] on a fresh [FakeDb], and the store.
    async fn make_mgr_with_db() -> (VisaMgr, Arc<FakeDb>) {
        let db = Arc::new(FakeDb::new());
        (
            VisaMgr::new(VisaRepo::for_test(db.clone(), 1).await.unwrap()),
            db,
        )
    }

    /// Revoke the visas of `node` as a node disconnect does (`journal::disconnect`):
    /// plan under held writes, commit the ops in one transaction, apply.
    async fn revoke_departed_node(mgr: &VisaMgr, db: &FakeDb, node: IpAddr) {
        use crate::db::DbConnection;
        let held = mgr.hold_visa_writes().await;
        let revocation = held.plan_revocation(&[node], &[node]).unwrap();
        db.atomic_pipeline(&held.ops(&revocation)).await.unwrap();
        held.apply(revocation);
    }

    // The default visa from make_visa has source fd5a:5052::10, dest fd5a:5052::20,
    // TCP source_port=1234, dest_port=443.
    const NODE_ADDR: &str = "fd5a:5052::1";
    const SRC_ADDR: &str = "fd5a:5052::10";
    const DST_ADDR: &str = "fd5a:5052::20";

    #[test]
    fn test_next_hop_empty() {
        let path = vec![];
        let target = "fd5a:5052::2".parse().unwrap();
        assert_eq!(next_hop_in_path(&path, &target), None);
    }

    #[test]
    fn test_next_hop_one_elem() {
        let n0 = "fd5a:5052::1".parse().unwrap();
        let n1 = "fd5a:5052::2".parse().unwrap();
        let path = vec![n0];
        assert_eq!(next_hop_in_path(&path, &n0), None);
        assert_eq!(next_hop_in_path(&path, &n1), None);
    }

    #[test]
    fn test_next_hop_two_elem() {
        let n0 = "fd5a:5052::1".parse().unwrap();
        let n1 = "fd5a:5052::2".parse().unwrap();
        let path = vec![n0, n1];
        assert_eq!(next_hop_in_path(&path, &n0), Some(&n1));
        // n1 is the egress end: nothing beyond it.
        assert_eq!(next_hop_in_path(&path, &n1), None);
    }

    #[test]
    fn test_next_hop_three_elem() {
        let n0 = "fd5a:5052::1".parse().unwrap();
        let n1 = "fd5a:5052::2".parse().unwrap();
        let n2 = "fd5a:5052::3".parse().unwrap();
        let unknown = "fd5a:5052::4".parse().unwrap();
        let path = vec![n0, n1, n2];
        assert_eq!(next_hop_in_path(&path, &n0), Some(&n1));
        assert_eq!(next_hop_in_path(&path, &n1), Some(&n2));
        assert_eq!(next_hop_in_path(&path, &n2), None);

        assert_eq!(next_hop_in_path(&path, &unknown), None);
    }

    // --- actualize_visa_for_target_node tests ---

    // Path nodes used by actualize tests; distinct from the constants above.
    const PATH_NODE_A: &str = "fd5a:5052::a"; // ingress position
    const PATH_NODE_B: &str = "fd5a:5052::b"; // intermediary position
    const PATH_NODE_C: &str = "fd5a:5052::c"; // egress position

    /// Three-node path [A, B, C] used by the actualize tests.
    fn three_node_path() -> Vec<IpAddr> {
        vec![
            PATH_NODE_A.parse().unwrap(),
            PATH_NODE_B.parse().unwrap(),
            PATH_NODE_C.parse().unwrap(),
        ]
    }

    /// Store a visa in the repo with the given path; requesting_node is the first path node (or A if no path).
    async fn store_test_visa(mgr: &VisaMgr, id: u64, path: Option<Vec<IpAddr>>) -> Visa {
        let visa = make_visa(id, Duration::from_secs(60));
        let requesting_node: IpAddr = path
            .as_ref()
            .and_then(|p| p.first())
            .cloned()
            .unwrap_or_else(|| PATH_NODE_A.parse().unwrap());
        let metadata = db::VisaMetadata::new(
            requesting_node,
            0,
            0,
            "zpl".to_string(),
            Direction::Forward,
            path,
            &make_pdesc(),
        );
        mgr.repo
            .store_visa(
                &visa,
                metadata,
                db::NodeVisaState::PendingInstall,
                db::CommitState::Committed,
            )
            .await
            .unwrap();
        visa
    }

    async fn store_test_visa_with_reqesting_node(
        mgr: &VisaMgr,
        id: u64,
        path: Option<Vec<IpAddr>>,
        requesting_node: IpAddr,
    ) -> Visa {
        let visa = make_visa(id, Duration::from_secs(60));
        let metadata = db::VisaMetadata::new(
            requesting_node,
            0,
            0,
            "zpl".to_string(),
            Direction::Forward,
            path,
            &make_pdesc(),
        );
        mgr.repo
            .store_visa(
                &visa,
                metadata,
                db::NodeVisaState::PendingInstall,
                db::CommitState::Committed,
            )
            .await
            .unwrap();
        visa
    }

    /// After a takeover (another process holds the instance lock), a visa
    /// request's store and a node's install ack write nothing: the visa
    /// path's writes are fenced on the lock, as the journal's commits are.
    #[tokio::test]
    async fn test_after_a_takeover_the_visa_path_writes_nothing() {
        use crate::db::DbConnection;
        use crate::test_helpers::{
            build_sweep_asm_with_db, create_sweep_visa, try_create_sweep_visa_on_route,
        };
        let (asm, node_a, db) = build_sweep_asm_with_db(false).await;
        let staged = create_sweep_visa(&asm, &node_a, 0).await;
        assert_eq!(
            asm.visa_mgr.repo.get_node_visa_state(staged, &node_a),
            Some(db::NodeVisaState::PendingInstall),
            "the ack below has a write to make"
        );
        // The visa id counter is a reservation, outside the fence.
        let visas = |db: &FakeDb| {
            let mut dump = db.dump(&["visa:"]);
            dump.remove("visa:next_visa_id");
            dump
        };
        let before = visas(&db);

        db.set("lock:vsinstance", "another-instance").await.unwrap();
        let route = libeval::route::Route::new_direct(node_a.into());
        let stored = try_create_sweep_visa_on_route(&asm, &node_a, 0, &route).await;
        let acked = asm.visa_mgr.visa_installed(staged, &node_a).await;

        assert!(stored.is_err(), "the store is fenced off: {stored:?}");
        assert!(acked.is_err(), "the ack is fenced off: {acked:?}");
        assert_eq!(visas(&db), before, "nothing was written");
    }

    /// No path in metadata → visa returned unchanged with no fwd_pep.
    #[tokio::test]
    async fn test_actualize_no_path_returns_unchanged() {
        let mgr = make_mgr().await;
        let node_addr: IpAddr = PATH_NODE_A.parse().unwrap();
        let visa = store_test_visa(&mgr, 1, None).await;

        let result = mgr
            .actualize_visa_for_target_node(visa, &node_addr)
            .await
            .unwrap();
        assert_eq!(result.issuer_id, 1);
        assert!(result.fwd_pep.is_none());
        assert!(result.prev_hop.is_none(), "no path, no previous hop");
    }

    /// Path with only one node → visa returned unchanged.
    #[tokio::test]
    async fn test_actualize_path_too_short_returns_unchanged() {
        let mgr = make_mgr().await;
        let node_addr: IpAddr = PATH_NODE_A.parse().unwrap();
        let visa = store_test_visa(&mgr, 1, Some(vec![node_addr.clone()])).await;

        let result = mgr
            .actualize_visa_for_target_node(visa, &node_addr)
            .await
            .unwrap();
        assert_eq!(result.issuer_id, 1);
        assert!(result.fwd_pep.is_none());
        // A single-node visa never arrives by StreamIdRequest, so it names no
        // previous hop (zl-zipline#245, operator decision, 2026-11-12).
        assert!(
            result.prev_hop.is_none(),
            "single-node visa, no previous hop"
        );
    }

    /// Each node's copy names the node before it on the flow-order path as its previous
    /// hop, which is the only node it may accept a StreamIdRequest for the visa from
    /// (zl-zipline#245). The ingress node has none: the flow starts there. The reverse
    /// visa stores its own flow order [C, B, A], so the roles and previous hops flip with it.
    #[tokio::test]
    async fn test_actualize_sets_prev_hop_from_flow_order_path() {
        let mgr = make_mgr().await;
        let a: IpAddr = PATH_NODE_A.parse().unwrap();
        let b: IpAddr = PATH_NODE_B.parse().unwrap();
        let c: IpAddr = PATH_NODE_C.parse().unwrap();
        let mut reverse_path = three_node_path();
        reverse_path.reverse();
        let forward = store_test_visa(&mgr, 1, Some(three_node_path())).await;
        let reverse = store_test_visa(&mgr, 2, Some(reverse_path)).await;

        // (visa, target node, expected prev_hop): ingress, intermediary, egress per direction.
        let cases = [
            (&forward, a, None),
            (&forward, b, Some(a)),
            (&forward, c, Some(b)),
            (&reverse, c, None),
            (&reverse, b, Some(c)),
            (&reverse, a, Some(b)),
        ];
        for (visa, node, expected) in cases {
            let result = mgr
                .actualize_visa_for_target_node(visa.clone(), &node)
                .await
                .unwrap();
            assert_eq!(
                result.prev_hop, expected,
                "visa {} actualized for {node}",
                visa.issuer_id
            );
        }
    }

    /// Ingress context (first node + Forward) → full visa with fwd_pep pointing to the second path node.
    #[tokio::test]
    async fn test_actualize_ingress_forward_sets_fwd_pep() {
        let mgr = make_mgr().await;
        let node_a: IpAddr = PATH_NODE_A.parse().unwrap();
        let node_b: IpAddr = PATH_NODE_B.parse().unwrap();
        let visa = store_test_visa(&mgr, 1, Some(three_node_path())).await;

        let result = mgr
            .actualize_visa_for_target_node(visa, &node_a)
            .await
            .unwrap();
        let fwd_pep = result.fwd_pep.expect("expected fwd_pep on ingress visa");
        assert_eq!(fwd_pep.next_hop, node_b);
        assert!(result.dock_pep.is_some(), "ingress visa retains dock_pep");
    }

    /// Egress context (last node + Forward) → full visa returned unchanged (no fwd_pep added).
    #[tokio::test]
    async fn test_actualize_egress_forward_returns_full_visa() {
        let mgr = make_mgr().await;
        let node_c: IpAddr = PATH_NODE_C.parse().unwrap();
        let visa = store_test_visa(&mgr, 1, Some(three_node_path())).await;

        let result = mgr
            .actualize_visa_for_target_node(visa, &node_c)
            .await
            .unwrap();
        assert!(result.fwd_pep.is_none());
        assert!(result.dock_pep.is_some(), "egress returns full visa");
    }

    /// A reverse-flow visa stores its own flow order [C, B, A], so C is the ingress end:
    /// full visa with fwd_pep towards B.
    #[tokio::test]
    async fn test_actualize_ingress_reverse_sets_fwd_pep() {
        let mgr = make_mgr().await;
        let node_b: IpAddr = PATH_NODE_B.parse().unwrap();
        let node_c: IpAddr = PATH_NODE_C.parse().unwrap();
        let mut path = three_node_path();
        path.reverse();
        let visa = store_test_visa(&mgr, 1, Some(path)).await;

        let result = mgr
            .actualize_visa_for_target_node(visa, &node_c)
            .await
            .unwrap();
        let fwd_pep = result
            .fwd_pep
            .expect("expected fwd_pep on ingress-reverse visa");
        assert_eq!(fwd_pep.next_hop, node_b);
        assert!(
            result.dock_pep.is_some(),
            "ingress-reverse visa retains dock_pep"
        );
    }

    /// The other end of that reverse-flow path [C, B, A]: A is egress, full visa unchanged.
    #[tokio::test]
    async fn test_actualize_egress_reverse_returns_full_visa() {
        let mgr = make_mgr().await;
        let node_a: IpAddr = PATH_NODE_A.parse().unwrap();
        let mut path = three_node_path();
        path.reverse();
        let visa = store_test_visa(&mgr, 1, Some(path)).await;

        let result = mgr
            .actualize_visa_for_target_node(visa, &node_a)
            .await
            .unwrap();
        assert!(result.fwd_pep.is_none());
        assert!(
            result.dock_pep.is_some(),
            "egress-reverse returns full visa"
        );
    }

    /// The bug this geometry replaced: a visa the VS mints pre-emptively names the flow's
    /// *destination* as the requesting node, and the destination must still come out egress.
    /// Keying the role off `requesting_node` instead handed it a fwd_pep pointing back at the
    /// node the packets arrived from, which ping-ponged binds between the two nodes.
    #[tokio::test]
    async fn test_actualize_role_ignores_requesting_node() {
        let mgr = make_mgr().await;
        let node_a: IpAddr = PATH_NODE_A.parse().unwrap();
        let node_c: IpAddr = PATH_NODE_C.parse().unwrap();
        // Flow runs A → C, but C is the node that asked for the visa.
        let visa =
            store_test_visa_with_reqesting_node(&mgr, 1, Some(three_node_path()), node_c).await;

        let at_c = mgr
            .actualize_visa_for_target_node(visa.clone(), &node_c)
            .await
            .unwrap();
        assert!(
            at_c.fwd_pep.is_none(),
            "destination node must not be told to forward the flow onwards"
        );
        assert!(at_c.dock_pep.is_some(), "destination docks the flow");

        let at_a = mgr
            .actualize_visa_for_target_node(visa, &node_a)
            .await
            .unwrap();
        assert_eq!(
            at_a.fwd_pep
                .expect("source node forwards into the fabric")
                .next_hop,
            PATH_NODE_B.parse::<IpAddr>().unwrap()
        );
    }

    /// Demonstrates the next_hop bug: for intermediary node B on path [A, B, C] with Forward
    /// direction, the correct next hop is C (the node AFTER B in the path), not A (the first
    /// node != B, as returned by the buggy iter().find()).
    #[tokio::test]
    async fn test_actualize_next_hop_bug_intermediary_forward() {
        let mgr = make_mgr().await;
        let node_b: IpAddr = PATH_NODE_B.parse().unwrap();
        let node_c: IpAddr = PATH_NODE_C.parse().unwrap();
        let visa = store_test_visa(&mgr, 1, Some(three_node_path())).await;

        let result = mgr
            .actualize_visa_for_target_node(visa, &node_b)
            .await
            .unwrap();
        assert_eq!(result.visa_type, VisaType::ForwardOnly);
        let fwd_pep = result
            .fwd_pep
            .expect("expected fwd_pep on intermediary visa");
        assert_eq!(
            fwd_pep.next_hop, node_c,
            "next hop for B (Forward) must be C, not A"
        );
    }

    /// Intermediary context → ForwardOnly visa: dock_pep stripped, fwd_pep set to node after target.
    #[tokio::test]
    async fn test_actualize_intermediary_returns_forwarding_only_visa() {
        let mgr = make_mgr().await;
        let node_b: IpAddr = PATH_NODE_B.parse().unwrap();
        let node_c: IpAddr = PATH_NODE_C.parse().unwrap();
        let visa = store_test_visa(&mgr, 1, Some(three_node_path())).await;

        let result = mgr
            .actualize_visa_for_target_node(visa, &node_b)
            .await
            .unwrap();
        assert_eq!(result.visa_type, VisaType::ForwardOnly);
        assert!(
            result.dock_pep.is_none(),
            "ForwardOnly visa has no dock_pep"
        );
        let fwd_pep = result
            .fwd_pep
            .expect("expected fwd_pep on intermediary visa");
        assert_eq!(fwd_pep.next_hop, node_c);
    }

    // --- create_visa multihop integration tests ---
    // These verify that create_visa uses the explicit route parameter to populate
    // metadata.path, mark all path nodes pending, and enable actualize to set fwd_pep.

    use crate::assembly::tests::new_assembly_for_tests;
    use libeval::route::LinkId;

    // Three nodes forming a linear chain: SRC → MID → DST (no direct SRC–DST link),
    // with one adapter docked at each end.
    const MH_SRC: &str = "fd5a:5052::a1";
    const MH_MID: &str = "fd5a:5052::b1";
    const MH_DST: &str = "fd5a:5052::c1";
    const MH_SRC_ADAPTER: &str = "fd5a:5052:1234::a100";
    const MH_DST_ADAPTER: &str = "fd5a:5052:1234::a200";

    /// Build an assembly with topology SRC→MID→DST and no direct SRC–DST link. The end
    /// adapters are docked so that [path_for_flow] can orient a flow between them.
    async fn make_multihop_assembly() -> Assembly {
        let asm = new_assembly_for_tests(None).await;
        let src: IpAddr = MH_SRC.parse().unwrap();
        let mid: IpAddr = MH_MID.parse().unwrap();
        let dst: IpAddr = MH_DST.parse().unwrap();
        asm.topo_mgr.add_node(src).unwrap();
        asm.topo_mgr.add_node(mid).unwrap();
        asm.topo_mgr.add_node(dst).unwrap();
        asm.topo_mgr
            .add_link(src, mid, LinkId("link-src-mid".into()), vec![], 1)
            .unwrap();
        asm.topo_mgr
            .add_link(mid, dst, LinkId("link-mid-dst".into()), vec![], 1)
            .unwrap();
        // MID carries SRC-DST traffic, so policy must list it as transit (zl-zipline#255).
        asm.topo_mgr.set_transit_nodes(&[mid]);
        for (adapter, node, cn) in [
            (MH_SRC_ADAPTER, src, "mh-src-adapter"),
            (MH_DST_ADAPTER, dst, "mh-dst-adapter"),
        ] {
            asm.actor_mgr
                .add_adapter_via_node(
                    &make_adapter_actor_defexp(adapter, cn),
                    &node,
                    &Default::default(),
                )
                .await
                .unwrap();
        }
        asm
    }

    /// create_visa with a multihop route records the full [src, mid, dst] path in metadata.
    #[tokio::test]
    async fn test_create_visa_multihop_path_stored_in_metadata() {
        let asm = make_multihop_assembly().await;
        let src: IpAddr = MH_SRC.parse().unwrap();
        let mid: IpAddr = MH_MID.parse().unwrap();
        let dst: IpAddr = MH_DST.parse().unwrap();

        let src_adapter: IpAddr = MH_SRC_ADAPTER.parse().unwrap();
        let dst_adapter: IpAddr = MH_DST_ADAPTER.parse().unwrap();

        let pdesc = PacketDesc::new_tcp_with_addr(src_adapter, dst_adapter, 12345, 80).unwrap();
        let hit = Hit::new_no_signal(0, Direction::Forward);
        let route = asm.topo_mgr.get_best_route(&src, &dst).unwrap(); // route between the nodes

        let visawmd = asm
            .visa_mgr
            .create_visa(
                &asm,
                &src,
                &pdesc,
                &hit,
                &route,
                "",
                0,
                0,
                SystemTime::now() + config::MAX_VISA_LIFETIME,
                asm.journal.mark.read().start(),
            )
            .await
            .unwrap();

        let metadata = asm
            .visa_mgr
            .repo
            .get_visa_metadata_by_id(visawmd.visa.issuer_id)
            .unwrap();
        assert_eq!(metadata.path, Some(vec![src, mid, dst]));
    }

    /// create_visa with a multihop route marks every path node (including the intermediary) pending.
    #[tokio::test]
    async fn test_create_visa_multihop_marks_all_path_nodes_pending() {
        let asm = make_multihop_assembly().await;
        let src: IpAddr = MH_SRC.parse().unwrap();
        let mid: IpAddr = MH_MID.parse().unwrap();
        let dst: IpAddr = MH_DST.parse().unwrap();
        let src_adapter: IpAddr = MH_SRC_ADAPTER.parse().unwrap();
        let dst_adapter: IpAddr = MH_DST_ADAPTER.parse().unwrap();
        let pdesc = PacketDesc::new_tcp_with_addr(src_adapter, dst_adapter, 12345, 80).unwrap();
        let hit = Hit::new_no_signal(0, Direction::Forward);
        let route = asm.topo_mgr.get_best_route(&src, &dst).unwrap();

        let visawmd = asm
            .visa_mgr
            .create_visa(
                &asm,
                &src,
                &pdesc,
                &hit,
                &route,
                "",
                0,
                0,
                SystemTime::now() + config::MAX_VISA_LIFETIME,
                asm.journal.mark.read().start(),
            )
            .await
            .unwrap();

        let visa_id = visawmd.visa.issuer_id;
        let pending_src = asm.visa_mgr.get_pending_visas_for_node(&src).await.unwrap();
        let pending_mid = asm.visa_mgr.get_pending_visas_for_node(&mid).await.unwrap();
        let pending_dst = asm.visa_mgr.get_pending_visas_for_node(&dst).await.unwrap();

        assert_eq!(
            pending_src.len(),
            1,
            "requesting node (src) must be pending"
        );
        assert_eq!(pending_mid.len(), 1, "intermediary (mid) must be pending");
        assert_eq!(pending_dst.len(), 1, "egress node (dst) must be pending");
        // All three pending entries refer to the same visa.
        assert!(pending_src.iter().any(|v| v.issuer_id == visa_id));
        assert!(pending_mid.iter().any(|v| v.issuer_id == visa_id));
        assert!(pending_dst.iter().any(|v| v.issuer_id == visa_id));
    }

    /// A reverse-direction visa covers packets sent by the forward flow's destination, so its
    /// path starts at that end: dst is the ingress node and must get a fwd_pep towards mid.
    #[tokio::test]
    async fn test_create_visa_reverse_multihop_requesting_node_gets_fwd_pep() {
        let asm = make_multihop_assembly().await;
        let src: IpAddr = MH_SRC.parse().unwrap();
        let mid: IpAddr = MH_MID.parse().unwrap();
        let dst: IpAddr = MH_DST.parse().unwrap();
        let src_adapter: IpAddr = MH_SRC_ADAPTER.parse().unwrap();
        let dst_adapter: IpAddr = MH_DST_ADAPTER.parse().unwrap();

        // Reverse packet: dst is the sender, src is the destination.
        let pdesc = PacketDesc::new_tcp_with_addr(dst_adapter, src_adapter, 54321, 80).unwrap();
        let hit = Hit::new_no_signal(0, Direction::Reverse);
        let route = asm.topo_mgr.get_best_route(&dst, &src).unwrap();

        let visawmd = asm
            .visa_mgr
            .create_visa(
                &asm,
                &dst,
                &pdesc,
                &hit,
                &route,
                "",
                0,
                0,
                SystemTime::now() + config::MAX_VISA_LIFETIME,
                asm.journal.mark.read().start(),
            )
            .await
            .unwrap();

        // dst is the ingress for reverse traffic; it must get fwd_pep pointing to mid.
        let actualized = asm
            .visa_mgr
            .actualize_visa_for_target_node(visawmd.visa.clone(), &dst)
            .await
            .unwrap();

        let fwd_pep = actualized
            .fwd_pep
            .expect("reverse ingress node (dst) must have fwd_pep on a multihop visa");
        assert_eq!(
            fwd_pep.next_hop, mid,
            "reverse ingress fwd_pep must point to the intermediary"
        );
        assert!(
            actualized.dock_pep.is_some(),
            "reverse ingress node retains dock_pep"
        );
    }

    /// Actualizing a multihop visa for the ingress node sets fwd_pep to the next hop.
    #[tokio::test]
    async fn test_create_visa_multihop_actualize_ingress_sets_fwd_pep() {
        let asm = make_multihop_assembly().await;
        let src: IpAddr = MH_SRC.parse().unwrap();
        let mid: IpAddr = MH_MID.parse().unwrap();
        let dst: IpAddr = MH_DST.parse().unwrap();
        let src_adapter: IpAddr = MH_SRC_ADAPTER.parse().unwrap();
        let dst_adapter: IpAddr = MH_DST_ADAPTER.parse().unwrap();
        let pdesc = PacketDesc::new_tcp_with_addr(src_adapter, dst_adapter, 12345, 80).unwrap();
        let hit = Hit::new_no_signal(0, Direction::Forward);
        let route = asm.topo_mgr.get_best_route(&src, &dst).unwrap();

        let visawmd = asm
            .visa_mgr
            .create_visa(
                &asm,
                &src,
                &pdesc,
                &hit,
                &route,
                "",
                0,
                0,
                SystemTime::now() + config::MAX_VISA_LIFETIME,
                asm.journal.mark.read().start(),
            )
            .await
            .unwrap();

        let actualized = asm
            .visa_mgr
            .actualize_visa_for_target_node(visawmd.visa.clone(), &src)
            .await
            .unwrap();

        let fwd_pep = actualized
            .fwd_pep
            .expect("ingress node must have a forwarding PEP on a multihop visa");
        assert_eq!(
            fwd_pep.next_hop, mid,
            "ingress fwd_pep must point to the intermediary"
        );
        assert!(
            actualized.dock_pep.is_some(),
            "ingress node retains the dock PEP"
        );
        // The egress node dst is not the target here, so this just confirms the visa
        // was created for the right endpoints.
        let _ = dst;
    }

    // --- A2A DH session key tests ---
    // create_visa reads both adapters' stored zpr.a2a_dh_pubkey attributes and carries
    // them in the DockPep session key.

    use libeval::attribute::{Attribute, key};
    use libeval::pubkey::encode_public_key;
    use zpr::vsapi_types::PublicKey;

    const SRC_ADAPTER: &str = "fd5a:5052:1234::a100";
    const DST_ADAPTER: &str = "fd5a:5052:1234::a200";

    async fn add_keyed_adapter(asm: &Assembly, zpr_addr: &str, cn: &str, key_bytes: &[u8]) {
        let mut actor = make_adapter_actor_defexp(zpr_addr, cn);
        actor
            .add_attribute(
                Attribute::builder(key::A2A_DH_PUBKEY)
                    .value(encode_public_key(&PublicKey::new(key_bytes))),
            )
            .unwrap();
        asm.actor_mgr
            .hack_add_adapter_no_node(&actor, &Default::default())
            .await
            .unwrap();
    }

    /// Both adapters' keys land in the session key, source as ingress and dest as egress.
    #[tokio::test]
    async fn test_create_visa_session_key_carries_adapter_pubkeys() {
        let asm = make_multihop_assembly().await;
        let src: IpAddr = MH_SRC.parse().unwrap();
        let dst: IpAddr = MH_DST.parse().unwrap();

        let src_key: Vec<u8> = (0..32u8).collect();
        let dst_key: Vec<u8> = (32..64u8).collect();
        add_keyed_adapter(&asm, SRC_ADAPTER, "src-adapter", &src_key).await;
        add_keyed_adapter(&asm, DST_ADAPTER, "dst-adapter", &dst_key).await;

        let pdesc = PacketDesc::new_tcp_with_addr(
            SRC_ADAPTER.parse().unwrap(),
            DST_ADAPTER.parse().unwrap(),
            12345,
            80,
        )
        .unwrap();
        let hit = Hit::new_no_signal(0, Direction::Forward);
        let route = asm.topo_mgr.get_best_route(&src, &dst).unwrap();

        let visawmd = asm
            .visa_mgr
            .create_visa(
                &asm,
                &src,
                &pdesc,
                &hit,
                &route,
                "",
                0,
                0,
                SystemTime::now() + config::MAX_VISA_LIFETIME,
                asm.journal.mark.read().start(),
            )
            .await
            .unwrap();

        let session_key = &visawmd.visa.dock_pep.as_ref().unwrap().session_key;
        assert_eq!(session_key.ingress_key, src_key);
        assert_eq!(session_key.egress_key, dst_key);
    }

    /// Endpoints with no stored key produce an empty session key rather than failing the visas.
    #[tokio::test]
    async fn test_create_visa_session_key_empty_without_pubkeys() {
        let asm = make_multihop_assembly().await;
        let src: IpAddr = MH_SRC.parse().unwrap();
        let dst: IpAddr = MH_DST.parse().unwrap();

        let pdesc = PacketDesc::new_tcp_with_addr(
            SRC_ADAPTER.parse().unwrap(),
            DST_ADAPTER.parse().unwrap(),
            12345,
            80,
        )
        .unwrap();
        let hit = Hit::new_no_signal(0, Direction::Forward);
        let route = asm.topo_mgr.get_best_route(&src, &dst).unwrap();

        let visawmd = asm
            .visa_mgr
            .create_visa(
                &asm,
                &src,
                &pdesc,
                &hit,
                &route,
                "",
                0,
                0,
                SystemTime::now() + config::MAX_VISA_LIFETIME,
                asm.journal.mark.read().start(),
            )
            .await
            .unwrap();

        let session_key = &visawmd.visa.dock_pep.as_ref().unwrap().session_key;
        assert!(session_key.ingress_key.is_empty());
        assert!(session_key.egress_key.is_empty());
    }

    // --- Phase 2 manager tests ---

    /// Store a single-node visa in the given state via the repo.
    async fn store_node_visa(mgr: &VisaMgr, id: u64, node: IpAddr, state: db::NodeVisaState) {
        let visa = make_visa(id, Duration::from_secs(60));
        let md = db::VisaMetadata::new(
            node,
            0,
            0,
            String::new(),
            Direction::Forward,
            None,
            &make_pdesc(),
        );
        mgr.repo
            .store_visa(&visa, md, state, db::CommitState::Committed)
            .await
            .unwrap();
    }

    /// visa_installed is a CAS: once the node is PendingRevoke (sweep denied it
    /// mid-push), the install ack does not apply — PendingRevoke wins.
    #[tokio::test]
    async fn test_visa_installed_loses_to_pending_revoke() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 800, node, db::NodeVisaState::PendingInstall).await;
        assert!(mgr.repo.mark_visa_revoked(800).await.unwrap());

        mgr.visa_installed(800, &node).await.unwrap();

        let revoke_ids = mgr
            .repo
            .get_visa_ids_for_node_by_state(&node, db::NodeVisaState::PendingRevoke)
            .unwrap();
        assert_eq!(revoke_ids, vec![800]);
    }

    /// A rejoin (`HeldVisaWrites::plan_rejoin`) moves only the node's `Installed` visas
    /// back to `PendingInstall`; a visa pending revocation on the same node stays
    /// `PendingRevoke`, so its revoke is still sent.
    #[tokio::test]
    async fn test_a_rejoin_forgets_installs_but_leaves_pending_revoke_alone() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 840, node, db::NodeVisaState::Installed).await;
        store_node_visa(&mgr, 841, node, db::NodeVisaState::PendingRevoke).await;

        let writes = mgr.hold_visa_writes().await;
        let vs: IpAddr = "fd5a:5052::ffff".parse().unwrap();
        let rejoin = writes.plan_rejoin(node, vs, true, &[]).unwrap();
        assert_eq!(rejoin.visa_ids().collect::<Vec<_>>(), vec![840]);
        writes.apply(rejoin);
        drop(writes);

        assert_eq!(
            mgr.repo.get_node_visa_state(840, &node),
            Some(db::NodeVisaState::PendingInstall)
        );
        assert_eq!(
            mgr.get_pending_revoke_visa_ids_for_node(&node)
                .await
                .unwrap(),
            vec![841],
            "the pending revoke is left as it is"
        );
    }

    /// grant_copy (zl-zipline#248): a copy staged `PendingInstall` is granted (and becomes
    /// `Installed`); one already `Installed` -- a VSS push delivered it first -- is granted
    /// too (codex P2); a revoked copy, a quarantined visa or an unstaged node is refused.
    #[tokio::test]
    async fn test_grant_copy() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 830, node, db::NodeVisaState::PendingInstall).await;
        assert!(mgr.grant_copy(830, &node).await.unwrap());
        assert_eq!(
            mgr.repo.get_node_visa_state(830, &node),
            Some(db::NodeVisaState::Installed)
        );
        assert!(
            mgr.grant_copy(830, &node).await.unwrap(),
            "already installed"
        );

        store_node_visa(&mgr, 831, node, db::NodeVisaState::PendingInstall).await;
        assert!(mgr.mark_visa_revoked(831).await.unwrap());
        assert!(!mgr.grant_copy(831, &node).await.unwrap(), "revoked");

        store_node_visa(&mgr, 832, node, db::NodeVisaState::PendingInstall).await;
        mgr.quarantine(832);
        assert!(!mgr.grant_copy(832, &node).await.unwrap(), "quarantined");

        let other: IpAddr = "fd5a:5052::99".parse().unwrap();
        assert!(
            !mgr.grant_copy(830, &other).await.unwrap(),
            "not staged there"
        );
    }

    /// zl-zipline#248 (codex pass 4, P1): a visa quarantined while the grant waits for the
    /// install CAS -- a revocation whose write failed, leaving the copy `PendingInstall` --
    /// is not handed out, whether the CAS then applies or a VSS push installed the copy
    /// first.
    #[tokio::test]
    async fn test_a_copy_quarantined_while_the_grant_waits_is_not_handed_out() {
        use crate::visareq_worker::race_gate;
        let mgr = make_mgr().await;
        let node: IpAddr = "fd5a:5052::248:4".parse().unwrap();
        for (visa_id, pushed_meanwhile) in [(833u64, false), (834u64, true)] {
            store_node_visa(&mgr, visa_id, node, db::NodeVisaState::PendingInstall).await;
            let (parked, resume) = race_gate::arm(node, race_gate::Point::InsideGrant);
            let grant = tokio::spawn({
                let mgr = mgr.clone();
                async move { mgr.grant_copy(visa_id, &node).await.unwrap() }
            });
            tokio::time::timeout(Duration::from_secs(5), parked.notified())
                .await
                .expect("the grant must pass its first withheld check");
            race_gate::disarm(&node);
            if pushed_meanwhile {
                mgr.visa_installed(visa_id, &node).await.unwrap();
            }
            // The revocation's write failed: quarantined, the node state unchanged.
            mgr.quarantine(visa_id);
            resume.notify_one();
            assert!(
                !grant.await.unwrap(),
                "visa {visa_id} (pushed meanwhile: {pushed_meanwhile}) is quarantined"
            );
        }
    }

    /// zl-zipline#248 (Copilot, VS#81): a copy that passed the fetch-by-ID check may
    /// still go out after a revoke sent and acked meanwhile, so that ack is held and the
    /// revoke sent once more: the copy's horizon is published before the check, not
    /// only once the copy is built.
    #[tokio::test(start_paused = true)]
    async fn test_a_revoke_acked_while_a_fetched_copy_is_built_is_held() {
        use crate::visareq_worker::race_gate;
        let mgr = make_mgr().await;
        let node: IpAddr = "fd5a:5052::248:5".parse().unwrap();
        let next: IpAddr = "fd5a:5052::248:6".parse().unwrap();
        // A second hop keeps the visa alive when `node`'s copy is torn down.
        store_path_visa(&mgr, 835, vec![node, next], db::NodeVisaState::Installed).await;
        // Past the startup floor: only the fetch's own horizon can hold the ack.
        tokio::time::advance(config::GRANT_HORIZON + Duration::from_secs(1)).await;

        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterFetchCheck);
        let fetch = tokio::spawn({
            let mgr = mgr.clone();
            async move { mgr.visas_for_node_by_ids(&node, &[835]).await.unwrap() }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the fetch must pass its check");
        race_gate::disarm(&node);
        assert!(mgr.mark_visa_revoked(835).await.unwrap());
        mgr.revoke_acked(node, 835, Instant::now()).await;
        resume.notify_one();

        let fetched: Vec<u64> = fetch.await.unwrap().iter().map(|v| v.issuer_id).collect();
        assert_eq!(fetched, vec![835], "the copy passed the check and goes out");
        assert_eq!(
            mgr.repo.get_node_visa_state(835, &node),
            Some(db::NodeVisaState::PendingRevoke),
            "the ack is held: the fetched copy may land after the revoke"
        );
    }

    /// revoke_acked drops the node ref and then removes the now-orphaned visa (past the
    /// startup floor of the grant horizon).
    #[tokio::test(start_paused = true)]
    async fn test_revoke_acked_removes_node_then_orphan_visa() {
        let mgr = make_mgr().await;
        tokio::time::advance(config::GRANT_HORIZON).await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 810, node, db::NodeVisaState::Installed).await;
        assert!(mgr.repo.mark_visa_revoked(810).await.unwrap());

        mgr.revoke_acked(node, 810, Instant::now()).await;

        assert!(!mgr.visa_has_node_refs(810).await);
        assert!(mgr.repo.get_visa_by_id(810).is_err());
    }

    /// revoke_acked misses when the node is not PendingRevoke: the record
    /// survives.
    #[tokio::test]
    async fn test_revoke_acked_leaves_record_when_not_pending_revoke() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 811, node, db::NodeVisaState::Installed).await;

        mgr.revoke_acked(node, 811, Instant::now()).await;

        assert!(mgr.repo.get_visa_by_id(811).is_ok());
        assert!(mgr.visa_has_node_refs(811).await);
    }

    /// recheck_visa_allowed skips when an actor cannot be resolved.
    #[tokio::test]
    async fn test_recheck_visa_allowed_unresolved_actor_skips() {
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let md = db::VisaMetadata::new(
            "fd5a:5052::10".parse().unwrap(),
            0,
            0,
            String::new(),
            Direction::Forward,
            None,
            &make_pdesc(),
        );
        let psnap = asm.policy_mgr.get_current_snapshot();
        let res = asm
            .visa_mgr
            .recheck_visa_allowed(&asm, &md, &psnap)
            .await
            .unwrap();
        assert_eq!(res, VisaRecheck::SkipUnresolvedActor);
    }

    /// recheck_visa_allowed returns Revoke when both actors resolve and dock
    /// but there is no route between their nodes (the sweep would revoke).
    #[tokio::test]
    async fn test_recheck_visa_allowed_no_route_denies() {
        let asm = new_assembly_for_tests(None).await;
        let node_a: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
        let node_b: IpAddr = "fd5a:5052:3000::2".parse().unwrap();
        asm.actor_mgr
            .add_node(
                &make_node_actor_defexp("fd5a:5052:3000::1", "na", "10.0.0.1:1"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        asm.actor_mgr
            .add_node(
                &make_node_actor_defexp("fd5a:5052:3000::2", "nb", "10.0.0.2:2"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        asm.topo_mgr.add_node(node_a).unwrap();
        asm.topo_mgr.add_node(node_b).unwrap();
        // No link between the nodes → no route.

        let src_adapter = make_adapter_actor_defexp("fd5a:5052:4000::a", "src");
        let dst_adapter = make_adapter_actor_defexp("fd5a:5052:4000::b", "dst");
        asm.actor_mgr
            .add_adapter_via_node(&src_adapter, &node_a, &Default::default())
            .await
            .unwrap();
        asm.actor_mgr
            .add_adapter_via_node(&dst_adapter, &node_b, &Default::default())
            .await
            .unwrap();

        let asm = Arc::new(asm);
        let pdesc =
            PacketDesc::new_tcp("fd5a:5052:4000::a", "fd5a:5052:4000::b", 1234, 443).unwrap();
        let md = db::VisaMetadata::new(
            node_a,
            0,
            0,
            String::new(),
            Direction::Forward,
            None,
            &pdesc,
        );
        let psnap = asm.policy_mgr.get_current_snapshot();
        let res = asm
            .visa_mgr
            .recheck_visa_allowed(&asm, &md, &psnap)
            .await
            .unwrap();
        assert_eq!(res, VisaRecheck::Revoke);
    }

    /// path_for_flow returns None for a direct (same-node) route -- a direct visa
    /// stores `path = None`, so recheck compares None == None and stays AllowSameRoute.
    #[tokio::test]
    async fn test_path_for_flow_direct_is_none() {
        let asm = new_assembly_for_tests(None).await;
        let a: IpAddr = "fd5a:5052::1".parse().unwrap();
        asm.topo_mgr.add_node(a).unwrap();
        let route = asm.topo_mgr.get_best_route(&a, &a).unwrap();
        assert_eq!(path_for_flow(&asm, &a, &route).await.unwrap(), None);
    }

    /// Build a—b—c with node actors for a and c, plus an adapter docked on c.
    async fn make_abc_assembly() -> (Assembly, IpAddr, IpAddr, IpAddr) {
        let asm = new_assembly_for_tests(None).await;
        let a: IpAddr = "fd5a:5052::1".parse().unwrap();
        let b: IpAddr = "fd5a:5052::2".parse().unwrap();
        let c: IpAddr = "fd5a:5052::3".parse().unwrap();
        for n in [a, b, c] {
            asm.topo_mgr.add_node(n).unwrap();
        }
        asm.topo_mgr
            .add_link(a, b, LinkId("ab".into()), vec![], 1)
            .unwrap();
        asm.topo_mgr
            .add_link(b, c, LinkId("bc".into()), vec![], 1)
            .unwrap();
        // b carries a-c traffic, so policy must list it as transit (zl-zipline#255).
        asm.topo_mgr.set_transit_nodes(&[b]);
        for (addr, cn) in [(a, "node-a"), (c, "node-c")] {
            asm.actor_mgr
                .add_node(
                    &make_node_actor_defexp(&addr.to_string(), cn, "10.0.0.1:10001"),
                    false,
                    &Default::default(),
                )
                .await
                .unwrap();
        }
        (asm, a, b, c)
    }

    /// The path runs in flow order from wherever the *source* docks: from a it is
    /// [a, b, c], from c it is [c, b, a], and an adapter docked on c is oriented
    /// like c. This is what makes a node's actualization role positional.
    #[tokio::test]
    async fn test_path_for_flow_orients_on_source_dock() {
        let (asm, a, b, c) = make_abc_assembly().await;
        let adapter_on_c: IpAddr = "fd5a:5052:1234::c1".parse().unwrap();
        asm.actor_mgr
            .add_adapter_via_node(
                &make_adapter_actor_defexp(&adapter_on_c.to_string(), "adapter-c"),
                &c,
                &Default::default(),
            )
            .await
            .unwrap();

        // A route's links are ordered from the source's end, exactly as the policy eval
        // builds it (get_best_route(source dock, dest dock)), so each direction gets its own.
        let a_to_c = asm.topo_mgr.get_best_route(&a, &c).unwrap();
        let c_to_a = asm.topo_mgr.get_best_route(&c, &a).unwrap();
        assert_eq!(
            path_for_flow(&asm, &a, &a_to_c).await.unwrap(),
            Some(vec![a, b, c])
        );
        assert_eq!(
            path_for_flow(&asm, &c, &c_to_a).await.unwrap(),
            Some(vec![c, b, a])
        );
        assert_eq!(
            path_for_flow(&asm, &adapter_on_c, &c_to_a).await.unwrap(),
            Some(vec![c, b, a]),
            "an adapter's flow enters the fabric at its docking node"
        );
    }

    /// Two ways the path cannot be oriented, both of which recheck maps to Revoke:
    /// an undocked source, and a source docked off the route (topology moved under us).
    #[tokio::test]
    async fn test_path_for_flow_unorientable_source_errors() {
        let (asm, a, b, _c) = make_abc_assembly().await;
        let route = asm.topo_mgr.get_best_route(&a, &b).unwrap();

        let undocked: IpAddr = "fd5a:5052:1234::99".parse().unwrap();
        assert!(path_for_flow(&asm, &undocked, &route).await.is_err());

        // Node d is docked (on itself) but the a—b route does not touch it.
        let d: IpAddr = "fd5a:5052::4".parse().unwrap();
        asm.topo_mgr.add_node(d).unwrap();
        asm.actor_mgr
            .add_node(
                &make_node_actor_defexp(&d.to_string(), "node-d", "10.0.0.4:10001"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        assert!(path_for_flow(&asm, &d, &route).await.is_err());
    }

    /// An adapter leaving while its node stays up: the visa on the live node is
    /// marked PendingRevoke and left in place (awaiting the revoke ack).
    #[tokio::test]
    async fn test_remove_visas_for_actors_marks_live_node_pending_revoke() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        let src: IpAddr = SRC_ADDR.parse().unwrap();
        store_node_visa(&mgr, 900, node, db::NodeVisaState::Installed).await;

        mgr.remove_visas_for_actors(&[src]).await.unwrap();

        let revoke_ids = mgr
            .repo
            .get_visa_ids_for_node_by_state(&node, db::NodeVisaState::PendingRevoke)
            .unwrap();
        assert_eq!(revoke_ids, vec![900]);
        // Visa still present -- housekeeping removes it on ack.
        assert!(mgr.repo.get_visa_by_id(900).is_ok());
    }

    /// A visa whose only node was already cleared (no refs left) is dropped
    /// outright rather than waiting for TTL.
    #[tokio::test]
    async fn test_remove_visas_for_actors_drops_orphan() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        let src: IpAddr = SRC_ADDR.parse().unwrap();
        store_node_visa(&mgr, 910, node, db::NodeVisaState::Installed).await;
        // Simulate a node disconnect having dropped the node's only ref.
        mgr.clear_node_state(&node).await.unwrap();
        assert!(!mgr.visa_has_node_refs(910).await);

        mgr.remove_visas_for_actors(&[src]).await.unwrap();

        assert!(mgr.repo.get_visa_by_id(910).is_err());
    }

    /// Empty actor list, and an actor with no visas, are both no-ops.
    #[tokio::test]
    async fn test_remove_visas_for_actors_noops() {
        let mgr = make_mgr().await;
        mgr.remove_visas_for_actors(&[]).await.unwrap();
        let unknown: IpAddr = "fd5a:5052::dead".parse().unwrap();
        mgr.remove_visas_for_actors(&[unknown]).await.unwrap();
    }

    /// Store a visa across the path [a, b, c] (a is the requesting node, Installed;
    /// b and c PendingInstall).
    async fn store_multihop_visa(mgr: &VisaMgr, id: u64, a: IpAddr, b: IpAddr, c: IpAddr) {
        store_path_visa(mgr, id, vec![a, b, c], db::NodeVisaState::Installed).await;
    }

    /// Store a visa across `path`, requested by its first node (the ingress), which is
    /// left in `requester_state`; every other node on the path is PendingInstall.
    async fn store_path_visa(
        mgr: &VisaMgr,
        id: u64,
        path: Vec<IpAddr>,
        requester_state: db::NodeVisaState,
    ) {
        let visa = make_visa(id, Duration::from_secs(60));
        let md = db::VisaMetadata::new(
            path[0],
            0,
            0,
            String::new(),
            Direction::Forward,
            Some(path),
            &make_pdesc(),
        );
        mgr.repo
            .store_visa(&visa, md, requester_state, db::CommitState::Committed)
            .await
            .unwrap();
    }

    /// Ingress last (operator decision, 2026-11-13, ZODE_LINKS.md J11): on a three-node path [A, B, C] the
    /// ingress A's pending copy is held back until B and C have both acknowledged theirs.
    /// B and C are deliverable from the start.
    #[tokio::test]
    async fn test_ingress_copy_deliverable_only_after_every_other_node_installed() {
        let mgr = make_mgr().await;
        let a: IpAddr = "fd5a:5052::a".parse().unwrap();
        let b: IpAddr = "fd5a:5052::b".parse().unwrap();
        let c: IpAddr = "fd5a:5052::c".parse().unwrap();
        let visa = make_visa(820, Duration::from_secs(60));
        let md = db::VisaMetadata::new(
            a,
            0,
            0,
            String::new(),
            Direction::Forward,
            Some(vec![a, b, c]),
            &make_pdesc(),
        );
        mgr.repo
            .store_visa(
                &visa,
                md,
                db::NodeVisaState::PendingInstall,
                db::CommitState::Committed,
            )
            .await
            .unwrap();
        let has = |v: Vec<Visa>| v.iter().any(|v| v.issuer_id == 820);

        assert!(has(mgr.deliverable_visas_for_node(&b).await.unwrap()));
        assert!(has(mgr.deliverable_visas_for_node(&c).await.unwrap()));
        assert!(!has(mgr.deliverable_visas_for_node(&a).await.unwrap()));

        mgr.visa_installed(820, &b).await.unwrap();
        assert!(
            !has(mgr.deliverable_visas_for_node(&a).await.unwrap()),
            "C has not acknowledged yet"
        );

        mgr.visa_installed(820, &c).await.unwrap();
        assert!(has(mgr.deliverable_visas_for_node(&a).await.unwrap()));
    }

    /// A visa with no path has no ingress ordering: its one node gets it at once.
    #[tokio::test]
    async fn test_pathless_visa_is_deliverable_at_once() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 821, node, db::NodeVisaState::PendingInstall).await;
        let ready = mgr.deliverable_visas_for_node(&node).await.unwrap();
        assert!(ready.iter().any(|v| v.issuer_id == 821));
    }

    // --- visas_for_node_by_ids (visaRequestById, zl-zipline#262) ---

    /// The IDs of the visas `node` gets back when it fetches `ids` by ID.
    async fn fetched_ids(mgr: &VisaMgr, node: &IpAddr, ids: &[u64]) -> Vec<u64> {
        mgr.visas_for_node_by_ids(node, ids)
            .await
            .unwrap()
            .iter()
            .map(|v| v.issuer_id)
            .collect()
    }

    /// The race of zl-zipline#262, made deterministic: on the path [relay, zb] the relay
    /// requested the visa and holds its copy (Installed), while zb's copy still waits for
    /// the VSS push (PendingInstall). The relay sends a Stream ID Request, so zb fetches
    /// the visa by ID. zb is not the ingress, so the push would deliver its copy now, and
    /// the fetch must too: zb's own copy, naming the relay as its previous hop.
    #[tokio::test]
    async fn test_fetch_by_id_returns_pending_non_ingress_copy() {
        let mgr = make_mgr().await;
        let relay: IpAddr = "fd5a:5052::a".parse().unwrap();
        let zb: IpAddr = "fd5a:5052::b".parse().unwrap();
        store_path_visa(&mgr, 1016, vec![relay, zb], db::NodeVisaState::Installed).await;

        let visas = mgr.visas_for_node_by_ids(&zb, &[1016]).await.unwrap();

        assert_eq!(visas.len(), 1, "zb must get its pending copy");
        assert_eq!(visas[0].issuer_id, 1016);
        assert_eq!(
            visas[0].prev_hop,
            Some(relay),
            "zb's copy, actualized for zb"
        );
    }

    /// Ingress last holds for the fetch as for the push (operator decision, 2026-11-13): on [A, B, C] with
    /// every copy pending, the ingress A cannot fetch its copy while B or C has not
    /// acknowledged theirs. B and C can fetch theirs from the start.
    #[tokio::test]
    async fn test_fetch_by_id_ingress_copy_only_after_every_other_hop_installed() {
        let mgr = make_mgr().await;
        let a: IpAddr = "fd5a:5052::a".parse().unwrap();
        let b: IpAddr = "fd5a:5052::b".parse().unwrap();
        let c: IpAddr = "fd5a:5052::c".parse().unwrap();
        store_path_visa(&mgr, 1100, vec![a, b, c], db::NodeVisaState::PendingInstall).await;

        assert_eq!(fetched_ids(&mgr, &b, &[1100]).await, vec![1100]);
        assert_eq!(fetched_ids(&mgr, &c, &[1100]).await, vec![1100]);
        assert!(fetched_ids(&mgr, &a, &[1100]).await.is_empty());

        mgr.visa_installed(1100, &b).await.unwrap();
        assert!(
            fetched_ids(&mgr, &a, &[1100]).await.is_empty(),
            "C has not acknowledged yet"
        );

        mgr.visa_installed(1100, &c).await.unwrap();
        assert_eq!(fetched_ids(&mgr, &a, &[1100]).await, vec![1100]);
    }

    /// An Installed copy is fetchable: a pathless visa, and the requesting ingress's copy
    /// while the other hops are still pending (ingress last holds back pending copies only).
    #[tokio::test]
    async fn test_fetch_by_id_returns_installed_copy() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 1110, node, db::NodeVisaState::Installed).await;
        assert_eq!(fetched_ids(&mgr, &node, &[1110]).await, vec![1110]);

        let a: IpAddr = "fd5a:5052::a".parse().unwrap();
        let b: IpAddr = "fd5a:5052::b".parse().unwrap();
        store_path_visa(&mgr, 1111, vec![a, b], db::NodeVisaState::Installed).await;
        assert_eq!(fetched_ids(&mgr, &a, &[1111]).await, vec![1111]);
    }

    /// Nothing the node may not have is fetchable: a visa off its path, an unknown ID, a
    /// copy being revoked (PendingRevoke), and a quarantined copy, even an Installed one.
    #[tokio::test]
    async fn test_fetch_by_id_withholds_off_path_unknown_revoked_and_quarantined() {
        let mgr = make_mgr().await;
        let a: IpAddr = "fd5a:5052::a".parse().unwrap();
        let b: IpAddr = "fd5a:5052::b".parse().unwrap();
        let off_path: IpAddr = "fd5a:5052::dead".parse().unwrap();

        store_path_visa(&mgr, 1120, vec![a, b], db::NodeVisaState::Installed).await;
        assert!(fetched_ids(&mgr, &off_path, &[1120]).await.is_empty());
        assert!(fetched_ids(&mgr, &b, &[9999]).await.is_empty());

        store_path_visa(&mgr, 1121, vec![a, b], db::NodeVisaState::Installed).await;
        mgr.mark_visa_revoked(1121).await.unwrap();
        assert!(fetched_ids(&mgr, &a, &[1121]).await.is_empty());
        assert!(fetched_ids(&mgr, &b, &[1121]).await.is_empty());

        store_path_visa(&mgr, 1122, vec![a, b], db::NodeVisaState::Installed).await;
        mgr.quarantine(1122);
        assert!(fetched_ids(&mgr, &a, &[1122]).await.is_empty());
        assert!(fetched_ids(&mgr, &b, &[1122]).await.is_empty());
    }

    /// The fetch is read-only (operator decision, 2026-11-13): handing out a pending copy does not mark it
    /// Installed. The VSS push stays the only acknowledged delivery, so ingress last still
    /// waits on real acknowledgements.
    #[tokio::test]
    async fn test_fetch_by_id_changes_no_install_state() {
        let mgr = make_mgr().await;
        let a: IpAddr = "fd5a:5052::a".parse().unwrap();
        let b: IpAddr = "fd5a:5052::b".parse().unwrap();
        let c: IpAddr = "fd5a:5052::c".parse().unwrap();
        store_path_visa(&mgr, 1130, vec![a, b, c], db::NodeVisaState::PendingInstall).await;

        for node in [a, b, c] {
            mgr.visas_for_node_by_ids(&node, &[1130]).await.unwrap();
        }

        for node in [a, b, c] {
            assert_eq!(
                mgr.repo.get_node_visa_state(1130, &node),
                Some(db::NodeVisaState::PendingInstall)
            );
        }
        assert!(
            fetched_ids(&mgr, &a, &[1130]).await.is_empty(),
            "the ingress copy is still held back"
        );
    }

    /// Multihop [A, B, C] visa; intermediary B departs. The visa's other nodes go
    /// PendingRevoke, B is no longer referenced, and the visa survives (awaiting
    /// the revoke acks from A and C).
    #[tokio::test]
    async fn test_departed_node_multihop_revokes_others() {
        let (mgr, db) = make_mgr_with_db().await;
        let a: IpAddr = "fd5a:5052::a".parse().unwrap();
        let b: IpAddr = "fd5a:5052::b".parse().unwrap();
        let c: IpAddr = "fd5a:5052::c".parse().unwrap();
        store_multihop_visa(&mgr, 1000, a, b, c).await;

        revoke_departed_node(&mgr, &db, b).await;

        // B no longer referenced.
        assert!(mgr.repo.get_all_visa_ids_for_node(&b).unwrap().is_empty());
        // A and C queued for revoke.
        for n in [a, c] {
            assert_eq!(
                mgr.repo
                    .get_visa_ids_for_node_by_state(&n, db::NodeVisaState::PendingRevoke)
                    .unwrap(),
                vec![1000]
            );
        }
        // Visa still present -- housekeeping removes it on ack.
        assert!(mgr.repo.get_visa_by_id(1000).is_ok());
    }

    /// A visa referencing only the departed node is captured (snapshot before
    /// clear) and removed outright once its sole ref is dropped.
    #[tokio::test]
    async fn test_departed_node_drops_sole_ref_orphan() {
        let (mgr, db) = make_mgr_with_db().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 1010, node, db::NodeVisaState::Installed).await;

        revoke_departed_node(&mgr, &db, node).await;

        assert!(
            mgr.repo
                .get_all_visa_ids_for_node(&node)
                .unwrap()
                .is_empty()
        );
        assert!(mgr.repo.get_visa_by_id(1010).is_err());
        assert!(
            !db.dump(&["visa:"]).contains_key("visa:1010"),
            "the delete was committed"
        );
    }

    /// A node with no visas is a no-op.
    /// A revocation whose state write fails quarantines the visa, as the link-down and
    /// commit-time revocations do: it is never handed out meanwhile, and the next
    /// pending-visa read retries the revocation.
    #[tokio::test]
    async fn test_failed_revoke_visa_ids_quarantines_the_visa() {
        use crate::db::FaultMode;
        use crate::test_helpers::{build_sweep_asm_with_db, create_routed_sweep_visa};
        let (asm, node_a, db) = build_sweep_asm_with_db(true).await;
        let id = create_routed_sweep_visa(&asm, &node_a, 0).await;

        db.set_set_ex_fault(FaultMode::Reject);
        asm.visa_mgr.revoke_visa_ids(&[id]).await;
        let pending = asm
            .visa_mgr
            .get_pending_visas_for_node(&node_a)
            .await
            .unwrap();
        assert!(pending.iter().all(|v| v.issuer_id != id), "quarantined");

        db.set_set_ex_fault(FaultMode::None);
        asm.visa_mgr
            .get_pending_visas_for_node(&node_a)
            .await
            .unwrap();
        assert_eq!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&node_a)
                .await
                .unwrap(),
            vec![id],
            "the quarantine retry revoked it"
        );
    }

    #[tokio::test]
    async fn test_departed_node_noop() {
        let (mgr, db) = make_mgr_with_db().await;
        let node: IpAddr = "fd5a:5052::beef".parse().unwrap();
        revoke_departed_node(&mgr, &db, node).await;
    }

    /// One VSS heartbeat's revoke round for `node`, as `vss_worker::send_pending_revokes`
    /// runs it, against a fake node holding the visa IDs in `held`: the node drops every
    /// revoked ID (a revoke of an ID it does not hold is done, as in core) and acks all of
    /// them. Returns the IDs sent.
    async fn heartbeat_revokes(mgr: &VisaMgr, node: IpAddr, held: &mut HashSet<u64>) -> Vec<u64> {
        let sent_at = Instant::now();
        let ids = mgr
            .get_pending_revoke_visa_ids_for_node(&node)
            .await
            .unwrap();
        for id in &ids {
            held.remove(id);
            mgr.revoke_acked(node, *id, sent_at).await;
        }
        ids
    }

    /// zl-zipline#248 window 3: a grant built for `node` (`deliver` builds the copy and
    /// records it handed out), then revoked; the fake node applies the revoke first (and
    /// acks it), then the grant. Once the grant horizon has passed, the next heartbeat
    /// sends the revoke once more and the node holds nothing.
    async fn assert_overtaken_revoke_is_resent(mgr: &VisaMgr, visa: Visa, node: IpAddr) {
        let id = visa.issuer_id;
        // Built 20 s after start: its horizon outlasts the startup floor, so the hold
        // must follow the copy's own horizon. (The test visa lives 60 s.)
        tokio::time::advance(Duration::from_secs(20)).await;
        let copy = mgr
            .actualize_visa_for_target_node(visa, &node)
            .await
            .unwrap();
        mgr.visa_installed(id, &node).await.unwrap();
        assert!(mgr.mark_visa_revoked(id).await.unwrap());

        let mut held = HashSet::new();
        assert_eq!(heartbeat_revokes(mgr, node, &mut held).await, vec![id]);
        held.insert(copy.issuer_id); // the overtaken grant lands
        assert!(
            heartbeat_revokes(mgr, node, &mut held).await.is_empty(),
            "inside the horizon the revoke is held back, not re-sent at once"
        );

        tokio::time::advance(Duration::from_secs(15)).await;
        assert!(
            heartbeat_revokes(mgr, node, &mut held).await.is_empty(),
            "past the startup floor but inside the copy's horizon: still held back"
        );
        tokio::time::advance(config::GRANT_HORIZON - Duration::from_secs(15)).await;
        assert_eq!(
            heartbeat_revokes(mgr, node, &mut held).await,
            vec![id],
            "after the horizon the revoke is sent once more"
        );
        assert!(held.is_empty(), "the node holds nothing");
        assert_eq!(
            mgr.repo.get_node_visa_state(id, &node),
            None,
            "the second ack tears the node's copy down"
        );
        assert!(heartbeat_revokes(mgr, node, &mut held).await.is_empty());
    }

    /// Window 3 for a VS-API reply: the requester's copy.
    #[tokio::test(start_paused = true)]
    async fn test_revoke_overtaking_a_reply_grant_is_resent_after_the_horizon() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 820, node, db::NodeVisaState::PendingInstall).await;
        let visa = mgr.repo.get_visa_by_id(820).unwrap();
        assert_overtaken_revoke_is_resent(&mgr, visa, node).await;
    }

    /// Window 3 for a VSS push (`distribute_visa_on_path`) racing a heartbeat revoke: an
    /// on-path node's copy.
    #[tokio::test(start_paused = true)]
    async fn test_revoke_overtaking_a_pushed_grant_is_resent_after_the_horizon() {
        let mgr = make_mgr().await;
        let visa = store_test_visa(&mgr, 821, Some(three_node_path())).await;
        assert_overtaken_revoke_is_resent(&mgr, visa, PATH_NODE_B.parse().unwrap()).await;
    }

    /// A revoke acked after the copy's horizon (and the startup floor) is torn down at
    /// once: no second send.
    #[tokio::test(start_paused = true)]
    async fn test_revoke_acked_after_the_horizon_is_torn_down_at_once() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 822, node, db::NodeVisaState::PendingInstall).await;
        let visa = mgr.repo.get_visa_by_id(822).unwrap();
        mgr.actualize_visa_for_target_node(visa, &node)
            .await
            .unwrap();
        mgr.visa_installed(822, &node).await.unwrap();
        // Past both the copy's horizon and the startup floor.
        tokio::time::advance(config::GRANT_HORIZON + Duration::from_secs(1)).await;
        assert!(mgr.mark_visa_revoked(822).await.unwrap());

        let mut held = HashSet::new();
        assert_eq!(heartbeat_revokes(&mgr, node, &mut held).await, vec![822]);
        assert!(
            mgr.repo.get_visa_by_id(822).is_err(),
            "torn down at the first ack"
        );
        assert!(heartbeat_revokes(&mgr, node, &mut held).await.is_empty());
    }

    /// The startup floor: a copy handed out before a restart has no recorded horizon, so
    /// for `GRANT_HORIZON` after start every ack is held back, and the revoke is sent once
    /// more after it.
    #[tokio::test(start_paused = true)]
    async fn test_startup_floor_holds_back_an_early_ack() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 823, node, db::NodeVisaState::Installed).await;
        assert!(mgr.mark_visa_revoked(823).await.unwrap());

        let mut held = HashSet::from([823]);
        assert_eq!(heartbeat_revokes(&mgr, node, &mut held).await, vec![823]);
        assert!(
            mgr.repo.get_visa_by_id(823).is_ok(),
            "an early ack is held back"
        );
        assert!(heartbeat_revokes(&mgr, node, &mut held).await.is_empty());

        tokio::time::advance(config::GRANT_HORIZON + Duration::from_secs(1)).await;
        assert_eq!(heartbeat_revokes(&mgr, node, &mut held).await, vec![823]);
        assert!(mgr.repo.get_visa_by_id(823).is_err());
    }

    /// zl-zipline#248 (codex pass 2, P2): the horizon is judged by when the revoke was
    /// sent, not when its ack is processed. A revoke sent while the copy may still land
    /// may have been overtaken by the grant however late its ack is processed: it is held,
    /// and sent once more.
    #[tokio::test(start_paused = true)]
    async fn test_revoke_sent_inside_the_horizon_is_held_however_late_its_ack() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 825, node, db::NodeVisaState::PendingInstall).await;
        // Built 20 s after start: the copy may land until 50 s. (The test visa lives 60 s.)
        tokio::time::advance(Duration::from_secs(20)).await;
        let visa = mgr.repo.get_visa_by_id(825).unwrap();
        mgr.actualize_visa_for_target_node(visa, &node)
            .await
            .unwrap();
        mgr.visa_installed(825, &node).await.unwrap();
        assert!(mgr.mark_visa_revoked(825).await.unwrap());

        let sent_at = Instant::now();
        assert_eq!(
            mgr.get_pending_revoke_visa_ids_for_node(&node)
                .await
                .unwrap(),
            vec![825]
        );
        // The ack is processed only after the copy's horizon.
        tokio::time::advance(config::GRANT_HORIZON + Duration::from_secs(1)).await;
        mgr.revoke_acked(node, 825, sent_at).await;

        assert_eq!(
            mgr.repo.get_node_visa_state(825, &node),
            Some(db::NodeVisaState::PendingRevoke),
            "a revoke sent inside the horizon is not torn down at its ack"
        );
        assert_eq!(
            mgr.get_pending_revoke_visa_ids_for_node(&node)
                .await
                .unwrap(),
            vec![825],
            "it is sent once more, the horizon having passed"
        );
    }

    /// zl-zipline#248 (codex pass 2, P1): a copy whose commit check refuses it after the
    /// pending rows were read -- the revoke written, the visa left uncommitted, as
    /// `create_visa` does -- is not handed out.
    #[tokio::test]
    async fn test_a_copy_refused_after_the_pending_snapshot_is_not_handed_out() {
        use crate::visareq_worker::race_gate;
        let mgr = make_mgr().await;
        let node: IpAddr = "fd5a:5052::248:3".parse().unwrap();
        let visa = make_visa(826, Duration::from_secs(60));
        let md = db::VisaMetadata::new(
            node,
            0,
            0,
            String::new(),
            Direction::Forward,
            None,
            &make_pdesc(),
        );
        mgr.repo
            .store_visa(
                &visa,
                md,
                db::NodeVisaState::PendingInstall,
                db::CommitState::Pending,
            )
            .await
            .unwrap();

        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterPendingSnapshot);
        let fetch = tokio::spawn({
            let mgr = mgr.clone();
            async move { mgr.get_pending_visas_for_node(&node).await.unwrap() }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the fetch must read the pending rows");
        race_gate::disarm(&node);
        // The commit check refuses the copy.
        assert!(mgr.mark_visa_revoked(826).await.unwrap());
        resume.notify_one();

        assert!(
            fetch.await.unwrap().is_empty(),
            "the refused copy is not handed out"
        );
    }

    /// Horizons are pruned by housekeeping, but only one grant horizon after their time
    /// (codex pass 3, P2): a revoke sent inside a copy's horizon may have its ack
    /// processed after the horizon, and must still find it.
    #[tokio::test(start_paused = true)]
    async fn test_purge_prunes_horizons_one_horizon_after_their_time() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 824, node, db::NodeVisaState::PendingInstall).await;
        let visa = mgr.repo.get_visa_by_id(824).unwrap();
        mgr.actualize_visa_for_target_node(visa, &node)
            .await
            .unwrap();
        tokio::time::advance(config::GRANT_HORIZON + Duration::from_secs(1)).await;
        mgr.purge_expired_visas().unwrap();
        assert_eq!(
            mgr.horizons.lock().unwrap().handed_out.len(),
            1,
            "kept for one more horizon"
        );
        tokio::time::advance(config::GRANT_HORIZON).await;
        mgr.purge_expired_visas().unwrap();
        assert!(mgr.horizons.lock().unwrap().handed_out.is_empty());
    }

    /// The ack of a revoke sent inside the copy's horizon, processed after the horizon
    /// and after a prune, is still held back (codex pass 3, P2): the revoke may have
    /// overtaken the grant, so it is sent once more rather than torn down.
    #[tokio::test(start_paused = true)]
    async fn test_late_ack_of_a_revoke_sent_inside_the_horizon_survives_a_prune() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        // Past the startup floor, so only the copy's own horizon counts.
        tokio::time::advance(config::GRANT_HORIZON + Duration::from_secs(1)).await;
        store_node_visa(&mgr, 827, node, db::NodeVisaState::PendingInstall).await;
        let visa = mgr.repo.get_visa_by_id(827).unwrap();
        mgr.actualize_visa_for_target_node(visa, &node)
            .await
            .unwrap();
        assert!(mgr.mark_visa_revoked(827).await.unwrap());
        let sent_at = Instant::now();

        tokio::time::advance(config::GRANT_HORIZON + Duration::from_secs(1)).await;
        mgr.purge_expired_visas().unwrap();
        mgr.revoke_acked(node, 827, sent_at).await;
        assert_eq!(
            mgr.repo.get_node_visa_state(827, &node),
            Some(db::NodeVisaState::PendingRevoke),
            "the copy is kept for the revoke to be sent once more"
        );
    }

    /// Horizon pruning is throttled like the store's purge (codex pass 3, P2): every
    /// node's heartbeat calls it, but it scans at most once per interval.
    #[tokio::test(start_paused = true)]
    async fn test_horizon_pruning_is_throttled() {
        let mgr = make_mgr().await;
        let node: IpAddr = NODE_ADDR.parse().unwrap();
        store_node_visa(&mgr, 828, node, db::NodeVisaState::PendingInstall).await;
        let visa = mgr.repo.get_visa_by_id(828).unwrap();
        mgr.actualize_visa_for_target_node(visa, &node)
            .await
            .unwrap();
        // Just before the entry may go: this purge scans and keeps it.
        tokio::time::advance(2 * config::GRANT_HORIZON - Duration::from_millis(100)).await;
        mgr.purge_expired_visas().unwrap();
        tokio::time::advance(Duration::from_millis(200)).await;
        mgr.purge_expired_visas().unwrap();
        assert_eq!(
            mgr.horizons.lock().unwrap().handed_out.len(),
            1,
            "a purge inside the interval does not scan"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        mgr.purge_expired_visas().unwrap();
        assert!(mgr.horizons.lock().unwrap().handed_out.is_empty());
    }
}
