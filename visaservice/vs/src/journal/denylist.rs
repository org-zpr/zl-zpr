//! The denylist operations: an administrator's add, removal and clear of
//! bootstrap-key denylist entries (`POST /admin/authrevoke/{cn}`,
//! `DELETE /admin/authrevoke/{id}`, `POST /admin/authrevoke/clear`;
//! zipline#136, zl-zipline#358).
//!
//! The denylist is held in memory ([crate::db::BootstrapDenylist]) and
//! changed only here, at apply, after the commit that writes it to the store.
//! Every admission plan (a join, a connect, a renewal) checks it on the same
//! applier, so an add and an admission are ordered one after the other:
//!
//! - an add that comes first refuses the admission in its plan;
//! - an add that comes after removes the admitted actor in its own commit:
//!   one commit writes the entry and tears down every actor the CN admitted
//!   (a node with the adapters docked at it), composed from the disconnect's
//!   teardown ([super::disconnect::plan_teardown]), with the revocation of
//!   every visa of the removed actors.
//!
//! No sweep is involved, and a caller that goes away changes nothing of it.
//! An entry's id is reserved before the plan, by INCR outside the commit. A
//! removal or a clear revokes nothing, so it puts up no mark.

use std::net::IpAddr;
use std::sync::Arc;

use tracing::{debug, info, warn};

use super::disconnect::{Teardown, apply_teardown, docked_adapters, plan_teardown};
use super::{About, Committed, Invalidated, OpId, OpKind, Operation, Outcome, Reply, Requester};
use crate::assembly::Assembly;
use crate::db::{BootstrapDenylist, DbOp};
use crate::error::{ServiceError, StoreError};
use crate::logging::targets::JOURNAL;

/// Why a removal is refused when the denylist has no entry with its id.
pub const NO_SUCH_ENTRY: &str = "no denylist entry has that id";

/// A change to the bootstrap-key denylist.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Denylist {
    /// Put `cn` on the list, and remove every actor it admitted. Adding a CN
    /// already on the list keeps its entry and id.
    Add { cn: String },
    /// Take entry `id` off the list.
    Remove { id: u64 },
    /// Empty the list.
    Clear,
}

/// Queue `change` under the identity `id`, asked for by `by`, and wait for
/// its outcome. Its reply ([Reply]) says what it did: an add's entry id and
/// the actors it removed, a removal's id, a clear's ids. A retry with the
/// same identity gets the first attempt's outcome and reply. The caller must
/// hold none of the locks the applier takes.
///
/// ## Errors
/// See [super::Journal::submit].
pub async fn change_denylist(
    asm: &Arc<Assembly>,
    change: Denylist,
    id: OpId,
    by: Requester,
) -> Result<Committed, ServiceError> {
    let op = Operation {
        id,
        by,
        kind: OpKind::Denylist(change),
    };
    asm.journal.submit(asm, op).await
}

impl Reply {
    /// Whether this reply answers `change`: the request a retry repeats.
    /// Every denylist outcome record carries a reply ([run]), so an
    /// identity used again for another request is never mistaken for a
    /// retry, whether the first request was applied or refused.
    pub fn answers(&self, change: &Denylist) -> bool {
        match (self, change) {
            (Reply::DenylistAdded { cn, .. }, Denylist::Add { cn: asked }) => cn == asked,
            (Reply::DenylistRemoved { id }, Denylist::Remove { id: asked }) => id == asked,
            (Reply::DenylistCleared { .. }, Denylist::Clear) => true,
            (Reply::DenylistRefused { change: refused }, asked) => refused == asked,
            _ => false,
        }
    }
}

/// What a denylist operation's plan decided.
struct Plan {
    outcome: Outcome,
    /// The entry it adds, if it adds one: its CN and id.
    added: Option<(String, u64)>,
    /// The CN whose entry it removes.
    removed: Option<String>,
    /// Whether it empties the list.
    cleared: bool,
    /// The actors an add tears down.
    teardown: Option<Teardown>,
    reply: Option<Reply>,
    /// The entry id its summary names, if any.
    entry: Option<u64>,
    /// The denylist's store keys it changes; the teardown's are its own.
    ops: Vec<DbOp>,
}

impl Plan {
    /// A plan that changes nothing, ending as `outcome`.
    fn none(outcome: Outcome) -> Self {
        Plan {
            outcome,
            added: None,
            removed: None,
            cleared: false,
            teardown: None,
            reply: None,
            entry: None,
            ops: Vec::new(),
        }
    }
}

/// What an add needs before its plan, read under the applier's locks: the
/// entry's id, and the actors the CN admitted, each with the adapters docked
/// at it if it is a node.
struct AddReads {
    /// The entry's id: the one the CN has, or a new one reserved for it.
    id: u64,
    /// Whether the CN is already on the list under that id.
    listed: bool,
    targets: Vec<(IpAddr, Option<Vec<IpAddr>>)>,
}

/// Carry out the denylist change `op` asks for (`change`) on the applier:
/// plan, commit, apply. Takes the interim locks in the order the disconnect
/// takes them (`journal::disconnect::run`): the topology operation lock and
/// the node commit lock, and for an add that removes actors, the actor and
/// visa stores' writes, with the mark over those actors up first.
///
/// ## Errors
/// A store error the commit cannot wait out ([super::Journal::commit]).
pub(super) async fn run(
    asm: &Arc<Assembly>,
    op: &Operation,
    change: &Denylist,
) -> Result<Committed, StoreError> {
    let topo = asm.topo_mgr.ops().await;
    let _node_commit = asm.policy_mgr.lock_node_commit().await;
    let reads = match change {
        Denylist::Add { cn } => Some(read_add(asm, cn).await),
        Denylist::Remove { .. } | Denylist::Clear => None,
    };
    // Only an add that removes actors can revoke visas: the mark goes up over
    // them, and over the adapters docked at those that are nodes, before the
    // plan reads the visa set. Anything else puts up none.
    let scope: std::collections::HashSet<IpAddr> = reads
        .iter()
        .flatten()
        .flat_map(|reads| &reads.targets)
        .flat_map(|(addr, docked)| std::iter::once(addr).chain(docked.iter().flatten()))
        .copied()
        .collect();
    let nodes = reads
        .iter()
        .flatten()
        .flat_map(|reads| &reads.targets)
        .filter(|(_, docked)| docked.is_some())
        .map(|(addr, _)| addr);
    let links = asm.topo_mgr.link_pairs_of(nodes);
    let in_progress = asm.journal.mark.begin_removal(scope, links);
    let actor_writes = asm.actor_mgr.hold_actor_writes().await;
    let visa_writes = asm.visa_mgr.hold_visa_writes().await;

    let mut plan = match (change, reads) {
        (Denylist::Add { cn }, Some(Ok(reads))) => {
            let targets: Vec<(IpAddr, Option<&[IpAddr]>)> = reads
                .targets
                .iter()
                .map(|(addr, docked)| (*addr, docked.as_deref()))
                .collect();
            match plan_teardown(
                asm,
                &topo,
                &targets,
                &actor_writes,
                &visa_writes,
                Default::default(),
            ) {
                Ok(teardown) => plan_add(cn, reads.id, reads.listed, teardown),
                Err(reason) => Plan::none(Outcome::Rejected(reason)),
            }
        }
        // The reason is published (`GET /admin/journal`): the store's error
        // goes to the log only.
        (Denylist::Add { .. }, Some(Err(e))) => {
            warn!(target: JOURNAL, "cannot read or reserve what a denylist add needs: {e}");
            Plan::none(Outcome::Rejected(
                "the state the denylist add needs cannot be read or reserved".into(),
            ))
        }
        (Denylist::Remove { id }, _) => plan_remove(asm, *id),
        (Denylist::Clear, _) => plan_clear(asm),
        (Denylist::Add { .. }, None) => unreachable!("an add reads before its plan"),
    };
    // A refusal records the request it refused, so a retry is told apart
    // from another request under the same identity ([Reply::answers]).
    plan.reply.get_or_insert_with(|| Reply::DenylistRefused {
        change: change.clone(),
    });
    #[cfg(test)]
    let gate = plan
        .teardown
        .as_ref()
        .and_then(|teardown| teardown.targets.first().copied())
        .unwrap_or(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterPlan,
    )
    .await;

    let about = about(change, &plan);
    let mut ops = std::mem::take(&mut plan.ops);
    ops.extend(
        plan.teardown
            .as_mut()
            .map(|teardown| std::mem::take(&mut teardown.ops))
            .unwrap_or_default(),
    );
    let committed = match asm
        .journal
        .commit_with_reply(
            op,
            plan.outcome.clone(),
            plan.reply.clone(),
            about,
            ops,
            None,
        )
        .await
    {
        Ok(committed) => committed,
        Err(e) => {
            // As for a disconnect: the store may hold part of the commit, so
            // the mark stays up over the actors it removes and the visas it
            // revokes are withheld until the visa service restarts.
            std::mem::forget(in_progress);
            for visa_id in plan.teardown.iter().flat_map(Teardown::visa_ids) {
                asm.visa_mgr.quarantine(visa_id);
            }
            return Err(e);
        }
    };
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterCommit,
    )
    .await;

    if plan.outcome == Outcome::Applied {
        apply(asm, &topo, plan, &actor_writes, &visa_writes);
        info!(target: JOURNAL, "denylist changed: {} (journal position {})", about_change(change), committed.position);
    } else {
        debug!(target: JOURNAL, "denylist change at position {}: {:?}", committed.position, committed.outcome);
    }
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        &gate,
        crate::visareq_worker::race_gate::Point::AfterApply,
    )
    .await;
    Ok(committed)
}

/// Read what an add of `cn` needs before its plan: its entry id (the one it
/// has, or a new one reserved by INCR, outside any commit), and every actor
/// memory holds that the CN admitted ([BootstrapDenylist::admitted_by]), a
/// node with the adapters docked at it. Waits while the store cannot be
/// read.
///
/// ## Errors
/// A store error waiting cannot clear ([super::recoverable]).
async fn read_add(asm: &Arc<Assembly>, cn: &str) -> Result<AddReads, StoreError> {
    let (id, listed) = match asm.denylist.id_of(cn) {
        Some(id) => (id, true),
        None => {
            let id = super::until_answered("a denylist entry id", || {
                BootstrapDenylist::reserve_id(asm.state_db.as_ref())
            })
            .await?;
            (id, false)
        }
    };
    let vs_addr = asm.config.get_vs_addr();
    let reader = asm.actor_mgr.actor_reader();
    let mut targets = Vec::new();
    // The listing's CN label comes from the same attribute as the actor's
    // CN, so only actors listed under `cn` are loaded; `admitted_by` decides.
    for (addr, listed_cn) in reader.list_actors(None) {
        if listed_cn.as_deref() != Some(cn) {
            continue;
        }
        // A record that does not decode cannot show that the CN did not
        // admit it: unknown means no, so it is torn down too. One gone since
        // the listing was read is not.
        let admitted = match reader.get_actor_by_zpr_addr(&addr) {
            Ok(actor) => BootstrapDenylist::admitted_by(&actor, vs_addr) == Some(cn),
            Err(StoreError::NotFound(_)) => false,
            Err(e) => {
                warn!(target: JOURNAL, "the actor at {addr}, listed under {cn}, cannot be read; the denylist add tears it down: {e}");
                true
            }
        };
        if admitted {
            targets.push((addr, docked_adapters(asm, &addr).await?));
        }
    }
    targets.sort_unstable_by_key(|(addr, _)| *addr);
    Ok(AddReads {
        id,
        listed,
        targets,
    })
}

/// The plan of an add of `cn` as entry `id` (already on the list if
/// `listed`), with the teardown of the actors it admitted.
fn plan_add(cn: &str, id: u64, listed: bool, teardown: Teardown) -> Plan {
    let ops = if listed {
        Vec::new()
    } else {
        vec![BootstrapDenylist::add_op(cn, id)]
    };
    Plan {
        outcome: Outcome::Applied,
        added: (!listed).then(|| (cn.to_string(), id)),
        reply: Some(Reply::DenylistAdded {
            cn: cn.to_string(),
            id,
            revoked: teardown.removed.clone(),
        }),
        entry: Some(id),
        teardown: Some(teardown),
        ops,
        ..Plan::none(Outcome::Applied)
    }
}

/// The plan of the removal of entry `id`: refused if there is none.
fn plan_remove(asm: &Assembly, id: u64) -> Plan {
    let Some(cn) = asm.denylist.cn_by_id(id) else {
        return Plan::none(Outcome::Rejected(NO_SUCH_ENTRY.into()));
    };
    Plan {
        ops: vec![BootstrapDenylist::remove_op(&cn)],
        removed: Some(cn),
        reply: Some(Reply::DenylistRemoved { id }),
        entry: Some(id),
        ..Plan::none(Outcome::Applied)
    }
}

/// The plan of a clear: every entry goes, those whose id does not parse
/// included.
fn plan_clear(asm: &Assembly) -> Plan {
    let ids = asm.denylist.list().into_iter().map(|(id, _)| id).collect();
    Plan {
        ops: vec![BootstrapDenylist::clear_op()],
        cleared: true,
        reply: Some(Reply::DenylistCleared { ids }),
        ..Plan::none(Outcome::Applied)
    }
}

/// The summary fields of a denylist change: the actors an add removed and
/// the visas it revoked, and the entry it names. Never the CN: it is an
/// attribute value (`docs/VS_CONTROL_JOURNAL.md`, "Observing the journal").
fn about(change: &Denylist, plan: &Plan) -> About {
    let kind = match change {
        Denylist::Add { .. } => "denylist-add",
        Denylist::Remove { .. } => "denylist-remove",
        Denylist::Clear => "denylist-clear",
    };
    About {
        kind,
        actors: plan
            .teardown
            .iter()
            .flat_map(|teardown| teardown.targets.clone())
            .collect(),
        epoch: None,
        cause: plan.entry.map(|id| format!("entry {id}")),
        invalidated: plan
            .teardown
            .as_ref()
            .filter(|teardown| !teardown.targets.is_empty())
            .map(|teardown| Invalidated::Actors(teardown.revoked_for.clone(), teardown.revoked())),
    }
}

/// What a change is, for the log.
fn about_change(change: &Denylist) -> String {
    match change {
        Denylist::Add { cn } => format!("cn {cn} added"),
        Denylist::Remove { id } => format!("entry {id} removed"),
        Denylist::Clear => "cleared".into(),
    }
}

/// Bring memory in line with a denylist change whose commit has landed:
/// the list, and the actors an add removed. Synchronous: nothing can come
/// between the store and memory. Then, for each adapter an add removed whose
/// node stays, the node is asked to drop the adapter's authentication, on a
/// task of its own: the applier never waits on a node. A node that misses it
/// keeps a session for an adapter the visa service no longer knows, which
/// gets no visa and no renewal.
fn apply(
    asm: &Assembly,
    topo: &crate::topology_mgr::TopoOps<'_>,
    plan: Plan,
    actor_writes: &crate::db::HeldActorWrites,
    visa_writes: &crate::db::HeldVisaWrites<'_>,
) {
    if let Some((cn, id)) = &plan.added {
        asm.denylist.apply_add(cn, *id);
    }
    if let Some(cn) = &plan.removed {
        asm.denylist.apply_remove(cn);
    }
    if plan.cleared {
        asm.denylist.apply_clear();
    }
    let Some(teardown) = plan.teardown else {
        return;
    };
    // Read before the teardown forgets the dockings.
    let departing: std::collections::HashSet<IpAddr> = teardown.targets.iter().copied().collect();
    let mut by_node: std::collections::BTreeMap<IpAddr, Vec<IpAddr>> = Default::default();
    for adapter in teardown.undocked_adapters() {
        if let Some(node) = asm.actor_mgr.get_docking_node_for_adapter(adapter)
            && !departing.contains(&node)
        {
            by_node.entry(node).or_default().push(*adapter);
        }
    }
    apply_teardown(asm, topo, teardown, actor_writes, visa_writes);
    for (node, adapters) in by_node {
        let Some(handle) = asm.vss_mgr.get_handle(&node) else {
            continue;
        };
        tokio::spawn(async move {
            if let Err(e) = handle.revoke_auths(adapters.clone()).await {
                warn!(target: JOURNAL, "node {node} was not told to drop the authentication of denylisted adapters {adapters:?}: {e}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    //! The denylist operations on the applier: an add is whole or absent
    //! across a crash at each step, a lost reply and a cancelled caller, lands
    //! once for a retried identity, and puts the mark up over the actors it
    //! removes and no other; a removal or a clear puts up none.
    use super::*;
    use crate::assembly::tests::{new_assembly_on_db, new_assembly_with_event_rx_and_db};
    use crate::db::{FakeDb, FaultMode};
    use crate::journal::join::tests::bootstrap_node;
    use crate::visareq_worker::race_gate;
    use std::time::Duration;

    /// A visa service holding a node its bootstrap key admitted under `cn`,
    /// at `addr` (unique per test: race gates are keyed by address), with a
    /// visa it holds. Returns the assembly, its store, the node and the visa.
    async fn fixture(addr: &str, cn: &str) -> (Arc<Assembly>, Arc<FakeDb>, IpAddr, u64) {
        let (asm, event_rx, db) = new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);
        let node: IpAddr = addr.parse().unwrap();
        asm.actor_mgr
            .add_node(&bootstrap_node(addr, cn), false, &Default::default())
            .await
            .unwrap();
        asm.topo_mgr.add_node(node).unwrap();
        let visa = crate::test_helpers::create_sweep_visa(&asm, &node, 0).await;
        (asm, db, node, visa)
    }

    /// The add of `cn` under the identity `id`.
    fn add(cn: &str, id: OpId) -> Operation {
        Operation {
            id,
            by: Requester::Service("test"),
            kind: OpKind::Denylist(Denylist::Add { cn: cn.into() }),
        }
    }

    /// What a visa service holds after an add of `cn` against [fixture]'s
    /// node: whether the CN is listed, the node's actor and its visa.
    async fn held(asm: &Assembly, cn: &str, node: IpAddr, visa: u64) -> (bool, bool, bool) {
        (
            asm.denylist.contains(cn),
            asm.actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_some(),
            asm.visa_mgr.get_visa_by_id(visa).await.unwrap().is_some(),
        )
    }

    /// Park the add at `point` and "crash" there: restart on the same store.
    /// Returns what the restarted service holds.
    async fn crash_add_at(addr: &str, point: race_gate::Point) -> (bool, bool, bool) {
        let cn = format!("cn-{addr}");
        let (asm, db, node, visa) = fixture(addr, &cn).await;
        let (parked, _resume) = race_gate::arm(node, point);
        let _parked_add = tokio::spawn({
            let (asm, op) = (asm.clone(), add(&cn, OpId::mint()));
            async move { asm.journal.submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the add must reach the gate");
        race_gate::disarm(&node);
        let (restarted, _rx) = new_assembly_on_db(db).await;
        held(&restarted, &cn, node, visa).await
    }

    /// An actor listed under the CN whose record does not decode cannot be
    /// shown not to be one the CN admitted: unknown means no, so the add
    /// tears it down with its visas.
    #[tokio::test]
    async fn test_an_add_tears_down_an_unreadable_actor_listed_under_its_cn() {
        let cn = "cn-unreadable.zpr";
        let (asm, db, node, visa) = fixture("fd5a:5052:3a::40", cn).await;
        crate::test_helpers::make_actor_records_undecodable(&asm, &db).await;
        let committed = asm
            .journal
            .submit(&asm, add(cn, OpId::mint()))
            .await
            .unwrap();
        assert_eq!(committed.outcome, Outcome::Applied);
        let listed = asm
            .actor_mgr
            .actor_reader()
            .list_actors(None)
            .iter()
            .any(|(addr, _)| *addr == node);
        assert!(!listed, "the unreadable actor is torn down");
        assert!(asm.visa_mgr.get_visa_by_id(visa).await.unwrap().is_none());
    }

    /// A crash after the plan leaves nothing of the add.
    #[tokio::test]
    async fn test_a_crash_after_the_add_plan_leaves_nothing() {
        assert_eq!(
            crash_add_at("fd5a:5052:de::1", race_gate::Point::AfterPlan).await,
            (false, true, true)
        );
    }

    /// A crash after the commit leaves the whole add: listed, the node and
    /// its visa gone.
    #[tokio::test]
    async fn test_a_crash_after_the_add_commit_leaves_the_whole_add() {
        assert_eq!(
            crash_add_at("fd5a:5052:de::2", race_gate::Point::AfterCommit).await,
            (true, false, false)
        );
    }

    /// A crash after the apply leaves the whole add.
    #[tokio::test]
    async fn test_a_crash_after_the_add_apply_leaves_the_whole_add() {
        assert_eq!(
            crash_add_at("fd5a:5052:de::3", race_gate::Point::AfterApply).await,
            (true, false, false)
        );
    }

    /// An add whose commit reply is lost is found landed by its outcome
    /// record and applied once; a retry with the same identity gets the same
    /// outcome and reply, and is not applied again.
    #[tokio::test]
    async fn test_an_add_with_a_lost_reply_lands_once_and_a_retry_gets_its_reply() {
        let (asm, db, node, visa) = fixture("fd5a:5052:de::4", "cn-de-4").await;
        db.set_key_fault("journal:", FaultMode::ApplyThenErrorOnce);
        let op = add("cn-de-4", OpId::mint());
        let first = asm.journal.submit(&asm, op.clone()).await.unwrap();
        assert_eq!(first.outcome, Outcome::Applied);
        assert_eq!(
            held(&asm, "cn-de-4", node, visa).await,
            (true, false, false)
        );
        let again = asm.journal.submit(&asm, op).await.unwrap();
        assert_eq!(again, first, "the same outcome and reply");
        assert_eq!(asm.journal.position(), 1, "one commit");
        let (restarted, _rx) = new_assembly_on_db(db).await;
        assert_eq!(
            held(&restarted, "cn-de-4", node, visa).await,
            (true, false, false)
        );
    }

    /// An add whose caller goes away after it is queued is carried out.
    #[tokio::test]
    async fn test_a_cancelled_add_is_carried_out() {
        let (asm, _db, node, visa) = fixture("fd5a:5052:de::5", "cn-de-5").await;
        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterPlan);
        let caller = tokio::spawn({
            let (asm, op) = (asm.clone(), add("cn-de-5", OpId::mint()));
            async move { asm.journal.submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the add must reach its plan");
        race_gate::disarm(&node);
        caller.abort();
        resume.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            while held(&asm, "cn-de-5", node, visa).await != (true, false, false) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the add lands whole");
    }

    /// An add parked after its plan has the mark up over the actors it
    /// removes, so a visa of the node stored meanwhile is refused at its
    /// commit check; a visa of another actor is not. A removal and a clear
    /// revoke nothing and put up no mark, nor does an add that finds no
    /// actor to remove.
    #[tokio::test]
    async fn test_only_an_add_that_removes_actors_puts_up_the_mark() {
        let (asm, _db, node, _visa) = fixture("fd5a:5052:de::6", "cn-de-6").await;
        let other: IpAddr = "fd5a:5052:de::7".parse().unwrap();
        let start = asm.journal.mark.read().start();
        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterPlan);
        let adding = tokio::spawn({
            let (asm, op) = (asm.clone(), add("cn-de-6", OpId::mint()));
            async move { asm.journal.submit(&asm, op).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the add must reach its plan");
        race_gate::disarm(&node);
        assert!(asm.journal.mark.overlapped_endpoints(start, &[node]));
        assert!(!asm.journal.mark.overlapped_endpoints(start, &[other]));
        resume.notify_one();
        adding.await.unwrap().unwrap();

        // Held to the assertion, so the mark keeps its history since `start`.
        let reading = asm.journal.mark.read();
        let start = reading.start();
        let by = || Requester::Service("test");
        let id = asm.denylist.id_of("cn-de-6").unwrap();
        for change in [
            Denylist::Add {
                cn: "nobody".into(),
            },
            Denylist::Remove { id },
            Denylist::Clear,
        ] {
            let done = change_denylist(&asm, change, OpId::mint(), by())
                .await
                .unwrap();
            assert_eq!(done.outcome, Outcome::Applied);
        }
        assert!(!asm.journal.mark.overlapped_endpoints(start, &[node, other]));
        assert!(asm.denylist.list().is_empty());
        drop(reading);
    }

    /// Adding a CN already listed keeps its entry and id; removing an entry
    /// that does not exist is refused; a clear reports the ids it removed.
    #[tokio::test]
    async fn test_the_denylist_changes_reply_with_what_they_did() {
        let (asm, _db, _node, _visa) = fixture("fd5a:5052:de::8", "cn-de-8").await;
        let by = || Requester::Service("test");
        let add = |cn: &str| Denylist::Add { cn: cn.into() };
        let first = change_denylist(&asm, add("a.zpr"), OpId::mint(), by())
            .await
            .unwrap();
        let again = change_denylist(&asm, add("a.zpr"), OpId::mint(), by())
            .await
            .unwrap();
        let (Some(Reply::DenylistAdded { id, .. }), Some(Reply::DenylistAdded { id: kept, .. })) =
            (first.reply, again.reply)
        else {
            panic!("an add replies with its entry");
        };
        assert_eq!(id, kept, "the entry and its id are kept");
        let missing = change_denylist(&asm, Denylist::Remove { id: id + 100 }, OpId::mint(), by())
            .await
            .unwrap();
        assert_eq!(missing.outcome, Outcome::Rejected(NO_SUCH_ENTRY.into()));
        let refused = missing
            .reply
            .expect("a refusal records the request it answered");
        assert!(refused.answers(&Denylist::Remove { id: id + 100 }));
        assert!(!refused.answers(&Denylist::Remove { id }));
        assert!(!refused.answers(&Denylist::Clear));
        change_denylist(&asm, add("b.zpr"), OpId::mint(), by())
            .await
            .unwrap();
        let cleared = change_denylist(&asm, Denylist::Clear, OpId::mint(), by())
            .await
            .unwrap();
        let Some(Reply::DenylistCleared { ids }) = cleared.reply else {
            panic!("a clear replies with its ids");
        };
        assert_eq!(ids.len(), 2);
    }

    /// An add that removes a node removes the adapters docked at it too,
    /// whatever CN admitted them, and its reply lists every actor it removed.
    #[tokio::test]
    async fn test_an_add_replies_with_every_actor_it_removed() {
        let (asm, _db, node, _visa) = fixture("fd5a:5052:de::9", "cn-de-9").await;
        let adapter: IpAddr = "fd5a:5052:de::a".parse().unwrap();
        asm.actor_mgr
            .add_adapter_via_node(
                &crate::test_helpers::make_adapter_actor_defexp("fd5a:5052:de::a", "other-cn"),
                &node,
                &Default::default(),
            )
            .await
            .unwrap();
        let added = crate::test_helpers::denylist(&asm, "cn-de-9").await;
        let Some(Reply::DenylistAdded { mut revoked, .. }) = added.reply else {
            panic!("an add replies with its entry");
        };
        revoked.sort_unstable();
        assert_eq!(revoked, vec![node, adapter]);
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&adapter)
                .await
                .unwrap()
                .is_none()
        );
    }
}
