//! Event Manager handles high-level events that have repurcussions around the
//! visa service system such as actor joins/leaves. Operations in here
//! are not able to report back success/failure to the "caller".

use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, error, info};

use zpr::vsapi::v1::DisconnectReason;

use crate::assembly::Assembly;
use crate::error::ServiceError;
use crate::logging::targets::EVENT;

#[derive(Debug)]
pub enum VsEvent {
    /// Use _after_ actor has been authenticated and the datastore updated.
    ActorJoins(IpAddr),

    /// Use when we get a signal from remote that actor is disconnected/disconnecting.
    /// EventManager takes care of state updates.
    ActorLeaves(IpAddr, DisconnectReason),
}

#[derive(Clone)]
pub struct EventMgr {
    event_queue: mpsc::Sender<VsEvent>,
}

impl EventMgr {
    pub fn new(event_queue: mpsc::Sender<VsEvent>) -> Self {
        EventMgr { event_queue }
    }

    /// Non-blocking enqueue; false when the queue is full. Test-only: lets a
    /// test fill the bounded queue.
    #[cfg(test)]
    pub fn try_record_event_for_tests(&self, event: VsEvent) -> bool {
        self.event_queue.try_send(event).is_ok()
    }

    pub async fn record_event(&self, event: VsEvent) -> Result<(), ServiceError> {
        if let Err(e) = self.event_queue.send(event).await {
            error!(target: EVENT, "failed to send to event-queue: {}", e);
            Err(ServiceError::QueueFull("event-queue".into()))
        } else {
            Ok(())
        }
    }
}

pub async fn launch(asm: Arc<Assembly>, mut event_rx: mpsc::Receiver<VsEvent>) {
    debug!(target: EVENT, "event manager worker started");
    while let Some(event) = event_rx.recv().await {
        match event {
            VsEvent::ActorJoins(actor) => {
                if let Err(e) = handle_actor_joins(&asm, actor).await {
                    error!(target: EVENT, "failed to handle actor join event: {}", e);
                }
            }
            VsEvent::ActorLeaves(actor, reason) => {
                if let Err(e) = handle_actor_leaves(&asm, actor, reason).await {
                    error!(target: EVENT, "failed to handle actor leave event: {}", e);
                }
            }
        }
    }
    info!(target: EVENT, "event manager shutting down");
}

/// TODO: Does not do anything yet.
async fn handle_actor_joins(_asm: &Arc<Assembly>, actor_addr: IpAddr) -> Result<(), ServiceError> {
    info!(target: EVENT, "actor joined: {}", actor_addr);
    Ok(())
}

/// TODO: Does not do anything yet.
async fn handle_actor_leaves(
    _asm: &Arc<Assembly>,
    actor_addr: IpAddr,
    _reason: DisconnectReason,
) -> Result<(), ServiceError> {
    info!(target: EVENT, "actor left: {}", actor_addr);
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use crate::assembly::tests::new_assembly_for_tests;
    use crate::config;
    use crate::test_helpers::{
        TS_KEY, TS_SOURCE, build_sweep_asm, create_routed_sweep_visa, create_sweep_visa,
        make_attr_hosted_service_policy, make_container_bytes, make_node_actor_defexp, register_ts,
        seed_source_attr, stored_attr,
    };
    use std::collections::HashMap;
    use std::time::Duration;
    use zpr::policy::v1 as capnp_policy;
    use zpr::policy_types::{JoinPolicy, PFlags, Service};
    use zpr::write_to::WriteTo;

    // ---- zl-zipline#290: durable disconnect revocation (changed by the control
    // journal, zl-zipline#356), policy catch-up ----

    /// The Zode fixture logged in, holding a visa to `files`. Returns the assembly, the Zode's address, the visa and
    /// the fake DB.
    async fn zode_with_visa(cn: &str) -> (Arc<Assembly>, IpAddr, u64, Arc<crate::db::FakeDb>) {
        use crate::connection_control::tests::{
            create_zode_files_visa, zode_fixture_on, zode_login,
        };
        let (asm, event_rx, db) =
            crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let (asm, cc, addr, privkey) = zode_fixture_on(Arc::new(asm), cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let id = create_zode_files_visa(&asm, addr).await;
        (asm, addr, id, db)
    }

    /// Whether the visa `id` is marked for revocation on `node`.
    async fn revoke_pending(asm: &Assembly, node: &IpAddr, id: u64) -> bool {
        asm.visa_mgr
            .get_pending_revoke_visa_ids_for_node(node)
            .await
            .unwrap()
            .contains(&id)
    }

    /// zl-zipline#290, changed by the control journal (zl-zipline#356): a disconnect
    /// whose store write fails changes nothing and waits; once the store recovers it
    /// commits whole -- the actor's removal and its visas' revocation in one
    /// transaction. A restart then finds both.
    #[tokio::test]
    async fn test_disconnect_with_a_failing_store_waits_then_commits_whole() {
        let (asm, addr, id, db) = zode_with_visa("zode-290a.zpr").await;

        db.set_key_fault("visa:", crate::db::FaultMode::Reject); // fails the commit
        let disconnect = tokio::spawn({
            let asm = asm.clone();
            async move {
                crate::journal::disconnect(
                    &asm,
                    addr,
                    DisconnectReason::Admin,
                    crate::journal::Requester::Service("test"),
                )
                .await
            }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !disconnect.is_finished(),
            "the disconnect waits for the store"
        );
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&addr)
                .await
                .unwrap()
                .is_some(),
            "nothing is applied before the commit"
        );
        assert!(!revoke_pending(&asm, &addr, id).await);

        db.set_key_fault("visa:", crate::db::FaultMode::None);
        let outcome = tokio::time::timeout(Duration::from_secs(10), disconnect)
            .await
            .expect("the disconnect commits once the store recovers")
            .unwrap()
            .unwrap();
        assert_eq!(outcome, crate::journal::Outcome::Applied);
        drop(asm);

        let (restarted, _event_rx) = crate::assembly::tests::new_assembly_on_db(db).await;
        assert!(
            restarted
                .actor_mgr
                .get_actor_by_zpr_addr(&addr)
                .await
                .unwrap()
                .is_none(),
            "the actor's removal was committed"
        );
        assert!(
            restarted
                .visa_mgr
                .get_visa_by_id(id)
                .await
                .unwrap()
                .is_none(),
            "the visa's revocation was committed with it"
        );
    }

    /// zl-zipline#248 (codex pass 3, P1, operator decision "persist the hold"): a request
    /// reads its state, a disconnect then finishes, and the request stores its
    /// visa -- one the disconnect did not see, as it came after it. The visa service crashes before
    /// the commit check, which would have refused it. After the restart the visa must not
    /// be deliverable.
    #[tokio::test]
    async fn test_uncommitted_visa_of_a_vanished_actor_is_not_delivered_after_a_restart() {
        use crate::connection_control::tests::{
            create_zode_files_visa_read_at, zode_fixture_on, zode_login,
        };
        use crate::visareq_worker::race_gate;
        let cn = "zode-248-crash.zpr";
        let (asm, event_rx, db) =
            crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let (asm, cc, addr, privkey) = zode_fixture_on(Arc::new(asm), cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;

        // The request has read its state; the disconnect runs.
        let generation = asm.journal.mark.read().start();
        crate::journal::disconnect(
            &asm,
            addr,
            DisconnectReason::Admin,
            crate::journal::Requester::Service("test"),
        )
        .await
        .unwrap();

        // The request stores its visa, and the visa service crashes before the commit
        // check.
        let (parked, _resume) = race_gate::arm(addr, race_gate::Point::AfterStore);
        let request = tokio::spawn({
            let asm = asm.clone();
            async move { create_zode_files_visa_read_at(&asm, addr, generation).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the request reaches the store");
        race_gate::disarm(&addr);
        request.abort();
        let _ = request.await;
        let ids = asm.visa_mgr.list_all_visa_ids().await.unwrap();
        assert_eq!(ids.len(), 1, "precondition: the visa was stored");
        drop(asm); // the "crash"

        let (restarted, _event_rx) = crate::assembly::tests::new_assembly_on_db(db).await;
        let restarted = Arc::new(restarted);
        restarted.visa_mgr.revoke_uncommitted_visas().await;
        assert!(
            restarted
                .visa_mgr
                .get_pending_visas_for_node(&addr)
                .await
                .unwrap()
                .is_empty(),
            "the uncommitted visa must not be deliverable after the restart"
        );
    }

    /// zl-zipline#290, changed by the control journal (zl-zipline#356): a disconnect's
    /// mark covers the visa reads its plan makes. A visa request that read its state
    /// before the disconnect's mark went up, for an actor the disconnect removes, is
    /// refused at commit (zl-zipline#248).
    #[tokio::test]
    async fn test_disconnect_parked_after_its_plan_sets_the_mark_for_its_actor() {
        use crate::visareq_worker::race_gate;
        let asm = Arc::new(new_assembly_for_tests(None).await);
        let node: IpAddr = "fd5a:5052::290".parse().unwrap();
        let other: IpAddr = "fd5a:5052::291".parse().unwrap();
        asm.actor_mgr
            .add_node(
                &make_node_actor_defexp("fd5a:5052::290", "node-290", "[fd5a:5052::1290]:1234"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        let reading = asm.journal.mark.read();
        let start = reading.start();

        let (parked, resume) = race_gate::arm(node, race_gate::Point::AfterPlan);
        let disconnect = tokio::spawn({
            let asm = asm.clone();
            async move {
                crate::journal::disconnect(
                    &asm,
                    node,
                    DisconnectReason::Admin,
                    crate::journal::Requester::Service("test"),
                )
                .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the disconnect must reach its plan");
        race_gate::disarm(&node);
        assert!(
            asm.journal.mark.overlapped_endpoints(start, &[node]),
            "a visa of the removed node overlaps"
        );
        assert!(
            !asm.journal.mark.overlapped_endpoints(start, &[other]),
            "a visa of another actor does not"
        );
        let stored = crate::test_helpers::store_across(&asm, node, reading);
        resume.notify_one();
        assert_eq!(
            disconnect.await.unwrap().unwrap(),
            crate::journal::Outcome::Applied
        );
        crate::test_helpers::assert_refused_by_the_mark(stored.await.unwrap());
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&node)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// Build a policy container whose single join policy marks connections as
    /// nodes. `provides` is the set of services a node must offer to stay valid
    /// (`None` = no service requirement). Conditions are empty, so the policy
    /// matches any actor's claims.
    pub(crate) fn make_node_join_policy(provides: Option<Vec<Service>>) -> Vec<u8> {
        make_node_join_policy_version(provides, 1)
    }

    /// As [make_node_join_policy], at policy `version`: a different container
    /// with the same rules.
    pub(crate) fn make_node_join_policy_version(
        provides: Option<Vec<Service>>,
        version: u64,
    ) -> Vec<u8> {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut policy_bldr = msg.init_root::<capnp_policy::policy::Builder>();
            policy_bldr.set_created("2024-01-01T00:00:00Z");
            policy_bldr.set_version(version);
            policy_bldr.set_metadata("");
            let mut jp_list = policy_bldr.reborrow().init_join_policies(1);
            let mut jp_bldr = jp_list.reborrow().get(0);
            let jp = JoinPolicy {
                conditions: Vec::new(),
                flags: PFlags::node(false),
                provides,
            };
            jp.write_to(&mut jp_bldr);
        }
        let mut bytes = Vec::new();
        capnp::serialize::write_message(&mut bytes, &msg).unwrap();
        make_container_bytes(
            config::POLICY_MIN_COMPILER_MAJOR,
            config::POLICY_MIN_COMPILER_MINOR,
            config::POLICY_MIN_COMPILER_PATCH,
            &bytes,
        )
    }

    /// What the refresher does for the actor at `zpr_addr` once what it holds
    /// from [TS_SOURCE] is due: fetch it and queue the result. Returns whether
    /// the fetch was queued.
    async fn refresh(asm: &Arc<Assembly>, zpr_addr: &str) -> bool {
        crate::test_helpers::refresh_actor(asm, zpr_addr.parse().unwrap()).await
    }

    /// A refresh writes what the service vends now to the stored actor --
    /// replacing a changed value and dropping an attribute the service no
    /// longer vends -- and makes it fresh.
    #[tokio::test]
    async fn test_a_refresh_writes_what_the_service_vends_now() {
        let (asm, node_a) = build_sweep_asm(false).await;
        create_sweep_visa(&asm, &node_a, 0).await;
        register_ts(&asm, &[(TS_KEY, "engineering")]);
        // What the actor holds from the old data: one value that changes, one that goes away.
        seed_source_attr(&asm, "fd5a:5052:4000::a", TS_KEY, "sales").await;
        seed_source_attr(&asm, "fd5a:5052:4000::a", "user.badge", "b-1").await;

        assert!(refresh(&asm, "fd5a:5052:4000::a").await);

        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", TS_KEY).await,
            Some("engineering".to_string()),
            "changed value must be refreshed in the store"
        );
        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", "user.badge").await,
            None,
            "attribute no longer vended must be pruned"
        );
        let addr: IpAddr = "fd5a:5052:4000::a".parse().unwrap();
        assert!(crate::test_helpers::fresh(&asm, &addr));
    }

    /// A refresh that cannot reach the service writes nothing: the actor keeps
    /// what it holds, unknown, so a visa is judged without it (unknown means
    /// no) rather than on its unexpired TTL, and the refresh is retried.
    #[tokio::test]
    async fn test_a_failing_refresh_leaves_attrs_unknown() {
        let (asm, node_a) = build_sweep_asm(false).await;
        create_sweep_visa(&asm, &node_a, 0).await;
        let svc = register_ts(&asm, &[(TS_KEY, "engineering")]);
        seed_source_attr(&asm, "fd5a:5052:4000::a", TS_KEY, "sales").await;

        svc.fail.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(
            !refresh(&asm, "fd5a:5052:4000::a").await,
            "a failed fetch is retried"
        );

        assert_eq!(
            stored_attr(&asm, "fd5a:5052:4000::a", TS_KEY).await,
            Some("sales".to_string()),
            "the attribute is kept"
        );
        let addr: IpAddr = "fd5a:5052:4000::a".parse().unwrap();
        assert!(!crate::test_helpers::fresh(&asm, &addr), "and unknown");
    }

    /// End-to-end for the targeted change notification (zipline#79): a
    /// `/changed` notice naming one actor's identity makes only what that
    /// actor holds from the service unknown, so only it is due for a refresh;
    /// an unlisted actor keeps its fetch.
    #[tokio::test]
    async fn test_a_targeted_notice_makes_only_the_listed_actor_due() {
        let (asm, node_a) = build_sweep_asm(false).await;
        create_sweep_visa(&asm, &node_a, 0).await;
        register_ts(&asm, &[(TS_KEY, "engineering")]);
        let listed = "fd5a:5052:4000::a";
        let unlisted = "fd5a:5052:4000::b";
        assert!(refresh(&asm, listed).await);
        assert!(refresh(&asm, unlisted).await);

        let request = crate::journal::ServiceChanged {
            source: TS_SOURCE.to_string(),
            identities: Some(vec![HashMap::from([(
                libeval::attribute::key::ZPR_ADDR.to_string(),
                listed.to_string(),
            )])]),
            flushed: None,
        };
        let outcome = crate::journal::service_changed(
            &asm,
            crate::journal::OpId::mint(),
            request,
            crate::journal::Requester::Service("test"),
        )
        .await
        .unwrap();
        assert_eq!(outcome, crate::journal::Outcome::Applied);

        let due = |addr: &str| {
            let addr: IpAddr = addr.parse().unwrap();
            let actor = asm
                .actor_mgr
                .actor_reader()
                .get_actor_by_zpr_addr(&addr)
                .unwrap();
            crate::attr_refresh::due(&asm, &actor, std::time::SystemTime::now())
        };
        assert!(due(listed), "the listed actor is due");
        assert!(!due(unlisted), "the unlisted actor is not due");
    }

    // ---- zipline#181: the services an actor provides follow its attributes. ----

    /// Service and port hosted by attribute in the zipline#181 tests; the flow
    /// `create_sweep_visa` makes (`::4000::a` -> `::4000::b`, TCP 80) targets it.
    const HOSTED_SVC: &str = "web";
    const HOSTED_PORT: u16 = 80;
    /// The hosting attribute: `::4000::b` hosts [HOSTED_SVC] while it holds it.
    const HOST_KEY: &str = "device.tags";
    const HOST_VALUE: &str = "server";
    const HOST_ADDR: &str = "fd5a:5052:4000::b";

    /// Install the attribute-hosted service policy and register a trusted service
    /// vending the hosting attribute, then give the stored host the attribute and the
    /// service it implies -- the state a connect under this policy leaves behind.
    async fn setup_attr_hosted_service(
        asm: &Arc<Assembly>,
    ) -> Arc<crate::test_helpers::MutableTrustedService> {
        asm.policy_mgr
            .update_policy_from_container_bytes(make_attr_hosted_service_policy(
                HOSTED_SVC,
                HOSTED_PORT,
                HOST_KEY,
                HOST_VALUE,
                PFlags::default(),
            ))
            .await
            .unwrap();
        let svc = register_ts(asm, &[(HOST_KEY, HOST_VALUE)]);
        seed_source_attr(asm, HOST_ADDR, HOST_KEY, HOST_VALUE).await;
        let addr: IpAddr = HOST_ADDR.parse().unwrap();
        let mut host = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        // The services the policy grants, as connect stamps them.
        crate::actor_attributes::restamp_services(&asm.policy_mgr.get_current(), &mut host);
        asm.actor_mgr
            .update_actor(&host, &Default::default())
            .await
            .unwrap();
        assert!(
            stored_provides(asm, HOST_ADDR, HOSTED_SVC).await,
            "setup: host must provide"
        );
        svc
    }

    /// Whether the stored actor at `zpr_addr` provides `service_id`.
    async fn stored_provides(asm: &Arc<Assembly>, zpr_addr: &str, service_id: &str) -> bool {
        let addr: IpAddr = zpr_addr.parse().unwrap();
        let actor = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        actor.provides(service_id)
    }

    /// Change the hosting data the trusted service vends.
    fn change_host_attrs(svc: &crate::test_helpers::MutableTrustedService, attrs: &[(&str, &str)]) {
        *svc.attrs.lock().unwrap() = attrs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
    }

    /// While the host keeps its hosting attribute, a refresh recomputes the same
    /// services and the visa to it survives.
    #[tokio::test]
    async fn test_trusted_service_change_keeps_visa_while_host_keeps_attr() {
        let (asm, node_a) = build_sweep_asm(true).await;
        let svc = setup_attr_hosted_service(&asm).await;
        create_routed_sweep_visa(&asm, &node_a, 0).await;

        change_host_attrs(&svc, &[(HOST_KEY, HOST_VALUE)]);
        assert!(refresh(&asm, HOST_ADDR).await);

        assert!(stored_provides(&asm, HOST_ADDR, HOSTED_SVC).await);
        assert!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&node_a)
                .await
                .unwrap()
                .is_empty(),
            "a host that keeps its attribute must keep its visas"
        );
    }

    /// A host that loses its hosting attribute stops providing the service, and its
    /// refresh revokes the visa to it -- without a reconnect or a policy push.
    #[tokio::test]
    async fn test_trusted_service_change_revokes_visa_when_host_loses_attr() {
        let (asm, node_a) = build_sweep_asm(true).await;
        let svc = setup_attr_hosted_service(&asm).await;
        let id = create_routed_sweep_visa(&asm, &node_a, 0).await;

        change_host_attrs(&svc, &[]);
        assert!(refresh(&asm, HOST_ADDR).await);

        assert!(
            !stored_provides(&asm, HOST_ADDR, HOSTED_SVC).await,
            "losing the hosting attribute must drop the service"
        );
        assert_eq!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&node_a)
                .await
                .unwrap(),
            vec![id]
        );
    }

    /// An actor that gains the hosting attribute starts providing the service on its
    /// next refresh.
    #[tokio::test]
    async fn test_refresh_grants_service_when_host_gains_attr() {
        let (asm, _node_a) = build_sweep_asm(true).await;
        asm.policy_mgr
            .update_policy_from_container_bytes(make_attr_hosted_service_policy(
                HOSTED_SVC,
                HOSTED_PORT,
                HOST_KEY,
                HOST_VALUE,
                PFlags::default(),
            ))
            .await
            .unwrap();
        // The host connected before it had the attribute, so it provides nothing.
        let svc = register_ts(&asm, &[]);
        assert!(!stored_provides(&asm, HOST_ADDR, HOSTED_SVC).await);

        change_host_attrs(&svc, &[(HOST_KEY, HOST_VALUE)]);
        assert!(refresh(&asm, HOST_ADDR).await);

        assert!(stored_provides(&asm, HOST_ADDR, HOSTED_SVC).await);
    }

    /// An adapter that gains the attribute of a node-only hosting policy does not start
    /// providing that service: the refresh cannot make it a node, so it must not get a
    /// node's services either (Codex P1 on PR #50).
    #[tokio::test]
    async fn test_refresh_withholds_node_service_from_adapter() {
        let (asm, _node_a) = build_sweep_asm(true).await;
        asm.policy_mgr
            .update_policy_from_container_bytes(make_attr_hosted_service_policy(
                HOSTED_SVC,
                HOSTED_PORT,
                HOST_KEY,
                HOST_VALUE,
                PFlags::node(false),
            ))
            .await
            .unwrap();
        let svc = register_ts(&asm, &[]);

        change_host_attrs(&svc, &[(HOST_KEY, HOST_VALUE)]);
        assert!(refresh(&asm, HOST_ADDR).await);

        assert_eq!(
            stored_attr(&asm, HOST_ADDR, HOST_KEY).await,
            Some(HOST_VALUE.to_string()),
            "the attribute itself is refreshed"
        );
        assert!(
            !stored_provides(&asm, HOST_ADDR, HOSTED_SVC).await,
            "an adapter must not pick up a node-only service"
        );
    }
}
