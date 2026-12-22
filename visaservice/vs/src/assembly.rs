use std::sync::Arc;
use tokio::sync::mpsc;

use crate::actor_mgr::ActorMgr;
use crate::admin_apikeys::ReloadableApiKeys;
use crate::config::VSConfig;
use crate::connection_control::ConnectionControl;
use crate::counters::Counters;
use crate::db::DbConnection;
use crate::deny_log::DenyLog;
use crate::event_mgr::EventMgr;
use crate::net_mgr::NetMgr;
use crate::policy_mgr::PolicyMgr;
use crate::topology_mgr::TopologyMgr;
use crate::trusted_services::TrustedServicesMgr;
use crate::visa_mgr::VisaMgr;
use crate::vss_mgr::VssMgr;

#[allow(dead_code)]
pub struct Assembly {
    pub config: VSConfig,
    pub counters: Arc<Counters>,
    pub system_start_time: std::time::Instant,
    pub cc: ConnectionControl,
    pub policy_mgr: PolicyMgr,
    pub actor_mgr: Arc<ActorMgr>,
    pub state_db: Arc<dyn DbConnection>, // TODO: May not actually need this if db_handle is in all the required "managers".
    pub vreq_chan: mpsc::Sender<crate::visareq_worker::VisaRequestJob>,
    pub visa_mgr: VisaMgr,
    pub vss_mgr: VssMgr,
    pub net_mgr: Arc<NetMgr>,
    pub event_mgr: EventMgr,
    pub admin_api_keys: Arc<ReloadableApiKeys>,
    pub topo_mgr: TopologyMgr,
    pub ts_mgr: Arc<TrustedServicesMgr>,
    pub deny_log: DenyLog,
    /// The relay's observation of each joiner's substrate address, by the joiner's ZPR
    /// address: the source of the joiner's initial link, as the relay's socket saw it
    /// (zl-zipline#264). Written when `requestBootstrapVisas` is granted
    /// ([crate::visa_bootstrap::request_bootstrap_visas]), under the issuance and topology
    /// locks; read by [crate::connection_control::substrate_addr_for].
    ///
    /// In memory only, overwritten by each request for that address, and bounded by the
    /// relay's policy peers (the request refuses any other CN). A restart forgets it; the
    /// node actor's persisted claim stands in until the next rejoin observes again.
    pub observed_substrate: dashmap::DashMap<std::net::IpAddr, std::net::SocketAddr>,
    /// Each node's LAN candidate for its current VS-API session, and the change
    /// history that limits it (ZBOLT v1.1, org-zpr/zl-zipline#340). Set at session
    /// start from the `lan_addr` param, forgotten when the session ends; read by the
    /// same-public-IP gate in `vss_worker::proposed_links`. In memory only, not a
    /// claim and not an actor attribute: a restart forgets it, and the Zode reports
    /// it again on its next `open` or `connect`. See [crate::lan_candidates].
    pub lan_candidates: crate::lan_candidates::LanCandidates,
    /// Each registered node's desired and acked topology, and when each pair
    /// was last proposed to its owner. In memory only. See
    /// [crate::node_topology].
    pub node_topologies: crate::node_topology::NodeTopologies,
    /// The authentication revocations and re-authentication requests each
    /// node is to be sent, until it acks them. In memory only. See
    /// [crate::node_auth].
    pub auth_requests: crate::node_auth::AuthRequests,
    /// Wakes the housekeeper before its next deadline. The actor store
    /// holds it too, and wakes it for an earlier authentication expiry at
    /// every actor write. See [crate::auth_sweep::Wake].
    pub housekeeper: Arc<crate::auth_sweep::Wake>,
    /// The control journal: the queue and the applier that carry out control
    /// operations, and the in-progress mark the visa path checks. See
    /// [crate::journal].
    pub journal: crate::journal::Journal,
    /// How fresh every actor's attributes are, by trusted service, and the
    /// change deadlines. Written only by the journal's applier. See
    /// [crate::freshness].
    pub freshness: crate::freshness::Freshness,
    /// The actors the visa path nudged for an attribute refresh. See
    /// [crate::attr_refresh].
    pub refresher: crate::attr_refresh::Refresher,
    /// The bootstrap-key denylist, held in memory: loaded at startup and
    /// changed only by the journal's denylist operations. See
    /// [crate::db::BootstrapDenylist].
    pub denylist: crate::db::BootstrapDenylist,
}

impl Assembly {
    #[allow(dead_code)]
    pub fn get_uptime(&self) -> std::time::Duration {
        std::time::Instant::now().duration_since(self.system_start_time)
    }

    /// The current policy's service-name set, passed into the actor write
    /// paths for the hostname claim (zipline#53): a `device.hostname` value
    /// equal to a policy service name loses to the service.
    pub fn policy_service_names(&self) -> std::collections::HashSet<String> {
        self.policy_mgr
            .get_current()
            .list_services()
            .iter()
            .map(|svc| svc.id.clone())
            .collect()
    }

    /// Stop the visa service's writers and release its instance lock, on
    /// every exit once the assembly exists (a signal, a critical task that ended,
    /// a startup error). The control journal's applier is stopped first, so
    /// it can no longer write once a replacement instance takes the lock.
    /// Not guaranteed to be called: a crash skips it, and the lock expires.
    pub async fn shutdown(&self) {
        self.journal.stop().await;
        crate::release_held_locks(self.state_db.as_ref()).await;
    }
}

// Note this is "pub" so other tests can use it.
#[cfg(test)]
pub mod tests {
    use super::*;

    use std::path::PathBuf;

    use crate::actor_mgr::ActorMgr;
    use crate::config;
    use crate::connection_control::ConnectionControl;
    use crate::db::FakeDb;
    use crate::db::{ActorRepo, LinkRepo, NodeRepo, PolicyRepo, VisaRepo};
    use crate::event_mgr::VsEvent;
    use crate::policy_mgr::PolicyMgr;
    use crate::test_helpers::FakeResolver;
    use crate::test_helpers::make_container_bytes;
    use crate::visa_mgr::VisaMgr;
    use crate::visareq_worker::VisaRequestJob;
    use crate::vss_mgr::VssMgr;

    use zpr::policy::v1;

    // "pub" as this is used in some other tests too.
    pub fn make_policy(created: &str, version: u64, metadata: Option<&str>) -> Vec<u8> {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut policy_bldr = msg.init_root::<v1::policy::Builder>();
            policy_bldr.set_created(created);
            policy_bldr.set_version(version);
            if let Some(md) = metadata {
                policy_bldr.set_metadata(md);
            } else {
                policy_bldr.set_metadata("");
            }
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

    /// Test assembly with no event manager worker running. The event receiver is kept
    /// alive but never read, so `record_event` succeeds (a dropped receiver would make
    /// every send fail). Use [new_assembly_with_event_rx] to inspect queued events.
    pub async fn new_assembly_for_tests(
        vreq_tx_chan: Option<mpsc::Sender<VisaRequestJob>>,
    ) -> Assembly {
        let (asm, event_rx) = new_assembly_with_event_rx(vreq_tx_chan).await;
        std::mem::forget(event_rx);
        asm
    }

    /// As [new_assembly_for_tests], but hands back the event receiver so a test can
    /// assert which events a handler queued.
    pub async fn new_assembly_with_event_rx(
        vreq_tx_chan: Option<mpsc::Sender<VisaRequestJob>>,
    ) -> (Assembly, mpsc::Receiver<VsEvent>) {
        let (asm, event_rx, _db) = new_assembly_with_event_rx_and_db(vreq_tx_chan).await;
        (asm, event_rx)
    }

    /// As [new_assembly_with_event_rx], but also hands back the [FakeDb] so a
    /// test can inject state-DB faults (see [crate::db::FaultMode]).
    pub async fn new_assembly_with_event_rx_and_db(
        vreq_tx_chan: Option<mpsc::Sender<VisaRequestJob>>,
    ) -> (Assembly, mpsc::Receiver<VsEvent>, Arc<FakeDb>) {
        let db = Arc::new(FakeDb::new());
        let policy = make_policy("2024-01-01T00:00:00Z", 1, Some("meta"));
        let (asm, event_rx) =
            new_assembly_on(db.clone(), vreq_tx_chan, Some(policy), test_ts_dir()).await;
        (asm, event_rx, db)
    }

    /// A new assembly over an existing [FakeDb]: what a visa service restart sees
    /// (state is hydrated from the DB; in-memory state starts empty). Like a visa
    /// service started without a policy file, it loads the stored policy
    /// (`PolicyMgr::new_from_state`).
    pub async fn new_assembly_on_db(db: Arc<FakeDb>) -> (Assembly, mpsc::Receiver<VsEvent>) {
        new_assembly_on(db, None, None, test_ts_dir()).await
    }

    /// A new assembly over `db` that starts with `policy` (container bytes) installed,
    /// as a visa service started with a policy file, and reads its trusted services'
    /// attribute files and bearer tokens from `ts_dir`. Visa requests go to `vreq_tx`.
    /// The decision-test harness (`test_harness`) runs its workers.
    pub async fn new_assembly_with_policy(
        db: Arc<FakeDb>,
        vreq_tx: mpsc::Sender<VisaRequestJob>,
        policy: Vec<u8>,
        ts_dir: &std::path::Path,
    ) -> (Assembly, mpsc::Receiver<VsEvent>) {
        new_assembly_on(db, Some(vreq_tx), Some(policy), ts_dir.to_path_buf()).await
    }

    /// The trusted-service directory of the test assemblies that name none: a
    /// directory, made once per process, holding an empty attribute file for
    /// [crate::test_helpers::TS_SOURCE], so a test policy can declare that
    /// service ([crate::test_helpers::ts_source_spec]).
    pub(crate) fn test_ts_dir() -> PathBuf {
        static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
        DIR.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let file = format!("{}.json", crate::test_helpers::TS_SOURCE);
            std::fs::write(dir.path().join(file), "{}").unwrap();
            dir
        })
        .path()
        .to_path_buf()
    }

    /// The identity of every test assembly's instance lock.
    pub(crate) const TEST_INSTANCE: &str = "test-instance";

    /// The body of the helpers above: an assembly over `db_handle`, any store
    /// (the journal's throughput measurement runs it over a real ValKey). Its
    /// policy manager installs `initial_policy` (container bytes), or loads the
    /// stored policy if that is `None`. Trusted services read their files from
    /// `ts_dir`.
    pub(crate) async fn new_assembly_on(
        db_handle: Arc<dyn crate::db::DbConnection>,
        vreq_tx_chan: Option<mpsc::Sender<VisaRequestJob>>,
        initial_policy: Option<Vec<u8>>,
        ts_dir: PathBuf,
    ) -> (Assembly, mpsc::Receiver<VsEvent>) {
        let (asm, event_rx, _) = assemble(
            db_handle,
            vreq_tx_chan,
            PolicyFrom::Given(initial_policy),
            ts_dir,
        )
        .await
        .expect("failed to initialize PolicyMgr");
        (asm, event_rx)
    }

    /// A new assembly over `db_handle` that comes up as a visa service start
    /// does ([PolicyMgr::start]), with `policy_file` if given, reading its
    /// trusted services' files from `ts_dir`; and what the start does about
    /// the policy next; or the error that fails the start there.
    pub(crate) async fn new_assembly_starting(
        db_handle: Arc<dyn crate::db::DbConnection>,
        policy_file: Option<Vec<u8>>,
        ts_dir: PathBuf,
    ) -> Result<
        (
            Assembly,
            mpsc::Receiver<VsEvent>,
            crate::policy_mgr::StartPolicy,
        ),
        crate::error::ServiceError,
    > {
        assemble(db_handle, None, PolicyFrom::Start(policy_file), ts_dir).await
    }

    /// Where a test assembly's policy manager comes from.
    enum PolicyFrom {
        /// The policy given (the stored one if none), as [new_assembly_on]
        /// takes it.
        Given(Option<Vec<u8>>),
        /// As a start takes the policy file ([PolicyMgr::start]).
        Start(Option<Vec<u8>>),
    }

    /// The body of [new_assembly_on] and [new_assembly_starting]; fails as
    /// its policy manager fails to come up.
    async fn assemble(
        db_handle: Arc<dyn crate::db::DbConnection>,
        vreq_tx_chan: Option<mpsc::Sender<VisaRequestJob>>,
        policy_from: PolicyFrom,
        ts_dir: PathBuf,
    ) -> Result<
        (
            Assembly,
            mpsc::Receiver<VsEvent>,
            crate::policy_mgr::StartPolicy,
        ),
        crate::error::ServiceError,
    > {
        let vreq_tx = if let Some(tx) = vreq_tx_chan {
            tx
        } else {
            let (tx, _rx) = mpsc::channel(100);
            tx
        };

        // Every assembly holds the instance lock, as the visa service does: a
        // journal commit is fenced on it. One identity for every test assembly,
        // so one restarted on the same store takes it over, as a restarted
        // process does.
        let instance = crate::db::LockDescriptor::new(
            crate::db::LockType::VsInstance,
            TEST_INSTANCE.to_string(),
            std::time::Duration::from_secs(86400),
        );
        assert_ne!(
            db_handle.acquire_lock(&instance).await.unwrap(),
            crate::db::LockAcquired::Refused,
            "the test assembly takes the instance lock"
        );

        let policy_repo = PolicyRepo::new(db_handle.clone());

        let actor_repo = ActorRepo::new(db_handle.clone()).await.unwrap();
        let housekeeper = crate::auth_sweep::Wake::for_store(&actor_repo);
        let node_repo = NodeRepo::new(db_handle.clone());
        let visa_repo = VisaRepo::new(db_handle.clone(), 1, &instance)
            .await
            .unwrap();

        let counters: Arc<Counters> = Arc::new(Default::default());

        let (event_tx, event_rx) = mpsc::channel(100);
        // TODO: Start event manager worker?

        // Shared with the PolicyMgr below so it can publish policy-declared stores.
        let ts_mgr = Arc::new(TrustedServicesMgr::new());

        let vs_addr = crate::config::VSConfig::default().get_vs_addr();
        let journal = crate::journal::Journal::load(db_handle.clone(), instance)
            .await
            .expect("the journal loads");
        let denylist = crate::db::BootstrapDenylist::load(db_handle.as_ref())
            .await
            .expect("the denylist loads");
        let policy_actor_reader = actor_repo.reader();
        let resolver = Arc::new(FakeResolver::ip_only());
        let (policy_mgr, start) = match policy_from {
            PolicyFrom::Start(policy_file) => {
                PolicyMgr::start(
                    policy_file,
                    policy_repo,
                    resolver,
                    ts_mgr.clone(),
                    ts_dir.clone(),
                    ts_dir,
                    policy_actor_reader,
                    None,
                    vs_addr,
                )
                .await
            }
            PolicyFrom::Given(None) => PolicyMgr::new_from_state(
                policy_repo,
                resolver,
                ts_mgr.clone(),
                ts_dir.clone(),
                ts_dir,
                policy_actor_reader,
                None,
                vs_addr,
            )
            .await
            .map(|mgr| (mgr, crate::policy_mgr::StartPolicy::Current)),
            PolicyFrom::Given(Some(policy_container_bytes)) => PolicyMgr::new_with_initial_policy(
                policy_container_bytes,
                policy_repo,
                resolver,
                ts_mgr.clone(),
                ts_dir.clone(),
                ts_dir,
                policy_actor_reader,
                None,
                vs_addr,
            )
            .await
            .map(|mgr| (mgr, crate::policy_mgr::StartPolicy::Current)),
        }?;

        let asm = Assembly {
            config: VSConfig::default(),
            counters: counters.clone(),
            system_start_time: std::time::Instant::now(),
            cc: ConnectionControl::new("vs_ident".to_string()),
            policy_mgr,
            actor_mgr: Arc::new(ActorMgr::new(actor_repo, node_repo, counters)),
            state_db: db_handle.clone(),
            vreq_chan: vreq_tx,
            visa_mgr: VisaMgr::new(visa_repo),
            vss_mgr: VssMgr::new(),
            net_mgr: Arc::new(NetMgr::new_v6().expect("failed to create NetMgr")),
            event_mgr: EventMgr::new(event_tx),
            admin_api_keys: Arc::new(ReloadableApiKeys::default()),
            topo_mgr: TopologyMgr::new(LinkRepo::new(db_handle)),
            ts_mgr,
            deny_log: Default::default(),
            observed_substrate: Default::default(),
            lan_candidates: Default::default(),
            node_topologies: Default::default(),
            auth_requests: Default::default(),
            housekeeper,
            journal,
            freshness: Default::default(),
            refresher: Default::default(),
            denylist,
        };
        Ok((asm, event_rx, start))
    }
}
