//! The decision-test harness (org-zpr/zl-zipline#355).
//!
//! It runs a visa service in process and drives it only through its interfaces, so
//! that the tests written on it ([crate::decision_tests]) keep passing while the
//! control path underneath is rewritten:
//!
//! - **VS-API**: each node reaches the service over its own in-memory pipe with
//!   two-party Cap'n Proto RPC, the same protocol a Zode speaks over TLS
//!   ([NodeConn]).
//! - **VSS**: each node's VSS is a [StubVss], which records every call the
//!   service makes to it and answers as told ([Reply]).
//! - **Admin**: the admin router, one request at a time ([Harness::admin]).
//! - **Store**: the [FakeDb] the service writes to ([Harness::db]).
//! - **Policy**: a [Net] describes the network; its policy is the one the service
//!   starts with, and an edited copy is installed through the admin API.
//! - **Trusted services**: file stores whose files the test writes
//!   ([Harness::write_ts_file]), and the OIDC fixture provider ([oidc_login_blob]).
//!
//! Nothing here reaches into the service's managers, locks or repositories once it
//! has started. The VS-API messages are today's; the journal rewrite's wire change
//! (J4) changes [NodeConn] where a message changes.

#![cfg(test)]

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
use tower::ServiceExt;

use libeval::attribute::key;
use zpr::policy::v1 as capnp_policy;
use zpr::policy_types::{
    JoinPolicy, PFlags, PolicyBundle, Scope, Service, ServiceType, TrustedService,
};
use zpr::vsapi::v1 as vsapi;
use zpr::vsapi_types::{
    ApiResponseError, AuthBlob, BootstrapVisas, ChallengeAlg, Connection, DisconnectReason, Link,
    LinkState, LinkStateReport, LoginNonce, OidcBlob, PacketDesc, Param, ReauthRequest,
    SelfSignedBlob, ServiceDescriptor, SockAddr, Visa, VisaOp, VisaResponse,
};
use zpr::write_to::WriteTo;

use crate::admin_apikeys::Permission;
use crate::assembly::Assembly;
use crate::config;
use crate::db::FakeDb;

/// The port every test node's VSS listens on.
pub(crate) const VSS_PORT: u16 = 8183;

/// How long [eventually] waits for something before it fails the test. Long enough
/// for a VSS worker to start ([config::VSS_START_DELAY]) and deliver.
pub(crate) const WAIT: Duration = Duration::from_secs(20);

/// How often [eventually] looks again.
const POLL: Duration = Duration::from_millis(25);

/// How often the harness's authentication sweeper runs: what `main` runs every
/// [config::MIN_VISA_LIFETIME], sped up so that deadline tests finish quickly.
const SWEEP_PERIOD: Duration = Duration::from_millis(250);

/// The longest any harness test may run: a call that never answers fails the
/// test rather than stalling the suite.
const TEST_DEADLINE: Duration = Duration::from_secs(180);

/// Run `fut` on a [tokio::task::LocalSet]. Cap'n Proto RPC is `!Send`, so every
/// harness test runs inside one. Fails the test after [TEST_DEADLINE].
pub(crate) async fn local<F: Future>(fut: F) -> F::Output {
    tokio::time::timeout(TEST_DEADLINE, tokio::task::LocalSet::new().run_until(fut))
        .await
        .expect("the test finished within its deadline")
}

/// Wait until `check` returns `Some`, and return its value. Fails the test with
/// `what` if that does not happen within [WAIT].
pub(crate) async fn eventually<T, F, Fut>(what: &str, check: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    eventually_within(what, WAIT, check).await
}

/// As [eventually], waiting up to `wait` rather than [WAIT].
pub(crate) async fn eventually_within<T, F, Fut>(what: &str, wait: Duration, mut check: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    // The deadline bounds a check still in flight, too: a call that never
    // answers fails the test rather than hanging it.
    let poll = async {
        loop {
            if let Some(found) = check().await {
                return found;
            }
            tokio::time::sleep(POLL).await;
        }
    };
    tokio::time::timeout(wait, poll)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for: {what}"))
}

/// The current Unix time in seconds.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

// ---------------------------------------------------------------------------
// The network: nodes and the policy that describes them
// ---------------------------------------------------------------------------

/// A Zode under test: its CN, the ZPR address policy pins for it, its bootstrap
/// key, and the services it provides besides its VSS.
#[derive(Clone)]
pub(crate) struct TestNode {
    pub cn: String,
    pub addr: IpAddr,
    key: PKey<Private>,
    services: Vec<(String, u16)>,
}

impl TestNode {
    /// A node `cn` at `addr` with a fresh 2048-bit RSA bootstrap key.
    fn new(cn: &str, addr: &str) -> Self {
        let rsa = Rsa::generate(2048).expect("RSA key generation");
        TestNode {
            cn: cn.to_string(),
            addr: addr.parse().expect("node address"),
            key: PKey::from_rsa(rsa).expect("RSA key"),
            services: Vec::new(),
        }
    }

    /// Sign a VS challenge as the node does: RSA-SHA256 over the timestamp, the CN
    /// and the challenge bytes.
    fn sign(&self, timestamp: u64, challenge: &[u8]) -> Vec<u8> {
        let mut signer =
            openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &self.key)
                .expect("signer");
        signer.update(&timestamp.to_be_bytes()).unwrap();
        signer.update(self.cn.as_bytes()).unwrap();
        signer.update(challenge).unwrap();
        signer.sign_to_vec().expect("signature")
    }

    /// A fresh self-signed blob for `reauthorize`: the node re-proves its bootstrap key.
    pub(crate) fn ss_blob(&self) -> AuthBlob {
        let challenge = b"harness-reauth-challenge";
        let timestamp = unix_now();
        AuthBlob::SS(SelfSignedBlob {
            alg: ChallengeAlg::RsaSha256Pkcs1v15,
            challenge: challenge.to_vec(),
            cn: self.cn.clone(),
            timestamp,
            signature: self.sign(timestamp, challenge),
        })
    }
}

/// An ALLOW communication policy: TCP to `service` on `port`, for any client, or
/// only for one whose attribute `client_cond.0` equals `client_cond.1`.
#[derive(Clone)]
struct Allow {
    service: String,
    port: u16,
    client_cond: Option<(String, String)>,
}

/// A network for the harness, and the policy that describes it. The policy is what
/// the compiler emits for it, reduced to what the visa service reads:
///
/// - the visa service (`vs.zpr`) provides `vsapi`, and every node may reach it;
/// - each node has a bootstrap key, and a node join policy that pins its CN and
///   address and gives it its VSS service plus its own services; the visa service
///   may reach every node's VSS;
/// - the peerings between nodes, each end dialable at its own address, and the
///   nodes that may carry traffic between others;
/// - ALLOW policies for the nodes' services, and the declared trusted services.
///
/// A test edits a clone and installs it ([Harness::install]) to change policy.
#[derive(Clone, Default)]
pub(crate) struct Net {
    nodes: Vec<TestNode>,
    links: Vec<(IpAddr, IpAddr, String)>,
    transit: Vec<IpAddr>,
    allows: Vec<Allow>,
    trusted: Vec<(String, String, TrustedService)>,
}

impl Net {
    /// An empty network.
    pub(crate) fn new() -> Self {
        Net::default()
    }

    /// Add a node `cn` at `addr`.
    pub(crate) fn node(mut self, cn: &str, addr: &str) -> Self {
        self.nodes.push(TestNode::new(cn, addr));
        self
    }

    /// The node `cn`. Panics if there is none.
    pub(crate) fn n(&self, cn: &str) -> &TestNode {
        self.nodes
            .iter()
            .find(|node| node.cn == cn)
            .unwrap_or_else(|| panic!("no node {cn} in the net"))
    }

    /// Have node `cn` provide `service` on TCP `port` (its join policy grants it).
    pub(crate) fn service(mut self, cn: &str, service: &str, port: u16) -> Self {
        let node = self
            .nodes
            .iter_mut()
            .find(|node| node.cn == cn)
            .unwrap_or_else(|| panic!("no node {cn} in the net"));
        node.services.push((service.to_string(), port));
        self
    }

    /// Stop node `cn` providing `service`.
    pub(crate) fn without_service(mut self, cn: &str, service: &str) -> Self {
        for node in self.nodes.iter_mut().filter(|node| node.cn == cn) {
            node.services.retain(|(id, _)| id != service);
        }
        self
    }

    /// Declare a peering between nodes `a` and `b`.
    pub(crate) fn link(mut self, a: &str, b: &str) -> Self {
        let id = format!("{a}-{b}");
        self.links.push((self.n(a).addr, self.n(b).addr, id));
        self
    }

    /// Remove the peering between nodes `a` and `b`.
    pub(crate) fn without_link(mut self, a: &str, b: &str) -> Self {
        let (a, b) = (self.n(a).addr, self.n(b).addr);
        self.links
            .retain(|(x, y, _)| !((*x == a && *y == b) || (*x == b && *y == a)));
        self
    }

    /// Let node `cn` carry traffic between other nodes (`Policy.transitNodes`).
    pub(crate) fn transit(mut self, cn: &str) -> Self {
        self.transit.push(self.n(cn).addr);
        self
    }

    /// Whether policy declares a peering between the nodes at `a` and `b`.
    fn linked(&self, a: IpAddr, b: IpAddr) -> bool {
        self.links
            .iter()
            .any(|(x, y, _)| (*x == a && *y == b) || (*x == b && *y == a))
    }

    /// Allow any client to reach `service` on TCP `port`.
    pub(crate) fn allow(mut self, service: &str, port: u16) -> Self {
        self.allows.push(Allow {
            service: service.to_string(),
            port,
            client_cond: None,
        });
        self
    }

    /// Allow a client whose attribute `key` equals `value` to reach `service` on TCP
    /// `port`.
    pub(crate) fn allow_if(mut self, service: &str, port: u16, key: &str, value: &str) -> Self {
        self.allows.push(Allow {
            service: service.to_string(),
            port,
            client_cond: Some((key.to_string(), value.to_string())),
        });
        self
    }

    /// Declare a `file` trusted service `id`, read from `<ts_dir>/<id>.json`
    /// ([Harness::write_ts_file]), whose attributes live `ttl_secs` and map as
    /// `mappings` say (`"<service key> -> <attr spec>"`).
    pub(crate) fn file_store(self, id: &str, ttl_secs: u32, mappings: &[&str]) -> Self {
        self.trusted_service(id, "file", ttl_secs, mappings, &[], None)
    }

    /// Declare the fixture OIDC provider ([crate::test_helpers::make_test_oidc_config])
    /// as trusted service `id`: its claims map as `mappings` say, and `identity` names
    /// the identity claims (service-side names).
    pub(crate) fn oidc(self, id: &str, mappings: &[&str], identity: &[&str]) -> Self {
        self.trusted_service(
            id,
            "oidc",
            43200,
            mappings,
            identity,
            Some(crate::test_helpers::make_test_oidc_config()),
        )
    }

    /// Declare trusted service `id` of `api`.
    fn trusted_service(
        mut self,
        id: &str,
        api: &str,
        ttl_secs: u32,
        mappings: &[&str],
        identity: &[&str],
        oidc: Option<zpr::policy_types::OidcConfig>,
    ) -> Self {
        let record = TrustedService {
            service_id: id.to_string(),
            expiration_seconds: ttl_secs,
            returns_attrs: mappings
                .iter()
                .map(|m| zpr::policy_types::parse_attribute_mapping(m).expect("mapping"))
                .collect(),
            identity_attrs: identity.iter().map(|s| s.to_string()).collect(),
            oidc,
            attr_query: None,
        };
        self.trusted.push((id.to_string(), api.to_string(), record));
        self
    }

    /// The policy container bytes for this network.
    pub(crate) fn policy(&self) -> Vec<u8> {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut policy = msg.init_root::<capnp_policy::policy::Builder>();
            policy.set_created("2026-12-11T00:00:00Z");
            policy.set_version(1);
            policy.set_metadata("");

            let mut keys = policy.reborrow().init_keys(self.nodes.len() as u32);
            for (i, node) in self.nodes.iter().enumerate() {
                let mut k = keys.reborrow().get(i as u32);
                k.set_id(&node.cn);
                k.set_key_type(capnp_policy::KeyMaterialT::RsaPub);
                k.reborrow()
                    .init_key_allows(1)
                    .set(0, capnp_policy::KeyAllowance::Bootstrap);
                k.set_key_data(&node.key.public_key_to_der().expect("public key"));
            }

            self.write_join_policies(&mut policy);
            self.write_com_policies(&mut policy);

            if !self.links.is_empty() {
                let mut topo = policy.reborrow().init_topology(self.links.len() as u32);
                for (i, (a, b, id)) in self.links.iter().enumerate() {
                    peering(*a, *b, id).write_to(&mut topo.reborrow().get(i as u32));
                }
            }

            if !self.transit.is_empty() {
                let mut transit = policy
                    .reborrow()
                    .init_transit_nodes(self.transit.len() as u32);
                for (i, addr) in self.transit.iter().enumerate() {
                    transit.set(i as u32, addr.to_string());
                }
            }

            if !self.trusted.is_empty() {
                let mut ts = policy
                    .reborrow()
                    .init_trusted_services(self.trusted.len() as u32);
                for (i, (_, _, record)) in self.trusted.iter().enumerate() {
                    record.write_to(&mut ts.reborrow().get(i as u32));
                }
            }
        }
        let mut bytes = Vec::new();
        capnp::serialize::write_message(&mut bytes, &msg).expect("serialize policy");
        crate::test_helpers::make_container_bytes(
            config::POLICY_MIN_COMPILER_MAJOR,
            config::POLICY_MIN_COMPILER_MINOR,
            config::POLICY_MIN_COMPILER_PATCH,
            &bytes,
        )
    }

    /// The join policies: the visa service's, one per node, and, when trusted
    /// services are declared, one that provides them.
    fn write_join_policies(&self, policy: &mut capnp_policy::policy::Builder<'_>) {
        let tcp = |port: u16| Scope {
            protocol: 6,
            flag: None,
            port: Some(port),
            port_range: None,
        };
        let regular = |id: &str, port: u16| Service {
            id: id.to_string(),
            endpoints: vec![tcp(port)],
            kind: ServiceType::Regular,
        };
        // (join policy, conditions to set raw: the builder refuses `zpr.` keys).
        let mut jps: Vec<(JoinPolicy, Vec<(&str, String)>)> = vec![(
            JoinPolicy {
                conditions: Vec::new(),
                flags: PFlags::default(),
                provides: Some(vec![regular("vsapi", config::VSAPI_PORT)]),
            },
            vec![(key::CN, config::VS_CN.to_string())],
        )];
        for node in &self.nodes {
            let mut provides = vec![regular(&vss_service(node), VSS_PORT)];
            provides.extend(node.services.iter().map(|(id, port)| regular(id, *port)));
            jps.push((
                JoinPolicy {
                    conditions: Vec::new(),
                    flags: PFlags {
                        node: true,
                        ..Default::default()
                    },
                    provides: Some(provides),
                },
                vec![
                    (key::CN, node.cn.clone()),
                    (key::ZPR_ADDR, node.addr.to_string()),
                ],
            ));
        }
        if !self.trusted.is_empty() {
            let services = self
                .trusted
                .iter()
                .map(|(id, api, _)| Service {
                    id: id.clone(),
                    endpoints: Vec::new(),
                    kind: ServiceType::Trusted(api.clone()),
                })
                .collect();
            jps.push((
                JoinPolicy {
                    conditions: Vec::new(),
                    flags: PFlags::default(),
                    provides: Some(services),
                },
                Vec::new(),
            ));
        }

        let mut list = policy.reborrow().init_join_policies(jps.len() as u32);
        for (i, (jp, conds)) in jps.iter().enumerate() {
            let mut jp_bldr = list.reborrow().get(i as u32);
            jp.write_to(&mut jp_bldr);
            if !conds.is_empty() {
                let mut matches = jp_bldr.init_match(conds.len() as u32);
                for (j, (k, v)) in conds.iter().enumerate() {
                    let mut cond = matches.reborrow().get(j as u32);
                    cond.set_key(k);
                    cond.set_op(capnp_policy::AttrOp::Eq);
                    cond.init_value(1).set(0, v);
                }
            }
        }
    }

    /// The communication policies: nodes reach `vsapi`, the visa service reaches
    /// `vss`, and this network's ALLOWs.
    fn write_com_policies(&self, policy: &mut capnp_policy::policy::Builder<'_>) {
        let mut allows = vec![Allow {
            service: "vsapi".to_string(),
            port: config::VSAPI_PORT,
            client_cond: None,
        }];
        allows.extend(self.nodes.iter().map(|node| Allow {
            service: vss_service(node),
            port: VSS_PORT,
            client_cond: None,
        }));
        allows.extend(self.allows.iter().cloned());
        let mut coms = policy.reborrow().init_com_policies(allows.len() as u32);
        for (i, allow) in allows.iter().enumerate() {
            let mut com = coms.reborrow().get(i as u32);
            com.set_allow(true);
            com.set_service_id(&allow.service);
            let mut scope = com.reborrow().init_scope(1).get(0);
            scope.set_protocol(6);
            scope.init_port().set_port_num(allow.port);
            if let Some((k, v)) = &allow.client_cond {
                let mut cond = com.reborrow().init_client_conds(1).get(0);
                cond.set_key(k);
                cond.set_op(capnp_policy::AttrOp::Eq);
                cond.init_value(1).set(0, v);
            }
        }
    }
}

/// The peering `id` between the nodes at `a` and `b`, each dialable at its own
/// address on [SUBSTRATE_PORT].
fn peering(a: IpAddr, b: IpAddr, id: &str) -> zpr::policy_types::Peering {
    let at = |node: IpAddr| {
        Some(zpr::policy_types::NetAddr::new_for_ip_or_host(
            &node.to_string(),
            SUBSTRATE_PORT,
        ))
    };
    zpr::policy_types::Peering {
        link_id: id.to_string(),
        node_a: a,
        substrate_a: at(a),
        node_b: b,
        substrate_b: at(b),
        attributes: Vec::new(),
    }
}

/// The port every test node's links are dialed at.
const SUBSTRATE_PORT: u16 = 5000;

/// The service id of `node`'s VSS: service ids are unique in a policy, so each node
/// provides its own, as the compiler's `zpr/<node>/vss`.
fn vss_service(node: &TestNode) -> String {
    format!("zpr/{}/vss", node.cn)
}

// ---------------------------------------------------------------------------
// The visa service under test
// ---------------------------------------------------------------------------

/// A visa service running in process, as `main` starts it: the policy of a [Net]
/// installed, the event worker, the visa-request arena and the sweeper running, and
/// the service's own actor authorized. Dropping it stops the workers.
pub(crate) struct Harness {
    pub asm: Arc<Assembly>,
    /// The store the service writes to.
    pub db: Arc<FakeDb>,
    /// Trusted-service attribute files and bearer tokens.
    ts_dir: tempfile::TempDir,
    admin_key: String,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Harness {
    /// Stop the workers this harness started, and the VSS workers.
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.asm.node_topologies.stop_all_for_test();
    }
}

impl Harness {
    /// Start a visa service for `net`.
    pub(crate) async fn start(net: &Net) -> Self {
        Self::start_with_files(net, &[]).await
    }

    /// Start a visa service for `net`, with each `(id, json)` of `files` written as
    /// the attribute file of `file` trusted service `id` first.
    pub(crate) async fn start_with_files(net: &Net, files: &[(&str, &str)]) -> Self {
        Self::launch(net, files, None).await
    }

    /// Start a visa service for `net` whose `reauth_deadline` (how long an actor has
    /// to re-authenticate after a policy install) is `secs`.
    pub(crate) async fn start_with_reauth_deadline(net: &Net, secs: u64) -> Self {
        Self::launch(net, &[], Some(secs)).await
    }

    /// Start a visa service for `net`: write `files` as in [Harness::start_with_files],
    /// and set `reauth_deadline` if given (else the configured default).
    async fn launch(net: &Net, files: &[(&str, &str)], reauth_deadline: Option<u64>) -> Self {
        let ts_dir = tempfile::tempdir().expect("temp dir");
        for (id, json) in files {
            std::fs::write(ts_dir.path().join(format!("{id}.json")), json).unwrap();
        }
        let db = Arc::new(FakeDb::new());
        Self::launch_on(db, ts_dir, Some(net.policy()), reauth_deadline).await
    }

    /// The kept journal summaries of kind `kind` naming `node`, oldest first.
    pub(crate) fn operations_about(
        &self,
        kind: &str,
        node: IpAddr,
    ) -> Vec<admin_api_types::JournalEntry> {
        let mut entries: Vec<_> = self
            .asm
            .journal
            .page(crate::journal::PAGE_MAX, None)
            .operations
            .into_iter()
            .filter(|entry| entry.kind == kind && entry.actors.contains(&node.to_string()))
            .collect();
        entries.reverse();
        entries
    }

    /// Restart the visa service on its store, as after a crash: every worker
    /// stops and memory is lost; the new service loads its policy, actors and
    /// links from the store, as `main` does. The nodes' VS-API connections
    /// and VSS stubs belong to the old service: a node resumes its session
    /// with [Harness::open].
    pub(crate) async fn restart(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        self.asm.node_topologies.stop_all_for_test();
        let ts_dir = std::mem::replace(&mut self.ts_dir, tempfile::tempdir().expect("temp dir"));
        let restarted = Self::launch_on(self.db.clone(), ts_dir, None, None).await;
        // The old service's harness is dropped after it gives up its state.
        let old = std::mem::replace(self, restarted);
        drop(old);
    }

    /// Start a visa service on `db`, reading trusted-service files from
    /// `ts_dir`: with `policy` installed, or the stored one if `None`, and
    /// `reauth_deadline` if given. Its state is restored from `db` as `main`
    /// restores it.
    async fn launch_on(
        db: Arc<FakeDb>,
        ts_dir: tempfile::TempDir,
        policy: Option<Vec<u8>>,
        reauth_deadline: Option<u64>,
    ) -> Self {
        let (vreq_tx, vreq_rx) = mpsc::channel(config::VISA_REQUEST_QUEUE_DEPTH);
        let (mut asm, event_rx) = crate::assembly::tests::new_assembly_on(
            db.clone(),
            Some(vreq_tx),
            policy,
            ts_dir.path().to_path_buf(),
        )
        .await;
        if reauth_deadline.is_some() {
            asm.config.core.reauth_deadline = reauth_deadline;
        }
        let asm = Arc::new(asm);

        // The order `main` starts them in: the router's state is restored from
        // the stored nodes and links (none on a first start, when it only takes
        // the policy's transit set).
        let nodes = asm
            .actor_mgr
            .list_node_addrs()
            .await
            .expect("the stored nodes are listed");
        crate::visa_reconciler::restore_topology(&asm, &nodes)
            .await
            .expect("the router starts from the store and the policy");
        let mut tasks = vec![tokio::task::spawn_local(crate::event_mgr::launch(
            asm.clone(),
            event_rx,
        ))];

        let vs_addr = asm.config.get_vs_addr();
        let me = crate::authenticate_self(asm.clone(), vs_addr)
            .await
            .expect("the visa service authorizes itself");
        crate::persist_self(asm.clone(), vs_addr, me)
            .await
            .expect("the visa service stores its own actor");
        tasks.push(tokio::task::spawn_local(
            crate::visareq_worker::launch_arena(
                asm.clone(),
                vreq_rx,
                config::MAX_VISA_REQUEST_WORKERS,
            ),
        ));
        tasks.push(crate::auth_sweep::spawn_housekeeper(
            asm.clone(),
            SWEEP_PERIOD,
        ));

        let admin_key =
            crate::admin_service::tests::setup_test_api_key_with_perm(&asm, Permission::ReadWrite);
        Harness {
            asm,
            db,
            ts_dir,
            admin_key,
            tasks,
        }
    }

    /// Write `json` as the attribute file of `file` trusted service `id`, as an
    /// operator updating the store does.
    pub(crate) fn write_ts_file(&self, id: &str, json: &str) {
        std::fs::write(self.ts_dir.path().join(format!("{id}.json")), json).unwrap();
    }

    // ---- admin API ----

    /// Send one admin request with a read-write key; returns the status and the body
    /// parsed as JSON (`Null` if it is not JSON).
    pub(crate) async fn admin(
        &self,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("X-API-Key", &self.admin_key);
        let body = match body {
            Some(json) => {
                req = req.header("Content-Type", "application/json");
                Body::from(serde_json::to_vec(&json).unwrap())
            }
            None => Body::empty(),
        };
        let response = crate::admin_service::router_for_tests(self.asm.clone())
            .oneshot(req.body(body).unwrap())
            .await
            .expect("admin router answers");
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// Install `net`'s policy through the admin API; returns the status.
    pub(crate) async fn install(&self, net: &Net) -> StatusCode {
        let bundle =
            PolicyBundle::new_from_policy_container(0, net.policy().into()).expect("policy bundle");
        let (status, _) = self
            .admin(
                "POST",
                "/admin/policies",
                Some(serde_json::to_value(&bundle).unwrap()),
            )
            .await;
        status
    }

    /// The actor at `addr` as the admin API describes it, or `None` if it has none.
    pub(crate) async fn actor(&self, addr: IpAddr) -> Option<serde_json::Value> {
        match self
            .admin("GET", &format!("/admin/actors/{addr}"), None)
            .await
        {
            (StatusCode::OK, actor) => Some(actor),
            (StatusCode::NOT_FOUND, _) => None,
            (status, body) => panic!("GET actor {addr}: {status} {body}"),
        }
    }

    /// The values of attribute `key` on the actor at `addr`, per the admin API; empty
    /// if the actor or the attribute is missing.
    pub(crate) async fn attr(&self, addr: IpAddr, key: &str) -> Vec<String> {
        let Some(actor) = self.actor(addr).await else {
            return Vec::new();
        };
        actor["attrs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| a["key"] == key)
            .flat_map(|a| a["value"].as_array().unwrap().clone())
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    /// Wait until the admin API no longer lists an actor at `addr`.
    pub(crate) async fn wait_actor_gone(&self, addr: IpAddr) {
        eventually(&format!("actor {addr} removed"), || async {
            self.actor(addr).await.is_none().then_some(())
        })
        .await;
    }

    // ---- VS-API ----

    /// A node's VS-API connection: an in-memory pipe from the node at `node`'s
    /// address to the service, two-party RPC on it.
    fn vsapi_connection(&self, node: IpAddr) -> (vsapi::visa_service::Client, Vec<JoinHandle<()>>) {
        let (client_side, server_side) = tokio::io::duplex(1 << 20);
        let remote = SocketAddr::new(node, next_port());
        let server = tokio::task::spawn_local(crate::vsapi_worker::serve_vsapi_rpc(
            self.asm.clone(),
            server_side,
            remote,
        ));
        let (client, rpc) = rpc_client::<vsapi::visa_service::Client>(client_side);
        (client, vec![server, rpc])
    }

    /// Connect `node` to the service and authenticate it with its bootstrap key,
    /// as a Zode does on its first `connect` (`Reset`) or a `connect` with
    /// `Reconnect` when `reconnect`. Returns the session, or the error the service
    /// answered.
    pub(crate) async fn authenticate(
        &self,
        node: &TestNode,
        reconnect: bool,
    ) -> Result<NodeConn, ApiResponseError> {
        self.authenticate_with_params(node, reconnect, &[]).await
    }

    /// As [Harness::authenticate], with the params `extra` in the `connect` request,
    /// before the ones a Zode always sends.
    pub(crate) async fn authenticate_with_params(
        &self,
        node: &TestNode,
        reconnect: bool,
        extra: &[Param],
    ) -> Result<NodeConn, ApiResponseError> {
        let (vs, tasks, sent) = self.send_authenticate(node, reconnect, extra).await?;
        let reply = sent.promise.await.expect("authenticate RPC");
        let handle = match reply.get().unwrap().get_res().unwrap().which().unwrap() {
            vsapi::result::Which::Ok(handle) => handle.unwrap(),
            vsapi::result::Which::Error(e) => return Err(api_error(e.unwrap())),
        };
        Ok(NodeConn {
            addr: node.addr,
            asm: self.asm.clone(),
            vs,
            handle,
            vss: StubVss::default(),
            tasks,
        })
    }

    /// As [Harness::authenticate], but the node goes away -- its connection
    /// drops, cancelling the call on the service's side -- after the service has
    /// run `yields` turns of it. Returns once the service has had time to finish
    /// whatever the dropped call left running.
    pub(crate) async fn authenticate_then_drop(&self, node: &TestNode, yields: usize) {
        let Ok((_vs, tasks, sent)) = self.send_authenticate(node, false, &[]).await else {
            panic!("{} is refused before it authenticates", node.cn);
        };
        let mut reply = std::pin::pin!(sent.promise);
        for _ in 0..yields {
            let done = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(reply.as_mut().poll(cx).is_ready())
            })
            .await;
            if done {
                break;
            }
            tokio::task::yield_now().await;
        }
        for task in tasks {
            task.abort();
        }
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    /// `connect`, `challenge` and the `authenticate` request of `node`, as in
    /// [Harness::authenticate_with_params], with the authenticate request sent but its reply
    /// not awaited. Returns the connection, its tasks and the request in flight,
    /// or the error `connect` answered.
    async fn send_authenticate(
        &self,
        node: &TestNode,
        reconnect: bool,
        extra: &[Param],
    ) -> Result<
        (
            vsapi::visa_service::Client,
            Vec<JoinHandle<()>>,
            capnp::capability::RemotePromise<vsapi::v_s_gate::authenticate_results::Owned>,
        ),
        ApiResponseError,
    > {
        let (vs, tasks) = self.vsapi_connection(node.addr);
        let mut req = vs.connect_request();
        {
            let mut r = req.get().init_req();
            r.set_cn(&node.cn);
            r.set_ctype(if reconnect {
                vsapi::VSConnT::Reconnect
            } else {
                vsapi::VSConnT::Reset
            });
            let zpr_addr = Param::new_ip(zpr::vsapi_types::pname::ZPR_ADDR.to_string(), node.addr);
            let count = u32::try_from(extra.len() + 1).expect("a few params");
            let mut params = r.init_params(count);
            for (i, param) in (0..).zip(extra.iter().chain([&zpr_addr])) {
                param.write_to(&mut params.reborrow().get(i));
            }
        }
        let reply = req.send().promise.await.expect("connect RPC");
        let gate = match reply.get().unwrap().get_resp().unwrap().which().unwrap() {
            vsapi::result::Which::Ok(gate) => gate.unwrap(),
            vsapi::result::Which::Error(e) => return Err(api_error(e.unwrap())),
        };

        let challenge = gate
            .challenge_request()
            .send()
            .promise
            .await
            .expect("challenge RPC")
            .get()
            .unwrap()
            .get_challenge()
            .unwrap()
            .get_bytes()
            .unwrap()
            .to_vec();
        let timestamp = unix_now();
        let mut req = gate.authenticate_request();
        {
            let mut cresp = req.get().init_cresp();
            cresp.set_challenge(&challenge);
            cresp.set_timestamp(timestamp);
            cresp.set_bytes(&node.sign(timestamp, &challenge));
        }
        Ok((vs, tasks, req.send()))
    }

    /// Resume `node`'s session with `open` (no authentication), as a Zode does
    /// after it lost only its VS-API connection.
    pub(crate) async fn open(&self, node: &TestNode) -> Result<NodeConn, ApiResponseError> {
        let (vs, tasks) = self.vsapi_connection(node.addr);
        let mut req = vs.open_request();
        {
            let mut r = req.get().init_req();
            r.set_cn(&node.cn);
            r.set_ctype(vsapi::VSConnT::Reconnect);
        }
        let reply = req.send().promise.await.expect("open RPC");
        let handle = match reply.get().unwrap().get_resp().unwrap().which().unwrap() {
            vsapi::result::Which::Ok(handle) => handle.unwrap(),
            vsapi::result::Which::Error(e) => return Err(api_error(e.unwrap())),
        };
        Ok(NodeConn {
            addr: node.addr,
            asm: self.asm.clone(),
            vs,
            handle,
            vss: StubVss::default(),
            tasks,
        })
    }

    /// Bring `node` up as a Zode does: authenticate, then register its VSS. Panics
    /// if either fails.
    pub(crate) async fn join(&self, node: &TestNode) -> NodeConn {
        let conn = self
            .authenticate(node, false)
            .await
            .unwrap_or_else(|e| panic!("{} authenticates: {e}", node.cn));
        conn.register_vss()
            .await
            .unwrap_or_else(|e| panic!("{} registers its VSS: {e}", node.cn));
        conn
    }

    /// Bring up every node of `nodes`, the first being the relay, as Zodes joining
    /// over their links do: each authenticates in turn; each reports up its link to
    /// every other of them that `net` links (a link is up once both ends report it);
    /// then each registers its VSS, whose visa is routed over those links.
    pub(crate) async fn join_all(&self, net: &Net, nodes: &[&str]) -> Vec<NodeConn> {
        let mut conns = Vec::new();
        for cn in nodes {
            conns.push(
                self.authenticate(net.n(cn), false)
                    .await
                    .unwrap_or_else(|e| panic!("{cn} authenticates: {e}")),
            );
        }
        for conn in &conns {
            let peers: Vec<(&str, LinkState)> = nodes
                .iter()
                .copied()
                .filter(|cn| net.linked(conn.addr, net.n(cn).addr))
                .map(|cn| (cn, LinkState::Up))
                .collect();
            conn.report_links(&peers)
                .await
                .expect("link report accepted");
        }
        for (conn, cn) in conns.iter().zip(nodes) {
            conn.register_vss()
                .await
                .unwrap_or_else(|e| panic!("{cn} registers its VSS: {e}"));
        }
        conns
    }
}

/// A port for the next VS-API connection's remote address, so each one is distinct.
fn next_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(40000);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The client end of a two-party RPC connection over `stream`: bootstrap the
/// server's capability, and run the RPC system on this thread.
fn rpc_client<C: capnp::capability::FromClientHook>(
    stream: tokio::io::DuplexStream,
) -> (C, JoinHandle<()>) {
    let (reader, writer) = tokio::io::split(stream);
    let network = capnp_rpc::twoparty::VatNetwork::new(
        tokio::io::BufReader::new(reader).compat(),
        tokio::io::BufWriter::new(writer).compat_write(),
        capnp_rpc::rpc_twoparty_capnp::Side::Client,
        capnp::message::ReaderOptions::new(),
    );
    let mut rpc = capnp_rpc::RpcSystem::new(Box::new(network), None);
    let client: C = rpc.bootstrap(capnp_rpc::rpc_twoparty_capnp::Side::Server);
    let task = tokio::task::spawn_local(async move {
        let _ = rpc.await;
    });
    (client, task)
}

/// An `Error` struct off the wire.
fn api_error(reader: vsapi::error::Reader<'_>) -> ApiResponseError {
    ApiResponseError::try_from(reader).expect("well-formed error")
}

/// A Zode's VS-API session: the calls a node makes on its `VSHandle`, and the stub
/// VSS it registers ([NodeConn::register_vss]). Dropping it drops the connection.
/// A new `opId` for a node's request: random, as a node names one.
pub(crate) fn new_op_id() -> [u8; 16] {
    let mut op_id = [0u8; 16];
    openssl::rand::rand_bytes(&mut op_id).expect("random bytes");
    op_id
}

/// The next `seq` for a test's `reportLinkStates`: increasing across the
/// process, so across every session, as a node numbers its reports within one.
pub(crate) fn next_report_seq() -> u64 {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

pub(crate) struct NodeConn {
    pub addr: IpAddr,
    asm: Arc<Assembly>,
    /// Kept so the connection's bootstrap capability lives as long as the session.
    #[allow(dead_code)]
    vs: vsapi::visa_service::Client,
    handle: vsapi::v_s_handle::Client,
    /// What the service has sent this node's VSS.
    pub vss: StubVss,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for NodeConn {
    /// Close the connection, and the service's connections to this node's VSS.
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.vss.close();
    }
}

impl NodeConn {
    /// Have the service's VSS worker for this node reach [NodeConn::vss], as
    /// [NodeConn::register_vss] does, without registering: for a node whose
    /// VSS the service already has in its store.
    pub(crate) fn attach_vss(&self) {
        self.asm
            .vss_mgr
            .register_stub_vss(SocketAddr::new(self.addr, VSS_PORT), self.vss.clone());
    }

    /// `registerVss` at this node's address, [VSS_PORT]: the service's VSS worker
    /// for the node reaches [NodeConn::vss]. Returns the visas in the reply.
    pub(crate) async fn register_vss(&self) -> Result<Vec<VisaOp>, ApiResponseError> {
        self.register_vss_as(new_op_id()).await
    }

    /// [Self::register_vss], naming the request `op_id`.
    pub(crate) async fn register_vss_as(
        &self,
        op_id: [u8; 16],
    ) -> Result<Vec<VisaOp>, ApiResponseError> {
        self.attach_vss();
        let mut req = self.handle.register_vss_request();
        req.get().set_op_id(&op_id);
        SockAddr {
            addr: self.addr,
            port: VSS_PORT,
        }
        .write_to(&mut req.get().init_addr());
        let reply = req.send().promise.await.expect("registerVss RPC");
        match reply.get().unwrap().get_res().unwrap().which().unwrap() {
            vsapi::result::Which::Ok(ops) => Ok(ops
                .unwrap()
                .iter()
                .map(|op| VisaOp::try_from(op).expect("visa op"))
                .collect()),
            vsapi::result::Which::Error(e) => Err(api_error(e.unwrap())),
        }
    }

    /// `visaRequest` for a TCP flow from this node to `dst` port `port`.
    pub(crate) async fn visa_request(&self, dst: IpAddr, port: u16) -> VisaResponse {
        let pdesc =
            PacketDesc::new_tcp_with_addr(self.addr, dst, 40000, port).expect("packet description");
        let mut req = self.handle.visa_request_request();
        pdesc.write_to(&mut req.get().init_req().init_packet());
        let reply = req.send().promise.await.expect("visaRequest RPC");
        VisaResponse::try_from(reply.get().unwrap().get_resp().unwrap()).expect("visa response")
    }

    /// The visa of a `visaRequest` that must be allowed. A request refused with
    /// an error (not a denial) is asked again, as a node does: one that overlaps a
    /// revocation pass, such as the one a login starts, is refused at commit.
    pub(crate) async fn visa(&self, dst: IpAddr, port: u16) -> Visa {
        eventually(&format!("a visa {} -> {dst}:{port}", self.addr), || async {
            match self.visa_request(dst, port).await {
                VisaResponse::Allowed(visa) => Some(visa),
                VisaResponse::VsapiTypeError(_) => None,
                denied => panic!(
                    "visa request {} -> {dst}:{port} not allowed: {denied:?}",
                    self.addr
                ),
            }
        })
        .await
    }

    /// `visaRequestById`.
    pub(crate) async fn visas_by_id(&self, ids: &[u64]) -> Result<Vec<Visa>, ApiResponseError> {
        let mut req = self.handle.visa_request_by_id_request();
        let mut list = req.get().init_req(ids.len() as u32);
        for (i, id) in ids.iter().enumerate() {
            list.set(i as u32, *id);
        }
        let reply = req.send().promise.await.expect("visaRequestById RPC");
        match reply.get().unwrap().get_res().unwrap().which().unwrap() {
            vsapi::result::Which::Ok(visas) => Ok(visas
                .unwrap()
                .iter()
                .map(|v| Visa::try_from(v).expect("visa"))
                .collect()),
            vsapi::result::Which::Error(e) => Err(api_error(e.unwrap())),
        }
    }

    /// `reportLinkStates`: the state of this node's link to each `(peer CN, state)`,
    /// numbered after every report sent so far, for the attempt of its current
    /// topology.
    pub(crate) async fn report_links(
        &self,
        links: &[(&str, LinkState)],
    ) -> Result<(), ApiResponseError> {
        self.report_links_numbered(next_report_seq(), links).await
    }

    /// [Self::report_links], numbered `seq`.
    pub(crate) async fn report_links_numbered(
        &self,
        seq: u64,
        links: &[(&str, LinkState)],
    ) -> Result<(), ApiResponseError> {
        // Each entry reports on the attempt of the node's current topology, as
        // a Zode's does on the window that topology opened.
        let attempt = self
            .asm
            .node_topologies
            .desired_version(&self.addr)
            .unwrap_or(0);
        let mut req = self.handle.report_link_states_request();
        req.get().set_seq(seq);
        let mut list = req.get().init_links(links.len() as u32);
        for (i, (cn, state)) in links.iter().enumerate() {
            LinkStateReport {
                peer_cn: cn.to_string(),
                state: *state,
                attempt,
                lost: 0,
            }
            .write_to(&mut list.reborrow().get(i as u32));
        }
        let reply = req.send().promise.await.expect("reportLinkStates RPC");
        ok_or_error(reply.get().unwrap().get_res().unwrap())
    }

    /// `requestBootstrapVisas` for the joiner `peer_cn`, observed at `observed`.
    pub(crate) async fn request_bootstrap_visas(
        &self,
        peer_cn: &str,
        observed: SocketAddr,
    ) -> Result<BootstrapVisas, ApiResponseError> {
        let mut req = self.handle.request_bootstrap_visas_request();
        req.get().set_peer_cn(peer_cn);
        SockAddr {
            addr: observed.ip(),
            port: observed.port(),
        }
        .write_to(&mut req.get().init_observed_addr());
        let reply = req.send().promise.await.expect("requestBootstrapVisas RPC");
        match reply.get().unwrap().get_res().unwrap().which().unwrap() {
            vsapi::result::Which::Ok(visas) => {
                Ok(BootstrapVisas::try_from(visas.unwrap()).expect("bootstrap visas"))
            }
            vsapi::result::Which::Error(e) => Err(api_error(e.unwrap())),
        }
    }

    /// `notifyDisconnect` for this node itself.
    pub(crate) async fn notify_disconnect(
        &self,
        reason: DisconnectReason,
    ) -> Result<(), ApiResponseError> {
        let mut req = self.handle.notify_disconnect_request();
        req.get()
            .init_req()
            .set_reason_code(vsapi::DisconnectReason::from(reason));
        let reply = req.send().promise.await.expect("notifyDisconnect RPC");
        ok_or_error(reply.get().unwrap().get_res().unwrap())
    }

    /// `ping`.
    pub(crate) async fn ping(&self) -> Result<(), ApiResponseError> {
        let reply = self
            .handle
            .ping_request()
            .send()
            .promise
            .await
            .expect("ping RPC");
        ok_or_error(reply.get().unwrap().get_res().unwrap())
    }

    /// `getLoginNonce`.
    pub(crate) async fn login_nonce(&self) -> Result<LoginNonce, ApiResponseError> {
        let reply = self
            .handle
            .get_login_nonce_request()
            .send()
            .promise
            .await
            .expect("getLoginNonce RPC");
        match reply.get().unwrap().get_res().unwrap().which().unwrap() {
            vsapi::result::Which::Ok(nonce) => {
                Ok(LoginNonce::try_from(nonce.unwrap()).expect("login nonce"))
            }
            vsapi::result::Which::Error(e) => Err(api_error(e.unwrap())),
        }
    }

    /// `reauthorize` this node's own actor with `blobs`.
    pub(crate) async fn reauthorize(
        &self,
        blobs: Vec<AuthBlob>,
    ) -> Result<Connection, ApiResponseError> {
        self.reauthorize_as(new_op_id(), blobs).await
    }

    /// [Self::reauthorize], naming the request `op_id`.
    pub(crate) async fn reauthorize_as(
        &self,
        op_id: [u8; 16],
        blobs: Vec<AuthBlob>,
    ) -> Result<Connection, ApiResponseError> {
        let mut req = self.handle.reauthorize_request();
        req.get().set_op_id(&op_id);
        ReauthRequest {
            zpr_addr: self.addr,
            blobs,
        }
        .write_to(&mut req.get().init_req());
        let reply = req.send().promise.await.expect("reauthorize RPC");
        match reply.get().unwrap().get_resp().unwrap().which().unwrap() {
            vsapi::result::Which::Ok(conn) => {
                Ok(Connection::try_from(conn.unwrap()).expect("connection"))
            }
            vsapi::result::Which::Error(e) => Err(api_error(e.unwrap())),
        }
    }

    /// Log this node's user in with the fixture OIDC provider `issuer`: a fresh
    /// nonce, then `reauthorize` with the node's bootstrap blob and a token whose
    /// claims are `claims` (see [oidc_claims]) bound to the nonce.
    pub(crate) async fn login(
        &self,
        node: &TestNode,
        claims: serde_json::Value,
    ) -> Result<Connection, ApiResponseError> {
        let nonce = self.login_nonce().await?.nonce;
        self.reauthorize(vec![node.ss_blob(), oidc_login_blob(claims, &nonce)])
            .await
    }

    /// Log this node's user out: `reauthorize` with the bootstrap blob alone.
    pub(crate) async fn logout(&self, node: &TestNode) -> Result<Connection, ApiResponseError> {
        self.reauthorize(vec![node.ss_blob()]).await
    }
}

/// An `OkOrError` off the wire.
fn ok_or_error(reader: vsapi::ok_or_error::Reader<'_>) -> Result<(), ApiResponseError> {
    match reader.which().unwrap() {
        vsapi::ok_or_error::Which::Ok(()) => Ok(()),
        vsapi::ok_or_error::Which::Error(e) => Err(api_error(e.unwrap())),
    }
}

// ---------------------------------------------------------------------------
// OIDC
// ---------------------------------------------------------------------------

/// The issuer of the fixture OIDC provider ([crate::test_helpers::make_test_oidc_config]).
pub(crate) const OIDC_ISSUER: &str = "https://accounts.google.com";

/// A valid claim set from the fixture provider for subject `sub`, issued now.
pub(crate) fn oidc_claims(sub: &str) -> serde_json::Value {
    serde_json::json!({
        "iss": OIDC_ISSUER,
        "aud": "test-client-id.apps.googleusercontent.com",
        "sub": sub,
        "exp": unix_now() + 3600,
        "iat": unix_now(),
        "auth_time": unix_now(),
        "hd": "example.com",
        "email": format!("{sub}@example.com"),
        "email_verified": true,
    })
}

/// An OIDC blob: `claims` with `nonce` set, signed by the fixture provider's key.
pub(crate) fn oidc_login_blob(mut claims: serde_json::Value, nonce: &str) -> AuthBlob {
    use crate::oidc::mint;
    claims["nonce"] = serde_json::json!(nonce);
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(mint::test_rsa_pem()).unwrap();
    AuthBlob::Oidc(OidcBlob {
        issuer: OIDC_ISSUER.to_string(),
        id_token: mint::token(claims, mint::TEST_KID, jsonwebtoken::Algorithm::RS256, &key),
        nonce: nonce.to_string(),
    })
}

// ---------------------------------------------------------------------------
// The node side of VSS
// ---------------------------------------------------------------------------

/// One call the service made to a node's VSS.
#[derive(Debug, Clone)]
pub(crate) enum NodeMsg {
    /// `pushVisaOp`: install this visa.
    Grant(Box<Visa>),
    /// `pushVisaOp`: revoke the visa with this ID.
    Revoke(u64),
    /// `revokeAuthentication` of these actors.
    RevokeAuth(Vec<IpAddr>),
    /// `requestAuthentication` of these actors.
    RequestAuth(Vec<IpAddr>),
    /// `setServices`.
    Services(Vec<ServiceDescriptor>),
    /// `setTopology`.
    Topology(Vec<Link>),
    /// `configure`.
    Configure,
}

/// How a [StubVss] answers the calls it receives (all but `ping`, which it always
/// answers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Reply {
    /// Acknowledge everything.
    #[default]
    Ack,
    /// Answer with an error.
    Refuse,
    /// Answer an `Ack` call with a partial failure: `ok`, all but its last
    /// item processed, and an error. An `OkOrError` call is acknowledged.
    Partial,
    /// Hold every call, answering none until the reply is changed: then each
    /// held call is answered as the new reply says.
    Hang,
    /// Hold every authentication call (`revokeAuthentication`,
    /// `requestAuthentication`) as [Reply::Hang] does, and acknowledge every
    /// other call.
    HangAuth,
    /// Hold every `revokeAuthentication` call as [Reply::Hang] does, and
    /// acknowledge every other call.
    HangRevokes,
}

/// What a [StubVss] shares between the test and the service's VSS worker thread.
struct StubState {
    /// Each call, with when it arrived.
    received: Mutex<Vec<(tokio::time::Instant, NodeMsg)>>,
    /// The connections [StubVss::serve] opened.
    conns: Mutex<StubConns>,
    /// The registration each `connect` named, in order.
    connect_registrations: Mutex<Vec<u64>>,
    /// How to answer; a held call waits on it (see [Reply::Hang]).
    reply: tokio::sync::watch::Sender<Reply>,
    /// Actors whose authentication calls are refused ([StubVss::refuse_auth_of]).
    refused_auth: Mutex<Vec<IpAddr>>,
}

impl Default for StubState {
    /// Nothing received, no connection, acknowledging everything.
    fn default() -> Self {
        StubState {
            received: Mutex::default(),
            conns: Mutex::default(),
            connect_registrations: Mutex::default(),
            reply: tokio::sync::watch::Sender::new(Reply::Ack),
            refused_auth: Mutex::default(),
        }
    }
}

/// The RPC tasks of a stub's connections, and whether the stub was closed: a
/// connection opened after [StubVss::close] fails at once. One lock covers
/// both, so a connection is either registered before the close or refused.
#[derive(Default)]
struct StubConns {
    closed: bool,
    tasks: Vec<tokio::task::AbortHandle>,
    /// How many connections [StubVss::serve] opened, closed or not.
    opened: usize,
}

/// A node's VSS as the service sees it: it records every call ([StubVss::received])
/// and answers as [StubVss::set_reply] says. The service's VSS worker for the node
/// talks to it through [StubVss::serve] instead of dialing the node.
#[derive(Clone, Default)]
pub(crate) struct StubVss {
    state: Arc<StubState>,
}

impl StubVss {
    /// Answer every later call (but `ping`) as `reply` says.
    pub(crate) fn set_reply(&self, reply: Reply) {
        self.state.reply.send_replace(reply);
    }

    /// Refuse every authentication call that names `actor`, as a node that
    /// fails on it does: the call is answered `ok` with the actors before it
    /// processed, and an error.
    pub(crate) fn refuse_auth_of(&self, actor: IpAddr) {
        self.state.refused_auth.lock().unwrap().push(actor);
    }

    /// Every call received so far, in order.
    pub(crate) fn received(&self) -> Vec<NodeMsg> {
        self.received_at().into_iter().map(|(_, msg)| msg).collect()
    }

    /// Every call received so far, in order, with when it arrived.
    pub(crate) fn received_at(&self) -> Vec<(tokio::time::Instant, NodeMsg)> {
        self.state.received.lock().unwrap().clone()
    }

    /// How many connections the service's VSS workers opened to this stub:
    /// one per worker that connected.
    pub(crate) fn connections(&self) -> usize {
        self.state.conns.lock().unwrap().opened
    }

    /// The registration each `connect` named, in order.
    pub(crate) fn connect_registrations(&self) -> Vec<u64> {
        self.state.connect_registrations.lock().unwrap().clone()
    }

    /// Close every connection [StubVss::serve] opened: abort their RPC tasks,
    /// including a call left hanging by [Reply::Hang]. Every later connection
    /// fails at once, and is still counted ([StubVss::connections]).
    pub(crate) fn close(&self) {
        let mut conns = self.state.conns.lock().unwrap();
        conns.closed = true;
        for task in conns.tasks.drain(..) {
            task.abort();
        }
    }

    /// Wait until the calls received satisfy `check`, and return what it found.
    pub(crate) async fn wait_for<T>(
        &self,
        what: &str,
        check: impl Fn(&[NodeMsg]) -> Option<T>,
    ) -> T {
        eventually(what, || {
            let found = check(&self.received());
            async move { found }
        })
        .await
    }

    /// Wait until this node has been sent the revocation of visa `id`.
    pub(crate) async fn wait_revoked(&self, id: u64) {
        self.wait_for(&format!("revoke of visa {id}"), |msgs| {
            msgs.iter()
                .any(|m| matches!(m, NodeMsg::Revoke(r) if *r == id))
                .then_some(())
        })
        .await
    }

    /// Wait until this node has been sent visa `id` to install.
    pub(crate) async fn wait_granted(&self, id: u64) {
        self.wait_for(&format!("grant of visa {id}"), |msgs| {
            msgs.iter()
                .any(|m| matches!(m, NodeMsg::Grant(v) if v.issuer_id == id))
                .then_some(())
        })
        .await
    }

    /// Serve this stub on the calling thread: a `VisaSupportService` client over an
    /// in-memory pipe. Called by the service's VSS worker (`vss_worker::open_vss`).
    pub(crate) fn serve(&self) -> vsapi::visa_support_service::Client {
        let (client_side, server_side) = tokio::io::duplex(1 << 20);
        let (reader, writer) = tokio::io::split(server_side);
        let network = capnp_rpc::twoparty::VatNetwork::new(
            tokio::io::BufReader::new(reader).compat(),
            tokio::io::BufWriter::new(writer).compat_write(),
            capnp_rpc::rpc_twoparty_capnp::Side::Server,
            capnp::message::ReaderOptions::new(),
        );
        let service: vsapi::visa_support_service::Client = capnp_rpc::new_client(StubVssService {
            state: self.state.clone(),
        });
        let server = capnp_rpc::RpcSystem::new(Box::new(network), Some(service.client));
        let server = tokio::task::spawn_local(async move {
            let _ = server.await;
        });
        let (client, client_task) = rpc_client(client_side);
        let mut conns = self.state.conns.lock().unwrap();
        conns.opened += 1;
        if conns.closed {
            // The node's session is gone: end the server's side alone, so the
            // client reads the end of the stream and the worker's connect
            // fails at once rather than waiting out its RPC timeout.
            server.abort();
        } else {
            conns
                .tasks
                .extend([server.abort_handle(), client_task.abort_handle()]);
        }
        client
    }
}

/// The stub's `VisaSupportService`: `connect` hands out its [StubVssHandle].
struct StubVssService {
    state: Arc<StubState>,
}

impl vsapi::visa_support_service::Server for StubVssService {
    /// Accept the service's VSS connection, recording the registration it
    /// names.
    async fn connect(
        self: Rc<Self>,
        params: vsapi::visa_support_service::ConnectParams,
        mut results: vsapi::visa_support_service::ConnectResults,
    ) -> Result<(), capnp::Error> {
        let registration = params.get()?.get_req()?.get_registration();
        self.state
            .connect_registrations
            .lock()
            .unwrap()
            .push(registration);
        let handle: vsapi::v_s_s_handle::Client = capnp_rpc::new_client(StubVssHandle {
            state: self.state.clone(),
        });
        results.get().init_resp().set_ok(handle)?;
        Ok(())
    }
}

/// The stub's `VSSHandle`: records each call, then answers per [Reply].
struct StubVssHandle {
    state: Arc<StubState>,
}

impl StubVssHandle {
    /// Record `msgs`, then, while the stub hangs, wait for its reply to change.
    /// Returns how to answer: never [Reply::Hang].
    async fn receive(&self, msgs: Vec<NodeMsg>) -> Reply {
        let now = tokio::time::Instant::now();
        let auth = msgs
            .iter()
            .any(|m| matches!(m, NodeMsg::RevokeAuth(_) | NodeMsg::RequestAuth(_)));
        let revoke = msgs.iter().any(|m| matches!(m, NodeMsg::RevokeAuth(_)));
        self.state
            .received
            .lock()
            .unwrap()
            .extend(msgs.into_iter().map(|msg| (now, msg)));
        let mut reply = self.state.reply.subscribe();
        let held = |r: &Reply| {
            *r == Reply::Hang
                || (auth && *r == Reply::HangAuth)
                || (revoke && *r == Reply::HangRevokes)
        };
        match reply.wait_for(|r| !held(r)).await {
            Ok(answer) if matches!(*answer, Reply::HangAuth | Reply::HangRevokes) => Reply::Ack,
            Ok(answer) => *answer,
            // The stub is gone: never answer.
            Err(_) => std::future::pending().await,
        }
    }

    /// Answer an authentication call naming `addrs` that `reply` would
    /// acknowledge, as a node that fails on the first actor of
    /// [StubVss::refuse_auth_of] does, if one is named: `ok` with the actors
    /// before it processed, and an error.
    fn auth_ack(&self, ack: vsapi::ack::Builder<'_>, reply: Reply, addrs: &[IpAddr]) {
        let refused = self.state.refused_auth.lock().unwrap().clone();
        match addrs.iter().position(|a| refused.contains(a)) {
            Some(first) if reply == Reply::Ack => Self::refuse_from(ack, first as u32),
            _ => Self::ack(ack, reply, addrs.len() as u32),
        }
    }

    /// Fill an `Ack` for `count` items as `reply` says: all processed, all
    /// but the last with an error ([Reply::Partial]), or an error.
    fn ack(mut ack: vsapi::ack::Builder<'_>, reply: Reply, count: u32) {
        let processed = match reply {
            Reply::Ack => {
                ack.set_ok(true);
                ack.set_processed(count);
                return;
            }
            Reply::Partial => count.saturating_sub(1),
            Reply::Refuse | Reply::Hang | Reply::HangAuth | Reply::HangRevokes => 0,
        };
        Self::refuse_from(ack, processed);
    }

    /// Fill an `Ack` with `processed` items processed and an error.
    fn refuse_from(mut ack: vsapi::ack::Builder<'_>, processed: u32) {
        ack.set_ok(processed > 0);
        ack.set_processed(processed);
        let mut err = ack.init_error();
        err.set_code(vsapi::ErrorCode::Internal);
        err.set_message("stub refuses");
    }

    /// Fill an `OkOrError` as `reply` says: only [Reply::Refuse] is an error.
    fn ok_or_error(mut res: vsapi::ok_or_error::Builder<'_>, reply: Reply) {
        if reply != Reply::Refuse {
            res.set_ok(());
        } else {
            let mut err = res.init_error();
            err.set_code(vsapi::ErrorCode::Internal);
            err.set_message("stub refuses");
        }
    }
}

/// Decode a list of IP addresses off the wire.
fn decode_addrs(
    list: capnp::struct_list::Reader<'_, vsapi::ip_addr::Owned>,
) -> Result<Vec<IpAddr>, capnp::Error> {
    list.iter()
        .map(|a| IpAddr::try_from(a).map_err(|e| capnp::Error::failed(e.to_string())))
        .collect()
}

impl vsapi::v_s_s_handle::Server for StubVssHandle {
    /// Record each grant and revocation.
    async fn push_visa_op(
        self: Rc<Self>,
        params: vsapi::v_s_s_handle::PushVisaOpParams,
        mut results: vsapi::v_s_s_handle::PushVisaOpResults,
    ) -> Result<(), capnp::Error> {
        let mut msgs = Vec::new();
        for op in params.get()?.get_ops()?.iter() {
            match VisaOp::try_from(op).map_err(|e| capnp::Error::failed(e.to_string()))? {
                VisaOp::Grant(visa) => msgs.push(NodeMsg::Grant(Box::new(visa))),
                VisaOp::RevokeVisaId(id) => msgs.push(NodeMsg::Revoke(id)),
            }
        }
        let count = msgs.len() as u32;
        let reply = self.receive(msgs).await;
        Self::ack(results.get().init_ack(), reply, count);
        Ok(())
    }

    /// Record the actors whose authentication is revoked.
    async fn revoke_authentication(
        self: Rc<Self>,
        params: vsapi::v_s_s_handle::RevokeAuthenticationParams,
        mut results: vsapi::v_s_s_handle::RevokeAuthenticationResults,
    ) -> Result<(), capnp::Error> {
        let addrs = decode_addrs(params.get()?.get_addrs()?)?;
        let reply = self.receive(vec![NodeMsg::RevokeAuth(addrs.clone())]).await;
        self.auth_ack(results.get().init_ack(), reply, &addrs);
        Ok(())
    }

    /// Record the services list.
    async fn set_services(
        self: Rc<Self>,
        params: vsapi::v_s_s_handle::SetServicesParams,
        mut results: vsapi::v_s_s_handle::SetServicesResults,
    ) -> Result<(), capnp::Error> {
        let svcs = params
            .get()?
            .get_svcs()?
            .iter()
            .map(|s| {
                ServiceDescriptor::try_from(s).map_err(|e| capnp::Error::failed(e.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let reply = self.receive(vec![NodeMsg::Services(svcs)]).await;
        Self::ok_or_error(results.get().init_res(), reply);
        Ok(())
    }

    /// Always alive.
    async fn ping(
        self: Rc<Self>,
        _params: vsapi::v_s_s_handle::PingParams,
        mut results: vsapi::v_s_s_handle::PingResults,
    ) -> Result<(), capnp::Error> {
        results.get().init_res().set_ok(());
        Ok(())
    }

    /// Record that the node was configured.
    async fn configure(
        self: Rc<Self>,
        _params: vsapi::v_s_s_handle::ConfigureParams,
        mut results: vsapi::v_s_s_handle::ConfigureResults,
    ) -> Result<(), capnp::Error> {
        let reply = self.receive(vec![NodeMsg::Configure]).await;
        Self::ok_or_error(results.get().init_res(), reply);
        Ok(())
    }

    /// Record the topology, and echo its version.
    async fn set_topology(
        self: Rc<Self>,
        params: vsapi::v_s_s_handle::SetTopologyParams,
        mut results: vsapi::v_s_s_handle::SetTopologyResults,
    ) -> Result<(), capnp::Error> {
        let links = params
            .get()?
            .get_links()?
            .iter()
            .map(|l| Link::try_from(l).map_err(|e| capnp::Error::failed(e.to_string())))
            .collect::<Result<Vec<_>, _>>()?;
        let version = params.get()?.get_version();
        let reply = self.receive(vec![NodeMsg::Topology(links)]).await;
        Self::ok_or_error(results.get().init_res(), reply);
        results.get().set_version(version);
        Ok(())
    }

    /// Record the actors asked to re-authenticate.
    async fn request_authentication(
        self: Rc<Self>,
        params: vsapi::v_s_s_handle::RequestAuthenticationParams,
        mut results: vsapi::v_s_s_handle::RequestAuthenticationResults,
    ) -> Result<(), capnp::Error> {
        let addrs = decode_addrs(params.get()?.get_addrs()?)?;
        let reply = self
            .receive(vec![NodeMsg::RequestAuth(addrs.clone())])
            .await;
        self.auth_ack(results.get().init_ack(), reply, &addrs);
        Ok(())
    }
}
