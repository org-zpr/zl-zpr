//! To make unit testing easier.

#![cfg(test)]

use async_trait::async_trait;
use bytes::Bytes;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use libeval::actor::Actor;
use libeval::attribute::{Attribute, AttributeSource, ROLE_ADAPTER, ROLE_NODE, key};
use libeval::eval_result::{Direction, Hit};
use libeval::policy::Policy;
use libeval::route::{LinkId, Route};

use zpr::policy::v1 as capnp_policy;
use zpr::policy_types::{
    AttrExp, JoinPolicy, NetAddr, OidcConfig, PFlags, Peering, Scope, Service, ServiceType,
    TrustedService, parse_attribute_mapping,
};
use zpr::vsapi_types::{DockPepType, EndpointT, KeySet, PacketDesc, TcpUdpPep, Visa};
use zpr::write_to::WriteTo;

use crate::assembly::Assembly;
use crate::error::{ResolverError, ServiceError};
use crate::policy_mgr::DnsResolver;

const DEFAULT_EXPIRES: Duration = Duration::from_secs(3600);

/// Build an [Actor] with the provided attributes and a single expiration applied to all.
pub fn make_actor(attrs: &[(&str, &str)], expires: Duration) -> Actor {
    let mut actor = Actor::new();
    for (attr_key, attr_value) in attrs {
        actor
            .add_attribute(
                Attribute::builder(*attr_key)
                    .expires_in(expires)
                    .value(*attr_value),
            )
            .unwrap();
    }
    actor
}

/// Build an [Actor] with the provided attributes using the default expiration.
pub fn make_actor_defexp(attrs: &[(&str, &str)]) -> Actor {
    make_actor(attrs, DEFAULT_EXPIRES)
}

/// Build a node [Actor] with role, CN, ZPR addr and substrate addr.
/// Note: `substrate` must be a socket address string (e.g. `HOST:PORT` or `[IPv6]:PORT`).
pub fn make_node_actor(zpr_addr: &str, cn: &str, substrate: &str, expires: Duration) -> Actor {
    make_actor(
        &[
            (key::ROLE, ROLE_NODE),
            (key::CN, cn),
            (key::ZPR_ADDR, zpr_addr),
            (key::SUBSTRATE_ADDR, substrate),
        ],
        expires,
    )
}

/// Build a node [Actor] using the default expiration.
/// Note: `substrate` must be a socket address string (e.g. `HOST:PORT` or `[IPv6]:PORT`).
pub fn make_node_actor_defexp(zpr_addr: &str, cn: &str, substrate: &str) -> Actor {
    make_node_actor(zpr_addr, cn, substrate, DEFAULT_EXPIRES)
}

/// Build an adapter [Actor] with role, CN, and ZPR addr.
pub fn make_adapter_actor(zpr_addr: &str, cn: &str, expires: Duration) -> Actor {
    make_actor(
        &[
            (key::ROLE, ROLE_ADAPTER),
            (key::CN, cn),
            (key::ZPR_ADDR, zpr_addr),
        ],
        expires,
    )
}

/// Build an adapter [Actor] using the default expiration.
pub fn make_adapter_actor_defexp(zpr_addr: &str, cn: &str) -> Actor {
    make_adapter_actor(zpr_addr, cn, DEFAULT_EXPIRES)
}

/// Build a CN-less adapter [Actor], shaped like the real OIDC-only connect case:
/// adapter role, a ZPR address, a `user.*` identity attribute — and **no `cn`
/// attribute**. This is what a bootstrap-key-less adapter looks like after an
/// OIDC-only connect: see `test_oidc_only_connect_without_cn_claim_authorizes`
/// (vs/src/connection_control.rs), which asserts
/// `actor.get_attribute(key::CN).is_none()` for exactly this shape.
///
/// Shared fixture for the zipline#29 CN-keyed-surface work (zipline#30/#31/...).
pub fn make_oidc_only_adapter_defexp(zpr_addr: &str) -> Actor {
    let actor = make_actor(
        &[
            (key::ROLE, ROLE_ADAPTER),
            (key::ZPR_ADDR, zpr_addr),
            ("user.oidc-subject", "oidc-user@example.com"),
        ],
        DEFAULT_EXPIRES,
    );
    debug_assert!(actor.get_attribute(key::CN).is_none());
    actor
}

/// Build an [Actor] with role/CN/ZPR addr plus services and an identity attribute.
pub fn make_actor_with_services(
    role: &str,
    zpr_addr: &str,
    services: &[&str],
    cn: &str,
    expires: Duration,
) -> Actor {
    let mut actor = make_actor(
        &[(key::ROLE, role), (key::CN, cn), (key::ZPR_ADDR, zpr_addr)],
        expires,
    );
    actor
        .add_attribute(
            Attribute::builder(key::SERVICES)
                .expires_in(expires)
                .values(services.iter().copied()),
        )
        .unwrap();
    actor
        .add_attribute(
            Attribute::builder("identity.foo")
                .expires_in(expires)
                .value("id-1"),
        )
        .unwrap();
    actor.add_identity_key(usize::MAX, "identity.foo").unwrap();
    actor
}

/// Build an [Actor] with services using the default expiration.
pub fn make_actor_with_services_defexp(
    role: &str,
    zpr_addr: &str,
    services: &[&str],
    cn: &str,
) -> Actor {
    make_actor_with_services(role, zpr_addr, services, cn, DEFAULT_EXPIRES)
}

/// A DNS resolver for tests. IP-only peerings short-circuit before calling this,
/// so an empty map suffices for tests that use only IP-addressed peers.
/// Populate the map to test hostname-resolution paths.
pub struct FakeResolver {
    entries: HashMap<(String, u16), SocketAddr>,
}

impl FakeResolver {
    pub fn new(entries: HashMap<(String, u16), SocketAddr>) -> Self {
        FakeResolver { entries }
    }

    /// A resolver with no hostname entries — suitable for tests that only use IP peers.
    pub fn ip_only() -> Self {
        FakeResolver::new(HashMap::new())
    }
}

#[async_trait]
impl DnsResolver for FakeResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<SocketAddr, ResolverError> {
        self.entries
            .get(&(host.to_string(), port))
            .copied()
            .ok_or_else(|| ResolverError::NoAddresses(host.to_string()))
    }
}

/// Build a [Visa] with the provided ID and expiry offset.
pub fn make_visa(visa_id: u64, expires_in: Duration) -> Visa {
    Visa::new(
        visa_id,
        0,
        SystemTime::now() + expires_in,
        "fd5a:5052::10".parse().unwrap(),
        "fd5a:5052::20".parse().unwrap(),
        DockPepType::TCP(TcpUdpPep::new(1234, 443, EndpointT::Server)),
        KeySet::new(b"ingress", b"egress"),
        None,
    )
}

/// Build a dummy TCP [PacketDesc] for tests that need a five-tuple but don't
/// care about its contents.
pub fn make_pdesc() -> PacketDesc {
    PacketDesc::new_tcp("fd5a:5052::10", "fd5a:5052::20", 1234, 443).unwrap()
}

/// Build a policy container declaring one trusted service: a join policy providing a
/// `ServiceType::Trusted(api)` service named `id`, plus (when `expiration_seconds` is
/// `Some`) the matching `TrustedService` record carrying `mappings`.
///
/// Build a [Policy] holding a single communication policy whose client and service
/// condition lists carry the given attribute keys (values/ops are left unset -- only the
/// keys matter to callers that look up condition keys). Pass empty slices for a com policy
/// with no conditions on that side.
pub fn make_policy_with_com_conditions(client_keys: &[&str], service_keys: &[&str]) -> Policy {
    let mut msg = capnp::message::Builder::new_default();
    {
        let mut policy_bldr = msg.init_root::<capnp_policy::policy::Builder>();
        let mut coms = policy_bldr.reborrow().init_com_policies(1);
        let mut com = coms.reborrow().get(0);
        let mut client = com.reborrow().init_client_conds(client_keys.len() as u32);
        for (i, k) in client_keys.iter().enumerate() {
            client.reborrow().get(i as u32).set_key(k);
        }
        let mut service = com.reborrow().init_service_conds(service_keys.len() as u32);
        for (i, k) in service_keys.iter().enumerate() {
            service.reborrow().get(i as u32).set_key(k);
        }
    }
    let mut bytes = Vec::new();
    capnp::serialize::write_message(&mut bytes, &msg).unwrap();
    Policy::new_from_policy_bytes(Bytes::from(bytes)).unwrap()
}

/// Pass `None` for `expiration_seconds` to get the "service declared but no record"
/// case. Each entry of `mappings` is a `"<service key> -> <attr spec>"` string.
pub fn make_trusted_service_policy(
    id: &str,
    api: &str,
    expiration_seconds: Option<u32>,
    mappings: &[&str],
) -> Vec<u8> {
    make_trusted_service_policy_with_identity(id, api, expiration_seconds, mappings, &[])
}

/// As [make_trusted_service_policy], but also declaring the given service-side
/// attribute names as identity attributes (they resolve through `mappings` to their
/// ZPR keys, feeding `Policy::identity_attr_keys` / `lookup_identity_keys`).
pub fn make_trusted_service_policy_with_identity(
    id: &str,
    api: &str,
    expiration_seconds: Option<u32>,
    mappings: &[&str],
    identity: &[&str],
) -> Vec<u8> {
    make_trusted_service_policy_full(id, api, expiration_seconds, mappings, identity, None)
}

/// An [OidcConfig] with plausible Google-shaped values, seeded with the C2/C3
/// fixture JWKS so a [crate::oidc::KeySource] built from it always has a key.
pub fn make_test_oidc_config() -> OidcConfig {
    OidcConfig {
        issuer: "https://accounts.google.com".to_string(),
        jwks_uri: String::new(),
        client_id: "test-client-id.apps.googleusercontent.com".to_string(),
        client_secret: None,
        scopes: vec!["openid".to_string(), "email".to_string()],
        allowed_domains: vec!["*".to_string()],
        max_auth_age_seconds: 0,
        allow_offline_access: false,
        seed_jwks: include_str!("../tests/data/oidc-test-jwks.json").to_string(),
        jwks_proxy_service: None,
    }
}

/// Build a policy container declaring one `api = "oidc"` trusted service: the
/// `ServiceType::Trusted("oidc")` service plus its `TrustedService` record carrying
/// `oidc`. Same builder path as [make_trusted_service_policy_with_identity].
pub fn make_oidc_policy(
    id: &str,
    expiration_seconds: u32,
    mappings: &[&str],
    identity: &[&str],
    oidc: OidcConfig,
) -> Vec<u8> {
    make_trusted_service_policy_full(
        id,
        "oidc",
        Some(expiration_seconds),
        mappings,
        identity,
        Some(oidc),
    )
}

/// As [make_oidc_policy], but with full control over the connect-path shape
/// (zipline#11 C5 tests): `bootstrap` adds policy bootstrap keys (CN, RSA
/// public key DER) so an SS blob can validate alongside the OIDC blob, and
/// `join_conditions` puts `(key, value)` match conditions on the single join
/// policy providing the trusted service — conditions the actor does not meet
/// give the "valid login, no join policy matched" case.
pub fn make_oidc_connect_policy(
    id: &str,
    expiration_seconds: u32,
    mappings: &[&str],
    identity: &[&str],
    oidc: OidcConfig,
    bootstrap: &[(&str, &[u8])],
    join_conditions: &[(&str, &str)],
) -> Vec<u8> {
    let jp = JoinPolicy {
        conditions: join_conditions
            .iter()
            .map(|(k, v)| {
                zpr::policy_types::Attribute::tuple(*k)
                    .value(*v)
                    .build()
                    .unwrap()
            })
            .collect(),
        flags: PFlags::default(),
        provides: Some(vec![Service {
            id: id.to_string(),
            endpoints: Vec::new(),
            kind: ServiceType::Trusted("oidc".to_string()),
        }]),
    };
    let record = TrustedService {
        service_id: id.to_string(),
        expiration_seconds,
        returns_attrs: mappings
            .iter()
            .map(|m| parse_attribute_mapping(m).unwrap())
            .collect(),
        identity_attrs: identity.iter().map(|s| s.to_string()).collect(),
        oidc: Some(oidc),
        attr_query: None,
    };

    let mut msg = capnp::message::Builder::new_default();
    {
        let mut policy_bldr = msg.init_root::<capnp_policy::policy::Builder>();
        policy_bldr.set_created("2024-01-01T00:00:00Z");
        policy_bldr.set_version(1);
        policy_bldr.set_metadata("");
        if !bootstrap.is_empty() {
            let mut keys = policy_bldr.reborrow().init_keys(bootstrap.len() as u32);
            for (i, (cn, der)) in bootstrap.iter().enumerate() {
                let mut key_bldr = keys.reborrow().get(i as u32);
                key_bldr.set_id(cn);
                key_bldr.set_key_type(capnp_policy::KeyMaterialT::RsaPub);
                key_bldr
                    .reborrow()
                    .init_key_allows(1)
                    .set(0, capnp_policy::KeyAllowance::Bootstrap);
                key_bldr.set_key_data(der);
            }
        }
        jp.write_to(&mut policy_bldr.reborrow().init_join_policies(1).get(0));
        let mut ts_bldr = policy_bldr.reborrow().init_trusted_services(1);
        record.write_to(&mut ts_bldr.reborrow().get(0));
    }
    let mut bytes = Vec::new();
    capnp::serialize::write_message(&mut bytes, &msg).unwrap();
    make_container_bytes(
        crate::config::POLICY_MIN_COMPILER_MAJOR,
        crate::config::POLICY_MIN_COMPILER_MINOR,
        crate::config::POLICY_MIN_COMPILER_PATCH,
        &bytes,
    )
}

/// The common builder behind the trusted-service policy helpers.
fn make_trusted_service_policy_full(
    id: &str,
    api: &str,
    expiration_seconds: Option<u32>,
    mappings: &[&str],
    identity: &[&str],
    oidc: Option<OidcConfig>,
) -> Vec<u8> {
    make_trusted_services_policy(&[TrustedServiceSpec {
        id,
        api,
        expiration_seconds,
        mappings,
        identity,
        oidc,
        attr_query: None,
    }])
}

/// One trusted-service declaration for [make_trusted_services_policy].
pub struct TrustedServiceSpec<'a> {
    pub id: &'a str,
    pub api: &'a str,
    /// `None` gives the "service declared but no record" case.
    pub expiration_seconds: Option<u32>,
    pub mappings: &'a [&'a str],
    pub identity: &'a [&'a str],
    pub oidc: Option<OidcConfig>,
    /// `Some` gives an `api = "zpr-attr/1"` declaration its pinned config record.
    pub attr_query: Option<zpr::policy_types::AttrQueryConfig>,
}

/// Build a policy container declaring several trusted services at once: one join
/// policy providing every `ServiceType::Trusted(api)` service, plus a
/// `TrustedService` record per spec carrying an `expiration_seconds`.
pub fn make_trusted_services_policy(specs: &[TrustedServiceSpec]) -> Vec<u8> {
    make_trusted_services_policy_allowing(specs, &[], None)
}

/// As [make_trusted_services_policy], plus each `(service_id, port)` (TCP):
/// provided by the join policy, and open to clients under one ALLOW
/// communication policy, conditioned on the client's `(key, value)` from
/// `client_cond` if given. With any service, a second join policy admits
/// every node. A policy whose flows can depend on an attribute a trusted
/// service vends.
pub fn make_trusted_services_policy_allowing(
    specs: &[TrustedServiceSpec],
    services: &[(&str, u16)],
    client_cond: Option<(&str, &str)>,
) -> Vec<u8> {
    make_trusted_services_policy_joining(specs, services, client_cond, None)
}

/// As [make_trusted_services_policy_allowing], with the node join policy
/// admitting only a node whose `(key, value)` is `node_cond`, if given.
pub fn make_trusted_services_policy_joining(
    specs: &[TrustedServiceSpec],
    services: &[(&str, u16)],
    client_cond: Option<(&str, &str)>,
    node_cond: Option<(&str, &str)>,
) -> Vec<u8> {
    trusted_services_policy(specs, services, &[], client_cond, node_cond, None, None)
}

/// A service only one attribute grants: `(condition, (service_id, port))`.
type Granted<'a> = ((&'a str, &'a str), (&'a str, u16));

/// A deny on one client condition, for each `(service_id, port)` listed:
/// `(condition, services)`.
type Never<'a> = ((&'a str, &'a str), &'a [(&'a str, u16)]);

/// As [make_trusted_services_policy_joining], plus the service of `granted`
/// (TCP, at its port), open to every client, and provided by a join policy
/// of its own only to an actor holding the `(key, value)` of `granted`: a
/// service an actor offers only while it holds that attribute.
pub fn make_trusted_services_policy_granting(
    specs: &[TrustedServiceSpec],
    services: &[(&str, u16)],
    client_cond: Option<(&str, &str)>,
    node_cond: Option<(&str, &str)>,
    granted: Granted,
) -> Vec<u8> {
    trusted_services_policy(
        specs,
        services,
        &[],
        client_cond,
        node_cond,
        None,
        Some(granted),
    )
}

/// As [make_trusted_services_policy_allowing], plus each `(service_id, port)`
/// of `open` (TCP): provided by the join policy too, and open to every
/// client, whatever `client_cond` says. A policy with one flow that depends
/// on a vended attribute and one that does not.
pub fn make_trusted_services_policy_open(
    specs: &[TrustedServiceSpec],
    services: &[(&str, u16)],
    client_cond: Option<(&str, &str)>,
    open: &[(&str, u16)],
) -> Vec<u8> {
    trusted_services_policy(specs, services, open, client_cond, None, None, None)
}

/// As [make_trusted_services_policy_allowing] with no client condition, plus
/// one NEVER (deny) communication policy per service, refusing it to a client
/// whose `(key, value)` is `never`: a policy whose deny keys on an attribute
/// a trusted service vends while its allow keys on nothing.
pub fn make_trusted_services_policy_never(
    specs: &[TrustedServiceSpec],
    services: &[(&str, u16)],
    never: (&str, &str),
) -> Vec<u8> {
    trusted_services_policy(
        specs,
        services,
        &[],
        None,
        None,
        Some((never, services)),
        None,
    )
}

/// As [make_trusted_services_policy_granting] with no conditions on the
/// client or the node, plus one NEVER (deny) communication policy refusing
/// the service of `granted` to a client whose `(key, value)` is `never`: a
/// deny that applies only while the provider holds the attribute granting
/// that service.
pub fn make_trusted_services_policy_granting_never(
    specs: &[TrustedServiceSpec],
    services: &[(&str, u16)],
    granted: Granted,
    never: (&str, &str),
) -> Vec<u8> {
    trusted_services_policy(
        specs,
        services,
        &[],
        None,
        None,
        Some((never, &[granted.1])),
        Some(granted),
    )
}

/// The builder behind [make_trusted_services_policy_joining],
/// [make_trusted_services_policy_open], [make_trusted_services_policy_never],
/// [make_trusted_services_policy_granting] and
/// [make_trusted_services_policy_granting_never]: `client_cond` conditions
/// the allow of every service in `services`, never those in `open` or
/// `granted`, `never`, if given, adds a deny on its condition for each
/// service it lists, and `granted`, if given, adds a join policy providing
/// its service only on its condition.
fn trusted_services_policy(
    specs: &[TrustedServiceSpec],
    services: &[(&str, u16)],
    open: &[(&str, u16)],
    client_cond: Option<(&str, &str)>,
    node_cond: Option<(&str, &str)>,
    never: Option<Never>,
    granted: Option<Granted>,
) -> Vec<u8> {
    let trusted = specs.iter().map(|spec| Service {
        id: spec.id.to_string(),
        endpoints: Vec::new(),
        kind: ServiceType::Trusted(spec.api.to_string()),
    });
    // The conditioned services first: [set_client_cond] conditions the first
    // `services.len()` allows.
    let all: Vec<(&str, u16)> = services.iter().chain(open).copied().collect();
    let regular = |(service_id, port): &(&str, u16)| Service {
        id: service_id.to_string(),
        endpoints: vec![Scope {
            protocol: 6, // TCP
            flag: None,
            port: Some(*port),
            port_range: None,
        }],
        kind: ServiceType::Regular,
    };
    let allowed = all.iter().map(regular);
    let jp = JoinPolicy {
        conditions: Vec::new(),
        flags: PFlags::default(),
        provides: Some(trusted.chain(allowed).collect()),
    };
    // A node join policy too, once flows are allowed: the flows run between
    // adapters docked at nodes, which an install of this policy must keep.
    let node_jp = (!all.is_empty()).then(|| JoinPolicy {
        conditions: node_cond
            .map(|(key, value)| {
                zpr::policy_types::Attribute::tuple(key)
                    .value(value)
                    .build()
                    .unwrap()
            })
            .into_iter()
            .collect(),
        flags: PFlags::node(false),
        provides: None,
    });
    // The join policy providing `granted`'s service only on its condition.
    let granted_jp = granted.map(|((key, value), service)| JoinPolicy {
        conditions: vec![
            zpr::policy_types::Attribute::tuple(key)
                .value(value)
                .build()
                .unwrap(),
        ],
        flags: PFlags::default(),
        provides: Some(vec![regular(&service)]),
    });
    // Every service a communication policy opens: `granted`'s is unconditioned.
    let com: Vec<(&str, u16)> = all
        .iter()
        .copied()
        .chain(granted.map(|(_, service)| service))
        .collect();

    let mut msg = capnp::message::Builder::new_default();
    {
        let mut policy_bldr = msg.init_root::<capnp_policy::policy::Builder>();
        policy_bldr.set_created("2024-01-01T00:00:00Z");
        policy_bldr.set_version(1);
        policy_bldr.set_metadata("");
        let extra: Vec<&JoinPolicy> = node_jp.iter().chain(&granted_jp).collect();
        let mut jps = policy_bldr
            .reborrow()
            .init_join_policies(1 + extra.len() as u32);
        jp.write_to(&mut jps.reborrow().get(0));
        for (i, extra) in extra.iter().enumerate() {
            extra.write_to(&mut jps.reborrow().get(1 + i as u32));
        }
        init_tcp_com_policies(&mut policy_bldr, &com, never);
        set_client_cond(&mut policy_bldr, client_cond, services.len());

        let records: Vec<TrustedService> = specs
            .iter()
            .filter_map(|spec| {
                spec.expiration_seconds.map(|secs| TrustedService {
                    service_id: spec.id.to_string(),
                    expiration_seconds: secs,
                    returns_attrs: spec
                        .mappings
                        .iter()
                        .map(|m| parse_attribute_mapping(m).unwrap())
                        .collect(),
                    identity_attrs: spec.identity.iter().map(|s| s.to_string()).collect(),
                    oidc: spec.oidc.clone(),
                    attr_query: spec.attr_query.clone(),
                })
            })
            .collect();
        if !records.is_empty() {
            let mut ts_bldr = policy_bldr
                .reborrow()
                .init_trusted_services(records.len() as u32);
            for (i, record) in records.iter().enumerate() {
                record.write_to(&mut ts_bldr.reborrow().get(i as u32));
            }
        }
    }
    let mut bytes = Vec::new();
    capnp::serialize::write_message(&mut bytes, &msg).unwrap();
    make_container_bytes(
        crate::config::POLICY_MIN_COMPILER_MAJOR,
        crate::config::POLICY_MIN_COMPILER_MINOR,
        crate::config::POLICY_MIN_COMPILER_PATCH,
        &bytes,
    )
}

/// Build a policy container declaring one `api = "oidc"` trusted service whose
/// join policy also carries a jwks-proxy service: the OIDC service (endpoints
/// empty, as compiled policy has for an off-net provider) plus a
/// `ServiceType::Regular` proxy service with a single port scope — the shape
/// the ActorDb-backed proxy resolver reads its port from.
pub fn make_oidc_policy_with_proxy_service(
    id: &str,
    oidc: OidcConfig,
    proxy_service_id: &str,
    proxy_port: u16,
) -> Vec<u8> {
    let services = vec![
        Service {
            id: id.to_string(),
            endpoints: Vec::new(),
            kind: ServiceType::Trusted("oidc".to_string()),
        },
        Service {
            id: proxy_service_id.to_string(),
            endpoints: vec![Scope {
                protocol: 6, // TCP
                flag: None,
                port: Some(proxy_port),
                port_range: None,
            }],
            kind: ServiceType::Regular,
        },
    ];
    let jp = JoinPolicy {
        conditions: Vec::new(),
        flags: PFlags::default(),
        provides: Some(services),
    };
    let record = TrustedService {
        service_id: id.to_string(),
        expiration_seconds: 300,
        returns_attrs: vec![parse_attribute_mapping("sub -> user.oidc-subject").unwrap()],
        identity_attrs: vec!["sub".to_string()],
        oidc: Some(oidc),
        attr_query: None,
    };

    let mut msg = capnp::message::Builder::new_default();
    {
        let mut policy_bldr = msg.init_root::<capnp_policy::policy::Builder>();
        policy_bldr.set_created("2024-01-01T00:00:00Z");
        policy_bldr.set_version(1);
        policy_bldr.set_metadata("");
        jp.write_to(&mut policy_bldr.reborrow().init_join_policies(1).get(0));
        let mut ts_bldr = policy_bldr.reborrow().init_trusted_services(1);
        record.write_to(&mut ts_bldr.reborrow().get(0));
    }
    let mut bytes = Vec::new();
    capnp::serialize::write_message(&mut bytes, &msg).unwrap();
    make_container_bytes(
        crate::config::POLICY_MIN_COMPILER_MAJOR,
        crate::config::POLICY_MIN_COMPILER_MINOR,
        crate::config::POLICY_MIN_COMPILER_PATCH,
        &bytes,
    )
}

/// Build a policy container with one ALLOW communication policy for `service_id`
/// on TCP `port`, with no client/service/link conditions. The minimal policy that
/// drives the visa request pipeline to an Allow: the provider actor must carry
/// `service_id` in its [key::SERVICES] attribute, and the flow's dest port must
/// be `port` (zipline#167 regression test).
pub fn make_allow_policy_for_tcp_service(service_id: &str, port: u16) -> Vec<u8> {
    make_allow_policy_for_tcp_services(&[(service_id, port)])
}

/// As [make_allow_policy_for_tcp_service], with one unconditional ALLOW
/// communication policy per `(service_id, port)`.
pub fn make_allow_policy_for_tcp_services(services: &[(&str, u16)]) -> Vec<u8> {
    let mut msg = capnp::message::Builder::new_default();
    {
        let mut policy_bldr = msg.init_root::<capnp_policy::policy::Builder>();
        policy_bldr.set_created("2024-01-01T00:00:00Z");
        policy_bldr.set_version(1);
        policy_bldr.set_metadata("");
        init_tcp_com_policies(&mut policy_bldr, services, None);
    }
    let mut bytes = Vec::new();
    capnp::serialize::write_message(&mut bytes, &msg).unwrap();
    make_container_bytes(
        crate::config::POLICY_MIN_COMPILER_MAJOR,
        crate::config::POLICY_MIN_COMPILER_MINOR,
        crate::config::POLICY_MIN_COMPILER_PATCH,
        &bytes,
    )
}

/// Condition the client of each of the first `count` communication policies
/// in `policy_bldr` that is an ALLOW on its `(key, value)` attribute from
/// `client_cond`. Does nothing for `None`.
fn set_client_cond(
    policy_bldr: &mut capnp_policy::policy::Builder<'_>,
    client_cond: Option<(&str, &str)>,
    count: usize,
) {
    let Some((cond_key, cond_value)) = client_cond else {
        return;
    };
    if !policy_bldr.has_com_policies() {
        return;
    }
    let mut coms = policy_bldr.reborrow().get_com_policies().unwrap();
    for i in 0..coms.len().min(count as u32) {
        if !coms.reborrow().get(i).get_allow() {
            continue;
        }
        let mut cond = coms.reborrow().get(i).init_client_conds(1).get(0);
        cond.set_key(cond_key);
        cond.set_op(capnp_policy::AttrOp::Eq);
        cond.init_value(1).set(0, cond_value);
    }
}

/// Write one unconditional ALLOW communication policy per `(service_id, port)`
/// (TCP) into `policy_bldr`, and, if `never` is given, one NEVER (deny)
/// policy after them for each service it lists, refusing it to a client
/// whose `(key, value)` is its condition. Writes nothing for an empty
/// `services`.
fn init_tcp_com_policies(
    policy_bldr: &mut capnp_policy::policy::Builder<'_>,
    services: &[(&str, u16)],
    never: Option<Never>,
) {
    if services.is_empty() {
        return;
    }
    let denied = never.map_or(0, |(_, denied)| denied.len());
    let mut coms = policy_bldr
        .reborrow()
        .init_com_policies((services.len() + denied) as u32);
    let denies = never.into_iter().flat_map(|(cond, denied)| {
        denied
            .iter()
            .map(move |service| (service, false, Some(cond)))
    });
    let allows = services.iter().map(|service| (service, true, None));
    for (i, ((service_id, port), allow, cond)) in allows.chain(denies).enumerate() {
        let mut com = coms.reborrow().get(i as u32);
        com.set_allow(allow);
        com.set_service_id(service_id);
        let mut scopes = com.reborrow().init_scope(1);
        let mut scope = scopes.reborrow().get(0);
        scope.set_protocol(6); // TCP
        scope.init_port().set_port_num(*port);
        if let Some((key, value)) = cond {
            let mut client = com.init_client_conds(1).get(0);
            client.set_key(key);
            client.set_op(capnp_policy::AttrOp::Eq);
            client.init_value(1).set(0, value);
        }
    }
}

/// The declaration of the trusted service [TS_SOURCE] as a file store, for a
/// test policy whose conditions key on attributes a [MutableTrustedService]
/// vends under that source: the evaluator ignores attributes from a source the
/// policy does not declare. The test assemblies' trusted-service directory
/// ([crate::assembly::tests::test_ts_dir]) holds its (empty) attribute file.
pub fn ts_source_spec() -> TrustedServiceSpec<'static> {
    TrustedServiceSpec {
        id: TS_SOURCE,
        api: "file",
        expiration_seconds: Some(3600),
        mappings: &[],
        identity: &[],
        oidc: None,
        attr_query: None,
    }
}

/// The join-policy service entry of [ts_source_spec].
fn ts_source_service() -> Service {
    Service {
        id: TS_SOURCE.to_string(),
        endpoints: Vec::new(),
        kind: ServiceType::Trusted("file".to_string()),
    }
}

/// The trusted-service record of [ts_source_spec], vending `key`.
fn ts_source_record(key: &str) -> TrustedService {
    TrustedService {
        service_id: TS_SOURCE.to_string(),
        expiration_seconds: 3600,
        returns_attrs: vec![parse_attribute_mapping(&format!("{key} -> {key}")).unwrap()],
        identity_attrs: Vec::new(),
        oidc: None,
        attr_query: None,
    }
}

/// Build a policy container in which `service_id` (TCP `port`) is hosted by any
/// actor whose `host_key` attribute equals `host_value`, and anyone may access it:
/// one join policy granting the service on that condition, plus one unconditional
/// ALLOW communication policy for it. The policy declares [TS_SOURCE] ([ts_source_spec]), whose
/// service the hosts provide too. The ZPL equivalent is
/// `define <service_id> as a service with <host_key>:'<host_value>'.` followed by
/// `allow devices to access <service_id>.` (zipline#181). `flags` are the join
/// policy's flags, e.g. [PFlags::node] for a service only nodes may host.
pub fn make_attr_hosted_service_policy(
    service_id: &str,
    port: u16,
    host_key: &str,
    host_value: &str,
    flags: PFlags,
) -> Vec<u8> {
    let jp = JoinPolicy {
        conditions: vec![
            zpr::policy_types::Attribute::tuple(host_key)
                .value(host_value)
                .build()
                .unwrap(),
        ],
        flags,
        provides: Some(vec![
            Service {
                id: service_id.to_string(),
                endpoints: vec![Scope {
                    protocol: 6, // TCP
                    flag: None,
                    port: Some(port),
                    port_range: None,
                }],
                kind: ServiceType::Regular,
            },
            ts_source_service(),
        ]),
    };

    let mut msg = capnp::message::Builder::new_default();
    {
        let mut policy_bldr = msg.init_root::<capnp_policy::policy::Builder>();
        policy_bldr.set_created("2024-01-01T00:00:00Z");
        policy_bldr.set_version(1);
        policy_bldr.set_metadata("");
        jp.write_to(&mut policy_bldr.reborrow().init_join_policies(1).get(0));
        ts_source_record(host_key)
            .write_to(&mut policy_bldr.reborrow().init_trusted_services(1).get(0));
        let mut coms = policy_bldr.reborrow().init_com_policies(1);
        let mut com = coms.reborrow().get(0);
        com.set_allow(true);
        com.set_service_id(service_id);
        let mut scopes = com.reborrow().init_scope(1);
        let mut scope = scopes.reborrow().get(0);
        scope.set_protocol(6); // TCP
        scope.init_port().set_port_num(port);
    }
    let mut bytes = Vec::new();
    capnp::serialize::write_message(&mut bytes, &msg).unwrap();
    make_container_bytes(
        crate::config::POLICY_MIN_COMPILER_MAJOR,
        crate::config::POLICY_MIN_COMPILER_MINOR,
        crate::config::POLICY_MIN_COMPILER_PATCH,
        &bytes,
    )
}

/// Build a `Peering` between two ZPR addresses, each reachable at its own address as
/// substrate so a `FakeResolver::ip_only()` resolves it. `describe_link(node_a, node_b)`
/// on the resulting policy finds this link.
pub fn make_peering(node_a: IpAddr, node_b: IpAddr, link_id: &str, attrs: Vec<AttrExp>) -> Peering {
    Peering {
        link_id: link_id.to_string(),
        node_a,
        substrate_a: Some(NetAddr::new_for_ip_or_host(&node_a.to_string(), 0)),
        node_b,
        substrate_b: Some(NetAddr::new_for_ip_or_host(&node_b.to_string(), 0)),
        attributes: attrs,
    }
}

/// The policy container `container` with its policy's topology replaced by
/// the one link `peering`: a policy built for other ends that also describes
/// a link.
pub fn with_peering(container: &[u8], peering: &Peering) -> Vec<u8> {
    let options = capnp::message::ReaderOptions::new();
    let held = capnp::serialize::read_message(container, options).unwrap();
    let held = held
        .get_root::<capnp_policy::policy_container::Reader>()
        .unwrap();
    let policy = capnp::serialize::read_message(held.get_policy().unwrap(), options).unwrap();
    let mut msg = capnp::message::Builder::new_default();
    msg.set_root(policy.get_root::<capnp_policy::policy::Reader>().unwrap())
        .unwrap();
    {
        let policy = msg.get_root::<capnp_policy::policy::Builder>().unwrap();
        let mut topo = policy.init_topology(1);
        peering.write_to(&mut topo.reborrow().get(0));
    }
    let mut bytes = Vec::new();
    capnp::serialize::write_message(&mut bytes, &msg).unwrap();
    make_container_bytes(
        held.get_zplc_ver_major(),
        held.get_zplc_ver_minor(),
        held.get_zplc_ver_patch(),
        &bytes,
    )
}

/// Build the container bytes of a policy whose topology is the given peerings
/// (an empty slice gives a valid policy with no topology).
pub fn policy_with_peerings(peerings: &[Peering]) -> Vec<u8> {
    policy_with_peerings_and_node_cns(peerings, &[])
}

/// As [policy_with_peerings], plus one node join policy per `(zpr_addr, cn)`, in the shape
/// the compiler emits for a node: match `device.zpr.adapter.cn eq <cn>` and
/// `zpr.addr eq <zpr_addr>`, flagged `node`. This is what `Policy::node_cn_for_addr` reads.
pub fn policy_with_peerings_and_node_cns(
    peerings: &[Peering],
    node_cns: &[(IpAddr, &str)],
) -> Vec<u8> {
    policy_with_peerings_cns_and_tcp_services(peerings, node_cns, &[])
}

/// As [policy_with_peerings_and_node_cns], plus one unconditional ALLOW communication policy
/// per `(service_id, port)`, as in [make_allow_policy_for_tcp_services].
pub fn policy_with_peerings_cns_and_tcp_services(
    peerings: &[Peering],
    node_cns: &[(IpAddr, &str)],
    services: &[(&str, u16)],
) -> Vec<u8> {
    policy_with_peerings_cns_services_and_transit(peerings, node_cns, services, &[])
}

/// As [policy_with_peerings_cns_and_tcp_services], with `Policy.transitNodes` =
/// `transit` (left unset when empty, which means no node is transit-capable).
pub fn policy_with_peerings_cns_services_and_transit(
    peerings: &[Peering],
    node_cns: &[(IpAddr, &str)],
    services: &[(&str, u16)],
    transit: &[IpAddr],
) -> Vec<u8> {
    let mut msg = capnp::message::Builder::new_default();
    {
        let mut policy = msg.init_root::<capnp_policy::policy::Builder>();
        policy.reborrow().set_created("1970-01-01T00:00:00Z");
        init_tcp_com_policies(&mut policy, services, None);
        if !peerings.is_empty() {
            let mut topo = policy.reborrow().init_topology(peerings.len() as u32);
            for (i, p) in peerings.iter().enumerate() {
                p.write_to(&mut topo.reborrow().get(i as u32));
            }
        }
        if !node_cns.is_empty() {
            let mut jps = policy.reborrow().init_join_policies(node_cns.len() as u32);
            for (i, (addr, cn)) in node_cns.iter().enumerate() {
                let mut jp = jps.reborrow().get(i as u32);
                {
                    let mut matches = jp.reborrow().init_match(2);
                    let mut cn_cond = matches.reborrow().get(0);
                    cn_cond.set_key(key::CN);
                    cn_cond.set_op(capnp_policy::AttrOp::Eq);
                    cn_cond.init_value(1).set(0, cn);
                    let mut addr_cond = matches.reborrow().get(1);
                    addr_cond.set_key(key::ZPR_ADDR);
                    addr_cond.set_op(capnp_policy::AttrOp::Eq);
                    addr_cond.init_value(1).set(0, addr.to_string());
                }
                jp.init_flags(1).set(0, capnp_policy::JoinFlag::Node);
            }
        }
        if !transit.is_empty() {
            let mut list = policy.reborrow().init_transit_nodes(transit.len() as u32);
            for (i, addr) in transit.iter().enumerate() {
                list.set(i as u32, addr.to_string());
            }
        }
    }
    let mut bytes = Vec::new();
    capnp::serialize::write_message(&mut bytes, &msg).unwrap();
    make_container_bytes(
        crate::config::POLICY_MIN_COMPILER_MAJOR,
        crate::config::POLICY_MIN_COMPILER_MINOR,
        crate::config::POLICY_MIN_COMPILER_PATCH,
        &bytes,
    )
}

/// Build the Cap'n Proto encoded bytes of a `PolicyContainer` with the given
/// compiler version and (arbitrary) policy payload, for use as test input.
pub fn make_container_bytes(maj: u32, min: u32, patch: u32, policy: &[u8]) -> Vec<u8> {
    let mut msg = capnp::message::Builder::new_default();
    {
        let mut container = msg.init_root::<capnp_policy::policy_container::Builder>();
        container.set_zplc_ver_major(maj);
        container.set_zplc_ver_minor(min);
        container.set_zplc_ver_patch(patch);
        container.set_policy(policy);
        container.set_signature(&[]);
    }
    let mut buf = Vec::new();
    capnp::serialize::write_message(&mut buf, &msg).unwrap();
    buf
}

// ---- visa-sweep fixtures ----
// Shared by `visa_reconciler` (the sweep itself) and `event_mgr` (the handlers that
// drive it), so they live here rather than in either module's test block.

/// Put `cn` on `asm`'s bootstrap denylist as an administrator does: one
/// denylist add on the journal, which also removes every actor the CN
/// admitted. Returns its outcome record.
pub async fn denylist(asm: &Arc<Assembly>, cn: &str) -> crate::journal::Committed {
    crate::journal::change_denylist(
        asm,
        crate::journal::Denylist::Add { cn: cn.to_string() },
        crate::journal::OpId::mint(),
        crate::journal::Requester::Service("test"),
    )
    .await
    .expect("the denylist add is carried out")
}

/// Build an assembly with two docked adapters (`::4000::a`/`::4000::b`) whose
/// nodes are in the topology. `with_link` controls whether a route exists.
/// The default (empty) policy denies everything (NoMatch), so with a route
/// present the eval still denies — either way the sweep sees a deny.
pub async fn build_sweep_asm(with_link: bool) -> (Arc<Assembly>, IpAddr) {
    let (asm, node_a, _db) = build_sweep_asm_with_db(with_link).await;
    (asm, node_a)
}

/// As [build_sweep_asm], but also hands back the [crate::db::FakeDb] so a test can
/// inject state-DB faults.
pub async fn build_sweep_asm_with_db(
    with_link: bool,
) -> (Arc<Assembly>, IpAddr, Arc<crate::db::FakeDb>) {
    let (asm, event_rx, db) = crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
    std::mem::forget(event_rx);
    let (asm, node_a) = build_sweep_asm_on(asm, with_link).await;
    (asm, node_a, db)
}

/// As [build_sweep_asm], on a caller-built assembly (e.g. one whose fake DB and
/// event queue the test holds).
pub async fn build_sweep_asm_on(asm: Assembly, with_link: bool) -> (Arc<Assembly>, IpAddr) {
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
    if with_link {
        asm.topo_mgr
            .add_link(node_a, node_b, LinkId("l".into()), vec![], 1)
            .unwrap();
    }
    asm.actor_mgr
        .add_adapter_via_node(
            &make_adapter_actor_defexp("fd5a:5052:4000::a", "src"),
            &node_a,
            &Default::default(),
        )
        .await
        .unwrap();
    asm.actor_mgr
        .add_adapter_via_node(
            &make_adapter_actor_defexp("fd5a:5052:4000::b", "dst"),
            &node_b,
            &Default::default(),
        )
        .await
        .unwrap();
    (Arc::new(asm), node_a)
}

/// Build an assembly with one node and two adapters docked at it: `::4000::a`
/// offers `svc:ssh`, `::4000::b` offers `svc:web`. Visa requests go to
/// `vreq_tx`. Under a policy that opens both services (TCP 22 and 80), a packet
/// from b's port 80 to a's port 22 can be a reply from `svc:web` or a request to
/// `svc:ssh` ([web_to_ssh_packet]). Returns the assembly and the node.
pub async fn build_ssh_and_web_asm(
    vreq_tx: Option<tokio::sync::mpsc::Sender<crate::visareq_worker::VisaRequestJob>>,
) -> (Arc<Assembly>, IpAddr) {
    let asm = crate::assembly::tests::new_assembly_for_tests(vreq_tx).await;
    let node: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
    asm.actor_mgr
        .add_node(
            &make_node_actor_defexp("fd5a:5052:3000::1", "na", "10.0.0.1:1"),
            false,
            &Default::default(),
        )
        .await
        .unwrap();
    asm.topo_mgr.add_node(node).unwrap();
    for (addr, service, cn) in [
        ("fd5a:5052:4000::a", "svc:ssh", "src"),
        ("fd5a:5052:4000::b", "svc:web", "dst"),
    ] {
        let host = make_actor_with_services_defexp(ROLE_ADAPTER, addr, &[service], cn);
        asm.actor_mgr
            .add_adapter_via_node(&host, &node, &Default::default())
            .await
            .unwrap();
    }
    (Arc::new(asm), node)
}

/// The packet of [build_ssh_and_web_asm]; `opening` says whether it opens a connection.
pub fn web_to_ssh_packet(opening: bool) -> PacketDesc {
    let mut pdesc = PacketDesc::new_tcp("fd5a:5052:4000::b", "fd5a:5052:4000::a", 80, 22).unwrap();
    pdesc.opening = opening;
    pdesc
}

// ---- transit fixtures (zl-zipline#255) ----

/// The third node of [build_transit_asm]: linked to both sweep nodes, so the only
/// other way between them besides their direct link.
pub const TRANSIT_NODE_C: &str = "fd5a:5052:3000::3";

/// The sweep assembly ([build_sweep_asm], linked: A `::1` -- B `::2` over link `l`,
/// adapters `::4000::a` on A and `::4000::b` on B) plus a connected node C
/// ([TRANSIT_NODE_C]) linked to both, over `ac` and `cb`. Returns (asm, A, B, C).
/// Nothing is transit-capable yet: that comes from policy ([transit_policy]).
pub async fn build_transit_asm() -> (Arc<Assembly>, IpAddr, IpAddr, IpAddr) {
    let (asm, a, b, c, _db) = build_transit_asm_with_db().await;
    (asm, a, b, c)
}

/// As [build_transit_asm], but also hands back the [crate::db::FakeDb] so a test can
/// inject state-DB faults.
pub async fn build_transit_asm_with_db() -> (
    Arc<Assembly>,
    IpAddr,
    IpAddr,
    IpAddr,
    Arc<crate::db::FakeDb>,
) {
    let (asm, node_a, db) = build_sweep_asm_with_db(true).await;
    let node_b: IpAddr = "fd5a:5052:3000::2".parse().unwrap();
    let node_c: IpAddr = TRANSIT_NODE_C.parse().unwrap();
    asm.actor_mgr
        .add_node(
            &make_node_actor_defexp(TRANSIT_NODE_C, "nc", "10.0.0.3:3"),
            false,
            &Default::default(),
        )
        .await
        .unwrap();
    asm.topo_mgr.add_node(node_c).unwrap();
    asm.topo_mgr
        .add_link(node_a, node_c, LinkId("ac".into()), vec![], 1)
        .unwrap();
    asm.topo_mgr
        .add_link(node_c, node_b, LinkId("cb".into()), vec![], 1)
        .unwrap();
    (asm, node_a, node_b, node_c, db)
}

/// Container bytes of the policy for [build_transit_asm]: a node join policy per node
/// with its CN (so a policy install keeps all three connected and judges their links with
/// those CNs), the three links `l`, `ac` and `cb`, and `transitNodes` = `transit`.
pub fn transit_policy(transit: &[IpAddr]) -> Vec<u8> {
    let (a, b, c) = transit_asm_nodes();
    let peerings = [
        make_peering(a, b, "l", vec![]),
        make_peering(a, c, "ac", vec![]),
        make_peering(c, b, "cb", vec![]),
    ];
    policy_with_peerings_cns_services_and_transit(
        &peerings,
        &[(a, "na"), (b, "nb"), (c, "nc")],
        &[],
        transit,
    )
}

/// The nodes A, B and C of [build_transit_asm].
fn transit_asm_nodes() -> (IpAddr, IpAddr, IpAddr) {
    (
        "fd5a:5052:3000::1".parse().unwrap(),
        "fd5a:5052:3000::2".parse().unwrap(),
        TRANSIT_NODE_C.parse().unwrap(),
    )
}

/// Have every node of [build_transit_asm] report its links, the way link-state reports
/// do. Under R14 a link is up only while both ends report it up. C reports A and B
/// up; A and B report C up, and each other only if `direct_up`. So A--C and C--B end
/// up, and A--B ends up or down as `direct_up` says.
pub fn report_transit_asm_links(asm: &Assembly, direct_up: bool) {
    use zpr::vsapi_types::{LinkState, LinkStateReport};
    let (a, b, c) = transit_asm_nodes();
    let cn_of = move |n: &IpAddr| {
        [(a, "na"), (b, "nb"), (c, "nc")]
            .iter()
            .find(|(addr, _)| addr == n)
            .map(|(_, cn)| cn.to_string())
    };
    let up = |cns: &[&str]| -> Vec<LinkStateReport> {
        cns.iter()
            .map(|cn| LinkStateReport {
                peer_cn: cn.to_string(),
                state: LinkState::Up,
                attempt: 0,
                lost: 0,
            })
            .collect()
    };
    let (a_peers, b_peers) = if direct_up {
        (up(&["nc", "nb"]), up(&["nc", "na"]))
    } else {
        (up(&["nc"]), up(&["nc"]))
    };
    for (reporter, peers) in [(c, up(&["na", "nb"])), (a, a_peers), (b, b_peers)] {
        asm.topo_mgr
            .record_link_states_with_cns(&reporter, None, peers, &cn_of);
    }
    assert_eq!(asm.topo_mgr.link_up(&a, &b), direct_up);
    assert!(asm.topo_mgr.link_up(&a, &c) && asm.topo_mgr.link_up(&c, &b));
}

/// Create a single-node visa held (PendingInstall) by `req` for the given
/// five-tuple, seeded at `vinst`. Returns its id. Its path is `req` alone, so a
/// sweep on the linked assembly sees the route move and revokes it; use
/// [create_routed_sweep_visa] for a visa the sweep can keep.
pub async fn create_sweep_visa(asm: &Arc<Assembly>, req: &IpAddr, vinst: u64) -> u64 {
    create_sweep_visa_on_route(asm, req, vinst, &Route::new_direct((*req).into())).await
}

/// As [create_sweep_visa], but on the best route between the two sweep nodes, which
/// is the route a re-check computes. Needs the linked assembly
/// (`build_sweep_asm(true)`).
pub async fn create_routed_sweep_visa(asm: &Arc<Assembly>, req: &IpAddr, vinst: u64) -> u64 {
    let node_a: IpAddr = "fd5a:5052:3000::1".parse().unwrap();
    let node_b: IpAddr = "fd5a:5052:3000::2".parse().unwrap();
    let route = asm
        .topo_mgr
        .get_best_route(&node_a, &node_b)
        .expect("sweep nodes must be linked");
    create_sweep_visa_on_route(asm, req, vinst, &route).await
}

/// Create the sweep visa (`::4000::a` -> `::4000::b`, TCP 80) held by `req` on
/// `route`, seeded at `vinst`. Returns its id.
pub async fn create_sweep_visa_on_route(
    asm: &Arc<Assembly>,
    req: &IpAddr,
    vinst: u64,
    route: &Route,
) -> u64 {
    try_create_sweep_visa_on_route(asm, req, vinst, route)
        .await
        .unwrap()
}

/// As [create_sweep_visa_on_route], but returns the issuance result instead of
/// unwrapping it.
pub async fn try_create_sweep_visa_on_route(
    asm: &Arc<Assembly>,
    req: &IpAddr,
    vinst: u64,
    route: &Route,
) -> Result<u64, crate::error::ServiceError> {
    let pdesc = PacketDesc::new_tcp("fd5a:5052:4000::a", "fd5a:5052:4000::b", 1234, 80).unwrap();
    try_create_visa_on_route(asm, req, &pdesc, vinst, route).await
}

/// Create a visa for the flow `pdesc` held by `req` on `route`, seeded at
/// `vinst`, and return its id, or the issuance error.
pub async fn try_create_visa_on_route(
    asm: &Arc<Assembly>,
    req: &IpAddr,
    pdesc: &PacketDesc,
    vinst: u64,
    route: &Route,
) -> Result<u64, crate::error::ServiceError> {
    try_create_visa_on_route_read_at(
        asm,
        req,
        pdesc,
        vinst,
        route,
        asm.journal.mark.read().start(),
    )
    .await
}

/// As [try_create_visa_on_route], for a visa request that read the in-progress mark at
/// `start`.
pub async fn try_create_visa_on_route_read_at(
    asm: &Arc<Assembly>,
    req: &IpAddr,
    pdesc: &PacketDesc,
    vinst: u64,
    route: &Route,
    start: u64,
) -> Result<u64, crate::error::ServiceError> {
    try_create_visa_expiring(
        asm,
        req,
        pdesc,
        vinst,
        route,
        SystemTime::now() + DEFAULT_EXPIRES,
        start,
    )
    .await
}

/// Create the sweep visa (`::4000::a` -> `::4000::b`, TCP 80) held by `req`
/// on a direct route, seeded at `vinst` and expiring at `expires`. Returns
/// its id.
pub async fn create_sweep_visa_expiring(
    asm: &Arc<Assembly>,
    req: &IpAddr,
    vinst: u64,
    expires: SystemTime,
) -> u64 {
    let pdesc = PacketDesc::new_tcp("fd5a:5052:4000::a", "fd5a:5052:4000::b", 1234, 80).unwrap();
    let route = Route::new_direct((*req).into());
    try_create_visa_expiring(
        asm,
        req,
        &pdesc,
        vinst,
        &route,
        expires,
        asm.journal.mark.read().start(),
    )
    .await
    .unwrap()
}

/// As [try_create_visa_on_route], expiring at `expires`, for a visa request that read the
/// in-progress mark at `start`.
async fn try_create_visa_expiring(
    asm: &Arc<Assembly>,
    req: &IpAddr,
    pdesc: &PacketDesc,
    vinst: u64,
    route: &Route,
    expires: SystemTime,
    start: u64,
) -> Result<u64, crate::error::ServiceError> {
    let hit = Hit::new_no_signal(0, Direction::Forward);
    let vwmd = asm
        .visa_mgr
        .create_visa(asm, req, pdesc, &hit, route, "", 0, vinst, expires, start)
        .await?;
    Ok(vwmd.visa.issuer_id)
}

// ---- trusted services whose data a test changes ----

pub const TS_SOURCE: &str = "hr";
pub const TS_KEY: &str = "user.dept";

/// A trusted service whose vended attributes and failure mode are both
/// settable, so a test can simulate "the external data changed" and "the service is
/// down".
pub struct MutableTrustedService {
    /// (key, value) pairs to vend; empty means the actor has no attributes here.
    pub attrs: std::sync::Mutex<Vec<(String, String)>>,
    pub fail: std::sync::atomic::AtomicBool,
    /// How many lookups were asked of it, failed ones included.
    pub lookups: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl crate::trusted_services::AttributeLookup for MutableTrustedService {
    async fn get_attributes_for_actor(
        &self,
        _identities: &[(String, String)],
    ) -> Result<Vec<Attribute>, ServiceError> {
        self.lookups
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ServiceError::TrustedServiceInit("down".into()));
        }
        Ok(self
            .attrs
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                // Longer than a test visa holds: a visa cannot outlive
                // what its actors are known for.
                AttributeSource::new(TS_SOURCE)
                    .builder(k)
                    .expires_in(2 * DEFAULT_EXPIRES)
                    .value(v)
            })
            .collect())
    }
}

#[async_trait::async_trait]
impl crate::trusted_services::TrustedServiceInterface for MutableTrustedService {
    async fn flush(&self) -> Result<(), ServiceError> {
        Ok(())
    }

    fn get_source_id(&self) -> &str {
        TS_SOURCE
    }

    fn lookup(&self) -> Option<&dyn crate::trusted_services::AttributeLookup> {
        Some(self)
    }
}

/// Register one [MutableTrustedService] vending `attrs` on the assembly, as the
/// current policy's only published queryable store (the credential-borne
/// services it publishes stay) and beside the snapshot's trusted services,
/// and return it so the test can change its data or knock it over.
pub fn register_ts(asm: &Arc<Assembly>, attrs: &[(&str, &str)]) -> Arc<MutableTrustedService> {
    let svc = Arc::new(MutableTrustedService {
        attrs: std::sync::Mutex::new(
            attrs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        ),
        fail: std::sync::atomic::AtomicBool::new(false),
        lookups: std::sync::atomic::AtomicUsize::new(0),
    });
    let mut services: Vec<Arc<dyn crate::trusted_services::TrustedServiceInterface>> = asm
        .ts_mgr
        .services()
        .iter()
        .filter(|service| service.lookup().is_none())
        .cloned()
        .collect();
    services.push(svc.clone());
    asm.ts_mgr.update_services(services);
    asm.policy_mgr.add_trusted_service_for_tests(svc.clone());
    svc
}

/// Give the stored actor at `zpr_addr` an attribute from [TS_SOURCE], standing in for
/// data the actor picked up from that source under the previous snapshot.
pub async fn seed_source_attr(asm: &Arc<Assembly>, zpr_addr: &str, ts_key: &str, value: &str) {
    seed_source_attr_expiring(
        asm,
        zpr_addr,
        ts_key,
        value,
        SystemTime::now() + Duration::from_secs(600),
    )
    .await;
}

/// As [seed_source_attr], with the seeded attribute expiring at `expires`.
pub async fn seed_source_attr_expiring(
    asm: &Arc<Assembly>,
    zpr_addr: &str,
    ts_key: &str,
    value: &str,
    expires: SystemTime,
) {
    let addr: IpAddr = zpr_addr.parse().unwrap();
    let mut actor = asm
        .actor_mgr
        .get_actor_by_zpr_addr(&addr)
        .await
        .unwrap()
        .unwrap();
    actor
        .add_attribute(
            AttributeSource::new(TS_SOURCE)
                .builder(ts_key)
                .expires(expires)
                .value(value),
        )
        .unwrap();
    asm.actor_mgr
        .update_actor(&actor, &Default::default())
        .await
        .unwrap();
}

/// The stored actor's attribute values for `key`, if any.
pub async fn stored_attr(asm: &Arc<Assembly>, zpr_addr: &str, attr_key: &str) -> Option<String> {
    let addr: IpAddr = zpr_addr.parse().unwrap();
    let actor = asm
        .actor_mgr
        .get_actor_by_zpr_addr(&addr)
        .await
        .unwrap()
        .unwrap();
    actor
        .attrs_iter()
        .find(|a| a.get_key() == attr_key)
        .map(|a| a.get_value_as_string())
}

/// Make every connected actor's persisted record undecodable and reload the
/// actor store from it, as a restart over that state would. Every actor read
/// then fails with a decode error. Actor reads are served from memory and
/// cannot fail on the store itself (org-zpr/zl-zipline#347), so this is the
/// read error a test can still produce.
pub async fn make_actor_records_undecodable(asm: &Assembly, db: &crate::db::FakeDb) {
    use crate::db::DbConnection;
    for (addr, _cn) in asm.actor_mgr.list_actors(None).await.unwrap() {
        let attrs_key = format!("actor:{}:attrs", addr.to_string().replace(':', "-"));
        db.hset(&attrs_key, "user.broken", "{not json")
            .await
            .unwrap();
    }
    asm.actor_mgr.reload_actor_store().await;
}

/// Give `actor` a new VS-API session, later than every one this helper gave
/// before: a session start's log position stands in for it in tests that do
/// not run the journal.
pub fn stamp_test_session(actor: &mut Actor) {
    static SESSIONS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let session = SESSIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    actor
        .add_attribute(Attribute::builder(key::SESSION).value(session.to_string()))
        .expect("session attribute is unvalidated and cannot fail");
}

/// The visa service's production source: every `.rs` file under `src/`,
/// relative to it, with what only tests compile left out -- the modules
/// `main.rs` declares under `#[cfg(test)]`, and every item or statement
/// marked `#[cfg(test)]`. For the tests that check by reading the code who
/// writes a piece of state.
pub fn production_sources() -> Vec<(String, String)> {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let main = std::fs::read_to_string(src.join("main.rs")).unwrap();
    let lines: Vec<&str> = main.lines().collect();
    let test_only: Vec<String> = lines
        .windows(2)
        .filter(|pair| pair[0].trim() == "#[cfg(test)]")
        .filter_map(|pair| pair[1].trim().strip_prefix("mod "))
        .filter_map(|rest| rest.strip_suffix(';'))
        .map(str::to_string)
        .collect();
    let mut files = Vec::new();
    let mut dirs = vec![src.clone()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .to_string();
            let module = rel
                .trim_end_matches(".rs")
                .split('/')
                .next()
                .unwrap()
                .to_string();
            if test_only.contains(&module) {
                continue;
            }
            if path.is_dir() {
                dirs.push(path);
            } else if rel.ends_with(".rs") {
                let code = std::fs::read_to_string(&path).unwrap();
                files.push((rel, without_test_code(&code)));
            }
        }
    }
    files.sort();
    files
}

/// `code` without the items and statements marked `#[cfg(test)]`: from the
/// attribute to the end of the braced block it opens, or to the `;` or `,`
/// that ends it first.
fn without_test_code(code: &str) -> String {
    let mut kept = String::new();
    let mut rest = code;
    while let Some(at) = rest.find("#[cfg(test)]") {
        kept.push_str(&rest[..at]);
        let item = &rest[at + "#[cfg(test)]".len()..];
        let mut depth = 0usize;
        let mut end = item.len();
        for (i, c) in item.char_indices() {
            match c {
                '{' => depth += 1,
                // A closing brace before any opening one closes the
                // enclosing item, and stays.
                '}' if depth == 0 => {
                    end = i;
                    break;
                }
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i + 1;
                        break;
                    }
                }
                // A field, an argument or an arm ends at a comma.
                ';' | ',' if depth == 0 => {
                    end = i + 1;
                    break;
                }
                _ => {}
            }
        }
        rest = &item[end..];
    }
    kept.push_str(rest);
    kept
}

/// An hour from now: the validity of a test's fetch that is to stay current
/// for the test's whole run (`Freshness::accept`).
pub fn valid_hour() -> SystemTime {
    SystemTime::now() + DEFAULT_EXPIRES
}

// ---- an actor's freshness, as the tests of the actor unit read it ----

/// Whether the stored actor at `addr` is fresh now
/// ([crate::attr_refresh::is_fresh]).
pub(crate) fn fresh(asm: &Assembly, addr: &IpAddr) -> bool {
    let actor = asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(addr)
        .unwrap();
    crate::attr_refresh::is_fresh(asm, &actor, SystemTime::now())
}

/// The invariant of an install's unknown set, for the install tests to
/// assert once the install has published: a connected node it kept with
/// unknown attributes is due for a refresh ([crate::attr_refresh::due]), so
/// the refresh's result judges it. The install asks the one predicate with
/// the queryable services both policies declare, so such a node has one
/// still declared. (A node that cannot be enriched is the one exception: its
/// re-authentication judges it, which
/// `test_an_unknown_node_that_cannot_be_enriched_is_judged_by_reauthentication`
/// shows.)
pub(crate) fn assert_kept_unknown_node_is_due(asm: &Assembly, node: &IpAddr) {
    assert!(asm.topo_mgr.has_node(node), "the install kept the node");
    let actor = asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(node)
        .unwrap();
    let now = SystemTime::now();
    assert!(
        !crate::attr_refresh::is_fresh(asm, &actor, now),
        "the node's attributes are unknown"
    );
    assert!(
        crate::attr_refresh::due(asm, &actor, now),
        "a node kept unknown is due for a refresh"
    );
}

/// Refresh the actor at `addr` as the refresher does; whether the refresh
/// was queued.
pub(crate) async fn refresh_actor(asm: &Arc<Assembly>, addr: IpAddr) -> bool {
    let fetched_at = asm.journal.applied();
    crate::attr_refresh::refresh_one(asm, addr, fetched_at, &asm.ts_mgr.services()).await
}

/// The change deadline stored for the actor at `addr`, if any.
pub(crate) fn deadline_of(asm: &Assembly, addr: &IpAddr) -> Option<SystemTime> {
    asm.freshness.deadline(addr)
}

/// An enrichment of the stored actor at `addr`, as if every published
/// queryable trusted service had answered at log position `at` by its
/// anchors, holding for an hour.
pub(crate) fn enrichment_of(
    asm: &Assembly,
    addr: &IpAddr,
    at: u64,
) -> crate::freshness::Enrichment {
    let actor = asm
        .actor_mgr
        .actor_reader()
        .get_actor_by_zpr_addr(addr)
        .unwrap();
    enrichment_for(asm, &actor, at)
}

/// An enrichment of `actor`, stored or not, as if every published queryable
/// trusted service had answered at log position `at` by its anchors,
/// holding for an hour.
pub(crate) fn enrichment_for(
    asm: &Assembly,
    actor: &Actor,
    at: u64,
) -> crate::freshness::Enrichment {
    let policy = asm.policy_mgr.get_current();
    let mut sources = asm.ts_mgr.queryable_sources();
    sources.sort_unstable();
    crate::freshness::Enrichment {
        fetched_at: at,
        sources,
        identities: crate::trusted_services::anchor_identities(
            &policy.lookup_identity_keys(),
            actor.attrs_iter(),
            |source| crate::attr_refresh::credential(asm, source),
        ),
        valid_until: Some(valid_hour()),
        ..Default::default()
    }
}

/// Make the stored actor at `addr` fresh as of log position `at`, as an
/// applied enrichment would.
pub(crate) fn stamp_fresh(asm: &Assembly, addr: IpAddr, at: u64) {
    asm.freshness.accept(addr, &enrichment_of(asm, &addr, at));
}

/// An enrichment from [TS_SOURCE], asked now for an actor other than the
/// one it is written for.
pub(crate) fn enriched_for_another(asm: &Assembly) -> crate::freshness::Enrichment {
    crate::freshness::Enrichment {
        fetched_at: asm.journal.applied(),
        sources: vec![TS_SOURCE.to_string()],
        identities: vec![(
            libeval::attribute::SOURCE_ZPR.to_string(),
            key::CN.to_string(),
            "another".to_string(),
        )],
        valid_until: Some(valid_hour()),
        ..Default::default()
    }
}

/// Queue a change notice from [TS_SOURCE] naming the identity `(key,
/// value)`, and return its outcome.
pub(crate) async fn notice_naming_identity(
    asm: &Arc<Assembly>,
    key: &str,
    value: &str,
) -> crate::journal::Outcome {
    let request = crate::journal::ServiceChanged {
        source: TS_SOURCE.to_string(),
        identities: Some(vec![std::collections::HashMap::from([(
            key.to_string(),
            value.to_string(),
        )])]),
        flushed: None,
    };
    crate::journal::service_changed(
        asm,
        crate::journal::OpId::mint(),
        request,
        crate::journal::Requester::Service("test"),
    )
    .await
    .unwrap()
}

// ---- the per-writer proof of the in-progress mark (J6) ----

/// Store, in a task of its own, a visa held by the Zode at `addr` (to the files service),
/// decided by a visa request that took `reading` before an operation's plan: the visa a
/// writer's plan did not see. The task holds the reading until the visa's commit check, as
/// a visa request does, and returns the visa's id or the error `create_visa` answered. It
/// may wait on the visa writes the applier holds across the operation.
pub(crate) fn store_across(
    asm: &Arc<Assembly>,
    addr: IpAddr,
    reading: crate::journal::mark::Reading,
) -> tokio::task::JoinHandle<Result<u64, ServiceError>> {
    let asm = asm.clone();
    tokio::spawn(async move {
        crate::connection_control::tests::create_zode_files_visa_read_at(
            &asm,
            addr,
            reading.start(),
        )
        .await
        .map(|vwm| vwm.visa.issuer_id)
    })
}

/// Panic unless `stored`, a visa store's outcome ([store_across]), is a refusal by the
/// visa path's commit check against the in-progress mark, and not for another reason.
pub(crate) fn assert_refused_by_the_mark(stored: Result<u64, ServiceError>) {
    match stored {
        Err(ServiceError::Internal(why)) if why.contains(crate::visa_mgr::OVERLAPPED_AT_COMMIT) => {
        }
        other => panic!("the visa escaped the operation's revocation: {other:?}"),
    }
}
