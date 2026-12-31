//! ConnectionControl is for handling new connections to the ZPRnet.
//! Nodes and adapters.  The two steps to a connection are authentication
//! and then authorization via policy.
//!
//! Nodes are authenticated using keys found in policy that are tied to
//! their CN.
//!
//! Adapters may be authenticated like nodes (using booststrap keys in policy),
//! or more commonly they will be authenticated by an authentication service
//! on th network.
//!
//! The authorization step runs through policy and attaches any special attributes
//! to the actor -- things like services offered.
//!
//! Finally, if everything goes well an address is assigned and the actor is
//! returned.

use chrono::Utc;
use jsonwebtoken as jwt;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::{debug, error, info, warn};

use libeval::actor::{Actor, Role};
use libeval::attribute::{Attribute, AttributeSource, key, stamp};
use libeval::eval::{EvalContext, push_claims};
use libeval::policy::Policy;
#[cfg(verus_only)]
use libeval::verus_specs::*;

use zpr::vsapi_types::{
    ApiResponseError, AuthBlob, ChallengeAlg, Claim, ConnectRequest, ErrorCode, OidcBlob,
    PublicKey, SelfSignedBlob,
};

use crate::assembly::Assembly;
use crate::auth;
use crate::config;
use crate::conn_log;
use crate::error::ServiceError;
use crate::freshness::Enrichment;
use crate::logging::targets::CC;
use crate::login_nonce::{LoginNonceStore, Reservation};
use crate::net_mgr::NetMgr;
use crate::oidc::{
    NonceExpectation, OidcError, OidcTrustedService, ValidatedToken, validate_id_token,
};
use crate::policy_mgr::PolicySnapshot;
use crate::trusted_services::{
    enrich, is_credential_borne, session_auth_time_key, session_iat_key, session_sub_key,
};
#[cfg(verus_only)]
use crate::verus_specs::*;
use vstd::prelude::*;

// TODO: move to libeval
const CLASS_DEVICE: &str = "device";
const CLASS_USER: &str = "user";
const CLASS_SERVICE: &str = "service";

verus! {

/// The identity token the visa service puts on an actor.
pub(crate) const ATTR_KEY_VS_IDENT: &'static str = "zpr.vs.bootstrap.ident";

} // verus!

/// Expiration window for every bootstrap (RSA-verified) `device.zpr.authority`
/// stamp (zipline#119): bootstrap authentication does not expire, so every
/// bootstrap stamp gets the same far-future window the visa service's own
/// self-authentication always got ([config::VS_AUTH_EXPIRATION]). A bootstrap
/// key is policy state, not a session credential — removing the key from
/// policy is the revocation path — and dead nodes are culled by last-seen age
/// at startup (`actor_mgr::refresh_state`), not by authentication expiry.
fn bootstrap_authority_expiration() -> Duration {
    config::VS_AUTH_EXPIRATION
}

/// Expiration for the `zpr.vs.bootstrap.ident` identity token (zipline#119):
/// the minimum of the actor's device/user authority expiries. The token is a
/// proxy for those credentials, so it must never gate the actor's
/// authentication window on its own — `get_authentication_expiration()` takes
/// the minimum across authority AND identity attributes, and an ident stamped
/// shorter than the authorities would cap the actor at its own lifetime.
/// Falls back to [config::DEFAULT_AUTH_EXPIRATION] when the actor carries no
/// authority attribute at all.
fn vs_ident_expiration(actor: &Actor) -> SystemTime {
    [key::DEVICE_AUTHORITY, key::USER_AUTHORITY]
        .iter()
        .filter_map(|k| actor.get_attribute(k).map(|a| a.get_expires()))
        .min()
        .unwrap_or_else(|| SystemTime::now() + config::DEFAULT_AUTH_EXPIRATION)
}

/// The `zpr.session` an actor carries, if any.
pub(crate) fn actor_session(actor: &Actor) -> Option<&str> {
    actor
        .get_attribute(key::SESSION)
        .and_then(|a| a.get_single_value().ok())
}

/// The error a node is answered with for a reauthorize that did not apply,
/// ending as `outcome`: retry later if it was superseded while the session
/// lasts -- the actor or the policy moved while it was prepared, or its
/// enrichment does not make the actor fresh (`crate::freshness`) -- so the
/// node prepares it again; otherwise a plain authentication refusal. A
/// session that ended ([crate::journal::reauthorize::SESSION_ENDED]) has
/// nothing to retry, and a rejection (claims no longer current included,
/// zl-zipline#322) is a refusal. The outcome record keeps the precise reason.
pub(crate) fn reauthorize_refusal(outcome: crate::journal::Outcome) -> ServiceError {
    match outcome {
        crate::journal::Outcome::Superseded(reason)
            if reason != crate::journal::reauthorize::SESSION_ENDED =>
        {
            policy_moved_error()
        }
        _ => ApiResponseError::new_code_msg(ErrorCode::AuthError, "authentication rejected").into(),
    }
}

/// The refusal for a write whose policy generation, or stored actor, moved
/// before it committed (`journal::reauthorize::STATE_MOVED`), or whose
/// enrichment an invalidation overtook ([reauthorize_refusal]):
/// `temporarilyUnavailable` with a short
/// retry, so the node repeats the operation under the new policy and state
/// (#63 review, zl-zipline#247). A login also needs a fresh nonce, since the
/// old one is spent.
pub(crate) fn policy_moved_error() -> ServiceError {
    ApiResponseError::new(
        ErrorCode::TemporarilyUnavailable,
        "state changed; retry",
        config::LOGIN_POLICY_CHANGED_RETRY_SECS,
    )
    .into()
}

/// Whether a policy install has superseded `psnap` since it was taken. A
/// reauthorize prepares before its operation is queued (zl-zipline#247), so a
/// failure it meets may be the superseded policy's -- a trusted service or an
/// identity provider the install replaced -- and is retried under the new
/// policy ([policy_moved_error]) rather than reported.
fn policy_superseded(asm: &Assembly, psnap: &PolicySnapshot) -> bool {
    asm.policy_mgr.get_current_snapshot().vinst() != psnap.vinst()
}

/// The `zpr.vinst` an actor was last authorized under, if stamped.
#[cfg(test)]
fn actor_prepared_vinst(actor: &Actor) -> Option<u64> {
    actor
        .get_attribute(key::VINST)
        .and_then(|a| a.get_single_value().ok())
        .and_then(|v| v.parse().ok())
}

verus! {

/// Whether a `reauthorize` targets the calling node's OWN actor: the target
/// address is the caller's address and the actor there is a node
/// (zl-zipline#232). Only such a request may change the `user` namespace.
fn is_self_renewal(actor: &Actor, zpr_addr: &IpAddr, connect_via: &IpAddr) -> (own: bool)
    ensures own == is_own_actor(*actor, *zpr_addr, *connect_via),
{
    *zpr_addr == *connect_via && actor.is_node()
}

/// What one `reauthorize` request does to the actor's `user` namespace
/// (zl-zipline#232; vs.capnp "Re-Authorization").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum UserNamespaceChange {
    /// The namespace set is unchanged: a renewal (or a device-only actor).
    Keep,
    /// A node renewing its own actor logs a user in.
    Gain,
    /// A node renewing its own actor logs its user out.
    Drop,
}

/// Decide what a `reauthorize` blob set does to the actor's `user` namespace,
/// or `None` when the set is not allowed (a `paramError`). This is the
/// vs.capnp "Re-Authorization" contract (zl-zipline#232):
///
/// - the `device` blob is present exactly when the actor holds the device
///   authority -- never gained, never dropped, always re-proved;
/// - an adapter (or any non-self target) keeps the exact-set rule: an OIDC
///   blob is present exactly when the actor's user authority is
///   credential-backed;
/// - a node renewing its own actor may also gain the user namespace (OIDC
///   blob, no user authority at all) or drop it (no OIDC blob, any user
///   authority -- including one whose OIDC provider policy no longer
///   declares). A gain on an actor whose user authority was synthesized by
///   trusted-service enrichment is refused: one user authority per actor;
/// - a node renewing its own actor whose credential-backed claims are
///   unknown (`user_claims_unknown`: a flush, a rebuilt store or a restart
///   since they were vouched for, [crate::freshness]) cannot renew them, but
///   logs in again: the OIDC blob is a gain that replaces them.
fn classify_user_namespace_change(
    has_ss_blob: bool,
    has_oidc_blob: bool,
    actor_has_device: bool,
    user_credential_backed: bool,
    actor_has_user_authority: bool,
    user_claims_unknown: bool,
    self_renewal: bool,
) -> (change: Option<UserNamespaceChange>)
    ensures
        // A device blob comes exactly if the actor has a device authority.
        change is Some ==> has_ss_blob == actor_has_device,
        // A logout: the node's own actor has a user authority, and no login came.
        change == Some(UserNamespaceChange::Drop) <==> has_ss_blob && actor_has_device && self_renewal
            && !has_oidc_blob && actor_has_user_authority,
        // A login: on the node's own actor, without a user authority or with a login whose claims are unknown.
        change == Some(UserNamespaceChange::Gain) <==> has_ss_blob && actor_has_device && self_renewal
            && has_oidc_blob && if user_credential_backed { user_claims_unknown } else { !actor_has_user_authority },
        // A renewal: neither, and a login token came exactly if the actor's user authority is from a login.
        change == Some(UserNamespaceChange::Keep) <==> has_ss_blob == actor_has_device
            && change != Some(UserNamespaceChange::Drop) && change != Some(UserNamespaceChange::Gain)
            && has_oidc_blob == user_credential_backed,
{
    if has_ss_blob != actor_has_device {
        return None;
    }
    match (has_oidc_blob, user_credential_backed) {
        // A node's own device-only renewal drops ANY user authority it holds
        // (#63 review): an OIDC authority whose provider policy no longer
        // declares is not credential-backed any more, yet its attributes must
        // not survive. An authority synthesized by trusted-service enrichment
        // from the device identity is re-derived by the policy re-run, so
        // dropping it costs nothing but the visa sweep.
        (false, _) if self_renewal && actor_has_device && actor_has_user_authority => {
            Some(UserNamespaceChange::Drop)
        }
        (true, true) if self_renewal && actor_has_device && user_claims_unknown => {
            Some(UserNamespaceChange::Gain)
        }
        (true, true) | (false, false) => Some(UserNamespaceChange::Keep),
        (true, false) if self_renewal && actor_has_device && !actor_has_user_authority => {
            Some(UserNamespaceChange::Gain)
        }
        _ => None,
    }
}

} // verus!

/// The actor a logout persists when its policy re-run failed (#63 review): the
/// loaded actor reduced by the same carry-over rule as a normal logout
/// ([survives_logout]: only internal-source attributes, nothing in `user.`),
/// so no trusted-service attribute -- keyed on the dropped subject or not,
/// inside `user.*` or mapped elsewhere -- survives. Only identity keys whose
/// attribute survives are kept. The actor stays a node (its role is fixed at
/// connect) and is granted only the services a node gets from what remains.
/// Address, session, device authority, CN and VS identity token are internal
/// and unchanged; trusted-service attributes come back on the next refresh.
pub(crate) fn logout_without_reauthorization(actor: &Actor, policy: &Policy) -> Actor {
    let mut reduced = Actor::new();
    for attr in actor
        .attrs_iter()
        .filter(|a| survives_logout(a) || a.get_key() == key::ROLE)
    {
        let _ = reduced.add_attribute(attr.clone());
    }
    for identity_key in actor.identity_keys_iter() {
        if reduced.get_attribute(identity_key).is_some() {
            let _ = reduced.add_identity_key(usize::MAX, identity_key);
        }
    }
    let claims: Vec<Attribute> = reduced
        .attrs_iter()
        .filter(|a| !key::POLICY_STAMPED.contains(&a.get_key()))
        .cloned()
        .collect();
    reduced.set_services(policy.join_services_for_role(&claims, true));
    reduced
}

verus! {

/// Whole seconds since the UNIX epoch of `t` (0 for a moment before it). The
/// session anchors store a token's `auth_time` and `iat` this way; both are
/// whole seconds in the token, so the value round-trips exactly.
// TRUSTED: the standard library's arithmetic.
#[verifier::external_body]
fn unix_secs(t: SystemTime) -> (secs: u64)
    ensures secs == epoch_secs(instant(t)),
{
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

} // verus!

verus! {

/// The session anchors of an OIDC login, as read back from an actor
/// ([current_oidc_session]).
struct OidcSessionAnchors {
    /// The provider subject the login authenticated.
    sub: String,
    /// The login's authentication moment, in UNIX seconds: fixed for the session.
    auth_time: u64,
    /// The mint moment of the latest token the session was renewed with, in UNIX seconds.
    iat: u64,
}

/// The single value of the actor's attribute `key`, if vouched for by `source`
/// and unexpired at `now`.
fn vouched_value<'a>(actor: &'a Actor, source: &str, key: &str, now: SystemTime) -> (value: Option<&'a str>)
    ensures value matches Some(value) ==> anchored(attrs(*actor), source@, key@, value@, instant(now)),
{
    let attr = actor.get_attribute(key)?;
    let values = attr.get_value();
    if attr.get_source() == source && attr.get_expires() > now && values.len() == 1 {
        Some(values[0].as_str())
    } else {
        None
    }
}

/// The number of seconds that a session anchor's text spells, if it is one.
// TRUSTED: the standard library's parser; test_seconds_in checks that it reads back what `to_string` writes.
#[verifier::external_body]
fn parse_seconds(text: &str) -> (secs: Option<u64>)
    ensures
        secs == seconds_in(text@),
        forall|n: u64| #[trigger] is_number_text(n, text@) ==> secs == Some(n),
{
    text.parse().ok()
}

/// The session of the OIDC provider `source` that `actor` carries, if the
/// provider still stands behind it (zl-zipline#322): what the actor holds
/// from `source` is `fresh` ([crate::freshness]), and every session anchor is
/// vouched for by `source` and unexpired at `now`. `None` otherwise -- a copy
/// established before a flush, a rebuilt store or a restart, one whose
/// session state is missing or was not written by that provider, or one
/// whose session expired -- and the session cannot renew.
fn current_oidc_session(
    actor: &Actor,
    source: &str,
    fresh: bool,
    now: SystemTime,
) -> (anchors: Option<OidcSessionAnchors>)
    ensures
        // Each anchor is the provider's own, unexpired, and what the provider holds here was not withdrawn.
        anchors matches Some(anchors) ==> fresh
            && carries_login(attrs(*actor), source@, anchors.sub@, anchors.auth_time, anchors.iat, instant(now)),
{
    if !fresh {
        return None;
    }
    let sub = vouched_value(actor, source, session_sub_key(source).as_str(), now)?;
    let auth_time = vouched_value(actor, source, session_auth_time_key(source).as_str(), now)?;
    let iat = vouched_value(actor, source, session_iat_key(source).as_str(), now)?;
    Some(OidcSessionAnchors {
        sub: sub.to_string(),
        auth_time: parse_seconds(auth_time)?,
        iat: parse_seconds(iat)?,
    })
}

} // verus!

/// Whether an attribute is carried over a logout (zl-zipline#232): only
/// attributes the visa service itself stamped (internal source), and never
/// one in the `user.` namespace.
fn survives_logout(attr: &Attribute) -> bool {
    attr.get_source() == libeval::attribute::SOURCE_ZPR && !attr.get_key().starts_with("user.")
}

/// Whether `new` lost an attribute value `old` held (zl-zipline#265), so the
/// live visas granted on it must be re-checked: true when some attribute of
/// `old` that does not survive a logout ([survives_logout] is false: anything
/// the visa service did not stamp itself, and everything in `user.`) is
/// missing from `new`, or has a value `new` lacks.
///
/// Attributes the visa service stamps (`zpr.*`) are ignored: `zpr.session`
/// changes on every authentication, so comparing it would sweep on every
/// reconnect. So is OIDC session state in the reserved `zpr.` namespace,
/// though the provider vouches for it (the claims stamp and the session
/// anchors, zl-zipline#322): the anchors advance on every renewal, and none
/// of it is a claim a visa is granted on. Gains are ignored too; only a loss
/// can revoke a visa. An expired `old` attribute still counts, which costs at
/// most one extra sweep.
pub(crate) fn attributes_dropped(old: &Actor, new: &Actor) -> bool {
    old.attrs_iter()
        .filter(|a| !survives_logout(a) && !a.get_key().starts_with("zpr."))
        .any(|a| match new.get_attribute(a.get_key()) {
            Some(kept) => !kept.value_has_all(a.get_value()),
            None => true,
        })
}

verus! {

/// The time `by` after `time`, if the clock can represent it.
// TRUSTED: the standard library's addition; test_compute_authority_expiry_never_panics_on_extreme_iat checks both outcomes.
#[verifier::external_body]
fn checked_later(time: SystemTime, by: Duration) -> (sum: Option<SystemTime>)
    ensures
        sum is Some == representable(instant(time) + nanos(by)),
        sum matches Some(sum) ==> instant(sum) == instant(time) + nanos(by),
{
    time.checked_add(by)
}

/// Dual-clock OIDC credential expiry (zipline#42): the renewal window
/// `iat + lifetime` (advances on refresh), capped by the fixed per-login
/// session ceiling (`auth_time + max_auth_age`; `None` = unbounded). The
/// token's `exp` is reject-only at validation and plays no part here
/// (OIDC.md: the `<ns>.zpr.authority` invariant).
pub(crate) fn compute_authority_expiry(
    iat: SystemTime,
    session_ceiling: Option<SystemTime>,
    lifetime: Duration,
) -> (expiry: SystemTime)
    ensures
        // The lifetime after the token was minted, or the login's ceiling if sooner. At once if the clock can't represent the sum.
        instant(expiry) == credential_end(instant(iat), instant_of(session_ceiling), nanos(lifetime)),
{
    // Total on any representable input (PR #18 review): an `iat + lifetime`
    // sum past the representable range collapses to `iat` — fail closed (an
    // immediately-expired credential for nonsense input), never a panic.
    let renewal_expires = match checked_later(iat, lifetime) {
        Some(expires) => expires,
        None => iat,
    };
    match session_ceiling {
        Some(ceiling) if ceiling < renewal_expires => ceiling,
        _ => renewal_expires,
    }
}

} // verus!

verus! {

/// The endpoint CN for logging/JWT purposes: the authenticated CN when a device blob
/// verified one, else the (unauthenticated) claimed CN, else empty.
// TRUSTED: names the endpoint in the log and in its token; no contract mentions it.
#[verifier::external_body]
fn authd_or_claimed_cn(authd_claims: &[Attribute], unauthd_claims: &[Attribute]) -> String {
    authd_claims
        .iter()
        .chain(unauthd_claims.iter())
        .find(|a| a.get_key() == key::CN)
        .and_then(|a| a.get_single_value().ok())
        .unwrap_or_default()
        .to_string()
}

} // verus!

#[derive(Debug, Serialize, Deserialize)]
struct JwtClaims {
    iss: String, // Issuer eg, 'vs.zpr/<IDENT>'
    sub: String, // Subject (user id), eg 'node/<CN>'
    exp: u64,    // Expiration time (as UNIX timestamp)
    iat: u64,    // Issued at time (as UNIX timestamp)
    jti: String, // JWT ID - unique identifier for the token, can be used for revocation
}

/// What the visa service signs its identity tokens (`zpr.vs.bootstrap.ident`)
/// with: its key and its authority. Cloned into a `reauthorize` queued on the
/// journal, whose plan re-mints the token of the actor it writes.
#[derive(Clone)]
pub(crate) struct IdentIssuer {
    jwt_key: jwt::EncodingKey,
    authority: String,
}

impl std::fmt::Debug for IdentIssuer {
    /// No fields: Debug prints no key material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentIssuer").finish_non_exhaustive()
    }
}

pub struct ConnectionControl {
    pub(crate) ident: IdentIssuer,
    /// Outstanding visa-service-minted OIDC login nonces (`getLoginNonce`):
    /// a node's own login on `reauthorize` must spend one (zl-zipline#232).
    pub(crate) login_nonces: LoginNonceStore,
}

impl ConnectionControl {
    pub fn new(vs_ident: String) -> Self {
        // massage ident into valid chars -> [a-zA-Z0-9.-_]
        let vs_ident: String = vs_ident
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();

        let jwt_key = jwt::EncodingKey::from_secret(vs_ident.as_bytes());

        ConnectionControl {
            ident: IdentIssuer {
                authority: format!("vs.zpr/{}", &vs_ident),
                jwt_key,
            },
            login_nonces: LoginNonceStore::default(),
        }
    }
}

impl IdentIssuer {
    /// VS uses this to create an "identity" token for bootstrap authenticated actors.
    ///
    /// `sub` should be 'node/<CN>' or 'adapter/<CN>'
    /// `lifetime` is how long the token is valid for.
    fn gen_jwt(&self, sub: String, lifetime: Duration) -> Result<String, ServiceError> {
        let expiration = Utc::now()
            .checked_add_signed(chrono::Duration::seconds(lifetime.as_secs() as i64))
            .expect("valid timestamp")
            .timestamp() as u64;
        let claims = JwtClaims {
            iss: self.authority.clone(),
            sub,
            exp: expiration,
            iat: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .expect("time went backwards")
                .as_secs(),
            jti: uuid::Uuid::new_v4().to_string(),
        };
        let token = jwt::encode(&jwt::Header::default(), &claims, &self.jwt_key).map_err(|e| {
            error!(target: CC, "failed to generate JWT: {}", e);
            ServiceError::Internal("JWT generation failed".into())
        })?;
        Ok(token)
    }

    /// Stamp `actor` with a fresh identity token for the CN `cn`, the first of
    /// its identity keys. The token follows the actor's authority expiries
    /// (zipline#119): it is a proxy credential and must not gate the
    /// authentication window on its own.
    ///
    /// ## Errors
    /// The token cannot be signed.
    pub(crate) fn stamp(&self, actor: &mut Actor, cn: &str) -> Result<(), ServiceError> {
        let ident_expires = vs_ident_expiration(actor);
        let jwt_lifetime = ident_expires
            .duration_since(SystemTime::now())
            .unwrap_or(config::DEFAULT_AUTH_EXPIRATION);
        let role = if actor.is_node() { "node" } else { "adapter" };
        let actor_jwt = self.gen_jwt(format!("{role}/{cn}"), jwt_lifetime)?;
        let _ = actor.add_attribute(
            Attribute::builder(ATTR_KEY_VS_IDENT)
                .expires(ident_expires)
                .value(actor_jwt),
        );
        let _ = actor.add_identity_key(0, ATTR_KEY_VS_IDENT);
        Ok(())
    }
}

verus! {

impl ConnectionControl {
    /// Perform node specific authentication and run the connect request through policy.
    /// If successful you get the approved node back, before its address is assigned:
    /// the join assigns it in its plan (`journal::join`). This does not update our
    /// actor database.
    ///
    /// Currently a node must pass a request address and it must match policy.
    ///
    /// This does not update our actor database, or do anything with the nodes services.
    ///
    /// TODO: This needs more thought. This code path which is via the VSAPI 'authenticate' endpoint
    /// is only available to nodes, and this code assumes the node has bootstrap auth.  It is theoretically
    /// possible for a node to use external auth -- as long as it isn't the first node.
    ///
    /// This is a little odd mostly because this VSAPI authentication is the way that the
    /// first node establishes its identity (since before that there is no access to a vias service).
    ///
    /// However, it feels like once we have done that, future nodes should not have to actually
    /// authenticate with the VSAPI since they should have already authenticated just like an adapter
    /// does.
    ///
    /// See https://github.com/org-zpr/zpr-visaservice/issues/205
    ///
    /// The node's `key::SUBSTRATE_ADDR` claim (the address peers dial) is
    /// [substrate_addr_for]: policy's, else the relay's observation, else the stored
    /// claim. The node never supplies it (zl-zipline#264). With none, the node gets no
    /// claim.
    ///
    pub(crate) async fn authenticate_node(
        &self,
        asm: Arc<Assembly>,
        challenge_presented: &[u8],
        timestamp: u64,
        cn: &str,
        challenge_response: &[u8],
        node_req_addr: IpAddr,
        a2a_dh_pubkey: Option<&PublicKey>,
    ) -> (result: Result<Approved, ServiceError>)
        ensures
            // Only a node gets in, and only one whose signed blob proves its CN and which policy admits.
            result matches Ok(approved) ==> is_node_actor(attrs(approved.actor))
                && exists|blob: SelfSignedBlob, asserted: Seq<Attribute>|
                    is_blob_of(blob, cn@, challenge_presented@, timestamp, challenge_response@) && #[trigger] may_join(approved.actor, seq![AuthBlob::SS(blob)], asserted),
    {
        // Massage this node authentication request into something that looks like a generic
        // adapter request.
        let connection = node_connection(&asm, &node_req_addr, cn, a2a_dh_pubkey).await?;
        let mut unauthd_claims: Vec<Attribute> = Vec::new();
        unauthd_claims.push(address_claim(&node_req_addr));
        unauthd_claims.push(stamp(key::CN, cn));

        let ss_blob = signed_blob(cn, challenge_presented, timestamp, challenge_response);

        let approved = self.authenticate_zpr_entity_rsa(asm, &ss_blob, unauthd_claims, connection, 0).await?;

        // We only let nodes in here.
        if !approved.actor.is_node() {
            conn_log::not_a_node(cn);
            return Err(refused("not authorized"));
        }
        Ok(approved)
    }
}

} // verus!

impl ConnectionControl {
    /// Test fixture: [Self::approve_adapter_or_node], then the address
    /// assignment a connect's plan makes (`journal::connect`), at once.
    #[cfg(test)]
    pub async fn authenticate_adapter_or_node(
        &self,
        asm: Arc<Assembly>,
        req: ConnectRequest,
        connect_via: &IpAddr,
    ) -> Result<Actor, ServiceError> {
        let (actor, _) = self.authenticate_and_fetch(asm, req, connect_via).await?;
        Ok(actor)
    }

    /// Test fixture: as [Self::authenticate_adapter_or_node], with what the
    /// approval fetched, which the connect's apply records
    /// ([crate::freshness::Freshness::accept]).
    #[cfg(test)]
    pub async fn authenticate_and_fetch(
        &self,
        asm: Arc<Assembly>,
        req: ConnectRequest,
        connect_via: &IpAddr,
    ) -> Result<(Actor, Enrichment), ServiceError> {
        let approved = self
            .approve_adapter_or_node(asm.clone(), req, connect_via)
            .await?;
        let enrichment = approved.enrichment.clone();
        let cn = approved.actor.get_cn().unwrap_or_default().to_string();
        Ok((Self::assign(&asm, approved, &cn, None).await?, enrichment))
    }
}

verus! {

impl ConnectionControl {
    /// Confirm adapter/node authentication and then get policy approval,
    /// resulting in the approved actor if everything checks out: the work of
    /// an `authorizeConnect` before it is queued (`journal::connect`). The
    /// actor carries the address it was pinned or granted, if any; the
    /// connect's plan decides its address. An OIDC blob's session state is
    /// part of the actor's claims, so it is persisted if, and only if, the
    /// connect commits.
    ///
    /// This is used during a connection attempt to ZPR (as opposed to the VSAPI connection which right
    /// now is serviced by [ConnectionControl::authenticate_node]).
    ///
    pub(crate) async fn approve_adapter_or_node(
        &self,
        asm: Arc<Assembly>,
        req: ConnectRequest,
        connect_via: &IpAddr,
    ) -> (result: Result<Approved, ServiceError>)
        ensures
            // The blobs prove who the actor is, and policy admits it on what they prove.
            result matches Ok(approved) ==> exists|asserted: Seq<Attribute>| #[trigger] may_join(approved.actor, req.blobs@, asserted),
            // The visa service's own adapter gets in only at the visa service's address.
            result matches Ok(approved) ==> vs_at_own_address(approved.actor),
    {
        let ghost requested = req.blobs@;
        if req.blobs.is_empty() {
            return Err(no_blob());
        }
        // The fetch's position, read before the policy, its trusted services
        // and the credentials are: every operation it covers is applied, an
        // install's published stores and a provider's flush included
        // (`crate::freshness`).
        let fetched_at = applied(&asm);
        let mut authd_claims = adapter_connection(&req, connect_via);
        let dock_interface = req.dock_interface;
        let blobs = req.blobs;
        let asserted = asserted_claims(blobs.as_slice(), req.claims)?;

        // One coherent policy view for the whole operation: blob validation,
        // trusted-service lookups, and authorization all read this snapshot,
        // so a concurrent policy update cannot validate a credential under
        // one revision and authorize it under another (PR #6 review).
        let psnap = current_snapshot(&asm);
        let policy = psnap.policy_arc();

        // Validate every presented blob (spec: presented-and-invalid fails the whole
        // connection; absent is not a failure). Each authenticates one identity
        // namespace (device or user) and yields its authenticated claims; the first
        // error aborts, and a repeated namespace is a protocol error (zipline#7).
        let (mut device, mut user) = (false, false);
        for i in 0..blobs.len()
            invariant
                blobs@ == requested,
                snapshot_policy(psnap) == *policy,
                // Each blob looked at so far is proven, and whether one is for the device or for the user is known.
                forall|j: int| 0 <= j < i ==> blob_proven(psnap, #[trigger] blobs@[j]),
                forall|j: int| 0 <= j < i ==> if (#[trigger] blobs@[j]) is SS { device } else { user },
                forall|j: int, k: int| 0 <= j < k < i ==> ((#[trigger] blobs@[j]) is SS != (#[trigger] blobs@[k]) is SS),
                // The claims so far are what they authenticate; a device's include its CN and authority.
                all_authenticated(psnap, blobs@, authd_claims@),
                forall|j: int| 0 <= j < i ==> has_device_claims(#[trigger] blobs@[j], authd_claims@),
        {
            let ghost before = authd_claims@;
            match &blobs[i] {
                AuthBlob::SS(blob) => {
                    let proven = authenticate_device(self, &asm, &policy, blob, asserted.as_slice())?;
                    if device {
                        return Err(repeated("device"));
                    }
                    device = true;
                    push_claims(&mut authd_claims, proven.as_slice());
                    proof {
                        assert(blobs@[i as int] == AuthBlob::SS(*blob));
                        lemma_device_claims(psnap, blobs@, i as int, *blob, before, proven@);
                    }
                }
                AuthBlob::AC(_) => return Err(external_auth_unsupported()),
                // A user login: validate the id_token offline against the declared
                // provider and stamp the user authority (zipline#11).
                AuthBlob::Oidc(blob) => {
                    let proven = authenticate_user(self, &psnap, blob).await?;
                    if user {
                        return Err(repeated("user"));
                    }
                    user = true;
                    push_claims(&mut authd_claims, proven.as_slice());
                    proof {
                        assert(blobs@[i as int] == AuthBlob::Oidc(*blob));
                        lemma_user_claims(psnap, blobs@, i as int, *blob, before, proven@);
                    }
                }
            }
            proof {
                assert forall|j: int| 0 <= j <= i implies has_device_claims(#[trigger] blobs@[j], authd_claims@) by {
                    if j < i { lemma_device_claims_kept(blobs@[j], before, authd_claims@); }
                }
            }
        }

        // Test seam: a gated test parks here, after the blobs validated, and
        // changes state meanwhile.
        blobs_validated(connect_via).await;

        // Every presented blob validated -- now run through policy.
        let endpoint_cn = authd_or_claimed_cn(authd_claims.as_slice(), asserted.as_slice());
        let ghost (authenticated, claimed) = (authd_claims@, asserted@);
        let approved = self.approve_endpoint(
            &asm, &psnap, endpoint_cn.as_str(), asserted, authd_claims, dock_interface, fetched_at,
        ).await?;
        let mut actor = approved.actor;
        let ghost admitted = actor;
        stamp_ident(self, &mut actor, endpoint_cn.as_str())?;
        proof {
            lemma_identified(actor, admitted, psnap, blobs@, authenticated, claimed);
            assert(may_join(actor, requested, claimed));
        }

        // Our own adapter connects late: the node self-authorizes it during bootstrap and
        // sends the real request once it has VSAPI access. Approval gave it
        // its own address, which no plan replaces with another.
        if has_cn(&actor, config::VS_CN) {
            let vs_addr = own_addr(&asm);
            match actor.get_zpr_addr() {
                Some(addr) if *addr == vs_addr => {}
                elsewhere => return Err(vs_elsewhere(elsewhere, &vs_addr)),
            }
        }
        let approved = Approved { actor, addr_source: approved.addr_source, enrichment: approved.enrichment };
        proof { assert(may_join(approved.actor, requested, claimed)); assert(requested == req.blobs@); }
        Ok(approved)
    }
}

} // verus!

impl ConnectionControl {
    pub async fn authenticate_visa_service(
        &self,
        asm: Arc<Assembly>,
        claims: Vec<Claim>,
    ) -> Result<Actor, ServiceError> {
        let mut authd_claims = Vec::new();

        // The VS authenticates itself by construction; that is the device authority.
        // Bootstrap authentication does not expire (zipline#119).
        authd_claims.push(device_authority());
        // The VS authorizes itself: its own CN is authenticated by construction, so it
        // is promoted here (authorize_connection no longer promotes the CN).
        authd_claims.push(Attribute::builder(key::CN).value(config::VS_CN));

        for claim in claims {
            authd_claims.push(Attribute::builder(claim.key).value(claim.value));
        }

        let psnap = asm.policy_mgr.get_current_snapshot();

        // Ok checks out -- now run through policy.
        let vs_actor = self
            .authorize_connection(asm, &psnap, &config::VS_CN, Vec::new(), authd_claims, 0)
            .await?;

        // authorize_connection no longer stamps a blanket authority, so the
        // VS-expiration DEVICE_AUTHORITY pushed above survives as-is.

        Ok(vs_actor)
    }

    /// Verify one self-signed (RSA bootstrap) auth blob: the claimed CN must match
    /// the blob's CN, `ssb.timestamp` must be within the
    /// ±[config::MAX_CLOCK_SKEW_SECS] window (zipline#137), and the blob signature
    /// must verify against the policy's bootstrap key for that CN. On success
    /// returns the claims this blob authenticated -- the CN, promoted at the point
    /// where the authentication actually happened (authorize_connection never
    /// promotes it).
    ///
    /// The skew bound here is the ONE implementation for every SS path -- the
    /// adapter connect path, the node connect path, and the zipline#120 reauth arm
    /// all reach it through this function. There is no monotonic-timestamp rule:
    /// freshness comes from the node-minted challenge; this only bounds
    /// drift/replay-window. The rejection is generic -- no timestamp echo.
    fn authenticate_ss_blob(
        &self,
        policy: &Policy,
        ssb: &SelfSignedBlob,
        unauthd_claims: &[Attribute],
    ) -> Result<Vec<Attribute>, ServiceError> {
        self.authenticate_ss_blob_at(policy, ssb, unauthd_claims, SystemTime::now())
    }
}

verus! {

impl ConnectionControl {
    /// [Self::authenticate_ss_blob] with the verifier's clock injected. The
    /// production path always passes `SystemTime::now()`; the parameter exists
    /// so the skew-boundary test can pin `now` and deterministically tell the
    /// intended `>` comparison from `>=` — sampling the wall clock twice (once
    /// to stamp the blob, once here) leaves a window in which a clock tick
    /// turns a skew of exactly [config::MAX_CLOCK_SKEW_SECS] into MAX+1.
    fn authenticate_ss_blob_at(
        &self,
        policy: &Policy,
        ssb: &SelfSignedBlob,
        unauthd_claims: &[Attribute],
        now: SystemTime,
    ) -> (result: Result<Vec<Attribute>, ServiceError>)
        ensures
            // The CN counts as authenticated only if its bootstrap key in policy signed the blob, close to now.
            result is Ok ==> device_proven(*policy, *ssb, instant(now)),
            // It is the CN the peer claimed, and all that the blob authenticates.
            result matches Ok(claims) ==> claims@.len() == 1 && is_cn_claim(claims@[0], ssb.cn@)
                && claims_cn(unauthd_claims@, ssb.cn@),
    {
        let Some(claimed) = find_claim(unauthd_claims, key::CN) else {
            conn_log::cn_claim_missing();
            return Err(refused("cn claim is required"));
        };
        if !claimed.is_single_value(ssb.cn.as_str()) {
            conn_log::cn_mismatch(claimed, ssb.cn.as_str());
            return Err(refused("cn mismatch between claim and blob"));
        }

        // Clock-skew window on the blob timestamp (zipline#137): the single
        // enforcement point for every SS path. Checked before any signature
        // work; generic rejection, timestamp goes to the log only.
        let now_secs = unix_secs(now);
        let skew = if now_secs > ssb.timestamp { now_secs - ssb.timestamp } else { ssb.timestamp - now_secs };
        if skew > config::MAX_CLOCK_SKEW_SECS {
            conn_log::clock_skewed(ssb.cn.as_str());
            return Err(refused("authentication rejected"));
        }

        if !signed_by_bootstrap_key(policy, ssb)? {
            conn_log::signature_refused(ssb.cn.as_str());
            return Err(refused("invalid signature"));
        }

        // The RSA blob signature verified against the bootstrap key policy binds to
        // this CN, so the CN is authenticated.
        Ok(vec![stamp(key::CN, ssb.cn.as_str())])
    }
}

/// The first claim of `key`, if any.
fn find_claim<'a>(claims: &'a [Attribute], key: &str) -> (found: Option<&'a Attribute>)
    ensures
        found matches Some(claim) ==> claims@.contains(*claim) && attr_key(*claim) == key@,
        found is None ==> forall|i: int| 0 <= i < claims@.len() ==> attr_key(#[trigger] claims@[i]) != key@,
{
    for i in 0..claims.len()
        invariant
            // None of the claims looked at so far has the key.
            forall|j: int| 0 <= j < i ==> attr_key(#[trigger] claims@[j]) != key@,
    {
        if claims[i].get_key() == key {
            return Some(&claims[i]);
        }
    }
    None
}

// TRUSTED: builds the error, whose text no proof depends on.
#[verifier::external_body]
fn refused(why: &str) -> ServiceError {
    ServiceError::AuthenticationFailed(why.into())
}

/// Whether the bootstrap key that policy binds to the blob's CN signed the blob: its timestamp, CN and challenge.
///
/// ## Errors
/// Policy has no key for the CN, or the key or signature can't be used.
// TRUSTED: looks the key up by the CN and has OpenSSL check the signature.
#[verifier::external_body]
fn signed_by_bootstrap_key(policy: &Policy, ssb: &SelfSignedBlob) -> (result: Result<bool, ServiceError>)
    ensures result matches Ok(true) ==> bootstrap_signed(*policy, *ssb),
{
    let pubkey = policy.get_bootstrap_key_by_cn(&ssb.cn).ok_or_else(|| {
        ServiceError::AuthenticationFailed(format!("no key found in policy for cn {}", ssb.cn))
    })?;
    Ok(auth::verify_ss_blob_signature(&ssb.cn, ssb, pubkey)?)
}

} // verus!

impl ConnectionControl {
    /// Verify one OIDC auth blob (zipline#11): resolve the declared provider by
    /// the blob's issuer (a selector, not a trust input -- client_id and
    /// allowed_domains always come from policy), validate the `id_token` offline
    /// against the provider's cached JWKS, map its claims, and yield the
    /// user-namespace outcome.
    ///
    /// The outcome carries the namespaced user authority (naming the vouching
    /// service) plus every claim the provider's `returns_attributes` maps, as
    /// authenticated claims (zl-zipline#322): OIDC claims live on the actor,
    /// and reach it only through the authentication that commits them.
    /// Unmapped token claims never reach the actor.
    ///
    /// Failures are classified per the `ErrorCode` table in vs.capnp (zipline#3) and returned as
    /// [ServiceError::ApiResponse] so the real code and retry hint reach the wire.
    /// Wire messages stay generic -- no claim values, no issuer echo, no
    /// validation internals -- so error responses cannot become a claim-probing
    /// oracle; the classified detail (claim names only, never values) goes to the
    /// log.
    async fn authenticate_oidc_blob(
        &self,
        psnap: &PolicySnapshot,
        blob: &OidcBlob,
    ) -> Result<Vec<Attribute>, ServiceError> {
        // Resolve the provider from the pinned snapshot, not the live ts_mgr
        // list, so validation cannot straddle a concurrent policy update
        // relative to the authorization step (PR #6 review).
        let Some(svc) = psnap.oidc_service_for_issuer(&blob.issuer) else {
            // The blob's issuer is attacker-supplied bytes: neither logged nor echoed.
            warn!(target: CC, "OIDC blob names an issuer with no declared trusted service");
            return Err(ApiResponseError::new_code_msg(
                ErrorCode::ParamError,
                "no identity provider declared for issuer",
            )
            .into());
        };
        let nonce = NonceExpectation::Required(&blob.nonce);
        let token = Self::validated_token(&svc, &blob.id_token, nonce, SystemTime::now()).await?;

        // Dual-clock credential lifetime (zipline#42): the renewal window
        // anchors on the token mint moment (`iat + lifetime`, so a refreshed
        // token restarts the window), capped by the fixed per-login session
        // ceiling (`auth_time + max_auth_age`, absent when the knob is 0).
        // The ceiling is auth_time-anchored because the authentication event
        // is what policy bounds — refreshes must not extend it. The token's
        // `exp` was reject-only during validation and plays no part here
        // (OIDC.md: the `<ns>.zpr.authority` invariant).
        let expires = compute_authority_expiry(
            token.iat,
            svc.session_ceiling(token.auth_time),
            svc.lifetime(),
        );
        Self::oidc_outcome(&svc, &token, expires)
    }

    /// Validate an `id_token` against `svc`, the provider policy declares for
    /// it, for a login or a renewal: which of the two is `nonce`'s to say.
    ///
    /// ## Errors
    /// Classified for the wire as [Self::authenticate_oidc_blob] says.
    async fn validated_token(
        svc: &OidcTrustedService,
        id_token: &str,
        nonce: NonceExpectation<'_>,
        now: SystemTime,
    ) -> Result<ValidatedToken, ServiceError> {
        let validate =
            || validate_id_token(id_token, &svc.keys().current(), &svc.params(), nonce, now);
        let mut result = validate();
        if matches!(
            result,
            Err(OidcError::UnknownKid(_)) | Err(OidcError::NoKeys)
        ) {
            // Two cache states are recoverable by fetching (zipline#9): UnknownKid
            // (the provider rotated its signing keys) and NoKeys (policy
            // shipped an empty seed_jwks, so the very first login finds an
            // empty cache). Refresh once and retry once. Both triggers derive
            // from unverified input, so the refresh is coalesced and
            // rate-limited (see [KeySource::refresh_coalesced]); a failed or
            // cooldown-refused refresh keeps the cached keys serving and the
            // retry then fails the same way and is classified below.
            if let Err(e) = svc.keys().refresh_coalesced().await {
                warn!(target: CC, "JWKS refresh after validation failure failed for provider '{}': {e}", svc.id());
            }
            result = validate();
        }
        result.map_err(|err| {
            // The OidcError detail carries claim names, never values (zipline#8), so
            // it is safe to log -- but not to send.
            info!(target: CC, "OIDC token rejected for provider '{}': {err}", svc.id());
            let api = match err {
                OidcError::NoKeys => ApiResponseError::new(
                    ErrorCode::TemporarilyUnavailable,
                    "identity provider keys unavailable",
                    config::OIDC_NO_KEYS_RETRY_SECS,
                ),
                // UnknownKid after the one refresh+retry is a signature-class
                // failure (`ErrorCode` in vs.capnp).
                OidcError::Signature(_) | OidcError::UnknownKid(_) => {
                    ApiResponseError::new_code_msg(
                        ErrorCode::InvalidSignature,
                        "token validation failed",
                    )
                }
                OidcError::Rejected(_) => {
                    ApiResponseError::new_code_msg(ErrorCode::AuthError, "authentication rejected")
                }
            };
            api.into()
        })
    }
}

verus! {

impl ConnectionControl {
    /// The user-namespace outcome of a validated OIDC token, shared by the
    /// connect, login and renewal arms: the user authority naming `svc`,
    /// every mapped claim and the session anchors, all vouched for by `svc`
    /// and expiring at `expires`.
    ///
    /// All OIDC session state lives on the actor (zl-zipline#322). The
    /// session anchors ([session_sub_key], [session_auth_time_key],
    /// [session_iat_key]) hold the token's `sub`,
    /// `auth_time` and `iat`, which a renewal is bound to. All of it reaches
    /// the actor in the same write, and is replaced or withdrawn together.
    /// The operation that writes it records the fetch ([crate::freshness]):
    /// after a flush, a rebuilt store or a restart the claims are unknown,
    /// the visa path treats them as expired, and a renewal is refused
    /// ([Self::reauthenticate_oidc_blob]).
    fn oidc_outcome(
        svc: &OidcTrustedService,
        token: &ValidatedToken,
        expires: SystemTime,
    ) -> (result: Result<Vec<Attribute>, ServiceError>)
        ensures
            result matches Ok(claims) ==> {
                // Every claim is the provider's and ends then: never a CN or a device authority, and a user authority only its own.
                &&& forall|i: int| 0 <= i < claims@.len() ==> provider_claim(#[trigger] claims@[i], provider_id(*svc), instant(expires))
                // The login's record is this token's.
                &&& records_login(claims@, provider_id(*svc), *token)
            },
    {
        let id = svc.id();
        let (sub, auth_time, iat) = token_facts(token);
        let (auth_time, iat) = (unix_secs(auth_time).to_string(), unix_secs(iat).to_string());
        let mut authd: Vec<Attribute> = Vec::new();
        authd.push(vouched_claim(id, key::USER_AUTHORITY, id, expires));
        authd.push(vouched_claim(id, session_sub_key(id).as_str(), sub, expires));
        authd.push(vouched_claim(id, session_auth_time_key(id).as_str(), auth_time.as_str(), expires));
        authd.push(vouched_claim(id, session_iat_key(id).as_str(), iat.as_str(), expires));
        proof {
            lemma_anchor_keys(provider_id(*svc));
            assert(is_number_text(epoch_secs(token_auth_time(*token)), auth_time@));
            assert(is_number_text(epoch_secs(token_iat(*token)), iat@));
        }
        let mapped = svc.map_claims(token, expires)?;
        let ghost own = authd@;
        push_claims(&mut authd, mapped.as_slice());
        proof {
            assert forall|i: int| 0 <= i < authd@.len() implies provider_claim(#[trigger] authd@[i], provider_id(*svc), instant(expires)) by {
                if i < own.len() { assert(authd@[i] == own[i]); } else { assert(authd@[i] == mapped@[i - own.len()]); }
            }
        }
        Ok(authd)
    }

    /// Renew one OIDC user authentication (zipline#43): validate the
    /// refreshed `id_token` with the nonce check replaced by session binding.
    /// A refresh-grant token SHOULD NOT carry a `nonce` claim, and one it
    /// does carry MUST equal the *original* login nonce (OIDC Core
    /// §12.2) — absent or original, never fresh — so it can never match a
    /// fresh challenge; the token is instead
    /// bound to the live session the actor carries: same provider, same
    /// `sub`, strictly increasing `iat` (replay guard) and unchanged
    /// `auth_time` (a different login session must reconnect). Every other
    /// validation check — signature, `iss`, `aud`, `exp`, `kid`, `alg`, `hd`,
    /// `email_verified` — runs exactly as on the connect path, including the
    /// one JWKS refresh-and-retry and the `ErrorCode` classification (vs.capnp).
    ///
    /// The session is read from `actor`, the copy the renewal was loaded from,
    /// and nothing else: all OIDC session state lives on the actor
    /// (zl-zipline#322). The copy renews only if what it holds from this
    /// provider is fresh in `freshness` and it carries the session anchors,
    /// vouched for by this provider and unexpired. A flush, a rebuilt store
    /// or a VS restart makes the claims unknown, so a copy established before
    /// it cannot renew. The commit checks freshness again on the applier, and
    /// that the stored actor is still this copy (`journal::reauthorize`).
    ///
    /// Session-binding failures are a clean `AuthError` with the generic
    /// "authentication rejected" wire message — the node's cue to tear down
    /// and reconnect, with no internals echoed. Token contents are never logged.
    ///
    /// On success the fresh user-namespace outcome, every mapped claim under
    /// the recomputed dual-clock expiry, is returned exactly as the connect
    /// arm builds it.
    pub(crate) async fn reauthenticate_oidc_blob(
        &self,
        psnap: &PolicySnapshot,
        freshness: &crate::freshness::Freshness,
        actor: &Actor,
        blob: &OidcBlob,
    ) -> (result: Result<Vec<Attribute>, ServiceError>)
        ensures
            // The token continues the login that the actor carries, and the claims are what it says.
            result matches Ok(claims) ==> renews_login(*actor, *psnap, *blob, claims@),
    {
        // The provider must be declared by the pinned snapshot AND be the
        // same trusted service that admitted the actor (its stamped
        // user.zpr.authority). A renewal presented to any other provider is a
        // credential rejection, not a parameter error: the blob's issuer is
        // attacker-supplied bytes and is neither logged nor echoed.
        let Some(svc) = psnap.oidc_service_for_issuer(blob.issuer.as_str()) else {
            return Err(conn_log::renewal_refused("the login's issuer has no declared trusted service"));
        };
        if !holds_value(actor, key::USER_AUTHORITY, svc.id()) {
            return Err(conn_log::renewal_refused("the login's provider did not admit this actor"));
        }
        let now = SystemTime::now();
        let fresh = match actor.get_zpr_addr() {
            Some(addr) => freshness.claims_are_fresh(addr, svc.id()),
            None => false,
        };
        let Some(anchors) = current_oidc_session(actor, svc.id(), fresh, now) else {
            return Err(conn_log::renewal_refused("the actor holds no current session of the login's provider"));
        };

        // Validate under SessionBound: only the nonce equality is skipped —
        // same JWKS refresh-and-retry and same `ErrorCode` classification as
        // the connect path.
        let token = renewal_token(&svc, blob, now).await?;
        let (sub, auth_time, iat) = token_facts(&token);

        // Session binding: the token's subject must be the admitted subject
        // this actor carries (its mapped sub attribute), and the token must
        // continue the session whose anchors the actor carries: the same
        // subject as the session's subject anchor (an attribute enrichment
        // cannot replace), the same `auth_time`, a newer `iat`.
        let Some(sub_key) = svc.mapped_sub_key() else {
            return Err(conn_log::renewal_refused("the login's provider maps no sub claim"));
        };
        if !holds_value(actor, sub_key.as_str(), sub) {
            return Err(conn_log::renewal_refused("the token's sub is not the actor's admitted sub"));
        }
        if anchors.sub.as_str() != sub {
            return Err(conn_log::renewal_refused("the token's sub is not the session's subject"));
        }
        // Replay guard: the renewal token must be minted strictly after the
        // one that produced the actor's session state.
        if unix_secs(iat) <= anchors.iat {
            return Err(conn_log::renewal_refused("the token's iat is not newer than the admitted iat"));
        }
        // Same login session: a token from a NEW authentication event is not
        // a renewal — the endpoint must reconnect.
        if unix_secs(auth_time) != anchors.auth_time {
            return Err(conn_log::renewal_refused("the token's auth_time differs from the admitted session"));
        }

        // Dual-clock renewal (zipline#42): the window restarts from the fresh
        // iat, capped by the fixed per-login session ceiling. A ceiling (or
        // window) already passed is a clean rejection — the cue to tear down.
        let expires = compute_authority_expiry(iat, svc.session_ceiling(auth_time), svc.lifetime());
        if expires <= now {
            return Err(conn_log::renewal_refused("the renewed expiry is not in the future"));
        }

        // Rebuild the user-namespace outcome under the renewed expiry,
        // exactly as the connect arm does.
        let claims = Self::oidc_outcome(&svc, &token, expires)?;
        proof { assert(renews_login_by(*actor, *psnap, *blob, claims@, *svc, token, instant(now))); }
        Ok(claims)
    }

    /// Renew one SS (bootstrap RSA) device authentication (zipline#120): the
    /// counterpart of [Self::reauthenticate_oidc_blob] for the device
    /// namespace. Reuses [authenticate_device] against the pinned
    /// snapshot's bootstrap key, with the reauth-specific checks from the
    /// zipline#118 plan's *Decisions*:
    ///
    /// - the live actor holds `device.zpr.authority = zpr-bootstrap` (only a
    ///   bootstrap-authenticated device has an SS renewal semantics);
    /// - `ssb.cn` equals the actor's AUTHENTICATED CN — a valid blob for a
    ///   different device never renews this actor;
    /// - the CN is not on the denylist (zipline#136): a revoked bootstrap
    ///   root never renews;
    /// - `|now − ssb.timestamp| ≤ MAX_CLOCK_SKEW_SECS` (180 s), the single
    ///   skew check for every SS path (zipline#137). There is no
    ///   monotonic-timestamp rule: freshness comes from the node-minted,
    ///   HMAC'd challenge, and only the docking node could replay
    ///   (SECURITY_MODEL Case 2);
    /// - the signature verifies against the snapshot's bootstrap key for the
    ///   CN — a key removed from policy (the bootstrap revocation path) or
    ///   rotated fails here.
    ///
    /// Every failure is the same generic `AuthError` as a refused OIDC renewal, so
    /// a probing caller learns only "rejected"; the classified detail goes to
    /// the log. On success the outcome re-stamps the far-future bootstrap
    /// device authority (zipline#119) and the authenticated CN, exactly as
    /// the connect arm does.
    pub(crate) fn reauthenticate_ss_blob(
        &self,
        asm: &Assembly,
        psnap: &PolicySnapshot,
        actor: &Actor,
        ssb: &SelfSignedBlob,
    ) -> (result: Result<Vec<Attribute>, ServiceError>)
        ensures
            // The blob proves the actor's own device again, and that is all that the claims say.
            result matches Ok(claims) ==> renews_device(*actor, *psnap, *ssb, claims@),
    {
        // Only a bootstrap-admitted device authority is renewable by an SS
        // blob (the exact-set check already required SOME device authority;
        // this pins the method).
        if !holds_value(actor, key::DEVICE_AUTHORITY, key::AUTHORITY_METHOD_BOOTSTRAP) {
            return Err(conn_log::renewal_refused("the actor's device authority is not bootstrap"));
        }
        // The blob must renew THIS actor's device identity: its CN is the
        // authenticated CN the bootstrap connect established.
        let Some(actor_cn) = actor.get_cn() else {
            return Err(conn_log::renewal_refused("the actor has no authenticated cn"));
        };
        if actor_cn != ssb.cn.as_str() {
            return Err(conn_log::renewal_refused("the blob's cn is not the actor's cn"));
        }
        // The connect arm's classified errors collapse to the generic
        // rejection on the reauth path.
        let claimed = vec![stamp(key::CN, actor_cn)];
        let policy = psnap.policy_arc();
        match authenticate_device(self, asm, &policy, ssb, claimed.as_slice()) {
            Ok(claims) => Ok(claims),
            Err(why) => Err(conn_log::device_renewal_refused(why)),
        }
    }
}

/// Whether the actor holds the attribute `key` with exactly this value.
fn holds_value(actor: &Actor, key: &str, value: &str) -> (holds: bool)
    ensures holds == holds_only(attrs(*actor), key@, value@),
{
    match actor.get_attribute(key) {
        Some(attr) => attr.is_single_value(value),
        None => false,
    }
}

/// Validate the token of a renewal ([ConnectionControl::validated_token]). Its
/// nonce is not checked: the caller binds it to the session instead.
// TRUSTED: the JWT library checks the token's signature, issuer, audience and expiry, and `validate_id_token` the rest but
// the nonce; their tests are in oidc/.
#[verifier::external_body]
async fn renewal_token(svc: &OidcTrustedService, blob: &OidcBlob, now: SystemTime) -> (result: Result<ValidatedToken, ServiceError>)
    ensures result matches Ok(token) ==> token_proven(*svc, *blob, token),
{
    ConnectionControl::validated_token(svc, &blob.id_token, NonceExpectation::SessionBound, now).await
}

/// The token's subject, and when its login and the token itself were made.
// TRUSTED: returns three fields.
#[verifier::external_body]
fn token_facts(token: &ValidatedToken) -> (facts: (&str, SystemTime, SystemTime))
    ensures
        facts.0@ == token_sub(*token),
        instant(facts.1) == token_auth_time(*token),
        instant(facts.2) == token_iat(*token),
{
    (&token.sub, token.auth_time, token.iat)
}

/// A claim that the service `source` vouches for until `expires`.
// TRUSTED: builds the attribute from its arguments; test_vouched_claim checks each field.
#[verifier::external_body]
fn vouched_claim(source: &str, key: &str, value: &str, expires: SystemTime) -> (claim: Attribute)
    ensures
        attr_source(claim) == source@,
        attr_key(claim) == key@,
        is_only_value(claim, value@),
        attr_expires(claim) == instant(expires),
{
    AttributeSource::new(source).builder(key).expires(expires).value(value)
}

/// The blobs of a `reauthorize` by the identity namespace each renews: SS =
/// device, OIDC = user. At most one blob per namespace (K3); AC is legacy and
/// cannot connect, so it cannot renew either.
fn blobs_by_namespace(blobs: Vec<AuthBlob>) -> (result: Result<(Option<SelfSignedBlob>, Option<OidcBlob>), ServiceError>)
    ensures
        // At least one blob, at most one for the device and one for the user, and no other kind.
        result matches Ok((device, user)) ==> right_blobs(blobs@, device, user),
{
    let ghost given = blobs@;
    if blobs.is_empty() {
        return Err(param_error("reauthorize requires at least one auth blob"));
    }
    let mut device: Option<SelfSignedBlob> = None;
    let mut user: Option<OidcBlob> = None;
    for blob in it: blobs
        invariant
            it.seq() == given,
            // The blobs so far are these, and no others.
            is_blob_split(given.take(it.index() as int), device, user),
    {
        proof {
            assert(given.take(it.index() + 1) =~= given.take(it.index() as int).push(given[it.index() as int]));
            lemma_blob_split(given.take(it.index() as int), device, user, given[it.index() as int]);
        }
        match blob {
            AuthBlob::SS(ssb) => {
                if device.is_some() {
                    return Err(param_error("duplicate device auth blob in reauthorize"));
                }
                device = Some(ssb);
            }
            AuthBlob::Oidc(ob) => {
                if user.is_some() {
                    return Err(param_error("duplicate user auth blob in reauthorize"));
                }
                user = Some(ob);
            }
            AuthBlob::AC(_) => return Err(param_error("reauthorize does not support ac blobs")),
        }
    }
    proof { assert(given.take(given.len() as int) =~= given); }
    Ok((device, user))
}

/// What a `reauthorize` request proved ([ConnectionControl::prove_renewal]).
pub(crate) struct ProvenRenewal {
    /// What the request does to the actor's `user` namespace.
    pub(crate) change: UserNamespaceChange,
    /// The claims the device's blob authenticated; none without one.
    pub(crate) device: Vec<Attribute>,
    /// The claims the user's blob authenticated; none without one.
    pub(crate) user: Vec<Attribute>,
}

impl ConnectionControl {
    /// Prove a `reauthorize` request on `actor`, the live actor at `zpr_addr`,
    /// under one policy: who asks, what the blobs do to the actor
    /// ([classify_user_namespace_change]), and every blob. A login's nonce is
    /// left in `nonce`, reserved, whatever the outcome.
    ///
    /// ## Errors
    /// Request-shape problems are `ParamError`, credential failures `AuthError`
    /// or the code of the blob's arm ([Self::reauthorize_actor_as]).
    #[allow(clippy::too_many_arguments)]
    async fn prove_renewal<'a>(
        &'a self,
        asm: &Assembly,
        psnap: &PolicySnapshot,
        actor: &Actor,
        zpr_addr: &IpAddr,
        connect_via: &IpAddr,
        caller_session: Option<&str>,
        device_blob: Option<&SelfSignedBlob>,
        user_blob: Option<&OidcBlob>,
        nonce: &mut Option<Reservation<'a>>,
    ) -> (result: Result<ProvenRenewal, ServiceError>)
        ensures
            // The caller may ask, the change is one it may make, and the blobs prove it.
            result matches Ok(proven) ==> may_ask(*actor, *zpr_addr, *connect_via, text_of(caller_session))
                && rightly_proven(proven, *actor, *psnap, *zpr_addr, *connect_via, device_blob, user_blob, *final(nonce)),
    {
        // A node's own actor carries no `zpr.connect_via` (it connected over
        // VS-API, not through a dock); the calling node renewing ITSELF is
        // bound by the node session that carries this call (zl-zipline#232).
        let self_renewal = is_self_renewal(actor, zpr_addr, connect_via);
        if self_renewal {
            // A node renewing ITSELF must do so from its current handle (#63
            // review): a handle minted under an earlier session that passed the
            // liveness gate just before a reconnect must not act on the actor of
            // the new session -- e.g. log out a user the new session logged in.
            let current = match caller_session {
                Some(session) => holds_value(actor, key::SESSION, session),
                None => false,
            };
            if !current {
                return Err(conn_log::renewal_refused("the calling handle's session is not the node's current one"));
            }
        } else if !docks_at(actor, connect_via) {
            // The renewal target must be admitted through the calling node.
            return Err(param_error("actor is not connected via the calling node"));
        }

        // Exact-set rule (K3), on CREDENTIAL-BACKED authorities only: the
        // namespaces the blobs renew must equal the namespaces the actor
        // holds a renewable credential arm for — every credential is
        // re-proved, none silently dropped, none invented. A subset or
        // superset is a caller bug. A `user.zpr.authority` synthesized from
        // trusted-service enrichment ([derive_user_authority]) is excluded
        // (PR #40 review, Codex P1): the device never presented an OIDC
        // credential — the authority names a file or attribute-service store, not an OIDC
        // provider — so demanding a user blob for it would make the actor's
        // only valid renewal (its SS blob) permanently rejected after a
        // policy update. Such authorities are recreated by re-enrichment
        // once the credential-backed identity renews.
        let user_authority = actor.get_attribute(key::USER_AUTHORITY);
        let (backed, unknown) = match login_authority(psnap, actor) {
            Some(provider) => (true, !freshness_of(asm).claims_are_fresh(zpr_addr, provider)),
            None => (false, false),
        };
        let Some(change) = classify_user_namespace_change(
            device_blob.is_some(),
            user_blob.is_some(),
            actor.get_attribute(key::DEVICE_AUTHORITY).is_some(),
            backed,
            user_authority.is_some(),
            unknown,
            self_renewal,
        ) else {
            return Err(param_error("reauthorize blobs must cover exactly the actor's credential-backed namespaces"));
        };

        // A login takes its nonce as soon as the request is classified, before
        // either credential arm runs (#63 review): a login that then fails on
        // its device proof or its token cannot retry the same nonce (the
        // caller spends it at that verdict).
        let login = matches!(change, UserNamespaceChange::Gain);
        if login {
            if let Some(blob) = user_blob {
                *nonce = Some(self.consume_login_nonce(actor, zpr_addr, blob.nonce.as_str())?);
            }
        }

        let device = match device_blob {
            Some(blob) => self.reauthenticate_ss_blob(asm, psnap, actor, blob)?,
            None => Vec::new(),
        };
        let user = match user_blob {
            Some(blob) => {
                before_validation(zpr_addr).await;
                let validated = if login {
                    // A login (its nonce already reserved above): validate exactly as
                    // the connect arm does; its nonce check binds the token to the
                    // visa-service nonce.
                    authenticate_user(self, psnap, blob).await
                } else {
                    self.reauthenticate_oidc_blob(psnap, freshness_of(asm), actor, blob).await
                };
                match validated {
                    Ok(claims) => claims,
                    Err(why) => return Err(superseded_or(asm, psnap, why)),
                }
            }
            None => Vec::new(),
        };
        Ok(ProvenRenewal { change, device, user })
    }

    /// Reserve a node's login nonce for a `user` namespace gain on its own
    /// actor (zl-zipline#232). The nonce must have been issued by
    /// [LoginNonceStore::mint] to exactly this actor in its current VS-API
    /// session (`zpr.session`) and be unexpired. A nonce that fails this is
    /// spent at once, and one another login holds is refused and left to it;
    /// one that passes is reserved for the caller to spend ([Reservation]).
    /// Every failure is the generic `AuthError` -- a probing caller learns
    /// only "rejected"; the reason goes to the log.
    fn consume_login_nonce(
        &self,
        actor: &Actor,
        zpr_addr: &IpAddr,
        nonce: &str,
    ) -> (result: Result<Reservation<'_>, ServiceError>)
        ensures
            // The visa service issued the nonce to this actor in its current session; it was free and unexpired, and is now held.
            result matches Ok(reserved) ==> login_nonce_held(reserved, *actor, *zpr_addr, nonce@),
    {
        let session = match actor.get_attribute(key::SESSION) {
            Some(attr) if attr.get_value().len() == 1 => attr.get_value()[0].as_str(),
            _ => return Err(conn_log::renewal_refused("the actor has no VS-API session generation")),
        };
        let now = SystemTime::now();
        match login_nonces(self).consume(nonce, *zpr_addr, session, now) {
            Some(reserved) => {
                proof { assert(clock_read(instant(now)) && holds_only(attrs(*actor), key::SESSION@, session@)); }
                Ok(reserved)
            }
            None => Err(conn_log::renewal_refused("the login's nonce was not issued to this actor session, expired, or is already used")),
        }
    }
}

/// The identity provider whose login gave the actor its user authority, if
/// policy still declares it.
fn login_authority<'a>(psnap: &PolicySnapshot, actor: &'a Actor) -> (provider: Option<&'a str>)
    ensures text_of(provider) == login_backing(*psnap, attrs(*actor)),
{
    match actor.get_attribute(key::USER_AUTHORITY) {
        Some(attr) if attr.get_value().len() == 1 && is_login_service(psnap, attr.get_value()[0].as_str()) => {
            Some(attr.get_value()[0].as_str())
        }
        _ => None,
    }
}

/// Whether the actor docks at the node `via`.
fn docks_at(actor: &Actor, via: &IpAddr) -> (docks: bool)
    ensures docks == docks_via(attrs(*actor), *via),
{
    match actor.get_attribute(key::CONNECT_VIA) {
        Some(attr) if attr.get_value().len() == 1 => {
            matches!(parse_address(attr.get_value()[0].as_str()), Some(dock) if dock == *via)
        }
        _ => false,
    }
}

/// The service's freshness state.
// TRUSTED: returns a field.
#[verifier::external_body]
fn freshness_of(asm: &Assembly) -> &crate::freshness::Freshness {
    &asm.freshness
}

/// The login nonces outstanding.
// TRUSTED: returns a field.
#[verifier::external_body]
fn login_nonces(cc: &ConnectionControl) -> &LoginNonceStore {
    &cc.login_nonces
}

/// Where a gated test waits before a login token is validated, and installs a
/// policy meanwhile (zl-zipline#247). Does nothing in a release.
// TRUSTED: changes nothing the proofs mention.
#[verifier::external_body]
async fn before_validation(_zpr_addr: &IpAddr) {
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        _zpr_addr,
        crate::visareq_worker::race_gate::Point::BeforeReauthValidation,
    )
    .await;
}

/// `why`, or the error that has the node retry if an install superseded the
/// policy the token was validated under.
// TRUSTED: picks one of two errors, which no proof tells apart.
#[verifier::external_body]
fn superseded_or(asm: &Assembly, psnap: &PolicySnapshot, why: ServiceError) -> ServiceError {
    if policy_superseded(asm, psnap) { policy_moved_error() } else { why }
}

/// The error for a request that has the wrong shape.
// TRUSTED: builds the error, whose text no proof depends on.
#[verifier::external_body]
fn param_error(why: &str) -> ServiceError {
    ApiResponseError::new_code_msg(ErrorCode::ParamError, why).into()
}

} // verus!

impl ConnectionControl {
    /// The whole VSAPI `reauthorize` operation (zipline#43, widened by
    /// zipline#120 to contract K3): resolve the live actor behind `zpr_addr`,
    /// renew EVERY authority it holds — one blob per namespace, the namespace
    /// set exactly equal to the actor's `zpr.authority` namespaces — re-run
    /// policy under the same pinned snapshot (stamping the current
    /// `zpr.vinst`), and persist the renewed actor, its ZPR address
    /// unchanged. The SS (bootstrap RSA) arm is
    /// [Self::reauthenticate_ss_blob]; the OIDC arm is
    /// [Self::reauthenticate_oidc_blob].
    ///
    /// Request-shape problems (no blobs, duplicate namespace, namespace set ≠
    /// the actor's authorities, unknown address, wrong calling node) are
    /// caller bugs and reject `ParamError` with explicit text; credential and
    /// session-binding failures come back from the blob arms as
    /// `AuthError`/Contract-2 codes, deliberately indistinguishable to a
    /// probing caller.
    ///
    /// **A node renewing its own actor** (zl-zipline#232, vs.capnp
    /// "Re-Authorization") is the one exception to the exact-set rule: it may
    /// gain the `user` namespace (log a user in) with an OIDC blob whose
    /// nonce is an unexpired, unused login nonce this visa service issued to
    /// that actor in its current VS-API session, or drop it (log out) by
    /// omitting the OIDC blob. The `device` blob is mandatory either way.
    /// After a gain or drop every live visa is re-checked.
    ///
    /// `caller_session` is the VS-API session generation (`zpr.session`) the
    /// calling handle was minted under; a node's renewal of its own actor is
    /// refused unless it is the actor's current one.
    ///
    /// `id` is the operation's identity: the node names it (`opId`), so its
    /// retry is answered from the outcome record (vsapi_worker's
    /// `reauthorize`).
    ///
    /// A login's nonce is spent once the request reaches a verdict or is
    /// handed to the journal, and handed back only if the call is cancelled
    /// before either ([crate::login_nonce]), so a node whose call timed out
    /// can retry the same login.
    pub(crate) async fn reauthorize_actor_as(
        &self,
        id: crate::journal::OpId,
        asm: Arc<Assembly>,
        zpr_addr: IpAddr,
        blobs: Vec<AuthBlob>,
        connect_via: &IpAddr,
        caller_session: Option<&str>,
    ) -> Result<Actor, ServiceError> {
        let mut nonce = None;
        let reauthorized = self
            .reauthorize_reserving(
                id,
                asm,
                zpr_addr,
                blobs,
                connect_via,
                caller_session,
                &mut nonce,
            )
            .await;
        // Returned, so a verdict was reached: a nonce still reserved (the
        // request was refused before its handover) is spent. A cancelled
        // call never gets here, and the reservation's drop hands it back.
        if let Some(reserved) = nonce {
            reserved.spend();
        }
        reauthorized
    }

    /// [Self::reauthorize_actor_as], leaving a login's reserved nonce in
    /// `nonce` until it hands the request to the journal, which spends it.
    #[allow(clippy::too_many_arguments)]
    async fn reauthorize_reserving<'a>(
        &'a self,
        id: crate::journal::OpId,
        asm: Arc<Assembly>,
        zpr_addr: IpAddr,
        blobs: Vec<AuthBlob>,
        connect_via: &IpAddr,
        caller_session: Option<&str>,
        nonce: &mut Option<Reservation<'a>>,
    ) -> Result<Actor, ServiceError> {
        let (device_blob, user_blob) = blobs_by_namespace(blobs)?;

        // The preparation -- classifying the request, validating the blobs
        // and the policy re-run with its trusted-service fetch -- reads the
        // actor from the image, which only the journal's applier writes, a
        // whole actor at a time, and takes no lock, so a policy install never
        // waits on an attribute service (zl-zipline#247). The operation's
        // plan rechecks that the actor is still the one prepared from and
        // refuses to commit over one that changed meanwhile, so the
        // classification below still describes the actor that gets replaced.
        // A refresh result that lands on the actor meanwhile makes the recheck
        // refuse a login or renewal, which the node retries; a logout never
        // refuses on a changed actor.
        //
        // The validations of the claims the actor holds from each
        // credential-borne service are read before the actor: the claims a
        // renewal carries over from a provider it does not renew are judged
        // at them (`crate::freshness::Enrichment::vouched`).
        let vouched = asm.freshness.validations(&zpr_addr);
        let loaded = asm.actor_mgr.get_actor_by_zpr_addr(&zpr_addr).await?;

        // The renewal target must be a live actor. An unknown address is a
        // protocol error, not a credential rejection.
        let Some(actor) = loaded else {
            return Err(ApiResponseError::new_code_msg(
                ErrorCode::ParamError,
                "no live actor at the given zpr address",
            )
            .into());
        };
        let self_renewal = is_self_renewal(&actor, &zpr_addr, connect_via);

        // One coherent policy view for the whole renewal (PR #6 review):
        // blob validation and re-authorization read this snapshot, so a
        // concurrent policy update cannot admit a credential under one
        // revision and authorize it under another.
        // The fetch's position is read first: the renewal's credentials and
        // its trusted-service fetch are as of it (`crate::freshness`).
        let fetched_at = asm.journal.applied();
        let psnap = asm.policy_mgr.get_current_snapshot();

        let proven = self
            .prove_renewal(
                &asm,
                &psnap,
                &actor,
                &zpr_addr,
                connect_via,
                caller_session,
                device_blob.as_ref(),
                user_blob.as_ref(),
                nonce,
            )
            .await?;
        let user_change = proven.change;
        let mut outcomes = proven.device;
        outcomes.extend(proven.user);

        // Rebuild the authenticated claim set: everything the actor already
        // carries, minus what policy re-stamps ([key::ROLE], [key::SERVICES],
        // [key::VINST], [key::CONFIG_ID]) and minus what each renewing arm
        // replaces. For a provider-backed arm (OIDC) that is EVERY attribute
        // the provider previously vouched for — by source, not just the keys
        // the renewal re-asserts (PR #19 review): a refreshed token may omit
        // a formerly mapped claim (e.g. `email_verified` flips false, so
        // `user.email` is no longer admitted); the stale source-stamped
        // attribute must not survive into policy evaluation. The SS arm
        // vends fixed internal-source attributes (the bootstrap device
        // authority and the CN), so for it the outcome's keys ARE the
        // complete prior set, and subtracting them is what re-stamps
        // `device.zpr.authority` with a fresh far-future expiry (zipline#120).
        // The ZPR address rides along as an authenticated claim — the VS
        // assigned it at connect, and reauth never re-allocates it.
        let renewed_sources: Vec<String> = outcomes
            .iter()
            .map(|a| a.get_source().to_string())
            .filter(|s| s != libeval::attribute::SOURCE_ZPR)
            .collect();
        let renewed_keys: Vec<&str> = outcomes.iter().map(|a| a.get_key()).collect();
        //
        // A logout (Drop) carries over ONLY internal-source attributes and
        // nothing in the `user.` namespace: a trusted service may have vended
        // `user.*` attributes keyed on the dropped subject under its own
        // source, and those must not survive. The policy re-run below
        // re-fetches every trusted-service attribute from the remaining
        // (device) identities, exactly as a fresh device-only connect does.
        let dropping_user = user_change == UserNamespaceChange::Drop;
        let mut authd_claims: Vec<Attribute> = actor
            .attrs_iter()
            .filter(|a| {
                !renewed_sources.contains(&a.get_source().to_string())
                    && !renewed_keys.contains(&a.get_key())
                    && !key::POLICY_STAMPED.contains(&a.get_key())
                    && (!dropping_user || survives_logout(a))
            })
            .cloned()
            .collect();
        authd_claims.extend(outcomes);

        // Re-run policy under the same snapshot: a policy change since
        // connect is applied now, exactly as on a fresh connect. An
        // evaluation denial is "login good, endpoint no longer admitted" and
        // surfaces as PolicyDenied so the caller can tell it from a
        // credential rejection; everything else keeps its classification.
        // `renewal_of` carries the proven session address: this caller loaded
        // the live actor at `zpr_addr` and re-validated its session blob
        // above, which is what authorizes re-accepting an occupied address
        // (PR #33 review, P1).
        let endpoint_cn = actor.get_cn().unwrap_or_default().to_string();
        // Test seam (zl-zipline#247): a gated test parks here, before the
        // trusted-service fetch, and changes state meanwhile. Compiled out of
        // release.
        #[cfg(test)]
        crate::visareq_worker::race_gate::pause_if_gated(
            &zpr_addr,
            crate::visareq_worker::race_gate::Point::BeforeReauthEnrichment,
        )
        .await;
        // The policy re-run enriches the actor from its anchors
        // ([crate::trusted_services::enrich]): nothing a queryable service
        // vended is carried over into it.
        let reauthorized = match self
            .approve_endpoint(
                &asm,
                &psnap,
                &endpoint_cn,
                Vec::new(),
                authd_claims,
                0,
                fetched_at,
            )
            .await
        {
            Ok(approved) => {
                let enrichment = approved.enrichment.clone();
                Self::assign(&asm, approved, &endpoint_cn, Some(zpr_addr))
                    .await
                    .map(|renewed| (renewed, enrichment))
            }
            Err(e) => Err(e),
        };
        // `None` when a logout persists without re-enrichment (below); the
        // trusted-service attributes it dropped must then be re-fetched.
        let (mut renewed, mut enrichment) = match reauthorized {
            Ok((renewed, enrichment)) => (renewed, Some(enrichment)),
            // A logout must not depend on the policy re-run (#63 review): if
            // it fails -- a trusted service is down, say -- persist the
            // loaded actor with its user namespace removed instead of leaving
            // the login in place for the outage. This only removes privilege,
            // and the device proof has already been checked.
            Err(e) if dropping_user => {
                warn!(target: CC, "logout of {zpr_addr}: policy re-run failed ({e}); persisting the logout without re-enrichment");
                (logout_without_reauthorization(&actor, psnap.policy()), None)
            }
            // An install landed while the policy re-ran (#247: the re-run
            // holds no lock), so its failure may be the superseded policy's,
            // e.g. a trusted service the install replaced: retry under the
            // new policy, as the commit-time recheck would have asked.
            Err(_) if policy_superseded(&asm, &psnap) => return Err(policy_moved_error()),
            Err(e) => return Err(Self::classify_reauth_policy_error(e)),
        };

        // A node's role is fixed at connect, as on the attribute-refresh path
        // (`actor_attributes::restamp_services`). If the policy re-run no
        // longer matches a node join policy -- e.g. the only one now requires
        // the user attribute this logout drops -- keep the node role and grant
        // only the services a node would get, instead of failing on a role
        // change and leaving the login in place (#63 review).
        if self_renewal && !renewed.is_node() {
            renewed.add_attribute(
                Attribute::builder(key::ROLE)
                    .expires_in(libeval::attribute::NEVER_EXPIRES)
                    .value(libeval::attribute::ROLE_NODE),
            )?;
            let claims: Vec<Attribute> = renewed
                .attrs_iter()
                .filter(|a| !key::POLICY_STAMPED.contains(&a.get_key()))
                .cloned()
                .collect();
            renewed.set_services(psnap.policy().join_services_for_role(&claims, true));
        }

        // Invariant, not policy: reauth renews credentials in place. The
        // address was passed through as an authenticated claim, so this can
        // only trip if authorize_connection changes shape underneath us.
        if renewed.get_zpr_addr() != Some(&zpr_addr) {
            return Err(ServiceError::Internal(
                "reauthorize must not change the actor's zpr address".into(),
            ));
        }

        // The commit, on the journal's applier (zl-zipline#357). Its plan
        // requires the stored actor to be the one loaded (same session,
        // nothing else changed), and for a node renewing its own actor the
        // policy generation to be the one this renewal was authorized under
        // (#63 review audit, zl-zipline#247, zl-zipline#322). A login or
        // renewal over a changed actor or a moved generation is refused
        // (retry under the new state); a logout is never refused, which would
        // leave the login in place: the plan reduces the actor now stored
        // under the current policy. The plan re-mints the identity token of
        // the actor it writes, and revokes in the same commit the actor's
        // visas the new actor no longer allows.
        // What the renewal enriched, and the credential-borne services whose
        // claims it renewed: the claims of one it did not renew are carried
        // over, validated when they were. A logout without re-enrichment
        // enriched nothing.
        if let Some(enrichment) = enrichment.as_mut() {
            enrichment
                .credentials
                .retain(|source| renewed_sources.contains(source));
            enrichment.vouched = vouched;
        }
        let request = crate::journal::Reauthorize::new(
            actor,
            renewed,
            self_renewal.then(|| psnap.vinst()),
            dropping_user,
            enrichment,
            user_change != UserNamespaceChange::Keep,
            self.ident.clone(),
        );
        let renewed =
            match crate::journal::reauthorize(&asm, id, request, *connect_via, nonce.take()).await?
            {
                Ok(renewed) => renewed,
                Err(outcome) => {
                    info!(target: CC, "reauthorize of {zpr_addr} refused: {outcome:?}");
                    return Err(reauthorize_refusal(outcome));
                }
            };

        // Test seam (zl-zipline#289): a gated test parks here, right after the
        // write, and cancels the RPC. Compiled out of release.
        #[cfg(test)]
        crate::visareq_worker::race_gate::pause_if_gated(
            &zpr_addr,
            crate::visareq_worker::race_gate::Point::AfterActorWrite,
        )
        .await;

        Ok(renewed)
    }

    /// [Self::reauthorize_actor_as] under a new identity: a request whose
    /// retry the test does not exercise.
    #[cfg(test)]
    pub(crate) async fn reauthorize_actor(
        &self,
        asm: Arc<Assembly>,
        zpr_addr: IpAddr,
        blobs: Vec<AuthBlob>,
        connect_via: &IpAddr,
        caller_session: Option<&str>,
    ) -> Result<Actor, ServiceError> {
        self.reauthorize_actor_as(
            crate::journal::OpId::mint(),
            asm,
            zpr_addr,
            blobs,
            connect_via,
            caller_session,
        )
        .await
    }

    /// Classify an `authorize_connection` failure on the REAUTH path for the
    /// wire (zipline#43 acceptance): a policy-evaluation denial means the
    /// login is still good but the endpoint is no longer admitted, and
    /// surfaces as `PolicyDenied` so the caller can tell it from a credential
    /// rejection (`AuthError`). Every other failure — trusted-service
    /// lookups, stores, internals — passes through with its existing
    /// classification. The connect path is deliberately not routed through
    /// this: there a no-join-policy login still connects (#227), so the
    /// evaluation errors this maps simply do not reach its callers.
    fn classify_reauth_policy_error(err: ServiceError) -> ServiceError {
        match err {
            ServiceError::Eval(e) => {
                info!(target: CC, "reauth denied by policy evaluation: {e}");
                ApiResponseError::new_code_msg(ErrorCode::PolicyDenied, "policy denied").into()
            }
            other => other,
        }
    }

    /// Refuse a bootstrap CN on the administrative denylist (zipline#136),
    /// early: on every bootstrap authentication path -- adapter connect, node
    /// connect, SS renewal -- before the signature work and the policy key
    /// lookup, so a revoked key is refused even while a stale policy still
    /// carries it. The denylist is held in memory, so this reads no store.
    /// It is not what decides: an add can land after this check, and the
    /// operation's plan checks the denylist again on the journal's applier,
    /// where adds are ordered against admissions (`journal::denylist`).
    fn check_bootstrap_denylist(asm: &Assembly, cn: &str) -> Result<(), ServiceError> {
        if asm.denylist.contains(cn) {
            info!(target: CC, "bootstrap authentication refused: cn {cn} is administratively revoked (zipline#136)");
            return Err(ServiceError::AuthenticationFailed("not authorized".into()));
        }
        Ok(())
    }
}

verus! {

impl ConnectionControl {
    /// Perform authentication of an adapter or a node by its self-signed blob, then run through policy.
    /// `unauthed_claims` - must include CN. `connection` - what the visa service saw of the connection itself.
    async fn authenticate_zpr_entity_rsa(
        &self,
        asm: Arc<Assembly>,
        ssb: &SelfSignedBlob,
        unauthd_claims: Vec<Attribute>,
        connection: Vec<Attribute>,
        dock_interface: u8,
    ) -> (result: Result<Approved, ServiceError>)
        requires
            // The caller adds nothing that needs a proof: only where and how the peer is connected.
            forall|i: int| 0 <= i < connection@.len() ==> is_connection_claim(#[trigger] connection@[i]),
        ensures
            // The blob proves who the actor is, and policy admits it on what it proves.
            result matches Ok(approved) ==> may_join(approved.actor, seq![AuthBlob::SS(*ssb)], unauthd_claims@),
    {
        // a) is the auth correct (check policy for CN, check sig.)
        // b) is connection allowed by policy?
        //
        // Note that (b) is also needed for the AC type auth.

        // The fetch's position, read before the policy and its trusted
        // services are: every operation it covers is applied, an install's
        // published stores included (`crate::freshness`).
        let fetched_at = applied(&asm);
        // One coherent policy view for validation and authorization (PR #6 review).
        let psnap = current_snapshot(&asm);
        let policy = psnap.policy_arc();
        let proven = authenticate_device(self, &asm, &policy, ssb, unauthd_claims.as_slice())?;
        let mut authd_claims = connection;
        push_claims(&mut authd_claims, proven.as_slice());
        let ghost blobs = seq![AuthBlob::SS(*ssb)];
        let ghost (authenticated, claimed) = (authd_claims@, unauthd_claims@);
        proof {
            assert(blobs[0] == AuthBlob::SS(*ssb));
            lemma_device_claims(psnap, blobs, 0, *ssb, connection@, proven@);
        }

        // Ok checks out -- now run through policy.
        let approved = self.approve_endpoint(
            &asm, &psnap, ssb.cn.as_str(), unauthd_claims, authd_claims, dock_interface, fetched_at,
        ).await?;
        let mut actor = approved.actor;
        let ghost admitted = actor;
        // The visa service's own token gets the VS expiration. A 4 hour token would expire its
        // own authentication and it would start denying its own visas.
        stamp_ident(self, &mut actor, ssb.cn.as_str())?;
        proof { lemma_identified(actor, admitted, psnap, blobs, authenticated, claimed); }
        Ok(Approved { actor, addr_source: approved.addr_source, enrichment: approved.enrichment })
    }
}

/// Authenticate a device by its self-signed blob: its bootstrap key is not
/// revoked, and signed the blob. Returns the claims the blob authenticates: the
/// device authority, and the CN ([ConnectionControl::authenticate_ss_blob]).
///
/// Built-in RSA verification is the device authority (OIDC.md: the
/// `<ns>.zpr.authority` invariant).
fn authenticate_device(
    cc: &ConnectionControl,
    asm: &Assembly,
    policy: &Policy,
    ssb: &SelfSignedBlob,
    unauthd_claims: &[Attribute],
) -> (result: Result<Vec<Attribute>, ServiceError>)
    ensures
        // The CN's key is not on the denylist, and signed the blob within the clock skew of now.
        result is Ok ==> not_denylisted(ssb.cn@)
            && exists|now: int| #[trigger] clock_read(now) && device_proven(*policy, *ssb, now),
        result matches Ok(claims) ==> claims@.len() == 2 && is_device_authority(claims@[0]) && is_cn_claim(claims@[1], ssb.cn@),
{
    // A revoked bootstrap root never authenticates, even while a stale
    // policy still carries the key (zipline#136). Checked before signature
    // work: the credential is administratively dead.
    not_revoked(asm, ssb.cn.as_str())?;
    let now = SystemTime::now();
    let cn = cc.authenticate_ss_blob_at(policy, ssb, unauthd_claims, now)?;
    let mut claims = vec![device_authority()];
    push_claims(&mut claims, cn.as_slice());
    Ok(claims)
}

/// The device authority that a bootstrap authentication gives. It does not
/// expire (zipline#119).
// TRUSTED: builds the attribute from constants; test_device_authority checks it.
#[verifier::external_body]
fn device_authority() -> (claim: Attribute)
    ensures is_device_authority(claim),
{
    Attribute::builder(key::DEVICE_AUTHORITY)
        .expires_in(bootstrap_authority_expiration())
        .value(key::AUTHORITY_METHOD_BOOTSTRAP)
}

/// Refuse a CN on the denylist ([ConnectionControl::check_bootstrap_denylist]).
// TRUSTED: looks the CN up in the denylist held in memory; the contract only names the answer.
#[verifier::external_body]
fn not_revoked(asm: &Assembly, cn: &str) -> (result: Result<(), ServiceError>)
    ensures result is Ok ==> not_denylisted(cn@),
{
    ConnectionControl::check_bootstrap_denylist(asm, cn)
}

/// Authenticate a user by a login ([ConnectionControl::authenticate_oidc_blob]).
/// Returns the claims the login authenticates.
// TRUSTED: the JWT library checks the token's signature, issuer, audience and expiry, and `validate_id_token` its nonce;
// their tests are in oidc/. The claims come from the token by the provider's mapping, and policy maps none to a CN or an
// authority (test_reserved_attributes_are_refused); the user authority names the provider itself.
#[verifier::external_body]
async fn authenticate_user(cc: &ConnectionControl, psnap: &PolicySnapshot, blob: &OidcBlob) -> (result: Result<Vec<Attribute>, ServiceError>)
    ensures
        result is Ok ==> exists|service: Seq<char>| login_proven(*psnap, *blob, service),
        result matches Ok(claims) ==> forall|i: int| 0 <= i < claims@.len() ==> login_claim(*psnap, *blob, #[trigger] claims@[i]),
{
    cc.authenticate_oidc_blob(psnap, blob).await
}

/// Put the identity token on the actor ([IdentIssuer::stamp]).
// TRUSTED: signs a token, adds it as one attribute and puts its key first; test_stamp_ident checks it.
#[verifier::external_body]
fn stamp_ident(cc: &ConnectionControl, actor: &mut Actor, cn: &str) -> (result: Result<(), ServiceError>)
    ensures result is Ok ==> is_stamped(*final(actor), *old(actor)),
{
    cc.ident.stamp(actor, cn)
}

/// The policy in force with its trusted services.
// TRUSTED: returns what the policy manager has; the contract only names what was read.
#[verifier::external_body]
fn current_snapshot(asm: &Assembly) -> (psnap: PolicySnapshot)
    ensures in_force(snapshot_policy(psnap)),
{
    asm.policy_mgr.get_current_snapshot()
}

/// The position the journal has applied.
// TRUSTED: returns a number; no contract mentions it.
#[verifier::external_body]
fn applied(asm: &Assembly) -> u64 {
    asm.journal.applied()
}

/// What the visa service sees of an adapter's connection: where it docks, its
/// substrate address and its A2A public key, if that is usable.
// TRUSTED: builds the claims under constant keys; test_connection_claims checks them.
#[verifier::external_body]
fn adapter_connection(req: &ConnectRequest, connect_via: &IpAddr) -> (claims: Vec<Attribute>)
    ensures forall|i: int| 0 <= i < claims@.len() ==> is_connection_claim(#[trigger] claims@[i]),
{
    let mut claims = vec![
        Attribute::builder(key::CONNECT_VIA).value(connect_via.to_string()),
        Attribute::builder(key::SUBSTRATE_ADDR).value(req.substrate_addr.to_string()),
    ];
    match a2a_dh_pubkey_claim(&req.a2a_dh_public_key) {
        Some(attr) => claims.push(attr),
        None => warn!(target: CC, "adapter via {connect_via} sent no usable A2A DH public key"),
    }
    claims
}

/// What the visa service knows of a node's connection: its substrate address, if
/// known ([substrate_addr_for]), and its A2A public key, if that is usable.
///
/// ## Errors
/// The stored address can't be read.
// TRUSTED: builds the claims under constant keys; test_connection_claims checks them.
#[verifier::external_body]
async fn node_connection(asm: &Assembly, addr: &IpAddr, cn: &str, a2a_dh_pubkey: Option<&PublicKey>) -> (result: Result<Vec<Attribute>, ServiceError>)
    ensures result matches Ok(claims) ==> forall|i: int| 0 <= i < claims@.len() ==> is_connection_claim(#[trigger] claims@[i]),
{
    let mut claims = Vec::new();
    if let Some(substrate_addr) = substrate_addr_for(asm, addr).await? {
        claims.push(Attribute::builder(key::SUBSTRATE_ADDR).value(substrate_addr.to_string()));
    }
    match a2a_dh_pubkey.and_then(a2a_dh_pubkey_claim) {
        Some(attr) => claims.push(attr),
        None => warn!(target: CC, "node {cn} sent no usable A2A DH public key"),
    }
    Ok(claims)
}

/// What a node signed, as the blob an adapter would send.
// TRUSTED: copies its arguments into the fields.
#[verifier::external_body]
fn signed_blob(cn: &str, challenge: &[u8], timestamp: u64, signature: &[u8]) -> (blob: SelfSignedBlob)
    ensures is_blob_of(blob, cn@, challenge@, timestamp, signature@),
{
    SelfSignedBlob {
        alg: ChallengeAlg::RsaSha256Pkcs1v15,
        challenge: challenge.to_vec(),
        cn: cn.to_string(),
        timestamp,
        signature: signature.to_vec(),
    }
}

/// The claims the peer asserts, without those it may not make
/// ([scrub_adapter_claims]).
///
/// Only a device (self-signed) blob carries a CN, so only a connect that
/// presents one is required to claim it. A user-only login (OIDC blob, no
/// bootstrap key) has no device identity at all and the node sends no CN
/// claim for it; demanding one here would make user-only connects impossible.
/// The claim is unauthenticated either way -- it is the validated blob, not
/// the claim, that authenticates the CN.
// TRUSTED: no contract says anything of these claims: approval uses none of them but an address that a join policy pins.
#[verifier::external_body]
fn asserted_claims(blobs: &[AuthBlob], claims: Vec<Claim>) -> Result<Vec<Attribute>, ServiceError> {
    if blobs.iter().any(|blob| matches!(blob, AuthBlob::SS(_))) {
        check_required_claims(&claims, &[key::CN])?;
    }
    scrub_adapter_claims(claims)
}

/// Where a gated test waits once every blob is validated. Does nothing in a release.
// TRUSTED: changes nothing the proofs mention.
#[verifier::external_body]
async fn blobs_validated(_connect_via: &IpAddr) {
    #[cfg(test)]
    crate::visareq_worker::race_gate::pause_if_gated(
        _connect_via,
        crate::visareq_worker::race_gate::Point::BeforeConnectAuthorization,
    )
    .await;
}

// TRUSTED: builds the error, whose text no proof depends on.
#[verifier::external_body]
fn no_blob() -> ServiceError {
    ServiceError::Param("at least one auth blob is required".into())
}

// TRUSTED: builds the error, whose text no proof depends on.
#[verifier::external_body]
fn external_auth_unsupported() -> ServiceError {
    ServiceError::Internal("external auth not yet supported".into())
}

/// The error for a second blob that authenticates the same namespace.
// TRUSTED: builds the error, whose text no proof depends on.
#[verifier::external_body]
fn repeated(namespace: &str) -> ServiceError {
    ServiceError::Param(format!("duplicate {namespace} authentication"))
}

/// The error for a visa service adapter that isn't at the visa service's address.
// TRUSTED: builds the error, whose text no proof depends on.
#[verifier::external_body]
fn vs_elsewhere(claimed: Option<&IpAddr>, vs_addr: &IpAddr) -> ServiceError {
    ServiceError::AuthenticationFailed(format!(
        "visa service adapter claimed address {claimed:?}, expected {vs_addr}"
    ))
}

} // verus!

impl ConnectionControl {
    /// Use policy to authorize the connection request. Works for adapters and nodes.
    /// If successful you get an authorized Actor back.
    ///
    /// Is able to use the api=file Trusted service to fetch additional attributes.
    /// Eventually will query trusted services for additional actor attributes.
    ///
    /// Does not alter our actor databases.
    /// May take an IP address.
    ///
    /// Caller should set ROLE in unauthd_claims before calling.
    ///
    /// This does NOT add any authority attribute itself: the authentication path
    /// (blob arm) that verified the entity owns stamping the namespaced authority
    /// (e.g. [key::DEVICE_AUTHORITY] on the RSA bootstrap path). Whichever
    /// namespaced authorities are present are registered as identity attributes.
    ///
    /// An authenticated endpoint that matches no join policy is still authorized --
    /// it just gets no role and no services, so no communication policy admits it
    /// anywhere (#227). This holds for user (OIDC) logins too; see
    /// [EvalContext::approve_connection].
    async fn authorize_connection(
        &self,
        asm: Arc<Assembly>,
        psnap: &PolicySnapshot,
        endpoint_cn: &str,
        unauthd_claims: Vec<Attribute>,
        authd_claims: Vec<Attribute>,
        dock_interface: u8,
    ) -> Result<Actor, ServiceError> {
        // The caller loaded `psnap` before this read: an actor written from
        // this connect is unknown to an install published since, as it
        // should be. Only the visa service's own actor and tests come here.
        let fetched_at = asm.journal.applied();
        self.authorize_connection_impl(
            asm,
            psnap,
            endpoint_cn,
            unauthd_claims,
            authd_claims,
            dock_interface,
            None,
            fetched_at,
        )
        .await
    }

    /// As [Self::authorize_connection], but for the zipline#43 REAUTH path:
    /// `renewal_of` names the live address whose session the caller has
    /// already proven (blob re-validated, session anchors checked, actor
    /// loaded from that address). Only [Self::reauthorize_actor] may pass
    /// `Some` — it is what authorizes re-accepting an address that is
    /// occupied by its own holder. A fresh connect never proves a session,
    /// so it goes through [Self::authorize_connection] and gets `None`
    /// (PR #33 review, P1).
    #[allow(clippy::too_many_arguments)]
    async fn authorize_connection_impl(
        &self,
        asm: Arc<Assembly>,
        psnap: &PolicySnapshot,
        endpoint_cn: &str,
        unauthd_claims: Vec<Attribute>,
        authd_claims: Vec<Attribute>,
        dock_interface: u8,
        renewal_of: Option<IpAddr>,
        fetched_at: u64,
    ) -> Result<Actor, ServiceError> {
        let approved = self
            .approve_endpoint(
                &asm,
                psnap,
                endpoint_cn,
                unauthd_claims,
                authd_claims,
                dock_interface,
                fetched_at,
            )
            .await?;
        Self::assign(&asm, approved, endpoint_cn, renewal_of).await
    }
}

verus! {

impl ConnectionControl {
    /// The policy half of [Self::authorize_connection_impl]: query the trusted
    /// services and approve the endpoint, deciding every attribute but a pool
    /// address. The actor carries the address it was pinned, granted or
    /// re-authorized at, if any; [assign_address] decides whether it may have it.
    /// A node's join does that in its plan (`journal::join`); every other
    /// caller does it at once ([Self::assign]).
    async fn approve_endpoint(
        &self,
        asm: &Arc<Assembly>,
        psnap: &PolicySnapshot,
        endpoint_cn: &str,
        unauthd_claims: Vec<Attribute>,
        authd_claims: Vec<Attribute>,
        _dock_interface: u8,
        fetched_at: u64,
    ) -> (result: Result<Approved, ServiceError>)
        ensures
            // Policy admits the actor on exactly the authenticated claims and what the trusted services add to them.
            result matches Ok(approved) ==> rightly_admitted(approved.actor, *psnap, authd_claims@, unauthd_claims@),
    {
        // TODO: Check with our revocation tables.
        conn_log::revocation_unchecked();
        // Actor may be denied by CN -- we can detect that before calling into policy.
        // In the future actor may be denied if the credential associated with the auth service is revoked.

        // NOTE: the CN is deliberately NOT promoted to an authenticated claim here.
        // Classification is the caller's job: a path that verified the CN (e.g. an RSA
        // blob signature) pushes it into `authd_claims` itself, and a path that only
        // received a claimed CN leaves it unauthenticated. `endpoint_cn` is log-only.
        let policy = psnap.policy_arc();
        let config = version_claim(&policy);
        let mut given = authd_claims;
        given.push(config);

        // Only the anchors go into the approval beside what the enrichment
        // returns: nothing a queryable service vended before is carried over.
        let mut claims = anchors_of(psnap, given.as_slice());
        let ghost anchors = claims@;
        let enrichment = enrich_endpoint(psnap, claims.as_slice(), endpoint_cn, fetched_at).await?;
        push_claims(&mut claims, enrichment.attrs.as_slice());
        let ghost known = claims@;

        // zipline#102: the visa service's own address is fixed by configuration. It
        // cannot come from a policy pin (zipline#98 rejects pinning it) and a peer's
        // request is scrubbed unless pinned (zipline#97), so an endpoint whose
        // AUTHENTICATED CN is the visa service's is assigned that address here, as
        // an authenticated claim that approve_connection always commits. Only a
        // validated blob (or the VS authorizing itself) promotes the CN into
        // `authd_claims`, so a merely claimed `vs.zpr` gets nothing. The
        // re-authorization and range arms of [assign_address] then treat it like
        // any other pre-set address.
        let ghost mut own = Seq::<Attribute>::empty();
        if proves_vs(claims.as_slice()) && find_claim(claims.as_slice(), key::ZPR_ADDR).is_none() {
            let address = address_claim(&own_addr(asm));
            claims.push(address);
            proof { own = seq![address]; }
        }
        proof { assert(claims@ =~= known + own); }

        // TODO: Need to go in to eval and fix the approve_connection logic w/respect to the ROLE claim.
        // We won't know a priori if this is a node or adapter. Though sometimes we do know it's a node.
        // Anyway, best to let VS sort it out and do not do it in libeval.
        let ectx = EvalContext::new(policy);
        let mut actor = match ectx.approve_connection(Some(claims.as_slice()), Some(unauthd_claims.as_slice())) {
            Ok(approved) => approved,
            Err(e) => return Err(not_approved(endpoint_cn, e)),
        };
        let ghost approved = actor;
        let ghost now = choose|now: int| #[trigger] clock_read(now) && rightly_approved(
            approved, snapshot_policy(*psnap), claims@, addresses_among(unauthd_claims@), now);

        // zipline#99 (A3): a trusted service may grant the device's requested ZPR
        // address by vending an authenticated `device.zpr_addr` attribute. Promote
        // the grant to the requested `zpr.addr` HERE, so that [assign_address] checks
        // it exactly like a pin (in range, not the VS, outside the pools, unheld). Only
        // authenticated attributes are read here, so a peer cannot steer its own
        // address by claiming a grant. `addr_source` tells the log/error lines apart:
        // a rejected pin reads "static", a rejected grant reads "granted" (operator
        // answer on the plan, Q2).
        let mut addr_source = "static";
        if let Some((text, granted)) = granted_address(claims.as_slice(), endpoint_cn)? {
            match actor.get_zpr_addr().copied() {
                // Two sources both claim to own the address decision: a policy
                // pin that survived the join (zipline#97) and a trusted-service
                // grant that disagrees with it. That is an operator error, not a
                // tiebreak to invent — reject naming both.
                Some(pinned) if pinned != granted => {
                    return Err(grant_disagrees(endpoint_cn, &granted, &pinned));
                }
                // The grant agrees with the pre-set address: redundant, not an
                // error. The address keeps its original (static/pin) source.
                Some(_) => conn_log::grant_agrees(endpoint_cn, &granted),
                None => {
                    proof {
                        // Without a cached address it has no address attribute: one that isn't an address isn't committed.
                        lemma_no_address(approved, snapshot_policy(*psnap), claims@, addresses_among(unauthd_claims@), now);
                    }
                    actor.add_attribute(stamp(key::ZPR_ADDR, text)).unwrap();
                    addr_source = "granted";
                    conn_log::grant_honored(endpoint_cn, &granted);
                    proof { assert(attrs(actor).remove(key::ZPR_ADDR@) =~= attrs(approved)); }
                }
            }
        }
        let ghost addressed = actor;

        // The blob arms own the authority: register whichever namespaced authority
        // attributes the authentication path stamped as identity attributes, rather
        // than adding a blanket one here (OIDC.md: the `<ns>.zpr.authority` invariant).
        if actor.get_attribute(key::DEVICE_AUTHORITY).is_some() {
            actor.add_identity_key(usize::MAX, key::DEVICE_AUTHORITY).unwrap();
            proof {
                assert(identity_keys(actor).last() == key::DEVICE_AUTHORITY@);
                assert(identity_keys(actor).contains(key::DEVICE_AUTHORITY@));
            }
        }
        let ghost with_device = identity_keys(actor);
        assert(attrs(actor).contains_key(key::DEVICE_AUTHORITY@) ==> with_device.contains(key::DEVICE_AUTHORITY@));
        if actor.get_attribute(key::USER_AUTHORITY).is_some() {
            actor.add_identity_key(usize::MAX, key::USER_AUTHORITY).unwrap();
            proof {
                assert(identity_keys(actor).last() == key::USER_AUTHORITY@);
                assert forall|k: Seq<char>| #[trigger] with_device.contains(k) implies identity_keys(actor).contains(k) by {
                    let i = choose|i: int| 0 <= i < with_device.len() && with_device[i] == k;
                    assert(identity_keys(actor)[i] == k);
                }
            }
        }
        proof {
            assert(claims@ == anchors + enrichment.attrs@ + own);
            assert(has_granted_address(actor, approved, claims@));
            assert(admitted_with(actor, *psnap, authd_claims@, unauthd_claims@, approved, config, enrichment.attrs@, own, now));
        }
        Ok(Approved { actor, addr_source, enrichment })
    }
}

/// The claim that records the policy's version.
fn version_claim(policy: &Policy) -> (claim: Attribute)
    ensures is_version_claim(claim, *policy),
{
    let version = match policy.get_version() {
        Some(version) => version,
        None => 0,
    };
    let text = version.to_string();
    proof { assert(is_number_text(version, text@)); }
    stamp(key::CONFIG_ID, text.as_str())
}

/// The anchors among the claims (`crate::freshness`): the visa service's own,
/// and those of a login.
fn anchors_of(psnap: &PolicySnapshot, claims: &[Attribute]) -> (anchors: Vec<Attribute>)
    ensures anchors@ == claims@.filter(|c: Attribute| is_anchor_claim(*psnap, c)),
{
    let mut anchors: Vec<Attribute> = Vec::new();
    let ghost is_one = |c: Attribute| is_anchor_claim(*psnap, c);
    proof { assert(anchors@ =~= claims@.take(0).filter(is_one)) by { reveal(Seq::filter); } }
    for i in 0..claims.len()
        invariant
            is_one == (|c: Attribute| is_anchor_claim(*psnap, c)),
            // The anchors among the claims looked at so far.
            anchors@ == claims@.take(i as int).filter(is_one),
    {
        proof { lemma_filter_step(claims@, i as int, is_one); }
        if claims[i].get_source() == "zpr" || is_login_service(psnap, claims[i].get_source()) {
            anchors.push(claims[i].clone());
        }
    }
    proof { assert(claims@.take(claims@.len() as int) =~= claims@); }
    anchors
}

/// Whether the snapshot's policy declares `source` as a service whose claims
/// come with a login.
// TRUSTED: compares the source with the services the snapshot holds; the contract only names the answer.
#[verifier::external_body]
fn is_login_service(psnap: &PolicySnapshot, source: &str) -> (declared: bool)
    ensures declared == login_service(*psnap, source@),
{
    is_credential_borne(psnap.trusted_services(), source)
}

/// The enrichment (`crate::trusted_services::enrich`): every queryable
/// trusted service is asked by the lookup identities of the actor's
/// anchors -- the *authenticated* claims that no queryable service
/// vended -- as (key, value) pairs so a source can tell a device CN from
/// a user subject. They are in hand before approve_connection runs and
/// before any ZPR address exists, which matters because the attributes
/// fetched here feed the join decision itself. It is stamped with
/// `fetched_at`, read before the policy snapshot was: the operation that
/// writes the actor records it (`crate::freshness`).
///
/// The snapshot's stores are asked, not the live ts_mgr list, so the
/// attributes feeding this join decision come from the same policy
/// revision the decision is evaluated under (PR #6 review). The stores
/// are shared Arcs, so an unchanged store carries the same
/// cached/admitted data either way.
///
/// ## Errors
/// A lookup failure is indeterminate, not "the actor has no such
/// attribute", and the two are indistinguishable once evaluation
/// starts: a join policy can be satisfied by a missing key. The
/// connection is refused rather than authorized against a partial claim
/// set, so a trusted-service outage blocks new connections.
// TRUSTED: asks every service, or none for the visa service's own actor, and fails if one does; the tests of `enrich`
// check this. No service returns a CN or an authority of its own accord: a policy that maps to one is refused
// (test_reserved_attributes_are_refused), and `enrich` derives a user authority only in the name of the service it asked
// (the `derive_tests`).
#[verifier::external_body]
async fn enrich_endpoint(
    psnap: &PolicySnapshot,
    anchors: &[Attribute],
    endpoint_cn: &str,
    fetched_at: u64,
) -> (result: Result<Enrichment, ServiceError>)
    ensures
        result matches Ok(enrichment) ==> vended_for(*psnap, anchors@, enrichment.attrs@)
            && forall|c: Attribute| #[trigger] enrichment.attrs@.contains(c) ==> may_vend(*psnap, c),
{
    let services = psnap.trusted_services();
    let keys = psnap.policy().lookup_identity_keys();
    let mut enrichment = enrich(services, &keys, anchors, fetched_at)
        .await
        .inspect_err(
            |e| error!(target: CC, "ts service attr lookup failed for actor {endpoint_cn}: {e}"),
        )?;
    // What every credential-borne service vouches for arrived with this
    // authentication, validated as of the same position.
    enrichment.credentials = services
        .iter()
        .filter(|service| service.lookup().is_none())
        .map(|service| service.get_source_id().to_string())
        .collect();
    Ok(enrichment)
}

/// Whether the claims prove that the endpoint is the visa service.
fn proves_vs(claims: &[Attribute]) -> (vs: bool)
    ensures vs == claims_vs(claims@),
{
    for i in 0..claims.len()
        invariant
            // None of the claims looked at so far does.
            forall|j: int| 0 <= j < i ==>
                !(attr_key(#[trigger] claims@[j]) == key::CN@ && has_text(attr_values(claims@[j]), config::VS_CN@)),
    {
        if claims[i].get_key() == key::CN && claims[i].value_has(config::VS_CN) {
            proof { assert(claims@.contains(claims@[i as int])); }
            return true;
        }
    }
    false
}

/// The claim that names the address.
// TRUSTED: writes the address as text, which reads back as the same address; test_address_claim checks it.
#[verifier::external_body]
fn address_claim(addr: &IpAddr) -> (claim: Attribute)
    ensures attr_key(claim) == key::ZPR_ADDR@, address_in(first_text(claim)) == Some(*addr),
{
    stamp(key::ZPR_ADDR, &addr.to_string())
}

/// The error for an endpoint that policy doesn't approve.
// TRUSTED: writes to the log and converts the error; no proof depends on either.
#[verifier::external_body]
fn not_approved(cn: &str, e: libeval::error::EvalError) -> ServiceError {
    info!(target: CC, "connection not approved for cn {cn}: {e}");
    e.into()
}

/// The address that the trusted services grant, and its text, if they grant one.
///
/// Read from the accumulated authenticated claims, not from the actor (PR #34
/// review, P1): the actor keeps one attribute per key, so by the time it exists,
/// grants from two trusted services have collapsed to whichever source came last.
///
/// ## Errors
/// The grants don't all name one address. Distinct addresses -- across sources
/// or within one attribute -- are ambiguous and rejected loudly (plan Q1);
/// duplicates that agree are redundancy, not ambiguity. A grant that cannot be
/// understood is an operator error to surface loudly too, never something to
/// silently fall back to the pool on: a device the operator meant to place would
/// quietly come up somewhere else.
fn granted_address<'a>(claims: &'a [Attribute], cn: &str) -> (result: Result<Option<(&'a str, IpAddr)>, ServiceError>)
    ensures
        result matches Ok(None) ==> !claims_key(claims@, key::DEVICE_ZPR_ADDR@),
        result matches Ok(Some((text, addr))) ==> grants_only(claims@, text@) && address_in(text@) == Some(addr),
{
    let mut any = false;
    let mut only: Option<&'a str> = None;
    for i in 0..claims.len()
        invariant
            // Whether one of the claims looked at so far is a grant.
            any == exists|j: int| 0 <= j < i && attr_key(#[trigger] claims@[j]) == key::DEVICE_ZPR_ADDR@,
            // The text of all their values, if there is a value.
            only is Some ==> exists|j: int| 0 <= j < i && has_grant(#[trigger] claims@[j]),
            forall|j: int| 0 <= j < i ==> grants_at_most(#[trigger] claims@[j], text_of(only)),
    {
        if claims[i].get_key() == key::DEVICE_ZPR_ADDR {
            any = true;
            let values = claims[i].get_value();
            for n in 0..values.len()
                invariant
                    0 <= i < claims@.len(),
                    values@ == attr_values(claims@[i as int]),
                    attr_key(claims@[i as int]) == key::DEVICE_ZPR_ADDR@,
                    only is Some ==> exists|j: int| 0 <= j <= i && has_grant(#[trigger] claims@[j]),
                    forall|j: int| 0 <= j < i ==> grants_at_most(#[trigger] claims@[j], text_of(only)),
                    // All values of this claim looked at so far are that text too.
                    forall|k: int| 0 <= k < n ==> text_of(only) == Some((#[trigger] values@[k])@),
            {
                let value = values[n].as_str();
                match only {
                    Some(text) => {
                        let same = text == value;
                        if !same {
                            return Err(grant_ambiguous(cn, "more than one"));
                        }
                    }
                    None => {
                        proof { assert(has_grant(claims@[i as int])); }
                        only = Some(value);
                    }
                }
            }
        }
    }
    if !any {
        return Ok(None);
    }
    let Some(text) = only else {
        return Err(grant_ambiguous(cn, "none"));
    };
    proof {
        let j = choose|j: int| 0 <= j < claims@.len() && has_grant(#[trigger] claims@[j]);
        assert(claims@.contains(claims@[j]));
        assert forall|c: Attribute, k: int| claims@.contains(c) && attr_key(c) == key::DEVICE_ZPR_ADDR@
            && 0 <= k < attr_values(c).len() implies (#[trigger] attr_values(c)[k])@ == text@ by {
            let j = choose|j: int| 0 <= j < claims@.len() && claims@[j] == c;
            assert(grants_at_most(claims@[j], text_of(only)));
        }
    }
    match parse_address(text) {
        Some(addr) => Ok(Some((text, addr))),
        None => Err(grant_no_address(cn, text)),
    }
}

/// The address the text spells, if it is one.
// TRUSTED: the standard library's parser, which `Actor::add_attribute` uses too.
#[verifier::external_body]
fn parse_address(text: &str) -> (addr: Option<IpAddr>)
    ensures addr == address_in(text@),
{
    text.parse().ok()
}

/// Log that grants don't name one address, and build the error.
// TRUSTED: writes to the log and builds the error, whose text no proof depends on.
#[verifier::external_body]
fn grant_ambiguous(cn: &str, found: &str) -> ServiceError {
    warn!(target: CC, "rejecting {} grant for cn {cn}: expected exactly one address, got {found}", key::DEVICE_ZPR_ADDR);
    ServiceError::AuthenticationFailed(format!(
        "{} grant must resolve to exactly one address, got {found}",
        key::DEVICE_ZPR_ADDR
    ))
}

/// Log that a grant is no address, and build the error.
// TRUSTED: writes to the log and builds the error, whose text no proof depends on.
#[verifier::external_body]
fn grant_no_address(cn: &str, text: &str) -> ServiceError {
    warn!(target: CC, "rejecting {} grant for cn {cn}: not an IP address: '{text}'", key::DEVICE_ZPR_ADDR);
    ServiceError::AuthenticationFailed(format!("{} grant is not an IP address: '{text}'", key::DEVICE_ZPR_ADDR))
}

/// Log that a grant disagrees with the address the actor has, and build the error.
// TRUSTED: writes to the log and builds the error, whose text no proof depends on.
#[verifier::external_body]
fn grant_disagrees(cn: &str, granted: &IpAddr, pinned: &IpAddr) -> ServiceError {
    warn!(target: CC, "rejecting connection for cn {cn}: trusted-service grant {}={granted} disagrees with the pre-set zpr address {pinned}", key::DEVICE_ZPR_ADDR);
    ServiceError::AuthenticationFailed(format!(
        "trusted-service grant {}={granted} disagrees with the pre-set zpr address {pinned}",
        key::DEVICE_ZPR_ADDR
    ))
}

} // verus!

impl ConnectionControl {
    /// Give an approved endpoint its address now ([assign_address]): the one it
    /// carries if it may have it, else one from the pool for its role.
    /// `renewal_of` is as for [Self::authorize_connection_impl].
    ///
    /// ## Errors
    /// `AuthenticationFailed` for an address it may not have, or an internal
    /// error if the pool has none left.
    pub(crate) async fn assign(
        asm: &Assembly,
        approved: Approved,
        endpoint_cn: &str,
        renewal_of: Option<IpAddr>,
    ) -> Result<Actor, ServiceError> {
        let Approved {
            actor: mut authd_actor,
            addr_source,
            ..
        } = approved;
        // The holder of a pre-set address, read here so that the decision below
        // is pure. A proven renewal does not read the holder again: the caller
        // loaded it, and its operation's plan rechecks that it is still there
        // and unchanged (zl-zipline#247).
        let holder = match authd_actor.get_zpr_addr() {
            Some(addr) if renewal_of != Some(*addr) => {
                asm.actor_mgr.get_actor_by_zpr_addr(addr).await?
            }
            _ => None,
        };
        let assignment = assign_address(
            &authd_actor,
            &AddrClaim {
                endpoint_cn,
                source: addr_source,
                renewal_of,
                holder: holder.as_ref(),
            },
            asm.config.get_vs_addr(),
            &asm.net_mgr,
        )?;
        if let AddrAssignment::Pool(role) = assignment {
            match asm.net_mgr.get_next_zpr_addr(&role) {
                Ok(addr) => {
                    authd_actor
                        .add_attribute(Attribute::builder(key::ZPR_ADDR).value(addr.to_string()))?;
                    info!(target: CC, "authorized adapter/{role:?} cn {} assigned ZPR addr {}", endpoint_cn, addr);
                }
                Err(e) => {
                    error!(target: CC, "failed to assign ZPR addr to authorized adapter/{role:?} cn {}: {}", endpoint_cn, e);
                    return Err(ServiceError::Internal("address assignment failed".into()));
                }
            }
        }

        Ok(authd_actor)
    }

    /// Remove departed adapters: each one's actor record, its recorded trusted-service
    /// revisions and, if it came from our pool, its ZPR address. The docking node's
    /// record (and so its connected-adapters set) is left for the caller.
    ///
    /// **The visa service's own adapter is always spared** (zipline#167): the VS keeps
    /// running across its docking node's departure, and its actor record is re-created
    /// only at VS startup or when its adapter re-docks — so removing it here would
    /// leave the VS unable to mint its own VS→VSS visa until that re-dock, losing the
    /// race against a restarting node's `register_vss`. The disconnect operation spares
    /// it the same way.
    ///
    /// Returns the addresses whose actor records were removed, for the caller to pass
    /// to [crate::visa_mgr::VisaMgr::remove_visas_for_actors].
    ///
    /// Used by the startup cull's teardown (`teardown_culled_nodes`, zipline#145). A
    /// running service removes a departing node's adapters in the commit of the
    /// operation that removes the node (`journal::join`, `journal::disconnect`).
    ///
    /// ## Errors
    /// The first adapter whose removal fails: the caller fails the start. That
    /// adapter's address stays allocated, as its actor record may have survived and a
    /// recycled address would collide with it (PR #45 review); the next start culls
    /// the node again.
    pub async fn remove_departed_adapters(
        &self,
        asm: &Assembly,
        adapter_addrs: &[IpAddr],
    ) -> Result<Vec<IpAddr>, ServiceError> {
        let vs_addr = asm.config.get_vs_addr();
        let mut removed = Vec::with_capacity(adapter_addrs.len());
        for &adapter_addr in adapter_addrs {
            if adapter_addr == vs_addr {
                debug!(target: CC, "sparing the visa service's own adapter {adapter_addr} in departed-adapter teardown");
                continue;
            }
            asm.actor_mgr
                .remove_actor_by_zpr_addr(&adapter_addr)
                .await?;
            removed.push(adapter_addr);
            if let Err(s) = asm.net_mgr.release_assigned(adapter_addr) {
                error!(target: CC, "failed to release ZPR addr {adapter_addr} for orphaned adapter: {s}");
            }
        }
        Ok(removed)
    }
}

verus! {

/// The visa service's own address.
// TRUSTED: reads the configuration; the contract only names the address.
#[verifier::external_body]
pub(crate) fn own_addr(asm: &Assembly) -> (addr: IpAddr)
    ensures own_address(addr),
{
    asm.config.get_vs_addr()
}

/// An endpoint that authentication and policy approved, before its address
/// is assigned ([ConnectionControl::assign], or a join's plan).
#[derive(Debug, Clone)]
pub(crate) struct Approved {
    /// The approved actor. It carries the address it was pinned, granted or
    /// re-authorized at, if any, and no other.
    pub actor: Actor,
    /// Where that address came from, for the log and errors: "static" (a
    /// policy pin) or "granted" (a trusted-service grant).
    pub addr_source: &'static str,
    /// The enrichment its trusted-service attributes came from: the
    /// operation that writes it records it (`crate::freshness`).
    pub enrichment: Enrichment,
}

/// Where an authorized actor's ZPR address comes from ([assign_address]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AddrAssignment {
    /// The address the actor carries: a policy pin, a trusted-service grant,
    /// or a visa-service-assigned address riding back through a proven
    /// re-authorization.
    Carried(IpAddr),
    /// A fresh address from the pool for this role.
    Pool(Role),
}

/// What [assign_address] needs besides the actor and the pool: who claims
/// the actor's pre-set address, and who holds it now.
pub(crate) struct AddrClaim<'a> {
    /// The connecting endpoint's CN, for the log only.
    pub endpoint_cn: &'a str,
    /// Where a pre-set address came from, for the log and errors: "static" (a
    /// policy pin) or "granted" (a trusted-service grant).
    pub source: &'a str,
    /// The live address whose session the caller has proven (the zipline#43
    /// REAUTH path), if any.
    pub renewal_of: Option<IpAddr>,
    /// The live actor at the pre-set address, if any. Not read for a proven
    /// renewal at that address.
    pub holder: Option<&'a Actor>,
}

/// Decide where the authorized `actor`'s ZPR address comes from: pure, it
/// reads only its arguments and the pool's ranges (`pool`), and takes nothing
/// from the pool. Its teardown counterpart is [NetMgr::release_assigned].
///
/// A pre-set address is either STATIC -- a policy pin committed under a
/// matched join policy (zipline#97) or a trusted-service grant (zipline#99) --
/// or a VS-assigned address riding back through a re-authorization (session
/// renewal per zipline#43, a node reconnect, the VS adapter's own connect).
/// Who holds the address decides which (zipline#98):
///
/// - Held by a live actor: accepted ONLY under a proven re-authorization or
///   reconnect (PR #33 review, P1). CN equality alone is NOT ownership -- the
///   repository supports multiple same-CN actors, and two CN-less OIDC actors
///   both report `None`, which must never count as a match. The proofs
///   accepted:
///   - the caller proved this endpoint's session against the live actor at
///     exactly this address (`renewal_of`, the zipline#43 REAUTH path);
///   - a node reconnecting to its own live node record: node identity is
///     RSA-proven against the policy bootstrap key for its CN, and a second
///     holder of that key IS the node;
///   - the visa service re-authorizing itself at its own address across a
///     restart (CN authenticated by construction or against the VS bootstrap
///     key).
///
///   Anything else -- including a same-CN adapter -- is a collision: rejected
///   and logged, never silently renumbered or overwritten. A rejected same-CN
///   adapter reconnects once its stale record expires or is disconnected; it
///   must not evict it.
/// - Held by nobody: a fresh static address. It must be inside the ZPR range,
///   not the visa service's own address (`vs_addr`, unless this IS the visa
///   service authorizing itself), and OUTSIDE both managed pools -- static
///   addresses live in a separate address space, so the allocator can never
///   double-allocate one and there is nothing to reserve or undo.
///
/// An actor with no pre-set address gets one from the pool for its role.
///
/// ## Errors
/// `AuthenticationFailed` for a pre-set address that collides, is out of
/// range or is inside a pool.
pub(crate) fn assign_address(
    actor: &Actor,
    claim: &AddrClaim<'_>,
    vs_addr: IpAddr,
    pool: &NetMgr,
) -> (result: Result<AddrAssignment, ServiceError>)
    ensures
        // It gets the address it carries exactly if it may have it, given who holds it now.
        result matches Ok(AddrAssignment::Carried(addr)) ==> cached_addr(*actor) == Some(addr)
            && may_have(*actor, addr, *claim, vs_addr),
        result is Err ==> (cached_addr(*actor) matches Some(addr) && !may_have(*actor, addr, *claim, vs_addr)),
        // One that carries none gets one from the pool for its role.
        result matches Ok(AddrAssignment::Pool(role)) ==> cached_addr(*actor) is None
            && role == if is_node_actor(attrs(*actor)) { Role::Node } else { Role::Adapter },
{
    let Some(addr) = actor.get_zpr_addr().copied() else {
        return Ok(AddrAssignment::Pool(if actor.is_node() { Role::Node } else { Role::Adapter }));
    };
    let (cn, source) = (claim.endpoint_cn, claim.source);
    if matches!(claim.renewal_of, Some(proven) if proven == addr) {
        conn_log::session_renewed(actor, cn, &addr);
        return Ok(AddrAssignment::Carried(addr));
    }
    let is_vs = has_cn(actor, config::VS_CN);
    match claim.holder {
        Some(holder) if holder.is_node() && actor.is_node() && same_cn(holder, actor) => {
            conn_log::node_reconnected(cn, &addr);
        }
        Some(holder) if addr == vs_addr && has_cn(holder, config::VS_CN) && is_vs => {
            conn_log::visa_service_returned(&addr);
        }
        Some(_) => return Err(address_refused(source, "already held by a live actor", cn, &addr)),
        None => {
            if !zpr::addrs::is_zpr_addr(&addr) || (addr == vs_addr && !is_vs) {
                return Err(address_refused(source, "out of range", cn, &addr));
            }
            if pool.is_managed_address(&addr) {
                return Err(address_refused(source, "inside a managed pool", cn, &addr));
            }
            conn_log::address_accepted(actor, cn, source, &addr);
        }
    }
    Ok(AddrAssignment::Carried(addr))
}

/// Whether the actor's CN is `cn`.
fn has_cn(actor: &Actor, cn: &str) -> (has: bool)
    ensures has == (actor_cn(attrs(*actor)) == Some(cn@)),
{
    match actor.get_cn() {
        Some(own) => own == cn,
        None => false,
    }
}

/// Whether both actors have a CN, and the same one. Two without a CN never match.
fn same_cn(a: &Actor, b: &Actor) -> (same: bool)
    ensures same == (actor_cn(attrs(*a)) is Some && actor_cn(attrs(*a)) == actor_cn(attrs(*b))),
{
    match a.get_cn() {
        Some(cn) => has_cn(b, cn),
        None => false,
    }
}

/// Log that the claimed address is refused, and build the error.
// TRUSTED: writes to the log and builds the error, whose text no proof depends on.
#[verifier::external_body]
fn address_refused(source: &str, why: &str, cn: &str, addr: &IpAddr) -> ServiceError {
    conn_log::address_refused(source, why, cn, addr);
    ServiceError::AuthenticationFailed(format!("{source} zpr address {why}: {addr}"))
}

} // verus!

/// A node's own substrate address, taken from the resolved topology: for a peer `P` sharing
/// a link with `node_addr`, `P`'s resolved link points back at `node_addr`'s substrate. That
/// value is authoritative (it is what policy declares and what every peer dials) and is
/// already DNS-resolved, so it parses as a `SocketAddr`.
///
/// Returns `None` when policy declares no peering for the node, or no address for the
/// node on any of its links -- both mean policy cannot tell us.
///
/// Read from `psnap`, so a caller building a whole topology sees one policy.
///
/// Does not support multi-homed nodes!
pub fn substrate_addr_from_topology(
    psnap: &PolicySnapshot,
    node_addr: &IpAddr,
) -> Option<SocketAddr> {
    for peer in psnap.policy().get_peers_for_node(node_addr)? {
        let declared = psnap
            .resolved_peers_for_node(&peer.remote_zpr_addr)
            .into_iter()
            .find(|(link_id, _)| *link_id == peer.link_id)
            .and_then(|(_, sock_addr)| sock_addr);
        if declared.is_some() {
            return declared;
        }
    }
    None
}

/// The substrate address to record for the node at `node_addr`: the one rule `connect`
/// ([ConnectionControl::authenticate_node]) and `open` share (zl-zipline#264). The node
/// itself never supplies it. In order:
///
/// 1. policy's address, if policy declares one ([substrate_addr_from_topology]). The
///    operator signs it, so it overrides an observation that is wrong (a NAT that does
///    not keep the forwarded port for outbound traffic, a multi-homed server). A
///    differing observation is logged, so an operator can spot that case;
/// 2. else the relay's observation of the node's initial link
///    ([Assembly::observed_substrate]);
/// 3. else the claim already on the node's stored actor ([substrate_claim]). An earlier
///    observation of the same initial link put it there: when the visa service refuses
///    `open`, the Zode falls back to `connect` over that link without a new bootstrap
///    request, and a visa service restart forgets the observations. A rejoin replaces
///    the claim ([crate::visa_bootstrap::request_bootstrap_visas]);
/// 4. else none: the node gets no claim and no direct links (rule 13b). That is what a
///    relay or a lone node needs, so it is not an error.
///
/// Errors only if the actor lookup fails.
pub async fn substrate_addr_for(
    asm: &Assembly,
    node_addr: &IpAddr,
) -> Result<Option<SocketAddr>, ServiceError> {
    let stored = asm.actor_mgr.get_actor_by_zpr_addr(node_addr).await?;
    Ok(substrate_addr_given(asm, node_addr, stored.as_ref()))
}

/// [substrate_addr_for], with the actor stored at `node_addr` (if any) read
/// by the caller: for a join's plan, which reads memory only.
pub(crate) fn substrate_addr_given(
    asm: &Assembly,
    node_addr: &IpAddr,
    stored: Option<&Actor>,
) -> Option<SocketAddr> {
    let observed = asm.observed_substrate.get(node_addr).map(|entry| *entry);
    if let Some(declared) =
        substrate_addr_from_topology(&asm.policy_mgr.get_current_snapshot(), node_addr)
    {
        if let Some(observed) = observed.filter(|observed| *observed != declared) {
            info!(target: CC, "node {node_addr}: policy declares substrate address {declared}; the relay observed {observed}");
        }
        return Some(declared);
    }
    if observed.is_some() {
        return observed;
    }
    match stored {
        Some(actor) if actor.is_node() => substrate_claim(actor),
        _ => None,
    }
}

/// The substrate address of `node_addr` once the relay observed it at `observed`: the one
/// policy declares, if any, else the observed one ([substrate_addr_given] with that
/// observation recorded). For a bootstrap's plan, which records the observation only at
/// apply.
pub(crate) fn substrate_addr_observed(
    asm: &Assembly,
    node_addr: &IpAddr,
    observed: SocketAddr,
) -> SocketAddr {
    substrate_addr_from_topology(&asm.policy_mgr.get_current_snapshot(), node_addr)
        .unwrap_or(observed)
}

/// The dialable substrate address in `actor`'s `key::SUBSTRATE_ADDR` claim, or `None`.
///
/// A claim that names no place to dial is treated as no claim, with a warning: it would
/// not change on a retry. Claims recorded by VS-API `connect`/`open` always parse; a bare
/// IP comes from an adapter-path connect (`authorize_connect`).
pub fn substrate_claim(actor: &Actor) -> Option<SocketAddr> {
    let claim = actor
        .get_attribute(key::SUBSTRATE_ADDR)
        .and_then(|attr| attr.get_single_value().ok())?;
    match claim.parse::<SocketAddr>() {
        Ok(addr) if require_dialable_substrate(addr).is_ok() => Some(addr),
        _ => {
            warn!(target: CC, "node {:?}: stored substrate address {claim:?} is not a dialable address; treated as unknown", actor.get_zpr_addr());
            None
        }
    }
}

/// Refuse a substrate address that names no place to dial: an unspecified IP (`0.0.0.0`,
/// `::`, or the IPv4-mapped `::ffff:0.0.0.0`) or port 0. The visa service cannot check
/// that an address is reachable, but it can refuse one that never is.
pub fn require_dialable_substrate(reported: SocketAddr) -> Result<(), ServiceError> {
    if reported.ip().to_canonical().is_unspecified() || reported.port() == 0 {
        return Err(ServiceError::Param(format!(
            "substrate address must be a specific address with a non-zero port, got {reported}"
        )));
    }
    Ok(())
}

/// Required claims must be present and non-empty.
fn check_required_claims(claims: &[Claim], required: &[&str]) -> Result<(), ServiceError> {
    let mut required_set = std::collections::HashSet::new();
    for rc in required {
        required_set.insert(*rc);
    }

    for claim in claims {
        if required_set.contains(claim.key.as_str()) {
            if claim.value.is_empty() {
                return Err(ServiceError::Param(format!(
                    "{} claim cannot be empty",
                    claim.key
                )));
            }
            required_set.remove(claim.key.as_str());
        }
    }

    if !required_set.is_empty() {
        let missing: Vec<&str> = required_set.into_iter().collect();
        return Err(ServiceError::Param(format!(
            "missing required claims: {:?}",
            missing
        )));
    }

    Ok(())
}

// Gatekeep claims. Claims are considered to be adapter _requests_ which may
// or may not be honored by policy.  But we set attributes from them and
// and some are for internal use only.
//
// Generally no claims that start with "zpr." are allowed except:
//   - zpr.addr -> which is interpreted as a request adapter ZPR address.
//
// Also cannot have <class>.zpr.* except:
//   - device.zpr.adapter.cn -> which is the CN of the adapter as told to the node.
//
// Note classes are device, user, service (as per ZPL and the compiler).
//
// Finally, the incoming VSAPI "Claims" are converted into libeval "Attributes" and returned.
fn scrub_adapter_claims(claims: Vec<Claim>) -> Result<Vec<Attribute>, ServiceError> {
    let mut scrubbed_claims = Vec::new();
    for claim in claims {
        if claim.key == key::ZPR_ADDR {
            // Allow zpr.addr
            scrubbed_claims.push(Attribute::builder(claim.key).value(claim.value));
            continue;
        }

        if claim.key.starts_with("zpr.") {
            warn!(target: CC, "adapter claim key '{}' not allowed", claim.key);
            continue;
        }

        let parts: Vec<&str> = claim.key.split('.').collect();
        if parts.len() >= 2 && parts[1] == "zpr" {
            // Only permissible is device.zpr.adapter.cn
            if claim.key == key::CN {
                // Allow device.zpr.adapter.cn
                scrubbed_claims.push(Attribute::builder(claim.key).value(claim.value));
                continue;
            }

            // We only check for the defined classes.
            if parts[0] == CLASS_DEVICE || parts[0] == CLASS_USER || parts[0] == CLASS_SERVICE {
                warn!(target: CC, "adapter claim key '{}' not allowed", claim.key);
                continue;
            }
        }

        // Note that we don't handle multi-value claims at this point.
        scrubbed_claims.push(Attribute::builder(claim.key).value(claim.value));
    }
    Ok(scrubbed_claims)
}

/// The A2A DH public key as an attribute claim, or None if it is not a usable X25519 key.
fn a2a_dh_pubkey_claim(key: &PublicKey) -> Option<Attribute> {
    (key.public_key.len() == 32).then(|| {
        Attribute::builder(key::A2A_DH_PUBKEY).value(libeval::pubkey::encode_public_key(key))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    impl ConnectionControl {
        /// [Self::authenticate_node], then the node's address assigned at once
        /// ([Self::assign]), as a join's plan assigns it.
        #[allow(clippy::too_many_arguments)]
        pub(crate) async fn authenticate_node_assigned(
            &self,
            asm: Arc<Assembly>,
            challenge_presented: &[u8],
            timestamp: u64,
            cn: &str,
            challenge_response: &[u8],
            node_req_addr: IpAddr,
            a2a_dh_pubkey: Option<&PublicKey>,
        ) -> Result<Actor, ServiceError> {
            let approved = self
                .authenticate_node(
                    asm.clone(),
                    challenge_presented,
                    timestamp,
                    cn,
                    challenge_response,
                    node_req_addr,
                    a2a_dh_pubkey,
                )
                .await?;
            Self::assign(&asm, approved, cn, None).await
        }
    }

    use super::*;

    /// [assign_address]'s decisions, without a visa service around it.
    #[test]
    fn assign_address_decides_from_the_holder_and_the_pool() {
        use crate::test_helpers::{make_adapter_actor_defexp, make_node_actor_defexp};
        let pool = NetMgr::new_v6().unwrap();
        let vs_addr: IpAddr = "fd5a:5052::1".parse().unwrap();
        let claim = |renewal_of, holder| AddrClaim {
            endpoint_cn: "cn",
            source: "static",
            renewal_of,
            holder,
        };
        let node = make_node_actor_defexp("fd5a:5052::3d1", "node-3d1", "[fd5a:5052::13d1]:1234");
        let addr = *node.get_zpr_addr().unwrap();
        // Held by nobody, outside the pools: carried.
        assert_eq!(
            assign_address(&node, &claim(None, None), vs_addr, &pool).unwrap(),
            AddrAssignment::Carried(addr)
        );
        // Held by the same node (a reconnect) or proven by a renewal: carried.
        assert_eq!(
            assign_address(&node, &claim(None, Some(&node)), vs_addr, &pool).unwrap(),
            AddrAssignment::Carried(addr)
        );
        let other = make_adapter_actor_defexp("fd5a:5052::3d1", "node-3d1");
        assert_eq!(
            assign_address(&node, &claim(Some(addr), Some(&other)), vs_addr, &pool).unwrap(),
            AddrAssignment::Carried(addr)
        );
        // Held by another actor: refused.
        assert!(assign_address(&node, &claim(None, Some(&other)), vs_addr, &pool).is_err());
        // Inside a pool, or the visa service's own: refused.
        let pooled =
            make_node_actor_defexp("fd5a:5052:90de:1::7", "node-p", "[fd5a:5052::17]:1234");
        assert!(assign_address(&pooled, &claim(None, None), vs_addr, &pool).is_err());
        let vs = make_node_actor_defexp("fd5a:5052::1", "node-vs", "[fd5a:5052::11]:1234");
        assert!(assign_address(&vs, &claim(None, None), vs_addr, &pool).is_err());
        // No pre-set address: one from the pool for the actor's role.
        let mut bare = node.clone();
        bare.remove_attribute(key::ZPR_ADDR);
        assert_eq!(
            assign_address(&bare, &claim(None, None), vs_addr, &pool).unwrap(),
            AddrAssignment::Pool(Role::Node)
        );
    }

    /// [NetMgr::release_assigned] returns a pool address to its pool and
    /// leaves a static one alone.
    #[test]
    fn release_assigned_returns_only_pool_addresses() {
        let pool = NetMgr::new_v6().unwrap();
        let drawn = pool.get_next_zpr_addr(&Role::Node).unwrap();
        pool.release_assigned(drawn).unwrap();
        pool.take_zpr_addr(&drawn).expect("back in the pool");
        pool.release_assigned("fd5a:5052::3d1".parse().unwrap())
            .expect("a static address needs nothing");
    }

    /// Persist a connected adapter the way `vsapi_worker::authorize_connect`
    /// does: write the actor, and record what its approval fetched.
    pub(crate) async fn persist_connected_adapter(
        asm: &Assembly,
        (actor, fetched): (Actor, Enrichment),
        connect_via: &IpAddr,
    ) -> Actor {
        asm.actor_mgr
            .add_adapter_via_node(&actor, connect_via, &Default::default())
            .await
            .expect("the adapter must persist");
        asm.freshness
            .accept(*actor.get_zpr_addr().unwrap(), &fetched);
        actor
    }

    /// Persist a connected node the way `vsapi_worker::authorize_connect`
    /// persists a new one: write the actor, and record what its approval
    /// fetched.
    async fn persist_new_node(asm: &Assembly, (mut node, fetched): (Actor, Enrichment)) -> Actor {
        crate::vsapi_worker::set_substrate_claim(&mut node, "127.0.0.1:1234".parse().unwrap());
        asm.actor_mgr
            .add_node(&node, false, &Default::default())
            .await
            .expect("the new node persists");
        asm.freshness
            .accept(*node.get_zpr_addr().unwrap(), &fetched);
        node
    }

    /// The `google` session anchors `actor` carries, as UNIX seconds:
    /// `(auth_time, iat)`. The actor must carry both.
    fn google_anchors(actor: &Actor) -> (u64, u64) {
        let secs = |key: String| {
            actor
                .get_attribute(&key)
                .expect("the actor carries its session anchors")
                .get_single_value()
                .unwrap()
                .parse::<u64>()
                .unwrap()
        };
        (
            secs(crate::trusted_services::session_auth_time_key("google")),
            secs(crate::trusted_services::session_iat_key("google")),
        )
    }

    use crate::test_helpers::make_container_bytes;
    use libeval::pio;
    use openssl::hash::MessageDigest;
    use openssl::pkey::{PKey, Private};
    use openssl::rsa::Rsa;
    use openssl::sign::Signer;
    use std::sync::Arc;
    use zpr::policy::v1;
    use zpr::vsapi::v1 as vsapi;

    pub(super) fn make_cc(ident: &str) -> ConnectionControl {
        ConnectionControl::new(ident.to_string())
    }

    /// A node's substrate address comes from its peer's view of their shared link, and is
    /// `None` when policy declares no peering for it.
    #[tokio::test]
    async fn test_substrate_addr_from_topology() {
        use crate::assembly::tests::new_assembly_for_tests;
        use crate::db::PolicyRepo;
        use crate::policy_mgr::PolicyMgr;
        use crate::test_helpers::{FakeResolver, make_peering, policy_with_peerings};
        use crate::trusted_services::TrustedServicesMgr;
        use std::path::PathBuf;

        let a: IpAddr = "fd5a:5052:90de:1::1".parse().unwrap();
        let b: IpAddr = "fd5a:5052:90de:1::2".parse().unwrap();
        let unpeered: IpAddr = "fd5a:5052:90de:1::9".parse().unwrap();

        let mut asm = new_assembly_for_tests(None).await;
        asm.policy_mgr = PolicyMgr::new_with_initial_policy(
            policy_with_peerings(&[make_peering(a, b, "link-ab", vec![])]),
            PolicyRepo::new(asm.state_db.clone()),
            Arc::new(FakeResolver::ip_only()),
            Arc::new(TrustedServicesMgr::new()),
            PathBuf::from("."),
            PathBuf::from("."),
            asm.actor_mgr.actor_reader(),
            None,
            crate::config::VSConfig::default().get_vs_addr(),
        )
        .await
        .unwrap();

        // make_peering uses each node's own address as its substrate, port 0.
        assert_eq!(
            substrate_addr_from_topology(&asm.policy_mgr.get_current_snapshot(), &b),
            Some(SocketAddr::new(b, 0)),
            "node B's substrate is the address peer A dials it at"
        );
        assert_eq!(
            substrate_addr_from_topology(&asm.policy_mgr.get_current_snapshot(), &unpeered),
            None,
            "a node with no peering has no policy-derived substrate"
        );
    }

    fn decode_jwt(token: &str, secret: &str) -> Result<JwtClaims, jwt::errors::Error> {
        let key = jwt::DecodingKey::from_secret(secret.as_bytes());
        let validation = jwt::Validation::new(jwt::Algorithm::HS256);
        jwt::decode::<JwtClaims>(token, &key, &validation).map(|d| d.claims)
    }

    #[test]
    fn new_preserves_valid_ident_chars() {
        let cc = make_cc("valid-ident_1.2");
        assert_eq!(cc.ident.authority, "vs.zpr/valid-ident_1.2");
    }

    #[test]
    fn new_sanitizes_special_chars() {
        let cc = make_cc("test@host:port/path");
        assert_eq!(cc.ident.authority, "vs.zpr/test_host_port_path");
    }

    #[test]
    fn gen_jwt_node_has_correct_claims() {
        let cc = make_cc("test-vs");
        let token = cc
            .ident
            .gen_jwt("node/my-node".to_string(), config::DEFAULT_AUTH_EXPIRATION)
            .unwrap();
        let claims = decode_jwt(&token, "test-vs").expect("token must decode");

        assert_eq!(claims.sub, "node/my-node");
        assert_eq!(claims.iss, "vs.zpr/test-vs");
    }

    #[test]
    fn gen_jwt_jti_is_unique_per_call() {
        let cc = make_cc("test-vs");
        let exp = config::DEFAULT_AUTH_EXPIRATION;
        let t1 = decode_jwt(
            &cc.ident.gen_jwt("node/cn".to_string(), exp).unwrap(),
            "test-vs",
        )
        .unwrap();
        let t2 = decode_jwt(
            &cc.ident.gen_jwt("node/cn".to_string(), exp).unwrap(),
            "test-vs",
        )
        .unwrap();
        assert_ne!(t1.jti, t2.jti);
    }

    fn claim(key: &str, value: &str) -> Claim {
        Claim::new(key.to_string(), value.to_string())
    }

    fn keys(claims: &[Attribute]) -> Vec<String> {
        claims
            .iter()
            .map(|claim| claim.get_key().to_string())
            .collect()
    }

    #[test]
    fn scrub_adapter_claims_allows_addr_and_cn() {
        let claims = vec![
            claim(key::ZPR_ADDR, "fd5a:5052:90de::1"),
            claim(key::CN, "adapter.example"),
        ];

        let scrubbed = scrub_adapter_claims(claims).expect("scrub should succeed");

        assert_eq!(keys(&scrubbed), vec![key::ZPR_ADDR, key::CN]);
    }

    #[test]
    fn scrub_adapter_claims_blocks_zpr_prefix_except_addr() {
        let claims = vec![
            claim("zpr.role", "adapter"),
            claim("zpr.services", "svc-a"),
            claim(key::ZPR_ADDR, "fd5a:5052:90de::2"),
            claim("device.label", "edge"),
        ];

        let scrubbed = scrub_adapter_claims(claims).expect("scrub should succeed");

        assert_eq!(keys(&scrubbed), vec![key::ZPR_ADDR, "device.label"]);
    }

    #[test]
    fn scrub_adapter_claims_blocks_class_zpr_for_known_classes() {
        let claims = vec![
            claim("device.zpr.adapter.token", "nope"),
            claim("user.zpr.name", "nope"),
            claim("service.zpr.name", "nope"),
            claim(key::CN, "allowed-cn"),
            claim("custom.zpr.value", "ok"),
        ];

        let scrubbed = scrub_adapter_claims(claims).expect("scrub should succeed");

        assert_eq!(keys(&scrubbed), vec![key::CN, "custom.zpr.value"]);
    }

    // --- authenticate_node helpers ---

    pub(crate) fn gen_rsa_test_keypair() -> (PKey<Private>, Vec<u8>) {
        let rsa = Rsa::generate(2048).unwrap();
        let privkey = PKey::from_rsa(rsa).unwrap();
        let pubkey_der = privkey.public_key_to_der().unwrap();
        (privkey, pubkey_der)
    }

    pub(crate) fn sign_node_challenge(
        privkey: &PKey<Private>,
        timestamp: u64,
        cn: &str,
        challenge: &[u8],
    ) -> Vec<u8> {
        let mut signer = Signer::new(MessageDigest::sha256(), privkey).unwrap();
        signer.update(&timestamp.to_be_bytes()).unwrap();
        signer.update(cn.as_bytes()).unwrap();
        signer.update(challenge).unwrap();
        signer.sign_to_vec().unwrap()
    }

    /// Returns container bytes for Capn Proto `PolicyContainer`
    fn make_policy_with_bootstrap_key(cn: &str, pubkey_der: &[u8]) -> Vec<u8> {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut policy_bldr = msg.init_root::<v1::policy::Builder>();
            policy_bldr.set_created("2024-01-01T00:00:00Z");
            policy_bldr.set_version(1);
            policy_bldr.set_metadata("");
            let mut keys = policy_bldr.reborrow().init_keys(1);
            keys.reborrow().get(0).set_id(cn);
            keys.reborrow()
                .get(0)
                .set_key_type(v1::KeyMaterialT::RsaPub);
            keys.reborrow()
                .get(0)
                .init_key_allows(1)
                .set(0, v1::KeyAllowance::Bootstrap);
            keys.reborrow().get(0).set_key_data(pubkey_der);
        }
        let mut bytes: Vec<u8> = Vec::new();
        capnp::serialize::write_message(&mut bytes, &msg).unwrap();
        let container = make_container_bytes(
            config::POLICY_MIN_COMPILER_MAJOR,
            config::POLICY_MIN_COMPILER_MINOR,
            config::POLICY_MIN_COMPILER_PATCH,
            &bytes,
        );
        container
    }

    // --- authenticate_node tests ---

    #[tokio::test]
    async fn test_make_policy_with_bootstrap_key() {
        // Make sure our helper serializes Capn Proto properly.
        let cn = "test-node.zpr";
        let (_privkey, pubkey_der) = gen_rsa_test_keypair();
        let container_bytes = make_policy_with_bootstrap_key(cn, &pubkey_der);

        pio::load_policy_from_container(&container_bytes, &config::POLICY_MIN_VERSION)
            .expect("should load policy from container bytes");
    }

    /// A trusted service whose lookups always fail, standing in for an unreadable
    /// attribute file or an unreachable service.
    struct FailingTrustedService;

    #[async_trait::async_trait]
    impl crate::trusted_services::AttributeLookup for FailingTrustedService {
        async fn get_attributes_for_actor(
            &self,
            _identities: &[(String, String)],
        ) -> Result<Vec<Attribute>, ServiceError> {
            Err(ServiceError::Internal("service is down".to_string()))
        }
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::TrustedServiceInterface for FailingTrustedService {
        async fn flush(&self) -> Result<(), ServiceError> {
            Ok(())
        }

        fn get_source_id(&self) -> &str {
            "failing"
        }

        fn lookup(&self) -> Option<&dyn crate::trusted_services::AttributeLookup> {
            Some(self)
        }
    }

    /// A trusted-service lookup failure must reject the connection rather than
    /// authorize against a partial claim set -- a join policy can be satisfied by a
    /// missing key, so falling through would let an outage approve an actor.
    /// Drives `authorize_connection` with a snapshot carrying the failing store:
    /// the connect path reads the snapshot's stores, not the live ts_mgr list
    /// (PR #6 review), so that is the seam an outage flows through.
    #[tokio::test]
    async fn authorize_connection_rejects_on_trusted_service_failure() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        // Not the visa service's CN: its own actor is never looked up.
        let authd = vec![Attribute::builder(key::CN).value("some.adapter")];

        // Baseline: the same call with no trusted services succeeds, so the
        // rejection below is caused by the failure and not the setup.
        cc.authorize_connection(
            asm.clone(),
            &snap(policy.clone(), Vec::new()),
            "some.adapter",
            Vec::new(),
            authd.clone(),
            0,
        )
        .await
        .expect("should authorize with no trusted services");

        let result = cc
            .authorize_connection(
                asm,
                &snap(policy, vec![Arc::new(FailingTrustedService)]),
                "some.adapter",
                Vec::new(),
                authd,
                0,
            )
            .await;
        assert!(matches!(
            result,
            Err(ServiceError::AttributesIndeterminate(_))
        ));
    }

    #[tokio::test]
    async fn authenticate_node_unknown_cn() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let result = cc
            .authenticate_node_assigned(
                asm,
                b"challenge",
                unix_now(),
                "unknown.zpr",
                &[],
                "fd5a:5052::1".parse().unwrap(),
                None,
            )
            .await;
        assert!(matches!(result, Err(ServiceError::AuthenticationFailed(_))));
    }

    #[tokio::test]
    async fn authenticate_node_invalid_signature() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (_, pubkey_der) = gen_rsa_test_keypair();
        match asm
            .policy_mgr
            .update_policy_from_container_bytes(make_policy_with_bootstrap_key(cn, &pubkey_der))
            .await
        {
            Ok(_vinst) => (),
            Err(e) => panic!("failed to update policy for test: {}", e),
        }

        let cc = make_cc("test-vs");
        let result = cc
            .authenticate_node_assigned(
                asm,
                b"challenge",
                unix_now(),
                cn,
                b"not-a-valid-rsa-sig",
                "fd5a:5052::1".parse().unwrap(),
                None,
            )
            .await;
        assert!(matches!(result, Err(ServiceError::AuthenticationFailed(_))));
    }

    #[tokio::test]
    async fn authenticate_node_signature_wrong_content() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_bootstrap_key(cn, &pubkey_der))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let challenge = b"my-challenge";
        let timestamp = unix_now();
        let bad_sig = sign_node_challenge(&privkey, timestamp + 1, cn, challenge);
        let result = cc
            .authenticate_node_assigned(
                asm,
                challenge,
                timestamp,
                cn,
                &bad_sig,
                "fd5a:5052::1".parse().unwrap(),
                None,
            )
            .await;
        assert!(matches!(result, Err(ServiceError::AuthenticationFailed(_))));
    }

    pub(super) fn make_policy_with_node_join_policy(cn: &str, pubkey_der: &[u8]) -> Vec<u8> {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut policy_bldr = msg.init_root::<v1::policy::Builder>();
            policy_bldr.set_created("2024-01-01T00:00:00Z");
            policy_bldr.set_version(1);
            policy_bldr.set_metadata("");
            {
                let mut keys = policy_bldr.reborrow().init_keys(1);
                keys.reborrow().get(0).set_id(cn);
                keys.reborrow()
                    .get(0)
                    .set_key_type(v1::KeyMaterialT::RsaPub);
                keys.reborrow()
                    .get(0)
                    .init_key_allows(1)
                    .set(0, v1::KeyAllowance::Bootstrap);
                keys.reborrow().get(0).set_key_data(pubkey_der);
            }
            {
                // Empty match list → matches any connection; JoinFlag::Node marks this as a node.
                let mut jps = policy_bldr.reborrow().init_join_policies(1);
                jps.reborrow()
                    .get(0)
                    .init_flags(1)
                    .set(0, v1::JoinFlag::Node);
            }
        }
        let mut bytes: Vec<u8> = Vec::new();
        capnp::serialize::write_message(&mut bytes, &msg).unwrap();
        make_container_bytes(
            config::POLICY_MIN_COMPILER_MAJOR,
            config::POLICY_MIN_COMPILER_MINOR,
            config::POLICY_MIN_COMPILER_PATCH,
            &bytes,
        )
    }

    /// As [make_policy_with_node_join_policy], but the join policy carries a
    /// `zpr.addr eq <addr>` condition — the shape the compiler emits for a node's
    /// `zpr_address` — so a matching requested address is committed under the pin
    /// (zipline#97) and reaches the static-address checks (zipline#98).
    fn make_policy_with_pinned_node_join(cn: &str, pubkey_der: &[u8], addr: &str) -> Vec<u8> {
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut policy_bldr = msg.init_root::<v1::policy::Builder>();
            policy_bldr.set_created("2024-01-01T00:00:00Z");
            policy_bldr.set_version(1);
            policy_bldr.set_metadata("");
            {
                let mut keys = policy_bldr.reborrow().init_keys(1);
                keys.reborrow().get(0).set_id(cn);
                keys.reborrow()
                    .get(0)
                    .set_key_type(v1::KeyMaterialT::RsaPub);
                keys.reborrow()
                    .get(0)
                    .init_key_allows(1)
                    .set(0, v1::KeyAllowance::Bootstrap);
                keys.reborrow().get(0).set_key_data(pubkey_der);
            }
            {
                // Raw capnp for the `zpr.addr eq <addr>` condition: the
                // policy_types::Attribute builder rejects the reserved `zpr.`
                // domain, but the compiler emits exactly this expression for a
                // node's `zpr_address` (node_link.rs).
                let mut jps = policy_bldr.reborrow().init_join_policies(1);
                let mut jp = jps.reborrow().get(0);
                {
                    let mut matches = jp.reborrow().init_match(1);
                    let mut cond = matches.reborrow().get(0);
                    cond.set_key(key::ZPR_ADDR);
                    cond.set_op(v1::AttrOp::Eq);
                    cond.init_value(1).set(0, addr);
                }
                jp.init_flags(1).set(0, v1::JoinFlag::Node);
            }
        }
        let mut bytes: Vec<u8> = Vec::new();
        capnp::serialize::write_message(&mut bytes, &msg).unwrap();
        make_container_bytes(
            config::POLICY_MIN_COMPILER_MAJOR,
            config::POLICY_MIN_COMPILER_MINOR,
            config::POLICY_MIN_COMPILER_PATCH,
            &bytes,
        )
    }

    #[tokio::test]
    async fn authenticate_node_policy_denied() {
        // Test a valid node, but policy lacking a join policy for it.
        // So join is allowed but node role is denied.
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_bootstrap_key(cn, &pubkey_der))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let challenge = b"my-challenge";
        let timestamp = unix_now();
        let sig = sign_node_challenge(&privkey, timestamp, cn, challenge);
        let result = cc
            .authenticate_node_assigned(
                asm,
                challenge,
                timestamp,
                cn,
                &sig,
                "fd5a:5052::1".parse().unwrap(),
                None,
            )
            .await;
        assert!(
            matches!(result, Err(ServiceError::AuthenticationFailed(_))),
            "expected failure got {:?}",
            result
        );
    }

    /// As [make_policy_with_node_join_policy], plus a topology peering so the policy
    /// declares a substrate address for the peered nodes.
    fn make_policy_with_node_join_and_peering(
        cn: &str,
        pubkey_der: &[u8],
        peering: &zpr::policy_types::Peering,
    ) -> Vec<u8> {
        use zpr::write_to::WriteTo;
        let mut msg = capnp::message::Builder::new_default();
        {
            let mut policy_bldr = msg.init_root::<v1::policy::Builder>();
            policy_bldr.set_created("2024-01-01T00:00:00Z");
            policy_bldr.set_version(1);
            policy_bldr.set_metadata("");
            {
                let mut keys = policy_bldr.reborrow().init_keys(1);
                keys.reborrow().get(0).set_id(cn);
                keys.reborrow()
                    .get(0)
                    .set_key_type(v1::KeyMaterialT::RsaPub);
                keys.reborrow()
                    .get(0)
                    .init_key_allows(1)
                    .set(0, v1::KeyAllowance::Bootstrap);
                keys.reborrow().get(0).set_key_data(pubkey_der);
            }
            {
                let mut jps = policy_bldr.reborrow().init_join_policies(1);
                jps.reborrow()
                    .get(0)
                    .init_flags(1)
                    .set(0, v1::JoinFlag::Node);
            }
            {
                let mut topo = policy_bldr.reborrow().init_topology(1);
                peering.write_to(&mut topo.reborrow().get(0));
            }
        }
        let mut bytes: Vec<u8> = Vec::new();
        capnp::serialize::write_message(&mut bytes, &msg).unwrap();
        make_container_bytes(
            config::POLICY_MIN_COMPILER_MAJOR,
            config::POLICY_MIN_COMPILER_MINOR,
            config::POLICY_MIN_COMPILER_PATCH,
            &bytes,
        )
    }

    /// The RSA-verified (bootstrap) path installs the namespaced device authority
    /// `device.zpr.authority = "zpr-bootstrap"` as an identity attribute, and no
    /// legacy `zpr.authority` or `user.zpr.authority` attribute exists
    /// (OIDC.md: the `<ns>.zpr.authority` invariant).
    #[tokio::test]
    async fn test_rsa_path_installs_device_authority_bootstrap() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_policy(cn, &pubkey_der))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let challenge = b"my-challenge";
        let timestamp = unix_now();
        let sig = sign_node_challenge(&privkey, timestamp, cn, challenge);

        let actor = cc
            .authenticate_node_assigned(
                asm,
                challenge,
                timestamp,
                cn,
                &sig,
                "fd5a:5052::1".parse().unwrap(),
                None,
            )
            .await
            .expect("authentication should succeed");

        assert_eq!(
            actor
                .get_attribute(key::DEVICE_AUTHORITY)
                .expect("device authority must be present")
                .get_value(),
            &vec![key::AUTHORITY_METHOD_BOOTSTRAP.to_string()],
            "RSA path must stamp device.zpr.authority = zpr-bootstrap"
        );
        assert!(
            actor.get_attribute("zpr.authority").is_none(),
            "legacy un-namespaced zpr.authority must not exist"
        );
        assert!(
            actor.get_attribute(key::USER_AUTHORITY).is_none(),
            "device-only bootstrap must not assert a user authority"
        );
        assert!(
            actor
                .identity_keys_iter()
                .any(|k| k == key::DEVICE_AUTHORITY),
            "device.zpr.authority must be registered as an identity key"
        );
    }

    /// The `key::SUBSTRATE_ADDR` claim of a node at `node`, authenticated through
    /// [ConnectionControl::authenticate_node] under `asm`'s policy as `cn`, whose key
    /// `privkey` policy allows; `None` if it has none.
    async fn substrate_claim_after_connect(
        asm: Arc<Assembly>,
        cn: &str,
        privkey: &PKey<Private>,
        node: IpAddr,
    ) -> Option<String> {
        let challenge = b"my-challenge";
        let timestamp = unix_now();
        let sig = sign_node_challenge(privkey, timestamp, cn, challenge);
        let actor = make_cc("test-vs")
            .authenticate_node_assigned(asm, challenge, timestamp, cn, &sig, node, None)
            .await
            .expect("authentication should succeed");
        actor
            .get_attribute(key::SUBSTRATE_ADDR)
            .map(|attr| attr.get_value()[0].clone())
    }

    /// zl-zipline#264: with no policy address for the node, the relay's observation of
    /// its initial link becomes its `key::SUBSTRATE_ADDR` claim.
    #[tokio::test]
    async fn authenticate_node_stores_the_relays_observation() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_policy(cn, &pubkey_der))
            .await
            .unwrap();
        let node: IpAddr = "fd5a:5052::1".parse().unwrap();
        let observed: SocketAddr = "192.0.2.10:7000".parse().unwrap();
        asm.observed_substrate.insert(node, observed);

        let claim = substrate_claim_after_connect(asm, cn, &privkey, node).await;
        assert_eq!(claim, Some(observed.to_string()));
    }

    /// zl-zipline#264: with no policy address and no observation (a relay, which joins
    /// through no one), the node authenticates with no `key::SUBSTRATE_ADDR` claim, and
    /// its node record stores without one.
    #[tokio::test]
    async fn authenticate_node_with_no_known_address_has_no_claim() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_policy(cn, &pubkey_der))
            .await
            .unwrap();
        let node: IpAddr = "fd5a:5052::1".parse().unwrap();
        let challenge = b"my-challenge";
        let timestamp = unix_now();
        let sig = sign_node_challenge(&privkey, timestamp, cn, challenge);
        let actor = make_cc("test-vs")
            .authenticate_node_assigned(asm, challenge, timestamp, cn, &sig, node, None)
            .await
            .expect("a node with no known address authenticates");
        assert!(actor.get_attribute(key::SUBSTRATE_ADDR).is_none());
        let record = crate::db::Node::new_from_node_actor(&actor).expect("its node record stores");
        assert_eq!(record.substrate_addr, None);
    }

    /// A peering of `a` and `b` whose policy substrate address for each node is its own
    /// ZPR address with `port` ([crate::test_helpers::make_peering] declares port 0).
    fn peering_with_substrate_port(a: IpAddr, b: IpAddr, port: u16) -> zpr::policy_types::Peering {
        let mut peering = crate::test_helpers::make_peering(a, b, "link-ab", vec![]);
        peering.substrate_a = Some(zpr::policy_types::NetAddr::new_for_ip_or_host(
            &a.to_string(),
            port,
        ));
        peering.substrate_b = Some(zpr::policy_types::NetAddr::new_for_ip_or_host(
            &b.to_string(),
            port,
        ));
        peering
    }

    /// zl-zipline#264: policy's address wins over the relay's observation, and becomes the
    /// node's claim.
    #[tokio::test]
    async fn authenticate_node_prefers_policy_over_the_observation() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        let a: IpAddr = "fd5a:5052:90de:1::1".parse().unwrap();
        let b: IpAddr = "fd5a:5052:90de:1::2".parse().unwrap();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_and_peering(
                cn,
                &pubkey_der,
                &peering_with_substrate_port(a, b, 7001),
            ))
            .await
            .unwrap();
        asm.observed_substrate
            .insert(b, "192.0.2.10:7000".parse().unwrap());

        let claim = substrate_claim_after_connect(asm, cn, &privkey, b).await;
        assert_eq!(claim, Some(SocketAddr::new(b, 7001).to_string()));
    }

    /// [substrate_addr_for] is the one rule `connect` and `open` use (zl-zipline#264):
    /// policy's address, else the relay's observation, else the claim on the stored node
    /// actor, else none. Nothing the node sends plays a part.
    #[tokio::test]
    async fn substrate_addr_for_takes_policy_then_observation_then_the_stored_claim() {
        let asm = crate::assembly::tests::new_assembly_for_tests(None).await;
        let (_privkey, pubkey_der) = gen_rsa_test_keypair();
        let relay: IpAddr = "fd5a:5052:90de:1::1".parse().unwrap();
        let laptop: IpAddr = "fd5a:5052:90de:1::2".parse().unwrap();
        let unpeered: IpAddr = "fd5a:5052:90de:1::9".parse().unwrap();
        let mut peering = peering_with_substrate_port(relay, laptop, 7001);
        peering.substrate_b = None;
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_and_peering(
                "test-node.zpr",
                &pubkey_der,
                &peering,
            ))
            .await
            .unwrap();
        let observed: SocketAddr = "192.0.2.10:7000".parse().unwrap();
        let stored: SocketAddr = "198.51.100.20:7001".parse().unwrap();
        asm.actor_mgr
            .add_node(
                &crate::test_helpers::make_node_actor_defexp(
                    &unpeered.to_string(),
                    "unpeered",
                    &stored.to_string(),
                ),
                false,
                &Default::default(),
            )
            .await
            .unwrap();

        // Nothing observed: policy's address, the stored claim, or none.
        assert_eq!(
            substrate_addr_for(&asm, &relay).await.unwrap(),
            Some(SocketAddr::new(relay, 7001))
        );
        assert_eq!(substrate_addr_for(&asm, &laptop).await.unwrap(), None);
        assert_eq!(
            substrate_addr_for(&asm, &unpeered).await.unwrap(),
            Some(stored)
        );

        // Observed: policy's address still wins; otherwise the observation does.
        for node in [relay, laptop, unpeered] {
            asm.observed_substrate.insert(node, observed);
        }
        assert_eq!(
            substrate_addr_for(&asm, &relay).await.unwrap(),
            Some(SocketAddr::new(relay, 7001))
        );
        assert_eq!(
            substrate_addr_for(&asm, &laptop).await.unwrap(),
            Some(observed)
        );
        assert_eq!(
            substrate_addr_for(&asm, &unpeered).await.unwrap(),
            Some(observed)
        );
    }

    #[tokio::test]
    async fn authenticate_node_success() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_policy(cn, &pubkey_der))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let challenge = b"my-challenge";
        let timestamp = unix_now();
        let sig = sign_node_challenge(&privkey, timestamp, cn, challenge);

        let actor = cc
            .authenticate_node_assigned(
                asm,
                challenge,
                timestamp,
                cn,
                &sig,
                "fd5a:5052::1".parse().unwrap(),
                None,
            )
            .await
            .expect("authentication should succeed");

        assert!(actor.is_node());

        // zpr.vs.bootstrap.ident must be present and be a valid node JWT
        let jwt_str = actor
            .get_attribute(ATTR_KEY_VS_IDENT)
            .expect("bootstrap ident attribute must be present")
            .get_value()[0]
            .clone();
        let claims = decode_jwt(&jwt_str, "test-vs").expect("ident attribute must be a valid JWT");
        assert_eq!(claims.sub, format!("node/{}", cn));
        assert_eq!(claims.iss, "vs.zpr/test-vs");

        // get_identity() returns [jwt, cn, device authority] in that order
        let identity = actor
            .get_identity()
            .expect("actor must have identity values");
        assert_eq!(identity[0], jwt_str);

        // The CN is an identity key in its own right (established by the builtin RSA
        // authentication; see libeval's approve_connection, #201), so it follows the JWT.
        assert_eq!(identity[1], cn);
    }

    /// A 32-byte X25519 key becomes a claim, any other length does not.
    #[test]
    fn test_a2a_dh_pubkey_claim_length_gate() {
        assert!(a2a_dh_pubkey_claim(&PublicKey::new(&[7u8; 32])).is_some());
        assert!(a2a_dh_pubkey_claim(&PublicKey::new(&[7u8; 31])).is_none());
    }

    // ---- lookup-identity derivation at connect time (#310) ----

    /// A trusted service that records the lookup-identity set of every call and vends
    /// a fixed attribute set for one specific identity value -- standing in for an
    /// attribute store holding a privileged device's attributes.
    struct CapturingTrustedService {
        /// Identity value that owns `vends`.
        known_value: String,
        /// (ZPR attribute key, value) pairs vended when `known_value` matches.
        vends: Vec<(String, String)>,
        calls: std::sync::Mutex<Vec<Vec<(String, String)>>>,
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::AttributeLookup for CapturingTrustedService {
        async fn get_attributes_for_actor(
            &self,
            identities: &[(String, String)],
        ) -> Result<Vec<Attribute>, ServiceError> {
            self.calls.lock().unwrap().push(identities.to_vec());
            if identities.iter().any(|(_, v)| *v == self.known_value) {
                // Group `vends` by key so a key listed twice becomes ONE
                // multi-valued attribute: `Actor::add_attribute` replaces per
                // key, so two single-valued attributes with the same key would
                // not accumulate on the actor (zipline#50).
                let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
                for (k, v) in &self.vends {
                    if let Some((_, vals)) = grouped.iter_mut().find(|(gk, _)| gk == k) {
                        vals.push(v.clone());
                    } else {
                        grouped.push((k.clone(), vec![v.clone()]));
                    }
                }
                return Ok(grouped
                    .into_iter()
                    .map(|(k, vals)| {
                        libeval::attribute::AttributeSource::new("capture")
                            .builder(k)
                            .expires_in(Duration::from_secs(600))
                            .values(vals)
                    })
                    .collect());
            }
            Ok(Vec::new())
        }
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::TrustedServiceInterface for CapturingTrustedService {
        async fn flush(&self) -> Result<(), ServiceError> {
            Ok(())
        }

        // Never flushed in these tests.

        fn get_source_id(&self) -> &str {
            "capture"
        }

        fn lookup(&self) -> Option<&dyn crate::trusted_services::AttributeLookup> {
            Some(self)
        }
    }

    /// Register a capturing service on the assembly and return a handle for assertions.
    fn register_capturing_ts(
        asm: &Arc<Assembly>,
        known_value: &str,
        vends: &[(&str, &str)],
    ) -> Arc<CapturingTrustedService> {
        let svc = Arc::new(CapturingTrustedService {
            known_value: known_value.to_string(),
            vends: vends
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            calls: std::sync::Mutex::new(Vec::new()),
        });
        asm.ts_mgr.update_services(vec![svc.clone()]);
        svc
    }

    /// A [PolicySnapshot] over `policy` carrying `services` as its stores, for
    /// driving `authorize_connection` directly (it reads the snapshot's stores,
    /// not the live ts_mgr list — PR #6 review).
    fn snap(
        policy: Arc<Policy>,
        services: Vec<Arc<dyn crate::trusted_services::TrustedServiceInterface>>,
    ) -> PolicySnapshot {
        PolicySnapshot::for_tests(policy, services)
    }

    /// Decode a test policy container into its policy representation.
    fn policy_from_container(container_bytes: Vec<u8>) -> Arc<Policy> {
        crate::loaded_policy::LoadedPolicy::from_container(
            zpr::policy_types::PolicyContainerBytes::from(container_bytes),
            &config::POLICY_MIN_VERSION,
        )
        .unwrap()
        .policy()
    }

    /// Regression test for the CN-claiming escalation (#310): a user-only actor whose
    /// claimed CN is UNAUTHENTICATED must not have that CN sent to trusted services as
    /// a lookup identity, and must not inherit the claimed device's attributes. The
    /// lookup set handed to the source is the security boundary, so it is what gets
    /// pinned.
    #[tokio::test]
    async fn user_only_actor_cannot_inherit_claimed_cn_attributes() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");

        // Policy declares `sub -> user.sub` as an identity attribute.
        let policy = policy_from_container(
            crate::test_helpers::make_trusted_service_policy_with_identity(
                "capture",
                "file",
                Some(3600),
                &["sub -> user.sub"],
                &["sub"],
            ),
        );
        // The store knows the privileged device's CN and vends its attributes.
        let svc = register_capturing_ts(&asm, "privileged.zpr.org", &[("user.privileged", "yes")]);

        // Authenticated: only the user identity. The claimed CN is unauthenticated.
        let authd = vec![
            Attribute::builder("user.sub")
                .expires_in(Duration::from_secs(600))
                .value("google-sub-12345"),
        ];
        let unauthd = vec![Attribute::builder(key::CN).value("privileged.zpr.org")];

        let actor = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, vec![svc.clone()]),
                "privileged.zpr.org",
                unauthd,
                authd,
                0,
            )
            .await
            .expect("user-only connection should authorize");

        // The lookup set contains exactly the authenticated user identity -- the
        // claimed CN never reaches the source.
        assert_eq!(
            *svc.calls.lock().unwrap(),
            vec![vec![(
                "user.sub".to_string(),
                "google-sub-12345".to_string()
            )]]
        );
        // And the actor carries none of the privileged device's attributes, nor an
        // authenticated CN.
        assert!(actor.get_attribute("user.privileged").is_none());
        assert!(actor.get_attribute(key::CN).is_none());
    }

    /// Existing device-only actors keep working: under the builtin CN identity the
    /// connect-time lookup set is exactly [(device.zpr.adapter.cn, <cn>)] -- CN
    /// survives the switch away from `identity_attr_keys()` (which excludes it).
    #[tokio::test]
    async fn device_only_actor_lookup_set_is_authenticated_cn() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");

        // No policy-declared identity attributes: the builtin CN is the only lookup key.
        let policy = policy_from_container(crate::test_helpers::make_trusted_service_policy(
            "capture",
            "file",
            Some(3600),
            &["color -> user.color"],
        ));
        let svc = register_capturing_ts(&asm, "device-1.zpr.org", &[("user.color", "red")]);

        // As authenticate_zpr_entity_rsa would after signature verification.
        let authd = vec![Attribute::builder(key::CN).value("device-1.zpr.org")];

        let actor = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, vec![svc.clone()]),
                "device-1.zpr.org",
                Vec::new(),
                authd,
                0,
            )
            .await
            .expect("device connection should authorize");

        assert_eq!(
            *svc.calls.lock().unwrap(),
            vec![vec![(key::CN.to_string(), "device-1.zpr.org".to_string())]]
        );
        // The vended attribute reached the actor through the authenticated-claims path.
        assert!(actor.get_attribute("user.color").is_some());
    }

    /// A trusted service with a configurable source id that vends a fixed attribute
    /// set for every lookup. Minimal stand-in for the user-authority derivation tests,
    /// where the source id IS the asserted authority value.
    struct NamedTrustedService {
        source_id: String,
        /// (ZPR attribute key, value) pairs vended on every lookup.
        vends: Vec<(String, String)>,
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::AttributeLookup for NamedTrustedService {
        async fn get_attributes_for_actor(
            &self,
            _identities: &[(String, String)],
        ) -> Result<Vec<Attribute>, ServiceError> {
            Ok(self
                .vends
                .iter()
                .map(|(k, v)| {
                    libeval::attribute::AttributeSource::new(self.source_id.clone())
                        .builder(k)
                        .expires_in(Duration::from_secs(600))
                        .value(v)
                })
                .collect())
        }
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::TrustedServiceInterface for NamedTrustedService {
        async fn flush(&self) -> Result<(), ServiceError> {
            Ok(())
        }

        // Never flushed in these tests.

        fn get_source_id(&self) -> &str {
            &self.source_id
        }

        fn lookup(&self) -> Option<&dyn crate::trusted_services::AttributeLookup> {
            Some(self)
        }
    }

    /// Build a [NamedTrustedService] for registration with the test assembly.
    fn named_ts(source_id: &str, vends: &[(&str, &str)]) -> Arc<NamedTrustedService> {
        Arc::new(NamedTrustedService {
            source_id: source_id.to_string(),
            vends: vends
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        })
    }

    /// #324 follow-up (1): a trusted service vending `user.*` attributes installs
    /// `user.zpr.authority = <source id>` on the actor, and it is registered as an
    /// identity key -- the trusted service is the authority asserting the user
    /// identity, exactly as the RSA bootstrap path asserts the device identity.
    #[tokio::test]
    async fn ts_user_attrs_install_user_authority() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = policy_from_container(crate::test_helpers::make_trusted_service_policy(
            "hr",
            "file",
            Some(3600),
            &["dept -> user.dept"],
        ));
        let stores: Vec<Arc<dyn crate::trusted_services::TrustedServiceInterface>> =
            vec![named_ts("hr", &[("user.dept", "engineering")])];

        let authd = vec![Attribute::builder(key::CN).value("device-1.zpr.org")];
        let actor = cc
            .authorize_connection(
                asm,
                &snap(policy, stores),
                "device-1.zpr.org",
                Vec::new(),
                authd,
                0,
            )
            .await
            .expect("connection should authorize");

        let authority = actor
            .get_attribute(key::USER_AUTHORITY)
            .expect("user.zpr.authority should be installed");
        assert_eq!(authority.get_value(), ["hr".to_string()]);
        // Expires with the vended user attributes, so the authority never outlives
        // the user record it vouches for.
        assert_eq!(
            authority.get_expires(),
            actor.get_attribute("user.dept").unwrap().get_expires()
        );
        // And it is registered as an identity key, like any namespaced authority.
        assert!(
            actor.identity_keys_iter().any(|k| k == key::USER_AUTHORITY),
            "user.zpr.authority should be an identity key"
        );
    }

    /// #324 follow-up (2): a trusted service vending only device attributes (or
    /// nothing) installs no `user.zpr.authority` -- a device with no user record in
    /// any trusted service still does not match a bare `allow users ...` rule, so the
    /// fail-closed property of #144 survives.
    #[tokio::test]
    async fn ts_device_only_attrs_install_no_user_authority() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = policy_from_container(crate::test_helpers::make_trusted_service_policy(
            "hr",
            "file",
            Some(3600),
            &["location -> device.zpr.location"],
        ));
        let stores: Vec<Arc<dyn crate::trusted_services::TrustedServiceInterface>> =
            vec![named_ts("hr", &[("device.zpr.location", "hq")])];

        let authd = vec![Attribute::builder(key::CN).value("device-1.zpr.org")];
        let actor = cc
            .authorize_connection(
                asm,
                &snap(policy, stores),
                "device-1.zpr.org",
                Vec::new(),
                authd,
                0,
            )
            .await
            .expect("connection should authorize");

        assert!(actor.get_attribute("device.zpr.location").is_some());
        assert!(
            actor.get_attribute(key::USER_AUTHORITY).is_none(),
            "device-only trusted-service results must not install user.zpr.authority"
        );
    }

    /// #324 follow-up (3): with two sources of which only one vends user attributes,
    /// exactly that source's id becomes the (single) authority value.
    #[tokio::test]
    async fn ts_two_sources_one_user_authority_value() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = policy_from_container(crate::test_helpers::make_trusted_service_policy(
            "hr",
            "file",
            Some(3600),
            &["dept -> user.dept"],
        ));
        let stores: Vec<Arc<dyn crate::trusted_services::TrustedServiceInterface>> = vec![
            named_ts("hr", &[("user.dept", "engineering")]),
            named_ts("inventory", &[("device.zpr.location", "hq")]),
        ];

        let authd = vec![Attribute::builder(key::CN).value("device-1.zpr.org")];
        let actor = cc
            .authorize_connection(
                asm,
                &snap(policy, stores),
                "device-1.zpr.org",
                Vec::new(),
                authd,
                0,
            )
            .await
            .expect("connection should authorize");

        let authority = actor
            .get_attribute(key::USER_AUTHORITY)
            .expect("user.zpr.authority should be installed");
        assert_eq!(
            authority.get_value(),
            ["hr".to_string()],
            "exactly the user-vending source names the authority"
        );
    }

    /// A node at a pool address with its actor, node record and router node, for the
    /// teardown regressions of zl-zipline#350. Returns the assembly, the address and
    /// the store.
    async fn pooled_node_fixture() -> (Arc<Assembly>, IpAddr, Arc<crate::db::FakeDb>) {
        use crate::test_helpers::make_node_actor_defexp;
        let (asm, event_rx, db) =
            crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let asm = Arc::new(asm);
        let addr = asm
            .net_mgr
            .get_next_zpr_addr(&libeval::actor::Role::Node)
            .unwrap();
        let node = make_node_actor_defexp(&addr.to_string(), "node-350", "[fd5a:5052::100]:1234");
        asm.actor_mgr
            .add_node(&node, false, &Default::default())
            .await
            .unwrap();
        asm.topo_mgr.add_node(addr).unwrap();
        (asm, addr, db)
    }

    /// How much of the node at `addr` is still there, part by part: its actor in
    /// memory, its actor keys in the store, its node record, its router node and its
    /// pool address. A teardown leaves all of them or none.
    async fn node_parts(asm: &Assembly, db: &crate::db::FakeDb, addr: IpAddr) -> [bool; 5] {
        let in_memory = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .is_some();
        let zaddr = addr.to_string().replace(':', "-");
        let in_store = !db.dump(&[&format!("actor:{zaddr}")]).is_empty();
        let node_record = asm
            .actor_mgr
            .list_node_addrs()
            .await
            .unwrap()
            .contains(&addr);
        let router = asm.topo_mgr.has_node(&addr);
        // Taking the address succeeds only if it was free; give it back if so.
        let allocated = match asm.net_mgr.take_zpr_addr(&addr) {
            Ok(()) => {
                asm.net_mgr.release_zpr_addr(addr).unwrap();
                false
            }
            Err(_) => true,
        };
        [in_memory, in_store, node_record, router, allocated]
    }

    /// Poll `fut` `polls` times, letting other tasks run in between, then drop it
    /// unless it finished: a caller that goes away at its `polls`-th await.
    pub(crate) async fn poll_then_drop<F: std::future::Future>(fut: F, polls: usize) {
        let mut fut = std::pin::pin!(fut);
        for _ in 0..polls {
            let ready =
                std::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx).is_ready()))
                    .await;
            if ready {
                return;
            }
            tokio::task::yield_now().await;
        }
    }

    /// zl-zipline#350, the teardown case: a disconnect whose caller goes away at any
    /// of its awaits leaves the node whole or removes it whole -- never its actor
    /// removed with its node record, router node or address left behind.
    #[tokio::test]
    async fn test_a_cancelled_disconnect_never_leaves_a_partial_teardown() {
        let mut partial = Vec::new();
        for polls in 1..40 {
            let (asm, addr, db) = pooled_node_fixture().await;
            let disconnect = crate::journal::disconnect(
                &asm,
                addr,
                vsapi::DisconnectReason::Admin,
                crate::journal::Requester::Service("test"),
            );
            poll_then_drop(disconnect, polls).await;
            // Let whatever the dropped caller left running finish.
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            drop(asm.actor_mgr.actor_reader().hold_writes().await);
            let parts = node_parts(&asm, &db, addr).await;
            if parts.iter().any(|p| *p) && !parts.iter().all(|p| *p) {
                partial.push(format!("cancelled after {polls} poll(s): {parts:?}"));
            }
        }
        assert!(
            partial.is_empty(),
            "[actor in memory, actor in store, node record, router node, address]: {partial:#?}"
        );
    }

    /// zl-zipline#350, the lost-reply follow-up: a disconnect whose store write
    /// lands but whose reply is lost leaves memory and the store agreeing, and the
    /// node whole or removed whole -- never removed from the router with its actor
    /// still in memory. A restart over the store sees the same.
    #[tokio::test]
    async fn test_a_disconnect_with_a_lost_reply_never_leaves_a_partial_teardown() {
        let (asm, addr, db) = pooled_node_fixture().await;
        db.set_key_fault("actor:", crate::db::FaultMode::ApplyThenErrorOnce);
        let _ = crate::journal::disconnect(
            &asm,
            addr,
            vsapi::DisconnectReason::Admin,
            crate::journal::Requester::Service("test"),
        )
        .await;
        let parts = node_parts(&asm, &db, addr).await;
        assert!(
            parts.iter().all(|p| !p) || parts.iter().all(|p| *p),
            "[actor in memory, actor in store, node record, router node, address]: {parts:?}"
        );

        let (restarted, _rx) = crate::assembly::tests::new_assembly_on_db(db).await;
        assert_eq!(
            restarted
                .actor_mgr
                .get_actor_by_zpr_addr(&addr)
                .await
                .unwrap()
                .is_some(),
            parts[0],
            "a restart loads what memory held"
        );
    }

    /// Disconnect forgets the attribute freshness of the actor AND of every
    /// cascaded adapter, before the addresses return to the pool -- so a recycled
    /// ZPR address cannot inherit the previous actor's fetch positions. This same
    /// `disconnect` is the path for API, policy-driven, and node-cascade
    /// disconnects, none of which may rely on an ActorLeaves event.
    #[tokio::test]
    async fn disconnect_forgets_freshness_for_actor_and_cascaded_adapters() {
        use crate::test_helpers::{make_adapter_actor_defexp, make_node_actor_defexp};

        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);

        let node_addr: IpAddr = "fd5a:5052::10".parse().unwrap();
        let adapter_addr: IpAddr = "fd5a:5052::11".parse().unwrap();
        let node = make_node_actor_defexp("fd5a:5052::10", "node-1", "[fd5a:5052::100]:1234");
        let adapter = make_adapter_actor_defexp("fd5a:5052::11", "adapter-1");
        asm.actor_mgr
            .add_node(&node, false, &Default::default())
            .await
            .unwrap();
        asm.actor_mgr
            .add_adapter_via_node(&adapter, &node_addr, &Default::default())
            .await
            .unwrap();

        // Both actors hold a fetch from the source.
        for addr in [node_addr, adapter_addr] {
            crate::test_helpers::stamp_fresh(&asm, addr, 1);
        }

        // Node disconnect cascades to the attached adapter.
        crate::journal::disconnect(
            &asm,
            node_addr,
            vsapi::DisconnectReason::Admin,
            crate::journal::Requester::Service("test"),
        )
        .await
        .unwrap();

        // Neither address holds a fetch any more: a recycled address starts
        // from scratch.
        assert_eq!(asm.freshness.fetched_at(&node_addr), None);
        assert_eq!(asm.freshness.fetched_at(&adapter_addr), None);
    }

    /// ZBOLT v1.1 (zl-zipline#340): a disconnect forgets the node's LAN candidate and
    /// drops its pair keys, but not its change history (H5): a different address reported within
    /// `LAN_CANDIDATE_MIN_CHANGE` is still refused, so a disconnect and rejoin loop
    /// cannot sweep a peer's network.
    #[tokio::test]
    async fn disconnect_forgets_the_lan_candidate_and_the_pair_keys() {
        use crate::test_helpers::make_node_actor_defexp;
        use std::time::Instant;

        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let node_addr: IpAddr = "fd5a:5052::10".parse().unwrap();
        let node = make_node_actor_defexp("fd5a:5052::10", "node-1", "[fd5a:5052::100]:1234");
        asm.actor_mgr
            .add_node(&node, false, &Default::default())
            .await
            .unwrap();
        let first: SocketAddr = "10.1.0.5:5001".parse().unwrap();
        asm.lan_candidates
            .start_session(node_addr, Some(first), Instant::now());
        assert_eq!(asm.lan_candidates.get(&node_addr), Some(first));
        let peer: IpAddr = "fd5a:5052::20".parse().unwrap();
        let key = asm.topo_mgr.zbolt_key(&node_addr, &peer).unwrap();

        crate::journal::disconnect(
            &asm,
            node_addr,
            vsapi::DisconnectReason::Admin,
            crate::journal::Requester::Service("test"),
        )
        .await
        .unwrap();

        assert_eq!(asm.lan_candidates.get(&node_addr), None);
        assert_ne!(
            asm.topo_mgr.zbolt_key(&node_addr, &peer).unwrap(),
            key,
            "the node's pair keys go with its session"
        );
        let second: SocketAddr = "192.168.7.9:5001".parse().unwrap();
        assert_eq!(
            asm.lan_candidates
                .start_session(node_addr, Some(second), Instant::now()),
            None,
            "the change history outlives the disconnect"
        );
    }

    /// PR #45 review (Codex P2): if an adapter's actor record cannot be removed,
    /// its pool address must stay allocated -- recycling it would collide with the
    /// surviving record -- and the teardown fails.
    #[tokio::test]
    async fn remove_departed_adapters_keeps_address_when_removal_fails() {
        use crate::db::FaultMode;
        use crate::test_helpers::{make_adapter_actor_defexp, make_node_actor_defexp};
        use libeval::actor::Role;

        let (asm, _rx, db) = crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        let node_addr: IpAddr = "fd5a:5052::10".parse().unwrap();
        let pooled = asm.net_mgr.get_next_zpr_addr(&Role::Adapter).unwrap();
        asm.actor_mgr
            .add_node(
                &make_node_actor_defexp("fd5a:5052::10", "node-1", "[fd5a:5052::100]:1234"),
                false,
                &Default::default(),
            )
            .await
            .unwrap();
        asm.actor_mgr
            .add_adapter_via_node(
                &make_adapter_actor_defexp(&pooled.to_string(), "pooled"),
                &node_addr,
                &Default::default(),
            )
            .await
            .unwrap();

        // A rejected pipeline makes the actor-record removal fail.
        db.set_set_ex_fault(FaultMode::Reject);
        let removed = asm.cc.remove_departed_adapters(&asm, &[pooled]).await;
        db.set_set_ex_fault(FaultMode::None);

        assert!(removed.is_err(), "a failed removal must fail the teardown");
        assert!(
            asm.net_mgr.take_zpr_addr(&pooled).is_err(),
            "the address of a surviving actor must stay allocated"
        );
    }

    // ---- multi-blob authentication (zipline#7) ----

    pub(crate) fn make_connect_request(blobs: Vec<AuthBlob>, cn: &str) -> ConnectRequest {
        ConnectRequest {
            blobs,
            claims: vec![claim(key::CN, cn)],
            substrate_addr: "127.0.0.1".parse().unwrap(),
            dock_interface: 0,
            a2a_dh_public_key: PublicKey::new(&[7u8; 32]),
        }
    }

    /// An SS blob whose signature verifies against the keypair's policy bootstrap key,
    /// stamped `now`: since zipline#137 every SS path enforces the
    /// ±[config::MAX_CLOCK_SKEW_SECS] window, so a fixed timestamp would never
    /// authenticate. Tests that need a specific timestamp use [make_ss_blob_at].
    pub(crate) fn make_valid_ss_blob(privkey: &PKey<Private>, cn: &str) -> AuthBlob {
        let challenge = b"multi-blob-challenge";
        let timestamp = unix_now();
        let signature = sign_node_challenge(privkey, timestamp, cn, challenge);
        AuthBlob::SS(SelfSignedBlob {
            alg: ChallengeAlg::RsaSha256Pkcs1v15,
            challenge: challenge.to_vec(),
            cn: cn.to_string(),
            timestamp,
            signature,
        })
    }

    /// A valid SS blob carrying an explicit `timestamp`, for exercising the
    /// SS reauth arm's clock-skew window (zipline#120).
    fn make_ss_blob_at(privkey: &PKey<Private>, cn: &str, timestamp: u64) -> AuthBlob {
        let challenge = b"reauth-challenge";
        let signature = sign_node_challenge(privkey, timestamp, cn, challenge);
        AuthBlob::SS(SelfSignedBlob {
            alg: ChallengeAlg::RsaSha256Pkcs1v15,
            challenge: challenge.to_vec(),
            cn: cn.to_string(),
            timestamp,
            signature,
        })
    }

    /// As [make_valid_ss_blob], kept as an alias from before zipline#137
    /// (when `make_valid_ss_blob` still signed a fixed timestamp and only
    /// the reauth arm enforced the skew window).
    fn make_fresh_ss_blob(privkey: &PKey<Private>, cn: &str) -> AuthBlob {
        make_ss_blob_at(
            privkey,
            cn,
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
    }

    /// zipline#137: a stale SS blob timestamp — outside the
    /// ±[config::MAX_CLOCK_SKEW_SECS] window on the past side — is rejected on
    /// the adapter CONNECT path with a generic `AuthenticationFailed` that
    /// echoes no timestamp, mirroring the reauthorize SS arm's bound
    /// (zipline#120).
    #[tokio::test]
    async fn test_connect_rejects_stale_ss_blob_timestamp() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-adapter.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        install_bootstrap_policy(&asm, cn, &pubkey_der).await;
        let cc = make_cc("test-vs");
        let stale = unix_now() - (crate::config::MAX_CLOCK_SKEW_SECS + 60);
        let req = make_connect_request(vec![make_ss_blob_at(&privkey, cn, stale)], cn);

        let result = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await;

        match result {
            Err(ServiceError::AuthenticationFailed(msg)) => {
                assert!(
                    !msg.contains(&stale.to_string()),
                    "the rejection must not echo the blob timestamp: {msg}"
                );
            }
            other => {
                panic!("a stale SS blob timestamp must fail connect authentication, got {other:?}")
            }
        }
    }

    /// zipline#137: the connect-path skew bound is symmetric (`abs_diff`) — a
    /// FUTURE timestamp beyond the window is rejected the same way.
    #[tokio::test]
    async fn test_connect_rejects_future_ss_blob_timestamp() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-adapter.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        install_bootstrap_policy(&asm, cn, &pubkey_der).await;
        let cc = make_cc("test-vs");
        let future = unix_now() + crate::config::MAX_CLOCK_SKEW_SECS + 60;
        let req = make_connect_request(vec![make_ss_blob_at(&privkey, cn, future)], cn);

        let result = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await;

        match result {
            Err(ServiceError::AuthenticationFailed(msg)) => {
                assert!(
                    !msg.contains(&future.to_string()),
                    "the rejection must not echo the blob timestamp: {msg}"
                );
            }
            other => {
                panic!("a future SS blob timestamp must fail connect authentication, got {other:?}")
            }
        }
    }

    /// zipline#137: the bound is `>`, not `>=` — a blob stamped exactly
    /// `now − MAX_CLOCK_SKEW_SECS` still authenticates, mirroring the reauth
    /// arm at the boundary.
    ///
    /// Review fix (vs#44): the verifier's clock is PINNED via
    /// [ConnectionControl::authenticate_ss_blob_at]. Sampling the wall clock
    /// twice — once here to stamp the blob and once inside the skew check —
    /// leaves a window where a tick to the next second turns a skew of exactly
    /// MAX into MAX+1, so the earlier connect-path version of this test could
    /// intermittently fail even though the implementation was correct. With a
    /// fixed `now` the test deterministically distinguishes `>` from `>=`:
    /// skew == MAX authenticates, skew == MAX+1 is rejected, on both sides.
    #[tokio::test]
    async fn test_ss_blob_skew_boundary_fixed_clock() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-adapter.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        install_bootstrap_policy(&asm, cn, &pubkey_der).await;
        let cc = make_cc("test-vs");
        let psnap = asm.policy_mgr.get_current_snapshot();
        let cn_claim = vec![Attribute::builder(key::CN).value(cn)];

        let now_secs = unix_now();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(now_secs);
        let max = crate::config::MAX_CLOCK_SKEW_SECS;
        let ssb_at = |ts: u64| match make_ss_blob_at(&privkey, cn, ts) {
            AuthBlob::SS(ssb) => ssb,
            other => panic!("make_ss_blob_at must yield an SS blob, got {other:?}"),
        };

        // skew == MAX, past and future side: authenticates (the bound is `>`).
        for ts in [now_secs - max, now_secs + max] {
            cc.authenticate_ss_blob_at(psnap.policy(), &ssb_at(ts), &cn_claim, now)
                .expect("a blob at the exact skew boundary must authenticate (the bound is `>`)");
        }

        // skew == MAX + 1, past and future side: rejected.
        for ts in [now_secs - max - 1, now_secs + max + 1] {
            match cc.authenticate_ss_blob_at(psnap.policy(), &ssb_at(ts), &cn_claim, now) {
                Err(ServiceError::AuthenticationFailed(msg)) => {
                    assert!(
                        !msg.contains(&ts.to_string()),
                        "the rejection must not echo the blob timestamp: {msg}"
                    );
                }
                other => panic!(
                    "a blob one second past the skew boundary must be rejected, got {other:?}"
                ),
            }
        }
    }

    /// A syntactically-present OIDC blob naming an issuer no trusted service
    /// declares. Under zipline#11 this is a real validation failure (paramError), which
    /// keeps this fixture useful for the fail-closed property below.
    fn oidc_stub_blob() -> AuthBlob {
        AuthBlob::Oidc(zpr::vsapi_types::OidcBlob {
            issuer: "https://issuer.example".to_string(),
            id_token: "stub-token".to_string(),
            nonce: "stub-nonce".to_string(),
        })
    }

    /// Zero auth blobs is a malformed request: authentication requires at least one.
    #[tokio::test]
    async fn test_zero_blobs_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let req = make_connect_request(Vec::new(), "test-node.zpr");
        let result = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await;
        match result {
            Err(ServiceError::Param(msg)) => {
                assert_eq!(msg, "at least one auth blob is required")
            }
            other => panic!("expected Param error, got {:?}", other),
        }
    }

    /// Presented-and-invalid fails closed: a connection carrying a VALID SS blob plus
    /// an OIDC blob naming an undeclared issuer fails as a whole -- the valid device
    /// authentication does not rescue it -- and no actor is persisted.
    #[tokio::test]
    async fn test_two_blobs_ss_and_oidc_stub_fails_whole_connection() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_policy(cn, &pubkey_der))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let req =
            make_connect_request(vec![make_valid_ss_blob(&privkey, cn), oidc_stub_blob()], cn);

        let result = cc
            .authenticate_adapter_or_node(asm.clone(), req, &"fd5a:5052::1".parse().unwrap())
            .await;

        match result {
            Err(ServiceError::ApiResponse(api)) => {
                assert!(
                    matches!(api.code, zpr::vsapi_types::ErrorCode::ParamError),
                    "expected paramError for undeclared issuer, got {:?}",
                    api.code
                )
            }
            other => panic!("expected ApiResponse error, got {:?}", other),
        }
        // The failed connection must not leave an actor behind.
        assert!(
            asm.actor_mgr.list_actors(None).await.unwrap().is_empty(),
            "no actor may be persisted for a failed multi-blob connection"
        );
    }

    /// Two blobs authenticating the same namespace are a protocol error, even when
    /// both are individually valid.
    #[tokio::test]
    async fn test_duplicate_device_blob_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_policy(cn, &pubkey_der))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let req = make_connect_request(
            vec![
                make_valid_ss_blob(&privkey, cn),
                make_valid_ss_blob(&privkey, cn),
            ],
            cn,
        );

        let result = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await;

        match result {
            Err(ServiceError::Param(msg)) => {
                assert_eq!(msg, "duplicate device authentication")
            }
            other => panic!("expected Param error, got {:?}", other),
        }
    }

    /// A connection with no device blob must not end up with an authenticated CN: the
    /// claimed CN stays unauthenticated through authorize_connection. Pins the
    /// no-CN-promotion behaviour the multi-blob loop relies on (zipline#7).
    #[tokio::test]
    async fn test_cn_not_authenticated_without_device_blob() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = policy_from_container(
            crate::test_helpers::make_trusted_service_policy_with_identity(
                "idp",
                "file",
                Some(3600),
                &["oidc-subject -> user.oidc-subject"],
                &["oidc-subject"],
            ),
        );

        // Authenticated: user identity only (as the zipline#11 OIDC arm will produce).
        let authd = vec![
            Attribute::builder(key::USER_AUTHORITY)
                .expires_in(Duration::from_secs(600))
                .value("idp"),
            Attribute::builder("user.oidc-subject")
                .expires_in(Duration::from_secs(600))
                .value("alice-sub"),
        ];
        let unauthd = vec![Attribute::builder(key::CN).value("some-device.zpr")];

        let actor = cc
            .authorize_connection(
                asm,
                &snap(policy, Vec::new()),
                "some-device.zpr",
                unauthd,
                authd,
                0,
            )
            .await
            .expect("user-only connection should authorize");

        // The claimed CN was never authenticated, so the actor carries no CN
        // attribute and the CN is not an identity key.
        assert!(actor.get_attribute(key::CN).is_none());
        assert!(!actor.identity_keys_iter().any(|k| k == key::CN));
    }

    /// Spec regression (OIDC.md failure rule): a user-only actor claiming a foreign
    /// device CN must not have that CN sent to trusted services as a lookup identity,
    /// and must not inherit the claimed device's attributes.
    #[tokio::test]
    async fn test_user_only_actor_claiming_foreign_cn_gets_no_cn_attributes() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = policy_from_container(
            crate::test_helpers::make_trusted_service_policy_with_identity(
                "capture",
                "file",
                Some(3600),
                &["oidc-subject -> user.oidc-subject"],
                &["oidc-subject"],
            ),
        );
        // The store holds the privileged device's attributes, keyed by its CN value.
        let svc = register_capturing_ts(&asm, "server1.zpr", &[("device.role", "admin")]);

        // Authenticated: only the user subject. The foreign CN is a bare claim.
        let authd = vec![
            Attribute::builder("user.oidc-subject")
                .expires_in(Duration::from_secs(600))
                .value("alice-sub"),
        ];
        let unauthd = vec![Attribute::builder(key::CN).value("server1.zpr")];

        let actor = cc
            .authorize_connection(
                asm,
                &snap(policy, vec![svc.clone()]),
                "server1.zpr",
                unauthd,
                authd,
                0,
            )
            .await
            .expect("user-only connection should authorize");

        // The lookup identities sent to the source were only the user subject pair.
        assert_eq!(
            *svc.calls.lock().unwrap(),
            vec![vec![(
                "user.oidc-subject".to_string(),
                "alice-sub".to_string()
            )]]
        );
        // And none of the claimed device's attributes reached the actor.
        assert!(
            actor.get_attribute("device.role").is_none(),
            "actor must not inherit the claimed device's attributes"
        );
    }

    // ---- device.* attributes from a declared trusted service (zipline#50) ----

    /// Test gate for the hostname design (zipline#50, positive): a `device.*`
    /// attribute vended by a DECLARED trusted service, keyed on the builtin
    /// authenticated `device.zpr.adapter.cn` lookup identity, lands on the actor
    /// record — multi-valued, and sourced to the service rather than the peer.
    /// This pins the vending path the hostname design assumes already works; no
    /// production change should be needed for it to pass.
    #[tokio::test]
    async fn device_attr_from_declared_service_reaches_actor_multivalued() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");

        // A declared `file` trusted service mapping `h -> device.hostname{}`
        // (multi-valued). No policy-declared identity attributes: the builtin
        // `device.zpr.adapter.cn` is the lookup identity, as for an
        // RSA-authenticated device.
        let policy = policy_from_container(crate::test_helpers::make_trusted_service_policy(
            "capture",
            "file",
            Some(3600),
            &["h -> device.hostname{}"],
        ));
        // The store knows the device by CN and vends TWO values for the key.
        let svc = register_capturing_ts(
            &asm,
            "device-1.zpr.org",
            &[
                ("device.hostname", "somename"),
                ("device.hostname", "m-7f3a2b"),
            ],
        );

        // As authenticate_zpr_entity_rsa would push after signature verification.
        let authd = vec![Attribute::builder(key::CN).value("device-1.zpr.org")];

        let actor = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, vec![svc.clone()]),
                "device-1.zpr.org",
                Vec::new(),
                authd,
                0,
            )
            .await
            .expect("device connection should authorize");

        // The lookup call was keyed on the authenticated adapter CN.
        assert_eq!(
            *svc.calls.lock().unwrap(),
            vec![vec![(key::CN.to_string(), "device-1.zpr.org".to_string())]]
        );
        // The attribute reached the actor with BOTH values...
        let hostname = actor
            .get_attribute("device.hostname")
            .expect("device.hostname vended by the declared service must reach the actor");
        assert_eq!(
            hostname.get_value(),
            ["somename".to_string(), "m-7f3a2b".to_string()]
        );
        // ...and it is sourced to the trusted service, not the peer.
        assert_eq!(hostname.get_source(), "capture");
    }

    /// zipline#50, negative: a peer-asserted `device.hostname` is an
    /// unauthenticated claim and must never reach the actor. Only the trusted
    /// service's value survives — the scrub in `approve_connection` commits
    /// unauthenticated claims only for `zpr.addr` under a matched join policy
    /// that pins `zpr.addr`, never for arbitrary `device.*` keys.
    #[tokio::test]
    async fn peer_asserted_device_hostname_is_not_authenticated() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");

        let policy = policy_from_container(crate::test_helpers::make_trusted_service_policy(
            "capture",
            "file",
            Some(3600),
            &["h -> device.hostname{}"],
        ));
        // The store vends the fleet-recorded hostname for this device.
        let svc = register_capturing_ts(
            &asm,
            "device-1.zpr.org",
            &[("device.hostname", "fleet-name")],
        );

        // Authenticated: the CN. The peer also CLAIMS a hostname of its choosing.
        let authd = vec![Attribute::builder(key::CN).value("device-1.zpr.org")];
        let unauthd = vec![Attribute::builder("device.hostname").value("evil-name")];

        let actor = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, vec![svc.clone()]),
                "device-1.zpr.org",
                unauthd,
                authd,
                0,
            )
            .await
            .expect("device connection should authorize");

        // The actor's hostname is exactly what the trusted service vended --
        // the peer-asserted value appears nowhere, and the source is the
        // service, not the peer.
        let hostname = actor
            .get_attribute("device.hostname")
            .expect("the service-vended hostname should reach the actor");
        assert_eq!(hostname.get_value(), ["fleet-name".to_string()]);
        assert_eq!(hostname.get_source(), "capture");
        assert!(
            !hostname.get_value().iter().any(|v| v == "evil-name"),
            "peer-asserted hostname must not reach the actor"
        );
    }

    // ---- OIDC blob on the connect path (zipline#11) ----

    use crate::oidc::mint::{TEST_KID, test_rsa_pem, token as mint_token};
    use crate::test_helpers::{make_oidc_connect_policy, make_test_oidc_config};
    use serde_json::json;
    use zpr::policy_types::OidcConfig;
    use zpr::vsapi_types::{ApiResponseError, ErrorCode, OidcBlob};

    /// Issuer/client of the fixture config ([make_test_oidc_config]).
    const OIDC_ISSUER: &str = "https://accounts.google.com";
    const OIDC_CLIENT_ID: &str = "test-client-id.apps.googleusercontent.com";
    /// The nonce the connect request binds its token to.
    const OIDC_NONCE: &str = "test-nonce-1";
    /// The subject minted into the test tokens.
    const OIDC_SUB: &str = "test-sub-12345";
    /// The claim -> ZPR attribute mappings the zipline#11 test policies declare.
    const OIDC_MAPPINGS: &[&str] = &[
        "sub -> user.oidc-subject",
        "email -> user.email",
        "hd -> user.domain",
    ];
    /// `expiration_seconds` in the zipline#11 test policies (12 h).
    pub(crate) const OIDC_LIFETIME_SECS: u32 = 43200;

    /// Unix seconds for "now" (the JWT library validates `exp` against real time).
    pub(super) fn unix_now() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// A fully valid claim set for the fixture provider; tests override fields.
    pub(crate) fn oidc_base_claims() -> serde_json::Value {
        json!({
            "iss": OIDC_ISSUER,
            "aud": OIDC_CLIENT_ID,
            "sub": OIDC_SUB,
            "exp": unix_now() + 3600,
            "iat": unix_now(),
            "nonce": OIDC_NONCE,
            "hd": "example.com",
            "email": "jane@example.com",
            "email_verified": true,
        })
    }

    /// Sign `claims` with the fixture RSA key under the standard kid.
    pub(super) fn mint_signed(claims: serde_json::Value) -> String {
        let signing_key = jwt::EncodingKey::from_rsa_pem(test_rsa_pem()).unwrap();
        mint_token(claims, TEST_KID, jwt::Algorithm::RS256, &signing_key)
    }

    /// An OIDC auth blob for the fixture issuer carrying `id_token`.
    pub(super) fn oidc_blob(id_token: String) -> AuthBlob {
        AuthBlob::Oidc(OidcBlob {
            issuer: OIDC_ISSUER.to_string(),
            id_token,
            nonce: OIDC_NONCE.to_string(),
        })
    }

    /// Install the standard zipline#11 OIDC policy (no bootstrap keys, join-any) on `asm`.
    pub(super) async fn install_oidc_policy(asm: &Arc<Assembly>, oidc: OidcConfig) {
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS,
                OIDC_MAPPINGS,
                &["sub"],
                oidc,
                &[],
                &[],
            ))
            .await
            .expect("test policy should install");
    }

    /// Unwrap a connect failure into its wire-classified [ApiResponseError].
    fn expect_api_response(result: Result<Actor, ServiceError>) -> ApiResponseError {
        match result {
            Err(ServiceError::ApiResponse(api)) => api,
            other => panic!("expected ApiResponse error, got {:?}", other),
        }
    }

    /// A valid OIDC-only connect stamps `user.zpr.authority = ["google"]`, the mapped
    /// claims arrive as authenticated claims, the identity keys are the
    /// mapped sub then the user authority (after the VS ident JWT), and nothing in the
    /// device namespace is asserted.
    #[tokio::test]
    async fn test_oidc_only_connect_yields_user_authority_and_claims() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, make_test_oidc_config()).await;
        let cc = make_cc("test-vs");
        let req = make_connect_request(vec![oidc_blob(mint_signed(oidc_base_claims()))], "some.cn");

        let actor = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await
            .expect("valid OIDC connect should authorize");

        assert_eq!(
            actor
                .get_attribute(key::USER_AUTHORITY)
                .expect("user authority must be stamped")
                .get_value(),
            &vec!["google".to_string()]
        );
        assert_eq!(
            actor
                .get_attribute("user.oidc-subject")
                .expect("mapped sub must be present")
                .get_single_value()
                .unwrap(),
            OIDC_SUB
        );
        assert_eq!(
            actor
                .get_attribute("user.email")
                .expect("mapped email must be present")
                .get_single_value()
                .unwrap(),
            "jane@example.com"
        );
        assert_eq!(
            actor
                .get_attribute("user.domain")
                .expect("mapped hd must be present")
                .get_single_value()
                .unwrap(),
            "example.com"
        );
        // lookup_identity_keys order (mapped sub) then the namespaced authority;
        // the VS ident JWT is prepended at order 0 by the connect path.
        let ikeys: Vec<&str> = actor.identity_keys_iter().map(|k| k.as_str()).collect();
        assert_eq!(
            ikeys,
            vec![ATTR_KEY_VS_IDENT, "user.oidc-subject", key::USER_AUTHORITY]
        );
        // No device identity was authenticated.
        assert!(actor.get_attribute(key::DEVICE_AUTHORITY).is_none());
        assert!(actor.get_attribute(key::CN).is_none());
        assert!(
            actor
                .attrs_iter()
                .all(|a| !a.get_key().starts_with("device.")),
            "no device.* attribute may be asserted by a user-only login"
        );
    }

    /// Regression (one-node-oidc-test.sh): a user-only adapter presents no device
    /// blob, and the node therefore sends **no** `device.zpr.adapter.cn` claim at all
    /// (core/adapter/ph/src/visa_mgmt.rs only emits the CN claim from a
    /// self-signed blob). The connect entry point must not demand that claim; the
    /// other OIDC-only tests all go through `make_connect_request`, which always
    /// supplies a CN, so they never exercised the real wire shape.
    #[tokio::test]
    async fn test_oidc_only_connect_without_cn_claim_authorizes() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, make_test_oidc_config()).await;
        let cc = make_cc("test-vs");
        let mut req =
            make_connect_request(vec![oidc_blob(mint_signed(oidc_base_claims()))], "some.cn");
        // What a bootstrap-key-less adapter actually sends: no claims at all.
        req.claims = Vec::new();

        let actor = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await
            .expect("user-only connect without a CN claim should authorize");

        assert!(actor.get_attribute(key::CN).is_none());
        assert_eq!(
            actor
                .get_attribute("user.oidc-subject")
                .expect("mapped sub must be present")
                .get_single_value()
                .unwrap(),
            OIDC_SUB
        );
    }

    /// SS + OIDC in one connect: both namespaced authorities are stamped and both are
    /// registered as identity keys.
    #[tokio::test]
    async fn test_ss_plus_oidc_connect_yields_both_authorities() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS,
                OIDC_MAPPINGS,
                &["sub"],
                make_test_oidc_config(),
                &[(cn, &pubkey_der)],
                &[],
            ))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let req = make_connect_request(
            vec![
                make_valid_ss_blob(&privkey, cn),
                oidc_blob(mint_signed(oidc_base_claims())),
            ],
            cn,
        );

        let actor = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await
            .expect("SS+OIDC connect should authorize");

        assert_eq!(
            actor
                .get_attribute(key::DEVICE_AUTHORITY)
                .expect("device authority must be stamped")
                .get_value(),
            &vec![key::AUTHORITY_METHOD_BOOTSTRAP.to_string()]
        );
        assert_eq!(
            actor
                .get_attribute(key::USER_AUTHORITY)
                .expect("user authority must be stamped")
                .get_value(),
            &vec!["google".to_string()]
        );
        assert!(
            actor
                .identity_keys_iter()
                .any(|k| k == key::DEVICE_AUTHORITY),
            "device authority must be an identity key"
        );
        assert!(
            actor.identity_keys_iter().any(|k| k == key::USER_AUTHORITY),
            "user authority must be an identity key"
        );
    }

    /// A nonce mismatch fails the whole connection with `invalidSignature`, even when a
    /// valid SS blob is also presented, and no actor is persisted (fail closed).
    #[tokio::test]
    async fn test_oidc_wrong_nonce_fails_whole_connection_invalid_signature() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS,
                OIDC_MAPPINGS,
                &["sub"],
                make_test_oidc_config(),
                &[(cn, &pubkey_der)],
                &[],
            ))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let mut claims = oidc_base_claims();
        claims["nonce"] = json!("some-other-nonce");
        let req = make_connect_request(
            vec![
                make_valid_ss_blob(&privkey, cn),
                oidc_blob(mint_signed(claims)),
            ],
            cn,
        );

        let result = cc
            .authenticate_adapter_or_node(asm.clone(), req, &"fd5a:5052::1".parse().unwrap())
            .await;

        let api = expect_api_response(result);
        assert!(
            matches!(api.code, ErrorCode::InvalidSignature),
            "expected invalidSignature, got {:?}",
            api.code
        );
        assert!(
            asm.actor_mgr.list_actors(None).await.unwrap().is_empty(),
            "no actor may be persisted for a failed multi-blob connection"
        );
    }

    /// A consumer account (no `hd` claim) against a domain-restricted provider is
    /// rejected with `authError`.
    #[tokio::test]
    async fn test_oidc_consumer_account_no_hd_rejected_auth_error() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let restricted = OidcConfig {
            allowed_domains: vec!["example.com".to_string()],
            ..make_test_oidc_config()
        };
        install_oidc_policy(&asm, restricted).await;
        let cc = make_cc("test-vs");
        let mut claims = oidc_base_claims();
        claims.as_object_mut().unwrap().remove("hd");
        let req = make_connect_request(vec![oidc_blob(mint_signed(claims))], "some.cn");

        let result = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await;

        let api = expect_api_response(result);
        assert!(
            matches!(api.code, ErrorCode::AuthError),
            "expected authError, got {:?}",
            api.code
        );
    }

    /// A blob naming an issuer with no declared trusted service is a `paramError`,
    /// and the error does not echo the attacker-supplied issuer string.
    #[tokio::test]
    async fn test_oidc_unknown_issuer_param_error() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, make_test_oidc_config()).await;
        let cc = make_cc("test-vs");
        let unknown_issuer = "https://idp.attacker.example";
        let req = make_connect_request(
            vec![AuthBlob::Oidc(OidcBlob {
                issuer: unknown_issuer.to_string(),
                id_token: mint_signed(oidc_base_claims()),
                nonce: OIDC_NONCE.to_string(),
            })],
            "some.cn",
        );

        let result = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await;

        let api = expect_api_response(result);
        assert!(
            matches!(api.code, ErrorCode::ParamError),
            "expected paramError, got {:?}",
            api.code
        );
        assert!(
            !api.message.contains(unknown_issuer),
            "error must not echo the blob's issuer: {}",
            api.message
        );
    }

    /// With no keys at all (empty seed, fetch never succeeded) the failure is
    /// `temporarilyUnavailable` with a non-zero retry hint.
    #[tokio::test]
    async fn test_oidc_no_keys_temporarily_unavailable() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        // Empty seed; a jwks_uri exists (so the key source is viable) but the
        // endpoint only serves errors, so the on-demand priming refresh fails
        // and the current key set stays empty.
        let addr = spawn_jwks_http_server(500, String::new()).await;
        let keyless = OidcConfig {
            seed_jwks: String::new(),
            jwks_uri: format!("http://{addr}/jwks"),
            ..make_test_oidc_config()
        };
        install_oidc_policy(&asm, keyless).await;
        let cc = make_cc("test-vs");
        let req = make_connect_request(vec![oidc_blob(mint_signed(oidc_base_claims()))], "some.cn");

        let result = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await;

        let api = expect_api_response(result);
        assert!(
            matches!(api.code, ErrorCode::TemporarilyUnavailable),
            "expected temporarilyUnavailable, got {:?}",
            api.code
        );
        assert_eq!(api.retry_in, config::OIDC_NO_KEYS_RETRY_SECS);
    }

    /// Plain-HTTP responder answering `status`/`body` on `/jwks` (connect-path
    /// twin of the jwks.rs test server).
    async fn spawn_jwks_http_server(status: u16, body: String) -> std::net::SocketAddr {
        let status = axum::http::StatusCode::from_u16(status).unwrap();
        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get(move || {
                let body = body.clone();
                async move { (status, body) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    /// Review fix (PR #6): a provider with an empty `seed_jwks` but a usable
    /// `jwks_uri` acquires its first key set on demand — the NoKeys outcome
    /// triggers the same one-refresh-and-retry as UnknownKid, so the first
    /// valid login primes the cache instead of every login failing
    /// `temporarilyUnavailable` forever.
    #[tokio::test]
    async fn test_oidc_empty_seed_primes_keys_from_jwks_uri() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let jwks_body = include_str!("../tests/data/oidc-test-jwks.json").to_string();
        let addr = spawn_jwks_http_server(200, jwks_body).await;
        let empty_seed = OidcConfig {
            seed_jwks: String::new(),
            jwks_uri: format!("http://{addr}/jwks"),
            ..make_test_oidc_config()
        };
        install_oidc_policy(&asm, empty_seed).await;
        let cc = make_cc("test-vs");
        let req = make_connect_request(vec![oidc_blob(mint_signed(oidc_base_claims()))], "some.cn");

        let actor = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await
            .expect("first login must prime the empty JWKS cache and authorize");

        assert_eq!(
            actor
                .get_attribute(key::USER_AUTHORITY)
                .expect("user authority must be stamped")
                .get_value(),
            &vec!["google".to_string()]
        );
    }

    /// A fully valid user login that no join policy admits still connects: a join
    /// policy grants a role and services, and an actor without one simply has
    /// neither -- exactly the device-only #227 case. Refusing the connection was
    /// the wrong lever ("only admit logins vouched by service X" is a policy
    /// feature ZPL cannot yet express), so authentication alone admits the
    /// endpoint and communication policy decides what it may reach.
    #[tokio::test]
    async fn test_valid_login_no_join_policy_connects() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        // The only join policy requires a domain this login does not have.
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS,
                OIDC_MAPPINGS,
                &["sub"],
                make_test_oidc_config(),
                &[],
                &[("user.domain", "blocked.example")],
            ))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let req = make_connect_request(vec![oidc_blob(mint_signed(oidc_base_claims()))], "some.cn");

        let actor = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await
            .expect("a validated login must connect without a matching join policy");

        // Authenticated, so the user identity is on the actor ...
        assert_eq!(
            actor
                .get_attribute(key::USER_AUTHORITY)
                .expect("user authority must be stamped")
                .get_value(),
            &vec!["google".to_string()]
        );
        // ... but no join policy matched, so it provides no services.
        assert!(
            actor.get_attribute(key::SERVICES).is_none(),
            "no join policy matched, so the actor must provide no services"
        );
    }

    /// Review fix (PR #6): OIDC validation and authorization must run under one
    /// policy. The provider store is resolved from the same [PolicySnapshot]
    /// that later authorizes the connection, so a concurrent policy update
    /// cannot validate a token under one revision's provider config and
    /// authorize the mapped claims under another. This exercises the seam: a
    /// snapshot taken before an update keeps resolving its own revision's
    /// provider even after ts_mgr has been swapped to a policy without one.
    #[tokio::test]
    async fn test_oidc_validation_pinned_to_policy_snapshot() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, make_test_oidc_config()).await;
        let cc = make_cc("test-vs");
        let pinned = asm.policy_mgr.get_current_snapshot();

        // A concurrent policy update removes the provider entirely; the
        // manager's live list no longer knows the issuer.
        let (_, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_bootstrap_key(
                "other.zpr",
                &pubkey_der,
            ))
            .await
            .unwrap();
        assert!(
            asm.ts_mgr.oidc_service_for_issuer(OIDC_ISSUER).is_none(),
            "precondition: the live trusted-service list must have dropped the provider"
        );

        // An in-flight authentication that captured `pinned` before the update
        // still validates against that snapshot's provider (and would then
        // authorize under the same snapshot's policy).
        let AuthBlob::Oidc(blob) = oidc_blob(mint_signed(oidc_base_claims())) else {
            unreachable!()
        };
        let outcome = cc
            .authenticate_oidc_blob(&pinned, &blob)
            .await
            .expect("the pinned snapshot's provider must keep serving the in-flight connect");
        assert!(
            outcome.iter().any(|a| a.get_key() == key::USER_AUTHORITY),
            "outcome must carry the user authority from the pinned provider"
        );
    }

    /// T2 (zipline#42): the dual-clock helper. (a) with the same session
    /// ceiling, a later `iat` yields a strictly later expiry (the renewal
    /// window is iat-anchored); (b) a ceiling sooner than `iat + lifetime`
    /// wins; (e) no ceiling (`max_auth_age_seconds = 0`) means the expiry is
    /// `iat + lifetime` alone.
    #[test]
    fn test_compute_authority_expiry_dual_clock() {
        let lifetime = Duration::from_secs(OIDC_LIFETIME_SECS as u64);
        let auth_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let iat1 = auth_time + Duration::from_secs(600);
        let iat2 = auth_time + Duration::from_secs(1200);
        let far_ceiling = auth_time + Duration::from_secs(1_000_000);

        // (a) same ceiling, later iat => strictly later expiry.
        let e1 = compute_authority_expiry(iat1, Some(far_ceiling), lifetime);
        let e2 = compute_authority_expiry(iat2, Some(far_ceiling), lifetime);
        assert_eq!(e1, iat1 + lifetime);
        assert!(e2 > e1, "renewal window must anchor on iat");

        // (b) ceiling sooner than iat + lifetime => ceiling wins.
        let near_ceiling = iat1 + Duration::from_secs(60);
        assert_eq!(
            compute_authority_expiry(iat1, Some(near_ceiling), lifetime),
            near_ceiling
        );

        // (e) no ceiling => iat + lifetime alone.
        assert_eq!(
            compute_authority_expiry(iat1, None, lifetime),
            iat1 + lifetime
        );
    }

    /// zipline#42 review (PR #18): expiry derivation must be total — no
    /// representable `iat` may panic the `iat + lifetime` sum. Overflow
    /// saturates conservatively (never past the ceiling when one exists).
    #[test]
    fn test_compute_authority_expiry_never_panics_on_extreme_iat() {
        // The latest representable SystemTime on this platform, by descent.
        let mut far = SystemTime::UNIX_EPOCH;
        let mut step = Duration::from_secs(u64::MAX);
        while step > Duration::ZERO {
            match far.checked_add(step) {
                Some(next) => far = next,
                None => step /= 2,
            }
        }
        let lifetime = Duration::from_secs(u64::MAX);

        // No ceiling: saturates instead of panicking.
        let e = compute_authority_expiry(far, None, lifetime);
        assert!(e >= far, "saturation must never move the expiry before iat");

        // With a ceiling, the ceiling still caps the saturated window.
        let ceiling = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
        assert_eq!(
            compute_authority_expiry(far, Some(ceiling), lifetime),
            ceiling
        );
    }

    /// T4 (zipline#42): `user.zpr.authority` expires at the dual-clock min.
    /// With `max_auth_age_seconds = 0` (no ceiling) and an `auth_time` an hour
    /// old, the expiry anchors on the fresh `iat` — a renewable session gets a
    /// full lifetime per refresh, regardless of the token's 1 h `exp`
    /// (reject-only) and of the old `auth_time`.
    #[tokio::test]
    async fn test_user_authority_expiry_is_dual_clock_min() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, make_test_oidc_config()).await;
        let cc = make_cc("test-vs");
        // Authenticated an hour ago; policy lifetime is 12 h and there is no
        // session ceiling, so the authority must expire ~12 h from the fresh
        // iat (i.e. ~ now + 12 h), NOT auth_time + 12 h.
        let iat = unix_now();
        let auth_time = iat - 3600;
        let mut claims = oidc_base_claims();
        claims["iat"] = json!(iat);
        claims["auth_time"] = json!(auth_time);
        let req = make_connect_request(vec![oidc_blob(mint_signed(claims))], "some.cn");

        let actor = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await
            .expect("valid OIDC connect should authorize");

        let expires = actor
            .get_attribute(key::USER_AUTHORITY)
            .expect("user authority must be stamped")
            .get_expires();
        let expected =
            SystemTime::UNIX_EPOCH + Duration::from_secs(iat + OIDC_LIFETIME_SECS as u64);
        let drift = expires
            .duration_since(expected)
            .unwrap_or_else(|e| e.duration());
        assert!(
            drift < Duration::from_secs(30),
            "authority expiry must be iat + lifetime when there is no ceiling (drift {}s)",
            drift.as_secs()
        );
    }

    /// T4 variant (zipline#42): when `auth_time + max_auth_age` lands sooner
    /// than `iat + lifetime`, the fixed session ceiling is what gets stamped.
    #[tokio::test]
    async fn test_user_authority_expiry_capped_by_session_ceiling() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let mut cfg = make_test_oidc_config();
        // Ceiling: auth_time + 2 h, far sooner than iat + 12 h lifetime.
        cfg.max_auth_age_seconds = 7200;
        install_oidc_policy(&asm, cfg).await;
        let cc = make_cc("test-vs");
        let iat = unix_now();
        let auth_time = iat - 3600; // 1 h into a 2 h window: still fresh
        let mut claims = oidc_base_claims();
        claims["iat"] = json!(iat);
        claims["auth_time"] = json!(auth_time);
        let req = make_connect_request(vec![oidc_blob(mint_signed(claims))], "some.cn");

        let actor = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await
            .expect("valid OIDC connect should authorize");

        let expires = actor
            .get_attribute(key::USER_AUTHORITY)
            .expect("user authority must be stamped")
            .get_expires();
        // The ceiling carries the acceptance clock-skew allowance (PR #18
        // review): auth_time + max_auth_age + clock_skew.
        let expected = SystemTime::UNIX_EPOCH
            + Duration::from_secs(auth_time + 7200 + crate::config::MAX_CLOCK_SKEW_SECS);
        let drift = expires
            .duration_since(expected)
            .unwrap_or_else(|e| e.duration());
        assert!(
            drift < Duration::from_secs(30),
            "authority expiry must be capped at auth_time + max_auth_age + clock_skew (drift {}s)",
            drift.as_secs()
        );
    }

    // ---- user.zpr.authority displacement by a decorating file store (zipline#24) ----

    /// A trusted service with a configurable source id that vends a fixed attribute
    /// set only when one of the lookup-identity values matches `known_value` --
    /// standing in for a file store holding a user record keyed on the mapped OIDC
    /// subject (zipline#24).
    struct KeyedNamedTrustedService {
        source_id: String,
        /// Identity value that owns `vends`.
        known_value: String,
        /// (ZPR attribute key, value) pairs vended when `known_value` matches.
        vends: Vec<(String, String)>,
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::AttributeLookup for KeyedNamedTrustedService {
        async fn get_attributes_for_actor(
            &self,
            identities: &[(String, String)],
        ) -> Result<Vec<Attribute>, ServiceError> {
            if identities.iter().any(|(_, v)| *v == self.known_value) {
                return Ok(self
                    .vends
                    .iter()
                    .map(|(k, v)| {
                        libeval::attribute::AttributeSource::new(self.source_id.clone())
                            .builder(k)
                            .expires_in(Duration::from_secs(600))
                            .value(v)
                    })
                    .collect());
            }
            Ok(Vec::new())
        }
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::TrustedServiceInterface for KeyedNamedTrustedService {
        async fn flush(&self) -> Result<(), ServiceError> {
            Ok(())
        }

        // Never flushed in these tests.

        fn get_source_id(&self) -> &str {
            &self.source_id
        }

        fn lookup(&self) -> Option<&dyn crate::trusted_services::AttributeLookup> {
            Some(self)
        }
    }

    /// zipline#24 (connect-path gate): a valid OIDC login through `google` must
    /// leave `user.zpr.authority == "google"` on the actor even when a second,
    /// decorating trusted service (`happyfile`, a file store vending the tag
    /// `user.zpr.tag.lazy` for the mapped subject) also answers the connect-time
    /// lookup.
    ///
    /// Today this FAILS: `happyfile`'s tag is a `user.*` key, so
    /// `derive_user_authority` mints `user.zpr.authority = happyfile` for it, that
    /// derived claim is pushed into `authd_claims` AFTER the OIDC arm's stamped
    /// `google`, and `approve_connection_detailed` commits claims with `add_attribute`
    /// in slice order -- last writer wins, so the actor ends up with `"happyfile"`.
    ///
    /// The store order handed to [PolicySnapshot::for_tests] is pinned explicitly
    /// (google's OIDC store first, happyfile second): production order is
    /// `policy.list_services()` -- a HashMap iteration upstream, stable per policy
    /// build but not sorted -- so the displacement direction must not be left to
    /// accident in this test.
    #[tokio::test]
    async fn test_oidc_connect_with_decorating_file_store_keeps_google_authority_zipline24() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        // Install a `google` OIDC policy mapping `sub -> user.sub` so the minted blob
        // validates and its mapped subject reaches the actor.
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS,
                &["sub -> user.sub"],
                &["sub"],
                make_test_oidc_config(),
                &[],
                &[],
            ))
            .await
            .expect("test policy should install");
        let cc = make_cc("test-vs");
        let pinned = asm.policy_mgr.get_current_snapshot();
        let google_store = pinned
            .oidc_service_for_issuer(OIDC_ISSUER)
            .expect("installed policy must declare the google provider");

        // The OIDC arm validates the token and stamps `user.zpr.authority = google`
        // plus the mapped subject -- exactly what authenticate_adapter_or_node feeds
        // into authorize_connection for a user-only login.
        let AuthBlob::Oidc(blob) = oidc_blob(mint_signed(oidc_base_claims())) else {
            unreachable!()
        };
        let outcome = cc
            .authenticate_oidc_blob(&pinned, &blob)
            .await
            .expect("minted token must validate");
        let authd = outcome;

        // Authorization policy declares BOTH trusted services, so `user.sub` is a
        // lookup-identity key and the join policy (no conditions) admits the login.
        let policy = policy_from_container(crate::test_helpers::make_trusted_services_policy(&[
            crate::test_helpers::TrustedServiceSpec {
                id: "google",
                api: "oidc",
                expiration_seconds: Some(3600),
                mappings: &["sub -> user.sub"],
                identity: &["sub"],
                oidc: Some(make_test_oidc_config()),
                attr_query: None,
            },
            crate::test_helpers::TrustedServiceSpec {
                id: "happyfile",
                api: "file",
                expiration_seconds: Some(3600),
                mappings: &["lazy -> #user.lazy"],
                identity: &[],
                oidc: None,
                attr_query: None,
            },
        ]));
        // happyfile's file-store mapping `lazy -> #user.lazy` produces the ZPR key
        // `user.zpr.tag.lazy` (attribute_mapper.rs), vended for the admitted subject.
        let happyfile = Arc::new(KeyedNamedTrustedService {
            source_id: "happyfile".to_string(),
            known_value: OIDC_SUB.to_string(),
            vends: vec![("user.zpr.tag.lazy".to_string(), String::new())],
        });
        // Store order PINNED: google first, happyfile second, so happyfile's derived
        // authority is pushed after google's stamped one and wins the last-writer race.
        let stores: Vec<Arc<dyn crate::trusted_services::TrustedServiceInterface>> =
            vec![google_store, happyfile];

        let actor = cc
            .authorize_connection(
                asm,
                &snap(policy, stores),
                "user-only",
                Vec::new(),
                authd,
                0,
            )
            .await
            .expect("user login with matching join policy should authorize");

        // The decoration arrived...
        assert!(
            actor.get_attribute("user.zpr.tag.lazy").is_some(),
            "happyfile's tag must reach the actor"
        );
        // ...but the authenticator's authority must survive it. FAILS today with
        // "happyfile" (zipline#24); fixed by zipline#25/#26.
        assert_eq!(
            actor
                .get_attribute(key::USER_AUTHORITY)
                .expect("user authority must be present")
                .get_value(),
            &vec!["google".to_string()],
            "the OIDC authenticator's authority must not be displaced by a decorating store"
        );
    }

    // ---- reauthorize: session-bound OIDC renewal (zipline#43) ----

    /// Unwrap any reauth failure into its wire-classified [ApiResponseError].
    fn api_err<T>(result: Result<T, ServiceError>) -> ApiResponseError {
        match result {
            Err(ServiceError::ApiResponse(api)) => api,
            Err(other) => panic!("expected ApiResponse error, got {other:?}"),
            Ok(_) => panic!("expected an error, got Ok"),
        }
    }

    /// Assert the uniform session-binding rejection: `authError` with the
    /// generic message, nothing echoed.
    fn assert_auth_rejected(api: ApiResponseError) {
        assert!(
            matches!(api.code, ErrorCode::AuthError),
            "unexpected code {:?}",
            api.code
        );
        assert_eq!(api.message, "authentication rejected");
    }

    /// A raw [OidcBlob] for the fixture issuer (the reauth path takes the blob
    /// directly, not the [AuthBlob] union). The blob-level nonce is unused on
    /// this path.
    fn oidc_raw_blob(id_token: String) -> OidcBlob {
        OidcBlob {
            issuer: OIDC_ISSUER.to_string(),
            id_token,
            nonce: String::new(),
        }
    }

    /// Connect an OIDC-only actor whose token was minted `iat` seconds ago and
    /// persist it behind `connect_via`, returning everything a reauth needs.
    /// The connect token carries no `auth_time`, so the recorded session
    /// anchor falls back to `iat` — reauth tokens must assert it explicitly.
    async fn reauth_fixture(
        iat_age_secs: u64,
    ) -> (Arc<Assembly>, ConnectionControl, Actor, IpAddr, u64) {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, make_test_oidc_config()).await;
        let cc = make_cc("test-vs");
        let connect_via: IpAddr = "fd5a:5052::1".parse().unwrap();
        let iat1 = unix_now() - iat_age_secs;
        let mut claims = oidc_base_claims();
        claims["iat"] = json!(iat1);
        let req = make_connect_request(vec![oidc_blob(mint_signed(claims))], "some.cn");
        let actor = persist_connected_adapter(
            &asm,
            cc.authenticate_and_fetch(asm.clone(), req, &connect_via)
                .await
                .expect("fixture connect must authorize"),
            &connect_via,
        )
        .await;
        (asm, cc, actor, connect_via, iat1)
    }

    /// A renewal claim set: fresh `iat`, explicit `auth_time`, and a nonce
    /// that matches no challenge (a refresh-grant token SHOULD NOT carry a
    /// nonce, and one it does carry is the original login nonce, never a
    /// fresh one — OIDC Core §12.2 — so the reauth path must not check it).
    fn renewal_claims(iat: u64, auth_time: u64) -> serde_json::Value {
        let mut c = oidc_base_claims();
        c["iat"] = json!(iat);
        c["auth_time"] = json!(auth_time);
        c["nonce"] = json!("stale-original-login-nonce");
        c
    }

    /// Happy path at the blob level: same sub, strictly newer `iat`, unchanged
    /// `auth_time`, live admission — renews despite the useless nonce, and the
    /// renewed outcome carries the same authority and subject values.
    #[tokio::test]
    async fn test_reauth_session_bound_renews() {
        let (asm, cc, actor, _via, iat1) = reauth_fixture(120).await;
        let psnap = asm.policy_mgr.get_current_snapshot();
        let blob = oidc_raw_blob(mint_signed(renewal_claims(unix_now(), iat1)));

        let outcome = cc
            .reauthenticate_oidc_blob(&psnap, &asm.freshness, &actor, &blob)
            .await
            .expect("session-bound renewal must validate");

        let authority = outcome
            .iter()
            .find(|a| a.get_key() == key::USER_AUTHORITY)
            .expect("renewed outcome must carry the user authority");
        assert_eq!(authority.get_value(), &vec!["google".to_string()]);
        let old_expiry = actor
            .get_attribute(key::USER_AUTHORITY)
            .unwrap()
            .get_expires();
        assert!(
            authority.get_expires() > old_expiry,
            "renewed authority expiry must be strictly later (iat-anchored window)"
        );
        let sub_attr = outcome
            .iter()
            .find(|a| a.get_key() == "user.oidc-subject")
            .expect("renewed outcome must carry the mapped sub");
        assert_eq!(sub_attr.get_single_value().unwrap(), OIDC_SUB);
    }

    /// Table row 1: a token from a provider that did not admit this actor is a
    /// credential rejection — generic `authError`, nothing echoed.
    #[tokio::test]
    async fn test_reauth_unknown_provider_rejected() {
        let (asm, cc, actor, _via, iat1) = reauth_fixture(120).await;
        let psnap = asm.policy_mgr.get_current_snapshot();
        let mut blob = oidc_raw_blob(mint_signed(renewal_claims(unix_now(), iat1)));
        blob.issuer = "https://idp.invalid".to_string();

        let api = api_err(
            cc.reauthenticate_oidc_blob(&psnap, &asm.freshness, &actor, &blob)
                .await,
        );
        assert_auth_rejected(api);
    }

    /// Table row 2: every non-nonce validation check still runs under
    /// SessionBound — a token signed by an unknown key fails with the same
    /// Contract-2 classification as on the connect path.
    #[tokio::test]
    async fn test_reauth_bad_signature_contract2_classified() {
        let (asm, cc, actor, _via, iat1) = reauth_fixture(120).await;
        let psnap = asm.policy_mgr.get_current_snapshot();
        // Signed with a key the provider's JWKS does not carry.
        let (foreign_key, _) = gen_rsa_test_keypair();
        let pem = foreign_key.private_key_to_pem_pkcs8().unwrap();
        let signing_key = jwt::EncodingKey::from_rsa_pem(&pem).unwrap();
        let token = mint_token(
            renewal_claims(unix_now(), iat1),
            "not-a-known-kid",
            jwt::Algorithm::RS256,
            &signing_key,
        );

        let api = api_err(
            cc.reauthenticate_oidc_blob(&psnap, &asm.freshness, &actor, &oidc_raw_blob(token))
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::InvalidSignature),
            "unexpected code {:?}",
            api.code
        );
    }

    /// Table row 3a: a valid token for a DIFFERENT subject does not renew this
    /// actor's session.
    #[tokio::test]
    async fn test_reauth_sub_mismatch_rejected() {
        let (asm, cc, actor, _via, iat1) = reauth_fixture(120).await;
        let psnap = asm.policy_mgr.get_current_snapshot();
        let mut claims = renewal_claims(unix_now(), iat1);
        claims["sub"] = json!("somebody-else");

        let api = api_err(
            cc.reauthenticate_oidc_blob(
                &psnap,
                &asm.freshness,
                &actor,
                &oidc_raw_blob(mint_signed(claims)),
            )
            .await,
        );
        assert_auth_rejected(api);
    }

    /// Table row 3b: no session recorded for the actor — here the actor
    /// carries the right attributes but the provider store never recorded its
    /// session (the VS-restart shape: attributes persisted, anchors gone).
    /// The node's cue to reconnect.
    #[tokio::test]
    async fn test_reauth_no_recorded_admission_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, make_test_oidc_config()).await;
        let cc = make_cc("test-vs");
        let psnap = asm.policy_mgr.get_current_snapshot();
        // An actor that LOOKS authenticated (authority + mapped sub) but whose
        // session has no record in the provider store.
        let mut actor = Actor::new();
        actor
            .add_attribute(
                Attribute::builder(key::USER_AUTHORITY)
                    .expires_in(Duration::from_secs(3600))
                    .value("google"),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder("user.oidc-subject")
                    .expires_in(Duration::from_secs(3600))
                    .value(OIDC_SUB),
            )
            .unwrap();
        let iat1 = unix_now() - 120;
        let blob = oidc_raw_blob(mint_signed(renewal_claims(unix_now(), iat1)));

        let api = api_err(
            cc.reauthenticate_oidc_blob(&psnap, &asm.freshness, &actor, &blob)
                .await,
        );
        assert_auth_rejected(api);
    }

    /// Table row 4: `iat` must be strictly greater than the recorded one — the
    /// admitted token itself (or any older one) replayed to reauthorize is
    /// rejected.
    #[tokio::test]
    async fn test_reauth_iat_not_increasing_rejected() {
        let (asm, cc, actor, _via, iat1) = reauth_fixture(120).await;
        let psnap = asm.policy_mgr.get_current_snapshot();
        // Same iat as the admitted token (auth_time defaulted to iat1 there).
        let blob = oidc_raw_blob(mint_signed(renewal_claims(iat1, iat1)));

        let api = api_err(
            cc.reauthenticate_oidc_blob(&psnap, &asm.freshness, &actor, &blob)
                .await,
        );
        assert_auth_rejected(api);
    }

    /// Table row 5: a changed `auth_time` is a NEW login session, not a
    /// renewal of this one — the endpoint must reconnect.
    #[tokio::test]
    async fn test_reauth_auth_time_changed_rejected() {
        let (asm, cc, actor, _via, iat1) = reauth_fixture(120).await;
        let psnap = asm.policy_mgr.get_current_snapshot();
        let blob = oidc_raw_blob(mint_signed(renewal_claims(unix_now(), iat1 + 60)));

        let api = api_err(
            cc.reauthenticate_oidc_blob(&psnap, &asm.freshness, &actor, &blob)
                .await,
        );
        assert_auth_rejected(api);
    }

    /// Table row 6: a renewal whose recomputed expiry is not in the future is
    /// a clean rejection (open question 2: `authError` + generic message).
    /// Forced here with a zero-lifetime policy: the dual-clock window closes
    /// at `iat`, so any real renewal instant is already past it.
    #[tokio::test]
    async fn test_reauth_expired_window_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                0, // expiration_seconds: the renewal window is zero-width
                OIDC_MAPPINGS,
                &["sub"],
                make_test_oidc_config(),
                &[],
                &[],
            ))
            .await
            .expect("test policy should install");
        let cc = make_cc("test-vs");
        let connect_via: IpAddr = "fd5a:5052::1".parse().unwrap();
        let iat1 = unix_now() - 120;
        let mut claims = oidc_base_claims();
        claims["iat"] = json!(iat1);
        let req = make_connect_request(vec![oidc_blob(mint_signed(claims))], "some.cn");
        let actor = cc
            .authenticate_adapter_or_node(asm.clone(), req, &connect_via)
            .await
            .expect("connect itself does not require a future expiry");

        let psnap = asm.policy_mgr.get_current_snapshot();
        let blob = oidc_raw_blob(mint_signed(renewal_claims(iat1 + 30, iat1)));

        let api = api_err(
            cc.reauthenticate_oidc_blob(&psnap, &asm.freshness, &actor, &blob)
                .await,
        );
        assert_auth_rejected(api);
    }

    /// Regression: the connect arm still requires the exact nonce after the
    /// [NonceExpectation] refactor — a mismatched nonce fails
    /// `authenticate_oidc_blob` with the Contract-2 signature classification.
    #[tokio::test]
    async fn test_connect_arm_still_rejects_wrong_nonce_after_refactor() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, make_test_oidc_config()).await;
        let cc = make_cc("test-vs");
        let psnap = asm.policy_mgr.get_current_snapshot();
        let mut claims = oidc_base_claims();
        claims["nonce"] = json!("not-the-challenge-nonce");
        let AuthBlob::Oidc(blob) = oidc_blob(mint_signed(claims)) else {
            unreachable!()
        };

        let api = api_err(cc.authenticate_oidc_blob(&psnap, &blob).await);
        assert!(
            matches!(api.code, ErrorCode::InvalidSignature),
            "unexpected code {:?}",
            api.code
        );
    }

    // ---- reauthorize_actor: the whole VSAPI operation (zipline#43 step 4) ----

    /// Happy path end to end: the renewed actor keeps its ZPR address and its
    /// `user.*` attribute VALUES, and its authentication expiry moves strictly
    /// later; the persisted record reflects the renewal.
    #[tokio::test]
    async fn test_reauthorize_actor_renews_in_place() {
        let (asm, cc, actor, connect_via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().expect("fixture actor has an address");
        let old_expiry = actor
            .get_attribute(key::USER_AUTHORITY)
            .unwrap()
            .get_expires();
        let old_sub = actor
            .get_attribute("user.oidc-subject")
            .unwrap()
            .get_single_value()
            .unwrap()
            .to_string();

        let blobs = vec![AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(
            unix_now(),
            iat1,
        ))))];
        let renewed = cc
            .reauthorize_actor(asm.clone(), addr, blobs, &connect_via, None)
            .await
            .expect("reauthorize must succeed");

        assert_eq!(
            renewed.get_zpr_addr(),
            Some(&addr),
            "reauth must never re-allocate the address"
        );
        assert_eq!(
            renewed
                .get_attribute("user.oidc-subject")
                .unwrap()
                .get_single_value()
                .unwrap(),
            old_sub,
            "renewed user.* attributes keep their values"
        );
        assert!(
            renewed
                .get_attribute(key::USER_AUTHORITY)
                .unwrap()
                .get_expires()
                > old_expiry,
            "renewed authority expiry must be strictly later"
        );
        // And the renewal was persisted, not just returned.
        let stored = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .expect("renewed actor must still be stored");
        assert!(
            stored
                .get_attribute(key::USER_AUTHORITY)
                .unwrap()
                .get_expires()
                > old_expiry,
            "the stored record must carry the renewed expiry"
        );
    }

    /// PR #19 review (P1): reauthorization must re-mint the VS identity
    /// token, not carry the connect-time one. `get_authentication_expiration`
    /// takes the MINIMUM across identity attributes, so a stale
    /// `zpr.vs.bootstrap.ident` would cap every renewal at the original
    /// connect's window — after 4 hours an OIDC-only actor could renew its
    /// user authority yet still be denied new visas.
    #[tokio::test]
    async fn test_reauthorize_actor_renews_vs_identity_token() {
        let (asm, cc, actor, connect_via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let old_ident = actor
            .get_attribute(ATTR_KEY_VS_IDENT)
            .expect("connect stamps the VS identity token")
            .clone();

        let blobs = vec![AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(
            unix_now(),
            iat1,
        ))))];
        let renewed = cc
            .reauthorize_actor(asm, addr, blobs, &connect_via, None)
            .await
            .expect("reauthorize must succeed");

        let new_ident = renewed
            .get_attribute(ATTR_KEY_VS_IDENT)
            .expect("the renewed actor must carry a VS identity token");
        assert_ne!(
            new_ident.get_single_value().unwrap(),
            old_ident.get_single_value().unwrap(),
            "the VS identity token must be re-minted (fresh jti), not carried over"
        );
        assert!(
            new_ident.get_expires() > old_ident.get_expires(),
            "the re-minted identity token must carry a fresh expiration"
        );
        // Still registered as the highest-priority identity key.
        assert_eq!(
            renewed.identity_keys_iter().next().map(|k| k.as_str()),
            Some(ATTR_KEY_VS_IDENT)
        );
    }

    /// PR #19 review (P1): a claim the refreshed token no longer admits must
    /// not survive renewal. The fixture's connect admitted a verified email;
    /// the renewal token's email is unverified (the zipline#8 validator strips it),
    /// so the provider no longer vouches `user.email` — the stale
    /// source-stamped attribute must be dropped before policy evaluation,
    /// not carried into the renewed actor.
    #[tokio::test]
    async fn test_reauthorize_actor_drops_claims_the_renewal_no_longer_admits() {
        let (asm, cc, actor, connect_via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        assert!(
            actor.get_attribute("user.email").is_some(),
            "the fixture connect admits the verified email"
        );

        let mut claims = renewal_claims(unix_now(), iat1);
        claims["email_verified"] = json!(false);
        let blobs = vec![AuthBlob::Oidc(oidc_raw_blob(mint_signed(claims)))];
        let renewed = cc
            .reauthorize_actor(asm, addr, blobs, &connect_via, None)
            .await
            .expect("reauthorize must succeed");

        assert!(
            renewed.get_attribute("user.email").is_none(),
            "a formerly-mapped claim the refreshed token no longer admits must not survive"
        );
        // Claims the renewal still asserts come back with it.
        assert!(
            renewed.get_attribute("user.domain").is_some(),
            "claims the refreshed token still admits are re-served"
        );
    }

    /// PR #19 review (P1): session anchors must be scoped to the actor
    /// session, not globally to the OIDC subject. A second live actor
    /// authenticating as the SAME provider account (a new login session:
    /// later `auth_time`/`iat`) must not overwrite the first actor's
    /// recorded anchors — its renewal within its own login session must
    /// still validate.
    #[tokio::test]
    async fn test_reauth_anchors_scoped_per_actor_session() {
        let (asm, cc, actor1, connect_via, iat1) = reauth_fixture(300).await;

        // Second actor, same subject, NEW login session (fresher iat, and —
        // via the connect fallback — a different auth_time anchor).
        let iat2 = unix_now() - 60;
        let mut claims = oidc_base_claims();
        claims["iat"] = json!(iat2);
        let req = make_connect_request(vec![oidc_blob(mint_signed(claims))], "other.cn");
        let actor2 = cc
            .authenticate_adapter_or_node(asm.clone(), req, &connect_via)
            .await
            .expect("the second connect for the same subject must authorize");
        assert_ne!(
            actor1.get_zpr_addr(),
            actor2.get_zpr_addr(),
            "two live actors, two addresses"
        );

        // Actor 1 renews within ITS login session (auth_time = iat1). The
        // second admission must not have clobbered actor 1's anchors.
        let psnap = asm.policy_mgr.get_current_snapshot();
        let blob = oidc_raw_blob(mint_signed(renewal_claims(unix_now(), iat1)));
        cc.reauthenticate_oidc_blob(&psnap, &asm.freshness, &actor1, &blob)
            .await
            .expect("a concurrent session for the same subject must not invalidate this renewal");
    }

    /// With the anchors advancing on the reauthorize operation itself, a
    /// renewal token replayed to a SECOND reauthorize is caught by the
    /// strictly-increasing `iat` guard.
    #[tokio::test]
    async fn test_reauthorize_actor_replayed_renewal_token_rejected() {
        let (asm, cc, actor, connect_via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let token = mint_signed(renewal_claims(unix_now(), iat1));

        cc.reauthorize_actor(
            asm.clone(),
            addr,
            vec![AuthBlob::Oidc(oidc_raw_blob(token.clone()))],
            &connect_via,
            None,
        )
        .await
        .expect("the first renewal must succeed");

        let api = api_err(
            cc.reauthorize_actor(
                asm,
                addr,
                vec![AuthBlob::Oidc(oidc_raw_blob(token))],
                &connect_via,
                None,
            )
            .await,
        );
        assert_auth_rejected(api);
    }

    /// PR #19 review (P2): a lapsed admission must not be resurrectable. The
    /// session anchors on the actor have expired, the actor record still
    /// exists — a fresh, otherwise-valid token must be rejected with the
    /// generic `AuthError` (Q2: passed-ceiling ⇒ generic rejection); the
    /// node's cue to reconnect. (The expiry SWEEP is zipline#44 — out of
    /// scope here; this is only the liveness check on the reauth path.)
    #[tokio::test]
    async fn test_reauth_expired_admission_rejected() {
        let (asm, cc, mut actor, _via, iat1) = reauth_fixture(120).await;
        let psnap = asm.policy_mgr.get_current_snapshot();
        // Age the session anchors past their expiry.
        for key in [
            crate::trusted_services::session_auth_time_key("google"),
            crate::trusted_services::session_iat_key("google"),
        ] {
            let anchor = actor.get_attribute(&key).cloned().expect("an anchor");
            actor
                .add_attribute(
                    AttributeSource::new("google")
                        .builder(key)
                        .expires(SystemTime::now() - Duration::from_secs(1))
                        .values(anchor.get_value().to_vec()),
                )
                .unwrap();
        }

        let blob = oidc_raw_blob(mint_signed(renewal_claims(unix_now(), iat1)));
        let api = api_err(
            cc.reauthenticate_oidc_blob(&psnap, &asm.freshness, &actor, &blob)
                .await,
        );
        assert_auth_rejected(api);
    }

    /// zipline#119 bug test: an RSA+OIDC actor's authentication window after
    /// a `reauthorize` must extend beyond connect +
    /// `DEFAULT_AUTH_EXPIRATION`. Before #119 it could not: the claim-rebuild
    /// filter (`reauthorize_actor`) passed `device.zpr.authority` through
    /// unchanged, so the bootstrap stamp minted at connect with
    /// `DEFAULT_AUTH_EXPIRATION` pinned `get_authentication_expiration()` at
    /// connect + 4 h no matter how often the user authority renewed.
    /// (zipline#120: the renewal now presents both blobs, since the K3
    /// exact-set rule requires every authenticated namespace re-proved.)
    #[tokio::test]
    async fn test_reauth_rsa_oidc_not_pinned_to_default_window() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS,
                OIDC_MAPPINGS,
                &["sub"],
                make_test_oidc_config(),
                &[(cn, &pubkey_der)],
                &[],
            ))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let connect_via: IpAddr = "fd5a:5052::1".parse().unwrap();
        let connect_time = SystemTime::now();
        let iat1 = unix_now() - 120;
        let mut claims = oidc_base_claims();
        claims["iat"] = json!(iat1);
        let req = make_connect_request(
            vec![
                make_valid_ss_blob(&privkey, cn),
                oidc_blob(mint_signed(claims)),
            ],
            cn,
        );
        let actor = persist_connected_adapter(
            &asm,
            cc.authenticate_and_fetch(asm.clone(), req, &connect_via)
                .await
                .expect("RSA+OIDC connect must authorize"),
            &connect_via,
        )
        .await;
        let addr = *actor.get_zpr_addr().unwrap();

        let blobs = vec![
            make_fresh_ss_blob(&privkey, cn),
            AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(unix_now(), iat1)))),
        ];
        let renewed = cc
            .reauthorize_actor(asm, addr, blobs, &connect_via, None)
            .await
            .expect("reauthorize must succeed");

        let exp = renewed
            .get_authentication_expiration()
            .expect("an authenticated actor must carry an expiration");
        assert!(
            exp > connect_time + config::DEFAULT_AUTH_EXPIRATION + Duration::from_secs(3600),
            "an OIDC renewal must extend the actor's authentication window \
             beyond connect + DEFAULT_AUTH_EXPIRATION; the bootstrap \
             device-authority stamp must not pin it (zipline#119)"
        );
    }

    /// zipline#119: an RSA-only (bootstrap) adapter's authentication never
    /// expires — its device authority and its `zpr.vs.bootstrap.ident` are
    /// both stamped far-future, so `get_authentication_expiration()` is
    /// far in the future.
    #[tokio::test]
    async fn test_rsa_only_adapter_auth_expiration_far_future() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-adapter.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        // Bootstrap key + join-any policy WITHOUT the Node flag: the actor is
        // an adapter.
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS,
                OIDC_MAPPINGS,
                &["sub"],
                make_test_oidc_config(),
                &[(cn, &pubkey_der)],
                &[],
            ))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let req = make_connect_request(vec![make_valid_ss_blob(&privkey, cn)], cn);

        let actor = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await
            .expect("RSA-only connect must authorize");

        assert!(!actor.is_node(), "fixture must yield an adapter");
        let exp = actor
            .get_authentication_expiration()
            .expect("bootstrap actor must carry an expiration");
        assert!(
            exp > SystemTime::now() + Duration::from_secs(50 * 365 * 24 * 60 * 60),
            "bootstrap authentication must be far-future (zipline#119)"
        );
    }

    /// zipline#119: an OIDC-only actor's lifetimes are UNCHANGED — its
    /// authentication expiration stays within the provider's session window,
    /// nowhere near the bootstrap far-future stamp.
    #[tokio::test]
    async fn test_oidc_only_auth_expiration_unchanged() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, make_test_oidc_config()).await;
        let cc = make_cc("test-vs");
        let req = make_connect_request(vec![oidc_blob(mint_signed(oidc_base_claims()))], "some.cn");

        let actor = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await
            .expect("OIDC-only connect must authorize");

        let exp = actor
            .get_authentication_expiration()
            .expect("OIDC actor must carry an expiration");
        assert!(
            exp <= SystemTime::now() + Duration::from_secs(OIDC_LIFETIME_SECS as u64 + 60),
            "an OIDC-only actor's window must stay within the provider session \
             lifetime — zipline#119 must not extend OIDC"
        );
    }

    /// zipline#119: a node authenticated over the bootstrap path gets a
    /// far-future authentication expiration.
    #[tokio::test]
    async fn test_node_bootstrap_auth_expiration_far_future() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_policy(cn, &pubkey_der))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let challenge = b"my-challenge";
        let timestamp = unix_now();
        let sig = sign_node_challenge(&privkey, timestamp, cn, challenge);

        let actor = cc
            .authenticate_node_assigned(
                asm,
                challenge,
                timestamp,
                cn,
                &sig,
                "fd5a:5052::1".parse().unwrap(),
                None,
            )
            .await
            .expect("node authentication should succeed");

        let exp = actor
            .get_authentication_expiration()
            .expect("node must carry an expiration");
        assert!(
            exp > SystemTime::now() + Duration::from_secs(50 * 365 * 24 * 60 * 60),
            "a bootstrap node's authentication must be far-future (zipline#119)"
        );
    }

    /// An SS blob presented for a namespace the actor never authenticated is
    /// a set mismatch: `paramError` with explicit text (contract K3 — the
    /// namespace set must exactly equal the actor's authorities; this
    /// OIDC-only actor holds no `device.zpr.authority`).
    #[tokio::test]
    async fn test_reauthorize_actor_ss_blob_on_oidc_actor_param_error() {
        let (asm, cc, actor, connect_via, _iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let (privkey, _) = gen_rsa_test_keypair();
        let blobs = vec![make_fresh_ss_blob(&privkey, "some.cn")];

        let api = api_err(
            cc.reauthorize_actor(asm, addr, blobs, &connect_via, None)
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::ParamError),
            "unexpected code {:?}",
            api.code
        );
        assert_eq!(
            api.message,
            "reauthorize blobs must cover exactly the actor's credential-backed namespaces"
        );
    }

    /// Zero blobs: `paramError` — a renewal must re-prove at least one
    /// namespace (and an actor always holds at least one authority).
    #[tokio::test]
    async fn test_reauthorize_actor_wrong_blob_count_param_error() {
        let (asm, cc, actor, connect_via, _iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();

        let api = api_err(
            cc.reauthorize_actor(asm, addr, Vec::new(), &connect_via, None)
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::ParamError),
            "unexpected code {:?}",
            api.code
        );
        assert_eq!(api.message, "reauthorize requires at least one auth blob");
    }

    /// An address with no live actor behind it: `paramError` (protocol error,
    /// not a credential rejection).
    #[tokio::test]
    async fn test_reauthorize_actor_unknown_address_param_error() {
        let (asm, cc, _actor, connect_via, iat1) = reauth_fixture(120).await;
        let blobs = vec![AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(
            unix_now(),
            iat1,
        ))))];

        let api = api_err(
            cc.reauthorize_actor(
                asm,
                "fd5a:5052::dead".parse().unwrap(),
                blobs,
                &connect_via,
                None,
            )
            .await,
        );
        assert!(
            matches!(api.code, ErrorCode::ParamError),
            "unexpected code {:?}",
            api.code
        );
    }

    /// An actor admitted through a DIFFERENT node cannot be reauthorized from
    /// this one (first table row of the issue).
    #[tokio::test]
    async fn test_reauthorize_actor_wrong_node_param_error() {
        let (asm, cc, actor, _connect_via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let other_node: IpAddr = "fd5a:5052::2".parse().unwrap();
        let blobs = vec![AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(
            unix_now(),
            iat1,
        ))))];

        let api = api_err(
            cc.reauthorize_actor(asm, addr, blobs, &other_node, None)
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::ParamError),
            "unexpected code {:?}",
            api.code
        );
    }

    // ---- reauthorize_actor: per-namespace blob set + SS arm (zipline#120) ----

    /// Fixture: an SS-only (bootstrap RSA) adapter, connected and persisted
    /// behind `connect_via`. Returns the bootstrap keypair so tests can mint
    /// reauth blobs and install rotated-key policies.
    async fn ss_reauth_fixture(
        cn: &str,
    ) -> (
        Arc<Assembly>,
        ConnectionControl,
        Actor,
        IpAddr,
        PKey<Private>,
        Vec<u8>,
    ) {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS,
                OIDC_MAPPINGS,
                &["sub"],
                make_test_oidc_config(),
                &[(cn, &pubkey_der)],
                &[],
            ))
            .await
            .expect("test policy should install");
        let cc = make_cc("test-vs");
        let connect_via: IpAddr = "fd5a:5052::1".parse().unwrap();
        let req = make_connect_request(vec![make_valid_ss_blob(&privkey, cn)], cn);
        let actor = persist_connected_adapter(
            &asm,
            cc.authenticate_and_fetch(asm.clone(), req, &connect_via)
                .await
                .expect("SS-only connect must authorize"),
            &connect_via,
        )
        .await;
        (asm, cc, actor, connect_via, privkey, pubkey_der)
    }

    /// Fixture: an SS+OIDC adapter (both authorities), connected and
    /// persisted behind `connect_via`. Returns the bootstrap key and the
    /// connect token's `iat` for minting renewal blobs.
    async fn ss_oidc_reauth_fixture(
        cn: &str,
    ) -> (
        Arc<Assembly>,
        ConnectionControl,
        Actor,
        IpAddr,
        PKey<Private>,
        u64,
    ) {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS,
                OIDC_MAPPINGS,
                &["sub"],
                make_test_oidc_config(),
                &[(cn, &pubkey_der)],
                &[],
            ))
            .await
            .expect("test policy should install");
        let cc = make_cc("test-vs");
        let connect_via: IpAddr = "fd5a:5052::1".parse().unwrap();
        let iat1 = unix_now() - 120;
        let mut claims = oidc_base_claims();
        claims["iat"] = json!(iat1);
        let req = make_connect_request(
            vec![
                make_valid_ss_blob(&privkey, cn),
                oidc_blob(mint_signed(claims)),
            ],
            cn,
        );
        let actor = persist_connected_adapter(
            &asm,
            cc.authenticate_and_fetch(asm.clone(), req, &connect_via)
                .await
                .expect("SS+OIDC connect must authorize"),
            &connect_via,
        )
        .await;
        (asm, cc, actor, connect_via, privkey, iat1)
    }

    /// Flip of the old OIDC-only guard (contract K3): a single fresh SS blob
    /// on an SS-only actor renews it in place — address unchanged, device
    /// authority re-stamped far-future — and the policy re-run stamps the
    /// CURRENT `zpr.vinst`.
    #[tokio::test]
    async fn test_reauthorize_actor_ss_only_renews_in_place_stamps_current_vinst() {
        let cn = "ss-adapter.zpr";
        let (asm, cc, actor, connect_via, privkey, pubkey_der) = ss_reauth_fixture(cn).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let old_vinst = actor
            .get_attribute(key::VINST)
            .expect("connect stamps the policy generation")
            .get_single_value()
            .unwrap()
            .to_string();

        // A new policy install (different container bytes, same bootstrap
        // key) advances the generation; the renewal must stamp the new one.
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS - 1,
                OIDC_MAPPINGS,
                &["sub"],
                make_test_oidc_config(),
                &[(cn, &pubkey_der)],
                &[],
            ))
            .await
            .expect("second policy install");
        let new_vinst = asm.policy_mgr.get_current_snapshot().vinst().to_string();
        assert_ne!(
            old_vinst, new_vinst,
            "the install must advance the generation"
        );

        let renewed = cc
            .reauthorize_actor(
                asm,
                addr,
                vec![make_fresh_ss_blob(&privkey, cn)],
                &connect_via,
                None,
            )
            .await
            .expect("SS reauthorize must succeed");

        assert_eq!(
            renewed.get_zpr_addr(),
            Some(&addr),
            "reauth must never re-allocate the address"
        );
        assert_eq!(
            renewed
                .get_attribute(key::VINST)
                .expect("the policy re-run stamps the generation")
                .get_single_value()
                .unwrap(),
            new_vinst,
            "the renewal must stamp the CURRENT policy generation"
        );
        let device_exp = renewed
            .get_attribute(key::DEVICE_AUTHORITY)
            .expect("the renewed actor must carry the device authority")
            .get_expires();
        assert!(
            device_exp > SystemTime::now() + Duration::from_secs(50 * 365 * 24 * 60 * 60),
            "the re-stamped bootstrap authority must be far-future (zipline#119)"
        );
    }

    /// Contract K3 happy path for a two-namespace actor: one blob per
    /// namespace renews both authorities, and `authExpires` — the actor's
    /// authentication expiration — is the new minimum across them (the
    /// renewed user authority, since bootstrap is far-future).
    #[tokio::test]
    async fn test_reauthorize_actor_ss_plus_oidc_renews_both() {
        let cn = "ss-node.zpr";
        let (asm, cc, actor, connect_via, privkey, iat1) = ss_oidc_reauth_fixture(cn).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let old_user_expiry = actor
            .get_attribute(key::USER_AUTHORITY)
            .unwrap()
            .get_expires();

        let blobs = vec![
            make_fresh_ss_blob(&privkey, cn),
            AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(unix_now(), iat1)))),
        ];
        let renewed = cc
            .reauthorize_actor(asm, addr, blobs, &connect_via, None)
            .await
            .expect("two-namespace reauthorize must succeed");

        let new_user_expiry = renewed
            .get_attribute(key::USER_AUTHORITY)
            .expect("the renewed actor must carry the user authority")
            .get_expires();
        assert!(
            new_user_expiry > old_user_expiry,
            "the renewed user authority expiry must move strictly later"
        );
        let device_exp = renewed
            .get_attribute(key::DEVICE_AUTHORITY)
            .expect("the renewed actor must carry the device authority")
            .get_expires();
        assert!(
            device_exp > SystemTime::now() + Duration::from_secs(50 * 365 * 24 * 60 * 60),
            "the re-stamped bootstrap authority must be far-future"
        );
        assert_eq!(
            renewed
                .get_authentication_expiration()
                .expect("an authenticated actor carries an expiration"),
            new_user_expiry,
            "authExpires must be the new minimum across the renewed authorities"
        );
    }

    /// PR #40 review (Codex P1): a `user.zpr.authority` synthesized by
    /// trusted-service enrichment ([derive_user_authority]) is NOT
    /// credential-backed — the device never presented an OIDC credential, so
    /// demanding a user blob for it makes the actor's only valid renewal
    /// (its SS blob) a permanent `paramError` and strands it after a policy
    /// update. The SS-only renewal must succeed; post-renewal enrichment is
    /// what re-derives the authority.
    #[tokio::test]
    async fn test_reauthorize_actor_ss_only_with_ts_derived_user_authority() {
        let cn = "enriched-adapter.zpr";
        let (asm, cc, mut actor, connect_via, privkey, _pubkey_der) = ss_reauth_fixture(cn).await;
        let addr = *actor.get_zpr_addr().unwrap();

        // What enrichment does when a file or attribute-service store vends a `user.*`
        // attribute for this device: the vended attribute lands on the actor
        // together with the derived authority (source = the store's id).
        let vended = AttributeSource::new("happyfile")
            .builder("user.zpr.tag.lazy")
            .expires_in(Duration::from_secs(3600))
            .value("");
        let derived =
            crate::trusted_services::derive_user_authority("happyfile", &[vended.clone()], None)
                .expect("a vended user.* attribute derives the authority");
        actor.add_attribute(vended).unwrap();
        actor.add_attribute(derived).unwrap();
        asm.actor_mgr
            .update_actor(&actor, &asm.policy_service_names())
            .await
            .expect("enriched actor must persist");

        // The only credential this actor can ever renew is its SS blob.
        let renewed = cc
            .reauthorize_actor(
                asm,
                addr,
                vec![make_fresh_ss_blob(&privkey, cn)],
                &connect_via,
                None,
            )
            .await
            .expect("SS-only renewal must succeed for a TS-enriched actor");
        assert_eq!(
            renewed.get_zpr_addr(),
            Some(&addr),
            "reauth must never re-allocate the address"
        );
    }

    /// PR #40 review (Codex P1), flip side: an OIDC blob offered for a
    /// TS-derived authority is a set mismatch — no renewable credential arm
    /// backs that authority, so the credential-backed namespace set is
    /// {device} only and the user blob covers nothing. `paramError`, before
    /// any credential is validated.
    #[tokio::test]
    async fn test_reauthorize_actor_oidc_blob_for_ts_derived_authority_param_error() {
        let cn = "enriched-adapter2.zpr";
        let (asm, cc, mut actor, connect_via, privkey, _pubkey_der) = ss_reauth_fixture(cn).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let vended = AttributeSource::new("happyfile")
            .builder("user.zpr.tag.lazy")
            .expires_in(Duration::from_secs(3600))
            .value("");
        let derived =
            crate::trusted_services::derive_user_authority("happyfile", &[vended.clone()], None)
                .expect("a vended user.* attribute derives the authority");
        actor.add_attribute(vended).unwrap();
        actor.add_attribute(derived).unwrap();
        asm.actor_mgr
            .update_actor(&actor, &asm.policy_service_names())
            .await
            .expect("enriched actor must persist");

        let iat1 = unix_now() - 120;
        let blobs = vec![
            make_fresh_ss_blob(&privkey, cn),
            AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(unix_now(), iat1)))),
        ];
        let api = api_err(
            cc.reauthorize_actor(asm, addr, blobs, &connect_via, None)
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::ParamError),
            "unexpected code {:?}",
            api.code
        );
        assert_eq!(
            api.message,
            "reauthorize blobs must cover exactly the actor's credential-backed namespaces"
        );
    }

    /// Contract K3: a duplicate namespace in the blob set is a caller bug —
    /// `paramError`, before any credential is validated.
    #[tokio::test]
    async fn test_reauthorize_actor_duplicate_namespace_param_error() {
        let (asm, cc, actor, connect_via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let token = mint_signed(renewal_claims(unix_now(), iat1));
        let blobs = vec![
            AuthBlob::Oidc(oidc_raw_blob(token.clone())),
            AuthBlob::Oidc(oidc_raw_blob(token)),
        ];

        let api = api_err(
            cc.reauthorize_actor(asm, addr, blobs, &connect_via, None)
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::ParamError),
            "unexpected code {:?}",
            api.code
        );
        assert_eq!(api.message, "duplicate user auth blob in reauthorize");
    }

    /// Contract K3: a namespace subset does not renew — an SS+OIDC actor
    /// presenting only the OIDC leg is a `paramError` (every authority must
    /// be re-proved; a partial set would silently drop one).
    #[tokio::test]
    async fn test_reauthorize_actor_namespace_subset_param_error() {
        let cn = "ss-node.zpr";
        let (asm, cc, actor, connect_via, _privkey, iat1) = ss_oidc_reauth_fixture(cn).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let blobs = vec![AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(
            unix_now(),
            iat1,
        ))))];

        let api = api_err(
            cc.reauthorize_actor(asm, addr, blobs, &connect_via, None)
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::ParamError),
            "unexpected code {:?}",
            api.code
        );
        assert_eq!(
            api.message,
            "reauthorize blobs must cover exactly the actor's credential-backed namespaces"
        );
    }

    /// Contract K3: a namespace superset does not renew either — an OIDC-only
    /// actor presenting SS+OIDC is a `paramError` (the device namespace was
    /// never authenticated for this actor).
    #[tokio::test]
    async fn test_reauthorize_actor_namespace_superset_param_error() {
        let (asm, cc, actor, connect_via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let (privkey, _) = gen_rsa_test_keypair();
        let blobs = vec![
            make_fresh_ss_blob(&privkey, "some.cn"),
            AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(unix_now(), iat1)))),
        ];

        let api = api_err(
            cc.reauthorize_actor(asm, addr, blobs, &connect_via, None)
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::ParamError),
            "unexpected code {:?}",
            api.code
        );
        assert_eq!(
            api.message,
            "reauthorize blobs must cover exactly the actor's credential-backed namespaces"
        );
    }

    /// SS arm, key removed: the pinned snapshot no longer carries a bootstrap
    /// key for the CN — generic `AuthError`, nothing echoed (key removal is
    /// the bootstrap revocation path, zipline#119).
    #[tokio::test]
    async fn test_reauthorize_actor_ss_key_removed_auth_error() {
        let cn = "ss-adapter.zpr";
        let (asm, cc, actor, connect_via, privkey, _pubkey_der) = ss_reauth_fixture(cn).await;
        let addr = *actor.get_zpr_addr().unwrap();

        // Install a policy WITHOUT the bootstrap key.
        install_oidc_policy(&asm, make_test_oidc_config()).await;

        let api = api_err(
            cc.reauthorize_actor(
                asm,
                addr,
                vec![make_fresh_ss_blob(&privkey, cn)],
                &connect_via,
                None,
            )
            .await,
        );
        assert_auth_rejected(api);
    }

    /// SS arm, key rotated: the snapshot carries a DIFFERENT bootstrap key
    /// for the CN, so the signature no longer verifies — generic `AuthError`.
    #[tokio::test]
    async fn test_reauthorize_actor_ss_key_rotated_auth_error() {
        let cn = "ss-adapter.zpr";
        let (asm, cc, actor, connect_via, privkey, _pubkey_der) = ss_reauth_fixture(cn).await;
        let addr = *actor.get_zpr_addr().unwrap();

        // Same CN, new keypair: the old key's signatures stop verifying.
        let (_new_priv, new_pub) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS,
                OIDC_MAPPINGS,
                &["sub"],
                make_test_oidc_config(),
                &[(cn, &new_pub)],
                &[],
            ))
            .await
            .expect("rotated-key policy install");

        let api = api_err(
            cc.reauthorize_actor(
                asm,
                addr,
                vec![make_fresh_ss_blob(&privkey, cn)],
                &connect_via,
                None,
            )
            .await,
        );
        assert_auth_rejected(api);
    }

    /// SS arm, CN mismatch: the blob names a CN other than the actor's
    /// authenticated CN — generic `AuthError` (a blob for someone else never
    /// renews this actor, however valid its signature).
    #[tokio::test]
    async fn test_reauthorize_actor_ss_cn_mismatch_auth_error() {
        let cn = "ss-adapter.zpr";
        let (asm, cc, actor, connect_via, privkey, _pubkey_der) = ss_reauth_fixture(cn).await;
        let addr = *actor.get_zpr_addr().unwrap();

        let api = api_err(
            cc.reauthorize_actor(
                asm,
                addr,
                vec![make_fresh_ss_blob(&privkey, "other.zpr")],
                &connect_via,
                None,
            )
            .await,
        );
        assert_auth_rejected(api);
    }

    /// SS arm, clock skew: a blob timestamp outside ±MAX_CLOCK_SKEW_SECS is a
    /// generic `AuthError` (freshness rides on the node-minted challenge; the
    /// skew window only bounds clock drift).
    #[tokio::test]
    async fn test_reauthorize_actor_ss_skewed_timestamp_auth_error() {
        let cn = "ss-adapter.zpr";
        let (asm, cc, actor, connect_via, privkey, _pubkey_der) = ss_reauth_fixture(cn).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let skewed = unix_now() - (crate::config::MAX_CLOCK_SKEW_SECS + 60);

        let api = api_err(
            cc.reauthorize_actor(
                asm,
                addr,
                vec![make_ss_blob_at(&privkey, cn, skewed)],
                &connect_via,
                None,
            )
            .await,
        );
        assert_auth_rejected(api);
    }

    /// A policy-evaluation denial from `authorize_connection` on the reauth
    /// path surfaces as `PolicyDenied` on the wire (issue acceptance): the
    /// login is still good — the endpoint is no longer admitted — so the
    /// caller must be able to tell it from a credential rejection. Everything
    /// else passes through with its existing classification. Note an
    /// end-to-end denial is unreachable for adapters today: a validated login
    /// matching no join policy still connects (#227, recorded as superseded
    /// in docs/OIDC.md), so this exercises the classification arm directly.
    #[test]
    fn test_reauth_policy_denial_maps_to_policy_denied() {
        use libeval::error::EvalError;

        let denied =
            ConnectionControl::classify_reauth_policy_error(ServiceError::Eval(EvalError::NoMatch));
        let api = match denied {
            ServiceError::ApiResponse(api) => api,
            other => panic!("expected ApiResponse, got {other:?}"),
        };
        assert!(
            matches!(api.code, ErrorCode::PolicyDenied),
            "unexpected code {:?}",
            api.code
        );
        assert_eq!(api.message, "policy denied");

        // Non-evaluation failures keep their existing classification.
        let passthrough =
            ConnectionControl::classify_reauth_policy_error(ServiceError::Internal("x".into()));
        assert!(
            matches!(passthrough, ServiceError::Internal(_)),
            "non-eval errors must pass through unchanged"
        );
    }

    // ---- static-address checks at authorize time (zipline#98) ----
    //
    // A static (pre-set) `zpr.addr` on the approved actor — a policy pin committed
    // under zipline#97, or later a trusted-service grant (zipline#99) — must be
    // inside `fd5a:5052::/32`, not the visa service address, OUTSIDE both managed
    // pools, and not held by a live actor. Static addresses live in a different
    // address space from the pools, so an accepted one never touches the allocator.

    /// Authenticated claims carrying a static ZPR address, as the RSA arm plus a
    /// zipline#97 pin commit (or an A3 trusted-service grant) would produce.
    fn static_addr_claims(cn: &str, addr: &str) -> Vec<Attribute> {
        vec![
            Attribute::builder(key::CN).value(cn),
            Attribute::builder(key::ZPR_ADDR).value(addr),
        ]
    }

    /// A static address inside the ADAPTER pool must be rejected — the pool could
    /// hand the same address to someone else — and the pool must stay untouched:
    /// nothing was taken, so taking it afterwards still succeeds.
    #[tokio::test]
    async fn static_addr_inside_adapter_pool_rejected_pool_untouched() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        let addr: IpAddr = "fd5a:5052:adda:1::42".parse().unwrap();

        let result = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                "pinned.zpr",
                Vec::new(),
                static_addr_claims("pinned.zpr", "fd5a:5052:adda:1::42"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg)) if msg.contains("managed pool")),
            "in-pool static address must fail the pool check, got {result:?}"
        );
        // The rejection took nothing out of the pool.
        assert!(
            asm.net_mgr.take_zpr_addr(&addr).is_ok(),
            "pool must be untouched by the rejection"
        );
    }

    /// Same for the NODE pool, via an adapter-shaped claim set: the pool check is
    /// on the address value, not the actor's role.
    #[tokio::test]
    async fn static_addr_inside_node_pool_rejected_pool_untouched() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        let addr: IpAddr = "fd5a:5052:90de:1::42".parse().unwrap();

        let result = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                "pinned.zpr",
                Vec::new(),
                static_addr_claims("pinned.zpr", "fd5a:5052:90de:1::42"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg)) if msg.contains("managed pool")),
            "in-pool static address must fail the pool check, got {result:?}"
        );
        assert!(
            asm.net_mgr.take_zpr_addr(&addr).is_ok(),
            "pool must be untouched by the rejection"
        );
    }

    /// A static address outside `fd5a:5052::/32` must be rejected. `fd00:1:2::1`
    /// is the shape the old core integration tests used before P1 (zipline#96)
    /// renumbered them.
    #[tokio::test]
    async fn static_addr_out_of_range_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let result = cc
            .authorize_connection(
                asm,
                &snap(policy, Vec::new()),
                "pinned.zpr",
                Vec::new(),
                static_addr_claims("pinned.zpr", "fd00:1:2::1"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg)) if msg.contains("out of range")),
            "out-of-range static address must fail the range check, got {result:?}"
        );
    }

    /// An IPv4 static address is outside `fd5a:5052::/32` by construction, so the
    /// range check rejects it even though it is inside a managed IPv4 pool.
    #[tokio::test]
    async fn static_addr_ipv4_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let result = cc
            .authorize_connection(
                asm,
                &snap(policy, Vec::new()),
                "pinned.zpr",
                Vec::new(),
                static_addr_claims("pinned.zpr", "10.128.0.5"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg)) if msg.contains("out of range")),
            "IPv4 static address must fail the range check, got {result:?}"
        );
    }

    /// The visa service's own address is in range and outside both pools, so it
    /// needs its own rejection: no peer may claim `fd5a:5052::1`.
    #[tokio::test]
    async fn static_addr_vs_address_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let result = cc
            .authorize_connection(
                asm,
                &snap(policy, Vec::new()),
                "impostor.zpr",
                Vec::new(),
                static_addr_claims("impostor.zpr", "fd5a:5052::1"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg)) if msg.contains("out of range")),
            "the VS address must be rejected as a static claim, got {result:?}"
        );
    }

    // ---- the visa service's own address (zipline#102) ----
    //
    // The VS address is fixed by configuration: it is neither a policy pin (which
    // zipline#98 forbids for `fd5a:5052::1`) nor a trusted-service grant. Since
    // zipline#97 scrubs any unpinned request, the VS adapter's own connect must be
    // given its address by authorize_connection itself, keyed on the
    // AUTHENTICATED `vs.zpr` CN — never on a claimed one.

    /// The unauthenticated `zpr.addr` request the adapter sends with `--zpr-addr`.
    fn addr_request(addr: &str) -> Vec<Attribute> {
        vec![Attribute::builder(key::ZPR_ADDR).value(addr)]
    }

    /// The VS adapter, authenticated as `vs.zpr` and requesting the VS address
    /// under a policy that pins nothing, lands on the VS address. This is the
    /// connect every netns integration test makes; before the fix the request was
    /// scrubbed and the adapter came up on a pool address.
    #[tokio::test]
    async fn vs_adapter_requesting_vs_addr_gets_vs_addr() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let actor = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                config::VS_CN,
                addr_request("fd5a:5052::1"),
                vec![Attribute::builder(key::CN).value(config::VS_CN)],
                0,
            )
            .await
            .expect("the VS adapter must be authorized");

        assert_eq!(actor.get_zpr_addr(), Some(&asm.config.get_vs_addr()));
    }

    /// The VS address does not depend on the adapter asking for it: an
    /// authenticated `vs.zpr` with no request still lands on the VS address.
    #[tokio::test]
    async fn vs_adapter_without_request_gets_vs_addr() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let actor = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                config::VS_CN,
                Vec::new(),
                vec![Attribute::builder(key::CN).value(config::VS_CN)],
                0,
            )
            .await
            .expect("the VS adapter must be authorized");

        assert_eq!(actor.get_zpr_addr(), Some(&asm.config.get_vs_addr()));
    }

    /// A peer that only CLAIMS the `vs.zpr` CN (no validated blob promoted it to
    /// an authenticated claim) must not be given the VS address, whatever it
    /// requests.
    #[tokio::test]
    async fn claimed_vs_cn_does_not_get_vs_addr() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let mut unauthd = addr_request("fd5a:5052::1");
        unauthd.push(Attribute::builder(key::CN).value(config::VS_CN));
        let result = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                config::VS_CN,
                unauthd,
                Vec::new(),
                0,
            )
            .await;

        if let Ok(actor) = result {
            assert_ne!(
                actor.get_zpr_addr(),
                Some(&asm.config.get_vs_addr()),
                "a claimed vs.zpr CN must not be given the VS address"
            );
        }
    }

    /// A static address already held by a live actor is rejected — logged, never
    /// overwritten — and the holder's record survives intact.
    #[tokio::test]
    async fn static_addr_held_by_live_actor_rejected_record_unchanged() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        let addr: IpAddr = "fd5a:5052:8888::5".parse().unwrap();

        // A live actor already holds the address.
        let first =
            crate::test_helpers::make_adapter_actor_defexp("fd5a:5052:8888::5", "first.zpr");
        asm.actor_mgr
            .hack_add_adapter_no_node(&first, &asm.policy_service_names())
            .await
            .expect("holder must persist");

        let result = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                "second.zpr",
                Vec::new(),
                static_addr_claims("second.zpr", "fd5a:5052:8888::5"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg)) if msg.contains("held")),
            "an address held by a live actor must be rejected, got {result:?}"
        );
        // The holder's record is unchanged.
        let still = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .expect("the original actor record must survive");
        assert_eq!(still.get_cn(), Some("first.zpr"));
    }

    /// CN equality is NOT ownership proof (PR #33 review, P1): the repository
    /// supports multiple same-CN actors, so a second adapter sharing the
    /// holder's CN must not take over its live address on a fresh connect —
    /// the fresh-connect path would go on to evict the holder's record in
    /// `add_actor`. Same-CN renewal belongs to `reauthorize_actor`, which
    /// proves the session first.
    #[tokio::test]
    async fn static_addr_held_by_same_cn_adapter_rejected_record_unchanged() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        let addr: IpAddr = "fd5a:5052:8888::11".parse().unwrap();

        let holder =
            crate::test_helpers::make_adapter_actor_defexp("fd5a:5052:8888::11", "same.zpr");
        asm.actor_mgr
            .hack_add_adapter_no_node(&holder, &asm.policy_service_names())
            .await
            .expect("holder must persist");

        let result = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                "same.zpr",
                Vec::new(),
                static_addr_claims("same.zpr", "fd5a:5052:8888::11"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg)) if msg.contains("held")),
            "a same-CN fresh connect must not take over a live address, got {result:?}"
        );
        let still = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .expect("the holder's record must survive");
        assert_eq!(still.get_cn(), Some("same.zpr"));
    }

    /// Two CN-less (OIDC-only) actors both report `None` for CN, and
    /// `None == None` must never count as an ownership match (PR #33 review,
    /// P1): a second user's fresh connect claiming the holder's address must
    /// be rejected.
    #[tokio::test]
    async fn static_addr_held_by_cnless_actor_rejected_for_cnless_claimant() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        let addr: IpAddr = "fd5a:5052:8888::12".parse().unwrap();

        let holder = crate::test_helpers::make_oidc_only_adapter_defexp("fd5a:5052:8888::12");
        asm.actor_mgr
            .hack_add_adapter_no_node(&holder, &asm.policy_service_names())
            .await
            .expect("holder must persist");

        // A CN-less claimant, as an OIDC-only connect produces: a ZPR address
        // claim and no CN attribute at all.
        let result = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                "",
                Vec::new(),
                vec![Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:8888::12")],
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg)) if msg.contains("held")),
            "None == None must not count as an ownership match, got {result:?}"
        );
        let still = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .expect("the holder's record must survive");
        assert!(still.get_cn().is_none());
    }

    /// A node reconnecting to its own live pinned address must keep working:
    /// node identity is RSA-proven against the policy bootstrap key for its
    /// CN, and the pinned address is bound to that CN's join policy. This
    /// pins the one same-CN carve-out that survives the P1 fix.
    #[tokio::test]
    async fn authenticate_node_reconnect_to_its_live_pinned_address_accepted() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        let pinned = "fd5a:5052:90de::7"; // outside both pools
        let addr: IpAddr = pinned.parse().unwrap();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_pinned_node_join(
                cn,
                &pubkey_der,
                pinned,
            ))
            .await
            .unwrap();

        // The node's own record from its earlier connect is still live.
        asm.actor_mgr
            .add_node(
                &crate::test_helpers::make_node_actor_defexp(pinned, cn, "127.0.0.1:1234"),
                false,
                &Default::default(),
            )
            .await
            .expect("live node record must persist");

        let cc = make_cc("test-vs");
        let challenge = b"my-challenge";
        let timestamp = unix_now();
        let sig = sign_node_challenge(&privkey, timestamp, cn, challenge);

        let actor = cc
            .authenticate_node_assigned(asm, challenge, timestamp, cn, &sig, addr, None)
            .await
            .expect("a node reconnect to its own live pinned address must authenticate");

        assert!(actor.is_node());
        assert_eq!(actor.get_zpr_addr(), Some(&addr));
    }

    /// The happy path: a static address in range, outside both pools, and unheld
    /// is accepted, and no pool allocation happens for it.
    #[tokio::test]
    async fn static_addr_outside_pools_accepted_pool_untouched() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        let addr: IpAddr = "fd5a:5052:8888::7".parse().unwrap();

        let actor = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                "pinned.zpr",
                Vec::new(),
                static_addr_claims("pinned.zpr", "fd5a:5052:8888::7"),
                0,
            )
            .await
            .expect("a valid static address must authorize");

        assert_eq!(actor.get_zpr_addr(), Some(&addr));
        // Sanity: the accepted address is not pool-managed, so nothing to release.
        assert!(!asm.net_mgr.is_managed_address(&addr));
    }

    // ---- trusted-service address grants (zipline#99, A3) ----
    //
    // An AUTHENTICATED `device.zpr_addr` attribute — vended by a trusted service
    // for the device's identity — is promoted to the requested `zpr.addr` right
    // after approve_connection, so the grant flows through exactly the zipline#98
    // checks above (in range, not the VS, outside the pools, unheld, proof arms).
    // An unauthenticated `device.zpr_addr` claim never reaches the actor (libeval
    // scrubs it; pinned there), so only TS-vouched grants can steer the address.

    /// Authenticated claims carrying a `device.zpr_addr` grant, as the claim set
    /// looks after the trusted-service fetch has appended the vended attributes.
    /// The TS-append path itself is exercised by
    /// [granted_addr_from_trusted_service_store_commits].
    fn granted_addr_claims(cn: &str, granted: &str) -> Vec<Attribute> {
        vec![
            Attribute::builder(key::CN).value(cn),
            Attribute::builder(key::DEVICE_ZPR_ADDR).value(granted),
        ]
    }

    /// The full grant path: a policy-declared trusted service vends
    /// `device.zpr_addr` for the device's CN, and the actor comes out committed
    /// at the granted address — even though the peer requested a different one.
    /// (A1/zipline#97 scrubs the unpinned request, so the grant wins.)
    #[tokio::test]
    async fn granted_addr_from_trusted_service_store_commits() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = policy_from_container(crate::test_helpers::make_trusted_service_policy(
            "addresses",
            "file",
            Some(3600),
            &["addr -> device.zpr_addr"],
        ));
        let granted: IpAddr = "fd5a:5052:8888::10".parse().unwrap();
        let stores: Vec<Arc<dyn crate::trusted_services::TrustedServiceInterface>> =
            vec![named_ts(
                "addresses",
                &[(key::DEVICE_ZPR_ADDR, "fd5a:5052:8888::10")],
            )];

        let actor = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, stores),
                "granted.zpr",
                // The peer requests a different address; no pin matches it, so
                // A1 scrubs it and the grant decides.
                vec![Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:8888::99")],
                vec![Attribute::builder(key::CN).value("granted.zpr")],
                0,
            )
            .await
            .expect("a valid trusted-service grant must authorize");

        assert_eq!(actor.get_zpr_addr(), Some(&granted));
        assert!(!asm.net_mgr.is_managed_address(&granted));
    }

    /// A grant with no competing request commits, and the managed pools are
    /// untouched: granted addresses live in the static address space.
    #[tokio::test]
    async fn granted_addr_no_request_accepted_pool_untouched() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        let granted: IpAddr = "fd5a:5052:8888::11".parse().unwrap();

        let actor = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                "granted.zpr",
                Vec::new(),
                granted_addr_claims("granted.zpr", "fd5a:5052:8888::11"),
                0,
            )
            .await
            .expect("a valid grant must authorize");

        assert_eq!(actor.get_zpr_addr(), Some(&granted));
        assert!(!asm.net_mgr.is_managed_address(&granted));
    }

    /// A granted address outside `fd5a:5052::/32` fails the range check, and the
    /// rejection names the grant as the source (operator answer to plan Q2).
    #[tokio::test]
    async fn granted_addr_out_of_range_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let result = cc
            .authorize_connection(
                asm,
                &snap(policy, Vec::new()),
                "granted.zpr",
                Vec::new(),
                granted_addr_claims("granted.zpr", "fd00:1:2::1"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg))
                if msg.contains("out of range") && msg.contains("granted")),
            "an out-of-range grant must fail the range check naming the grant, got {result:?}"
        );
    }

    /// A granted address inside a managed pool is rejected — the pool could hand
    /// it to someone else — the pool stays untouched, and the rejection names the
    /// grant as the source.
    #[tokio::test]
    async fn granted_addr_inside_pool_rejected_pool_untouched() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        let addr: IpAddr = "fd5a:5052:adda:1::43".parse().unwrap();

        let result = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                "granted.zpr",
                Vec::new(),
                granted_addr_claims("granted.zpr", "fd5a:5052:adda:1::43"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg))
                if msg.contains("managed pool") && msg.contains("granted")),
            "an in-pool grant must fail the pool check naming the grant, got {result:?}"
        );
        assert!(
            asm.net_mgr.take_zpr_addr(&addr).is_ok(),
            "pool must be untouched by the rejection"
        );
    }

    /// No trusted service may grant the visa service's own address.
    #[tokio::test]
    async fn granted_addr_vs_address_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let result = cc
            .authorize_connection(
                asm,
                &snap(policy, Vec::new()),
                "impostor.zpr",
                Vec::new(),
                granted_addr_claims("impostor.zpr", "fd5a:5052::1"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg))
                if msg.contains("out of range") && msg.contains("granted")),
            "the VS address must be rejected as a grant, got {result:?}"
        );
    }

    /// A grant that disagrees with a surviving policy pin (zipline#97) is an
    /// operator error: two sources claim to own the address decision. Rejected,
    /// naming both addresses so the operator can see the disagreement.
    #[tokio::test]
    async fn granted_addr_disagreeing_with_policy_pin_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let mut claims = granted_addr_claims("pinned.zpr", "fd5a:5052:8888::12");
        // A pin that survived approve_connection commits zpr.addr on the actor.
        claims.push(Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:8888::13"));

        let result = cc
            .authorize_connection(
                asm,
                &snap(policy, Vec::new()),
                "pinned.zpr",
                Vec::new(),
                claims,
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg))
                if msg.contains("fd5a:5052:8888::12") && msg.contains("fd5a:5052:8888::13")),
            "a grant/pin disagreement must be rejected naming both addresses, got {result:?}"
        );
    }

    /// A grant that AGREES with the policy pin is redundant, not an error: the
    /// address commits once.
    #[tokio::test]
    async fn granted_addr_agreeing_with_policy_pin_accepted() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        let addr: IpAddr = "fd5a:5052:8888::14".parse().unwrap();

        let mut claims = granted_addr_claims("pinned.zpr", "fd5a:5052:8888::14");
        claims.push(Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:8888::14"));

        let actor = cc
            .authorize_connection(
                asm,
                &snap(policy, Vec::new()),
                "pinned.zpr",
                Vec::new(),
                claims,
                0,
            )
            .await
            .expect("a grant agreeing with the pin must authorize");

        assert_eq!(actor.get_zpr_addr(), Some(&addr));
    }

    /// A granted address already held by a live actor is rejected on a fresh
    /// connect — first holder wins — and the holder's record survives intact.
    #[tokio::test]
    async fn granted_addr_held_by_live_actor_rejected_record_unchanged() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        let addr: IpAddr = "fd5a:5052:8888::15".parse().unwrap();

        let first =
            crate::test_helpers::make_adapter_actor_defexp("fd5a:5052:8888::15", "first.zpr");
        asm.actor_mgr
            .hack_add_adapter_no_node(&first, &asm.policy_service_names())
            .await
            .expect("holder must persist");

        let result = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                "second.zpr",
                Vec::new(),
                granted_addr_claims("second.zpr", "fd5a:5052:8888::15"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg)) if msg.contains("held")),
            "a granted address held by a live actor must be rejected, got {result:?}"
        );
        let still = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .expect("the original actor record must survive");
        assert_eq!(still.get_cn(), Some("first.zpr"));
    }

    /// `device.zpr_addr` present only in UNAUTHENTICATED claims is a self-asserted
    /// claim, not a grant: it never reaches the actor (libeval scrubs it), so the
    /// pool allocates as if it were absent.
    #[tokio::test]
    async fn granted_addr_unauthenticated_only_ignored_pool_allocates() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let actor = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, Vec::new()),
                "claimer.zpr",
                vec![Attribute::builder(key::DEVICE_ZPR_ADDR).value("fd5a:5052:8888::16")],
                vec![Attribute::builder(key::CN).value("claimer.zpr")],
                0,
            )
            .await
            .expect("the connection authorizes; the self-asserted grant is ignored");

        let addr = *actor.get_zpr_addr().expect("pool must have allocated");
        assert_ne!(addr, "fd5a:5052:8888::16".parse::<IpAddr>().unwrap());
        assert!(
            asm.net_mgr.is_managed_address(&addr),
            "the address must come from a managed pool, got {addr}"
        );
    }

    /// An unparsable grant is an operator error to surface, not something to
    /// silently fall back to the pool on (plan Q1: reject loudly).
    #[tokio::test]
    async fn granted_addr_unparsable_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let result = cc
            .authorize_connection(
                asm,
                &snap(policy, Vec::new()),
                "granted.zpr",
                Vec::new(),
                granted_addr_claims("granted.zpr", "not-an-ip"),
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg))
                if msg.contains(key::DEVICE_ZPR_ADDR)),
            "an unparsable grant must be rejected loudly, got {result:?}"
        );
    }

    /// A multi-valued grant is ambiguous — two trusted-service records, or a
    /// misconfigured store — and is rejected loudly for the same reason (plan Q1).
    #[tokio::test]
    async fn granted_addr_multivalued_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();

        let claims = vec![
            Attribute::builder(key::CN).value("granted.zpr"),
            Attribute::builder(key::DEVICE_ZPR_ADDR)
                .values(&["fd5a:5052:8888::17", "fd5a:5052:8888::18"]),
        ];

        let result = cc
            .authorize_connection(
                asm,
                &snap(policy, Vec::new()),
                "granted.zpr",
                Vec::new(),
                claims,
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg))
                if msg.contains(key::DEVICE_ZPR_ADDR)),
            "a multi-valued grant must be rejected loudly, got {result:?}"
        );
    }

    /// PR #34 review (P1): TWO trusted services each granting a single — but
    /// different — `device.zpr_addr` is exactly as ambiguous as one service
    /// granting two, and must be rejected loudly (plan Q1). Without a
    /// pre-collapse check the actor's attribute map keeps only the
    /// last-inserted grant (Actor::add_attribute is a keyed insert), so the
    /// selected address would silently follow source iteration order.
    #[tokio::test]
    async fn granted_addr_conflicting_sources_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = policy_from_container(crate::test_helpers::make_trusted_services_policy(&[
            crate::test_helpers::TrustedServiceSpec {
                id: "addresses-a",
                api: "file",
                expiration_seconds: Some(3600),
                mappings: &["addr -> device.zpr_addr"],
                identity: &[],
                oidc: None,
                attr_query: None,
            },
            crate::test_helpers::TrustedServiceSpec {
                id: "addresses-b",
                api: "file",
                expiration_seconds: Some(3600),
                mappings: &["addr -> device.zpr_addr"],
                identity: &[],
                oidc: None,
                attr_query: None,
            },
        ]));
        let stores: Vec<Arc<dyn crate::trusted_services::TrustedServiceInterface>> = vec![
            named_ts(
                "addresses-a",
                &[(key::DEVICE_ZPR_ADDR, "fd5a:5052:8888::20")],
            ),
            named_ts(
                "addresses-b",
                &[(key::DEVICE_ZPR_ADDR, "fd5a:5052:8888::21")],
            ),
        ];

        let result = cc
            .authorize_connection(
                asm,
                &snap(policy, stores),
                "granted.zpr",
                Vec::new(),
                vec![Attribute::builder(key::CN).value("granted.zpr")],
                0,
            )
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg))
                if msg.contains(key::DEVICE_ZPR_ADDR)),
            "conflicting grants from two trusted services must be rejected, got {result:?}"
        );
    }

    /// Two trusted services granting the SAME address agree — redundancy, not
    /// ambiguity — and the grant is honored. Guards the conflict check above
    /// against over-rejection.
    #[tokio::test]
    async fn granted_addr_agreeing_sources_accepted() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = policy_from_container(crate::test_helpers::make_trusted_services_policy(&[
            crate::test_helpers::TrustedServiceSpec {
                id: "addresses-a",
                api: "file",
                expiration_seconds: Some(3600),
                mappings: &["addr -> device.zpr_addr"],
                identity: &[],
                oidc: None,
                attr_query: None,
            },
            crate::test_helpers::TrustedServiceSpec {
                id: "addresses-b",
                api: "file",
                expiration_seconds: Some(3600),
                mappings: &["addr -> device.zpr_addr"],
                identity: &[],
                oidc: None,
                attr_query: None,
            },
        ]));
        let granted: IpAddr = "fd5a:5052:8888::22".parse().unwrap();
        let stores: Vec<Arc<dyn crate::trusted_services::TrustedServiceInterface>> = vec![
            named_ts(
                "addresses-a",
                &[(key::DEVICE_ZPR_ADDR, "fd5a:5052:8888::22")],
            ),
            named_ts(
                "addresses-b",
                &[(key::DEVICE_ZPR_ADDR, "fd5a:5052:8888::22")],
            ),
        ];

        let actor = cc
            .authorize_connection(
                asm.clone(),
                &snap(policy, stores),
                "granted.zpr",
                Vec::new(),
                vec![Attribute::builder(key::CN).value("granted.zpr")],
                0,
            )
            .await
            .expect("agreeing grants must authorize");

        assert_eq!(actor.get_zpr_addr(), Some(&granted));
        assert!(!asm.net_mgr.is_managed_address(&granted));
    }

    /// Re-authorization at the granted address keeps working: the live holder
    /// renewing its own session (`renewal_of == granted`) passes the proof arm,
    /// exactly as it does for a static pin.
    #[tokio::test]
    async fn granted_addr_renewal_at_same_addr_accepted() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cc = make_cc("test-vs");
        let policy = asm.policy_mgr.get_current();
        let addr: IpAddr = "fd5a:5052:8888::19".parse().unwrap();

        let holder =
            crate::test_helpers::make_adapter_actor_defexp("fd5a:5052:8888::19", "renewer.zpr");
        asm.actor_mgr
            .hack_add_adapter_no_node(&holder, &asm.policy_service_names())
            .await
            .expect("holder must persist");

        let actor = cc
            .authorize_connection_impl(
                asm.clone(),
                &snap(policy, Vec::new()),
                "renewer.zpr",
                Vec::new(),
                granted_addr_claims("renewer.zpr", "fd5a:5052:8888::19"),
                0,
                Some(addr),
                0,
            )
            .await
            .expect("a proven renewal at the granted address must authorize");

        assert_eq!(actor.get_zpr_addr(), Some(&addr));
    }

    /// The node path end to end: a join policy pinning an IN-POOL node address
    /// (the compiler would emit this for an in-pool `zpr_address` in the .zplc)
    /// is a join-time error, and the pool is untouched.
    #[tokio::test]
    async fn authenticate_node_with_in_pool_pinned_address_rejected() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        let pinned = "fd5a:5052:90de:1::9";
        let addr: IpAddr = pinned.parse().unwrap();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_pinned_node_join(
                cn,
                &pubkey_der,
                pinned,
            ))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let challenge = b"my-challenge";
        let timestamp = unix_now();
        let sig = sign_node_challenge(&privkey, timestamp, cn, challenge);

        let result = cc
            .authenticate_node_assigned(asm.clone(), challenge, timestamp, cn, &sig, addr, None)
            .await;

        assert!(
            matches!(&result, Err(ServiceError::AuthenticationFailed(msg)) if msg.contains("managed pool")),
            "an in-pool node pin must be a join-time error, got {result:?}"
        );
        assert!(
            asm.net_mgr.take_zpr_addr(&addr).is_ok(),
            "pool must be untouched by the rejection"
        );
    }

    /// The node path still accepts a pinned address outside the pools — the shape
    /// every pinned node in the tree uses (e.g. `fd5a:5052:90de::1`, note the
    /// missing `:1` — outside `fd5a:5052:90de:1::/64`).
    #[tokio::test]
    async fn authenticate_node_with_out_of_pool_pinned_address_accepted() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        let pinned = "fd5a:5052:90de::1";
        let addr: IpAddr = pinned.parse().unwrap();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_pinned_node_join(
                cn,
                &pubkey_der,
                pinned,
            ))
            .await
            .unwrap();
        let cc = make_cc("test-vs");
        let challenge = b"my-challenge";
        let timestamp = unix_now();
        let sig = sign_node_challenge(&privkey, timestamp, cn, challenge);

        let actor = cc
            .authenticate_node_assigned(asm, challenge, timestamp, cn, &sig, addr, None)
            .await
            .expect("an out-of-pool pinned node address must authenticate");

        assert!(actor.is_node());
        assert_eq!(actor.get_zpr_addr(), Some(&addr));
    }

    // ---- bootstrap-key denylist on connect and renewal (zipline#136) ----

    /// Install a join-any policy carrying `cn`'s bootstrap key (no Node flag:
    /// SS-only connects yield adapters).
    pub(crate) async fn install_bootstrap_policy(asm: &Arc<Assembly>, cn: &str, pubkey_der: &[u8]) {
        asm.policy_mgr
            .update_policy_from_container_bytes(make_oidc_connect_policy(
                "google",
                OIDC_LIFETIME_SECS,
                OIDC_MAPPINGS,
                &["sub"],
                make_test_oidc_config(),
                &[(cn, pubkey_der)],
                &[],
            ))
            .await
            .unwrap();
    }

    /// A valid SS blob whose CN is on the bootstrap denylist is refused on
    /// CONNECT, even though `get_bootstrap_key_by_cn` still finds the key in
    /// policy — the denylist outranks a stale policy (zipline#136). The same
    /// blob connects fine before the CN is denylisted, so the refusal is the
    /// denylist's doing and nothing else's.
    #[tokio::test]
    async fn test_denylisted_cn_refused_on_connect() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-adapter.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        install_bootstrap_policy(&asm, cn, &pubkey_der).await;
        let cc = make_cc("test-vs");

        // Sanity: the key works before revocation.
        let req = make_connect_request(vec![make_valid_ss_blob(&privkey, cn)], cn);
        cc.authenticate_adapter_or_node(asm.clone(), req, &"fd5a:5052::1".parse().unwrap())
            .await
            .expect("the key must connect before revocation");

        // Revoke the CN; the policy still carries the key.
        crate::test_helpers::denylist(&asm, cn).await;
        assert!(
            asm.policy_mgr
                .get_current()
                .get_bootstrap_key_by_cn(cn)
                .is_some(),
            "precondition: the stale policy still carries the key"
        );

        let req = make_connect_request(vec![make_valid_ss_blob(&privkey, cn)], cn);
        let result = cc
            .authenticate_adapter_or_node(asm, req, &"fd5a:5052::1".parse().unwrap())
            .await;
        assert!(
            result.is_err(),
            "a denylisted CN must not connect while a stale policy still carries its key"
        );
    }

    /// The node connect arm refuses a denylisted CN too — a compromised NODE
    /// key cannot re-join the fabric (zipline#136).
    #[tokio::test]
    async fn test_denylisted_cn_refused_on_node_connect() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-node.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_policy(cn, &pubkey_der))
            .await
            .unwrap();
        crate::test_helpers::denylist(&asm, cn).await;
        let cc = make_cc("test-vs");
        let challenge = b"my-challenge";
        let timestamp = unix_now();
        let sig = sign_node_challenge(&privkey, timestamp, cn, challenge);

        let result = cc
            .authenticate_node_assigned(
                asm,
                challenge,
                timestamp,
                cn,
                &sig,
                "fd5a:5052::1".parse().unwrap(),
                None,
            )
            .await;
        assert!(
            result.is_err(),
            "a denylisted node CN must not authenticate"
        );
    }

    /// The SS RENEWAL path refuses a denylisted CN: a live actor whose key
    /// was revoked between renewals cannot renew, even though the pinned
    /// snapshot still carries the key (zipline#136). The add removed the
    /// actor in its own commit, and the renewal finds nothing to renew.
    #[tokio::test]
    async fn test_denylisted_cn_refused_on_ss_renewal() {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let cn = "test-adapter.zpr";
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        install_bootstrap_policy(&asm, cn, &pubkey_der).await;
        let cc = make_cc("test-vs");
        let connect_via: IpAddr = "fd5a:5052::1".parse().unwrap();
        let req = make_connect_request(vec![make_valid_ss_blob(&privkey, cn)], cn);
        let actor = persist_connected_adapter(
            &asm,
            cc.authenticate_and_fetch(asm.clone(), req, &connect_via)
                .await
                .expect("fixture connect must authorize"),
            &connect_via,
        )
        .await;
        let addr = *actor.get_zpr_addr().unwrap();

        // Sanity: the renewal works before revocation.
        cc.reauthorize_actor(
            asm.clone(),
            addr,
            vec![make_fresh_ss_blob(&privkey, cn)],
            &connect_via,
            None,
        )
        .await
        .expect("renewal must succeed before revocation");

        crate::test_helpers::denylist(&asm, cn).await;
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&addr)
                .await
                .unwrap()
                .is_none(),
            "the add removed the actor its key admitted"
        );

        let renewed = cc
            .reauthorize_actor(
                asm.clone(),
                addr,
                vec![make_fresh_ss_blob(&privkey, cn)],
                &connect_via,
                None,
            )
            .await;
        assert!(renewed.is_err(), "a denylisted CN cannot renew");
        assert!(
            asm.actor_mgr
                .get_actor_by_zpr_addr(&addr)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// zipline#167: the node-disconnect teardown must spare the visa service's
    /// own adapter, exactly as the other two teardown paths (a node's fresh
    /// join in `journal::join`, `teardown_culled_nodes` in main.rs) already do. The
    /// VS keeps running across its docking node's disconnect; its actor record
    /// is re-created only at VS startup or when its adapter re-docks, so
    /// removing it here opens the re-register race: a restarted node that
    /// connects and calls register_vss before the VS adapter re-docks is denied
    /// SourceNotFound and torn down again.
    mod node_disconnect_reregister_race {
        use super::*;
        use crate::assembly::tests::new_assembly_for_tests;
        use crate::test_helpers::{make_actor_with_services_defexp, make_adapter_actor_defexp};
        use libeval::attribute::ROLE_NODE;
        use tokio::sync::mpsc;

        const NODE: &str = "fd5a:5052:3000::2";
        const OTHER_ADAPTER: &str = "fd5a:5052:4000::a";
        const VSS_PORT: u16 = 8183;
        /// The service id the test policy allows and the node actor provides,
        /// standing in for the compiled policy's VSS service.
        const VSS_SERVICE: &str = "vss";

        /// A node actor providing [VSS_SERVICE], with the substrate address a
        /// node record requires.
        fn make_vss_node_actor() -> libeval::actor::Actor {
            let mut node =
                make_actor_with_services_defexp(ROLE_NODE, NODE, &[VSS_SERVICE], "node-1");
            node.add_attribute(
                Attribute::builder(key::SUBSTRATE_ADDR).value("[fd5a:5052:3000::102]:1234"),
            )
            .unwrap();
            node
        }

        /// The focused fix assertion: a node disconnect cascade tears down the
        /// adapters docked through the node but spares the VS's own adapter,
        /// mirroring `test_reset_spares_vs_own_adapter` (vsapi_worker.rs) and
        /// `test_teardown_culled_nodes_spares_vs_own_adapter` (main.rs).
        #[tokio::test]
        async fn disconnect_spares_vs_own_adapter() {
            let asm = Arc::new(new_assembly_for_tests(None).await);
            let node_addr: IpAddr = NODE.parse().unwrap();
            let other_addr: IpAddr = OTHER_ADAPTER.parse().unwrap();
            let vs_addr = IpAddr::V6(config::VS_ZPR_ADDR);

            let node = make_vss_node_actor();
            asm.actor_mgr
                .add_node(&node, false, &Default::default())
                .await
                .unwrap();
            asm.actor_mgr
                .add_adapter_via_node(
                    &make_adapter_actor_defexp(OTHER_ADAPTER, "other-adapter"),
                    &node_addr,
                    &Default::default(),
                )
                .await
                .unwrap();
            // The VS's own adapter, docked at the node the way startup +
            // the authenticate handler record it.
            asm.actor_mgr
                .hack_add_adapter_no_node(
                    &make_adapter_actor_defexp(&vs_addr.to_string(), config::VS_CN),
                    &Default::default(),
                )
                .await
                .unwrap();
            asm.actor_mgr
                .hack_set_vs_docking_node(&node_addr)
                .await
                .unwrap();

            crate::journal::disconnect(
                &asm,
                node_addr,
                vsapi::DisconnectReason::LinkError,
                crate::journal::Requester::Service("test"),
            )
            .await
            .unwrap();

            assert!(
                asm.actor_mgr
                    .get_actor_by_zpr_addr(&vs_addr)
                    .await
                    .unwrap()
                    .is_some(),
                "the VS's own actor record must survive its docking node's disconnect"
            );
            assert!(
                asm.actor_mgr
                    .get_actor_by_zpr_addr(&other_addr)
                    .await
                    .unwrap()
                    .is_none(),
                "other adapters docked through the node are still torn down"
            );
        }

        /// The defect-1 ordering from the issue, without timing: node
        /// disconnects (tearing down the actors docked to it), then the
        /// restarted node re-authenticates and calls register_vss BEFORE the
        /// VS adapter re-docks. The VS→VSS visa mint must succeed — before
        /// the fix the disconnect cascade removed the VS's own actor, so
        /// `post_register_vss_visas_for_node` denied SourceNotFound
        /// ("has no actor and is not a registered AAA address",
        /// visareq_worker.rs) and the node was disconnected again.
        #[tokio::test]
        async fn register_vss_succeeds_when_node_wins_reregister_race() {
            use crate::db::PolicyRepo;
            use crate::policy_mgr::PolicyMgr;
            use crate::test_helpers::{FakeResolver, make_allow_policy_for_tcp_service};
            use crate::trusted_services::TrustedServicesMgr;
            use std::path::PathBuf;

            let (vreq_tx, vreq_rx) = mpsc::channel(8);
            let mut asm_inner = new_assembly_for_tests(Some(vreq_tx)).await;
            // A policy that allows the VS→VSS flow: TCP to VSS_PORT, provider
            // must provide VSS_SERVICE. No conditions.
            asm_inner.policy_mgr = PolicyMgr::new_with_initial_policy(
                make_allow_policy_for_tcp_service(VSS_SERVICE, VSS_PORT),
                PolicyRepo::new(asm_inner.state_db.clone()),
                Arc::new(FakeResolver::ip_only()),
                Arc::new(TrustedServicesMgr::new()),
                PathBuf::from("."),
                PathBuf::from("."),
                asm_inner.actor_mgr.actor_reader(),
                None,
                crate::config::VSConfig::default().get_vs_addr(),
            )
            .await
            .unwrap();
            let asm = Arc::new(asm_inner);
            let arena = tokio::spawn(crate::visareq_worker::launch_arena(asm.clone(), vreq_rx, 1));

            let node_addr: IpAddr = NODE.parse().unwrap();
            let vs_addr = IpAddr::V6(config::VS_ZPR_ADDR);
            let node = make_vss_node_actor();

            // Initial session: node connected, VS adapter docked at it.
            asm.actor_mgr
                .add_node(&node, false, &Default::default())
                .await
                .unwrap();
            asm.topo_mgr.add_node(node_addr).unwrap();
            asm.actor_mgr
                .hack_add_adapter_no_node(
                    &make_adapter_actor_defexp(&vs_addr.to_string(), config::VS_CN),
                    &Default::default(),
                )
                .await
                .unwrap();
            asm.actor_mgr
                .hack_set_vs_docking_node(&node_addr)
                .await
                .unwrap();

            // The node goes away (LinkError disconnect, as in the issue log).
            crate::journal::disconnect(
                &asm,
                node_addr,
                vsapi::DisconnectReason::LinkError,
                crate::journal::Requester::Service("test"),
            )
            .await
            .unwrap();

            // Operator concern (zipline#167 amendment): does the spared VS
            // actor's in-memory connection_table entry stay pointing at the
            // old node? No — `disconnect` ends in `actor_mgr.remove_node`,
            // whose retain() purges every connection-table entry pointing at
            // the departed node, the VS adapter's included. Nothing stale
            // survives; the authenticate handler re-docks the VS to whatever
            // node connects next.
            assert_eq!(
                asm.actor_mgr.get_docking_node_for_adapter(&vs_addr),
                None,
                "the VS adapter's connection-table entry must be purged by \
                 the node disconnect, not left pointing at the dead node"
            );

            // The restarted node re-authenticates FIRST — the VS adapter has
            // not re-docked. Mirror what the authenticate handler does
            // (vsapi_worker.rs): add the node, re-add it to the router, and
            // re-dock the VS adapter only if its actor record exists with no
            // docking node — in the broken state the record is gone, so
            // production skips the re-dock exactly like this does.
            asm.actor_mgr
                .add_node(&node, false, &Default::default())
                .await
                .unwrap();
            asm.topo_mgr.add_node(node_addr).unwrap();
            if let Some(vs_actor) = asm.actor_mgr.get_actor_by_zpr_addr(&vs_addr).await.unwrap() {
                if asm
                    .actor_mgr
                    .get_docking_node_for_actor(&vs_actor)
                    .is_none()
                {
                    asm.actor_mgr
                        .hack_set_vs_docking_node(&node_addr)
                        .await
                        .unwrap();
                }
            }

            // ... and registers its VSS before any VS-adapter re-dock. This node is the
            // one the visa service docks on, which gets no VSS visa in its reply
            // (zl-zipline#279), so mint the VS→VSS visa directly: that mint, with the
            // visa service as its source, is what failed with SourceNotFound.
            crate::core_visas::issue_vss_visa(&asm, &node_addr, VSS_PORT, None)
                .await
                .expect(
                    "the VS→VSS mint must not depend on the VS adapter's re-auth \
                     winning the race against the restarted node",
                );

            arena.abort();
        }
    }

    // ---- a Zode's own OIDC login/logout through reauthorize (zl-zipline#232) ----

    /// Address the node fixture requests (and, under its join-any node
    /// policy, is granted).
    const ZODE_ADDR: &str = "fd5a:5052::10";
    /// The VS-API session generation the fixture stamps on the node actor.
    const ZODE_SESSION: &str = "zode-session-1";
    /// Address of the actor providing the `files` service.
    pub(crate) const FILES_ADDR: &str = "fd5a:5052:4000::f";
    /// Port of the `files` service.
    pub(crate) const FILES_PORT: u16 = 8000;

    /// Policy for a Zode with OIDC login: the node CN's bootstrap key, one
    /// NODE join policy providing the `google` OIDC trusted service and the
    /// `files` service (TCP 8000), and one ALLOW rule for `files` whose
    /// client must carry `user.domain = example.com` -- a rule that requires a
    /// user attribute.
    fn make_zode_oidc_policy(cn: &str, pubkey_der: &[u8]) -> Vec<u8> {
        make_zode_oidc_policy_with_join(cn, pubkey_der, None, OIDC_LIFETIME_SECS)
    }

    /// As [make_zode_oidc_policy], but the node join policy may require one
    /// `(key, value)` attribute, and the `google` OIDC service declares
    /// `oidc_lifetime_secs` (a different value changes its declaration, so an
    /// install builds a new store for it).
    fn make_zode_oidc_policy_with_join(
        cn: &str,
        pubkey_der: &[u8],
        join_condition: Option<(&str, &str)>,
        oidc_lifetime_secs: u32,
    ) -> Vec<u8> {
        make_zode_oidc_policy_full(
            cn,
            pubkey_der,
            join_condition,
            oidc_lifetime_secs,
            None,
            None,
        )
    }

    /// As [make_zode_oidc_policy_with_join], and when `pinned` is given as
    /// `(address, peer)` the node join policy pins `zpr.addr` to the address,
    /// as the compiler does for a node's `zpr_address`, so the node connects
    /// (and reconnects) at it, and the topology declares a link between it
    /// and the node `peer`. `files` is allowed to a client whose `user.domain`
    /// is `example.com`; when `files_unless` names an attribute key, it is
    /// allowed to every client instead, and denied to one whose `files_unless`
    /// attribute is `true`.
    pub(crate) fn make_zode_oidc_policy_full(
        cn: &str,
        pubkey_der: &[u8],
        join_condition: Option<(&str, &str)>,
        oidc_lifetime_secs: u32,
        pinned: Option<(&str, IpAddr)>,
        files_unless: Option<&str>,
    ) -> Vec<u8> {
        use zpr::policy::v1 as capnp_policy;
        use zpr::policy_types::{JoinPolicy, PFlags, Scope, Service, ServiceType, TrustedService};
        use zpr::write_to::WriteTo;

        let jp = JoinPolicy {
            conditions: join_condition
                .map(|(k, v)| {
                    vec![
                        zpr::policy_types::Attribute::tuple(k)
                            .value(v)
                            .build()
                            .unwrap(),
                    ]
                })
                .unwrap_or_default(),
            flags: PFlags {
                node: true,
                ..Default::default()
            },
            provides: Some(vec![
                Service {
                    id: "google".to_string(),
                    endpoints: Vec::new(),
                    kind: ServiceType::Trusted("oidc".to_string()),
                },
                Service {
                    id: "files".to_string(),
                    endpoints: vec![Scope {
                        protocol: 6,
                        flag: None,
                        port: Some(FILES_PORT),
                        port_range: None,
                    }],
                    kind: ServiceType::Regular,
                },
            ]),
        };
        let record = TrustedService {
            service_id: "google".to_string(),
            expiration_seconds: oidc_lifetime_secs,
            returns_attrs: OIDC_MAPPINGS
                .iter()
                .map(|m| zpr::policy_types::parse_attribute_mapping(m).unwrap())
                .collect(),
            identity_attrs: vec!["sub".to_string()],
            oidc: Some(make_test_oidc_config()),
            attr_query: None,
        };

        let mut msg = capnp::message::Builder::new_default();
        {
            let mut policy_bldr = msg.init_root::<capnp_policy::policy::Builder>();
            policy_bldr.set_created("2024-01-01T00:00:00Z");
            policy_bldr.set_version(1);
            policy_bldr.set_metadata("");
            {
                let mut keys = policy_bldr.reborrow().init_keys(1);
                let mut k = keys.reborrow().get(0);
                k.set_id(cn);
                k.set_key_type(capnp_policy::KeyMaterialT::RsaPub);
                k.reborrow()
                    .init_key_allows(1)
                    .set(0, capnp_policy::KeyAllowance::Bootstrap);
                k.set_key_data(pubkey_der);
            }
            jp.write_to(&mut policy_bldr.reborrow().init_join_policies(1).get(0));
            if let Some((addr, peer)) = pinned {
                // Raw capnp: the policy_types::Attribute builder rejects the
                // reserved `zpr.` domain.
                let jps = policy_bldr.reborrow().get_join_policies().unwrap();
                let mut cond = jps.get(0).init_match(1).get(0);
                cond.set_key(key::ZPR_ADDR);
                cond.set_op(capnp_policy::AttrOp::Eq);
                cond.init_value(1).set(0, addr);
                crate::test_helpers::make_peering(
                    peer,
                    addr.parse().unwrap(),
                    "zode-link",
                    Vec::new(),
                )
                .write_to(&mut policy_bldr.reborrow().init_topology(1).get(0));
            }
            record.write_to(&mut policy_bldr.reborrow().init_trusted_services(1).get(0));
            // The `files` rules: (allow, client condition).
            let rules = match files_unless {
                None => vec![(true, Some(("user.domain", "example.com")))],
                Some(key) => vec![(true, None), (false, Some((key, "true")))],
            };
            let mut coms = policy_bldr.reborrow().init_com_policies(rules.len() as u32);
            for (i, (allow, condition)) in rules.into_iter().enumerate() {
                let mut com = coms.reborrow().get(i as u32);
                com.set_allow(allow);
                com.set_service_id("files");
                {
                    let mut scope = com.reborrow().init_scope(1).get(0);
                    scope.set_protocol(6);
                    scope.init_port().set_port_num(FILES_PORT);
                }
                if let Some((key, value)) = condition {
                    let mut cond = com.reborrow().init_client_conds(1).get(0);
                    cond.set_key(key);
                    cond.set_op(capnp_policy::AttrOp::Eq);
                    cond.init_value(1).set(0, value);
                }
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

    /// The node actor a Zode's VS-API authentication builds: authenticated
    /// through `authenticate_node` with its bootstrap key (so device-only),
    /// and stamped with the VS-API session `session`, as a join's plan
    /// stamps its log position. Not persisted.
    pub(crate) async fn authenticate_zode(
        asm: &Arc<Assembly>,
        cc: &ConnectionControl,
        privkey: &PKey<Private>,
        cn: &str,
        session: &str,
    ) -> Actor {
        let challenge = b"zode-challenge";
        let timestamp = unix_now();
        let sig = sign_node_challenge(privkey, timestamp, cn, challenge);
        let mut actor = cc
            .authenticate_node_assigned(
                asm.clone(),
                challenge,
                timestamp,
                cn,
                &sig,
                ZODE_ADDR.parse().unwrap(),
                None,
            )
            .await
            .expect("node authentication should succeed");
        actor
            .add_attribute(Attribute::builder(key::SESSION).value(session))
            .unwrap();
        actor
    }

    /// Fixture: an RSA-only Zode -- a node actor built by
    /// [authenticate_zode] and persisted as a node -- plus the `files`
    /// provider docked to it. Returns the node's address and bootstrap key.
    pub(crate) async fn zode_fixture(
        cn: &str,
    ) -> (Arc<Assembly>, ConnectionControl, IpAddr, PKey<Private>) {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        zode_fixture_on(asm, cn).await
    }

    /// The identity-token issuer's Debug output prints none of its fields:
    /// no key material reaches a log.
    #[test]
    fn test_ident_issuer_debug_prints_no_fields() {
        assert_eq!(
            format!("{:?}", make_cc("test-vs").ident),
            "IdentIssuer { .. }"
        );
    }

    /// zl-zipline#247 (PR review): every [zode_fixture] gets its own ZPR
    /// address from the node pool -- the requested [ZODE_ADDR] is not
    /// honoured -- so the address-keyed test gates
    /// (`visareq_worker::race_gate`) of tests running in parallel never meet.
    #[tokio::test]
    async fn test_zode_fixtures_get_distinct_addresses() {
        let (_, _, first, _) = zode_fixture("zode-addr-a.zpr").await;
        let (_, _, second, _) = zode_fixture("zode-addr-b.zpr").await;
        let requested: IpAddr = ZODE_ADDR.parse().unwrap();
        assert_ne!(first, second);
        assert_ne!(first, requested);
        assert_ne!(second, requested);
    }

    /// As [zode_fixture], on a caller-built assembly (e.g. one whose fake DB
    /// and event queue the test holds).
    pub(crate) async fn zode_fixture_on(
        asm: Arc<Assembly>,
        cn: &str,
    ) -> (Arc<Assembly>, ConnectionControl, IpAddr, PKey<Private>) {
        let privkey = install_zode_policy(&asm, cn).await;
        let cc = make_cc("test-vs");
        let actor = authenticate_zode(&asm, &cc, &privkey, cn, ZODE_SESSION).await;
        let addr = *actor.get_zpr_addr().expect("node has an address");
        asm.actor_mgr
            .add_node(&actor, false, &Default::default())
            .await
            .expect("node must persist");
        let files = crate::test_helpers::make_actor_with_services_defexp(
            "adapter",
            FILES_ADDR,
            &["files"],
            "files.zpr",
        );
        asm.actor_mgr
            .add_adapter_via_node(&files, &addr, &Default::default())
            .await
            .expect("files provider must persist");
        (asm, cc, addr, privkey)
    }

    /// Install on `asm` the policy for a Zode with OIDC login
    /// ([make_zode_oidc_policy]) whose bootstrap key is a fresh one for `cn`,
    /// and return that key.
    pub(crate) async fn install_zode_policy(asm: &Assembly, cn: &str) -> PKey<Private> {
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_zode_oidc_policy(cn, &pubkey_der))
            .await
            .expect("zode policy should install");
        privkey
    }

    /// Login blobs for the Zode: a fresh device blob plus an OIDC blob whose
    /// token (claims from `claims`) carries `nonce`, the blob echoing it.
    fn zode_login_blobs(
        privkey: &PKey<Private>,
        cn: &str,
        nonce: &str,
        mut claims: serde_json::Value,
    ) -> Vec<AuthBlob> {
        claims["nonce"] = json!(nonce);
        vec![
            make_fresh_ss_blob(privkey, cn),
            AuthBlob::Oidc(OidcBlob {
                issuer: OIDC_ISSUER.to_string(),
                id_token: mint_signed(claims),
                nonce: nonce.to_string(),
            }),
        ]
    }

    /// Mint a login nonce for the fixture Zode's current session.
    fn mint_zode_nonce(cc: &ConnectionControl, addr: IpAddr) -> String {
        cc.login_nonces
            .mint(addr, ZODE_SESSION, SystemTime::now())
            .expect("mint must succeed")
            .0
    }

    /// Log the fixture Zode in (gain) and return the renewed actor.
    pub(crate) async fn zode_login(
        asm: &Arc<Assembly>,
        cc: &ConnectionControl,
        addr: IpAddr,
        privkey: &PKey<Private>,
        cn: &str,
    ) -> Actor {
        let nonce = mint_zode_nonce(cc, addr);
        cc.reauthorize_actor(
            asm.clone(),
            addr,
            zode_login_blobs(privkey, cn, &nonce, oidc_base_claims()),
            &addr,
            Some(ZODE_SESSION),
        )
        .await
        .expect("a node's own login must succeed")
    }

    /// Log the fixture Zode out (drop) and return the renewed actor.
    pub(crate) async fn zode_logout(
        asm: &Arc<Assembly>,
        cc: &ConnectionControl,
        addr: IpAddr,
        privkey: &PKey<Private>,
        cn: &str,
    ) -> Actor {
        cc.reauthorize_actor(
            asm.clone(),
            addr,
            vec![make_fresh_ss_blob(privkey, cn)],
            &addr,
            Some(ZODE_SESSION),
        )
        .await
        .expect("a node's own logout must succeed")
    }

    /// Whether `actor` carries any attribute in the `user.` namespace.
    pub(crate) fn has_user_attrs(actor: &Actor) -> bool {
        actor.attrs_iter().any(|a| a.get_key().starts_with("user."))
    }

    /// zl-zipline#289 (VS#77 declined codex pass-3 P1): a logout RPC cancelled right
    /// after its actor write still gets its visas revoked. The obligation was
    /// recorded before the write, so the next reconciler pass revokes the visa the
    /// login allowed; nothing depends on the cancelled handler.
    #[tokio::test]
    async fn test_logout_cancelled_after_the_write_is_still_revoked() {
        let cn = "zode-289c.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let id = create_zode_files_visa(&asm, addr).await;

        let (parked, _resume) = crate::visareq_worker::race_gate::arm(
            addr,
            crate::visareq_worker::race_gate::Point::AfterActorWrite,
        );
        let cc = Arc::new(cc);
        let logout = tokio::spawn({
            let (asm, cc) = (asm.clone(), cc.clone());
            let blobs = vec![make_fresh_ss_blob(&privkey, cn)];
            async move {
                cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                    .await
            }
        });
        parked.notified().await; // the write is done
        logout.abort();
        let _ = logout.await;
        crate::visareq_worker::race_gate::disarm(&addr);
        let stored = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        assert!(!has_user_attrs(&stored), "the logout write landed");

        assert_eq!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap(),
            vec![id],
            "the cancelled logout's visa must be revoked"
        );
    }

    /// A revocation source racing an in-flight visa request (zl-zipline#248 window 2).
    #[derive(Clone, Copy, Debug)]
    enum RevocationSource {
        /// The Zode logs out: it loses the user attribute the policy needs.
        Logout,
        /// The `files` provider disconnects (zl-zipline#290's disconnect obligation).
        Disconnect,
        /// A policy without the `files` allow is installed.
        PolicyInstall,
    }

    /// Park the Zode's request for `files` at `point`, run `source` and its reconciler
    /// pass, then resume. Returns the request's outcome and the IDs of the visas still
    /// pending install or installed on the Zode.
    async fn request_racing(
        source: RevocationSource,
        point: crate::visareq_worker::race_gate::Point,
        cn: &str,
    ) -> (String, Vec<u64>) {
        use crate::visareq_worker::{VisaDecision, process_visa_request_for_test, race_gate};
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        assert!(
            zode_may_reach_files(&asm, addr).await,
            "the login allows files"
        );

        let (parked, resume) = race_gate::arm(addr, point);
        let request = tokio::spawn({
            let asm = asm.clone();
            let pdesc = zpr::vsapi_types::PacketDesc::new_tcp(
                &addr.to_string(),
                FILES_ADDR,
                40000,
                FILES_PORT,
            )
            .unwrap();
            async move { process_visa_request_for_test(asm, addr, pdesc).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the request must reach the gate");
        race_gate::disarm(&addr);
        match source {
            RevocationSource::Logout => {
                zode_logout(&asm, &cc, addr, &privkey, cn).await;
            }
            RevocationSource::Disconnect => {
                crate::journal::disconnect(
                    &asm,
                    FILES_ADDR.parse().unwrap(),
                    vsapi::DisconnectReason::Admin,
                    crate::journal::Requester::Service("test"),
                )
                .await
                .unwrap();
            }
            RevocationSource::PolicyInstall => {
                crate::journal::install::tests::install_policy(
                    &asm,
                    crate::test_helpers::make_allow_policy_for_tcp_service("other", 1),
                )
                .await;
            }
        }
        resume.notify_one();

        let outcome = match request.await.unwrap() {
            Ok(VisaDecision::Allow(..)) => "Allow".to_string(),
            Ok(VisaDecision::Deny(code)) => format!("Deny({code:?})"),
            Err(e) => format!("Err({e})"),
        };
        let mut live = asm
            .visa_mgr
            .get_pending_visa_ids_for_node(&addr)
            .await
            .unwrap();
        live.extend(
            asm.visa_mgr
                .get_installed_visa_ids_for_node(&addr)
                .await
                .unwrap(),
        );
        (outcome, live)
    }

    /// zl-zipline#248 window 2: a logout, a disconnect or a policy install that lands
    /// while a visa request is in flight -- after its actors are read, after its
    /// evaluation, or after its store -- and whose reconciler pass runs before the
    /// request resumes, never leaves the request's visa in force: the request is
    /// refused and no copy is pending or installed. A trusted-service change records
    /// the same attribute obligation as a logout; a link-down report is caught by the
    /// commit-time route check (zl-zipline#224, `revoke_if_route_down`).
    #[tokio::test]
    async fn test_revocation_racing_a_visa_request_is_never_missed() {
        use crate::visareq_worker::race_gate::Point;
        let mut missed = Vec::new();
        let mut i = 0;
        for source in [
            RevocationSource::Logout,
            RevocationSource::Disconnect,
            RevocationSource::PolicyInstall,
        ] {
            for point in [Point::AfterRefresh, Point::AfterEval, Point::AfterStore] {
                i += 1;
                let cn = format!("zode-248-w2-{i}.zpr");
                let (outcome, live) = request_racing(source, point, &cn).await;
                if outcome == "Allow" || !live.is_empty() {
                    missed.push(format!("{source:?} at {point:?}: {outcome}, live {live:?}"));
                }
            }
        }
        assert!(missed.is_empty(), "revocations missed: {missed:#?}");
    }

    /// Request the Zode's visa for `files` (TCP 8000) through the request path.
    async fn request_files(
        asm: &Arc<Assembly>,
        addr: IpAddr,
    ) -> Result<crate::visareq_worker::VisaDecision, ServiceError> {
        let pdesc =
            zpr::vsapi_types::PacketDesc::new_tcp(&addr.to_string(), FILES_ADDR, 40000, FILES_PORT)
                .unwrap();
        crate::visareq_worker::process_visa_request_for_test(asm.clone(), addr, pdesc).await
    }

    /// The visas pending install or installed on `addr`.
    async fn live_visas(asm: &Assembly, addr: &IpAddr) -> Vec<u64> {
        let mut live = asm
            .visa_mgr
            .get_pending_visa_ids_for_node(addr)
            .await
            .unwrap();
        live.extend(
            asm.visa_mgr
                .get_installed_visa_ids_for_node(addr)
                .await
                .unwrap(),
        );
        live
    }

    /// zl-zipline#248 (codex pass 3, P2, operator decision "persist the hold"): a visa
    /// refused at commit whose revoke cannot be written is quarantined, in memory only.
    /// The refusal leaves it marked uncommitted in the store, so after a restart it is
    /// revoked at startup, before a node can connect.
    #[tokio::test]
    async fn test_refused_visa_whose_revoke_failed_is_not_delivered_after_a_restart() {
        use crate::visareq_worker::race_gate;
        let cn = "zode-248-refused-restart.zpr";
        let (asm, event_rx, db) =
            crate::assembly::tests::new_assembly_with_event_rx_and_db(None).await;
        std::mem::forget(event_rx);
        let (asm, cc, addr, privkey) = zode_fixture_on(Arc::new(asm), cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;

        // A logout overlaps the request, so its commit check refuses the visa, and
        // the revoke write fails.
        let generation = asm.journal.mark.read().start();
        zode_logout(&asm, &cc, addr, &privkey, cn).await;
        let (parked, resume) = race_gate::arm(addr, race_gate::Point::AfterStore);
        let request = tokio::spawn({
            let asm = asm.clone();
            async move { create_zode_files_visa_read_at(&asm, addr, generation).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the request reaches the store");
        race_gate::disarm(&addr);
        db.set_key_fault("visa:", crate::db::FaultMode::Reject);
        resume.notify_one();
        let outcome = request.await.unwrap();
        db.set_key_fault("visa:", crate::db::FaultMode::None);
        assert!(outcome.is_err(), "the request is refused");
        drop(asm); // the "crash": the quarantine is lost

        let (restarted, _event_rx) = crate::assembly::tests::new_assembly_on_db(db).await;
        let restarted = Arc::new(restarted);
        // What startup does before the workers and the VS-API listener start.
        restarted.visa_mgr.revoke_uncommitted_visas().await;
        assert!(
            restarted
                .visa_mgr
                .get_pending_visas_for_node(&addr)
                .await
                .unwrap()
                .is_empty(),
            "the refused visa must not be deliverable after the restart"
        );
    }

    /// zl-zipline#248 (codex P1): a stored visa is withheld from VSS delivery and from
    /// the fetch by ID until its request's commit check has passed, so a copy the check
    /// would refuse is never pushed meanwhile. Once the request completes, its copies are
    /// deliverable.
    #[tokio::test]
    async fn test_a_visa_is_withheld_from_delivery_until_its_commit_check() {
        use crate::visareq_worker::{VisaDecision, process_visa_request_for_test, race_gate};
        let cn = "zode-248-hold.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;

        let (parked, resume) = race_gate::arm(addr, race_gate::Point::AfterStore);
        let request = tokio::spawn({
            let asm = asm.clone();
            let pdesc = zpr::vsapi_types::PacketDesc::new_tcp(
                &addr.to_string(),
                FILES_ADDR,
                40000,
                FILES_PORT,
            )
            .unwrap();
            async move { process_visa_request_for_test(asm, addr, pdesc).await }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the request must reach the store");
        race_gate::disarm(&addr);
        let ids = asm.visa_mgr.list_all_visa_ids().await.unwrap();
        assert_eq!(ids.len(), 1, "the visa is stored");
        assert!(
            asm.visa_mgr
                .get_pending_visas_for_node(&addr)
                .await
                .unwrap()
                .is_empty(),
            "not pushed before its commit check"
        );
        assert!(
            asm.visa_mgr
                .visas_for_node_by_ids(&addr, &ids)
                .await
                .unwrap()
                .is_empty(),
            "not fetchable before its commit check"
        );
        resume.notify_one();

        assert!(matches!(
            request.await.unwrap(),
            Ok(VisaDecision::Allow(..))
        ));
        assert_eq!(
            asm.visa_mgr
                .get_pending_visa_ids_for_node(&addr)
                .await
                .unwrap(),
            ids,
            "deliverable once the request completed"
        );
        assert_eq!(
            asm.visa_mgr
                .get_pending_visas_for_node(&addr)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    /// Policy decision for the Zode reaching `files` (TCP 8000).
    async fn zode_may_reach_files(asm: &Arc<Assembly>, addr: IpAddr) -> bool {
        let node = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        let files = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&FILES_ADDR.parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        let pdesc =
            zpr::vsapi_types::PacketDesc::new_tcp(&addr.to_string(), FILES_ADDR, 40000, FILES_PORT)
                .unwrap();
        let ectx = EvalContext::new(asm.policy_mgr.get_current_snapshot().policy_arc());
        let result = ectx.eval_request(&node, &files, &pdesc).unwrap();
        !matches!(result, libeval::eval_result::PartialEvalResult::Deny(_))
    }

    /// Test 1: an RSA-only node logs in through reauthorize: it gains the
    /// user authority and the mapped subject; its address and device
    /// authority are unchanged.
    #[tokio::test]
    async fn test_reauthorize_node_self_gains_oidc_namespace() {
        let cn = "zode-a.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let renewed = zode_login(&asm, &cc, addr, &privkey, cn).await;

        assert_eq!(renewed.get_zpr_addr(), Some(&addr));
        assert_eq!(
            renewed
                .get_attribute(key::USER_AUTHORITY)
                .expect("login must add the user authority")
                .get_single_value()
                .unwrap(),
            "google"
        );
        assert_eq!(
            renewed
                .get_attribute("user.oidc-subject")
                .expect("login must add the mapped subject")
                .get_single_value()
                .unwrap(),
            OIDC_SUB
        );
        assert!(renewed.get_attribute(key::DEVICE_AUTHORITY).is_some());
        assert!(renewed.is_node(), "the actor stays a node");
        let stored = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored.get_attribute(key::USER_AUTHORITY).is_some(),
            "login must persist"
        );
    }

    /// Test 2: a logged-in node logs out with a device-only reauthorize:
    /// every `user.*` attribute and the session anchors are gone; the device
    /// authority stays.
    #[tokio::test]
    async fn test_reauthorize_node_self_drops_oidc_namespace() {
        let cn = "zode-b.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let login = zode_login(&asm, &cc, addr, &privkey, cn).await;
        assert!(has_google_anchors(&login), "login records anchors");

        let renewed = zode_logout(&asm, &cc, addr, &privkey, cn).await;

        assert!(
            !has_user_attrs(&renewed),
            "logout must strip every user attribute"
        );
        assert!(renewed.get_attribute(key::DEVICE_AUTHORITY).is_some());
        assert_eq!(renewed.get_zpr_addr(), Some(&addr));
        assert!(
            !has_google_anchors(&renewed),
            "logout must drop the session anchors"
        );
        let stored = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        assert!(!has_user_attrs(&stored), "logout must persist");
    }

    /// Test 3 (the issue's acceptance): RSA-only -> RSA+OIDC -> RSA-only; a
    /// rule requiring a user attribute matches only in the middle state.
    #[tokio::test]
    async fn test_node_user_attribute_rule_matches_only_while_logged_in() {
        let cn = "zode-c.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        assert!(!zode_may_reach_files(&asm, addr).await, "RSA-only: denied");
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        assert!(zode_may_reach_files(&asm, addr).await, "RSA+OIDC: allowed");
        zode_logout(&asm, &cc, addr, &privkey, cn).await;
        assert!(
            !zode_may_reach_files(&asm, addr).await,
            "RSA-only again: denied"
        );
    }

    /// Test 4: a `user.*` attribute vended under another source (an attribute
    /// service keyed on the user subject) does not survive logout.
    #[tokio::test]
    async fn test_reauthorize_node_drop_removes_ts_user_attrs_keyed_on_sub() {
        let cn = "zode-d.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let mut actor = zode_login(&asm, &cc, addr, &privkey, cn).await;
        actor
            .add_attribute(
                AttributeSource::new("hr")
                    .builder("user.groups")
                    .expires_in(Duration::from_secs(600))
                    .value("engineering"),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&actor, &Default::default())
            .await
            .unwrap();

        let renewed = zode_logout(&asm, &cc, addr, &privkey, cn).await;
        assert!(renewed.get_attribute("user.groups").is_none());
        assert!(!has_user_attrs(&renewed));
    }

    /// Create a live visa held by the Zode for the Zode -> `files` flow.
    pub(crate) async fn create_zode_files_visa(asm: &Arc<Assembly>, addr: IpAddr) -> u64 {
        create_zode_files_visa_read_at(asm, addr, asm.journal.mark.read().start())
            .await
            .expect("visa must be created")
            .visa
            .issuer_id
    }

    /// As [create_zode_files_visa], for a request that read the in-progress mark
    /// at `generation` before its actors and policy; returns the outcome of `create_visa`.
    pub(crate) async fn create_zode_files_visa_read_at(
        asm: &Arc<Assembly>,
        addr: IpAddr,
        generation: u64,
    ) -> Result<crate::visa_mgr::VisaWithMetadata, ServiceError> {
        let files = FILES_ADDR.parse().unwrap();
        create_zode_visa_read_at(
            asm,
            addr,
            (addr, 40000),
            (files, FILES_PORT),
            "",
            generation,
        )
        .await
    }

    /// Store a visa held by the Zode at `addr` for the TCP flow `from` ->
    /// `to` (address, port), from the policy source `zpl`, decided by a
    /// request that read the in-progress mark at `generation`; returns the
    /// outcome of `create_visa`. No policy is evaluated: the visa is stored
    /// as if the request had been allowed.
    pub(crate) async fn create_zode_visa_read_at(
        asm: &Arc<Assembly>,
        addr: IpAddr,
        from: (IpAddr, u16),
        to: (IpAddr, u16),
        zpl: &str,
        generation: u64,
    ) -> Result<crate::visa_mgr::VisaWithMetadata, ServiceError> {
        use libeval::eval_result::Direction;
        create_zode_visa_as(asm, addr, from, to, zpl, Direction::Forward, generation).await
    }

    /// [create_zode_visa_read_at] for a visa of either role: requests
    /// (`Forward`) or replies (`Reverse`).
    pub(crate) async fn create_zode_visa_as(
        asm: &Arc<Assembly>,
        addr: IpAddr,
        from: (IpAddr, u16),
        to: (IpAddr, u16),
        zpl: &str,
        direction: libeval::eval_result::Direction,
        generation: u64,
    ) -> Result<crate::visa_mgr::VisaWithMetadata, ServiceError> {
        use libeval::eval_result::Hit;
        use libeval::route::Route;
        let pdesc = zpr::vsapi_types::PacketDesc::new_tcp(
            &from.0.to_string(),
            &to.0.to_string(),
            from.1,
            to.1,
        )
        .unwrap();
        asm.visa_mgr
            .create_visa(
                asm,
                &addr,
                &pdesc,
                &Hit::new_no_signal(0, direction),
                &Route::new_direct(addr.into()),
                zpl,
                0,
                0,
                SystemTime::now() + Duration::from_secs(3600),
                generation,
            )
            .await
    }

    /// Test 5: a visa the user attribute allowed is marked for revocation by
    /// the logout's visa sweep.
    #[tokio::test]
    async fn test_reauthorize_node_drop_revokes_user_visas() {
        let cn = "zode-e.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let id = create_zode_files_visa(&asm, addr).await;
        assert!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap()
                .is_empty()
        );

        zode_logout(&asm, &cc, addr, &privkey, cn).await;

        assert_eq!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap(),
            vec![id],
            "logout must revoke the visa that needed the user attribute"
        );
    }

    /// J0's login-pass finding (zl-zipline#357): a login revokes what it
    /// invalidates in its own commit, scoped to the actor that logs in, and
    /// runs no revocation pass over every visa. So a visa request of other
    /// actors that it overlaps is not refused for it.
    #[tokio::test]
    async fn test_a_login_does_not_refuse_an_unrelated_visa_request() {
        let cn = "zode-357l.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let unrelated: [IpAddr; 2] = [
            "fd5a:5052:90de::3571".parse().unwrap(),
            "fd5a:5052:90de::3572".parse().unwrap(),
        ];
        let reading = asm.journal.mark.read();
        let start = reading.start();
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        assert!(
            !asm.journal.mark.overlapped_endpoints(start, &unrelated),
            "an unrelated actor's login must not refuse this visa request"
        );
        assert!(
            asm.journal.mark.overlapped_endpoints(start, &[addr]),
            "a visa of the actor that logged in is refused"
        );
        drop(reading);
    }

    /// Counterpart of test 5: a renewal that does not change the namespace
    /// set raises no in-progress mark over the actor, so it revokes nothing
    /// (the visa, which policy would now deny, is left alone).
    #[tokio::test]
    async fn test_reauthorize_node_device_only_renewal_runs_no_sweep() {
        let cn = "zode-f.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        create_zode_files_visa(&asm, addr).await;
        let start = asm.journal.mark.read().start();
        cc.reauthorize_actor(
            asm.clone(),
            addr,
            vec![make_fresh_ss_blob(&privkey, cn)],
            &addr,
            Some(ZODE_SESSION),
        )
        .await
        .expect("device-only renewal must succeed");
        assert!(
            !asm.journal.mark.overlapped_endpoints(start, &[addr]),
            "a renewal that drops nothing raises no mark"
        );
        assert!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap()
                .is_empty(),
            "a renewal that drops nothing revokes nothing"
        );
    }

    /// zl-zipline#322: a silent renewal that keeps every claim raises no
    /// in-progress mark, although it replaces the session anchors the provider
    /// vouches for: they are session state in the reserved `zpr.` namespace,
    /// not claims a visa is granted on.
    #[tokio::test]
    async fn test_renewal_keeping_its_claims_runs_no_sweep() {
        let cn = "zode-322w.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let start = asm.journal.mark.read().start();
        let before = google_anchors(&stored_actor(&asm, addr).await);
        let blobs = zode_renewal_blobs(&asm, addr, &privkey, cn).await;
        let renewed = cc
            .reauthorize_actor(asm.clone(), addr, blobs, &addr, Some(ZODE_SESSION))
            .await
            .expect("the renewal commits");
        assert_ne!(google_anchors(&renewed), before, "the anchors advance");
        assert!(
            !asm.journal.mark.overlapped_endpoints(start, &[addr]),
            "a renewal that drops no claim raises no mark"
        );
    }

    /// zl-zipline#265, gap 2: a renewal that keeps the login (`Keep`) but whose
    /// token lost the claim a visa needed (`hd` -> `user.domain`) re-checks the
    /// live visas, so that visa is marked for revocation.
    #[tokio::test]
    async fn test_renewal_with_fewer_claims_revokes_visas() {
        let cn = "zode-265.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let id = create_zode_files_visa(&asm, addr).await;

        // A silent renewal of the same login session: same `auth_time`, a
        // newer `iat`, and no `hd` claim.
        let (auth_time, iat) = google_anchors(&stored_actor(&asm, addr).await);
        let mut claims = renewal_claims(iat + 1, auth_time);
        claims.as_object_mut().unwrap().remove("hd");
        let renewed = cc
            .reauthorize_actor(
                asm.clone(),
                addr,
                vec![
                    make_fresh_ss_blob(&privkey, cn),
                    AuthBlob::Oidc(OidcBlob {
                        issuer: OIDC_ISSUER.to_string(),
                        id_token: mint_signed(claims),
                        nonce: String::new(),
                    }),
                ],
                &addr,
                Some(ZODE_SESSION),
            )
            .await
            .expect("a renewal with fewer claims must succeed");
        assert!(
            renewed.get_attribute(key::USER_AUTHORITY).is_some(),
            "the renewal keeps the login"
        );
        assert!(renewed.get_attribute("user.domain").is_none());

        assert_eq!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap(),
            vec![id],
            "the renewal must revoke the visa that needed the lost claim"
        );
    }

    /// A node actor holding `attrs`, for the [attributes_dropped] tests.
    fn actor_with(attrs: Vec<Attribute>) -> Actor {
        let mut actor = Actor::new();
        for attr in attrs {
            actor.add_attribute(attr).unwrap();
        }
        actor
    }

    /// [attributes_dropped] ignores attributes the visa service stamps: a
    /// fresh session generation, policy generation or VS identity token is
    /// not a loss.
    #[test]
    fn test_attributes_dropped_ignores_vs_stamped_attributes() {
        let user = || {
            AttributeSource::new("google")
                .builder("user.domain")
                .value("example.com")
        };
        let old = actor_with(vec![
            Attribute::builder(key::SESSION).value("s1"),
            Attribute::builder(key::VINST).value("1"),
            Attribute::builder(ATTR_KEY_VS_IDENT).value("token-1"),
            user(),
        ]);
        let new = actor_with(vec![
            Attribute::builder(key::SESSION).value("s2"),
            Attribute::builder(ATTR_KEY_VS_IDENT).value("token-2"),
            user(),
        ]);
        assert!(!attributes_dropped(&old, &new));
    }

    /// [attributes_dropped] is true when a `user.*` attribute is gone, even
    /// one the visa service stamped (it does not survive a logout either).
    #[test]
    fn test_attributes_dropped_user_attribute_gone() {
        let old = actor_with(vec![
            Attribute::builder(key::USER_AUTHORITY).value("google"),
            Attribute::builder(key::SESSION).value("s1"),
        ]);
        let new = actor_with(vec![Attribute::builder(key::SESSION).value("s1")]);
        assert!(attributes_dropped(&old, &new));
    }

    /// [attributes_dropped] is true when a trusted-service attribute loses one
    /// of several values.
    #[test]
    fn test_attributes_dropped_value_lost() {
        let hr = AttributeSource::new("hr");
        let old = actor_with(vec![
            hr.builder("groups")
                .values(vec!["engineering".to_string(), "admin".to_string()]),
        ]);
        let new = actor_with(vec![hr.builder("groups").value("engineering")]);
        assert!(attributes_dropped(&old, &new));
    }

    /// [attributes_dropped] ignores gains: a new attribute or a new value is
    /// not a loss.
    #[test]
    fn test_attributes_dropped_ignores_gains() {
        let hr = AttributeSource::new("hr");
        let old = actor_with(vec![hr.builder("groups").value("engineering")]);
        let new = actor_with(vec![
            hr.builder("groups")
                .values(vec!["engineering".to_string(), "admin".to_string()]),
            hr.builder("user.email").value("jane@example.com"),
        ]);
        assert!(!attributes_dropped(&old, &new));
    }

    /// Test 6: a valid nonce with a bad token signature is rejected with the
    /// connect arm's classification, and the nonce is spent anyway.
    #[tokio::test]
    async fn test_reauthorize_node_gain_bad_token_rejected() {
        let cn = "zode-g.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let nonce = mint_zode_nonce(&cc, addr);
        let mut blobs = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        if let AuthBlob::Oidc(ob) = &mut blobs[1] {
            ob.id_token.push('x'); // corrupt the signature
        }
        let api = api_err(
            cc.reauthorize_actor(asm.clone(), addr, blobs, &addr, Some(ZODE_SESSION))
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::InvalidSignature),
            "got {:?}",
            api.code
        );
        assert!(
            !cc.login_nonces
                .consume(&nonce, addr, ZODE_SESSION, SystemTime::now())
                .is_some(),
            "the nonce is spent even when the login fails"
        );
    }

    /// Test 7: a logged-in node cannot switch to another user in place; the
    /// OIDC blob goes to the renewal arm, which demands the same subject.
    #[tokio::test]
    async fn test_reauthorize_node_cannot_switch_user_in_place() {
        let cn = "zode-h.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let nonce = mint_zode_nonce(&cc, addr);
        let mut claims = oidc_base_claims();
        claims["sub"] = json!("another-user");
        claims["iat"] = json!(unix_now() + 1);
        let blobs = zode_login_blobs(&privkey, cn, &nonce, claims);
        assert_auth_rejected(api_err(
            cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                .await,
        ));
    }

    /// Test 8: a node cannot change the namespaces of an adapter docked to
    /// it: adapters keep the exact-set rule.
    #[tokio::test]
    async fn test_reauthorize_node_cannot_change_docked_adapter_namespaces() {
        let cn = "ss-docked.zpr";
        let (asm, cc, actor, connect_via, privkey, _pubkey_der) = ss_reauth_fixture(cn).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let nonce = cc
            .login_nonces
            .mint(connect_via, ZODE_SESSION, SystemTime::now())
            .unwrap()
            .0;
        let blobs = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        let api = api_err(
            cc.reauthorize_actor(asm, addr, blobs, &connect_via, None)
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::ParamError),
            "got {:?}",
            api.code
        );
    }

    /// Test 9: an OIDC blob without the device blob is a set mismatch: the
    /// device RSA proof is mandatory for a node's login.
    #[tokio::test]
    async fn test_reauthorize_node_oidc_without_ss_param_error() {
        let cn = "zode-i.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let nonce = mint_zode_nonce(&cc, addr);
        let mut blobs = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        let oidc_only = vec![blobs.remove(1)];
        let api = api_err(
            cc.reauthorize_actor(asm, addr, oidc_only, &addr, Some(ZODE_SESSION))
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::ParamError),
            "got {:?}",
            api.code
        );
    }

    /// Test 11: replay -- a token and nonce that logged in once cannot log
    /// in again (after a logout).
    #[tokio::test]
    async fn test_login_nonce_replay_rejected() {
        let cn = "zode-j.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let nonce = mint_zode_nonce(&cc, addr);
        cc.reauthorize_actor(
            asm.clone(),
            addr,
            zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims()),
            &addr,
            Some(ZODE_SESSION),
        )
        .await
        .expect("first login succeeds");
        zode_logout(&asm, &cc, addr, &privkey, cn).await;

        // The same token (same claims, same nonce) presented again.
        let replay = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        assert_auth_rejected(api_err(
            cc.reauthorize_actor(asm, addr, replay, &addr, Some(ZODE_SESSION))
                .await,
        ));
    }

    /// Test 12: a nonce minted for another actor is rejected (and spent).
    #[tokio::test]
    async fn test_login_nonce_wrong_actor_rejected() {
        let cn = "zode-k.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let other: IpAddr = "fd5a:5052::99".parse().unwrap();
        let nonce = cc
            .login_nonces
            .mint(other, ZODE_SESSION, SystemTime::now())
            .unwrap()
            .0;
        let blobs = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        assert_auth_rejected(api_err(
            cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                .await,
        ));
        assert!(
            !cc.login_nonces
                .consume(&nonce, other, ZODE_SESSION, SystemTime::now())
                .is_some()
        );
    }

    /// Test 13: a nonce minted under an earlier VS-API session (the node has
    /// re-authenticated since) is rejected.
    #[tokio::test]
    async fn test_login_nonce_wrong_session_rejected() {
        let cn = "zode-l.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let nonce = cc
            .login_nonces
            .mint(addr, "an-earlier-session", SystemTime::now())
            .unwrap()
            .0;
        let blobs = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        assert_auth_rejected(api_err(
            cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                .await,
        ));
    }

    /// Test 14 (reauthorize level; the exact boundary is a store test): an
    /// expired nonce is rejected.
    #[tokio::test]
    async fn test_login_nonce_expired_rejected() {
        let cn = "zode-m.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let long_ago = SystemTime::now() - Duration::from_secs(config::LOGIN_NONCE_TTL_SECS + 60);
        let nonce = cc
            .login_nonces
            .mint(addr, ZODE_SESSION, long_ago)
            .unwrap()
            .0;
        let blobs = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        assert_auth_rejected(api_err(
            cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                .await,
        ));
    }

    /// Test 15: a nonce presented once with a bad token cannot be reused with
    /// a good one.
    #[tokio::test]
    async fn test_login_nonce_reused_after_failed_login_rejected() {
        let cn = "zode-n.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let nonce = mint_zode_nonce(&cc, addr);
        let mut bad = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        if let AuthBlob::Oidc(ob) = &mut bad[1] {
            ob.id_token.push('x');
        }
        let _ = cc
            .reauthorize_actor(asm.clone(), addr, bad, &addr, Some(ZODE_SESSION))
            .await;
        let good = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        assert_auth_rejected(api_err(
            cc.reauthorize_actor(asm, addr, good, &addr, Some(ZODE_SESSION))
                .await,
        ));
    }

    /// Test 16: a nonce the visa service never issued -- the node minted its
    /// own, as on the adapter connect path -- is rejected.
    #[tokio::test]
    async fn test_login_nonce_not_issued_rejected() {
        let cn = "zode-o.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let blobs = zode_login_blobs(&privkey, cn, "node-minted-nonce", oidc_base_claims());
        assert_auth_rejected(api_err(
            cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                .await,
        ));
    }

    /// Test 18: login and logout keep the node's VS-API session generation,
    /// so the node's live handle (`node_is_live`) keeps working.
    #[tokio::test]
    async fn test_reauthorize_node_keeps_session_generation() {
        let cn = "zode-p.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        fn session_of(a: &Actor) -> Option<String> {
            a.get_attribute(key::SESSION)
                .and_then(|s| s.get_single_value().ok())
                .map(|s| s.to_string())
        }
        let after_login = zode_login(&asm, &cc, addr, &privkey, cn).await;
        assert_eq!(session_of(&after_login).as_deref(), Some(ZODE_SESSION));
        let after_logout = zode_logout(&asm, &cc, addr, &privkey, cn).await;
        assert_eq!(session_of(&after_logout).as_deref(), Some(ZODE_SESSION));
        let stored = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(session_of(&stored).as_deref(), Some(ZODE_SESSION));
    }

    /// Review fix (#63, Codex P1): a logged-in node whose OIDC provider was
    /// removed from policy must still lose its user namespace on a
    /// device-only self-renewal; the stale `user.*` attributes must not
    /// survive and the user visa must be revoked.
    #[tokio::test]
    async fn test_reauthorize_node_drop_after_provider_removed() {
        let cn = "zode-q.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let id = create_zode_files_visa(&asm, addr).await;

        // A new policy: same bootstrap key and node join, no OIDC service.
        let pubkey_der = privkey.public_key_to_der().unwrap();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_policy(cn, &pubkey_der))
            .await
            .expect("policy without the provider installs");

        let renewed = zode_logout(&asm, &cc, addr, &privkey, cn).await;
        assert!(
            !has_user_attrs(&renewed),
            "a stale OIDC user namespace must be dropped"
        );
        assert_eq!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap(),
            vec![id],
            "the stale user's visa must be revoked"
        );
    }

    /// Review fix (#63, Codex P1): two concurrent logins on the same
    /// device-only node must not both succeed (the second would silently
    /// switch users); the persisted login carries its own session anchors.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_concurrent_node_logins_serialize() {
        let cn = "zode-r.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        let login_as = |sub: &'static str| {
            let (asm, cc, privkey) = (asm.clone(), cc.clone(), privkey.clone());
            async move {
                let nonce = mint_zode_nonce(&cc, addr);
                let mut claims = oidc_base_claims();
                claims["sub"] = json!(sub);
                let blobs = zode_login_blobs(&privkey, cn, &nonce, claims);
                cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                    .await
            }
        };
        let (a, b) = tokio::join!(
            tokio::spawn(login_as("user-a")),
            tokio::spawn(login_as("user-b"))
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(
            a.is_ok() as u8 + b.is_ok() as u8,
            1,
            "exactly one concurrent login may succeed: a={:?} b={:?}",
            a.as_ref().err(),
            b.as_ref().err()
        );
        let stored = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored.get_attribute("user.oidc-subject").is_some() && has_google_anchors(&stored),
            "the persisted login carries its subject and session anchors"
        );
    }

    /// Review fix (#63, Copilot): once a request is classified as a login,
    /// the nonce is spent before the device proof is checked, so a login that
    /// fails on its device blob cannot retry the same nonce.
    #[tokio::test]
    async fn test_reauthorize_node_gain_spends_nonce_even_when_device_proof_fails() {
        let cn = "zode-t.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let nonce = mint_zode_nonce(&cc, addr);
        let (other_key, _) = gen_rsa_test_keypair();
        let mut blobs = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        blobs[0] = make_fresh_ss_blob(&other_key, cn); // wrong device key
        assert_auth_rejected(api_err(
            cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                .await,
        ));
        assert!(
            !cc.login_nonces
                .consume(&nonce, addr, ZODE_SESSION, SystemTime::now())
                .is_some(),
            "the nonce must be spent even though the device proof failed"
        );
    }

    /// Review fix (#63, Copilot): when policy now admits the node as a node
    /// only with a user attribute, a logout keeps the node role (fixed at
    /// connect) instead of failing on a role change and leaving the login in
    /// place; services are recomputed for the node role.
    #[tokio::test]
    async fn test_reauthorize_node_logout_keeps_node_role() {
        let cn = "zode-v.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let pubkey_der = privkey.public_key_to_der().unwrap();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_zode_oidc_policy_with_join(
                cn,
                &pubkey_der,
                Some(("user.domain", "example.com")),
                OIDC_LIFETIME_SECS,
            ))
            .await
            .expect("policy whose node join needs a user attribute installs");

        let renewed = zode_logout(&asm, &cc, addr, &privkey, cn).await;
        assert!(renewed.is_node(), "a logout must not change the node role");
        assert!(!has_user_attrs(&renewed));
        assert!(
            renewed.services_iter().next().is_none(),
            "no node join matches any more, so the node provides nothing"
        );
        let stored = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        assert!(!has_user_attrs(&stored), "the logout must persist");
    }

    /// Review fix (#63, Codex P2): a self-renewal from a stale handle -- its
    /// session is no longer the stored one, because the node re-authenticated
    /// -- is refused, so it cannot log out a user of the new session.
    #[tokio::test]
    async fn test_self_renewal_from_stale_handle_refused() {
        let cn = "zode-w.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let api = api_err(
            cc.reauthorize_actor(
                asm.clone(),
                addr,
                vec![make_fresh_ss_blob(&privkey, cn)],
                &addr,
                Some("an-older-session"),
            )
            .await,
        );
        assert_auth_rejected(api);
        let stored = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        assert!(
            has_user_attrs(&stored),
            "the new session's login must survive"
        );
    }

    /// Queue a refresh result for the actor at `addr` from [crate::test_helpers::TS_SOURCE]
    /// vending `attrs`, fetched in session `session` from log position
    /// `fetched_at` on, and return its outcome.
    async fn queue_refresh(
        asm: &Arc<Assembly>,
        addr: IpAddr,
        session: Option<&str>,
        fetched_at: u64,
        attrs: &[(&str, &str)],
    ) -> crate::journal::Outcome {
        let attrs = attrs
            .iter()
            .map(|(k, v)| {
                AttributeSource::new(crate::test_helpers::TS_SOURCE)
                    .builder(*k)
                    .expires_in(Duration::from_secs(600))
                    .value(v.to_string())
            })
            .collect();
        let request =
            crate::journal::refresh::refresh_for_tests(asm, addr, session, fetched_at, attrs);
        crate::journal::refresh(asm, request, crate::journal::Requester::Service("test"))
            .await
            .expect("the refresh is carried out")
    }

    /// Review fix (#63 round 4, Codex P1): a refresh fetched before a logout
    /// must not write the pre-logout attributes back over the logout. The
    /// logout's own fetch is newer, so the earlier one is not applied.
    #[tokio::test]
    async fn test_stale_refresh_cannot_undo_logout() {
        let cn = "zode-x.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        crate::test_helpers::register_ts(&asm, &[]);
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let fetched_at = asm.journal.applied();
        zode_logout(&asm, &cc, addr, &privkey, cn).await;

        // The refresh fetched before the logout re-fetched a user attribute.
        let outcome = queue_refresh(
            &asm,
            addr,
            Some(ZODE_SESSION),
            fetched_at,
            &[("user.groups", "engineering")],
        )
        .await;
        assert_eq!(
            outcome,
            crate::journal::Outcome::Superseded(crate::journal::refresh::NOT_NEWER.into())
        );
        assert!(
            !has_user_attrs(&stored_actor(&asm, addr).await),
            "the logout must survive the stale refresh"
        );

        // A refresh fetched after the logout applies.
        let outcome = queue_refresh(
            &asm,
            addr,
            Some(ZODE_SESSION),
            asm.journal.applied(),
            &[("device.clearance", "secret")],
        )
        .await;
        assert_eq!(outcome, crate::journal::Outcome::Applied);
        assert!(
            stored_actor(&asm, addr)
                .await
                .get_attribute("device.clearance")
                .is_some()
        );
    }

    /// Review fix (#63 round 8, Codex P1): a logout persists even when the
    /// policy re-run fails (a trusted service is down): the stored actor loses
    /// every `user.*` attribute and keeps its node role.
    #[tokio::test]
    async fn test_logout_persists_when_enrichment_fails() {
        let cn = "zode-ab.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;

        let current = asm.policy_mgr.get_current_snapshot();
        let mut services = current.trusted_services().to_vec();
        services.push(Arc::new(FailingTrustedService));
        asm.policy_mgr
            .set_current_snapshot_for_tests(&PolicySnapshot::for_tests(
                current.policy_arc(),
                services,
            ));

        let renewed = zode_logout(&asm, &cc, addr, &privkey, cn).await;
        assert!(!has_user_attrs(&renewed));
        assert!(renewed.is_node());
        let stored = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !has_user_attrs(&stored),
            "the logout must persist despite the failure"
        );
    }

    /// Review fix (#63 round 9, Copilot): the outage fallback carries over
    /// only internal-source attributes, so a subject-keyed trusted-service
    /// attribute mapped outside `user.*` does not survive the logout either.
    #[tokio::test]
    async fn test_outage_logout_drops_non_user_ts_attributes() {
        let cn = "zode-ac.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let mut actor = zode_login(&asm, &cc, addr, &privkey, cn).await;
        actor
            .add_attribute(
                AttributeSource::new("hr")
                    .builder("device.clearance")
                    .expires_in(Duration::from_secs(600))
                    .value("secret"),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&actor, &Default::default())
            .await
            .unwrap();

        let current = asm.policy_mgr.get_current_snapshot();
        let mut services = current.trusted_services().to_vec();
        services.push(Arc::new(FailingTrustedService));
        asm.policy_mgr
            .set_current_snapshot_for_tests(&PolicySnapshot::for_tests(
                current.policy_arc(),
                services,
            ));

        let renewed = zode_logout(&asm, &cc, addr, &privkey, cn).await;
        assert!(renewed.get_attribute("device.clearance").is_none());
        assert!(
            renewed.get_attribute(key::DEVICE_AUTHORITY).is_some(),
            "the device authority stays"
        );
        assert!(renewed.get_cn().is_some(), "the authenticated CN stays");
        assert!(
            renewed
                .identity_keys_iter()
                .all(|k| renewed.get_attribute(k).is_some()),
            "every identity key must name a surviving attribute"
        );
    }

    /// A trusted service that runs a policy install (re-installing the Zode
    /// policy, which advances the generation) to completion the first time it
    /// is queried -- i.e. in the middle of a reauthorize's enrichment -- and
    /// vends `device.clearance` from its own source. A reauthorize enriches
    /// before its operation is queued, so the install does not wait for it
    /// (zl-zipline#247); if it did, the timeout fails the test.
    struct PolicyInstallingTs {
        asm: std::sync::Mutex<Option<Arc<Assembly>>>,
        next_policy: Vec<u8>,
        /// Fail the query that ran the install, like a trusted service the
        /// install replaced.
        then_fail: bool,
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::AttributeLookup for PolicyInstallingTs {
        async fn get_attributes_for_actor(
            &self,
            _identities: &[(String, String)],
        ) -> Result<Vec<Attribute>, ServiceError> {
            let asm = self.asm.lock().unwrap().take();
            if let Some(asm) = asm {
                completes_promptly(crate::journal::install::tests::install_policy(
                    &asm,
                    self.next_policy.clone(),
                ))
                .await;
                if self.then_fail {
                    return Err(ServiceError::Internal("replaced service failed".into()));
                }
            }
            Ok(vec![
                AttributeSource::new("installer")
                    .builder("device.clearance")
                    .expires_in(Duration::from_secs(600))
                    .value("secret"),
            ])
        }
    }

    #[async_trait::async_trait]
    impl crate::trusted_services::TrustedServiceInterface for PolicyInstallingTs {
        async fn flush(&self) -> Result<(), ServiceError> {
            Ok(())
        }

        fn get_source_id(&self) -> &str {
            "installer"
        }

        fn lookup(&self) -> Option<&dyn crate::trusted_services::AttributeLookup> {
            Some(self)
        }
    }

    /// Arm a policy install for the next enrichment on `asm`; with
    /// `then_fail`, that enrichment's query then fails.
    fn arm_mid_flight_install(
        asm: &Arc<Assembly>,
        cn: &str,
        privkey: &PKey<Private>,
        then_fail: bool,
    ) {
        let pubkey_der = privkey.public_key_to_der().unwrap();
        asm.policy_mgr
            .add_trusted_service_for_tests(Arc::new(PolicyInstallingTs {
                asm: std::sync::Mutex::new(Some(asm.clone())),
                next_policy: make_zode_oidc_policy(cn, &pubkey_der),
                then_fail,
            }));
    }

    /// The `zpr.vinst` stored on the actor at `addr`.
    async fn stored_vinst(asm: &Arc<Assembly>, addr: IpAddr) -> Option<u64> {
        let stored = asm
            .actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .unwrap();
        actor_prepared_vinst(&stored)
    }

    /// zl-zipline#247 (was #63's "the install waits for the renewal's commit"):
    /// a policy install that lands during a node's device-only renewal's
    /// enrichment does not wait for it; the renewal, authorized under the
    /// superseded generation, is refused with a retry and writes nothing.
    #[tokio::test]
    async fn test_renewal_refused_when_install_lands_during_enrichment() {
        let cn = "zode-ad.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let before = asm.policy_mgr.get_current_snapshot().vinst();
        arm_mid_flight_install(&asm, cn, &privkey, false);
        let api = api_err(
            cc.reauthorize_actor(
                asm.clone(),
                addr,
                vec![make_fresh_ss_blob(&privkey, cn)],
                &addr,
                Some(ZODE_SESSION),
            )
            .await,
        );
        assert!(
            matches!(api.code, ErrorCode::TemporarilyUnavailable),
            "the renewal is refused with a retry, got {api:?}"
        );
        assert!(asm.policy_mgr.get_current_snapshot().vinst() > before);
        assert_eq!(
            stored_vinst(&asm, addr).await,
            Some(before),
            "the refused renewal writes nothing"
        );
    }

    /// zl-zipline#247 (was #63's "the install waits for the login's commit"):
    /// a login whose enrichment overlaps a policy install is refused with a
    /// retry; the install does not wait for it.
    #[tokio::test]
    async fn test_login_refused_when_install_lands_during_enrichment() {
        let cn = "zode-af.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let before = asm.policy_mgr.get_current_snapshot().vinst();
        arm_mid_flight_install(&asm, cn, &privkey, false);
        let nonce = mint_zode_nonce(&cc, addr);
        let api = api_err(
            cc.reauthorize_actor(
                asm.clone(),
                addr,
                zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims()),
                &addr,
                Some(ZODE_SESSION),
            )
            .await,
        );
        assert!(
            matches!(api.code, ErrorCode::TemporarilyUnavailable),
            "the login is refused with a retry, got {api:?}"
        );
        assert!(asm.policy_mgr.get_current_snapshot().vinst() > before);
        assert!(!has_user_attrs(&stored_actor(&asm, addr).await));
    }

    /// zl-zipline#247 (local Codex review): a renewal whose policy re-run
    /// failed because an install landed meanwhile (here its trusted service
    /// fails after the install) is refused with a retry, not with the
    /// failure, so the node renews under the new policy instead of
    /// re-authenticating and dropping the login.
    #[tokio::test]
    async fn test_renewal_failing_under_a_superseded_policy_is_retried() {
        let cn = "zode-247j.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let blobs = zode_renewal_blobs(&asm, addr, &privkey, cn).await;
        arm_mid_flight_install(&asm, cn, &privkey, true);
        let api = api_err(
            cc.reauthorize_actor(asm.clone(), addr, blobs, &addr, Some(ZODE_SESSION))
                .await,
        );
        assert!(
            matches!(api.code, ErrorCode::TemporarilyUnavailable),
            "the renewal is refused with a retry, got {api:?}"
        );
    }

    /// A renewal whose enrichment a flush of a queryable service overtook
    /// is superseded by the freshness predicate at its apply, and the node
    /// is answered with a retry, as for a moved state: refused, it would
    /// re-authenticate and could drop its login.
    #[tokio::test]
    async fn test_a_renewal_superseded_by_a_flush_is_retried() {
        use crate::visareq_worker::race_gate;
        let cn = "zode-360r7.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        crate::test_helpers::register_ts(&asm, &[]);
        let cc = Arc::new(cc);
        let (parked, resume) = race_gate::arm(addr, race_gate::Point::BeforeReauthEnrichment);
        let renewal = tokio::spawn({
            let (asm, cc) = (asm.clone(), cc.clone());
            let blobs = vec![make_fresh_ss_blob(&privkey, cn)];
            async move {
                cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                    .await
            }
        });
        completes_promptly(parked.notified()).await;
        race_gate::disarm(&addr);
        crate::journal::notice::flush(
            &asm,
            crate::test_helpers::TS_SOURCE,
            crate::journal::Requester::Service("test"),
        )
        .await
        .unwrap();
        resume.notify_one();
        let api = api_err(completes_promptly(renewal).await.unwrap());
        assert!(
            matches!(api.code, ErrorCode::TemporarilyUnavailable),
            "the renewal is refused with a retry, got {api:?}"
        );
    }

    /// zl-zipline#247 (was #63's "the install waits for the logout's commit"):
    /// a logout whose enrichment overlaps a policy install still commits: the
    /// reduced actor under the new policy, with a fresh identity token and
    /// without the attribute enriched under the superseded snapshot.
    #[tokio::test]
    async fn test_logout_commits_when_install_lands_during_enrichment() {
        let cn = "zode-ag.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let logged_in = zode_login(&asm, &cc, addr, &privkey, cn).await;
        let before = asm.policy_mgr.get_current_snapshot().vinst();
        arm_mid_flight_install(&asm, cn, &privkey, false);
        let renewed = zode_logout(&asm, &cc, addr, &privkey, cn).await;
        assert!(asm.policy_mgr.get_current_snapshot().vinst() > before);
        assert!(!has_user_attrs(&renewed));
        assert!(renewed.is_node());
        assert!(
            renewed.get_attribute("device.clearance").is_none(),
            "nothing enriched under the superseded snapshot is persisted"
        );
        let ident = |a: &Actor| {
            a.get_attribute(ATTR_KEY_VS_IDENT)
                .and_then(|i| i.get_single_value().ok())
                .map(|s| s.to_string())
        };
        assert_ne!(
            ident(&renewed),
            ident(&logged_in),
            "the identity token is re-minted"
        );
        assert!(!has_user_attrs(&stored_actor(&asm, addr).await));
    }

    // ---- reauthorize prepares before its operation is queued (zl-zipline#247) ----

    /// The actor stored at `addr`; it must exist.
    async fn stored_actor(asm: &Arc<Assembly>, addr: IpAddr) -> Actor {
        asm.actor_mgr
            .get_actor_by_zpr_addr(&addr)
            .await
            .unwrap()
            .expect("an actor is stored at the address")
    }

    /// Blobs for a silent renewal of the fixture Zode's current login: a fresh
    /// device blob plus an OIDC token of the same login session (same
    /// `auth_time`) with a newer `iat`, as the recorded session anchors require.
    async fn zode_renewal_blobs(
        asm: &Arc<Assembly>,
        addr: IpAddr,
        privkey: &PKey<Private>,
        cn: &str,
    ) -> Vec<AuthBlob> {
        zode_renewal_blobs_with(asm, addr, privkey, cn, |_| {}).await
    }

    /// As [zode_renewal_blobs], with `edit` applied to the renewal token's
    /// claims.
    async fn zode_renewal_blobs_with(
        asm: &Arc<Assembly>,
        addr: IpAddr,
        privkey: &PKey<Private>,
        cn: &str,
        edit: impl FnOnce(&mut serde_json::Value),
    ) -> Vec<AuthBlob> {
        let (auth_time, iat) = google_anchors(&stored_actor(asm, addr).await);
        let mut claims = renewal_claims(iat + 1, auth_time);
        edit(&mut claims);
        vec![
            make_fresh_ss_blob(privkey, cn),
            AuthBlob::Oidc(OidcBlob {
                issuer: OIDC_ISSUER.to_string(),
                id_token: mint_signed(claims),
                nonce: String::new(),
            }),
        ]
    }

    /// Start a reauthorize of the fixture Zode's own actor with `blobs` as a
    /// task and wait until it parks right before its policy re-run (the
    /// trusted-service fetch). The gate is disarmed again, so other operations
    /// on the node run through. Returns the task and the handle that resumes it.
    async fn park_reauth_before_enrichment(
        asm: &Arc<Assembly>,
        cc: &Arc<ConnectionControl>,
        addr: IpAddr,
        blobs: Vec<AuthBlob>,
    ) -> (
        tokio::task::JoinHandle<Result<Actor, ServiceError>>,
        Arc<tokio::sync::Notify>,
    ) {
        use crate::visareq_worker::race_gate;
        let (parked, resume) = race_gate::arm(addr, race_gate::Point::BeforeReauthEnrichment);
        let task = tokio::spawn({
            let (asm, cc) = (asm.clone(), cc.clone());
            async move {
                cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the reauthorize must reach its policy re-run");
        race_gate::disarm(&addr);
        (task, resume)
    }

    /// Run `op` to completion within a short timeout: it must not wait for a
    /// reauthorize parked before its trusted-service fetch.
    async fn completes_promptly<T>(op: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), op)
            .await
            .expect("must not wait for a reauthorize's trusted-service fetch")
    }

    /// zl-zipline#247 (local Codex review, P2): an OIDC token that fails
    /// validation under a policy an install superseded while the renewal
    /// prepared is refused with a retry, as a failed policy re-run is, so the
    /// node renews again under the current policy. Under the current policy
    /// the failure stands.
    #[tokio::test]
    async fn test_oidc_validation_failing_under_a_superseded_policy_is_retried() {
        use crate::visareq_worker::race_gate;
        let cn = "zode-247m.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let bad_blobs = || {
            vec![
                make_fresh_ss_blob(&privkey, cn),
                AuthBlob::Oidc(OidcBlob {
                    issuer: OIDC_ISSUER.to_string(),
                    id_token: "not.a.token".to_string(),
                    nonce: String::new(),
                }),
            ]
        };
        let api = api_err(
            cc.reauthorize_actor(asm.clone(), addr, bad_blobs(), &addr, Some(ZODE_SESSION))
                .await,
        );
        assert!(
            !matches!(api.code, ErrorCode::TemporarilyUnavailable),
            "under the current policy the validation failure stands, got {api:?}"
        );

        let (parked, resume) = race_gate::arm(addr, race_gate::Point::BeforeReauthValidation);
        let renewal = tokio::spawn({
            let (asm, cc, blobs) = (asm.clone(), cc.clone(), bad_blobs());
            async move {
                cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                    .await
            }
        });
        completes_promptly(parked.notified()).await;
        race_gate::disarm(&addr);
        let pubkey_der = privkey.public_key_to_der().unwrap();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_zode_oidc_policy_with_join(
                cn,
                &pubkey_der,
                None,
                OIDC_LIFETIME_SECS + 1,
            ))
            .await
            .expect("a new policy installs");
        resume.notify_one();
        let api = api_err(completes_promptly(renewal).await.unwrap());
        assert!(
            matches!(api.code, ErrorCode::TemporarilyUnavailable),
            "the renewal is refused with a retry, got {api:?}"
        );
    }

    /// zl-zipline#247, zl-zipline#322: a logout that finds a newer login
    /// committed while it was parked reduces that login, so the newer login's
    /// session anchors, which live on the actor, go with it.
    #[tokio::test]
    async fn test_logout_over_a_newer_login_drops_its_anchors() {
        let cn = "zode-247f.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let blobs = vec![make_fresh_ss_blob(&privkey, cn)];
        let (logout, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;

        zode_logout(&asm, &cc, addr, &privkey, cn).await;
        let login = zode_login(&asm, &cc, addr, &privkey, cn).await;
        assert!(has_google_anchors(&login));

        resume.notify_one();
        let reduced = logout.await.unwrap().expect("the logout commits");
        assert!(!has_user_attrs(&reduced));
        assert!(
            !has_google_anchors(&stored_actor(&asm, addr).await),
            "the logout drops the newer login's anchors"
        );
    }

    /// zl-zipline#247: a node's overlapping OIDC renewals are serialized by
    /// the journal. A second renewal of the node's own actor while one is
    /// preparing commits; the first then finds the actor changed and is
    /// refused with a retry.
    #[tokio::test]
    async fn test_overlapping_oidc_renewal_is_refused() {
        let cn = "zode-247l.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let blobs = zode_renewal_blobs(&asm, addr, &privkey, cn).await;
        let (first, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;

        let second = completes_promptly(cc.reauthorize_actor(
            asm.clone(),
            addr,
            zode_renewal_blobs(&asm, addr, &privkey, cn).await,
            &addr,
            Some(ZODE_SESSION),
        ))
        .await;
        assert!(has_user_attrs(&second.expect("the second renewal commits")));

        resume.notify_one();
        let api = api_err(first.await.unwrap());
        assert!(
            matches!(api.code, ErrorCode::TemporarilyUnavailable),
            "the overlapped renewal is refused with a retry, got {api:?}"
        );
    }

    /// zl-zipline#247: a refresh never gives way to a node's renewal in
    /// progress: the applier carries it out between the renewal's
    /// preparation and its commit, and the renewal then finds the actor
    /// changed and is refused with a retry.
    #[tokio::test]
    async fn test_a_refresh_landing_during_a_renewal_refuses_it() {
        let cn = "zode-247i.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        crate::test_helpers::register_ts(&asm, &[]);
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let blobs = zode_renewal_blobs(&asm, addr, &privkey, cn).await;
        let (renewal, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;

        let outcome = completes_promptly(queue_refresh(
            &asm,
            addr,
            Some(ZODE_SESSION),
            asm.journal.applied(),
            &[("device.clearance", "secret")],
        ))
        .await;
        assert_eq!(outcome, crate::journal::Outcome::Applied);

        resume.notify_one();
        let api = api_err(renewal.await.unwrap());
        assert!(
            matches!(api.code, ErrorCode::TemporarilyUnavailable),
            "the renewal is refused with a retry, got {api:?}"
        );
    }

    /// zl-zipline#247 acceptance: a policy install does not wait for a Zode
    /// login's trusted-service fetch. With the login parked before its fetch
    /// the install completes; the resumed login then sees the moved generation
    /// and is refused with a retry, persisting nothing and recording no
    /// session anchors.
    #[tokio::test]
    async fn test_install_does_not_wait_for_login_enrichment() {
        let cn = "zode-247a.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        let before = asm.policy_mgr.get_current_snapshot();
        let nonce = mint_zode_nonce(&cc, addr);
        let blobs = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        let (login, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;

        let pubkey_der = privkey.public_key_to_der().unwrap();
        completes_promptly(
            asm.policy_mgr
                .update_policy_from_container_bytes(make_zode_oidc_policy(cn, &pubkey_der)),
        )
        .await
        .expect("the policy installs");
        let after = asm.policy_mgr.get_current_snapshot();
        assert!(after.vinst() > before.vinst());

        resume.notify_one();
        let api = api_err(login.await.unwrap());
        assert!(
            matches!(api.code, ErrorCode::TemporarilyUnavailable),
            "the login is refused with a retry, got {api:?}"
        );
        assert!(
            !has_user_attrs(&stored_actor(&asm, addr).await),
            "the refused login persists nothing"
        );
        assert!(
            !has_google_anchors(&stored_actor(&asm, addr).await),
            "the refused login records no session anchors"
        );
    }

    /// zl-zipline#247: a renewal prepared before a logout committed must not put
    /// the user back. The renewal, parked before its fetch, holds nothing the
    /// logout waits on, so the logout commits; the resumed renewal finds the
    /// stored actor changed and is refused with a retry.
    #[tokio::test]
    async fn test_renewal_refused_when_logout_committed_meanwhile() {
        let cn = "zode-247b.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let blobs = zode_renewal_blobs(&asm, addr, &privkey, cn).await;
        let (renewal, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;

        completes_promptly(zode_logout(&asm, &cc, addr, &privkey, cn)).await;

        resume.notify_one();
        let api = api_err(renewal.await.unwrap());
        assert!(
            matches!(api.code, ErrorCode::TemporarilyUnavailable),
            "the stale renewal is refused with a retry, got {api:?}"
        );
        assert!(
            !has_user_attrs(&stored_actor(&asm, addr).await),
            "the node stays logged out"
        );
    }

    /// zl-zipline#247: a logout is never refused for a change it did not see. A
    /// renewal commits while the logout is parked before its fetch; the resumed
    /// logout reduces the actor now stored (the renewed one) and commits it.
    #[tokio::test]
    async fn test_logout_reduces_actor_renewed_meanwhile() {
        let cn = "zode-247c.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let blobs = vec![make_fresh_ss_blob(&privkey, cn)];
        let (logout, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;

        let renewal = zode_renewal_blobs(&asm, addr, &privkey, cn).await;
        let renewed = completes_promptly(cc.reauthorize_actor(
            asm.clone(),
            addr,
            renewal,
            &addr,
            Some(ZODE_SESSION),
        ))
        .await
        .expect("the renewal commits");
        assert!(has_user_attrs(&renewed));

        resume.notify_one();
        let reduced = logout.await.unwrap().expect("the logout commits");
        assert!(reduced.is_node(), "the logout keeps the node role");
        assert!(!has_user_attrs(&reduced));
        let stored = stored_actor(&asm, addr).await;
        assert!(!has_user_attrs(&stored), "the logout is persisted");
        assert!(
            !has_google_anchors(&stored),
            "the logout drops the renewed login's session anchors"
        );
    }

    /// Review fix (#63 round 10, Copilot): a fallback logout (enrichment
    /// failed) drops trusted-service attributes it could not re-fetch, so it
    /// also makes what the actor holds from every declared service unknown:
    /// the next refresh re-fetches, and while the service is down the actor
    /// is judged without them instead of as if, say, `device.blocked` were
    /// absent.
    #[tokio::test]
    async fn test_fallback_logout_forces_reenrichment() {
        use std::sync::atomic::Ordering;
        let cn = "zode-ae.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let ts = crate::test_helpers::register_ts(&asm, &[("device.blocked", "true")]);
        assert!(crate::test_helpers::refresh_actor(&asm, addr).await);
        assert!(crate::test_helpers::fresh(&asm, &addr), "a healthy refresh");

        ts.fail.store(true, Ordering::SeqCst);
        let current = asm.policy_mgr.get_current_snapshot();
        let mut services = current.trusted_services().to_vec();
        services.push(Arc::new(FailingTrustedService));
        asm.policy_mgr
            .set_current_snapshot_for_tests(&PolicySnapshot::for_tests(
                current.policy_arc(),
                services,
            ));
        let renewed = zode_logout(&asm, &cc, addr, &privkey, cn).await;
        assert!(renewed.get_attribute("device.blocked").is_none());
        assert!(
            !crate::test_helpers::fresh(&asm, &addr),
            "the fallback logout leaves the service unknown"
        );
        assert!(
            !crate::test_helpers::refresh_actor(&asm, addr).await,
            "with the service still down the refresh fails"
        );
        assert!(!crate::test_helpers::fresh(&asm, &addr));
    }

    /// A renewal carries over no queryable attribute: what its enrichment
    /// did not return is gone, not kept from before. And a renewal whose
    /// enrichment began before a flush is refused, writing nothing: the
    /// actor stays unknown, with its deadline, and the node asks again.
    #[tokio::test]
    async fn test_a_renewal_carries_over_no_queryable_attribute() {
        let cn = "zode-g443c.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let ts = crate::test_helpers::register_ts(&asm, &[("device.blocked", "true")]);
        assert!(crate::test_helpers::refresh_actor(&asm, addr).await);
        assert!(
            stored_actor(&asm, addr)
                .await
                .get_attribute("device.blocked")
                .is_some()
        );
        ts.attrs.lock().unwrap().clear();
        cc.reauthorize_actor(
            asm.clone(),
            addr,
            vec![make_fresh_ss_blob(&privkey, cn)],
            &addr,
            Some(ZODE_SESSION),
        )
        .await
        .expect("a device-only renewal");
        assert!(
            stored_actor(&asm, addr)
                .await
                .get_attribute("device.blocked")
                .is_none(),
            "the renewal carried over what its answer omitted"
        );

        // The Zode holds something from the service again, so a flush owes
        // it a deadline.
        ts.attrs
            .lock()
            .unwrap()
            .push(("device.blocked".into(), "true".into()));
        assert!(crate::test_helpers::refresh_actor(&asm, addr).await);
        let cc = Arc::new(cc);
        let (task, resume) =
            park_reauth_before_enrichment(&asm, &cc, addr, vec![make_fresh_ss_blob(&privkey, cn)])
                .await;
        crate::journal::notice::flush(
            &asm,
            crate::test_helpers::TS_SOURCE,
            crate::journal::Requester::Service("test"),
        )
        .await
        .unwrap();
        let deadline = crate::test_helpers::deadline_of(&asm, &addr).expect("a deadline");
        resume.notify_one();
        assert!(
            task.await.unwrap().is_err(),
            "a renewal enriched before the flush applied"
        );
        assert!(
            !crate::test_helpers::fresh(&asm, &addr),
            "met by an older fetch"
        );
        assert_eq!(
            crate::test_helpers::deadline_of(&asm, &addr),
            Some(deadline)
        );
    }

    /// #63 audit, after the merge with #224, and zl-zipline#322: a refresh
    /// applies only to the session it was fetched in, and only if no newer
    /// fetch was written. Neither a reconnect (new session) nor a
    /// re-authorization (its own fetch) since the fetch is written over.
    #[tokio::test]
    async fn test_refresh_refuses_reconnect_and_reauthorization() {
        let cn = "zode-ah.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        crate::test_helpers::register_ts(&asm, &[]);
        let fetched_at = asm.journal.applied();

        // A reconnect (open) writes a new session since the fetch began.
        let mut stored = stored_actor(&asm, addr).await;
        stored
            .add_attribute(Attribute::builder(key::SESSION).value("a-newer-session"))
            .unwrap();
        asm.actor_mgr
            .update_actor(&stored, &Default::default())
            .await
            .unwrap();
        let outcome = queue_refresh(
            &asm,
            addr,
            Some(ZODE_SESSION),
            fetched_at,
            &[("device.clearance", "secret")],
        )
        .await;
        assert_eq!(
            outcome,
            crate::journal::Outcome::Superseded(crate::journal::refresh::SESSION_MOVED.into())
        );
        assert_eq!(
            stored_actor(&asm, addr).await,
            stored,
            "the reconnect is kept"
        );

        // A re-authorization in the fetch's session writes its own fetch.
        let mut ss = stored.clone();
        ss.add_attribute(Attribute::builder(key::SESSION).value(ZODE_SESSION))
            .unwrap();
        asm.actor_mgr
            .update_actor(&ss, &Default::default())
            .await
            .unwrap();
        let fetched_at = asm.journal.applied();
        cc.reauthorize_actor(
            asm.clone(),
            addr,
            vec![make_fresh_ss_blob(&privkey, cn)],
            &addr,
            Some(ZODE_SESSION),
        )
        .await
        .expect("a device-only renewal");
        let outcome = queue_refresh(
            &asm,
            addr,
            Some(ZODE_SESSION),
            fetched_at,
            &[("device.clearance", "secret")],
        )
        .await;
        assert_eq!(
            outcome,
            crate::journal::Outcome::Superseded(crate::journal::refresh::NOT_NEWER.into())
        );
    }

    /// #63 review: a fallback logout makes what the actor holds unknown at
    /// its position, so a refresh fetched before the logout and applied
    /// after it is superseded and does not make it known again.
    #[tokio::test]
    async fn test_fallback_logout_outlasts_a_refresh_fetched_before_it() {
        let cn = "zode-ai.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        crate::test_helpers::register_ts(&asm, &[("device.blocked", "true")]);
        // A refresh fetches now ...
        let fetched_at = asm.journal.applied();

        // ... then a logout persists without re-enrichment.
        let current = asm.policy_mgr.get_current_snapshot();
        let mut services = current.trusted_services().to_vec();
        services.push(Arc::new(FailingTrustedService));
        asm.policy_mgr
            .set_current_snapshot_for_tests(&PolicySnapshot::for_tests(
                current.policy_arc(),
                services,
            ));
        zode_logout(&asm, &cc, addr, &privkey, cn).await;

        let outcome = queue_refresh(
            &asm,
            addr,
            Some(ZODE_SESSION),
            fetched_at,
            &[("device.blocked", "true")],
        )
        .await;
        assert_eq!(
            outcome,
            crate::journal::Outcome::Superseded(crate::freshness::FETCHED_BEFORE_CHANGE.into())
        );
        assert!(
            !crate::test_helpers::fresh(&asm, &addr),
            "the service stays unknown until a fetch after the logout"
        );
    }

    /// zl-zipline#327: a fallback logout cancelled once its actor write has
    /// started still makes what the actor holds from every declared service
    /// unknown: the applier carries it out, not the cancelled handler.
    #[tokio::test]
    async fn test_cancelled_fallback_logout_invalidates_freshness() {
        use crate::visareq_worker::race_gate;
        let cn = "zode-327h.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        crate::test_helpers::register_ts(&asm, &[("device.blocked", "true")]);
        assert!(crate::test_helpers::refresh_actor(&asm, addr).await);
        assert!(crate::test_helpers::fresh(&asm, &addr));

        let current = asm.policy_mgr.get_current_snapshot();
        let mut services = current.trusted_services().to_vec();
        services.push(Arc::new(FailingTrustedService));
        asm.policy_mgr
            .set_current_snapshot_for_tests(&PolicySnapshot::for_tests(
                current.policy_arc(),
                services,
            ));
        let (parked, _resume) = race_gate::arm(addr, race_gate::Point::AfterActorWrite);
        let cc = Arc::new(cc);
        let logout = tokio::spawn({
            let (asm, cc) = (asm.clone(), cc.clone());
            let blobs = vec![make_fresh_ss_blob(&privkey, cn)];
            async move {
                cc.reauthorize_actor(asm, addr, blobs, &addr, Some(ZODE_SESSION))
                    .await
            }
        });
        tokio::time::timeout(Duration::from_secs(5), parked.notified())
            .await
            .expect("the logout must reach its write");
        logout.abort();
        let _ = logout.await;
        race_gate::disarm(&addr);

        assert!(
            !has_user_attrs(&stored_actor(&asm, addr).await),
            "the logout write landed"
        );
        assert!(
            !crate::test_helpers::fresh(&asm, &addr),
            "the cancelled logout still made the service unknown"
        );
    }

    /// The namespace-change decision table (vs.capnp "Re-Authorization").
    #[test]
    fn test_classify_user_namespace_change() {
        use UserNamespaceChange::*;
        // (ss, oidc, device, backed, any_user_authority, unknown, self) -> result
        let cases = [
            ((true, false, true, false, false, false, false), Some(Keep)),
            ((true, true, true, true, true, false, false), Some(Keep)),
            ((true, true, true, false, false, false, false), None), // adapter gain
            ((true, false, true, true, true, false, false), None),  // adapter drop
            ((true, true, true, false, false, false, true), Some(Gain)),
            ((true, false, true, true, true, false, true), Some(Drop)),
            ((true, false, true, false, true, false, true), Some(Drop)), // stale or TS-derived authority
            ((true, false, true, false, true, false, false), Some(Keep)), // adapter: TS-derived kept
            ((false, true, true, false, false, false, true), None),       // no device blob
            ((true, true, true, false, true, false, true), None),         // TS-derived authority
            ((false, true, false, true, true, false, false), Some(Keep)), // OIDC-only adapter renewal
            ((true, true, false, true, true, false, false), None),        // device never gained
            ((true, true, true, true, true, false, true), Some(Keep)),    // node renewal
            ((true, true, true, true, true, true, true), Some(Gain)), // login over unknown claims
            ((true, false, true, true, true, true, true), Some(Drop)), // logout of unknown claims
            ((false, true, false, true, true, true, false), Some(Keep)), // adapter: refused later
        ];
        for ((ss, oidc, dev, backed, any_user, unknown, self_r), want) in cases {
            assert_eq!(
                classify_user_namespace_change(ss, oidc, dev, backed, any_user, unknown, self_r),
                want,
                "case ss={ss} oidc={oidc} device={dev} backed={backed} any_user={any_user} unknown={unknown} self={self_r}"
            );
        }
    }

    // ---- OIDC claims are authenticated claims on the actor (zl-zipline#322) ----
    //
    // An OIDC credential's claims reach an actor only through a committed
    // authentication (connect, login, renewal), which records them as fetched
    // from the log position it read before validating the token
    // ([crate::freshness]). The OIDC trusted service cannot be queried, so a
    // refresh never asks it: a flush or a rebuilt store leaves the claims
    // unknown (judged as expired, never stripped) until the endpoint
    // authenticates again, and a session whose claims are unknown cannot
    // renew.

    /// Flush the `google` OIDC service as the admin API does.
    async fn flush_google(asm: &Arc<Assembly>) {
        let outcome = crate::journal::notice::flush(
            asm,
            "google",
            crate::journal::Requester::Service("test"),
        )
        .await
        .expect("the flush is carried out");
        assert_eq!(outcome, crate::journal::Outcome::Applied);
    }

    /// `committed` carries `google` claims, and the actor at `addr` holds
    /// them unknown: they were validated before a flush.
    fn assert_claims_unknown(asm: &Assembly, addr: IpAddr, committed: &Actor) {
        assert!(
            has_google_claims(committed),
            "the request commits its claims"
        );
        assert!(
            !asm.freshness.claims_are_fresh(&addr, "google"),
            "claims validated before the flush are unknown"
        );
    }

    /// The single value of `key` on `actor`, if it carries one.
    fn single(actor: &Actor, key: &str) -> Option<String> {
        actor
            .get_attribute(key)
            .and_then(|a| a.get_single_value().ok())
            .map(str::to_string)
    }

    /// Whether `actor` carries any attribute the `google` provider vouched for,
    /// including its `user.zpr.authority`.
    fn has_google_claims(actor: &Actor) -> bool {
        actor.attrs_iter().any(|a| a.get_source() == "google")
    }

    /// Renewal blobs for the fixture Zode, as [zode_renewal_blobs], whose
    /// token asserts `email` instead of the login's email.
    async fn zode_renewal_blobs_with_email(
        asm: &Arc<Assembly>,
        addr: IpAddr,
        privkey: &PKey<Private>,
        cn: &str,
        email: &str,
    ) -> Vec<AuthBlob> {
        zode_renewal_blobs_with(asm, addr, privkey, cn, |claims| {
            claims["email"] = json!(email);
        })
        .await
    }

    /// Connect a further OIDC-only adapter through `connect_via` whose token
    /// carries `claims`, persist it, and return it.
    async fn connect_oidc_adapter(
        asm: &Arc<Assembly>,
        cc: &ConnectionControl,
        connect_via: IpAddr,
        claims: serde_json::Value,
        cn: &str,
    ) -> Actor {
        let req = make_connect_request(vec![oidc_blob(mint_signed(claims))], cn);
        persist_connected_adapter(
            asm,
            cc.authenticate_and_fetch(asm.clone(), req, &connect_via)
                .await
                .expect("the OIDC connect must authorize"),
            &connect_via,
        )
        .await
    }

    /// Behaviour 1a: a renewal refused after its token validated (here: the
    /// policy re-run cannot reach a trusted service) changes nothing on the
    /// stored actor: the renewal token's claims never reach it.
    #[tokio::test]
    async fn test_refused_renewal_leaves_stored_oidc_claims_after_refresh() {
        let cn = "zode-322a.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let down = crate::test_helpers::MutableTrustedService {
            attrs: std::sync::Mutex::new(Vec::new()),
            fail: std::sync::atomic::AtomicBool::new(true),
            lookups: std::sync::atomic::AtomicUsize::new(0),
        };
        asm.policy_mgr.add_trusted_service_for_tests(Arc::new(down));

        let blobs =
            zode_renewal_blobs_with_email(&asm, addr, &privkey, cn, "other@example.com").await;
        cc.reauthorize_actor(asm.clone(), addr, blobs, &addr, Some(ZODE_SESSION))
            .await
            .expect_err("the policy re-run fails, so the renewal is refused");

        let refreshed = stored_actor(&asm, addr).await;
        assert_eq!(
            single(&refreshed, "user.email").as_deref(),
            Some("jane@example.com"),
            "the refused renewal's claims must not reach the actor"
        );
    }

    /// Behaviour 1b: a renewal refused at its commit because the actor changed
    /// meanwhile changes nothing on the stored actor.
    #[tokio::test]
    async fn test_renewal_refused_on_changed_actor_leaves_stored_oidc_claims() {
        let cn = "zode-322b.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let blobs =
            zode_renewal_blobs_with_email(&asm, addr, &privkey, cn, "other@example.com").await;
        let (renewal, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;

        let mut changed = stored_actor(&asm, addr).await;
        changed
            .add_attribute(
                AttributeSource::new("hr")
                    .builder("device.clearance")
                    .expires_in(Duration::from_secs(600))
                    .value("secret"),
            )
            .unwrap();
        asm.actor_mgr
            .update_actor(&changed, &Default::default())
            .await
            .unwrap();
        resume.notify_one();
        completes_promptly(renewal)
            .await
            .unwrap()
            .expect_err("the actor changed, so the renewal is refused");

        let refreshed = stored_actor(&asm, addr).await;
        assert_eq!(
            single(&refreshed, "user.email").as_deref(),
            Some("jane@example.com"),
            "the refused renewal's claims must not reach the actor"
        );
    }

    /// Behaviour 2: two actors authenticated as the same subject with
    /// different claims each keep their own claims.
    #[tokio::test]
    async fn test_same_subject_sessions_keep_their_own_oidc_claims() {
        let (asm, cc, first, connect_via, _iat1) = reauth_fixture(120).await;
        let mut claims = oidc_base_claims();
        claims["email"] = json!("jane.doe@example.com");
        let second = connect_oidc_adapter(&asm, &cc, connect_via, claims, "other.cn").await;
        let (first, second) = (
            *first.get_zpr_addr().unwrap(),
            *second.get_zpr_addr().unwrap(),
        );

        let first = stored_actor(&asm, first).await;
        let second = stored_actor(&asm, second).await;
        assert_eq!(
            single(&first, "user.email").as_deref(),
            Some("jane@example.com")
        );
        assert_eq!(
            single(&second, "user.email").as_deref(),
            Some("jane.doe@example.com")
        );
    }

    /// Behaviour 3: a flush of the OIDC service (`DELETE .../cache`, or a
    /// `/changed` naming no identity) leaves a live actor's OIDC claims
    /// unknown and gives them a change deadline; it revokes nothing itself.
    /// The claims are never stripped: the service cannot be asked again, so
    /// they stay unknown until the endpoint authenticates again. At the
    /// deadline the visa the login allowed is revoked (unknown means no).
    #[tokio::test]
    async fn test_oidc_flush_leaves_claims_unknown_and_revokes_at_the_deadline() {
        let cn = "zode-322c.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let id = create_zode_files_visa(&asm, addr).await;

        flush_google(&asm).await;
        assert!(!asm.freshness.claims_are_fresh(&addr, "google"));
        let deadline = asm
            .freshness
            .deadline(&addr)
            .expect("the flush sets a change deadline");
        assert!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap()
                .is_empty(),
            "nothing is revoked before the deadline"
        );

        let outcome = crate::journal::attributes_unknown(
            &asm,
            crate::journal::AttributesUnknown {
                actor: addr,
                session: Some(ZODE_SESSION.to_string()),
                deadline,
            },
            crate::journal::Requester::Service("test"),
        )
        .await
        .unwrap();
        assert_eq!(outcome, crate::journal::Outcome::Applied);
        assert_eq!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap(),
            vec![id],
            "the visa the login allowed is revoked"
        );
        let stored = stored_actor(&asm, addr).await;
        assert!(
            has_google_claims(&stored) && stored.get_attribute(key::USER_AUTHORITY).is_some(),
            "the claims are kept, unknown"
        );
    }

    /// Behaviour 4: a policy install that changes the OIDC service's
    /// declaration (a new store) leaves what that service vouched for a live
    /// actor unknown, so it revokes the visa the login allowed in its own
    /// commit (unknown means no). The claims stay on the actor, unknown.
    #[tokio::test]
    async fn test_oidc_declaration_change_leaves_claims_unknown_and_revokes() {
        let cn = "zode-322d.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let id = create_zode_files_visa(&asm, addr).await;

        let pubkey_der = privkey.public_key_to_der().unwrap();
        crate::journal::install::tests::install_policy(
            &asm,
            make_zode_oidc_policy_with_join(cn, &pubkey_der, None, OIDC_LIFETIME_SECS + 1),
        )
        .await;
        assert_eq!(
            asm.visa_mgr
                .get_pending_revoke_visa_ids_for_node(&addr)
                .await
                .unwrap(),
            vec![id],
            "the visa the login allowed is revoked"
        );

        assert_claims_unknown(&asm, addr, &stored_actor(&asm, addr).await);
    }

    /// Behaviour 5a: a fresh connect and a fresh login hold their OIDC
    /// claims fresh.
    #[tokio::test]
    async fn test_fresh_oidc_authentication_holds_fresh_claims() {
        let (asm, _cc, actor, _via, _iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        assert!(
            asm.freshness.claims_are_fresh(&addr, "google"),
            "the connect"
        );

        let cn = "zode-322e.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        assert!(asm.freshness.claims_are_fresh(&addr, "google"), "the login");
    }

    /// Behaviour 5b: a flush of the OIDC service landing after a login's token
    /// was validated and before the login commits leaves the committed login
    /// unknown (fail closed): what the flush withdrew is never vouched for.
    #[tokio::test]
    async fn test_flush_before_login_commit_leaves_the_login_unknown() {
        let cn = "zode-322f.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        let nonce = mint_zode_nonce(&cc, addr);
        let blobs = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        let (login, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;
        flush_google(&asm).await;
        resume.notify_one();
        let login = completes_promptly(login)
            .await
            .unwrap()
            .expect("the login commits");
        assert_claims_unknown(&asm, addr, &login);
    }

    /// The connect request of a node at `pinned`: a device blob and an OIDC
    /// blob carrying `claims`.
    pub(crate) fn pinned_node_connect_request(
        privkey: &PKey<Private>,
        cn: &str,
        pinned: &str,
        claims: serde_json::Value,
    ) -> ConnectRequest {
        let mut req = make_connect_request(
            vec![
                make_fresh_ss_blob(privkey, cn),
                oidc_blob(mint_signed(claims)),
            ],
            cn,
        );
        req.claims.push(claim(key::ZPR_ADDR, pinned));
        req
    }

    /// Connect a node through `authenticate_and_fetch` at `pinned` via
    /// `connect_via` ([pinned_node_connect_request]) and return the
    /// authenticated actor (not persisted) with what its approval fetched.
    async fn connect_pinned_node(
        asm: &Arc<Assembly>,
        cc: &ConnectionControl,
        privkey: &PKey<Private>,
        cn: &str,
        pinned: &str,
        connect_via: IpAddr,
        claims: serde_json::Value,
    ) -> Result<(Actor, Enrichment), ServiceError> {
        let req = pinned_node_connect_request(privkey, cn, pinned, claims);
        cc.authenticate_and_fetch(asm.clone(), req, &connect_via)
            .await
    }

    /// Fixture: a Zode whose join policy pins its address to `pinned`,
    /// linked to the node `connect_via` and connected with an OIDC login
    /// through it, persisted as a new node, its session anchors recorded. Returns the key and the node's
    /// address.
    pub(crate) async fn pinned_oidc_node_fixture(
        cn: &str,
        pinned: &str,
        connect_via: IpAddr,
    ) -> (Arc<Assembly>, ConnectionControl, PKey<Private>, IpAddr) {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let (privkey, pubkey_der) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_zode_oidc_policy_full(
                cn,
                &pubkey_der,
                None,
                OIDC_LIFETIME_SECS,
                Some((pinned, connect_via)),
                None,
            ))
            .await
            .expect("the pinned zode policy installs");
        let cc = make_cc("test-vs");
        let mut claims = oidc_base_claims();
        claims["iat"] = json!(unix_now() - 120);
        let node = persist_new_node(
            &asm,
            connect_pinned_node(&asm, &cc, &privkey, cn, pinned, connect_via, claims)
                .await
                .expect("the node connects at its pinned address"),
        )
        .await;
        let addr = *node.get_zpr_addr().unwrap();
        assert_eq!(addr, pinned.parse::<IpAddr>().unwrap());
        (asm, cc, privkey, addr)
    }

    /// Behaviour 10 (connect): a flush between a connect's token validation
    /// and its commit leaves the committed claims unknown.
    #[tokio::test]
    async fn test_flush_during_connect_preparation_leaves_the_connect_unknown() {
        use crate::visareq_worker::race_gate;
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, make_test_oidc_config()).await;
        let cc = Arc::new(make_cc("test-vs"));
        let via: IpAddr = "fd5a:5052::3210".parse().unwrap();
        let (parked, resume) = race_gate::arm(via, race_gate::Point::BeforeConnectAuthorization);
        let connect = tokio::spawn({
            let (asm, cc) = (asm.clone(), cc.clone());
            let req =
                make_connect_request(vec![oidc_blob(mint_signed(oidc_base_claims()))], "c.cn");
            async move { cc.authenticate_and_fetch(asm, req, &via).await }
        });
        completes_promptly(parked.notified()).await;
        race_gate::disarm(&via);
        flush_google(&asm).await;
        resume.notify_one();
        let authenticated = completes_promptly(connect)
            .await
            .unwrap()
            .expect("the connect authorizes");
        let actor = persist_connected_adapter(&asm, authenticated, &via).await;
        assert_claims_unknown(&asm, *actor.get_zpr_addr().unwrap(), &actor);
    }

    /// Behaviour 10 (login): as for a connect, a login committed across a
    /// flush holds its claims unknown.
    #[tokio::test]
    async fn test_flush_during_login_preparation_leaves_the_login_unknown() {
        let cn = "zode-322g.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        let nonce = mint_zode_nonce(&cc, addr);
        let blobs = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        let (login, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;
        flush_google(&asm).await;
        resume.notify_one();
        let login = completes_promptly(login)
            .await
            .unwrap()
            .expect("the login commits");
        assert_claims_unknown(&asm, addr, &login);
    }

    /// Behaviour 10 (renewal): a renewal prepared before a flush and
    /// committed after it is refused: the claims it renews are unknown.
    #[tokio::test]
    async fn test_flush_during_renewal_preparation_refuses_the_renewal() {
        let cn = "zode-322h.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        let blobs = zode_renewal_blobs(&asm, addr, &privkey, cn).await;
        let (renewal, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;
        flush_google(&asm).await;
        let before = stored_actor(&asm, addr).await;
        resume.notify_one();
        completes_promptly(renewal)
            .await
            .unwrap()
            .expect_err("a renewal of unknown claims is refused");
        assert_eq!(
            stored_actor(&asm, addr).await,
            before,
            "the refused renewal writes nothing"
        );
    }

    /// Behaviour 13: a node connecting at an address another actor left,
    /// with a token validated before a flush, holds its claims unknown:
    /// nothing kept for the address decides it.
    #[tokio::test]
    async fn test_reconnect_at_reused_address_across_flush_is_unknown() {
        use crate::visareq_worker::race_gate;
        let cn = "zode-322m.zpr";
        let via: IpAddr = "fd5a:5052::3213".parse().unwrap();
        let pinned = "fd5a:5052:90de::3213";
        let (asm, cc, privkey, addr) = pinned_oidc_node_fixture(cn, pinned, via).await;
        let cc = Arc::new(cc);
        let (parked, resume) = race_gate::arm(via, race_gate::Point::BeforeConnectAuthorization);
        let reconnect = tokio::spawn({
            let (asm, cc, privkey) = (asm.clone(), cc.clone(), privkey.clone());
            async move {
                connect_pinned_node(&asm, &cc, &privkey, cn, pinned, via, oidc_base_claims()).await
            }
        });
        completes_promptly(parked.notified()).await;
        race_gate::disarm(&via);
        flush_google(&asm).await;
        crate::journal::disconnect(
            &asm,
            addr,
            vsapi::DisconnectReason::Admin,
            crate::journal::Requester::Service("test"),
        )
        .await
        .expect("the node at the address leaves");
        resume.notify_one();
        let node = persist_new_node(
            &asm,
            completes_promptly(reconnect)
                .await
                .unwrap()
                .expect("the reconnect authenticates"),
        )
        .await;
        assert_eq!(node.get_zpr_addr(), Some(&addr), "the address is reused");
        assert_claims_unknown(&asm, addr, &node);
    }

    /// Behaviour 16: a docked actor's renewal prepared across a flush is
    /// refused and writes nothing: the claims it renews are unknown.
    #[tokio::test]
    async fn test_docked_renewal_refused_after_concurrent_flush() {
        use crate::visareq_worker::race_gate;
        let (asm, cc, actor, connect_via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let cc = Arc::new(cc);
        let (parked, resume) = race_gate::arm(addr, race_gate::Point::BeforeReauthEnrichment);
        let renewal = tokio::spawn({
            let (asm, cc) = (asm.clone(), cc.clone());
            let blobs = vec![AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(
                unix_now(),
                iat1,
            ))))];
            async move {
                cc.reauthorize_actor(asm, addr, blobs, &connect_via, None)
                    .await
            }
        });
        completes_promptly(parked.notified()).await;
        race_gate::disarm(&addr);
        flush_google(&asm).await;
        let before = stored_actor(&asm, addr).await;

        resume.notify_one();
        completes_promptly(renewal)
            .await
            .unwrap()
            .expect_err("a renewal of unknown claims is refused");
        assert_eq!(
            stored_actor(&asm, addr).await,
            before,
            "the refused renewal writes nothing"
        );
    }

    /// Behaviour 18: an actor whose OIDC claims a flush left unknown cannot
    /// renew them: a docked adapter's renewal is refused, and a Zode's
    /// renewal too, until it logs in again.
    #[tokio::test]
    async fn test_unknown_claims_cannot_renew_until_a_login() {
        let (asm, cc, actor, connect_via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        flush_google(&asm).await;
        let blobs = vec![AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(
            unix_now(),
            iat1,
        ))))];
        cc.reauthorize_actor(asm.clone(), addr, blobs, &connect_via, None)
            .await
            .expect_err("an adapter with unknown claims cannot renew");

        let cn = "zode-322n.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        zode_login(&asm, &cc, addr, &privkey, cn).await;
        flush_google(&asm).await;
        let renewal = zode_renewal_blobs(&asm, addr, &privkey, cn).await;
        cc.reauthorize_actor(asm.clone(), addr, renewal, &addr, Some(ZODE_SESSION))
            .await
            .expect_err("a Zode with unknown claims cannot renew");
        let login = zode_login(&asm, &cc, addr, &privkey, cn).await;
        assert!(has_google_claims(&login), "it logs in again");
        assert!(asm.freshness.claims_are_fresh(&addr, "google"));
    }

    /// The renewal blob of the fixture adapter of [reauth_fixture]: a token of
    /// the same login (`auth_time` = the connect's `iat`) minted now.
    fn adapter_renewal(iat1: u64) -> Vec<AuthBlob> {
        vec![AuthBlob::Oidc(oidc_raw_blob(mint_signed(renewal_claims(
            unix_now(),
            iat1,
        ))))]
    }

    /// Whether `actor` carries a `google` session anchor.
    fn has_google_anchors(actor: &Actor) -> bool {
        actor
            .get_attribute(&crate::trusted_services::session_auth_time_key("google"))
            .is_some()
            || actor
                .get_attribute(&crate::trusted_services::session_iat_key("google"))
                .is_some()
    }

    /// Rewrite the actor stored at `addr` with `edit` applied.
    async fn edit_stored(asm: &Arc<Assembly>, addr: IpAddr, edit: impl FnOnce(&mut Actor)) {
        let mut actor = stored_actor(asm, addr).await;
        edit(&mut actor);
        asm.actor_mgr
            .update_actor(&actor, &Default::default())
            .await
            .unwrap();
    }

    /// Behaviour 19 (connect): an adapter whose token was validated before a
    /// flush and whose connect committed after it holds its claims unknown:
    /// its session cannot renew.
    #[tokio::test]
    async fn test_connect_committed_across_flush_cannot_renew() {
        use crate::visareq_worker::race_gate;
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, make_test_oidc_config()).await;
        let cc = Arc::new(make_cc("test-vs"));
        let via: IpAddr = "fd5a:5052::3219".parse().unwrap();
        let iat1 = unix_now() - 120;
        let (parked, resume) = race_gate::arm(via, race_gate::Point::BeforeConnectAuthorization);
        let connect = tokio::spawn({
            let (asm, cc) = (asm.clone(), cc.clone());
            let mut claims = oidc_base_claims();
            claims["iat"] = json!(iat1);
            let req = make_connect_request(vec![oidc_blob(mint_signed(claims))], "c19.cn");
            async move { cc.authenticate_and_fetch(asm, req, &via).await }
        });
        completes_promptly(parked.notified()).await;
        race_gate::disarm(&via);
        flush_google(&asm).await;
        resume.notify_one();
        let authenticated = completes_promptly(connect)
            .await
            .unwrap()
            .expect("the connect authorizes");
        let actor = persist_connected_adapter(&asm, authenticated, &via).await;
        let addr = *actor.get_zpr_addr().unwrap();

        cc.reauthorize_actor(asm.clone(), addr, adapter_renewal(iat1), &via, None)
            .await
            .expect_err("a session established before the flush cannot renew");
        assert!(
            !asm.freshness.claims_are_fresh(&addr, "google"),
            "its claims are unknown"
        );
    }

    /// Behaviour 19 (login): a Zode's login validated before a flush and
    /// committed after it holds its claims unknown, and cannot renew.
    #[tokio::test]
    async fn test_login_committed_across_flush_cannot_renew() {
        let cn = "zode-322s.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        let nonce = mint_zode_nonce(&cc, addr);
        let blobs = zode_login_blobs(&privkey, cn, &nonce, oidc_base_claims());
        let (login, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;
        flush_google(&asm).await;
        resume.notify_one();
        completes_promptly(login)
            .await
            .unwrap()
            .expect("the login commits");

        let renewal = zode_renewal_blobs(&asm, addr, &privkey, cn).await;
        cc.reauthorize_actor(asm.clone(), addr, renewal, &addr, Some(ZODE_SESSION))
            .await
            .expect_err("a login established before the flush cannot renew");
        assert!(
            !asm.freshness.claims_are_fresh(&addr, "google"),
            "its claims are unknown"
        );
    }

    /// Behaviour 21: a logout landing while a renewal prepares wins. The
    /// renewal is refused, the session anchors go with the logout's write, and
    /// the session cannot renew afterwards.
    #[tokio::test]
    async fn test_logout_racing_a_renewal_leaves_no_anchors() {
        let cn = "zode-322u.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let cc = Arc::new(cc);
        let login = zode_login(&asm, &cc, addr, &privkey, cn).await;
        assert!(has_google_anchors(&login), "the login carries its anchors");
        let blobs = zode_renewal_blobs(&asm, addr, &privkey, cn).await;
        let AuthBlob::Oidc(token) = &blobs[1] else {
            panic!("the renewal's second blob is its OIDC blob");
        };
        let token = token.id_token.clone();
        let (renewal, resume) = park_reauth_before_enrichment(&asm, &cc, addr, blobs).await;
        let logout = completes_promptly(zode_logout(&asm, &cc, addr, &privkey, cn)).await;
        assert!(!has_google_claims(&logout) && !has_google_anchors(&logout));
        resume.notify_one();
        completes_promptly(renewal)
            .await
            .unwrap()
            .expect_err("the renewal over the logout is refused");
        let stored = stored_actor(&asm, addr).await;
        assert!(
            !has_google_claims(&stored) && !has_google_anchors(&stored),
            "the anchors never outlive the logout"
        );
        let retry = vec![
            make_fresh_ss_blob(&privkey, cn),
            AuthBlob::Oidc(oidc_raw_blob(token)),
        ];
        cc.reauthorize_actor(asm.clone(), addr, retry, &addr, Some(ZODE_SESSION))
            .await
            .expect_err("a logged-out session cannot renew");
    }

    /// Behaviour 22: freshness is kept in memory only, so the claims of an
    /// actor persisted before a restart are unknown: its session cannot
    /// renew.
    #[tokio::test]
    async fn test_renewal_after_a_restart_is_refused() {
        let (asm, cc, actor, via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        // What a restart loses.
        asm.freshness.forget(&addr);
        cc.reauthorize_actor(asm.clone(), addr, adapter_renewal(iat1), &via, None)
            .await
            .expect_err("claims from before a restart cannot renew");
    }

    /// Behaviour 23: two concurrent renewals with the same token: exactly one
    /// commits; the other finds its actor changed and is refused.
    #[tokio::test]
    async fn test_concurrent_renewals_with_one_token_commit_once() {
        use crate::visareq_worker::race_gate;
        let (asm, cc, actor, via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        let cc = Arc::new(cc);
        let token = mint_signed(renewal_claims(unix_now(), iat1));
        let blobs = || vec![AuthBlob::Oidc(oidc_raw_blob(token.clone()))];
        let (parked, resume) = race_gate::arm(addr, race_gate::Point::BeforeReauthEnrichment);
        let first = tokio::spawn({
            let (asm, cc, blobs) = (asm.clone(), cc.clone(), blobs());
            async move { cc.reauthorize_actor(asm, addr, blobs, &via, None).await }
        });
        completes_promptly(parked.notified()).await;
        race_gate::disarm(&addr);
        let second = cc
            .reauthorize_actor(asm.clone(), addr, blobs(), &via, None)
            .await;
        resume.notify_one();
        let first = completes_promptly(first).await.unwrap();
        assert_eq!(
            [first.is_ok(), second.is_ok()]
                .iter()
                .filter(|ok| **ok)
                .count(),
            1,
            "exactly one renewal commits"
        );
    }

    /// Behaviour 24: a renewal needs the session anchors on the actor, from
    /// the renewing provider and unexpired: an actor without them, with them
    /// sourced from another service, or with them expired, cannot renew.
    #[tokio::test]
    async fn test_renewal_needs_live_anchors_from_the_provider() {
        use crate::trusted_services::{session_auth_time_key, session_iat_key};
        /// Replace both anchors of the stored actor at `addr` with ones from
        /// `source` expiring at `expires`, of the session of [reauth_fixture].
        async fn set_anchors(
            asm: &Arc<Assembly>,
            addr: IpAddr,
            iat1: u64,
            source: &str,
            expires: SystemTime,
        ) {
            edit_stored(asm, addr, |a| {
                for key in [session_auth_time_key("google"), session_iat_key("google")] {
                    a.add_attribute(
                        AttributeSource::new(source)
                            .builder(key)
                            .expires(expires)
                            .value(iat1.to_string()),
                    )
                    .unwrap();
                }
            })
            .await;
        }
        let later = SystemTime::now() + Duration::from_secs(600);
        let past = SystemTime::now() - Duration::from_secs(1);

        let (asm, cc, actor, via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        edit_stored(&asm, addr, |a| {
            a.remove_attribute(&session_auth_time_key("google"));
            a.remove_attribute(&session_iat_key("google"));
        })
        .await;
        cc.reauthorize_actor(asm.clone(), addr, adapter_renewal(iat1), &via, None)
            .await
            .expect_err("no anchors: refused");

        let (asm, cc, actor, via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        set_anchors(&asm, addr, iat1, "files", later).await;
        cc.reauthorize_actor(asm.clone(), addr, adapter_renewal(iat1), &via, None)
            .await
            .expect_err("anchors from another source: refused");

        let (asm, cc, actor, via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        set_anchors(&asm, addr, iat1, "google", past).await;
        cc.reauthorize_actor(asm.clone(), addr, adapter_renewal(iat1), &via, None)
            .await
            .expect_err("expired anchors: refused");
    }

    /// zl-zipline#322 (local Codex review): the renewal is bound to the
    /// subject recorded in the session anchors, not to the mapped subject
    /// attribute, which enrichment from a queryable source may replace with the
    /// same value under its own source: such an actor still renews.
    #[tokio::test]
    async fn test_renewal_binds_to_the_session_subject_anchor() {
        let (asm, cc, actor, via, iat1) = reauth_fixture(120).await;
        let addr = *actor.get_zpr_addr().unwrap();
        edit_stored(&asm, addr, |a| {
            let sub = a.get_attribute("user.oidc-subject").cloned().unwrap();
            a.add_attribute(
                AttributeSource::new("files")
                    .builder(sub.get_key())
                    .expires(sub.get_expires())
                    .values(sub.get_value().to_vec()),
            )
            .unwrap();
        })
        .await;
        cc.reauthorize_actor(asm.clone(), addr, adapter_renewal(iat1), &via, None)
            .await
            .expect("the session's subject anchor binds the renewal");
    }

    /// Behaviour 25: the session anchors are attributes of the provider, not
    /// of the visa service, so a logout removes them with the user namespace.
    #[tokio::test]
    async fn test_logout_removes_the_session_anchors() {
        let cn = "zode-322v.zpr";
        let (asm, cc, addr, privkey) = zode_fixture(cn).await;
        let login = zode_login(&asm, &cc, addr, &privkey, cn).await;
        assert!(has_google_anchors(&login), "the login carries its anchors");
        assert!(
            login
                .attrs_iter()
                .filter(|a| a.get_key().starts_with("zpr.session_"))
                .all(|a| !survives_logout(a)),
            "the anchors do not survive a logout"
        );
        let logout = zode_logout(&asm, &cc, addr, &privkey, cn).await;
        assert!(!has_google_anchors(&logout), "the logout drops the anchors");
    }
}

/// Examples of who may join, as whom, and at which address (see `libeval/AGENTS.md`), and tests of the trusted code
/// beneath them.
#[cfg(test)]
pub(crate) mod join_spots {
    use super::tests::{
        gen_rsa_test_keypair, install_bootstrap_policy, install_oidc_policy, make_cc,
        make_connect_request, make_policy_with_node_join_policy, make_valid_ss_blob, mint_signed,
        oidc_base_claims, oidc_blob, sign_node_challenge, unix_now,
    };
    use super::*;
    use vstd::pervasive::runtime_assert;

    verus! {

    const DEVICE: &'static str = "test-adapter.zpr";

    // TRUSTED: test fixture; an actor with this role and CN, and this address if one is given.
    #[verifier::external_body]
    pub(crate) fn actor_of(node: bool, cn: &str, addr: Option<IpAddr>) -> (actor: Actor)
        ensures
            is_node_actor(attrs(actor)) == node,
            actor_cn(attrs(actor)) == Some(cn@),
            cached_addr(actor) == addr,
    {
        let mut actor = Actor::new();
        actor.add_attribute(stamp(key::ROLE, if node { "node" } else { "adapter" })).unwrap();
        actor.add_attribute(stamp(key::CN, cn)).unwrap();
        if let Some(addr) = addr {
            actor.add_attribute(address_claim(&addr)).unwrap();
        }
        actor
    }

    // TRUSTED: test fixture; `actor` as policy approves it, with nothing fetched.
    #[verifier::external_body]
    pub(crate) fn approved_as(actor: Actor) -> (approved: Approved)
        ensures approved.actor == actor,
    {
        Approved { actor, addr_source: "static", enrichment: Enrichment::default() }
    }

    // TRUSTED: test fixture; the address with this text.
    #[verifier::external_body]
    pub(crate) fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    // TRUSTED: test fixture; the service's pools.
    #[verifier::external_body]
    fn pool() -> NetMgr {
        NetMgr::new_v6().unwrap()
    }

    // TRUSTED: test fixture; a time `secs` whole seconds after the epoch.
    #[verifier::external_body]
    fn at(secs: u32) -> (time: SystemTime)
        ensures epoch_secs(instant(time)) == secs,
    {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs.into())
    }

    // TRUSTED: test fixture.
    #[verifier::external_body]
    fn control() -> ConnectionControl {
        make_cc("test-vs")
    }

    // TRUSTED: test fixture; a policy without any key.
    #[verifier::external_body]
    fn no_keys() -> Policy {
        Policy::new_empty()
    }

    // TRUSTED: test fixture; an unsigned blob with this CN and timestamp.
    #[verifier::external_body]
    fn unsigned(cn: &str, timestamp: u64) -> (blob: SelfSignedBlob)
        ensures blob.cn@ == cn@, blob.timestamp == timestamp,
    {
        signed_blob(cn, b"challenge", timestamp, b"nothing")
    }

    // TRUSTED: test fixture; a service with a policy that has the key of the device `cn`, and `count` blobs signed with it.
    #[verifier::external_body]
    async fn device_login(cn: &'static str, count: usize) -> (login: (Arc<Assembly>, ConnectRequest))
        ensures
            login.1.blobs@.len() == count,
            forall|i: int| 0 <= i < count ==> ((#[trigger] login.1.blobs@[i]) matches AuthBlob::SS(blob) && blob.cn@ == cn@),
    {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let (private, public) = gen_rsa_test_keypair();
        install_bootstrap_policy(&asm, cn, &public).await;
        let blobs = (0..count).map(|_| make_valid_ss_blob(&private, cn)).collect();
        (asm, make_connect_request(blobs, cn))
    }

    // TRUSTED: test fixture; a service whose policy has an identity provider, and a login there by a peer that claims the
    // CN of [DEVICE] besides.
    #[verifier::external_body]
    async fn user_login() -> (login: (Arc<Assembly>, ConnectRequest))
        ensures login.1.blobs@.len() == 1, login.1.blobs@[0] is Oidc,
    {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        install_oidc_policy(&asm, crate::test_helpers::make_test_oidc_config()).await;
        (asm, make_connect_request(vec![oidc_blob(mint_signed(oidc_base_claims()))], DEVICE))
    }

    // TRUSTED: test fixture; authenticates [DEVICE] as a node, with a policy that has its key and makes it one.
    #[verifier::external_body]
    async fn node_login() -> (login: (Arc<Assembly>, u64, Vec<u8>)) {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let (private, public) = gen_rsa_test_keypair();
        asm.policy_mgr
            .update_policy_from_container_bytes(make_policy_with_node_join_policy(DEVICE, &public))
            .await
            .unwrap();
        let timestamp = unix_now();
        let signature = sign_node_challenge(&private, timestamp, DEVICE, b"challenge");
        (asm, timestamp, signature)
    }

    // ---- At which address ----

    /// What `actor` gets if `holder` is at the address it carries, and the visa service at `vs_addr`.
    fn assigned(actor: &Actor, holder: Option<&Actor>, renewal_of: Option<IpAddr>, vs_addr: IpAddr) -> (result: Result<AddrAssignment, ServiceError>)
        ensures
            result matches Ok(AddrAssignment::Carried(addr)) ==> cached_addr(*actor) == Some(addr),
            result matches Ok(AddrAssignment::Pool(role)) ==> cached_addr(*actor) is None
                && role == if is_node_actor(attrs(*actor)) { Role::Node } else { Role::Adapter },
            cached_addr(*actor) is None ==> result is Ok,
            cached_addr(*actor) matches Some(addr) ==> result is Ok == may_have(
                *actor, addr, AddrClaim { endpoint_cn: "cn", source: "static", renewal_of, holder }, vs_addr),
    {
        let claim = AddrClaim { endpoint_cn: "cn", source: "static", renewal_of, holder };
        assign_address(actor, &claim, vs_addr, &pool())
    }

    /// pdd_spot: a node gets back the address its own live record holds, and an actor whose session is proven keeps its
    /// address whoever holds it.
    #[test]
    fn spot_returning_actor_keeps_its_address() {
        let (addr, vs_addr) = (address("fd5a:5052::7"), address("127.0.0.1"));
        let node = actor_of(true, "node.zpr", Some(addr));
        runtime_assert(assigned(&node, Some(&node), None, vs_addr).is_ok());
        let other = actor_of(false, "other.zpr", Some(addr));
        runtime_assert(assigned(&other, Some(&node), Some(addr), vs_addr).is_ok());
    }

    /// pdd_spot: an adapter doesn't get the address of a live actor, even one with its CN. Nor does a node with another
    /// CN, or anybody else that of the visa service.
    #[test]
    fn spot_live_address_is_refused() {
        proof { reveal_strlit("a.zpr"); reveal_strlit("node.zpr"); reveal_strlit("vs.zpr"); }
        let (addr, vs_addr) = (address("fd5a:5052::7"), address("127.0.0.1"));
        let adapter = actor_of(false, "a.zpr", Some(addr));
        runtime_assert(assigned(&adapter, Some(&adapter), None, vs_addr).is_err());
        let (node, other) = (actor_of(true, "a.zpr", Some(addr)), actor_of(true, "node.zpr", Some(addr)));
        runtime_assert(assigned(&node, Some(&other), None, vs_addr).is_err());
        let (vs, thief) = (actor_of(false, config::VS_CN, Some(vs_addr)), actor_of(false, "a.zpr", Some(vs_addr)));
        runtime_assert(assigned(&thief, Some(&vs), None, vs_addr).is_err());
        runtime_assert(assigned(&thief, None, None, vs_addr).is_err());
        runtime_assert(assigned(&vs, Some(&vs), None, vs_addr).is_ok());
    }

    /// pdd_refute: having the same CN doesn't let an adapter take a live actor's address.
    #[cfg(pdd_refute = "same_cn_takes_address")]
    #[test]
    fn refute_same_cn_takes_address() {
        let adapter = actor_of(false, "a.zpr", Some(address("fd5a:5052::7")));
        runtime_assert(assigned(&adapter, Some(&adapter), None, address("127.0.0.1")).is_ok()); // must fail: same_cn_takes_address
    }

    /// pdd_refute: the visa service's address isn't free to others while nobody holds it.
    #[cfg(pdd_refute = "vs_address_is_free")]
    #[test]
    fn refute_vs_address_is_free() {
        let vs_addr = address("127.0.0.1");
        let thief = actor_of(false, "a.zpr", Some(vs_addr));
        proof { reveal_strlit("a.zpr"); reveal_strlit("vs.zpr"); }
        runtime_assert(assigned(&thief, None, None, vs_addr).is_ok()); // must fail: vs_address_is_free
    }

    /// pdd_spot: an actor without an address gets one from the pool for its own role.
    #[test]
    fn spot_pool_for_its_role() {
        let vs_addr = address("fd5a:5052::1");
        let (node, adapter) = (actor_of(true, "a.zpr", None), actor_of(false, "a.zpr", None));
        runtime_assert(matches!(assigned(&node, None, None, vs_addr), Ok(AddrAssignment::Pool(Role::Node))));
        runtime_assert(matches!(assigned(&adapter, None, None, vs_addr), Ok(AddrAssignment::Pool(Role::Adapter))));
    }

    /// pdd_refute: an adapter gets no address from the nodes' pool.
    #[cfg(pdd_refute = "adapter_in_node_pool")]
    #[test]
    fn refute_adapter_in_node_pool() {
        let vs_addr = address("fd5a:5052::1");
        let adapter = actor_of(false, "a.zpr", None);
        runtime_assert(matches!(assigned(&adapter, None, None, vs_addr), Ok(AddrAssignment::Pool(Role::Node)))); // must fail: adapter_in_node_pool
    }

    /// The claims `first` and `second` of a granted address.
    fn grants(first: &str, second: &str) -> (claims: [Attribute; 2])
        ensures
            attr_key(claims@[0]) == key::DEVICE_ZPR_ADDR@, is_only_value(claims@[0], first@),
            attr_key(claims@[1]) == key::DEVICE_ZPR_ADDR@, is_only_value(claims@[1], second@),
    {
        [stamp(key::DEVICE_ZPR_ADDR, first), stamp(key::DEVICE_ZPR_ADDR, second)]
    }

    /// pdd_spot: two grants of different addresses are refused; a grant is never overlooked.
    #[test]
    fn spot_grants_must_agree() {
        proof { reveal_strlit("fd5a:5052::7"); reveal_strlit("fd5a:5052::77"); }
        let claims = grants("fd5a:5052::7", "fd5a:5052::77");
        let ghost seen = claims@;
        let differ = granted_address(claims.as_slice(), "cn");
        proof {
            assert(seen.contains(seen[0]) && seen.contains(seen[1]));
            assert forall|text: Seq<char>| !#[trigger] grants_only(seen, text) by {
                assert(grants_only(seen, text) ==> attr_values(seen[0])[0]@ == text && attr_values(seen[1])[0]@ == text);
            }
        }
        runtime_assert(differ.is_err());
        let claims = grants("fd5a:5052::7", "fd5a:5052::7");
        let agree = granted_address(claims.as_slice(), "cn");
        proof { assert(claims@.contains(claims@[0])); }
        runtime_assert(!matches!(agree, Ok(None)));
    }

    /// pdd_refute: no grant wins over one that disagrees with it.
    #[cfg(pdd_refute = "one_grant_wins")]
    #[test]
    fn refute_one_grant_wins() {
        proof { reveal_strlit("fd5a:5052::7"); reveal_strlit("fd5a:5052::77"); }
        let claims = grants("fd5a:5052::7", "fd5a:5052::77");
        runtime_assert(granted_address(claims.as_slice(), "cn").is_ok()); // must fail: one_grant_wins
    }

    // ---- As whom ----

    /// pdd_spot: a blob signed 181 seconds before or after now proves nothing, nor does one for another CN than claimed.
    #[test]
    fn spot_stale_or_foreign_blob_is_refused() {
        proof { reveal_strlit("a.zpr"); reveal_strlit("node.zpr"); }
        let (cc, policy) = (control(), no_keys());
        let claims = [stamp(key::CN, "a.zpr")];
        for_time(&cc, &policy, claims.as_slice(), 819);
        for_time(&cc, &policy, claims.as_slice(), 1181);
        let foreign = cc.authenticate_ss_blob_at(&policy, &unsigned("node.zpr", 1000), claims.as_slice(), at(1000));
        runtime_assert(foreign.is_err());
    }

    /// A blob of second 1000 is refused at second `now`, more than 180 seconds away.
    fn for_time(cc: &ConnectionControl, policy: &Policy, claims: &[Attribute], now: u32)
        requires now < 820 || now > 1180,
    {
        runtime_assert(cc.authenticate_ss_blob_at(policy, &unsigned("a.zpr", 1000), claims, at(now)).is_err());
    }

    /// pdd_refute: a blob signed 181 seconds ago isn't accepted.
    #[cfg(pdd_refute = "stale_blob_accepted")]
    #[test]
    fn refute_stale_blob_accepted() {
        let claims = [stamp(key::CN, "a.zpr")];
        let result = control().authenticate_ss_blob_at(&no_keys(), &unsigned("a.zpr", 1000), claims.as_slice(), at(1181));
        runtime_assert(result.is_ok()); // must fail: stale_blob_accepted
    }

    /// pdd_refute: a blob doesn't prove another CN than the peer claims.
    #[cfg(pdd_refute = "foreign_cn_accepted")]
    #[test]
    fn refute_foreign_cn_accepted() {
        proof { reveal_strlit("a.zpr"); reveal_strlit("node.zpr"); }
        let claims = [stamp(key::CN, "a.zpr")];
        let result = control().authenticate_ss_blob_at(&no_keys(), &unsigned("node.zpr", 1000), claims.as_slice(), at(1000));
        runtime_assert(result.is_ok()); // must fail: foreign_cn_accepted
    }

    // ---- Who may join ----

    /// pdd_spot: a device that logs in is exactly the one its blob proves. Tells if it could join.
    async fn spot_device_is_who_it_proves(via: IpAddr) -> bool {
        let login = device_login(DEVICE, 1).await;
        let ghost first = login.1.blobs@[0];
        match control().approve_adapter_or_node(login.0, login.1, &via).await {
            Ok(approved) => {
                let actor = approved.actor;
                proof { assert(first is SS); }
                runtime_assert(has_cn(&actor, DEVICE));
                runtime_assert(actor.get_attribute(key::DEVICE_AUTHORITY).is_some());
                true
            },
            Err(_) => false,
        }
    }

    /// pdd_refute: a device doesn't join under another CN than it proves.
    #[cfg(pdd_refute = "device_is_another")]
    async fn refute_device_is_another() {
        proof { reveal_strlit("test-adapter.zpr"); reveal_strlit("vs.zpr"); }
        let login = device_login(DEVICE, 1).await;
        let ghost first = login.1.blobs@[0];
        if let Ok(Approved { actor, .. }) = control().approve_adapter_or_node(login.0, login.1, &address("fd5a:5052::1")).await {
            proof { assert(first is SS); }
            runtime_assert(has_cn(&actor, config::VS_CN)); // must fail: device_is_another
        }
    }

    /// pdd_spot: the visa service's own adapter joins at the visa service's address. Tells if it could join.
    async fn spot_visa_service_at_its_address(via: IpAddr) -> bool {
        let login = device_login(config::VS_CN, 1).await;
        let ghost first = login.1.blobs@[0];
        match control().approve_adapter_or_node(login.0, login.1, &via).await {
            Ok(approved) => {
                let actor = approved.actor;
                proof { assert(first is SS); }
                runtime_assert(actor.get_zpr_addr().is_some());
                proof { assert(own_address(cached_addr(actor)->0)); }
                true
            },
            Err(_) => false,
        }
    }

    /// pdd_refute: the visa service's own adapter doesn't join without an address.
    #[cfg(pdd_refute = "visa_service_unplaced")]
    async fn refute_visa_service_unplaced() {
        let login = device_login(config::VS_CN, 1).await;
        let ghost first = login.1.blobs@[0];
        if let Ok(Approved { actor, .. }) = control().approve_adapter_or_node(login.0, login.1, &address("fd5a:5052::1")).await {
            proof { assert(first is SS); }
            runtime_assert(actor.get_zpr_addr().is_none()); // must fail: visa_service_unplaced
        }
    }

    /// pdd_spot: a user that logs in without a device has no CN, though it claims one, nor a device authority. Tells if
    /// it could join.
    async fn spot_user_gets_no_claimed_cn(via: IpAddr) -> bool {
        let login = user_login().await;
        match control().approve_adapter_or_node(login.0, login.1, &via).await {
            Ok(approved) => {
                let actor = approved.actor;
                runtime_assert(actor.get_attribute(key::CN).is_none());
                runtime_assert(actor.get_attribute(key::DEVICE_AUTHORITY).is_none());
                true
            },
            Err(_) => false,
        }
    }

    /// pdd_refute: a user doesn't get the CN it only claims.
    #[cfg(pdd_refute = "claimed_cn_kept")]
    async fn refute_claimed_cn_kept() {
        let login = user_login().await;
        if let Ok(Approved { actor, .. }) = control().approve_adapter_or_node(login.0, login.1, &address("fd5a:5052::1")).await {
            runtime_assert(actor.get_attribute(key::CN).is_some()); // must fail: claimed_cn_kept
        }
    }

    /// pdd_spot: nobody joins without a blob, or with two for the device.
    async fn spot_one_blob_for_the_device(via: IpAddr) {
        let none = device_login(DEVICE, 0).await;
        runtime_assert(control().approve_adapter_or_node(none.0, none.1, &via).await.is_err());
        let twice = device_login(DEVICE, 2).await;
        proof { assert(twice.1.blobs@[0] is SS && twice.1.blobs@[1] is SS); }
        runtime_assert(control().approve_adapter_or_node(twice.0, twice.1, &via).await.is_err());
    }

    /// pdd_refute: two blobs for the device aren't accepted.
    #[cfg(pdd_refute = "two_device_blobs")]
    async fn refute_two_device_blobs() {
        let twice = device_login(DEVICE, 2).await;
        proof { assert(twice.1.blobs@[0] is SS && twice.1.blobs@[1] is SS); }
        let actor = control().approve_adapter_or_node(twice.0, twice.1, &address("fd5a:5052::1")).await;
        runtime_assert(actor.is_ok()); // must fail: two_device_blobs
    }

    /// pdd_spot: what [may_join] says, each clause spelled out. Tells if the device could join.
    async fn spot_every_clause_of_joining(via: IpAddr) -> bool {
        let login = device_login(DEVICE, 1).await;
        let ghost blobs = login.1.blobs@;
        match control().approve_adapter_or_node(login.0, login.1, &via).await {
            Ok(approved) => {
                let _actor = approved.actor;
                proof {
                    assert(blobs[0] is SS);
                    let held = attrs(_actor);
                    let asserted = choose|asserted: Seq<Attribute>| #[trigger] may_join(_actor, blobs, asserted);
                    let (snapshot, admitted, authenticated) = choose|snapshot: PolicySnapshot, admitted: Actor, authenticated: Seq<Attribute>| {
                        &&& in_force(snapshot_policy(snapshot))
                        &&& #[trigger] rightly_identified(_actor, snapshot, blobs)
                        &&& forall|i: int| 0 <= i < authenticated.len() ==>
                            claim_authenticated(snapshot, blobs, #[trigger] authenticated[i])
                        &&& #[trigger] rightly_admitted(admitted, snapshot, authenticated, asserted)
                        &&& is_stamped(_actor, admitted)
                    };
                    let policy = snapshot_policy(snapshot);
                    assert(in_force(policy));
                    // Its blob: signed by the key of its CN, not long ago, and that key isn't revoked.
                    match blobs[0] {
                        AuthBlob::SS(blob) => {
                            assert(blob_proven(snapshot, blobs[0]));
                            assert(not_denylisted(blob.cn@));
                            assert(exists|now: int| #[trigger] clock_read(now) && bootstrap_signed(policy, blob)
                                && -180 <= epoch_secs(now) - blob.timestamp <= 180);
                        },
                        _ => {},
                    }
                    // A user authority could only come from a service that was asked: it showed no login.
                    assert(held.contains_key(key::USER_AUTHORITY@) ==>
                        queried_service(snapshot, attr_source(held[key::USER_AUTHORITY@])));
                    // What policy judged: only what the blob proves, or the visa service saw itself.
                    assert(forall|i: int| 0 <= i < authenticated.len() ==> attr_source(#[trigger] authenticated[i]) == "zpr"@ && {
                        let k = attr_key(authenticated[i]);
                        k == key::CONNECT_VIA@ || k == key::SUBSTRATE_ADDR@ || k == key::A2A_DH_PUBKEY@
                            || k == key::DEVICE_AUTHORITY@ || k == key::CN@
                    }) by {
                        assert forall|i: int| 0 <= i < authenticated.len() implies attr_source(#[trigger] authenticated[i]) == "zpr"@ && {
                            let k = attr_key(authenticated[i]);
                            k == key::CONNECT_VIA@ || k == key::SUBSTRATE_ADDR@ || k == key::A2A_DH_PUBKEY@
                                || k == key::DEVICE_AUTHORITY@ || k == key::CN@
                        } by { assert(claim_authenticated(snapshot, blobs, authenticated[i])); }
                    }
                    // The token is all that was added since policy admitted it, and identifies it first.
                    assert(held.remove("zpr.vs.bootstrap.ident"@) == attrs(admitted).remove("zpr.vs.bootstrap.ident"@));
                    assert(held.contains_key("zpr.vs.bootstrap.ident"@));
                    assert(identity_keys(_actor) == seq!["zpr.vs.bootstrap.ident"@] + identity_keys(admitted));
                    assert(cached_addr(_actor) == cached_addr(admitted));
                    let (approved, config, vended, own, now) = choose|approved: Actor, config: Attribute, vended: Seq<Attribute>, own: Seq<Attribute>, now: int|
                        #[trigger] admitted_with(admitted, snapshot, authenticated, asserted, approved, config, vended, own, now);
                    lemma_admission_spelled_out(admitted, snapshot, authenticated, asserted, approved, config, vended, own, now);
                }
                true
            },
            Err(_) => false,
        }
    }

    /// What [admitted_with] says, each clause spelled out.
    proof fn lemma_admission_spelled_out(
        actor: Actor, snapshot: PolicySnapshot, authenticated: Seq<Attribute>, asserted: Seq<Attribute>,
        approved: Actor, config: Attribute, vended: Seq<Attribute>, own: Seq<Attribute>, now: int,
    )
        requires admitted_with(actor, snapshot, authenticated, asserted, approved, config, vended, own, now),
        ensures
            // The policy's version is one of the claims, and every service that had to be asked answered for them.
            attr_key(config) == "zpr.config_id"@ && attr_source(config) == "zpr"@ && attr_values(config).len() == 1
                && is_number_text(match policy_version(snapshot_policy(snapshot)) { Some(version) => version, None => 0 },
                    attr_values(config)[0]@),
            vended_for(snapshot, anchors_among(snapshot, authenticated.push(config)), vended),
            // No service proves a device, or vouches for a user in another's name.
            forall|c: Attribute| #[trigger] vended.contains(c) ==> attr_key(c) != "device.zpr.adapter.cn"@
                && attr_key(c) != "device.zpr.authority"@
                && (attr_key(c) == "user.zpr.authority"@ ==> queried_service(snapshot, attr_source(c))),
            // The visa service gets its own address, and nobody else does.
            ({
                let known = anchors_among(snapshot, authenticated.push(config)) + vended;
                &&& !claims_vs(known) ==> own.len() == 0
                &&& claims_vs(known) && !claims_key(known, "zpr.addr"@) ==> own.len() == 1
                    && attr_key(own[0]) == "zpr.addr"@
                    && (address_in(first_text(own[0])) matches Some(addr) && own_address(addr))
            }),
            // Policy approved these claims at a time read then, seeing of the asserted ones only addresses.
            clock_read(now),
            rightly_approved(approved, snapshot_policy(snapshot),
                anchors_among(snapshot, authenticated.push(config)) + vended + own, addresses_among(asserted), now),
            // Without a grant it has the address policy gave it. With one, it has that, and no other was set.
            ({
                let claims = anchors_among(snapshot, authenticated.push(config)) + vended + own;
                &&& !claims_key(claims, "device.zpr_addr"@) ==> attrs(actor) == attrs(approved)
                &&& claims_key(claims, "device.zpr_addr"@) ==> exists|text: Seq<char>| #[trigger] grants_only(claims, text)
                    && cached_addr(actor) == address_in(text) && address_in(text) is Some
                    && (cached_addr(approved) is None || cached_addr(approved) == address_in(text))
                    && attrs(actor).remove("zpr.addr"@) == attrs(approved).remove("zpr.addr"@)
            }),
            address_agrees(actor),
            // Its authorities identify it, after what identified it before.
            identity_keys(approved).is_prefix_of(identity_keys(actor)),
            attrs(actor).contains_key("device.zpr.authority"@) ==> identity_keys(actor).contains("device.zpr.authority"@),
            attrs(actor).contains_key("user.zpr.authority"@) ==> identity_keys(actor).contains("user.zpr.authority"@),
    {
        assert(vended_for(snapshot, anchors_among(snapshot, authenticated.push(config)), vended));
        assert forall|c: Attribute| #[trigger] vended.contains(c) implies attr_key(c) != key::CN@
            && attr_key(c) != key::DEVICE_AUTHORITY@
            && (attr_key(c) == key::USER_AUTHORITY@ ==> queried_service(snapshot, attr_source(c))) by {
            assert(may_vend(snapshot, c));
        }
        assert(attrs(actor).remove(key::ZPR_ADDR@).remove(key::ZPR_ADDR@) =~= attrs(actor).remove(key::ZPR_ADDR@));
    }

    /// The claims that trusted services are asked about.
    spec fn anchors_among(snapshot: PolicySnapshot, claims: Seq<Attribute>) -> Seq<Attribute> {
        claims.filter(|c: Attribute| is_anchor_claim(snapshot, c))
    }

    /// pdd_spot: a node that authenticates is the one its signature proves, and a node. Tells if it got in.
    async fn spot_node_is_who_it_proves(addr: IpAddr) -> bool {
        let (asm, timestamp, signature) = node_login().await;
        let challenge = [b'c', b'h', b'a', b'l', b'l', b'e', b'n', b'g', b'e'];
        match control().authenticate_node(asm, challenge.as_slice(), timestamp, DEVICE, signature.as_slice(), addr, None).await {
            Ok(approved) => {
                proof {
                    let (blob, asserted) = choose|blob: SelfSignedBlob, asserted: Seq<Attribute>|
                        is_blob_of(blob, DEVICE@, challenge@, timestamp, signature@)
                        && #[trigger] may_join(approved.actor, seq![AuthBlob::SS(blob)], asserted);
                    let blobs = seq![AuthBlob::SS(blob)];
                    assert(blobs[0] == AuthBlob::SS(blob));
                    // What was signed is what the node presented, each part of it.
                    assert(blob.cn@ == DEVICE@ && blob.challenge@ == challenge@);
                    assert(blob.timestamp == timestamp && blob.signature@ == signature@);
                    // So it is the presented timestamp that is not long ago.
                    let snapshot = choose|snapshot: PolicySnapshot| #[trigger] rightly_identified(approved.actor, snapshot, blobs);
                    assert(blob_proven(snapshot, blobs[0]));
                    assert(exists|now: int| #[trigger] clock_read(now) && -180 <= epoch_secs(now) - timestamp <= 180);
                }
                runtime_assert(approved.actor.is_node());
                runtime_assert(has_cn(&approved.actor, DEVICE));
                true
            },
            Err(_) => false,
        }
    }

    /// pdd_refute: a node's blob doesn't have another timestamp than the node presented.
    #[cfg(pdd_refute = "another_timestamp")]
    #[test]
    fn refute_another_timestamp() {
        let bytes = [1u8, 2];
        let blob = signed_blob(DEVICE, bytes.as_slice(), 1000, bytes.as_slice());
        runtime_assert(blob.timestamp == 1001); // must fail: another_timestamp
    }

    // TRUSTED: test fixture; a policy of version 7.
    #[verifier::external_body]
    fn seventh() -> (policy: Arc<Policy>)
        ensures policy_version(*policy) == Some(7u64),
    {
        let container = crate::assembly::tests::make_policy("2024-01-01T00:00:00Z", 7, None);
        let loaded = crate::loaded_policy::LoadedPolicy::from_container(container.into(), &config::POLICY_MIN_VERSION).unwrap();
        loaded.policy()
    }

    /// pdd_spot: the version claim has one value, the policy's version.
    #[test]
    fn spot_version_claim() {
        let claim = version_claim(&seventh());
        runtime_assert(claim.get_value().len() == 1);
        proof { assert(is_number_text(7, attr_values(claim)[0]@)); }
    }

    /// pdd_refute: a policy that has a version isn't recorded as version 0.
    #[cfg(pdd_refute = "version_is_zero")]
    #[test]
    fn refute_version_is_zero() {
        runtime_assert(version_claim(&seventh()).is_single_value("0")); // must fail: version_is_zero
    }

    /// pdd_refute: what this path lets in is no adapter.
    #[cfg(pdd_refute = "adapter_as_node")]
    async fn refute_adapter_as_node() {
        let (asm, timestamp, signature) = node_login().await;
        let challenge = [b'c', b'h', b'a', b'l', b'l', b'e', b'n', b'g', b'e'];
        let addr = address("fd5a:5052::1");
        if let Ok(approved) = control().authenticate_node(asm, challenge.as_slice(), timestamp, DEVICE, signature.as_slice(), addr, None).await {
            runtime_assert(!approved.actor.is_node()); // must fail: adapter_as_node
        }
    }


    // ---- Renewals ----

    // TRUSTED: test fixture; a node at this address, in this session of the VS-API.
    #[verifier::external_body]
    fn node_in_session(addr: IpAddr, session: &str) -> (actor: Actor)
        ensures
            is_node_actor(attrs(actor)), cached_addr(actor) == Some(addr),
            holds_only(attrs(actor), key::SESSION@, session@),
    {
        let mut actor = actor_of(true, "node.zpr", Some(addr));
        actor.add_attribute(stamp(key::SESSION, session)).unwrap();
        actor
    }

    // TRUSTED: test fixture; an adapter that docks at the node `via`.
    #[verifier::external_body]
    fn docked_adapter(cn: &str, via: IpAddr) -> (actor: Actor)
        ensures
            !is_node_actor(attrs(actor)), actor_cn(attrs(actor)) == Some(cn@),
            attrs(actor).contains_key(key::CONNECT_VIA@), address_in(first_text(attrs(actor)[key::CONNECT_VIA@])) == Some(via),
    {
        let mut actor = actor_of(false, cn, None);
        actor.add_attribute(stamp(key::CONNECT_VIA, &via.to_string())).unwrap();
        actor
    }

    // TRUSTED: test fixture; a service without a policy, and what a request reads there.
    #[verifier::external_body]
    async fn empty_service() -> (Arc<Assembly>, PolicySnapshot) {
        let asm = Arc::new(crate::assembly::tests::new_assembly_for_tests(None).await);
        let psnap = asm.policy_mgr.get_current_snapshot();
        (asm, psnap)
    }

    // TRUSTED: test fixture; two different addresses.
    #[verifier::external_body]
    fn two_addresses() -> (pair: (IpAddr, IpAddr))
        ensures pair.0 != pair.1,
    {
        (address("fd5a:5052::7"), address("fd5a:5052::8"))
    }

    /// pdd_spot: a node renews its own actor only from its current session, and nobody renews an adapter of another node.
    async fn spot_who_may_ask() {
        proof { reveal_strlit("7"); reveal_strlit("8"); assert("7"@[0] != "8"@[0]); }
        let (cc, (asm, psnap), (here, there)) = (control(), empty_service().await, two_addresses());
        let node = node_in_session(here, "7");
        let blob = unsigned("node.zpr", 1000);
        let mut nonce = None;
        let stale = cc.prove_renewal(&asm, &psnap, &node, &here, &here, Some("8"), Some(&blob), None, &mut nonce).await;
        runtime_assert(stale.is_err());
        let no_session = cc.prove_renewal(&asm, &psnap, &node, &here, &here, None, Some(&blob), None, &mut nonce).await;
        runtime_assert(no_session.is_err());
        let adapter = docked_adapter("a.zpr", here);
        let elsewhere = cc.prove_renewal(&asm, &psnap, &adapter, &here, &there, Some("7"), Some(&blob), None, &mut nonce).await;
        runtime_assert(elsewhere.is_err());
    }

    /// pdd_refute: a node doesn't renew its actor from a session that ended.
    #[cfg(pdd_refute = "old_session_renews")]
    async fn refute_old_session_renews() {
        proof { reveal_strlit("7"); reveal_strlit("8"); assert("7"@[0] != "8"@[0]); }
        let (cc, (asm, psnap), (here, _)) = (control(), empty_service().await, two_addresses());
        let node = node_in_session(here, "7");
        let blob = unsigned("node.zpr", 1000);
        let mut nonce = None;
        let stale = cc.prove_renewal(&asm, &psnap, &node, &here, &here, Some("8"), Some(&blob), None, &mut nonce).await;
        runtime_assert(stale.is_ok()); // must fail: old_session_renews
    }

    /// pdd_spot: another device's blob renews nothing.
    async fn spot_device_renews_only_itself() {
        proof { reveal_strlit("a.zpr"); reveal_strlit("node.zpr"); }
        let (cc, (asm, psnap)) = (control(), empty_service().await);
        let actor = actor_of(false, "a.zpr", None);
        runtime_assert(cc.reauthenticate_ss_blob(&asm, &psnap, &actor, &unsigned("node.zpr", 1000)).is_err());
    }

    /// pdd_refute: another device's blob doesn't renew the actor.
    #[cfg(pdd_refute = "foreign_blob_renews")]
    async fn refute_foreign_blob_renews() {
        proof { reveal_strlit("a.zpr"); reveal_strlit("node.zpr"); }
        let (cc, (asm, psnap)) = (control(), empty_service().await);
        let actor = actor_of(false, "a.zpr", None);
        runtime_assert(cc.reauthenticate_ss_blob(&asm, &psnap, &actor, &unsigned("node.zpr", 1000)).is_ok()); // must fail: foreign_blob_renews
    }

    /// pdd_spot: a request without a blob, or with two for the device, is refused.
    #[test]
    fn spot_one_blob_of_a_kind() {
        runtime_assert(blobs_by_namespace(Vec::new()).is_err());
        let blobs = vec![AuthBlob::SS(unsigned("a.zpr", 1000)), AuthBlob::SS(unsigned("a.zpr", 1000))];
        let ghost given = blobs@;
        proof { assert forall|b: AuthBlob| #[trigger] given.contains(b) implies b is SS by {} }
        runtime_assert(blobs_by_namespace(blobs).is_err());
    }

    /// pdd_refute: a second blob for the device isn't dropped.
    #[cfg(pdd_refute = "second_device_blob_dropped")]
    #[test]
    fn refute_second_device_blob_dropped() {
        let blobs = vec![AuthBlob::SS(unsigned("a.zpr", 1000)), AuthBlob::SS(unsigned("a.zpr", 1000))];
        runtime_assert(blobs_by_namespace(blobs).is_ok()); // must fail: second_device_blob_dropped
    }

    /// pdd_spot: only a node, on its own actor, may add or drop a user, and never without its device's blob.
    #[test]
    fn spot_who_changes_the_user() {
        // An adapter with a device adds a user, and drops one.
        let (added, dropped) = (
            classify_user_namespace_change(true, true, true, false, false, false, false),
            classify_user_namespace_change(true, false, true, true, true, false, false),
        );
        proof {
            assert(added matches Some(change) ==> change is Keep || change is Gain || change is Drop);
            assert(dropped matches Some(change) ==> change is Keep || change is Gain || change is Drop);
        }
        runtime_assert(added.is_none() && dropped.is_none());
        // A node does, for itself.
        runtime_assert(matches!(classify_user_namespace_change(true, true, true, false, false, false, true), Some(UserNamespaceChange::Gain)));
        runtime_assert(matches!(classify_user_namespace_change(true, false, true, true, true, false, true), Some(UserNamespaceChange::Drop)));
        // Not without its device's blob, and not while another user is logged in: that is a renewal.
        runtime_assert(classify_user_namespace_change(false, true, true, false, false, false, true).is_none());
        runtime_assert(matches!(classify_user_namespace_change(true, true, true, true, true, false, true), Some(UserNamespaceChange::Keep)));
    }

    /// pdd_refute: an adapter can't log a user in by a renewal.
    #[cfg(pdd_refute = "adapter_gains_user")]
    #[test]
    fn refute_adapter_gains_user() {
        let change = classify_user_namespace_change(true, true, true, false, false, false, false);
        runtime_assert(matches!(change, Some(UserNamespaceChange::Gain))); // must fail: adapter_gains_user
    }

    // TRUSTED: test fixture; a provider's lifetime of an hour.
    #[verifier::external_body]
    fn an_hour() -> Duration {
        Duration::from_secs(3600)
    }

    /// pdd_spot: a renewal never outlives the login's ceiling.
    #[test]
    fn spot_ceiling_holds() {
        let (minted, ceiling) = (at(1000), at(1001));
        let end = compute_authority_expiry(minted, Some(ceiling), an_hour());
        runtime_assert(end <= ceiling);
    }

    /// pdd_refute: a renewal ends before the ceiling only if its lifetime does.
    #[cfg(pdd_refute = "renewal_past_ceiling")]
    #[test]
    fn refute_renewal_past_ceiling() {
        let (minted, ceiling) = (at(1000), at(1001));
        let end = compute_authority_expiry(minted, Some(ceiling), an_hour());
        runtime_assert(end > ceiling); // must fail: renewal_past_ceiling
    }

    /// pdd_spot: a credential of 60 that was minted at 100 ends at 160, or at the ceiling before that; at 100 if the clock
    /// can't represent 160.
    proof fn spot_credential_end()
        ensures
            representable(160) ==> credential_end(100, None, 60) == 160 && credential_end(100, Some(150), 60) == 150
                && credential_end(100, Some(170), 60) == 160,
            !representable(160) ==> credential_end(100, None, 60) == 100 && credential_end(100, Some(150), 60) == 100,
    {
    }

    /// pdd_spot: what `renews_device` promises, spelled out.
    proof fn spot_renews_device_says(actor: Actor, snapshot: PolicySnapshot, blob: SelfSignedBlob, claims: Seq<Attribute>)
        requires renews_device(actor, snapshot, blob, claims),
    {
        assert(holds_only(attrs(actor), "device.zpr.authority"@, "zpr-bootstrap"@));
        assert(attr_values(attrs(actor)[key::CN@])[0]@ == blob.cn@ && attrs(actor).contains_key(key::CN@));
        assert(not_denylisted(blob.cn@) && bootstrap_signed(snapshot_policy(snapshot), blob));
        assert(claims.len() == 2);
        assert(attr_key(claims[0]) == key::DEVICE_AUTHORITY@ && attr_source(claims[0]) == "zpr"@);
        assert(attr_key(claims[1]) == key::CN@ && is_only_value(claims[1], blob.cn@));
    }

    /// pdd_spot: what `renews_login` promises, spelled out.
    proof fn spot_renews_login_says(
        actor: Actor, snapshot: PolicySnapshot, blob: OidcBlob, claims: Seq<Attribute>,
        provider: OidcTrustedService, token: ValidatedToken, now: int,
    )
        requires renews_login_by(actor, snapshot, blob, claims, provider, token, now),
    {
        let (held, id) = (attrs(actor), provider_id(provider));
        let end = credential_end(token_iat(token), login_ceiling(provider, token_auth_time(token)), provider_lifetime(provider));
        assert(clock_read(now) && now < end);
        assert(provider_for(snapshot, blob.issuer@, provider));
        assert(token_proven(provider, blob, token));
        // The same provider and the same subject, twice.
        assert(holds_only(held, "user.zpr.authority"@, id));
        assert(subject_key(provider) is Some && holds_only(held, subject_key(provider)->0, token_sub(token)));
        let sub = "zpr.session_sub."@ + id;
        assert(holds_only(held, sub, token_sub(token)) && attr_source(held[sub]) == id && attr_expires(held[sub]) > now);
        // The same login, by a later token.
        let (login, minted) = ("zpr.session_auth_time."@ + id, "zpr.session_iat."@ + id);
        assert(seconds_in(first_text(held[login])) == Some(epoch_secs(token_auth_time(token))));
        assert(held.contains_key(login) && attr_source(held[login]) == id && attr_expires(held[login]) > now);
        assert(seconds_in(first_text(held[minted])) is Some && seconds_in(first_text(held[minted]))->0 < epoch_secs(token_iat(token)));
        assert(held.contains_key(minted) && attr_source(held[minted]) == id && attr_expires(held[minted]) > now);
        // What the provider vouched for was not withdrawn.
        assert(cached_addr(actor) is Some);
        assert(exists|state: crate::freshness::State| #[trigger] freshness_was(state) && claims_stand(state, cached_addr(actor)->0, id));
        // The claims.
        assert forall|i: int| 0 <= i < claims.len() implies attr_source(#[trigger] claims[i]) == id && attr_expires(claims[i]) == end
            && attr_key(claims[i]) != key::CN@ && attr_key(claims[i]) != key::DEVICE_AUTHORITY@
            && (attr_key(claims[i]) == key::USER_AUTHORITY@ ==> is_only_value(claims[i], id)) by {
            assert(provider_claim(claims[i], id, end));
        }
        assert(claims.len() >= 4 && attr_key(claims[0]) == key::USER_AUTHORITY@);
        assert(attr_key(claims[1]) == sub && is_only_value(claims[1], token_sub(token)));
        assert(attr_key(claims[2]) == login && attr_values(claims[2]).len() == 1);
        assert(is_number_text(epoch_secs(token_auth_time(token)), first_text(claims[2])));
        assert(attr_key(claims[3]) == minted && attr_values(claims[3]).len() == 1);
        assert(is_number_text(epoch_secs(token_iat(token)), first_text(claims[3])));
    }

    /// pdd_spot: a token that renewed a login renews nothing on the actor that holds its claims, if the text of a number
    /// reads as that number.
    proof fn spot_token_renews_once(held: Map<Seq<char>, Attribute>, claims: Seq<Attribute>, provider: OidcTrustedService, token: ValidatedToken, now: int)
        requires
            records_login(claims, provider_id(provider), token),
            held.contains_key(iat_record(provider_id(provider))), held[iat_record(provider_id(provider))] == claims[3],
            forall|n: u64, text: Seq<char>| #[trigger] is_number_text(n, text) ==> seconds_in(text) == Some(n),
        ensures !continues_login(held, provider, token, now),
    {
        assert(is_number_text(epoch_secs(token_iat(token)), first_text(claims[3])));
    }

    /// pdd_spot: what `rightly_proven` promises, spelled out for each change.
    proof fn spot_rightly_proven_says(
        proven: ProvenRenewal, actor: Actor, snapshot: PolicySnapshot, addr: IpAddr, via: IpAddr,
        device: Option<&SelfSignedBlob>, user: Option<&OidcBlob>, nonce: Option<Reservation<'_>>,
    )
        requires rightly_proven(proven, actor, snapshot, addr, via, device, user, nonce),
    {
        let held = attrs(actor);
        let (has_user, backing) = (held.contains_key(key::USER_AUTHORITY@), login_backing(snapshot, held));
        assert(device is Some <==> held.contains_key(key::DEVICE_AUTHORITY@));
        assert(device is Some ==> renews_device(actor, snapshot, *device->0, proven.device@));
        assert(device is None ==> proven.device@ =~= Seq::<Attribute>::empty());
        assert(user is None ==> proven.user@ =~= Seq::<Attribute>::empty());
        // An adapter, or a node without its device's blob, only renews.
        assert(addr != via || !is_node_actor(held) || device is None ==> proven.change is Keep);
        if proven.change is Keep {
            assert(user is Some <==> backing is Some);
            assert(user is Some ==> renews_login(actor, snapshot, *user->0, proven.user@));
            // A node that shows no login keeps no user.
            assert(addr == via && is_node_actor(held) && device is Some && user is None ==> !has_user);
        }
        if proven.change is Gain {
            assert(user is Some && nonce is Some);
            assert(has_user ==> backing is Some && claims_withdrawn(addr, backing->0));
            assert(exists|service: Seq<char>| login_proven(snapshot, *user->0, service));
            assert(forall|i: int| 0 <= i < proven.user@.len() ==> login_claim(snapshot, *user->0, #[trigger] proven.user@[i]));
            assert(login_nonce_held(nonce->0, actor, addr, user->0.nonce@));
            // The nonce was issued to this actor, in the session it has.
            assert(holds_nonce(nonce->0, user->0.nonce@));
            let (state, session, now) = choose|state: crate::login_nonce::State, session: Seq<char>, now: int| #[trigger] nonces_were(state)
                && #[trigger] clock_read(now) && #[trigger] holds_only(held, key::SESSION@, session)
                && is_usable(state.nonces(), user->0.nonce@, addr, session, now);
            let issued = state.nonces()[user->0.nonce@];
            assert(state.nonces().contains_key(user->0.nonce@) && !issued.held && issued.expires >= now);
            assert(issued.actor == addr && issued.session == attr_values(held["zpr.session"@])[0]@);
        }
        if proven.change is Drop {
            assert(user is None && has_user);
        }
    }

    /// pdd_spot: what `login_backing` and `may_ask` say, spelled out.
    proof fn spot_who_stands_behind(actor: Actor, snapshot: PolicySnapshot, addr: IpAddr, via: IpAddr, session: Option<Seq<char>>) {
        let held = attrs(actor);
        let user = held["user.zpr.authority"@];
        assert(login_backing(snapshot, held) is Some <==> held.contains_key("user.zpr.authority"@) && attr_values(user).len() == 1
            && login_service(snapshot, attr_values(user)[0]@));
        assert(login_backing(snapshot, held) matches Some(service) ==> service == attr_values(user)[0]@);
        if may_ask(actor, addr, via, session) {
            assert(addr == via && is_node_actor(held) ==> session is Some && holds_only(held, "zpr.session"@, session->0));
            assert(addr != via || !is_node_actor(held) ==> held.contains_key("zpr.connect_via"@)
                && attr_values(held["zpr.connect_via"@]).len() == 1
                && address_in(attr_values(held["zpr.connect_via"@])[0]@) == Some(via));
        }
    }

    } // verus!

    const HERE: IpAddr = IpAddr::V6(config::VS_ZPR_ADDR);

    // Each also checks that the example reached its assertions.

    #[tokio::test]
    async fn run_spot_device_is_who_it_proves() {
        assert!(spot_device_is_who_it_proves(HERE).await);
    }

    #[tokio::test]
    async fn run_spot_visa_service_at_its_address() {
        assert!(spot_visa_service_at_its_address(HERE).await);
    }

    #[tokio::test]
    async fn run_spot_user_gets_no_claimed_cn() {
        assert!(spot_user_gets_no_claimed_cn(HERE).await);
    }

    #[tokio::test]
    async fn run_spot_one_blob_for_the_device() {
        spot_one_blob_for_the_device(HERE).await;
    }

    #[tokio::test]
    async fn run_spot_every_clause_of_joining() {
        assert!(spot_every_clause_of_joining(HERE).await);
    }

    #[tokio::test]
    async fn run_spot_node_is_who_it_proves() {
        assert!(spot_node_is_who_it_proves("fd5a:5052::7".parse().unwrap()).await);
    }

    // ---- The trusted code beneath ----

    #[test]
    fn test_device_authority() {
        let claim = device_authority();
        assert_eq!(
            (claim.get_key(), claim.get_source()),
            (key::DEVICE_AUTHORITY, "zpr")
        );
        assert_eq!(
            claim.get_single_value().unwrap(),
            key::AUTHORITY_METHOD_BOOTSTRAP
        );
        // Far beyond any session: a bootstrap authentication doesn't expire.
        assert!(claim.get_expires() > SystemTime::now() + config::VS_AUTH_EXPIRATION / 2);
    }

    #[test]
    fn test_version_claim() {
        assert_eq!(version_claim(&seventh()).get_single_value().unwrap(), "7");
        // A policy without a version.
        assert_eq!(version_claim(&no_keys()).get_single_value().unwrap(), "0");
    }

    #[test]
    fn test_signed_blob() {
        let blob = signed_blob(DEVICE, b"challenge", 1000, b"signature");
        assert_eq!((blob.cn.as_str(), blob.timestamp), (DEVICE, 1000));
        assert_eq!(
            (blob.challenge.as_slice(), blob.signature.as_slice()),
            (&b"challenge"[..], &b"signature"[..])
        );
    }

    #[test]
    fn test_address_claim() {
        for text in ["fd5a:5052::1", "::ffff:10.0.0.1", "10.0.0.1"] {
            let addr: IpAddr = text.parse().unwrap();
            let claim = address_claim(&addr);
            assert_eq!(claim.get_key(), key::ZPR_ADDR);
            assert_eq!(parse_address(claim.get_single_value().unwrap()), Some(addr));
        }
        assert_eq!(parse_address("fd5a::g"), None);
    }

    #[tokio::test]
    async fn run_renewal_spots() {
        spot_who_may_ask().await;
        spot_device_renews_only_itself().await;
    }

    #[test]
    fn test_seconds_in() {
        for secs in [0, 7, 1_800_000_000, u64::MAX] {
            assert_eq!(parse_seconds(&secs.to_string()), Some(secs));
        }
        for text in ["", "-1", "7.5", "seven", "18446744073709551616"] {
            assert_eq!(parse_seconds(text), None);
        }
    }

    #[test]
    fn test_vouched_claim() {
        let claim = vouched_claim("google", "user.id", "42", at(1000));
        assert_eq!((claim.get_source(), claim.get_key()), ("google", "user.id"));
        assert_eq!(claim.get_single_value().unwrap(), "42");
        assert_eq!(claim.get_expires(), at(1000));
    }

    #[test]
    fn test_session_keys() {
        assert_eq!(session_sub_key("google"), "zpr.session_sub.google");
        assert_eq!(
            session_auth_time_key("google"),
            "zpr.session_auth_time.google"
        );
        assert_eq!(session_iat_key("google"), "zpr.session_iat.google");
    }

    #[test]
    fn test_unix_secs() {
        assert_eq!(unix_secs(at(1000) + Duration::from_millis(999)), 1000);
        assert_eq!(
            unix_secs(SystemTime::UNIX_EPOCH - Duration::from_secs(5)),
            0
        );
    }

    #[test]
    fn test_stamp_ident() {
        let mut actor = actor_of(false, DEVICE, Some(HERE));
        actor.add_identity_key(usize::MAX, key::CN).unwrap();
        let before = actor.clone();
        stamp_ident(&control(), &mut actor, DEVICE).unwrap();
        let keys: Vec<&String> = actor.identity_keys_iter().collect();
        assert_eq!(keys, [ATTR_KEY_VS_IDENT, key::CN]);
        assert_eq!(actor.get_zpr_addr(), before.get_zpr_addr());
        assert!(actor.remove_attribute(ATTR_KEY_VS_IDENT).is_some());
        assert_eq!(actor, before);
    }

    #[tokio::test]
    async fn test_connection_claims() {
        let own = |claims: &[Attribute]| {
            let allowed = [key::CONNECT_VIA, key::SUBSTRATE_ADDR, key::A2A_DH_PUBKEY];
            claims
                .iter()
                .all(|c| c.get_source() == "zpr" && allowed.contains(&c.get_key()))
        };
        let (asm, req) = device_login(DEVICE, 1).await;
        let claims = adapter_connection(&req, &HERE);
        assert!(own(&claims) && claims.len() == 3);
        let key = PublicKey::new(&[7u8; 32]);
        let claims = node_connection(&asm, &HERE, DEVICE, Some(&key))
            .await
            .unwrap();
        assert!(own(&claims) && !claims.is_empty());
    }

    /// The trusted login wrapper's promise: whatever a provider's token says, no claim is a CN or a device authority, and
    /// the user authority names the provider.
    #[tokio::test]
    async fn test_login_claims() {
        let (asm, req) = user_login().await;
        let [AuthBlob::Oidc(blob)] = req.blobs.as_slice() else {
            panic!("one login");
        };
        let claims = authenticate_user(&control(), &current_snapshot(&asm), blob)
            .await
            .unwrap();
        assert!(
            claims
                .iter()
                .all(|c| c.get_key() != key::CN && c.get_key() != key::DEVICE_AUTHORITY)
        );
        let authority = claims
            .iter()
            .find(|c| c.get_key() == key::USER_AUTHORITY)
            .unwrap();
        assert_eq!(
            (
                authority.get_source(),
                authority.get_single_value().unwrap()
            ),
            ("google", "google")
        );
    }

    /// The visa service's own adapter joins at the address `vs_addr` configures, not only at the default one.
    #[tokio::test]
    async fn test_visa_service_joins_at_the_configured_address() {
        let (private, public) = gen_rsa_test_keypair();
        let mut asm = crate::assembly::tests::new_assembly_for_tests(None).await;
        let configured = address("fd5a:5052::9");
        asm.config.core.vs_addr = Some(configured);
        let asm = Arc::new(asm);
        install_bootstrap_policy(&asm, config::VS_CN, &public).await;
        let blobs = vec![make_valid_ss_blob(&private, config::VS_CN)];
        let approved = control()
            .approve_adapter_or_node(asm, make_connect_request(blobs, config::VS_CN), &HERE)
            .await
            .unwrap();
        assert_eq!(approved.actor.get_zpr_addr(), Some(&configured));
    }

    /// A CN claim without exactly one value is refused, even if its first value is the blob's CN.
    #[test]
    fn test_cn_claim_needs_exactly_one_value() {
        let blob = unsigned(DEVICE, 1000);
        for values in [vec![], vec![DEVICE, "other.zpr"]] {
            let claims = [Attribute::builder(key::CN).values(values)];
            let err = control()
                .authenticate_ss_blob_at(&no_keys(), &blob, &claims, at(1000))
                .unwrap_err();
            assert!(
                matches!(&err, ServiceError::AuthenticationFailed(why) if why.contains("cn mismatch")),
                "{err}"
            );
        }
    }
}
