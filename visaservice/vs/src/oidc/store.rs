//! The `api = "oidc"` trusted service (zipline#10).
//!
//! Unlike file/network trusted services an OIDC provider cannot be *queried*
//! for an arbitrary identity: the claims arrive with the validated `id_token`.
//! So the store offers no [`crate::trusted_services::AttributeLookup`]
//! (zl-zipline#322). The connect and re-authorization paths map a validated
//! token's claims with [`OidcTrustedService::map_claims`] and put them on the
//! actor as authenticated claims; the actor write is the only place they live,
//! so a credential's claims reach an actor only through a committed
//! authentication. The store keeps the provider configuration, its signing
//! keys, the per-session renewal anchors and a revision. Each commit of the
//! claims writes beside them a claims stamp holding the revision the token
//! was validated under: a flush (or a rebuilt store, or a restart) moves the
//! revision, and the attribute refresh then strips every claim this service
//! vouched for from each actor copy whose stamp is behind.

use async_trait::async_trait;
use dashmap::DashMap;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use libeval::attribute::{Attribute, AttributeSource};
use zpr::policy_types::{OidcConfig, TrustedService};

use crate::error::ServiceError;
use crate::trusted_services::{
    AttrHint, AttributeLookup, AttributeMapper, TrustedServiceInterface, next_revision,
};

use super::jwks::KeySource;
use super::validate::{IdpParams, ValidatedToken};

/// The OIDC claim carrying the provider's stable subject identifier: the
/// claim a renewal is bound to (see [`OidcTrustedService::mapped_sub_key`]).
const SUB_CLAIM: &str = "sub";

/// One live actor session's dual-clock renewal anchors (zipline#43),
/// keyed by the actor's session id (its ZPR address): `auth_time` (fixed per
/// login: the session ceiling) and `iat` (advances on refresh: the renewal
/// window), plus the admitted subject and the admission expiry the anchors
/// were recorded under.
pub(crate) struct SessionAnchors {
    /// The provider subject this session authenticated as.
    pub sub: String,
    /// The login's authentication moment (`auth_time`) — fixed per session.
    pub auth_time: SystemTime,
    /// The latest admitted token's mint moment (`iat`).
    pub iat: SystemTime,
    /// The admission expiry the anchors were recorded under.
    pub expires: SystemTime,
}

/// An `api = "oidc"` trusted service: the pinned provider configuration, its
/// signing keys and claim mapping, and the renewal anchors of the live actor
/// sessions it authenticated. Its attributes arrive with a credential, so it
/// has no [`AttributeLookup`] (see the module documentation).
pub struct OidcTrustedService {
    /// Trusted-service id (e.g. `"google"`); also the source id stamped on
    /// every vended attribute, and thereby the derived `user.zpr.authority`.
    id: String,
    /// The pinned provider configuration from policy.
    cfg: OidcConfig,
    /// `returns_attributes` mapping from claim names to ZPR attribute keys.
    mapper: AttributeMapper,
    /// Cached signing keys for this provider (zipline#9).
    keys: Arc<KeySource>,
    /// Live actor sessions' renewal anchors, keyed by the actor's session id
    /// (its ZPR address), so two live actors authenticating as the same
    /// account cannot clobber each other's anchors (PR #19 review).
    sessions: DashMap<String, SessionAnchors>,
    /// How long mapped attributes live, from the policy record.
    expiration_seconds: u32,
    /// Snapshot revision, from the process-wide trusted-service counter, which
    /// an actor's claims stamp is compared with
    /// ([crate::trusted_services::claims_stamp_key]). Moves only on a flush; a
    /// rebuilt store starts with a fresh one.
    revision: AtomicU64,
}

impl OidcTrustedService {
    /// Build the store from its policy record. The record must carry an
    /// `oidc` config (the factory guarantees it; a missing one is a policy
    /// error, not a panic).
    pub fn new(record: &TrustedService, keys: Arc<KeySource>) -> Result<Self, ServiceError> {
        let Some(cfg) = record.oidc.clone() else {
            return Err(ServiceError::Param(format!(
                "trusted service '{}': api 'oidc' requires an oidc config",
                record.service_id
            )));
        };
        Ok(OidcTrustedService {
            id: record.service_id.clone(),
            cfg,
            mapper: AttributeMapper {
                mappings: record.returns_attrs.clone(),
            },
            keys,
            sessions: DashMap::new(),
            expiration_seconds: record.expiration_seconds,
            revision: AtomicU64::new(next_revision()),
        })
    }

    /// The validator parameters for this provider (zipline#8). `max_auth_age_seconds`
    /// of 0 means no freshness requirement.
    #[allow(dead_code)] // consumed by the zipline#11 connect path
    pub fn params(&self) -> IdpParams<'_> {
        IdpParams {
            issuer: &self.cfg.issuer,
            client_id: &self.cfg.client_id,
            allowed_domains: &self.cfg.allowed_domains,
            max_auth_age: (self.cfg.max_auth_age_seconds > 0)
                .then(|| Duration::from_secs(self.cfg.max_auth_age_seconds as u64)),
            allow_offline_access: self.cfg.allow_offline_access,
            clock_skew: IdpParams::default_clock_skew(),
        }
    }

    /// The fixed session ceiling for a login whose authentication moment is
    /// `auth_time`: `auth_time + max_auth_age_seconds + clock_skew`. `None`
    /// when the knob is 0 (no ceiling — the session may renew forever).
    /// Zipline#42.
    ///
    /// The `clock_skew` term is symmetric with acceptance (PR #18 review):
    /// zipline#8 validation accepts an `auth_time` up to `max_auth_age + clock_skew`
    /// old, so without it the skew window would admit tokens whose ceiling is
    /// already in the past — a successful connect carrying an expired
    /// `user.zpr.authority` that policy then immediately denies. The addition
    /// is checked: an unrepresentably far ceiling bounds nothing, which is
    /// exactly what `None` means (and only a nonsense `auth_time` gets there).
    #[allow(dead_code)] // consumed by the zipline#11 connect path
    pub fn session_ceiling(&self, auth_time: SystemTime) -> Option<SystemTime> {
        if self.cfg.max_auth_age_seconds == 0 {
            return None;
        }
        auth_time.checked_add(
            Duration::from_secs(self.cfg.max_auth_age_seconds as u64)
                + IdpParams::default_clock_skew(),
        )
    }

    /// This provider's cached signing keys.
    #[allow(dead_code)] // consumed by the zipline#11 connect path
    pub fn keys(&self) -> &KeySource {
        &self.keys
    }

    /// The shared handle to this provider's key source, for callers that
    /// need to hold it beyond the store borrow (the periodic refresher task,
    /// zipline#19).
    pub fn keys_arc(&self) -> Arc<KeySource> {
        self.keys.clone()
    }

    /// How long mapped attributes live (`expiration_seconds` from policy).
    #[allow(dead_code)] // consumed by the zipline#11 connect path
    pub fn lifetime(&self) -> Duration {
        Duration::from_secs(self.expiration_seconds as u64)
    }

    /// The provider's issuer URL, for [`crate::trusted_services::TrustedServicesMgr`]
    /// lookups by `iss`.
    pub fn issuer(&self) -> &str {
        &self.cfg.issuer
    }

    /// The trusted-service id (e.g. `"google"`): the value stamped into
    /// `user.zpr.authority` by the connect path (zipline#11).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Map `token.raw_claims` through `returns_attributes` and stamp each
    /// result with the given expiry and this source. Side-effect free: the
    /// caller puts the result on the actor it commits. Two claims mapping to
    /// the same ZPR key with differing values fail closed, mirroring the
    /// [`AttributeLookup`] conflict contract.
    pub fn map_claims(
        &self,
        token: &ValidatedToken,
        expires: SystemTime,
    ) -> Result<Vec<Attribute>, ServiceError> {
        let src = AttributeSource::new(self.id.clone());
        let mut mapped: BTreeMap<String, Attribute> = BTreeMap::new();
        for (claim, value) in &token.raw_claims {
            let Some((zpr_key, hint)) = self.mapper.map_attribute(claim) else {
                continue; // unmapped claims can never become attributes
            };
            let values = claim_values(value);
            let builder = src.builder(zpr_key.clone()).expires(expires);
            let attr = match hint {
                AttrHint::SingleValued => {
                    let Some(first) = values.first() else {
                        continue;
                    };
                    builder.value(first.clone())
                }
                AttrHint::MultiValued => builder.values(values),
                // A tag is valueless: presence of the per-tag key is the tag.
                AttrHint::Tag => builder.values(Vec::<String>::new()),
            };
            if let Some(existing) = mapped.get(&zpr_key) {
                if existing.get_value() != attr.get_value() {
                    // Claim names only, never values: claims are attacker-
                    // influenced bytes and must not reach logs.
                    return Err(ServiceError::Param(format!(
                        "{}: two claims disagree on attribute '{zpr_key}'",
                        self.id
                    )));
                }
                continue;
            }
            mapped.insert(zpr_key, attr);
        }

        Ok(mapped.into_values().collect())
    }

    /// The ZPR key the `sub` claim maps to. `None` when policy does not map
    /// `sub` at all. A renewal is bound to the subject the actor carries under
    /// this key (zipline#43).
    pub(crate) fn mapped_sub_key(&self) -> Option<String> {
        self.mapper.map_attribute(SUB_CLAIM).map(|(key, _)| key)
    }

    /// Record (or advance) the dual-clock renewal anchors for one live actor
    /// session (zipline#43, scoped per session — PR #19 review). The
    /// session id is the actor's ZPR address: unique per live actor and
    /// stable across renewals, so two actors authenticated as the same
    /// provider account keep independent anchors. Expired records are swept
    /// on every call, so a session that ends without a logout does not stay
    /// recorded forever.
    pub(crate) fn record_session(
        &self,
        session_id: &str,
        sub: &str,
        auth_time: SystemTime,
        iat: SystemTime,
        expires: SystemTime,
    ) {
        let now = SystemTime::now();
        self.sessions.retain(|_, s| s.expires > now);
        self.sessions.insert(
            session_id.to_string(),
            SessionAnchors {
                sub: sub.to_string(),
                auth_time,
                iat,
                expires,
            },
        );
    }

    /// Forget the anchors of one actor session. A node's logout
    /// (zl-zipline#232) drops its user namespace; without this a stale record
    /// would outlive the login it described until its expiry swept it.
    pub(crate) fn forget_session(&self, session_id: &str) {
        self.sessions.remove(session_id);
    }

    /// The recorded dual-clock anchors of one live actor session, or `None`
    /// when this store never recorded that session (or it was swept). zipline#43
    /// (zipline#43) reads these on re-admission to bind a refreshed token to
    /// the same login session: same `sub`, unchanged `auth_time`, strictly
    /// greater `iat`. In-memory only — after a VS restart there is no
    /// recorded session and reauth fails, so the node reconnects.
    pub(crate) fn session_anchors(&self, session_id: &str) -> Option<SessionAnchors> {
        self.sessions.get(session_id).map(|s| SessionAnchors {
            sub: s.sub.clone(),
            auth_time: s.auth_time,
            iat: s.iat,
            expires: s.expires,
        })
    }
}

// `expiration_seconds` lives on the policy record, not `OidcConfig`, so the
// store keeps its own copy (see `lifetime`).

#[async_trait]
impl TrustedServiceInterface for OidcTrustedService {
    /// Drop every recorded session and move the revision: the attribute
    /// refresh then strips every claim this service vouched for from every
    /// actor, and no session can renew; the endpoint authenticates again.
    /// The OIDC analogue of a data reload.
    async fn flush(&self) -> Result<(), ServiceError> {
        self.sessions.clear();
        self.revision.store(next_revision(), Ordering::SeqCst);
        Ok(())
    }

    fn current_revision(&self) -> u64 {
        self.revision.load(Ordering::SeqCst)
    }

    fn get_source_id(&self) -> &str {
        &self.id
    }

    /// None: the claims arrive with a validated token, never by query.
    fn lookup(&self) -> Option<&dyn AttributeLookup> {
        None
    }
}

/// A claim value as attribute value strings: a string is itself, a bool or
/// number is its display form, an array is its (scalar) elements, and null /
/// objects contribute nothing.
fn claim_values(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::String(s) => vec![s.clone()],
        serde_json::Value::Bool(b) => vec![b.to_string()],
        serde_json::Value::Number(n) => vec![n.to_string()],
        serde_json::Value::Array(items) => items.iter().flat_map(claim_values).collect(),
        serde_json::Value::Null | serde_json::Value::Object(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::{KeySource, ValidatedToken, static_proxy};
    use crate::test_helpers::make_test_oidc_config;
    use crate::trusted_services::TrustedServiceInterface;
    use serde_json::json;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};
    use zpr::policy_types::{TrustedService, parse_attribute_mapping};

    /// The `TrustedService` policy record an `api = "oidc"` declaration carries.
    fn make_record(mappings: &[&str]) -> TrustedService {
        make_record_with_id("google", mappings)
    }

    /// As [make_record], for a service with the given id.
    fn make_record_with_id(id: &str, mappings: &[&str]) -> TrustedService {
        TrustedService {
            service_id: id.to_string(),
            expiration_seconds: 300,
            returns_attrs: mappings
                .iter()
                .map(|m| parse_attribute_mapping(m).unwrap())
                .collect(),
            identity_attrs: vec!["sub".to_string()],
            oidc: Some(make_test_oidc_config()),
            attr_query: None,
        }
    }

    /// A store over the fixture OIDC config, seeded from policy (no network).
    async fn make_store(mappings: &[&str]) -> OidcTrustedService {
        make_store_with_id("google", mappings).await
    }

    /// As [make_store], for a service with the given id.
    async fn make_store_with_id(id: &str, mappings: &[&str]) -> OidcTrustedService {
        let record = make_record_with_id(id, mappings);
        let keys = Arc::new(
            KeySource::from_policy(record.oidc.as_ref().unwrap(), static_proxy(None))
                .await
                .unwrap(),
        );
        OidcTrustedService::new(&record, keys).unwrap()
    }

    /// A validated token for `sub`, carrying a verified email when given (an
    /// unverified email never reaches `raw_claims` — the zipline#8 validator strips it).
    fn make_token(sub: &str, email: Option<&str>) -> ValidatedToken {
        let mut raw_claims = serde_json::Map::new();
        raw_claims.insert("sub".to_string(), json!(sub));
        raw_claims.insert("hd".to_string(), json!("example.com"));
        if let Some(email) = email {
            raw_claims.insert("email".to_string(), json!(email));
        }
        ValidatedToken {
            sub: sub.to_string(),
            email: email.map(str::to_string),
            hd: Some("example.com".to_string()),
            auth_time: SystemTime::now(),
            iat: SystemTime::now(),
            raw_claims,
        }
    }

    const MAPPINGS: &[&str] = &["sub -> user.oidc-subject", "email -> user.email"];

    /// map_claims maps the token's claims through `returns_attributes`,
    /// stamped with the given expiry and the service's source id.
    #[tokio::test]
    async fn test_map_claims_stamps_expiry_and_source() {
        let store = make_store(MAPPINGS).await;
        assert_eq!(store.get_source_id(), "google");
        let expires = SystemTime::now() + Duration::from_secs(300);

        let attrs = store
            .map_claims(&make_token("s-123", Some("jane@example.com")), expires)
            .unwrap();
        let sub_attr = attrs
            .iter()
            .find(|a| a.get_key() == "user.oidc-subject")
            .expect("mapped sub attribute");
        assert_eq!(sub_attr.get_single_value().unwrap(), "s-123");
        assert_eq!(sub_attr.get_expires(), expires);
        assert_eq!(sub_attr.get_source(), "google");

        let email_attr = attrs
            .iter()
            .find(|a| a.get_key() == "user.email")
            .expect("mapped email attribute");
        assert_eq!(email_attr.get_single_value().unwrap(), "jane@example.com");
        assert_eq!(email_attr.get_expires(), expires);
        // `hd` is not mapped, so it never becomes an attribute.
        assert_eq!(attrs.len(), 2);
    }

    /// A token whose email was unverified (email == None, stripped from
    /// raw_claims by the validator) must never produce a `user.email` attribute.
    #[tokio::test]
    async fn test_email_not_mapped_when_unverified() {
        let store = make_store(MAPPINGS).await;
        let expires = SystemTime::now() + Duration::from_secs(300);

        let attrs = store
            .map_claims(&make_token("s-123", None), expires)
            .unwrap();
        assert!(attrs.iter().all(|a| a.get_key() != "user.email"));
        // The sub itself still maps.
        assert!(attrs.iter().any(|a| a.get_key() == "user.oidc-subject"));
    }

    /// Two claims mapping to the same ZPR key with differing values fail
    /// closed rather than pick a winner.
    #[tokio::test]
    async fn test_map_claims_conflict_fails_closed() {
        let store = make_store(&["email -> user.contact", "hd -> user.contact"]).await;
        let expires = SystemTime::now() + Duration::from_secs(300);
        assert!(
            store
                .map_claims(&make_token("s-123", Some("jane@example.com")), expires)
                .is_err()
        );
    }

    /// The store cannot be queried, and mapping a token changes nothing in
    /// it: the revision moves only on a flush, which also drops every
    /// recorded session.
    #[tokio::test]
    async fn test_store_has_no_lookup_and_moves_revision_only_on_flush() {
        let store = make_store(MAPPINGS).await;
        assert!(store.lookup().is_none());
        let before = store.current_revision();
        store
            .map_claims(
                &make_token("s-123", Some("jane@example.com")),
                SystemTime::now() + Duration::from_secs(300),
            )
            .unwrap();
        assert_eq!(
            store.current_revision(),
            before,
            "mapping is side-effect free"
        );

        let now = SystemTime::now();
        store.record_session("fd5a::1", "s-123", now, now, now + Duration::from_secs(300));
        store.flush().await.unwrap();
        assert!(store.current_revision() > before);
        assert!(store.session_anchors("fd5a::1").is_none());
    }

    /// zipline#43 (per-session — PR #19 review): `session_anchors`
    /// returns what `record_session` recorded for that session id, `None`
    /// for an unknown session, and two sessions for the SAME subject keep
    /// independent anchors.
    #[tokio::test]
    async fn test_session_anchors_scoped_per_session() {
        let store = make_store(MAPPINGS).await;
        let auth_time1 = SystemTime::now() - Duration::from_secs(3600);
        let iat1 = SystemTime::now() - Duration::from_secs(60);
        let auth_time2 = SystemTime::now() - Duration::from_secs(120);
        let iat2 = SystemTime::now();
        let expires = SystemTime::now() + Duration::from_secs(300);

        store.record_session("fd5a::1", "s-123", auth_time1, iat1, expires);
        store.record_session("fd5a::2", "s-123", auth_time2, iat2, expires);

        let a1 = store
            .session_anchors("fd5a::1")
            .expect("session 1 recorded");
        assert_eq!(a1.sub, "s-123");
        assert_eq!(a1.auth_time, auth_time1);
        assert_eq!(a1.iat, iat1);
        assert_eq!(a1.expires, expires);

        let a2 = store
            .session_anchors("fd5a::2")
            .expect("session 2 recorded");
        assert_eq!((a2.auth_time, a2.iat), (auth_time2, iat2));

        assert!(
            store.session_anchors("fd5a::dead").is_none(),
            "an unknown session has no recorded anchors"
        );

        // flush drops recorded sessions too.
        store.flush().await.unwrap();
        assert!(store.session_anchors("fd5a::1").is_none());
    }

    /// T3 (zipline#42): `session_ceiling` is `auth_time + max_auth_age_seconds
    /// + clock_skew` (the skew term mirrors zipline#8 acceptance, PR #18 review) and
    /// `None` when the knob is 0 (no ceiling: the session may renew forever).
    #[tokio::test]
    async fn test_session_ceiling_from_max_auth_age() {
        // Fixture config has max_auth_age_seconds = 0: no ceiling.
        let store = make_store(MAPPINGS).await;
        let auth_time = SystemTime::now();
        assert_eq!(store.session_ceiling(auth_time), None);

        // With the knob set, the ceiling is auth_time + max_auth_age + skew.
        let mut record = make_record(MAPPINGS);
        record.oidc.as_mut().unwrap().max_auth_age_seconds = 7200;
        let keys = Arc::new(
            KeySource::from_policy(record.oidc.as_ref().unwrap(), static_proxy(None))
                .await
                .unwrap(),
        );
        let store = OidcTrustedService::new(&record, keys).unwrap();
        assert_eq!(
            store.session_ceiling(auth_time),
            Some(auth_time + Duration::from_secs(7200) + IdpParams::default_clock_skew())
        );
    }

    /// zipline#42 review (PR #18): validation accepts an `auth_time` up to
    /// `max_auth_age + clock_skew` old (zipline#8 skew leeway), so the ceiling must
    /// carry the same allowance — an accepted token must never be stamped an
    /// already-expired `user.zpr.authority`. The worst accepted case
    /// (`auth_time` exactly `max_auth_age + clock_skew` old) yields a ceiling
    /// that is not in the past.
    #[tokio::test]
    async fn test_session_ceiling_covers_accepted_skew() {
        let mut record = make_record(MAPPINGS);
        record.oidc.as_mut().unwrap().max_auth_age_seconds = 7200;
        let keys = Arc::new(
            KeySource::from_policy(record.oidc.as_ref().unwrap(), static_proxy(None))
                .await
                .unwrap(),
        );
        let store = OidcTrustedService::new(&record, keys).unwrap();
        let skew = IdpParams::default_clock_skew();

        let now = SystemTime::now();
        let auth_time = now - (Duration::from_secs(7200) + skew);
        let ceiling = store
            .session_ceiling(auth_time)
            .expect("knob set: there must be a ceiling");
        assert!(
            ceiling >= now,
            "an auth_time validation accepts must never yield an already-expired ceiling"
        );
        // Symmetric with acceptance: the ceiling is extended by the same
        // clock_skew used to accept, no more.
        assert_eq!(ceiling, auth_time + Duration::from_secs(7200) + skew);
    }

    /// zipline#42 review (PR #18): the ceiling addition must be total — an
    /// extreme but representable `auth_time` must not panic the unchecked
    /// `auth_time + max_auth_age` sum. An unrepresentably far ceiling bounds
    /// nothing, which is exactly what `None` (no ceiling) means.
    #[tokio::test]
    async fn test_session_ceiling_overflow_is_no_ceiling() {
        let mut record = make_record(MAPPINGS);
        record.oidc.as_mut().unwrap().max_auth_age_seconds = 7200;
        let keys = Arc::new(
            KeySource::from_policy(record.oidc.as_ref().unwrap(), static_proxy(None))
                .await
                .unwrap(),
        );
        let store = OidcTrustedService::new(&record, keys).unwrap();

        // The latest representable SystemTime on this platform, by descent.
        let mut far = SystemTime::UNIX_EPOCH;
        let mut step = Duration::from_secs(u64::MAX);
        while step > Duration::ZERO {
            match far.checked_add(step) {
                Some(next) => far = next,
                None => step /= 2,
            }
        }
        assert_eq!(store.session_ceiling(far), None);
    }
}
