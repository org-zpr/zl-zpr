//! Trusted-service abstractions and implementations.

use async_trait::async_trait;

use crate::freshness::Identity;
use std::time::{Duration, SystemTime};

use libeval::attribute::{Attribute, AttributeSource, key};

use crate::error::ServiceError;

pub(crate) mod attr_query_store;
mod attribute_mapper;
mod factory;
mod file_attribute_store;
mod manager;

pub(crate) use attribute_mapper::{AttrHint, AttributeMapper};

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod attr_query_reference_tests;

pub use factory::{
    TS_API_OIDC, TrustedServiceDefinition, build_services, trusted_service_definitions,
};
pub use manager::TrustedServicesMgr;

/// Shortest attribute lifetime a trusted-service declaration may configure, shared by
/// the `file` and `zpr-attr/1` stores (docs/ATTRIBUTE_SERVICE.md, *Declaring an
/// attribute service in policy*). The file store also reloads its snapshot once less
/// than this remains, so it never vends an attribute with less than this to live.
pub(crate) const MIN_ATTRIBUTE_TTL: Duration = Duration::from_secs(60);

// The refresh-ahead window must stay under MIN_ATTRIBUTE_TTL: a file store reloads only
// below MIN_ATTRIBUTE_TTL, so a refresh at or above it would re-vend the same expiry and
// gain nothing (zl-zipline#275).
const _: () =
    assert!(crate::config::ATTRIBUTE_REFRESH_AHEAD.as_secs() < MIN_ATTRIBUTE_TTL.as_secs());

/// The key of the session anchor holding the provider subject (`sub`) the
/// login whose claims from the OIDC provider `source` the actor carries
/// authenticated: a renewal must present the same. Written, sourced and
/// expiring with the claims.
pub(crate) fn session_sub_key(source: &str) -> String {
    format!("zpr.session_sub.{source}")
}

/// The key of the session anchor holding the `auth_time` (UNIX seconds) of the
/// login whose claims from the OIDC provider `source` the actor carries: fixed
/// for the session, a renewal must present the same. Written, sourced and
/// expiring with the claims.
pub(crate) fn session_auth_time_key(source: &str) -> String {
    format!("zpr.session_auth_time.{source}")
}

/// The key of the session anchor holding the `iat` (UNIX seconds) of the latest
/// token from the OIDC provider `source` whose claims the actor carries: a
/// renewal must present a strictly newer one. Written, sourced and expiring
/// with the claims.
pub(crate) fn session_iat_key(source: &str) -> String {
    format!("zpr.session_iat.{source}")
}

/// Intersect the policy's lookup-identity keys (see `Policy::lookup_identity_keys`)
/// with a set of attributes -- authenticated claims at connect time, the actor's
/// attributes at refresh time -- producing the (key, value) pairs to send to trusted
/// services. Attributes that are not single-valued cannot name an identity and are
/// skipped.
///
/// `user.zpr.authority` is always included when the actor carries it, whether or
/// not policy names it: identities such as an OIDC `sub` are unique only within
/// the service that vouched for them, so a source keyed on such an identity needs
/// the authority pair to scope it to the issuing service.
pub(crate) fn lookup_identities<'a>(
    lookup_keys: &[&str],
    attrs: impl Iterator<Item = &'a Attribute>,
) -> Vec<(String, String)> {
    let mut identities = Vec::new();
    for attr in attrs {
        if lookup_keys.contains(&attr.get_key()) || attr.get_key() == key::USER_AUTHORITY {
            if let Ok(value) = attr.get_single_value() {
                identities.push((attr.get_key().to_string(), value.to_string()));
            }
        }
    }
    identities
}

/// Prefix of attribute keys in the user identity namespace.
const USER_NAMESPACE_PREFIX: &str = "user.";

/// Derive the bootstrap-era `user.zpr.authority` attribute from one trusted service's
/// results (#324 follow-up). A trusted service that vends `user.*` attributes for an
/// actor is the authority asserting that user identity, so the service's source id
/// becomes the authority value — the same shape as the RSA bootstrap path using
/// `zpr-bootstrap` as the `device.zpr.authority` value. The derived attribute expires
/// with the earliest-expiring vended user attribute, so the authority never outlives
/// the user record it vouches for, and is stamped with the service's source so the
/// refresh path prunes it together with that record.
///
/// Returns None when the service vended no `user.*` attributes (a device with no user
/// record in any trusted service must still not match a bare `allow users ...` rule —
/// the fail-closed property of #144 survives), when the service explicitly vended
/// `user.zpr.authority` itself (it is asserting the authority directly; nothing to
/// derive), and when `existing_authority` names a DIFFERENT source (zipline#25): the
/// service that verified the credential owns `user.zpr.authority`, so a service that
/// merely decorates an already-identified actor with extra attributes never displaces
/// it. The `!=` is load-bearing — when the existing authority IS this source,
/// derivation still proceeds, which is how the authenticating service re-stamps the
/// authority's expiry against its own current user record on every refresh.
pub(crate) fn derive_user_authority(
    source_id: &str,
    ts_attrs: &[Attribute],
    existing_authority: Option<&str>,
) -> Option<Attribute> {
    if let Some(existing) = existing_authority {
        if existing != source_id {
            return None;
        }
    }
    if ts_attrs.iter().any(|a| a.get_key() == key::USER_AUTHORITY) {
        return None;
    }
    let expires = ts_attrs
        .iter()
        .filter(|a| a.get_key().starts_with(USER_NAMESPACE_PREFIX))
        .map(|a| a.get_expires())
        .min()?;
    Some(
        AttributeSource::new(source_id)
            .builder(key::USER_AUTHORITY)
            .expires(expires)
            .value(source_id),
    )
}

/// The base contract of every trusted service: it stamps its source id on what it
/// vouches for, and can drop its cached data. Whether what an actor holds from it
/// is current is decided by log positions (`crate::freshness`).
///
/// Whether the service can also be asked for an arbitrary actor's attributes is a
/// separate capability, [AttributeLookup], offered through [Self::lookup].
#[async_trait]
pub trait TrustedServiceInterface: Send + Sync {
    /// Drop cached attribute data so the next lookup fetches fresh data.
    async fn flush(&self) -> Result<(), ServiceError>;

    /// Return the stable source identifier stamped on this service's attributes.
    fn get_source_id(&self) -> &str;

    /// The by-identity lookup, for a source that can be queried; `None` for a
    /// source whose attributes arrive with a credential.
    ///
    /// Deliberately has no default: every implementer states which kind it is,
    /// so a queryable store cannot silently vend nothing by forgetting it.
    fn lookup(&self) -> Option<&dyn AttributeLookup>;
}

/// The capability of a trusted service that can be queried for an actor's
/// attributes by identity (a file store, a `zpr-attr/1` service).
#[async_trait]
pub trait AttributeLookup: Send + Sync {
    /// Return attributes for the actor identified by `identities`, or an empty vector
    /// when none of the identities are known.
    ///
    /// `identities` is the actor's lookup-identity set: one (attribute key, value) pair
    /// per identity the actor authenticated under (e.g. a device CN and a user subject),
    /// so the source can tell which kind of identity each value is. A source that
    /// matches more than one identity returns the UNION of their attributes; if two
    /// matched identities supply the same ZPR attribute key with differing values the
    /// source must return `Err` (fail closed) rather than pick a winner.
    async fn get_attributes_for_actor(
        &self,
        identities: &[(String, String)],
    ) -> Result<Vec<Attribute>, ServiceError>;

    /// The answer to [Self::get_attributes_for_actor], asked at `asked`,
    /// with until when it holds ([Answer::valid_until]). The default reads
    /// the store's answer lifetime after the lookup
    /// ([Self::empty_answer_lifetime]); a store whose lifetime can change
    /// between the two (a file store reloading its snapshot) answers both
    /// from one read.
    async fn get_answer_for_actor(
        &self,
        identities: &[(String, String)],
        asked: SystemTime,
    ) -> Result<Answer, ServiceError> {
        let attrs = self.get_attributes_for_actor(identities).await?;
        let lifetime = self.empty_answer_lifetime();
        Ok(Answer::new(attrs, asked + lifetime))
    }

    /// How long, from now, an empty answer stays the store's answer: after
    /// that, a record added for the actor may be vended, so the actor is
    /// looked up again ([Answer::valid_until]). The default is the shortest
    /// lifetime a declaration may configure ([MIN_ATTRIBUTE_TTL]): no store
    /// holds an answer for less, so a store that does not say is asked again
    /// too early, never too late.
    fn empty_answer_lifetime(&self) -> Duration {
        MIN_ATTRIBUTE_TTL
    }
}

/// One queryable trusted service's answer for an actor
/// ([AttributeLookup::get_answer_for_actor]).
#[derive(Debug, Clone)]
pub struct Answer {
    /// What it returned.
    pub attrs: Vec<Attribute>,
    /// Until when the answer holds: the soonest expiry of what it returned
    /// or, for an empty answer, the end of the store's answer lifetime. Past
    /// it, the actor is unknown as if it had been invalidated
    /// (`crate::freshness`).
    pub valid_until: SystemTime,
}

impl Answer {
    /// The answer `attrs`, holding until the soonest of their expiries or,
    /// if there are none, until `empty_until`.
    pub fn new(attrs: Vec<Attribute>, empty_until: SystemTime) -> Self {
        let valid_until = attrs
            .iter()
            .map(Attribute::get_expires)
            .min()
            .unwrap_or(empty_until);
        Answer { attrs, valid_until }
    }
}

/// Whether `attr` is one of an actor's anchors (`crate::freshness`): an
/// attribute no queryable trusted service vended, so it keys lookups and is
/// carried over by an enrichment. The visa service's own attributes, and the
/// claims of a service `credential` names (a credential-borne service the
/// policy declares). An attribute of any other source, a queryable service
/// or one the policy no longer declares, is not.
pub(crate) fn is_anchor(attr: &Attribute, credential: impl Fn(&str) -> bool) -> bool {
    attr.get_source() == libeval::attribute::SOURCE_ZPR || credential(attr.get_source())
}

/// Whether `source` is a credential-borne trusted service among `services`
/// (one with no lookup, [TrustedServiceInterface::lookup]): the kind test of
/// an enrichment and of what an enrichment must have used under a policy
/// (`crate::attr_refresh::current_under`), so the two cannot drift.
pub(crate) fn is_credential_borne(
    services: &[std::sync::Arc<dyn TrustedServiceInterface>],
    source: &str,
) -> bool {
    services
        .iter()
        .any(|service| service.get_source_id() == source && service.lookup().is_none())
}

/// The lookup identities of the anchors among `attrs` ([is_anchor]) under
/// the policy's `lookup_keys` ([lookup_identities]), each with the source
/// that issued it, sorted: what an enrichment asks by ([asked_by]), and what
/// an actor's stamp must have been asked by to be fresh (`crate::freshness`).
pub(crate) fn anchor_identities<'a>(
    lookup_keys: &[&str],
    attrs: impl Iterator<Item = &'a Attribute>,
    credential: impl Fn(&str) -> bool,
) -> Vec<Identity> {
    let mut identities: Vec<Identity> = attrs
        .filter(|attr| is_anchor(attr, &credential))
        .flat_map(|attr| {
            lookup_identities(lookup_keys, std::iter::once(attr))
                .into_iter()
                .map(|(key, value)| (attr.get_source().to_string(), key, value))
        })
        .collect();
    identities.sort_unstable();
    identities
}

/// What a trusted service is asked by for `identities`: each `(key, value)`
/// pair, without its issuer.
pub(crate) fn asked_by(identities: &[Identity]) -> Vec<(String, String)> {
    identities
        .iter()
        .map(|(_, key, value)| (key.clone(), value.clone()))
        .collect()
}

/// Enrich an actor whose anchors are `anchors` (`crate::freshness`): ask
/// every queryable service among `services` by the lookup identities the
/// anchors give under `lookup_keys` ([anchor_identities]), and derive the
/// user authority the answers install ([derive_user_authority]): a service
/// vending `user.*` attributes is the authority, unless an anchor or an
/// earlier service in `services` already is (zipline#26). The enrichment is
/// stamped with `fetched_at`, the position the journal had applied before
/// the caller read the policy and the anchors. The one path by which a
/// queryable service is asked: connect, join, reauthorize and the refresher
/// all enrich, so no lookup is keyed on what a service vended.
///
/// The enrichment holds until the soonest validity of the answers and of
/// the credential-borne claims among its lookup identities: past a claim's
/// expiry the key it was asked by is not vouched for.
///
/// The visa service's own actor (its anchors carry the visa service's CN as
/// the visa service's own attribute) is never looked up: its enrichment asks
/// nothing, so a trusted service's outage does not keep it from authorizing
/// itself (`crate::attr_refresh::never_looked_up`).
///
/// ## Errors
/// [ServiceError::AttributesIndeterminate] if a service fails, whole:
/// unknown means no, never "nothing", since some policy conditions are
/// satisfied by a missing attribute. Also if a service is to be asked and a
/// lookup identity is a claim of a credential-borne service that has
/// expired: no lookup is made with it.
pub(crate) async fn enrich(
    services: &[std::sync::Arc<dyn TrustedServiceInterface>],
    lookup_keys: &[&str],
    anchors: &[Attribute],
    fetched_at: u64,
) -> Result<crate::freshness::Enrichment, ServiceError> {
    let is_vs = anchors.iter().any(|attr| {
        attr.get_source() == libeval::attribute::SOURCE_ZPR
            && attr.get_key() == key::CN
            && attr.get_value().iter().any(|cn| cn == crate::config::VS_CN)
    });
    if is_vs {
        return Ok(crate::freshness::Enrichment {
            fetched_at,
            ..Default::default()
        });
    }
    let credential = |source: &str| is_credential_borne(services, source);
    let identities = anchor_identities(lookup_keys, anchors.iter(), credential);
    let asks_any = services.iter().any(|service| service.lookup().is_some());
    let identity_claims: Vec<&Attribute> = anchors
        .iter()
        .filter(|attr| {
            credential(attr.get_source())
                && identities
                    .iter()
                    .any(|(source, key, _)| source == attr.get_source() && key == attr.get_key())
        })
        .collect();
    if let Some(expired) = identity_claims
        .iter()
        .filter(|_| asks_any)
        .find(|attr| attr.is_expired())
    {
        return Err(ServiceError::AttributesIndeterminate(format!(
            "the lookup identity {} has expired",
            expired.get_key()
        )));
    }
    let mut authority = anchors
        .iter()
        .find(|attr| attr.get_key() == key::USER_AUTHORITY)
        .and_then(|attr| attr.get_value().first().cloned());
    let asked = SystemTime::now();
    let mut enrichment = crate::freshness::Enrichment {
        fetched_at,
        identities,
        ..Default::default()
    };
    for (source, answer) in TrustedServicesMgr::get_attributes_for_actor_from(
        services,
        &asked_by(&enrichment.identities),
        asked,
    )
    .await
    {
        let answer = answer.map_err(|e| {
            ServiceError::AttributesIndeterminate(format!(
                "trusted service {source} lookup failed: {e}"
            ))
        })?;
        // Recomputed per service, so the first vouching service in `services`
        // order wins.
        if let Some(derived) = derive_user_authority(&source, &answer.attrs, authority.as_deref()) {
            authority = Some(source.clone());
            enrichment.attrs.push(derived);
        }
        enrichment.attrs.extend(answer.attrs);
        enrichment.valid_until = Some(
            enrichment
                .valid_until
                .map_or(answer.valid_until, |held| held.min(answer.valid_until)),
        );
        enrichment.sources.push(source);
    }
    enrichment.sources.sort_unstable();
    enrichment.valid_until = enrichment.valid_until.map(|valid_until| {
        identity_claims
            .iter()
            .map(|attr| attr.get_expires())
            .fold(valid_until, SystemTime::min)
    });
    Ok(enrichment)
}

#[cfg(test)]
mod derive_tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    /// Build a source-stamped attribute expiring `secs` seconds from now.
    fn attr(source: &str, key: &str, value: &str, secs: u64) -> Attribute {
        AttributeSource::new(source)
            .builder(key)
            .expires(SystemTime::now() + Duration::from_secs(secs))
            .value(value)
    }

    /// A source vending `user.*` attributes yields a derived `user.zpr.authority`
    /// valued with the source id, stamped with that source, and expiring with the
    /// earliest-expiring vended user attribute.
    #[test]
    fn test_derive_user_authority_from_user_attrs() {
        let attrs = vec![
            attr("hr", "user.clearance", "classified", 600),
            attr("hr", "user.dept", "engineering", 300),
            attr("hr", "device.zpr.location", "hq", 60),
        ];
        let authority = derive_user_authority("hr", &attrs, None).expect("authority expected");
        assert_eq!(authority.get_key(), key::USER_AUTHORITY);
        assert_eq!(authority.get_value(), ["hr".to_string()]);
        assert_eq!(authority.get_source(), "hr");
        // Tracks the earliest user.* expiration (user.dept at ~300s), not the
        // device attribute's 60s and not user.clearance's 600s.
        assert_eq!(
            authority.get_expires(),
            attrs[1].get_expires(),
            "authority must expire with the earliest-expiring user attribute"
        );
    }

    /// A source vending only device attributes (or nothing) derives no user
    /// authority, preserving the fail-closed property of #144 for bare
    /// `allow users ...` rules.
    #[test]
    fn test_derive_user_authority_none_without_user_attrs() {
        let device_only = vec![attr("hr", "device.zpr.location", "hq", 600)];
        assert!(derive_user_authority("hr", &device_only, None).is_none());
        assert!(derive_user_authority("hr", &[], None).is_none());
    }

    /// Guard against the zipline#24 defect: the service that verified the
    /// credential owns `user.zpr.authority`. A source vending only decorating
    /// `user.*` attributes — here `happyfile` vending the tag `user.zpr.tag.lazy`
    /// — must NOT displace an authority already asserted by another source (the
    /// OIDC arm's `user.zpr.authority = google`): with a competing
    /// `existing_authority` the derivation returns `None` (zipline#25, plan
    /// task V2). Before that fix this test asserted the opposite — the derived
    /// value silently overwrote the authenticator's, last writer wins in
    /// `Actor::attrs` — which was the #24 characterization.
    #[test]
    fn test_derive_user_authority_displaces_competing_authority_zipline24() {
        let attrs = vec![attr("happyfile", "user.zpr.tag.lazy", "", 600)];
        assert!(
            derive_user_authority("happyfile", &attrs, Some("google")).is_none(),
            "a decorating source must not displace the authenticator's authority"
        );
    }

    /// The `!=` in the competing-authority guard is load-bearing: when the
    /// existing authority IS this source, derivation still proceeds so the
    /// authenticating service re-stamps the authority's expiry against its own
    /// current user record on every refresh (#324 — the authority must not
    /// outlive the record it vouches for). Blocking on `Some(_)` unconditionally
    /// would freeze the expiry and let the authority lapse mid-session.
    #[test]
    fn test_derive_user_authority_restamps_own_authority() {
        let attrs = vec![
            attr("google", "user.oidc-subject", "s-123", 600),
            attr("google", "user.dept", "engineering", 300),
        ];
        let authority = derive_user_authority("google", &attrs, Some("google"))
            .expect("the authenticating source must re-derive its own authority");
        assert_eq!(authority.get_key(), key::USER_AUTHORITY);
        assert_eq!(authority.get_value(), ["google".to_string()]);
        assert_eq!(authority.get_source(), "google");
        assert_eq!(
            authority.get_expires(),
            attrs[1].get_expires(),
            "expiry must be recomputed from the current ts_attrs on each pass"
        );
    }

    /// With no existing authority the derivation behaves exactly as today —
    /// the single-file-store case (#144 / #324) must not regress.
    #[test]
    fn test_derive_user_authority_without_existing_authority() {
        let attrs = vec![attr("hr", "user.dept", "engineering", 300)];
        let authority = derive_user_authority("hr", &attrs, None).expect("authority expected");
        assert_eq!(authority.get_value(), ["hr".to_string()]);
        assert_eq!(authority.get_expires(), attrs[0].get_expires());
    }

    /// A source that vends `user.zpr.authority` itself asserts the authority
    /// directly; nothing is derived on top of it.
    #[test]
    fn test_derive_user_authority_defers_to_explicit() {
        let attrs = vec![
            attr("hr", key::USER_AUTHORITY, "custom-authority", 600),
            attr("hr", "user.dept", "engineering", 300),
        ];
        assert!(derive_user_authority("hr", &attrs, None).is_none());
    }

    /// `user.zpr.authority` is always part of the lookup-identity set when the
    /// actor carries it (PR #5 review): it scopes per-issuer identities like an
    /// OIDC `sub` to the service that vouched for them, so it must reach the
    /// stores even though policy never declares it as an identity attribute.
    #[test]
    fn test_lookup_identities_includes_user_authority() {
        let attrs = vec![
            attr("google", key::USER_AUTHORITY, "google", 600),
            attr("google", "user.oidc-subject", "s-123", 600),
            attr("hr", "user.dept", "engineering", 600),
        ];
        let identities = lookup_identities(&["user.oidc-subject"], attrs.iter());
        assert!(
            identities.contains(&(key::USER_AUTHORITY.to_string(), "google".to_string())),
            "the authority pair must be in the lookup set: {identities:?}"
        );
        assert!(identities.contains(&("user.oidc-subject".to_string(), "s-123".to_string())));
        // Non-identity attributes still never leak into the lookup set.
        assert!(!identities.iter().any(|(k, _)| k == "user.dept"));

        // And it is not duplicated when policy also names it a lookup key.
        let identities =
            lookup_identities(&["user.oidc-subject", key::USER_AUTHORITY], attrs.iter());
        assert_eq!(
            identities
                .iter()
                .filter(|(k, _)| k == key::USER_AUTHORITY)
                .count(),
            1
        );
    }

    /// A store vending `attrs` from `source` whatever it is asked, recording
    /// the identities it was asked by, or failing.
    struct Store {
        source: &'static str,
        attrs: Vec<Attribute>,
        fail: bool,
        asked: std::sync::Mutex<Vec<(String, String)>>,
    }

    #[async_trait]
    impl AttributeLookup for Store {
        async fn get_attributes_for_actor(
            &self,
            identities: &[(String, String)],
        ) -> Result<Vec<Attribute>, ServiceError> {
            *self.asked.lock().unwrap() = identities.to_vec();
            if self.fail {
                return Err(ServiceError::TrustedServiceInit("down".into()));
            }
            Ok(self.attrs.clone())
        }
    }

    #[async_trait]
    impl TrustedServiceInterface for Store {
        async fn flush(&self) -> Result<(), ServiceError> {
            Ok(())
        }

        fn get_source_id(&self) -> &str {
            self.source
        }

        fn lookup(&self) -> Option<&dyn AttributeLookup> {
            Some(self)
        }
    }

    /// A store named `source` vending `attrs`, failing if `fail`.
    fn store(source: &'static str, attrs: Vec<Attribute>, fail: bool) -> std::sync::Arc<Store> {
        std::sync::Arc::new(Store {
            source,
            attrs,
            fail,
            asked: Default::default(),
        })
    }

    /// The enrichment asks every queryable store by the anchors' lookup
    /// identities alone, derives the user authority from the first store
    /// vending `user.*`, holds until the soonest expiry, and fails whole if
    /// one store fails.
    #[tokio::test]
    async fn test_enrich_asks_every_store_by_the_anchors() {
        let hr = store("hr", vec![attr("hr", "user.dept", "eng", 60)], false);
        let badges = store(
            "badges",
            vec![attr("badges", "device.badge", "b", 600)],
            false,
        );
        let services: Vec<std::sync::Arc<dyn TrustedServiceInterface>> =
            vec![hr.clone(), badges.clone()];
        let anchors = vec![
            Attribute::builder(key::CN).value("dev"),
            attr("hr", "user.sub", "vended", 600),
        ];
        let enrichment = enrich(&services, &[key::CN, "user.sub"], &anchors, 7)
            .await
            .unwrap();
        let by = vec![(key::CN.to_string(), "dev".to_string())];
        assert_eq!(
            *hr.asked.lock().unwrap(),
            by,
            "a vended attribute keys nothing"
        );
        assert_eq!(*badges.asked.lock().unwrap(), by);
        assert_eq!(asked_by(&enrichment.identities), by);
        assert_eq!(enrichment.fetched_at, 7);
        assert_eq!(enrichment.sources, ["badges", "hr"]);
        let authority = enrichment
            .attrs
            .iter()
            .find(|attr| attr.get_key() == key::USER_AUTHORITY)
            .expect("derived");
        assert_eq!(authority.get_value(), ["hr"]);
        let soonest = hr.attrs[0].get_expires();
        assert_eq!(enrichment.valid_until, Some(soonest));

        let down = store("down", Vec::new(), true);
        let services: Vec<std::sync::Arc<dyn TrustedServiceInterface>> = vec![hr, down];
        assert!(matches!(
            enrich(&services, &[key::CN], &anchors, 7).await,
            Err(ServiceError::AttributesIndeterminate(_))
        ));
    }

    /// No store is asked about the visa service's own actor, so one that is
    /// down doesn't stop it. A CN that a store vended makes nobody the visa
    /// service.
    #[tokio::test]
    async fn test_enrich_asks_nothing_about_the_visa_service() {
        let down = store("down", Vec::new(), true);
        let services: Vec<std::sync::Arc<dyn TrustedServiceInterface>> = vec![down.clone()];
        let own = Attribute::builder(key::CN).value(crate::config::VS_CN);
        let enrichment = enrich(&services, &[key::CN], &[own], 7).await.unwrap();
        assert!(enrichment.attrs.is_empty() && enrichment.sources.is_empty());
        assert_eq!(enrichment.fetched_at, 7);
        assert!(down.asked.lock().unwrap().is_empty(), "no store is asked");

        let vended = attr("down", key::CN, crate::config::VS_CN, 600);
        assert!(matches!(
            enrich(&services, &[key::CN], &[vended], 7).await,
            Err(ServiceError::AttributesIndeterminate(_))
        ));
    }

    /// No store is asked by a credential-borne claim that has expired.
    #[tokio::test]
    async fn test_enrich_refuses_an_expired_credential_identity() {
        let hr = store("hr", Vec::new(), false);
        let services: Vec<std::sync::Arc<dyn TrustedServiceInterface>> = vec![
            hr.clone(),
            crate::trusted_services::test_support::CredentialBorneService::new("idp"),
        ];
        let expired = Attribute::new(
            "user.sub".to_string(),
            vec!["alice".to_string()],
            SystemTime::now() - Duration::from_secs(1),
            "idp".to_string(),
        );
        assert!(matches!(
            enrich(&services, &["user.sub"], &[expired], 1).await,
            Err(ServiceError::AttributesIndeterminate(_))
        ));
        assert!(hr.asked.lock().unwrap().is_empty(), "no store is asked");
    }
}
