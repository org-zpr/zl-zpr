//! Coordination across the configured trusted services.

use arc_swap::ArcSwap;
use futures::future::join_all;
use std::sync::Arc;
use std::time::SystemTime;

use crate::error::ServiceError;
use crate::oidc::OidcTrustedService;

use super::{Answer, TrustedServiceInterface};

/// Coordinates concurrent access to the configured trusted-service implementations.
pub struct TrustedServicesMgr {
    services: ArcSwap<Vec<Arc<dyn TrustedServiceInterface>>>,
    /// The OIDC subset of `services`, kept typed so the connect path (C5) can
    /// reach provider-specific state (`params`, `keys`, `map_claims`) that the
    /// `dyn` interface deliberately does not expose. Every store in here is
    /// also in `services`; both lists are replaced together on policy install.
    oidc_services: ArcSwap<Vec<Arc<OidcTrustedService>>>,
}

impl TrustedServicesMgr {
    /// Create a manager with no configured services.
    pub fn new() -> Self {
        Self {
            services: ArcSwap::new(Arc::new(Vec::new())),
            oidc_services: ArcSwap::new(Arc::new(Vec::new())),
        }
    }

    /// Atomically replace the entire trusted-service list. The typed OIDC list
    /// is cleared. Production code publishes via [Self::update_services_with_oidc];
    /// this shorthand serves the many tests that register plain stores.
    #[cfg(test)]
    pub fn update_services(&self, services: Vec<Arc<dyn TrustedServiceInterface>>) {
        self.update_services_with_oidc(services, Vec::new());
    }

    /// Replace the trusted-service list together with its typed OIDC subset
    /// (each OIDC store appears in both). Two swaps, not one atom: readers of
    /// one list never join it against the other, they only look services up
    /// by id or issuer, so a momentary mismatch cannot misattribute a store.
    pub fn update_services_with_oidc(
        &self,
        services: Vec<Arc<dyn TrustedServiceInterface>>,
        oidc_services: Vec<Arc<OidcTrustedService>>,
    ) {
        self.services.store(Arc::new(services));
        self.oidc_services.store(Arc::new(oidc_services));
    }

    /// The OIDC trusted service pinned to `issuer`, when the current policy
    /// declares one. The connect path (C5) resolves the provider for an
    /// incoming token by its `iss` claim through this.
    #[allow(dead_code)] // consumed by the C5 connect path
    pub fn oidc_service_for_issuer(&self, issuer: &str) -> Option<Arc<OidcTrustedService>> {
        self.oidc_services
            .load()
            .iter()
            .find(|service| service.issuer() == issuer)
            .cloned()
    }

    /// Ask every given trusted service that can be queried
    /// ([TrustedServiceInterface::lookup]) concurrently for an actor's
    /// attributes, at `asked`. A source whose attributes arrive with a
    /// credential is not asked and has no entry in the result. Only the
    /// enrichment calls this ([super::enrich]).
    ///
    /// `identities` is the actor's lookup-identity (key, value) set; see
    /// [super::AttributeLookup::get_attributes_for_actor]. Takes an explicit
    /// store list — the connect path passes the stores captured in a
    /// [crate::policy_mgr::PolicySnapshot] rather than this manager's live
    /// list, pinning the whole authentication to one policy revision
    /// (PR #6 review).
    ///
    /// Each answer is paired with the service's source id so the caller can
    /// attribute it (e.g. to derive `user.zpr.authority` from the vending
    /// source) without trusting the source string stamped on the returned
    /// attributes themselves.
    pub async fn get_attributes_for_actor_from(
        services: &[Arc<dyn TrustedServiceInterface>],
        identities: &[(String, String)],
        asked: SystemTime,
    ) -> Vec<(String, Result<Answer, ServiceError>)> {
        let futures = services.iter().filter_map(|service| {
            let lookup = service.lookup()?;
            Some(async move {
                (
                    service.get_source_id().to_string(),
                    lookup.get_answer_for_actor(identities, asked).await,
                )
            })
        });
        join_all(futures).await
    }

    /// Query one named trusted service for an actor's attributes. A source that
    /// cannot be queried ([TrustedServiceInterface::lookup] is `None`) is not
    /// asked: the result is empty.
    ///
    /// `identities` is the actor's lookup-identity (key, value) set; see
    /// [super::AttributeLookup::get_attributes_for_actor].
    #[cfg(test)]
    pub async fn get_attributes_from_source_for_actor(
        &self,
        source_ident: &str,
        identities: &[(String, String)],
    ) -> Vec<Result<Vec<libeval::attribute::Attribute>, ServiceError>> {
        let snapshot = self.services.load_full();
        if let Some(service) = snapshot
            .iter()
            .find(|service| service.get_source_id() == source_ident)
        {
            let service = service.clone();
            return match service.lookup() {
                Some(lookup) => vec![lookup.get_attributes_for_actor(identities).await],
                None => Vec::new(),
            };
        }

        vec![Err(ServiceError::TrustedServiceNotFound(
            source_ident.to_string(),
        ))]
    }

    /// Whether the configured trusted service with this source id can be
    /// queried ([TrustedServiceInterface::lookup]): `Some(true)` for a
    /// queryable store, `Some(false)` for a service whose attributes arrive
    /// with a credential (OIDC), `None` when no such service is configured.
    pub fn source_is_queryable(&self, source_ident: &str) -> Option<bool> {
        self.services
            .load()
            .iter()
            .find(|service| service.get_source_id() == source_ident)
            .map(|service| service.lookup().is_some())
    }

    /// The source identifiers of the published trusted services that can be
    /// queried ([TrustedServiceInterface::lookup]).
    pub fn queryable_sources(&self) -> Vec<String> {
        self.services
            .load()
            .iter()
            .filter(|service| service.lookup().is_some())
            .map(|service| service.get_source_id().to_string())
            .collect()
    }

    /// The published trusted services: the stores the refresher enriches
    /// from ([super::enrich]).
    pub fn services(&self) -> Arc<Vec<Arc<dyn TrustedServiceInterface>>> {
        self.services.load_full()
    }

    /// The published store of the trusted service `source_ident`, if the
    /// current policy declares it.
    pub fn published(&self, source_ident: &str) -> Option<Arc<dyn TrustedServiceInterface>> {
        self.services
            .load()
            .iter()
            .find(|service| service.get_source_id() == source_ident)
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trusted_services::file_attribute_store::FileAttributeStore;
    use crate::trusted_services::test_support::CredentialBorneService;
    use crate::trusted_services::test_support::{test_mapper, write_fixture};
    use std::fs;
    use std::time::Duration;

    /// A source without a lookup is never asked: the concurrent query over a
    /// store list skips it, and a query naming it returns no result at all,
    /// while a queryable store beside it answers as before.
    #[tokio::test]
    async fn test_source_without_lookup_is_never_asked() {
        let fp = write_fixture(
            "vs-fas-no-lookup.json",
            r#"{"device.zpr.adapter.cn": {"alice": {"color": ["red"]}}}"#,
        );
        let file_store: Arc<dyn TrustedServiceInterface> = Arc::new(
            FileAttributeStore::new(
                "test".to_string(),
                test_mapper(),
                Duration::from_secs(3600),
                &fp,
            )
            .unwrap(),
        );
        let services: Vec<Arc<dyn TrustedServiceInterface>> =
            vec![file_store, CredentialBorneService::new("credential")];
        let alice = [("device.zpr.adapter.cn".to_string(), "alice".to_string())];

        let results =
            TrustedServicesMgr::get_attributes_for_actor_from(&services, &alice, SystemTime::now())
                .await;
        assert_eq!(results.len(), 1, "only the queryable store is asked");
        assert_eq!(results[0].0, "test");
        assert_eq!(results[0].1.as_ref().unwrap().attrs.len(), 1);

        let manager = TrustedServicesMgr::new();
        manager.update_services(services);
        assert_eq!(manager.source_is_queryable("test"), Some(true));
        assert_eq!(manager.source_is_queryable("credential"), Some(false));
        assert_eq!(manager.source_is_queryable("absent"), None);
        assert!(
            manager
                .get_attributes_from_source_for_actor("credential", &alice)
                .await
                .is_empty()
        );
        assert_eq!(
            manager
                .get_attributes_from_source_for_actor("test", &alice)
                .await
                .len(),
            1
        );

        fs::remove_file(&fp).unwrap();
    }
}
