use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::time::SystemTime;
use thiserror::Error;

use crate::attribute::key;
use crate::attribute::{Attribute, NEVER_EXPIRES, ROLE_ADAPTER, ROLE_NODE};
#[cfg(verus_only)]
use crate::verus_specs::*;
use vstd::prelude::*;

// TRUSTED: the error's text only; no proof depends on it.
#[derive(Debug, Error)]
pub enum AttributeError {
    #[error("attribute error: {0}")]
    AttributeError(String),
}

/// Role of the actor. Can be Adapter, Node. As a default
/// the actor starts as UNKNOWN.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Hash)]
pub enum Role {
    #[default]
    Unknown,
    Adapter,
    Node,
}

/// From the perspective of the evaluator, and actor is just a bunch of
/// attributes and provided services.  The provided services is stored
/// under the [Key::SERVICES] attribute key.
///
/// Equality compares attributes (by key, order-independent), identity keys (in
/// order) and the address, consistent with the [Hash] below. The visa service
/// uses it to tell whether a stored actor changed since it was loaded.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct Actor {
    // Attributes associated with this actor, keyed by attribute key.
    attrs: HashMap<String, Attribute>,

    // Once authenticated, an actor will have one or more identity attributes.
    // The names are kept here in order.
    identity_keys: Vec<String>,

    // Cache zpr_addr since we parse it.
    zpr_addr: Option<IpAddr>,
}

/// Hand written because [HashMap] is not [Hash]. Attributes are hashed in key
/// order so the result does not depend on insertion or map iteration order.
// TRUSTED: the proven code hashes an actor only in `fingerprint`, whose contract is trusted.
impl Hash for Actor {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut attrs: Vec<&Attribute> = self.attrs.values().collect();
        attrs.sort_by_key(|a| a.get_key());
        attrs.hash(state);
        self.identity_keys.hash(state);
        self.zpr_addr.hash(state);
    }
}

impl Actor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn attrs_iter(&self) -> impl Iterator<Item = &Attribute> {
        self.attrs.values()
    }

    pub fn identity_keys_iter(&self) -> impl Iterator<Item = &String> {
        self.identity_keys.iter()
    }

    /// Add the name of an identity attribute. The attribute must
    /// exist or an error is returned.  The `order` parameter is the
    /// priority of the key, 0 is highest.  Passing usize::MAX appends
    /// to the end.
    pub fn add_identity_key(&mut self, order: usize, key: &str) -> Result<(), AttributeError> {
        if !self.has_attribute_named(key) {
            return Err(AttributeError::AttributeError(format!(
                "cannot add identity key '{}', attribute not present",
                key
            )));
        }
        if order >= self.identity_keys.len() {
            self.identity_keys.push(key.to_string());
        } else {
            self.identity_keys.insert(order, key.to_string());
        }
        Ok(())
    }

    /// Adds or replaces the attribute with name `key`.  Assumes a single value attribute.
    /// Only used in tests.
    #[cfg(test)]
    pub fn add_attr_from_parts(
        &mut self,
        key: &str,
        value: &str,
        expires_in: std::time::Duration,
    ) -> Result<(), AttributeError> {
        self.add_attribute(Attribute::builder(key).expires_in(expires_in).value(value))
    }

    /// Adds or replaces the attribute on the actor.
    pub fn add_attribute(&mut self, attr: Attribute) -> Result<(), AttributeError> {
        let key = attr.get_key().to_string();
        // Attributes may be valueless (e.g. tags); the keys below require one value.
        let first_value = attr.get_value().first().map(|s| s.as_str()).unwrap_or("");
        match key.as_str() {
            key::ZPR_ADDR => {
                if let Ok(ip) = first_value.parse::<IpAddr>() {
                    self.zpr_addr = Some(ip);
                } else {
                    return Err(AttributeError::AttributeError(format!(
                        "Invalid IP address in zpr.addr attribute: '{first_value}'"
                    )));
                }
            }
            // Validated on the way in so the getters can trust what is in the map.
            key::ROLE => {
                if first_value != ROLE_ADAPTER && first_value != ROLE_NODE {
                    return Err(AttributeError::AttributeError(format!(
                        "role must be 'node' or 'adapter', not: '{first_value}'"
                    )));
                }
            }
            _ => (),
        }
        self.attrs.insert(key, attr);
        Ok(())
    }

    /// Removes the attribute named `key`, clearing the cached ZPR address if that is
    /// what went away, and dropping it from the identity keys. Returns the removed
    /// attribute, or None if the actor did not have one.
    pub fn remove_attribute(&mut self, key: &str) -> Option<Attribute> {
        let attr = self.attrs.remove(key)?;
        if key == key::ZPR_ADDR {
            self.zpr_addr = None;
        }
        self.identity_keys.retain(|k| k != key);
        Some(attr)
    }

    pub fn get_attribute(&self, key: &str) -> Option<&Attribute> {
        self.attrs.get(key)
    }

    /// First value of the attribute named `key`, if the actor has one.
    fn single(&self, key: &str) -> Option<&str> {
        self.attrs.get(key)?.get_value().first().map(|s| s.as_str())
    }

    /// If there are identity attributes, the values are copied and returned here
    /// in order.
    pub fn get_identity(&self) -> Option<Vec<String>> {
        if self.identity_keys.is_empty() {
            None
        } else {
            let mut identity_values: Vec<String> = Vec::new();
            for key in &self.identity_keys {
                if let Some(attr) = self.get_attribute(key)
                    && let Some(v) = attr.get_value().first()
                {
                    identity_values.push(v.clone());
                }
            }
            Some(identity_values)
        }
    }

    pub fn is_provider(&self) -> bool {
        self.single(key::SERVICES).is_some_and(|s| !s.is_empty())
    }

    /// Role as recorded in the [key::ROLE] attribute. Unknown if there is none.
    pub fn get_role(&self) -> Role {
        match self.single(key::ROLE) {
            Some(ROLE_NODE) => Role::Node,
            Some(ROLE_ADAPTER) => Role::Adapter,
            _ => Role::Unknown,
        }
    }

    pub fn get_zpr_addr(&self) -> Option<&IpAddr> {
        self.zpr_addr.as_ref()
    }

    /// Replace the set of services this actor provides ([key::SERVICES]). The set
    /// comes from policy (the join policies the actor matches), never from a claim,
    /// so it does not expire. An empty set removes the attribute: the actor is then
    /// not a provider at all.
    pub fn set_services(&mut self, services: HashSet<String>) {
        self.attrs.remove(key::SERVICES);
        if services.is_empty() {
            return;
        }
        // Sorted, so the stored attribute does not depend on hash order.
        let mut services: Vec<String> = services.into_iter().collect();
        services.sort();
        let attr = Attribute::builder(key::SERVICES)
            .expires_in(NEVER_EXPIRES)
            .values(services);
        self.attrs.insert(key::SERVICES.to_string(), attr);
    }

    pub fn services_iter(&self) -> impl Iterator<Item = &str> {
        self.attrs
            .get(key::SERVICES)
            .into_iter()
            .flat_map(|attr| attr.get_value().iter().map(|s| s.as_str()))
    }
}

verus! {

impl Actor {
    /// True if the actor's role is node.
    pub fn is_node(&self) -> (node: bool)
        ensures node == is_node_actor(attrs(*self)),
    {
        proof {
            // An attribute without values has no role text.
            reveal_strlit("node");
            assert(ROLE_NODE@.len() == 4);
        }
        match self.get_attribute(key::ROLE) {
            Some(role) => {
                let values = role.get_value();
                !values.is_empty() && values[0].as_str() == ROLE_NODE
            }
            None => false,
        }
    }

    /// The CN, if the actor has one.
    pub fn get_cn(&self) -> (cn: Option<&str>)
        ensures
            cn is Some == actor_cn(attrs(*self)) is Some,
            cn matches Some(cn) ==> actor_cn(attrs(*self)) == Some(cn@),
    {
        match self.get_attribute(key::CN) {
            Some(attr) => {
                let values = attr.get_value();
                if values.is_empty() { None } else { Some(values[0].as_str()) }
            }
            None => None,
        }
    }

    /// The names of the identity attributes, in order.
    // TRUSTED: returns the `identity_keys` field.
    #[verifier::external_body]
    fn identity_key_names(&self) -> (names: &[String])
        ensures texts(names@) == identity_keys(*self),
    {
        &self.identity_keys
    }

    /// The soonest expiration among the attributes named in `keys` that the actor holds, and the
    /// key of the attribute that sets it: the first in `keys` if several expire together. None if
    /// the actor holds none of them.
    pub fn soonest_expiration(&self, keys: &[String]) -> (soonest: Option<(SystemTime, String)>)
        ensures is_soonest(attrs(*self), texts(keys@), soonest),
    {
        let mut soonest: Option<(SystemTime, String)> = None;
        for i in 0..keys.len()
            invariant
                // The soonest among the keys looked at so far.
                is_soonest(attrs(*self), texts(keys@).take(i as int), soonest),
        {
            let ghost seen = texts(keys@).take(i as int);
            let ghost before = soonest;
            proof { assert(texts(keys@).take(i + 1) =~= seen.push(keys@[i as int]@)); }
            if let Some(attr) = self.get_attribute(keys[i].as_str()) {
                let expires = attr.get_expires();
                let sooner = match &soonest {
                    Some((time, _)) => expires < *time,
                    None => true,
                };
                if sooner {
                    soonest = Some((expires, keys[i].clone()));
                    proof { assert(seen.push(keys@[i as int]@)[i as int] == keys@[i as int]@); }
                }
            }
            proof {
                // A gate among the keys seen before is still among them.
                if let Some((_, gate)) = before {
                    let at = choose|at: int| 0 <= at < seen.len() && seen[at] == gate@;
                    assert(seen.push(keys@[i as int]@)[at] == gate@);
                }
            }
        }
        proof { assert(texts(keys@).take(keys@.len() as int) =~= texts(keys@)); }
        soonest
    }

    /// TODO: Figure out all the details of how we hold authentication data.
    ///
    /// Returns the minimum expiration time from:
    /// - [key::DEVICE_AUTHORITY] attribute, if present.
    /// - [key::USER_AUTHORITY] attribute, if present.
    /// - any `identity` attributes, if present.
    /// - ELSE: None.
    ///
    /// If there are no identity keys we assume there is no authentication and return None.
    pub fn get_authentication_expiration(&self) -> (expiry: Option<SystemTime>)
        ensures
            // The time of the credential that runs out first, or None if there is no credential.
            exists|soonest: Option<(SystemTime, String)>| {
                &&& #[trigger] is_soonest(attrs(*self), authentication_keys(*self), soonest)
                &&& expiry == match soonest { Some((time, _)) => Some(time), None => None }
            },
    {
        match self.get_authentication_expiration_with_gate() {
            Some((expiry, _gate)) => Some(expiry),
            None => None,
        }
    }

    /// As [Actor::get_authentication_expiration], but also names the *gate* — the
    /// attribute key whose expiration drives the result — so callers acting on an
    /// expiry (e.g. the auth-expiry sweep) can log which credential ran out.
    pub fn get_authentication_expiration_with_gate(&self) -> (soonest: Option<(SystemTime, String)>)
        ensures is_soonest(attrs(*self), authentication_keys(*self), soonest),
    {
        let mut keys = vec![key::DEVICE_AUTHORITY.to_string(), key::USER_AUTHORITY.to_string()];
        let names = self.identity_key_names();
        for i in 0..names.len()
            invariant
                texts(names@) == identity_keys(*self),
                // The two authorities, then the identity attributes looked at so far.
                texts(keys@) =~= seq![key::DEVICE_AUTHORITY@, key::USER_AUTHORITY@]
                    + texts(names@).take(i as int),
        {
            let ghost before = texts(keys@);
            keys.push(names[i].clone());
            proof {
                assert(texts(keys@) =~= before.push(names@[i as int]@));
                assert(texts(names@).take(i + 1) =~= texts(names@).take(i as int).push(names@[i as int]@));
            }
        }
        proof { assert(texts(keys@) =~= authentication_keys(*self)); }
        self.soonest_expiration(&keys)
    }

    /// The attributes that are not the result of an earlier policy decision: all but
    /// [key::POLICY_STAMPED]. Only these may take part in matching join policies again.
    // TRUSTED: filters the values of the actor's hash map, each stored under its own key;
    // test_unstamped_attributes in this file checks it.
    #[verifier::external_body]
    pub(crate) fn unstamped_attributes(&self) -> (claims: Vec<Attribute>)
        ensures claims@.to_set() == unstamped(attrs(*self)).values(),
    {
        self.attrs_iter()
            .filter(|attr| !key::POLICY_STAMPED.contains(&attr.get_key()))
            .cloned()
            .collect()
    }

    /// A text that identifies the actor by all it holds, for one with no identity attribute.
    // TRUSTED: hashes every attribute, in key order; test_fingerprint_contract in this file checks that the text depends
    // on them alone, and differs when one does. The hash also takes in the identity keys and the cached address, which
    // are both empty for the only actors it is asked for.
    #[verifier::external_body]
    pub(crate) fn fingerprint(&self) -> (text: String)
        requires
            // The actor has nothing that identifies it.
            identity_keys(*self).len() == 0,
            !attrs(*self).contains_key(key::ZPR_ADDR@),
        ensures text@ == fingerprint_text(attrs(*self)),
    {
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        format!("hash:{:x}", hasher.finish())
    }

    /// True if the actor provides the service, that is, if [key::SERVICES] lists it.
    pub fn provides(&self, service_id: &str) -> (provided: bool)
        ensures provided == hosts(attrs(*self), service_id@),
    {
        match self.get_attribute(key::SERVICES) {
            Some(services) => services.value_has(service_id),
            None => false,
        }
    }

    /// TRUE if the actor holds the attribute, whatever its value.
    pub(crate) fn has_attribute_named(&self, key: &str) -> (held: bool)
        ensures held == attrs(*self).contains_key(key@),
    {
        self.get_attribute(key).is_some()
    }

    /// TRUE if the attribute has exactly this one value.
    pub(crate) fn has_attribute_value(&self, key: &str, value: &str) -> (held: bool)
        ensures held == holds_only(attrs(*self), key@, value@),
    {
        match self.get_attribute(key) {
            Some(attr) => attr.is_single_value(value),
            None => false,
        }
    }

    /// TRUE if all attribute values are present.
    pub(crate) fn has_attribute_values(&self, key: &str, values: &[String]) -> (held: bool)
        ensures held == holds_all(attrs(*self), key@, values@),
    {
        match self.get_attribute(key) {
            Some(attr) => attr.value_has_all(values),
            None => false,
        }
    }

    /// TRUE if any attribute value from `values` is present.
    pub(crate) fn has_any_attribute_values(&self, key: &str, values: &[String]) -> (held: bool)
        ensures held == holds_any(attrs(*self), key@, values@),
    {
        match self.get_attribute(key) {
            Some(attr) => attr.value_has_any(values),
            None => false,
        }
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// set_services replaces the provided-services attribute, and an empty set
    /// removes it so the actor is no longer a provider (zipline#181).
    #[test]
    fn test_set_services_replaces_and_clears() {
        let mut actor = Actor::new();
        actor.set_services(HashSet::from(["ssh".to_string(), "plex".to_string()]));
        assert!(actor.provides("ssh") && actor.provides("plex"));
        assert!(actor.is_provider());

        actor.set_services(HashSet::from(["plex".to_string()]));
        assert!(!actor.provides("ssh"));
        assert!(actor.provides("plex"));

        actor.set_services(HashSet::new());
        assert!(!actor.is_provider());
        assert!(!actor.has_attribute_named(key::SERVICES));
    }

    /// With both namespaced authority attributes present at different expiries,
    /// get_authentication_expiration returns the minimum of the two.
    #[test]
    fn test_expiration_min_over_namespaced_authorities() {
        let mut actor = Actor::new();
        actor
            .add_attribute(
                Attribute::builder(key::DEVICE_AUTHORITY)
                    .expires_in(Duration::from_secs(7200))
                    .value(key::AUTHORITY_METHOD_BOOTSTRAP),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder(key::USER_AUTHORITY)
                    .expires_in(Duration::from_secs(60))
                    .value("some-oidc-issuer"),
            )
            .unwrap();

        let user_expiry = actor
            .get_attribute(key::USER_AUTHORITY)
            .unwrap()
            .get_expires();
        assert_eq!(
            actor.get_authentication_expiration(),
            Some(user_expiry),
            "expiration must be the min over the namespaced authority attributes"
        );
    }

    /// With no authority attribute and no identity keys there is no authentication,
    /// so get_authentication_expiration is None.
    #[test]
    fn test_expiration_none_without_authority_or_identity() {
        let actor = Actor::new();
        assert_eq!(actor.get_authentication_expiration(), None);
    }

    /// The gate variant names the credential that drives the expiry: with
    /// device.zpr.authority expiring soonest, the gate is that key; when an
    /// identity attribute expires soonest instead, the gate is the identity key.
    #[test]
    fn test_auth_expiration_gate_names_driving_credential() {
        // Device authority expires soonest.
        let mut actor = Actor::new();
        actor
            .add_attribute(
                Attribute::builder(key::DEVICE_AUTHORITY)
                    .expires_in(Duration::from_secs(60))
                    .value(key::AUTHORITY_METHOD_BOOTSTRAP),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder(key::USER_AUTHORITY)
                    .expires_in(Duration::from_secs(7200))
                    .value("some-oidc-issuer"),
            )
            .unwrap();
        let device_expiry = actor
            .get_attribute(key::DEVICE_AUTHORITY)
            .unwrap()
            .get_expires();
        assert_eq!(
            actor.get_authentication_expiration_with_gate(),
            Some((device_expiry, key::DEVICE_AUTHORITY.to_string())),
            "gate must be the authority attribute that expires soonest"
        );
        // The plain accessor must agree with the gated one.
        assert_eq!(actor.get_authentication_expiration(), Some(device_expiry));

        // An identity attribute expiring sooner than every authority wins.
        let mut actor = Actor::new();
        actor
            .add_attribute(
                Attribute::builder(key::USER_AUTHORITY)
                    .expires_in(Duration::from_secs(7200))
                    .value("some-oidc-issuer"),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder("user.oidc-subject")
                    .expires_in(Duration::from_secs(30))
                    .value("someone@example.com"),
            )
            .unwrap();
        actor
            .add_identity_key(usize::MAX, "user.oidc-subject")
            .unwrap();
        let identity_expiry = actor
            .get_attribute("user.oidc-subject")
            .unwrap()
            .get_expires();
        assert_eq!(
            actor.get_authentication_expiration_with_gate(),
            Some((identity_expiry, "user.oidc-subject".to_string())),
            "gate must be the identity attribute when it expires soonest"
        );

        // No credentials at all: no expiration, no gate.
        assert_eq!(Actor::new().get_authentication_expiration_with_gate(), None);
    }

    #[test]
    fn test_add_attribute_zpr_addr_ipv4() {
        let mut actor = Actor::new();
        let attr = Attribute::builder(key::ZPR_ADDR)
            .expires_in(Duration::from_secs(3600))
            .value("192.168.1.100");
        let result = actor.add_attribute(attr);

        assert!(result.is_ok());
        assert_eq!(
            actor.get_zpr_addr(),
            Some(&"192.168.1.100".parse().unwrap())
        );
        assert_eq!(actor.attrs.len(), 1);
    }

    #[test]
    fn test_add_attribute_zpr_addr_ipv6() {
        let mut actor = Actor::new();
        let attr = Attribute::builder(key::ZPR_ADDR)
            .expires_in(Duration::from_secs(3600))
            .value("::1");
        let result = actor.add_attribute(attr);

        assert!(result.is_ok());
        assert_eq!(actor.get_zpr_addr(), Some(&"::1".parse().unwrap()));
        assert_eq!(actor.attrs.len(), 1);
    }

    #[test]
    fn test_add_attribute_zpr_addr_invalid() {
        let mut actor = Actor::new();
        let attr = Attribute::builder(key::ZPR_ADDR)
            .expires_in(Duration::from_secs(3600))
            .value("not-an-ip-address");
        let result = actor.add_attribute(attr);

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Invalid IP address")
        );
        assert_eq!(actor.get_zpr_addr(), None); // Should remain None
        assert_eq!(actor.attrs.len(), 0); // Attribute should not be added on error
    }

    #[test]
    fn test_add_attribute_services_non_empty() {
        let mut actor = Actor::new();
        let attr = Attribute::builder(key::SERVICES)
            .expires_in(Duration::from_secs(3600))
            .values(&["auth", "database", "logging"]);
        let result = actor.add_attribute(attr);

        assert!(result.is_ok());
        assert!(actor.is_provider());
        assert_eq!(actor.attrs.len(), 1);
    }

    #[test]
    fn test_services_iter_handles_multi() {
        let mut actor = Actor::new();
        let attr = Attribute::builder(key::SERVICES)
            .expires_in(Duration::from_secs(3600))
            .values(&["auth", "database", "logging"]);
        let result = actor.add_attribute(attr);

        assert!(result.is_ok());

        let services: Vec<&str> = actor.services_iter().collect();
        assert_eq!(services, vec!["auth", "database", "logging"]);
    }

    #[test]
    fn test_add_attribute_services_empty() {
        let mut actor = Actor::new();
        let attr = Attribute::builder(key::SERVICES)
            .expires_in(Duration::from_secs(3600))
            .value("");

        let result = actor.add_attribute(attr);

        assert!(result.is_ok());
        assert!(!actor.is_provider());
        assert_eq!(actor.attrs.len(), 1);
    }

    #[test]
    fn test_add_attribute_cn() {
        let mut actor = Actor::new();
        let attr = Attribute::builder(key::CN)
            .expires_in(Duration::from_secs(3600))
            .value("my-test-node");

        let result = actor.add_attribute(attr);

        assert!(result.is_ok());
        assert_eq!(actor.get_cn(), Some("my-test-node"));
        assert_eq!(actor.attrs.len(), 1);
    }

    #[test]
    fn test_add_attribute_role_adapter() {
        let mut actor = Actor::new();
        let attr = Attribute::builder(key::ROLE)
            .expires_in(Duration::from_secs(3600))
            .value(ROLE_ADAPTER);

        let result = actor.add_attribute(attr);

        assert!(result.is_ok());
        assert_eq!(actor.get_role(), Role::Adapter);
        assert!(!actor.is_node());
        assert_eq!(actor.attrs.len(), 1);
    }

    #[test]
    fn test_add_attribute_role_node() {
        let mut actor = Actor::new();
        let attr = Attribute::builder(key::ROLE)
            .expires_in(Duration::from_secs(3600))
            .value(ROLE_NODE);
        let result = actor.add_attribute(attr);

        assert!(result.is_ok());
        assert_eq!(actor.get_role(), Role::Node);
        assert!(actor.is_node());
        assert_eq!(actor.attrs.len(), 1);
    }

    #[test]
    fn test_add_attribute_role_invalid() {
        let mut actor = Actor::new();
        let attr = Attribute::builder(key::ROLE)
            .expires_in(Duration::from_secs(3600))
            .value("invalid-role");
        let result = actor.add_attribute(attr);

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("role must be"));
        assert_eq!(actor.get_role(), Role::Unknown); // Should remain unchanged
        assert_eq!(actor.attrs.len(), 0); // Attribute should not be added on error
    }

    #[test]
    fn test_add_attribute_non_special_key() {
        let mut actor = Actor::new();
        let attr = Attribute::builder("custom.attribute")
            .expires_in(Duration::from_secs(3600))
            .value("custom-value");

        let result = actor.add_attribute(attr);

        assert!(result.is_ok());
        // All internal fields should remain at their defaults
        assert_eq!(actor.get_zpr_addr(), None);
        assert!(!actor.is_provider());
        assert_eq!(actor.get_cn(), None);
        assert_eq!(actor.get_role(), Role::Unknown);
        // But the attribute should be added to the list
        assert_eq!(actor.attrs.len(), 1);
        assert!(actor.has_attribute_named("custom.attribute"));
        assert!(actor.has_attribute_value("custom.attribute", "custom-value"));
    }

    #[test]
    fn test_add_attribute_overwrites_internal_fields() {
        let mut actor = Actor::new();

        // Set initial values
        let initial_attr = Attribute::builder(key::ROLE)
            .expires_in(Duration::from_secs(3600))
            .value(ROLE_ADAPTER);
        assert!(actor.add_attribute(initial_attr).is_ok());
        assert_eq!(actor.get_role(), Role::Adapter);

        // Overwrite with new value
        let new_attr = Attribute::builder(key::ROLE)
            .expires_in(Duration::from_secs(3600))
            .value(ROLE_NODE);
        assert!(actor.add_attribute(new_attr).is_ok());

        // Should have the new value
        assert_eq!(actor.get_role(), Role::Node);
        assert!(actor.is_node());
        assert_eq!(actor.attrs.len(), 1); // Same key, so the second replaces the first
    }

    #[test]
    fn test_add_identity_key_success() {
        let mut actor = Actor::new();
        // First add an attribute that can be used as an identity
        let attr = Attribute::builder("user.email")
            .expires_in(Duration::from_secs(3600))
            .value("test@example.com");
        actor.add_attribute(attr).unwrap();

        // Now add it as an identity key
        let result = actor.add_identity_key(0, "user.email");

        assert!(result.is_ok());
        assert_eq!(actor.identity_keys.len(), 1);
        assert_eq!(actor.identity_keys[0], "user.email");
    }

    #[test]
    fn test_add_identity_key_missing_attribute() {
        let mut actor = Actor::new();

        // Try to add an identity key for an attribute that doesn't exist
        let result = actor.add_identity_key(0, "user.email");

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("attribute not present")
        );
        assert_eq!(actor.identity_keys.len(), 0);
    }

    #[test]
    fn test_add_identity_key_at_beginning() {
        let mut actor = Actor::new();
        // Add multiple attributes
        actor
            .add_attribute(
                Attribute::builder("user.email")
                    .expires_in(Duration::from_secs(3600))
                    .value("test@example.com"),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder("user.id")
                    .expires_in(Duration::from_secs(3600))
                    .value("12345"),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder("user.name")
                    .expires_in(Duration::from_secs(3600))
                    .value("John Doe"),
            )
            .unwrap();

        // Add identity keys in specific order
        actor.add_identity_key(0, "user.email").unwrap();
        actor.add_identity_key(0, "user.id").unwrap(); // Insert at beginning

        assert_eq!(actor.identity_keys.len(), 2);
        assert_eq!(actor.identity_keys[0], "user.id");
        assert_eq!(actor.identity_keys[1], "user.email");
    }

    #[test]
    fn test_add_identity_key_at_end() {
        let mut actor = Actor::new();
        // Add multiple attributes
        actor
            .add_attribute(
                Attribute::builder("user.email")
                    .expires_in(Duration::from_secs(3600))
                    .value("test@example.com"),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder("user.id")
                    .expires_in(Duration::from_secs(3600))
                    .value("12345"),
            )
            .unwrap();

        // Add identity keys
        actor.add_identity_key(0, "user.email").unwrap();
        actor.add_identity_key(usize::MAX, "user.id").unwrap(); // Append to end

        assert_eq!(actor.identity_keys.len(), 2);
        assert_eq!(actor.identity_keys[0], "user.email");
        assert_eq!(actor.identity_keys[1], "user.id");
    }

    #[test]
    fn test_add_identity_key_in_middle() {
        let mut actor = Actor::new();
        // Add multiple attributes
        actor
            .add_attribute(
                Attribute::builder("user.email")
                    .expires_in(Duration::from_secs(3600))
                    .value("test@example.com"),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder("user.id")
                    .expires_in(Duration::from_secs(3600))
                    .value("12345"),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder("user.name")
                    .expires_in(Duration::from_secs(3600))
                    .value("John Doe"),
            )
            .unwrap();

        // Add identity keys
        actor.add_identity_key(0, "user.email").unwrap();
        actor.add_identity_key(1, "user.name").unwrap();
        actor.add_identity_key(1, "user.id").unwrap(); // Insert in middle

        assert_eq!(actor.identity_keys.len(), 3);
        assert_eq!(actor.identity_keys[0], "user.email");
        assert_eq!(actor.identity_keys[1], "user.id");
        assert_eq!(actor.identity_keys[2], "user.name");
    }

    #[test]
    fn test_get_identity_empty() {
        let actor = Actor::new();

        let identity = actor.get_identity();

        assert!(identity.is_none());
    }

    #[test]
    fn test_get_identity_single_key() {
        let mut actor = Actor::new();
        actor
            .add_attribute(
                Attribute::builder("user.email")
                    .expires_in(Duration::from_secs(3600))
                    .value("test@example.com"),
            )
            .unwrap();
        actor.add_identity_key(0, "user.email").unwrap();

        let identity = actor.get_identity();

        assert!(identity.is_some());
        let identity = identity.unwrap();
        assert_eq!(identity.len(), 1);
        assert_eq!(identity[0], "test@example.com");
    }

    #[test]
    fn test_get_identity_multiple_keys() {
        let mut actor = Actor::new();
        actor
            .add_attribute(
                Attribute::builder("user.email")
                    .expires_in(Duration::from_secs(3600))
                    .value("test@example.com"),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder("user.id")
                    .expires_in(Duration::from_secs(3600))
                    .value("12345"),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder("user.name")
                    .expires_in(Duration::from_secs(3600))
                    .value("John Doe"),
            )
            .unwrap();

        actor.add_identity_key(0, "user.email").unwrap();
        actor.add_identity_key(1, "user.id").unwrap();
        actor.add_identity_key(2, "user.name").unwrap();

        let identity = actor.get_identity();

        assert!(identity.is_some());
        let identity = identity.unwrap();
        assert_eq!(identity.len(), 3);
        assert_eq!(identity[0], "test@example.com");
        assert_eq!(identity[1], "12345");
        assert_eq!(identity[2], "John Doe");
    }

    #[test]
    fn test_get_authentication_expiration_no_identity_keys() {
        let actor = Actor::new();
        assert!(actor.get_authentication_expiration().is_none());
    }

    #[test]
    fn test_get_authentication_expiration_single_key() {
        let mut actor = Actor::new();
        let attr = Attribute::builder("user.email")
            .expires_in(Duration::from_secs(3600))
            .value("test@example.com");
        let expected = attr.get_expires();
        actor.add_attribute(attr).unwrap();
        actor.add_identity_key(0, "user.email").unwrap();

        assert_eq!(actor.get_authentication_expiration(), Some(expected));
    }

    #[test]
    fn test_get_authentication_expiration_returns_soonest() {
        let mut actor = Actor::new();
        let soon = Attribute::builder("user.id")
            .expires_in(Duration::from_secs(60))
            .value("42");
        let later = Attribute::builder("user.email")
            .expires_in(Duration::from_secs(3600))
            .value("test@example.com");
        let soonest_expiry = soon.get_expires();
        actor.add_attribute(soon).unwrap();
        actor.add_attribute(later).unwrap();
        actor.add_identity_key(0, "user.email").unwrap();
        actor.add_identity_key(1, "user.id").unwrap();

        assert_eq!(actor.get_authentication_expiration(), Some(soonest_expiry));
    }

    #[test]
    fn test_get_authentication_expiration_non_identity_attrs_ignored() {
        let mut actor = Actor::new();
        // This attribute is NOT an identity key — should not affect the result
        actor
            .add_attribute(
                Attribute::builder("custom.attr")
                    .expires_in(Duration::from_secs(10))
                    .value("irrelevant"),
            )
            .unwrap();
        let attr = Attribute::builder("user.email")
            .expires_in(Duration::from_secs(3600))
            .value("test@example.com");
        let expected = attr.get_expires();
        actor.add_attribute(attr).unwrap();
        actor.add_identity_key(0, "user.email").unwrap();

        assert_eq!(actor.get_authentication_expiration(), Some(expected));
    }

    #[test]
    fn test_get_identity_preserves_order() {
        let mut actor = Actor::new();
        actor
            .add_attribute(
                Attribute::builder("attr.a")
                    .expires_in(Duration::from_secs(3600))
                    .value("value_a"),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder("attr.b")
                    .expires_in(Duration::from_secs(3600))
                    .value("value_b"),
            )
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder("attr.c")
                    .expires_in(Duration::from_secs(3600))
                    .value("value_c"),
            )
            .unwrap();

        // Add in specific order: b, c, a
        actor.add_identity_key(0, "attr.b").unwrap();
        actor.add_identity_key(1, "attr.c").unwrap();
        actor.add_identity_key(2, "attr.a").unwrap();

        let identity = actor.get_identity();

        assert!(identity.is_some());
        let identity = identity.unwrap();
        assert_eq!(identity.len(), 3);
        // Should return values in the order keys were added
        assert_eq!(identity[0], "value_b");
        assert_eq!(identity[1], "value_c");
        assert_eq!(identity[2], "value_a");
    }

    /// Equality ignores the order attributes were added in, and sees any
    /// changed attribute value (zl-zipline#247: the visa service's
    /// unchanged-actor recheck).
    #[test]
    fn test_equality_ignores_insertion_order_and_sees_value_changes() {
        let attr = |key: &str, value: &str| {
            Attribute::builder(key)
                .expires(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000))
                .value(value)
        };
        let mut a = Actor::new();
        a.add_attribute(attr("attr.a", "1")).unwrap();
        a.add_attribute(attr("attr.b", "2")).unwrap();
        let mut b = Actor::new();
        b.add_attribute(attr("attr.b", "2")).unwrap();
        b.add_attribute(attr("attr.a", "1")).unwrap();
        assert_eq!(a, b);

        b.add_attribute(attr("attr.b", "3")).unwrap();
        assert_ne!(a, b);
    }

    // The next four check what the proofs take on trust about this file (verus_specs.rs).

    #[test]
    fn test_add_attribute_contract() {
        let attr = |key: &str, value: &str| Attribute::builder(key).value(value);
        let mut actor = Actor::new();
        assert_eq!(
            (
                actor.attrs_iter().count(),
                actor.identity_keys_iter().count()
            ),
            (0, 0)
        );
        actor.add_attribute(attr("a", "1")).unwrap();
        actor.add_attribute(attr(key::ZPR_ADDR, "fd5a::1")).unwrap();
        actor.add_attribute(attr(key::ROLE, ROLE_NODE)).unwrap();
        actor.add_identity_key(usize::MAX, "a").unwrap();
        let before = actor.clone();
        // Refused values leave the actor as it was.
        assert!(
            actor
                .add_attribute(attr(key::ZPR_ADDR, "nonsense"))
                .is_err()
        );
        assert!(actor.add_attribute(attr(key::ROLE, "king")).is_err());
        let no_value = Attribute::builder(key::ROLE).values(Vec::<String>::new());
        assert!(actor.add_attribute(no_value).is_err());
        assert_eq!(actor, before);
        // An accepted one replaces its key and nothing else.
        let new = attr("a", "2");
        actor.add_attribute(new.clone()).unwrap();
        assert_eq!(actor.get_attribute("a"), Some(&new));
        for key in [key::ZPR_ADDR, key::ROLE] {
            assert_eq!(actor.get_attribute(key), before.get_attribute(key));
        }
        // The cached address follows the address attribute, and nothing else moves it.
        let first = "fd5a::1".parse().unwrap();
        assert_eq!(actor.get_zpr_addr(), Some(&first));
        actor.set_services(HashSet::from(["web".to_string()]));
        actor.set_services(HashSet::new());
        assert_eq!(actor.get_zpr_addr(), Some(&first));
        let mut moved = actor.clone();
        moved.add_attribute(attr(key::ZPR_ADDR, "fd5a::2")).unwrap();
        assert_eq!(moved.get_zpr_addr(), Some(&"fd5a::2".parse().unwrap()));
        assert_eq!(Actor::new().get_zpr_addr(), None);
        assert_eq!(actor.attrs_iter().count(), 3);
        assert!(actor.identity_keys_iter().eq(before.identity_keys_iter()));
    }

    #[test]
    fn test_set_services_contract() {
        let mut actor = Actor::new();
        actor
            .add_attribute(Attribute::builder("a").value("1"))
            .unwrap();
        actor.add_identity_key(usize::MAX, "a").unwrap();
        let before = actor.clone();
        for wanted in [vec!["web", "ssh"], vec!["dns"]] {
            actor.set_services(wanted.iter().map(|s| s.to_string()).collect());
            let held: HashSet<&str> = actor.services_iter().collect();
            assert_eq!(held, wanted.into_iter().collect());
            assert_eq!(actor.get_attribute("a"), before.get_attribute("a"));
            assert!(actor.identity_keys_iter().eq(before.identity_keys_iter()));
        }
        actor.set_services(HashSet::new());
        assert_eq!(actor, before);
    }

    #[test]
    fn test_add_identity_key_contract() {
        let mut actor = Actor::new();
        for key in ["a", "b"] {
            assert!(actor.add_identity_key(usize::MAX, key).is_err());
            actor
                .add_attribute(Attribute::builder(key).value("1"))
                .unwrap();
            actor.add_identity_key(usize::MAX, key).unwrap();
        }
        assert!(actor.identity_keys_iter().eq(["a", "b"]));
        assert_eq!(actor.attrs_iter().count(), 2);
    }

    #[test]
    fn test_fingerprint_contract() {
        let hash_of = |claims: &[(&str, &str)]| {
            let mut actor = Actor::new();
            for (key, value) in claims {
                let attr = Attribute::builder(*key)
                    .expires(SystemTime::UNIX_EPOCH)
                    .value(*value);
                actor.add_attribute(attr).unwrap();
            }
            actor.fingerprint()
        };
        let red = hash_of(&[("a", "red"), ("b", "1")]);
        assert_eq!(red, hash_of(&[("b", "1"), ("a", "red")]));
        for other in [
            hash_of(&[]),
            hash_of(&[("a", "red")]),
            hash_of(&[("a", "blue"), ("b", "1")]),
            hash_of(&[("c", "red"), ("b", "1")]),
        ] {
            assert_ne!(red, other);
        }
    }

    #[test]
    fn test_unstamped_attributes() {
        let mut actor = Actor::new();
        for key in ["a", key::ZPR_ADDR, key::CN, key::ACTOR_HASH] {
            actor
                .add_attribute(Attribute::builder(key).value("fd5a::1"))
                .unwrap();
        }
        let mut kept: Vec<Attribute> = actor.attrs_iter().cloned().collect();
        for key in key::POLICY_STAMPED {
            actor
                .add_attribute(Attribute::builder(key).value(ROLE_NODE))
                .unwrap();
        }
        let mut got = actor.unstamped_attributes();
        kept.sort_by(|a, b| a.get_key().cmp(b.get_key()));
        got.sort_by(|a, b| a.get_key().cmp(b.get_key()));
        assert_eq!(got, kept);
    }
}

/// Concrete answers of [Actor::get_authentication_expiration_with_gate]. The verifier derives each one from the contract
/// alone, and `cargo test` checks the real code gives it.
#[cfg(test)]
mod expiry_spots {
    use super::*;
    use std::time::Duration;
    use vstd::pervasive::runtime_assert;

    verus! {

    // TRUSTED: test fixture; `secs` seconds after the epoch.
    #[verifier::external_body]
    fn at(secs: u32) -> (time: SystemTime)
        ensures instant(time) == secs * 1_000_000_000,
    {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs.into())
    }

    // TRUSTED: test fixture; an actor whose device is authenticated until `device`, and whose one identity attribute
    // `id` lasts until `id`.
    #[verifier::external_body]
    fn authenticated(device: SystemTime, id: SystemTime) -> (actor: Actor)
        ensures
            attrs(actor).dom() == set![key::DEVICE_AUTHORITY@, "id"@],
            attr_expires(attrs(actor)[key::DEVICE_AUTHORITY@]) == instant(device),
            attr_expires(attrs(actor)["id"@]) == instant(id),
            identity_keys(actor) == seq!["id"@],
    {
        let mut actor = Actor::new();
        actor.add_attribute(Attribute::builder(key::DEVICE_AUTHORITY).expires(device).value("x")).unwrap();
        actor.add_attribute(Attribute::builder("id").expires(id).value("x")).unwrap();
        actor.add_identity_key(0, "id").unwrap();
        actor
    }

    /// When the authentication of an [authenticated] actor runs out: with whichever credential does first.
    fn runs_out(device: SystemTime, id: SystemTime) -> (expiry: SystemTime)
        ensures instant(expiry) == if instant(device) < instant(id) { instant(device) } else { instant(id) },
    {
        let actor = authenticated(device, id);
        proof {
            reveal_strlit("id");
            reveal_strlit("device.zpr.authority");
            reveal_strlit("user.zpr.authority");
            let keys = authentication_keys(actor);
            assert(keys[0] == key::DEVICE_AUTHORITY@ && keys[1] == key::USER_AUTHORITY@ && keys[2] == "id"@);
            assert(attrs(actor).contains_key(keys[0]) && attrs(actor).contains_key(keys[2]));
        }
        match actor.get_authentication_expiration_with_gate() {
            Some((expiry, _)) => expiry,
            None => {
                runtime_assert(false);
                device
            },
        }
    }

    /// pdd_spot: authentication runs out with the credential that expires first, be it the device's or the identity's.
    #[test]
    fn spot_first_credential_ends_authentication() {
        let expiry = runs_out(at(1500), at(1200));
        runtime_assert(!(expiry < at(1200)) && !(at(1200) < expiry));
        let expiry = runs_out(at(1100), at(1200));
        runtime_assert(!(expiry < at(1100)) && !(at(1100) < expiry));
    }

    /// pdd_refute: authentication does not last as long as the device's if the identity expires sooner.
    #[cfg(pdd_refute = "authentication_outlives_identity")]
    #[test]
    fn refute_authentication_outlives_identity() {
        let expiry = runs_out(at(1500), at(1200));
        runtime_assert(!(expiry < at(1500))); // must fail: authentication_outlives_identity
    }

    } // verus!
}

/// Examples of the CN an actor goes by.
#[cfg(test)]
mod cn_spots {
    use super::*;
    use crate::attribute::stamp;
    use vstd::pervasive::runtime_assert;

    verus! {

    /// An actor with this CN and no other attribute.
    fn named(cn: &str) -> (actor: Actor)
        ensures actor_cn(attrs(actor)) == Some(cn@),
    {
        proof { lemma_distinct_keys(); }
        let mut actor = Actor::new();
        actor.add_attribute(stamp(key::CN, cn)).unwrap();
        actor
    }

    /// pdd_spot: an actor goes by its CN, and one without a CN has none.
    #[test]
    fn spot_cn() {
        runtime_assert(named("a.zpr").get_cn().unwrap() == "a.zpr");
        runtime_assert(Actor::new().get_cn().is_none());
    }

    /// pdd_refute: an actor doesn't go by another CN.
    #[cfg(pdd_refute = "another_cn")]
    #[test]
    fn refute_another_cn() {
        runtime_assert(named("a.zpr").get_cn().unwrap() == "b.zpr"); // must fail: another_cn
    }

    } // verus!
}
