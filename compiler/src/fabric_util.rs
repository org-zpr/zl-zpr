use std::collections::BTreeMap;

use crate::errors::CompilationError;
use crate::ptypes::FPos;
use zpr::policy_types::{AttrDomain, Attribute};

/// Prefix that marks an attribute key in the configuration description as a tag rather
/// than a key/value tuple. Matches the spelling used by `returns_attributes`.
pub const TAG_PREFIX: &str = "#";

/// Convert the list of (key, value) pairs into a list of attributes.
///
/// Note this only supports KEY:VALUE attributes, not TAG attributes.
///
/// An empty value means "the key is present, with any value", like `clearance:` in ZPL,
/// and becomes an attribute without values. It must not be kept as a real value `""`:
/// [squash_attributes] would merge that into the values of a multi-valued attribute
/// (`{"", server}`) instead of letting the real value take precedence.
///
/// TODO: This should be done in config parsing.
pub fn vec_to_attributes(v: &[(String, String)]) -> Result<Vec<Attribute>, CompilationError> {
    let mut attrs = Vec::new();
    for (k, v) in v {
        // An authored `zpr.addr` pin is no longer accepted (zipline#106/#109):
        // a static adapter address is granted by a trusted service that returns
        // `device.zpr_addr`, not written into policy. Reject it with a message
        // that says what to write instead. Every other `zpr.*` key is rejected
        // by parse_domain inside the builder below.
        if k == crate::zpl::KATTR_ADDR {
            return Err(CompilationError::ConfigError(format!(
                "`{}` cannot be set in policy; grant a static adapter address with a \
                 trusted service that returns `device.zpr_addr` (see README_ZPLC.md)",
                crate::zpl::KATTR_ADDR
            )));
        }
        let mut builder = Attribute::tuple(k).single();
        if !v.is_empty() {
            builder = builder.value(v);
        }
        attrs.push(builder.build()?);
    }
    Ok(attrs)
}

/// Just like [vec_to_attributes] but also adds a domain hint to the attributes, and
/// understands the tag encoding used by the configuration description.
///
/// A key carrying the `#` prefix denotes a **tag** rather than a key/value tuple, the
/// same spelling `returns_attributes` uses for trusted services (`"role -> #user.admin"`).
/// A tag has no value, so `("#secure", "")` becomes the tag attribute `link.zpr.tag.secure`
/// while `("location", "usa")` becomes the tuple attribute `link.location` with value `usa`.
///
/// This matters because ZPL writes tags and key/value pairs with the same syntax
/// (`over secure, location:usa links`): without a tag-capable encoding on the
/// configuration side a ZPL tag condition could never be satisfied by a configured link.
pub fn vec_to_attributes_in_domain(
    v: &[(String, String)],
    domain: AttrDomain,
) -> Result<Vec<Attribute>, CompilationError> {
    let mut attrs = Vec::new();
    for (k, v) in v {
        let attr = if let Some(tag_name) = k.strip_prefix(TAG_PREFIX) {
            if !v.is_empty() {
                return Err(CompilationError::ConfigError(format!(
                    "tag attribute '{k}' must not have a value (got '{v}')",
                )));
            }
            Attribute::tag(tag_name).domain_hint(domain).build()?
        } else {
            Attribute::tuple(k)
                .domain_hint(domain)
                .single()
                .value(v)
                .build()?
        };
        attrs.push(attr);
    }
    Ok(attrs)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_zpr_addr_rejected_in_provider_lists() {
        // zipline#109: an authored zpr.addr pin in any provider list is a compile
        // error. Static adapter addresses are granted by a trusted service that
        // returns device.zpr_addr; the error must say so.
        let err = vec_to_attributes(&[("zpr.addr".to_string(), "fd5a:5052:8888::9".to_string())])
            .expect_err("an authored zpr.addr provider attribute must be rejected");
        assert!(
            err.to_string().contains("device.zpr_addr"),
            "error must point the author at a device.zpr_addr grant: {err}"
        );

        // Other zpr.* keys still fail the domain check (no spoofing internal attrs).
        assert!(vec_to_attributes(&[("zpr.role".to_string(), "node".to_string())]).is_err());
    }

    #[test]
    fn test_config_tag_encoding_matches_zpl_tag_encoding() {
        // A "#name" key in the config is a tag and must encode to the same key ZPL
        // produces for `over name links`, otherwise no configured link could ever
        // satisfy a ZPL tag condition.
        let attrs = vec_to_attributes_in_domain(
            &[
                ("#secure".to_string(), "".to_string()),
                ("location".to_string(), "usa".to_string()),
            ],
            AttrDomain::Link,
        )
        .expect("link attributes should encode");

        assert_eq!(attrs.len(), 2);
        assert!(attrs[0].is_tag());
        assert_eq!(attrs[0].zpl_key(), "link.zpr.tag.secure");
        assert!(attrs[0].zpl_values().is_empty());

        assert!(!attrs[1].is_tag());
        assert_eq!(attrs[1].zpl_key(), "link.location");
        assert_eq!(attrs[1].zpl_value(), "usa");
    }

    #[test]
    fn test_config_tag_with_value_is_rejected() {
        // A tag is valueless by definition; silently dropping the value would hide a
        // config mistake.
        let err = vec_to_attributes_in_domain(
            &[("#secure".to_string(), "yes".to_string())],
            AttrDomain::Link,
        )
        .expect_err("tag carrying a value must be rejected");
        assert!(
            err.to_string().contains("must not have a value"),
            "unexpected error: {err}"
        );
    }

    /// Build a required `device.tags` attribute with the given values, multi-valued or not.
    fn tags_attr(vals: &[&str], multi: bool) -> Attribute {
        Attribute::tuple("device.tags")
            .multi_if(multi)
            .values(vals.iter().map(|v| v.to_string()).collect())
            .build()
            .unwrap()
    }

    #[test]
    fn test_empty_config_value_is_key_presence() {
        // An empty provider value asks only that the key be present. Kept as a real
        // value it would be merged into `{"", server}`, which is not a set anyone
        // can mean to require.
        let mut from_config = vec_to_attributes(&[("device.tags".to_string(), "".to_string())])
            .expect("an empty provider value is allowed");
        assert_eq!(from_config.len(), 1);
        assert_eq!(from_config[0].get_values(), None);

        // Resolution marks the attribute multi-valued before squashing.
        from_config[0].set_multi_valued().unwrap();
        let empty = from_config.remove(0);
        let server = tags_attr(&["server"], true);
        for attrs in [
            vec![empty.clone(), server.clone()],
            vec![server.clone(), empty.clone()],
        ] {
            let map = squash_attributes(&attrs, &FPos::default()).unwrap();
            assert_eq!(map["device.tags"].zpl_values(), vec!["server"]);
        }
    }

    #[test]
    fn test_squash_multi_valued_unions_values() {
        // zipline#185: `device.tags:'server'` and `device.tags:'media'` on a
        // multi-valued attribute are both satisfied by a device whose set holds
        // both, so they combine into one "has all of" requirement.
        let attrs = vec![
            tags_attr(&["server"], true),
            tags_attr(&["media", "server"], true),
            tags_attr(&["laptop"], true),
        ];
        let map = squash_attributes(&attrs, &FPos::default()).expect("must not conflict");
        assert_eq!(map.len(), 1);
        let merged = &map["device.tags"];
        assert!(merged.is_multi_valued());
        assert!(!merged.optional);
        assert_eq!(merged.zpl_values(), vec!["laptop", "media", "server"]);
    }

    #[test]
    fn test_squash_single_valued_conflict_is_error() {
        // A single-valued attribute cannot hold two values: a real contradiction.
        let attrs = vec![tags_attr(&["server"], false), tags_attr(&["media"], false)];
        let err = squash_attributes(&attrs, &FPos::default()).expect_err("must conflict");
        assert!(
            err.to_string().contains("conflicting values"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_squash_valued_wins_over_valueless() {
        // Key presence (`device.tags:`) is implied by any valued requirement.
        let valueless = Attribute::tuple("device.tags").multi().build().unwrap();
        for attrs in [
            vec![valueless.clone(), tags_attr(&["server"], true)],
            vec![tags_attr(&["server"], true), valueless.clone()],
        ] {
            let map = squash_attributes(&attrs, &FPos::default()).unwrap();
            assert_eq!(map["device.tags"].zpl_values(), vec!["server"]);
        }
    }
}

/// Given a list of attributes that apply, return just the set of unique
/// attributes and the ones with values should take precedence over ones without.
/// Keys are unique per tag (`<domain>.zpr.tag.<name>`), so tags never collide
/// with each other here; a BTreeMap keeps iteration deterministic.
///
/// Two copies of a key with different values:
/// - **multi-valued** (both copies): combine into one attribute whose values are
///   the union. `tags:a` and `tags:b` each mean "the set contains it", so both
///   hold exactly when the set contains `{a,b}` (zipline#185).
/// - otherwise: a single-valued attribute cannot equal two values, so this is an
///   [CompilationError::AttributeValueConflict].
///
/// Multi-valuedness comes from the trusted service mapping (`name{}`), so callers
/// must run `Weaver::resolve_attributes` first or every copy looks single-valued.
pub fn squash_attributes(
    attrs: &[Attribute],
    tok: &FPos,
) -> Result<BTreeMap<String, Attribute>, CompilationError> {
    let mut attr_map: BTreeMap<String, Attribute> = BTreeMap::new();
    for a in attrs {
        if attr_map.contains_key(&a.zpl_key()) {
            // Map already has this attribute in it. If the map one has a value
            // and this one doesn't, keep the map one. If they both have values and they are different
            // that is an error.

            let map_attr = attr_map.get(&a.zpl_key()).unwrap();
            if map_attr.get_values().is_none() && a.get_values().is_some() {
                attr_map.insert(a.zpl_key(), a.clone()); // overwrite old non-valued attribute
            } else if map_attr.get_values().is_some() && a.get_values().is_none() {
                // do nothing
            } else if map_attr.get_values().is_some()
                && a.get_values().is_some()
                && map_attr.zpl_values() != a.zpl_values()
            {
                if map_attr.is_multi_valued() && a.is_multi_valued() {
                    let merged = union_values(map_attr, a)?;
                    attr_map.insert(a.zpl_key(), merged);
                    continue;
                }
                return Err(CompilationError::AttributeValueConflict(
                    a.zpl_key(),
                    tok.line,
                    tok.col,
                ));
            }
        } else {
            attr_map.insert(a.zpl_key(), a.clone());
        }
    }
    Ok(attr_map)
}

/// Combine two copies of the same multi-valued attribute into one whose values are
/// the sorted, deduplicated union of both. The result is optional only if both
/// inputs are: a requirement from either side still applies.
fn union_values(a: &Attribute, b: &Attribute) -> Result<Attribute, CompilationError> {
    let mut values: Vec<String> = a.zpl_values();
    values.extend(b.zpl_values());
    values.sort();
    values.dedup();
    Ok(Attribute::tuple(a.zpl_key())
        .multi()
        .values(values)
        .optional(a.optional && b.optional)
        .build()?)
}
