//! Structs for managing the "join policy" records from ZPR policy.
//! Only as much as is needed for libeval to do its work.
use enumset::{EnumSet, EnumSetType};
use std::time::SystemTime;
use vstd::prelude::*;
use zpr::policy::v1;
use zpr::policy_types::{AttrExp, AttrOp};

use crate::attribute::Attribute;
use crate::policy::{Policy, PolicyError};
#[cfg(verus_only)]
use crate::verus_specs::*;

/// JPolicy is a simplified join policy used for connection authentication.
#[derive(Debug)]
pub struct JPolicy {
    pub matches: Vec<AttrExp>,
    pub flags: EnumSet<JFlag>,
    pub services: Option<Vec<String>>, // only service ID
}

#[derive(Debug, EnumSetType)]
pub enum JFlag {
    IsNode,
    IsVs,
    IsVsDock,
}

// Extract a `JPolicy` from a Cap'n Proto `j_policy`.
impl TryFrom<v1::j_policy::Reader<'_>> for JPolicy {
    type Error = PolicyError;

    fn try_from(jp_rdr: v1::j_policy::Reader<'_>) -> Result<Self, Self::Error> {
        let matches = jp_rdr
            .get_match()?
            .iter()
            .map(AttrExp::try_from)
            .collect::<Result<_, _>>()?;
        let services = if jp_rdr.has_provides() {
            let mut svc_ids: Vec<String> = Vec::new();
            for svc_rdr in jp_rdr.get_provides()?.iter() {
                svc_ids.push(svc_rdr.get_id()?.to_string()?);
            }
            Some(svc_ids)
        } else {
            None
        };
        let flags = if jp_rdr.has_flags() {
            let mut jflags: EnumSet<JFlag> = EnumSet::new();
            for flag_rdr in jp_rdr.get_flags()?.iter() {
                match flag_rdr? {
                    v1::JoinFlag::Node => jflags |= JFlag::IsNode,
                    v1::JoinFlag::Vs => jflags |= JFlag::IsVs,
                    v1::JoinFlag::Vsdock => jflags |= JFlag::IsVsDock,
                }
            }
            jflags
        } else {
            EnumSet::new()
        };
        Ok(JPolicy {
            matches,
            flags,
            services,
        })
    }
}

/// [same_values] over the values of an expression, for the tests.
#[cfg(test)]
pub fn contains_exactly<S: AsRef<str>>(attr_exp: &AttrExp, vals: &[S]) -> bool {
    let vals: Vec<String> = vals.iter().map(|v| v.as_ref().to_string()).collect();
    same_values(&attr_exp.value, &vals)
}

impl JPolicy {
    /// [JPolicy::matches_at] now, for the tests: under a policy that declares no trusted
    /// service, with `vouched` able to reject more attributes.
    #[cfg(test)]
    pub fn matches(&self, attrs: &[Attribute], vouched: impl Fn(&Attribute) -> bool) -> bool {
        attrs.iter().all(vouched) && self.matches_at(attrs, &Policy::new_empty(), SystemTime::now())
    }
}

verus! {

/// True if the two lists hold the same values, each equally often. The order is not important.
///
/// Note that there should never normally be duplicates in the values of an [AttrExp]
/// since they are created by the compiler and duplicates are not generated.
pub(crate) fn same_values(wanted: &[String], held: &[String]) -> (same: bool)
    ensures same == same_texts(wanted@, held@),
{
    if wanted.len() != held.len() {
        proof {
            texts(wanted@).to_multiset_ensures();
            texts(held@).to_multiset_ensures();
        }
        return false;
    }
    // Cross each wanted value off the held ones.
    let mut left: Vec<&str> = Vec::new();
    for i in 0..held.len()
        invariant
            // The values copied so far.
            left@.len() == i,
            forall|j: int| 0 <= j < i ==> #[trigger] left@[j]@ == held@[j]@,
    {
        left.push(held[i].as_str());
    }
    proof {
        assert(views(left@) =~= texts(held@));
        lemma_nothing_in_empty(texts(wanted@.take(0)));
    }
    for i in 0..wanted.len()
        invariant
            wanted@.len() == held@.len(),
            left@.len() == held@.len() - i,
            // The values crossed off and those left make up the held ones.
            views(left@).to_multiset().add(texts(wanted@.take(i as int)).to_multiset())
                =~= texts(held@).to_multiset(),
    {
        proof { lemma_take_text(wanted@, i as int); }
        let mut at = 0;
        while at < left.len() && left[at] != wanted[i].as_str()
            invariant
                at <= left@.len(),
                i < wanted@.len(),
                // None of the values looked at so far is the wanted one.
                forall|j: int| 0 <= j < at ==> #[trigger] left@[j]@ != wanted@[i as int]@,
            decreases left@.len() - at,
        {
            at += 1;
        }
        if at == left.len() {
            proof { lemma_value_missing(wanted@, held@, views(left@), i as int); }
            return false;
        }
        let ghost before = left@;
        left.remove(at);
        proof {
            assert(views(left@) =~= views(before).remove(at as int));
            views(before).to_multiset_ensures();
            assert(views(before)[at as int] == wanted@[i as int]@);
            assert(views(before).contains(wanted@[i as int]@));
        }
    }
    proof {
        assert(wanted@.take(wanted@.len() as int) =~= wanted@);
        lemma_nothing_in_empty(views(left@));
        assert(texts(held@).to_multiset() =~= texts(wanted@).to_multiset());
    }
    true
}

/// True if the values of an expression mean "any value": there are none, or only one empty string.
///
/// An empty string beside a real value does not count. Treating `["", "server"]` as
/// "no value" would drop the requirement for `server`, so a HAS would match any value.
fn is_empty_value(attr_exp: &AttrExp) -> (valueless: bool)
    ensures valueless == no_value(attr_exp.value@),
{
    let values = attr_exp.value.as_slice();
    values.is_empty() || (values.len() == 1 && values[0].is_empty())
}

/// True if an attribute with the expression's key satisfies the expression.
fn attribute_fits(exp: &AttrExp, attr: &Attribute) -> (fits: bool)
    ensures fits == join_value_fits(*exp, *attr),
{
    match exp.op {
        AttrOp::Eq => same_values(exp.value.as_slice(), attr.get_value()),
        AttrOp::Ne => !same_values(exp.value.as_slice(), attr.get_value()),
        // HAS - the attribute must have all the values present in the attr exp.
        // ALSO, if the AttrExp is (KEY, HAS, "") that is a match for any values on the attr.
        AttrOp::Has => is_empty_value(exp) || attr.value_has_all(exp.value.as_slice()),
        // EXCLUDES - the attribute must not have any of the values present in the AttrExp.
        // ALSO, if the AttrExp is (KEY, EXCLUDES, "") that means we exclude the key, so it's a fail.
        AttrOp::Excludes => !is_empty_value(exp) && !attr.value_has_any(exp.value.as_slice()),
    }
}

impl JPolicy {
    /// The list of attributes matches this JPolicy only if all the JPolicy's AttrExps are satisfied.
    ///
    /// How attribute expressions match attributes here for reference (@cpacejo)
    /// - (key, has, v) or (key, has, (v0, v1, v2)) matches if "key" attribute is present and includes all of the specified values.
    /// - (key,excludes,v) or (key, excludes, (v0, v1,v2)) matches if "key" attribute is present and it has none of the specified values.
    /// - (key, eq, v) or (key, eq, (v0, v1, v2)) matches if "key" attribute is present and is exactly the specified values.
    /// - (key, ne, v) or (key, ne, (v0, v1, v2)) matches if "key" attribute is present and is not equal to the specified values.
    /// - In the case of multi value order is ignored.
    ///  - Special cases for HAS and EXCLUDES as (key, has, "") and (key, excludes, "").  These match having or not-having (respectively)
    ///    the attribute.  So (cn, has, "") will match if there is a CN attribute regardless of value.
    ///
    /// Duplicates should be dealt with before calling this. For example `(foo, eq, (a,b))` will not match `foo:(a,a,b)`.
    ///
    /// If a key appears more than once in `attrs`, each of its attributes must satisfy the expression.
    ///
    /// An attribute that has expired by `now`, or one from a source `policy` does not
    /// vouch for ([Policy::vouches_for]), cannot satisfy any expression.
    pub(crate) fn matches_at(&self, attrs: &[Attribute], policy: &Policy, now: SystemTime) -> (met: bool)
        ensures met == join_met(*self, attrs@.to_set(), vouched_sources(*policy), instant(now)),
    {
        let exps = self.expressions();
        for i in 0..exps.len()
            invariant
                exps@ == join_conds(*self),
                // Every expression looked at so far is satisfied.
                forall|j: int| 0 <= j < i ==> join_cond_met(
                    #[trigger] exps@[j], attrs@.to_set(), vouched_sources(*policy), instant(now),
                ),
        {
            if !expression_met(&exps[i], attrs, policy, now) {
                return false;
            }
        }
        true
    }

    /// The expressions an actor's attributes must all satisfy.
    // TRUSTED: returns the `matches` field.
    #[verifier::external_body]
    pub(crate) fn expressions(&self) -> (exps: &[AttrExp])
        ensures exps@ == join_conds(*self),
    {
        &self.matches
    }

    /// The services this policy grants.
    // TRUSTED: returns the `services` field, with no list read as an empty one.
    #[verifier::external_body]
    pub(crate) fn granted(&self) -> (services: &[String])
        ensures services@ == join_grants(*self),
    {
        self.services.as_deref().unwrap_or_default()
    }

    /// True if this policy makes the actors that match it nodes.
    // TRUSTED: tests one flag of the `flags` field.
    #[verifier::external_body]
    pub(crate) fn makes_node(&self) -> (node: bool)
        ensures node == join_makes_node(*self),
    {
        self.flags.contains(JFlag::IsNode)
    }
}

/// True if the attributes satisfy one expression. See [JPolicy::matches_at].
fn expression_met(exp: &AttrExp, attrs: &[Attribute], policy: &Policy, now: SystemTime) -> (met: bool)
    ensures met == join_cond_met(*exp, attrs@.to_set(), vouched_sources(*policy), instant(now)),
{
    let mut found = false;
    for i in 0..attrs.len()
        invariant
            found == exists|j: int| 0 <= j < i && attr_key(#[trigger] attrs@[j]) == exp.key@,
            // Every attribute with the key looked at so far satisfies the expression.
            forall|j: int| 0 <= j < i && attr_key(#[trigger] attrs@[j]) == exp.key@ ==>
                !lapsed(attrs@[j], vouched_sources(*policy), instant(now)) && join_value_fits(*exp, attrs@[j]),
    {
        let attr = &attrs[i];
        if attr.get_key() == exp.key.as_str() {
            // An expired attribute, or one from a source the policy does not
            // vouch for, is indeterminate -- it cannot satisfy any expression,
            // so this policy cannot grant the join. Failing here rather than
            // leaving `found` unset matters: an empty-value EXCLUDES succeeds
            // when the key is absent, which would make expiry grant access.
            if attr.is_expired_at(now) || !policy.vouches_for(attr) || !attribute_fits(exp, attr) {
                proof { assert(attrs@.to_set().contains(attrs@[i as int])); }
                return false;
            }
            found = true;
        }
    }
    proof {
        assert forall|a: Attribute| #[trigger] attrs@.to_set().contains(a) implies
            exists|j: int| 0 <= j < attrs@.len() && attrs@[j] == a by {}
        if found {
            let j = choose|j: int| 0 <= j < attrs@.len() && attr_key(#[trigger] attrs@[j]) == exp.key@;
            assert(attrs@.to_set().contains(attrs@[j]));
        }
    }
    // All keys must be present, except that EXCLUDES with an empty value matches
    // not-having the attribute.
    found || (matches!(exp.op, AttrOp::Excludes) && is_empty_value(exp))
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn attr(key: &str, values: Vec<&str>) -> Attribute {
        Attribute::builder(key).values(values)
    }

    #[test]
    fn test_attrexp_contains_exactly() {
        let exp = AttrExp {
            key: "k".to_string(),
            op: AttrOp::Eq,
            value: vec!["a".to_string(), "b".to_string()],
        };
        let values = vec!["a".to_string()];
        assert!(!contains_exactly(&exp, &values));

        let values = vec!["a".to_string(), "b".to_string()];
        assert!(contains_exactly(&exp, &values));

        let values = vec!["b".to_string(), "a".to_string()];
        assert!(contains_exactly(&exp, &values));

        let values = vec!["a".to_string(), "b".to_string(), "b".to_string()];
        assert!(!contains_exactly(&exp, &values));
    }

    #[test]
    fn test_attrexp_contains_exactly_dupes() {
        // This is improbable since compiler does not create AttrExp with dupes,
        // but it should nevertheless work.
        let exp = AttrExp {
            key: "k".to_string(),
            op: AttrOp::Eq,
            value: vec!["a".to_string(), "b".to_string(), "a".to_string()],
        };

        // Any combo of two "a" and one "b" should work
        assert!(contains_exactly(&exp, &vec!["a", "b", "a"]));
        assert!(contains_exactly(&exp, &vec!["a", "a", "b"]));
        assert!(contains_exactly(&exp, &vec!["b", "a", "a"]));

        assert!(!contains_exactly(&exp, &vec!["b", "a", "a", "b", "a"]));
        assert!(!contains_exactly(&exp, &vec!["a", "b", "b"]));
        assert!(!contains_exactly(&exp, &vec!["a", "b"]));
    }

    #[test]
    fn test_attrexp_is_empty_value() {
        let empty = AttrExp {
            key: "k".to_string(),
            op: AttrOp::Eq,
            value: Vec::new(),
        };
        let empty_str = AttrExp {
            key: "k".to_string(),
            op: AttrOp::Eq,
            value: vec!["".to_string()],
        };
        let non_empty = AttrExp {
            key: "k".to_string(),
            op: AttrOp::Eq,
            value: vec!["a".to_string(), "".to_string()],
        };

        assert!(is_empty_value(&empty));
        assert!(is_empty_value(&empty_str));
        assert!(!is_empty_value(&non_empty));

        // The position of the empty string must not matter: a real value beside it
        // makes the list a requirement, whichever comes first.
        let empty_first = AttrExp {
            key: "k".to_string(),
            op: AttrOp::Eq,
            value: vec!["".to_string(), "a".to_string()],
        };
        assert!(!is_empty_value(&empty_first));
    }

    // HAS with an empty string beside a real value must not match any value: that
    // would drop the real requirement and let any holder of the key join.
    #[test]
    fn test_jpolicy_has_mixed_empty_value_is_not_any_value() {
        let other = [attr("k1", vec!["nobody"])];
        assert!(!jpolicy(AttrOp::Has, vec!["", "server"]).matches(&other, |_| true));
        assert!(!jpolicy(AttrOp::Has, vec!["server"]).matches(&other, |_| true));

        // Key presence, in both of its spellings, still matches any value.
        assert!(jpolicy(AttrOp::Has, vec![]).matches(&other, |_| true));
        assert!(jpolicy(AttrOp::Has, vec![""]).matches(&other, |_| true));
    }

    #[test]
    fn test_jpolicy_matches_eq() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Eq,
                value: vec!["a".to_string(), "b".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };

        let attrs = vec![attr("k1", vec!["a", "b", "c"])];
        assert!(!policy.matches(&attrs, |_| true));

        let attrs = vec![attr("k1", vec!["a", "b"])];
        assert!(policy.matches(&attrs, |_| true));
    }

    #[test]
    fn test_jpolicy_matches_ne_rejects_full_match() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Ne,
                value: vec!["a".to_string(), "b".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };
        let attrs = vec![attr("k1", vec!["a", "b", "c"])];
        assert!(policy.matches(&attrs, |_| true));
        let attrs = vec![attr("k1", vec!["a", "b"])];
        assert!(!policy.matches(&attrs, |_| true));
        let attrs = vec![attr("k1", vec!["c"])];
        assert!(policy.matches(&attrs, |_| true));
    }

    #[test]
    fn test_jpolicy_matches_has_empty_value() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Has,
                value: vec!["".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };
        let attrs = vec![attr("k1", vec!["a", "b"])];

        assert!(policy.matches(&attrs, |_| true));
    }

    #[test]
    fn test_jpolicy_matches_has_empty_value_missing_key_fails() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Has,
                value: vec!["".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };

        assert!(!policy.matches(&[attr("k2", vec!["a"])], |_| true));
    }

    #[test]
    fn test_jpolicy_matches_excludes_value_present() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Excludes,
                value: vec!["b".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };
        let attrs = vec![attr("k1", vec!["a", "b"])];

        assert!(!policy.matches(&attrs, |_| true));
    }

    #[test]
    fn test_jpolicy_matches_excludes_no_values_present() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Excludes,
                value: vec!["b".to_string(), "c".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };
        let attrs = vec![attr("k1", vec!["a"])];

        assert!(policy.matches(&attrs, |_| true));
    }

    #[test]
    fn test_jpolicy_matches_missing_key_fails() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Eq,
                value: vec!["a".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };
        let attrs = vec![attr("k2", vec!["a"])];

        assert!(!policy.matches(&attrs, |_| true));
    }

    #[test]
    fn test_jpolicy_matches_multiple_exact() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Eq,
                value: vec!["a".to_string(), "b".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };
        let attrs = vec![attr("k1", vec!["a", "b", "c"])];

        // Should not match since our attr also includes "c"
        assert!(!policy.matches(&attrs, |_| true));
    }

    #[test]
    fn test_jpolicy_matches_ne_multiple_exact() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Ne,
                value: vec!["a".to_string(), "b".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };

        // (a,b) != (a,b,c)
        let attrs = vec![attr("k1", vec!["a", "b", "c"])];
        assert!(policy.matches(&attrs, |_| true));

        // (a,b) == (b,a)
        let attrs = vec![attr("k1", vec!["b", "a"])];
        assert!(!policy.matches(&attrs, |_| true));
    }

    #[test]
    fn test_jpolicy_matches_eq_order_ignored() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Eq,
                value: vec!["a".to_string(), "b".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };

        let attrs = vec![attr("k1", vec!["b", "a"])];
        assert!(policy.matches(&attrs, |_| true));
    }

    #[test]
    fn test_jpolicy_matches_eq_dupes() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Eq,
                value: vec!["a".to_string(), "b".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };

        // Duplicates in attributes should cause Eq to fail
        let attrs = vec![attr("k1", vec!["b", "a", "a", "b"])];
        assert!(!policy.matches(&attrs, |_| true));
    }

    #[test]
    fn test_jpolicy_matches_has_dupes() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Has,
                value: vec!["a".to_string(), "b".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };

        // Duplicates in attributes should not affect Has
        assert!(policy.matches(&[attr("k1", vec!["a", "b", "a", "b"])], |_| true));
        assert!(!policy.matches(&[attr("k1", vec!["a"])], |_| true));
    }

    #[test]
    fn test_jpolicy_matches_has_required_values() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Has,
                value: vec!["a".to_string(), "b".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };

        assert!(policy.matches(&[attr("k1", vec!["a", "b", "c"])], |_| true));
        assert!(!policy.matches(&[attr("k1", vec!["a"])], |_| true));
    }

    #[test]
    fn test_jpolicy_matches_excludes_empty_value_fails() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Excludes,
                value: vec!["".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };

        assert!(!policy.matches(&[attr("k1", vec!["a"])], |_| true));
    }

    #[test]
    fn test_jpolicy_matches_excludes_empty_value_missing_key_matches() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Excludes,
                value: vec!["".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };

        assert!(policy.matches(&[attr("k2", vec!["a"])], |_| true));
    }

    #[test]
    fn test_jpolicy_matches_ne_allows_partial_mismatch() {
        let policy = JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op: AttrOp::Ne,
                value: vec!["a".to_string(), "b".to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        };
        let attrs = vec![attr("k1", vec!["a"])];

        assert!(policy.matches(&attrs, |_| true));
    }

    /// Build an already-expired attribute.
    fn expired_attr(key: &str, values: Vec<&str>) -> Attribute {
        Attribute::builder(key)
            .expires(SystemTime::now() - Duration::from_secs(1))
            .values(values)
    }

    /// Build a single-expression join policy.
    fn jpolicy(op: AttrOp, value: Vec<&str>) -> JPolicy {
        JPolicy {
            matches: vec![AttrExp {
                key: "k1".to_string(),
                op,
                value: value.into_iter().map(str::to_string).collect(),
            }],
            flags: EnumSet::new(),
            services: None,
        }
    }

    // An expired claim cannot satisfy an EQ expression it would otherwise match.
    #[test]
    fn test_jpolicy_expired_attr_fails_eq() {
        let policy = jpolicy(AttrOp::Eq, vec!["a", "b"]);
        assert!(policy.matches(&[attr("k1", vec!["a", "b"])], |_| true));
        assert!(!policy.matches(&[expired_attr("k1", vec!["a", "b"])], |_| true));
    }

    // The no-flip case: an expired claim that would *pass* EXCLUDES must not, or
    // expiry would grant the join.
    #[test]
    fn test_jpolicy_expired_attr_fails_excludes() {
        let policy = jpolicy(AttrOp::Excludes, vec!["b"]);
        assert!(policy.matches(&[attr("k1", vec!["a"])], |_| true));
        assert!(!policy.matches(&[expired_attr("k1", vec!["a"])], |_| true));
    }

    // EXCLUDES with an empty value means "must not have this key". An expired
    // attribute is present-but-indeterminate, so it must fail rather than count
    // as absent.
    #[test]
    fn test_jpolicy_expired_attr_fails_excludes_empty_value() {
        let policy = jpolicy(AttrOp::Excludes, vec![""]);
        assert!(policy.matches(&[attr("k2", vec!["a"])], |_| true));
        assert!(!policy.matches(&[expired_attr("k1", vec!["a"])], |_| true));
    }

    // Only an empty list or a single empty string means "any value". An empty string
    // beside other values is a value like them, as in the packet rules, so it must not
    // make the others irrelevant (operator decision, 2026-12-24).
    #[test]
    fn test_jpolicy_leading_empty_value_is_not_valueless() {
        let other = [attr("k1", vec!["guest"])];
        assert!(!jpolicy(AttrOp::Has, vec!["", "admin"]).matches(&other, |_| true));
        assert!(!jpolicy(AttrOp::Has, vec!["admin", ""]).matches(&other, |_| true));
        assert!(
            jpolicy(AttrOp::Has, vec!["", "admin"])
                .matches(&[attr("k1", vec!["admin", ""])], |_| true)
        );
        // EXCLUDES needs the key unless it is valueless.
        assert!(!jpolicy(AttrOp::Excludes, vec!["", "admin"]).matches(&[], |_| true));
        assert!(jpolicy(AttrOp::Excludes, vec!["", "admin"]).matches(&other, |_| true));
    }
}
