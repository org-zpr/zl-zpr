//! What loading a policy keeps, and what it refuses.
//!
//! Every communication rule is decoded when the policy is loaded, so a policy
//! that loads can be evaluated, and one with an unreadable rule never gets that
//! far (zl-zipline#383).

use std::path::Path;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use libeval::{
    actor::Actor,
    attribute::{Attribute, key},
    error::EvalError,
    eval::EvalContext,
    eval_result::{Direction, FinalDeny, Hit, PartialEvalResult},
    policy::Policy,
};
use zpr::{policy::v1 as policy_capnp, vsapi_types::PacketDesc};

/// The service every rule built here is about.
const SERVICE: &str = "database";
/// The port `SERVICE` listens on.
const PORT: u16 = 80;
/// The IP protocol number of TCP.
const TCP: u8 = 6;

/// Encode a policy with `count` communication rules, each set up by
/// `fill(index, rule)`.
fn encode_rules(count: u32, fill: impl Fn(u32, policy_capnp::c_policy::Builder<'_>)) -> Vec<u8> {
    let mut msg = capnp::message::Builder::new_default();
    let policy = msg.init_root::<policy_capnp::policy::Builder>();
    let mut rules = policy.init_com_policies(count);
    for i in 0..count {
        fill(i, rules.reborrow().get(i));
    }
    capnp::serialize::write_message_to_words(&msg)
}

/// Load an encoded `Policy` struct.
fn load(encoded: &[u8]) -> Result<Policy, libeval::policy::PolicyError> {
    Policy::new_from_policy_bytes(Bytes::copy_from_slice(encoded))
}

/// Set up `rule` to be about [SERVICE] on TCP port [PORT], with no conditions.
fn init_service_rule(rule: &mut policy_capnp::c_policy::Builder<'_>, allow: bool) {
    rule.set_service_id(SERVICE);
    rule.set_allow(allow);
    let mut scope = rule.reborrow().init_scope(1).get(0);
    scope.set_protocol(TCP);
    scope.init_port().set_port_num(PORT);
}

/// A copy of `valid` in which one enum (or union tag) holds a number the schema
/// does not define, which the Cap'n Proto builder cannot write. `other` is the
/// same message with only that value changed, so the byte where the two differ
/// is where the value is. The encoding is little-endian.
fn with_undefined_enum(valid: &[u8], other: &[u8]) -> Vec<u8> {
    assert_eq!(valid.len(), other.len());
    let differing: Vec<usize> = (0..valid.len())
        .filter(|i| valid[*i] != other[*i])
        .collect();
    let [low_byte] = differing[..] else {
        panic!("the messages must differ in one byte, not at {differing:?}");
    };
    let mut malformed = valid.to_vec();
    malformed[low_byte..low_byte + 2].copy_from_slice(&u16::MAX.to_le_bytes());
    malformed
}

/// `valid` loads and `malformed` does not.
fn assert_only_malformed_is_refused(valid: &[u8], malformed: &[u8]) {
    load(valid).expect("the policy it is made from must load");
    assert!(load(malformed).is_err(), "the malformed policy loaded");
}

/// An operator the schema does not define, on either side's conditions.
#[test]
fn test_unknown_operator_is_refused() {
    for on_client in [true, false] {
        let encode = |op| {
            encode_rules(1, |_, rule| {
                let conds = if on_client {
                    rule.init_client_conds(1)
                } else {
                    rule.init_service_conds(1)
                };
                let mut cond = conds.get(0);
                cond.set_key("user.role");
                cond.set_op(op);
            })
        };
        let valid = encode(policy_capnp::AttrOp::Eq);
        let malformed = with_undefined_enum(&valid, &encode(policy_capnp::AttrOp::Ne));
        assert_only_malformed_is_refused(&valid, &malformed);
    }
}

/// A scope that is neither a port nor a port range.
#[test]
fn test_unknown_scope_type_is_refused() {
    let encode = |is_range| {
        encode_rules(1, |_, rule| {
            let scope = rule.init_scope(1).get(0);
            if is_range {
                scope.init_port_range();
            } else {
                scope.init_port();
            }
        })
    };
    let valid = encode(false);
    let malformed = with_undefined_enum(&valid, &encode(true));
    assert_only_malformed_is_refused(&valid, &malformed);
}

/// A scope flag the schema does not define. Dropping it could lose a one-way
/// restriction.
#[test]
fn test_unknown_scope_flag_is_refused() {
    let encode = |flag| {
        encode_rules(1, |_, rule| {
            rule.init_scope(1).get(0).set_flag(flag);
        })
    };
    let valid = encode(policy_capnp::ScopeFlag::NoFlag);
    let malformed = with_undefined_enum(&valid, &encode(policy_capnp::ScopeFlag::UdpOneWay));
    assert_only_malformed_is_refused(&valid, &malformed);
}

/// The same flag on a service endpoint in a join policy.
#[test]
fn test_unknown_endpoint_flag_is_refused() {
    let encode = |flag| {
        let mut msg = capnp::message::Builder::new_default();
        let policy = msg.init_root::<policy_capnp::policy::Builder>();
        let join_policy = policy.init_join_policies(1).get(0);
        let service = join_policy.init_provides(1).get(0);
        service.init_endpoints(1).get(0).set_flag(flag);
        capnp::serialize::write_message_to_words(&msg)
    };
    let valid = encode(policy_capnp::ScopeFlag::NoFlag);
    let malformed = with_undefined_enum(&valid, &encode(policy_capnp::ScopeFlag::UdpOneWay));
    assert_only_malformed_is_refused(&valid, &malformed);
}

/// Text that is not UTF-8, in each text field of a rule that evaluation reads.
#[test]
fn test_text_that_is_not_utf8_is_refused() {
    type SetText = fn(policy_capnp::c_policy::Builder<'_>, capnp::text::Reader<'_>);
    let fields: [(&str, SetText); 7] = [
        ("service id", |mut rule, text| rule.set_service_id(text)),
        ("zpl", |mut rule, text| rule.set_zpl(text)),
        ("client condition key", |rule, text| {
            rule.init_client_conds(1).get(0).set_key(text)
        }),
        ("client condition value", |rule, text| {
            let cond = rule.init_client_conds(1).get(0);
            cond.init_value(1).set(0, text)
        }),
        ("service condition key", |rule, text| {
            rule.init_service_conds(1).get(0).set_key(text)
        }),
        ("signal message", |rule, text| {
            rule.init_signal().set_msg(text)
        }),
        ("signal service", |rule, text| {
            rule.init_signal().set_svc(text)
        }),
    ];
    for (field, set_text) in fields {
        let encode =
            |text: &[u8]| encode_rules(1, |_, rule| set_text(rule, capnp::text::Reader(text)));
        load(&encode(b"ok")).unwrap_or_else(|e| panic!("{field}: valid text refused: {e}"));
        assert!(
            load(&encode(b"\xff\xfe")).is_err(),
            "{field}: text that is not UTF-8 loaded"
        );
    }
}

/// Evaluate a request from a client holding `client_attrs` to [SERVICE], the
/// policy being `encoded`.
fn evaluate(encoded: &[u8], client_attrs: &[(&str, &str)]) -> PartialEvalResult {
    let mut client = Actor::new();
    for (key, value) in client_attrs {
        client
            .add_attribute(Attribute::builder(*key).value(*value))
            .unwrap();
    }
    let mut service = Actor::new();
    service
        .add_attribute(Attribute::builder(key::SERVICES).value(SERVICE))
        .unwrap();
    EvalContext::new(Arc::new(load(encoded).unwrap()))
        .eval_request(&client, &service, &request())
        .unwrap()
}

/// A TCP request to [PORT].
fn request() -> PacketDesc {
    PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, PORT).unwrap()
}

/// The rule index of each of `hits`.
fn indexes(hits: &[Hit]) -> Vec<usize> {
    hits.iter().map(|hit| hit.match_idx).collect()
}

/// A rule's index is its position in the encoded policy, whether it allows or
/// denies and whatever stands before it. Hits, `get_cpol_source` and
/// `get_condition_keys_for_com_policy` all name rules by it.
#[test]
fn test_rules_keep_their_order_and_index() {
    // Rule i applies to a client with attribute `user.r<i>`.
    let allows = [true, false, true, false, true];
    let encoded = encode_rules(allows.len() as u32, |i, mut rule| {
        init_service_rule(&mut rule, allows[i as usize]);
        rule.set_zpl(&format!("rule {i}"));
        let mut cond = rule.init_client_conds(1).get(0);
        cond.set_key(&format!("user.r{i}"));
        cond.set_op(policy_capnp::AttrOp::Has);
    });

    let policy = load(&encoded).unwrap();
    for i in 0..allows.len() {
        assert_eq!(policy.get_cpol_source(i), Some(&*format!("rule {i}")));
        let (client_keys, service_keys) = policy.get_condition_keys_for_com_policy(i);
        assert_eq!(client_keys, Some(vec![format!("user.r{i}")]));
        assert_eq!(service_keys, Some(vec![]));
    }

    match evaluate(&encoded, &[("user.r2", ""), ("user.r4", "")]) {
        PartialEvalResult::AllowWithoutRoute(hits) => assert_eq!(indexes(&hits), [2, 4]),
        other => panic!("expected an allow, not {other:?}"),
    }
    match evaluate(
        &encoded,
        &[("user.r1", ""), ("user.r2", ""), ("user.r3", "")],
    ) {
        PartialEvalResult::Deny(FinalDeny::Deny(hits)) => assert_eq!(indexes(&hits), [1, 3]),
        other => panic!("expected a deny, not {other:?}"),
    }
}

/// For every operator but `has`, a single empty string is a value like any other.
/// If it counted as no value, these conditions could not satisfy an allow.
#[test]
fn test_empty_string_is_a_value_for_other_operators() {
    for op in [policy_capnp::AttrOp::Ne, policy_capnp::AttrOp::Excludes] {
        let encoded = encode_rules(1, |_, mut rule| {
            init_service_rule(&mut rule, true);
            let mut cond = rule.init_client_conds(1).get(0);
            cond.set_key("user.role");
            cond.set_op(op);
            cond.init_value(1).set(0, "");
        });
        let result = evaluate(&encoded, &[("user.role", "admin")]);
        assert!(
            matches!(result, PartialEvalResult::AllowWithoutRoute(_)),
            "{op:?}: {result:?}"
        );
    }
}

/// `has` with a single empty string asks only for the key, whatever its value.
#[test]
fn test_has_with_empty_string_means_key_is_present() {
    let encoded = encode_rules(1, |_, mut rule| {
        init_service_rule(&mut rule, true);
        let mut cond = rule.init_client_conds(1).get(0);
        cond.set_key("user.role");
        cond.set_op(policy_capnp::AttrOp::Has);
        cond.init_value(1).set(0, "");
    });

    let with_key = evaluate(&encoded, &[("user.role", "admin")]);
    assert!(
        matches!(with_key, PartialEvalResult::AllowWithoutRoute(_)),
        "{with_key:?}"
    );
    let without_key = evaluate(&encoded, &[]);
    assert!(
        matches!(without_key, PartialEvalResult::Deny(FinalDeny::NoMatch(_))),
        "{without_key:?}"
    );
}

/// `visa_info_for_hit` refuses a hit that names no rule of the policy.
#[test]
fn test_visa_info_for_unknown_rule_is_an_error() {
    let encoded = encode_rules(1, |_, mut rule| init_service_rule(&mut rule, true));
    for policy in [load(&encoded).unwrap(), Policy::new_empty()] {
        let result = EvalContext::new(Arc::new(policy))
            .visa_info_for_hit(&Hit::new_no_signal(1, Direction::Forward), &request());
        assert!(
            matches!(result, Err(EvalError::InvalidRequest(_))),
            "{result:?}"
        );
    }
}

/// Every compiled policy checked in to this repository loads. The compiler
/// version is not checked here: some are old on purpose.
#[test]
fn test_checked_in_policies_load() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let directories = [
        "core/integration-test/pregen",
        "core/libnode2/test-data",
        "visaservice/integration-test/pregen",
        "visaservice/libeval/test-data",
        "visaservice/libeval/tests/zpl",
        "visaservice/zpt/test-data",
    ];
    for directory in directories {
        let policies: Vec<_> = std::fs::read_dir(root.join(directory))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "bin2"))
            .collect();
        assert!(!policies.is_empty(), "no policies in {directory}");
        for path in policies {
            let raw = std::fs::read(&path).unwrap();
            let message = capnp::serialize::read_message(raw.reader(), Default::default()).unwrap();
            let container = message
                .get_root::<policy_capnp::policy_container::Reader>()
                .unwrap();
            if let Err(e) = load(container.get_policy().unwrap()) {
                panic!("{} does not load: {e}", path.display());
            }
        }
    }
}
