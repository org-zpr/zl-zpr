//! Evaluating a policy must not use it up (zl-zipline#383).

use bytes::{Buf, Bytes};
use libeval::{
    actor::Actor,
    attribute::{Attribute, key},
    eval::EvalContext,
    policy::Policy,
};
use std::sync::Arc;
use zpr::{policy::v1 as policy_capnp, vsapi_types::PacketDesc};

/// One request evaluated many times against one [Policy] gets the same answer
/// every time. A Cap'n Proto reader has a read limit for its whole lifetime, so
/// a policy that evaluated through one stopped answering once the limit was used
/// up. The number of evaluations here is well past that point.
#[test]
fn test_evaluation_does_not_exhaust_the_policy() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/zpl/basic.bin2");
    let raw = Bytes::from(std::fs::read(path).unwrap());
    let container = capnp::serialize::read_message(raw.reader(), Default::default()).unwrap();
    let policy_bytes = container
        .get_root::<policy_capnp::policy_container::Reader>()
        .unwrap()
        .get_policy()
        .unwrap();
    let policy =
        Arc::new(Policy::new_from_policy_bytes(Bytes::copy_from_slice(policy_bytes)).unwrap());

    // A red user and the database service, which basic.bin2 lets it access.
    let mut user = Actor::new();
    let mut service = Actor::new();
    for (key, value) in [("user.zpr.tag.red", ""), (key::USER_AUTHORITY, "hr")] {
        user.add_attribute(Attribute::builder(key).value(value))
            .unwrap();
    }
    for (key, value) in [(key::SERVICES, "database"), ("service.content", "red")] {
        service
            .add_attribute(Attribute::builder(key).value(value))
            .unwrap();
    }
    let packet = PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();

    // A new context for each request, as the visa service does.
    let evaluate = || {
        let ctx = EvalContext::new(policy.clone());
        format!("{:?}", ctx.eval_request(&user, &service, &packet))
    };
    let first = evaluate();
    assert!(first.starts_with("Ok(AllowWithoutRoute("), "{first}");
    for n in 1..100_000 {
        assert_eq!(evaluate(), first, "request {n}");
    }
}
