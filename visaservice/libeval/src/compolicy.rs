//! The communication rules of a ZPR policy, decoded from their Cap'n Proto form.
//! Only as much as is needed for libeval to do its work.
//!
//! A Cap'n Proto reader has a read limit for its whole lifetime, so rules must
//! not be evaluated through one: each evaluation would use up some of it. They
//! are decoded once instead, when the policy is loaded, and a rule that cannot
//! be read fails the load.

use zpr::policy::v1;
use zpr::policy_types::{AttrExp, Scope};

use crate::eval_result::Signal;
use crate::policy::PolicyError;

/// One communication rule: an `allow` or a `never allow` for access to a service.
#[derive(Debug)]
pub struct CPolicy {
    /// The service the rule is about.
    pub service_id: String,
    /// The ZPL source line the rule comes from.
    pub zpl: String,
    /// True if the rule allows, false if it denies.
    pub allow: bool,
    /// The protocols and ports of the service. A packet has to match one.
    pub scopes: Vec<Scope>,
    /// What the client must satisfy, all of it.
    pub client_conds: Vec<AttrExp>,
    /// What the actor providing the service must satisfy, all of it.
    pub service_conds: Vec<AttrExp>,
    /// The signal to send when the rule matches, if any.
    pub signal: Option<Signal>,
}

/// Decode a `CPolicy` from a Cap'n Proto `c_policy`.
///
/// `linkConds` (what the links of a route must satisfy) is not decoded, because
/// nothing evaluates it yet.
impl TryFrom<v1::c_policy::Reader<'_>> for CPolicy {
    type Error = PolicyError;

    fn try_from(rdr: v1::c_policy::Reader<'_>) -> Result<Self, Self::Error> {
        let signal = if rdr.has_signal() {
            let signal_rdr = rdr.get_signal()?;
            Some(Signal {
                message: signal_rdr.get_msg()?.to_string()?,
                service: signal_rdr.get_svc()?.to_string()?,
            })
        } else {
            None
        };
        Ok(CPolicy {
            service_id: rdr.get_service_id()?.to_string()?,
            zpl: rdr.get_zpl()?.to_string()?,
            allow: rdr.get_allow(),
            scopes: rdr
                .get_scope()?
                .iter()
                .map(Scope::try_from)
                .collect::<Result<_, _>>()?,
            client_conds: rdr
                .get_client_conds()?
                .iter()
                .map(AttrExp::try_from)
                .collect::<Result<_, _>>()?,
            service_conds: rdr
                .get_service_conds()?
                .iter()
                .map(AttrExp::try_from)
                .collect::<Result<_, _>>()?,
            signal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zpr::policy_types::{AttrOp, ScopeFlag};

    /// Every field of a rule is decoded, each into its own place.
    #[test]
    fn test_decode_rule() {
        let mut msg = capnp::message::Builder::new_default();
        let mut rule = msg.init_root::<v1::c_policy::Builder>();
        rule.set_service_id("database");
        rule.set_zpl("allow red users to access databases");
        rule.set_allow(true);
        let mut scopes = rule.reborrow().init_scope(2);
        let mut scope = scopes.reborrow().get(0);
        scope.set_protocol(17);
        scope.set_flag(v1::ScopeFlag::UdpOneWay);
        scope.init_port().set_port_num(53);
        let mut scope = scopes.get(1);
        scope.set_protocol(6);
        let mut range = scope.init_port_range();
        range.set_low(8000);
        range.set_high(8010);
        let mut cond = rule.reborrow().init_client_conds(1).get(0);
        cond.set_key("user.color");
        cond.set_op(v1::AttrOp::Has);
        cond.init_value(1).set(0, "red");
        let mut cond = rule.reborrow().init_service_conds(1).get(0);
        cond.set_key("service.level");
        cond.set_op(v1::AttrOp::Ne);
        let mut signal = rule.reborrow().init_signal();
        signal.set_msg("access");
        signal.set_svc("audit");

        let decoded = CPolicy::try_from(rule.into_reader()).unwrap();

        assert_eq!(decoded.service_id, "database");
        assert_eq!(decoded.zpl, "allow red users to access databases");
        assert!(decoded.allow);
        assert_eq!(decoded.scopes.len(), 2);
        assert_eq!(decoded.scopes[0].protocol, 17);
        assert_eq!(decoded.scopes[0].flag, Some(ScopeFlag::UdpOneWay));
        assert_eq!(decoded.scopes[0].port, Some(53));
        assert_eq!(decoded.scopes[0].port_range, None);
        assert_eq!(decoded.scopes[1].protocol, 6);
        assert_eq!(decoded.scopes[1].flag, None);
        assert_eq!(decoded.scopes[1].port, None);
        assert_eq!(decoded.scopes[1].port_range, Some((8000, 8010)));
        assert_eq!(
            decoded.client_conds,
            [AttrExp {
                key: "user.color".to_string(),
                op: AttrOp::Has,
                value: vec!["red".to_string()],
            }]
        );
        assert_eq!(
            decoded.service_conds,
            [AttrExp {
                key: "service.level".to_string(),
                op: AttrOp::Ne,
                value: vec![],
            }]
        );
        let signal = decoded.signal.unwrap();
        assert_eq!(signal.message, "access");
        assert_eq!(signal.service, "audit");
    }

    /// Fields that are not set decode as empty, and an unset signal as none.
    #[test]
    fn test_decode_rule_with_nothing_set() {
        let mut msg = capnp::message::Builder::new_default();
        let rule = msg.init_root::<v1::c_policy::Builder>();

        let decoded = CPolicy::try_from(rule.into_reader()).unwrap();

        assert!(!decoded.allow, "a rule that does not say denies");
        assert!(decoded.scopes.is_empty());
        assert!(decoded.client_conds.is_empty());
        assert!(decoded.service_conds.is_empty());
        assert!(decoded.signal.is_none());
    }
}
