use crate::actor::Actor;
use crate::attribute::{Attribute, ROLE_ADAPTER, ROLE_NODE, key, stamp};
use crate::compolicy::CPolicy;
use crate::error::EvalError;
use crate::eval_log;
use crate::eval_result::{Direction, FinalDeny, Hit, PartialEvalResult, Signal};
use crate::joinpolicy::JPolicy;
use crate::policy::{Policy, any_makes_node, granted_services};
#[cfg(verus_only)]
use crate::verus_specs::*;
use crate::visa::VisaProps;

use zpr::vsapi_types::PacketDesc;
use zpr::vsapi_types::vsapi_ip_number as ip_proto;

use std::sync::Arc;
use std::time::SystemTime;
use vstd::prelude::*;

use zpr::policy_types::{AttrExp, AttrOp, Scope, ScopeFlag};

// The verifier can't read constants of another crate, so the evaluator has its own copy of the IP protocol numbers it
// uses. The build fails if one ever differs from the shared definition.
const _: () =
    assert!(TCP == ip_proto::TCP && UDP == ip_proto::UDP && IPV6_ICMP == ip_proto::IPV6_ICMP);

verus! {

/// IP protocol number of TCP.
pub const TCP: u8 = 6;
/// IP protocol number of UDP.
pub const UDP: u8 = 17;
/// IP protocol number of ICMPv6.
pub const IPV6_ICMP: u8 = 58;

// TODO: Not yet sure if this is useful. Maybe the context can build up
// some cache or something to make future eval calls faster?
pub struct EvalContext {
    policy: Arc<Policy>,
}

impl EvalContext {
    /// The communication rules of the policy, in policy order.
    pub closed spec fn rules(self) -> Seq<CPolicy> {
        policy_rules(*self.policy)
    }

    /// The policy itself.
    pub closed spec fn spec_policy(self) -> Policy {
        *self.policy
    }

    /// The attribute sources the policy vouches for.
    pub closed spec fn vouched(self) -> Set<Seq<char>> {
        vouched_sources(*self.policy)
    }

    pub fn new(policy: Arc<Policy>) -> (ctx: Self)
        ensures
            ctx.rules() == policy_rules(*policy),
            ctx.vouched() == vouched_sources(*policy),
            ctx.spec_policy() == *policy,
    {
        EvalContext { policy }
    }

    /// Decides whether policy permits the communication `request` describes, before any route is known.
    ///
    /// Caller must ensure that the two actors passed here are the ones
    /// involved in the communication described by `request`.
    ///
    /// The hits of an allow are those as requests, then those as replies, in policy
    /// order within each: the first is the one to build a visa on. An allow as a
    /// reply ([Direction::Reverse]) is permission for the server to answer the client,
    /// not to open a flow to it. A packet that the requesting node reports as opening
    /// a TCP connection is never allowed as one. For UDP the evaluator can't tell, so
    /// it allows the packet as a reply. In both cases the receiving Zode has the last
    /// word, and no proof covers that.
    pub fn eval_request(
        &self,
        src_actor: &Actor,
        dst_actor: &Actor,
        request: &PacketDesc,
    ) -> (result: Result<PartialEvalResult, EvalError>)
        ensures
            // A packet that is not TCP, UDP or ICMPv6 is denied, whatever the policy says.
            !supported(protocol(*request)) ==> result matches Ok(PartialEvalResult::Deny(FinalDeny::NoMatch(_))),
            // With no communication rules, every packet is denied.
            self.rules().len() == 0 ==> result matches Ok(PartialEvalResult::Deny(FinalDeny::NoMatch(_))),
            // Every matching deny is reported and wins; otherwise every matching allow is; otherwise the packet is denied.
            supported(protocol(*request)) && self.rules().len() > 0 ==> result is Ok && exists|now: int|
                #[trigger] clock_read(now) && right_answer(
                    result->Ok_0,
                    self.rules(),
                    attrs(*src_actor),
                    attrs(*dst_actor),
                    *request,
                    self.vouched(),
                    now,
                ),
            // A packet that opens a TCP connection is never allowed as a reply.
            opening(*request) ==> (result matches Ok(PartialEvalResult::AllowWithoutRoute(hits)) ==>
                forall|i: int| 0 <= i < hits@.len() ==> (#[trigger] hits@[i]).direction == Direction::Forward),
    {
        if !matches!(
            request.protocol(),
            TCP | UDP | IPV6_ICMP
        ) {
            return Ok(PartialEvalResult::Deny(FinalDeny::NoMatch(
                "only TCP/UDP/ICMPv6 protocols supported".to_string(),
            )));
        }
        if self.policy.com_policies().is_empty() {
            return Ok(PartialEvalResult::Deny(FinalDeny::NoMatch(
                "no communication policies defined".to_string(),
            )));
        }

        // The clock is read once, so an attribute that expires while the rules are
        // matched is either expired for all of them or for none.
        let now = SystemTime::now();

        // We will make two passes, once looking for denies, and then looking for allows (if needed).
        let deny_hits = self.match_policies(false, src_actor, dst_actor, request, now);
        if !deny_hits.is_empty() {
            return Ok(PartialEvalResult::Deny(FinalDeny::Deny(deny_hits)));
        }

        let allow_hits = self.match_policies(true, src_actor, dst_actor, request, now);
        // Different hits will have different constraints etc. We'll leave the picking of the
        // policy to apply to the caller.
        proof {
            // An opening has no match as a reply, so each hit is a match as a request.
            if opening(*request) {
                let found = matches_among(
                    self.rules(), self.rules().len(), true, attrs(*src_actor), attrs(*dst_actor), *request,
                    self.vouched(), instant(now),
                );
                lemma_matched_dir(found, Direction::Forward);
                lemma_opening_is_no_reply(
                    self.rules(), self.rules().len(), attrs(*src_actor), attrs(*dst_actor), *request, self.vouched(),
                    instant(now),
                );
            }
        }
        if !allow_hits.is_empty() {
            return Ok(PartialEvalResult::AllowWithoutRoute(allow_hits));
        }
        Ok(PartialEvalResult::Deny(FinalDeny::NoMatch(
            "no matching policy".to_string(),
        )))
    }

    /// Every allow (or deny) rule that matches the packet at time `now`: the matches as
    /// requests, then the matches as replies, in policy order within each.
    fn match_policies(
        &self,
        allows: bool,
        src_actor: &Actor,
        dst_actor: &Actor,
        request: &PacketDesc,
        now: SystemTime,
    ) -> (hits: Vec<Hit>)
        ensures
            hits_report(hits@, self.rules(), all_matches(
                self.rules(), allows, attrs(*src_actor), attrs(*dst_actor), *request, self.vouched(), instant(now),
            )),
    {
        let mut requests: Vec<Hit> = Vec::new();
        let mut replies: Vec<Hit> = Vec::new();
        // There are no matches before the first rule, in either direction.
        proof { reveal(Seq::filter); }
        let com_policies = self.policy.com_policies();
        for i in 0..com_policies.len()
            invariant
                com_policies@ == self.rules(),
                // The hits so far report the matches among the rules looked at so far, by direction.
                hits_report(requests@, self.rules(), matched_as(matches_among(
                    self.rules(), i as nat, allows, attrs(*src_actor), attrs(*dst_actor), *request, self.vouched(),
                    instant(now),
                ), Direction::Forward)),
                hits_report(replies@, self.rules(), matched_as(matches_among(
                    self.rules(), i as nat, allows, attrs(*src_actor), attrs(*dst_actor), *request, self.vouched(),
                    instant(now),
                ), Direction::Reverse)),
        {
            let com_policy = &com_policies[i];
            if allows != com_policy.allow {
                continue;
            }
            eval_log::trying_rule(i, com_policy);
            let service_id = com_policy.service_id.as_str();
            // Work out which way the packet flows relative to this policy's
            // service. Forward (a request): the destination port is in one of the
            // policy's scopes and the destination actor provides the service.
            // Reverse (a reply): the same for the source side. Forward is checked
            // against every scope before reverse is tried, so a client port that
            // happens to fall in one scope cannot hide a service port in another.
            let is_forward = policy_scope_matches(request, com_policy, Direction::Forward)
                && actor_provides_service(i, "FWD", dst_actor, service_id);
            // A packet between two providers of the service can fit both ways, and
            // nothing in it says which one it is. A deny is then tried both ways, so
            // it fires if either matches. An allow is tried only as forward.
            // A reply is an answer to the client, so an allow never matches a packet
            // that opens a connection as one. A deny does.
            let is_reverse = (!allows || (!is_forward && !request.opening()))
                && policy_scope_matches(request, com_policy, Direction::Reverse)
                && actor_provides_service(i, "REV", src_actor, service_id);

            // The policy matches in a direction only if all its conditions do.
            let maybe_direction = if is_forward
                && self.match_policy_conditions(src_actor, dst_actor, com_policy, now)
            {
                Some(Direction::Forward)
            } else if is_reverse
                && self.match_policy_conditions(dst_actor, src_actor, com_policy, now)
            {
                Some(Direction::Reverse)
            } else {
                None
            };
            if let Some(direction) = maybe_direction {
                eval_log::rule_hit(i, direction, &com_policy.signal);
                let signal = match &com_policy.signal {
                    Some(signal) => Some(Signal {
                        message: signal.message.clone(),
                        service: signal.service.clone(),
                    }),
                    None => None,
                };
                proof {
                    // The new match joins those of its own direction only.
                    let earlier = matches_among(
                        self.rules(), i as nat, allows, attrs(*src_actor), attrs(*dst_actor), *request, self.vouched(),
                        instant(now),
                    );
                    lemma_matched_push(earlier, (i as int, direction), Direction::Forward);
                    lemma_matched_push(earlier, (i as int, direction), Direction::Reverse);
                }
                let hit = Hit {
                    match_idx: i,
                    direction,
                    signal,
                    route_predicate: None,
                    route: None,
                };
                match direction {
                    Direction::Forward => requests.push(hit),
                    Direction::Reverse => replies.push(hit),
                }
            }
        }
        requests.append(&mut replies);
        eval_log::rules_matched(requests.len());
        requests
    }

    /// Check that all conditions on the passed `com_policy` are satisfied by
    /// the `client_actor` and `service_actor`.  The policies "client
    /// conditions" are checked against the client_actor, and the "service
    /// conditions" are checked against the service_actor.
    ///
    /// To get an "allow/match", ALL conditions must be satisfied.
    fn match_policy_conditions(
        &self,
        client_actor: &Actor,
        server_actor: &Actor,
        com_policy: &CPolicy,
        now: SystemTime,
    ) -> (met: bool)
        ensures
            met == parties_match(
                *com_policy, attrs(*client_actor), attrs(*server_actor), self.vouched(), instant(now),
            ),
    {
        // All conditions must match for the policy to match. Expired attributes must
        // not help satisfy an allow policy; denies are matched against all attributes,
        // expired or not, so they stay fail-closed.
        self.match_conditions("client", &com_policy.client_conds, client_actor, com_policy.allow, now)
            && self.match_conditions("service", &com_policy.service_conds, server_actor, com_policy.allow, now)
    }

    /// True if the actor meets every one of the conditions. `party` only labels the
    /// debug message when it does not.
    fn match_conditions(
        &self,
        party: &str,
        conds: &[AttrExp],
        actor: &Actor,
        for_allow: bool,
        now: SystemTime,
    ) -> (met: bool)
        ensures met == conds_met(conds@, attrs(*actor), self.vouched(), instant(now), for_allow),
    {
        for i in 0..conds.len()
            invariant
                // Every condition looked at so far is met.
                forall|j: int| 0 <= j < i ==>
                    cond_met(#[trigger] conds@[j], attrs(*actor), self.vouched(), instant(now), for_allow),
        {
            let cond = &conds[i];
            if !self.match_condition_at(cond, actor, for_allow, now) {
                eval_log::condition_not_met(party, cond);
                return false;
            }
        }
        true
    }

    /// Returns TRUE if the policy condition is satisfied by the actor. `for_allow`
    /// marks this as part of the allow pass, where expired attributes cannot match.
    fn match_condition_at(
        &self,
        cond: &AttrExp,
        actor: &Actor,
        for_allow: bool,
        now: SystemTime,
    ) -> (met: bool)
        ensures met == cond_met(*cond, attrs(*actor), self.vouched(), instant(now), for_allow),
    {
        let key = cond.key.as_str();

        // An expired attribute is indeterminate: we can neither confirm nor rule out
        // its value, so it can never satisfy an allow condition. Note this is not the
        // same as treating it as absent -- absent would make NE and EXCLUDES *pass*,
        // which would let expiry grant access. A key that was never set is unaffected.
        // An attribute from a source the policy does not vouch for
        // ([Policy::vouches_for]) is treated the same way.
        if for_allow {
            if let Some(attr) = actor.get_attribute(key) {
                if attr.is_expired_at(now) || !self.policy.vouches_for(attr) {
                    eval_log::condition_lapsed(key);
                    return false;
                }
            }
        }

        // An empty value list means "no value", whatever the operator.
        match cond.op {
            AttrOp::Eq => match cond.value.as_slice() {
                [] => {
                    // TODO: This is not valid and should be rejected at policy install.
                    eval_log::condition_without_value(key, "EQ");
                    !for_allow
                }
                [value] => actor.has_attribute_value(key, value.as_str()),
                // EQ with a set is not supported for now, so this condition is
                // indeterminate: it cannot satisfy an allow, and a deny keyed on
                // it must still fire rather than silently disappear.
                _ => !for_allow,
            },
            AttrOp::Ne => match cond.value.as_slice() {
                [] => {
                    // TODO: This is not valid and should be rejected at policy install.
                    eval_log::condition_without_value(key, "NE");
                    !for_allow
                }
                [value] => !actor.has_attribute_value(key, value.as_str()),
                // NE with a set is not supported for now, so this condition is
                // indeterminate, as for EQ.
                _ => !for_allow,
            },
            AttrOp::Has => match cond.value.as_slice() {
                // No value, so we match if the actor has the attribute key present.
                // For HAS only, a single empty string also counts as no value.
                [] => actor.has_attribute_named(key),
                [value] if value.is_empty() => actor.has_attribute_named(key),
                // HAS means the actor must have all the values set here.
                values => actor.has_attribute_values(key, values),
            },
            // Any values in here must not be present in the actor.
            // TODO: The compiler does not produce EXCLUDES or NE, so maybe we should remove them.
            AttrOp::Excludes => match cond.value.as_slice() {
                [] => {
                    // Valueless EXCLUDES is indeterminate: it cannot satisfy an allow,
                    // and a deny keyed on it must still fire.
                    eval_log::condition_without_value(key, "EXCLUDES");
                    !for_allow
                }
                values => !actor.has_any_attribute_values(key, values),
            },
        }
    }
}

/// True if any scope of `com_policy` matches `request` in direction `want`.
fn policy_scope_matches(request: &PacketDesc, com_policy: &CPolicy, want: Direction) -> (matches: bool)
    ensures matches == some_scope_fits(*com_policy, *request, want),
{
    let scopes = &com_policy.scopes;
    for i in 0..scopes.len()
        invariant
            scopes@ == com_policy.scopes@,
            // No scope looked at so far fits.
            forall|j: int| 0 <= j < i ==> !scope_fits(#[trigger] scopes@[j], *request, want),
    {
        if scope_matches(request, &scopes[i], want) {
            return true;
        }
    }
    false
}

/// True if `actor` provides `service_id`, the service named by policy #`idx`.
/// `dir` ("FWD" or "REV") only labels the debug message when it does not.
fn actor_provides_service(idx: usize, dir: &str, actor: &Actor, service_id: &str) -> (provided: bool)
    ensures provided == hosts(attrs(*actor), service_id@),
{
    if actor.provides(service_id) {
        return true;
    }
    eval_log::service_not_provided(idx, dir, service_id);
    false
}

/// True if a single policy `scope` matches `request` in direction `want`.
///
/// For TCP/UDP, a forward match means the destination port is the scope's port
/// (or inside its range): a request to the service. A reverse match means the
/// source port is: a reply from the service. A UDP scope flagged one-way never
/// matches in reverse.
///
/// For ICMP the "port" fields carry ICMP types. A single-type scope only matches
/// forward, on that type. A two-type scope (stored as a range) matches forward on
/// its low (request) type and reverse on its high (response) type.
fn scope_matches(request: &PacketDesc, scope: &Scope, want: Direction) -> (matches: bool)
    ensures matches == scope_fits(*scope, *request, want),
{
    if scope.protocol != request.protocol() {
        return false;
    }
    let is_icmp = request.protocol() == IPV6_ICMP;
    // A decoded scope has either a port or a port range.
    let port_matches = match (scope.port, scope.port_range) {
        (Some(allowed), _) => match (is_icmp, want) {
            (true, Direction::Forward) => request.source_port() == allowed,
            (true, Direction::Reverse) => false,
            (false, Direction::Forward) => request.dest_port() == allowed,
            (false, Direction::Reverse) => request.source_port() == allowed,
        },
        (None, Some((low, high))) => match (is_icmp, want) {
            // ICMP: forward is SRC->DST using the REQUEST type, reverse the RESPONSE type.
            (true, Direction::Forward) => request.source_port() == low,
            (true, Direction::Reverse) => request.source_port() == high,
            (false, Direction::Forward) => (low..=high).contains(&request.dest_port()),
            (false, Direction::Reverse) => (low..=high).contains(&request.source_port()),
        },
        (None, None) => false,
    };
    if !port_matches {
        return false;
    }

    // If we are UDP and the UDP-one-way flag is set, then reverse match is not permitted.
    let one_way_reply = request.protocol() == UDP
        && matches!(want, Direction::Reverse)
        && matches!(scope.flag, Some(ScopeFlag::UdpOneWay));
    !one_way_reply
}

} // verus!

impl EvalContext {
    pub fn visa_info_for_hit(
        &self,
        hit: &Hit,
        request: &PacketDesc,
    ) -> Result<VisaProps, EvalError> {
        let Some(matched_pol) = self.policy.com_policies().get(hit.match_idx) else {
            return Err(EvalError::InvalidRequest(format!(
                "visa_info_for_hit called for policy #{}, which does not exist",
                hit.match_idx
            )));
        };

        if !matched_pol.allow {
            return Err(EvalError::InvalidRequest(
                "visa_info_for_hit called on a deny".into(),
            ));
        }

        let match_source_port;
        let match_dest_port;

        match request.protocol() {
            // For TCP/UDP if request was using a high numberd "client" port, grant the visa for
            // any client port.
            //
            // THIS IS NOT REQUIRED BY ZDP AND MAY NOT BE WHAT WE WANT.
            //
            //    This is an example of a "handler" related to the protocol.
            //    We should amend or remove if we don't want this behavior.
            //    Here only because this was in the prototype.
            //
            ip_proto::TCP | ip_proto::UDP => match hit.direction {
                Direction::Forward => {
                    if request.source_port() > 1023 {
                        match_source_port = 0;
                    } else {
                        match_source_port = request.source_port();
                    }
                    match_dest_port = request.dest_port();
                }
                Direction::Reverse => {
                    if request.dest_port() > 1023 {
                        match_dest_port = 0;
                    } else {
                        match_dest_port = request.dest_port();
                    }
                    match_source_port = request.source_port();
                }
            },
            ip_proto::IPV6_ICMP => {
                // For ICMPv6 the source port is the ICMP type.
                // The dest port is the ICMP code.
                // TODO: We do not yet encode ICMP codes into the binary policy format.
                match_source_port = request.source_port();
                match_dest_port = request.dest_port();
            }
            _ => {
                return Err(EvalError::UnsupportedProtocol(format!(
                    "unsupported protocol {}",
                    request.protocol()
                )));
            }
        }

        Ok(VisaProps {
            source_addr: request.source_addr().clone(),
            dest_addr: request.dest_addr().clone(),
            protocol: request.protocol(),
            source_port: match_source_port,
            dest_port: match_dest_port,
            constraints: None, // TODO
            comm_opts: None,   // TODO
            zpl: matched_pol.zpl.clone(),
        })
    }
}

verus! {

/// True if this join-policy match expression PINS zpr.addr: key `zpr.addr`
/// with exact-equality (`Eq`) semantics and at least one concrete, non-empty
/// value. Only such an expression admits exactly the pinned value(s), so only
/// it can validate a peer-requested address in `approve_connection`. `Ne`,
/// valueless `Has` and `Excludes` match whole families of peer-selected
/// addresses; a valued `Has` is subset semantics rather than exact equality.
/// None of those pin, so none of them commit the request.
fn pins_zpr_addr(exp: &AttrExp) -> (pins: bool)
    ensures pins == pins_address(*exp),
{
    if exp.key.as_str() != key::ZPR_ADDR || !matches!(exp.op, AttrOp::Eq) || exp.value.is_empty() {
        return false;
    }
    for i in 0..exp.value.len()
        invariant
            // No value looked at so far is empty.
            forall|j: int| 0 <= j < i ==> (#[trigger] exp.value@[j])@.len() > 0,
    {
        if exp.value[i].is_empty() {
            return false;
        }
    }
    true
}

/// True if any of the join policies pins zpr.addr. See [pins_zpr_addr].
fn any_pins_zpr_addr(joins: &[&JPolicy]) -> (pins: bool)
    ensures pins == some_pins_address(derefs(joins@)),
{
    for i in 0..joins.len()
        invariant
            // None of the policies looked at so far pins the address.
            forall|j: int| 0 <= j < i ==> !join_pins_address(#[trigger] derefs(joins@)[j]),
    {
        let exps = joins[i].expressions();
        for k in 0..exps.len()
            invariant
                i < joins@.len(),
                exps@ == join_conds(derefs(joins@)[i as int]),
                // None of this policy's expressions looked at so far does.
                forall|j: int| 0 <= j < k ==> !pins_address(#[trigger] exps@[j]),
        {
            if pins_zpr_addr(&exps[k]) {
                proof {
                    assert(pins_address(join_conds(derefs(joins@)[i as int])[k as int]));
                    assert(join_pins_address(derefs(joins@)[i as int]));
                }
                return true;
            }
        }
    }
    false
}

/// The zpr.addr claims among `claims`.
fn requested_addresses(claims: Option<&[Attribute]>) -> (asked: Vec<Attribute>)
    ensures asked@ == asked_addresses(claims),
{
    let mut asked: Vec<Attribute> = Vec::new();
    if let Some(claims) = claims {
        let ghost is_address = |a: Attribute| attr_key(a) == key::ZPR_ADDR@;
        proof { assert(asked@ =~= claims@.take(0).filter(is_address)) by { reveal(Seq::filter); } }
        for i in 0..claims.len()
            invariant
                is_address == (|a: Attribute| attr_key(a) == key::ZPR_ADDR@),
                // The address claims among those looked at so far.
                asked@ == claims@.take(i as int).filter(is_address),
        {
            proof { lemma_filter_step(claims@, i as int, is_address); }
            if claims[i].get_key() == key::ZPR_ADDR {
                asked.push(claims[i].clone());
            }
        }
        proof { assert(claims@.take(claims@.len() as int) =~= claims@); }
    }
    asked
}

/// The error for a connection without authenticated claims.
// TRUSTED: builds an error; no proof depends on its text.
#[verifier::external_body]
fn no_authenticated_claims() -> EvalError {
    EvalError::AttributeMissing("no authenticated claims provided".into())
}

impl EvalContext {
    /// Consult policy and determine if connection is allowed from the actor with
    /// the indicated authenticated and unauthenticated claims.
    ///
    /// On success returns an actor object that will include additional attributes set from
    /// policy (eg, ROLE).
    ///
    /// A requested ZPR address is a check, never a grant. If the peer requests a
    /// specific address, `zpr.addr:<addr>` should be included in the
    /// `unauthenticated_claims`; it is used for join-policy matching, but it is
    /// committed to the returned actor only when at least one MATCHED join policy
    /// pins `zpr.addr` — carries a `zpr.addr` condition with exact-equality
    /// (`Eq`) semantics and a concrete value in its match expressions.
    /// Non-pinning expressions on the key (`Ne`, valueless `Has`, `Excludes`,
    /// or `Has` with a value) match families of addresses and do not commit.
    /// A policy that matches on other keys alone does not validate the request:
    /// the address is scrubbed and the caller allocates one from the pool. A
    /// request that conflicts with a policy's pinned address simply fails to
    /// match that policy.
    ///
    /// An actor that matches no join policy is still approved -- with its
    /// unauthenticated claims scrubbed -- because a join policy grants a role and
    /// services, and an endpoint that gets neither can reach nothing anyway (#227).
    /// Authentication admits the endpoint; communication policy decides what it may
    /// do. This holds however the actor authenticated: it was briefly not true for
    /// OIDC user logins (zipline#11), which is now reverted.
    pub fn approve_connection(
        &self,
        authenticated_claims: Option<&[Attribute]>,
        unauthenticated_claims: Option<&[Attribute]>,
    ) -> (result: Result<Actor, EvalError>)
        ensures
            // Without authenticated claims there is no actor.
            authenticated_claims is None ==> result is Err,
            // With them the actor holds what policy grants for them, and nothing the peer only asserted.
            authenticated_claims matches Some(claims) ==> result is Ok && exists|now: int|
                #[trigger] clock_read(now) && rightly_approved(
                    result->Ok_0, self.spec_policy(), claims@, asked_addresses(unauthenticated_claims), now,
                ),
            // The address it keeps beside its attributes is that of its address attribute.
            result matches Ok(actor) ==> address_agrees(actor),
    {
        let Some(authenticated_claims) = authenticated_claims else {
            return Err(no_authenticated_claims());
        };

        // Collect any requested zpr.addr from the unauth claims. These are used
        // for join-policy matching, but only committed to the final actor if a
        // join policy actually matches (and thereby validates them).
        let unauth_claims = requested_addresses(unauthenticated_claims);
        let mut query_claims: Vec<Attribute> = Vec::new();
        push_claims(&mut query_claims, authenticated_claims);
        push_claims(&mut query_claims, unauth_claims.as_slice());

        // Query to see if the claims match any join policies. The role, the services and the
        // address all follow from this one result, so they can't disagree about what matched.
        let now = SystemTime::now();
        let matching_jps = self.policy.match_join_policies(query_claims.as_slice(), now);
        eval_log::join_policies_matched(matching_jps.len());
        // A matched join policy alone does not validate the requested address:
        // the request is committed only when at least one MATCHED policy PINS
        // zpr.addr — an exact-equality expression (`zpr.addr Eq <addr>`) with
        // a concrete, non-empty value. Only Eq admits exactly the pinned
        // value(s); `Ne`, valueless `Has` and `Excludes` match whole families
        // of peer-selected addresses and validate nothing, and even a valued
        // `Has` is subset semantics rather than exact equality, so it is
        // conservatively rejected too. A policy that matched on other keys
        // says nothing about the address, and an unvalidated claim must be
        // scrubbed: otherwise a bootstrap-authenticated peer could claim an
        // arbitrary or already-used ZPR address and overwrite/disconnect that
        // actor.
        let matched_addr_pin = any_pins_zpr_addr(matching_jps.as_slice());

        // Always commit the authenticated claims. Commit the unauth claims
        // only if a matched join policy pins zpr.addr; otherwise scrub them.
        let final_claims: &[Attribute] = if matched_addr_pin {
            query_claims.as_slice()
        } else {
            if !unauth_claims.is_empty() {
                eval_log::address_scrubbed(unauth_claims.len());
            }
            authenticated_claims
        };

        let ghost matched = derefs(matching_jps@);
        proof {
            lemma_distinct_keys();
        }

        let mut actor = Actor::new();
        proof { assert(attrs(actor) =~= committed(final_claims@.take(0))); }
        for i in 0..final_claims.len()
            invariant
                identity_keys(actor) == Seq::<Seq<char>>::empty(),
                address_agrees(actor),
                // The actor holds the valid claims looked at so far, the last one of each key.
                attrs(actor) == committed(final_claims@.take(i as int)),
        {
            proof { assert(final_claims@.take(i + 1).drop_last() =~= final_claims@.take(i as int)); }
            if let Err(e) = actor.add_attribute(final_claims[i].clone()) {
                eval_log::claim_dropped(&e);
            }
        }
        proof { assert(final_claims@.take(final_claims@.len() as int) =~= final_claims@); }
        let ghost claimed = attrs(actor);

        // Any matching policy that makes a node makes the actor one.
        let role = if any_makes_node(matching_jps.as_slice()) { ROLE_NODE } else { ROLE_ADAPTER };
        actor.add_attribute(stamp(key::ROLE, role)).unwrap();

        // An attribute refresh computes the services in the same way (Policy::join_services_for_role).
        let services = granted_services(matching_jps.as_slice());
        eval_log::services_provided(&services);
        let ghost granted = services@;
        actor.set_services(services);
        proof {
            assert forall|text: Seq<char>| #[trigger] hosts(attrs(actor), text) == some_grants(matched, text) by {
                assert(set_has_text(granted, text) == some_grants(matched, text));
            }
        }
        let ghost served = attrs(actor);

        let vinst = self.policy.get_vinst().to_string();
        actor.add_attribute(stamp(key::VINST, vinst.as_str())).unwrap();
        let ghost stamped = attrs(actor);
        let ghost address = cached_addr(actor);
        proof { assert(is_number_text(policy_vinst(self.spec_policy()), vinst@)); }
        proof {
            assert forall|text: Seq<char>| #[trigger] hosts(stamped, text) == some_grants(matched, text) by {
                assert(hosts(stamped, text) == hosts(served, text));
            }
            assert forall|k: Seq<char>| k != key::ROLE@ && k != key::SERVICES@ && k != key::VINST@ implies {
                &&& #[trigger] stamped.contains_key(k) == claimed.contains_key(k)
                &&& stamped.contains_key(k) ==> stamped[k] == claimed[k]
            } by {
                let plain = served.remove(key::SERVICES@);
                assert(plain.contains_key(k) == served.contains_key(k));
                assert(served.contains_key(k) ==> plain[k] == served[k]);
            }
            let plain = served.remove(key::SERVICES@);
            assert(plain.contains_key(key::ROLE@));
            assert(plain[key::ROLE@] == served[key::ROLE@]);
        }

        // Policy tells us which attributes are tied to identity, and there is one identity
        // attribute libeval knows on its own: the adapter CN, established by the builtin RSA
        // authentication. Policy::lookup_identity_keys() carries that UNION (builtin CN
        // first, then the policy-declared keys in policy order, CN deduped), and is also
        // what the Visa Service intersects with claims when querying trusted services --
        // sharing the accessor keeps the two definitions from drifting.
        //
        // Everything is appended (usize::MAX) so CN stays first and the policy-declared keys keep
        // policy order. Callers layer their own keys around this set -- the Visa Service prepends
        // its JWT at order 0 and appends the namespaced authorities at the end -- so this must not reorder.
        //
        // Presence on the actor is a sufficient test: every attribute committed above is either an
        // authenticated claim or a zpr.addr validated by a matching join policy, so a peer cannot
        // self-assert an identity attribute into this set.
        let ikeys = self.policy.lookup_identity_keys();
        let ghost held = |k: Seq<char>| stamped.contains_key(k);
        let mut identified = false;
        proof { assert(identity_keys(actor) =~= views(ikeys@).take(0).filter(held)) by { reveal(Seq::filter); } }
        for i in 0..ikeys.len()
            invariant
                held == (|k: Seq<char>| stamped.contains_key(k)),
                attrs(actor) == stamped,
                cached_addr(actor) == address,
                identified == (identity_keys(actor).len() > 0),
                // The actor's identity keys are those looked at so far that it holds.
                identity_keys(actor) == views(ikeys@).take(i as int).filter(held),
        {
            proof { lemma_filter_step(views(ikeys@), i as int, held); }
            if actor.has_attribute_named(ikeys[i]) {
                // Only fails when the attribute is absent, which was just checked.
                actor.add_identity_key(usize::MAX, ikeys[i]).unwrap();
                identified = true;
            }
        }
        proof { assert(views(ikeys@).take(ikeys@.len() as int) =~= views(ikeys@)); }

        // Last resort. An actor with no identity key at all reads as "never authenticated":
        // get_authentication_expiration returns None, and the Visa Service *skips* its
        // expiry check when it is None. So this set must never be left empty.
        let ghost known = identity_keys(actor);
        proof { lemma_known_held(views(ikeys@), held); }
        if !identified {
            if actor.has_attribute_named(key::ZPR_ADDR) {
                actor.add_identity_key(usize::MAX, key::ZPR_ADDR).unwrap();
            } else {
                let hash = actor.fingerprint();
                actor.add_attribute(stamp(key::ACTOR_HASH, hash.as_str())).unwrap();
                actor.add_identity_key(usize::MAX, key::ACTOR_HASH).unwrap();
            }
        }
        proof {
            assert(derefs(matching_jps@) == matched);
            assert(query_claims@ =~= authenticated_claims@ + unauth_claims@);
            assert forall|text: Seq<char>| #[trigger] hosts(attrs(actor), text) == some_grants(matched, text) by {
                assert(hosts(attrs(actor), text) == hosts(stamped, text));
            }
            let after = |k: Seq<char>| attrs(actor).contains_key(k)
                && (k != key::ACTOR_HASH@ || claimed.contains_key(k));
            assert(after =~= held);
            if known.len() == 0 {
                assert(identity_keys(actor) =~= seq![identity_keys(actor)[0]]);
                if !stamped.contains_key(key::ZPR_ADDR@) {
                    // Putting back the claimed hash, or none, gives what the fingerprint was taken of.
                    let hashed = if claimed.contains_key(key::ACTOR_HASH@) {
                        attrs(actor).insert(key::ACTOR_HASH@, claimed[key::ACTOR_HASH@])
                    } else {
                        attrs(actor).remove(key::ACTOR_HASH@)
                    };
                    assert(hashed =~= stamped);
                }
            }
            assert(rightly_approved(actor, self.spec_policy(), authenticated_claims@, unauth_claims@, instant(now)));
        }

        Ok(actor)
    }

    /// Similar to [EvalContext::approve_connection] except this assumes that the passed actor
    /// is already connected and this just checks to see if the actor is compatible with the
    /// current policy.
    pub fn approve_connected(&self, connected_actor: &Actor) -> (result: Result<bool, EvalError>)
        ensures
            // The actor may stay exactly if policy still gives it its role and every service it provides.
            result is Ok && exists|now: int| #[trigger] clock_read(now)
                && result->Ok_0 == still_approved(attrs(*connected_actor), self.spec_policy(), now),
    {
        // All the AttrExpr's in the Join Policy must be present as Attributes on the actor and
        // have the same values.  It's ok for the actor to have more attributes than indicated in
        // a Join Policy.
        //
        // If join policy indicates (via flags) that the actor is a node, then the actor must return
        // true for `is_node()`. If there is no node flag then `is_node()` must return false.
        //
        // Any services offered by the actor must be allowed by policy.
        // The policy may have more services for the actor. For a node the visa
        // service's policy install and its refresh results recalculate its
        // services before calling this (zl-zipline#273); otherwise they are
        // picked up on re-auth. Identity keys are in the same bucket: a policy update does
        // not retroactively re-key a connected actor; new identity attributes are picked
        // up on re-auth via approve_connection.
        //
        // An actor that matches no join policy gets neither a role nor services from
        // policy, so it may stay only as an adapter (#227) that provides nothing.

        // Re-run join-policy matching against the actor's current attributes, without
        // those that an earlier run stamped: a past result must not justify itself.
        let claims = connected_actor.unstamped_attributes();
        let now = SystemTime::now();
        let matching = self.policy.match_join_policies(claims.as_slice(), now);

        // Node role must agree with policy in both directions.
        if any_makes_node(matching.as_slice()) != connected_actor.is_node() {
            return Ok(false);
        }

        // Every service offered by the actor must be allowed by policy. Policy
        // may allow more services than the actor offers; those are picked up by
        // the visa service's policy install (for a node) or on re-auth, not here.
        if let Some(services) = connected_actor.get_attribute(key::SERVICES) {
            let services = services.get_value();
            for i in 0..services.len()
                invariant
                    clock_read(instant(now)),
                    derefs(matching@) == joins_matched(
                        policy_joins(self.spec_policy()), unstamped(attrs(*connected_actor)).values(),
                        vouched_sources(self.spec_policy()), instant(now),
                    ),
                    attrs(*connected_actor).contains_key(key::SERVICES@),
                    services@ == attr_values(attrs(*connected_actor)[key::SERVICES@]),
                    // Policy grants every service looked at so far.
                    forall|j: int| 0 <= j < i ==>
                        some_grants(derefs(matching@), (#[trigger] services@[j])@),
            {
                if !any_grants(matching.as_slice(), services[i].as_str()) {
                    proof { assert(hosts(attrs(*connected_actor), services@[i as int]@)); }
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

/// Appends the claims to `all`.
pub fn push_claims(all: &mut Vec<Attribute>, claims: &[Attribute])
    ensures final(all)@ == old(all)@ + claims@,
{
    let ghost before = all@;
    for i in 0..claims.len()
        invariant
            // The claims looked at so far are appended.
            all@ =~= before + claims@.take(i as int),
    {
        all.push(claims[i].clone());
    }
}

/// True if any of the join policies grants the service.
fn any_grants(joins: &[&JPolicy], service_id: &str) -> (granted: bool)
    ensures granted == some_grants(derefs(joins@), service_id@),
{
    for i in 0..joins.len()
        invariant
            // None of the policies looked at so far grants it.
            forall|j: int| 0 <= j < i ==>
                !has_text(join_grants(#[trigger] derefs(joins@)[j]), service_id@),
    {
        let granted = joins[i].granted();
        for k in 0..granted.len()
            invariant
                i < joins@.len(),
                granted@ == join_grants(derefs(joins@)[i as int]),
                // Nor do the entries of this one looked at so far.
                forall|j: int| 0 <= j < k ==> #[trigger] granted@[j]@ != service_id@,
        {
            if granted[k].as_str() == service_id {
                proof {
                    assert(join_grants(derefs(joins@)[i as int])[k as int]@ == service_id@);
                    assert(has_text(join_grants(derefs(joins@)[i as int]), service_id@));
                }
                return true;
            }
        }
    }
    false
}

} // verus!

#[cfg(test)]
mod test {
    use super::*;
    use crate::attribute::key;
    use crate::joinpolicy::{JFlag, JPolicy};
    use bytes::{Buf, Bytes};
    use enumset::EnumSet;
    use std::collections::HashSet;
    use std::net::IpAddr;
    use std::time::{Duration, SystemTime};
    use std::{path::Path, sync::Once};
    use tracing::Level;
    use tracing_subscriber::{filter::LevelFilter, fmt, prelude::*};
    use zpr::policy::v1 as policy_capnp;
    use zpr::policy_types::{AttrExp, AttrOp};

    static TRACING_INIT: Once = Once::new();

    /// init logging
    fn setup() {
        TRACING_INIT.call_once(|| {
            tracing_subscriber::registry()
                .with(fmt::layer().with_thread_ids(true))
                .with(LevelFilter::from_level(Level::DEBUG))
                .init();
        });
    }

    /// Load a binary policy by name from the tests/zpl directory.
    fn load_policy(pname: &str) -> Policy {
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        let pname = Path::new(manifest_dir)
            .join("tests")
            .join("zpl")
            .join(pname);
        let encoded = std::fs::read(pname).unwrap();
        let encoded_container_bytes = Bytes::from(encoded);
        let container_reader = capnp::serialize::read_message(
            encoded_container_bytes.reader(),
            capnp::message::ReaderOptions::new(),
        )
        .unwrap();
        let container = container_reader
            .get_root::<policy_capnp::policy_container::Reader>()
            .unwrap();
        if !container.has_policy() {
            panic!("policy container missing 'policy' field");
        }
        let policy_bytes = container.get_policy().unwrap();
        Policy::new_from_policy_bytes(Bytes::copy_from_slice(policy_bytes)).unwrap()
    }

    /// A user actor as the visa service would hold it after a trusted service
    /// vended its user record: compilers >= 0.16 guard every user rule with
    /// `has user.zpr.authority` (#144), so a fixture user needs the authority
    /// (here the fixtures' `hr` trusted service) to match any user rule.
    fn new_user_actor() -> Actor {
        let mut user = Actor::new();
        user.add_attr_from_parts(key::USER_AUTHORITY, "hr", Duration::from_secs(60))
            .unwrap();
        user
    }

    #[test]
    fn test_basic_eval() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        // should let red users access content:red databases.
        let mut user = new_user_actor();
        user.add_attr_from_parts("user.zpr.tag.red", "", Duration::from_secs(60))
            .unwrap();

        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "database", Duration::from_secs(60))
            .unwrap();
        service
            .add_attr_from_parts("service.content", "red", Duration::from_secs(60))
            .unwrap();
        let packet =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();

        let decision = ctx.eval_request(&user, &service, &packet).unwrap();
        match decision {
            PartialEvalResult::AllowWithoutRoute(hits) => {
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].match_idx, 2);
                assert!(hits[0].direction == Direction::Forward);
            }
            _ => panic!("expected allow decision, not {:?}", decision),
        }

        // Should deny access to green tagged users.
        let mut green_user = Actor::new();
        green_user
            .add_attr_from_parts("user.zpr.tag.green", "", Duration::from_secs(60))
            .unwrap();
        let decision = ctx.eval_request(&green_user, &service, &packet).unwrap();
        match decision {
            PartialEvalResult::Deny(FinalDeny::Deny(hits)) => {
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].match_idx, 1);
                assert!(hits[0].direction == Direction::Forward);
            }
            _ => panic!("expected deny decision, not {:?}", decision),
        }
    }

    /// A service configured with several ports (`port = "443, 4343, 8000-8010"`
    /// in multiport.zplc) compiles to one policy line with several scopes. Every
    /// scope must be honoured: a request to any listed port or to a port inside
    /// the range matches forward, a reply from any of them matches reverse, and
    /// a port outside them all matches nothing.
    ///
    /// The client's own (source) port must not decide the direction: a client
    /// whose port happens to fall in one scope, talking to a service port in
    /// another, is still a forward request (and its reply a reverse one).
    #[test]
    fn test_multi_port_scope() {
        setup();
        let pol = load_policy("multiport.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let mut user = new_user_actor();
        user.add_attr_from_parts("user.zpr.tag.red", "", Duration::from_secs(60))
            .unwrap();
        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "web", Duration::from_secs(60))
            .unwrap();

        let client_addr = "fd5a:5052:3000::1";
        let service_addr = "fd5a:5052:3000::2";

        // Single ports from the list, plus both ends and the middle of the range.
        let service_ports = [443, 4343, 8000, 8005, 8010];
        // A client port outside every scope, plus client ports that collide with
        // an earlier or later scope than the service port.
        let client_ports = [12345, 443, 4343, 8005];

        for port in service_ports {
            for client_port in client_ports {
                let ctx_msg = format!("client port {client_port}, service port {port}");

                let request =
                    PacketDesc::new_tcp(client_addr, service_addr, client_port, port).unwrap();
                match ctx.eval_request(&user, &service, &request).unwrap() {
                    PartialEvalResult::AllowWithoutRoute(hits) => {
                        assert_eq!(hits.len(), 1, "{ctx_msg}");
                        assert!(hits[0].direction == Direction::Forward, "{ctx_msg}");
                    }
                    other => panic!("{ctx_msg}: expected forward allow, not {:?}", other),
                }

                let reply =
                    PacketDesc::new_tcp(service_addr, client_addr, port, client_port).unwrap();
                match ctx.eval_request(&service, &user, &reply).unwrap() {
                    PartialEvalResult::AllowWithoutRoute(hits) => {
                        assert_eq!(hits.len(), 1, "{ctx_msg}");
                        assert!(hits[0].direction == Direction::Reverse, "{ctx_msg}");
                    }
                    other => panic!("{ctx_msg}: expected reverse allow, not {:?}", other),
                }
            }
        }

        // Ports outside every scope, including either side of the range.
        for port in [80, 4344, 7999, 8011] {
            let request = PacketDesc::new_tcp(client_addr, service_addr, 12345, port).unwrap();
            match ctx.eval_request(&user, &service, &request).unwrap() {
                PartialEvalResult::Deny(FinalDeny::NoMatch(_)) => {}
                other => panic!("port {port}: expected NoMatch deny, not {:?}", other),
            }
        }
    }

    #[test]
    fn test_visa_info() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        // should let red users access content:red databases.
        let mut user = new_user_actor();
        user.add_attr_from_parts("user.zpr.tag.red", "", Duration::from_secs(60))
            .unwrap();

        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "database", Duration::from_secs(60))
            .unwrap();
        service
            .add_attr_from_parts("service.content", "red", Duration::from_secs(60))
            .unwrap();
        let packet =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();

        let decision = ctx.eval_request(&user, &service, &packet).unwrap();
        match decision {
            PartialEvalResult::AllowWithoutRoute(hits) => {
                assert_eq!(hits.len(), 1);
                let vinfo = ctx.visa_info_for_hit(&hits[0], &packet).unwrap();
                assert_eq!(
                    vinfo.zpl,
                    "(line 2) allow red users to access content:red services"
                );
                assert_eq!(vinfo.source_addr, packet.five_tuple.source_addr);
                assert_eq!(vinfo.dest_addr, packet.five_tuple.dest_addr);
                assert_eq!(vinfo.protocol, packet.protocol());
                assert_eq!(vinfo.source_port, 0); // high port becomes 0
                assert_eq!(vinfo.dest_port, 80);
            }
            _ => panic!("expected allow decision, not {:?}", decision),
        }
    }

    // Ran into an issue where libeval was not checking that the policy ID was applicable.
    // And this simple eval was failing.
    #[test]
    fn test_eval_with_never() {
        setup();
        let pol = load_policy("test-signal.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        // User with employee_id and color:red should be able to access database service.
        let mut user = new_user_actor();
        user.add_attr_from_parts("user.zpr.tag.red", "", Duration::from_secs(60))
            .unwrap();
        user.add_attr_from_parts("user.employee_id", "1000", Duration::from_secs(60))
            .unwrap();

        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "database", Duration::from_secs(60))
            .unwrap();
        service
            .add_attr_from_parts("user.employee_id", "1233", Duration::from_secs(60))
            .unwrap();
        let packet =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();

        let decision = ctx.eval_request(&user, &service, &packet).unwrap();
        match decision {
            PartialEvalResult::AllowWithoutRoute(hits) => {
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].match_idx, 3);
                assert!(hits[0].direction == Direction::Forward);
            }
            _ => panic!("expected allow decision, not {:?}", decision),
        }
    }

    #[test]
    fn test_signal() {
        setup();
        let pol = load_policy("test-signal.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        // Set user with color:green so it does not match color:red since in that
        // case we would match two policies.
        let mut user = new_user_actor();
        user.add_attr_from_parts("user.color", "green", Duration::from_secs(60))
            .unwrap();
        user.add_attr_from_parts("user.employee_id", "1000", Duration::from_secs(60))
            .unwrap();

        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "database", Duration::from_secs(60))
            .unwrap();
        service
            .add_attr_from_parts("user.employee_id", "1233", Duration::from_secs(60))
            .unwrap();
        let packet =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();

        let decision = ctx.eval_request(&user, &service, &packet).unwrap();
        match decision {
            PartialEvalResult::AllowWithoutRoute(hits) => {
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].match_idx, 3);
                assert!(hits[0].direction == Direction::Forward);
                assert!(hits[0].signal.is_some());
                let signal = hits[0].signal.as_ref().unwrap();
                assert_eq!(signal.message, "employee");
                assert_eq!(signal.service, "signalService");
            }
            _ => panic!("expected allow decision, not {:?}", decision),
        }
    }

    #[test]
    fn test_ping_echo_request() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        // should let red users ping pingdb
        let mut user = new_user_actor();
        user.add_attr_from_parts("user.zpr.tag.red", "", Duration::from_secs(60))
            .unwrap();

        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "pingdb", Duration::from_secs(60))
            .unwrap();
        service
            .add_attr_from_parts("user.employee_id", "1233", Duration::from_secs(60))
            .unwrap();
        let packet =
            PacketDesc::new_icmp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 0x80, 0).unwrap();

        let decision = ctx.eval_request(&user, &service, &packet).unwrap();
        match decision {
            PartialEvalResult::AllowWithoutRoute(hits) => {
                assert_eq!(hits.len(), 1);
                let vinfo = ctx.visa_info_for_hit(&hits[0], &packet).unwrap();
                assert_eq!(vinfo.zpl, "(line 5) allow red users to access pingdb");
                assert_eq!(vinfo.source_addr, packet.five_tuple.source_addr);
                assert_eq!(vinfo.dest_addr, packet.five_tuple.dest_addr);
                assert_eq!(vinfo.protocol, packet.protocol());
                assert_eq!(vinfo.source_port, 0x80);
                assert_eq!(vinfo.dest_port, 0x0);
            }
            _ => panic!("expected allow decision, not {:?}", decision),
        }
    }

    #[test]
    fn test_ping_echo_reply() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        // should let red users ping pingdb
        let mut user = new_user_actor();
        user.add_attr_from_parts("user.zpr.tag.red", "", Duration::from_secs(60))
            .unwrap();

        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "pingdb", Duration::from_secs(60))
            .unwrap();
        service
            .add_attr_from_parts("user.employee_id", "1233", Duration::from_secs(60))
            .unwrap();

        // We picked up an echo reply packet.
        // According to policy this should match.
        let packet =
            PacketDesc::new_icmp("fd5a:5052:3000::2", "fd5a:5052:3000::1", 0x81, 0).unwrap();

        let decision = ctx.eval_request(&service, &user, &packet).unwrap();
        match decision {
            PartialEvalResult::AllowWithoutRoute(hits) => {
                assert_eq!(hits.len(), 1);
                let vinfo = ctx.visa_info_for_hit(&hits[0], &packet).unwrap();
                assert_eq!(vinfo.zpl, "(line 5) allow red users to access pingdb");
                assert_eq!(vinfo.source_addr, packet.five_tuple.source_addr);
                assert_eq!(vinfo.dest_addr, packet.five_tuple.dest_addr);
                assert_eq!(vinfo.protocol, packet.protocol());
                assert_eq!(vinfo.source_port, 0x81);
                assert_eq!(vinfo.dest_port, 0x0);
            }
            _ => panic!("expected allow decision, not {:?}", decision),
        }
    }

    #[test]
    fn test_ping_echo_reply_not_permitted() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        // should let red users ping pingdb -- should not let randos send echo-reply to red users.
        let mut user = Actor::new();
        user.add_attr_from_parts("user.zpr.tag.red", "", Duration::from_secs(60))
            .unwrap();

        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "foo", Duration::from_secs(60))
            .unwrap();
        service
            .add_attr_from_parts("user.employee_id", "1000", Duration::from_secs(60))
            .unwrap();

        // Echo reply to a red user
        let packet =
            PacketDesc::new_icmp("fd5a:5052:3000::2", "fd5a:5052:3000::1", 0x81, 0).unwrap();
        let decision = ctx.eval_request(&service, &user, &packet).unwrap();
        match decision {
            PartialEvalResult::Deny(FinalDeny::NoMatch(s)) => {
                assert_eq!(s, "no matching policy");
            }
            _ => panic!("expected deny decision, not {:?}", decision),
        }
    }

    #[test]
    fn test_node_can_connect() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let mut authenticated_claims = Vec::new();
        let mut unauthenticated_claims = Vec::new();

        authenticated_claims.push(Attribute::builder(key::CN).value("node.zpr.org"));

        unauthenticated_claims.push(Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de::1"));

        let actor = ctx
            .approve_connection(
                Some(authenticated_claims.as_slice()),
                Some(unauthenticated_claims.as_slice()),
            )
            .unwrap();

        assert!(actor.is_node());

        // And address is set
        assert!(actor.get_zpr_addr().is_some());
        let ipaddr = actor.get_zpr_addr().unwrap().clone();
        assert_eq!(ipaddr, "fd5a:5052:90de::1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn test_connect_allowed_even_with_no_allows() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let mut authenticated_claims = Vec::new();
        let mut unauthenticated_claims = Vec::new();

        authenticated_claims.push(Attribute::builder(key::CN).value("nobody.zpr.org"));

        unauthenticated_claims.push(Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de::1"));

        match ctx.approve_connection(
            Some(authenticated_claims.as_slice()),
            Some(unauthenticated_claims.as_slice()),
        ) {
            Err(e) => panic!("expected connection approval to succeed, got {:?}", e),
            Ok(actor) => {
                assert!(!actor.is_node());
                assert!(actor.has_attribute_value(key::ROLE, ROLE_ADAPTER));
                // No join policy matched, so the requested (unauthenticated)
                // zpr.addr must have been scrubbed from the actor.
                assert!(actor.get_zpr_addr().is_none());
            }
        };
    }

    // Even when a join policy matches, only zpr.addr is taken from the
    // unauthenticated claims: a self-asserted identity-shaped claim (e.g.
    // `user.sub`) must never reach the actor, or the refresh path would send
    // it to trusted services as a lookup identity and leak another identity's
    // attributes to the claimant.
    #[test]
    fn test_join_match_does_not_commit_non_addr_unauth_claims() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        // node.zpr.org matches a join policy in basic.bin2 (see
        // test_node_can_connect), so the zpr.addr claim IS validated and kept.
        let authenticated_claims = vec![Attribute::builder(key::CN).value("node.zpr.org")];
        let unauthenticated_claims = vec![
            Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de::1"),
            Attribute::builder("user.sub").value("someone-else"),
        ];

        let actor = ctx
            .approve_connection(
                Some(authenticated_claims.as_slice()),
                Some(unauthenticated_claims.as_slice()),
            )
            .unwrap();

        // The join policy matched: the requested address was committed...
        assert!(actor.is_node());
        assert!(actor.get_zpr_addr().is_some());
        // ...but the self-asserted user.sub claim was not.
        assert!(!actor.has_attribute_named("user.sub"));
    }

    // ---- zipline#97: a requested zpr.addr is a check, never a grant. ----
    // approve_connection commits the peer's requested address only when at
    // least one MATCHED join policy PINS zpr.addr — an exact-equality (Eq)
    // condition with a concrete value in its `matches`. A policy that matches
    // on other keys alone, or carries a non-pinning zpr.addr expression
    // (NE / valueless HAS / EXCLUDES / valued HAS), does not validate
    // the request: the address is scrubbed and the caller pool-allocates.

    /// Single-expression join policy matching CN eq `cn`, with no zpr.addr pin.
    fn jp_cn_eq(cn: &str) -> JPolicy {
        JPolicy {
            matches: vec![AttrExp {
                key: key::CN.to_string(),
                op: AttrOp::Eq,
                value: vec![cn.to_string()],
            }],
            flags: EnumSet::new(),
            services: None,
        }
    }

    /// Join policy matching CN eq `cn` that also pins zpr.addr eq `addr`.
    fn jp_cn_eq_with_addr_pin(cn: &str, addr: &str) -> JPolicy {
        JPolicy {
            matches: vec![
                AttrExp {
                    key: key::CN.to_string(),
                    op: AttrOp::Eq,
                    value: vec![cn.to_string()],
                },
                AttrExp {
                    key: key::ZPR_ADDR.to_string(),
                    op: AttrOp::Eq,
                    value: vec![addr.to_string()],
                },
            ],
            flags: EnumSet::new(),
            services: None,
        }
    }

    /// Join policy matching CN eq `cn` plus an arbitrary zpr.addr expression.
    fn jp_cn_eq_with_addr_exp(cn: &str, op: AttrOp, values: &[&str]) -> JPolicy {
        JPolicy {
            matches: vec![
                AttrExp {
                    key: key::CN.to_string(),
                    op: AttrOp::Eq,
                    value: vec![cn.to_string()],
                },
                AttrExp {
                    key: key::ZPR_ADDR.to_string(),
                    op,
                    value: values.iter().map(|v| v.to_string()).collect(),
                },
            ],
            flags: EnumSet::new(),
            services: None,
        }
    }

    // ---- zipline#181: the services an actor provides follow its attributes. ----

    /// Join policy granting `service` to actors whose `device.tags` has `tag`.
    fn jp_tag_grants_service(tag: &str, service: &str) -> JPolicy {
        JPolicy {
            matches: vec![AttrExp {
                key: "device.tags".to_string(),
                op: AttrOp::Has,
                value: vec![tag.to_string()],
            }],
            flags: EnumSet::new(),
            services: Some(vec![service.to_string()]),
        }
    }

    /// What policy stamped on an actor before cannot make the actor match a join policy now
    /// (operator decision, 2026-12-24).
    #[test]
    fn test_approve_connected_ignores_stamped_attributes() {
        let mut jp = jp_cn_eq("n");
        jp.matches[0].key = key::ROLE.to_string();
        jp.matches[0].value = vec![ROLE_NODE.to_string()];
        jp.flags = JFlag::IsNode.into();
        let mut policy = Policy::new_empty();
        policy.push_join_policy(jp);
        let mut node = Actor::new();
        node.add_attribute(Attribute::builder(key::ROLE).value(ROLE_NODE))
            .unwrap();
        let ctx = EvalContext::new(Arc::new(policy));
        assert!(!ctx.approve_connected(&node).unwrap());
    }

    /// An actor that matches no join policy may stay only if it provides no service
    /// (operator decision, 2026-12-24).
    #[test]
    fn test_approve_connected_unmatched_adapter_with_service_rejected() {
        let ctx = EvalContext::new(Arc::new(Policy::new_empty()));
        let mut adapter = Actor::new();
        adapter
            .add_attribute(Attribute::builder(key::ROLE).value(ROLE_ADAPTER))
            .unwrap();
        assert!(ctx.approve_connected(&adapter).unwrap());
        adapter.set_services(HashSet::from(["web".to_string()]));
        assert!(!ctx.approve_connected(&adapter).unwrap());
    }

    /// `join_services` is the union of the services of every matching join policy,
    /// and empty when none match.
    #[test]
    fn test_join_services_follow_attributes() {
        let mut pol = Policy::new_empty();
        pol.push_join_policy(jp_tag_grants_service("server", "ssh"));
        pol.push_join_policy(jp_tag_grants_service("media", "plex"));
        pol.push_join_policy(jp_cn_eq("box.zpr.org"));

        let cn = Attribute::builder(key::CN).value("box.zpr.org");
        let tags = |values: &[&str]| Attribute::builder("device.tags").values(values);

        let both = pol.join_services(&[cn.clone(), tags(&["server", "media"])]);
        assert_eq!(both, HashSet::from(["ssh".to_string(), "plex".to_string()]));

        let one = pol.join_services(&[cn.clone(), tags(&["server"])]);
        assert_eq!(one, HashSet::from(["ssh".to_string()]));

        // A matching join policy without services contributes nothing.
        assert!(pol.join_services(&[cn]).is_empty());
    }

    /// An expired hosting attribute grants no service: expiry is indeterminate,
    /// so a refresh that could not reach the source must not keep the service.
    #[test]
    fn test_join_services_ignore_expired_attribute() {
        let mut pol = Policy::new_empty();
        pol.push_join_policy(jp_tag_grants_service("server", "ssh"));

        let expired = Attribute::builder("device.tags")
            .expires_in(Duration::ZERO)
            .value("server");
        std::thread::sleep(Duration::from_millis(5));
        assert!(pol.join_services(&[expired]).is_empty());
    }

    /// As [jp_tag_grants_service], but the join policy also marks the actor a node.
    fn jp_tag_grants_node_service(tag: &str, service: &str) -> JPolicy {
        let mut jp = jp_tag_grants_service(tag, service);
        jp.flags = JFlag::IsNode.into();
        jp
    }

    /// Recomputing for an adapter skips node join policies: an attribute that would
    /// make it match one must not hand a node-only service to an actor that stays an
    /// adapter (connect would have made it a node instead). Codex P1 on PR #50.
    #[test]
    fn test_join_services_for_adapter_skip_node_policies() {
        let mut pol = Policy::new_empty();
        pol.push_join_policy(jp_tag_grants_service("server", "ssh"));
        pol.push_join_policy(jp_tag_grants_node_service("relay", "vss"));

        let tags = Attribute::builder("device.tags").values(["server", "relay"]);
        assert_eq!(
            pol.join_services_for_role(&[tags], false),
            HashSet::from(["ssh".to_string()])
        );
    }

    /// Recomputing for a node grants the union, as connect does, only while it still
    /// matches a node join policy; otherwise it gets nothing (fail-closed, the same
    /// verdict `approve_connected` reaches).
    #[test]
    fn test_join_services_for_node_require_node_policy() {
        let mut pol = Policy::new_empty();
        pol.push_join_policy(jp_tag_grants_service("server", "ssh"));
        pol.push_join_policy(jp_tag_grants_node_service("relay", "vss"));

        let both = Attribute::builder("device.tags").values(["server", "relay"]);
        assert_eq!(
            pol.join_services_for_role(&[both], true),
            HashSet::from(["ssh".to_string(), "vss".to_string()])
        );

        let no_node_match = Attribute::builder("device.tags").value("server");
        assert!(
            pol.join_services_for_role(&[no_node_match], true)
                .is_empty()
        );
    }

    /// Connect stamps exactly what `join_services` computes for the claims.
    #[test]
    fn test_approve_connection_stamps_join_services() {
        let mut pol = Policy::new_empty();
        pol.push_join_policy(jp_tag_grants_service("server", "ssh"));
        let ctx = EvalContext::new(Arc::new(pol));

        let claims = vec![
            Attribute::builder(key::CN).value("box.zpr.org"),
            Attribute::builder("device.tags").value("server"),
        ];
        let actor = ctx
            .approve_connection(Some(claims.as_slice()), None)
            .unwrap();
        assert!(actor.provides("ssh"));
    }

    /// Approve a connection for `cn` requesting zpr.addr `addr` against a
    /// single-join-policy Policy, returning the actor.
    fn approve_with_policy(jp: JPolicy, cn: &str, addr: &str) -> Actor {
        let mut pol = Policy::new_empty();
        pol.push_join_policy(jp);
        let ctx = EvalContext::new(Arc::new(pol));

        let authenticated_claims = vec![Attribute::builder(key::CN).value(cn)];
        let unauthenticated_claims = vec![Attribute::builder(key::ZPR_ADDR).value(addr)];

        ctx.approve_connection(
            Some(authenticated_claims.as_slice()),
            Some(unauthenticated_claims.as_slice()),
        )
        .unwrap()
    }

    // 1. A join policy that matches on CN alone (no zpr.addr condition) does
    //    not validate a requested address: the actor is approved but the
    //    address is scrubbed.
    #[test]
    fn test_addr_scrubbed_when_matched_policy_has_no_pin() {
        setup();
        let mut pol = Policy::new_empty();
        pol.push_join_policy(jp_cn_eq("cn-only.zpr.org"));
        let ctx = EvalContext::new(Arc::new(pol));

        let authenticated_claims = vec![Attribute::builder(key::CN).value("cn-only.zpr.org")];
        let unauthenticated_claims =
            vec![Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de::99")];

        let actor = ctx
            .approve_connection(
                Some(authenticated_claims.as_slice()),
                Some(unauthenticated_claims.as_slice()),
            )
            .unwrap();

        // The join policy matched on CN, so the actor is approved...
        assert!(actor.has_attribute_named(key::CN));
        // ...but no matched policy pins zpr.addr, so the requested address is
        // unvalidated and must be scrubbed; the caller pool-allocates.
        assert!(actor.get_zpr_addr().is_none());
    }

    // 2. A matched policy that pins zpr.addr eq X commits a request for X.
    //    (Pins the existing test_node_can_connect behaviour to the new rule:
    //    basic.bin2's node join policy carries the zpr.addr condition.)
    #[test]
    fn test_addr_committed_when_matched_policy_pins_it() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let authenticated_claims = vec![Attribute::builder(key::CN).value("node.zpr.org")];
        let unauthenticated_claims =
            vec![Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de::1")];

        let actor = ctx
            .approve_connection(
                Some(authenticated_claims.as_slice()),
                Some(unauthenticated_claims.as_slice()),
            )
            .unwrap();

        assert!(actor.is_node());
        assert_eq!(
            actor.get_zpr_addr(),
            Some(&"fd5a:5052:90de::1".parse::<IpAddr>().unwrap())
        );
    }

    // 3. A pin of X with a request of Y: the pinning policy does not match at
    //    all (existing matcher semantics), so nothing validates the request
    //    and it is scrubbed.
    #[test]
    fn test_addr_mismatching_pin_scrubbed() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let authenticated_claims = vec![Attribute::builder(key::CN).value("node.zpr.org")];
        let unauthenticated_claims =
            vec![Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de::2")];

        let actor = ctx
            .approve_connection(
                Some(authenticated_claims.as_slice()),
                Some(unauthenticated_claims.as_slice()),
            )
            .unwrap();

        // The node join policy pins fd5a:5052:90de::1, so with a request of
        // ::2 it does not match: no node role, and the address is scrubbed.
        assert!(!actor.is_node());
        assert!(actor.get_zpr_addr().is_none());
    }

    // 4. Two policies match and only one carries the zpr.addr pin: one
    //    matched pin is enough to commit the request.
    #[test]
    fn test_addr_committed_when_any_matched_policy_pins() {
        setup();
        let mut pol = Policy::new_empty();
        pol.push_join_policy(jp_cn_eq("two.zpr.org"));
        pol.push_join_policy(jp_cn_eq_with_addr_pin("two.zpr.org", "fd5a:5052:90de::7"));
        let ctx = EvalContext::new(Arc::new(pol));

        let authenticated_claims = vec![Attribute::builder(key::CN).value("two.zpr.org")];
        let unauthenticated_claims =
            vec![Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de::7")];

        let actor = ctx
            .approve_connection(
                Some(authenticated_claims.as_slice()),
                Some(unauthenticated_claims.as_slice()),
            )
            .unwrap();

        assert_eq!(
            actor.get_zpr_addr(),
            Some(&"fd5a:5052:90de::7".parse::<IpAddr>().unwrap())
        );
    }

    // 4b. zipline#97 review P1 (PR #32): only an exact Eq expression pins.
    //     A matched policy whose zpr.addr expression is NE cannot commit the
    //     request: `zpr.addr NE X` matches (and thereby "validates") every
    //     address except X, so the peer would be choosing its own address.
    #[test]
    fn test_addr_ne_expression_does_not_pin() {
        setup();
        let actor = approve_with_policy(
            jp_cn_eq_with_addr_exp("ne.zpr.org", AttrOp::Ne, &["fd5a:5052:90de::1"]),
            "ne.zpr.org",
            "fd5a:5052:90de::2",
        );
        // The policy matched (::2 != ::1), so the actor is approved...
        assert!(actor.has_attribute_named(key::CN));
        // ...but NE does not pin an address: the request must be scrubbed.
        assert!(actor.get_zpr_addr().is_none());
    }

    // 4c. A valueless HAS (`zpr.addr HAS ""`) only tests key presence: it
    //     matches any requested address, so it must not count as a pin.
    #[test]
    fn test_addr_valueless_has_does_not_pin() {
        setup();
        let actor = approve_with_policy(
            jp_cn_eq_with_addr_exp("has.zpr.org", AttrOp::Has, &[]),
            "has.zpr.org",
            "fd5a:5052:90de::3",
        );
        assert!(actor.has_attribute_named(key::CN));
        assert!(actor.get_zpr_addr().is_none());
    }

    // 4d. A non-empty EXCLUDES matches every address outside the excluded
    //     set, so it must not count as a pin either.
    #[test]
    fn test_addr_excludes_expression_does_not_pin() {
        setup();
        let actor = approve_with_policy(
            jp_cn_eq_with_addr_exp("excl.zpr.org", AttrOp::Excludes, &["fd5a:5052:90de::1"]),
            "excl.zpr.org",
            "fd5a:5052:90de::4",
        );
        assert!(actor.has_attribute_named(key::CN));
        assert!(actor.get_zpr_addr().is_none());
    }

    // 4e. Even HAS with a concrete value is conservative-rejected: for the
    //     single-valued zpr.addr it behaves like Eq today, but HAS is subset
    //     semantics, not exact equality — only Eq with a non-empty value pins.
    #[test]
    fn test_addr_has_with_value_does_not_pin() {
        setup();
        let actor = approve_with_policy(
            jp_cn_eq_with_addr_exp("hasv.zpr.org", AttrOp::Has, &["fd5a:5052:90de::5"]),
            "hasv.zpr.org",
            "fd5a:5052:90de::5",
        );
        assert!(actor.has_attribute_named(key::CN));
        assert!(actor.get_zpr_addr().is_none());
    }

    // 5. An unauthenticated `device.zpr_addr` claim never reaches the actor,
    //    even when a matched policy pins zpr.addr and the request commits.
    //    Extends the guarantee of
    //    test_join_match_does_not_commit_non_addr_unauth_claims: A3 reads
    //    device.zpr_addr from the actor, so pin it explicitly.
    #[test]
    fn test_unauth_device_zpr_addr_never_reaches_actor() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let authenticated_claims = vec![Attribute::builder(key::CN).value("node.zpr.org")];
        let unauthenticated_claims = vec![
            Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de::1"),
            Attribute::builder("device.zpr_addr").value("fd5a:5052:90de::bad"),
        ];

        let actor = ctx
            .approve_connection(
                Some(authenticated_claims.as_slice()),
                Some(unauthenticated_claims.as_slice()),
            )
            .unwrap();

        // The matched pin commits the requested zpr.addr...
        assert!(actor.get_zpr_addr().is_some());
        // ...but the self-asserted device.zpr_addr claim must not.
        assert!(!actor.has_attribute_named("device.zpr_addr"));
    }

    // A node approved under the current policy should still pass re-check.
    #[test]
    fn test_approve_connected_node_still_valid() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let authenticated_claims = vec![Attribute::builder(key::CN).value("node.zpr.org")];
        let unauthenticated_claims =
            vec![Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de::1")];
        let actor = ctx
            .approve_connection(
                Some(authenticated_claims.as_slice()),
                Some(unauthenticated_claims.as_slice()),
            )
            .unwrap();
        assert!(actor.is_node());

        assert!(ctx.approve_connected(&actor).unwrap());
    }

    // A non-node actor that matches no join policy may stay connected (#227).
    #[test]
    fn test_approve_connected_non_node_no_policy_ok() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let authenticated_claims = vec![Attribute::builder(key::CN).value("nobody.zpr.org")];
        let actor = ctx
            .approve_connection(Some(authenticated_claims.as_slice()), None)
            .unwrap();
        assert!(!actor.is_node());

        assert!(ctx.approve_connected(&actor).unwrap());
    }

    // A node whose attributes match no join policy must be rejected.
    #[test]
    fn test_approve_connected_node_not_in_policy() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let mut actor = Actor::new();
        actor
            .add_attr_from_parts(key::CN, "rando.zpr.org", Duration::from_secs(1000))
            .unwrap();
        actor
            .add_attr_from_parts(key::ROLE, ROLE_NODE, Duration::from_secs(1000))
            .unwrap();
        assert!(actor.is_node());

        assert!(!ctx.approve_connected(&actor).unwrap());
    }

    // Build the node actor from join policy 4 (node.zpr.org) with the given services.
    fn node_actor_with_services(services: &[&str]) -> Actor {
        let mut actor = Actor::new();
        actor
            .add_attr_from_parts(
                key::ZPR_ADDR,
                "fd5a:5052:90de::1",
                Duration::from_secs(1000),
            )
            .unwrap();
        actor
            .add_attr_from_parts(key::CN, "node.zpr.org", Duration::from_secs(1000))
            .unwrap();
        actor
            .add_attr_from_parts(key::ROLE, ROLE_NODE, Duration::from_secs(1000))
            .unwrap();
        actor
            .add_attribute(
                Attribute::builder(key::SERVICES)
                    .expires_in(Duration::from_secs(1000))
                    .values(services.iter().copied()),
            )
            .unwrap();
        actor
    }

    // An actor offering only a subset of the services its policy allows is still
    // approved; the policy having extra services does not reject the connection.
    #[test]
    fn test_approve_connected_policy_has_extra_services_ok() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        // Join policy 4 allows both "zpr/n0/vss" and "/zpr/n0"; offer just one.
        let actor = node_actor_with_services(&["zpr/n0/vss"]);
        assert!(ctx.approve_connected(&actor).unwrap());
    }

    // An actor offering a service its policy does not allow must be rejected.
    #[test]
    fn test_approve_connected_actor_service_not_in_policy() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        // "not-allowed" is not among join policy 4's permitted services.
        let actor = node_actor_with_services(&["zpr/n0/vss", "not-allowed"]);
        assert!(!ctx.approve_connected(&actor).unwrap());
    }

    /// Build an attribute that is already expired.
    fn expired(key: &str, value: &str) -> Attribute {
        Attribute::builder(key)
            .expires(SystemTime::now() - Duration::from_secs(1))
            .value(value)
    }

    /// A user whose tag has expired cannot satisfy the allow policy that keys on it.
    #[test]
    fn test_expired_attr_cannot_match_allow() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let mut user = Actor::new();
        user.add_attribute(expired("user.zpr.tag.red", "")).unwrap();

        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "database", Duration::from_secs(60))
            .unwrap();
        service
            .add_attr_from_parts("service.content", "red", Duration::from_secs(60))
            .unwrap();
        let packet =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();

        let decision = ctx.eval_request(&user, &service, &packet).unwrap();
        match decision {
            PartialEvalResult::Deny(FinalDeny::NoMatch(_)) => {}
            _ => panic!("expected NoMatch deny, not {:?}", decision),
        }
    }

    /// Expiry must never *grant* access: the deny pass ignores expiry, so an expired
    /// green tag still hits the deny policy rather than falling through to NoMatch.
    #[test]
    fn test_expired_attr_does_not_flip_deny() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let mut green_user = Actor::new();
        green_user
            .add_attribute(expired("user.zpr.tag.green", ""))
            .unwrap();

        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "database", Duration::from_secs(60))
            .unwrap();
        service
            .add_attr_from_parts("service.content", "red", Duration::from_secs(60))
            .unwrap();
        let packet =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();

        let decision = ctx.eval_request(&green_user, &service, &packet).unwrap();
        match decision {
            PartialEvalResult::Deny(FinalDeny::Deny(hits)) => {
                assert_eq!(hits.len(), 1);
                assert_eq!(hits[0].match_idx, 1);
            }
            _ => panic!("expected deny decision, not {:?}", decision),
        }
    }

    /// A key the actor never sets at all behaves exactly as before: the new guard is
    /// keyed on present-but-expired, not on absence.
    #[test]
    fn test_absent_attr_unaffected_by_expiry_guard() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        // No user.zpr.tag at all -- neither the deny nor the allow policy can match.
        let user = Actor::new();

        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "database", Duration::from_secs(60))
            .unwrap();
        service
            .add_attr_from_parts("service.content", "red", Duration::from_secs(60))
            .unwrap();
        let packet =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();

        let decision = ctx.eval_request(&user, &service, &packet).unwrap();
        match decision {
            PartialEvalResult::Deny(FinalDeny::NoMatch(_)) => {}
            _ => panic!("expected NoMatch deny, not {:?}", decision),
        }
    }

    /// The verdict of `basic.bin2` (which declares the trusted service `hr`) on a
    /// user holding `tag`, from `source`, asking the red-content database.
    fn eval_tagged_user(tag: &str, source: &str) -> PartialEvalResult {
        setup();
        let ctx = EvalContext::new(Arc::new(load_policy("basic.bin2")));
        let mut user = new_user_actor();
        user.add_attribute(
            crate::attribute::AttributeSource::new(source)
                .builder(tag)
                .expires_in(Duration::from_secs(60))
                .value(""),
        )
        .unwrap();
        let mut service = Actor::new();
        service
            .add_attr_from_parts(key::SERVICES, "database", Duration::from_secs(60))
            .unwrap();
        service
            .add_attr_from_parts("service.content", "red", Duration::from_secs(60))
            .unwrap();
        let packet =
            PacketDesc::new_tcp("fd5a:5052:3000::1", "fd5a:5052:3000::2", 12345, 80).unwrap();
        ctx.eval_request(&user, &service, &packet).unwrap()
    }

    /// An attribute whose source the policy does not declare is treated as
    /// expired: it cannot satisfy an allow.
    #[test]
    fn test_undeclared_source_attr_cannot_match_allow() {
        let decision = eval_tagged_user("user.zpr.tag.red", "gone");
        assert!(
            matches!(decision, PartialEvalResult::Deny(FinalDeny::NoMatch(_))),
            "expected NoMatch deny, not {decision:?}"
        );
    }

    /// A deny keyed on an attribute from an undeclared source still fires.
    #[test]
    fn test_undeclared_source_attr_still_fires_deny() {
        let decision = eval_tagged_user("user.zpr.tag.green", "gone");
        assert!(
            matches!(decision, PartialEvalResult::Deny(FinalDeny::Deny(_))),
            "expected deny decision, not {decision:?}"
        );
    }

    /// The same attribute from a declared trusted service matches as before.
    #[test]
    fn test_declared_source_attr_matches_allow() {
        let decision = eval_tagged_user("user.zpr.tag.red", "hr");
        assert!(
            matches!(decision, PartialEvalResult::AllowWithoutRoute(_)),
            "expected allow, not {decision:?}"
        );
    }

    /// An attribute from the visa service's own source is always vouched for.
    #[test]
    fn test_internal_source_attr_matches_allow() {
        let decision = eval_tagged_user("user.zpr.tag.red", crate::attribute::SOURCE_ZPR);
        assert!(
            matches!(decision, PartialEvalResult::AllowWithoutRoute(_)),
            "expected allow, not {decision:?}"
        );
    }

    /// A hosting attribute from an undeclared source grants no service, and
    /// cannot satisfy a join policy, as if it had expired.
    #[test]
    fn test_join_services_ignore_undeclared_source_attribute() {
        let mut pol = Policy::new_empty();
        pol.push_join_policy(jp_tag_grants_service("server", "ssh"));
        let tag = |source: &str| {
            crate::attribute::AttributeSource::new(source)
                .builder("device.tags")
                .value("server")
        };
        assert!(pol.join_services(&[tag("gone")]).is_empty());
        assert_eq!(
            pol.join_services(&[tag(crate::attribute::SOURCE_ZPR)]),
            HashSet::from(["ssh".to_string()])
        );
    }

    /// A connected node whose join-policy key (CN) has expired matches no join policy
    /// and must be disconnected rather than silently re-approved. Role is a cached
    /// snapshot and NEVER_EXPIRES, so `is_node()` still reports true.
    #[test]
    fn test_approve_connected_expired_join_key_rejects_node() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let mut actor = node_actor_with_services(&["zpr/n0/vss"]);
        // Overwrite the CN join policy 4 keys on with an expired copy.
        actor
            .add_attribute(expired(key::CN, "node.zpr.org"))
            .unwrap();
        assert!(actor.is_node());

        assert!(!ctx.approve_connected(&actor).unwrap());
    }

    /// Build a single condition, so it can be evaluated without compiling a whole
    /// policy.
    fn condition(key: &str, op: AttrOp, values: &[&str]) -> AttrExp {
        AttrExp {
            key: key.to_string(),
            op,
            value: values.iter().map(|v| v.to_string()).collect(),
        }
    }

    /// An actor that authenticates with a CN gets exactly the CN as its identity key,
    /// even when it also carries a zpr.addr (guard test for the identity-key cascade).
    #[test]
    fn test_identity_keys_default_to_cn() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let authenticated_claims = vec![Attribute::builder(key::CN).value("node.zpr.org")];
        let unauthenticated_claims =
            vec![Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de::1")];
        let actor = ctx
            .approve_connection(
                Some(authenticated_claims.as_slice()),
                Some(unauthenticated_claims.as_slice()),
            )
            .unwrap();

        let keys: Vec<&String> = actor.identity_keys_iter().collect();
        assert_eq!(keys, vec![key::CN]);
        assert_eq!(actor.get_identity(), Some(vec!["node.zpr.org".to_string()]));
    }

    /// Without a CN, an actor carrying a zpr.addr uses that address as its identity key.
    #[test]
    fn test_identity_keys_fall_back_to_zpr_addr_without_cn() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let authenticated_claims =
            vec![Attribute::builder(key::ZPR_ADDR).value("fd5a:5052:90de::2")];
        let actor = ctx
            .approve_connection(Some(authenticated_claims.as_slice()), None)
            .unwrap();

        let keys: Vec<&String> = actor.identity_keys_iter().collect();
        assert_eq!(keys, vec![key::ZPR_ADDR]);
    }

    /// The actor records the version of the policy that approved it. The visa service compares
    /// it with the current version to tell who must authenticate again.
    #[test]
    fn test_approve_connection_records_policy_version() {
        let mut pol = Policy::new_empty();
        pol.set_vinst(7);
        let ctx = EvalContext::new(Arc::new(pol));
        let claims = [Attribute::builder(key::CN).value("box.zpr.org")];
        let actor = ctx.approve_connection(Some(&claims), None).unwrap();
        assert!(actor.has_attribute_value(key::VINST, "7"));
    }

    /// With neither CN nor zpr.addr, a synthesized zpr.actor_hash attribute becomes the
    /// identity key, so the identity-key set is never empty.
    #[test]
    fn test_identity_keys_fall_back_to_actor_hash() {
        setup();
        let pol = load_policy("basic.bin2");
        let ctx = EvalContext::new(Arc::new(pol));

        let authenticated_claims = vec![Attribute::builder("user.color").value("red")];
        let actor = ctx
            .approve_connection(Some(authenticated_claims.as_slice()), None)
            .unwrap();

        let keys: Vec<&String> = actor.identity_keys_iter().collect();
        assert_eq!(keys, vec![key::ACTOR_HASH]);
        let hash_attr = actor.get_attribute(key::ACTOR_HASH).unwrap();
        assert!(hash_attr.get_value().first().unwrap().starts_with("hash:"));
    }

    /// Build a TrustedService test record from attribute-mapping strings and the
    /// service-side names of its identity attributes.
    fn ts(id: &str, mappings: &[&str], identity: &[&str]) -> zpr::policy_types::TrustedService {
        zpr::policy_types::TrustedService {
            service_id: id.to_string(),
            expiration_seconds: 3600,
            returns_attrs: mappings
                .iter()
                .map(|m| zpr::policy_types::parse_attribute_mapping(m).unwrap())
                .collect(),
            identity_attrs: identity.iter().map(|s| s.to_string()).collect(),
            oidc: None,
            attr_query: None,
        }
    }

    /// Build an EvalContext over an in-memory policy carrying the given trusted services.
    fn ctx_with_trusted_services(records: &[zpr::policy_types::TrustedService]) -> EvalContext {
        let bytes = crate::policy::policy_bytes_with_trusted_services(records);
        EvalContext::new(Arc::new(Policy::new_from_policy_bytes(bytes).unwrap()))
    }

    /// A policy-declared identity attribute joins the builtin CN identity key: the two
    /// are a union, not a fallback. The core behavior of issue #201.
    #[test]
    fn test_policy_identity_attr_unions_with_cn() {
        setup();
        let ctx = ctx_with_trusted_services(&[ts(
            "hr",
            &["employee_id -> user.employee_id"],
            &["employee_id"],
        )]);

        let authenticated_claims = vec![
            Attribute::builder(key::CN).value("a.zpr"),
            Attribute::builder("user.employee_id").value("1233"),
        ];
        let actor = ctx
            .approve_connection(Some(authenticated_claims.as_slice()), None)
            .unwrap();

        let keys: Vec<&String> = actor.identity_keys_iter().collect();
        assert_eq!(keys, vec![key::CN, "user.employee_id"]);
        assert_eq!(
            actor.get_identity(),
            Some(vec!["a.zpr".to_string(), "1233".to_string()])
        );
    }

    /// An actor identified by a policy-declared attribute alone gets that key and no
    /// synthesized actor hash.
    #[test]
    fn test_policy_identity_attr_without_cn_is_not_hashed() {
        setup();
        let ctx = ctx_with_trusted_services(&[ts(
            "hr",
            &["employee_id -> user.employee_id"],
            &["employee_id"],
        )]);

        let authenticated_claims = vec![Attribute::builder("user.employee_id").value("1233")];
        let actor = ctx
            .approve_connection(Some(authenticated_claims.as_slice()), None)
            .unwrap();

        let keys: Vec<&String> = actor.identity_keys_iter().collect();
        assert_eq!(keys, vec!["user.employee_id"]);
        assert!(actor.get_attribute(key::ACTOR_HASH).is_none());
    }

    /// A declared identity attribute the actor does not carry changes nothing: the CN
    /// stays the sole identity key (the no-regression case every current caller hits).
    #[test]
    fn test_policy_identity_attr_absent_from_actor_leaves_cn() {
        setup();
        let ctx = ctx_with_trusted_services(&[ts(
            "hr",
            &["employee_id -> user.employee_id"],
            &["employee_id"],
        )]);

        let authenticated_claims = vec![Attribute::builder(key::CN).value("a.zpr")];
        let actor = ctx
            .approve_connection(Some(authenticated_claims.as_slice()), None)
            .unwrap();

        let keys: Vec<&String> = actor.identity_keys_iter().collect();
        assert_eq!(keys, vec![key::CN]);
    }

    /// Declaring an identity attribute must not suppress the last-resort hash for an
    /// actor that carries neither the CN nor the declared attribute.
    #[test]
    fn test_no_identity_attr_present_still_hashes() {
        setup();
        let ctx = ctx_with_trusted_services(&[ts(
            "hr",
            &["employee_id -> user.employee_id"],
            &["employee_id"],
        )]);

        let authenticated_claims = vec![Attribute::builder("user.color").value("red")];
        let actor = ctx
            .approve_connection(Some(authenticated_claims.as_slice()), None)
            .unwrap();

        let keys: Vec<&String> = actor.identity_keys_iter().collect();
        assert_eq!(keys, vec![key::ACTOR_HASH]);
    }

    /// Policy-declared keys keep policy order after the CN; fails if the loop inserts
    /// at order 0 (which would reverse them).
    #[test]
    fn test_policy_identity_keys_follow_policy_order() {
        setup();
        let ctx =
            ctx_with_trusted_services(&[ts("hr", &["a -> user.a", "z -> user.z"], &["z", "a"])]);

        let authenticated_claims = vec![
            Attribute::builder(key::CN).value("a.zpr"),
            Attribute::builder("user.a").value("va"),
            Attribute::builder("user.z").value("vz"),
        ];
        let actor = ctx
            .approve_connection(Some(authenticated_claims.as_slice()), None)
            .unwrap();

        let keys: Vec<&String> = actor.identity_keys_iter().collect();
        assert_eq!(keys, vec![key::CN, "user.z", "user.a"]);
    }

    /// A policy that names the CN itself as an identity attribute must not duplicate it:
    /// add_identity_key does not dedupe, so the union loop has to.
    #[test]
    fn test_policy_identity_cn_is_not_duplicated() {
        setup();
        let ctx = ctx_with_trusted_services(&[ts("hr", &["cn -> device.zpr.adapter.cn"], &["cn"])]);

        let authenticated_claims = vec![Attribute::builder(key::CN).value("a.zpr")];
        let actor = ctx
            .approve_connection(Some(authenticated_claims.as_slice()), None)
            .unwrap();

        let keys: Vec<&String> = actor.identity_keys_iter().collect();
        assert_eq!(keys, vec![key::CN]);
    }

    /// A tag mapping declared as identity resolves to nothing: tags are valueless, so
    /// carrying the tag attribute never adds an identity key.
    #[test]
    fn test_policy_identity_tag_spec_is_not_an_identity_key() {
        setup();
        let ctx = ctx_with_trusted_services(&[ts("hr", &["gov -> #user.government"], &["gov"])]);

        let authenticated_claims = vec![
            Attribute::builder(key::CN).value("a.zpr"),
            Attribute::builder("user.zpr.tag.government").value(""),
        ];
        let actor = ctx
            .approve_connection(Some(authenticated_claims.as_slice()), None)
            .unwrap();

        let keys: Vec<&String> = actor.identity_keys_iter().collect();
        assert_eq!(keys, vec![key::CN]);
    }

    /// Conditions libeval cannot evaluate -- valueless EQ/NE/EXCLUDES, and set-valued
    /// EQ/NE -- are indeterminate: they must never satisfy an allow, and must never let
    /// a deny silently stop matching. Valueless EXCLUDES also used to panic here.
    #[test]
    fn test_indeterminate_conditions_fail_safe() {
        setup();
        let ctx = EvalContext::new(Arc::new(load_policy("basic.bin2")));
        let actor = Actor::new();

        let cases: [(AttrOp, &[&str]); 5] = [
            (AttrOp::Eq, &[]),
            (AttrOp::Ne, &[]),
            (AttrOp::Excludes, &[]),
            (AttrOp::Eq, &["a", "b"]),
            (AttrOp::Ne, &["a", "b"]),
        ];
        for (op, values) in cases {
            let cond = condition("user.zpr.tag", op.clone(), values);
            assert!(
                !ctx.match_condition_to_actor(&cond, &actor, true),
                "{op:?} with {values:?} must not satisfy an allow"
            );
            assert!(
                ctx.match_condition_to_actor(&cond, &actor, false),
                "{op:?} with {values:?} must keep a deny matching"
            );
        }
    }

    /// A communication rule of [tcp_rules_ctx]: `(allow, service, port, color)`.
    pub(super) type TcpRule = (bool, &'static str, u16, Option<&'static str>);

    /// Context for a policy with these rules, in this order. Each one allows or
    /// denies access to `service` on TCP `port` to clients whose `user.color` is
    /// `color`, or to every client without one.
    pub(super) fn tcp_rules_ctx(rules: &[TcpRule]) -> EvalContext {
        let mut msg = capnp::message::Builder::new_default();
        let mut com_policies = msg
            .init_root::<policy_capnp::policy::Builder>()
            .init_com_policies(rules.len() as u32);
        for (i, (allow, service, port, color)) in rules.iter().enumerate() {
            let mut com_policy = com_policies.reborrow().get(i as u32);
            com_policy.set_service_id(service);
            com_policy.set_allow(*allow);
            let mut scope = com_policy.reborrow().init_scope(1).get(0);
            scope.set_protocol(ip_proto::TCP);
            scope.init_port().set_port_num(*port);
            if let Some(color) = color {
                let mut cond = com_policy.init_client_conds(1).get(0);
                cond.set_key("user.color");
                cond.set_op(policy_capnp::AttrOp::Eq);
                cond.init_value(1).set(0, color);
            }
        }
        let bytes = Bytes::from(capnp::serialize::write_message_to_words(&msg));
        EvalContext::new(Arc::new(Policy::new_from_policy_bytes(bytes).unwrap()))
    }

    /// An actor that provides `service` and whose user has the given color.
    fn service_host(service: &str, color: &str) -> Actor {
        let mut actor = Actor::new();
        for (key, value) in [(key::SERVICES, service), ("user.color", color)] {
            actor
                .add_attr_from_parts(key, value, Duration::from_secs(60))
                .unwrap();
        }
        actor
    }

    /// A TCP packet between two test addresses; `opening` says whether it opens a
    /// connection.
    fn tcp_packet(source_port: u16, dest_port: u16, opening: bool) -> PacketDesc {
        let mut packet = PacketDesc::new_tcp(
            "fd5a:5052:3000::1",
            "fd5a:5052:3000::2",
            source_port,
            dest_port,
        )
        .unwrap();
        packet.opening = opening;
        packet
    }

    /// Each hit's rule and direction, in the order of `hits`.
    fn rules_and_directions(hits: &[Hit]) -> Vec<(usize, Direction)> {
        hits.iter()
            .map(|hit| (hit.match_idx, hit.direction))
            .collect()
    }

    /// When both ends provide the service and both ports are the service's, a packet
    /// may be a request or a reply. A deny fires if it matches in either direction;
    /// a packet that no deny matches in either direction is still allowed.
    #[test]
    fn test_deny_matches_in_either_direction() {
        // Never allow green users, allow everyone else.
        let ctx = tcp_rules_ctx(&[(false, "web", 80, Some("green")), (true, "web", 80, None)]);
        let packet = tcp_packet(80, 80, false);
        for (src, dst, denied_as) in [
            ("blue", "green", Some(Direction::Reverse)),
            ("green", "blue", Some(Direction::Forward)),
            ("green", "green", Some(Direction::Forward)),
            ("blue", "blue", None),
        ] {
            let decision = ctx
                .eval_request(
                    &service_host("web", src),
                    &service_host("web", dst),
                    &packet,
                )
                .unwrap();
            let actual = match &decision {
                PartialEvalResult::Deny(FinalDeny::Deny(hits)) => {
                    assert_eq!(hits.len(), 1, "one hit per policy");
                    Some(hits[0].direction)
                }
                PartialEvalResult::AllowWithoutRoute(_) => None,
                _ => panic!("unexpected decision for {src} -> {dst}: {decision:?}"),
            };
            assert_eq!(actual, denied_as, "{src} -> {dst}");
        }
    }

    /// A rule that lets red clients use `web` lets the web host answer them, not
    /// open connections to them: from the web port, a packet that opens a
    /// connection matches nothing, and one that does not is allowed as a reply.
    #[test]
    fn test_opening_from_a_service_port_is_no_reply() {
        let ctx = tcp_rules_ctx(&[(true, "web", 80, Some("red"))]);
        let web = service_host("web", "green");
        let client = service_host("ssh", "red");

        let decision = ctx
            .eval_request(&web, &client, &tcp_packet(80, 22, true))
            .unwrap();
        assert!(
            matches!(decision, PartialEvalResult::Deny(FinalDeny::NoMatch(_))),
            "{decision:?}"
        );

        let decision = ctx
            .eval_request(&web, &client, &tcp_packet(80, 22, false))
            .unwrap();
        match decision {
            PartialEvalResult::AllowWithoutRoute(hits) => {
                assert_eq!(rules_and_directions(&hits), [(0, Direction::Reverse)]);
            }
            _ => panic!("expected allow as a reply, not {decision:?}"),
        }
    }

    /// With a deny on the port it is sent to, the same opening is refused by that
    /// deny: a deny is tried for every packet, in both directions.
    #[test]
    fn test_deny_fires_for_an_opening() {
        let ctx = tcp_rules_ctx(&[
            (true, "web", 80, Some("red")),
            (false, "ssh", 22, Some("green")),
            (false, "web", 80, Some("red")),
        ]);
        let decision = ctx
            .eval_request(
                &service_host("web", "green"),
                &service_host("ssh", "red"),
                &tcp_packet(80, 22, true),
            )
            .unwrap();
        match decision {
            PartialEvalResult::Deny(FinalDeny::Deny(hits)) => assert_eq!(
                rules_and_directions(&hits),
                [(1, Direction::Forward), (2, Direction::Reverse)]
            ),
            _ => panic!("expected a matching deny, not {decision:?}"),
        }
    }

    /// Every compiled policy lets the visa service use a node's visa support
    /// service (TCP 8183). That lets the node answer from that port, not open a
    /// connection to the visa service's admin port (8182).
    #[test]
    fn test_opening_from_node_visa_support_is_no_reply() {
        let ctx = EvalContext::new(Arc::new(load_policy("basic.bin2")));
        let actor = |attrs: [(&str, &str); 2]| {
            let mut actor = Actor::new();
            for (key, value) in attrs {
                actor
                    .add_attr_from_parts(key, value, Duration::from_secs(60))
                    .unwrap();
            }
            actor
        };
        let node = actor([(key::ROLE, ROLE_NODE), (key::SERVICES, "zpr/n0/vss")]);
        let visa_service = actor([
            (key::CN, "vs.zpr"),
            (key::SERVICES, "/zpr/visaservice/admin"),
        ]);

        let decision = ctx
            .eval_request(&node, &visa_service, &tcp_packet(8183, 8182, true))
            .unwrap();
        assert!(
            matches!(decision, PartialEvalResult::Deny(FinalDeny::NoMatch(_))),
            "{decision:?}"
        );

        let decision = ctx
            .eval_request(&node, &visa_service, &tcp_packet(8183, 8182, false))
            .unwrap();
        match decision {
            PartialEvalResult::AllowWithoutRoute(hits) => {
                assert_eq!(rules_and_directions(&hits), [(6, Direction::Reverse)]);
            }
            _ => panic!("expected allow as a reply, not {decision:?}"),
        }
    }

    /// Hits come as requests first, then replies, in policy order within each.
    #[test]
    fn test_requests_are_reported_before_replies() {
        let ctx = tcp_rules_ctx(&[
            (true, "web", 80, Some("red")),
            (true, "ssh", 22, Some("green")),
            (true, "web", 80, None),
            (true, "ssh", 22, None),
        ]);
        let decision = ctx
            .eval_request(
                &service_host("web", "green"),
                &service_host("ssh", "red"),
                &tcp_packet(80, 22, false),
            )
            .unwrap();
        match decision {
            PartialEvalResult::AllowWithoutRoute(hits) => assert_eq!(
                rules_and_directions(&hits),
                [
                    (1, Direction::Forward),
                    (3, Direction::Forward),
                    (0, Direction::Reverse),
                    (2, Direction::Reverse),
                ]
            ),
            _ => panic!("expected allow, not {decision:?}"),
        }
    }
}

#[cfg(test)]
impl Policy {
    /// The services of every join policy that the attributes match now, for the tests: what connect grants.
    fn join_services(&self, attrs: &[Attribute]) -> std::collections::HashSet<String> {
        granted_services(
            self.match_join_policies(attrs, SystemTime::now())
                .as_slice(),
        )
    }
}

#[cfg(test)]
impl EvalContext {
    /// [EvalContext::match_condition_at] at the current time, for tests of a single condition.
    fn match_condition_to_actor(&self, cond: &AttrExp, actor: &Actor, for_allow: bool) -> bool {
        self.match_condition_at(cond, actor, for_allow, SystemTime::now())
    }
}

/// Concrete answers of [EvalContext::eval_request]. The verifier derives each one from the function's contract alone,
/// and `cargo test` checks the real code gives it.
#[cfg(test)]
mod spots {
    use super::*;
    use std::net::{IpAddr, Ipv6Addr};
    use std::time::{Duration, SystemTime};
    use vstd::pervasive::runtime_assert;
    use zpr::packet_info::L3Type;
    use zpr::policy::v1 as policy_capnp;
    use zpr::vsapi_types::{CommFlag, VsapiFiveTuple};

    verus! {

    /// The `user.color` of a test actor.
    pub enum Color { Red, Green, Blue }

    /// The attribute value for a color.
    pub open spec fn color_text(color: Color) -> Seq<char> {
        match color {
            Color::Red => "red"@,
            Color::Green => "green"@,
            Color::Blue => "blue"@,
        }
    }

    /// `rule` is about the service `web`, TCP port 80, for clients whose `user.color` is exactly `color`.
    pub open spec fn is_color_rule(rule: CPolicy, allow: bool, color: Color) -> bool {
        &&& rule.allow == allow
        &&& rule.service_id@ == "web"@
        &&& rule.scopes@.len() == 1
        &&& rule.scopes@[0].protocol == 6
        &&& rule.scopes@[0].port == Some(80u16)
        &&& rule.client_conds@.len() == 1
        &&& rule.client_conds@[0].key@ == "user.color"@
        &&& rule.client_conds@[0].op == AttrOp::Eq
        &&& rule.client_conds@[0].value@.len() == 1
        &&& rule.client_conds@[0].value@[0]@ == color_text(color)
        &&& rule.service_conds@.len() == 0
        &&& rule.signal is None
    }

    /// The two rules of [color_ctx]: never allow green, allow red.
    pub open spec fn are_color_rules(rules: Seq<CPolicy>) -> bool {
        rules.len() == 2 && is_color_rule(rules[0], false, Color::Green) && is_color_rule(rules[1], true, Color::Red)
    }

    /// `actor` hosts `web` and has the given color, from a vouched source. The color has expired at every time the
    /// clock can read if `expired`, else at none.
    pub open spec fn is_host(actor: Map<Seq<char>, Attribute>, color: Color, expired: bool) -> bool {
        &&& actor.contains_key(key::SERVICES@)
        &&& has_text(attr_values(actor[key::SERVICES@]), "web"@)
        &&& holds_only(actor, "user.color"@, color_text(color))
        &&& attr_source(actor["user.color"@]) == "zpr"@
        &&& forall|now: int| #[trigger] clock_read(now) ==> (now > attr_expires(actor["user.color"@])) == expired
    }

    // TRUSTED: test fixture; it writes the two rules its contract states.
    #[verifier::external_body]
    fn color_ctx() -> (ctx: EvalContext)
        ensures
            are_color_rules(ctx.rules()),
            ctx.vouched().contains("zpr"@),
    {
        let mut msg = capnp::message::Builder::new_default();
        let mut com_policies = msg
            .init_root::<policy_capnp::policy::Builder>()
            .init_com_policies(2);
        for (i, (allow, color)) in [(false, "green"), (true, "red")].into_iter().enumerate() {
            let mut rule = com_policies.reborrow().get(i as u32);
            rule.set_service_id("web");
            rule.set_allow(allow);
            let mut scope = rule.reborrow().init_scope(1).get(0);
            scope.set_protocol(ip_proto::TCP);
            scope.init_port().set_port_num(80);
            let mut cond = rule.init_client_conds(1).get(0);
            cond.set_key("user.color");
            cond.set_op(policy_capnp::AttrOp::Eq);
            cond.init_value(1).set(0, color);
        }
        let bytes = bytes::Bytes::from(capnp::serialize::write_message_to_words(&msg));
        EvalContext::new(Arc::new(Policy::new_from_policy_bytes(bytes).unwrap()))
    }

    // TRUSTED: test fixture; it sets the two attributes its contract states. The clock clause says the clock
    // reads later than 1970, and no later than an hour after the test starts.
    #[verifier::external_body]
    fn host(color: Color, expired: bool) -> (actor: Actor)
        ensures is_host(attrs(actor), color, expired),
    {
        let color = match color {
            Color::Red => "red",
            Color::Green => "green",
            Color::Blue => "blue",
        };
        let expires = if expired { SystemTime::UNIX_EPOCH } else { SystemTime::now() + Duration::from_secs(3600) };
        let mut actor = Actor::new();
        actor.add_attribute(Attribute::builder(key::SERVICES).value("web")).unwrap();
        actor.add_attribute(Attribute::builder("user.color").expires(expires).value(color)).unwrap();
        actor
    }

    // TRUSTED: test fixture; it fills in the four fields its contract states.
    #[verifier::external_body]
    fn packet(number: u8, from: u16, to: u16, opens: bool) -> (request: PacketDesc)
        ensures
            protocol(request) == number, source_port(request) == from, dest_port(request) == to,
            opening(request) == opens,
    {
        PacketDesc {
            five_tuple: VsapiFiveTuple {
                source_addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                dest_addr: IpAddr::V6(Ipv6Addr::LOCALHOST),
                l3_type: L3Type::Ipv6,
                l4_protocol: number,
                source_port: from,
                dest_port: to,
            },
            comm_flags: CommFlag::BiDirectional,
            opening: opens,
        }
    }

    /// A packet that doesn't open a TCP connection.
    fn request(number: u8, from: u16, to: u16) -> (request: PacketDesc)
        ensures
            protocol(request) == number, source_port(request) == from, dest_port(request) == to, !opening(request),
    {
        packet(number, from, to, false)
    }

    /// How a color rule matches between two hosts, worked out by hand: `src_ok` and `dst_ok` say whether that end
    /// meets the rule's one condition as the client.
    pub open spec fn color_match(allow: bool, src_ok: bool, dst_ok: bool, request: PacketDesc) -> Option<Direction> {
        let to_web = protocol(request) == 6 && dest_port(request) == 80;
        let from_web = protocol(request) == 6 && source_port(request) == 80;
        if to_web && src_ok {
            Some(Direction::Forward)
        } else if (!allow || (!to_web && !opening(request))) && from_web && dst_ok {
            Some(Direction::Reverse)
        } else {
            None
        }
    }

    /// A color rule matches between two hosts as [color_match] says.
    proof fn lemma_color_rule(
        rule: CPolicy, allow: bool, wanted: Color,
        src: Map<Seq<char>, Attribute>, sc: Color, sl: bool, dst: Map<Seq<char>, Attribute>, dc: Color, dl: bool,
        request: PacketDesc, vouched: Set<Seq<char>>, now: int,
    )
        requires
            is_color_rule(rule, allow, wanted), is_host(src, sc, sl), is_host(dst, dc, dl),
            vouched.contains("zpr"@), clock_read(now),
        ensures
            rule_match(rule, src, dst, request, vouched, now)
                == color_match(allow, wanted == sc && !(allow && sl), wanted == dc && !(allow && dl), request),
    {
        reveal_strlit("red");
        reveal_strlit("green");
        reveal_strlit("blue");
        assert(color_text(Color::Red).len() == 3 && color_text(Color::Green).len() == 5
            && color_text(Color::Blue).len() == 4);
        assert(conds_met(rule.client_conds@, src, vouched, now, allow)
            == cond_met(rule.client_conds@[0], src, vouched, now, allow));
        assert(conds_met(rule.client_conds@, dst, vouched, now, allow)
            == cond_met(rule.client_conds@[0], dst, vouched, now, allow));
        assert(some_scope_fits(rule, request, Direction::Forward)
            == scope_fits(rule.scopes@[0], request, Direction::Forward));
        assert(some_scope_fits(rule, request, Direction::Reverse)
            == scope_fits(rule.scopes@[0], request, Direction::Reverse));
    }

    /// The deny and allow matches between two hosts under the color rules, at any time the clock can read.
    proof fn lemma_color_rules(
        rules: Seq<CPolicy>, src: Map<Seq<char>, Attribute>, sc: Color, sl: bool,
        dst: Map<Seq<char>, Attribute>, dc: Color, dl: bool, request: PacketDesc, vouched: Set<Seq<char>>,
    )
        requires are_color_rules(rules), is_host(src, sc, sl), is_host(dst, dc, dl), vouched.contains("zpr"@),
        ensures
            forall|now: int| #[trigger] clock_read(now) ==> {
                &&& all_matches(rules, false, src, dst, request, vouched, now)
                    == match color_match(false, sc is Green, dc is Green, request) {
                        Some(dir) => seq![(0int, dir)],
                        None => seq![],
                    }
                &&& all_matches(rules, true, src, dst, request, vouched, now)
                    == match color_match(true, sc is Red && !sl, dc is Red && !dl, request) {
                        Some(dir) => seq![(1int, dir)],
                        None => seq![],
                    }
            },
    {
        assert forall|now: int| #[trigger] clock_read(now) implies {
            &&& all_matches(rules, false, src, dst, request, vouched, now)
                == match color_match(false, sc is Green, dc is Green, request) {
                    Some(dir) => seq![(0int, dir)],
                    None => seq![],
                }
            &&& all_matches(rules, true, src, dst, request, vouched, now)
                == match color_match(true, sc is Red && !sl, dc is Red && !dl, request) {
                    Some(dir) => seq![(1int, dir)],
                    None => seq![],
                }
        } by {
            reveal_with_fuel(matches_among, 3);
            reveal_with_fuel(Seq::filter, 3);
            lemma_color_rule(rules[0], false, Color::Green, src, sc, sl, dst, dc, dl, request, vouched, now);
            lemma_color_rule(rules[1], true, Color::Red, src, sc, sl, dst, dc, dl, request, vouched, now);
        }
    }

    /// A hit that drops or invents a signal, or names a route, does not report its rule.
    proof fn lemma_hit_carries_signal_and_no_route(hit: Hit, rules: Seq<CPolicy>, found: (int, Direction))
        requires
            hit_reports(hit, rules, found),
        ensures
            hit.signal is None <==> rules[found.0].signal is None,
            hit.route is None,
    {
    }

    /// pdd_spot: red's request to a web host is allowed by rule 1.
    #[test]
    fn spot_red_request_allowed() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Red, false), host(Color::Blue, false));
        let request = request(6, 40000, 80);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Red, false, attrs(dst), Color::Blue, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::AllowWithoutRoute(hits)) => {
                runtime_assert(hits.len() == 1);
                runtime_assert(hits[0].match_idx == 1);
                runtime_assert(matches!(hits[0].direction, Direction::Forward));
            }
            _ => runtime_assert(false),
        }
    }

    /// pdd_spot: a web host's reply to red is allowed by rule 1.
    #[test]
    fn spot_reply_to_red_allowed() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Blue, false), host(Color::Red, false));
        let request = request(6, 80, 40000);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Blue, false, attrs(dst), Color::Red, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::AllowWithoutRoute(hits)) => {
                runtime_assert(hits.len() == 1);
                runtime_assert(hits[0].match_idx == 1);
                runtime_assert(matches!(hits[0].direction, Direction::Reverse));
            }
            _ => runtime_assert(false),
        }
    }

    /// pdd_spot: green's request to a web host is denied by rule 0.
    #[test]
    fn spot_green_request_denied() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Green, false), host(Color::Blue, false));
        let request = request(6, 40000, 80);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Green, false, attrs(dst), Color::Blue, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::Deny(FinalDeny::Deny(hits))) => {
                runtime_assert(hits.len() == 1);
                runtime_assert(hits[0].match_idx == 0);
                runtime_assert(matches!(hits[0].direction, Direction::Forward));
            }
            _ => runtime_assert(false),
        }
    }

    /// pdd_spot: red to green, web port to web port: rule 0 denies it as a reply, though rule 1 allows it.
    #[test]
    fn spot_deny_fires_as_reply() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Red, false), host(Color::Green, false));
        let request = request(6, 80, 80);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Red, false, attrs(dst), Color::Green, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::Deny(FinalDeny::Deny(hits))) => {
                runtime_assert(hits.len() == 1);
                runtime_assert(hits[0].match_idx == 0);
                runtime_assert(matches!(hits[0].direction, Direction::Reverse));
            }
            _ => runtime_assert(false),
        }
    }

    /// pdd_spot: an expired red attribute allows nothing.
    #[test]
    fn spot_expired_red_not_allowed() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Red, true), host(Color::Blue, false));
        let request = request(6, 40000, 80);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Red, true, attrs(dst), Color::Blue, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::Deny(FinalDeny::NoMatch(_))) => {}
            _ => runtime_assert(false),
        }
    }

    /// pdd_spot: an expired green attribute still fires the deny.
    #[test]
    fn spot_expired_green_still_denied() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Green, true), host(Color::Blue, false));
        let request = request(6, 40000, 80);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Green, true, attrs(dst), Color::Blue, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::Deny(FinalDeny::Deny(hits))) => {
                runtime_assert(hits.len() == 1);
                runtime_assert(hits[0].match_idx == 0);
                runtime_assert(matches!(hits[0].direction, Direction::Forward));
            }
            _ => runtime_assert(false),
        }
    }

    /// pdd_spot: a user no rule names is denied.
    #[test]
    fn spot_blue_matches_nothing() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Blue, false), host(Color::Blue, false));
        let request = request(6, 40000, 80);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Blue, false, attrs(dst), Color::Blue, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::Deny(FinalDeny::NoMatch(_))) => {}
            _ => runtime_assert(false),
        }
    }

    /// pdd_spot: red's request to a port outside the rule is denied.
    #[test]
    fn spot_other_port_matches_nothing() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Red, false), host(Color::Blue, false));
        let request = request(6, 40000, 81);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Red, false, attrs(dst), Color::Blue, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::Deny(FinalDeny::NoMatch(_))) => {}
            _ => runtime_assert(false),
        }
    }

    /// pdd_spot: a web host can't open a connection to red from the web port, though it can answer red from there
    /// ([spot_reply_to_red_allowed] is the same packet, not an opening).
    #[test]
    fn spot_opening_is_no_reply() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Blue, false), host(Color::Red, false));
        let request = packet(6, 80, 40000, true);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Blue, false, attrs(dst), Color::Red, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::Deny(FinalDeny::NoMatch(_))) => {}
            _ => runtime_assert(false),
        }
    }

    /// The rules of the examples on the order of hits: allow red to use `web` on port 80, allow everyone to use `web`
    /// on port 22.
    pub open spec fn are_two_port_rules(rules: Seq<CPolicy>) -> bool {
        let second = rules[1];
        &&& rules.len() == 2
        &&& is_color_rule(rules[0], true, Color::Red)
        &&& second.allow
        &&& second.service_id@ == "web"@
        &&& second.scopes@.len() == 1
        &&& second.scopes@[0].protocol == 6
        &&& second.scopes@[0].port == Some(22u16)
        &&& second.client_conds@.len() == 0
        &&& second.service_conds@.len() == 0
        &&& second.signal is None
    }

    /// Under [are_two_port_rules], a packet from blue's port 80 to red's port 22 matches rule 0 as a reply and rule 1 as
    /// a request, and the request comes first.
    proof fn lemma_two_port_rules(
        rules: Seq<CPolicy>, src: Map<Seq<char>, Attribute>, dst: Map<Seq<char>, Attribute>, request: PacketDesc,
        vouched: Set<Seq<char>>,
    )
        requires
            are_two_port_rules(rules), is_host(src, Color::Blue, false), is_host(dst, Color::Red, false),
            vouched.contains("zpr"@),
            protocol(request) == 6, source_port(request) == 80, dest_port(request) == 22, !opening(request),
        ensures
            forall|now: int| #[trigger] clock_read(now) ==> {
                &&& all_matches(rules, false, src, dst, request, vouched, now) == Seq::<(int, Direction)>::empty()
                &&& all_matches(rules, true, src, dst, request, vouched, now)
                    == seq![(1int, Direction::Forward), (0int, Direction::Reverse)]
            },
    {
        assert forall|now: int| #[trigger] clock_read(now) implies {
            &&& all_matches(rules, false, src, dst, request, vouched, now) == Seq::<(int, Direction)>::empty()
            &&& all_matches(rules, true, src, dst, request, vouched, now)
                == seq![(1int, Direction::Forward), (0int, Direction::Reverse)]
        } by {
            reveal_with_fuel(matches_among, 3);
            reveal_with_fuel(Seq::filter, 3);
            lemma_color_rule(
                rules[0], true, Color::Red, src, Color::Blue, false, dst, Color::Red, false, request, vouched, now,
            );
            // Rule 1 has no conditions, and its one scope fits the packet as a request.
            assert(scope_fits(rules[1].scopes@[0], request, Direction::Forward));
            assert(rule_match(rules[1], src, dst, request, vouched, now) == Some(Direction::Forward));
            let found = seq![(0int, Direction::Reverse), (1int, Direction::Forward)];
            assert(matches_among(rules, 2, true, src, dst, request, vouched, now) =~= found);
            assert(found.drop_last() =~= seq![(0int, Direction::Reverse)]);
            assert(found.drop_last().drop_last() =~= Seq::empty());
            assert(matched_as(found, Direction::Forward) =~= seq![(1int, Direction::Forward)]);
            assert(matched_as(found, Direction::Reverse) =~= seq![(0int, Direction::Reverse)]);
        }
    }

    /// pdd_spot: a packet that rule 0 allows as a reply and rule 1 as a request is reported as a request first. The
    /// rules are what the function requires of `ctx`, not an assumption; [spot_request_before_reply] runs it.
    fn request_before_reply(ctx: &EvalContext)
        requires are_two_port_rules(ctx.rules()), ctx.vouched().contains("zpr"@),
    {
        let (src, dst) = (host(Color::Blue, false), host(Color::Red, false));
        let request = request(6, 80, 22);
        proof { lemma_two_port_rules(ctx.rules(), attrs(src), attrs(dst), request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::AllowWithoutRoute(hits)) => {
                runtime_assert(hits.len() == 2);
                runtime_assert(hits[0].match_idx == 1);
                runtime_assert(matches!(hits[0].direction, Direction::Forward));
                runtime_assert(hits[1].match_idx == 0);
                runtime_assert(matches!(hits[1].direction, Direction::Reverse));
            }
            _ => runtime_assert(false),
        }
    }

    /// pdd_refute: the contract doesn't let a reply be reported before a request, as policy order would have it.
    #[cfg(pdd_refute = "reply_before_request")]
    fn refute_reply_before_request(ctx: &EvalContext)
        requires are_two_port_rules(ctx.rules()), ctx.vouched().contains("zpr"@),
    {
        let (src, dst) = (host(Color::Blue, false), host(Color::Red, false));
        let request = request(6, 80, 22);
        proof { lemma_two_port_rules(ctx.rules(), attrs(src), attrs(dst), request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::AllowWithoutRoute(hits)) => {
                runtime_assert(hits.len() == 2);
                runtime_assert(matches!(hits[0].direction, Direction::Reverse)); // must fail: reply_before_request
            }
            _ => runtime_assert(false),
        }
    }

    /// pdd_refute: the contract doesn't allow an opening as a reply.
    #[cfg(pdd_refute = "opening_allowed_as_reply")]
    #[test]
    fn refute_opening_allowed_as_reply() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Blue, false), host(Color::Red, false));
        let request = packet(6, 80, 40000, true);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Blue, false, attrs(dst), Color::Red, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::AllowWithoutRoute(_)) => {}
            _ => runtime_assert(false), // must fail: opening_allowed_as_reply
        }
    }

    /// pdd_spot: GRE is denied even where TCP would be allowed.
    #[test]
    fn spot_other_protocol_denied() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Red, false), host(Color::Blue, false));
        let request = request(47, 40000, 80);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Red, false, attrs(dst), Color::Blue, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::Deny(FinalDeny::NoMatch(_))) => {}
            _ => runtime_assert(false),
        }
    }

    /// pdd_refute: the contract doesn't allow the packet that rule 0 denies as a reply.
    #[cfg(pdd_refute = "green_reply_allowed")]
    #[test]
    fn refute_green_reply_allowed() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Red, false), host(Color::Green, false));
        let request = request(6, 80, 80);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Red, false, attrs(dst), Color::Green, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::AllowWithoutRoute(hits)) => {
                runtime_assert(hits.len() == 1);
                runtime_assert(hits[0].match_idx == 1);
                runtime_assert(matches!(hits[0].direction, Direction::Forward));
            }
            _ => runtime_assert(false), // must fail: green_reply_allowed
        }
    }

    /// pdd_refute: the contract doesn't let an expired attribute allow.
    #[cfg(pdd_refute = "expired_red_allowed")]
    #[test]
    fn refute_expired_red_allowed() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Red, true), host(Color::Blue, false));
        let request = request(6, 40000, 80);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Red, true, attrs(dst), Color::Blue, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::AllowWithoutRoute(hits)) => {
                runtime_assert(hits.len() == 1);
                runtime_assert(hits[0].match_idx == 1);
                runtime_assert(matches!(hits[0].direction, Direction::Forward));
            }
            _ => runtime_assert(false), // must fail: expired_red_allowed
        }
    }

    /// pdd_refute: the contract doesn't let an expired attribute disarm a deny.
    #[cfg(pdd_refute = "expired_green_forgotten")]
    #[test]
    fn refute_expired_green_forgotten() {
        let ctx = color_ctx();
        let (src, dst) = (host(Color::Green, true), host(Color::Blue, false));
        let request = request(6, 40000, 80);
        proof { lemma_color_rules(ctx.rules(), attrs(src), Color::Green, true, attrs(dst), Color::Blue, false, request, ctx.vouched()); }
        match ctx.eval_request(&src, &dst, &request) {
            Ok(PartialEvalResult::Deny(FinalDeny::NoMatch(_))) => {}
            _ => runtime_assert(false), // must fail: expired_green_forgotten
        }
    }

    } // verus!

    /// Runs [request_before_reply] on the policy it asks for.
    #[test]
    fn spot_request_before_reply() {
        request_before_reply(&super::test::tcp_rules_ctx(&[
            (true, "web", 80, Some("red")),
            (true, "web", 22, None),
        ]));
    }
}

/// Examples that the verifier proves from the contracts of [EvalContext::approve_connection] and
/// [EvalContext::approve_connected] alone, and that `cargo test` runs.
#[cfg(test)]
mod join_spots {
    use super::*;
    use crate::joinpolicy::JFlag;
    use std::collections::HashSet;
    use std::time::Duration;
    use vstd::pervasive::runtime_assert;

    verus! {

    /// The CN that the one join policy asks for.
    pub const NODE_CN: &'static str = "n1";
    /// The address it pins, if it pins one.
    pub const NODE_ADDR: &'static str = "fd5a:5052:1::1";

    /// `cond` is `key Eq value`.
    pub open spec fn is_eq(cond: AttrExp, key: Seq<char>, value: Seq<char>) -> bool {
        cond.key@ == key && cond.op is Eq && cond.value@.len() == 1 && cond.value@[0]@ == value
    }

    /// The policy has one join policy: for CN n1, and if `pinned` for the address too. It makes a node that provides web.
    pub open spec fn is_node_policy(policy: Policy, pinned: bool) -> bool {
        let join = policy_joins(policy)[0];
        &&& policy_joins(policy).len() == 1
        &&& join_conds(join).len() == if pinned { 2int } else { 1int }
        &&& is_eq(join_conds(join)[0], key::CN@, NODE_CN@)
        &&& pinned ==> is_eq(join_conds(join)[1], key::ZPR_ADDR@, NODE_ADDR@)
        &&& join_makes_node(join)
        &&& join_grants(join).len() == 1 && join_grants(join)[0]@ == "web"@
        &&& vouched_sources(policy).contains("zpr"@)
    }

    /// `attr` is a current claim of the visa service's own source, with one value.
    pub open spec fn is_claim(attr: Attribute, key: Seq<char>, value: Seq<char>) -> bool {
        &&& attr_key(attr) == key && attr_values(attr).len() == 1 && attr_values(attr)[0]@ == value
        &&& attr_source(attr) == "zpr"@
        &&& forall|now: int| #[trigger] clock_read(now) ==> now <= attr_expires(attr)
    }

    // TRUSTED: test fixture; it builds the one join policy its contract states.
    #[verifier::external_body]
    fn node_policy(pinned: bool) -> (ctx: EvalContext)
        ensures is_node_policy(ctx.spec_policy(), pinned),
    {
        let eq = |key: &str, value: &str| AttrExp {
            key: key.to_string(), op: AttrOp::Eq, value: vec![value.to_string()],
        };
        let mut matches = vec![eq(key::CN, NODE_CN)];
        if pinned {
            matches.push(eq(key::ZPR_ADDR, NODE_ADDR));
        }
        let mut policy = Policy::new_empty();
        policy.push_join_policy(JPolicy {
            matches, flags: JFlag::IsNode.into(), services: Some(vec!["web".to_string()]),
        });
        EvalContext::new(Arc::new(policy))
    }

    // TRUSTED: test fixture; an empty policy has no join policy.
    #[verifier::external_body]
    fn empty_policy() -> (ctx: EvalContext)
        ensures policy_joins(ctx.spec_policy()).len() == 0,
    {
        EvalContext::new(Arc::new(Policy::new_empty()))
    }

    // TRUSTED: test fixture; it claims NODE_CN. The clock clause says no test runs for an hour.
    #[verifier::external_body]
    fn cn_claim() -> (attr: Attribute)
        ensures is_claim(attr, key::CN@, NODE_CN@),
    {
        Attribute::builder(key::CN).expires_in(Duration::from_secs(3600)).value(NODE_CN)
    }

    // TRUSTED: test fixture; it claims NODE_ADDR, which is an address. The clock clause is as for `cn_claim`.
    #[verifier::external_body]
    fn address_claim() -> (attr: Attribute)
        ensures is_claim(attr, key::ZPR_ADDR@, NODE_ADDR@), is_address_text(NODE_ADDR@),
    {
        Attribute::builder(key::ZPR_ADDR).expires_in(Duration::from_secs(3600)).value(NODE_ADDR)
    }

    // TRUSTED: test fixture; it stamps the role, and web if asked, on an actor that holds nothing else.
    #[verifier::external_body]
    fn connected(role: &str, web: bool) -> (actor: Actor)
        requires role@ == ROLE_NODE@ || role@ == ROLE_ADAPTER@,
        ensures
            attrs(actor).contains_key(key::ROLE@), first_text(attrs(actor)[key::ROLE@]) == role@,
            forall|text: Seq<char>| #[trigger] hosts(attrs(actor), text) == (web && text == "web"@),
    {
        let mut actor = Actor::new();
        actor.add_attribute(stamp(key::ROLE, role)).unwrap();
        actor.set_services(if web { HashSet::from(["web".to_string()]) } else { HashSet::new() });
        actor
    }

    /// The claims meet the one join policy, so it is the one match.
    proof fn lemma_node_matches(policy: Policy, pinned: bool, cn: Attribute, address: Attribute, now: int)
        requires
            is_node_policy(policy, pinned), clock_read(now),
            is_claim(cn, key::CN@, NODE_CN@), is_claim(address, key::ZPR_ADDR@, NODE_ADDR@), is_address_text(NODE_ADDR@),
        ensures
            joins_matched(policy_joins(policy), (seq![cn] + seq![address]).to_set(), vouched_sources(policy), now)
                == seq![policy_joins(policy)[0]],
            some_makes_node(seq![policy_joins(policy)[0]]),
            some_grants(seq![policy_joins(policy)[0]], "web"@),
            some_pins_address(seq![policy_joins(policy)[0]]) == pinned,
            committed(seq![cn] + seq![address]).contains_key(key::ZPR_ADDR@),
            !committed(seq![cn]).contains_key(key::ZPR_ADDR@),
    {
        lemma_distinct_keys();
        reveal_strlit("zpr.addr");
        reveal_strlit("device.zpr.adapter.cn");
        reveal_strlit("fd5a:5052:1::1");
        assert(key::CN@.len() != key::ZPR_ADDR@.len());
        let (join, both) = (policy_joins(policy)[0], seq![cn] + seq![address]);
        let vouched = vouched_sources(policy);
        assert(both[0] == cn && both[1] == address);
        assert(both.to_set().contains(cn) && both.to_set().contains(address));
        assert(texts(join_conds(join)[0].value@) =~= texts(attr_values(cn)));
        assert(join_cond_met(join_conds(join)[0], both.to_set(), vouched, now));
        if pinned {
            assert(texts(join_conds(join)[1].value@) =~= texts(attr_values(address)));
            assert(join_cond_met(join_conds(join)[1], both.to_set(), vouched, now));
            assert(pins_address(join_conds(join)[1]));
            assert(join_pins_address(join));
        } else {
            assert(!join_pins_address(join));
        }
        assert(join_met(join, both.to_set(), vouched, now));
        reveal_with_fuel(Seq::filter, 2);
        assert(joins_matched(policy_joins(policy), both.to_set(), vouched, now) =~= seq![join]);
        assert(seq![join][0] == join);
        assert(join_grants(join)[0]@ == "web"@);
        assert(both.drop_last() =~= seq![cn]);
        reveal_with_fuel(committed, 3);
        assert(seq![cn].drop_last() =~= Seq::empty());
    }

    /// [lemma_node_matches] for whatever time the approval read.
    proof fn lemma_node_approval(policy: Policy, pinned: bool, cn: Attribute, address: Attribute, asked: Option<&[Attribute]>)
        requires
            is_node_policy(policy, pinned), asked is Some, asked->0@ == seq![address],
            is_claim(cn, key::CN@, NODE_CN@), is_claim(address, key::ZPR_ADDR@, NODE_ADDR@), is_address_text(NODE_ADDR@),
        ensures
            forall|actor: Actor, now: int| #[trigger] clock_read(now)
                && #[trigger] rightly_approved(actor, policy, seq![cn], asked_addresses(asked), now) ==> {
                    &&& is_node_actor(attrs(actor))
                    &&& hosts(attrs(actor), "web"@)
                    &&& attrs(actor).contains_key(key::ZPR_ADDR@) == pinned
                },
    {
        lemma_distinct_keys();
        reveal_with_fuel(Seq::filter, 2);
        assert(asked_addresses(asked) =~= seq![address]);
        assert forall|actor: Actor, now: int| #[trigger] clock_read(now)
            && #[trigger] rightly_approved(actor, policy, seq![cn], asked_addresses(asked), now) implies {
                &&& is_node_actor(attrs(actor))
                &&& hosts(attrs(actor), "web"@)
                &&& attrs(actor).contains_key(key::ZPR_ADDR@) == pinned
            } by {
            lemma_node_matches(policy, pinned, cn, address, now);
        }
    }

    /// pdd_spot: a node that asks for the address its join policy pins gets it, with the role and the service.
    #[test]
    fn spot_pinned_address_granted() {
        let ctx = node_policy(true);
        let (cn, address) = ([cn_claim()], [address_claim()]);
        let (claims, asked) = (cn.as_slice(), Some(address.as_slice()));
        proof {
            assert(claims@ =~= seq![cn[0]]);
            assert(asked->0@ =~= seq![address[0]]);
            lemma_node_approval(ctx.spec_policy(), true, cn[0], address[0], asked);
        }
        match ctx.approve_connection(Some(claims), asked) {
            Ok(actor) => {
                // The address beside its attributes is the pinned one's.
                proof { assert(cached_addr(actor) == address_in(first_text(attrs(actor)[key::ZPR_ADDR@]))); }
                runtime_assert(actor.is_node());
                runtime_assert(actor.provides("web"));
                runtime_assert(actor.has_attribute_named(key::ZPR_ADDR));
            }
            Err(_) => runtime_assert(false),
        }
    }

    /// pdd_spot: the same request under a join policy that pins no address: the address is dropped.
    #[test]
    fn spot_unpinned_address_dropped() {
        let ctx = node_policy(false);
        let (cn, address) = ([cn_claim()], [address_claim()]);
        let (claims, asked) = (cn.as_slice(), Some(address.as_slice()));
        proof {
            assert(claims@ =~= seq![cn[0]]);
            assert(asked->0@ =~= seq![address[0]]);
            lemma_node_approval(ctx.spec_policy(), false, cn[0], address[0], asked);
        }
        match ctx.approve_connection(Some(claims), asked) {
            Ok(actor) => {
                proof { assert(cached_addr(actor) is None); }
                runtime_assert(actor.is_node());
                runtime_assert(!actor.has_attribute_named(key::ZPR_ADDR));
            }
            Err(_) => runtime_assert(false),
        }
    }

    /// pdd_spot: without authenticated claims nobody is approved, whatever is asserted.
    #[test]
    fn spot_unauthenticated_refused() {
        let ctx = node_policy(true);
        let address = [address_claim()];
        runtime_assert(ctx.approve_connection(None, Some(&address)).is_err());
    }

    /// Under a policy without join policies nothing matches.
    proof fn lemma_nothing_matches(policy: Policy)
        requires policy_joins(policy).len() == 0,
        ensures
            forall|claims: Set<Attribute>, now: int|
                (#[trigger] joins_matched(policy_joins(policy), claims, vouched_sources(policy), now)).len() == 0,
    {
        reveal(Seq::filter);
    }

    /// pdd_spot: when no join policy matches, only an adapter that provides nothing may stay.
    #[test]
    fn spot_unmatched_actors() {
        let ctx = empty_policy();
        proof {
            lemma_nothing_matches(ctx.spec_policy());
            lemma_distinct_keys();
        }
        let bare = connected(ROLE_ADAPTER, false);
        let serving = connected(ROLE_ADAPTER, true);
        proof { assert(hosts(attrs(serving), "web"@)); }
        let node = connected(ROLE_NODE, false);
        runtime_assert(matches!(ctx.approve_connected(&bare), Ok(true)));
        runtime_assert(matches!(ctx.approve_connected(&serving), Ok(false)));
        runtime_assert(matches!(ctx.approve_connected(&node), Ok(false)));
    }

    /// The CN alone meets the one join policy. The address alone doesn't.
    proof fn lemma_node_refresh(policy: Policy, cn: Attribute, address: Attribute)
        requires
            is_node_policy(policy, false),
            is_claim(cn, key::CN@, NODE_CN@), is_claim(address, key::ZPR_ADDR@, NODE_ADDR@),
        ensures
            some_makes_node(seq![policy_joins(policy)[0]]),
            some_grants(seq![policy_joins(policy)[0]], "web"@),
            seq![policy_joins(policy)[0]].filter(|jp: JPolicy| !join_makes_node(jp)).len() == 0,
            forall|now: int| #[trigger] clock_read(now) ==> {
                &&& joins_matched(policy_joins(policy), seq![cn].to_set(), vouched_sources(policy), now)
                    == seq![policy_joins(policy)[0]]
                &&& joins_matched(policy_joins(policy), seq![address].to_set(), vouched_sources(policy), now).len() == 0
            },
    {
        reveal_strlit("zpr.addr");
        reveal_strlit("device.zpr.adapter.cn");
        assert(key::CN@.len() != key::ZPR_ADDR@.len());
        let (join, vouched) = (policy_joins(policy)[0], vouched_sources(policy));
        assert(seq![join][0] == join);
        assert(join_grants(join)[0]@ == "web"@);
        reveal_with_fuel(Seq::filter, 2);
        assert(seq![cn][0] == cn);
        assert(texts(join_conds(join)[0].value@) =~= texts(attr_values(cn)));
        assert forall|now: int| #[trigger] clock_read(now) implies {
            &&& joins_matched(policy_joins(policy), seq![cn].to_set(), vouched, now) == seq![join]
            &&& joins_matched(policy_joins(policy), seq![address].to_set(), vouched, now).len() == 0
        } by {
            assert(seq![cn].to_set().contains(cn));
            assert(join_cond_met(join_conds(join)[0], seq![cn].to_set(), vouched, now));
            assert(join_met(join, seq![cn].to_set(), vouched, now));
            assert(joins_matched(policy_joins(policy), seq![cn].to_set(), vouched, now) =~= seq![join]);
            assert(!join_cond_met(join_conds(join)[0], seq![address].to_set(), vouched, now));
            assert(!join_met(join, seq![address].to_set(), vouched, now));
        }
    }

    /// pdd_spot: a refresh grants the node policy's service to a node that still matches it. An adapter that matches
    /// it gets nothing from it, and neither does a node that no longer matches.
    #[test]
    fn spot_refresh_by_role() {
        let ctx = node_policy(false);
        let (cn, address) = ([cn_claim()], [address_claim()]);
        proof {
            assert(cn@ =~= seq![cn[0]] && address@ =~= seq![address[0]]);
            lemma_node_refresh(ctx.spec_policy(), cn[0], address[0]);
        }
        let mut actor = Actor::new();
        actor.set_services(ctx.policy.join_services_for_role(cn.as_slice(), true));
        runtime_assert(actor.provides("web"));
        actor.set_services(ctx.policy.join_services_for_role(cn.as_slice(), false));
        runtime_assert(!actor.provides("web"));
        actor.set_services(ctx.policy.join_services_for_role(address.as_slice(), true));
        runtime_assert(!actor.provides("web"));
    }

    /// pdd_refute: the contract doesn't grant an adapter the service of a node policy.
    #[cfg(pdd_refute = "node_service_for_adapter")]
    #[test]
    fn refute_node_service_for_adapter() {
        let ctx = node_policy(false);
        let (cn, address) = ([cn_claim()], [address_claim()]);
        proof {
            assert(cn@ =~= seq![cn[0]] && address@ =~= seq![address[0]]);
            lemma_node_refresh(ctx.spec_policy(), cn[0], address[0]);
        }
        let mut actor = Actor::new();
        actor.set_services(ctx.policy.join_services_for_role(cn.as_slice(), false));
        runtime_assert(actor.provides("web")); // must fail: node_service_for_adapter
    }

    /// pdd_refute: the contract doesn't let a node keep a service when it matches no node policy.
    #[cfg(pdd_refute = "lapsed_node_keeps_service")]
    #[test]
    fn refute_lapsed_node_keeps_service() {
        let ctx = node_policy(false);
        let (cn, address) = ([cn_claim()], [address_claim()]);
        proof {
            assert(cn@ =~= seq![cn[0]] && address@ =~= seq![address[0]]);
            lemma_node_refresh(ctx.spec_policy(), cn[0], address[0]);
        }
        let mut actor = Actor::new();
        actor.set_services(ctx.policy.join_services_for_role(address.as_slice(), true));
        runtime_assert(actor.provides("web")); // must fail: lapsed_node_keeps_service
    }

    /// pdd_refute: the contract doesn't let an address through that no join policy pins.
    #[cfg(pdd_refute = "unpinned_address_kept")]
    #[test]
    fn refute_unpinned_address_kept() {
        let ctx = node_policy(false);
        let (cn, address) = ([cn_claim()], [address_claim()]);
        let (claims, asked) = (cn.as_slice(), Some(address.as_slice()));
        proof {
            assert(claims@ =~= seq![cn[0]]);
            assert(asked->0@ =~= seq![address[0]]);
            lemma_node_approval(ctx.spec_policy(), false, cn[0], address[0], asked);
        }
        match ctx.approve_connection(Some(claims), asked) {
            Ok(actor) => runtime_assert(actor.has_attribute_named(key::ZPR_ADDR)), // must fail: unpinned_address_kept
            Err(_) => {}
        }
    }

    /// pdd_refute: the contract doesn't let an unmatched adapter keep a service.
    #[cfg(pdd_refute = "unmatched_service_kept")]
    #[test]
    fn refute_unmatched_service_kept() {
        let ctx = empty_policy();
        proof { lemma_nothing_matches(ctx.spec_policy()); lemma_distinct_keys(); }
        let serving = connected(ROLE_ADAPTER, true);
        proof { assert(hosts(attrs(serving), "web"@)); }
        runtime_assert(matches!(ctx.approve_connected(&serving), Ok(true))); // must fail: unmatched_service_kept
    }

    } // verus!
}
