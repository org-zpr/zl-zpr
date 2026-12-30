//! The crate's one spec module, compiled only by the verifier. It states what the policy decision must be
//! ([right_answer]) and what the proofs assume about code the verifier does not check. Nothing here runs.
//!
//! Each spec of outside code is an assumption, so it has a `// TRUSTED: <why>` comment directly above it. The spec of
//! an outside type or function is declared here once and reused.
//!
//! Text is compared as a sequence of characters, written `text@`.
use crate::actor::{Actor, AttributeError};
use crate::attribute::{Attribute, ROLE_ADAPTER, ROLE_NODE, key};
use crate::compolicy::CPolicy;
use crate::error::EvalError;
use crate::eval::{IPV6_ICMP, TCP, UDP};
use crate::eval_result::{Direction, FinalDeny, Hit, PartialEvalResult, Signal};
use crate::eval_route::RouteResidualEvaluator;
use crate::joinpolicy::JPolicy;
use crate::policy::Policy;
use crate::route::{Route, RoutePredicate};
use std::cmp::Ordering;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::SystemTime;
use vstd::prelude::*;
use vstd::string::to_string_from_display_ensures;
use zpr::packet_info::L3Type;
use zpr::policy_types::{AttrExp, AttrOp, Scope, ScopeFlag};
use zpr::vsapi_types::{CommFlag, PacketDesc, VsapiFiveTuple};

verus! {

// ---- Outside types ----

// TRUSTED: opaque; the proofs read a policy only through `policy_rules` and `vouched_sources`.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExPolicy(Policy);

// TRUSTED: opaque; the proofs read an actor only through `attrs`, `identity_keys` and `cached_addr`.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExActor(Actor);

// TRUSTED: opaque; the proofs read an attribute only through `attr_values`, `attr_expires` and `attr_source`.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExAttribute(Attribute);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExPacketDesc(PacketDesc);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExVsapiFiveTuple(VsapiFiveTuple);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExCommFlag(CommFlag);

// TRUSTED: opaque; no contract mentions it.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExL3Type(L3Type);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExIpAddr(IpAddr);

// TRUSTED: opaque; the proofs only tell whether two addresses are the same.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExIpv4Addr(Ipv4Addr);

// TRUSTED: opaque; the proofs only tell whether two addresses are the same.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExIpv6Addr(Ipv6Addr);

// TRUSTED: opaque; the proofs read a time only through `instant`.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExSystemTime(SystemTime);

// TRUSTED: opaque; the contract says no error is returned.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExEvalError(EvalError);

// TRUSTED: opaque; the contract says this result is never returned.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExRouteResidualEvaluator(RouteResidualEvaluator);

// TRUSTED: opaque; the contract says a hit carries none.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExRoute(Route);

// TRUSTED: opaque; the contract says a hit carries none.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExRoutePredicate(RoutePredicate);

// TRUSTED: opaque; the proofs read a join policy only through `join_conds`, `join_grants` and `join_makes_node`.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExJPolicy(JPolicy);

// TRUSTED: opaque; the proofs only tell an error from a success.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExAttributeError(AttributeError);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExCPolicy(CPolicy);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExAttrExp(AttrExp);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExAttrOp(AttrOp);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExScope(Scope);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExScopeFlag(ScopeFlag);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExDirection(Direction);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExSignal(Signal);

// TRUSTED: mirrors the Rust definition, which the compiler checks field by field.
#[verifier::external_type_specification]
pub struct ExHit(Hit);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExFinalDeny(FinalDeny);

// TRUSTED: mirrors the Rust definition, which the compiler checks variant by variant.
#[verifier::external_type_specification]
pub struct ExPartialEvalResult(PartialEvalResult);

// ---- What the opaque types hold ----

/// The communication rules of a policy, in policy order.
pub uninterp spec fn policy_rules(policy: Policy) -> Seq<CPolicy>;

/// The attribute sources a policy vouches for: the visa service's own and each trusted service it declares.
pub uninterp spec fn vouched_sources(policy: Policy) -> Set<Seq<char>>;

/// The attributes an actor holds, by key.
pub uninterp spec fn attrs(actor: Actor) -> Map<Seq<char>, Attribute>;

/// The values of an attribute.
pub uninterp spec fn attr_values(attr: Attribute) -> Seq<String>;

/// When an attribute expires, on the scale of `instant`.
pub uninterp spec fn attr_expires(attr: Attribute) -> int;

/// The source an attribute came from.
pub uninterp spec fn attr_source(attr: Attribute) -> Seq<char>;

/// The packet's IP protocol number.
#[verifier::opaque]
pub open spec fn protocol(request: PacketDesc) -> u8 {
    request.five_tuple.l4_protocol
}

/// The packet's source port, or its message type for ICMPv6.
#[verifier::opaque]
pub open spec fn source_port(request: PacketDesc) -> u16 {
    request.five_tuple.source_port
}

/// The packet's destination port, or its message code for ICMPv6.
#[verifier::opaque]
pub open spec fn dest_port(request: PacketDesc) -> u16 {
    request.five_tuple.dest_port
}

/// The packet opens a TCP connection, as the requesting node reports it.
#[verifier::opaque]
pub open spec fn opening(request: PacketDesc) -> bool {
    request.opening
}

/// A time as a number of nanoseconds, which grows as time passes.
pub uninterp spec fn instant(time: SystemTime) -> int;

/// The attributes that say how long an actor is authenticated: the device's authority, the user's, and its identity.
pub open spec fn authentication_keys(actor: Actor) -> Seq<Seq<char>> {
    seq![key::DEVICE_AUTHORITY@, key::USER_AUTHORITY@] + identity_keys(actor)
}

/// The attribute keys that conditions name, in order.
pub open spec fn cond_keys(conds: Seq<AttrExp>) -> Seq<Seq<char>> {
    conds.map_values(|cond: AttrExp| cond.key@)
}

/// `soonest` is the soonest expiry among the attributes named in `keys` that the actor holds, with the key of one that
/// expires then. It is None exactly if the actor holds none of them.
pub open spec fn is_soonest(actor: Map<Seq<char>, Attribute>, keys: Seq<Seq<char>>, soonest: Option<(SystemTime, String)>) -> bool {
    match soonest {
        Some((expiry, gate)) => {
            &&& keys.contains(gate@) && actor.contains_key(gate@)
            &&& instant(expiry) == attr_expires(actor[gate@])
            &&& forall|i: int| 0 <= i < keys.len() && actor.contains_key(#[trigger] keys[i])
                ==> instant(expiry) <= attr_expires(actor[keys[i]])
        },
        None => forall|i: int| 0 <= i < keys.len() ==> !actor.contains_key(#[trigger] keys[i]),
    }
}

/// The system clock can read `now` while the program runs. Nothing says when: a proof can't tell a fresh reading from an
/// old one kept in a variable. That each decision reads the clock itself is checked by reading the code.
pub uninterp spec fn clock_read(now: int) -> bool;

/// The attribute's key.
pub uninterp spec fn attr_key(attr: Attribute) -> Seq<char>;

/// The join policies of a policy, in policy order.
pub uninterp spec fn policy_joins(policy: Policy) -> Seq<JPolicy>;

/// The number of the policy's install, its version.
pub uninterp spec fn policy_vinst(policy: Policy) -> u64;

/// The text that identifies an actor holding these attributes, for one with no identity attribute. It depends on all of
/// them. That different actors get different texts is not proven: it is a 64-bit hash, so two could collide.
pub uninterp spec fn fingerprint_text(actor: Map<Seq<char>, Attribute>) -> Seq<char>;

/// The attribute keys the policy treats as identity, the CN first.
pub uninterp spec fn policy_identity_keys(policy: Policy) -> Seq<Seq<char>>;

/// The expressions of a join policy.
pub uninterp spec fn join_conds(join: JPolicy) -> Seq<AttrExp>;

/// The services a join policy grants.
pub uninterp spec fn join_grants(join: JPolicy) -> Seq<String>;

/// The join policy makes the actors that match it nodes.
pub uninterp spec fn join_makes_node(join: JPolicy) -> bool;

/// The keys of the attributes that identify an actor, in order.
pub uninterp spec fn identity_keys(actor: Actor) -> Seq<Seq<char>>;

/// The address the actor keeps beside its attributes.
pub uninterp spec fn cached_addr(actor: Actor) -> Option<IpAddr>;

/// The IP address the text spells, if it is one.
pub uninterp spec fn address_in(text: Seq<char>) -> Option<IpAddr>;

/// The text is an IP address.
pub open spec fn is_address_text(text: Seq<char>) -> bool {
    address_in(text) is Some
}

/// The address the actor keeps beside its attributes is the one its address attribute spells.
pub open spec fn address_agrees(actor: Actor) -> bool {
    cached_addr(actor) == if attrs(actor).contains_key(key::ZPR_ADDR@) {
        address_in(first_text(attrs(actor)[key::ZPR_ADDR@]))
    } else {
        None
    }
}

// ---- Outside functions ----

// TRUSTED: returns the `key` field.
pub assume_specification[ Attribute::get_key ](attr: &Attribute) -> (key: &str)
    ensures key@ == attr_key(*attr);

// TRUSTED: the compiler's derived copy of every field.
pub assume_specification[ <Attribute as Clone>::clone ](attr: &Attribute) -> (copy: Attribute)
    ensures copy == *attr;

// TRUSTED: lists the CN and then the policy's declared keys; the test_policy_identity tests in eval.rs check it.
pub assume_specification<'a>[ Policy::lookup_identity_keys ](policy: &'a Policy) -> (keys: Vec<&'a str>)
    ensures views(keys@) == policy_identity_keys(*policy);

// TRUSTED: returns the `vinst` field.
pub assume_specification[ Policy::get_vinst ](policy: &Policy) -> (vinst: u64)
    ensures vinst == policy_vinst(*policy);

// TRUSTED: every field starts empty.
pub assume_specification[ Actor::new ]() -> (actor: Actor)
    ensures attrs(actor) == Map::<Seq<char>, Attribute>::empty(), identity_keys(actor) == Seq::<Seq<char>>::empty(),
        cached_addr(actor) is None;

// TRUSTED: checks an address or role value, then inserts into the actor's hash map; test_add_attribute_contract in
// actor.rs checks both outcomes.
pub assume_specification[ Actor::add_attribute ](actor: &mut Actor, attr: Attribute) -> (result: Result<(), AttributeError>)
    ensures
        identity_keys(*final(actor)) == identity_keys(*old(actor)),
        result is Ok == acceptable(attr),
        result is Ok ==> attrs(*final(actor)) == attrs(*old(actor)).insert(attr_key(attr), attr),
        result is Err ==> attrs(*final(actor)) == attrs(*old(actor)),
        cached_addr(*final(actor)) == if result is Ok && attr_key(attr) == key::ZPR_ADDR@ {
            address_in(first_text(attr))
        } else {
            cached_addr(*old(actor))
        };

// TRUSTED: replaces one entry of the actor's hash map; test_set_services_contract in actor.rs checks it.
pub assume_specification[ Actor::set_services ](actor: &mut Actor, services: HashSet<String>)
    ensures
        identity_keys(*final(actor)) == identity_keys(*old(actor)),
        cached_addr(*final(actor)) == cached_addr(*old(actor)),
        attrs(*final(actor)).remove(key::SERVICES@) == attrs(*old(actor)).remove(key::SERVICES@),
        attrs(*final(actor)).contains_key(key::SERVICES@) == (exists|s: String| services@.contains(s)),
        forall|text: Seq<char>| #[trigger] hosts(attrs(*final(actor)), text) == set_has_text(services@, text);

// TRUSTED: a lookup, then a push; test_add_identity_key_contract in actor.rs checks both outcomes. Nothing is said about
// a key inserted at another position than the end.
pub assume_specification[ Actor::add_identity_key ](actor: &mut Actor, order: usize, key: &str) -> (result: Result<(), AttributeError>)
    ensures
        attrs(*final(actor)) == attrs(*old(actor)),
        cached_addr(*final(actor)) == cached_addr(*old(actor)),
        result is Ok == attrs(*old(actor)).contains_key(key@),
        result is Ok && order == usize::MAX ==> identity_keys(*final(actor)) == identity_keys(*old(actor)).push(key@);

// TRUSTED: returns the `com_policies` field. That loading keeps every rule, in order, is tested in
// tests/policy_load.rs.
pub assume_specification[ Policy::com_policies ](policy: &Policy) -> (rules: &[CPolicy])
    ensures rules@ == policy_rules(*policy);

// TRUSTED: a comparison and a lookup of the source in a hash map; the tests on undeclared sources in eval.rs check both.
pub assume_specification[ Policy::vouches_for ](policy: &Policy, attr: &Attribute) -> (vouched: bool)
    ensures vouched == vouched_sources(*policy).contains(attr_source(*attr));

// TRUSTED: a lookup in the actor's hash map of attributes.
pub assume_specification<'a>[ Actor::get_attribute ](actor: &'a Actor, key: &str) -> (attr: Option<&'a Attribute>)
    ensures
        attr is Some == attrs(*actor).contains_key(key@),
        attr is Some ==> *attr->0 == attrs(*actor)[key@];

// TRUSTED: returns the `value` field.
pub assume_specification[ Attribute::get_value ](attr: &Attribute) -> (values: &[String])
    ensures values@ == attr_values(*attr);

// TRUSTED: returns the `expires_at` field.
pub assume_specification[ Attribute::get_expires ](attr: &Attribute) -> (expiry: SystemTime)
    ensures instant(expiry) == attr_expires(*attr);

// TRUSTED: the standard library's order of times: earlier is less.
pub assume_specification[ <SystemTime as PartialOrd>::partial_cmp ](a: &SystemTime, b: &SystemTime) -> (order: Option<Ordering>)
    ensures order == Some(
        if instant(*a) < instant(*b) { Ordering::Less }
        else if instant(*a) == instant(*b) { Ordering::Equal }
        else { Ordering::Greater }
    );

// TRUSTED: compares the `expires_at` field with `now`; test_is_expired_at_contract in attribute.rs checks the boundary.
pub assume_specification[ Attribute::is_expired_at ](attr: &Attribute, now: SystemTime) -> (expired: bool)
    ensures expired == (instant(now) > attr_expires(*attr));

// TRUSTED: the standard library's clock. Nothing is assumed about the time it gives.
pub assume_specification[ SystemTime::now ]() -> (now: SystemTime)
    ensures clock_read(instant(now));

// TRUSTED: returns a field.
pub assume_specification[ PacketDesc::protocol ](request: &PacketDesc) -> (number: u8)
    ensures number == protocol(*request);

// TRUSTED: returns a field.
pub assume_specification[ PacketDesc::source_port ](request: &PacketDesc) -> (port: u16)
    ensures port == source_port(*request);

// TRUSTED: returns a field.
pub assume_specification[ PacketDesc::dest_port ](request: &PacketDesc) -> (port: u16)
    ensures port == dest_port(*request);

// TRUSTED: returns a field.
pub assume_specification[ PacketDesc::opening ](request: &PacketDesc) -> (opens: bool)
    ensures opens == opening(*request);

// ---- When a rule matches ----

/// The only protocols the evaluator decides on.
pub open spec fn supported(protocol: u8) -> bool {
    protocol == TCP || protocol == UDP || protocol == IPV6_ICMP
}

/// `text` is one of the values.
pub open spec fn has_text(values: Seq<String>, text: Seq<char>) -> bool {
    exists|i: int| 0 <= i < values.len() && #[trigger] values[i]@ == text
}

/// The actor holds the attribute `key` with exactly the one value `text`.
pub open spec fn holds_only(actor: Map<Seq<char>, Attribute>, key: Seq<char>, text: Seq<char>) -> bool {
    actor.contains_key(key) && attr_values(actor[key]).len() == 1 && attr_values(actor[key])[0]@ == text
}

/// The actor holds the attribute `key` with every one of the values `wanted`.
pub open spec fn holds_all(actor: Map<Seq<char>, Attribute>, key: Seq<char>, wanted: Seq<String>) -> bool {
    actor.contains_key(key)
        && forall|i: int| 0 <= i < wanted.len() ==> has_text(attr_values(actor[key]), #[trigger] wanted[i]@)
}

/// The actor holds the attribute `key` with at least one of the values `unwanted`.
pub open spec fn holds_any(actor: Map<Seq<char>, Attribute>, key: Seq<char>, unwanted: Seq<String>) -> bool {
    actor.contains_key(key)
        && exists|i: int| 0 <= i < unwanted.len() && has_text(attr_values(actor[key]), #[trigger] unwanted[i]@)
}

/// The attribute can't back an allow: it has expired, or the policy doesn't vouch for its source.
pub open spec fn lapsed(attr: Attribute, vouched: Set<Seq<char>>, now: int) -> bool {
    now > attr_expires(attr) || !vouched.contains(attr_source(attr))
}

/// The actor meets the condition at time `now`. A condition that makes no sense (such as `Eq` without exactly one
/// value) fails for an allow and holds for a deny.
pub open spec fn cond_met(
    cond: AttrExp, actor: Map<Seq<char>, Attribute>, vouched: Set<Seq<char>>, now: int, allow: bool,
) -> bool {
    let (key, wanted) = (cond.key@, cond.value@);
    if allow && actor.contains_key(key) && lapsed(actor[key], vouched, now) {
        false
    } else {
        match cond.op {
            AttrOp::Eq => if wanted.len() == 1 { holds_only(actor, key, wanted[0]@) } else { !allow },
            AttrOp::Ne => if wanted.len() == 1 { !holds_only(actor, key, wanted[0]@) } else { !allow },
            AttrOp::Has =>
                if wanted.len() == 0 || (wanted.len() == 1 && wanted[0]@.len() == 0) {
                    actor.contains_key(key)
                } else {
                    holds_all(actor, key, wanted)
                },
            AttrOp::Excludes => if wanted.len() == 0 { !allow } else { !holds_any(actor, key, wanted) },
        }
    }
}

/// The actor meets every condition in the list.
pub open spec fn conds_met(
    conds: Seq<AttrExp>, actor: Map<Seq<char>, Attribute>, vouched: Set<Seq<char>>, now: int, allow: bool,
) -> bool {
    forall|i: int| 0 <= i < conds.len() ==> cond_met(#[trigger] conds[i], actor, vouched, now, allow)
}

/// The packet's ports fit the scope, as a request (`Forward`) or as a reply (`Reverse`).
pub open spec fn scope_fits(scope: Scope, request: PacketDesc, dir: Direction) -> bool {
    &&& scope.protocol == protocol(request)
    &&& if protocol(request) == IPV6_ICMP {
        // The ports hold message types: a request type alone, or a request type and its reply type.
        match (scope.port, scope.port_range) {
            (Some(kind), _) => dir is Forward && source_port(request) == kind,
            (None, Some((asked, answered))) =>
                source_port(request) == if dir is Forward { asked } else { answered },
            (None, None) => false,
        }
    } else {
        let port = if dir is Forward { dest_port(request) } else { source_port(request) };
        match (scope.port, scope.port_range) {
            (Some(only), _) => port == only,
            (None, Some((low, high))) => low <= port <= high,
            (None, None) => false,
        }
    }
    &&& !(protocol(request) == UDP && dir is Reverse && scope.flag == Some(ScopeFlag::UdpOneWay))
}

/// Some scope of the rule fits the packet in direction `dir`.
pub open spec fn some_scope_fits(rule: CPolicy, request: PacketDesc, dir: Direction) -> bool {
    exists|i: int| 0 <= i < rule.scopes@.len() && scope_fits(#[trigger] rule.scopes@[i], request, dir)
}

/// The actor hosts the service.
pub open spec fn hosts(actor: Map<Seq<char>, Attribute>, service: Seq<char>) -> bool {
    actor.contains_key(key::SERVICES@) && has_text(attr_values(actor[key::SERVICES@]), service)
}

/// The packet can be traffic of this rule in direction `dir`, with `server` as the end that hosts the service.
pub open spec fn rule_fits(
    rule: CPolicy, server: Map<Seq<char>, Attribute>, request: PacketDesc, dir: Direction,
) -> bool {
    some_scope_fits(rule, request, dir) && hosts(server, rule.service_id@)
}

/// The client and the server meet all of the rule's conditions.
pub open spec fn parties_match(
    rule: CPolicy, client: Map<Seq<char>, Attribute>, server: Map<Seq<char>, Attribute>, vouched: Set<Seq<char>>,
    now: int,
) -> bool {
    conds_met(rule.client_conds@, client, vouched, now, rule.allow)
        && conds_met(rule.service_conds@, server, vouched, now, rule.allow)
}

/// The direction in which the rule matches the packet, if it does. A request is tried first. A deny is then always
/// tried as a reply too; an allow only if the packet can't be a request and doesn't open a TCP connection.
///
/// A reply is permission for the server to answer the client, not to open a flow to it. An opening TCP packet is
/// therefore never allowed as a reply. A UDP packet doesn't show whether it starts a flow, so it is allowed as one.
/// In both cases the receiving Zode has the last word, and no proof covers that.
pub open spec fn rule_match(
    rule: CPolicy, src: Map<Seq<char>, Attribute>, dst: Map<Seq<char>, Attribute>, request: PacketDesc,
    vouched: Set<Seq<char>>, now: int,
) -> Option<Direction> {
    let forward = rule_fits(rule, dst, request, Direction::Forward);
    if forward && parties_match(rule, src, dst, vouched, now) {
        Some(Direction::Forward)
    } else if (!rule.allow || (!forward && !opening(request))) && rule_fits(rule, src, request, Direction::Reverse)
        && parties_match(rule, dst, src, vouched, now) {
        Some(Direction::Reverse)
    } else {
        None
    }
}

/// The allow (or deny) rules among the first `n` that match the packet, in policy order: each one's index and direction.
pub open spec fn matches_among(
    rules: Seq<CPolicy>, n: nat, allow: bool, src: Map<Seq<char>, Attribute>, dst: Map<Seq<char>, Attribute>,
    request: PacketDesc, vouched: Set<Seq<char>>, now: int,
) -> Seq<(int, Direction)>
    decreases n,
{
    if n == 0 || n > rules.len() {
        Seq::empty()
    } else {
        let earlier = matches_among(rules, (n - 1) as nat, allow, src, dst, request, vouched, now);
        let rule = rules[n - 1];
        match rule_match(rule, src, dst, request, vouched, now) {
            Some(dir) if rule.allow == allow => earlier.push((n - 1, dir)),
            _ => earlier,
        }
    }
}

/// Every allow (or deny) rule that matches: the matches as requests, then the matches as replies, in policy order within
/// each.
pub open spec fn all_matches(
    rules: Seq<CPolicy>, allow: bool, src: Map<Seq<char>, Attribute>, dst: Map<Seq<char>, Attribute>,
    request: PacketDesc, vouched: Set<Seq<char>>, now: int,
) -> Seq<(int, Direction)> {
    let found = matches_among(rules, rules.len(), allow, src, dst, request, vouched, now);
    matched_as(found, Direction::Forward) + matched_as(found, Direction::Reverse)
}

/// The matches in direction `dir`, in the same order.
pub open spec fn matched_as(found: Seq<(int, Direction)>, dir: Direction) -> Seq<(int, Direction)> {
    found.filter(|m: (int, Direction)| m.1 == dir)
}

/// Adding a match adds it to the matches of its own direction and leaves those of the other as they were.
pub proof fn lemma_matched_push(found: Seq<(int, Direction)>, last: (int, Direction), dir: Direction)
    ensures
        matched_as(found.push(last), dir)
            == if last.1 == dir { matched_as(found, dir).push(last) } else { matched_as(found, dir) },
{
    reveal(Seq::filter);
    assert(found.push(last).drop_last() =~= found);
}

/// Each of the matches in direction `dir` has that direction.
pub proof fn lemma_matched_dir(found: Seq<(int, Direction)>, dir: Direction)
    ensures forall|i: int| 0 <= i < matched_as(found, dir).len() ==> (#[trigger] matched_as(found, dir)[i]).1 == dir,
    decreases found.len(),
{
    reveal(Seq::filter);
    if found.len() > 0 {
        lemma_matched_dir(found.drop_last(), dir);
    }
}

/// No allow among the first `n` rules matches an opening packet as a reply.
pub proof fn lemma_opening_is_no_reply(
    rules: Seq<CPolicy>, n: nat, src: Map<Seq<char>, Attribute>, dst: Map<Seq<char>, Attribute>, request: PacketDesc,
    vouched: Set<Seq<char>>, now: int,
)
    requires opening(request),
    ensures matched_as(matches_among(rules, n, true, src, dst, request, vouched, now), Direction::Reverse).len() == 0,
    decreases n,
{
    reveal(Seq::filter);
    if 0 < n <= rules.len() {
        lemma_opening_is_no_reply(rules, (n - 1) as nat, src, dst, request, vouched, now);
        let earlier = matches_among(rules, (n - 1) as nat, true, src, dst, request, vouched, now);
        if let Some(dir) = rule_match(rules[n - 1], src, dst, request, vouched, now) {
            lemma_matched_push(earlier, (n - 1, dir), Direction::Reverse);
        }
    }
}

/// The two signals are both absent, or have the same message and service.
pub open spec fn same_signal(a: Option<Signal>, b: Option<Signal>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.message@ == b.message@ && a.service@ == b.service@,
        _ => false,
    }
}

/// The hit reports the rule at `found.0`, matched in direction `found.1`, with that rule's signal and no route.
pub open spec fn hit_reports(hit: Hit, rules: Seq<CPolicy>, found: (int, Direction)) -> bool {
    &&& hit.match_idx == found.0
    &&& hit.direction == found.1
    &&& same_signal(hit.signal, rules[found.0].signal)
    &&& hit.route_predicate is None
    &&& hit.route is None
}

/// The hits report exactly these matches, in the same order.
pub open spec fn hits_report(hits: Seq<Hit>, rules: Seq<CPolicy>, found: Seq<(int, Direction)>) -> bool {
    hits.len() == found.len()
        && forall|i: int| 0 <= i < hits.len() ==> hit_reports(#[trigger] hits[i], rules, found[i])
}

/// `result` is the right answer for these rules at time `now`: every matching deny if there is one, else every
/// matching allow if there is one, else a denial because nothing matched.
pub open spec fn right_answer(
    result: PartialEvalResult, rules: Seq<CPolicy>, src: Map<Seq<char>, Attribute>, dst: Map<Seq<char>, Attribute>,
    request: PacketDesc, vouched: Set<Seq<char>>, now: int,
) -> bool {
    let denies = all_matches(rules, false, src, dst, request, vouched, now);
    let allows = all_matches(rules, true, src, dst, request, vouched, now);
    if denies.len() > 0 {
        result matches PartialEvalResult::Deny(FinalDeny::Deny(hits)) && hits_report(hits@, rules, denies)
    } else if allows.len() > 0 {
        result matches PartialEvalResult::AllowWithoutRoute(hits) && hits_report(hits@, rules, allows)
    } else {
        result matches PartialEvalResult::Deny(FinalDeny::NoMatch(_))
    }
}

// ---- When a join policy matches ----

/// What each reference points to.
pub open spec fn derefs(joins: Seq<&JPolicy>) -> Seq<JPolicy> {
    joins.map_values(|join: &JPolicy| *join)
}

/// The text of each value.
pub open spec fn texts(values: Seq<String>) -> Seq<Seq<char>> {
    values.map_values(|value: String| value@)
}

/// The text of each value.
pub open spec fn views(values: Seq<&str>) -> Seq<Seq<char>> {
    values.map_values(|value: &str| value@)
}

/// The two lists hold the same values, each equally often, in any order.
pub open spec fn same_texts(a: Seq<String>, b: Seq<String>) -> bool {
    texts(a).to_multiset() == texts(b).to_multiset()
}

/// The values mean "any value": there are none, or only one empty string.
pub open spec fn no_value(values: Seq<String>) -> bool {
    values.len() == 0 || (values.len() == 1 && values[0]@.len() == 0)
}

/// The values of an attribute with the condition's key fit the condition.
pub open spec fn join_value_fits(cond: AttrExp, attr: Attribute) -> bool {
    let (wanted, held) = (cond.value@, attr_values(attr));
    match cond.op {
        AttrOp::Eq => same_texts(wanted, held),
        AttrOp::Ne => !same_texts(wanted, held),
        AttrOp::Has => no_value(wanted)
            || forall|i: int| 0 <= i < wanted.len() ==> has_text(held, #[trigger] wanted[i]@),
        AttrOp::Excludes => !no_value(wanted)
            && !exists|i: int| 0 <= i < wanted.len() && has_text(held, #[trigger] wanted[i]@),
    }
}

/// The claims meet the condition. Every claim with its key must be current, vouched for, and fit. With no such claim,
/// only `Excludes` without a value is met.
pub open spec fn join_cond_met(cond: AttrExp, claims: Set<Attribute>, vouched: Set<Seq<char>>, now: int) -> bool {
    &&& forall|a: Attribute| #[trigger] claims.contains(a) && attr_key(a) == cond.key@ ==>
        !lapsed(a, vouched, now) && join_value_fits(cond, a)
    &&& (exists|a: Attribute| #[trigger] claims.contains(a) && attr_key(a) == cond.key@)
        || (cond.op is Excludes && no_value(cond.value@))
}

/// The claims meet all conditions of the join policy.
pub open spec fn join_met(join: JPolicy, claims: Set<Attribute>, vouched: Set<Seq<char>>, now: int) -> bool {
    forall|i: int| 0 <= i < join_conds(join).len() ==> join_cond_met(#[trigger] join_conds(join)[i], claims, vouched, now)
}

/// The join policies the claims match, in policy order.
pub open spec fn joins_matched(
    joins: Seq<JPolicy>, claims: Set<Attribute>, vouched: Set<Seq<char>>, now: int,
) -> Seq<JPolicy> {
    joins.filter(|join: JPolicy| join_met(join, claims, vouched, now))
}

// ---- What the matching join policies give ----

/// One of the join policies makes a node.
pub open spec fn some_makes_node(joins: Seq<JPolicy>) -> bool {
    exists|i: int| 0 <= i < joins.len() && join_makes_node(#[trigger] joins[i])
}

/// One of the join policies grants the service.
pub open spec fn some_grants(joins: Seq<JPolicy>, service: Seq<char>) -> bool {
    exists|i: int| 0 <= i < joins.len() && has_text(join_grants(#[trigger] joins[i]), service)
}

/// The set holds the text.
pub open spec fn set_has_text(set: Set<String>, text: Seq<char>) -> bool {
    exists|s: String| #[trigger] set.contains(s) && s@ == text
}

/// The set holds exactly the services that the join policies grant.
pub open spec fn grants_exactly(services: Set<String>, joins: Seq<JPolicy>) -> bool {
    forall|text: Seq<char>| #[trigger] set_has_text(services, text) == some_grants(joins, text)
}

/// The condition admits only the addresses it names: `zpr.addr Eq` with values, none of them empty.
pub open spec fn pins_address(cond: AttrExp) -> bool {
    cond.key@ == key::ZPR_ADDR@ && cond.op is Eq && cond.value@.len() > 0
        && forall|i: int| 0 <= i < cond.value@.len() ==> (#[trigger] cond.value@[i])@.len() > 0
}

/// One of the join policy's conditions pins the address.
pub open spec fn join_pins_address(join: JPolicy) -> bool {
    exists|i: int| 0 <= i < join_conds(join).len() && pins_address(#[trigger] join_conds(join)[i])
}

/// One of the join policies pins the address.
pub open spec fn some_pins_address(joins: Seq<JPolicy>) -> bool {
    exists|i: int| 0 <= i < joins.len() && join_pins_address(#[trigger] joins[i])
}

// ---- Approving a connection ----

/// The address claims among `claims`.
pub open spec fn addresses_among(claims: Seq<Attribute>) -> Seq<Attribute> {
    claims.filter(|a: Attribute| attr_key(a) == key::ZPR_ADDR@)
}

/// The address claims among those a peer only asserts. Its other claims are never used.
pub open spec fn asked_addresses(claims: Option<&[Attribute]>) -> Seq<Attribute> {
    match claims {
        Some(claims) => addresses_among(claims@),
        None => Seq::empty(),
    }
}

/// The text of the attribute's first value, or no text if it has none.
pub open spec fn first_text(attr: Attribute) -> Seq<char> {
    if attr_values(attr).len() > 0 { attr_values(attr)[0]@ } else { Seq::empty() }
}

/// The attribute has exactly the one value `text`.
pub open spec fn is_only_value(attr: Attribute, text: Seq<char>) -> bool {
    attr_values(attr).len() == 1 && attr_values(attr)[0]@ == text
}

/// The text is the number as `to_string` writes it.
pub open spec fn is_number_text(number: u64, text: Seq<char>) -> bool {
    exists|s: String| #[trigger] to_string_from_display_ensures::<u64>(&number, s) && s@ == text
}

/// An actor can hold the attribute: an address must be one, and a role must be node or adapter.
pub open spec fn acceptable(attr: Attribute) -> bool {
    &&& attr_key(attr) == key::ZPR_ADDR@ ==> is_address_text(first_text(attr))
    &&& attr_key(attr) == key::ROLE@ ==> first_text(attr) == ROLE_NODE@ || first_text(attr) == ROLE_ADAPTER@
}

/// The attributes the claims put on an actor, by key: the last acceptable claim of each key.
pub open spec fn committed(claims: Seq<Attribute>) -> Map<Seq<char>, Attribute>
    decreases claims.len(),
{
    if claims.len() == 0 {
        Map::empty()
    } else if acceptable(claims.last()) {
        committed(claims.drop_last()).insert(attr_key(claims.last()), claims.last())
    } else {
        committed(claims.drop_last())
    }
}

/// The CN of an actor that holds `held`: the first value of its CN attribute.
pub open spec fn actor_cn(held: Map<Seq<char>, Attribute>) -> Option<Seq<char>> {
    if held.contains_key(key::CN@) && attr_values(held[key::CN@]).len() > 0 {
        Some(attr_values(held[key::CN@])[0]@)
    } else {
        None
    }
}

/// The actor has the node role.
pub open spec fn is_node_actor(actor: Map<Seq<char>, Attribute>) -> bool {
    actor.contains_key(key::ROLE@) && first_text(actor[key::ROLE@]) == ROLE_NODE@
}

/// `actor` is the right actor for these authenticated claims and asked-for addresses at time `now`.
pub open spec fn rightly_approved(
    actor: Actor, policy: Policy, claims: Seq<Attribute>, asked: Seq<Attribute>, now: int,
) -> bool {
    let matched = joins_matched(policy_joins(policy), (claims + asked).to_set(), vouched_sources(policy), now);
    let held = attrs(actor);
    // An asked-for address counts only if a matching join policy pins the address.
    let from_claims = committed(if some_pins_address(matched) { claims + asked } else { claims });
    let known = policy_identity_keys(policy).filter(
        |k: Seq<char>| held.contains_key(k) && (k != key::ACTOR_HASH@ || from_claims.contains_key(k)));
    let hashed = known.len() == 0 && !held.contains_key(key::ZPR_ADDR@);
    // It is a node exactly if a matching join policy makes one, and an adapter otherwise.
    &&& held.contains_key(key::ROLE@)
    &&& first_text(held[key::ROLE@]) == if some_makes_node(matched) { ROLE_NODE@ } else { ROLE_ADAPTER@ }
    // It provides exactly the services the matching join policies grant.
    &&& forall|service: Seq<char>| #[trigger] hosts(held, service) == some_grants(matched, service)
    // It records the version of this policy.
    &&& held.contains_key(key::VINST@)
    &&& attr_values(held[key::VINST@]).len() == 1
    &&& is_number_text(policy_vinst(policy), attr_values(held[key::VINST@])[0]@)
    // Every other attribute is one of its claims, and none of them is missing.
    &&& forall|k: Seq<char>| k != key::ROLE@ && k != key::SERVICES@ && k != key::VINST@
        && !(hashed && k == key::ACTOR_HASH@) ==> {
        &&& #[trigger] held.contains_key(k) == from_claims.contains_key(k)
        &&& held.contains_key(k) ==> held[k] == from_claims[k]
    }
    // A hash that identifies it is that of everything else it holds, and of the hash it claimed, if it claimed one.
    &&& hashed ==> held.contains_key(key::ACTOR_HASH@) && is_only_value(held[key::ACTOR_HASH@], fingerprint_text(
        if from_claims.contains_key(key::ACTOR_HASH@) {
            held.insert(key::ACTOR_HASH@, from_claims[key::ACTOR_HASH@])
        } else {
            held.remove(key::ACTOR_HASH@)
        },
    ))
    // It is identified by the policy's identity keys it holds, else by its address, else by a hash. Never by nothing.
    &&& identity_keys(actor).len() > 0
    &&& forall|i: int| 0 <= i < identity_keys(actor).len() ==> held.contains_key(#[trigger] identity_keys(actor)[i])
    &&& identity_keys(actor) == if known.len() > 0 {
        known
    } else if hashed {
        seq![key::ACTOR_HASH@]
    } else {
        seq![key::ZPR_ADDR@]
    }
}

/// The attributes that no earlier policy decision stamped on the actor.
pub open spec fn unstamped(actor: Map<Seq<char>, Attribute>) -> Map<Seq<char>, Attribute> {
    actor.remove(key::ROLE@).remove(key::SERVICES@).remove(key::VINST@).remove(key::CONFIG_ID@)
}

/// Policy still gives the connected actor its role and every service it provides.
pub open spec fn still_approved(actor: Map<Seq<char>, Attribute>, policy: Policy, now: int) -> bool {
    let matched = joins_matched(policy_joins(policy), unstamped(actor).values(), vouched_sources(policy), now);
    &&& is_node_actor(actor) == some_makes_node(matched)
    &&& forall|service: Seq<char>| #[trigger] hosts(actor, service) ==> some_grants(matched, service)
}

// ---- Lemmas ----

/// Filtering one more element appends it or leaves the result as it was.
pub proof fn lemma_filter_step<A>(all: Seq<A>, i: int, keep: spec_fn(A) -> bool)
    requires 0 <= i < all.len(),
    ensures
        all.take(i + 1).filter(keep)
            == if keep(all[i]) { all.take(i).filter(keep).push(all[i]) } else { all.take(i).filter(keep) },
{
    assert(all.take(i + 1).drop_last() =~= all.take(i));
    reveal(Seq::filter);
}

/// [lemma_filter_step] for the matching join policies.
pub proof fn lemma_joins_matched_step(
    joins: Seq<JPolicy>, i: int, claims: Set<Attribute>, vouched: Set<Seq<char>>, now: int,
)
    requires 0 <= i < joins.len(),
    ensures
        joins_matched(joins.take(i + 1), claims, vouched, now)
            == if join_met(joins[i], claims, vouched, now) {
                joins_matched(joins.take(i), claims, vouched, now).push(joins[i])
            } else {
                joins_matched(joins.take(i), claims, vouched, now)
            },
{
    lemma_filter_step(joins, i, |join: JPolicy| join_met(join, claims, vouched, now));
}

/// The texts of a list with one more value.
pub proof fn lemma_push_has_text(values: Seq<String>, last: String, text: Seq<char>)
    ensures has_text(values.push(last), text) == (has_text(values, text) || last@ == text),
{
    let all = values.push(last);
    assert(all[values.len() as int] == last);
    if has_text(values, text) {
        let i = choose|i: int| 0 <= i < values.len() && #[trigger] values[i]@ == text;
        assert(all[i]@ == text);
    }
    if has_text(all, text) && last@ != text {
        let i = choose|i: int| 0 <= i < all.len() && #[trigger] all[i]@ == text;
        assert(values[i]@ == text);
    }
}

/// The texts of a set after inserting `s`: it is added, or the set already held an equal text and stays as it was.
pub proof fn lemma_insert_has_text(before: Set<String>, after: Set<String>, s: String, text: Seq<char>)
    requires after == before.insert(s) || (after == before && set_has_text(before, s@)),
    ensures set_has_text(after, text) == (set_has_text(before, text) || s@ == text),
{
    if set_has_text(before, text) {
        let held = choose|held: String| #[trigger] before.contains(held) && held@ == text;
        assert(after.contains(held));
    }
    if after == before.insert(s) {
        assert(after.contains(s));
    }
}

/// The services of one more join policy.
pub proof fn lemma_push_grants(joins: Seq<JPolicy>, last: JPolicy, text: Seq<char>)
    ensures some_grants(joins.push(last), text) == (some_grants(joins, text) || has_text(join_grants(last), text)),
{
    let all = joins.push(last);
    assert(all[joins.len() as int] == last);
    if some_grants(joins, text) {
        let i = choose|i: int| 0 <= i < joins.len() && has_text(join_grants(#[trigger] joins[i]), text);
        assert(all[i] == joins[i]);
    }
    if some_grants(all, text) && !has_text(join_grants(last), text) {
        let i = choose|i: int| 0 <= i < all.len() && has_text(join_grants(#[trigger] all[i]), text);
        assert(joins[i] == all[i]);
    }
}

/// An empty sequence holds nothing.
pub proof fn lemma_nothing_in_empty<A>(all: Seq<A>)
    requires all.len() == 0,
    ensures all.to_multiset() =~= vstd::multiset::Multiset::<A>::empty(),
{
    all.to_multiset_ensures();
    assert forall|a: A| all.to_multiset().count(a) == 0 by { assert(!all.contains(a)); }
}

/// What a filter keeps passes the filter.
pub proof fn lemma_known_held<A>(all: Seq<A>, keep: spec_fn(A) -> bool)
    ensures forall|i: int| 0 <= i < all.filter(keep).len() ==> keep(#[trigger] all.filter(keep)[i]),
{
    assert forall|i: int| 0 <= i < all.filter(keep).len() implies keep(#[trigger] all.filter(keep)[i]) by {
        all.lemma_filter_pred(keep, i);
    }
}

/// The texts of one more value.
pub proof fn lemma_take_text(values: Seq<String>, i: int)
    requires 0 <= i < values.len(),
    ensures
        texts(values.take(i + 1)).to_multiset() =~= texts(values.take(i)).to_multiset().insert(values[i]@),
{
    assert(texts(values.take(i + 1)) =~= texts(values.take(i)).push(values[i]@));
    texts(values.take(i)).to_multiset_ensures();
}

/// If wanted value `i` is not among the held ones left after crossing off those before it, the lists differ.
pub proof fn lemma_value_missing(wanted: Seq<String>, held: Seq<String>, left: Seq<Seq<char>>, i: int)
    requires
        0 <= i < wanted.len(),
        left.to_multiset().add(texts(wanted.take(i)).to_multiset()) =~= texts(held).to_multiset(),
        forall|j: int| 0 <= j < left.len() ==> #[trigger] left[j] != wanted[i]@,
    ensures !same_texts(wanted, held),
{
    let text = wanted[i]@;
    left.to_multiset_ensures();
    assert(!left.contains(text));
    assert(left.to_multiset().count(text) == 0);
    lemma_take_text(wanted, i);
    let (first, rest) = (texts(wanted.take(i + 1)), texts(wanted.skip(i + 1)));
    assert(texts(wanted) =~= first + rest);
    vstd::seq_lib::lemma_multiset_commutative(first, rest);
    assert(texts(wanted).to_multiset().count(text) >= first.to_multiset().count(text));
}

/// An address the peer only asked for reaches the actor only if a matching join policy names exactly it: the policy
/// has an `Eq` condition on the address with the same values.
pub proof fn lemma_asked_address_is_pinned(
    actor: Actor, policy: Policy, claims: Seq<Attribute>, asked: Seq<Attribute>, now: int,
)
    requires
        rightly_approved(actor, policy, claims, asked, now),
        attrs(actor).contains_key(key::ZPR_ADDR@),
        !claims.contains(attrs(actor)[key::ZPR_ADDR@]),
    ensures
        exists|join: JPolicy, i: int| policy_joins(policy).contains(join) && 0 <= i < join_conds(join).len()
            && pins_address(#[trigger] join_conds(join)[i])
            && same_texts(join_conds(join)[i].value@, attr_values(attrs(actor)[key::ZPR_ADDR@])),
{
    lemma_distinct_keys();
    let address = attrs(actor)[key::ZPR_ADDR@];
    let all = claims + asked;
    let matched = joins_matched(policy_joins(policy), all.to_set(), vouched_sources(policy), now);
    let used = if some_pins_address(matched) { all } else { claims };
    lemma_committed_from(used, key::ZPR_ADDR@);
    assert(all.to_set().contains(address));
    let j = choose|j: int| 0 <= j < matched.len() && join_pins_address(#[trigger] matched[j]);
    let join = matched[j];
    let i = choose|i: int| 0 <= i < join_conds(join).len() && pins_address(#[trigger] join_conds(join)[i]);
    let meets = |join: JPolicy| join_met(join, all.to_set(), vouched_sources(policy), now);
    policy_joins(policy).lemma_filter_contains_rev(meets, join);
    policy_joins(policy).lemma_filter_pred(meets, j);
    assert(join_met(join, all.to_set(), vouched_sources(policy), now));
    assert(join_cond_met(join_conds(join)[i], all.to_set(), vouched_sources(policy), now));
}

/// An acceptable claim commits an attribute under its key.
pub proof fn lemma_committed_has(claims: Seq<Attribute>, claim: Attribute)
    requires claims.contains(claim), acceptable(claim),
    ensures committed(claims).contains_key(attr_key(claim)),
    decreases claims.len(),
{
    if claims.last() != claim {
        let i = choose|i: int| 0 <= i < claims.len() && claims[i] == claim;
        assert(claims.drop_last()[i] == claim);
        lemma_committed_has(claims.drop_last(), claim);
    }
}

/// A committed attribute is one of the claims, under its own key.
pub proof fn lemma_committed_from(claims: Seq<Attribute>, k: Seq<char>)
    requires committed(claims).contains_key(k),
    ensures
        claims.contains(committed(claims)[k]), attr_key(committed(claims)[k]) == k,
        acceptable(committed(claims)[k]),
    decreases claims.len(),
{
    if acceptable(claims.last()) && attr_key(claims.last()) == k {
        assert(claims[claims.len() - 1] == claims.last());
    } else {
        lemma_committed_from(claims.drop_last(), k);
        let i = choose|i: int| 0 <= i < claims.len() - 1 && claims.drop_last()[i] == committed(claims)[k];
        assert(claims[i] == committed(claims)[k]);
    }
}

/// The keys that approval writes, and the address, are all different.
pub proof fn lemma_distinct_keys()
    ensures
        key::ROLE@ != key::SERVICES@, key::ROLE@ != key::VINST@, key::SERVICES@ != key::VINST@,
        key::ZPR_ADDR@ != key::ROLE@, key::ZPR_ADDR@ != key::SERVICES@, key::ZPR_ADDR@ != key::VINST@,
        key::ACTOR_HASH@ != key::ROLE@, key::ACTOR_HASH@ != key::SERVICES@, key::ACTOR_HASH@ != key::VINST@,
        key::ACTOR_HASH@ != key::ZPR_ADDR@, ROLE_NODE@ != ROLE_ADAPTER@,
{
    reveal_strlit("zpr.role");
    reveal_strlit("zpr.services");
    reveal_strlit("zpr.vinst");
    reveal_strlit("zpr.addr");
    reveal_strlit("zpr.actor_hash");
    reveal_strlit("node");
    reveal_strlit("adapter");
    assert(key::ROLE@[4] == 'r');
    assert(key::ZPR_ADDR@[4] == 'a');
}

} // verus!
