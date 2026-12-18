//! What an actor's attributes grant: the services it provides follow the
//! attributes it holds ([restamp_services]), and which trusted services it
//! holds attributes from ([holds_attributes_from]).
//!
//! Attributes are refreshed by the housekeeper (`crate::attr_refresh`), and
//! written by the refresh-result operation (`crate::journal::refresh`).

use std::collections::HashSet;

use libeval::actor::Actor;
use libeval::attribute::{Attribute, key};
use libeval::policy::Policy;

use tracing::debug;

use crate::logging::targets::VREQ;

/// Recompute the services the actor provides ([key::SERVICES]) from its current
/// attributes, from the join policies they match as at connect, so a service hosted
/// by attribute follows that attribute (zipline#181). Without this, an actor that gains
/// the hosting attribute provides nothing until it reconnects, and one that loses it
/// keeps providing the service. A refresh result runs it on the actor it writes
/// (`journal::refresh`).
///
/// The actor's role is fixed at connect, so only the services connect would grant an
/// actor of that role count ([Policy::join_services_for_role]): an adapter never picks
/// up a node-only service here (Codex P1 on PR #50).
///
/// A policy install runs it too, for each connected node (`journal::install`): an
/// install that changes no attribute can still change the services a node is
/// granted, and it judges nodes on their services under the new policy
/// (zl-zipline#273).
///
/// The policy-stamped keys are left out of the claims matched, as reauthorize does. An
/// expired attribute grants nothing, so the services it granted are dropped:
/// fail-closed.
///
/// Returns true if the actor's services changed.
pub(crate) fn restamp_services(policy: &Policy, actor: &mut Actor) -> bool {
    let claims: Vec<Attribute> = actor
        .attrs_iter()
        .filter(|a| !key::POLICY_STAMPED.contains(&a.get_key()))
        .cloned()
        .collect();
    let services = policy.join_services_for_role(&claims, actor.is_node());
    let current: HashSet<String> = actor.services_iter().map(str::to_string).collect();
    if services == current {
        return false;
    }
    debug!(
        target: VREQ,
        "actor {:?} services change: {current:?} -> {services:?}",
        actor.get_zpr_addr()
    );
    actor.set_services(services);
    true
}

/// Whether `actor` holds an attribute the trusted service `source` vouched for.
pub(crate) fn holds_attributes_from(actor: &Actor, source: &str) -> bool {
    actor.attrs_iter().any(|a| a.get_source() == source)
}
