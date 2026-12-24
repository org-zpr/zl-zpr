use serde::{Deserialize, Serialize};
use std::fmt;

use crate::eval_route::RouteResidualEvaluator;
use crate::route::{Route, RoutePredicate};

/// The result of an initial evaluation of policy against a communicating pair of
/// actors and a description of the packet.  This may need further route-based
/// evaluation to determine if the communication is allowed or denied.
#[derive(Debug)]
pub enum PartialEvalResult {
    /// Denied no matter what route, can proceed without further eval.
    Deny(FinalDeny),

    /// Allowed no matter what route, can proceed without further eval. The hits as
    /// requests come first, then those as replies, in policy order within each.
    AllowWithoutRoute(Vec<Hit>),

    /// Needs further evaluation.
    NeedsRoute(RouteResidualEvaluator),
}

/// The FINAL result of evaluating policy against a communicating pair of actors
/// over a route.
///
/// Note that this does not select a winner when where are multiple
/// policy hits.  The hits are returned in the order of the partial result:
/// requests first, then replies, in policy order within each.
#[derive(Debug)]
pub enum FinalEvalResult {
    /// All matching allow permissions are returned.
    Allow(Vec<Hit>),

    /// Takes an explanatory string.
    NoMatch(String),

    /// All matching deny permissions are returned.
    Deny(Vec<Hit>),
}

/// A decision to deny based on policy.
/// Either no policy matched at all, or a deny policy matched.
/// Routes do not matter, this is a final decision.
#[derive(Debug)]
pub enum FinalDeny {
    /// No policy matched at all, provides an explanatory string.
    NoMatch(String),

    /// Policy matched but it was a deny.
    Deny(Vec<Hit>),
}

#[derive(Debug, Clone, Serialize)]
#[allow(dead_code)]
pub struct Signal {
    pub message: String,
    pub service: String,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Direction {
    /// A request: the packet goes from the client to the service.
    Forward,

    /// A reply: the packet goes from the service to the client. It is permission
    /// for the server to answer the client, not to open a flow to it. The evaluator
    /// refuses a packet that opens a TCP connection; a UDP packet doesn't show
    /// whether it starts a flow, so it is allowed as a reply. In both cases the
    /// receiving Zode has the last word.
    Reverse,
}

/// A "hit" is a single matching permission or deny line in policy
/// that matches against the actors and packet description.
#[derive(Debug, Serialize)]
#[allow(dead_code)]
pub struct Hit {
    /// Index into the policies for the matching policy.
    /// Caller can use this to find the ZPL line and the conditions.
    pub match_idx: usize,

    /// If 'Forward' then this the Hit was on the "forward" client->service direction.
    pub direction: Direction,

    /// If there is a signal attached to this permission it is returned here.
    pub signal: Option<Signal>,

    /// If the hit includes a route constraint, it is returned here.
    /// Only used/valid in partial results (from pass 1).
    pub route_predicate: Option<RoutePredicate>,

    /// If this was evaluated over a route it is returned here.
    pub route: Option<Route>,
}

impl Hit {
    /// Create Hit without a signal and without a route.
    pub fn new_no_signal(index: usize, direction: Direction) -> Self {
        Hit {
            match_idx: index,
            direction,
            signal: None,
            route_predicate: None,
            route: None,
        }
    }

    /// Create Hit with a signal and without a route.
    pub fn new_with_signal(index: usize, direction: Direction, signal: Signal) -> Self {
        Hit {
            match_idx: index,
            direction,
            signal: Some(signal),
            route_predicate: None,
            route: None,
        }
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Direction::Forward => write!(f, "FWD"),
            Direction::Reverse => write!(f, "REV"),
        }
    }
}
