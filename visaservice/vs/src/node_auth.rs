//! The authentication revocations and re-authentication requests each node
//! is to be sent (`docs/VS_CONTROL_JOURNAL.md`, "Messages to nodes: desired
//! state and delivery"; org-zpr/zl-zipline#359).
//!
//! An operation that wants a node to drop an actor's authentication (the
//! denylist's add, for an adapter docked at a node that stays) or to ask its
//! actors to re-authenticate (a policy install) records it here, and nudges
//! the node's VSS worker. The worker sends what is pending at every push and
//! heartbeat until the node acks it ([crate::vss_worker]). The node answers
//! for each address it knows and skips the others (contract K1), so an
//! answered request is acked as a whole: sending it again would get the same
//! answer.
//!
//! Each entry carries a stamp, so an ack removes only what was sent: an
//! actor asked for again while the first request was in flight stays
//! pending, and is sent again.
//!
//! In memory only. A node's entries go when its VS-API session ends or it
//! starts afresh, since the node's authentications go with it. A restart
//! loses them: a pending revocation lost that way leaves the node a session
//! for an actor the visa service does not know, which gets no visa and no
//! renewal; a lost re-authentication request is asked again by the
//! housekeeper while the actor owes it ([crate::auth_sweep]).

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Mutex;

/// What a node is asked to do for an actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthRequest {
    /// Drop the actor's authentication (`revokeAuthentication`).
    Revoke,
    /// Start the actor's re-authentication (`requestAuthentication`).
    Reauthenticate,
}

/// The entries of one kind pending for one node, as sent: each actor with
/// the stamp it was recorded under. Hand it back to [AuthRequests::acked].
pub type Pending = Vec<(IpAddr, u64)>;

/// The pending authentication requests of every node. One per visa service,
/// in the [crate::assembly::Assembly] as `auth_requests`.
#[derive(Default)]
pub struct AuthRequests {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    /// The stamp of the last entry recorded.
    stamp: u64,
    /// `(node, kind)` to each pending actor and its stamp.
    pending: HashMap<(IpAddr, AuthRequest), BTreeMap<IpAddr, u64>>,
}

impl AuthRequests {
    /// Record that `node` is to be sent `kind` for each of `actors`. An actor
    /// already pending is stamped again, so an ack of a request sent before
    /// this one does not remove it.
    pub fn add(&self, kind: AuthRequest, node: IpAddr, actors: &[IpAddr]) {
        if actors.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        inner.stamp += 1;
        let stamp = inner.stamp;
        let pending = inner.pending.entry((node, kind)).or_default();
        for actor in actors {
            pending.insert(*actor, stamp);
        }
    }

    /// Record that `node` is to be sent `kind` for each of `actors` not
    /// already pending, which keep their stamps, so a request in flight is
    /// not sent again for them. Returns whether any was recorded.
    pub fn add_missing(&self, kind: AuthRequest, node: IpAddr, actors: &[IpAddr]) -> bool {
        let mut inner = self.inner.lock().unwrap();
        inner.stamp += 1;
        let stamp = inner.stamp;
        let pending = inner.pending.entry((node, kind)).or_default();
        let mut added = false;
        for actor in actors {
            if !pending.contains_key(actor) {
                pending.insert(*actor, stamp);
                added = true;
            }
        }
        if pending.is_empty() {
            inner.pending.remove(&(node, kind));
        }
        added
    }

    /// What `node` is to be sent of `kind` now, in address order.
    pub fn pending(&self, kind: AuthRequest, node: &IpAddr) -> Pending {
        let inner = self.inner.lock().unwrap();
        inner
            .pending
            .get(&(*node, kind))
            .map(|pending| pending.iter().map(|(a, s)| (*a, *s)).collect())
            .unwrap_or_default()
    }

    /// Whether `entry`, as [Self::pending] returned it, is still pending for
    /// `node` under its stamp: not acked, and not recorded again since.
    pub fn is_pending(&self, kind: AuthRequest, node: &IpAddr, entry: &(IpAddr, u64)) -> bool {
        let inner = self.inner.lock().unwrap();
        inner
            .pending
            .get(&(*node, kind))
            .and_then(|pending| pending.get(&entry.0))
            == Some(&entry.1)
    }

    /// `node` acked `sent`, entries [Self::pending] returned: remove each of
    /// its entries that was not recorded again since, if `counts` (asked
    /// under this store's lock) says the ack still counts: it came from the
    /// VSS that serves the node now.
    pub fn acked(
        &self,
        kind: AuthRequest,
        node: &IpAddr,
        sent: &[(IpAddr, u64)],
        counts: impl FnOnce() -> bool,
    ) {
        let mut inner = self.inner.lock().unwrap();
        if !counts() {
            return;
        }
        let Some(pending) = inner.pending.get_mut(&(*node, kind)) else {
            return;
        };
        for (actor, stamp) in sent {
            if pending.get(actor) == Some(stamp) {
                pending.remove(actor);
            }
        }
        if pending.is_empty() {
            inner.pending.remove(&(*node, kind));
        }
    }

    /// Forget everything pending for `node`: its session ended, or it
    /// started afresh, and its authentications went with it.
    pub fn forget(&self, node: &IpAddr) {
        let mut inner = self.inner.lock().unwrap();
        inner
            .pending
            .retain(|(pending_for, _), _| pending_for != node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// An ack removes what was sent, and nothing else: an actor recorded
    /// again while the request was in flight stays pending.
    #[test]
    fn test_an_ack_removes_only_what_was_sent() {
        let requests = AuthRequests::default();
        let (node, x, y) = (ip("fd5a::1"), ip("fd5a::2"), ip("fd5a::3"));
        requests.add(AuthRequest::Revoke, node, &[x, y]);
        let sent = requests.pending(AuthRequest::Revoke, &node);
        assert_eq!(sent.iter().map(|(a, _)| *a).collect::<Vec<_>>(), [x, y]);

        requests.add(AuthRequest::Revoke, node, &[y]);
        requests.acked(AuthRequest::Revoke, &node, &sent, || true);
        let left = requests.pending(AuthRequest::Revoke, &node);
        assert_eq!(left.iter().map(|(a, _)| *a).collect::<Vec<_>>(), [y]);

        requests.acked(AuthRequest::Revoke, &node, &left, || true);
        assert!(requests.pending(AuthRequest::Revoke, &node).is_empty());
    }

    /// An ack that does not count (from a VSS a later registration
    /// replaced) removes nothing.
    #[test]
    fn test_an_ack_that_does_not_count_removes_nothing() {
        let requests = AuthRequests::default();
        let (node, x) = (ip("fd5a::1"), ip("fd5a::2"));
        requests.add(AuthRequest::Reauthenticate, node, &[x]);
        let sent = requests.pending(AuthRequest::Reauthenticate, &node);
        requests.acked(AuthRequest::Reauthenticate, &node, &sent, || false);
        assert_eq!(requests.pending(AuthRequest::Reauthenticate, &node), sent);
    }

    /// The kinds and the nodes are kept apart, and forgetting a node drops
    /// both of its kinds and no other node's.
    #[test]
    fn test_forget_drops_one_nodes_requests() {
        let requests = AuthRequests::default();
        let (a, b, x) = (ip("fd5a::a"), ip("fd5a::b"), ip("fd5a::2"));
        requests.add(AuthRequest::Revoke, a, &[x]);
        requests.add(AuthRequest::Reauthenticate, a, &[a]);
        requests.add(AuthRequest::Reauthenticate, b, &[b]);
        assert_eq!(requests.pending(AuthRequest::Revoke, &b), Vec::new());

        requests.forget(&a);
        assert!(requests.pending(AuthRequest::Revoke, &a).is_empty());
        assert!(requests.pending(AuthRequest::Reauthenticate, &a).is_empty());
        assert_eq!(requests.pending(AuthRequest::Reauthenticate, &b).len(), 1);
    }

    /// Adding what is missing leaves an entry already pending as it was, so
    /// an ack of the request in flight still removes it.
    #[test]
    fn test_add_missing_keeps_a_pending_entrys_stamp() {
        let requests = AuthRequests::default();
        let (node, x, y) = (ip("fd5a::1"), ip("fd5a::2"), ip("fd5a::3"));
        requests.add(AuthRequest::Reauthenticate, node, &[x]);
        let sent = requests.pending(AuthRequest::Reauthenticate, &node);

        assert!(!requests.add_missing(AuthRequest::Reauthenticate, node, &[x]));
        assert!(requests.add_missing(AuthRequest::Reauthenticate, node, &[x, y]));
        requests.acked(AuthRequest::Reauthenticate, &node, &sent, || true);
        let left = requests.pending(AuthRequest::Reauthenticate, &node);
        assert_eq!(left.iter().map(|(a, _)| *a).collect::<Vec<_>>(), [y]);
    }

    /// An entry is pending under the stamp it was read with until it is
    /// acked or recorded again.
    #[test]
    fn test_an_entry_is_pending_until_acked_or_recorded_again() {
        let requests = AuthRequests::default();
        let (node, x) = (ip("fd5a::1"), ip("fd5a::2"));
        requests.add(AuthRequest::Revoke, node, &[x]);
        let first = requests.pending(AuthRequest::Revoke, &node)[0];
        assert!(requests.is_pending(AuthRequest::Revoke, &node, &first));
        assert!(!requests.is_pending(AuthRequest::Reauthenticate, &node, &first));

        requests.add(AuthRequest::Revoke, node, &[x]);
        assert!(!requests.is_pending(AuthRequest::Revoke, &node, &first));
        let second = requests.pending(AuthRequest::Revoke, &node)[0];
        requests.acked(AuthRequest::Revoke, &node, &[second], || true);
        assert!(!requests.is_pending(AuthRequest::Revoke, &node, &second));
    }
}
