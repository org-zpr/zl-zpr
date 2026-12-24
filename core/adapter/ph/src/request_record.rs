//! The record of received UDP requests (zl-zipline#384).
//!
//! UDP has no flags that tell a reply from a new request, so when this Zode
//! binds a new UDP flow that only a reply visa fits, it looks here for the
//! request the flow would answer. The fast path writes an entry for each UDP
//! packet it delivers on a request stream
//! ([crate::fastpath::FastpathWorker::actor_input]); choosing a visa for a new
//! flow reads and removes it ([crate::mgmt::node::bind_actor_address]).
//!
//! **The record is a hint, never a permission.** It only decides whether a
//! visa this Zode already holds is used at once or the visa service is asked
//! first. A lost entry costs one visa request, never a packet. A wrong or
//! stale one can only pick a reply visa the flow matches anyway, and the
//! receiving Zode still checks every packet sent under it.

use crate::defs::FiveTuple;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicU64, Ordering};

/// How many entries the record holds: 128 KiB of memory. An entry only has to
/// survive from the delivery of a request to the bind of its reply, usually
/// milliseconds.
const SLOTS: usize = 1 << 14;

/// The value of a slot with no entry.
const EMPTY: u64 = 0;

/// A fixed-size, lock-free set of the replies this Zode may be about to send.
///
/// Each entry is a 64-bit hash of a reply's exact five-tuple, in the slot the
/// hash names. A new entry overwrites the slot's old one, so the record never
/// grows. The hash key is random and private to this process, so a peer cannot
/// choose five-tuples that collide.
pub struct UdpRequestRecord {
    hasher: RandomState,
    slots: Box<[AtomicU64]>,
}

impl Default for UdpRequestRecord {
    fn default() -> Self {
        Self::with_slots(SLOTS)
    }
}

impl UdpRequestRecord {
    /// An empty record of `slots` entries.
    fn with_slots(slots: usize) -> Self {
        Self {
            hasher: RandomState::new(),
            slots: (0..slots).map(|_| AtomicU64::new(EMPTY)).collect(),
        }
    }

    /// Record that the UDP packet with the exact five-tuple `request` was
    /// received, under the five-tuple of its reply.
    pub fn record(&self, request: &FiveTuple) {
        let (slot, entry) = self.slot_and_entry(&request.reverse());
        slot.store(entry, Ordering::Relaxed);
    }

    /// Whether a request that a packet with the exact five-tuple `reply` would
    /// answer is on record. Removes the entry, so it is used once.
    pub fn take(&self, reply: &FiveTuple) -> bool {
        let (slot, entry) = self.slot_and_entry(reply);
        slot.compare_exchange(entry, EMPTY, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }

    /// The slot for the reply `reply`, and the value that stands for it there.
    ///
    /// The slots are accessed with relaxed ordering: each is a value of its
    /// own that guards no other memory, and a store seen late is a lost entry.
    fn slot_and_entry(&self, reply: &FiveTuple) -> (&AtomicU64, u64) {
        // A hash equal to EMPTY would be found in an empty slot.
        let entry = self.hasher.hash_one(reply).max(EMPTY + 1);
        let slot = entry % self.slots.len() as u64;
        (&self.slots[slot as usize], entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zpr::packet_info::L3Type;
    use zpr_utils::net_defs::{IpAddress, ip_number};

    /// The five-tuple of a UDP request from `client_port` to port 53.
    fn request(client_port: u16) -> FiveTuple {
        FiveTuple::new(
            L3Type::Ipv4,
            IpAddress::new_from_v4([10, 0, 0, 1]),
            IpAddress::new_from_v4([10, 0, 0, 2]),
            ip_number::UDP,
            client_port,
            53,
        )
    }

    /// An entry is found by the exact five-tuple of the reply, and by nothing
    /// else, and only once.
    #[test]
    fn test_an_entry_is_used_once_by_the_exact_reply() {
        let record = UdpRequestRecord::default();
        let reply = request(40000).reverse();
        assert!(!record.take(&reply), "an empty record");

        record.record(&request(40000));

        assert!(!record.take(&request(40000)), "the request itself");
        assert!(!record.take(&request(40001).reverse()), "another port");
        let other_source_port = FiveTuple {
            src_port: 54,
            ..reply
        };
        assert!(!record.take(&other_source_port), "another source port");
        let tcp = FiveTuple {
            l4_protocol: ip_number::TCP,
            ..reply
        };
        assert!(!record.take(&tcp), "another protocol");
        assert!(record.take(&reply));
        assert!(!record.take(&reply), "used once");
    }

    /// The record has a fixed size: a new entry takes the place of the one in
    /// its slot, which is then simply not found.
    #[test]
    fn test_a_new_entry_overwrites_the_old_one_in_its_slot() {
        let record = UdpRequestRecord::with_slots(1);
        record.record(&request(40000));
        record.record(&request(40001));

        assert!(!record.take(&request(40000).reverse()), "overwritten");
        assert!(record.take(&request(40001).reverse()));
        assert_eq!(record.slots.len(), 1);
    }
}
