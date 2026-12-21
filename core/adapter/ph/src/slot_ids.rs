//! IDs for the slots of a fixed-size slab that are never reused while a
//! slot is reused.
//!
//! The peer table (link IDs, zl-zipline#351) and the Dock Lookup Table
//! (tether IDs, zl-zipline#367) hand out the slot of an RCU slab as an ID,
//! and both reuse a freed slot at once. Something holding an old ID (per-link
//! work, a late or duplicate unbind) must not reach the slot's next occupant.
//! So each slot has a generation, advanced when its occupant is removed, and
//! an ID encodes both:
//!
//! ```text
//! id = generation * SIZE + slot + 1
//! ```
//!
//! Generation 0 gives `slot + 1`, so IDs are unchanged until a slot is first
//! reused. ID 0 names no slot. A table stores each occupant's ID with it and
//! returns the occupant of an ID's slot only if the stored ID is the requested
//! one, so a stale ID finds nothing.
//!
//! The generation wraps to 0 once the next one would overflow a `u32`, so a
//! slot reused `MAX_GENERATION + 1` times hands out an old ID again. Each
//! table accepts that:
//! - Peer table (1024 slots): about 4.19 million generations per slot. Stale
//!   per-link work ends when the old peer is reclaimed (its sender and queues
//!   are dropped), long before one slot is reused that many times.
//! - DLT (2^20 slots): 4095 generations per slot. The wrap is counted in
//!   bind/unbind cycles of one slot, and a stale unbind or packet waits only
//!   for an internal queue hop. Past a wrap, the expand, MICV and classifier
//!   checks in `actor_input` still stop a stale packet.

use std::num::NonZero;

/// The generation of each slot of a slab with `SIZE` slots, and the ID
/// encoding above. The owner changes it only under its writer mutex, the
/// same one that guards the slab's inserts and removals.
pub struct SlotIds<const SIZE: usize> {
    generations: Box<[u32]>,
}

impl<const SIZE: usize> SlotIds<SIZE> {
    /// The largest slot generation: the last slot's ID at this generation
    /// still fits in a `u32`. The generation wraps to 0 after it.
    pub const MAX_GENERATION: u32 = (u32::MAX - SIZE as u32) / SIZE as u32;

    /// Every slot at generation 0.
    pub fn new() -> Self {
        const { assert!(SIZE > 0 && SIZE < u32::MAX as usize) };
        Self {
            generations: vec![0; SIZE].into_boxed_slice(),
        }
    }

    /// The ID of `slot` at `generation`.
    pub fn encode(generation: u32, slot: usize) -> NonZero<u32> {
        assert!(generation <= Self::MAX_GENERATION && slot < SIZE);
        NonZero::new(generation * SIZE as u32 + slot as u32 + 1).unwrap()
    }

    /// The slot that `id` names, or `None` for ID 0, which names no slot.
    /// Needs no generations, so lock-free readers can call it. Whether the
    /// slot's occupant still has this ID is up to the caller to check.
    pub fn slot_of(id: u32) -> Option<usize> {
        Some((id.checked_sub(1)? as usize) % SIZE)
    }

    /// The ID that `slot`'s next occupant gets.
    pub fn id(&self, slot: usize) -> NonZero<u32> {
        Self::encode(self.generations[slot], slot)
    }

    /// Advance `slot`'s generation, wrapping to 0 after [Self::MAX_GENERATION].
    /// Called when the slot's occupant is removed, so its next occupant gets
    /// a new ID.
    pub fn advance(&mut self, slot: usize) {
        let generation = &mut self.generations[slot];
        *generation = if *generation == Self::MAX_GENERATION {
            0
        } else {
            *generation + 1
        };
    }

    /// Test-only: set `slot`'s generation, to reach the wrap without
    /// millions of reuses.
    #[cfg(test)]
    pub fn set_generation(&mut self, slot: usize, generation: u32) {
        assert!(generation <= Self::MAX_GENERATION);
        self.generations[slot] = generation;
    }
}

#[cfg(test)]
mod test {
    use super::*;

    type Ids = SlotIds<8>;

    /// Generation 0 gives `slot + 1`, and decoding inverts encoding.
    #[test]
    fn encode_and_decode() {
        assert_eq!(Ids::encode(0, 0).get(), 1);
        assert_eq!(Ids::encode(0, 7).get(), 8);
        assert_eq!(Ids::encode(1, 0).get(), 9);
        for generation in [0, 1, Ids::MAX_GENERATION] {
            for slot in 0..8 {
                let id = Ids::encode(generation, slot).get();
                assert_eq!(Ids::slot_of(id), Some(slot));
            }
        }
        assert_eq!(Ids::slot_of(0), None);
    }

    /// Advancing a slot changes only that slot's ID.
    #[test]
    fn advance_changes_only_its_slot() {
        let mut ids = Ids::new();
        ids.advance(3);
        assert_eq!(ids.id(3), Ids::encode(1, 3));
        assert_eq!(ids.id(2).get(), 3);
        assert_eq!(ids.id(4).get(), 5);
    }

    /// The generation wraps to 0 rather than overflowing a `u32`, and never
    /// gives ID 0 or an ID that names another slot.
    #[test]
    fn generation_wraps_without_overflow_or_zero() {
        let last = Ids::encode(Ids::MAX_GENERATION, 7).get();
        assert!(last > u32::MAX - 8, "the largest generation is used up");
        assert_eq!(Ids::slot_of(last), Some(7));

        let mut ids = Ids::new();
        ids.set_generation(7, Ids::MAX_GENERATION);
        ids.advance(7);
        assert_eq!(ids.id(7).get(), 8, "generation wrapped to 0");
    }

    /// The sizes the tables use have the documented wrap ceilings.
    #[test]
    fn table_sizes_have_the_documented_ceilings() {
        assert_eq!(SlotIds::<1024>::MAX_GENERATION + 1, 4_194_303);
        assert_eq!(SlotIds::<{ 1 << 20 }>::MAX_GENERATION + 1, 4095);
    }
}
