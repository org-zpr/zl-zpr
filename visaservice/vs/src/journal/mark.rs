//! The in-progress mark: how the visa path learns that a control operation
//! may have invalidated a visa it was deciding (`docs/VS_CONTROL_JOURNAL.md`,
//! "Keeping the two paths consistent").
//!
//! An operation that can make existing visas unacceptable marks itself in
//! progress ([InvalidationMark::begin]) before it reads the visa set, and
//! clears the mark once it is applied (the [InProgress] guard drops). It
//! declares a [Scope]: the visas it can invalidate.
//!
//! A visa request reads the mark ([InvalidationMark::read]) before it reads
//! any state, and once its visa is stored asks whether an operation covering
//! the visa overlapped it ([InvalidationMark::overlapped]). While it holds
//! the [Reading], the operations that ended since it read are remembered. If one did, the
//! operation may have read the visa set before the visa was stored, so the
//! visa escaped its revocation, and the request must not hand it out. If
//! none did, every covering operation either finished before the request
//! read anything (the request saw its effect) or starts after the visa was
//! stored (its plan sees the visa).
//!
//! This is the revocation generation of zl-zipline#248 kept as a sequence
//! lock, now scoped: an operation that cannot touch a visa does not send its
//! request back. Until every control path runs on the applier there are two
//! writers, the applier and the reconciler's passes (scope [Scope::All]); a
//! std mutex orders them. Each critical section is a few map operations and
//! never awaits.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;

/// The most finished operations the mark remembers, however old the oldest
/// visa request still reading is. It keeps those that ended since that request
/// read the mark, and forgets the rest; only a request that has run while this
/// many operations ended (minutes at the applier's measured rate, so a request
/// that hangs) can find its history gone. It then counts as overlapped (fail
/// closed: it is refused, and the node asks again).
const ENDED_KEPT: usize = 65_536;

/// The visas an operation can invalidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Every visa one of whose addresses is one of these: its source or
    /// destination actor, the node that requested it, or a node on its path.
    /// A disconnect's scope is the departing actor's address.
    Actors(HashSet<IpAddr>),
    /// Every visa: a reconciler pass, which can refresh any actor's
    /// attributes and re-checks every visa against policy.
    All,
}

impl Scope {
    /// Whether this scope covers a visa whose addresses are `visa_addrs`
    /// (see [Scope::Actors]).
    fn covers(&self, visa_addrs: &[IpAddr]) -> bool {
        match self {
            Scope::All => true,
            Scope::Actors(actors) => visa_addrs.iter().any(|addr| actors.contains(addr)),
        }
    }
}

/// The mark's state, under one mutex.
#[derive(Default)]
struct MarkState {
    /// The sequence: moved on at every begin and every end. A visa request
    /// remembers the value it read.
    seq: u64,
    /// The operations in progress, by the sequence value their begin set.
    active: HashMap<u64, Scope>,
    /// The most recently finished operations, oldest first, with the
    /// sequence value their end set.
    ended: VecDeque<(u64, Scope)>,
    /// The end sequence of the newest operation dropped from `ended` while a
    /// request older than it was still reading, or 0.
    forgotten: u64,
    /// The visa requests reading ([Reading]): how many read each value.
    readers: BTreeMap<u64, usize>,
}

impl MarkState {
    /// Forget the finished operations no reading request can need: those that
    /// ended before the oldest reading request read the mark (every request
    /// that reads later reads a later value). Beyond [ENDED_KEPT] the oldest
    /// go anyway, and a request that read before them counts as overlapped.
    fn forget_ended(&mut self) {
        let oldest = self.readers.keys().next().copied().unwrap_or(self.seq);
        while self.ended.front().is_some_and(|(end, _)| *end <= oldest) {
            self.ended.pop_front();
        }
        while self.ended.len() > ENDED_KEPT {
            if let Some((end, _)) = self.ended.pop_front() {
                self.forgotten = end;
            }
        }
    }
}

/// The in-progress mark. One per visa service, in the journal
/// ([crate::journal::Journal::mark]).
#[derive(Default)]
pub struct InvalidationMark {
    state: Mutex<MarkState>,
}

/// An operation in progress ([InvalidationMark::begin]). Dropping it clears
/// the mark, on every exit path, a panic included.
pub struct InProgress<'mark> {
    mark: &'mark InvalidationMark,
    token: u64,
}

impl Drop for InProgress<'_> {
    /// End the operation: move the sequence on and remember the operation as
    /// finished there.
    fn drop(&mut self) {
        let mut state = self.mark.lock();
        state.seq += 1;
        let seq = state.seq;
        if let Some(scope) = state.active.remove(&self.token) {
            state.ended.push_back((seq, scope));
        }
        state.forget_ended();
    }
}

/// A visa request's reading of the mark ([InvalidationMark::read]): the value
/// it read, which it passes to [InvalidationMark::overlapped]. While it is
/// held, the operations that end are remembered for it.
pub struct Reading<'mark> {
    mark: &'mark InvalidationMark,
    start: u64,
}

impl Reading<'_> {
    /// The value read.
    pub fn start(&self) -> u64 {
        self.start
    }
}

impl Drop for Reading<'_> {
    /// The request is done: forget what only it needed.
    fn drop(&mut self) {
        let mut state = self.mark.lock();
        if let std::collections::btree_map::Entry::Occupied(mut readers) =
            state.readers.entry(self.start)
        {
            *readers.get_mut() -= 1;
            if *readers.get() == 0 {
                readers.remove();
            }
        }
        state.forget_ended();
    }
}

impl InvalidationMark {
    /// Take the state lock. Never held across an `.await`.
    fn lock(&self) -> std::sync::MutexGuard<'_, MarkState> {
        self.state.lock().expect("invalidation mark lock poisoned")
    }

    /// Mark an operation that can invalidate the visas `scope` names as in
    /// progress. Call it before the operation reads the visa set, and drop
    /// the guard once the operation is applied.
    pub fn begin(&self, scope: Scope) -> InProgress<'_> {
        let mut state = self.lock();
        state.seq += 1;
        let token = state.seq;
        state.active.insert(token, scope);
        InProgress { mark: self, token }
    }

    /// What a visa request reads before it reads anything its decision rests
    /// on; it passes the value ([Reading::start]) to [Self::overlapped], and
    /// holds the [Reading] until then.
    pub fn read(&self) -> Reading<'_> {
        let mut state = self.lock();
        let start = state.seq;
        *state.readers.entry(start).or_default() += 1;
        Reading { mark: self, start }
    }

    /// Whether an operation covering a visa whose addresses are `visa_addrs`
    /// overlapped a request that read `start` ([Self::read]): it was in
    /// progress when the request read `start`, or began since. Called once the
    /// visa is stored. A request older than the remembered history counts as
    /// overlapped.
    pub fn overlapped(&self, start: u64, visa_addrs: &[IpAddr]) -> bool {
        let state = self.lock();
        state.forgotten > start
            || state.active.values().any(|scope| scope.covers(visa_addrs))
            // Newest first, stopping at the first that ended before `start`:
            // the ones older than it did too.
            || state
                .ended
                .iter()
                .rev()
                .take_while(|(end, _)| *end > start)
                .any(|(_, scope)| scope.covers(visa_addrs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn actors(addrs: &[&str]) -> Scope {
        Scope::Actors(addrs.iter().map(|a| ip(a)).collect())
    }

    /// An operation in progress when a request reads the mark, or begun
    /// after it, overlaps the request if its scope covers the visa; one that
    /// ended before the request read the mark does not.
    #[test]
    fn test_overlap_follows_the_sequence() {
        let mark = InvalidationMark::default();
        let visa = [ip("fd5a::1"), ip("fd5a::2")];

        let finished = mark.begin(actors(&["fd5a::1"]));
        drop(finished);
        let reading = mark.read();
        let start = reading.start();
        assert!(!mark.overlapped(start, &visa), "ended before the read");

        let during = mark.begin(actors(&["fd5a::2"]));
        assert!(mark.overlapped(start, &visa), "begun after the read");
        let start_during = mark.read().start();
        drop(during);
        assert!(
            mark.overlapped(start_during, &visa),
            "in progress at the read"
        );
        assert!(mark.overlapped(start, &visa), "spanned by the request");
        assert!(!mark.overlapped(mark.read().start(), &visa));
    }

    /// The check is scoped: an operation whose scope does not cover the visa
    /// never sends its request back; one with [Scope::All] always does.
    #[test]
    fn test_overlap_is_scoped() {
        let mark = InvalidationMark::default();
        let visa = [ip("fd5a::1"), ip("fd5a::2")];
        let reading = mark.read();
        let start = reading.start();
        drop(mark.begin(actors(&["fd5a::9"])));
        let other = mark.begin(actors(&["fd5a::8"]));
        assert!(!mark.overlapped(start, &visa), "another actor's operations");
        drop(other);
        drop(mark.begin(Scope::All));
        assert!(mark.overlapped(start, &visa), "every visa");
    }

    /// A request still reading keeps the history it needs, however many
    /// operations end meanwhile: one that ended after it read and covers its
    /// visa still overlaps it (J1 review, P2: a count of 1024 refused an older
    /// request with no real overlap, and forgot a real one).
    #[test]
    fn test_a_reading_request_keeps_its_history() {
        let mark = InvalidationMark::default();
        let visa = [ip("fd5a::1")];
        let reading = mark.read();
        drop(mark.begin(actors(&["fd5a::1"])));
        for _ in 0..2048 {
            drop(mark.begin(actors(&["fd5a::9"])));
        }
        assert!(mark.overlapped(reading.start(), &visa), "a real overlap");
        let later = mark.read();
        for _ in 0..2048 {
            drop(mark.begin(actors(&["fd5a::9"])));
        }
        assert!(!mark.overlapped(later.start(), &visa), "none");
    }

    /// With no request reading, nothing is remembered; with one, only what
    /// ended since it read.
    #[test]
    fn test_the_history_holds_only_what_a_reader_needs() {
        let mark = InvalidationMark::default();
        drop(mark.begin(actors(&["fd5a::9"])));
        assert!(mark.lock().ended.is_empty());
        let reading = mark.read();
        drop(mark.begin(actors(&["fd5a::9"])));
        assert_eq!(mark.lock().ended.len(), 1);
        drop(reading);
        assert!(mark.lock().ended.is_empty());
    }

    /// A request that has read for longer than the history holds fails
    /// closed.
    #[test]
    fn test_a_request_older_than_the_history_counts_as_overlapped() {
        let mark = InvalidationMark::default();
        let visa = [ip("fd5a::1")];
        let reading = mark.read();
        for _ in 0..=ENDED_KEPT {
            drop(mark.begin(actors(&["fd5a::9"])));
        }
        assert!(mark.overlapped(reading.start(), &visa));
        assert!(!mark.overlapped(mark.read().start(), &visa));
    }
}
