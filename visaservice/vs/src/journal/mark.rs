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
//! the visa overlapped it ([InvalidationMark::overlapped]). If one did, the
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

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;

/// How many finished operations the mark remembers. A visa request that
/// started before the oldest remembered one ended is treated as overlapped
/// (fail closed: it decides again). At the applier's measured rate this is
/// over a second of history, far longer than a visa request runs.
const ENDED_KEPT: usize = 1024;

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
    /// The end sequence of the newest operation dropped from `ended`, or 0.
    forgotten: u64,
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
        if state.ended.len() > ENDED_KEPT
            && let Some((end, _)) = state.ended.pop_front()
        {
            state.forgotten = end;
        }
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

    /// The value a visa request reads before it reads anything its decision
    /// rests on, and later passes to [Self::overlapped].
    pub fn read(&self) -> u64 {
        self.lock().seq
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
        let start = mark.read();
        assert!(!mark.overlapped(start, &visa), "ended before the read");

        let during = mark.begin(actors(&["fd5a::2"]));
        assert!(mark.overlapped(start, &visa), "begun after the read");
        let start_during = mark.read();
        drop(during);
        assert!(
            mark.overlapped(start_during, &visa),
            "in progress at the read"
        );
        assert!(mark.overlapped(start, &visa), "spanned by the request");
        assert!(!mark.overlapped(mark.read(), &visa));
    }

    /// The check is scoped: an operation whose scope does not cover the visa
    /// never sends its request back; one with [Scope::All] always does.
    #[test]
    fn test_overlap_is_scoped() {
        let mark = InvalidationMark::default();
        let visa = [ip("fd5a::1"), ip("fd5a::2")];
        let start = mark.read();
        drop(mark.begin(actors(&["fd5a::9"])));
        let other = mark.begin(actors(&["fd5a::8"]));
        assert!(!mark.overlapped(start, &visa), "another actor's operations");
        drop(other);
        drop(mark.begin(Scope::All));
        assert!(mark.overlapped(start, &visa), "every visa");
    }

    /// A request older than the remembered history fails closed.
    #[test]
    fn test_a_request_older_than_the_history_counts_as_overlapped() {
        let mark = InvalidationMark::default();
        let visa = [ip("fd5a::1")];
        let start = mark.read();
        for _ in 0..=ENDED_KEPT {
            drop(mark.begin(actors(&["fd5a::9"])));
        }
        assert!(mark.overlapped(start, &visa));
        assert!(!mark.overlapped(mark.read(), &visa));
    }
}
