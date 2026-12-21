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
//! **Whoever reads the first input takes the reading, and it travels with the
//! request.** A request's decision can rest on state read before the visa
//! request itself starts: core-visa issuance checks the node's session, or
//! reads which visas are due, and only then asks for the visa. So the reading
//! is taken by whoever reads the first input the decision depends on, and is
//! handed to the visa request ([crate::visareq_worker::VisaRequestJob]),
//! which holds it until its commit check. A [Reading] owns its share of the
//! mark, so it can move into the worker's task: a caller that times out or is
//! cancelled while the worker still runs does not take the request's history
//! with it.
//!
//! This is the revocation generation of zl-zipline#248 kept as a sequence
//! lock, now scoped: an operation that cannot touch a visa does not send its
//! request back. The applier is its one writer; a std mutex orders it against
//! the readers. Each critical section is a few map operations and never
//! awaits.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// The most finished operations the mark remembers, however old the oldest
/// visa request still reading is. It keeps those that ended since that request
/// read the mark, and forgets the rest; only a request that has run while this
/// many operations ended (minutes at the applier's measured rate, so a request
/// that hangs) can find its history gone. It then counts as overlapped (fail
/// closed: it is refused, and the node asks again).
const ENDED_KEPT: usize = 65_536;

/// The visas an operation can invalidate. An operation that can invalidate
/// visas of both kinds (a node's removal: its actors' visas, and those routed
/// through it) begins one of each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// Every visa one of whose endpoints is one of these: its source or
    /// destination actor, or the node that requested it. A visa that only
    /// passes through one of them is not covered, so a login on a transit
    /// Zode refuses no visa routed through it. A disconnect's scope is the
    /// departing actor's address.
    Actors(HashSet<IpAddr>),
    /// Every visa whose path has one of these node pairs adjacent, in either
    /// order ([crate::link_state::pair_key]): the links a link-state report
    /// takes down, or those of a node that is removed.
    Links(HashSet<(IpAddr, IpAddr)>),
    /// Every visa: a policy install, which re-checks every visa against the
    /// new policy, and a change notice or cache flush that makes what every
    /// actor holds from a trusted service unknown.
    All,
}

/// What the mark knows of a visa: its endpoints (source, destination,
/// requesting node) and its node path.
#[derive(Debug, Clone, Copy)]
pub struct VisaReach<'a> {
    pub endpoints: &'a [IpAddr],
    pub path: &'a [IpAddr],
}

impl Scope {
    /// Whether this scope covers the visa `visa` (see [Scope]).
    fn covers(&self, visa: VisaReach<'_>) -> bool {
        match self {
            Scope::All => true,
            Scope::Actors(actors) => visa.endpoints.iter().any(|addr| actors.contains(addr)),
            Scope::Links(links) => visa
                .path
                .windows(2)
                .any(|hop| links.contains(&crate::link_state::pair_key(hop[0], hop[1]))),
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
/// held, the operations that end are remembered for it. It holds the mark
/// itself, so it can be moved into the task that decides the request.
pub struct Reading {
    mark: Arc<InvalidationMark>,
    start: u64,
}

impl Reading {
    /// The value read.
    pub fn start(&self) -> u64 {
        self.start
    }
}

impl Clone for Reading {
    /// Another reading at the same value: one per visa request, for a caller
    /// whose one read of the mark precedes the inputs of several requests (a
    /// renewal's read of what is due, before it mints each).
    fn clone(&self) -> Self {
        *self.mark.lock().readers.entry(self.start).or_default() += 1;
        Reading {
            mark: self.mark.clone(),
            start: self.start,
        }
    }
}

impl Drop for Reading {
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

    /// Mark the removal of actors in progress: the visas of `actors`
    /// ([Scope::Actors]) and, for the nodes among them, the visas routed over
    /// their `links` ([Scope::Links]). A scope left empty puts up nothing.
    /// Drop the guards once the operation is applied.
    pub fn begin_removal(
        &self,
        actors: HashSet<IpAddr>,
        links: HashSet<(IpAddr, IpAddr)>,
    ) -> Vec<InProgress<'_>> {
        [
            (!actors.is_empty()).then(|| Scope::Actors(actors)),
            (!links.is_empty()).then(|| Scope::Links(links)),
        ]
        .into_iter()
        .flatten()
        .map(|scope| self.begin(scope))
        .collect()
    }

    /// What a visa request reads before it reads anything its decision rests
    /// on; it passes the value ([Reading::start]) to [Self::overlapped], and
    /// holds the [Reading] until then. The reading is taken by whoever reads
    /// the decision's first input, a handler before its session check
    /// included, and travels with the visa request to its commit check
    /// (module docs).
    pub fn read(self: &Arc<Self>) -> Reading {
        let mut state = self.lock();
        let start = state.seq;
        *state.readers.entry(start).or_default() += 1;
        Reading {
            mark: self.clone(),
            start,
        }
    }

    /// Whether an operation covering the visa `visa` overlapped a request
    /// that read `start` ([Self::read]): it was in
    /// progress when the request read `start`, or began since. Called once the
    /// visa is stored. A request older than the remembered history counts as
    /// overlapped.
    pub fn overlapped(&self, start: u64, visa: VisaReach<'_>) -> bool {
        let state = self.lock();
        state.forgotten > start
            || state.active.values().any(|scope| scope.covers(visa))
            // Newest first, stopping at the first that ended before `start`:
            // the ones older than it did too.
            || state
                .ended
                .iter()
                .rev()
                .take_while(|(end, _)| *end > start)
                .any(|(_, scope)| scope.covers(visa))
    }

    /// [Self::overlapped] for a visa known only by its endpoints, with no
    /// path: for tests of operations that declare actors.
    #[cfg(test)]
    pub fn overlapped_endpoints(&self, start: u64, endpoints: &[IpAddr]) -> bool {
        self.overlapped(
            start,
            VisaReach {
                endpoints,
                path: &[],
            },
        )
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
        let mark = Arc::new(InvalidationMark::default());
        let visa = [ip("fd5a::1"), ip("fd5a::2")];

        let finished = mark.begin(actors(&["fd5a::1"]));
        drop(finished);
        let reading = mark.read();
        let start = reading.start();
        assert!(
            !mark.overlapped_endpoints(start, &visa),
            "ended before the read"
        );

        let during = mark.begin(actors(&["fd5a::2"]));
        assert!(
            mark.overlapped_endpoints(start, &visa),
            "begun after the read"
        );
        let start_during = mark.read().start();
        drop(during);
        assert!(
            mark.overlapped_endpoints(start_during, &visa),
            "in progress at the read"
        );
        assert!(
            mark.overlapped_endpoints(start, &visa),
            "spanned by the request"
        );
        assert!(!mark.overlapped_endpoints(mark.read().start(), &visa));
    }

    /// The check is scoped: an operation whose scope does not cover the visa
    /// never sends its request back; one with [Scope::All] always does.
    #[test]
    fn test_overlap_is_scoped() {
        let mark = Arc::new(InvalidationMark::default());
        let visa = [ip("fd5a::1"), ip("fd5a::2")];
        let reading = mark.read();
        let start = reading.start();
        drop(mark.begin(actors(&["fd5a::9"])));
        let other = mark.begin(actors(&["fd5a::8"]));
        assert!(
            !mark.overlapped_endpoints(start, &visa),
            "another actor's operations"
        );
        drop(other);
        drop(mark.begin(Scope::All));
        assert!(mark.overlapped_endpoints(start, &visa), "every visa");
    }

    /// An actors scope covers a visa by its endpoints only: an operation on a
    /// node a visa merely passes through does not refuse it. A links scope
    /// covers a visa whose path has the pair adjacent, in either order.
    #[test]
    fn test_actors_cover_endpoints_and_links_cover_paths() {
        let mark = Arc::new(InvalidationMark::default());
        let (src, transit, dst) = (ip("fd5a::1"), ip("fd5a::5"), ip("fd5a::2"));
        let path = [src, transit, dst];
        let visa = VisaReach {
            endpoints: &[src, dst],
            path: &path,
        };
        let reading = mark.read();
        let start = reading.start();
        drop(mark.begin(actors(&["fd5a::5"])));
        assert!(!mark.overlapped(start, visa), "a login on the transit node");
        let links = |pairs: &[(&str, &str)]| {
            Scope::Links(
                pairs
                    .iter()
                    .map(|(a, b)| crate::link_state::pair_key(ip(a), ip(b)))
                    .collect(),
            )
        };
        drop(mark.begin(links(&[("fd5a::1", "fd5a::2")])));
        assert!(
            !mark.overlapped(start, visa),
            "a pair not adjacent on the path"
        );
        drop(mark.begin(links(&[("fd5a::2", "fd5a::5")])));
        assert!(mark.overlapped(start, visa), "a link the path crosses");
    }

    /// A request still reading keeps the history it needs, however many
    /// operations end meanwhile: one that ended after it read and covers its
    /// visa still overlaps it (J1 review, P2: a count of 1024 refused an older
    /// request with no real overlap, and forgot a real one).
    #[test]
    fn test_a_reading_request_keeps_its_history() {
        let mark = Arc::new(InvalidationMark::default());
        let visa = [ip("fd5a::1")];
        let reading = mark.read();
        drop(mark.begin(actors(&["fd5a::1"])));
        for _ in 0..2048 {
            drop(mark.begin(actors(&["fd5a::9"])));
        }
        assert!(
            mark.overlapped_endpoints(reading.start(), &visa),
            "a real overlap"
        );
        let later = mark.read();
        for _ in 0..2048 {
            drop(mark.begin(actors(&["fd5a::9"])));
        }
        assert!(!mark.overlapped_endpoints(later.start(), &visa), "none");
    }

    /// With no request reading, nothing is remembered; with one, only what
    /// ended since it read.
    #[test]
    fn test_the_history_holds_only_what_a_reader_needs() {
        let mark = Arc::new(InvalidationMark::default());
        drop(mark.begin(actors(&["fd5a::9"])));
        assert!(mark.lock().ended.is_empty());
        let reading = mark.read();
        drop(mark.begin(actors(&["fd5a::9"])));
        assert_eq!(mark.lock().ended.len(), 1);
        drop(reading);
        assert!(mark.lock().ended.is_empty());
    }

    /// A reading moved into a spawned task (a visa request's job, which the
    /// worker runs) keeps the ended operations it needs after the code that
    /// took it has gone: a caller that times out or is cancelled while the
    /// worker still runs does not take the request's history with it.
    #[tokio::test]
    async fn test_a_reading_moved_into_a_task_keeps_its_history() {
        let mark = Arc::new(InvalidationMark::default());
        let (ended_tx, ended_rx) = tokio::sync::oneshot::channel::<()>();
        let checker = {
            let reading = mark.read();
            let mark = mark.clone();
            tokio::spawn(async move {
                ended_rx.await.expect("the operation ended");
                mark.overlapped_endpoints(reading.start(), &[ip("fd5a::1")])
            })
        };
        drop(mark.begin(actors(&["fd5a::1"])));
        ended_tx.send(()).expect("the checker waits");
        assert!(
            checker.await.expect("the checker runs"),
            "an operation that ended while the moved reading was held overlaps it"
        );
    }

    /// A clone of a reading keeps the history from the value read after the
    /// original is dropped: each visa request a caller's one read covers
    /// holds its own.
    #[test]
    fn test_a_cloned_reading_keeps_its_history() {
        let mark = Arc::new(InvalidationMark::default());
        let reading = mark.read();
        let clone = reading.clone();
        drop(reading);
        drop(mark.begin(actors(&["fd5a::1"])));
        assert!(mark.overlapped_endpoints(clone.start(), &[ip("fd5a::1")]));
        drop(clone);
        assert!(
            mark.lock().ended.is_empty(),
            "forgotten once no reading needs it"
        );
    }

    /// A request that has read for longer than the history holds fails
    /// closed.
    #[test]
    fn test_a_request_older_than_the_history_counts_as_overlapped() {
        let mark = Arc::new(InvalidationMark::default());
        let visa = [ip("fd5a::1")];
        let reading = mark.read();
        for _ in 0..=ENDED_KEPT {
            drop(mark.begin(actors(&["fd5a::9"])));
        }
        assert!(mark.overlapped_endpoints(reading.start(), &visa));
        assert!(!mark.overlapped_endpoints(mark.read().start(), &visa));
    }

    /// The mark has one writer, the applier: outside the test code, only an
    /// operation's run under `journal/` raises it.
    #[test]
    fn test_the_mark_has_one_writer() {
        let writers: Vec<String> = crate::test_helpers::production_sources()
            .into_iter()
            .filter(|(path, code)| {
                !path.starts_with("journal/")
                    && (code.contains("mark.begin(") || code.contains("mark.begin_removal("))
            })
            .map(|(path, _)| path)
            .collect();
        assert!(writers.is_empty(), "the mark is raised in {writers:?}");
    }
}
