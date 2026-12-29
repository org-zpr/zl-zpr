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

#[cfg(verus_only)]
use vstd::laws_cmp::obeys_cmp;
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::std_specs::{btree::*, cmp::OrdSpec, hash::*};

#[cfg(verus_only)]
use crate::verus_specs::{link_key, overlaps, reaches};

verus! {

broadcast use {group_hash_axioms, group_btree_axioms};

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

/// Whether `actors` names the actor at `addr`.
// TRUSTED: the standard library's lookup, by the address's own equality and hash.
#[verifier::external_body]
fn names_actor(actors: &HashSet<IpAddr>, addr: &IpAddr) -> (named: bool)
    ensures named == actors@.contains(*addr),
{
    actors.contains(addr)
}

/// Whether `links` names the link between `a` and `b`, in either order.
// TRUSTED: the standard library's lookup, by the pair's one key; test_actors_cover_endpoints_and_links_cover_paths
// checks that both orders find it.
#[verifier::external_body]
fn names_link(links: &HashSet<(IpAddr, IpAddr)>, a: IpAddr, b: IpAddr) -> (named: bool)
    ensures named == links@.contains(link_key(a, b)),
{
    links.contains(&crate::link_state::pair_key(a, b))
}

impl Scope {
    /// Whether this scope covers the visa `visa` (see [Scope]).
    fn covers(&self, visa: VisaReach<'_>) -> (covered: bool)
        ensures
            // The scope covers the visa exactly if it names one of its endpoints, or a link on its path, or every visa.
            covered == reaches(*self, visa),
    {
        match self {
            Scope::All => true,
            Scope::Actors(actors) => {
                for i in 0..visa.endpoints.len()
                    invariant *self == Scope::Actors(*actors), forall|j: int| 0 <= j < i ==> !actors@.contains(#[trigger] visa.endpoints@[j]),
                {
                    if names_actor(actors, &visa.endpoints[i]) {
                        assert(actors@.contains(visa.endpoints@[i as int]));
                        return true;
                    }
                }
                false
            }
            Scope::Links(links) => {
                let hops = if visa.path.len() == 0 { 0 } else { visa.path.len() - 1 };
                for i in 0..hops
                    invariant
                        *self == Scope::Links(*links),
                        hops == if visa.path@.len() == 0 { 0 } else { visa.path@.len() - 1 },
                        forall|j: int| 0 <= j < i ==> !links@.contains(link_key(#[trigger] visa.path@[j], visa.path@[j + 1])),
                {
                    if names_link(links, visa.path[i], visa.path[i + 1]) {
                        assert(links@.contains(link_key(visa.path@[i as int], visa.path@[i + 1])));
                        return true;
                    }
                }
                false
            }
        }
    }
}

/// An operation that can invalidate visas, as the proofs record it: the visas it covers, the sequence value its begin
/// set, and the one its end set once it has ended.
pub ghost struct Invalidation {
    pub scope: Scope,
    pub began: u64,
    pub ended: Option<u64>,
}

/// The mark's state, under one mutex.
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
    /// Every operation there ever was, in the order they began. For the proofs only: it is erased from the build.
    history: Ghost<Seq<Invalidation>>,
}

impl MarkState {
    /// The state and the recorded history agree, and every ended operation that a reading request may need is remembered.
    spec fn inv(self) -> bool {
        let ops = self.history@;
        &&& hash_map_inv(&self.active) && btree_map_inv(&self.readers)
        &&& self.forgotten <= self.seq
        &&& forall|r: u64| #[trigger] self.readers@.contains_key(r) ==> r <= self.seq && self.readers@[r] > 0
        &&& forall|i: int| 0 <= i < ops.len() ==> (#[trigger] ops[i]).began <= self.seq
                && (ops[i].ended matches Some(end) ==> end <= self.seq)
        &&& forall|i: int, j: int| 0 <= i < j < ops.len() ==> (#[trigger] ops[i]).began < (#[trigger] ops[j]).began
        // `active` holds exactly the operations in progress.
        &&& forall|i: int| 0 <= i < ops.len() && (#[trigger] ops[i]).ended is None
                ==> self.active@.contains_key(ops[i].began) && self.active@[ops[i].began] == ops[i].scope
        &&& forall|t: u64| #[trigger] self.active@.contains_key(t) ==> self.in_progress(t)
        // `ended` holds operations that ended, in order, all after the newest one dropped for the cap.
        &&& forall|k: int, l: int| 0 <= k < l < self.ended@.len() ==> (#[trigger] self.ended@[k]).0 < (#[trigger] self.ended@[l]).0
        &&& forall|k: int| 0 <= k < self.ended@.len() ==> self.forgotten < (#[trigger] self.ended@[k]).0 <= self.seq
        &&& forall|k: int| 0 <= k < self.ended@.len() ==> self.finished(#[trigger] self.ended@[k])
        // No operation is missing that a request needs.
        &&& forall|i: int| 0 <= i < ops.len() ==> self.accounted(#[trigger] ops[i])
    }

    /// `t` is the begin of an operation in progress, with the scope that `active` holds for it.
    spec fn in_progress(self, t: u64) -> bool {
        exists|i: int| 0 <= i < self.history@.len() && (#[trigger] self.history@[i]).began == t && self.history@[i].ended is None && self.history@[i].scope == self.active@[t]
    }

    /// `e` is the end and the scope of an operation that ended.
    spec fn finished(self, e: (u64, Scope)) -> bool {
        exists|i: int| 0 <= i < self.history@.len() && (#[trigger] self.history@[i]).ended == Some(e.0) && self.history@[i].scope == e.1
    }

    /// An ended operation is remembered, or was dropped for the cap, or ended before every reading request read the mark.
    spec fn accounted(self, op: Invalidation) -> bool {
        op.ended matches Some(end) ==> {
            ||| exists|k: int| 0 <= k < self.ended@.len() && #[trigger] self.ended@[k] == (end, op.scope)
            ||| end <= self.forgotten
            ||| forall|r: u64| #[trigger] self.readers@.contains_key(r) ==> end <= r
        }
    }

    /// A mark that no operation or request has touched.
    fn new() -> (state: MarkState)
        ensures
            state.inv(),
            // No operation has begun, and no request reads.
            state.history@ == Seq::<Invalidation>::empty(),
            state.readers@ == Map::<u64, usize>::empty(),
            state.seq == 0,
            state.forgotten == 0 && state.ended@.len() == 0,
    {
        MarkState { seq: 0, active: HashMap::new(), ended: VecDeque::new(), forgotten: 0, readers: BTreeMap::new(), history: Ghost(Seq::empty()) }
    }

    /// Record that an operation over `scope` began, and return its token, for [MarkState::end].
    fn begin(&mut self, scope: Scope) -> (token: u64)
        requires
            old(self).inv(),
            // The sequence has room: at a billion operations a second it lasts 290 years.
            old(self).seq < u64::MAX,
        ensures
            final(self).inv(),
            // The operation is in progress from here on, and nothing else changed.
            token == final(self).seq == old(self).seq + 1,
            final(self).forgotten == old(self).forgotten && final(self).ended == old(self).ended,
            final(self).history@ == old(self).history@.push(Invalidation { scope, began: token, ended: None }),
            final(self).readers@ == old(self).readers@,
    {
        self.seq += 1;
        let token = self.seq;
        self.history = Ghost(self.history@.push(Invalidation { scope, began: token, ended: None }));
        self.active.insert(token, scope);
        proof {
            let was = old(self).history@;
            assert forall|t: u64| #[trigger] self.active@.contains_key(t) implies self.in_progress(t) by {
                if t == token { assert(self.history@[was.len() as int].began == t); }
                else {
                    assert(old(self).in_progress(t));
                    let i = choose|i: int| 0 <= i < was.len() && (#[trigger] was[i]).began == t && was[i].ended is None && was[i].scope == old(self).active@[t];
                    assert(self.history@[i] == was[i]);
                }
            }
            assert forall|k: int| 0 <= k < self.ended@.len() implies self.finished(#[trigger] self.ended@[k]) by {
                assert(old(self).finished(old(self).ended@[k]));
                let i = choose|i: int| 0 <= i < was.len() && (#[trigger] was[i]).ended == Some(self.ended@[k].0) && was[i].scope == self.ended@[k].1;
                assert(self.history@[i] == was[i]);
            }
            assert forall|i: int| 0 <= i < self.history@.len() implies self.accounted(#[trigger] self.history@[i]) by {
                if i < was.len() { assert(old(self).accounted(was[i])); }
            }
        }
        token
    }

    /// End the operation that began with `token`: move the sequence on and remember the operation as finished there.
    fn end(&mut self, token: u64)
        requires
            old(self).inv(),
            // The sequence has room.
            old(self).seq < u64::MAX,
        ensures
            final(self).inv(),
            final(self).readers@ == old(self).readers@,
            final(self).seq == old(self).seq + 1,
            // An operation that a request may need is dropped only if too many are remembered.
            old(self).ended@.len() < ENDED_KEPT ==> final(self).forgotten == old(self).forgotten,
            // That operation has ended, at the sequence value reached now, and no other one changed.
            final(self).history@ == old(self).history@.map_values(|op: Invalidation|
                if op.began == token && op.ended is None { Invalidation { ended: Some(final(self).seq), ..op } } else { op }),
    {
        self.seq += 1;
        let seq = self.seq;
        let ghost was = self.history@;
        self.history = Ghost(was.map_values(|op: Invalidation|
            if op.began == token && op.ended is None { Invalidation { ended: Some(seq), ..op } } else { op }));
        if let Some(scope) = self.active.remove(&token) {
            self.ended.push_back((seq, scope));
        }
        proof {
            let now = self.history@;
            assert(old(self).active@.contains_key(token) ==> old(self).in_progress(token));
            assert forall|t: u64| #[trigger] self.active@.contains_key(t) implies self.in_progress(t) by {
                assert(old(self).in_progress(t));
                let i = choose|i: int| 0 <= i < was.len() && (#[trigger] was[i]).began == t && was[i].ended is None && was[i].scope == old(self).active@[t];
                assert(now[i] == was[i]);
            }
            assert forall|k: int| 0 <= k < self.ended@.len() implies self.finished(#[trigger] self.ended@[k]) by {
                if k < old(self).ended@.len() {
                    assert(old(self).finished(old(self).ended@[k]));
                    let i = choose|i: int| 0 <= i < was.len() && (#[trigger] was[i]).ended == Some(self.ended@[k].0) && was[i].scope == self.ended@[k].1;
                    assert(now[i] == was[i]);
                } else {
                    let i = choose|i: int| 0 <= i < was.len() && (#[trigger] was[i]).began == token && was[i].ended is None && was[i].scope == old(self).active@[token];
                    assert(now[i].ended == Some(seq));
                }
            }
            assert forall|i: int| 0 <= i < now.len() implies self.accounted(#[trigger] now[i]) by {
                assert(old(self).accounted(was[i]));
                if was[i].ended is Some {
                    let end = was[i].ended->0;
                    if exists|k: int| 0 <= k < old(self).ended@.len() && #[trigger] old(self).ended@[k] == (end, was[i].scope) {
                        let k = choose|k: int| 0 <= k < old(self).ended@.len() && #[trigger] old(self).ended@[k] == (end, was[i].scope);
                        assert(self.ended@[k] == (end, was[i].scope));
                    }
                } else if was[i].began == token {
                    assert(self.ended@[self.ended@.len() - 1] == (seq, was[i].scope));
                }
            }
        }
        self.forget_ended();
    }

    /// Record a request that reads the mark now, and return the value it read.
    fn read(&mut self) -> (start: u64)
        requires
            old(self).inv(),
            // There is room to count one more request.
            old(self).readers@.contains_key(old(self).seq) ==> old(self).readers@[old(self).seq] < usize::MAX,
        ensures
            final(self).inv(),
            final(self).history@ == old(self).history@,
            // The request read the current value, and is counted as reading from there.
            start == final(self).seq == old(self).seq,
            final(self).forgotten == old(self).forgotten && final(self).ended == old(self).ended,
            final(self).readers@.contains_key(start),
    {
        let start = self.seq;
        self.hold(start);
        start
    }

    /// Count one more request that read `start`, either now or as a copy of one that is still counted.
    fn hold(&mut self, start: u64)
        requires
            old(self).inv(),
            start == old(self).seq || old(self).readers@.contains_key(start),
            // There is room to count one more request.
            old(self).readers@.contains_key(start) ==> old(self).readers@[start] < usize::MAX,
        ensures
            final(self).inv(),
            final(self).history@ == old(self).history@,
            final(self).forgotten == old(self).forgotten && final(self).ended == old(self).ended,
            final(self).seq == old(self).seq,
            final(self).readers@ == old(self).readers@.insert(start,
                (if old(self).readers@.contains_key(start) { old(self).readers@[start] + 1 } else { 1 }) as usize),
    {
        let held = match self.readers.get(&start) { Some(held) => *held, None => 0 };
        self.readers.insert(start, held + 1);
        proof { self.same_history(*old(self)); }
    }

    /// Counting requests at the current value, or no longer counting some, keeps the invariant.
    proof fn same_history(self, was: MarkState)
        requires was.inv(), self.history == was.history, self.active == was.active, self.ended == was.ended,
            self.forgotten == was.forgotten, self.seq == was.seq, btree_map_inv(&self.readers),
            forall|r: u64| #[trigger] self.readers@.contains_key(r) ==> (was.readers@.contains_key(r) || r == self.seq) && self.readers@[r] > 0,
        ensures self.inv(),
    {
        assert forall|t: u64| #[trigger] self.active@.contains_key(t) implies self.in_progress(t) by { assert(was.in_progress(t)); }
        assert forall|k: int| 0 <= k < self.ended@.len() implies self.finished(#[trigger] self.ended@[k]) by { assert(was.finished(was.ended@[k])); }
        assert forall|i: int| 0 <= i < self.history@.len() implies self.accounted(#[trigger] self.history@[i]) by { assert(was.accounted(was.history@[i])); }
    }

    /// A request that read `start` is done: forget what only it needed.
    fn release(&mut self, start: u64)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).history@ == old(self).history@,
            final(self).seq == old(self).seq,
            old(self).ended@.len() <= ENDED_KEPT ==> final(self).forgotten == old(self).forgotten,
            // One request fewer is counted at `start`, and no other count changed.
            !old(self).readers@.contains_key(start) ==> final(self).readers@ == old(self).readers@,
            old(self).readers@.contains_key(start) ==> final(self).readers@ == (if old(self).readers@[start] > 1 {
                old(self).readers@.insert(start, (old(self).readers@[start] - 1) as usize)
            } else {
                old(self).readers@.remove(start)
            }),
    {
        let held = match self.readers.get(&start) { Some(held) => *held, None => 0 };
        if held > 1 {
            self.readers.insert(start, held - 1);
        } else {
            self.readers.remove(&start);
        }
        proof {
            self.same_history(*old(self));
            if !old(self).readers@.contains_key(start) { assert(self.readers@ =~= old(self).readers@); }
        }
        self.forget_ended();
    }

    /// Forget the finished operations no reading request can need: those that
    /// ended before the oldest reading request read the mark (every request
    /// that reads later reads a later value). Beyond [ENDED_KEPT] the oldest
    /// go anyway, and a request that read before them counts as overlapped.
    fn forget_ended(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).history@ == old(self).history@,
            final(self).readers@ == old(self).readers@,
            // An operation that a request may need is dropped only if too many are remembered.
            old(self).ended@.len() <= ENDED_KEPT ==> final(self).forgotten == old(self).forgotten,
            final(self).seq == old(self).seq,
    {
        let mut starts = self.readers.keys();
        let ghost order = vstd::std_specs::iter::IteratorSpec::remaining(&starts);
        let oldest = match starts.next() { Some(start) => *start, None => self.seq };
        assert forall|r: u64| #[trigger] self.readers@.contains_key(r) implies oldest <= r by {
            broadcast use vstd::laws_cmp::lemma_ref_obeys_cmp_spec;
            assert(order.unref().to_set().contains(r));
            let k = choose|k: int| 0 <= k < order.len() && order.unref()[k] == r;
            assert(*order[k] == r && *order[0] == oldest);
            assert(obeys_cmp::<&u64>());
            assert(increasing_seq(order));
            assert(k > 0 ==> <&u64 as OrdSpec>::cmp_spec(&order[0], &order[k]) is Less);
        }
        while self.ended.len() > 0 && self.ended[0].0 <= oldest
            invariant self.inv(), self.history == old(self).history, self.readers == old(self).readers, self.seq == old(self).seq,
                self.ended@.len() <= old(self).ended@.len(),
                old(self).ended@.len() <= ENDED_KEPT ==> self.forgotten == old(self).forgotten,
                forall|r: u64| #[trigger] self.readers@.contains_key(r) ==> oldest <= r,
            decreases self.ended@.len(),
        {
            let ghost was = *self;
            self.ended.pop_front();
            proof { self.dropped_first(was); }
        }
        while self.ended.len() > ENDED_KEPT
            invariant self.inv(), self.history == old(self).history, self.readers == old(self).readers, self.seq == old(self).seq,
                self.ended@.len() <= old(self).ended@.len(),
                old(self).ended@.len() <= ENDED_KEPT ==> self.forgotten == old(self).forgotten,
            decreases self.ended@.len(),
        {
            let ghost was = *self;
            if let Some((end, _)) = self.ended.pop_front() {
                self.forgotten = end;
            }
            proof { self.dropped_first(was); }
        }
    }

    /// Dropping the oldest ended operation keeps the invariant, if no request needs it or `forgotten` records it.
    proof fn dropped_first(self, was: MarkState)
        requires was.inv(), was.ended@.len() > 0, self.ended@ == was.ended@.drop_first(),
            self.history == was.history, self.active == was.active, self.readers == was.readers, self.seq == was.seq,
            self.forgotten == was.forgotten || self.forgotten == was.ended@[0].0,
            self.forgotten == was.ended@[0].0 || forall|r: u64| #[trigger] self.readers@.contains_key(r) ==> was.ended@[0].0 <= r,
        ensures self.inv(),
    {
        assert forall|t: u64| #[trigger] self.active@.contains_key(t) implies self.in_progress(t) by { assert(was.in_progress(t)); }
        assert forall|k: int| 0 <= k < self.ended@.len() implies self.finished(#[trigger] self.ended@[k]) && self.forgotten < self.ended@[k].0 <= self.seq by {
            assert(self.ended@[k] == was.ended@[k + 1]);
            assert(was.finished(was.ended@[k + 1]));
            assert(was.ended@[0].0 < was.ended@[k + 1].0);
        }
        assert forall|i: int| 0 <= i < self.history@.len() implies self.accounted(#[trigger] self.history@[i]) by {
            let op = was.history@[i];
            assert(was.accounted(op));
            if op.ended is Some && exists|k: int| 0 <= k < was.ended@.len() && #[trigger] was.ended@[k] == (op.ended->0, op.scope) {
                let k = choose|k: int| 0 <= k < was.ended@.len() && #[trigger] was.ended@[k] == (op.ended->0, op.scope);
                if k > 0 { assert(self.ended@[k - 1] == was.ended@[k]); }
            }
        }
    }

    /// Whether an operation covering the visa `visa` overlapped a request that read `start`. It says so, too, if it can't
    /// tell: the request is older than the remembered history, or its reading is gone while operations ran.
    fn overlapped(&self, start: u64, visa: VisaReach<'_>) -> (result: bool)
        requires self.inv(),
        ensures
            // No operation that covers the visa and overlapped the request goes unnoticed.
            (exists|i: int| 0 <= i < self.history@.len() && overlaps(#[trigger] self.history@[i], start, visa)) ==> result,
            // A request is refused only for such an operation, or because what happened since it read is not remembered.
            result ==> {
                ||| exists|i: int| 0 <= i < self.history@.len() && overlaps(#[trigger] self.history@[i], start, visa)
                ||| self.forgotten > start
                ||| start != self.seq && !self.readers@.contains_key(start)
            },
    {
        // A request that no longer holds its reading has no history kept for it.
        let unread = start != self.seq && !self.readers.contains_key(&start);
        if self.forgotten > start || unread {
            return true;
        }
        for scope in it: self.active.values()
            invariant
                self.inv(),
                it.seq().unref().to_set() == self.active@.values(),
                forall|j: int| 0 <= j < it.index() ==> !reaches(*#[trigger] it.seq()[j], visa),
        {
            if scope.covers(visa) {
                proof {
                    assert(it.seq().unref()[it.index() as int] == *scope);
                    assert(self.active@.values().contains(*scope));
                    let t = choose|t: u64| #[trigger] self.active@.contains_key(t) && self.active@[t] == *scope;
                    assert(self.in_progress(t));
                }
                return true;
            }
        }
        proof {
            assert forall|i: int| 0 <= i < self.history@.len() && (#[trigger] self.history@[i]).ended is None implies !reaches(self.history@[i].scope, visa) by {
                let s = self.history@[i].scope;
                assert(self.active@.values().contains(s));
            }
        }
        let mut i = self.ended.len();
        while i > 0 && self.ended[i - 1].0 > start
            invariant
                self.inv(), i <= self.ended@.len(),
                forall|k: int| i <= k < self.ended@.len() ==> !reaches((#[trigger] self.ended@[k]).1, visa),
            decreases i,
        {
            i -= 1;
            if self.ended[i].1.covers(visa) {
                assert(self.finished(self.ended@[i as int]));
                return true;
            }
        }
        proof {
            assert forall|j: int| 0 <= j < self.history@.len() implies !overlaps(#[trigger] self.history@[j], start, visa) by {
                assert(self.accounted(self.history@[j]));
            }
        }
        false
    }
}

} // verus!

/// The in-progress mark. One per visa service, in the journal
/// ([crate::journal::Journal::mark]).
///
/// The verifier can't read a mutex or a `Drop`, so this type and its guards only take the
/// lock and call [MarkState], which is proven.
pub struct InvalidationMark {
    state: Mutex<MarkState>,
}

impl Default for InvalidationMark {
    /// A mark that no operation or request has touched.
    fn default() -> Self {
        InvalidationMark {
            state: Mutex::new(MarkState::new()),
        }
    }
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
        self.mark.lock().end(self.token);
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
        self.mark.lock().hold(self.start);
        Reading {
            mark: self.mark.clone(),
            start: self.start,
        }
    }
}

impl Drop for Reading {
    /// The request is done: forget what only it needed.
    fn drop(&mut self) {
        self.mark.lock().release(self.start);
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
        InProgress {
            mark: self,
            token: self.lock().begin(scope),
        }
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
        Reading {
            mark: self.clone(),
            start: self.lock().read(),
        }
    }

    /// Whether an operation covering the visa `visa` overlapped a request
    /// that read `start` ([Self::read]): it was in
    /// progress when the request read `start`, or began since. Called once the
    /// visa is stored. A request older than the remembered history counts as
    /// overlapped, and so does one whose [Reading] was dropped, once any
    /// operation has begun or ended since.
    pub fn overlapped(&self, start: u64, visa: VisaReach<'_>) -> bool {
        self.lock().overlapped(start, visa)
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

/// Concrete answers of [MarkState]. The verifier derives each one from the contracts alone, and `cargo test` checks the
/// real code gives it.
#[cfg(test)]
mod spots {
    use super::*;
    use vstd::pervasive::runtime_assert;

    verus! {

    /// Whether an operation over `scope` that began before a request read the mark, if `before`, else after it, and
    /// ended before the request read, if `over`, else after it, overlaps the request.
    fn overlap(scope: Scope, before: bool, over: bool) -> (result: bool)
        ensures
            result == (!(before && over) && reaches(scope, VisaReach { endpoints: &[], path: &[] })),
    {
        let ghost covered = scope;
        let mut state = MarkState::new();
        let start;
        if before {
            let token = state.begin(scope);
            if over {
                state.end(token);
                start = state.read();
            } else {
                start = state.read();
                state.end(token);
            }
        } else {
            start = state.read();
            let token = state.begin(scope);
            state.end(token);
        }
        proof {
            assert(state.history@.len() == 1);
            assert(state.history@[0].scope == covered && state.history@[0].ended is Some);
        }
        state.overlapped(start, VisaReach { endpoints: &[], path: &[] })
    }

    /// pdd_spot: an operation over every visa overlaps a request it spans, or that it runs in, but not one that read
    /// the mark after it ended.
    #[test]
    fn spot_overlap_follows_the_reading() {
        runtime_assert(overlap(Scope::All, true, false));
        runtime_assert(overlap(Scope::All, false, false));
        runtime_assert(!overlap(Scope::All, true, true));
    }

    /// pdd_refute: an operation in progress at the reading doesn't go unnoticed because it ended before the check.
    #[cfg(pdd_refute = "ended_operation_unnoticed")]
    #[test]
    fn refute_ended_operation_unnoticed() {
        runtime_assert(!overlap(Scope::All, true, false)); // must fail: ended_operation_unnoticed
    }

    /// pdd_spot: an operation that names no actor of the visa doesn't overlap its request.
    #[test]
    fn spot_other_actors_do_not_overlap() {
        runtime_assert(!overlap(Scope::Actors(HashSet::new()), false, false));
    }

    /// pdd_refute: an operation doesn't refuse a request whose visa it doesn't cover.
    #[cfg(pdd_refute = "unrelated_operation_refuses")]
    #[test]
    fn refute_unrelated_operation_refuses() {
        runtime_assert(overlap(Scope::Actors(HashSet::new()), false, false)); // must fail: unrelated_operation_refuses
    }

    } // verus!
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

    /// A number read by a [Reading] that is gone keeps no history: an operation
    /// that ended since is forgotten, so the check cannot say it did not overlap.
    #[test]
    fn test_a_dropped_reading_counts_as_overlapped() {
        let mark = Arc::new(InvalidationMark::default());
        let visa = [ip("fd5a::1")];
        let start = mark.read().start();
        assert!(
            !mark.overlapped_endpoints(start, &visa),
            "nothing ran since"
        );
        drop(mark.begin(actors(&["fd5a::1"])));
        assert!(mark.overlapped_endpoints(start, &visa));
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
