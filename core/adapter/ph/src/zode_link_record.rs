//! The per-peer Zode link record and its state machine (docs/ZODE_LINKS.md
//! rules 1, 2, 6-8, 10, 11 and 13; zl-zipline#250).
//!
//! A Zode keeps one record per peer it links with: its initial link, and
//! each link in its current topology. The record says who owns the link,
//! where to dial it, which connection currently serves it, and how the link
//! is doing. It is pure: it reads no clock and does no I/O. The driver in
//! [crate::zode_links] feeds it [Event]s and performs the [Action]s it
//! returns.
//!
//! The design's states map onto this record and the per-connection state
//! machine in [crate::link_state] like this:
//!
//! | Design state | Here                                    | Connection (`link_state`) |
//! |--------------|-----------------------------------------|---------------------------|
//! | dialing      | [RecordState::Dialing]                  | `Keying` (dialer)         |
//! | keying       | [RecordState::Dialing]                  | `Keying`                  |
//! | CN check     | [RecordState::Dialing]                  | the `KeyingDone` step     |
//! | up           | [RecordState::Up]                       | `Active`                  |
//! | closing      | (unchanged until the connection closes) | `Closing`                 |
//! | closed       | [Event::Closed], then Down/Failed/redial | peer entry dropped        |
//!
//! Every connection-scoped thing hangs off the connection's peer-table
//! entry, so dropping that entry clears it (rule 9). The record only holds
//! the connection's id, and forgets it on [Event::Closed].
//!
//! For `ph-cli link show` (zl-zipline#321) the record also keeps when its
//! state last changed and when and why the link last failed. Both come from
//! the events and the `now` the driver passes in, so the record stays pure.

use crate::zode_links::Owner;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use zpr::packet_info::LinkId;

/// How long the owner of a topology link gives it to come up before it
/// reports `failed` and stops (rule 6). 10 s, not the design's first 5 s
/// (operator decision, 2026-11-14): the non-owner can learn the link about 4 s after the owner
/// (the visa service's VSS start delay plus a NoRoute retry), and the
/// owner's redials must keep going past that.
pub const LINK_UP_WINDOW: Duration = Duration::from_secs(10);

/// The failure an owner's link-up window ending records, and the close
/// reason of an attempt the record closes because it no longer wants it.
pub const WINDOW_ENDED: &str = "the link-up window ended";

/// How soon the owner redials a topology link after an attempt fails inside
/// the link-up window (rule 6: "about once a second"). This covers the
/// owner's topology arriving before the peer's, so that the peer refuses
/// the first attempt under rule 3.
pub const OWNER_REDIAL_INTERVAL: Duration = Duration::from_secs(1);

/// How long the owner of a link with a LAN candidate holds each window's
/// first dial, waiting for a probe reply to verify the candidate
/// (docs/ZBOLT.md, rule L5). A LAN round trip takes milliseconds; one
/// second is generous and costs little against [LINK_UP_WINDOW].
pub const LAN_PROBE_GRACE: Duration = Duration::from_secs(1);

/// The first delay before redialing the initial link (rule 11). Each failed
/// attempt doubles it, up to [INITIAL_LINK_BACKOFF_MAX].
pub const INITIAL_LINK_BACKOFF_MIN: Duration = Duration::from_secs(1);

/// The longest delay between initial-link attempts (rule 11).
pub const INITIAL_LINK_BACKOFF_MAX: Duration = Duration::from_secs(30);

// Every per-attempt bound on a Zode link fits inside the link-up window, so
// an owner's attempt ends on its own before the window does.
const _: () = assert!(
    crate::config::ZODE_KEYING_TIMEOUT.as_millis() + crate::config::ZODE_HELLO_TIMEOUT.as_millis()
        < LINK_UP_WINDOW.as_millis()
);

/// The two kinds of Zode link ("Kinds of link").
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// From this Zode's own config. This Zode owns it and retries it with
    /// backoff until it comes back (rule 11). Never failed.
    Initial,
    /// From `setTopology`. One attempt per `setTopology` (rules 6 and 13).
    Topology,
}

/// How a link is doing, as the record tracks it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecordState {
    /// Nothing under way: a non-owner waiting for its peer to dial, or an
    /// owner waiting for the address to dial ([Event::Held]).
    Idle,
    /// Bringing the link up. For a topology link the owner's link-up window
    /// ends at `window_ends`; the initial link has no window.
    Dialing { window_ends: Option<Instant> },
    /// Up: the connection is Active with the peer's CN verified (rule 7).
    Up,
    /// The owner's link-up window ended without the link coming up (rule 6).
    Failed,
    /// The link was up and was lost (rule 10). The initial link keeps
    /// redialing in this state (rule 11).
    Down,
}

/// The last outcome a link reached: what the link-state report says about
/// it. `None` until there is one ("Reporting summary").
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Up,
    Down,
    Failed,
}

/// Which timer fired. Both carry the record's logical clock from when they
/// were armed, so a timer armed before a state change is ignored.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Timer {
    /// The owner's link-up window ended (rule 6).
    WindowEnd,
    /// Time to redial (rule 6 inside the window, rule 11 for the initial link).
    Redial,
    /// The owner's held first dial may wait no longer (docs/ZBOLT.md, L5).
    LanGrace,
}

/// What happened to a link, fed to [LinkRecord::handle].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Bring the link up: at startup for the initial link, and on every
    /// `setTopology` that contains a topology link (rule 13). It carries who
    /// dials the link from now on; an up link keeps its owner.
    Start(Owner),
    /// A `setTopology` names this Zode the owner, with no address to dial yet
    /// (ZODE_LINKS.md rule 13b): unless the link is up, wait for a later one.
    Held,
    /// The driver started an attempt; `LinkId` is its connection.
    Dialed(LinkId),
    /// The driver could not start an attempt; the text says why (for
    /// example, no route).
    DialFailed(String),
    /// The connection `LinkId` went Active with the peer's CN verified.
    Up(LinkId),
    /// The connection `LinkId` closed and its peer entry was dropped. The
    /// text names the stage it closed at
    /// ([crate::link_state::LinkStateWrapper::close_reason]).
    Closed(LinkId, String),
    /// A timer fired, armed when the record's logical clock was `clock`.
    Timer { timer: Timer, clock: u64 },
    /// A probe reply verified the link's LAN candidate in the current
    /// window (docs/ZBOLT.md, L4).
    PathVerified,
}

/// What the driver must do for a record.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Dial the peer, then feed back [Event::Dialed] or [Event::DialFailed].
    Dial,
    /// Close the connection `LinkId` (an attempt the window gave up on).
    Close(LinkId),
    /// Fire `timer` after `after`, carrying `clock`.
    Arm {
        timer: Timer,
        after: Duration,
        clock: u64,
    },
}

/// One Zode link: everything this Zode tracks about the link to one peer.
#[derive(Clone, Debug)]
pub struct LinkRecord {
    /// Initial or topology link.
    pub kind: Kind,
    /// Who dials it (see [crate::zode_links::link_owner]). While the link is
    /// up, the end that dialed it, even if the topology has since named the
    /// other end (`Link.reverseDial`).
    pub owner: Owner,
    /// The peer's substrate address, which the owner dials and the
    /// non-owner punches (docs/ZBOLT.md, "Punching"). `None` only
    /// when the peer owns the link, it is up, or this Zode waits for the
    /// address ([Event::Held]): the visa service may not know the address of
    /// a Zode that dials in, or may hold one back (ZODE_LINKS.md rule 13b).
    pub dial_addr: Option<SocketAddr>,
    /// The peer's LAN candidate (`Link.lanPeer`, docs/ZBOLT.md), which both
    /// ends probe. Like `dial_addr` it is an input, rewritten by every
    /// `setTopology`; while it is set, the owner holds each window's first
    /// dial for up to [LAN_PROBE_GRACE] (L5).
    pub lan_peer: Option<SocketAddr>,
    /// The `window_ends` of the owner window in which a triggered check
    /// (A2, see `zode_links`) last started a probe run: at most one per
    /// window. Kept on the record, not with the pair key, so a topology
    /// that drops and restores the LAN fields inside a window does not
    /// allow a second one.
    pub lan_triggered: Option<Instant>,
    /// The connection currently serving the link: an attempt or the up
    /// link. `None` when there is none.
    pub link_id: Option<LinkId>,
    /// How the link is doing.
    pub state: RecordState,
    /// The link attempt its report names (vs.capnp
    /// `LinkStateReport.attempt`): the topology version that opened the
    /// owner's current or last link-up window, or was applied while it was
    /// open. 0 until a topology opens one. Set by the driver
    /// ([crate::zode_links::receive_topology]).
    pub attempt: u64,
    /// The loss epoch at which this Zode last lost the link while up
    /// (vs.capnp `LinkStateReport.lost`); 0 if it has not. Set by the
    /// driver when the record's outcome moves to `down`
    /// ([crate::zode_links::ZodeLinkTable::register_loss]).
    pub lost: u64,
    /// What the link-state report says about the link.
    pub outcome: Option<Outcome>,
    /// When `state` last changed, or the record was made.
    pub since: Instant,
    /// When and why the link last failed: an owner's attempt that ended
    /// without the link coming up, or an up link that was lost. Kept until
    /// the link is next up.
    pub last_failure: Option<(Instant, String)>,
    /// The base delay before the next initial-link redial.
    backoff: Duration,
    /// Logical clock: bumped on every state change, so timers armed in an
    /// earlier state are recognised as stale.
    clock: u64,
    /// The attempt the window's end aborted, until its connection closes:
    /// if it was refused just before the end, that refusal is the window's
    /// last attempt.
    aborted: Option<LinkId>,
    /// The logical clock when `last_failure` was set: equal to `clock` when
    /// it failed in the current state (an attempt in this window).
    failure_clock: u64,
    /// Set while the owner holds the current window's first dial (L5),
    /// until [Timer::LanGrace] or [Event::PathVerified]. Any state change
    /// clears it.
    holding_first_dial: bool,
    /// Jitter source: a uniform number in [0, 1).
    jitter: fn() -> f64,
}

impl LinkRecord {
    /// A new record, idle since `now`. `jitter` returns a uniform number in
    /// [0, 1) and spreads initial-link redials; see [jittered].
    pub fn new(
        kind: Kind,
        owner: Owner,
        dial_addr: Option<SocketAddr>,
        jitter: fn() -> f64,
        now: Instant,
    ) -> Self {
        LinkRecord {
            kind,
            owner,
            dial_addr,
            lan_peer: None,
            lan_triggered: None,
            link_id: None,
            state: RecordState::Idle,
            attempt: 0,
            lost: 0,
            outcome: None,
            since: now,
            last_failure: None,
            backoff: INITIAL_LINK_BACKOFF_MIN,
            clock: 0,
            failure_clock: 0,
            aborted: None,
            holding_first_dial: false,
            jitter,
        }
    }

    /// Feed one event at time `now`, and return what the driver must do.
    pub fn handle(&mut self, event: Event, now: Instant) -> Vec<Action> {
        match event {
            Event::Start(owner) => self.start(owner, now),
            Event::Held if self.state == RecordState::Up => Vec::new(),
            Event::Held => self.wait_as(Owner::ThisZode, now),
            Event::Dialed(link_id) => {
                if self.is_retrying() {
                    self.link_id = Some(link_id);
                    Vec::new()
                } else {
                    // The attempt is no longer wanted (the window ended or
                    // the link came up another way): close it.
                    vec![Action::Close(link_id)]
                }
            }
            Event::DialFailed(reason) => self.attempt_failed(now, reason),
            Event::Up(link_id) => self.up(link_id, now),
            Event::Closed(link_id, reason) if self.link_id == Some(link_id) => {
                self.link_id = None;
                if self.state == RecordState::Up {
                    self.lost(now, reason)
                } else {
                    self.attempt_failed(now, reason)
                }
            }
            // The attempt the window's end aborted has closed. If it was
            // already closing for its own reason (say, refused just before
            // the end), that reason names the window's last attempt, unless
            // a retry has started since. If the window's close was its
            // first, its reason is [WINDOW_ENDED] and the failure stands.
            Event::Closed(link_id, reason) if self.aborted == Some(link_id) => {
                self.aborted = None;
                if self.state == RecordState::Failed
                    && reason != WINDOW_ENDED
                    && let Some((_, why)) = self.last_failure.as_mut()
                {
                    *why = format!("{WINDOW_ENDED}; last attempt: {reason}");
                }
                Vec::new()
            }
            // A connection this record no longer tracks.
            Event::Closed(..) => Vec::new(),
            Event::Timer { clock, .. } if clock != self.clock => Vec::new(),
            Event::Timer {
                timer: Timer::WindowEnd,
                ..
            } => self.window_ended(now),
            Event::Timer {
                timer: Timer::Redial,
                ..
            } => self.redial(),
            Event::Timer {
                timer: Timer::LanGrace,
                ..
            }
            | Event::PathVerified => self.release_first_dial(),
        }
    }

    /// Whether the connection `link_id` is this record's: the one serving
    /// it, or the attempt the window's end aborted, until it closes.
    pub fn tracks(&self, link_id: LinkId) -> bool {
        self.link_id == Some(link_id) || self.aborted == Some(link_id)
    }

    /// Whether this record is trying to bring its link up: it may dial.
    fn is_retrying(&self) -> bool {
        match self.kind {
            Kind::Topology => matches!(self.state, RecordState::Dialing { .. }),
            Kind::Initial => matches!(self.state, RecordState::Dialing { .. } | RecordState::Down),
        }
    }

    /// Start: the owner of an idle, failed or down topology link opens a
    /// window and dials (rules 6 and 13); the initial link dials once at
    /// startup (rule 11). The non-owner never dials (rule 2), and a link
    /// already up or under way is left alone.
    ///
    /// If `owner` is not the record's, the link changes owner first
    /// ([LinkRecord::wait_as]), unless it is up: the new owner then
    /// counts at the next start after a loss.
    ///
    /// With a LAN candidate, the owner's window opens the same way but its
    /// first dial is held until the candidate verifies or
    /// [LAN_PROBE_GRACE] passes (L5), so the dial can go to the verified
    /// address.
    fn start(&mut self, owner: Owner, now: Instant) -> Vec<Action> {
        if owner != self.owner && self.state != RecordState::Up {
            let closes = self.wait_as(owner, now);
            // Only an owner has an attempt to close, so a new owner has none.
            if owner == Owner::Peer {
                return closes;
            }
        }
        if self.owner != Owner::ThisZode {
            return Vec::new();
        }
        match (self.kind, self.state) {
            (Kind::Topology, RecordState::Idle | RecordState::Failed | RecordState::Down) => {
                // "Reporting contract": `failed` is listed only while the
                // record is Failed. A retry clears it, so the link is not
                // listed until the retry resolves (and a retry that fails is
                // a new failure). A down link stays down meanwhile.
                if self.state == RecordState::Failed {
                    self.outcome = None;
                }
                let window_ends = now + LINK_UP_WINDOW;
                self.enter(
                    RecordState::Dialing {
                        window_ends: Some(window_ends),
                    },
                    now,
                );
                let window_end = self.arm(Timer::WindowEnd, LINK_UP_WINDOW);
                if self.lan_peer.is_some() {
                    self.holding_first_dial = true;
                    vec![self.arm(Timer::LanGrace, LAN_PROBE_GRACE), window_end]
                } else {
                    vec![Action::Dial, window_end]
                }
            }
            (Kind::Initial, RecordState::Idle) => {
                self.enter(RecordState::Dialing { window_ends: None }, now);
                vec![Action::Dial]
            }
            _ => Vec::new(),
        }
    }

    /// `owner` dials this link, which is not up, from now on, but not yet. The
    /// record starts over in place, waiting: any window ends (its timers go stale), an attempt in flight is
    /// closed, and `failed` is no longer listed. A `down`, `lost` and the last
    /// failure stay, so a loss the visa service has not heard of is still
    /// reported.
    fn wait_as(&mut self, owner: Owner, now: Instant) -> Vec<Action> {
        self.set_owner(owner);
        let waiting = match self.outcome {
            Some(Outcome::Down) => RecordState::Down,
            _ => {
                self.outcome = None;
                RecordState::Idle
            }
        };
        self.enter(waiting, now);
        self.abort_attempt()
    }

    /// Make `owner` the end that dials the link. The attempt belonged to the
    /// old owner; the driver names the new one's when its window opens.
    fn set_owner(&mut self, owner: Owner) {
        self.owner = owner;
        self.attempt = 0;
    }

    /// Close the attempt in flight, if there is one, and keep it as `aborted`
    /// until its connection closes.
    fn abort_attempt(&mut self) -> Vec<Action> {
        self.aborted = self.link_id.take();
        self.aborted.map(Action::Close).into_iter().collect()
    }

    /// An attempt failed before the link came up (or could not start), for
    /// `reason`, which the record keeps as its last failure. Inside the
    /// window the owner redials after [OWNER_REDIAL_INTERVAL] (rule 6); the
    /// initial link redials with backoff (rule 11).
    fn attempt_failed(&mut self, now: Instant, reason: String) -> Vec<Action> {
        if !self.is_retrying() {
            return Vec::new();
        }
        self.fail(now, reason);
        match (self.kind, self.state) {
            (
                Kind::Topology,
                RecordState::Dialing {
                    window_ends: Some(ends),
                },
            ) => {
                if now + OWNER_REDIAL_INTERVAL < ends {
                    vec![self.arm(Timer::Redial, OWNER_REDIAL_INTERVAL)]
                } else {
                    // Too late to redial; the window end reports failed.
                    Vec::new()
                }
            }
            (Kind::Initial, _) => {
                let after = jittered(self.backoff, (self.jitter)());
                self.backoff = (self.backoff * 2).min(INITIAL_LINK_BACKOFF_MAX);
                vec![self.arm(Timer::Redial, after)]
            }
            _ => Vec::new(),
        }
    }

    /// The redial timer fired: dial again if still retrying and no attempt
    /// is in flight.
    fn redial(&mut self) -> Vec<Action> {
        if self.is_retrying() && self.link_id.is_none() {
            vec![Action::Dial]
        } else {
            Vec::new()
        }
    }

    /// The held first dial goes now (L5): its grace ended, or the LAN
    /// candidate verified, whichever came first. Anything else (no dial
    /// held, or the hold already over) changes nothing: a later
    /// verification only changes where the next redial goes.
    fn release_first_dial(&mut self) -> Vec<Action> {
        if !self.holding_first_dial || !matches!(self.state, RecordState::Dialing { .. }) {
            return Vec::new();
        }
        self.holding_first_dial = false;
        vec![Action::Dial]
    }

    /// The owner's window ended without the link up: abort any attempt in
    /// flight, report failed and stop (rule 6). Only a later `setTopology`
    /// tries again (rule 13). The last failure says so, and names the last
    /// attempt's failure if it was in this window.
    fn window_ended(&mut self, now: Instant) -> Vec<Action> {
        if !matches!(
            self.state,
            RecordState::Dialing {
                window_ends: Some(_)
            }
        ) {
            return Vec::new();
        }
        let reason = match &self.last_failure {
            Some((_, attempt)) if self.failure_clock == self.clock => {
                format!("{WINDOW_ENDED}; last attempt: {attempt}")
            }
            _ => WINDOW_ENDED.to_owned(),
        };
        self.fail(now, reason);
        self.enter(RecordState::Failed, now);
        self.outcome = Some(Outcome::Failed);
        // The aborted attempt may already be closing (refused just before
        // the end); its close reason completes this failure when it comes.
        self.abort_attempt()
    }

    /// The connection `link_id` went Active with the CN verified (rules 7
    /// and 8). A replacement connection (rule 5) takes over the record. If it
    /// is not this Zode's attempt, the peer dialed it and owns the link: the
    /// topology may have moved the dial while this Zode's own link was still
    /// up. The last failure is forgotten.
    fn up(&mut self, link_id: LinkId, now: Instant) -> Vec<Action> {
        let mut actions = Vec::new();
        if self.kind == Kind::Topology
            && self.owner == Owner::ThisZode
            && self.link_id != Some(link_id)
        {
            self.set_owner(Owner::Peer);
        }
        if let Some(previous) = self.link_id.filter(|id| *id != link_id) {
            // An attempt of ours that the up link made redundant.
            if self.state != RecordState::Up {
                actions.push(Action::Close(previous));
            }
        }
        self.link_id = Some(link_id);
        self.last_failure = None;
        self.enter(RecordState::Up, now);
        self.outcome = Some(Outcome::Up);
        if self.kind == Kind::Initial {
            self.backoff = INITIAL_LINK_BACKOFF_MIN;
        }
        actions
    }

    /// The up link was lost for `reason` (rules 10 and 11), which the
    /// record keeps as its last failure. A topology link goes down and stays
    /// down: nobody redials it. The initial link goes down and redials with
    /// backoff.
    fn lost(&mut self, now: Instant, reason: String) -> Vec<Action> {
        self.fail(now, reason);
        self.enter(RecordState::Down, now);
        self.outcome = Some(Outcome::Down);
        if self.kind == Kind::Initial {
            let after = jittered(self.backoff, (self.jitter)());
            self.backoff = (self.backoff * 2).min(INITIAL_LINK_BACKOFF_MAX);
            return vec![self.arm(Timer::Redial, after)];
        }
        Vec::new()
    }

    /// Keep `reason` as the link's last failure, at `now`, in the current
    /// state.
    fn fail(&mut self, now: Instant, reason: String) {
        self.last_failure = Some((now, reason));
        self.failure_clock = self.clock;
    }

    /// Change state at `now`, bumping the logical clock so older timers go
    /// stale, and ending any held dial. `since` moves only when the state
    /// actually changes.
    fn enter(&mut self, state: RecordState, now: Instant) {
        if state != self.state {
            self.since = now;
        }
        self.state = state;
        self.holding_first_dial = false;
        self.clock = self.clock.wrapping_add(1);
    }

    /// An [Action::Arm] for `timer` after `after`, at the current clock.
    fn arm(&self, timer: Timer, after: Duration) -> Action {
        Action::Arm {
            timer,
            after,
            clock: self.clock,
        }
    }
}

/// `base` with jitter: a delay uniform in [base / 2, base), given `unit`
/// uniform in [0, 1). Spreading redials keeps endpoints that lost their
/// relay together from redialing in lockstep.
pub fn jittered(base: Duration, unit: f64) -> Duration {
    base.mul_f64(0.5 + 0.5 * unit.clamp(0.0, 1.0))
}

/// A uniform number in [0, 1) from the system RNG, the production jitter
/// source for [LinkRecord::new].
pub fn system_jitter() -> f64 {
    let mut bytes = [0u8; 8];
    aws_lc_rs::rand::fill(&mut bytes).expect("OS RNG failed");
    (u64::from_le_bytes(bytes) >> 11) as f64 / (1u64 << 53) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed jitter source: the midpoint, so delays are 3/4 of the base.
    fn mid_jitter() -> f64 {
        0.5
    }

    fn record(kind: Kind, owner: Owner) -> LinkRecord {
        LinkRecord::new(
            kind,
            owner,
            Some("10.0.0.9:5000".parse().unwrap()),
            mid_jitter,
            Instant::now(),
        )
    }

    /// The connection `link_id` closed, for a reason no test checks.
    fn closed(link_id: LinkId) -> Event {
        Event::Closed(link_id, "closed".to_owned())
    }

    /// An attempt could not start, for a reason no test checks.
    fn dial_failed() -> Event {
        Event::DialFailed("cannot dial".to_owned())
    }

    /// The clock carried by the first `Arm` of `timer` in `actions`.
    fn armed(actions: &[Action], timer: Timer) -> (Duration, u64) {
        actions
            .iter()
            .find_map(|a| match a {
                Action::Arm {
                    timer: t,
                    after,
                    clock,
                } if *t == timer => Some((*after, *clock)),
                _ => None,
            })
            .expect("timer armed")
    }

    // ---- topology link, this Zode owns it (rules 1, 6, 7, 10, 13) ----

    /// Owner: Idle -> Dialing on Start. It dials and arms the window.
    #[test]
    fn owner_idle_to_dialing_on_start() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        let actions = r.handle(Event::Start(r.owner), now);
        assert_eq!(
            r.state,
            RecordState::Dialing {
                window_ends: Some(now + LINK_UP_WINDOW)
            }
        );
        assert_eq!(actions[0], Action::Dial);
        assert_eq!(armed(&actions, Timer::WindowEnd).0, LINK_UP_WINDOW);
        assert_eq!(
            r.outcome, None,
            "nothing to report while the first window is open"
        );
    }

    /// Owner: Dialing records the attempt's connection.
    #[test]
    fn owner_dialing_records_the_attempt() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        assert!(r.handle(Event::Dialed(7), now).is_empty());
        assert_eq!(r.link_id, Some(7));
    }

    /// Owner: Dialing -> Up when the connection goes Active.
    #[test]
    fn owner_dialing_to_up() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        r.handle(Event::Dialed(7), now);
        assert!(r.handle(Event::Up(7), now).is_empty());
        assert_eq!(r.state, RecordState::Up);
        assert_eq!(r.outcome, Some(Outcome::Up));
    }

    /// Owner: an attempt that fails inside the window is redialed after
    /// about a second.
    #[test]
    fn owner_failed_attempt_redials_inside_window() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        r.handle(Event::Dialed(7), now);
        let actions = r.handle(closed(7), now + Duration::from_millis(300));
        let (after, clock) = armed(&actions, Timer::Redial);
        assert_eq!(after, OWNER_REDIAL_INTERVAL);
        assert_eq!(r.link_id, None);
        assert!(matches!(r.state, RecordState::Dialing { .. }));
        assert_eq!(
            r.handle(
                Event::Timer {
                    timer: Timer::Redial,
                    clock
                },
                now + Duration::from_millis(1300)
            ),
            vec![Action::Dial]
        );
    }

    /// Owner: a start failure counts as a failed attempt.
    #[test]
    fn owner_dial_failure_redials_inside_window() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        let actions = r.handle(dial_failed(), now);
        assert_eq!(armed(&actions, Timer::Redial).0, OWNER_REDIAL_INTERVAL);
    }

    /// Owner: no redial is armed once it would land past the window.
    #[test]
    fn owner_no_redial_past_the_window() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        r.handle(Event::Dialed(7), now);
        assert!(
            r.handle(closed(7), now + LINK_UP_WINDOW - OWNER_REDIAL_INTERVAL / 2)
                .is_empty()
        );
    }

    /// Operator decision, 2026-11-14: the non-owner can learn the link well after the owner.
    /// When the owner already has a VSS session as the non-owner
    /// authenticates, the visa service sends the owner the link at once
    /// but reaches the non-owner only after its VSS start delay (3 s) and
    /// a NoRoute retry (1 s); zode-reroute-test.sh saw 4.2 s. An attempt
    /// refused (rule 3) that late must still be followed by a redial
    /// inside the window, or the link ends failed although both ends are
    /// healthy.
    #[test]
    fn owner_redials_after_the_non_owners_topology_lag() {
        const NON_OWNER_TOPOLOGY_LAG: Duration = Duration::from_millis(4500);
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        r.handle(Event::Dialed(7), now);
        let actions = r.handle(closed(7), now + NON_OWNER_TOPOLOGY_LAG);
        assert_eq!(armed(&actions, Timer::Redial).0, OWNER_REDIAL_INTERVAL);
    }

    /// Owner: the window ends -> Failed; the attempt in flight is aborted
    /// and nothing redials.
    #[test]
    fn owner_window_end_to_failed_aborts_attempt() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        let start = r.handle(Event::Start(r.owner), now);
        let (_, window_clock) = armed(&start, Timer::WindowEnd);
        r.handle(Event::Dialed(7), now);
        let actions = r.handle(
            Event::Timer {
                timer: Timer::WindowEnd,
                clock: window_clock,
            },
            now + LINK_UP_WINDOW,
        );
        assert_eq!(actions, vec![Action::Close(7)]);
        assert_eq!(r.state, RecordState::Failed);
        assert_eq!(r.outcome, Some(Outcome::Failed));
        assert_eq!(r.link_id, None);
        // The aborted connection's close changes nothing, and a late
        // redial timer is stale.
        assert!(r.handle(closed(7), now + LINK_UP_WINDOW).is_empty());
        assert!(
            r.handle(
                Event::Timer {
                    timer: Timer::Redial,
                    clock: window_clock
                },
                now + LINK_UP_WINDOW
            )
            .is_empty()
        );
        assert_eq!(r.state, RecordState::Failed);
    }

    /// Owner: an attempt that only starts after the window ended is closed.
    #[test]
    fn owner_attempt_started_after_window_is_closed() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        let start = r.handle(Event::Start(r.owner), now);
        let (_, clock) = armed(&start, Timer::WindowEnd);
        r.handle(
            Event::Timer {
                timer: Timer::WindowEnd,
                clock,
            },
            now + LINK_UP_WINDOW,
        );
        assert_eq!(
            r.handle(Event::Dialed(8), now + LINK_UP_WINDOW),
            vec![Action::Close(8)]
        );
    }

    /// Owner: a stale window timer after Up is ignored.
    #[test]
    fn owner_stale_timer_after_up_is_ignored() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        let start = r.handle(Event::Start(r.owner), now);
        let (_, clock) = armed(&start, Timer::WindowEnd);
        r.handle(Event::Dialed(7), now);
        r.handle(Event::Up(7), now);
        assert!(
            r.handle(
                Event::Timer {
                    timer: Timer::WindowEnd,
                    clock
                },
                now + LINK_UP_WINDOW
            )
            .is_empty()
        );
        assert_eq!(r.state, RecordState::Up);
    }

    /// Owner: Up -> Down on loss, and it does not redial (rule 10).
    #[test]
    fn owner_up_to_down_on_loss_without_redial() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        r.handle(Event::Dialed(7), now);
        r.handle(Event::Up(7), now);
        assert!(r.handle(closed(7), now).is_empty());
        assert_eq!(r.state, RecordState::Down);
        assert_eq!(r.outcome, Some(Outcome::Down));
        assert_eq!(r.link_id, None);
    }

    /// Owner: Start again (a later setTopology, rule 13) retries a Down
    /// link once; it stays reported down until the attempt resolves.
    #[test]
    fn owner_start_retries_down() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.state = RecordState::Down;
        r.outcome = Some(Outcome::Down);
        let actions = r.handle(Event::Start(r.owner), now);
        assert_eq!(actions[0], Action::Dial);
        assert!(matches!(r.state, RecordState::Dialing { .. }));
        assert_eq!(r.outcome, Some(Outcome::Down));
    }

    /// Reporting contract: failed -> retry (not listed) -> failed again.
    /// `failed` is listed only while the record is Failed; a retry clears
    /// it, and a retry that runs out its window is a new failure.
    #[test]
    fn owner_failed_retry_is_unlisted_then_failed_again() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        let start = r.handle(Event::Start(r.owner), now);
        let (_, clock) = armed(&start, Timer::WindowEnd);
        r.handle(
            Event::Timer {
                timer: Timer::WindowEnd,
                clock,
            },
            now + LINK_UP_WINDOW,
        );
        assert_eq!(r.outcome, Some(Outcome::Failed));

        let later = now + LINK_UP_WINDOW * 3;
        let retry = r.handle(Event::Start(r.owner), later);
        assert_eq!(retry[0], Action::Dial);
        assert_eq!(r.outcome, None, "a retrying link is not listed");

        let (_, clock) = armed(&retry, Timer::WindowEnd);
        r.handle(
            Event::Timer {
                timer: Timer::WindowEnd,
                clock,
            },
            later + LINK_UP_WINDOW,
        );
        assert_eq!(r.state, RecordState::Failed);
        assert_eq!(r.outcome, Some(Outcome::Failed), "listed failed again");
    }

    /// Owner: Start leaves an Up link, or one already dialing, alone.
    #[test]
    fn owner_start_leaves_up_and_dialing_alone() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        assert!(r.handle(Event::Start(r.owner), now).is_empty());
        r.handle(Event::Dialed(7), now);
        r.handle(Event::Up(7), now);
        assert!(r.handle(Event::Start(r.owner), now).is_empty());
        assert_eq!(r.state, RecordState::Up);
    }

    /// A close of a connection the record does not track changes nothing.
    #[test]
    fn closed_of_untracked_connection_is_ignored() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        r.handle(Event::Dialed(7), now);
        r.handle(Event::Up(7), now);
        assert!(r.handle(closed(99), now).is_empty());
        assert_eq!(r.state, RecordState::Up);
    }

    // ---- topology link, the peer owns it (rules 2, 8, 10) ----

    /// Non-owner: Start never dials.
    #[test]
    fn non_owner_never_dials() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::Peer);
        assert!(r.handle(Event::Start(r.owner), now).is_empty());
        assert_eq!(r.state, RecordState::Idle);
        assert!(r.handle(dial_failed(), now).is_empty());
    }

    /// Non-owner: Idle -> Up when the owner's link is accepted.
    #[test]
    fn non_owner_idle_to_up() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::Peer);
        r.handle(Event::Up(4), now);
        assert_eq!(r.state, RecordState::Up);
        assert_eq!(r.outcome, Some(Outcome::Up));
    }

    /// Non-owner: Up -> Down on loss, and Down -> Up when the owner comes
    /// back. Never Failed.
    #[test]
    fn non_owner_up_down_up_never_failed() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::Peer);
        r.handle(Event::Up(4), now);
        assert!(r.handle(closed(4), now + LINK_UP_WINDOW * 2).is_empty());
        assert_eq!(r.state, RecordState::Down);
        assert!(
            r.handle(Event::Start(r.owner), now).is_empty(),
            "the non-owner waits"
        );
        r.handle(Event::Up(5), now);
        assert_eq!(r.state, RecordState::Up);
        assert_ne!(r.outcome, Some(Outcome::Failed));
    }

    /// Rule 5: a replacing connection takes over an Up record, and the
    /// replaced connection's later close changes nothing.
    #[test]
    fn replacement_connection_takes_over() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::Peer);
        r.handle(Event::Up(4), now);
        assert!(r.handle(Event::Up(5), now).is_empty());
        assert_eq!(r.link_id, Some(5));
        assert!(r.handle(closed(4), now).is_empty());
        assert_eq!(r.state, RecordState::Up);
    }

    // ---- the owner changes (Link.reverseDial, org-zpr/zl-zipline#382) ----

    /// The peer becomes the owner of a link in each state that is not up: any
    /// attempt in flight is closed, `failed` is no longer listed, `down` is,
    /// and the record waits. What it knows of past losses stays.
    #[test]
    fn losing_the_dial_leaves_the_record_waiting() {
        let now = Instant::now();
        let window = RecordState::Dialing {
            window_ends: Some(now + LINK_UP_WINDOW),
        };
        let (down, failed) = (Some(Outcome::Down), Some(Outcome::Failed));
        // (state, outcome, attempt in flight) -> (state, outcome)
        for (state, outcome, link_id, state_after, outcome_after) in [
            (RecordState::Idle, None, None, RecordState::Idle, None),
            (window, None, Some(7), RecordState::Idle, None),
            (window, None, None, RecordState::Idle, None),
            (window, down, Some(7), RecordState::Down, down),
            (RecordState::Failed, failed, None, RecordState::Idle, None),
            (RecordState::Down, down, None, RecordState::Down, down),
        ] {
            let mut r = record(Kind::Topology, Owner::ThisZode);
            (r.state, r.outcome, r.link_id) = (state, outcome, link_id);
            (r.attempt, r.lost) = (4, 3);
            r.last_failure = Some((now, "lost".to_owned()));
            let actions = r.handle(Event::Start(Owner::Peer), now);
            let what = format!("{state:?}, {outcome:?}");
            let closes: Vec<Action> = link_id.map(Action::Close).into_iter().collect();
            assert_eq!(actions, closes, "{what}");
            assert_eq!(r.owner, Owner::Peer, "{what}");
            assert_eq!((r.state, r.outcome), (state_after, outcome_after), "{what}");
            assert_eq!(r.link_id, None, "{what}");
            assert_eq!(r.attempt, 0, "{what}: a non-owner names no attempt");
            assert_eq!(r.lost, 3, "{what}");
            assert_eq!(last_failure(&r), Some((now, "lost")), "{what}");
        }
    }

    /// This Zode becomes the owner of a link in each state a non-owner can be
    /// in that is not up: it opens a window. A down link stays listed.
    #[test]
    fn gaining_the_dial_opens_a_window() {
        let now = Instant::now();
        for (state, outcome) in [
            (RecordState::Idle, None),
            (RecordState::Down, Some(Outcome::Down)),
        ] {
            let mut r = record(Kind::Topology, Owner::Peer);
            (r.state, r.outcome, r.lost) = (state, outcome, 3);
            let actions = r.handle(Event::Start(Owner::ThisZode), now);
            assert_eq!(actions[0], Action::Dial, "{state:?}");
            assert_eq!(armed(&actions, Timer::WindowEnd).0, LINK_UP_WINDOW);
            assert_eq!(r.owner, Owner::ThisZode);
            assert!(matches!(r.state, RecordState::Dialing { .. }), "{state:?}");
            assert_eq!((r.outcome, r.lost), (outcome, 3), "{state:?}");
        }
    }

    /// An up link keeps the owner that dialed it, whatever a topology says;
    /// after a loss the next topology's owner counts.
    #[test]
    fn an_up_link_keeps_its_owner_until_it_is_lost() {
        let now = Instant::now();
        for (dialed_by, new_owner) in [
            (Owner::ThisZode, Owner::Peer),
            (Owner::Peer, Owner::ThisZode),
        ] {
            let mut r = record(Kind::Topology, dialed_by);
            r.handle(Event::Start(dialed_by), now);
            if dialed_by == Owner::ThisZode {
                r.handle(Event::Dialed(7), now);
            }
            r.handle(Event::Up(7), now);
            assert!(r.handle(Event::Start(new_owner), now).is_empty());
            assert_eq!((r.state, r.owner), (RecordState::Up, dialed_by));
            assert_eq!(r.link_id, Some(7));

            r.handle(closed(7), now);
            let actions = r.handle(Event::Start(new_owner), now);
            assert_eq!(r.owner, new_owner);
            assert_eq!(
                actions.contains(&Action::Dial),
                new_owner == Owner::ThisZode
            );
        }
    }

    /// Nothing from the old window acts after the peer became the owner: not
    /// its timers, not a dial it held for the LAN candidate, and an attempt
    /// that only now started is closed. Nor when the dial comes back: the new
    /// window has timers of its own.
    #[test]
    fn a_window_ends_with_the_ownership() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.lan_peer = Some("10.1.0.7:5000".parse().unwrap());
        let start = r.handle(Event::Start(Owner::ThisZode), now);
        let (_, clock) = armed(&start, Timer::LanGrace);
        let old_timers = [Timer::LanGrace, Timer::WindowEnd, Timer::Redial]
            .map(|timer| Event::Timer { timer, clock });
        r.handle(Event::Start(Owner::Peer), now);
        for event in old_timers.iter().chain([&Event::PathVerified]) {
            assert!(r.handle(event.clone(), now).is_empty(), "{event:?}");
        }
        assert_eq!(
            r.handle(Event::Dialed(8), now),
            vec![Action::Close(8)],
            "a late dial"
        );
        assert_eq!((r.state, r.outcome), (RecordState::Idle, None));

        r.handle(Event::Start(Owner::ThisZode), now);
        for event in old_timers {
            assert!(r.handle(event.clone(), now).is_empty(), "{event:?}");
        }
        assert!(matches!(r.state, RecordState::Dialing { .. }));
    }

    /// A connection the peer dialed that replaces one this Zode dialed (rule
    /// 5) makes the peer the owner: `owner` names the end that dialed.
    #[test]
    fn a_replacement_the_peer_dialed_makes_it_the_owner() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.handle(Event::Start(Owner::ThisZode), now);
        r.handle(Event::Dialed(7), now);
        r.handle(Event::Up(7), now);
        assert_eq!(r.owner, Owner::ThisZode);
        r.handle(Event::Up(8), now);
        assert_eq!((r.owner, r.link_id), (Owner::Peer, Some(8)));
    }

    // ---- the initial link (rule 11) ----

    /// Initial: Idle -> Dialing on Start, with no window.
    #[test]
    fn initial_idle_to_dialing() {
        let now = Instant::now();
        let mut r = record(Kind::Initial, Owner::ThisZode);
        assert_eq!(r.handle(Event::Start(r.owner), now), vec![Action::Dial]);
        assert_eq!(r.state, RecordState::Dialing { window_ends: None });
    }

    /// Initial: failed attempts back off 1, 2, 4, ... s, capped at 30 s,
    /// each jittered into [base/2, base).
    #[test]
    fn initial_backoff_doubles_to_the_cap() {
        let now = Instant::now();
        let mut r = record(Kind::Initial, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        let mut delays = Vec::new();
        for id in 1..=8 {
            r.handle(Event::Dialed(id), now);
            let actions = r.handle(closed(id), now);
            let (after, clock) = armed(&actions, Timer::Redial);
            delays.push(after);
            assert_eq!(
                r.handle(
                    Event::Timer {
                        timer: Timer::Redial,
                        clock
                    },
                    now
                ),
                vec![Action::Dial]
            );
        }
        let bases = [1, 2, 4, 8, 16, 30, 30, 30].map(Duration::from_secs);
        for (delay, base) in delays.iter().zip(bases) {
            assert_eq!(*delay, base.mul_f64(0.75), "mid jitter is 3/4 of the base");
        }
    }

    /// The jitter stays within [base/2, base].
    #[test]
    fn jitter_bounds() {
        let base = Duration::from_secs(8);
        assert_eq!(jittered(base, 0.0), Duration::from_secs(4));
        assert_eq!(jittered(base, 1.0), base);
        for _ in 0..100 {
            let unit = system_jitter();
            assert!((0.0..1.0).contains(&unit));
            let d = jittered(base, unit);
            assert!(d >= base / 2 && d <= base);
        }
    }

    /// Initial: Up resets the backoff, and is never Failed.
    #[test]
    fn initial_up_resets_backoff() {
        let now = Instant::now();
        let mut r = record(Kind::Initial, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        for id in 1..=3 {
            r.handle(Event::Dialed(id), now);
            r.handle(closed(id), now);
        }
        r.handle(Event::Dialed(9), now);
        r.handle(Event::Up(9), now);
        assert_eq!(r.state, RecordState::Up);
        let actions = r.handle(closed(9), now);
        assert_eq!(
            armed(&actions, Timer::Redial).0,
            INITIAL_LINK_BACKOFF_MIN.mul_f64(0.75)
        );
    }

    /// Initial: loss -> Down, and it redials (rule 11), staying Down while
    /// it retries.
    #[test]
    fn initial_loss_to_down_and_redial() {
        let now = Instant::now();
        let mut r = record(Kind::Initial, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        r.handle(Event::Dialed(1), now);
        r.handle(Event::Up(1), now);
        let actions = r.handle(closed(1), now);
        assert_eq!(r.state, RecordState::Down);
        assert_eq!(r.outcome, Some(Outcome::Down));
        let (_, clock) = armed(&actions, Timer::Redial);
        assert_eq!(
            r.handle(
                Event::Timer {
                    timer: Timer::Redial,
                    clock
                },
                now
            ),
            vec![Action::Dial]
        );
        r.handle(Event::Dialed(2), now);
        let actions = r.handle(closed(2), now);
        assert_eq!(r.state, RecordState::Down);
        armed(&actions, Timer::Redial);
        assert!(
            r.handle(Event::Start(r.owner), now).is_empty(),
            "the retry runs itself"
        );
    }

    /// Initial: never Failed, whatever the timers do.
    #[test]
    fn initial_never_failed() {
        let now = Instant::now();
        let mut r = record(Kind::Initial, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        for clock in 0..4 {
            r.handle(
                Event::Timer {
                    timer: Timer::WindowEnd,
                    clock,
                },
                now,
            );
        }
        assert_ne!(r.state, RecordState::Failed);
    }

    /// A redial timer with an attempt still in flight does not dial twice.
    #[test]
    fn redial_with_attempt_in_flight_does_nothing() {
        let now = Instant::now();
        let mut r = record(Kind::Initial, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        r.handle(Event::Dialed(1), now);
        let actions = r.handle(closed(1), now);
        let (_, clock) = armed(&actions, Timer::Redial);
        r.handle(
            Event::Timer {
                timer: Timer::Redial,
                clock,
            },
            now,
        );
        r.handle(Event::Dialed(2), now);
        assert!(
            r.handle(
                Event::Timer {
                    timer: Timer::Redial,
                    clock
                },
                now
            )
            .is_empty()
        );
    }

    // ---- what `ph-cli link show` reads (zl-zipline#321) ----

    /// The record's last failure, as `(time, reason)`.
    fn last_failure(r: &LinkRecord) -> Option<(Instant, &str)> {
        r.last_failure.as_ref().map(|(at, why)| (*at, why.as_str()))
    }

    /// `since` is set when the record is made and moves only when `state`
    /// changes: not on a dial, a failed attempt or a replacement connection.
    #[test]
    fn since_moves_only_when_state_changes() {
        let made = Instant::now();
        let mut r = LinkRecord::new(Kind::Topology, Owner::ThisZode, None, mid_jitter, made);
        assert_eq!(r.since, made);
        let t1 = made + Duration::from_secs(1);
        r.handle(Event::Start(r.owner), t1);
        assert_eq!(r.since, t1, "Idle -> Dialing");
        r.handle(Event::Dialed(7), t1 + Duration::from_secs(1));
        r.handle(closed(7), t1 + Duration::from_secs(2));
        assert_eq!(r.since, t1, "still dialing");
        let t2 = t1 + Duration::from_secs(3);
        r.handle(Event::Up(8), t2);
        assert_eq!(r.since, t2, "Dialing -> Up");
        r.handle(Event::Up(9), t2 + Duration::from_secs(1));
        assert_eq!(r.since, t2, "a replacement connection keeps it Up");
        let t3 = t2 + Duration::from_secs(5);
        r.handle(Event::Closed(9, "lost".to_owned()), t3);
        assert_eq!(r.since, t3, "Up -> Down");
    }

    /// An owner's attempt that cannot start keeps the driver's reason.
    #[test]
    fn dial_failure_is_the_last_failure() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        r.handle(Event::Start(r.owner), now);
        let at = now + Duration::from_millis(5);
        r.handle(Event::DialFailed("cannot dial: no route".to_owned()), at);
        assert_eq!(last_failure(&r), Some((at, "cannot dial: no route")));
    }

    /// An owner's attempt that closes while dialing keeps the stage the
    /// connection closed at, on a topology link and on the initial link.
    #[test]
    fn closed_while_dialing_is_the_last_failure() {
        for kind in [Kind::Topology, Kind::Initial] {
            let now = Instant::now();
            let mut r = record(kind, Owner::ThisZode);
            r.handle(Event::Start(r.owner), now);
            r.handle(Event::Dialed(7), now);
            let at = now + Duration::from_secs(2);
            r.handle(
                Event::Closed(7, "closed before keying finished".to_owned()),
                at,
            );
            assert_eq!(
                last_failure(&r),
                Some((at, "closed before keying finished")),
                "{kind:?}"
            );
        }
    }

    /// The window's end is the last failure, naming the last attempt's
    /// failure when that came in this window.
    #[test]
    fn window_end_is_the_last_failure() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        let start = r.handle(Event::Start(r.owner), now);
        let (_, clock) = armed(&start, Timer::WindowEnd);
        r.handle(Event::Dialed(7), now);
        r.handle(
            Event::Closed(7, "refused: unknown CN".to_owned()),
            now + Duration::from_secs(1),
        );
        let ends = now + LINK_UP_WINDOW;
        let window_end = Event::Timer {
            timer: Timer::WindowEnd,
            clock,
        };
        r.handle(window_end.clone(), ends);
        assert_eq!(
            last_failure(&r),
            Some((
                ends,
                "the link-up window ended; last attempt: refused: unknown CN"
            ))
        );

        // A retry whose window ends without an attempt failing in it.
        let start = r.handle(Event::Start(r.owner), ends);
        let (_, clock) = armed(&start, Timer::WindowEnd);
        let ends = ends + LINK_UP_WINDOW;
        r.handle(
            Event::Timer {
                timer: Timer::WindowEnd,
                clock,
            },
            ends,
        );
        assert_eq!(last_failure(&r), Some((ends, "the link-up window ended")));
    }

    /// An attempt still closing when the window ends (refused just before)
    /// names the window's last attempt once its connection closes, keeping
    /// the window's end as the time, unless a retry has started by then.
    #[test]
    fn aborted_attempt_closing_after_the_window_names_the_last_attempt() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        let start = r.handle(Event::Start(r.owner), now);
        let (_, clock) = armed(&start, Timer::WindowEnd);
        r.handle(Event::Dialed(7), now);
        let ends = now + LINK_UP_WINDOW;
        let window_end = Event::Timer {
            timer: Timer::WindowEnd,
            clock,
        };
        assert_eq!(r.handle(window_end, ends), vec![Action::Close(7)]);
        assert_eq!(last_failure(&r), Some((ends, "the link-up window ended")));
        let closed_at = ends + Duration::from_millis(500);
        assert!(
            r.handle(
                Event::Closed(7, "refused: unknown CN".to_owned()),
                closed_at
            )
            .is_empty()
        );
        assert_eq!(
            last_failure(&r),
            Some((
                ends,
                "the link-up window ended; last attempt: refused: unknown CN"
            ))
        );

        // Aborted again, but a retry starts before the close arrives.
        let start = r.handle(Event::Start(r.owner), closed_at);
        let (_, clock) = armed(&start, Timer::WindowEnd);
        r.handle(Event::Dialed(8), closed_at);
        let ends = closed_at + LINK_UP_WINDOW;
        r.handle(
            Event::Timer {
                timer: Timer::WindowEnd,
                clock,
            },
            ends,
        );
        r.handle(Event::Start(r.owner), ends);
        r.handle(Event::Closed(8, "refused: unknown CN".to_owned()), ends);
        assert_eq!(last_failure(&r), Some((ends, "the link-up window ended")));
    }

    /// An attempt that timed out during Hello just before the window ended,
    /// and finished closing after, names the window's last attempt.
    #[test]
    fn aborted_attempt_closed_during_hello_names_the_last_attempt() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        let start = r.handle(Event::Start(r.owner), now);
        let (_, clock) = armed(&start, Timer::WindowEnd);
        r.handle(Event::Dialed(7), now);
        let ends = now + LINK_UP_WINDOW;
        r.handle(
            Event::Timer {
                timer: Timer::WindowEnd,
                clock,
            },
            ends,
        );
        r.handle(Event::Closed(7, "closed during hello".to_owned()), ends);
        assert_eq!(
            last_failure(&r),
            Some((
                ends,
                "the link-up window ended; last attempt: closed during hello"
            ))
        );
    }

    /// An attempt the window's end itself closed (its close reason is
    /// [WINDOW_ENDED]) does not replace an earlier failure in the window.
    #[test]
    fn window_close_of_a_keying_attempt_keeps_the_earlier_failure() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::ThisZode);
        let start = r.handle(Event::Start(r.owner), now);
        let (_, clock) = armed(&start, Timer::WindowEnd);
        r.handle(Event::Dialed(7), now);
        r.handle(
            Event::Closed(7, "refused: unknown CN".to_owned()),
            now + Duration::from_secs(1),
        );
        r.handle(Event::Dialed(8), now + Duration::from_secs(2));
        let ends = now + LINK_UP_WINDOW;
        r.handle(
            Event::Timer {
                timer: Timer::WindowEnd,
                clock,
            },
            ends,
        );
        r.handle(
            Event::Closed(8, WINDOW_ENDED.to_owned()),
            ends + Duration::from_secs(1),
        );
        assert_eq!(
            last_failure(&r),
            Some((
                ends,
                "the link-up window ended; last attempt: refused: unknown CN"
            ))
        );
    }

    /// Losing an up link is the last failure, for an owner and a non-owner,
    /// and the next Up clears it.
    #[test]
    fn lost_is_the_last_failure_until_up() {
        for owner in [Owner::ThisZode, Owner::Peer] {
            let now = Instant::now();
            let mut r = record(Kind::Topology, owner);
            r.handle(Event::Start(r.owner), now);
            r.handle(Event::Up(4), now);
            assert_eq!(last_failure(&r), None, "{owner:?}");
            let at = now + Duration::from_secs(9);
            r.handle(Event::Closed(4, "lost".to_owned()), at);
            assert_eq!(last_failure(&r), Some((at, "lost")), "{owner:?}");
            r.handle(Event::Start(r.owner), at);
            assert_eq!(
                last_failure(&r),
                Some((at, "lost")),
                "{owner:?}: kept until up"
            );
            r.handle(Event::Up(5), at + Duration::from_secs(1));
            assert_eq!(last_failure(&r), None, "{owner:?}: Up clears it");
        }
    }

    /// A non-owner never fails an attempt: a dial failure it cannot have
    /// does not set a last failure.
    #[test]
    fn non_owner_has_no_attempt_failures() {
        let now = Instant::now();
        let mut r = record(Kind::Topology, Owner::Peer);
        r.handle(Event::Start(r.owner), now);
        r.handle(dial_failed(), now);
        assert_eq!(last_failure(&r), None);
    }

    // ---- the owner's held first dial (ZBOLT v1.1 L5, docs/ZBOLT.md) ----

    /// A record of `owner` with a LAN candidate, as `apply_topology`
    /// makes one for a link with `lanPeer`.
    fn record_with_lan_peer(owner: Owner) -> LinkRecord {
        let mut r = record(Kind::Topology, owner);
        r.lan_peer = Some("10.1.0.7:5000".parse().unwrap());
        r
    }

    /// A timer event for `timer` at `clock`.
    fn timer(timer: Timer, clock: u64) -> Event {
        Event::Timer { timer, clock }
    }

    /// L5: an owner whose link has a LAN candidate opens its window but
    /// holds the first dial for up to `LAN_PROBE_GRACE`.
    #[test]
    fn owner_with_lan_peer_holds_its_first_dial() {
        let now = Instant::now();
        let mut r = record_with_lan_peer(Owner::ThisZode);
        let actions = r.handle(Event::Start(r.owner), now);
        assert_eq!(
            r.state,
            RecordState::Dialing {
                window_ends: Some(now + LINK_UP_WINDOW)
            }
        );
        assert!(!actions.contains(&Action::Dial), "{actions:?}");
        assert_eq!(armed(&actions, Timer::LanGrace).0, LAN_PROBE_GRACE);
        assert_eq!(armed(&actions, Timer::WindowEnd).0, LINK_UP_WINDOW);
    }

    /// L5: with no verification, the held dial goes when the grace ends;
    /// a verification after that changes nothing.
    #[test]
    fn owner_held_dial_goes_at_the_grace_end() {
        let now = Instant::now();
        let mut r = record_with_lan_peer(Owner::ThisZode);
        let (_, clock) = armed(&r.handle(Event::Start(r.owner), now), Timer::LanGrace);
        assert_eq!(
            r.handle(timer(Timer::LanGrace, clock), now + LAN_PROBE_GRACE),
            vec![Action::Dial]
        );
        assert!(
            r.handle(Event::PathVerified, now + LAN_PROBE_GRACE)
                .is_empty()
        );
    }

    /// L5: a verification during the grace dials at once, and the grace
    /// timer then does nothing: one dial.
    #[test]
    fn owner_path_verified_during_the_grace_dials_at_once() {
        let now = Instant::now();
        let mut r = record_with_lan_peer(Owner::ThisZode);
        let (_, clock) = armed(&r.handle(Event::Start(r.owner), now), Timer::LanGrace);
        let at = now + Duration::from_millis(200);
        assert_eq!(r.handle(Event::PathVerified, at), vec![Action::Dial]);
        assert!(
            r.handle(timer(Timer::LanGrace, clock), now + LAN_PROBE_GRACE)
                .is_empty()
        );
    }

    /// L5: a verification is only ever an early end to a held dial: an
    /// owner without a LAN candidate (dialing already), a non-owner and
    /// an up record ignore it.
    #[test]
    fn path_verified_outside_a_held_dial_does_nothing() {
        let now = Instant::now();
        let mut plain = record(Kind::Topology, Owner::ThisZode);
        plain.handle(Event::Start(plain.owner), now);
        assert!(plain.handle(Event::PathVerified, now).is_empty());

        let mut non_owner = record_with_lan_peer(Owner::Peer);
        non_owner.handle(Event::Start(non_owner.owner), now);
        assert!(non_owner.handle(Event::PathVerified, now).is_empty());

        let mut up = record_with_lan_peer(Owner::ThisZode);
        up.handle(Event::Start(up.owner), now);
        up.handle(Event::Up(7), now);
        assert!(up.handle(Event::PathVerified, now).is_empty());
    }

    /// L5: every window's first dial is held, a rule 13 retry's too.
    #[test]
    fn owner_retry_with_lan_peer_holds_again() {
        let now = Instant::now();
        let mut r = record_with_lan_peer(Owner::ThisZode);
        let start = r.handle(Event::Start(r.owner), now);
        let (_, clock) = armed(&start, Timer::WindowEnd);
        r.handle(
            timer(Timer::LanGrace, armed(&start, Timer::LanGrace).1),
            now + LAN_PROBE_GRACE,
        );
        r.handle(timer(Timer::WindowEnd, clock), now + LINK_UP_WINDOW);
        assert_eq!(r.state, RecordState::Failed);

        let later = now + LINK_UP_WINDOW * 2;
        let actions = r.handle(Event::Start(r.owner), later);
        assert!(!actions.contains(&Action::Dial), "{actions:?}");
        let (_, clock) = armed(&actions, Timer::LanGrace);
        assert_eq!(
            r.handle(Event::PathVerified, later),
            vec![Action::Dial],
            "the retry's hold ends on a verification"
        );
        assert!(
            r.handle(timer(Timer::LanGrace, clock), later + LAN_PROBE_GRACE)
                .is_empty()
        );
    }

    /// L5: a grace timer from an earlier window is stale.
    #[test]
    fn stale_lan_grace_is_ignored() {
        let now = Instant::now();
        let mut r = record_with_lan_peer(Owner::ThisZode);
        let start = r.handle(Event::Start(r.owner), now);
        let (_, old_grace) = armed(&start, Timer::LanGrace);
        let (_, window) = armed(&start, Timer::WindowEnd);
        r.handle(Event::PathVerified, now);
        r.handle(timer(Timer::WindowEnd, window), now + LINK_UP_WINDOW);
        let later = now + LINK_UP_WINDOW * 2;
        r.handle(Event::Start(r.owner), later);
        assert!(
            r.handle(timer(Timer::LanGrace, old_grace), later)
                .is_empty()
        );
    }
}
