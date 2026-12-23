//! Convergence of who dials a direct link (org-zpr/zl-zipline#382): two model
//! Zodes on a network that drops, repeats, delays and overtakes topologies,
//! acks and reports. Whatever it did, once it stops both ends agree on the
//! dialer, and the link is up if either direction can work and failed
//! otherwise; at no time does a pair change or an `up` buy more than one
//! attempt that counts per direction. An attempt that the re-proposal of a lost
//! link overtakes does not count, and is followed by one more
//! ([World::attempts_bought]; docs/ZODE_LINKS.md rule 13a, "The bound"). Which
//! `failed` entries count is pinned one by one in [super::dial_direction_tests]:
//! a miscounted one need not show here.
//!
//! `ph` is another crate, so the Zodes here are small models of its rules
//! (docs/ZODE_LINKS.md rules 6-13 and "Reporting contract"; [Zode]). The visa
//! service is the real one: joins go through the [crate::test_harness], and
//! acks, reports and re-proposals through the journal. Only its VSS workers are
//! replaced, by [World::send_topology], so that a seed alone decides the order of
//! events. Time is paused.

use std::net::IpAddr;

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use zpr::vsapi_types::{Link, LinkState, LinkStateReport};

use super::Outcome;
use super::link_state::{LinkStates, report_link_states};
use super::topology::{TopologyAck, topology_acked};
use crate::connection_control::actor_session;
use crate::test_harness::{Harness, Net, NodeConn, local, next_report_seq};

/// How many random schedules run for each [Reach].
const SEEDS: u64 = 100;

/// How many random events each phase of a schedule has before it settles.
const EVENTS: usize = 60;

/// The CNs of the two Zodes. The first has the lower address.
const CNS: [&str; 2] = ["a", "b"];

/// Which Zode's dial can bring the link up, as their NATs allow.
#[derive(Clone, Copy, Debug)]
enum Reach {
    LowerOnly,
    HigherOnly,
    Both,
    Neither,
}

impl Reach {
    /// Every link behaviour.
    const ALL: [Reach; 4] = [
        Reach::LowerOnly,
        Reach::HigherOnly,
        Reach::Both,
        Reach::Neither,
    ];

    /// Whether a dial by the Zode `dialer` (an index into [CNS]) gets through.
    fn works(self, dialer: usize) -> bool {
        match self {
            Reach::LowerOnly => dialer == 0,
            Reach::HigherOnly => dialer == 1,
            Reach::Both => true,
            Reach::Neither => false,
        }
    }
}

/// What a model Zode does about its link to the other one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Waiting: for the other end's dial, or for an address to dial.
    Waiting,
    /// In the link-up window that topology version `attempt` opened, or
    /// was applied in.
    Dialing {
        attempt: u64,
    },
    Up,
    /// The window of `attempt` ran out.
    Failed {
        attempt: u64,
    },
}

/// A model Zode: the part of `ph` that applies topologies, dials and reports.
struct Zode {
    addr: IpAddr,
    peer: IpAddr,
    peer_cn: &'static str,
    /// Its VS-API session.
    session: Option<String>,
    /// Its VSS registration, once it registered in this session.
    registration: Option<u64>,
    /// The visa service has recorded an ack of it in this session.
    acked_topology: bool,
    /// The newest topology version it applied in this session.
    applied: u64,
    /// The link to the other Zode in that topology.
    link: Option<Link>,
    state: State,
    /// It lost the link and has not reported another outcome since.
    down: bool,
    /// The loss epoch of its last loss of the link.
    lost: u64,
    /// The number and entries of the newest report it saw acknowledged.
    acked_report: (u64, Option<Vec<LinkStateReport>>),
}

impl Zode {
    /// A Zode that has just started VS-API session `session`.
    fn new(addr: IpAddr, peer: IpAddr, peer_cn: &'static str, session: Option<String>) -> Self {
        Zode {
            addr,
            peer,
            peer_cn,
            session,
            registration: None,
            acked_topology: false,
            applied: 0,
            link: None,
            state: State::Waiting,
            down: false,
            lost: 0,
            acked_report: (0, None),
        }
    }

    /// Whether this Zode is the end that dials `link`.
    fn dials(&self, link: &Link) -> bool {
        zpr::addrs::dials(self.addr, self.peer, link.reverse_dial) == Some(true)
    }

    /// Whether this Zode accepts a dial from its peer (rule 3).
    fn accepts(&self) -> bool {
        self.link.as_ref().is_some_and(|link| !self.dials(link))
    }

    /// Apply `links` at `version`, unless that version or a newer one is
    /// applied already (rule 13). An up link is left alone. Otherwise the
    /// dialer opens a window, or stays in the one it has, if it has an
    /// address to dial; any other end waits, still reporting a loss.
    ///
    /// Returns true if that closed an up link, which left the topology
    /// (rule 12).
    fn apply(&mut self, version: u64, links: &[Link]) -> bool {
        if version <= self.applied {
            return false;
        }
        self.applied = version;
        self.link = links
            .iter()
            .find(|link| link.zpr_addr == self.peer)
            .cloned();
        let was_up = self.state == State::Up;
        match &self.link {
            None => {
                self.state = State::Waiting;
                self.down = false;
                was_up
            }
            Some(_) if was_up => false,
            Some(link) => {
                self.state = if self.dials(link) && link.peer.is_some() {
                    State::Dialing { attempt: version }
                } else {
                    State::Waiting
                };
                false
            }
        }
    }

    /// The link came up.
    fn comes_up(&mut self) {
        self.state = State::Up;
        self.down = false;
    }

    /// The link, which was up, is lost (rule 10).
    fn loses_link(&mut self) {
        self.state = State::Waiting;
        self.down = true;
        self.lost += 1;
    }

    /// The window of `attempt` ran out: `failed` replaces an earlier `down`.
    fn fails(&mut self, attempt: u64) {
        self.state = State::Failed { attempt };
        self.down = false;
    }

    /// What this Zode's next report lists: its relay link, which stays up,
    /// and the link to its peer once that has an outcome.
    fn report(&self) -> Vec<LinkStateReport> {
        let entry = |peer_cn: &str, state, attempt, lost| LinkStateReport {
            peer_cn: peer_cn.to_string(),
            state,
            attempt,
            lost,
        };
        let outcome = match self.state {
            State::Up => Some((LinkState::Up, 0)),
            State::Failed { attempt } => Some((LinkState::Failed, attempt)),
            State::Dialing { attempt } if self.down => Some((LinkState::Down, attempt)),
            State::Waiting if self.down => Some((LinkState::Down, 0)),
            State::Dialing { .. } | State::Waiting => None,
        };
        let mut entries = vec![entry("relay", LinkState::Up, 0, 0)];
        entries
            .extend(outcome.map(|(state, attempt)| entry(self.peer_cn, state, attempt, self.lost)));
        entries
    }

    /// Whether this Zode still has to send its report.
    fn owes_report(&self) -> bool {
        self.acked_report.1.as_ref() != Some(&self.report())
    }
}

/// A message on its way. `usize` is the index of its Zode.
#[derive(Clone)]
enum Msg {
    /// `setTopology` under `registration`.
    Topology {
        to: usize,
        registration: u64,
        version: u64,
        links: Vec<Link>,
    },
    /// The Zode's answer to one.
    Ack(TopologyAck),
    /// `reportLinkStates`.
    Report { from: usize, report: LinkStates },
}

/// A relay and the two Zodes, each linked to the other two. Its keys take a
/// while to make, so a test makes one and starts every [World] on it.
fn net() -> Net {
    // No other test uses this prefix.
    Net::new()
        .node("relay", "fd5a:5052:dc::1")
        .node(CNS[0], "fd5a:5052:dc::7")
        .node(CNS[1], "fd5a:5052:dc::8")
        .link("relay", CNS[0])
        .link("relay", CNS[1])
        .link(CNS[0], CNS[1])
        .transit("relay")
}

/// The visa service, the two Zodes, and what is on its way between them.
struct World {
    h: Harness,
    net: Net,
    /// Kept so the nodes' sessions stay connected.
    conns: Vec<NodeConn>,
    zodes: [Zode; 2],
    reach: Reach,
    rng: StdRng,
    wire: Vec<Msg>,
    /// Where the journal stood at the last event that buys attempts.
    bought_at: u64,
    /// Whether each Zode has spent the attempt that event bought it: a window
    /// it opened since then ran out.
    spent: [bool; 2],
    /// Windows that ran out since [World::settle] last returned.
    failed_this_phase: u32,
    /// How many re-proposals the visa service had applied at the last look.
    reproposals: usize,
    /// How many times an end lost the link. Each buys one re-proposal at most.
    losses: usize,
}

impl World {
    /// Start a visa service for `net` ([net]) with all three nodes joined and
    /// no topology sent yet.
    async fn new(net: &Net, reach: Reach, seed: u64) -> Self {
        let h = Harness::start(net).await;
        let relay = h.authenticate(net.n("relay"), false).await.unwrap();
        let addrs = CNS.map(|cn| net.n(cn).addr);
        let mut world = World {
            h,
            net: net.clone(),
            conns: vec![],
            zodes: [
                Zode::new(addrs[0], addrs[1], CNS[1], None),
                Zode::new(addrs[1], addrs[0], CNS[0], None),
            ],
            reach,
            rng: StdRng::seed_from_u64(seed),
            wire: Vec::new(),
            bought_at: 0,
            spent: [false; 2],
            failed_this_phase: 0,
            reproposals: 0,
            losses: 0,
        };
        for i in 0..2 {
            world.join(i).await;
        }
        relay
            .report_links(&CNS.map(|cn| (cn, LinkState::Up)))
            .await
            .unwrap();
        world.conns.push(relay);
        world
    }

    /// An event that buys the pair new attempts happened: a pair change, an
    /// `up`, or the re-proposal of a lost link. That last one buys attempts
    /// too because it may supersede one under way, whose failure then does not
    /// count (org-zpr/zl-zipline#323).
    fn attempts_bought(&mut self) {
        self.bought_at = self.h.asm.journal.position();
        self.spent = [false; 2];
    }

    /// Note the re-proposals the visa service applied since the last look.
    fn note_reproposals(&mut self) {
        let mut applied = self.h.operations_about("linkRepropose", self.zodes[0].addr);
        applied.retain(|entry| entry.outcome == "applied");
        if applied.len() > self.reproposals {
            self.reproposals = applied.len();
            assert!(self.reproposals <= self.losses, "one per loss reported");
            self.attempts_bought();
            self.bought_at = applied.last().expect("not empty").position;
        }
    }

    /// Zode `i` starts, or restarts: it joins anew, knowing nothing, and the
    /// other end loses the link if it was up. Its first report arrives at
    /// once: a Zode that reports no up link for long is removed as departed,
    /// which is not under test.
    async fn join(&mut self, i: usize) {
        if self.zodes[1 - i].state == State::Up {
            self.loses_link(1 - i);
        }
        let conn = self
            .h
            .authenticate(self.net.n(CNS[i]), false)
            .await
            .unwrap();
        self.conns.push(conn);
        let (addr, peer) = (self.zodes[i].addr, self.zodes[i].peer);
        let actor = self
            .h
            .asm
            .actor_mgr
            .actor_reader()
            .get_actor_by_zpr_addr(&addr)
            .unwrap();
        let session = actor_session(&actor).map(str::to_string);
        self.zodes[i] = Zode::new(addr, peer, CNS[1 - i], session);
        self.attempts_bought();
        self.send_report(i);
        let report = self.wire.pop().expect("just sent");
        self.deliver(report, false).await;
    }

    /// Zode `i` registers its VSS, if it has not in this session. The
    /// registration has no worker: [World::send_topology] stands in for it.
    fn register(&mut self, i: usize) -> bool {
        if self.zodes[i].registration.is_some() {
            return false;
        }
        let asm = &self.h.asm;
        let registration = asm.journal.position() + 1;
        let node = self.zodes[i].addr;
        asm.node_topologies
            .register_for_test(asm, node, registration, None);
        asm.node_topologies.refresh(asm, registration);
        self.zodes[i].registration = Some(registration);
        true
    }

    /// Send Zode `i` its topology, as its VSS worker does at each heartbeat
    /// while the Zode has not acked it.
    fn send_topology(&mut self, i: usize) -> bool {
        let zode = &self.zodes[i];
        let Some(registration) = zode.registration else {
            return false;
        };
        let topologies = &self.h.asm.node_topologies;
        let Some((version, links)) = topologies.to_send(&zode.addr, registration) else {
            return false;
        };
        self.wire.push(Msg::Topology {
            to: i,
            registration,
            version,
            links,
        });
        true
    }

    /// Zode `i` sends its current snapshot, under a new number.
    fn send_report(&mut self, i: usize) {
        let zode = &self.zodes[i];
        let report = LinkStates {
            reporter: zode.addr,
            session: zode.session.clone(),
            seq: next_report_seq(),
            entries: zode.report(),
        };
        self.wire.push(Msg::Report { from: i, report });
    }

    /// `msg` arrives. If `reply_lost`, its sender does not learn that.
    async fn deliver(&mut self, msg: Msg, reply_lost: bool) {
        match msg {
            Msg::Topology {
                to,
                registration,
                version,
                links,
            } => {
                // A restarted Zode's old connection is gone.
                if self.zodes[to].registration != Some(registration) {
                    return;
                }
                if self.zodes[to].apply(version, &links) && self.zodes[1 - to].state == State::Up {
                    self.loses_link(1 - to);
                }
                if !reply_lost {
                    self.wire.push(Msg::Ack(TopologyAck {
                        node: self.zodes[to].addr,
                        registration,
                        version,
                    }));
                }
            }
            Msg::Ack(ack) => {
                // The first ack under a registration changes the node's pairs.
                let from = usize::from(ack.node == self.zodes[1].addr);
                let outcome = topology_acked(&self.h.asm, ack).await.unwrap();
                if outcome == Outcome::Applied && !self.zodes[from].acked_topology {
                    self.zodes[from].acked_topology = true;
                    self.attempts_bought();
                }
            }
            Msg::Report { from, report } => {
                let (session, seq) = (report.session.clone(), report.seq);
                let entries = report.entries.clone();
                report_link_states(&self.h.asm, report).await.unwrap();
                let zode = &mut self.zodes[from];
                if !reply_lost && zode.session == session && seq > zode.acked_report.0 {
                    zode.acked_report = (seq, Some(entries));
                }
            }
        }
    }

    /// The window of Zode `i` ends, if it has one: the link is up if its dial
    /// gets through and the other end accepts it, and the attempt failed
    /// otherwise.
    fn end_window(&mut self, i: usize) -> bool {
        let State::Dialing { attempt } = self.zodes[i].state else {
            return false;
        };
        if self.reach.works(i) && self.zodes[1 - i].accepts() {
            for zode in &mut self.zodes {
                zode.comes_up();
            }
            self.attempts_bought();
        } else {
            self.zodes[i].fails(attempt);
            self.failed_this_phase += 1;
            self.note_reproposals();
            // A window opened before the event was bought by an earlier one.
            if attempt >= self.bought_at {
                assert!(!self.spent[i], "{} dialed twice in vain", CNS[i]);
                self.spent[i] = true;
            }
        }
        true
    }

    /// `secs` seconds pass, and the re-proposals due by then are made.
    async fn pass_time(&mut self, secs: u64) {
        tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
        self.note_reproposals();
    }

    /// Zode `i` loses the link, which is up.
    fn loses_link(&mut self, i: usize) {
        assert_eq!(self.zodes[i].state, State::Up);
        self.zodes[i].loses_link();
        self.losses += 1;
    }

    /// Both ends lose the link, which is up.
    fn lose_link(&mut self) {
        for i in 0..2 {
            self.loses_link(i);
        }
    }

    /// [EVENTS] random events. A message arrives in any order; one in five is
    /// lost, one in five arrives and is not answered, and one in five arrives
    /// now and once more later.
    async fn chaos(&mut self) {
        for _ in 0..EVENTS {
            let i = self.rng.random_range(0..2);
            match self.rng.random_range(0..8) {
                0..=2 if !self.wire.is_empty() => {
                    let at = self.rng.random_range(0..self.wire.len());
                    let msg = self.wire.swap_remove(at);
                    match self.rng.random_range(0..5) {
                        0 => {}
                        1 => self.deliver(msg, true).await,
                        2 => {
                            self.wire.push(msg.clone());
                            self.deliver(msg, false).await;
                        }
                        _ => self.deliver(msg, false).await,
                    }
                }
                3 => {
                    self.register(i);
                }
                4 => {
                    self.send_topology(i);
                }
                5 if self.zodes[i].owes_report() => self.send_report(i),
                6 => {
                    self.end_window(i);
                }
                _ => self.pass_time(1).await,
            }
        }
    }

    /// The network works again: run until nothing is left to do, then check
    /// that the two ends and the visa service agree and that the link is as
    /// `reach` allows. Returns how many attempts failed in this phase.
    async fn settle(&mut self) -> u32 {
        // Far more rounds than any schedule needs.
        for _ in 0..100 {
            let mut busy = false;
            for msg in std::mem::take(&mut self.wire) {
                self.deliver(msg, false).await;
                busy = true;
            }
            for i in 0..2 {
                busy |= self.register(i);
                busy |= self.send_topology(i);
                busy |= self.end_window(i);
                if self.zodes[i].owes_report() {
                    self.send_report(i);
                    busy = true;
                }
            }
            if !busy {
                // A re-proposal may still be pending.
                let before = self.reproposals;
                self.pass_time(crate::config::LINK_REPROPOSE_DELAY.as_secs() + 1)
                    .await;
                if self.reproposals == before {
                    self.check_settled();
                    return std::mem::take(&mut self.failed_this_phase);
                }
            }
        }
        panic!("the pair did not settle");
    }

    /// The checks of [World::settle].
    fn check_settled(&self) {
        let [a, b] = &self.zodes;
        let topo_mgr = &self.h.asm.topo_mgr;
        if self.reach.works(0) || self.reach.works(1) {
            assert_eq!([a.state, b.state], [State::Up; 2], "a direction works");
            assert!(topo_mgr.link_up(&a.addr, &b.addr));
            assert!(!topo_mgr.is_failed_pair(&a.addr, &b.addr));
            let (at_a, at_b) = (a.link.as_ref().unwrap(), b.link.as_ref().unwrap());
            assert_ne!(a.dials(at_a), b.dials(at_b), "one end dials");
            let dialer = usize::from(b.dials(at_b));
            assert!(self.reach.works(dialer), "it is one whose dial works");
            // The visa service would have the same end dial after a loss.
            let reversed = topo_mgr.is_reversed_pair(&a.addr, &b.addr);
            assert_eq!(reversed, at_a.reverse_dial);
        } else {
            assert_eq!([a.state, b.state], [State::Waiting; 2]);
            assert!(topo_mgr.is_failed_pair(&a.addr, &b.addr));
            assert!(a.link.is_none() && b.link.is_none(), "left out at both");
        }
    }
}

/// With no fault, each phase spends exactly the attempts it must: none if the
/// lower end's dial works, one if only the higher's does, two if neither's. After
/// a loss or a restart the pair starts with the end that dialed last.
#[tokio::test(start_paused = true)]
async fn test_a_faultless_network_spends_no_attempt_in_vain() {
    let net = net();
    for (reach, first, later) in [
        (Reach::LowerOnly, 0, 0),
        (Reach::HigherOnly, 1, 0),
        (Reach::Both, 0, 0),
        (Reach::Neither, 2, 2),
    ] {
        println!("{reach:?}");
        local(async {
            let mut world = World::new(&net, reach, 0).await;
            assert_eq!(world.settle().await, first, "after the joins");
            world.join(1).await;
            assert_eq!(world.settle().await, later, "after a restart");
            if world.zodes[0].state == State::Up {
                world.lose_link();
                assert_eq!(world.settle().await, later, "after a loss");
            }
        })
        .await;
    }
}

/// Under faults, the pair settles as the module comment says after the joins,
/// after a restart of either end and after a loss. Which dials work may
/// change with each of the last two, as when a NAT is replaced.
#[tokio::test(start_paused = true)]
async fn test_the_dialer_converges_under_faults() {
    let net = net();
    for reach in Reach::ALL {
        for seed in 0..SEEDS {
            // Shown if the test fails: the last line names the schedule.
            println!("{reach:?}, seed {seed}");
            local(async {
                let mut world = World::new(&net, reach, seed).await;
                world.chaos().await;
                world.settle().await;

                world.reach = Reach::ALL[world.rng.random_range(0..4)];
                let restarted = world.rng.random_range(0..2);
                world.join(restarted).await;
                world.chaos().await;
                world.settle().await;

                if world.zodes[0].state == State::Up {
                    world.reach = Reach::ALL[world.rng.random_range(0..4)];
                    world.lose_link();
                    world.chaos().await;
                    world.settle().await;
                }
            })
            .await;
        }
    }
}
