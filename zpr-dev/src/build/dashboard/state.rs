//! Everything the dashboard draws, folded from a build's [`Event`]s: the
//! phases and their durations, one grid cell per unit-test result, one tile
//! per netns script, failures, the latest output line, an events-per-second
//! history, the elapsed time and an ETA from the previous run's
//! [`Timings`].
//!
//! The state is pure: it never reads a clock or touches the terminal. Each
//! event is applied with the instant it arrived, and each query that depends
//! on time takes the current instant, so every rule here is unit tested with
//! synthetic times.
//!
//! The run's verdict comes only from `Done { ok }`: a phase reported passed
//! can still be followed by a failing check, and a skipped tier is never
//! passed, and a run that did not select every tier did not test
//! everything, so [`DashboardState::all_green`] never overstates coverage
//! (spec-003 §5).

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::build::progress::{Event, Phase, PhaseOutcome};
use crate::build::results::{Outcome, Parsed, parse_line, visible_text};
use crate::build::tiers;
use crate::build::timings::Timings;

/// How many seconds of history [`DashboardState::activity`] returns.
const ACTIVITY_WINDOW_SECS: usize = 600;

/// The most grid slots a history's result count may pre-size: far above
/// the about 4,000 results a run reports, low enough that a malformed
/// history cannot exhaust memory. More results still grow the grid.
const MAX_HISTORY_CELLS: usize = 1 << 20;

/// How many of a step's last visible lines are kept, for the tail the
/// dashboard shows of a failed step.
const TAIL_LINES: usize = 8;

/// What the top bar names: the ref being built and its commit.
#[derive(Clone, Debug, PartialEq)]
pub struct Header {
    pub reference: String,
    pub short_sha: String,
}

/// One slot of the unit grid: a test result, or one not reported yet.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cell {
    Pending,
    Passed,
    Failed,
    Ignored,
}

/// How a phase (or a netns script) stands at some instant.
#[derive(Clone, Debug, PartialEq)]
pub enum PhaseView {
    /// Not started.
    Pending,
    /// Started `elapsed` ago; `expected` is how long it took last time.
    Running {
        elapsed: Duration,
        expected: Option<Duration>,
    },
    /// Passed after this long.
    Passed(Duration),
    /// Failed after this long, or was still running when the run ended.
    Failed(Duration),
    /// Not run, for this reason (phases only).
    Skipped(String),
}

/// One netns tile.
#[derive(Clone, Debug, PartialEq)]
pub struct ScriptView {
    /// The step id without `netns-` and `-test.sh` (`zode-join`).
    pub name: String,
    /// The script's state; never `Skipped`.
    pub state: PhaseView,
    /// The last visible line the script printed, ANSI-stripped.
    pub latest_line: Option<String>,
}

/// A step the build started: its phase, when it ran, and its last line.
struct Step {
    phase: Phase,
    start: Instant,
    /// When it finished and whether it passed.
    end: Option<(Instant, bool)>,
    /// The number of the line event that carried its newest visible line,
    /// so the newest line across steps can be found.
    latest: u64,
    /// Its last `TAIL_LINES` visible lines, oldest first.
    recent: VecDeque<String>,
    /// The grid cell and name of the visa-service script this step is
    /// running, resolved when the next script starts or the step ends.
    open_script: Option<(usize, String)>,
}

/// The dashboard's model of one build run. See the module docs.
pub struct DashboardState {
    header: Header,
    selected: Vec<Phase>,
    history: Option<Timings>,
    /// When the first event arrived; the clock starts there.
    first_event: Option<Instant>,
    /// The run's verdict and when it arrived.
    done: Option<(bool, Instant)>,
    phase_starts: HashMap<Phase, Instant>,
    phase_ends: HashMap<Phase, (Instant, PhaseOutcome)>,
    /// Every started step, by step id.
    steps: HashMap<String, Step>,
    /// The netns scripts in the order `StepsPlanned` announced them.
    planned_scripts: Vec<String>,
    /// The netns steps in the order they started.
    started_scripts: Vec<String>,
    /// The unit grid, padded with `Pending` to the history's result count.
    cells: Vec<Cell>,
    /// How many cells have been reported (the rest are padding).
    reported: usize,
    failed_tests: Vec<String>,
    failed_steps: Vec<String>,
    /// `Compiling` lines seen in build steps.
    crates: usize,
    /// Line events per whole second since the first event.
    /// ponytail: grows one entry per second of run (about 900 for a full
    /// run); trim to the window if runs ever last hours.
    activity: Vec<u32>,
    /// Line events seen, numbering each step's latest line.
    lines_seen: u64,
    replay: Vec<Event>,
}

impl DashboardState {
    /// A state for a run of `selected` phases (`Build` plus the selected
    /// tiers, in run order), with the previous run's `history` if any.
    pub fn new(header: Header, selected: Vec<Phase>, history: Option<Timings>) -> Self {
        debug_assert!(selected.contains(&Phase::Build), "Build always runs");
        let expected_results = history.as_ref().and_then(|h| h.unit_results);
        Self {
            header,
            selected,
            cells: vec![Cell::Pending; expected_results.unwrap_or(0).min(MAX_HISTORY_CELLS)],
            history,
            first_event: None,
            done: None,
            phase_starts: HashMap::new(),
            phase_ends: HashMap::new(),
            steps: HashMap::new(),
            planned_scripts: Vec::new(),
            started_scripts: Vec::new(),
            reported: 0,
            failed_tests: Vec::new(),
            failed_steps: Vec::new(),
            crates: 0,
            activity: Vec::new(),
            lines_seen: 0,
            replay: Vec::new(),
        }
    }

    /// Folds `event`, which arrived at `at`, into the state.
    pub fn apply(&mut self, event: &Event, at: Instant) {
        let first = *self.first_event.get_or_insert(at);
        match event {
            Event::PhaseStarted(phase) => {
                self.phase_starts.insert(*phase, at);
            }
            Event::PhaseFinished(phase, outcome) => {
                self.phase_ends.insert(*phase, (at, outcome.clone()));
            }
            Event::StepsPlanned {
                phase: Phase::Netns,
                steps,
            } => self.planned_scripts = steps.clone(),
            Event::StepsPlanned { .. } => {}
            Event::StepStarted { phase, step } => {
                if *phase == Phase::Netns {
                    self.started_scripts.push(step.clone());
                }
                let step_state = Step {
                    phase: *phase,
                    start: at,
                    end: None,
                    latest: 0,
                    recent: VecDeque::new(),
                    open_script: None,
                };
                self.steps.insert(step.clone(), step_state);
            }
            Event::Line { step, text } => {
                self.count_activity(first, at);
                self.apply_line(step, text);
            }
            Event::StepFinished { step, ok, .. } => {
                if let Some(state) = self.steps.get_mut(step) {
                    state.end = Some((at, *ok));
                    if let Some((cell, script)) = state.open_script.take() {
                        self.resolve_script(cell, script, *ok);
                    }
                }
                if !ok {
                    self.failed_steps.push(step.clone());
                    self.replay.push(event.clone());
                }
            }
            Event::Message(..) => self.replay.push(event.clone()),
            Event::Done { ok } => self.done = Some((*ok, at)),
        }
    }

    /// Counts one event in the activity bucket of `at`'s second since
    /// `first`.
    fn count_activity(&mut self, first: Instant, at: Instant) {
        let second = at.saturating_duration_since(first).as_secs() as usize;
        if self.activity.len() <= second {
            self.activity.resize(second + 1, 0);
        }
        self.activity[second] += 1;
    }

    /// Records `text` as the latest line of `step` and interprets it through
    /// the shared parser: a test result or script marker of a unit step
    /// fills the grid, a `Compiling` line of a build step counts a crate.
    /// Lines of a step that never started are not interpreted.
    fn apply_line(&mut self, step: &str, text: &str) {
        self.lines_seen += 1;
        let Some(state) = self.steps.get_mut(step) else {
            return;
        };
        if let Some(visible) = visible_text(text) {
            state.latest = self.lines_seen;
            if state.recent.len() == TAIL_LINES {
                state.recent.pop_front();
            }
            state.recent.push_back(visible);
        }
        match (state.phase, parse_line(text)) {
            (Phase::Unit, Some(Parsed::Test { name, outcome })) => {
                let cell = match outcome {
                    Outcome::Passed => Cell::Passed,
                    Outcome::Failed => Cell::Failed,
                    Outcome::Ignored => Cell::Ignored,
                };
                if cell == Cell::Failed {
                    self.failed_tests.push(name);
                }
                self.report_cell(cell);
            }
            (Phase::Unit, Some(Parsed::ScriptStarted(script))) => {
                // The previous script of this step got this far, so it passed.
                let previous = state.open_script.take();
                let cell = self.report_cell(Cell::Pending);
                if let Some(state) = self.steps.get_mut(step) {
                    state.open_script = Some((cell, script));
                }
                if let Some((cell, script)) = previous {
                    self.resolve_script(cell, script, true);
                }
            }
            (Phase::Build, Some(Parsed::Compiling(_))) => self.crates += 1,
            _ => {}
        }
    }

    /// Fills the next grid slot with `cell` and returns its index, growing
    /// the grid once the history's count is exceeded.
    fn report_cell(&mut self, cell: Cell) -> usize {
        let index = self.reported;
        if index < self.cells.len() {
            self.cells[index] = cell;
        } else {
            self.cells.push(cell);
        }
        self.reported += 1;
        index
    }

    /// Settles the visa-service script `script` at grid slot `cell` as
    /// passed or, recording it as a failure, failed.
    fn resolve_script(&mut self, cell: usize, script: String, passed: bool) {
        if passed {
            self.cells[cell] = Cell::Passed;
        } else {
            self.cells[cell] = Cell::Failed;
            self.failed_tests.push(script);
        }
    }

    /// The ref and commit being built.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The phases this run runs: `Build`, then the selected tiers.
    pub fn selected(&self) -> &[Phase] {
        &self.selected
    }

    /// The clock reading for `now`: `now`, stopped at `Done`.
    fn clock(&self, now: Instant) -> Instant {
        self.done.map_or(now, |(_, at)| at.min(now))
    }

    /// How `phase` stands at `now`.
    pub fn phase(&self, phase: Phase, now: Instant) -> PhaseView {
        let end = match self.phase_ends.get(&phase) {
            Some((_, PhaseOutcome::Skipped(reason))) => return PhaseView::Skipped(reason.clone()),
            Some((at, outcome)) => Some((*at, *outcome == PhaseOutcome::Passed)),
            None => None,
        };
        let expected = self
            .history
            .as_ref()
            .and_then(|h| history_duration(h.phases.get(&phase)));
        self.work_view(self.phase_starts.get(&phase).copied(), end, expected, now)
    }

    /// How a piece of work that started at `start` (if it did) and ended
    /// at `end` (if it did, with whether it passed) stands at `now`. Work
    /// still running when the run is done is failed: it never finished.
    fn work_view(
        &self,
        start: Option<Instant>,
        end: Option<(Instant, bool)>,
        expected: Option<Duration>,
        now: Instant,
    ) -> PhaseView {
        let since = |start: Option<Instant>, at: Instant| {
            start.map_or(Duration::ZERO, |start| at.saturating_duration_since(start))
        };
        match (start, end) {
            (_, Some((at, true))) => PhaseView::Passed(since(start, at)),
            (_, Some((at, false))) => PhaseView::Failed(since(start, at)),
            (None, None) => PhaseView::Pending,
            (Some(_), None) if self.done.is_some() => {
                PhaseView::Failed(since(start, self.clock(now)))
            }
            (Some(_), None) => PhaseView::Running {
                elapsed: since(start, now),
                expected,
            },
        }
    }

    /// Time since the first event, stopped at `Done`; zero before any event.
    pub fn elapsed(&self, now: Instant) -> Duration {
        self.first_event.map_or(Duration::ZERO, |first| {
            self.clock(now).saturating_duration_since(first)
        })
    }

    /// The estimated time left: the history of each selected phase not yet
    /// started, plus what is left of the running phase's history (never
    /// below zero). `None` before the first event, after `Done`, without
    /// history, or when a selected phase still to finish has no history
    /// (it ran under another `--test` selection), since a guess would be
    /// wrong, or when a malformed history's sum overflows.
    pub fn eta(&self, now: Instant) -> Option<Duration> {
        if self.first_event.is_none() || self.done.is_some() {
            return None;
        }
        let history = self.history.as_ref()?;
        let mut remaining = Duration::ZERO;
        for phase in &self.selected {
            let left = match self.phase(*phase, now) {
                PhaseView::Pending => history_duration(history.phases.get(phase))?,
                PhaseView::Running { elapsed, expected } => expected?.saturating_sub(elapsed),
                PhaseView::Passed(_) | PhaseView::Failed(_) | PhaseView::Skipped(_) => {
                    Duration::ZERO
                }
            };
            remaining = remaining.checked_add(left)?;
        }
        Some(remaining)
    }

    /// The unit grid in report order, padded with `Pending` to the
    /// history's result count.
    pub fn cells(&self) -> &[Cell] {
        &self.cells
    }

    /// The netns tiles at `now`: the planned scripts in planned order, then
    /// any other netns step (such as a prep build) in start order.
    pub fn scripts(&self, now: Instant) -> Vec<ScriptView> {
        let unplanned = self
            .started_scripts
            .iter()
            .filter(|step| !self.planned_scripts.contains(step));
        self.planned_scripts
            .iter()
            .chain(unplanned)
            .map(|id| {
                let step = self.steps.get(id);
                let expected = self
                    .history
                    .as_ref()
                    .and_then(|h| history_duration(h.steps.get(id)));
                ScriptView {
                    name: script_name(id),
                    state: self.work_view(
                        step.map(|s| s.start),
                        step.and_then(|s| s.end),
                        expected,
                        now,
                    ),
                    latest_line: step.and_then(|s| s.recent.back().cloned()),
                }
            })
            .collect()
    }

    /// The newest visible line of any step still running, ANSI-stripped.
    pub fn now_line(&self) -> Option<String> {
        self.steps
            .values()
            .filter(|step| step.end.is_none())
            .filter(|step| !step.recent.is_empty())
            .max_by_key(|step| step.latest)
            .and_then(|step| step.recent.back().cloned())
    }

    /// Each failed step's id with its last visible lines (oldest first), in
    /// the order the steps failed. A step that never started has none.
    pub fn failed_tails(&self) -> Vec<(String, Vec<String>)> {
        self.failed_steps
            .iter()
            .map(|id| {
                let lines = self
                    .steps
                    .get(id)
                    .map(|step| step.recent.iter().cloned().collect())
                    .unwrap_or_default();
                (id.clone(), lines)
            })
            .collect()
    }

    /// Crates compiled so far, and how many the last run compiled.
    pub fn crates(&self) -> (usize, Option<usize>) {
        (self.crates, self.history.as_ref().and_then(|h| h.crates))
    }

    /// Output lines per whole second, oldest first, for at most the last
    /// 600 seconds up to the latest line.
    pub fn activity(&self) -> Vec<u32> {
        let start = self.activity.len().saturating_sub(ACTIVITY_WINDOW_SECS);
        self.activity[start..].to_vec()
    }

    /// How many whole seconds the activity history spans, from the first
    /// event to the latest line, including those beyond [`Self::activity`]'s
    /// window; the dashboard pads from here to the elapsed time so its graph
    /// keeps moving while a step is quiet.
    pub fn activity_seconds(&self) -> usize {
        self.activity.len()
    }

    /// The failed tests (and Go packages and visa-service scripts) in
    /// report order, then the failed steps in the order they finished.
    pub fn failures(&self) -> Vec<String> {
        self.failed_tests
            .iter()
            .chain(&self.failed_steps)
            .cloned()
            .collect()
    }

    /// Every `Message` and failed `StepFinished` in arrival order, for the
    /// plain listener to print once the dashboard closes.
    pub fn replay(&self) -> &[Event] {
        &self.replay
    }

    /// The run's verdict, once `Done` has arrived.
    pub fn done(&self) -> Option<bool> {
        self.done.map(|(ok, _)| ok)
    }

    /// Whether the run selected every test tier `--test` knows. A tier
    /// without a phase can never be selected, so it keeps this false.
    pub fn every_tier_selected(&self) -> bool {
        tiers::known()
            .iter()
            .all(|tier| Phase::of_tier(tier).is_some_and(|phase| self.selected.contains(&phase)))
    }

    /// Whether the run is over, passed, failed nothing, selected every test
    /// tier, and passed every selected phase. A partial selection, a
    /// skipped tier, or a phase that never reported, is not green: the run
    /// did not test everything.
    pub fn all_green(&self) -> bool {
        let Some((true, at)) = self.done else {
            return false;
        };
        self.every_tier_selected()
            && self.failed_tests.is_empty()
            && self.failed_steps.is_empty()
            && self
                .selected
                .iter()
                .all(|phase| matches!(self.phase(*phase, at), PhaseView::Passed(_)))
    }
}

/// A history value in seconds as a `Duration`; `None` when absent or not a
/// valid duration (negative, NaN or infinite in a malformed file).
fn history_duration(secs: Option<&f64>) -> Option<Duration> {
    Duration::try_from_secs_f64(*secs?).ok()
}

/// A netns step id as its tile names it: `netns-zode-join-test.sh` is
/// `zode-join`. Either affix is removed only if present.
fn script_name(step: &str) -> String {
    let name = step.strip_prefix("netns-").unwrap_or(step);
    name.strip_suffix("-test.sh").unwrap_or(name).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use crate::build::progress::Level;

    /// Seconds as a `Duration`.
    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// A state for `selected` with `history`, under a fixed header.
    fn state(selected: &[Phase], history: Option<Timings>) -> DashboardState {
        let header = Header {
            reference: "origin/main".to_string(),
            short_sha: "522971a6".to_string(),
        };
        DashboardState::new(header, selected.to_vec(), history)
    }

    /// A history holding only `phases` (seconds per phase).
    fn history(phases: &[(Phase, f64)]) -> Timings {
        Timings {
            phases: phases.iter().copied().collect(),
            ..Timings::default()
        }
    }

    /// A started step `step` in `phase`.
    fn started(phase: Phase, step: &str) -> Event {
        Event::StepStarted {
            phase,
            step: step.to_string(),
        }
    }

    /// A finished step `step`.
    fn finished(step: &str, ok: bool) -> Event {
        Event::StepFinished {
            step: step.to_string(),
            ok,
            log: PathBuf::from(format!("/nonexistent/{step}.log")),
        }
    }

    /// A line `text` printed by step `step`.
    fn line(step: &str, text: &str) -> Event {
        Event::Line {
            step: step.to_string(),
            text: text.to_string(),
        }
    }

    /// Applies each `(seconds after t0, event)` in order.
    fn feed(state: &mut DashboardState, t0: Instant, events: Vec<(u64, Event)>) {
        for (at, event) in events {
            state.apply(&event, t0 + secs(at));
        }
    }

    /// The events of a run in which every phase of `selected` passed, one
    /// second per event, ending with `Done { ok }`.
    fn clean_run(selected: &[Phase], ok: bool) -> Vec<(u64, Event)> {
        let mut events = Vec::new();
        for phase in selected {
            events.push(Event::PhaseStarted(*phase));
            events.push(Event::PhaseFinished(*phase, PhaseOutcome::Passed));
        }
        events.push(Event::Done { ok });
        events
            .into_iter()
            .enumerate()
            .map(|(n, e)| (n as u64, e))
            .collect()
    }

    /// Libtest lines of a unit step become cells in report order; other
    /// lines, and test lines of other phases, do not.
    #[test]
    fn unit_lines_become_cells_in_report_order() {
        let mut s = state(&[Phase::Build, Phase::Unit], None);
        let t0 = Instant::now();
        feed(
            &mut s,
            t0,
            vec![
                (0, started(Phase::Build, "zl-zpr-build")),
                (0, line("zl-zpr-build", "test not_a_unit_step ... ok")),
                (1, started(Phase::Unit, "zl-zpr-test")),
                (1, line("zl-zpr-test", "test a ... ok")),
                (1, line("zl-zpr-test", "running 3 tests")),
                (1, line("zl-zpr-test", "test b ... FAILED")),
                (2, line("zl-zpr-test", "test c ... ignored")),
            ],
        );
        assert_eq!(s.cells(), [Cell::Passed, Cell::Failed, Cell::Ignored]);
    }

    /// The grid is as long as the history's result count, with unreported
    /// slots pending, and grows past it.
    #[test]
    fn grid_is_sized_from_history_and_grows() {
        let history = Timings {
            unit_results: Some(5),
            ..Timings::default()
        };
        let mut s = state(&[Phase::Build, Phase::Unit], Some(history));
        let t0 = Instant::now();
        assert_eq!(s.cells(), [Cell::Pending; 5]);
        s.apply(&started(Phase::Unit, "zl-zpr-test"), t0);
        for name in ["a", "b"] {
            s.apply(&line("zl-zpr-test", &format!("test {name} ... ok")), t0);
        }
        assert_eq!(
            s.cells(),
            [
                Cell::Passed,
                Cell::Passed,
                Cell::Pending,
                Cell::Pending,
                Cell::Pending
            ]
        );
        for name in ["c", "d", "e", "f", "g"] {
            s.apply(&line("zl-zpr-test", &format!("test {name} ... ok")), t0);
        }
        assert_eq!(s.cells(), [Cell::Passed; 7]);
    }

    /// A visa-service script's cell is pending until the next script starts
    /// (then passed) or its step finishes (then passed or failed).
    #[test]
    fn visa_script_cells_resolve_on_next_marker_and_on_step_finish() {
        let mut s = state(&[Phase::Build, Phase::Unit], None);
        let t0 = Instant::now();
        feed(
            &mut s,
            t0,
            vec![
                (0, started(Phase::Unit, "visa-service-test")),
                (0, line("visa-service-test", "==== TRY a ====")),
            ],
        );
        assert_eq!(s.cells(), [Cell::Pending]);
        s.apply(&line("visa-service-test", "==== TRY b ===="), t0);
        assert_eq!(s.cells(), [Cell::Passed, Cell::Pending]);
        s.apply(&finished("visa-service-test", false), t0);
        assert_eq!(s.cells(), [Cell::Passed, Cell::Failed]);
        assert_eq!(s.failures(), ["b", "visa-service-test"]);
    }

    /// A skipped tier shows its reason and keeps a passing run from being
    /// all green.
    #[test]
    fn skipped_phase_is_never_passed() {
        // Every tier selected, so only the skip keeps the run from green.
        let mut s = state(
            &[
                Phase::Build,
                Phase::Unit,
                Phase::Proof,
                Phase::Netns,
                Phase::Docker,
            ],
            None,
        );
        let t0 = Instant::now();
        let mut events = clean_run(
            &[Phase::Build, Phase::Unit, Phase::Proof, Phase::Docker],
            true,
        );
        events.insert(
            6,
            (
                6,
                Event::PhaseFinished(Phase::Netns, PhaseOutcome::Skipped("no userns".into())),
            ),
        );
        feed(&mut s, t0, events);
        assert_eq!(
            s.phase(Phase::Netns, t0 + secs(9)),
            PhaseView::Skipped("no userns".to_string())
        );
        assert_eq!(s.done(), Some(true));
        assert!(!s.all_green());
    }

    /// A run that selected and passed every phase with no failure is all
    /// green; the same run is not when `Done` says it failed (a check after
    /// the tiers can fail it), nor before `Done`.
    #[test]
    fn all_green_after_a_clean_run() {
        let selected = [
            Phase::Build,
            Phase::Unit,
            Phase::Proof,
            Phase::Netns,
            Phase::Docker,
        ];
        let t0 = Instant::now();
        let mut s = state(&selected, None);
        let mut events = clean_run(&selected, true);
        let done = events.pop().unwrap();
        feed(&mut s, t0, events.clone());
        assert_eq!(s.done(), None);
        assert!(!s.all_green());
        feed(&mut s, t0, vec![done]);
        assert!(s.all_green());
        assert_eq!(
            s.phase(Phase::Unit, t0 + secs(9)),
            PhaseView::Passed(secs(1))
        );

        let mut failed = state(&selected, None);
        feed(&mut failed, t0, clean_run(&selected, false));
        assert_eq!(failed.done(), Some(false));
        assert!(!failed.all_green());
    }

    /// A clean run that did not select every tier is not all green: it
    /// did not test everything (`--test none`, or a subset).
    #[test]
    fn partial_selection_is_never_all_green() {
        for selected in [&[Phase::Build][..], &[Phase::Build, Phase::Unit]] {
            let mut s = state(selected, None);
            feed(&mut s, Instant::now(), clean_run(selected, true));
            assert_eq!(s.done(), Some(true));
            assert!(!s.all_green(), "{selected:?}");
        }
    }

    /// The header and the selection are kept as given.
    #[test]
    fn header_and_selection_are_kept() {
        let s = state(&[Phase::Build, Phase::Docker], None);
        assert_eq!(s.header().reference, "origin/main");
        assert_eq!(s.header().short_sha, "522971a6");
        assert_eq!(s.selected(), [Phase::Build, Phase::Docker]);
    }

    /// No history, no ETA.
    #[test]
    fn eta_is_none_without_history() {
        let mut s = state(&[Phase::Build], None);
        let t0 = Instant::now();
        s.apply(&Event::PhaseStarted(Phase::Build), t0);
        assert_eq!(s.eta(t0 + secs(1)), None);
    }

    /// The ETA is the unstarted phases' history plus what is left of the
    /// current phase's; there is none before the first event or after
    /// `Done`.
    #[test]
    fn eta_counts_remaining_phases() {
        let history = history(&[(Phase::Build, 100.0), (Phase::Unit, 200.0)]);
        let mut s = state(&[Phase::Build, Phase::Unit], Some(history));
        let t0 = Instant::now();
        assert_eq!(s.eta(t0), None);
        s.apply(&Event::PhaseStarted(Phase::Build), t0);
        assert_eq!(s.eta(t0 + secs(50)), Some(secs(250)));
        assert_eq!(s.elapsed(t0 + secs(50)), secs(50));
        s.apply(&Event::Done { ok: false }, t0 + secs(60));
        assert_eq!(s.eta(t0 + secs(70)), None);
    }

    /// History from a run with another `--test` selection: a selected phase
    /// that has not finished and has no history makes the ETA absent, not
    /// wrong; once that phase is skipped it no longer matters.
    #[test]
    fn eta_is_none_when_a_selected_phase_lacks_history() {
        let history = history(&[(Phase::Build, 100.0), (Phase::Unit, 200.0)]);
        let mut s = state(&[Phase::Build, Phase::Unit, Phase::Netns], Some(history));
        let t0 = Instant::now();
        s.apply(&Event::PhaseStarted(Phase::Build), t0);
        assert_eq!(s.eta(t0 + secs(50)), None);
        s.apply(
            &Event::PhaseFinished(Phase::Netns, PhaseOutcome::Skipped("no userns".into())),
            t0 + secs(50),
        );
        assert_eq!(s.eta(t0 + secs(50)), Some(secs(250)));
    }

    /// A phase running longer than last time counts as zero remaining, not
    /// negative.
    #[test]
    fn eta_floors_the_current_phase_at_zero() {
        let history = history(&[(Phase::Build, 100.0), (Phase::Unit, 200.0)]);
        let mut s = state(&[Phase::Build, Phase::Unit], Some(history));
        let t0 = Instant::now();
        s.apply(&Event::PhaseStarted(Phase::Build), t0);
        assert_eq!(s.eta(t0 + secs(150)), Some(secs(200)));
        assert_eq!(
            s.phase(Phase::Build, t0 + secs(150)),
            PhaseView::Running {
                elapsed: secs(150),
                expected: Some(secs(100))
            }
        );
    }

    /// A malformed (negative) history duration counts as no history rather
    /// than panicking.
    #[test]
    fn eta_ignores_an_invalid_history_value() {
        let history = history(&[(Phase::Build, -1.0)]);
        let mut s = state(&[Phase::Build], Some(history));
        let t0 = Instant::now();
        s.apply(&Event::PhaseStarted(Phase::Build), t0);
        assert_eq!(s.eta(t0 + secs(1)), None);
    }

    /// History durations that are each valid but overflow when summed, and
    /// an absurd result count, read as no ETA and a capped grid rather than
    /// a panic: bad history never stops a build.
    #[test]
    fn huge_history_values_do_not_panic() {
        let mut history = history(&[(Phase::Build, 1e19), (Phase::Unit, 1e19)]);
        history.unit_results = Some(usize::MAX);
        let mut s = state(&[Phase::Build, Phase::Unit], Some(history));
        let t0 = Instant::now();
        s.apply(&Event::PhaseStarted(Phase::Build), t0);
        assert_eq!(s.eta(t0), None);
        assert_eq!(s.cells().len(), MAX_HISTORY_CELLS);
    }

    /// netns tiles follow the planned order, then unplanned steps in start
    /// order; each goes pending, running (against its history), passed or
    /// failed.
    #[test]
    fn planned_scripts_go_pending_running_passed_failed() {
        let history = Timings {
            steps: BTreeMap::from([("netns-zode-join-test.sh".to_string(), 60.0)]),
            ..Timings::default()
        };
        let mut s = state(&[Phase::Build, Phase::Netns], Some(history));
        let t0 = Instant::now();
        feed(
            &mut s,
            t0,
            vec![
                (0, Event::PhaseStarted(Phase::Netns)),
                (0, started(Phase::Netns, "netns-security-ph")),
                (1, finished("netns-security-ph", true)),
                (
                    1,
                    Event::StepsPlanned {
                        phase: Phase::Netns,
                        steps: vec![
                            "netns-zode-join-test.sh".to_string(),
                            "netns-zode-line-test.sh".to_string(),
                        ],
                    },
                ),
                (2, started(Phase::Netns, "netns-zode-join-test.sh")),
                (3, line("netns-zode-join-test.sh", "\x1b[32mjoined\x1b[0m")),
            ],
        );
        let names: Vec<_> = s.scripts(t0).into_iter().map(|v| v.name).collect();
        assert_eq!(names, ["zode-join", "zode-line", "security-ph"]);
        let views = s.scripts(t0 + secs(12));
        assert_eq!(
            views[0],
            ScriptView {
                name: "zode-join".to_string(),
                state: PhaseView::Running {
                    elapsed: secs(10),
                    expected: Some(secs(60))
                },
                latest_line: Some("joined".to_string()),
            }
        );
        assert_eq!(views[1].state, PhaseView::Pending);
        assert_eq!(views[2].state, PhaseView::Passed(secs(1)));

        s.apply(&finished("netns-zode-join-test.sh", true), t0 + secs(20));
        s.apply(
            &started(Phase::Netns, "netns-zode-line-test.sh"),
            t0 + secs(20),
        );
        s.apply(&finished("netns-zode-line-test.sh", false), t0 + secs(25));
        let views = s.scripts(t0 + secs(30));
        assert_eq!(views[0].state, PhaseView::Passed(secs(18)));
        assert_eq!(views[1].state, PhaseView::Failed(secs(5)));
    }

    /// Work still running when the run ends (a worker that died) is shown
    /// failed, and the clock stops at `Done`.
    #[test]
    fn work_unfinished_at_done_is_failed_and_the_clock_stops() {
        let mut s = state(&[Phase::Build], None);
        let t0 = Instant::now();
        feed(
            &mut s,
            t0,
            vec![
                (0, Event::PhaseStarted(Phase::Build)),
                (4, Event::Done { ok: false }),
            ],
        );
        assert_eq!(
            s.phase(Phase::Build, t0 + secs(9)),
            PhaseView::Failed(secs(4))
        );
        assert_eq!(s.elapsed(t0 + secs(9)), secs(4));
    }

    /// The now line is the newest visible line of a still-running step,
    /// ANSI-stripped, showing the last frame of a `\r` redraw.
    #[test]
    fn now_line_is_the_latest_line_ansi_stripped() {
        let mut s = state(&[Phase::Build], None);
        let t0 = Instant::now();
        assert_eq!(s.now_line(), None);
        feed(
            &mut s,
            t0,
            vec![
                (0, started(Phase::Build, "zl-zpr-build")),
                (0, started(Phase::Build, "coredns-build")),
                (
                    1,
                    line("zl-zpr-build", "\x1b[1m   Compiling\x1b[0m a v1.0.0"),
                ),
                (2, line("coredns-build", "go: downloading x")),
            ],
        );
        assert_eq!(s.now_line().as_deref(), Some("go: downloading x"));
        s.apply(
            &line("zl-zpr-build", "  Building 1/9\r   Compiling b v1.0.0\r"),
            t0,
        );
        s.apply(&line("zl-zpr-build", ""), t0);
        assert_eq!(s.now_line().as_deref(), Some("   Compiling b v1.0.0"));
        s.apply(&finished("zl-zpr-build", true), t0);
        assert_eq!(s.now_line().as_deref(), Some("go: downloading x"));
        assert_eq!(s.crates(), (2, None));
    }

    /// Failures list failed tests and Go packages, then failed steps.
    #[test]
    fn failures_name_failed_tests_and_scripts() {
        let mut s = state(&[Phase::Build, Phase::Unit, Phase::Netns], None);
        let t0 = Instant::now();
        feed(
            &mut s,
            t0,
            vec![
                (0, started(Phase::Unit, "zl-zpr-test")),
                (0, line("zl-zpr-test", "test a ... ok")),
                (0, line("zl-zpr-test", "test b ... FAILED")),
                (0, started(Phase::Unit, "vsapi-test")),
                (0, line("vsapi-test", "FAIL\tzpr.org/vsapi/server\t1.0s")),
                (1, finished("zl-zpr-test", false)),
                (1, started(Phase::Netns, "netns-zode-join-test.sh")),
                (2, finished("netns-zode-join-test.sh", false)),
            ],
        );
        assert_eq!(
            s.failures(),
            [
                "b",
                "zpr.org/vsapi/server",
                "zl-zpr-test",
                "netns-zode-join-test.sh"
            ]
        );
    }

    /// Every line counts once in the bucket of its second since the first
    /// event; only the last 600 seconds are kept.
    #[test]
    fn activity_counts_events_per_second() {
        let mut s = state(&[Phase::Build, Phase::Unit], None);
        let t0 = Instant::now();
        feed(
            &mut s,
            t0,
            vec![
                (0, started(Phase::Unit, "zl-zpr-test")),
                (0, line("zl-zpr-test", "test a ... ok")),
                (0, line("zl-zpr-test", "noise")),
                (2, line("zl-zpr-test", "test b ... ok")),
            ],
        );
        assert_eq!(s.activity(), [2, 0, 1]);
        s.apply(&line("zl-zpr-test", "late"), t0 + secs(700));
        let activity = s.activity();
        assert_eq!(activity.len(), 600);
        assert_eq!(activity.iter().sum::<u32>(), 1);
        assert_eq!(activity.last(), Some(&1));
    }

    /// The activity history spans every second up to the latest line, even
    /// past the 600 seconds `activity` returns.
    #[test]
    fn activity_seconds_counts_to_the_latest_line() {
        let mut s = state(&[Phase::Build, Phase::Unit], None);
        let t0 = Instant::now();
        assert_eq!(s.activity_seconds(), 0);
        s.apply(&started(Phase::Unit, "zl-zpr-test"), t0);
        s.apply(&line("zl-zpr-test", "late"), t0 + secs(700));
        assert_eq!(s.activity_seconds(), 701);
    }

    /// Each failed step keeps its last visible lines, oldest first, in the
    /// order the steps failed; passed steps are not listed.
    #[test]
    fn failed_tails_keep_the_last_lines_of_each_failed_step() {
        let mut s = state(&[Phase::Build, Phase::Unit], None);
        let t0 = Instant::now();
        s.apply(&started(Phase::Unit, "zl-zpr-test"), t0);
        s.apply(&started(Phase::Unit, "vsapi-test"), t0);
        for n in 0..TAIL_LINES + 2 {
            s.apply(&line("zl-zpr-test", &format!("line {n}")), t0);
        }
        s.apply(&line("zl-zpr-test", ""), t0);
        s.apply(&line("vsapi-test", "fine"), t0);
        s.apply(&finished("vsapi-test", true), t0);
        s.apply(&finished("zl-zpr-test", false), t0);
        s.apply(&finished("never-started", false), t0);
        let expected: Vec<String> = (2..TAIL_LINES + 2).map(|n| format!("line {n}")).collect();
        assert_eq!(
            s.failed_tails(),
            [
                ("zl-zpr-test".to_string(), expected),
                ("never-started".to_string(), Vec::new())
            ]
        );
    }

    /// Replay keeps every message and every failed step, in order, and
    /// nothing else.
    #[test]
    fn replay_keeps_messages_and_failed_steps_in_order() {
        let mut s = state(&[Phase::Build, Phase::Unit], None);
        let t0 = Instant::now();
        let first = Event::Message(Level::Out, "building zl-zpr...".to_string());
        let error = Event::Message(Level::Err, "error: boom".to_string());
        feed(
            &mut s,
            t0,
            vec![
                (0, first.clone()),
                (0, started(Phase::Unit, "zl-zpr-test")),
                (0, line("zl-zpr-test", "test a ... ok")),
                (1, finished("zl-zpr-test", false)),
                (1, started(Phase::Unit, "vsapi-test")),
                (1, finished("vsapi-test", true)),
                (2, error.clone()),
                (2, Event::Done { ok: false }),
            ],
        );
        assert_eq!(s.replay(), [first, finished("zl-zpr-test", false), error]);
    }
}
