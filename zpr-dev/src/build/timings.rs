//! The timing history (spec-003 §2.3): how long each phase and step of the
//! last build took, and how many unit-test results and compiled crates it
//! saw, kept in `<repository root>/.zpr-build/timings.yaml` so the next
//! run can estimate its remaining time and size its progress display.
//!
//! [`TimingsRecorder`] is a [`Listener`] that watches every real build
//! (never a dry run or a clean). Only work that passed is recorded; failed
//! and skipped work keeps the previous run's value. The file is local
//! machine state, not part of the build report, and reading it never fails
//! a build: a missing, unreadable or malformed file is "no history".

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::progress::{Event, Listener, Phase, PhaseOutcome};
use super::results::{Parsed, parse_line};

/// The timings of the last build that got far enough to record any.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Timings {
    /// Seconds each phase took; passed phases only.
    pub phases: BTreeMap<Phase, f64>,
    /// Seconds each step took, by step id; passed steps only.
    pub steps: BTreeMap<String, f64>,
    /// Test results (and visa-service scripts) the unit phase reported.
    pub unit_results: Option<usize>,
    /// `Compiling` lines the build phase printed.
    pub crates: Option<usize>,
}

/// Where the timing history of the repository at `repo_root` lives:
/// `<repo_root>/.zpr-build/timings.yaml`.
pub fn timings_path(repo_root: &Path) -> PathBuf {
    repo_root.join(".zpr-build").join("timings.yaml")
}

/// Reads the timing history at `path`. `None` when the file is missing,
/// unreadable, empty or malformed: no history is never an error.
pub fn load(path: &Path) -> Option<Timings> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_yaml_ng::from_str(&text).ok()
}

/// Writes `timings` to `path`, creating its directory if needed. The file
/// is written as `<path>.<pid>.tmp` and renamed into place, so a reader
/// never sees half a file, even with two builds of one checkout saving at
/// once (the later rename wins).
pub fn save(path: &Path, timings: &Timings) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let text = serde_yaml_ng::to_string(timings).context("serialising timings")?;
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// A listener that times a build's phases and steps and counts its unit
/// results and compiled crates, on top of the previous run's history.
pub struct TimingsRecorder {
    state: Mutex<RecorderState>,
}

/// What [`TimingsRecorder`] has gathered so far.
struct RecorderState {
    /// The history being updated: the previous run's, then this run's
    /// passed work written over it.
    timings: Timings,
    /// When each phase started.
    phase_starts: HashMap<Phase, Instant>,
    /// The phase of each started step and when it started, by step id.
    step_starts: HashMap<String, (Phase, Instant)>,
    /// Unit results seen in this run's unit steps.
    unit_results: usize,
    /// `Compiling` lines seen in this run's build steps.
    crates: usize,
}

impl TimingsRecorder {
    /// A recorder starting from `previous` (no history when `None`).
    pub fn new(previous: Option<Timings>) -> Self {
        Self {
            state: Mutex::new(RecorderState {
                timings: previous.unwrap_or_default(),
                phase_starts: HashMap::new(),
                step_starts: HashMap::new(),
                unit_results: 0,
                crates: 0,
            }),
        }
    }

    /// Records `event` as having happened at `at`. [`Listener::event`]
    /// calls this with the current time; tests pass synthetic instants.
    pub fn event_at(&self, event: Event, at: Instant) {
        let mut state = self.state.lock().expect("a timings recorder panicked");
        let state = &mut *state;
        match event {
            Event::PhaseStarted(phase) => {
                state.phase_starts.insert(phase, at);
            }
            Event::PhaseFinished(phase, PhaseOutcome::Passed) => {
                if let Some(start) = state.phase_starts.get(&phase) {
                    let secs = at.duration_since(*start).as_secs_f64();
                    state.timings.phases.insert(phase, secs);
                }
                match phase {
                    Phase::Unit => state.timings.unit_results = Some(state.unit_results),
                    Phase::Build => state.timings.crates = Some(state.crates),
                    Phase::Proof | Phase::Netns | Phase::Docker => {}
                }
            }
            Event::StepStarted { phase, step } => {
                state.step_starts.insert(step, (phase, at));
            }
            Event::StepFinished { step, ok: true, .. } => {
                if let Some((_, start)) = state.step_starts.get(&step) {
                    let secs = at.duration_since(*start).as_secs_f64();
                    state.timings.steps.insert(step, secs);
                }
            }
            Event::Line { step, text } => {
                let phase = state.step_starts.get(&step).map(|(phase, _)| *phase);
                match (phase, parse_line(&text)) {
                    (Some(Phase::Unit), Some(Parsed::Test { .. } | Parsed::ScriptStarted(_))) => {
                        state.unit_results += 1
                    }
                    (Some(Phase::Build), Some(Parsed::Compiling(_))) => state.crates += 1,
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// The updated history, for [`save`].
    pub fn into_timings(self) -> Timings {
        self.state
            .into_inner()
            .expect("a timings recorder panicked")
            .timings
    }
}

impl Listener for TimingsRecorder {
    /// Records `event` as happening now.
    fn event(&self, event: Event) {
        self.event_at(event, Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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

    /// What is saved is what is loaded back.
    #[test]
    fn save_then_load_round_trips() {
        let tmp = tempfile::tempdir().unwrap();
        let path = timings_path(tmp.path());
        let timings = Timings {
            phases: BTreeMap::from([(Phase::Build, 101.5), (Phase::Netns, 420.0)]),
            steps: BTreeMap::from([("netns-a.sh".to_string(), 30.25)]),
            unit_results: Some(3892),
            crates: Some(612),
        };
        save(&path, &timings).unwrap();
        assert_eq!(load(&path), Some(timings));
        // The temporary file was renamed away.
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["timings.yaml"]);
    }

    /// No file, an empty file and a malformed file all read as no history.
    #[test]
    fn load_missing_empty_or_malformed_is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("timings.yaml");
        assert_eq!(load(&path), None);
        std::fs::write(&path, "").unwrap();
        assert_eq!(load(&path), None);
        std::fs::write(&path, "phases: [1, 2").unwrap();
        assert_eq!(load(&path), None);
    }

    /// A passed phase and a passed step record the time since they started.
    #[test]
    fn recorder_records_passed_phase_and_step_durations() {
        let recorder = TimingsRecorder::new(None);
        let t0 = Instant::now();
        recorder.event_at(Event::PhaseStarted(Phase::Unit), t0);
        recorder.event_at(started(Phase::Unit, "zl-zpr-test"), t0);
        recorder.event_at(finished("zl-zpr-test", true), t0 + Duration::from_secs(3));
        recorder.event_at(
            Event::PhaseFinished(Phase::Unit, PhaseOutcome::Passed),
            t0 + Duration::from_secs(5),
        );
        let timings = recorder.into_timings();
        assert_eq!(timings.phases[&Phase::Unit], 5.0);
        assert_eq!(timings.steps["zl-zpr-test"], 3.0);
    }

    /// A failed or skipped phase and a failed step keep the previous run's
    /// values, and a failed phase keeps its previous count.
    #[test]
    fn recorder_keeps_previous_values_for_failed_or_skipped_work() {
        let previous = Timings {
            phases: BTreeMap::from([(Phase::Unit, 200.0), (Phase::Docker, 90.0)]),
            steps: BTreeMap::from([("netns-a.sh".to_string(), 30.0)]),
            unit_results: Some(10),
            crates: None,
        };
        let recorder = TimingsRecorder::new(Some(previous.clone()));
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(1);
        recorder.event_at(Event::PhaseStarted(Phase::Unit), t0);
        recorder.event_at(started(Phase::Unit, "zl-zpr-test"), t0);
        recorder.event_at(line("zl-zpr-test", "test a ... ok"), t0);
        recorder.event_at(finished("zl-zpr-test", false), later);
        recorder.event_at(
            Event::PhaseFinished(Phase::Unit, PhaseOutcome::Failed),
            later,
        );
        recorder.event_at(started(Phase::Netns, "netns-a.sh"), t0);
        recorder.event_at(finished("netns-a.sh", false), later);
        recorder.event_at(
            Event::PhaseFinished(Phase::Docker, PhaseOutcome::Skipped("no docker".into())),
            later,
        );
        assert_eq!(recorder.into_timings(), previous);
    }

    /// Unit-test results and TRY markers in unit steps count as unit
    /// results, `Compiling` lines in build steps as crates; other lines and
    /// lines of other phases count as neither.
    #[test]
    fn recorder_counts_unit_results_and_crates() {
        let recorder = TimingsRecorder::new(None);
        let t0 = Instant::now();
        recorder.event_at(Event::PhaseStarted(Phase::Build), t0);
        recorder.event_at(started(Phase::Build, "zl-zpr-build"), t0);
        for text in [
            "   Compiling serde v1.0.0",
            "   Compiling anyhow v1.0.0",
            "warning: unused",
            "test not_a_unit_step ... ok",
        ] {
            recorder.event_at(line("zl-zpr-build", text), t0);
        }
        recorder.event_at(finished("zl-zpr-build", true), t0);
        recorder.event_at(Event::PhaseFinished(Phase::Build, PhaseOutcome::Passed), t0);
        recorder.event_at(Event::PhaseStarted(Phase::Unit), t0);
        recorder.event_at(started(Phase::Unit, "zl-zpr-test"), t0);
        for text in [
            "test a ... ok",
            "test b ... FAILED",
            "test c ... ignored",
            "==== TRY some-script ====",
            "   Compiling not_a_build_step v1.0.0",
            "garbage",
        ] {
            recorder.event_at(line("zl-zpr-test", text), t0);
        }
        recorder.event_at(finished("zl-zpr-test", true), t0);
        recorder.event_at(Event::PhaseFinished(Phase::Unit, PhaseOutcome::Passed), t0);
        let timings = recorder.into_timings();
        assert_eq!(timings.unit_results, Some(4));
        assert_eq!(timings.crates, Some(2));
    }
}
