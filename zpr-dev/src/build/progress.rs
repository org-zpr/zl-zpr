//! Build progress as events (spec-003 §4): the build reports what it is
//! doing — phases, steps, each line a step prints, and the messages a person
//! reads — as [`Event`]s sent to a [`Listener`], instead of printing.
//! [`PlainListener`] turns them into the plain terminal output; it is the one
//! code path that prints a build's progress. [`FanOut`] lets several
//! listeners watch one run.

use std::io::{Stderr, Stdout, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// How many trailing log lines [`PlainListener`] echoes to stderr when a
/// step fails.
const FAILURE_TAIL_LINES: usize = 40;

/// The parts of a build run, in the order they run: the recipe builds, then
/// the test tiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Build,
    Unit,
    Proof,
    Netns,
    Docker,
}

impl Phase {
    /// The phase of a test tier named as `--test` names it (`unit`, `proof`,
    /// `netns`, `docker`); `None` for any other name.
    pub fn of_tier(tier: &str) -> Option<Phase> {
        match tier {
            "unit" => Some(Phase::Unit),
            "proof" => Some(Phase::Proof),
            "netns" => Some(Phase::Netns),
            "docker" => Some(Phase::Docker),
            _ => None,
        }
    }
}

/// How a phase ended. `Skipped` carries the same reason the build report
/// records, so a skipped tier is never shown as passed.
#[derive(Clone, Debug, PartialEq)]
pub enum PhaseOutcome {
    Passed,
    Failed,
    Skipped(String),
}

impl PhaseOutcome {
    /// `Passed` when `passed`, `Failed` otherwise.
    pub fn of(passed: bool) -> PhaseOutcome {
        if passed {
            PhaseOutcome::Passed
        } else {
            PhaseOutcome::Failed
        }
    }
}

/// Which stream [`PlainListener`] prints a [`Event::Message`] to.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Level {
    /// stdout, suppressed by `--quiet`.
    Out,
    /// stderr, printed even under `--quiet` (the `error: ...` lines).
    Err,
}

/// One thing that happened during a build. A step is named by its step id,
/// which is also its log file's stem (`zl-zpr-test`, `netns-<script>`).
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    PhaseStarted(Phase),
    PhaseFinished(Phase, PhaseOutcome),
    /// The steps a phase is about to run (the netns scripts), so they can be
    /// shown as pending before they start.
    StepsPlanned {
        phase: Phase,
        steps: Vec<String>,
    },
    StepStarted {
        phase: Phase,
        step: String,
    },
    /// One line a step printed, as text (bytes that are not UTF-8 replaced,
    /// the trailing `\n` or `\r\n` removed). The log keeps the exact bytes.
    Line {
        step: String,
        text: String,
    },
    StepFinished {
        step: String,
        ok: bool,
        log: PathBuf,
    },
    /// A line for the person running the build.
    Message(Level, String),
    /// The run is over; always the last event of a run.
    Done {
        ok: bool,
    },
}

/// Something that watches a build. Events arrive from several threads (the
/// recipe workers, the netns workers, each step's pipe readers), so a
/// listener is shared and must be `Sync`.
pub trait Listener: Send + Sync {
    /// Handles one event.
    fn event(&self, event: Event);
}

/// Shorthands for the two kinds of message the build sends, so a print site
/// reads as one call.
impl dyn Listener + '_ {
    /// Sends `text` as a stdout message.
    pub fn say(&self, text: impl Into<String>) {
        self.event(Event::Message(Level::Out, text.into()));
    }

    /// Sends `error: <error>` (with its whole cause chain) as a stderr
    /// message.
    pub fn error(&self, error: &anyhow::Error) {
        self.event(Event::Message(Level::Err, format!("error: {error:#}")));
    }
}

/// The plain terminal output of a build: stdout messages (unless quiet),
/// stderr messages (always), and the last 40 lines of a failed step's log
/// (unless quiet). Everything else prints nothing. Generic over its two
/// streams only so tests can capture them; a build uses stdout and stderr.
pub struct PlainListener<O = Stdout, E = Stderr> {
    quiet: bool,
    out: Mutex<O>,
    err: Mutex<E>,
}

impl PlainListener {
    /// A listener printing to this process's stdout and stderr; `quiet` is
    /// `--quiet`.
    pub fn new(quiet: bool) -> Self {
        Self::with_streams(quiet, std::io::stdout(), std::io::stderr())
    }
}

impl<O: Write, E: Write> PlainListener<O, E> {
    /// A listener printing to `out` and `err`.
    fn with_streams(quiet: bool, out: O, err: E) -> Self {
        Self {
            quiet,
            out: Mutex::new(out),
            err: Mutex::new(err),
        }
    }

    /// The two streams back, for a test to read what was printed.
    #[cfg(test)]
    fn into_streams(self) -> (O, E) {
        (
            self.out.into_inner().expect("a printer panicked"),
            self.err.into_inner().expect("a printer panicked"),
        )
    }
}

impl<O: Write + Send, E: Write + Send> Listener for PlainListener<O, E> {
    /// Prints the event as today's plain output. A write error is ignored:
    /// progress output is best-effort, and the build report and the exit
    /// code carry the run's result.
    fn event(&self, event: Event) {
        match event {
            Event::Message(Level::Out, text) if !self.quiet => {
                let _ = writeln!(self.out.lock().expect("a printer panicked"), "{text}");
            }
            Event::Message(Level::Err, text) => {
                let _ = writeln!(self.err.lock().expect("a printer panicked"), "{text}");
            }
            Event::StepFinished { ok: false, log, .. } if !self.quiet => {
                // The stream stays locked for the whole dump: netns scripts
                // run concurrently, and two interleaved tails would be
                // unreadable.
                let mut err = self.err.lock().expect("a printer panicked");
                let _ = write_log_tail(&mut *err, &log);
            }
            _ => {}
        }
    }
}

/// Writes the last 40 lines of the log at `log_path` to `err` under a
/// heading naming the log. Bytes that are not UTF-8 are shown replaced
/// rather than dropping the whole tail. A log that cannot be read prints
/// nothing: it is missing because the step's program could not be started
/// or its log could not be created, and such a step reports only its error.
fn write_log_tail(err: &mut impl Write, log_path: &Path) -> std::io::Result<()> {
    let Ok(bytes) = std::fs::read(log_path) else {
        return Ok(());
    };
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(FAILURE_TAIL_LINES);
    writeln!(
        err,
        "--- last {} lines of {} ---",
        lines.len() - start,
        log_path.display()
    )?;
    for line in &lines[start..] {
        writeln!(err, "{line}")?;
    }
    Ok(())
}

/// Forwards each event to every listener in the list, in order.
pub struct FanOut<'a>(pub Vec<&'a dyn Listener>);

impl Listener for FanOut<'_> {
    /// Sends a copy of `event` to each listener, in list order.
    fn event(&self, event: Event) {
        for listener in &self.0 {
            listener.event(event.clone());
        }
    }
}

/// A listener that keeps every event, for tests to assert on.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Recorder(pub Mutex<Vec<Event>>);

#[cfg(test)]
impl Recorder {
    /// A copy of the events seen so far, in arrival order.
    pub(crate) fn events(&self) -> Vec<Event> {
        self.0.lock().expect("a recorder panicked").clone()
    }
}

#[cfg(test)]
impl Listener for Recorder {
    /// Appends `event` to the record.
    fn event(&self, event: Event) {
        self.0.lock().expect("a recorder panicked").push(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sends `events` to a plain listener printing into two buffers and
    /// returns what it printed to (stdout, stderr).
    fn print(quiet: bool, events: Vec<Event>) -> (String, String) {
        let listener = PlainListener::with_streams(quiet, Vec::new(), Vec::new());
        for event in events {
            listener.event(event);
        }
        let (out, err) = listener.into_streams();
        (
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    /// A stdout message prints as one line to stdout, and nothing when quiet.
    #[test]
    fn plain_listener_prints_out_messages_unless_quiet() {
        let message = || vec![Event::Message(Level::Out, "unit tier:".to_string())];
        assert_eq!(
            print(false, message()),
            ("unit tier:\n".to_string(), String::new())
        );
        assert_eq!(print(true, message()), (String::new(), String::new()));
    }

    /// A stderr message prints to stderr even when quiet, as the
    /// unconditional `error: ...` lines always have.
    #[test]
    fn plain_listener_prints_err_messages_even_when_quiet() {
        for quiet in [false, true] {
            let (out, err) = print(
                quiet,
                vec![Event::Message(Level::Err, "error: boom".to_string())],
            );
            assert_eq!(out, "");
            assert_eq!(err, "error: boom\n");
        }
    }

    /// A failed step echoes the heading and the last 40 lines of its log to
    /// stderr; quiet suppresses the echo.
    #[test]
    fn plain_listener_echoes_the_last_40_lines_of_a_failed_step() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("fixture-x.log");
        let text: String = (1..=50).map(|n| format!("line {n}\n")).collect();
        std::fs::write(&log, text).unwrap();
        let failed = || {
            vec![Event::StepFinished {
                step: "fixture-x".to_string(),
                ok: false,
                log: log.clone(),
            }]
        };

        let (out, err) = print(false, failed());
        let expected: String =
            std::iter::once(format!("--- last 40 lines of {} ---\n", log.display()))
                .chain((11..=50).map(|n| format!("line {n}\n")))
                .collect();
        assert_eq!(out, "");
        assert_eq!(err, expected);

        assert_eq!(print(true, failed()), (String::new(), String::new()));
    }

    /// A failed step with no log (its program could not be started, or its
    /// log could not be created) echoes nothing, not even the heading; a
    /// step that ran and printed nothing echoes the heading of an empty
    /// tail. Both are the plain output from before progress became events.
    #[test]
    fn plain_listener_echoes_nothing_for_a_missing_log() {
        let tmp = tempfile::tempdir().unwrap();
        let failed = |log: PathBuf| {
            vec![Event::StepFinished {
                step: "fixture-x".to_string(),
                ok: false,
                log,
            }]
        };
        let missing = tmp.path().join("fixture-missing.log");
        assert_eq!(
            print(false, failed(missing)),
            (String::new(), String::new())
        );

        let empty = tmp.path().join("fixture-empty.log");
        std::fs::write(&empty, "").unwrap();
        assert_eq!(
            print(false, failed(empty.clone())),
            (
                String::new(),
                format!("--- last 0 lines of {} ---\n", empty.display())
            )
        );
    }

    /// Lines, phase events, planned and started steps, a passed step and
    /// `Done` print nothing.
    #[test]
    fn plain_listener_prints_nothing_for_lines_phases_and_done() {
        let events = vec![
            Event::PhaseStarted(Phase::Unit),
            Event::StepsPlanned {
                phase: Phase::Netns,
                steps: vec!["netns-a".to_string()],
            },
            Event::StepStarted {
                phase: Phase::Unit,
                step: "zl-zpr-test".to_string(),
            },
            Event::Line {
                step: "zl-zpr-test".to_string(),
                text: "test a ... ok".to_string(),
            },
            Event::StepFinished {
                step: "zl-zpr-test".to_string(),
                ok: true,
                log: PathBuf::from("/nonexistent/zl-zpr-test.log"),
            },
            Event::PhaseFinished(Phase::Unit, PhaseOutcome::Passed),
            Event::PhaseFinished(Phase::Docker, PhaseOutcome::Skipped("why".to_string())),
            Event::Done { ok: true },
        ];
        assert_eq!(print(false, events), (String::new(), String::new()));
    }

    /// A fan-out hands every event to each of its listeners, in order.
    #[test]
    fn fan_out_forwards_each_event_to_every_listener_in_order() {
        let (first, second) = (Recorder::default(), Recorder::default());
        let fan_out = FanOut(vec![&first, &second]);
        let events = vec![
            Event::PhaseStarted(Phase::Build),
            Event::Message(Level::Out, "building zl-zpr...".to_string()),
            Event::Done { ok: false },
        ];
        for event in events.clone() {
            fan_out.event(event);
        }
        assert_eq!(first.events(), events);
        assert_eq!(second.events(), events);
    }

    /// The tier names map to their phases; anything else maps to none.
    #[test]
    fn phase_of_tier_maps_every_tier() {
        assert_eq!(Phase::of_tier("unit"), Some(Phase::Unit));
        assert_eq!(Phase::of_tier("proof"), Some(Phase::Proof));
        assert_eq!(Phase::of_tier("netns"), Some(Phase::Netns));
        assert_eq!(Phase::of_tier("docker"), Some(Phase::Docker));
        assert_eq!(Phase::of_tier("build"), None);
    }
}
