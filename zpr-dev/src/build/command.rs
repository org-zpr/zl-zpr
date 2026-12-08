//! The one command runner every build step and test tier uses (spec-003 §4):
//! it runs a command with a given working directory and environment, writes
//! its stdout and stderr to `logs/<label>-<name>.log` as the output arrives
//! (interleaved in arrival order, exact bytes), reports the step and each
//! line it prints to a [`Listener`], and on a non-zero exit fails naming the
//! step and the log.

use std::ffi::OsString;
use std::fs::File;
use std::io::{BufRead as _, BufReader, Read, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use anyhow::{Result, anyhow, bail};

use super::progress::{Event, Listener, Phase};

/// One command to run and log as `logs/<label>-<name>.log`.
pub struct CommandSpec<'a> {
    /// What the step belongs to: a repository name, `netns` or `docker`.
    /// Names the step in errors and prefixes the log file.
    pub label: &'a str,
    /// The step's name within `label`.
    pub name: &'a str,
    /// The build phase the step runs in, reported with `StepStarted`.
    pub phase: Phase,
    pub program: &'a str,
    pub args: Vec<OsString>,
    /// `KEY=value` pairs set on the child only — never this process's env.
    pub env: &'a [(String, String)],
    /// Inherited variables removed from the child's environment before
    /// `env` is applied (zipline#93): the child otherwise inherits this
    /// process's whole environment, and an operator's exported value must
    /// not leak through.
    pub env_remove: &'a [&'a str],
    /// The child's working directory.
    pub dir: &'a Path,
}

impl CommandSpec<'_> {
    /// The step id: `<label>-<name>`, also the log file stem.
    pub fn step_id(&self) -> String {
        step_id(self.label, self.name)
    }
}

/// The step id of step `name` within `label`: `<label>-<name>`, also the
/// log file stem. For naming a step before its [`CommandSpec`] exists.
pub fn step_id(label: &str, name: &str) -> String {
    format!("{label}-{name}")
}

/// Runs `spec` and writes everything it prints to `logs/<step id>.log` as it
/// arrives, reporting to `listener`: `StepStarted` before the child is
/// spawned, one `Line` per line of output, and `StepFinished` on every path
/// once the step is over (`ok` only when the whole call succeeds; a failed
/// step's log tail is the listener's to show).
///
/// stdin is null, so no child can read the terminal. stdout and stderr are
/// each read by their own thread and appended, chunk by chunk (a chunk ends
/// at `\n` or at end of output), to the one log file, so the log interleaves
/// them in arrival order and keeps their exact bytes. The call returns once
/// the child has exited and both pipes are closed — the same point
/// `Command::output` returns, so a background grandchild still holding a
/// pipe delays it exactly as before.
///
/// On a non-zero exit the error names the label, the step and the log path,
/// so the failure is diagnosable from the report alone.
pub fn run_logged(spec: &CommandSpec, logs: &Path, listener: &dyn Listener) -> Result<()> {
    let step = spec.step_id();
    let log_path = logs.join(format!("{step}.log"));
    listener.event(Event::StepStarted {
        phase: spec.phase,
        step: step.clone(),
    });
    let result = run_to_log(spec, &step, &log_path, listener);
    listener.event(Event::StepFinished {
        step,
        ok: result.is_ok(),
        log: log_path,
    });
    result
}

/// The body of [`run_logged`] between its two step events: spawns the
/// child, copies its output into the log at `log_path` while sending `Line`
/// events, waits for it, and turns the outcome into the step's result.
///
/// A log that cannot be created does not stop the command: its output is
/// then only sent as events, and the creation error is returned after the
/// child has exited. The docker teardown depends on this — it must run even
/// when nothing can be logged.
fn run_to_log(
    spec: &CommandSpec,
    step: &str,
    log_path: &Path,
    listener: &dyn Listener,
) -> Result<()> {
    let mut command = Command::new(spec.program);
    command
        .args(&spec.args)
        .current_dir(spec.dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in spec.env_remove {
        command.env_remove(key);
    }
    for (key, value) in spec.env {
        command.env(key, value);
    }
    let mut child = command.spawn().map_err(|e| {
        anyhow!(
            "cannot run {} for {} in {}: {e}",
            spec.program,
            spec.label,
            spec.dir.display()
        )
    })?;
    // The log is created only once the program has started, so a program
    // that cannot be started leaves no log and no tail is echoed for it.
    let (log, log_error) = match File::create(log_path) {
        Ok(file) => (Some(file), None),
        Err(e) => (None, Some(e)),
    };
    let log = Mutex::new(log);
    let stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");

    // Both readers run until their pipe closes, then the child is reaped.
    let (copied, status) = std::thread::scope(|scope| {
        let out = scope.spawn(|| append_chunks(stdout, &log, step, listener));
        let err = scope.spawn(|| append_chunks(stderr, &log, step, listener));
        let copied_out = out.join().expect("the stdout log reader panicked");
        let copied_err = err.join().expect("the stderr log reader panicked");
        (copied_out.and(copied_err), child.wait())
    });
    let status = status.map_err(|e| anyhow!("cannot wait for {}: {e}", spec.program))?;
    if let Some(e) = log_error {
        // The step's own exit status is kept: for the teardown it says
        // whether the cleanup itself needs retrying.
        bail!(
            "cannot create {}: {e} (the step ran without a log; {status})",
            log_path.display()
        );
    }
    copied.map_err(|e| anyhow!("cannot write {}: {e}", log_path.display()))?;

    if status.success() {
        return Ok(());
    }
    bail!(
        "{}: step `{}` failed ({status}); full output in {}",
        spec.label,
        spec.name,
        log_path.display()
    );
}

/// Copies `pipe` into `log` one chunk at a time, each chunk ending at `\n`
/// or at end of output, and sends each chunk to `listener` as a `Line` of
/// step `step`. The lock is held while writing and sending one chunk, so the
/// other pipe's chunks interleave whole and the events arrive in the log's
/// order; with no log (it could not be created) the chunks are only sent.
/// After a write error the pipe is still drained to its end — a reader that
/// stopped would leave the child blocked on a full pipe — and the first
/// error is returned.
fn append_chunks(
    pipe: impl Read,
    log: &Mutex<Option<File>>,
    step: &str,
    listener: &dyn Listener,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(pipe);
    let mut chunk = Vec::new();
    let mut written = Ok(());
    loop {
        chunk.clear();
        if reader.read_until(b'\n', &mut chunk)? == 0 {
            return written;
        }
        let mut log = log.lock().expect("a log reader panicked while writing");
        if let (Ok(()), Some(file)) = (&written, log.as_mut()) {
            written = file.write_all(&chunk);
        }
        listener.event(Event::Line {
            step: step.to_string(),
            text: line_text(&chunk),
        });
    }
}

/// One output chunk as event text: bytes that are not UTF-8 replaced, and a
/// trailing `\n` or `\r\n` removed.
fn line_text(chunk: &[u8]) -> String {
    let line = match chunk.strip_suffix(b"\n") {
        Some(line) => line.strip_suffix(b"\r").unwrap_or(line),
        // A final chunk without a newline keeps a trailing `\r`: it is not
        // a line ending there.
        None => chunk,
    };
    String::from_utf8_lossy(line).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::progress::Recorder;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    /// How long any fixture child may take before the test fails instead of
    /// hanging the suite.
    const GUARD: Duration = Duration::from_secs(10);

    /// A fresh temporary directory with an empty `logs/` inside it.
    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let logs = tmp.path().join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        (tmp, logs)
    }

    /// Runs `sh -c <script>` through [`run_logged`] as step `fixture-<name>`
    /// of the build phase on its own thread, and fails the test if it does
    /// not return within [`GUARD`]. Returns the runner's result, the log path
    /// and the events it sent.
    fn run_sh(logs: &Path, name: &str, script: &str) -> (Result<()>, PathBuf, Vec<Event>) {
        let (logs, name, script) = (logs.to_path_buf(), name.to_string(), script.to_string());
        let log_path = logs.join(format!("fixture-{name}.log"));
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let spec = CommandSpec {
                label: "fixture",
                name: &name,
                phase: Phase::Build,
                program: "sh",
                args: vec!["-c".into(), script.into()],
                env: &[],
                env_remove: &[],
                dir: &logs,
            };
            let recorder = Recorder::default();
            let result = run_logged(&spec, &logs, &recorder);
            // The receiver is gone only when the test already failed.
            let _ = sender.send((result, recorder.events()));
        });
        let (result, events) = receiver
            .recv_timeout(GUARD)
            .expect("run_logged did not return within the guard");
        (result, log_path, events)
    }

    /// The log's bytes, or empty when it does not exist yet.
    fn log_bytes(path: &Path) -> Vec<u8> {
        std::fs::read(path).unwrap_or_default()
    }

    /// The step id is `<label>-<name>`, the log file's stem.
    #[test]
    fn step_id_joins_label_and_name() {
        let spec = CommandSpec {
            label: "netns",
            name: "zode-join-test.sh",
            phase: Phase::Netns,
            program: "true",
            args: Vec::new(),
            env: &[],
            env_remove: &[],
            dir: Path::new("."),
        };
        assert_eq!(spec.step_id(), "netns-zode-join-test.sh");
    }

    /// Output reaches the log while the child is still running, not only
    /// after it exits. The child holds its second line until the watcher
    /// has seen the first one (a `go` file), so the check does not depend on
    /// timing: a runner that wrote the log only at exit would never let the
    /// watcher see `first` before `second`.
    #[test]
    fn log_grows_while_child_runs() {
        let (_tmp, logs) = scratch();
        let log_path = logs.join("fixture-grow.log");
        let go = logs.join("go");
        let watcher = {
            let (log_path, go) = (log_path.clone(), go.clone());
            std::thread::spawn(move || {
                let deadline = Instant::now() + GUARD / 2;
                let mut seen = String::new();
                while Instant::now() < deadline && !seen.contains("first") {
                    std::thread::sleep(Duration::from_millis(20));
                    seen = String::from_utf8_lossy(&log_bytes(&log_path)).into_owned();
                }
                // Released either way, so a failing runner cannot hang the
                // child; the assertions below catch the failure.
                std::fs::write(&go, "").unwrap();
                seen
            })
        };
        // The child runs in `logs`, where the watcher writes `go`.
        let script = "echo first; while [ ! -e go ]; do sleep 0.02; done; echo second";
        let (result, _, _) = run_sh(&logs, "grow", script);
        result.unwrap();

        let during = watcher.join().unwrap();
        assert!(during.contains("first"), "{during:?}");
        assert!(!during.contains("second"), "{during:?}");
        let after = String::from_utf8_lossy(&log_bytes(&log_path)).into_owned();
        assert!(
            after.contains("first") && after.contains("second"),
            "{after:?}"
        );
    }

    /// The runner sends `StepStarted`, one `Line` per output line (newline
    /// removed) and `StepFinished` naming the log, in that order.
    #[test]
    fn run_logged_emits_started_lines_finished() {
        let (_tmp, logs) = scratch();
        let (result, log_path, events) = run_sh(&logs, "x", "echo a; echo b");
        result.unwrap();
        let line = |text: &str| Event::Line {
            step: "fixture-x".to_string(),
            text: text.to_string(),
        };
        assert_eq!(
            events,
            [
                Event::StepStarted {
                    phase: Phase::Build,
                    step: "fixture-x".to_string()
                },
                line("a"),
                line("b"),
                Event::StepFinished {
                    step: "fixture-x".to_string(),
                    ok: true,
                    log: log_path
                },
            ]
        );
    }

    /// `Line` text is lossy UTF-8 with a trailing `\r\n` removed; a final
    /// line without a newline is still a line.
    #[test]
    fn line_events_carry_lossy_text_without_the_line_ending() {
        let (_tmp, logs) = scratch();
        let (result, _, events) = run_sh(&logs, "text", "printf 'crlf\\r\\n\\377\\nend'");
        result.unwrap();
        let lines: Vec<String> = events
            .into_iter()
            .filter_map(|event| match event {
                Event::Line { text, .. } => Some(text),
                _ => None,
            })
            .collect();
        assert_eq!(lines, ["crlf", "\u{fffd}", "end"]);
    }

    /// A failed step is reported `ok: false` to the listener.
    #[test]
    fn failed_step_is_reported_not_ok() {
        let (_tmp, logs) = scratch();
        let (result, _, events) = run_sh(&logs, "x", "exit 3");
        assert!(result.is_err());
        assert!(
            matches!(events.last(), Some(Event::StepFinished { ok: false, .. })),
            "{events:?}"
        );
    }

    /// A log that cannot be created does not stop the command from running
    /// (the docker teardown must still run), and the run still fails naming
    /// the log it could not create.
    #[test]
    fn command_still_runs_when_the_log_cannot_be_created() {
        let (tmp, _logs) = scratch();
        let missing_logs = tmp.path().join("no-such-dir");
        let marker = tmp.path().join("ran");
        let spec = CommandSpec {
            label: "fixture",
            name: "teardown",
            phase: Phase::Docker,
            program: "touch",
            args: vec![marker.clone().into()],
            env: &[],
            env_remove: &[],
            dir: tmp.path(),
        };
        let recorder = Recorder::default();
        let result = run_logged(&spec, &missing_logs, &recorder);
        let (log_path, events) = (missing_logs.join("fixture-teardown.log"), recorder.events());
        let error = result.unwrap_err().to_string();
        assert!(marker.exists(), "the command did not run");
        assert!(
            error.contains(&format!("cannot create {}", log_path.display())),
            "{error}"
        );
        // How the command itself ended is not lost behind the log error.
        assert!(error.contains("exit status: 0"), "{error}");
        assert!(
            matches!(events.last(), Some(Event::StepFinished { ok: false, .. })),
            "{events:?}"
        );
    }

    /// A program that cannot be started leaves no log behind, so the plain
    /// listener echoes no tail for it: the step fails with only its error,
    /// as it always has.
    #[test]
    fn a_program_that_cannot_start_leaves_no_log() {
        let (tmp, logs) = scratch();
        let spec = CommandSpec {
            label: "fixture",
            name: "missing",
            phase: Phase::Build,
            program: "/nonexistent/program",
            args: Vec::new(),
            env: &[],
            env_remove: &[],
            dir: tmp.path(),
        };
        let error = run_logged(&spec, &logs, &Recorder::default()).unwrap_err();
        assert!(error.to_string().contains("cannot run"), "{error}");
        assert!(!logs.join("fixture-missing.log").exists());
    }

    /// Both pipes are captured into the one log.
    #[test]
    fn stdout_and_stderr_both_reach_the_log() {
        let (_tmp, logs) = scratch();
        let (result, log_path, _) = run_sh(&logs, "both", "echo out; echo err >&2");
        result.unwrap();
        let log = String::from_utf8_lossy(&log_bytes(&log_path)).into_owned();
        assert!(log.contains("out\n"), "{log:?}");
        assert!(log.contains("err\n"), "{log:?}");
    }

    /// The log keeps the exact bytes: a carriage return mid-line and a final
    /// line without a newline are written as-is.
    #[test]
    fn partial_final_line_and_carriage_returns_are_kept() {
        let (_tmp, logs) = scratch();
        let (result, log_path, _) = run_sh(&logs, "partial", "printf 'a\\rb\\nno-newline'");
        result.unwrap();
        assert_eq!(log_bytes(&log_path), b"a\rb\nno-newline");
    }

    /// Bytes that are not UTF-8 reach the log unchanged.
    #[test]
    fn non_utf8_bytes_are_kept() {
        let (_tmp, logs) = scratch();
        let (result, log_path, _) = run_sh(&logs, "bytes", "printf '\\377\\376\\n'");
        result.unwrap();
        assert_eq!(log_bytes(&log_path), [0xff, 0xfe, b'\n']);
    }

    /// The child's stdin is null: a command that reads stdin sees EOF at once
    /// instead of waiting on the terminal.
    #[test]
    fn stdin_is_null() {
        let (_tmp, logs) = scratch();
        let (result, log_path, _) = run_sh(&logs, "stdin", "cat; echo done");
        result.unwrap();
        let log = String::from_utf8_lossy(&log_bytes(&log_path)).into_owned();
        assert!(log.contains("done"), "{log:?}");
    }

    /// A background grandchild that still holds stdout after the child exits
    /// delays the return until it closes the pipe, as `.output()` did, and
    /// its output is not truncated.
    #[test]
    fn background_grandchild_holding_stdout_does_not_hang() {
        let (_tmp, logs) = scratch();
        let (result, log_path, _) = run_sh(&logs, "bg", "(sleep 1; echo late) & echo early");
        result.unwrap();
        let log = String::from_utf8_lossy(&log_bytes(&log_path)).into_owned();
        assert!(log.contains("early") && log.contains("late"), "{log:?}");
    }

    /// A non-zero exit errors naming the step and the log path.
    #[test]
    fn failure_names_the_step_and_the_log() {
        let (_tmp, logs) = scratch();
        let (result, log_path, _) = run_sh(&logs, "x", "exit 3");
        let error = result.unwrap_err().to_string();
        assert!(error.contains("step `x` failed"), "{error}");
        assert!(error.contains(&log_path.display().to_string()), "{error}");
    }

    /// A program that cannot be started errors naming the program, the label
    /// and the working directory.
    #[test]
    fn unstartable_program_names_program_label_and_dir() {
        let (tmp, logs) = scratch();
        let spec = CommandSpec {
            label: "fixture",
            name: "missing",
            phase: Phase::Build,
            program: "/nonexistent/zpr-dev-test-program",
            args: Vec::new(),
            env: &[],
            env_remove: &[],
            dir: tmp.path(),
        };
        let error = run_logged(&spec, &logs, &Recorder::default())
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with(&format!(
                "cannot run /nonexistent/zpr-dev-test-program for fixture in {}: ",
                tmp.path().display()
            )),
            "{error}"
        );
    }

    /// A step writes its combined output to the named log file and succeeds
    /// on exit 0 (moved from `recipes`, where `run_step` used to own it).
    #[test]
    fn run_step_logs_output_and_succeeds() {
        let (_tmp, logs) = scratch();
        let (result, log_path, _) = run_sh(&logs, "hello", "echo out; echo err >&2");
        result.unwrap();
        assert!(log_path.ends_with("fixture-hello.log"));
        let log = String::from_utf8_lossy(&log_bytes(&log_path)).into_owned();
        assert!(log.contains("out"), "{log}");
        assert!(log.contains("err"), "{log}");
    }

    /// A failing step errors naming the label, the step and the log path,
    /// and the log retains the output that explains the failure (moved from
    /// `recipes`).
    #[test]
    fn run_step_failure_names_repo_step_and_log() {
        let (_tmp, logs) = scratch();
        let (result, log_path, _) = run_sh(&logs, "boom", "echo the reason; exit 3");
        let error = result.unwrap_err().to_string();
        assert!(error.contains("fixture"), "{error}");
        assert!(error.contains("boom"), "{error}");
        assert!(error.contains("fixture-boom.log"), "{error}");
        let log = String::from_utf8_lossy(&log_bytes(&log_path)).into_owned();
        assert!(log.contains("the reason"), "{log}");
    }

    /// `run_logged` must be able to *remove* a variable from the child's
    /// inherited environment (zipline#93, contract 1): it inherits this
    /// process's environment and only adds the listed pairs, so an operator's
    /// exported `VALKEY_SERVER_BIN` would otherwise be forwarded into the
    /// container by the Makefile's `FORWARD_ENV` (Codex review of PR #23).
    /// The child is executed, not planned: the assertion is the variable's
    /// absence in the running child's environment.
    ///
    /// The exported variable must be present in the environment of the
    /// process that calls `run_logged`, but mutating THIS process's
    /// environment with `set_var` is unsound under the multithreaded test
    /// harness (Codex review of PR #25): other tests spawn commands and may
    /// read the environment concurrently, and the value would leak into
    /// later tests. So the call happens one process down: this test re-runs
    /// the test binary filtered to the `#[ignore]`d helper below, injecting
    /// `VALKEY_SERVER_BIN` through `Command::env` — the helper process is
    /// born with the variable, and no environment is ever mutated.
    #[test]
    fn run_logged_removes_named_variables_from_the_executed_child() {
        let exe = std::env::current_exe().expect("the test binary's own path");
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                "build::command::tests::run_logged_removal_helper",
                "--include-ignored",
            ])
            .env("VALKEY_SERVER_BIN", "/host/valkey-server")
            .output()
            .expect("re-running the test binary");
        assert!(
            output.status.success(),
            "removal helper failed:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        // The filter must have matched exactly one test: a renamed or
        // deleted helper would otherwise make this test pass vacuously.
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("1 passed"),
            "the removal helper did not run:\n{stdout}"
        );
    }

    /// The executing half of
    /// [`run_logged_removes_named_variables_from_the_executed_child`]:
    /// ignored so the normal suite never runs it, driven by that test in a
    /// child process whose environment carries `VALKEY_SERVER_BIN` from
    /// birth (`Command::env`, no `set_var`).
    #[test]
    #[ignore = "helper: driven by run_logged_removes_named_variables_from_the_executed_child"]
    fn run_logged_removal_helper() {
        assert!(
            std::env::var_os("VALKEY_SERVER_BIN").is_some(),
            "this helper asserts nothing without VALKEY_SERVER_BIN in its \
             environment; it is driven by \
             run_logged_removes_named_variables_from_the_executed_child, \
             which injects the variable via Command::env"
        );
        let (tmp, logs) = scratch();
        let spec = |name, script: &str, env_remove| CommandSpec {
            label: "netns",
            name,
            phase: Phase::Netns,
            program: "sh",
            args: vec!["-c".into(), script.into()],
            env: &[],
            env_remove,
            dir: tmp.path(),
        };

        // Without the removal the child inherits it: the fixture is real.
        run_logged(
            &spec("inherited", "test -n \"$VALKEY_SERVER_BIN\"", &[]),
            &logs,
            &Recorder::default(),
        )
        .expect("the child must inherit the exported variable");

        // With the removal it is gone from the executed child's environment.
        run_logged(
            &spec(
                "removed",
                "test -z \"$VALKEY_SERVER_BIN\"",
                &["VALKEY_SERVER_BIN"],
            ),
            &logs,
            &Recorder::default(),
        )
        .expect("env_remove must reach the executed child");
    }
}
