//! Runs a build under the dashboard (spec-003 §6, `--exciting`): the build
//! on a worker thread, the dashboard on this one.
//!
//! The worker sends its events through a [`DashboardListener`] over a
//! channel; the UI thread folds them into a [`DashboardState`] ([`pump`]),
//! draws about 20 frames a second, and reads keys between frames
//! ([`key_action`]). After `Done` it rings the bell and keeps the final
//! screen up until a key is pressed. Then the terminal is restored and
//! every message of the run is printed through the plain listener, so the
//! scrollback holds what a plain run would have printed.
//!
//! The terminal is restored on every exit path: [`Screen`]'s `Drop` runs on
//! a normal return, an error and a panic of the UI thread alike. While the
//! dashboard owns the terminal, a panic message is held back
//! ([`PanicCapture`]) and printed after the restore, so it is neither drawn
//! over nor lost; the panic itself is resumed once the run's output is
//! printed. SIGINT, SIGTERM and SIGHUP from outside ([`Interrupts`]) end
//! the run the way Ctrl-C does, rather than killing this process with the
//! terminal still in raw mode. A worker that panics (or otherwise drops its
//! listener without `Done`) is shown as a failed run.

use std::any::Any;
use std::ffi::c_int;
use std::io::Write;
use std::panic::{AssertUnwindSafe, PanicHookInfo};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};

use super::render::draw;
use super::state::{DashboardState, Header};
use crate::build::progress::{Event, Listener, Phase, PlainListener};
use crate::build::timings::Timings;

/// How long the UI waits for a key between frames: about 20 frames a
/// second, the rate the render module's animations are timed for.
const FRAME: Duration = Duration::from_millis(50);

/// The listener the build worker reports to: it stamps each event with its
/// arrival time and sends it to the UI thread. A send fails only once the
/// UI has stopped listening, and then the event has nobody to reach.
pub struct DashboardListener(Sender<(Event, Instant)>);

impl Listener for DashboardListener {
    /// Sends `event`, stamped with the time now, to the UI thread.
    fn event(&self, event: Event) {
        let _ = self.0.send((event, Instant::now()));
    }
}

/// The signals that would otherwise end the process with the terminal still
/// in raw mode: an interrupt, a termination request and a hang-up.
const SIGNALS: [c_int; 3] = [SIGINT, SIGTERM, SIGHUP];

/// How long the dashboard has, after one of [`SIGNALS`], to end the run
/// itself before the [`Interrupts`] watchdog interrupts it.
const GRACE: Duration = Duration::from_secs(2);

/// What a key press, or a signal, asks the dashboard to do.
#[derive(Debug, PartialEq)]
pub enum Action {
    None,
    /// Ctrl-C, or one of [`SIGNALS`]: abort the run, as Ctrl-C does in a
    /// plain run.
    Abort,
    /// Close the dashboard once the run is done.
    Exit,
}

/// Maps a key to its [`Action`]: Ctrl-C aborts at any time; once the run is
/// `done`, any other key exits; anything else does nothing. Key releases
/// and repeats (reported only by terminals that support them) are ignored,
/// so one press is one action.
pub fn key_action(key: &KeyEvent, done: bool) -> Action {
    if key.kind != KeyEventKind::Press {
        Action::None
    } else if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
        Action::Abort
    } else if done {
        Action::Exit
    } else {
        Action::None
    }
}

/// Drains the pending events from `rx` into `state` without blocking;
/// returns false once the sender is gone. A disconnect without `Done` — the
/// worker panicked or dropped its listener early — is applied as
/// `Done { ok: false }`, so the run shows as failed, never as running.
pub fn pump(rx: &Receiver<(Event, Instant)>, state: &mut DashboardState) -> bool {
    loop {
        match rx.try_recv() {
            Ok((event, at)) => state.apply(&event, at),
            Err(TryRecvError::Empty) => return true,
            Err(TryRecvError::Disconnected) => {
                if state.done().is_none() {
                    state.apply(&Event::Done { ok: false }, Instant::now());
                }
                return false;
            }
        }
    }
}

/// Runs `build` on a worker thread with a [`DashboardListener`] as its
/// listener and drives the dashboard on this thread until the run is done
/// and a key is pressed; restores the terminal; prints the run's messages
/// through `PlainListener::new(false)`; and returns the build's result. A
/// worker panic is resumed after that output, as is a panic of the
/// dashboard itself (which first falls back to printing plainly while the
/// build finishes).
///
/// If the terminal cannot be taken over, the build runs plainly instead,
/// after a warning. Ctrl-C (or one of [`SIGNALS`]) restores the terminal,
/// prints the messages so far, and interrupts the run (see [`interrupt`]);
/// it does not return.
pub fn run_with_dashboard<F>(
    header: Header,
    selected: Vec<Phase>,
    history: Option<Timings>,
    build: F,
) -> anyhow::Result<bool>
where
    F: FnOnce(&dyn Listener) -> anyhow::Result<bool> + Send,
{
    let plain = PlainListener::new(false);
    let screen = match Screen::enter() {
        Ok(screen) => screen,
        Err(error) => {
            eprintln!("warning: cannot start the dashboard ({error}); showing plain output");
            return build(&plain);
        }
    };
    let capture = PanicCapture::start();
    let state = DashboardState::new(header, selected, history);
    let outcome = supervise(state, &plain, build, move |rx, state| screen.run(rx, state));
    // The held-back panic messages print after the run's own output.
    drop(capture);
    finish(outcome)
}

/// How a supervised run ended: the worker's result (`Err` holding its
/// panic), and the dashboard's panic, if it had one.
type Supervised = (
    std::thread::Result<anyhow::Result<bool>>,
    Option<Box<dyn Any + Send>>,
);

/// The core of [`run_with_dashboard`], with the dashboard passed in as `ui`
/// so it can be tested without a terminal. Runs `build` on a worker thread
/// reporting into `state` through a channel, runs `ui` on this thread, and
/// then prints every replay event of the run through `plain` — after `ui`
/// has returned (and with it dropped the terminal), and, should `ui` fail
/// or panic, as the rest of the run arrives. On `Action::Abort` it prints
/// the run so far and interrupts the run, whether a key or a signal asked.
fn supervise<F, U>(mut state: DashboardState, plain: &dyn Listener, build: F, ui: U) -> Supervised
where
    F: FnOnce(&dyn Listener) -> anyhow::Result<bool> + Send,
    U: FnOnce(&Receiver<(Event, Instant)>, &mut DashboardState) -> std::io::Result<Action>,
{
    let (tx, rx) = mpsc::channel();
    let mut printed = 0;
    std::thread::scope(|scope| {
        // The listener lives on the worker's stack, so a worker panic drops
        // it, and the channel's disconnect tells the dashboard.
        let worker = scope.spawn(move || build(&DashboardListener(tx)));
        let ui = std::panic::catch_unwind(AssertUnwindSafe(|| ui(&rx, &mut state)));
        let ui_panic = match ui {
            Ok(Ok(Action::Abort)) => {
                // Events queued since the last frame are part of the run
                // so far: fold them in before printing it.
                pump(&rx, &mut state);
                print_new(&state, plain, &mut printed);
                interrupt();
            }
            Ok(Ok(_)) => None,
            Ok(Err(error)) => {
                eprintln!("warning: the dashboard failed ({error}); showing plain output");
                None
            }
            Err(payload) => Some(payload),
        };
        // What the dashboard showed, then whatever is still to come:
        // nothing after a normal exit, the rest of the run after a failed or
        // panicked dashboard.
        print_new(&state, plain, &mut printed);
        for (event, at) in rx.iter() {
            state.apply(&event, at);
            print_new(&state, plain, &mut printed);
        }
        // The channel is drained, so the state holds the verdict the
        // dashboard showed: success only on the worker's `Done { ok: true }`.
        // A worker that returned success without it broke the listener
        // contract and was shown as failed, so the run fails too.
        let shown_ok = state.done() == Some(true);
        let result = worker.join().map(|result| result.map(|ok| ok && shown_ok));
        (result, ui_panic)
    })
}

/// The build's result from a [`Supervised`] run, resuming the worker's
/// panic, or else the dashboard's, if there was one.
fn finish((build, ui_panic): Supervised) -> anyhow::Result<bool> {
    match (build, ui_panic) {
        (Err(payload), _) | (Ok(_), Some(payload)) => std::panic::resume_unwind(payload),
        (Ok(result), None) => result,
    }
}

/// Prints the replay events of `state` from index `printed` on through
/// `plain`, and advances `printed` past them.
fn print_new(state: &DashboardState, plain: &dyn Listener, printed: &mut usize) {
    for event in &state.replay()[*printed..] {
        plain.event(event.clone());
    }
    *printed = state.replay().len();
}

/// Ends the run the way Ctrl-C does in a plain run: SIGINT to this whole
/// process group, which holds this process and every child the build
/// started. A shell sends it (`kill -INT 0` signals the sender's group,
/// which the shell shares): signal-hook can raise a signal only in this
/// process, and a direct `kill(2)` binding would need libc.
///
/// The group's SIGINT is pending here once the shell is done, but the
/// kernel may hand it to another thread, which under load may not run
/// before this one goes on. So this process then ends itself by SIGINT's
/// default action on this thread (signal-hook resets the handler and
/// raises it), whether or not the signals are still held. Should that
/// return, it exits with the status a shell reports for SIGINT.
fn interrupt() -> ! {
    let _ = std::process::Command::new("sh")
        .args(["-c", "kill -INT 0"])
        .status();
    let _ = signal_hook::low_level::emulate_default_handler(SIGINT);
    std::process::exit(130);
}

/// Holds [`SIGNALS`] while the dashboard owns the terminal: each one only
/// sets a flag, which the UI loop reads as [`Action::Abort`], so it ends the
/// run through the same restore-and-interrupt path as Ctrl-C. Dropping it
/// releases them: from then on each signal takes its default action again
/// (emulated by signal-hook, which cannot uninstall its handler), so a
/// plain fallback and the abort's own SIGINT end the process as usual.
///
/// A watchdog thread backs the UI loop up: a terminal that hung up can leave
/// the UI stuck in crossterm's input read, never seeing the flag, so if the
/// signals are still held [`GRACE`] after one arrived, the watchdog releases
/// them and interrupts the run itself.
struct Interrupts {
    /// Set by any of the signals while they are held.
    pending: Arc<AtomicBool>,
    /// Set once the signals are released to their default action.
    released: Arc<AtomicBool>,
}

impl Interrupts {
    /// Installs the handlers for [`SIGNALS`] and starts the watchdog.
    /// Signal-hook keeps the handlers for the life of the process, so this
    /// is meant to run once per run.
    fn register() -> std::io::Result<Interrupts> {
        let interrupts = Interrupts {
            pending: Arc::new(AtomicBool::new(false)),
            released: Arc::new(AtomicBool::new(false)),
        };
        for signal in SIGNALS {
            signal_hook::flag::register(signal, Arc::clone(&interrupts.pending))?;
            signal_hook::flag::register_conditional_default(
                signal,
                Arc::clone(&interrupts.released),
            )?;
        }
        let pending = Arc::clone(&interrupts.pending);
        let released = Arc::clone(&interrupts.released);
        std::thread::spawn(move || watchdog(&pending, &released));
        Ok(interrupts)
    }

    /// `Action::Abort` once one of the signals has arrived, else `None`.
    fn action(&self) -> Action {
        if self.pending.load(Ordering::SeqCst) {
            Action::Abort
        } else {
            Action::None
        }
    }
}

/// The [`Interrupts`] watchdog: waits, a frame at a time, for a signal or
/// the release. After a signal it gives the UI [`GRACE`] to end the run;
/// if the signals are still held then, it releases them and ends the run
/// as Ctrl-C does ([`interrupt`]), without the restore and the replay the
/// stuck UI cannot do. It ends once the signals are released.
fn watchdog(pending: &AtomicBool, released: &AtomicBool) {
    // ponytail: polls once a frame; signal-hook's blocking iterator would
    // avoid the wake-ups at the cost of its pipe and another feature.
    while !released.load(Ordering::SeqCst) {
        if pending.load(Ordering::SeqCst) {
            std::thread::sleep(GRACE);
            if !released.swap(true, Ordering::SeqCst) {
                interrupt();
            }
            return;
        }
        std::thread::sleep(FRAME);
    }
}

impl Drop for Interrupts {
    /// Releases the signals to their default action.
    fn drop(&mut self) {
        self.released.store(true, Ordering::SeqCst);
    }
}

/// The terminal while the dashboard owns it: raw mode and the alternate
/// screen, and the [`Interrupts`] that keep a signal from ending the process
/// in that state. Dropping it restores the terminal, on every exit path, and
/// only then releases the signals (fields drop after `drop` runs).
struct Screen {
    terminal: DefaultTerminal,
    interrupts: Interrupts,
}

impl Screen {
    /// Holds the signals, then enters raw mode and the alternate screen. On
    /// failure whatever was entered is undone and the signals released, so
    /// the caller can print plainly. (ratatui also installs a panic hook
    /// that restores the terminal; [`PanicCapture`] is installed after it
    /// and keeps it from running while the dashboard is up.)
    fn enter() -> std::io::Result<Screen> {
        let interrupts = Interrupts::register()?;
        let terminal = ratatui::try_init().inspect_err(|_| ratatui::restore())?;
        Ok(Screen {
            terminal,
            interrupts,
        })
    }

    /// Runs the UI loop ([`Screen::frames`]) and returns the action that
    /// ended it. A signal wins over a terminal error: if one arrived, the
    /// run is aborted rather than left to the plain fallback, since a
    /// hung-up terminal both raises SIGHUP and fails the next draw.
    fn run(
        mut self,
        rx: &Receiver<(Event, Instant)>,
        state: &mut DashboardState,
    ) -> std::io::Result<Action> {
        let result = self.frames(rx, state);
        match self.interrupts.action() {
            Action::Abort => Ok(Action::Abort),
            _ => result,
        }
    }

    /// The UI loop: folds in events, rings the bell once the run is done,
    /// draws a frame, and waits up to one frame for a key. Returns the
    /// action that ends the dashboard: `Abort` (Ctrl-C or a signal, at any
    /// time; a signal is seen within a frame) or `Exit` (a key after
    /// `Done`). Frames keep coming after `Done`, for the banner's pulse and
    /// a resize.
    fn frames(
        &mut self,
        rx: &Receiver<(Event, Instant)>,
        state: &mut DashboardState,
    ) -> std::io::Result<Action> {
        let mut connected = true;
        let mut bell_rung = false;
        let mut tick: u64 = 0;
        loop {
            if connected {
                connected = pump(rx, state);
            }
            if state.done().is_some() && !bell_rung {
                let backend = self.terminal.backend_mut();
                backend.write_all(b"\x07")?;
                backend.flush()?;
                bell_rung = true;
            }
            self.terminal
                .draw(|frame| draw(frame, state, Instant::now(), tick))?;
            tick += 1;
            if self.interrupts.action() == Action::Abort {
                return Ok(Action::Abort);
            }
            if event::poll(FRAME)?
                && let event::Event::Key(key) = event::read()?
            {
                match key_action(&key, state.done().is_some()) {
                    Action::None => {}
                    action => return Ok(action),
                }
            }
        }
    }
}

impl Drop for Screen {
    /// Leaves raw mode and the alternate screen; the terminal's own drop
    /// then shows the cursor again.
    fn drop(&mut self) {
        ratatui::restore();
    }
}

/// Holds back panic messages while the dashboard owns the terminal: a panic
/// on the worker thread would otherwise be printed onto the alternate
/// screen (and lost), or — through ratatui's hook — restore the terminal
/// under a dashboard that is still drawing. Dropping it prints the held
/// messages to stderr and lets later panics report normally.
struct PanicCapture(Arc<Mutex<Option<Vec<String>>>>);

impl PanicCapture {
    /// Installs a panic hook that records each panic's message while the
    /// capture is active, and hands panics to the previous hook otherwise.
    /// The hook stays installed after the capture ends, forwarding only.
    fn start() -> PanicCapture {
        let held: Arc<Mutex<Option<Vec<String>>>> = Arc::new(Mutex::new(Some(Vec::new())));
        let hook_held = Arc::clone(&held);
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info: &PanicHookInfo| {
            let mut held = hook_held.lock().unwrap_or_else(PoisonError::into_inner);
            match held.as_mut() {
                Some(messages) => messages.push(panic_message(info)),
                None => previous(info),
            }
        }));
        PanicCapture(held)
    }
}

impl Drop for PanicCapture {
    /// Ends the capture and prints the messages it held, in order.
    fn drop(&mut self) {
        let held = self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        for message in held.unwrap_or_default() {
            eprintln!("{message}");
        }
    }
}

/// A panic's report as the default hook words it: the thread, the place
/// and the message, then a backtrace when `RUST_BACKTRACE` asks for one.
fn panic_message(info: &PanicHookInfo) -> String {
    let thread = std::thread::current();
    let name = thread.name().unwrap_or("<unnamed>");
    let backtrace = std::backtrace::Backtrace::capture();
    match backtrace.status() {
        std::backtrace::BacktraceStatus::Captured => {
            format!("thread '{name}' {info}\nstack backtrace:\n{backtrace}")
        }
        _ => format!("thread '{name}' {info}"),
    }
}

/// The payload of a panic, for a test to read its message.
#[cfg(test)]
fn payload_text(payload: &Box<dyn Any + Send>) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::progress::{Level, Recorder};

    /// A state for a build-only run with no history.
    fn state() -> DashboardState {
        DashboardState::new(
            Header {
                reference: "HEAD".into(),
                short_sha: "0123456789ab".into(),
            },
            vec![Phase::Build],
            None,
        )
    }

    /// A key press of `code` with `modifiers`.
    fn press(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
        KeyEvent::new(code, modifiers)
    }

    /// Ctrl-C aborts whether or not the run is done; any other key does
    /// nothing while running and exits once done; a release does nothing.
    #[test]
    fn key_action_maps_keys() {
        let ctrl_c = press(KeyCode::Char('c'), KeyModifiers::CONTROL);
        let q = press(KeyCode::Char('q'), KeyModifiers::NONE);
        assert_eq!(key_action(&ctrl_c, false), Action::Abort);
        assert_eq!(key_action(&q, false), Action::None);
        assert_eq!(key_action(&q, true), Action::Exit);
        assert_eq!(
            key_action(&press(KeyCode::Enter, KeyModifiers::NONE), true),
            Action::Exit
        );
        assert_eq!(key_action(&ctrl_c, true), Action::Abort);
        let mut release = q;
        release.kind = KeyEventKind::Release;
        assert_eq!(key_action(&release, true), Action::None);
    }

    /// Pending events are applied, an open channel reports true, and a
    /// sender gone without `Done` reads as a failed run.
    #[test]
    fn pump_applies_events_and_reports_disconnect() {
        let (tx, rx) = mpsc::channel();
        let mut state = state();
        let listener = DashboardListener(tx);
        listener.event(Event::PhaseStarted(Phase::Build));
        listener.event(Event::Message(Level::Out, "building zl-zpr...".into()));
        assert!(pump(&rx, &mut state));
        assert_eq!(state.replay().len(), 1);
        assert_eq!(state.done(), None);
        drop(listener);
        assert!(!pump(&rx, &mut state));
        assert_eq!(state.done(), Some(false));
    }

    /// A run that sent `Done { ok: true }` before its sender went away
    /// stays passed.
    #[test]
    fn pump_keeps_a_clean_done() {
        let (tx, rx) = mpsc::channel();
        let mut state = state();
        DashboardListener(tx).event(Event::Done { ok: true });
        assert!(!pump(&rx, &mut state));
        assert_eq!(state.done(), Some(true));
    }

    /// Waits for the run in `rx` to end, as a dashboard would, then asks
    /// to exit.
    fn wait_for_the_end(
        rx: &Receiver<(Event, Instant)>,
        state: &mut DashboardState,
    ) -> std::io::Result<Action> {
        while pump(rx, state) {
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(Action::Exit)
    }

    /// A worker that panics is a failed run: the dashboard sees `Done {
    /// ok: false }`, what the run printed is replayed, and the panic is
    /// resumed, not swallowed.
    #[test]
    fn a_worker_panic_fails_the_run_replays_and_resumes() {
        let printed = Recorder::default();
        let outcome = supervise(
            state(),
            &printed,
            |listener| {
                listener.say("building zl-zpr...");
                panic!("worker exploded")
            },
            |rx, state| {
                let action = wait_for_the_end(rx, state);
                assert_eq!(state.done(), Some(false));
                action
            },
        );
        assert_eq!(
            printed.events(),
            [Event::Message(Level::Out, "building zl-zpr...".into())]
        );
        let payload = std::panic::catch_unwind(AssertUnwindSafe(|| finish(outcome)))
            .expect_err("the worker's panic is resumed");
        assert_eq!(payload_text(&payload), "worker exploded");
    }

    /// A dashboard that panics leaves the run going: everything the run
    /// reports is still printed, the build's result is kept, and the
    /// dashboard's panic is resumed at the end.
    #[test]
    fn a_dashboard_panic_falls_back_to_plain_and_resumes() {
        let printed = Recorder::default();
        let outcome = supervise(
            state(),
            &printed,
            |listener| {
                listener.say("dist: /tmp/dist");
                listener.event(Event::Done { ok: true });
                Ok(true)
            },
            |_, _| panic!("renderer exploded"),
        );
        assert_eq!(
            printed.events(),
            [Event::Message(Level::Out, "dist: /tmp/dist".into())]
        );
        assert!(matches!(outcome.0, Ok(Ok(true))));
        let payload = std::panic::catch_unwind(AssertUnwindSafe(|| finish(outcome)))
            .expect_err("the dashboard's panic is resumed");
        assert_eq!(payload_text(&payload), "renderer exploded");
    }

    /// A normal run returns the build's result after replaying it.
    #[test]
    fn a_finished_run_returns_the_build_result() {
        let printed = Recorder::default();
        let outcome = supervise(
            state(),
            &printed,
            |listener| {
                listener.error(&anyhow::anyhow!("recipe failed"));
                listener.event(Event::Done { ok: false });
                Ok(false)
            },
            wait_for_the_end,
        );
        assert_eq!(
            printed.events(),
            [Event::Message(Level::Err, "error: recipe failed".into())]
        );
        assert!(!finish(outcome).expect("no error"));
    }

    /// A worker that returns success without sending `Done` broke the
    /// listener contract: the dashboard showed a failed run, so the run
    /// fails too, rather than the screen and the exit code disagreeing.
    #[test]
    fn a_success_without_done_is_a_failure() {
        let outcome = supervise(
            state(),
            &Recorder::default(),
            |_| Ok(true),
            wait_for_the_end,
        );
        assert!(!finish(outcome).expect("no error"));
    }

    /// While the dashboard holds the signals, SIGINT, SIGTERM and SIGHUP
    /// from outside each become the Ctrl-C [`Action::Abort`] instead of
    /// killing the process with the terminal still in raw mode. One test
    /// owns the process-wide handlers, so no other test races them.
    #[test]
    fn a_held_signal_is_an_abort() {
        let interrupts = Interrupts::register().expect("signals register");
        for signal in SIGNALS {
            interrupts.pending.store(false, Ordering::SeqCst);
            assert_eq!(interrupts.action(), Action::None);
            signal_hook::low_level::raise(signal).expect("signal raised");
            assert_eq!(interrupts.action(), Action::Abort, "signal {signal}");
        }
    }

    /// A dashboard stuck in terminal I/O after a signal (a hung-up terminal
    /// can keep crossterm's input read spinning) still ends the run: after
    /// [`GRACE`] the watchdog interrupts the process group as Ctrl-C does.
    /// Run in a child copy of this test binary, in a process group of its
    /// own, since the interrupt ends the whole group.
    #[test]
    fn a_stuck_dashboard_is_still_interrupted() {
        const CHILD: &str = "ZPR_DEV_TEST_STUCK_DASHBOARD";
        if std::env::var_os(CHILD).is_some() {
            let _interrupts = Interrupts::register().expect("signals register");
            signal_hook::low_level::raise(SIGHUP).expect("signal raised");
            // A UI that never looks at the flag again.
            std::thread::sleep(GRACE * 10);
            return;
        }
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "build::dashboard::run::tests::a_stuck_dashboard_is_still_interrupted",
            ])
            .env(CHILD, "1")
            .process_group(0)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("child test runs");
        let deadline = Instant::now() + GRACE * 5;
        let status = loop {
            if let Some(status) = child.try_wait().expect("child status") {
                break status;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the stuck dashboard did not end");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.signal(), Some(SIGINT), "{status}");
    }

    /// While a capture is active a panic's message is held, not printed;
    /// after the capture, panics reach the previous hook again. One test
    /// owns the process-wide hook, so no other test races it.
    #[test]
    fn panic_capture_holds_messages_until_dropped() {
        let capture = PanicCapture::start();
        let payload = std::thread::spawn(|| panic!("capture probe"))
            .join()
            .expect_err("the thread panicked");
        assert_eq!(payload_text(&payload), "capture probe");
        // Other tests may panic meanwhile, and are held too: look for ours.
        let held = capture.0.lock().unwrap().clone().expect("still capturing");
        assert!(
            held.iter()
                .any(|m| m.starts_with("thread '") && m.contains("capture probe")),
            "{held:?}"
        );
        let shared = Arc::clone(&capture.0);
        drop(capture);
        assert!(shared.lock().unwrap().is_none(), "the capture ended");
    }
}
