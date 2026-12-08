//! The `--exciting` dashboard (spec-003 §6): a live full-screen view of a
//! build. [`state`] folds the build's events into everything the dashboard
//! draws; it is pure (no terminal), so all interpretation of a run is unit
//! tested there. [`render`] draws that state with ratatui, shrinking the
//! layout to fit the terminal. [`run`] runs a build under the dashboard:
//! the build on a worker thread, the terminal on this one.

pub mod render;
pub mod run;
pub mod state;
