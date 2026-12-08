//! The `--exciting` dashboard (spec-003 §6): a live full-screen view of a
//! build. [`state`] folds the build's events into everything the dashboard
//! draws; it is pure (no terminal), so all interpretation of a run is unit
//! tested there. [`render`] draws that state with ratatui, shrinking the
//! layout to fit the terminal.

pub mod render;
pub mod state;
