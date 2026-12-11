//! Interface-level tests of the decisions recorded under `## Design decisions` in
//! `docs/VISA_SERVICE.md` (org-zpr/zl-zipline#355, step J0 of the journal rewrite,
//! org-zpr/zl-zipline#354).
//!
//! Each test drives the visa service only through the [crate::test_harness]: the
//! VS-API as a node calls it, what each node's VSS is sent, the admin API, and the
//! store. None reaches into the service's managers, locks or repositories, so the
//! same tests run before and after the control path moves onto the journal. Which
//! test covers which entry, and the entries the rewrite changes on purpose, are in
//! the "Decision-test inventory" of `docs/plans/2026-12-11-vs-control-journal.md`.

mod smoke;
