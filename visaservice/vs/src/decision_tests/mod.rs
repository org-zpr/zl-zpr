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
//!
//! Every node here lives under `fd5a:5052:d0::/48`, a prefix no other test in the
//! crate uses: the visa-request race gates (`visareq_worker::race_gate`) are
//! process-wide and keyed by node address, so a decision test sharing an address
//! with a gated test could be parked by that test's gate and hang the suite.

mod entries_01_10;
mod entries_11_20;
mod smoke;

use crate::test_harness::Net;

/// A relay and a Zode linked to it. The relay carries traffic between Zodes a
/// test adds.
fn two_nodes() -> Net {
    Net::new()
        .node("relay", "fd5a:5052:d0::1")
        .node("zode", "fd5a:5052:d0::7")
        .link("relay", "zode")
        .transit("relay")
}

/// A relay and two Zodes, `a` and `b`, each linked to the relay only; traffic
/// between them crosses the relay.
fn three_nodes() -> Net {
    Net::new()
        .node("relay", "fd5a:5052:d0::1")
        .node("a", "fd5a:5052:d0::a")
        .node("b", "fd5a:5052:d0::b")
        .link("relay", "a")
        .link("relay", "b")
        .transit("relay")
}
