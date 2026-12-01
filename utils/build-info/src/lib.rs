//! Build-identity string for every binary in this repository (zipline#64).
//!
//! `build.rs` resolves the describe suffix at build time and generates the
//! hidden `build_describe!()` macro; each binary crate passes
//! [`build_version!()`] to clap's `version`.

// Defines `build_describe!()`: the describe suffix as a string literal.
include!(concat!(env!("OUT_DIR"), "/describe.rs"));

/// Build-identity string: `<pkg-version> (<describe>)`, a `&'static str`.
///
/// The macro expands in the *calling* crate, so `<pkg-version>` is the
/// caller's own `CARGO_PKG_VERSION` (org-zpr/zl-zipline#306). The suffix is
/// `git describe --always --dirty --tags --match 'v[0-9]*'`, or the value of
/// `ZPR_BUILD_ID` verbatim, or the literal `unknown` when neither is
/// available; `build.rs` documents the precedence.
#[macro_export]
macro_rules! build_version {
    () => {
        concat!(
            env!("CARGO_PKG_VERSION"),
            " (",
            $crate::build_describe!(),
            ")"
        )
    };
}
