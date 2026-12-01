//! zipline#64: the build-identity string stamped at build time.
//!
//! An integration test, so `build_info::build_version!()` expands in another
//! crate, as it does in every binary that uses it (org-zpr/zl-zipline#306).

use std::process::Command;

// Defines `DESCRIBE_ARGS`, the `git describe` arguments `build.rs` uses.
include!("../src/describe_args.rs");

/// True when `git describe` can answer for this checkout at test time —
/// the precondition for the stamped suffix being a real describe string
/// rather than the documented `(unknown)` fallback (git-less source
/// archives, vendored trees, builders without a `git` executable).
fn git_metadata_available() -> bool {
    Command::new("git")
        .args(DESCRIBE_ARGS)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// The structural assertions hold everywhere; the suffix is asserted to
/// be a real describe string only when git metadata is available, because
/// `(unknown)` is the documented and supported fallback for git-less
/// builds — rejecting it would fail `cargo test --workspace` in exactly
/// the environments the fallback exists for.
#[test]
fn build_version_is_stamped() {
    let v = build_info::build_version!();
    assert!(!v.is_empty(), "build_version!() is empty");
    assert!(
        v.starts_with(concat!(env!("CARGO_PKG_VERSION"), " (")) && v.ends_with(')'),
        "build_version!() is not '<pkg-version> (<suffix>)': {v}"
    );
    assert!(
        v.len() > concat!(env!("CARGO_PKG_VERSION"), " ()").len(),
        "build_version!() has an empty suffix: {v}"
    );
    if git_metadata_available() {
        assert!(
            !v.ends_with("(unknown)"),
            "git describe works here, yet the suffix is the fallback: {v}"
        );
    }
}
