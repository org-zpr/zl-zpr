//! Integration tests: the compiled binary driven against a throwaway
//! stand-in for this repository and a CoreDNS checkout beside it.

mod common;

use common::Fixture;

/// Asserts the run succeeded, and returns its stdout.
fn stdout_of(output: &std::process::Output) -> String {
    assert!(
        output.status.success(),
        "command failed ({:?}): {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).to_string()
}

/// Asserts the exit code, and returns stdout and stderr together.
fn output_with_code(output: &std::process::Output, code: i32) -> String {
    assert_eq!(
        output.status.code(),
        Some(code),
        "unexpected exit code; stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Every `zl-zpr…` repository name in `text`, deduplicated and sorted.
fn repository_names(text: &str) -> Vec<String> {
    let mut names: Vec<String> = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|word| word.starts_with("zl-zpr"))
        .map(str::to_string)
        .collect();
    names.sort();
    names.dedup();
    names
}

/// A dry run resolves this repository at HEAD and CoreDNS at the
/// `coredns.ref` pin, names those two repositories and no other, and
/// creates nothing.
#[test]
fn build_dry_run_names_only_the_two_repositories() {
    let fixture = Fixture::new();
    let head = common::git(&fixture.root, &["rev-parse", "HEAD"]);
    let pin = common::git(&fixture.coredns, &["rev-parse", "HEAD"]);

    let out = stdout_of(&fixture.run(&["build", "--dry-run", "--test", "none"]));
    assert!(
        out.contains(&format!("zl-zpr          HEAD -> {head}")),
        "{out}"
    );
    assert!(
        out.contains(&format!("zl-zpr-coredns  coredns.ref -> {pin}")),
        "{out}"
    );
    assert!(
        out.contains(&format!("build {} (dry-run)", &head[..12])),
        "{out}"
    );
    assert_eq!(
        repository_names(&out),
        ["zl-zpr", "zl-zpr-coredns"],
        "{out}"
    );
    assert!(
        !fixture.root.join(".zpr-build").exists(),
        "dry-run created the build directory"
    );
}

/// `REF` selects the commit, and `coredns.ref` is read from that commit's
/// tree: a later commit that deletes the file does not affect an earlier
/// REF, while building that later commit fails naming the file (exit 1).
#[test]
fn build_reads_coredns_ref_from_the_requested_commit() {
    let fixture = Fixture::new();
    let first = common::git(&fixture.root, &["rev-parse", "HEAD"]);
    fixture.commit(&[("coredns.ref", None)]);

    let out = stdout_of(&fixture.run(&["build", "--dry-run", &first]));
    assert!(out.contains(&format!("{first} -> {first}")), "{out}");

    let all = output_with_code(&fixture.run(&["build", "--dry-run"]), 1);
    assert!(all.contains("coredns.ref"), "{all}");
}

/// A malformed `coredns.ref` is a resolution failure naming the file.
#[test]
fn build_rejects_a_malformed_coredns_ref() {
    let fixture = Fixture::new();
    fixture.commit(&[("coredns.ref", Some("main\n"))]);
    let all = output_with_code(&fixture.run(&["build", "--dry-run"]), 1);
    assert!(all.contains("coredns.ref"), "{all}");
    assert!(all.contains("40 lowercase hex"), "{all}");
}

/// The committed pin is read byte for byte: a valid sha with a trailing
/// blank line, or with leading spaces, is rejected rather than trimmed into
/// shape.
#[test]
fn build_rejects_a_coredns_ref_with_extra_whitespace() {
    let fixture = Fixture::new();
    let pin = common::git(&fixture.coredns, &["rev-parse", "HEAD"]);
    for text in [format!("{pin}\n\n"), format!("  {pin}\n")] {
        fixture.commit(&[("coredns.ref", Some(&text))]);
        let all = output_with_code(&fixture.run(&["build", "--dry-run"]), 1);
        assert!(all.contains("40 lowercase hex"), "{text:?}: {all}");
    }
}

/// An unknown `REF` exits 1 naming the repository and the ref.
#[test]
fn build_dry_run_unknown_ref_exits_one_naming_repo_and_ref() {
    let fixture = Fixture::new();
    let all = output_with_code(&fixture.run(&["build", "--dry-run", "v9.9.9"]), 1);
    assert!(all.contains("zl-zpr"), "{all}");
    assert!(all.contains("v9.9.9"), "{all}");
}

/// `--coredns` overrides the default sibling path, and a path without the
/// pinned commit exits 1 naming the remedy.
#[test]
fn build_coredns_flag_points_at_the_checkout() {
    let fixture = Fixture::new();
    let elsewhere = fixture.root.join("..").join("elsewhere");
    std::fs::rename(&fixture.coredns, &elsewhere).unwrap();

    let all = output_with_code(&fixture.run(&["build", "--dry-run"]), 1);
    assert!(all.contains("--coredns"), "{all}");

    let out = stdout_of(&fixture.run(&[
        "build",
        "--dry-run",
        "--coredns",
        &elsewhere.to_string_lossy(),
    ]));
    assert!(out.contains("zl-zpr-coredns  coredns.ref -> "), "{out}");
}

/// With unprivileged user namespaces faked out and a fake docker daemon
/// answering, the dry run reports the netns tier's Docker fallback, quoting
/// the host route's real gap — and creates nothing.
#[test]
fn build_dry_run_reports_the_container_route_as_would_run_in_docker() {
    let fixture = Fixture::new();
    let out = stdout_of(&fixture.run_with_fake_probes(&["build", "--dry-run", "--test", "all"]));
    assert!(
        out.contains(
            "would run in docker (host route unavailable: missing: \
             unprivileged user namespaces (unshare -nr failed; \
             on Ubuntu 24.04+ set kernel.apparmor_restrict_unprivileged_userns=0))"
        ),
        "{out}"
    );
    assert!(!fixture.root.join(".zpr-build").exists());
}

/// The verbose dry run prints the report a real run would write, carrying
/// the request and the operator's notes (PR #22 Codex P2 on zipline#87).
#[test]
fn build_dry_run_verbose_preview_records_requested_tests_and_notes() {
    let fixture = Fixture::new();
    let out = stdout_of(&fixture.run(&[
        "--verbose",
        "build",
        "--dry-run",
        "--test",
        "unit",
        "--note",
        "hand-run netns",
    ]));
    assert!(out.contains("build report (would be written"), "{out}");
    assert!(out.contains("tests_requested: unit"), "{out}");
    assert!(out.contains("requested_ref: HEAD"), "{out}");
    assert!(out.contains("- hand-run netns"), "{out}");
}

/// `--clean` over a build directory wiped by hand recovers both
/// repositories: `git worktree list` shows only the checkout itself
/// afterwards — no flag, no manual `git worktree prune` (zipline#71).
#[test]
fn build_clean_recovers_a_hand_wiped_build_dir() {
    let fixture = Fixture::new();
    for repo in [&fixture.root, &fixture.coredns] {
        let sha = common::git(repo, &["rev-parse", "HEAD"]);
        let name = repo.file_name().unwrap().to_string_lossy().to_string();
        let dest = fixture.root.join(".zpr-build/abc/src").join(name);
        common::git(
            repo,
            &["worktree", "add", "--detach", &dest.to_string_lossy(), &sha],
        );
    }
    std::fs::remove_dir_all(fixture.root.join(".zpr-build")).unwrap();

    let out = stdout_of(&fixture.run(&["build", "--clean"]));
    assert!(out.contains("clean:"), "{out}");
    for repo in [&fixture.root, &fixture.coredns] {
        let listing = common::git(repo, &["worktree", "list"]);
        assert_eq!(listing.lines().count(), 1, "stale registration: {listing}");
    }
}

/// `--clean` over a *still-present* default tree removes it and leaves no
/// dangling registration: the prune must observe the deletion, not precede
/// it (Codex review on PR #16).
#[test]
fn build_clean_prunes_registrations_of_live_default_tree() {
    let fixture = Fixture::new();
    let sha = common::git(&fixture.root, &["rev-parse", "HEAD"]);
    let dest = fixture.root.join(".zpr-build/abc/src/zl-zpr");
    common::git(
        &fixture.root,
        &["worktree", "add", "--detach", &dest.to_string_lossy(), &sha],
    );

    stdout_of(&fixture.run(&["build", "--clean"]));
    assert!(!fixture.root.join(".zpr-build").exists());
    let listing = common::git(&fixture.root, &["worktree", "list"]);
    assert_eq!(listing.lines().count(), 1, "stale registration: {listing}");
}

/// `--clean` on an already-clean checkout exits 0 and says so.
#[test]
fn build_clean_on_clean_checkout_exits_zero() {
    let fixture = Fixture::new();
    let out = output_with_code(&fixture.run(&["build", "--clean"]), 0);
    assert!(out.contains("nothing to clean"), "{out}");
}

/// `--clean` is a mode, not a modifier: combining it with `REF`, `--note`
/// or `--force` is a clap usage error (exit 2) before anything runs; and
/// `--note` repeats, one note per occurrence.
#[test]
fn build_clean_conflicts_and_note_repeats() {
    let fixture = Fixture::new();
    for extra in [&["HEAD"][..], &["--note", "x"], &["--force"]] {
        let mut args = vec!["build", "--clean"];
        args.extend_from_slice(extra);
        let all = output_with_code(&fixture.run(&args), 2);
        assert!(all.contains("--clean"), "{all}");
    }
    let out = stdout_of(&fixture.run(&[
        "build",
        "--dry-run",
        "--test",
        "none",
        "--note",
        "one",
        "--note",
        "two",
    ]));
    assert!(out.contains("note: one"), "{out}");
    assert!(out.contains("note: two"), "{out}");
}

/// The removed multi-checkout flags are unknown arguments, not silent
/// no-ops.
#[test]
fn build_rejects_the_removed_flags() {
    let fixture = Fixture::new();
    for flag in [
        "--tip",
        "--manifest=x",
        "--gates-only",
        "--allow-pin-drift",
        "--repo=x",
        "--workspace=x",
        "--context=x",
    ] {
        output_with_code(&fixture.run(&["build", flag]), 2);
    }
}

/// `--build-dir` scopes the clean: the named directory goes, the default
/// tree stays.
#[test]
fn build_clean_build_dir_scopes_the_clean() {
    let fixture = Fixture::new();
    let named = fixture.root.join("..").join("custom-build");
    std::fs::create_dir_all(named.join("dist")).unwrap();
    let other = fixture.root.join(".zpr-build").join("keepme");
    std::fs::create_dir_all(&other).unwrap();

    let out =
        stdout_of(&fixture.run(&["build", "--clean", "--build-dir", &named.to_string_lossy()]));
    assert!(out.contains("removed"), "{out}");
    assert!(!named.exists());
    assert!(other.exists(), "scoped clean removed the default tree");
}

/// `--dry-run --clean` reports and removes nothing.
#[test]
fn build_clean_dry_run_removes_nothing() {
    let fixture = Fixture::new();
    let build_dir = fixture.root.join(".zpr-build").join("abc");
    std::fs::create_dir_all(build_dir.join("dist")).unwrap();

    let out = stdout_of(&fixture.run(&["build", "--clean", "--dry-run"]));
    assert!(out.contains("would remove"), "{out}");
    assert!(
        build_dir.exists(),
        "dry-run removed the build directory: {out}"
    );
}

/// `--exciting` with stdout piped warns on stderr and runs plainly: the
/// same exit code, stdout and stderr as a run without it. The run must be
/// deterministic, so no recipe runs (two run concurrently): an explicitly
/// requested netns tier is refused (stubs make both of its routes fail),
/// and the run writes its report and exits 1 before building anything.
#[test]
fn exciting_without_a_terminal_warns_and_prints_plain() {
    let fixture = Fixture::new();
    let no_route = [
        ("unshare", "#!/bin/sh\nexit 1\n"),
        ("docker", "#!/bin/sh\nexit 1\n"),
    ];
    let plain = fixture.run_with_stubs(&no_route, &["build", "--test", "netns"]);
    let exciting = fixture.run_with_stubs(
        &no_route,
        &["build", "--test", "netns", "--force", "--exciting"],
    );
    assert_eq!(plain.status.code(), Some(1));
    assert_eq!(exciting.status.code(), plain.status.code());
    let plain_out = String::from_utf8_lossy(&plain.stdout);
    assert!(plain_out.contains("build report:"), "{plain_out}");
    assert_eq!(String::from_utf8_lossy(&exciting.stdout), plain_out);
    let warning = "warning: --exciting needs a terminal on stdout; showing plain output\n";
    assert_eq!(
        String::from_utf8_lossy(&exciting.stderr),
        format!("{warning}{}", String::from_utf8_lossy(&plain.stderr))
    );
}
