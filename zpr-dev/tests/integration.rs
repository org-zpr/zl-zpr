//! Integration tests: the compiled binary driven against a throwaway workspace
//! built from local `file://` origins.

mod common;

use common::{CONTEXT, Fixture};

/// The fixture assembles without network access, and the binary it drives runs.
#[test]
fn fixture_builds_and_binary_runs() {
    let fixture = Fixture::new();

    let output = fixture.run(&["--version"]);
    assert!(
        output.status.success(),
        "binary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // The context checkout is a real clone: it has a commit and an upstream.
    let sha = common::git(&fixture.context, &["rev-parse", "HEAD"]);
    assert_eq!(sha.len(), 40, "unexpected HEAD sha: {sha:?}");
    assert_eq!(
        common::git(&fixture.context, &["rev-parse", "--abbrev-ref", "@{u}"]),
        "origin/main"
    );

    // The shared context and its documentation reference are present, and the
    // manifest points at the local origins.
    assert!(
        fixture
            .read(&format!("{CONTEXT}/AGENTS.md"))
            .contains("docs/EXAMPLE.md")
    );
    assert!(fixture.exists(&format!("{CONTEXT}/docs/EXAMPLE.md")));
    assert!(
        fixture
            .read(&format!("{CONTEXT}/workspace.yaml"))
            .contains("file://")
    );

    // Source repositories are absent until cloned.
    assert!(!fixture.exists("zl-zpr-core"));
    fixture.clone_repos();
    assert!(fixture.exists("zl-zpr-core/README.md"));
}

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

/// Asserts the exit code, and returns stdout.
fn output_with_code(output: &std::process::Output, code: i32) -> String {
    assert_eq!(
        output.status.code(),
        Some(code),
        "unexpected exit code; stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).to_string()
}

/// Asserts the exit code and returns stderr, where a command error lands.
fn error_with_code(output: &std::process::Output, code: i32) -> String {
    assert_eq!(
        output.status.code(),
        Some(code),
        "unexpected exit code; stdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    String::from_utf8_lossy(&output.stderr).to_string()
}

// ---------------------------------------------------------------------------
// `build` (spec-003, stage B1)
// ---------------------------------------------------------------------------

/// `--manifest` and `--tip` contradict each other, so clap rejects the pair as
/// a usage error before the command runs (spec-003 §7.1).
#[test]
fn build_manifest_and_tip_together_is_a_usage_error() {
    let fixture = Fixture::new();
    let err = error_with_code(&fixture.run(&["build", "--manifest", "x.yaml", "--tip"]), 2);
    assert!(err.contains("--tip"), "{err}");
    assert!(err.contains("--manifest"), "{err}");
}

/// Snapshot of a directory tree: every path with its mtime and size. Two equal
/// snapshots mean nothing was created, removed or rewritten.
fn tree_snapshot(root: &std::path::Path) -> Vec<(String, std::time::SystemTime, u64)> {
    fn walk(dir: &std::path::Path, acc: &mut Vec<(String, std::time::SystemTime, u64)>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            let meta = entry.metadata().unwrap();
            acc.push((
                path.display().to_string(),
                meta.modified().unwrap(),
                meta.len(),
            ));
            if meta.is_dir() {
                walk(&path, acc);
            }
        }
    }
    let mut acc = Vec::new();
    walk(root, &mut acc);
    acc.sort();
    acc
}

/// `build --tip --dry-run` prints a resolved 40-character sha per resolvable
/// repository, the planned build order, the tier plan and the dist/ target —
/// and creates nothing: the workspace tree is identical before and after
/// (spec-003 §7.2). `--tip` resolves the binary-producing set of spec-003 §5;
/// the fixture declares only `zl-zpr-core` of those five, so the other four
/// are reported as absent from workspace.yaml rather than silently dropped.
#[test]
fn build_tip_dry_run_resolves_and_creates_nothing() {
    let fixture = Fixture::new();
    fixture.clone_repos();
    let before = tree_snapshot(&fixture.workspace);

    let out = stdout_of(&fixture.run(&["build", "--tip", "--dry-run"]));

    let core = fixture.workspace.join("zl-zpr-core");
    let sha = common::git(&core, &["rev-parse", "origin/main"]);
    assert_eq!(sha.len(), 40);
    assert!(out.contains(&sha), "resolved sha {sha} not reported: {out}");
    assert!(out.contains("origin/main"), "{out}");
    // The binary-producing repositories the fixture does not declare are named.
    assert!(out.contains("zl-zpr-visaservice"), "{out}");
    assert!(out.contains("build order"), "{out}");
    assert!(out.contains("dist"), "{out}");
    assert!(out.contains("dry-run"), "{out}");

    assert_eq!(
        tree_snapshot(&fixture.workspace),
        before,
        "dry-run changed the workspace"
    );
}

/// The netns docker fallback through the binary (fake probes: `unshare -nr`
/// fails, a reachable docker daemon, valkey and python3 present — see
/// `run_with_fake_probes`; no real unshare or docker is ever invoked). Since
/// zipline#93 the container route is implemented, so `--dry-run` under
/// `--test all` reports `would run in docker`, quoting the host route's
/// real gap — and the run is a dry run, so nothing is created. The
/// execution-time Makefile floor (skip when default-selected, exit-1 when
/// explicit) is covered by the `execute_build` tests in `build::mod`, where
/// the worktree contents can be controlled.
#[test]
fn build_dry_run_reports_the_container_route_as_would_run_in_docker() {
    let fixture = Fixture::new();
    fixture.clone_repos();

    let out =
        stdout_of(&fixture.run_with_fake_probes(&["build", "--tip", "--dry-run", "--test", "all"]));
    assert!(
        out.contains(
            "would run in docker (host route unavailable: missing: \
             unprivileged user namespaces (unshare -nr failed; \
             on Ubuntu 24.04+ set kernel.apparmor_restrict_unprivileged_userns=0))"
        ),
        "{out}"
    );
    assert!(!out.contains("not implemented yet"), "{out}");

    // A dry run creates nothing, whatever route it reports.
    assert!(
        !fixture.workspace.join(".zpr-build").exists(),
        "dry-run created the build directory"
    );
}

/// A build set with an unresolvable ref exits 1 naming repository and ref —
/// a gate-style failure, not a usage error (spec-003 §7.1).
#[test]
fn build_dry_run_unknown_ref_exits_one_naming_repo_and_ref() {
    let fixture = Fixture::new();
    fixture.clone_repos();
    fixture.write(
        &format!("{CONTEXT}/build-sets/2026-09-17.yaml"),
        "version: 1\nname: 2026-09-17\nrepositories:\n  zl-zpr-core: v9.9.9\n  zl-zpr-common: main\n",
    );

    let output = fixture.run(&["build", "--dry-run"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(all.contains("zl-zpr-core"), "{all}");
    assert!(all.contains("v9.9.9"), "{all}");
}

/// The default manifest is the newest file in build-sets/; with the directory
/// absent, the error names the remedy (spec-003 §2.2).
#[test]
fn build_without_manifest_or_tip_needs_a_build_sets_directory() {
    let fixture = Fixture::new();
    fixture.clone_repos();

    let err = error_with_code(&fixture.run(&["build", "--dry-run"]), 2);
    assert!(err.contains("build-sets"), "{err}");
    assert!(err.contains("--tip"), "{err}");
}

/// A build set resolves through the default-manifest path end to end: the
/// newest of two files wins, and its refs are the ones resolved.
#[test]
fn build_dry_run_picks_newest_build_set_and_resolves_it() {
    let fixture = Fixture::new();
    fixture.clone_repos();
    // The older set names a ref that does not exist, so selecting it would
    // fail loudly: passing proves the newer file was chosen.
    fixture.write(
        &format!("{CONTEXT}/build-sets/2026-01-01.yaml"),
        "version: 1\nname: 2026-01-01\nrepositories:\n  zl-zpr-core: does-not-exist\n",
    );
    fixture.write(
        &format!("{CONTEXT}/build-sets/2026-09-17.yaml"),
        "version: 1\nname: 2026-09-17\nrepositories:\n  zl-zpr-core: main\n  zl-zpr-common: main\n",
    );

    let out = stdout_of(&fixture.run(&["build", "--dry-run"]));
    assert!(out.contains("2026-09-17"), "{out}");
    let sha = common::git(
        &fixture.workspace.join("zl-zpr-core"),
        &["rev-parse", "main"],
    );
    assert!(out.contains(&sha), "{out}");
}

// ---------------------------------------------------------------------------
// `build --gates-only` (spec-003 §4, stage B2)
// ---------------------------------------------------------------------------

/// A pin of `zpr` from the fixture's `zl-zpr-core` checkout at `tag`.
fn core_manifest(tag: &str) -> String {
    format!(
        "[package]\nname = \"core-fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\n\
         zpr = {{ git = \"https://github.com/org-zpr/zl-zpr-common.git\", tag = \"{tag}\" }}\n"
    )
}

/// A conflicting pin of the same crate and URL from `zl-zpr-common`.
fn common_manifest(tag: &str) -> String {
    format!(
        "[package]\nname = \"common-fixture\"\nversion = \"0.1.0\"\n\n[dependencies]\n\
         zpr = {{ git = \"https://github.com/org-zpr/zl-zpr-common.git\", tag = \"{tag}\" }}\n"
    )
}

/// Disagreeing pins across the two checkouts exit 1 with the spec-003 §4.1
/// report: every tag with its pinning file, and the remedy.
#[test]
fn build_gates_only_pin_disagreement_exits_one() {
    let fixture = Fixture::new();
    fixture.clone_repos();
    fixture.write("zl-zpr-core/Cargo.toml", &core_manifest("v0.26.0"));
    fixture.write("zl-zpr-common/Cargo.toml", &common_manifest("v0.27.0"));

    let output = fixture.run(&["build", "--tip", "--gates-only"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let out = String::from_utf8_lossy(&output.stdout);
    for needle in [
        "pin disagreement",
        "v0.26.0",
        "v0.27.0",
        "zl-zpr-core/Cargo.toml",
        "zl-zpr-common/Cargo.toml",
        "allow_pin_drift",
    ] {
        assert!(out.contains(needle), "missing {needle:?}: {out}");
    }
}

/// Agreeing pins pass: exit 0 and an [OK] census line. The fixture has no
/// visa-service or compiler checkout, so gate 3 reports itself skipped
/// rather than silently narrowing coverage.
#[test]
fn build_gates_only_agreeing_set_exits_zero() {
    let fixture = Fixture::new();
    fixture.clone_repos();
    fixture.write("zl-zpr-core/Cargo.toml", &core_manifest("v0.27.0"));
    fixture.write("zl-zpr-common/Cargo.toml", &common_manifest("v0.27.0"));

    let output = fixture.run(&["build", "--tip", "--gates-only"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("[OK]"), "{out}");
    assert!(out.contains("pinned consistently"), "{out}");
    assert!(out.contains("gate 3"), "{out}");
}

/// `--allow-pin-drift` downgrades the disagreement to a warning: exit 0.
#[test]
fn build_gates_only_allow_pin_drift_downgrades_to_warning() {
    let fixture = Fixture::new();
    fixture.clone_repos();
    fixture.write("zl-zpr-core/Cargo.toml", &core_manifest("v0.26.0"));
    fixture.write("zl-zpr-common/Cargo.toml", &common_manifest("v0.27.0"));

    let output = fixture.run(&["build", "--tip", "--gates-only", "--allow-pin-drift"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("[WARN]"), "{out}");
    assert!(out.contains("pin disagreement"), "{out}");
}

/// An `allow_pin_drift` entry in the build set suppresses its crate's
/// disagreement and echoes the reviewed reason.
#[test]
fn build_gates_only_manifest_drift_entry_suppresses_and_echoes_reason() {
    let fixture = Fixture::new();
    fixture.clone_repos();
    fixture.write("zl-zpr-core/Cargo.toml", &core_manifest("v0.26.0"));
    fixture.write("zl-zpr-common/Cargo.toml", &common_manifest("v0.27.0"));
    fixture.write(
        &format!("{CONTEXT}/build-sets/2026-09-17.yaml"),
        "version: 1\nname: 2026-09-17\nrepositories:\n  zl-zpr-core: main\n\
         allow_pin_drift:\n  - crate: zpr\n    reason: \"known drift; zipline#18\"\n",
    );

    let output = fixture.run(&["build", "--gates-only"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("zipline#18"), "{out}");
    assert!(!out.contains("[ERROR]"), "{out}");
}

/// A malformed gate-3 input — here `POLICY_MIN_COMPILER_*` constants missing
/// from a present `vs/src/config.rs` — is an `[ERROR]` finding in the report,
/// exiting with the gate-failure code 1, and the findings gates 1 and 2
/// accumulated are still printed. It must not abort `run_gates` into the
/// command-error exit code 2 that discards the report (spec-003 §4).
#[test]
fn build_gates_only_unparseable_gate3_input_is_an_error_finding_not_an_abort() {
    let fixture = Fixture::new();
    fixture.clone_repos();
    fixture.write("zl-zpr-core/Cargo.toml", &core_manifest("v0.27.0"));
    fixture.write("zl-zpr-common/Cargo.toml", &common_manifest("v0.27.0"));
    // Both gate-3 files are present, so the gate runs — but the constants
    // are absent, so parsing fails.
    fixture.write(
        "zl-zpr-visaservice/vs/src/config.rs",
        "pub const SOMETHING_ELSE: u32 = 1;\n",
    );
    fixture.write(
        "zl-zpr-compiler/Cargo.toml",
        "[package]\nname = \"zplc\"\nversion = \"0.18.0\"\n",
    );

    let output = fixture.run(&["build", "--tip", "--gates-only"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let out = String::from_utf8_lossy(&output.stdout);
    // The failure is a finding in the report, naming what could not be read.
    assert!(out.contains("[ERROR]"), "{out}");
    assert!(out.contains("POLICY_MIN_COMPILER"), "{out}");
    // Gate 1's findings survived the gate-3 failure.
    assert!(out.contains("pinned consistently"), "{out}");
}

/// A listed workspace member whose `Cargo.toml` cannot be read is an
/// `[ERROR]` finding naming the member, and the gates exit 1: silently
/// skipping it would hide any conflicting pins that member carries, letting
/// `--gates-only` pass a set it did not fully check (spec-003 §4.1).
#[test]
fn build_gates_only_unreadable_member_manifest_is_an_error_finding() {
    let fixture = Fixture::new();
    fixture.clone_repos();
    // A workspace root listing a member that has no Cargo.toml on disk.
    fixture.write(
        "zl-zpr-core/Cargo.toml",
        "[workspace]\nmembers = [\"member-a\"]\n",
    );
    fixture.write("zl-zpr-common/Cargo.toml", &common_manifest("v0.27.0"));

    let output = fixture.run(&["build", "--tip", "--gates-only"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let out = String::from_utf8_lossy(&output.stdout);
    assert!(out.contains("[ERROR]"), "{out}");
    assert!(out.contains("zl-zpr-core/member-a/Cargo.toml"), "{out}");
}

// ---------------------------------------------------------------------------
// build --clean (zipline#71)
// ---------------------------------------------------------------------------

/// `--clean` over a build directory wiped by hand recovers the workspace:
/// `git worktree list` shows only the checkout itself afterwards, and the
/// `.zpr-build` tree is gone — no flag, no manual `git worktree prune`.
#[test]
fn build_clean_recovers_a_hand_wiped_build_dir() {
    let fixture = Fixture::new();
    fixture.clone_repos();

    // A registered build worktree whose directory is then deleted by hand —
    // the zipline#71 wedge.
    let core = fixture.workspace.join("zl-zpr-core");
    let sha = common::git(&core, &["rev-parse", "HEAD"]);
    let build_dir = fixture.workspace.join(".zpr-build").join("tip");
    let dest = build_dir.join("src").join("zl-zpr-core");
    common::git(
        &core,
        &["worktree", "add", "--detach", &dest.to_string_lossy(), &sha],
    );
    std::fs::remove_dir_all(fixture.workspace.join(".zpr-build")).unwrap();
    let listing = common::git(&core, &["worktree", "list"]);
    assert_eq!(listing.lines().count(), 2, "fixture not wedged: {listing}");

    let out = stdout_of(&fixture.run(&["build", "--clean"]));
    assert!(out.contains("clean:"), "{out}");

    // Only the checkout itself remains registered, and no build tree exists.
    let listing = common::git(&core, &["worktree", "list"]);
    assert_eq!(listing.lines().count(), 1, "stale registration: {listing}");
    assert!(!fixture.workspace.join(".zpr-build").exists());
}

/// `--clean` without `--build-dir` over a *still-present* default tree must
/// leave no dangling registration (Codex review on PR #16). The worktrees
/// live at `.zpr-build/<set>/src/<repo>`, so the unregister walk rooted at
/// `.zpr-build/src` enumerates nothing — and a prune that runs *before*
/// `remove_dir_all` correctly retains the still-live registrations. Deleting
/// the tree afterwards with no subsequent prune leaves every registration
/// dangling while the command reports them pruned.
#[test]
fn build_clean_prunes_registrations_of_live_default_tree() {
    let fixture = Fixture::new();
    fixture.clone_repos();

    // A registered build worktree whose directory still exists — the state a
    // failed or `--keep` run leaves behind.
    let core = fixture.workspace.join("zl-zpr-core");
    let sha = common::git(&core, &["rev-parse", "HEAD"]);
    let dest = fixture
        .workspace
        .join(".zpr-build")
        .join("tip")
        .join("src")
        .join("zl-zpr-core");
    common::git(
        &core,
        &["worktree", "add", "--detach", &dest.to_string_lossy(), &sha],
    );
    assert!(dest.exists(), "fixture worktree missing");

    let out = stdout_of(&fixture.run(&["build", "--clean"]));
    assert!(out.contains("clean:"), "{out}");

    // The tree is gone AND only the checkout itself remains registered: the
    // prune must observe the deletion, not precede it.
    assert!(!fixture.workspace.join(".zpr-build").exists());
    let listing = common::git(&core, &["worktree", "list"]);
    assert_eq!(listing.lines().count(), 1, "stale registration: {listing}");
}

/// `--clean` on an already-clean workspace exits 0 and says there was
/// nothing to clean — cleaning clean is a success, not an error.
#[test]
fn build_clean_on_clean_workspace_exits_zero() {
    let fixture = Fixture::new();
    fixture.clone_repos();

    let out = output_with_code(&fixture.run(&["build", "--clean"]), 0);
    assert!(out.contains("nothing to clean"), "{out}");
}

/// `--clean` is a mode, not a modifier: combining it with a build-shaping
/// flag is a clap usage error (exit 2), before anything runs.
#[test]
fn build_clean_with_tip_is_a_usage_error() {
    let fixture = Fixture::new();
    let err = error_with_code(&fixture.run(&["build", "--clean", "--tip"]), 2);
    assert!(err.contains("--clean"), "{err}");
    assert!(err.contains("--tip"), "{err}");
}

/// `--note` is a build-shaping flag like `--test` (zipline#87): under
/// `--clean` there is no manifest to carry it, so the pair is a usage
/// error, and the flag repeats — one note per occurrence.
#[test]
fn build_note_conflicts_with_clean_and_repeats() {
    let fixture = Fixture::new();
    fixture.clone_repos();
    let err = error_with_code(&fixture.run(&["build", "--clean", "--note", "x"]), 2);
    assert!(err.contains("--note"), "{err}");
    // Parses: two notes reach the dry run, which lists them. Nothing is
    // built.
    let out = stdout_of(&fixture.run(&[
        "build",
        "--tip",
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

/// The verbose dry run prints the manifest a real run would write; it must
/// carry the request and the operator's notes rather than an empty
/// `tests_requested` (PR #22 Codex P2 on zipline#87).
#[test]
fn build_dry_run_verbose_preview_records_requested_tests_and_notes() {
    let fixture = Fixture::new();
    fixture.clone_repos();
    let out = stdout_of(&fixture.run(&[
        "--verbose",
        "build",
        "--tip",
        "--dry-run",
        "--test",
        "unit",
        "--note",
        "hand-run netns",
    ]));
    assert!(out.contains("emitted manifest (would be written"), "{out}");
    assert!(out.contains("tests_requested: unit"), "{out}");
    assert!(out.contains("- hand-run netns"), "{out}");
    assert!(!out.contains("tests_requested: ''"), "{out}");
}

/// `--build-dir` scopes the clean: the named directory goes, an unrelated
/// build directory under the default tree stays.
#[test]
fn build_clean_build_dir_scopes_the_clean() {
    let fixture = Fixture::new();
    fixture.clone_repos();

    let named = fixture.workspace.join("custom-build");
    std::fs::create_dir_all(named.join("dist")).unwrap();
    let other = fixture.workspace.join(".zpr-build").join("keepme");
    std::fs::create_dir_all(&other).unwrap();

    let out =
        stdout_of(&fixture.run(&["build", "--clean", "--build-dir", &named.to_string_lossy()]));
    assert!(out.contains("removed"), "{out}");
    assert!(!named.exists());
    assert!(other.exists(), "unscoped clean removed the default tree");
}

/// `--dry-run --clean` prints the same report and removes nothing: the build
/// directory still exists afterwards (spec-003 §7: a dry run writes nothing).
#[test]
fn build_clean_dry_run_removes_nothing() {
    let fixture = Fixture::new();
    fixture.clone_repos();

    let build_dir = fixture.workspace.join(".zpr-build").join("tip");
    std::fs::create_dir_all(build_dir.join("dist")).unwrap();

    let out = stdout_of(&fixture.run(&["build", "--clean", "--dry-run"]));
    assert!(out.contains("dry-run"), "{out}");
    assert!(out.contains("would remove"), "{out}");
    assert!(
        build_dir.exists(),
        "dry-run removed the build directory: {out}"
    );
}
