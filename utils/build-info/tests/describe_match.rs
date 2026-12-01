//! The `git describe --match` pattern names a build only by a release tag
//! of this repository (`v<digit>…`), never by an imported history tag such
//! as `visaservice/v…` that merely begins with `v` (org-zpr/zl-zipline#307).

use std::path::Path;
use std::process::Command;

// Defines `DESCRIBE_ARGS`, the `git describe` arguments `build.rs` uses.
include!("../src/describe_args.rs");

/// Environment variables through which a calling git (a hook, say) points
/// child git commands at its own repository. Cleared so the scratch
/// repository is the one every command acts on.
const INHERITED_GIT_ENV: [&str; 6] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
];

/// A `git` command in `dir` isolated from the user's and the system's git
/// configuration, from an inherited repository and from hooks, so signing
/// or hook settings cannot change the outcome.
fn git_command(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    for var in INHERITED_GIT_ENV {
        cmd.env_remove(var);
    }
    cmd.current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    cmd
}

/// Run `git` with `args` in `dir` (see [`git_command`]) and return its
/// trimmed stdout. Panics with git's stderr if the command fails.
fn git(dir: &Path, args: &[&str]) -> String {
    let out = git_command(dir)
        .args([
            "-c",
            "user.name=build-info test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .expect("could not run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A scratch repository with a release tag `v1.0.0` on the first commit and
/// a history tag `visaservice/v9.9.9` on the second (HEAD). Describing HEAD
/// must name the release tag, one commit back; the history tag sits on
/// HEAD itself, so a pattern that admitted it would win outright.
///
/// Skipped where no `git` executable exists: such builders stamp the
/// documented `unknown` fallback and never run `git describe` at all.
#[test]
fn describe_ignores_history_tags() {
    if git_command(&std::env::temp_dir())
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("skipping: no git executable");
        return;
    }
    let dir = std::env::temp_dir().join(format!("build-info-describe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("could not create scratch directory");

    git(&dir, &["init", "-q", "--template="]);
    git(&dir, &["commit", "-q", "--allow-empty", "-m", "release"]);
    git(&dir, &["tag", "v1.0.0"]);
    git(&dir, &["commit", "-q", "--allow-empty", "-m", "imported"]);
    git(&dir, &["tag", "visaservice/v9.9.9"]);

    let described = git(&dir, &DESCRIBE_ARGS);
    std::fs::remove_dir_all(&dir).expect("could not remove scratch directory");

    assert!(
        described.starts_with("v1.0.0-1-g"),
        "git {DESCRIBE_ARGS:?} named the build {described:?}, not the release tag v1.0.0"
    );
}
