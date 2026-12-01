//! The two build recipes of spec-003 — this repository and CoreDNS — and
//! their staging lists, plus the step runner that shells out with the worktree
//! as the working directory, tees output to `logs/<repo>-<step>.log`, and
//! echoes the last 40 lines on a non-zero exit. Actual compilation is
//! exercised by the acceptance run; the unit tests cover the table's shape.

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use anyhow::{Result, bail};

/// One command a recipe runs, with the worktree as its working directory.
/// `name` labels the log file (`logs/<repo>-<name>.log`).
#[derive(Debug)]
pub struct Step {
    pub name: &'static str,
    pub program: &'static str,
    pub args: &'static [&'static str],
}

/// One binary a recipe stages into `dist/`: the worktree-relative path it is
/// built at, and the name it is staged under.
#[derive(Debug)]
pub struct Staged {
    pub name: &'static str,
    pub source: &'static str,
}

/// One repository's build recipe: the steps to run in order, and what to
/// stage afterwards.
#[derive(Debug)]
pub struct Recipe {
    pub repo: &'static str,
    pub steps: &'static [Step],
    pub staged: &'static [Staged],
}

/// The build table. This repository is one Cargo workspace: one release
/// build of every crate, then `ph` and `ph-cli` again with the `release-ph`
/// profile (panic=abort — the only crates that ship with it), then the visa
/// service's Go dashboard, which cargo does not build. `ph` and `ph-cli` are
/// staged from `target/release-ph/`, never from the unwinding
/// `target/release/` copies the workspace build also produces. CoreDNS is a
/// Go build in its own worktree. The two recipes have disjoint worktrees and
/// staged names, so they may build concurrently.
pub const RECIPES: &[Recipe] = &[
    Recipe {
        repo: super::MONOREPO,
        steps: &[
            Step {
                name: "build",
                program: "cargo",
                args: &["build", "--release", "--workspace"],
            },
            Step {
                name: "build-ph",
                program: "cargo",
                args: &[
                    "build",
                    "-p",
                    "ph",
                    "-p",
                    "ph-cli",
                    "--profile",
                    "release-ph",
                ],
            },
            Step {
                name: "dashboard",
                program: "make",
                args: &["-C", "visaservice/zpr-dashboard", "build"],
            },
        ],
        staged: &[
            Staged {
                name: "zplc",
                source: "target/release/zplc",
            },
            Staged {
                name: "zpdump",
                source: "target/release/zpdump",
            },
            Staged {
                name: "vs",
                source: "target/release/vs",
            },
            Staged {
                name: "vs-admin",
                source: "target/release/vs-admin",
            },
            Staged {
                name: "vsapikey",
                source: "target/release/vsapikey",
            },
            Staged {
                name: "zpt",
                source: "target/release/zpt",
            },
            Staged {
                name: "zpr-attr-server",
                source: "target/release/zpr-attr-server",
            },
            Staged {
                name: "zpr-dashboard",
                source: "visaservice/zpr-dashboard/bin/zpr-dashboard",
            },
            Staged {
                name: "ph",
                source: "target/release-ph/ph",
            },
            Staged {
                name: "ph-cli",
                source: "target/release-ph/ph-cli",
            },
        ],
    },
    Recipe {
        repo: super::COREDNS,
        steps: &[Step {
            name: "build",
            program: "make",
            args: &["build"],
        }],
        staged: &[Staged {
            name: "coredns",
            source: "bin/coredns",
        }],
    },
];

/// The recipe for one repository, when it has one. `None` is not an error:
/// the caller reports a repository outside the table rather than building it.
#[cfg(test)]
pub fn recipe_for(repo: &str) -> Option<&'static Recipe> {
    RECIPES.iter().find(|recipe| recipe.repo == repo)
}

/// Runs one step with `worktree` as the working directory, writing combined
/// stdout+stderr to `logs/<repo>-<step>.log`. On a non-zero exit the last 40
/// lines of that log are echoed (unless `quiet`) and the error names the
/// repository, the step and the log path, so the failure is diagnosable from
/// the report alone.
pub fn run_step(repo: &str, step: &Step, worktree: &Path, logs: &Path, quiet: bool) -> Result<()> {
    run_command(
        repo,
        step.name,
        step.program,
        step.args,
        worktree,
        logs,
        quiet,
    )
}

/// The generic form of [`run_step`], shared with the test tiers (task B4):
/// same working directory, log file shape, failure echo and error wording,
/// for a command whose arguments are computed per run rather than static.
pub fn run_command(
    repo: &str,
    name: &str,
    program: &str,
    args: &[impl AsRef<std::ffi::OsStr>],
    worktree: &Path,
    logs: &Path,
    quiet: bool,
) -> Result<()> {
    let log_path = logs.join(format!("{repo}-{name}.log"));

    let output = Command::new(program)
        .args(args)
        .current_dir(worktree)
        .output()
        .map_err(|e| {
            anyhow::anyhow!(
                "cannot run {program} for {repo} in {}: {e}",
                worktree.display()
            )
        })?;

    // One log per step, stdout then stderr: the tee'd record a person reads
    // when a build fails, and the source of the 40-line echo below.
    let mut log = std::fs::File::create(&log_path)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", log_path.display()))?;
    log.write_all(&output.stdout)?;
    log.write_all(&output.stderr)?;

    if output.status.success() {
        return Ok(());
    }

    if !quiet {
        let text = std::fs::read_to_string(&log_path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(40);
        eprintln!(
            "--- last {} lines of {} ---",
            lines.len() - start,
            log_path.display()
        );
        for line in &lines[start..] {
            eprintln!("{line}");
        }
    }
    bail!(
        "{repo}: step `{name}` failed ({}); full output in {}",
        output.status,
        log_path.display()
    );
}

/// Copies one recipe's staged binaries from the worktree into `dist/` under
/// their staged names, preserving permissions (`fs::copy` keeps the mode). A
/// source the build did not produce is an error naming the repository and the
/// missing worktree-relative path — a recipe that silently produces nothing
/// must not pass (task B3 step 4).
pub fn stage_into(recipe: &Recipe, worktree: &Path, dist: &Path) -> Result<()> {
    for staged in recipe.staged {
        let source = worktree.join(staged.source);
        if !source.is_file() {
            bail!(
                "{}: build did not produce {} (expected at {})",
                recipe.repo,
                staged.source,
                source.display()
            );
        }
        std::fs::copy(&source, dist.join(staged.name)).map_err(|e| {
            anyhow::anyhow!(
                "{}: cannot stage {} into {}: {e}",
                recipe.repo,
                staged.source,
                dist.display()
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table builds exactly this repository and CoreDNS, in that order.
    #[test]
    fn recipes_cover_the_two_repositories() {
        let recipe_repos: Vec<&str> = RECIPES.iter().map(|r| r.repo).collect();
        assert_eq!(recipe_repos, ["zl-zpr", "zl-zpr-coredns"]);
    }

    /// The staged names across all recipes are exactly the eleven binaries
    /// `dist/` has always held, each staged once — the distribution did not
    /// change when the repositories merged.
    #[test]
    fn staged_names_are_exactly_the_eleven_binaries() {
        let mut names: Vec<&str> = RECIPES
            .iter()
            .flat_map(|r| r.staged.iter().map(|s| s.name))
            .collect();
        names.sort_unstable();
        let mut expected = vec![
            "coredns",
            "ph",
            "ph-cli",
            "vs",
            "vs-admin",
            "vsapikey",
            "zpdump",
            "zplc",
            "zpr-attr-server",
            "zpr-dashboard",
            "zpt",
        ];
        expected.sort_unstable();
        assert_eq!(names, expected);
    }

    /// `ph` and `ph-cli` ship panic=abort: they are built with the
    /// `release-ph` profile and staged from `target/release-ph/`, not from
    /// the unwinding `target/release/`.
    #[test]
    fn ph_and_ph_cli_are_staged_from_release_ph() {
        let monorepo = recipe_for("zl-zpr").unwrap();
        for name in ["ph", "ph-cli"] {
            let staged = monorepo.staged.iter().find(|s| s.name == name).unwrap();
            assert_eq!(staged.source, format!("target/release-ph/{name}"));
        }
        assert!(monorepo.steps.iter().any(|step| step.program == "cargo"
            && step.args
                == [
                    "build",
                    "-p",
                    "ph",
                    "-p",
                    "ph-cli",
                    "--profile",
                    "release-ph"
                ]));
    }

    /// The commands each recipe runs and where it stages from: one release
    /// build of the workspace, the release-ph build, and the Go dashboard;
    /// CoreDNS's own `make build`.
    #[test]
    fn recipe_commands_and_staging() {
        let monorepo = recipe_for("zl-zpr").unwrap();
        let commands: Vec<(&str, &[&str])> = monorepo
            .steps
            .iter()
            .map(|step| (step.program, step.args))
            .collect();
        assert_eq!(
            commands,
            [
                ("cargo", &["build", "--release", "--workspace"][..]),
                (
                    "cargo",
                    &[
                        "build",
                        "-p",
                        "ph",
                        "-p",
                        "ph-cli",
                        "--profile",
                        "release-ph"
                    ][..]
                ),
                ("make", &["-C", "visaservice/zpr-dashboard", "build"][..]),
            ]
        );
        for staged in monorepo.staged {
            if !matches!(staged.name, "ph" | "ph-cli" | "zpr-dashboard") {
                assert_eq!(staged.source, format!("target/release/{}", staged.name));
            }
        }

        let coredns = recipe_for("zl-zpr-coredns").unwrap();
        assert_eq!(coredns.steps[0].program, "make");
        assert_eq!(coredns.steps[0].args, ["build"]);
        assert_eq!(coredns.staged[0].source, "bin/coredns");
    }

    /// Staging sources are worktree-relative: never absolute, never escaping
    /// the worktree with `..`.
    #[test]
    fn staging_sources_are_worktree_relative() {
        for recipe in RECIPES {
            for staged in recipe.staged {
                assert!(
                    !staged.source.starts_with('/') && !staged.source.contains(".."),
                    "{}: {}",
                    recipe.repo,
                    staged.source
                );
            }
        }
    }

    /// `run_step` writes the step's combined output to the named log file and
    /// succeeds on exit 0.
    #[test]
    fn run_step_logs_output_and_succeeds() {
        let tmp = tempfile::tempdir().unwrap();
        let logs = tmp.path().join("logs");
        std::fs::create_dir_all(&logs).unwrap();

        let step = Step {
            name: "hello",
            program: "sh",
            args: &["-c", "echo out; echo err >&2"],
        };
        run_step("fixture", &step, tmp.path(), &logs, false).unwrap();

        let log = std::fs::read_to_string(logs.join("fixture-hello.log")).unwrap();
        assert!(log.contains("out"), "{log}");
        assert!(log.contains("err"), "{log}");
    }

    /// A failing step errors naming the repository, the step and the log
    /// path, and the log retains the output that explains the failure.
    #[test]
    fn run_step_failure_names_repo_step_and_log() {
        let tmp = tempfile::tempdir().unwrap();
        let logs = tmp.path().join("logs");
        std::fs::create_dir_all(&logs).unwrap();

        let step = Step {
            name: "boom",
            program: "sh",
            args: &["-c", "echo the reason; exit 3"],
        };
        let error = run_step("fixture", &step, tmp.path(), &logs, false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("fixture"), "{error}");
        assert!(error.contains("boom"), "{error}");
        assert!(error.contains("fixture-boom.log"), "{error}");

        let log = std::fs::read_to_string(logs.join("fixture-boom.log")).unwrap();
        assert!(log.contains("the reason"), "{log}");
    }

    // -- staging into dist/ (task B3 step 4) ----------------------------------

    /// A mode-0755 file standing in for a built binary.
    fn fake_binary(path: &std::path::Path, content: &str) {
        std::fs::write(path, content).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    /// Staging copies each listed binary from the worktree into `dist/` under
    /// its staged name, preserving the executable bit.
    #[test]
    fn stage_into_copies_listed_binaries_executably() {
        let tmp = tempfile::tempdir().unwrap();
        let worktree = tmp.path().join("wt");
        std::fs::create_dir_all(worktree.join("target/release-ph")).unwrap();
        std::fs::create_dir_all(worktree.join("target/release")).unwrap();
        std::fs::create_dir_all(worktree.join("visaservice/zpr-dashboard/bin")).unwrap();
        let recipe = recipe_for("zl-zpr").unwrap();
        for staged in recipe.staged {
            fake_binary(&worktree.join(staged.source), staged.name);
        }
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(&dist).unwrap();

        stage_into(recipe, &worktree, &dist).unwrap();

        for name in recipe.staged.iter().map(|staged| staged.name) {
            let staged = dist.join(name);
            assert!(staged.is_file(), "{name} not staged");
            let mode = std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(&staged).unwrap().permissions(),
            );
            assert_ne!(mode & 0o111, 0, "{name} staged without execute bit");
        }
    }

    /// A staged source the recipe promised but the build did not produce is
    /// an error naming the repository and the missing path — a recipe that
    /// silently produces nothing must not pass.
    #[test]
    fn stage_into_missing_source_errors_naming_it() {
        let tmp = tempfile::tempdir().unwrap();
        let worktree = tmp.path().join("wt");
        std::fs::create_dir_all(&worktree).unwrap();
        // bin/coredns deliberately absent.
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(&dist).unwrap();

        let recipe = recipe_for("zl-zpr-coredns").unwrap();
        let error = stage_into(recipe, &worktree, &dist)
            .unwrap_err()
            .to_string();
        assert!(error.contains("zl-zpr-coredns"), "{error}");
        assert!(error.contains("bin/coredns"), "{error}");
    }
}
