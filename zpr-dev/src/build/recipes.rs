//! The two build recipes of spec-003 — this repository and CoreDNS — and
//! their staging lists, plus the step runner that runs a recipe step with
//! the worktree as the working directory through the shared command runner
//! (`logs/<repo>-<step>.log`, reported to the build's listener).
//! Actual compilation is exercised by the acceptance run; the unit tests
//! cover the table's shape.

use std::ffi::OsString;
use std::path::Path;

use anyhow::{Result, bail};

use super::command::{self, CommandSpec};
use super::progress::{Listener, Phase};

/// One command a recipe runs, with the worktree as its working directory.
/// `name` labels the log file (`logs/<repo>-<name>.log`).
#[derive(Debug)]
pub struct Step {
    pub name: &'static str,
    pub program: &'static str,
    pub args: &'static [&'static str],
}

/// One binary a recipe stages into `dist/`: the worktree-relative path it is
/// built at, the name it is staged under, and whether the build report
/// records its `--version` line.
#[derive(Debug)]
pub struct Staged {
    pub name: &'static str,
    pub source: &'static str,
    /// True for exactly the binaries that print a version stamp
    /// (`utils/build-info`) on `--version` and exit. An explicit list, never
    /// "try every binary": a server that ignores unknown flags (such as
    /// `zpr-dashboard` or `zpr-attr-server`) would start instead.
    pub version: bool,
}

/// One toolchain version the build report records for a recipe
/// (zl-zipline#346): `program args` is run in `dir`, relative to the
/// worktree, and its first stdout line is recorded under `name`. `dir` is
/// the directory the build ran the tool in, because that is where a
/// toolchain pin (`rust-toolchain.toml`, a `go.mod` `go` or `toolchain`
/// line) is read from. Running it anywhere else can name a toolchain that
/// built nothing.
#[derive(Debug)]
pub struct Stamp {
    pub name: &'static str,
    pub program: &'static str,
    pub args: &'static [&'static str],
    pub dir: &'static str,
}

/// One repository's build recipe: the steps to run in order, what to
/// stage afterwards, and which toolchain versions to record.
#[derive(Debug)]
pub struct Recipe {
    pub repo: &'static str,
    pub steps: &'static [Step],
    pub staged: &'static [Staged],
    pub stamps: &'static [Stamp],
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
                version: true,
            },
            Staged {
                name: "zpdump",
                source: "target/release/zpdump",
                version: true,
            },
            Staged {
                name: "vs",
                source: "target/release/vs",
                version: true,
            },
            Staged {
                name: "vs-admin",
                source: "target/release/vs-admin",
                version: true,
            },
            Staged {
                name: "vsapikey",
                source: "target/release/vsapikey",
                version: true,
            },
            Staged {
                name: "zpt",
                source: "target/release/zpt",
                version: true,
            },
            Staged {
                name: "zpr-attr-server",
                source: "target/release/zpr-attr-server",
                version: false,
            },
            Staged {
                name: "zpr-dashboard",
                source: "visaservice/zpr-dashboard/bin/zpr-dashboard",
                version: false,
            },
            Staged {
                name: "ph",
                source: "target/release-ph/ph",
                version: true,
            },
            Staged {
                name: "ph-cli",
                source: "target/release-ph/ph-cli",
                version: true,
            },
        ],
        // cargo builds (and runs `capnp` from `common/build.rs`) at the
        // worktree root, under its `rust-toolchain.toml`. The dashboard's Go
        // build runs in its own directory, under its own `go.mod`.
        stamps: &[
            Stamp {
                name: "rustc",
                program: "rustc",
                args: &["--version"],
                dir: ".",
            },
            Stamp {
                name: "cargo",
                program: "cargo",
                args: &["--version"],
                dir: ".",
            },
            Stamp {
                name: "capnp",
                program: "capnp",
                args: &["--version"],
                dir: ".",
            },
            Stamp {
                name: "go",
                program: "go",
                args: &["version"],
                dir: "visaservice/zpr-dashboard",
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
            version: false,
        }],
        // The CoreDNS Makefile runs `go build` in `work/coredns`
        // (`COREDNS_SRC`), a directory the build itself generates, under
        // the `go.mod` written there. Keep this in step with that Makefile.
        stamps: &[Stamp {
            name: "go",
            program: "go",
            args: &["version"],
            dir: "work/coredns",
        }],
    },
];

/// The recipe for one repository, when it has one. `None` is not an error:
/// the caller reports a repository outside the table rather than building it.
#[cfg(test)]
pub fn recipe_for(repo: &str) -> Option<&'static Recipe> {
    RECIPES.iter().find(|recipe| recipe.repo == repo)
}

/// Runs one recipe step with `worktree` as the working directory, logging
/// to `logs/<repo>-<step>.log` through the shared runner
/// ([`command::run_logged`]): the log is written as output arrives, the
/// step is reported to `listener` as part of the build phase, and the error
/// names the repository, the step and the log path.
pub fn run_step(
    repo: &str,
    step: &Step,
    worktree: &Path,
    logs: &Path,
    listener: &dyn Listener,
) -> Result<()> {
    let spec = CommandSpec {
        label: repo,
        name: step.name,
        phase: Phase::Build,
        program: step.program,
        args: step.args.iter().map(OsString::from).collect(),
        env: &[],
        env_remove: &[],
        dir: worktree,
    };
    command::run_logged(&spec, logs, listener)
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

    /// The build report records `--version` for exactly the eight binaries
    /// that stamp `utils/build-info` (zpdump and vsapikey come from the
    /// compiler and vs crates). Any other binary might not exit on
    /// `--version`, so the list is pinned here.
    #[test]
    fn version_is_recorded_for_exactly_the_build_info_binaries() {
        let mut names: Vec<&str> = RECIPES
            .iter()
            .flat_map(|r| r.staged.iter().filter(|s| s.version).map(|s| s.name))
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "ph", "ph-cli", "vs", "vs-admin", "vsapikey", "zpdump", "zplc", "zpt"
            ]
        );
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
    /// Each repository records the toolchain its steps run, in the
    /// worktree-relative directory where they run it (zl-zipline#346).
    #[test]
    fn stamps_name_each_toolchain_where_it_builds() {
        let stamps = |repo: &str| -> Vec<(&str, &str)> {
            recipe_for(repo)
                .unwrap()
                .stamps
                .iter()
                .map(|stamp| (stamp.name, stamp.dir))
                .collect()
        };
        assert_eq!(
            stamps(super::super::MONOREPO),
            [
                ("rustc", "."),
                ("cargo", "."),
                ("capnp", "."),
                ("go", "visaservice/zpr-dashboard"),
            ]
        );
        assert_eq!(stamps(super::super::COREDNS), [("go", "work/coredns")]);
    }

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
