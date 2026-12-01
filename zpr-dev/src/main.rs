//! `zpr-dev` — builds and tests a compatible set of ZPR binaries.
//!
//! See `docs/specs/spec-003-build.md` for the specification this implements.

mod build;
mod config;
mod git;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "zpr-dev",
    version,
    about = "Build and test a compatible set of ZPR binaries"
)]
struct Cli {
    /// Override the workspace directory
    #[arg(long, global = true, value_name = "PATH")]
    workspace: Option<PathBuf>,

    /// Override the zl-zpr-dev-context checkout
    #[arg(long, global = true, value_name = "PATH")]
    context: Option<PathBuf>,

    /// Show additional detail
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Suppress non-error output
    #[arg(short, long, global = true)]
    quiet: bool,

    /// Show intended changes without modifying anything
    #[arg(long, global = true)]
    dry_run: bool,

    /// Overwrite generated files that zpr-dev did not write
    #[arg(long, global = true)]
    force: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Resolve a build set; later stages gate, build and test it (spec-003)
    Build {
        /// Build set to build; default: newest file in build-sets/
        #[arg(long, value_name = "PATH", conflicts_with = "tip")]
        manifest: Option<PathBuf>,

        /// Ignore every ref; use origin/<default_branch> everywhere
        #[arg(long)]
        tip: bool,

        /// Test tiers: none | default | unit | netns | docker | all
        #[arg(long, value_name = "LIST")]
        test: Option<String>,

        /// Build only this repository and its prerequisites
        #[arg(long, value_name = "NAME")]
        repo: Option<String>,

        /// Build directory; default <workspace>/.zpr-build/<name>
        #[arg(long, value_name = "PATH")]
        build_dir: Option<PathBuf>,

        /// Keep worktrees after a successful run
        #[arg(long)]
        keep: bool,

        /// Run only the compatibility gates against the live checkouts
        #[arg(long)]
        gates_only: bool,

        /// Gate 1 disagreements warn instead of failing
        #[arg(long)]
        allow_pin_drift: bool,

        /// Skip the dist tarball
        #[arg(long)]
        no_tarball: bool,

        /// Concurrent scripts on the netns tier, on either route (default 4)
        #[arg(long, value_name = "N")]
        jobs: Option<std::num::NonZeroUsize>,

        /// Record this sentence in the emitted manifest's `notes` (repeatable):
        /// operator context on the run's shortcomings, e.g. why a tier was left out
        #[arg(long, value_name = "TEXT")]
        note: Vec<String>,

        /// Remove the build directory and clear its worktree registrations,
        /// then exit: no ref resolution, no fetch, no gates, no build
        #[arg(
            long,
            conflicts_with_all = [
                "manifest",
                "tip",
                "test",
                "repo",
                "keep",
                "gates_only",
                "allow_pin_drift",
                "no_tarball",
                "jobs",
                "note"
            ]
        )]
        clean: bool,
    },
}

/// The global options, resolved once and handed to `build`.
#[derive(Debug)]
pub struct Ctx {
    /// Directory holding the repository checkouts.
    pub workspace: PathBuf,
    /// The `zl-zpr-dev-context` checkout providing the shared context.
    pub context: PathBuf,
    /// When set, `build` reports its plan and creates, fetches or removes nothing.
    pub dry_run: bool,
    /// When set, `build` removes a build directory left by a previous run
    /// instead of refusing it.
    pub force: bool,
    pub verbose: bool,
    pub quiet: bool,
}

/// Parses arguments, builds the [`Ctx`], and dispatches to the command.
fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    let home = std::env::var("HOME").unwrap_or_default();
    let env_workspace = std::env::var("ZPR_WORKSPACE").ok();
    let workspace = config::resolve_workspace(
        cli.workspace.as_deref(),
        env_workspace.as_deref(),
        Path::new(&home),
    );
    let context = config::resolve_context(cli.context.as_deref(), &workspace);

    let ctx = Ctx {
        workspace,
        context,
        dry_run: cli.dry_run,
        force: cli.force,
        verbose: cli.verbose,
        quiet: cli.quiet,
    };

    match &cli.command {
        Command::Build {
            manifest,
            tip,
            test,
            repo,
            build_dir,
            keep,
            gates_only,
            allow_pin_drift,
            no_tarball,
            jobs,
            note,
            clean,
        } => build::run(
            &ctx,
            &build::BuildArgs {
                manifest: manifest.clone(),
                tip: *tip,
                test: test.clone(),
                repo: repo.clone(),
                build_dir: build_dir.clone(),
                keep: *keep,
                gates_only: *gates_only,
                allow_pin_drift: *allow_pin_drift,
                no_tarball: *no_tarball,
                jobs: *jobs,
                note: note.clone(),
                clean: *clean,
            },
        ),
    }
}

/// Maps the command result to a process exit code: an error that reaches here
/// is a command or configuration failure and exits `2`.
fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// Catches every clap misconfiguration (duplicate short flags, bad global
    /// placement) at test time rather than at first run.
    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    /// `build --jobs N` parses to the tier width (zipline#144), is absent by
    /// default so the tier keeps its default width, and rejects `0` at parse
    /// time — a zero-wide tier is a request to run nothing, which `--test
    /// none` already says honestly.
    #[test]
    fn build_jobs_flag_parses_and_rejects_zero() {
        let cli =
            Cli::try_parse_from(["zpr-dev", "build", "--jobs", "6"]).expect("--jobs 6 parses");
        let Command::Build { jobs, .. } = cli.command;
        assert_eq!(jobs.map(std::num::NonZeroUsize::get), Some(6));
        let cli = Cli::try_parse_from(["zpr-dev", "build"]).expect("build without --jobs parses");
        let Command::Build { jobs, .. } = cli.command;
        assert_eq!(jobs, None);
        assert!(
            Cli::try_parse_from(["zpr-dev", "build", "--jobs", "0"]).is_err(),
            "--jobs 0 must be a parse error"
        );
        // `--clean` is a mode: it conflicts with every build-shaping flag,
        // and --jobs shapes the build.
        assert!(
            Cli::try_parse_from(["zpr-dev", "build", "--clean", "--jobs", "2"]).is_err(),
            "--clean --jobs must conflict"
        );
    }

    /// `--prompt-for-sudo` is retired (zipline#192): the netns tier runs in
    /// unprivileged user namespaces and never needs sudo, so the flag is an
    /// unknown argument rather than a silent no-op.
    #[test]
    fn build_rejects_the_retired_prompt_for_sudo_flag() {
        assert!(Cli::try_parse_from(["zpr-dev", "build", "--prompt-for-sudo"]).is_err());
    }
}
