//! `zpr-dev` — builds and tests the ZPR binaries from this repository.
//!
//! See `docs/specs/spec-003-build.md` for the specification this implements.

mod build;
mod git;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "zpr-dev",
    version,
    about = "Build and test the ZPR binaries from this repository"
)]
struct Cli {
    /// Show additional detail
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Suppress non-error output
    #[arg(short, long, global = true)]
    quiet: bool,

    /// Show intended changes without modifying anything
    #[arg(long, global = true)]
    dry_run: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Build this repository at REF and CoreDNS at coredns.ref, then test (spec-003)
    Build {
        /// Commit of this repository to build: tag, branch or sha
        #[arg(value_name = "REF", default_value = "HEAD")]
        reference: String,

        /// zl-zpr-coredns checkout; default <repo root>/../zl-zpr-coredns
        #[arg(long, value_name = "PATH")]
        coredns: Option<PathBuf>,

        /// Test tiers: none | default | unit | netns | docker | all
        #[arg(long, value_name = "LIST")]
        test: Option<String>,

        /// Build directory; default <repo root>/.zpr-build/<first 12 chars of the sha>
        #[arg(long, value_name = "PATH")]
        build_dir: Option<PathBuf>,

        /// Keep worktrees after a successful run
        #[arg(long)]
        keep: bool,

        /// Skip the dist tarball
        #[arg(long)]
        no_tarball: bool,

        /// Concurrent scripts on the netns tier, on either route (default 4)
        #[arg(long, value_name = "N")]
        jobs: Option<std::num::NonZeroUsize>,

        /// Record this sentence in the build report's `notes` (repeatable):
        /// operator context on the run's shortcomings, e.g. why a tier was left out
        #[arg(long, value_name = "TEXT")]
        note: Vec<String>,

        /// Remove the build directory and clear its worktree registrations,
        /// then exit: no ref resolution, no build
        #[arg(
            long,
            conflicts_with_all = [
                "reference",
                "test",
                "keep",
                "no_tarball",
                "jobs",
                "note",
                "force"
            ]
        )]
        clean: bool,

        /// Remove an existing build directory, and the worktree registrations
        /// a failed run left in it, instead of refusing to build
        #[arg(long)]
        force: bool,
    },
}

/// The global options, resolved once and handed to `build`.
#[derive(Debug)]
pub struct Ctx {
    /// When set, `build` reports its plan and creates, fetches or removes nothing.
    pub dry_run: bool,
    pub verbose: bool,
    pub quiet: bool,
}

/// Parses arguments, builds the [`Ctx`], and dispatches to the command.
fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    let ctx = Ctx {
        dry_run: cli.dry_run,
        verbose: cli.verbose,
        quiet: cli.quiet,
    };

    match &cli.command {
        Command::Build {
            reference,
            coredns,
            test,
            build_dir,
            keep,
            no_tarball,
            jobs,
            note,
            clean,
            force,
        } => build::run(
            &ctx,
            &build::BuildArgs {
                reference: reference.clone(),
                coredns: coredns.clone(),
                test: test.clone(),
                build_dir: build_dir.clone(),
                keep: *keep,
                no_tarball: *no_tarball,
                jobs: *jobs,
                note: note.clone(),
                clean: *clean,
                force: *force,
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
