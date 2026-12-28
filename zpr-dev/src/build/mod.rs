//! The `build` command (spec-003): builds this repository at one commit, and
//! CoreDNS at the commit the root `coredns.ref` file pins, in throwaway
//! worktrees; stages the eleven binaries into `dist/`; runs the test tiers;
//! and writes `dist/zpr-build-report.yaml` describing what was built and
//! what was tested.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use serde::Serialize;

use progress::{Event, Listener, Phase, PhaseOutcome};

pub mod command;
mod dashboard;
pub mod progress;
pub mod recipes;
mod results;
pub mod tiers;
pub mod timings;

/// The repository this tool lives in, as the build report names it.
pub const MONOREPO: &str = "zl-zpr";

/// The one source repository outside this one: CoreDNS with the zpr plugin.
pub const COREDNS: &str = "zl-zpr-coredns";

/// The root file pinning the CoreDNS commit a build uses.
pub const COREDNS_REF_FILE: &str = "coredns.ref";

/// The build report's schema version (spec-003).
const REPORT_VERSION: u32 = 1;

/// The build report's file name inside `dist/`.
const REPORT_FILE: &str = "zpr-build-report.yaml";

/// The tag message body's file name inside `dist/`, written only by a run
/// that proves a known-good commit (zl-zipline#328).
const TAG_MESSAGE_FILE: &str = "tag-message.txt";

/// Parses the text of `coredns.ref`: exactly one line holding a full commit
/// sha — 40 lowercase hex characters — with an optional trailing newline.
/// Anything else is an error naming the file: a short sha, a branch name or
/// an uppercase sha would make the pin ambiguous or host-dependent, so the
/// file is strict rather than forgiving.
pub fn read_coredns_ref(text: &str) -> Result<String> {
    let sha = text.strip_suffix('\n').unwrap_or(text);
    let is_full_sha =
        sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !is_full_sha {
        bail!(
            "{COREDNS_REF_FILE} must hold exactly one line of 40 lowercase hex \
             characters (a full commit sha), found {text:?}"
        );
    }
    Ok(sha.to_string())
}

/// Reads `coredns.ref` from the tree of commit `sha` in `root` — the commit
/// being built, not the working tree, so the pin always matches the source.
/// The blob is read byte for byte (`git cat-file -p`, untrimmed) so that
/// [`read_coredns_ref`] judges exactly what was committed: stray whitespace
/// or blank lines are rejected, never trimmed into shape. A missing file is
/// an error naming it.
fn load_coredns_ref(root: &Path, sha: &str) -> Result<String> {
    let short = &sha[..12.min(sha.len())];
    let bytes = crate::git::git_raw(
        root,
        &["cat-file", "-p", &format!("{sha}:{COREDNS_REF_FILE}")],
    )
    .map_err(|e| {
        anyhow::anyhow!(
            "cannot read {COREDNS_REF_FILE} at {short} in {}: {e}",
            root.display()
        )
    })?;
    let text = String::from_utf8(bytes)
        .map_err(|_| anyhow::anyhow!("{COREDNS_REF_FILE} at {short} is not valid UTF-8"))?;
    read_coredns_ref(&text)
}

/// One repository's resolution: where its source lives, the ref asked for,
/// and the sha it names.
#[derive(Debug, PartialEq)]
pub struct Resolved {
    /// [`MONOREPO`] or [`COREDNS`].
    pub repo: String,
    /// The checkout build worktrees are added from.
    pub source: PathBuf,
    /// What was asked for: `REF` for this repository, `coredns.ref` for
    /// CoreDNS.
    pub reference: String,
    /// The full 40-character commit sha.
    pub sha: String,
}

/// Resolves `reference` in this repository and the `coredns.ref` pin of the
/// commit it names in the CoreDNS checkout. No fetch: resolution sees only
/// what the local repositories already have. Every failure names the
/// repository and what could not be found.
pub fn resolve(root: &Path, reference: &str, coredns: &Path) -> Result<Vec<Resolved>> {
    let sha = crate::git::rev_parse(root, reference)
        .map_err(|e| anyhow::anyhow!("repository {MONOREPO}: {e}"))?;
    let coredns_sha = load_coredns_ref(root, &sha)?;
    if !crate::git::is_repo(coredns) {
        bail!(
            "{COREDNS} is not checked out at {} (clone it there or pass --coredns <path>)",
            coredns.display()
        );
    }
    let commit = crate::git::rev_parse(coredns, &coredns_sha).map_err(|_| {
        anyhow::anyhow!(
            "{COREDNS} at {} does not have commit {coredns_sha} named by \
             {COREDNS_REF_FILE}; fetch it there first",
            coredns.display()
        )
    })?;
    // `rev_parse` peels to a commit, so an annotated tag's object id
    // resolves to a different sha. The pin is defined as a commit sha, and
    // the report records the pin, so anything else is refused rather than
    // recorded under an id that is not the commit built.
    if commit != coredns_sha {
        bail!(
            "{COREDNS_REF_FILE} names {coredns_sha}, which is not a commit in {COREDNS} \
             (it peels to {commit}); pin the commit sha"
        );
    }
    Ok(vec![
        Resolved {
            repo: MONOREPO.to_string(),
            source: root.to_path_buf(),
            reference: reference.to_string(),
            sha,
        },
        Resolved {
            repo: COREDNS.to_string(),
            source: coredns.to_path_buf(),
            reference: COREDNS_REF_FILE.to_string(),
            sha: coredns_sha,
        },
    ])
}

/// The build name: the first 12 characters of this repository's resolved
/// sha. Names the default build directory and the tarball.
fn build_name(sha: &str) -> String {
    sha.chars().take(12).collect()
}

/// The build directory: `--build-dir` verbatim when given, otherwise
/// `<repo root>/.zpr-build/<name>`.
fn build_dir_for(build_dir: Option<&Path>, root: &Path, name: &str) -> PathBuf {
    build_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join(".zpr-build").join(name))
}

/// Everything `zpr-dev build` takes from the command line, threaded as one
/// struct so the dispatch arm in `main.rs` stays a single call.
#[derive(Debug)]
pub struct BuildArgs {
    /// `REF`: the commit of this repository to build.
    pub reference: String,
    /// `--coredns <path>`; `None` means `<repo root>/../zl-zpr-coredns`.
    pub coredns: Option<PathBuf>,
    pub test: Option<String>,
    pub build_dir: Option<PathBuf>,
    pub keep: bool,
    pub no_tarball: bool,
    /// `--jobs <N>`: how many scripts the netns tier runs at once, on
    /// either route (zipline#144, zipline#192). `None` keeps
    /// [`tiers::NETNS_JOBS`]. `NonZeroUsize` because clap already rejected
    /// `0` at parse time.
    pub jobs: Option<std::num::NonZeroUsize>,
    /// `--note <text>`, repeatable: operator sentences appended verbatim to
    /// the build report's `notes` after the generated ones (zipline#87).
    pub note: Vec<String>,
    /// `--clean`: remove the build directory and clear its worktree
    /// registrations, then exit — a mode, not a modifier (zipline#71). It
    /// resolves nothing, so it works on a checkout too broken to resolve.
    pub clean: bool,
    /// `--force`: remove a build directory left by a previous run instead
    /// of refusing it.
    pub force: bool,
    /// `--exciting`: show the real build as a live dashboard (spec-003 §6)
    /// when stdout is a terminal. clap has already refused it with
    /// `--clean`, `--quiet` and `--dry-run`.
    pub exciting: bool,
}

/// The repository containing the current directory, from
/// `git rev-parse --show-toplevel`.
fn repo_root() -> Result<PathBuf> {
    let cwd = std::env::current_dir()?;
    let top = crate::git::git(&cwd, &["rev-parse", "--show-toplevel"]).map_err(|e| {
        anyhow::anyhow!("zpr-dev build must run inside the {MONOREPO} repository: {e}")
    })?;
    Ok(PathBuf::from(top))
}

/// Creates the build directory `<dir>` with `logs/` and `dist/` inside. A
/// directory left over from a previous run is refused naming the path and
/// `--force` (approved decision on zipline#60: reuse of half-built state is
/// how silent staleness gets shipped); `force` removes it entirely,
/// unregisters any worktree a failed run retained in it from `sources`, and
/// recreates it fresh.
fn prepare_build_dir(dir: &Path, force: bool, sources: &[&Path]) -> Result<()> {
    if dir.exists() {
        if !force {
            bail!(
                "build directory {} already exists from a previous run; \
                 rerun with --force to remove and rebuild it",
                dir.display()
            );
        }
        std::fs::remove_dir_all(dir)
            .map_err(|e| anyhow::anyhow!("cannot remove {}: {e}", dir.display()))?;
        prune_worktree_registrations(sources);
    }
    for sub in ["logs", "dist"] {
        std::fs::create_dir_all(dir.join(sub))
            .map_err(|e| anyhow::anyhow!("cannot create {}/{sub}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Runs `git worktree prune` in every source repository that exists. A build
/// worktree must be *unregistered* from its source repository, not just
/// deleted: a raw removal leaves the registration behind, and the next
/// `git worktree add` fails with git's "missing but already registered
/// worktree" (Codex review on PR #8). Prune drops exactly the registrations
/// whose worktree directory is missing and never touches a live worktree, so
/// it is safe to run unconditionally — but for the same reason it only helps
/// *after* the directories are gone. Callers that delete a build tree must
/// call this after the deletion, not before (Codex review on PR #16).
fn prune_worktree_registrations(sources: &[&Path]) {
    for repo in sources {
        if crate::git::is_repo(repo) {
            let _ = crate::git::git(repo, &["worktree", "prune"]);
        }
    }
}

/// Verifies that every expected binary exists in `dist/` and is executable
/// (task B3 step 4). All missing or non-executable names are collected into
/// one error, so a run with two broken recipes reports both, not the first.
fn verify_dist(dist: &Path, expected: &[&str]) -> Result<()> {
    let mut problems: Vec<String> = Vec::new();
    for name in expected {
        let path = dist.join(name);
        if !path.is_file() {
            problems.push(format!("{name}: missing from {}", dist.display()));
            continue;
        }
        // The mode check: a staged file none of the executable bits reach is
        // a build product that cannot run — catching it here beats a cryptic
        // tier failure later.
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path)
                .map_err(|e| anyhow::anyhow!("cannot stat {}: {e}", path.display()))?
                .permissions(),
        );
        if mode & 0o111 == 0 {
            problems.push(format!("{name}: present but not executable"));
        }
    }
    if !problems.is_empty() {
        bail!("dist/ verification failed:\n  {}", problems.join("\n  "));
    }
    Ok(())
}

/// The `build` command (spec-003): resolve, then either report the plan
/// (`--dry-run`) or build, test and write the report.
pub fn run(ctx: &crate::Ctx, args: &BuildArgs) -> Result<std::process::ExitCode> {
    let root = repo_root()?;
    let coredns = args
        .coredns
        .clone()
        .unwrap_or_else(|| root.join("..").join(COREDNS));

    // `--clean` is a mode, not a modifier (zipline#71): it runs before the
    // tier-selection parse and resolves no refs — it must work on a
    // checkout too broken to resolve, which is when it is needed.
    if args.clean {
        return run_clean(ctx, args, &root, &coredns);
    }

    // Decided up front, so the warning that the dashboard cannot be shown
    // comes before anything the run prints.
    let exciting = exciting_on_a_terminal(args.exciting);

    // The tier selection is parsed up front so an unknown name is a usage
    // error (exit 2 through the Err path) before anything touches the
    // filesystem.
    let selection = tiers::Selection::parse(args.test.as_deref())?;

    // A resolution failure is a gate-style finding — the build cannot be
    // assembled on this machine — so it exits 1, not 2 (spec-003).
    let resolved = match resolve(&root, &args.reference, &coredns) {
        Ok(resolved) => resolved,
        Err(error) => {
            eprintln!("error: {error:#}");
            return Ok(std::process::ExitCode::from(1));
        }
    };
    let name = build_name(&resolved[0].sha);
    let build_dir = build_dir_for(args.build_dir.as_deref(), &root, &name);

    if ctx.dry_run {
        // The report a real run would write: built here so the shape is
        // exercised end to end, printed under --verbose, never written.
        // It carries what the run already knows: the request and the
        // operator's notes. The generated notes and tests_skipped need tier
        // results a dry run does not have (PR #22 Codex P2).
        let mut report = new_report(&name, &args.reference, &resolved);
        report.resolved.tests_requested = selection.requested().to_string();
        report.resolved.notes = args.note.clone();
        report_dry_run(ctx, &name, &resolved, &build_dir, &args.note, &selection);
        if ctx.verbose && !ctx.quiet {
            println!();
            println!("build report (would be written on a real run):");
            print!("{}", report_yaml(&report)?);
        }
        return Ok(std::process::ExitCode::SUCCESS);
    }

    prepare_build_dir(&build_dir, args.force, &[&root, &coredns])?;

    // The probe-gated tiers' prerequisite probes (task B5), resolved before
    // any building: an explicitly requested tier that cannot run is a
    // gate-style finding — this machine cannot run what was asked — so the
    // run writes its report and exits 1 before fifteen minutes of cargo, not
    // after (approved Q1 on zipline#62). A default-selected tier's failure
    // becomes its skip reason.
    let gates = if ["proof", "netns", "docker"]
        .iter()
        .any(|tier| selection.contains(tier))
    {
        gate_tiers(&selection, &tiers::Probes::gather(false))
    } else {
        TierGates::default()
    };

    let timings_path = timings::timings_path(&root);
    // Every line printed so far (the gate refusals above) went out before
    // the dashboard takes the terminal; from here on the run reports only
    // through its listener, so the dashboard replays all of it once the
    // terminal is restored, and an `Err` reaches `main` after that.
    let build = |listener: &dyn Listener| {
        execute_build(&BuildInputs {
            name: &name,
            reference: &args.reference,
            resolved: &resolved,
            build_dir: &build_dir,
            recipes: recipes::RECIPES,
            keep: args.keep,
            listener,
            no_tarball: args.no_tarball,
            selection: &selection,
            netns_runner: gates.netns_runner,
            proof_skip: gates.proof_skip,
            docker_skip: gates.docker_skip,
            valkey: gates.valkey,
            refused: gates.refused,
            verbose: ctx.verbose,
            jobs: args.jobs,
            notes: &args.note,
            timings: Some(&timings_path),
        })
    };
    let ok = if exciting {
        let selected = std::iter::once(Phase::Build)
            .chain(
                tiers::known()
                    .iter()
                    .filter(|tier| selection.contains(tier))
                    .filter_map(|tier| Phase::of_tier(tier)),
            )
            .collect();
        dashboard::run::run_with_dashboard(
            dashboard::state::Header {
                reference: args.reference.clone(),
                short_sha: name.clone(),
            },
            selected,
            timings::load(&timings_path),
            build,
        )?
    } else {
        build(&progress::PlainListener::new(ctx.quiet))?
    };
    Ok(if ok {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(1)
    })
}

/// Whether `--exciting` (`requested`) can show the dashboard: only when
/// stdout is a terminal. Otherwise it says so on stderr, and the run prints
/// plainly — stdout is then exactly what a plain run prints.
fn exciting_on_a_terminal(requested: bool) -> bool {
    use std::io::IsTerminal;
    if requested && !std::io::stdout().is_terminal() {
        eprintln!("warning: --exciting needs a terminal on stdout; showing plain output");
        return false;
    }
    requested
}

/// What the tiers' prerequisite probes decided for one run, before anything
/// is built. Empty (the default) when no probe-gated tier is selected.
#[derive(Default)]
struct TierGates {
    /// The netns route, as [`BuildInputs::netns_runner`] takes it.
    netns_runner: Option<Result<tiers::NetnsRunner, String>>,
    /// The proof tier's skip reason, as [`BuildInputs::proof_skip`].
    proof_skip: Option<String>,
    /// The docker tier's skip reason, as [`BuildInputs::docker_skip`].
    docker_skip: Option<String>,
    /// Where the probe found `valkey-server`.
    valkey: Option<PathBuf>,
    /// Explicitly requested tiers that cannot run, as
    /// [`BuildInputs::refused`].
    refused: BTreeMap<String, Tier>,
}

/// Applies the proof, netns and docker gates to `probes` under the approved Q1
/// policy (zipline#62): a default-selected tier that cannot run becomes a
/// skip reason; an explicitly requested one is refused — printed as an
/// error and recorded `skipped` with the error text, so the report still
/// says why. Pure: the probes are injected.
fn gate_tiers(selection: &tiers::Selection, probes: &tiers::Probes) -> TierGates {
    let mut gates = TierGates {
        valkey: probes.valkey_server.clone(),
        ..TierGates::default()
    };
    let refuse = |refused: &mut BTreeMap<String, Tier>, tier: &str, error: anyhow::Error| {
        eprintln!("error: {error:#}");
        refused.insert(tier.to_string(), Tier::skipped(&error.to_string()));
    };
    if selection.contains("proof") {
        match tiers::check_gate(
            "proof",
            tiers::proof_gate(probes),
            selection.is_explicit("proof"),
        ) {
            Ok(reason) => gates.proof_skip = reason,
            Err(error) => refuse(&mut gates.refused, "proof", error),
        }
    }
    if selection.contains("netns") {
        match tiers::check_gate(
            "netns",
            tiers::netns_gate(probes),
            selection.is_explicit("netns"),
        ) {
            Ok(_) => gates.netns_runner = Some(tiers::select_netns_runner(probes)),
            Err(error) => refuse(&mut gates.refused, "netns", error),
        }
    }
    if selection.contains("docker") {
        match tiers::check_gate(
            "docker",
            tiers::docker_gate(probes),
            selection.is_explicit("docker"),
        ) {
            Ok(reason) => gates.docker_skip = reason,
            Err(error) => refuse(&mut gates.refused, "docker", error),
        }
    }
    gates
}

/// The `build --clean` path (zipline#71): removes the build directory and
/// clears its worktree registrations, then exits. With `--build-dir` it
/// cleans that directory; without it, the whole `<repo root>/.zpr-build`
/// tree. Then `git worktree prune` runs in this repository and the CoreDNS
/// checkout, which is what catches registrations whose directories a person
/// already deleted. No ref resolution, no build. Exit 0 even when there was
/// nothing to clean. Under `--dry-run` the same report prints and nothing is
/// removed (a dry run writes nothing).
fn run_clean(
    ctx: &crate::Ctx,
    args: &BuildArgs,
    root: &Path,
    coredns: &Path,
) -> Result<std::process::ExitCode> {
    let target = args
        .build_dir
        .clone()
        .unwrap_or_else(|| root.join(".zpr-build"));
    let exists = target.exists();
    let sources = [root, coredns];

    if ctx.dry_run {
        if !ctx.quiet {
            if exists {
                println!("clean (dry-run): would remove {}", target.display());
            } else {
                println!("clean (dry-run): nothing to clean");
            }
            println!(
                "clean (dry-run): would prune worktree registrations in {MONOREPO} and {COREDNS}"
            );
            println!("dry-run: nothing was removed");
        }
        return Ok(std::process::ExitCode::SUCCESS);
    }

    // Remove the tree first, then prune: `git worktree prune` drops exactly
    // the registrations whose directory is missing, so a prune that runs
    // before the deletion clears nothing (Codex review on PR #16).
    if exists {
        std::fs::remove_dir_all(&target)
            .map_err(|e| anyhow::anyhow!("cannot remove {}: {e}", target.display()))?;
        if !ctx.quiet {
            println!("clean: removed {}", target.display());
        }
    } else if !ctx.quiet {
        println!("clean: nothing to clean");
    }
    // The prune also runs when there was nothing to delete: the zipline#71
    // case is exactly `rm -rf` ahead of the tool, which leaves registrations
    // with no directory behind them.
    prune_worktree_registrations(&sources);
    if !ctx.quiet {
        println!("clean: pruned worktree registrations in {MONOREPO} and {COREDNS}");
    }
    Ok(std::process::ExitCode::SUCCESS)
}

/// Prints the `--dry-run` plan: both resolved shas, the planned tiers with
/// their probe results, and where `dist/` would be. Creates nothing.
fn report_dry_run(
    ctx: &crate::Ctx,
    name: &str,
    resolved: &[Resolved],
    build_dir: &Path,
    notes: &[String],
    selection: &tiers::Selection,
) {
    if ctx.quiet {
        return;
    }
    println!("build {name} (dry-run)");
    println!();
    println!("resolved refs:");
    let width = resolved.iter().map(|r| r.repo.len()).max().unwrap_or(0);
    for entry in resolved {
        println!(
            "  {:width$}  {} -> {}",
            entry.repo, entry.reference, entry.sha
        );
    }
    println!();

    println!("tiers (planned):");
    let probes = tiers::Probes::gather(true);
    for (tier, gate) in [
        ("unit", tiers::TierGate::Run),
        ("proof", tiers::proof_gate(&probes)),
        ("netns", tiers::netns_gate(&probes)),
        ("docker", tiers::docker_gate(&probes)),
    ] {
        let request = if selection.contains(tier) {
            "would run".to_string()
        } else {
            format!("not requested (--test {tier})")
        };
        // The netns line names the selected route, which a bare `Run` gate
        // cannot: the docker fallback also gates to `Run` (zipline#93).
        if tier == "netns" {
            let text = tiers::netns_dry_run_text(&probes);
            println!("  {tier:7} {request}; {text}");
            continue;
        }
        match gate {
            tiers::TierGate::Run => println!("  {tier:7} {request}; prerequisites present"),
            tiers::TierGate::Skip(reason) => println!("  {tier:7} {request}; {reason}"),
        }
    }
    println!();

    println!("dist: {}", build_dir.join("dist").display());
    // The operator's --note lines as the report would carry them; the
    // generated notes need tier results, which a dry run does not have.
    for note in notes {
        println!("note: {note}");
    }
    println!("dry-run: nothing was created, and nothing was fetched");
}

// ---------------------------------------------------------------------------
// The build report (spec-003)
// ---------------------------------------------------------------------------

/// The build report, `dist/zpr-build-report.yaml`: which commits were built,
/// and the diagnostic `resolved:` block recording the toolchain, the staged
/// binaries and what was (and was not) tested (spec-003).
#[derive(Debug, Serialize)]
pub struct BuildReport {
    pub version: u32,
    /// The build name: the first 12 characters of this repository's sha.
    pub name: String,
    /// Repository name → 40-character sha: [`MONOREPO`] and [`COREDNS`].
    pub repositories: BTreeMap<String, String>,
    pub resolved: ResolvedBlock,
}

/// The report's `resolved:` diagnostic block. Every field a later stage
/// populates is optional or defaulted, so a dry run can preview the shape
/// with honest emptiness.
#[derive(Debug, Default, Serialize)]
pub struct ResolvedBlock {
    pub built_at: String,
    /// `REF` as given on the command line (`HEAD` by default).
    pub requested_ref: String,
    /// The os and arch of the machine that built.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub host: BTreeMap<String, String>,
    /// Per repository, the version line of each tool that built it, taken
    /// in the directory where the build ran it (zl-zipline#346): recorded
    /// because reproducible *inputs* are guaranteed and byte-identical
    /// binaries are not — the toolchain is what varied.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub toolchains: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub binaries: Vec<Binary>,
    /// The literal `--test` value (`default` when absent): what was asked
    /// for, so a build tested on `unit` alone says so (zipline#87).
    pub tests_requested: String,
    /// Every known tier that did not execute, with the reason — whether it
    /// was left out of the selection, probe-skipped, or never reached
    /// because the build failed. Absent means every tier ran (zipline#87).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tests_skipped: BTreeMap<String, String>,
    /// Plain sentences naming each shortcoming of the run, generated first
    /// and the operator's `--note` text last. Absent means a clean, full
    /// run. This is the block a human reads first (zipline#87).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tiers: BTreeMap<String, Tier>,
}
/// One staged binary's identity, recorded by B3 (spec-003). The digest is
/// for *comparison* between builds, never a reproducibility claim.
#[derive(Debug, Serialize)]
pub struct Binary {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
    pub from: String,
    /// The first line `--version` printed, raw (zl-zipline#328): its
    /// `git describe` suffix answers "what am I running". Only binaries
    /// marked [`recipes::Staged::version`] are asked; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// One tier's outcome. A skipped tier always carries its reason. The
/// `repos` breakdown records each repository's result (approved Q3 on
/// zipline#61), skip-serialized when empty so the #59/#60 shape is
/// unchanged for tiers that carry no breakdown.
#[derive(Debug, Clone, Serialize)]
pub struct Tier {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Repository → `passed`, `failed at ...`, or `skipped: ...`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub repos: BTreeMap<String, String>,
    /// netns only: how the tier was privileged — `userns` (host route,
    /// unprivileged user namespace) or `container` (docker fallback)
    /// (zipline#192). Absent for skipped tiers and for every other tier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privilege: Option<tiers::Privilege>,
}

impl Tier {
    /// The report record of one executed tier: overall status from the
    /// sweep (`failed` when any repository failed; skips do not fail it)
    /// and the per-repository breakdown, verbatim.
    pub fn from_outcome(outcome: &tiers::TierOutcome) -> Tier {
        Tier {
            status: if outcome.passed { "passed" } else { "failed" }.to_string(),
            reason: None,
            repos: outcome.repos.clone(),
            privilege: None,
        }
    }

    /// Attaches the netns tier's privilege (zipline#192): `userns` or
    /// `container`. Builder-style so the docker/unit call sites stay
    /// untouched — only the netns run path claims one.
    pub fn with_privilege(mut self, privilege: tiers::Privilege) -> Tier {
        self.privilege = Some(privilege);
        self
    }

    /// The report record of a tier that did not run, with why: a failed
    /// prerequisite probe or a missing route. Always
    /// recorded — a skipped tier must be visible in the report and never
    /// presented as coverage (spec-003; zipline#62).
    pub fn skipped(reason: &str) -> Tier {
        Tier::without_results("skipped", reason)
    }

    /// The report record of a tier that failed before anything in it ran,
    /// with why: its plan could not be made.
    pub fn failed(reason: &str) -> Tier {
        Tier::without_results("failed", reason)
    }

    /// A tier of which nothing ran: its status and the reason.
    fn without_results(status: &str, reason: &str) -> Tier {
        Tier {
            status: status.to_string(),
            reason: Some(reason.to_string()),
            repos: BTreeMap::new(),
            privilege: None,
        }
    }
}

/// What the run did *not* cover (zipline#87): the `tests_skipped` map and the
/// `notes` list of the build report's `resolved:` block.
#[derive(Debug, Default, PartialEq)]
pub struct Coverage {
    /// Tier → reason, for every known tier that did not execute.
    pub skipped: BTreeMap<String, String>,
    /// Human sentences, generated in tier order then operator text verbatim.
    pub notes: Vec<String>,
}

/// Summarizes a run's coverage gaps for the build report (zipline#87).
/// Pure: it reads the selection, the tier results as they will be written,
/// whether the build failed before any tier could run, the netns
/// container-route note, and the operator's `--note` text. A known tier is *skipped*
/// when it has no result (not selected, or build failed) or a `skipped`
/// result (probe or repository-missing skip, whose reason is reused so the
/// two records can never disagree). A tier that ran and failed is not
/// skipped — it ran — but it is a shortcoming the notes name.
pub fn coverage_summary(
    selection: &tiers::Selection,
    tier_results: &BTreeMap<String, Tier>,
    build_failed: bool,
    netns_container_note: Option<&str>,
    operator_notes: &[String],
) -> Coverage {
    let requested = selection.requested();
    let mut coverage = Coverage::default();

    // Not-run tiers first, in run order, so the notes read unit → netns →
    // docker whatever the map's own ordering.
    let mut not_run: Vec<(&str, String)> = Vec::new();
    for tier in tiers::known() {
        let reason = match tier_results.get(*tier) {
            Some(result) if result.status == "skipped" => result
                .reason
                .clone()
                .unwrap_or_else(|| "skipped".to_string()),
            Some(_) => continue, // ran: passed or failed
            None if !selection.contains(tier) => format!("not selected (--test {requested})"),
            None if build_failed => "not run: build failed".to_string(),
            // Selected, build succeeded, yet no result: the run stopped
            // before this tier for a reason the caller did not record.
            None => "not run".to_string(),
        };
        coverage.skipped.insert(tier.to_string(), reason.clone());
        not_run.push((tier, reason));
    }

    // `--test none` is one fact, not three enumerated absences.
    if selection.is_empty() {
        coverage
            .notes
            .push(format!("no tests ran (--test {requested})"));
    } else {
        for (tier, reason) in &not_run {
            coverage
                .notes
                .push(format!("{} did NOT run: {reason}", tiers::label(tier)));
        }
    }

    for tier in tiers::known() {
        if tier_results
            .get(*tier)
            .is_some_and(|result| result.status == "failed")
        {
            coverage.notes.push(format!(
                "{} FAILED; see tiers.{tier}.repos",
                tiers::label(tier)
            ));
        }
    }

    // The netns docker-fallback note (zipline#93): present iff the
    // container route actually ran, after the tier-status lines and before
    // the operator notes — it is generated provenance, not
    // operator commentary.
    if let Some(note) = netns_container_note {
        coverage.notes.push(note.to_string());
    }

    coverage.notes.extend(operator_notes.iter().cloned());
    coverage
}

/// Builds the report for a resolution: the build name, both resolved shas,
/// and the `resolved:` block shape that the build and the tiers fill in —
/// honestly empty until they do, so nothing pretends a build or a tier ran.
pub fn new_report(name: &str, reference: &str, resolved: &[Resolved]) -> BuildReport {
    BuildReport {
        version: REPORT_VERSION,
        name: name.to_string(),
        repositories: resolved
            .iter()
            .map(|entry| (entry.repo.clone(), entry.sha.clone()))
            .collect(),
        resolved: ResolvedBlock {
            built_at: utc_now(),
            requested_ref: reference.to_string(),
            ..ResolvedBlock::default()
        },
    }
}

/// Serializes the report as the YAML that lands in
/// `dist/zpr-build-report.yaml`.
pub fn report_yaml(report: &BuildReport) -> Result<String> {
    Ok(serde_yaml_ng::to_string(report)?)
}

// ---------------------------------------------------------------------------
// The real build (spec-003)
// ---------------------------------------------------------------------------

/// Everything `execute_build` needs, gathered by `run()`: the resolution,
/// where to build, which recipes to use (the fixture recipes in tests, the
/// production table otherwise), and what the tiers and report need.
#[derive(Clone)]
struct BuildInputs<'a> {
    /// The build name: the first 12 characters of this repository's sha.
    /// Names the tarball.
    name: &'a str,
    /// `REF` as given, recorded in the report.
    reference: &'a str,
    resolved: &'a [Resolved],
    build_dir: &'a Path,
    recipes: &'a [recipes::Recipe],
    keep: bool,
    /// Where the run's progress goes: phases, steps, output lines and the
    /// messages a person reads (the plain output in a normal run).
    listener: &'a dyn Listener,
    no_tarball: bool,
    /// Which test tiers to run after a successful build (task B4).
    selection: &'a tiers::Selection,
    /// Which route the netns tier takes (zipline#92): `None` when the tier is not
    /// selected. `Some(Ok(Host))` runs on the host and
    /// `Some(Ok(Container { .. }))` through `make docker-test`; the
    /// report's `privilege` is derived from the route.
    /// `Some(Err(reason))` is a skip with the selector's two-route reason.
    /// An *explicit* request already errored in `run()` through
    /// `check_gate`, so an `Err` here is always a plain skip.
    netns_runner: Option<Result<tiers::NetnsRunner, String>>,
    /// When set, the proof tier's prerequisite probe failed and the tier is
    /// recorded `skipped` with this reason, as `docker_skip` is.
    proof_skip: Option<String>,
    /// When set, the docker tier's prerequisite probe failed and the tier is
    /// recorded `skipped` with this reason (task B5; approved Q1 on
    /// zipline#62 — an *explicit* probe failure errors in `run()` before
    /// this struct is built, so a reason here is always a plain skip).
    docker_skip: Option<String>,
    /// Where the netns probe found `valkey-server`; `None` whenever the
    /// netns tier is skipped or unselected.
    valkey: Option<PathBuf>,
    /// Explicitly requested tiers whose probe failed in `run()`, each
    /// recorded `skipped` with the refusal's text. When any is present,
    /// nothing is built: the report is written and the run fails (exit 1).
    refused: BTreeMap<String, Tier>,
    /// `--verbose`: the netns scripts get `ZPR_TEST_VERBOSE=1`.
    verbose: bool,
    /// The operator's `--jobs` override for the netns tier's width, on
    /// either route (zipline#144); `None` keeps the default.
    jobs: Option<std::num::NonZeroUsize>,
    /// The operator's `--note` text, appended verbatim to the report's
    /// `notes` after the generated lines (zipline#87).
    notes: &'a [String],
    /// Where the timing history is read from and saved to
    /// (`<repo root>/.zpr-build/timings.yaml`); `None` leaves it untouched,
    /// for the tests that are not about it.
    timings: Option<&'a Path>,
}

/// How many repository builds may run at once (zipline#144). Bounded to 2:
/// each recipe is itself a parallel `cargo build` that can saturate a small
/// host, so the win is overlapping one build's serial tail (link steps,
/// single-crate stretches) with the next build's start — not stacking five
/// full cargo invocations. Worktrees and target dirs are disjoint, and
/// staging writes distinct file names into `dist/`, so two builds cannot
/// collide.
const REPO_BUILD_JOBS: usize = 2;

/// The claim-next-recipe state for [`run_recipes`]'s workers: which table
/// index is next, and whether a failure has stopped further claims. The two
/// live under ONE mutex so that checking `stop` and reserving the next index
/// are a single atomic decision — with a separate `AtomicBool` and
/// `AtomicUsize` a worker could observe `stop == false`, be descheduled, and
/// claim after another worker recorded a failure (PR #44 Codex P2), starting
/// a full build after the run was already dead.
struct RecipeClaims {
    /// `(next index to claim, stop claiming)` — one lock, one decision.
    state: std::sync::Mutex<(usize, bool)>,
    /// One past the last claimable index; claims at or past it return `None`.
    len: usize,
}

impl RecipeClaims {
    /// Claim state over a recipe table of `len` entries, nothing claimed yet.
    fn new(len: usize) -> Self {
        Self {
            state: std::sync::Mutex::new((0, false)),
            len,
        }
    }

    /// Claims the next recipe index in table order, or `None` when the table
    /// is exhausted **or a failure has been recorded** — checked under the
    /// same lock that reserves the index, so no claim can interleave with a
    /// concurrent [`stop`](Self::stop).
    fn claim(&self) -> Option<usize> {
        let mut state = self.state.lock().expect("a recipe worker panicked");
        let (next, stop) = *state;
        if stop || next >= self.len {
            return None;
        }
        state.0 = next + 1;
        Some(next)
    }

    /// Records a failure: every subsequent [`claim`](Self::claim) returns
    /// `None`. Builds already claimed run to completion so their logs are
    /// whole.
    fn stop(&self) {
        self.state.lock().expect("a recipe worker panicked").1 = true;
    }
}

/// Builds every worktree's recipe, up to `jobs` at a time, claiming recipes
/// in table order — the same claim-next-work pattern the netns tier uses
/// (zipline#144). A failure stops further claims (later repositories may
/// need the failed one's output; a half-built set must not look built);
/// builds already in flight run to completion so their logs are whole.
/// Returns the first failure in table order, `None` when every recipe built
/// and staged. Progress goes to `listener`.
fn run_recipes(
    worktrees: &[(&recipes::Recipe, PathBuf)],
    dist: &Path,
    logs: &Path,
    listener: &dyn Listener,
    jobs: usize,
) -> Option<String> {
    use std::sync::Mutex;

    let claims = RecipeClaims::new(worktrees.len());
    let failures: Mutex<Vec<(usize, String)>> = Mutex::new(Vec::new());
    let workers = jobs.clamp(1, worktrees.len().max(1));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                // `claim` checks the stop flag and reserves the index under
                // one lock, so a worker can never claim a recipe after
                // another worker recorded a failure (PR #44 Codex P2).
                while let Some(index) = claims.claim() {
                    let (recipe, worktree) = &worktrees[index];
                    listener.say(format!("building {}...", recipe.repo));
                    let result = recipe
                        .steps
                        .iter()
                        .try_for_each(|step| {
                            recipes::run_step(recipe.repo, step, worktree, logs, listener)
                        })
                        .and_then(|()| recipes::stage_into(recipe, worktree, dist));
                    if let Err(error) = result {
                        listener.error(&error);
                        claims.stop();
                        failures
                            .lock()
                            .expect("a recipe worker panicked while recording a failure")
                            .push((index, error.to_string()));
                    }
                }
            });
        }
    });
    let mut failures = failures
        .into_inner()
        .expect("a recipe worker panicked while recording a failure");
    // The FIRST failure in table order, deterministic however the in-flight
    // builds finished.
    failures.sort_by_key(|(index, _)| *index);
    failures.into_iter().next().map(|(_, error)| error)
}

/// Worktrees, recipes, staging, verification, the test tiers, the build
/// report and the tarball. Returns `Ok(true)` on success and `Ok(false)` on
/// a build or tier failure — which is a gate-style exit 1, not a command
/// error — and `Err` only for failures outside the build itself (unwritable
/// build directory, a worktree that cannot be created).
///
/// Ordering invariants (spec-003):
/// - the report is written **even when a recipe fails**, with the failure
///   recorded — the most interesting build to reproduce is the broken one;
/// - worktrees are pruned on success (unless `keep`) and left in place on a
///   build or tier failure, because they are what a person debugs with.
///   `dist/` always survives.
///
/// A [`timings::TimingsRecorder`] watches the run alongside
/// `inputs.listener`; with `inputs.timings` set it starts from the history
/// there and saves the updated history back after the run, whatever its
/// outcome (only passed work is recorded). A history that cannot be read is
/// no history; one that cannot be written is a warning on stderr, never a
/// failed build.
///
/// A run that returns `Ok` closes with where `dist/` is and, under
/// `--test none`, that no tests ran. Whatever the outcome, the last event
/// sent to `inputs.listener` is `Done`, `ok` only on `Ok(true)`.
fn execute_build(inputs: &BuildInputs) -> Result<bool> {
    let listener = inputs.listener;
    let recorder = timings::TimingsRecorder::new(inputs.timings.and_then(timings::load));
    let result = build_and_test(&BuildInputs {
        listener: &progress::FanOut(vec![listener, &recorder]),
        ..inputs.clone()
    });
    if result.is_ok() {
        listener.say(format!("dist: {}", inputs.build_dir.join("dist").display()));
        // A tier that did not run is stated, never silently absent — a green
        // silence must not overstate coverage (spec-003).
        if inputs.selection.is_empty() {
            listener.say("tests: none run (--test none)");
        }
    }
    if let Some(path) = inputs.timings
        && let Err(error) = timings::save(path, &recorder.into_timings())
    {
        listener.event(Event::Message(
            progress::Level::Err,
            format!("warning: cannot write {}: {error:#}", path.display()),
        ));
    }
    listener.event(Event::Done {
        ok: matches!(result, Ok(true)),
    });
    result
}

/// Reports `tier` as skipped by its probe, in the output and as `phase`'s
/// outcome, and returns the entry that records it with the same `reason`.
fn skip_tier(listener: &dyn Listener, tier: &str, phase: Phase, reason: &str) -> Tier {
    listener.say(format!("{tier} tier: skipped ({reason})"));
    listener.event(Event::PhaseFinished(
        phase,
        PhaseOutcome::Skipped(reason.to_string()),
    ));
    Tier::skipped(reason)
}

/// The body of [`execute_build`], everything but the closing `Done` event.
/// Reports each phase to `inputs.listener`: `PhaseStarted`/`PhaseFinished`
/// around the recipe builds and around each tier that runs; a tier skipped
/// by its probe, or refused, gets only `PhaseFinished(.., Skipped(reason))`
/// with the reason the report records; a tier not reached because the
/// build failed gets nothing.
fn build_and_test(inputs: &BuildInputs) -> Result<bool> {
    let listener = inputs.listener;
    let dist = inputs.build_dir.join("dist");
    let logs = inputs.build_dir.join("logs");
    let src = inputs.build_dir.join("src");

    // -- an explicitly requested tier cannot run: report and stop ------------
    // Building first would spend the whole build on a run already known to
    // fail; skipping the report would leave no record of why (spec-003).
    if !inputs.refused.is_empty() {
        // Every other selected tier is recorded with why it did not run,
        // so the report never leaves a bare "not run" to inference.
        let refused: Vec<&str> = inputs.refused.keys().map(String::as_str).collect();
        let mut tier_results = inputs.refused.clone();
        for tier in tiers::known() {
            if inputs.selection.contains(tier) && !tier_results.contains_key(*tier) {
                let reason = format!("not run: requested tier {} cannot run", refused.join(", "));
                tier_results.insert(tier.to_string(), Tier::skipped(&reason));
            }
        }
        for tier in tiers::known() {
            if let (Some(phase), Some(result)) = (Phase::of_tier(tier), tier_results.get(*tier)) {
                let reason = result.reason.clone().unwrap_or_default();
                listener.event(Event::PhaseFinished(phase, PhaseOutcome::Skipped(reason)));
            }
        }
        write_report(inputs, &dist, &[], Vec::new(), tier_results, false, None)?;
        for line in tier_failure_lines(&refused, &inputs.refused) {
            listener.say(line);
        }
        return Ok(false);
    }
    std::fs::create_dir_all(&src)?;
    listener.event(Event::PhaseStarted(Phase::Build));

    // -- worktrees: one per resolved repository that has a recipe ------------
    // (sources come from `git worktree add --detach`; the live checkouts are
    // never modified). A resolved repository without a recipe is stated and
    // skipped, not silently dropped. `sources` pairs each worktree with the
    // checkout it was added from, for its removal.
    let mut worktrees: Vec<(&recipes::Recipe, PathBuf)> = Vec::new();
    let mut sources: Vec<&Path> = Vec::new();
    for entry in inputs.resolved {
        let Some(recipe) = inputs
            .recipes
            .iter()
            .find(|recipe| recipe.repo == entry.repo)
        else {
            listener.say(format!("{}: no build recipe, skipped", entry.repo));
            continue;
        };
        let dest = src.join(&entry.repo);
        if let Err(error) = crate::git::worktree_add(&entry.source, &dest, &entry.sha) {
            listener.event(Event::PhaseFinished(Phase::Build, PhaseOutcome::Failed));
            return Err(error);
        }
        worktrees.push((recipe, dest));
        sources.push(&entry.source);
    }

    // -- recipes, in table order (already build order) -----------------------
    // The first failure stops further claims: later repositories may need
    // this one's output, and a half-built set must not look built. Since
    // zipline#144 up to REPO_BUILD_JOBS recipes build concurrently — their
    // worktrees and target dirs are disjoint, and staging writes distinct
    // file names into dist/ — with claims made in table order, the same
    // pattern the netns tier uses.
    let mut failure: Option<String> =
        run_recipes(&worktrees, &dist, &logs, listener, REPO_BUILD_JOBS);

    // -- verify dist/ (task B3 step 4) ---------------------------------------
    // Against the **whole distribution** the recipe table stages — never the
    // subset whose worktrees happened to exist. Deriving `expected` from the
    // worktrees let a set naming one repository "verify" a tarball holding a
    // fraction of the required binaries (Codex review on PR #8): a recipe
    // without a worktree stages nothing, so its binaries turn up missing
    // here and the build fails instead of shipping a subset.
    if failure.is_none() {
        let expected: Vec<&str> = inputs
            .recipes
            .iter()
            .flat_map(|recipe| recipe.staged.iter().map(|staged| staged.name))
            .collect();
        if let Err(error) = verify_dist(&dist, &expected) {
            listener.error(&error);
            failure = Some(error.to_string());
        }
    }
    listener.event(Event::PhaseFinished(
        Phase::Build,
        PhaseOutcome::of(failure.is_none()),
    ));

    // -- the test tiers (tasks B4-B5), against the worktrees and dist/ --------
    // Only after a fully verified build: a tier run against a half-built set
    // would test binaries that will never ship. Tier order is fixed: unit
    // (fast, per-repository `make test`), then proof (minutes), then netns
    // and docker — the two end-to-end tiers of task B5, both run against
    // `dist/`. A probe-skipped
    // tier is recorded `skipped: <reason>` and never presented as coverage.
    let mut tier_results: BTreeMap<String, Tier> = BTreeMap::new();
    // The tiers that failed, in run order: names the failure in the
    // terminal summary (zipline#280).
    let mut failed_tiers: Vec<&'static str> = Vec::new();
    // Set iff the netns tier ran through the docker fallback (zipline#93):
    // becomes the generated coverage note in the build report.
    let mut netns_container_note: Option<String> = None;
    if failure.is_none() && inputs.selection.contains("unit") {
        listener.event(Event::PhaseStarted(Phase::Unit));
        listener.say("unit tier:");
        let plans = tiers::unit_plan(inputs.recipes, &worktrees);
        let outcome = tiers::run_plans(Phase::Unit, &plans, &logs, listener);
        if !outcome.passed {
            failed_tiers.push("unit");
        }
        listener.event(Event::PhaseFinished(
            Phase::Unit,
            PhaseOutcome::of(outcome.passed),
        ));
        tier_results.insert("unit".to_string(), Tier::from_outcome(&outcome));
    }

    // The proof tier: the formal proofs of the zl-zpr worktree's sources. It
    // checks the sources, not the binaries in dist/. An unlisted proof script
    // fails the tier at planning, like a drifted netns script list.
    if failure.is_none() && inputs.selection.contains("proof") {
        if let Some(reason) = &inputs.proof_skip {
            tier_results.insert(
                "proof".to_string(),
                skip_tier(listener, "proof", Phase::Proof, reason),
            );
        } else {
            listener.event(Event::PhaseStarted(Phase::Proof));
            listener.say("proof tier:");
            let tier = match tiers::proof_plan(&src.join(MONOREPO)) {
                Ok(plans) => {
                    Tier::from_outcome(&tiers::run_plans(Phase::Proof, &plans, &logs, listener))
                }
                Err(error) => {
                    listener.error(&error);
                    Tier::failed(&error.to_string())
                }
            };
            let passed = tier.status == "passed";
            if !passed {
                failed_tiers.push("proof");
            }
            listener.event(Event::PhaseFinished(Phase::Proof, PhaseOutcome::of(passed)));
            tier_results.insert("proof".to_string(), tier);
        }
    }

    // The netns tier: the listed integration scripts in the zl-zpr
    // worktree's core/integration-test/, against dist/. The stored runner decides the route
    // (zipline#92): Host runs the scripts directly, each in its own
    // unprivileged user namespace; Container runs them through `make
    // docker-test` (zipline#93); no route at all skips with the
    // selector's two-route reason.
    if failure.is_none() && inputs.selection.contains("netns") {
        // The not-run reason, when no runner was selected at all: the
        // selector's two-route text, carried verbatim so the report and
        // the selector can never disagree (zipline#92).
        let runner = match &inputs.netns_runner {
            Some(Ok(runner)) => Ok(runner),
            Some(Err(reason)) => Err(reason.clone()),
            // Inconsistent caller: the tier is selected but no selection
            // was stored. Refusing to run beats guessing a route.
            None => Err("netns runner selection missing".to_string()),
        };
        match runner {
            Err(reason) => {
                tier_results.insert(
                    "netns".to_string(),
                    skip_tier(listener, "netns", Phase::Netns, &reason),
                );
            }
            Ok(runner) => {
                listener.event(Event::PhaseStarted(Phase::Netns));
                // The container header names the fallback and quotes the
                // host route's real failure (zipline#93 step 5).
                listener.say(tiers::netns_tier_header(runner));
                // The probe passed, so valkey was found; the fallback name
                // only defends against an inconsistent caller.
                let valkey = inputs
                    .valkey
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("valkey-server"));
                // Planning is fallible since zipline#103: an unlisted
                // top-level `*-test.sh` in the worktree fails the tier
                // here, before anything runs — a drifted script list is
                // a finding, never silently reduced coverage.
                match tiers::netns_plan(
                    &src.join(MONOREPO),
                    &dist,
                    &valkey,
                    inputs.verbose,
                    runner,
                    inputs.build_dir,
                    inputs.jobs,
                ) {
                    Err(error) => {
                        listener.error(&error);
                        listener.event(Event::PhaseFinished(Phase::Netns, PhaseOutcome::Failed));
                        failed_tiers.push("netns");
                        tier_results.insert("netns".to_string(), Tier::failed(&error.to_string()));
                    }
                    Ok(plan) => {
                        let outcome = tiers::run_netns(&plan, &logs, listener);
                        if !outcome.passed {
                            failed_tiers.push("netns");
                        }
                        listener.event(Event::PhaseFinished(
                            Phase::Netns,
                            PhaseOutcome::of(outcome.passed),
                        ));
                        // The coverage note exists iff the container route
                        // actually ran, quoting the real host gap
                        // (zipline#93, contract 2).
                        if let tiers::NetnsRunner::Container { host_reason } = runner {
                            netns_container_note = Some(format!(
                                "netns integration tests ran in a privileged Docker \
                                 container, not on the host (host route unavailable: \
                                 {host_reason})"
                            ));
                        }
                        // A tier that ran records how it was privileged,
                        // derived from the route (zipline#192).
                        let tier = Tier::from_outcome(&outcome).with_privilege(runner.privilege());
                        tier_results.insert("netns".to_string(), tier);
                    }
                }
            }
        }
    }

    // The docker tier: dist/ staged into the zl-zpr worktree's
    // demo/dns-demo/bin/,
    // deploy, DNS test, unconditional teardown. Same skip rules.
    if failure.is_none() && inputs.selection.contains("docker") {
        match &inputs.docker_skip {
            Some(reason) => {
                tier_results.insert(
                    "docker".to_string(),
                    skip_tier(listener, "docker", Phase::Docker, reason),
                );
            }
            None => {
                listener.event(Event::PhaseStarted(Phase::Docker));
                listener.say("docker tier:");
                let plan = tiers::docker_plan(&src.join(MONOREPO).join("demo"), &dist);
                let outcome = tiers::run_docker(&plan, &logs, listener);
                if !outcome.passed {
                    failed_tiers.push("docker");
                }
                listener.event(Event::PhaseFinished(
                    Phase::Docker,
                    PhaseOutcome::of(outcome.passed),
                ));
                tier_results.insert("docker".to_string(), Tier::from_outcome(&outcome));
            }
        }
    }

    // The dist/ guard (task B5): after any tier ran, the staged `ph` must
    // not be the enable-security-testing build that a2a-pubkey-test.sh
    // compiles into the worktree — that binary must never ship. A build
    // failure skips the check: dist/ is already known incomplete.
    if failure.is_none() {
        if let Err(error) = tiers::dist_ph_is_clean(&dist) {
            listener.error(&error);
            failure = Some(error.to_string());
        }
    }

    // -- the build report, written even on build or tier failure -------------
    let report = write_report(
        inputs,
        &dist,
        &worktrees,
        digest_binaries(&dist, &worktrees)?,
        tier_results,
        failure.is_some(),
        netns_container_note.as_deref(),
    )?;

    if let Some(failure) = failure {
        // Worktrees stay for debugging; dist/ (with the report) survives.
        listener.say(format!("build failed: {failure}"));
        listener.say(format!("worktrees left in {} for debugging", src.display()));
        return Ok(false);
    }
    if !failed_tiers.is_empty() {
        // Same retention rule as a build failure: the failing tests and
        // their fixtures live in the worktrees, so they are what a person
        // debugs with. No tarball: a build that failed its tests must not
        // look shippable, though dist/ (with the report recording the
        // failure) survives.
        for line in tier_failure_lines(&failed_tiers, &report.resolved.tiers) {
            listener.say(line);
        }
        listener.say(format!("worktrees left in {} for debugging", src.display()));
        return Ok(false);
    }

    // -- tarball (task B3 step 6) --------------------------------------------
    if !inputs.no_tarball {
        write_tarball(&dist, inputs.name, listener)?;
    }

    // -- prune worktrees on success unless --keep (task B3 step 7) -----------
    if inputs.keep {
        listener.say(format!("worktrees kept in {} (--keep)", src.display()));
    } else {
        for ((_, dest), source) in worktrees.iter().zip(&sources) {
            crate::git::worktree_remove(source, dest)?;
        }
        // Only ever holds worktrees, so it is empty now; removing it keeps
        // the build directory to dist/ and logs/.
        let _ = std::fs::remove_dir(&src);
    }
    Ok(true)
}

/// The tag message's entries for one `tool` (zl-zipline#346): the version
/// number from each repository's recorded version line, as `<tool> <version>`.
/// When every repository that recorded the tool agrees, that is one entry;
/// otherwise each is named with its repository, as `<tool> <version>
/// (<repo>)`, so the message never picks one of two toolchains that built.
fn toolchain_versions(resolved: &ResolvedBlock, tool: &str) -> Vec<String> {
    let versions: Vec<(&str, &str)> = resolved
        .toolchains
        .iter()
        .filter_map(|(repo, tools)| {
            let version = tools.get(tool)?.split_whitespace().find_map(|word| {
                let digits = word.trim_start_matches(|c: char| !c.is_ascii_digit());
                (!digits.is_empty()).then_some(digits)
            })?;
            Some((repo.as_str(), version))
        })
        .collect();
    let agree = versions.windows(2).all(|pair| pair[0].1 == pair[1].1);
    match versions.first() {
        Some((_, version)) if agree => vec![format!("{tool} {version}")],
        _ => versions
            .iter()
            .map(|(repo, version)| format!("{tool} {version} ({repo})"))
            .collect(),
    }
}

/// Writes the build report to `dist/zpr-build-report.yaml` and returns it:
/// the resolution, the host stamps, the toolchains of the `worktrees` it
/// built (none for a run that built nothing), `binaries`, the tier results and the
/// coverage they leave out (zipline#87) — a green report must never leave
/// the tiers it skipped to inference. Sends the report's path and its notes
/// as messages, so the run's summary and the file it wrote never disagree
/// about coverage.
fn write_report(
    inputs: &BuildInputs,
    dist: &Path,
    worktrees: &[(&recipes::Recipe, PathBuf)],
    binaries: Vec<Binary>,
    tier_results: BTreeMap<String, Tier>,
    build_failed: bool,
    netns_container_note: Option<&str>,
) -> Result<BuildReport> {
    let mut report = new_report(inputs.name, inputs.reference, inputs.resolved);
    report.resolved.host = host_stamps();
    report.resolved.toolchains = toolchain_stamps(worktrees);
    report.resolved.binaries = binaries;
    let coverage = coverage_summary(
        inputs.selection,
        &tier_results,
        build_failed,
        netns_container_note,
        inputs.notes,
    );
    report.resolved.tests_requested = inputs.selection.requested().to_string();
    report.resolved.tests_skipped = coverage.skipped;
    report.resolved.notes = coverage.notes;
    report.resolved.tiers = tier_results;
    let report_file = dist.join(REPORT_FILE);
    std::fs::write(&report_file, report_yaml(&report)?)
        .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", report_file.display()))?;
    inputs
        .listener
        .say(format!("build report: {}", report_file.display()));
    for note in &report.resolved.notes {
        inputs.listener.say(format!("note: {note}"));
    }

    // The tag message, only for a run that proves the commit known-good
    // (zl-zipline#328). A build failure after every tier passed (the dist/
    // `ph` guard) is not visible in the report's tiers, so it is checked
    // here, not in `tag_message`.
    match tag_message(&report).filter(|_| !build_failed) {
        Some(message) => {
            // Written aside and renamed into place: the file's presence is
            // the proof, so a partial write must never carry its name.
            let message_file = dist.join(TAG_MESSAGE_FILE);
            let partial = dist.join(format!("{TAG_MESSAGE_FILE}.partial"));
            std::fs::write(&partial, message)
                .and_then(|()| std::fs::rename(&partial, &message_file))
                .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", message_file.display()))?;
            inputs
                .listener
                .say(format!("tag message: {}", message_file.display()));
        }
        None => {
            let reason = match report.resolved.notes.first() {
                Some(note) if !build_failed => note.as_str(),
                _ => "build failed",
            };
            inputs.listener.say(format!("no tag message: {reason}"));
        }
    }
    Ok(report)
}

/// The body of the annotated tag that marks this run's commit known-good
/// (zl-zipline#328; `docs/BUILD.md`, "Versions and tags"), or `None` when
/// the report does not prove it: a tier was skipped or not selected
/// (`tests_skipped` is not empty), or a tier, or any repository or script
/// within one, did not pass. Pure: it reads
/// only the report, so the message cannot disagree with it. The title line
/// and the prose on what changed are left to the operator.
pub fn tag_message(report: &BuildReport) -> Option<String> {
    let resolved = &report.resolved;
    let proven = resolved.tests_skipped.is_empty()
        && !resolved.tiers.is_empty()
        && resolved.tiers.values().all(|tier| {
            tier.status == "passed" && tier.repos.values().all(|entry| entry == "passed")
        });
    if !proven {
        return None;
    }
    let sha = |repo: &str| report.repositories.get(repo).map_or("", String::as_str);

    let mut text = format!(
        "zl-zpr:         {}\ncoredns.ref:    {} ({COREDNS})\n\n",
        sha(MONOREPO),
        sha(COREDNS)
    );

    // The command that proves it names the sha, never the requested ref
    // (`HEAD` means nothing in a tag), and the `--test` value without the
    // whitespace the parser trims, so it copies as one shell argument.
    let mut toolchain: Vec<String> = ["rustc", "go"]
        .iter()
        .flat_map(|tool| toolchain_versions(resolved, tool))
        .collect();
    toolchain.push(format!(
        "{} {}",
        resolved.host.get("os").map_or("", String::as_str),
        resolved.host.get("arch").map_or("", String::as_str)
    ));
    text.push_str(&format!(
        "Validated with `zpr-dev build {} --test {}` at {}\n(no tier skipped; {}):\n",
        sha(MONOREPO),
        resolved
            .tests_requested
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(","),
        resolved.built_at,
        toolchain.join(", ")
    ));
    for name in tiers::known() {
        if let Some(tier) = resolved.tiers.get(*name) {
            let label = format!("{name}:");
            text.push_str(&format!(
                "  {label:<8}{} ({})\n",
                tier.status,
                tier_detail(name, tier)
            ));
        }
    }

    // Versions are shown without the program's own name (zplc calls itself
    // `zpc`), aligned under the longest binary name.
    let versioned: Vec<(&str, &str)> = resolved
        .binaries
        .iter()
        .filter_map(|binary| {
            let line = binary.version.as_deref()?;
            let version = line.split_once(' ').map_or(line, |(_, rest)| rest);
            Some((binary.name.as_str(), version))
        })
        .collect();
    if !versioned.is_empty() {
        let width = versioned
            .iter()
            .map(|(name, _)| name.len())
            .max()
            .unwrap_or(0)
            + 2;
        text.push_str("\nBinary versions:\n");
        for (name, version) in versioned {
            text.push_str(&format!("  {name:<width$}{version}\n"));
        }
    }

    let names: Vec<&str> = resolved.binaries.iter().map(|b| b.name.as_str()).collect();
    text.push_str(&format!("\nBinary set: {}\n", names.join(", ")));

    // On a proven run the notes hold only the container-route provenance
    // and the operator's `--note` text.
    if !resolved.notes.is_empty() {
        text.push_str("\nNotes:\n");
        for note in &resolved.notes {
            text.push_str(&format!("- {note}\n"));
        }
    }
    Some(text)
}

/// The parenthesised detail of one tier's line in the tag message: the
/// repositories for `unit`, the proven components for `proof`, the script
/// count and privilege for `netns`, the steps in run order for `docker`.
fn tier_detail(name: &str, tier: &Tier) -> String {
    match name {
        "netns" => {
            let privilege = match tier.privilege {
                Some(tiers::Privilege::Userns) => "userns",
                Some(tiers::Privilege::Container) => "container",
                None => "unknown",
            };
            let scripts = tier.repos.len();
            format!("{scripts}/{scripts} scripts, privilege: {privilege}")
        }
        "docker" => {
            let steps: Vec<&str> = tiers::DOCKER_STEPS
                .iter()
                .copied()
                .filter(|step| tier.repos.contains_key(*step))
                .collect();
            format!("dns-demo: {}", steps.join(", "))
        }
        _ => tier.repos.keys().cloned().collect::<Vec<_>>().join(", "),
    }
}

/// The terminal summary for a run whose test tiers failed: one line per
/// failed tier, naming it and the report field recording it (zipline#280
/// — this line once always said `unit`, whichever tier had failed). A tier
/// the report records `skipped` failed the run because it was explicitly
/// requested and could not run; its line says that, so the terminal never
/// claims tests failed that never ran (spec-003).
fn tier_failure_lines(failed_tiers: &[&str], tiers: &BTreeMap<String, Tier>) -> Vec<String> {
    failed_tiers
        .iter()
        .map(|tier| {
            let what = if tiers
                .get(*tier)
                .is_some_and(|result| result.status == "skipped")
            {
                "was requested but could not run"
            } else {
                "failed"
            };
            format!("{tier} tier {what}; see tiers.{tier} in the build report")
        })
        .collect()
}

/// The sha256 of one file, streamed, as lowercase hex.
fn sha256_hex(path: &Path) -> Result<String> {
    use sha2::Digest as _;
    let mut file = std::fs::File::open(path)
        .map_err(|e| anyhow::anyhow!("cannot open {}: {e}", path.display()))?;
    let mut hasher = sha2::Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

/// Digests every staged binary in `dist/` for the build report's
/// `binaries:` block, attributing each to the repository whose recipe staged
/// it. A binary missing after a failed build is simply absent — honest
/// emptiness, matching what actually landed in `dist/`.
fn digest_binaries(dist: &Path, worktrees: &[(&recipes::Recipe, PathBuf)]) -> Result<Vec<Binary>> {
    let mut binaries: Vec<Binary> = Vec::new();
    for (recipe, _) in worktrees {
        for staged in recipe.staged {
            let path = dist.join(staged.name);
            if !path.is_file() {
                continue;
            }
            // Only the marked binaries are run: any other might start a
            // server instead of printing a version.
            let version = if staged.version {
                first_stdout_line(path.as_os_str(), &["--version"], None)
            } else {
                None
            };
            binaries.push(Binary {
                name: staged.name.to_string(),
                sha256: sha256_hex(&path)?,
                bytes: std::fs::metadata(&path)?.len(),
                from: recipe.repo.to_string(),
                version,
            });
        }
    }
    Ok(binaries)
}

/// The host block of the build report (spec-003): the os and arch of the
/// machine that built. The toolchain versions are per repository, in
/// [`toolchain_stamps`].
fn host_stamps() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("os".to_string(), std::env::consts::OS.to_string()),
        ("arch".to_string(), std::env::consts::ARCH.to_string()),
    ])
}

/// The `toolchains:` block of the build report (zl-zipline#346): for each
/// built repository, the version line of each tool its recipe lists, run in
/// the directory inside that repository's worktree where the build ran the
/// tool. That directory decides which toolchain a pin selects
/// (`rust-toolchain.toml`, a `go.mod` `go` or `toolchain` line), so a tool
/// run anywhere else can report a toolchain that built nothing. A tool that
/// is not installed, or whose directory does not exist because the build
/// failed first, is recorded as absent rather than failing the build; a
/// repository with no answer at all has no entry.
fn toolchain_stamps(
    worktrees: &[(&recipes::Recipe, PathBuf)],
) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut toolchains = BTreeMap::new();
    for (recipe, worktree) in worktrees {
        let tools: BTreeMap<String, String> = recipe
            .stamps
            .iter()
            .filter_map(|stamp| {
                let dir = worktree.join(stamp.dir);
                let line = first_stdout_line(stamp.program.as_ref(), stamp.args, Some(&dir))?;
                Some((stamp.name.to_string(), line))
            })
            .collect();
        if !tools.is_empty() {
            toolchains.insert(recipe.repo.to_string(), tools);
        }
    }
    toolchains
}

/// Runs `program` with `args` and returns the first line of its stdout, or
/// `None` when it cannot be started, exits unsuccessfully, or prints
/// nothing. Used for version lines, where an absent answer is recorded as
/// absent rather than failing the build. `dir`, when given, is the working
/// directory; one that does not exist makes the spawn fail, so the answer
/// is `None`.
fn first_stdout_line(
    program: &std::ffi::OsStr,
    args: &[&str],
    dir: Option<&Path>,
) -> Option<String> {
    let mut command = std::process::Command::new(program);
    command.args(args);
    if let Some(dir) = dir {
        command.current_dir(dir);
    }
    let output = command.output().ok().filter(|out| out.status.success())?;
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .map(str::to_string)
}

/// Writes `dist/zpr-build-<name>-linux-<arch>.tar.gz` holding everything in
/// `dist/` except the tarball itself (the build report is deliberately
/// inside). Shells out to `tar`, consistent with how git is invoked (no
/// archive crate; see the dependency notes in `Cargo.toml`).
fn write_tarball(dist: &Path, name: &str, listener: &dyn Listener) -> Result<()> {
    let arch = std::env::consts::ARCH;
    let tarball = format!("zpr-build-{name}-linux-{arch}.tar.gz");
    let mut entries: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(dist)?.flatten() {
        let file_name = entry.file_name().to_string_lossy().to_string();
        if file_name != tarball {
            entries.push(file_name);
        }
    }
    entries.sort();

    let mut command = std::process::Command::new("tar");
    command.arg("-czf").arg(&tarball).arg("-C").arg(dist);
    command.args(&entries);
    command.current_dir(dist);
    let output = command
        .output()
        .map_err(|e| anyhow::anyhow!("cannot run tar: {e}"))?;
    if !output.status.success() {
        bail!(
            "tar failed creating {tarball}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    listener.say(format!("tarball: {}", dist.join(&tarball).display()));
    Ok(())
}

/// The current time as `YYYY-MM-DDTHH:MM:SSZ`, from the system clock and the
/// proleptic-Gregorian conversion of Howard Hinnant's `civil_from_days` —
/// spelled out here to keep the dependency set free of a date crate for the
/// sake of one timestamp.
fn utc_now() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (seconds / 86_400) as i64;
    let (hour, minute, second) = (
        (seconds % 86_400) / 3_600,
        (seconds % 3_600) / 60,
        seconds % 60,
    );

    // civil_from_days: days since 1970-01-01 -> (year, month, day).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}
#[cfg(test)]
mod tests {
    use super::*;
    use progress::{PlainListener, Recorder};

    // -- build name derivation (zipline#115) -----------------------------------

    /// `--build-dir` still overrides the derived default (zipline#115).
    #[test]
    fn build_dir_override_and_derived_default() {
        let ws = Path::new("/ws");
        assert_eq!(
            build_dir_for(Some(Path::new("/custom")), ws, "2026-09-25"),
            PathBuf::from("/custom")
        );
        assert_eq!(
            build_dir_for(None, ws, "2026-09-25"),
            PathBuf::from("/ws/.zpr-build/2026-09-25")
        );
    }

    // -- ref resolution (spec-003) --------------------------------------

    /// Runs git in `dir` for fixture setup, panicking on failure.
    fn setup_git(dir: &Path, args: &[&str]) -> String {
        crate::git::git(dir, args).unwrap()
    }

    /// A workspace holding one repository, `zl-zpr`, cloned from a local
    /// bare origin so `origin/main` exists — what `--tip` resolves. The
    /// committed `Makefile` is what the unit tier's `make test` runs.
    fn workspace_with_repo() -> (tempfile::TempDir, PathBuf, String) {
        workspace_with_repo_and_makefile("test:\n\t@echo unit tested\n")
    }

    /// [`workspace_with_repo`] with the fixture's `Makefile` supplied, so a
    /// tier test can seed a failing `make test`.
    fn workspace_with_repo_and_makefile(makefile: &str) -> (tempfile::TempDir, PathBuf, String) {
        let tmp = tempfile::tempdir().unwrap();
        let origin = tmp.path().join("origin.git");
        std::fs::create_dir_all(&origin).unwrap();
        setup_git(&origin, &["init", "--bare", "-b", "main"]);

        let scratch = tmp.path().join("scratch");
        setup_git(
            tmp.path(),
            &[
                "clone",
                &origin.to_string_lossy(),
                &scratch.to_string_lossy(),
            ],
        );
        setup_git(&scratch, &["config", "user.name", "zpr-dev tests"]);
        setup_git(&scratch, &["config", "user.email", "tests@example.invalid"]);
        setup_git(&scratch, &["config", "commit.gpgsign", "false"]);
        std::fs::write(scratch.join("README.md"), "fixture\n").unwrap();
        std::fs::write(scratch.join("Makefile"), makefile).unwrap();
        setup_git(&scratch, &["add", "-A"]);
        setup_git(&scratch, &["commit", "-m", "seed"]);
        setup_git(&scratch, &["tag", "v0.3.1"]);
        setup_git(&scratch, &["push", "origin", "HEAD:main", "--tags"]);
        let sha = setup_git(&scratch, &["rev-parse", "HEAD"]);
        std::fs::remove_dir_all(&scratch).unwrap();

        let workspace = tmp.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        setup_git(&workspace, &["clone", &origin.to_string_lossy(), "zl-zpr"]);
        (tmp, workspace, sha)
    }

    // -- emitted manifest (spec-003) ---------------------------------------

    /// The `tiers.unit` block (task B4 step 2 / approved Q3 on zipline#61):
    /// a `Tier` built from a tier outcome serializes with its overall status
    /// and the per-repository breakdown, and a skip-only tier is `passed`.
    #[test]
    fn tier_from_outcome_serializes_status_and_repo_breakdown() {
        let outcome = tiers::TierOutcome {
            passed: false,
            repos: [
                ("zl-zpr-compiler".to_string(), "passed".to_string()),
                (
                    "zl-zpr-visaservice".to_string(),
                    "failed at `pregen`: ...".to_string(),
                ),
                (
                    "zl-zpr-demo".to_string(),
                    "skipped: no unit tests (docker tier covers it)".to_string(),
                ),
            ]
            .into(),
        };
        let tier = Tier::from_outcome(&outcome);
        assert_eq!(tier.status, "failed");

        let yaml = serde_yaml_ng::to_string(&tier).unwrap();
        assert!(yaml.contains("status: failed"), "{yaml}");
        assert!(yaml.contains("zl-zpr-compiler: passed"), "{yaml}");
        assert!(yaml.contains("pregen"), "{yaml}");
        assert!(yaml.contains("zl-zpr-demo"), "{yaml}");
    }

    /// A `Tier` with no repos entries — the #59/#60 shape — serializes
    /// without a `repos:` key at all, so earlier manifests are unchanged
    /// (approved Q3: skip-serialized when empty).
    #[test]
    fn tier_without_repos_serializes_the_59_60_shape_unchanged() {
        let tier = Tier {
            status: "passed".to_string(),
            reason: None,
            repos: BTreeMap::new(),
            privilege: None,
        };
        let yaml = serde_yaml_ng::to_string(&tier).unwrap();
        assert!(!yaml.contains("repos"), "{yaml}");
        assert!(!yaml.contains("reason"), "{yaml}");
        assert_eq!(yaml.trim(), "status: passed");
    }

    // -- build directory lifecycle (task B3 step 2) ---------------------------

    /// A fresh build directory is created with `logs/` and `dist/` inside.
    #[test]
    fn prepare_build_dir_creates_logs_and_dist() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("tip");
        prepare_build_dir(&dir, false, &[]).unwrap();
        assert!(dir.join("logs").is_dir());
        assert!(dir.join("dist").is_dir());
    }

    /// A pre-existing build directory is refused with a message naming both
    /// the path and `--force` (approved Q1: refuse, never reuse — reused
    /// half-built state is how silent staleness gets shipped).
    #[test]
    fn prepare_build_dir_refuses_preexisting_naming_force() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("tip");
        std::fs::create_dir_all(dir.join("dist")).unwrap();
        std::fs::write(dir.join("dist").join("stale-binary"), "old\n").unwrap();

        let error = prepare_build_dir(&dir, false, &[]).unwrap_err().to_string();
        assert!(error.contains("tip"), "path not named: {error}");
        assert!(error.contains("--force"), "remedy not named: {error}");
        // Nothing was touched: the stale content is intact.
        assert!(dir.join("dist").join("stale-binary").exists());
    }

    /// `--force` removes the previous directory entirely and recreates it
    /// fresh: no stale file survives into the new run.
    #[test]
    fn prepare_build_dir_force_removes_and_recreates() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("tip");
        std::fs::create_dir_all(dir.join("dist")).unwrap();
        std::fs::write(dir.join("dist").join("stale-binary"), "old\n").unwrap();

        prepare_build_dir(&dir, true, &[]).unwrap();
        assert!(!dir.join("dist").join("stale-binary").exists());
        assert!(dir.join("logs").is_dir());
        assert!(dir.join("dist").is_dir());
    }

    /// `--force` over a build directory holding worktrees retained by a
    /// previous failed run must *unregister* them, not just delete their
    /// directories: a raw `remove_dir_all` leaves the source repository's
    /// worktree registration behind, and the very next `git worktree add`
    /// fails with "missing but already registered worktree" — making the
    /// documented `--force` recovery path unusable (Codex review on PR #8).
    #[test]
    fn prepare_build_dir_force_unregisters_retained_worktrees() {
        let (_tmp, workspace, sha) = workspace_with_repo();
        let build_dir = workspace.join(".zpr-build").join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        // A retained worktree, as a failed run leaves it.
        let dest = build_dir.join("src").join("zl-zpr");
        crate::git::worktree_add(&workspace.join("zl-zpr"), &dest, &sha).unwrap();

        // The --force retry must clear the directory AND the registration...
        prepare_build_dir(&build_dir, true, &[&workspace.join("zl-zpr")]).unwrap();
        assert!(!dest.exists());
        let listing = crate::git::git(&workspace.join("zl-zpr"), &["worktree", "list"]).unwrap();
        assert_eq!(listing.lines().count(), 1, "stale registration: {listing}");

        // ...so the next run's worktree_add succeeds where it used to fail.
        crate::git::worktree_add(&workspace.join("zl-zpr"), &dest, &sha).unwrap();
    }

    /// A build directory deleted by hand — `rm -rf` with worktrees still
    /// registered — must not wedge the next build (zipline#71). Every source
    /// checkout still carries a registration pointing into the directory that
    /// is gone, and without a prune the next `git worktree add` fails with
    /// git's "missing but already registered worktree". The tool must recover
    /// on its own: a fresh `worktree_add` succeeds with no flag and no manual
    /// `git worktree prune`.
    #[test]
    fn worktree_add_succeeds_after_build_dir_deleted() {
        let (_tmp, workspace, sha) = workspace_with_repo();
        let build_dir = workspace.join(".zpr-build").join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        // A worktree, as a build run registers it.
        let dest = build_dir.join("src").join("zl-zpr");
        crate::git::worktree_add(&workspace.join("zl-zpr"), &dest, &sha).unwrap();

        // The by-hand deletion: the whole build directory goes, but every
        // registration in the source repository survives it.
        std::fs::remove_dir_all(&build_dir).unwrap();

        // The next run's worktree_add — same registered path, fresh build
        // directory — must succeed, self-healing the stale registration.
        // `src/` is pre-created as a multi-repository build would have it:
        // the first repository's add creates it, and only then does git's
        // stale-registration check resolve the later destinations' paths and
        // fail them with "missing but already registered worktree". (With no
        // resolvable parent the check is silently skipped and git records a
        // *duplicate* registration instead — the same stale state, hidden.)
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();
        std::fs::create_dir_all(build_dir.join("src")).unwrap();
        crate::git::worktree_add(&workspace.join("zl-zpr"), &dest, &sha).unwrap();
        assert!(dest.join("README.md").exists());
    }

    /// `--force` over a *half-wiped* build directory — `src/` deleted by hand,
    /// the rest still present — must still clear every registration
    /// (zipline#71). The old unregister loop derived the worktree list from
    /// the filesystem (`read_dir` on `src/`), and the failure mode is exactly
    /// the filesystem being gone: it enumerated nothing and every
    /// registration survived. The manifest-driven prune catches them.
    #[test]
    fn prepare_build_dir_force_unregisters_when_src_is_wiped() {
        let (_tmp, workspace, sha) = workspace_with_repo();
        let build_dir = workspace.join(".zpr-build").join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        // A retained worktree, then the by-hand half-wipe: src/ goes, the
        // build directory itself stays, so the --force path runs in full.
        let dest = build_dir.join("src").join("zl-zpr");
        crate::git::worktree_add(&workspace.join("zl-zpr"), &dest, &sha).unwrap();
        std::fs::remove_dir_all(build_dir.join("src")).unwrap();

        // --force must clear the registration it can no longer enumerate.
        prepare_build_dir(&build_dir, true, &[&workspace.join("zl-zpr")]).unwrap();
        let listing = crate::git::git(&workspace.join("zl-zpr"), &["worktree", "list"]).unwrap();
        assert_eq!(listing.lines().count(), 1, "stale registration: {listing}");
    }

    // -- dist/ verification (task B3 step 4) ----------------------------------

    /// Writes a mode-0755 stand-in binary named `name` into `dir`.
    fn fake_dist_binary(dir: &Path, name: &str) {
        let path = dir.join(name);
        std::fs::write(&path, format!("{name}\n")).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
        std::fs::set_permissions(&path, perms).unwrap();
    }

    /// A dist/ holding every expected name, each executable, verifies.
    #[test]
    fn verify_dist_passes_when_all_names_present_and_executable() {
        let tmp = tempfile::tempdir().unwrap();
        for name in ["zplc", "zpdump"] {
            fake_dist_binary(tmp.path(), name);
        }
        verify_dist(tmp.path(), &["zplc", "zpdump"]).unwrap();
    }

    /// A missing binary fails naming it — a recipe that silently produced
    /// nothing must not pass (task B3 step 4).
    #[test]
    fn verify_dist_names_missing_binaries() {
        let tmp = tempfile::tempdir().unwrap();
        fake_dist_binary(tmp.path(), "zplc");
        let error = verify_dist(tmp.path(), &["zplc", "zpdump", "vs"])
            .unwrap_err()
            .to_string();
        assert!(error.contains("zpdump"), "{error}");
        assert!(error.contains("vs"), "{error}");
        assert!(!error.contains("zplc"), "present binary named: {error}");
    }

    /// A present but non-executable file fails the mode check naming it.
    #[test]
    fn verify_dist_names_non_executable_binaries() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("zplc"), "not executable\n").unwrap();
        let error = verify_dist(tmp.path(), &["zplc"]).unwrap_err().to_string();
        assert!(error.contains("zplc"), "{error}");
        assert!(error.contains("executable"), "{error}");
    }

    // -- orchestration: worktrees, manifest, digests, tarball, pruning --------
    // (task B3 steps 5-7, driven through execute_build with fixture recipes)

    /// A leaked-'static fixture recipe running one `sh -c` script — recipes
    /// carry `&'static str`, and these tests need per-tempdir script bodies.
    fn scripted_recipe(repo: &'static str, script: String) -> recipes::Recipe {
        recipes::Recipe {
            repo,
            steps: Box::leak(Box::new([recipes::Step {
                name: "build",
                program: "sh",
                args: Box::leak(Box::new(["-c", Box::leak(script.into_boxed_str())])),
            }])),
            staged: &[],
            stamps: &[],
        }
    }

    /// `run_recipes` with two workers really overlaps repository builds
    /// (zipline#144): two rendezvous scripts each mark their arrival and
    /// wait for the other. Run one at a time the first would wait alone and
    /// time out; run two wide, both meet and pass.
    #[test]
    fn run_recipes_overlaps_repo_builds_up_to_jobs() {
        let tmp = tempfile::tempdir().unwrap();
        let logs = tmp.path().join("logs");
        let dist = tmp.path().join("dist");
        let meet = tmp.path().join("meet");
        for dir in [&logs, &dist, &meet] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let rendezvous = |name: &str| {
            format!(
                "touch {meet}/{name}\n\
                 for i in $(seq 100); do\n\
                 [ $(ls {meet} | wc -l) -ge 2 ] && exit 0\n\
                 sleep 0.1\ndone\nexit 1\n",
                meet = meet.display()
            )
        };
        let a = scripted_recipe("repo-a", rendezvous("a"));
        let b = scripted_recipe("repo-b", rendezvous("b"));
        let wt_a = tmp.path().join("wt-a");
        let wt_b = tmp.path().join("wt-b");
        std::fs::create_dir_all(&wt_a).unwrap();
        std::fs::create_dir_all(&wt_b).unwrap();
        let worktrees: Vec<(&recipes::Recipe, PathBuf)> = vec![(&a, wt_a), (&b, wt_b)];
        let failure = run_recipes(&worktrees, &dist, &logs, &PlainListener::new(true), 2);
        assert_eq!(failure, None, "two-wide, both scripts meet and pass");
    }

    /// Claims come out in table order and end in `None` when the table is
    /// exhausted (zipline#144, PR #44 Codex P2 restructure).
    #[test]
    fn recipe_claims_orders_and_exhausts() {
        let claims = RecipeClaims::new(3);
        assert_eq!(claims.claim(), Some(0));
        assert_eq!(claims.claim(), Some(1));
        assert_eq!(claims.claim(), Some(2));
        assert_eq!(claims.claim(), None, "an exhausted table claims nothing");
    }

    /// No claim can succeed once a failure is recorded (PR #44 Codex P2).
    /// This is the descheduled-worker interleaving made structural: with the
    /// old split atomics a worker could observe `stop == false`, be
    /// descheduled, and `fetch_add` a claim after another worker recorded a
    /// failure. `RecipeClaims` makes the stop check and the reservation one
    /// decision under one lock, so this sequence — stop lands between two
    /// claims — is exactly the racing schedule, now deterministic.
    #[test]
    fn recipe_claims_never_claims_after_stop() {
        let claims = RecipeClaims::new(5);
        assert_eq!(claims.claim(), Some(0), "claims flow before any failure");
        claims.stop();
        assert_eq!(
            claims.claim(),
            None,
            "a recipe must never be claimed after stop is recorded"
        );
        assert_eq!(claims.claim(), None, "stop is sticky");
    }

    /// Two-wide, a failure stops further claims while the in-flight build
    /// finishes (PR #44 Codex P2): recipe A fails, B (claimed by the other
    /// worker before the failure) runs to completion, and C is never claimed.
    ///
    /// The scripts hand off through files so the order does not depend on
    /// scheduling (zipline#280 — fixed sleeps flaked on a loaded machine):
    /// A fails only once B has started, so B is claimed before the stop; B
    /// finishes only once A's build log holds A's output. The runner writes
    /// that log after A exits and records the stop a few statements later,
    /// so B's extra second covers only a worker stalled in between.
    #[test]
    fn run_recipes_two_wide_failure_stops_later_claims() {
        let tmp = tempfile::tempdir().unwrap();
        let logs = tmp.path().join("logs");
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::create_dir_all(&dist).unwrap();
        let started_b = tmp.path().join("started-b");
        let log_a = logs.join("repo-a-build.log");
        let ran_b = tmp.path().join("ran-b");
        let ran_c = tmp.path().join("ran-c");
        // A polls up to ~10s for B's start marker, then fails either way;
        // B polls up to ~10s for A's failure in A's log, then finishes.
        let a = scripted_recipe(
            "repo-a",
            format!(
                "for i in $(seq 100); do\n\
                 [ -e {started} ] && break\n\
                 sleep 0.1\ndone\necho broken; exit 3\n",
                started = started_b.display()
            ),
        );
        let b = scripted_recipe(
            "repo-b",
            format!(
                "touch {started}\n\
                 for i in $(seq 100); do\n\
                 grep -qs broken {log_a} && break\n\
                 sleep 0.1\ndone\nsleep 1\ntouch {ran}\n",
                started = started_b.display(),
                log_a = log_a.display(),
                ran = ran_b.display()
            ),
        );
        let c = scripted_recipe("repo-c", format!("touch {}\n", ran_c.display()));
        let wt_a = tmp.path().join("wt-a");
        let wt_b = tmp.path().join("wt-b");
        let wt_c = tmp.path().join("wt-c");
        for wt in [&wt_a, &wt_b, &wt_c] {
            std::fs::create_dir_all(wt).unwrap();
        }
        let worktrees: Vec<(&recipes::Recipe, PathBuf)> = vec![(&a, wt_a), (&b, wt_b), (&c, wt_c)];
        let failure = run_recipes(&worktrees, &dist, &logs, &PlainListener::new(true), 2);
        assert!(
            failure
                .expect("repo-a's failure is returned")
                .contains("repo-a"),
            "the first failure in table order is the one returned"
        );
        assert!(ran_b.exists(), "the in-flight build runs to completion");
        assert!(
            !ran_c.exists(),
            "no recipe is claimed after a failure is recorded"
        );
    }

    /// A failing build stops later recipes from starting (zipline#144
    /// keeps B3's "the first failure stops the build"): one wide, the
    /// first recipe fails, the second never runs, and the returned failure
    /// is the first in table order.
    #[test]
    fn run_recipes_failure_stops_later_claims() {
        let tmp = tempfile::tempdir().unwrap();
        let logs = tmp.path().join("logs");
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::create_dir_all(&dist).unwrap();
        let marker = tmp.path().join("ran-b");
        let a = scripted_recipe("repo-a", "echo broken; exit 3\n".to_string());
        let b = scripted_recipe("repo-b", format!("touch {}\n", marker.display()));
        let wt_a = tmp.path().join("wt-a");
        let wt_b = tmp.path().join("wt-b");
        std::fs::create_dir_all(&wt_a).unwrap();
        std::fs::create_dir_all(&wt_b).unwrap();
        let worktrees: Vec<(&recipes::Recipe, PathBuf)> = vec![(&a, wt_a), (&b, wt_b)];
        let failure = run_recipes(&worktrees, &dist, &logs, &PlainListener::new(true), 1);
        assert!(failure.is_some(), "the first recipe's failure is returned");
        assert!(
            !marker.exists(),
            "a failure must stop later recipes from being claimed"
        );
    }

    /// A recipe whose one step copies a committed file to an executable
    /// "binary" — enough to exercise staging, digests and the tarball without
    /// compiling anything.
    fn ok_recipe() -> recipes::Recipe {
        recipes::Recipe {
            repo: "zl-zpr",
            steps: &[recipes::Step {
                name: "build",
                program: "sh",
                args: &[
                    "-c",
                    "mkdir -p out && cp README.md out/bin1 && chmod +x out/bin1",
                ],
            }],
            staged: &[recipes::Staged {
                name: "bin1",
                source: "out/bin1",
                version: false,
            }],
            stamps: &[recipes::Stamp {
                name: "rustc",
                program: "rustc",
                args: &["--version"],
                dir: ".",
            }],
        }
    }

    /// A recipe whose one step fails.
    fn failing_recipe() -> recipes::Recipe {
        recipes::Recipe {
            repo: "zl-zpr",
            steps: &[recipes::Step {
                name: "boom",
                program: "sh",
                args: &["-c", "echo broken build; exit 3"],
            }],
            staged: &[],
            stamps: &[],
        }
    }

    /// The fixture workspace's one repository, `zl-zpr`, resolved at its
    /// `main`: what [`resolve`] produces for this repository.
    fn fixture_resolved(workspace: &Path) -> Vec<Resolved> {
        let source = workspace.join("zl-zpr");
        let sha = crate::git::rev_parse(&source, "main").unwrap();
        vec![Resolved {
            repo: MONOREPO.to_string(),
            source,
            reference: "main".to_string(),
            sha,
        }]
    }

    /// Parses a written build report for assertions.
    fn report(text: &str) -> serde_yaml_ng::Value {
        serde_yaml_ng::from_str(text).unwrap()
    }

    /// The listener the fixture inputs report to: the plain output under
    /// `--quiet`, as the tests ran before progress became events. A test
    /// that asserts on events swaps in a [`Recorder`].
    static QUIET: std::sync::LazyLock<PlainListener> =
        std::sync::LazyLock::new(|| PlainListener::new(true));

    /// Builds the standard inputs for `execute_build` over the one-repo
    /// fixture workspace. The selection is `--test none` unless a test
    /// passes another: the tier path has its own tests below.
    fn inputs<'a>(
        resolved: &'a [Resolved],
        build_dir: &'a Path,
        recipes: &'a [recipes::Recipe],
        no_tarball: bool,
        keep: bool,
        selection: &'a tiers::Selection,
    ) -> BuildInputs<'a> {
        BuildInputs {
            name: "t",
            reference: "main",
            resolved,
            build_dir,
            recipes,
            keep,
            listener: &*QUIET,
            no_tarball,
            selection,
            netns_runner: None,
            proof_skip: None,
            docker_skip: None,
            valkey: None,
            refused: BTreeMap::new(),
            verbose: false,
            jobs: None,
            notes: &[],
            timings: None,
        }
    }

    /// The `--test none` selection, for the B3-era tests above the tier ones.
    fn no_tiers() -> tiers::Selection {
        tiers::Selection::parse(Some("none")).unwrap()
    }

    /// The emitted manifest is written to `dist/zpr-set-<name>.yaml` **even
    /// when a recipe fails** (spec-003: the most interesting set to
    /// reproduce is the one that broke), the failure is reported by the
    /// `false` return, and the worktree is left in place for debugging.
    #[test]
    fn execute_build_writes_manifest_even_when_a_recipe_fails() {
        let (_tmp, workspace, sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![failing_recipe()];
        let ok = execute_build(&inputs(
            &resolved,
            &build_dir,
            &recipes,
            true,
            false,
            &no_tiers(),
        ))
        .unwrap();
        assert!(!ok, "a failing recipe must report failure");

        // The report exists, parses, and carries the sha.
        let report_path = build_dir.join("dist").join("zpr-build-report.yaml");
        let text = std::fs::read_to_string(&report_path).unwrap();
        let reread = report(&text);
        assert_eq!(
            reread["repositories"]["zl-zpr"].as_str(),
            Some(sha.as_str())
        );

        // The worktree is left in place on failure: it is what a person
        // needs in order to debug (task B3 step 7).
        assert!(build_dir.join("src").join("zl-zpr").exists());
        // The failing step's log was written.
        assert!(build_dir.join("logs").join("zl-zpr-boom.log").exists());
    }

    /// A successful run: the written manifest round-trips (re-read resolution
    /// is the identity), the staged binary is digested with its size and
    /// origin recorded, toolchain stamps are present, and the worktree is
    /// pruned.
    #[test]
    fn execute_build_success_round_trips_digests_and_prunes() {
        let (_tmp, workspace, sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let ok = execute_build(&inputs(
            &resolved,
            &build_dir,
            &recipes,
            true,
            false,
            &no_tiers(),
        ))
        .unwrap();
        assert!(ok);

        // dist/ holds the staged binary and the manifest.
        let dist = build_dir.join("dist");
        assert!(dist.join("bin1").is_file());
        let text = std::fs::read_to_string(dist.join("zpr-build-report.yaml")).unwrap();

        // The report names the built commit and the requested ref.
        let reread = report(&text);
        assert_eq!(
            reread["repositories"]["zl-zpr"].as_str(),
            Some(sha.as_str())
        );
        assert_eq!(reread["resolved"]["requested_ref"].as_str(), Some("main"));

        // The diagnostic block records the binary digest and the source repo.
        assert!(text.contains("bin1"), "{text}");
        assert!(text.contains("from: zl-zpr"), "{text}");
        // A sha256 is 64 hex characters; spot-check one is present.
        assert!(
            text.lines()
                .any(|line| line.contains("sha256:") && line.trim().len() >= 64),
            "no sha256 in manifest: {text}"
        );
        // Toolchain stamps, per repository: rustc exists on any machine that
        // builds this tool, and the host block keeps only os and arch.
        assert!(
            reread["resolved"]["toolchains"]["zl-zpr"]["rustc"]
                .as_str()
                .is_some_and(|line| line.starts_with("rustc ")),
            "{text}"
        );
        assert!(reread["resolved"]["host"]["rustc"].is_null(), "{text}");

        // The worktree was pruned on success (no --keep).
        assert!(!build_dir.join("src").join("zl-zpr").exists());
        // The source checkout has no lingering worktree entry.
        let listing = crate::git::git(&workspace.join("zl-zpr"), &["worktree", "list"]).unwrap();
        assert_eq!(listing.lines().count(), 1, "{listing}");
    }

    /// A plain build records its timings for the next run: the history file
    /// is written and holds the passed build phase.
    #[test]
    fn a_plain_build_writes_timings() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join(".zpr-build").join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();
        let path = timings::timings_path(tmp.path());

        let recipes = vec![ok_recipe()];
        let selection = no_tiers();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.timings = Some(&path);
        assert!(execute_build(&in_).unwrap());

        let timings = timings::load(&path).expect("timings.yaml written");
        assert!(timings.phases.contains_key(&Phase::Build), "{timings:?}");
    }

    /// A timing history that cannot be written does not fail the build: it
    /// is a warning on stderr, sent before `Done` so every listener sees it.
    #[test]
    fn an_unwritable_timing_history_is_a_warning_before_done() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();
        // `.zpr-build` is a file, so no history can be written below it.
        std::fs::write(tmp.path().join(".zpr-build"), "").unwrap();
        let path = timings::timings_path(tmp.path());

        let recipes = vec![ok_recipe()];
        let selection = no_tiers();
        let recorder = Recorder::default();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.listener = &recorder;
        in_.timings = Some(&path);
        assert!(execute_build(&in_).unwrap());

        let events = recorder.events();
        let warning = events.iter().position(|event| {
            matches!(event, Event::Message(progress::Level::Err, text)
                if text.starts_with(&format!("warning: cannot write {}: ", path.display())))
        });
        assert!(warning.is_some(), "{events:?}");
        assert_eq!(events.last(), Some(&Event::Done { ok: true }));
    }

    /// Verification must cover the **whole distribution** the recipe table
    /// stages, not just the repositories the set happened to name: a set
    /// naming one repository used to derive `expected` from its own
    /// worktrees, so a tarball with a fraction of the binaries "verified"
    /// (Codex review on PR #8). A recipe with no worktree means its binaries
    /// cannot exist, and the build must fail rather than emit a subset.
    #[test]
    fn execute_build_fails_verification_when_the_set_skips_a_recipe() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        // The table stages bin1 (buildable here) and bin2 from a repository
        // the set does not name — so bin2 can never be staged.
        let recipes = vec![
            ok_recipe(),
            recipes::Recipe {
                repo: "zl-zpr-absent",
                steps: &[],
                staged: &[recipes::Staged {
                    name: "bin2",
                    source: "out/bin2",
                    version: false,
                }],
                stamps: &[],
            },
        ];
        let ok = execute_build(&inputs(
            &resolved,
            &build_dir,
            &recipes,
            true,
            false,
            &no_tiers(),
        ))
        .unwrap();
        assert!(!ok, "a subset of the distribution must not verify");
    }

    /// `--keep` leaves the worktree in place after a successful run.
    #[test]
    fn execute_build_keep_leaves_worktrees() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let ok = execute_build(&inputs(
            &resolved,
            &build_dir,
            &recipes,
            true,
            true,
            &no_tiers(),
        ))
        .unwrap();
        assert!(ok);
        assert!(build_dir.join("src").join("zl-zpr").exists());
    }

    /// Without `--no-tarball` a `zpr-set-<name>-linux-<arch>.tar.gz` lands in
    /// `dist/`.
    #[test]
    fn execute_build_writes_tarball_unless_disabled() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let ok = execute_build(&inputs(
            &resolved,
            &build_dir,
            &recipes,
            false,
            false,
            &no_tiers(),
        ))
        .unwrap();
        assert!(ok);

        let arch = std::env::consts::ARCH;
        let tarball = build_dir
            .join("dist")
            .join(format!("zpr-build-t-linux-{arch}.tar.gz"));
        assert!(tarball.is_file(), "missing {}", tarball.display());
    }

    // -- the unit tier through execute_build (task B4, zipline#61) -------------

    /// A unit-tier run records `tiers.unit` in the emitted manifest with the
    /// per-repository breakdown matching what ran: the fixture's `make test`
    /// passes, so the tier and its one repository are both `passed`.
    #[test]
    fn execute_build_records_a_passing_unit_tier_in_the_manifest() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let selection = tiers::Selection::parse(Some("unit")).unwrap();
        let ok = execute_build(&inputs(
            &resolved, &build_dir, &recipes, true, false, &selection,
        ))
        .unwrap();
        assert!(ok, "a passing tier must not fail the build");

        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        assert!(text.contains("tiers:"), "{text}");
        assert!(text.contains("unit:"), "{text}");
        assert!(text.contains("status: passed"), "{text}");
        assert!(text.contains("zl-zpr: passed"), "{text}");
        // The tier ran in the worktree, and the step's log was written.
        assert!(build_dir.join("logs").join("zl-zpr-test.log").exists());
    }

    /// A failing `make test` fails the tier and the run (exit-1 path), the
    /// manifest still lands (spec-003: emitted whenever the gates pass)
    /// recording `tiers.unit.status: failed` with the repository's entry
    /// naming the failing step, and the worktree survives for debugging.
    #[test]
    fn execute_build_records_a_failing_unit_tier_and_returns_failure() {
        let (_tmp, workspace, _sha) =
            workspace_with_repo_and_makefile("test:\n\t@echo broken; exit 1\n");
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let selection = tiers::Selection::parse(Some("unit")).unwrap();
        let ok = execute_build(&inputs(
            &resolved, &build_dir, &recipes, true, false, &selection,
        ))
        .unwrap();
        assert!(!ok, "a failing tier must fail the run");

        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        assert!(text.contains("status: failed"), "{text}");
        assert!(text.contains("`test`"), "failing step not named: {text}");
        // The worktree is retained on a tier failure, like a build failure:
        // the failing tests are what a person debugs with.
        assert!(build_dir.join("src").join("zl-zpr").exists());
    }

    /// `--test none` still emits `tiers` empty — the #59/#60 output shape,
    /// byte-unchanged (approved Q3) — and prunes worktrees as before.
    #[test]
    fn execute_build_test_none_emits_empty_tiers_as_before() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let ok = execute_build(&inputs(
            &resolved,
            &build_dir,
            &recipes,
            true,
            false,
            &no_tiers(),
        ))
        .unwrap();
        assert!(ok);
        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        assert!(!text.contains("tiers:"), "{text}");
        assert!(!build_dir.join("src").join("zl-zpr").exists());
        // ...but never silently (zipline#87): the request and the gap are
        // spelled out for the reader.
        assert!(text.contains("tests_requested: none"), "{text}");
        assert!(text.contains("no tests ran (--test none)"), "{text}");
    }

    /// A set gated on `--test unit` alone must say so (zipline#87): the
    /// request is recorded, every unselected tier lands in `tests_skipped`
    /// with the reason, and `notes` spells out for a human that the
    /// integration tiers never ran. `tiers:` itself is unchanged.
    #[test]
    fn execute_build_unit_only_records_unselected_tiers() {
        let (_tmp, workspace, _sha) = workspace_with_repo_and_makefile("test:\n\t@echo ok\n");
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let selection = tiers::Selection::parse(Some("unit")).unwrap();
        let ok = execute_build(&inputs(
            &resolved, &build_dir, &recipes, true, false, &selection,
        ))
        .unwrap();
        assert!(ok);

        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        assert!(text.contains("tests_requested: unit"), "{text}");
        assert!(text.contains("tests_skipped:"), "{text}");
        assert!(text.contains("netns: not selected (--test unit)"), "{text}");
        assert!(
            text.contains("docker: not selected (--test unit)"),
            "{text}"
        );
        assert!(
            text.contains("netns integration tests did NOT run: not selected (--test unit)"),
            "{text}"
        );
        assert!(
            text.contains("docker end-to-end tests did NOT run: not selected (--test unit)"),
            "{text}"
        );
        // The unit tier itself ran and is not listed as skipped.
        assert!(!text.contains("unit: not selected"), "{text}");
        assert!(!text.contains("unit tests did NOT run"), "{text}");
        // A run that left tiers out proves nothing: no tag message.
        assert!(!build_dir.join("dist").join(TAG_MESSAGE_FILE).exists());
    }

    /// Operator context from `--note` lands in `notes` after the generated
    /// lines, verbatim (zipline#87).
    #[test]
    fn execute_build_appends_operator_notes() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let notes = vec!["netns run by hand; see zipline#82".to_string()];
        let selection = no_tiers();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.notes = &notes;
        assert!(execute_build(&in_).unwrap());

        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        let generated = text.find("no tests ran (--test none)").expect(&text);
        let operator = text.find("netns run by hand; see zipline#82").expect(&text);
        assert!(generated < operator, "operator note must come last: {text}");
    }

    // -- the netns and docker tiers in the manifest (task B5, zipline#62) -------

    /// A probe-skipped tier serializes as `status: skipped` with the probe's
    /// reason and no repos breakdown — visible in the manifest, never
    /// presented as coverage (zipline#62).
    #[test]
    fn tier_skipped_serializes_status_and_reason() {
        let tier = Tier::skipped("docker not found");
        let yaml = serde_yaml_ng::to_string(&tier).unwrap();
        assert!(yaml.contains("status: skipped"), "{yaml}");
        assert!(yaml.contains("reason: docker not found"), "{yaml}");
        assert!(!yaml.contains("repos:"), "{yaml}");
    }

    /// A selected tier whose probe failed (default selection, approved Q1 on
    /// zipline#62) is recorded `skipped` with the reason in the emitted
    /// manifest, and the skip does not fail the run.
    #[test]
    fn execute_build_records_a_probe_skipped_tier() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let selection = tiers::Selection::parse(Some("docker")).unwrap();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.docker_skip = Some("docker not found".to_string());
        let ok = execute_build(&in_).unwrap();
        assert!(ok, "a probe skip must not fail the run");

        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        assert!(text.contains("docker:"), "{text}");
        assert!(text.contains("status: skipped"), "{text}");
        assert!(text.contains("reason: docker not found"), "{text}");
    }

    /// Runs `--test proof` over the fixture repository with `files` committed
    /// to it. Returns whether the run passed and the report's proof tier.
    fn run_proof_tier(files: &[(&str, &str)], skip: Option<&str>) -> (bool, serde_yaml_ng::Value) {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let repo = workspace.join(MONOREPO);
        for (path, body) in files {
            let path = repo.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }
        setup_git(&repo, &["add", "-A"]);
        let identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"];
        let commit = ["commit", "--no-gpg-sign", "--allow-empty", "-m", "proofs"];
        setup_git(&repo, &[&identity[..], &commit[..]].concat());
        let mut resolved = fixture_resolved(&workspace);
        resolved[0].sha = setup_git(&repo, &["rev-parse", "HEAD"]);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&repo]).unwrap();

        let recipes = vec![ok_recipe()];
        let selection = tiers::Selection::parse(Some("proof")).unwrap();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.proof_skip = skip.map(str::to_string);
        let ok = execute_build(&in_).unwrap();
        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        (ok, report(&text)["resolved"]["tiers"]["proof"].clone())
    }

    /// The proof tier runs the listed script from the built commit's
    /// worktree, and its exit status decides the run.
    #[test]
    fn execute_build_runs_the_proof_tier() {
        const SCRIPT: &str = "visaservice/libeval/verify.sh";
        const OTHER: (&str, &str) = ("visaservice/vs/verify.sh", "exit 0\n");
        // Passes only when run from the root of the worktree.
        let (ok, tier) = run_proof_tier(
            &[(SCRIPT, "test -f visaservice/libeval/verify.sh\n"), OTHER],
            None,
        );
        assert!(ok, "{tier:?}");
        assert_eq!(tier["status"].as_str(), Some("passed"));
        assert_eq!(tier["repos"]["libeval"].as_str(), Some("passed"));

        let (ok, tier) = run_proof_tier(&[(SCRIPT, "exit 1\n"), OTHER], None);
        assert!(!ok, "a proof that does not hold must fail the run");
        assert_eq!(tier["status"].as_str(), Some("failed"));
        let entry = tier["repos"]["libeval"].as_str().unwrap();
        assert!(entry.starts_with("failed at `verify`"), "{entry}");
    }

    /// A commit without a listed script, or with an unlisted one, fails the
    /// proof tier; a failed probe skips it with the reason.
    #[test]
    fn execute_build_never_reports_missing_proofs_as_passed() {
        let (ok, tier) = run_proof_tier(&[], None);
        assert!(!ok);
        assert_eq!(tier["status"].as_str(), Some("failed"));

        let (ok, tier) = run_proof_tier(&[("core/verify.sh", "exit 0\n")], None);
        assert!(!ok);
        assert_eq!(tier["status"].as_str(), Some("failed"));
        let reason = tier["reason"].as_str().unwrap();
        assert!(reason.contains("core/verify.sh"), "{reason}");

        let (ok, tier) = run_proof_tier(&[], Some("missing: unzip"));
        assert!(ok, "a probe skip must not fail the run");
        assert_eq!(tier["status"].as_str(), Some("skipped"));
        assert_eq!(tier["reason"].as_str(), Some("missing: unzip"));
    }

    /// The phase events a recorder saw: `PhaseStarted`/`PhaseFinished` and
    /// `Done`, in order, without the step, line and message events.
    fn phase_events(recorder: &Recorder) -> Vec<Event> {
        recorder
            .events()
            .into_iter()
            .filter(|event| {
                matches!(
                    event,
                    Event::PhaseStarted(_) | Event::PhaseFinished(..) | Event::Done { .. }
                )
            })
            .collect()
    }

    /// A unit-only run reports the build phase and the unit phase, each
    /// started and passed, and `Done { ok: true }` as the very last event.
    #[test]
    fn execute_build_emits_phase_events_for_a_unit_only_run() {
        let (_tmp, workspace, _sha) = workspace_with_repo_and_makefile("test:\n\t@echo ok\n");
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let selection = tiers::Selection::parse(Some("unit")).unwrap();
        let recorder = Recorder::default();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.listener = &recorder;
        assert!(execute_build(&in_).unwrap());

        assert_eq!(
            phase_events(&recorder),
            [
                Event::PhaseStarted(Phase::Build),
                Event::PhaseFinished(Phase::Build, PhaseOutcome::Passed),
                Event::PhaseStarted(Phase::Unit),
                Event::PhaseFinished(Phase::Unit, PhaseOutcome::Passed),
                Event::Done { ok: true },
            ]
        );
        assert_eq!(recorder.events().last(), Some(&Event::Done { ok: true }));
    }

    /// A tier its probe skipped is reported only as finished `Skipped`, with
    /// the reason the build report records, and never as started.
    #[test]
    fn execute_build_emits_skipped_for_a_probe_skipped_tier() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let selection = tiers::Selection::parse(Some("netns")).unwrap();
        let recorder = Recorder::default();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.netns_runner = Some(Err("no route to run netns".to_string()));
        in_.listener = &recorder;
        assert!(execute_build(&in_).unwrap());

        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        let reason = report(&text)["resolved"]["tiers"]["netns"]["reason"]
            .as_str()
            .unwrap()
            .to_string();
        let events = phase_events(&recorder);
        assert!(
            events.contains(&Event::PhaseFinished(
                Phase::Netns,
                PhaseOutcome::Skipped(reason)
            )),
            "{events:?}"
        );
        assert!(
            !events.contains(&Event::PhaseStarted(Phase::Netns)),
            "{events:?}"
        );
    }

    /// A worktree that cannot be created ends the build phase `Failed`
    /// before the run's error, so no listener is left with a running phase.
    #[test]
    fn execute_build_finishes_the_build_phase_when_a_worktree_fails() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let mut resolved = fixture_resolved(&workspace);
        resolved[0].sha = "0".repeat(40);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let selection = no_tiers();
        let recorder = Recorder::default();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.listener = &recorder;
        assert!(execute_build(&in_).is_err());
        assert_eq!(
            phase_events(&recorder),
            [
                Event::PhaseStarted(Phase::Build),
                Event::PhaseFinished(Phase::Build, PhaseOutcome::Failed),
                Event::Done { ok: false },
            ]
        );
    }

    /// A run that fails with an error still ends with `Done { ok: false }`.
    #[test]
    fn execute_build_ends_with_done_even_on_an_error() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        // No prepared build directory, and a file where `src/` must go: the
        // run cannot even create its worktree directory.
        let build_dir = tmp.path().join("t");
        std::fs::create_dir_all(&build_dir).unwrap();
        std::fs::write(build_dir.join("src"), "").unwrap();

        let recipes = vec![ok_recipe()];
        let selection = no_tiers();
        let recorder = Recorder::default();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.listener = &recorder;
        assert!(execute_build(&in_).is_err());
        assert_eq!(recorder.events().last(), Some(&Event::Done { ok: false }));
    }

    /// An explicitly requested tier whose probe fails is refused before
    /// anything is built, and the run still writes the build report: the
    /// tier recorded `skipped` with the probe's reason, the refusal failing
    /// the run (exit 1), and no worktree created.
    #[test]
    fn execute_build_reports_an_explicit_tier_that_failed_its_probe() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        // A Linux host with every netns prerequisite but no docker at all.
        let probes = tiers::Probes {
            linux: true,
            x86_64: true,
            missing_proof_tools: Vec::new(),
            unprivileged_userns: true,
            valkey_server: Some(PathBuf::from("/usr/bin/valkey-server")),
            python3: true,
            nft_nat: Some(true),
            docker: false,
            docker_compose: false,
            docker_daemon: false,
        };
        let selection = tiers::Selection::parse(Some("unit,docker")).unwrap();
        let gates = gate_tiers(&selection, &probes);
        assert_eq!(gates.refused.len(), 1, "only docker is refused");

        let recipes = vec![ok_recipe()];
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.refused = gates.refused;
        let ok = execute_build(&in_).unwrap();
        assert!(!ok, "an explicit request that cannot run must fail the run");
        assert!(
            !build_dir.join("src").join(MONOREPO).exists(),
            "nothing may be built for a refused run"
        );

        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        let yaml = report(&text);
        let docker = &yaml["resolved"]["tiers"]["docker"];
        assert_eq!(docker["status"].as_str(), Some("skipped"), "{text}");
        assert_eq!(
            docker["reason"].as_str(),
            Some("--test docker was requested but cannot run: docker not found"),
            "{text}"
        );
        assert_eq!(
            yaml["resolved"]["tests_requested"].as_str(),
            Some("unit,docker")
        );
        assert_eq!(
            yaml["resolved"]["tests_skipped"]["unit"].as_str(),
            Some("not run: requested tier docker cannot run"),
            "{text}"
        );
    }

    /// The netns tier's manifest entry records how it was privileged
    /// (zipline#192): `privilege: userns` for a host-route run in an
    /// unprivileged user namespace, `privilege: container` for the docker
    /// fallback — never conflated, and absent entirely on a skipped tier.
    #[test]
    fn tier_records_the_netns_privilege_distinctly() {
        let outcome = tiers::TierOutcome {
            passed: true,
            repos: BTreeMap::new(),
        };

        let userns =
            Tier::from_outcome(&outcome).with_privilege(tiers::NetnsRunner::Host.privilege());
        let yaml = serde_yaml_ng::to_string(&userns).unwrap();
        assert!(yaml.contains("privilege: userns"), "{yaml}");

        let container = Tier::from_outcome(&outcome).with_privilege(
            tiers::NetnsRunner::Container {
                host_reason: "missing: python3".to_string(),
            }
            .privilege(),
        );
        let yaml = serde_yaml_ng::to_string(&container).unwrap();
        assert!(yaml.contains("privilege: container"), "{yaml}");
        assert!(!yaml.contains("userns"), "{yaml}");

        // No privilege claimed: the field is absent, not defaulted — a
        // skipped tier and the docker tier must never carry one.
        let unclaimed = Tier::skipped("missing: python3");
        let yaml = serde_yaml_ng::to_string(&unclaimed).unwrap();
        assert!(!yaml.contains("privilege:"), "{yaml}");
    }

    /// A stored no-route selection (`Err`) is recorded `skipped` with the
    /// selector's two-route reason, verbatim — the manifest and the selector
    /// can never disagree because the reason is carried, not recomputed
    /// (zipline#92 step 6).
    #[test]
    fn execute_build_records_a_no_route_selection_with_both_gaps() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let selection = tiers::Selection::parse(Some("netns")).unwrap();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.netns_runner = Some(Err(
            "missing: valkey-server; docker fallback unavailable: docker daemon not reachable"
                .to_string(),
        ));
        let ok = execute_build(&in_).unwrap();
        assert!(ok, "a no-route skip must not fail the run");

        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        assert!(text.contains("status: skipped"), "{text}");
        assert!(
            text.contains(
                "missing: valkey-server; docker fallback unavailable: \
                 docker daemon not reachable"
            ),
            "{text}"
        );
    }

    /// A stored `Host` runner runs the tier and the manifest's privilege is
    /// derived from it (zipline#92 step 6; zipline#192). The fixture
    /// worktree has no integration-test scripts, so every script fails —
    /// which is exactly what proves the tier *ran*, and a failed tier still
    /// records how it was privileged.
    #[test]
    fn execute_build_derives_the_manifest_provenance_from_the_host_runner() {
        let (_tmp, workspace, _sha) = workspace_with_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let selection = tiers::Selection::parse(Some("netns")).unwrap();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.netns_runner = Some(Ok(tiers::NetnsRunner::Host));
        let ok = execute_build(&in_).unwrap();
        assert!(!ok, "the fixture has no scripts, so the tier must fail");

        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        assert!(text.contains("netns:"), "{text}");
        assert!(text.contains("status: failed"), "{text}");
        assert!(text.contains("privilege: userns"), "{text}");
        // A host-route run carries no container note (zipline#93): the note
        // exists only when the fallback actually ran.
        assert!(
            !text.contains("privileged Docker container"),
            "a host run must not claim the container route: {text}"
        );
    }

    /// [`workspace_with_repo`] whose committed repository also carries an
    /// `integration-test/Makefile` with a fake `docker-test` target — enough
    /// for the container route to "run" each script without a live docker
    /// (zipline#93).
    fn workspace_with_docker_runner_repo() -> (tempfile::TempDir, PathBuf, String) {
        let (tmp, workspace, _seed) =
            workspace_with_repo_and_makefile("test:\n\t@echo unit tested\n");
        let repo = workspace.join("zl-zpr");
        let dir = repo.join("core").join("integration-test");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("Makefile"),
            "docker-test:\n\t@echo container ran $(TEST) in $(WORKSPACE)\n",
        )
        .unwrap();
        setup_git(&repo, &["config", "user.name", "zpr-dev tests"]);
        setup_git(&repo, &["config", "user.email", "tests@example.invalid"]);
        setup_git(&repo, &["config", "commit.gpgsign", "false"]);
        setup_git(&repo, &["add", "-A"]);
        setup_git(&repo, &["commit", "-m", "docker runner"]);
        setup_git(&repo, &["push", "origin", "HEAD:main"]);
        let sha = setup_git(&repo, &["rev-parse", "HEAD"]);
        (tmp, workspace, sha)
    }

    /// The container route end to end through `execute_build` (zipline#93
    /// step 5, zipline#87 test style): a stored `Container` runner runs
    /// every script through
    /// `make docker-test`, the manifest records `privilege: container`, and
    /// `resolved.notes` carries the generated coverage note quoting the real
    /// host-route failure. The fake `docker-test` target echoes instead of
    /// running docker, so the test needs no daemon.
    #[test]
    fn execute_build_container_run_records_provenance_and_coverage_note() {
        let (_tmp, workspace, _sha) = workspace_with_docker_runner_repo();
        let resolved = fixture_resolved(&workspace);
        let tmp = tempfile::tempdir().unwrap();
        let build_dir = tmp.path().join("t");
        prepare_build_dir(&build_dir, false, &[&workspace.join("zl-zpr")]).unwrap();

        let recipes = vec![ok_recipe()];
        let selection = tiers::Selection::parse(Some("netns")).unwrap();
        let mut in_ = inputs(&resolved, &build_dir, &recipes, true, false, &selection);
        in_.netns_runner = Some(Ok(tiers::NetnsRunner::Container {
            host_reason: format!("missing: {}", tiers::MISSING_USERNS),
        }));
        let ok = execute_build(&in_).unwrap();
        assert!(
            !ok,
            "a2a's prep build has no cargo project in the fixture, so the tier must fail — \
             which also proves a failed container run still records its provenance"
        );

        let text =
            std::fs::read_to_string(build_dir.join("dist").join("zpr-build-report.yaml")).unwrap();
        assert!(text.contains("netns:"), "{text}");
        assert!(text.contains("status: failed"), "{text}");
        assert!(text.contains("privilege: container"), "{text}");
        // The prep-less scripts every core carries went through make and
        // passed; a2a failed at its host-side prep build (no cargo project
        // in the fixture) — recorded per script, exactly as on the host
        // route.
        assert!(
            text.contains("oidc-file-interplay-test.sh: passed"),
            "{text}"
        );
        assert!(text.contains("zode-ping-test.sh: passed"), "{text}");
        assert!(text.contains("fake-idp-smoke-test.sh: passed"), "{text}");
        assert!(text.contains("a2a-pubkey-test.sh"), "{text}");
        assert!(text.contains("security-ph"), "{text}");
        // The generated coverage note quotes the actual host-route failure.
        assert!(
            text.contains(&format!(
                "netns integration tests ran in a privileged Docker container, \
                 not on the host (host route unavailable: missing: {})",
                tiers::MISSING_USERNS
            )),
            "{text}"
        );
        // The scripts ran through make: the per-script log carries the fake
        // target's output, proving the invocation shape end to end.
        let log = std::fs::read_to_string(
            build_dir
                .join("logs")
                .join("netns-oidc-file-interplay-test.sh.log"),
        )
        .unwrap();
        assert!(
            log.contains("container ran oidc-file-interplay-test.sh"),
            "make docker-test did not run: {log}"
        );
    }

    // -- coverage summary: tests_skipped and notes (zipline#87) ----------------

    fn passed() -> Tier {
        Tier::from_outcome(&tiers::TierOutcome {
            passed: true,
            repos: BTreeMap::new(),
        })
    }

    fn failed() -> Tier {
        Tier::from_outcome(&tiers::TierOutcome {
            passed: false,
            repos: BTreeMap::new(),
        })
    }

    fn results(entries: &[(&str, Tier)]) -> BTreeMap<String, Tier> {
        entries
            .iter()
            .map(|(name, tier)| (name.to_string(), tier.clone()))
            .collect()
    }

    /// A run that selected everything and passed everything has nothing to
    /// confess: both fields are empty, so they are omitted from the YAML.
    #[test]
    fn coverage_is_silent_on_a_clean_full_run() {
        let selection = tiers::Selection::parse(None).unwrap();
        let tiers = results(&[
            ("unit", passed()),
            ("proof", passed()),
            ("netns", passed()),
            ("docker", passed()),
        ]);
        let coverage = coverage_summary(&selection, &tiers, false, None, &[]);
        assert!(coverage.skipped.is_empty(), "{coverage:?}");
        assert!(coverage.notes.is_empty(), "{coverage:?}");
    }

    /// `--test unit` leaves the other tiers unselected: each is
    /// recorded with the request that left it out, and the notes say in
    /// plain words that the integration tests did not run — in tier order.
    #[test]
    fn coverage_marks_unselected_tiers_not_selected() {
        let selection = tiers::Selection::parse(Some("unit")).unwrap();
        let tiers = results(&[("unit", passed())]);
        let coverage = coverage_summary(&selection, &tiers, false, None, &[]);
        assert_eq!(
            coverage.skipped,
            BTreeMap::from([
                (
                    "proof".to_string(),
                    "not selected (--test unit)".to_string()
                ),
                (
                    "netns".to_string(),
                    "not selected (--test unit)".to_string()
                ),
                (
                    "docker".to_string(),
                    "not selected (--test unit)".to_string()
                ),
            ])
        );
        assert_eq!(
            coverage.notes,
            vec![
                "formal proofs did NOT run: not selected (--test unit)",
                "netns integration tests did NOT run: not selected (--test unit)",
                "docker end-to-end tests did NOT run: not selected (--test unit)",
            ]
        );
    }

    /// `--test none` is one note, not one per tier: the reader needs the
    /// fact, not the enumeration. `tests_skipped` still lists every tier.
    #[test]
    fn coverage_test_none_is_a_single_note() {
        let selection = tiers::Selection::parse(Some("none")).unwrap();
        let coverage = coverage_summary(&selection, &BTreeMap::new(), false, None, &[]);
        assert_eq!(coverage.skipped.len(), tiers::known().len(), "{coverage:?}");
        assert_eq!(coverage.skipped["unit"], "not selected (--test none)");
        assert_eq!(coverage.notes, vec!["no tests ran (--test none)"]);
    }

    /// A probe-skipped tier keeps the probe's reason — the same text as
    /// `tiers.<name>.reason` — so the two never disagree.
    #[test]
    fn coverage_reuses_a_probe_skip_reason() {
        let selection = tiers::Selection::parse(None).unwrap();
        let tiers = results(&[
            ("unit", passed()),
            ("proof", passed()),
            ("netns", Tier::skipped("missing: python3, valkey-server")),
            ("docker", passed()),
        ]);
        let coverage = coverage_summary(&selection, &tiers, false, None, &[]);
        assert_eq!(
            coverage.skipped,
            BTreeMap::from([(
                "netns".to_string(),
                "missing: python3, valkey-server".to_string()
            )])
        );
        assert_eq!(
            coverage.notes,
            vec!["netns integration tests did NOT run: missing: python3, valkey-server"]
        );
    }

    /// A failed tier is not "skipped" — it ran — but it is a shortcoming the
    /// notes must name, after the not-run lines.
    #[test]
    fn coverage_notes_a_failed_tier_after_the_not_run_lines() {
        let selection = tiers::Selection::parse(Some("unit")).unwrap();
        let tiers = results(&[("unit", failed())]);
        let coverage = coverage_summary(&selection, &tiers, false, None, &[]);
        assert!(!coverage.skipped.contains_key("unit"), "{coverage:?}");
        assert_eq!(
            coverage.notes,
            vec![
                "formal proofs did NOT run: not selected (--test unit)",
                "netns integration tests did NOT run: not selected (--test unit)",
                "docker end-to-end tests did NOT run: not selected (--test unit)",
                "unit tests FAILED; see tiers.unit.repos",
            ]
        );
    }

    /// The terminal summary names the tiers that actually failed, one line
    /// each (zipline#280: a run where only netns failed, unit not even
    /// selected, printed "unit tier failed; see tiers.unit"). An explicitly
    /// requested tier that could not run is recorded `skipped` and says so,
    /// rather than claiming its tests failed.
    #[test]
    fn tier_failure_lines_name_each_failed_tier_by_its_status() {
        let tiers = results(&[("netns", failed())]);
        assert_eq!(
            tier_failure_lines(&["netns"], &tiers),
            ["netns tier failed; see tiers.netns in the build report"]
        );
        let tiers = results(&[
            ("unit", failed()),
            ("netns", Tier::skipped("runner too old")),
            ("docker", failed()),
        ]);
        assert_eq!(
            tier_failure_lines(&["unit", "netns", "docker"], &tiers),
            [
                "unit tier failed; see tiers.unit in the build report",
                "netns tier was requested but could not run; see tiers.netns in the build report",
                "docker tier failed; see tiers.docker in the build report",
            ]
        );
    }

    /// When the build itself failed no tier ran, whatever was selected: the
    /// selected tiers are recorded not run for that reason, and the
    /// unselected ones keep their own.
    #[test]
    fn coverage_build_failure_marks_selected_tiers_not_run() {
        let selection = tiers::Selection::parse(Some("unit,netns")).unwrap();
        let coverage = coverage_summary(&selection, &BTreeMap::new(), true, None, &[]);
        assert_eq!(coverage.skipped["unit"], "not run: build failed");
        assert_eq!(coverage.skipped["netns"], "not run: build failed");
        assert_eq!(
            coverage.skipped["docker"],
            "not selected (--test unit,netns)"
        );
        assert_eq!(coverage.notes.len(), tiers::known().len(), "{coverage:?}");
    }

    /// The netns container note (zipline#93): present iff the fallback ran,
    /// placed after the tier-status lines and before the operator notes,
    /// quoting the host reason verbatim.
    #[test]
    fn coverage_places_the_container_note_before_operator_notes() {
        let selection = tiers::Selection::parse(None).unwrap();
        let tiers = results(&[
            ("unit", passed()),
            ("proof", passed()),
            ("netns", passed()),
            ("docker", passed()),
        ]);
        let note = "netns integration tests ran in a privileged Docker container, \
                    not on the host (host route unavailable: missing: valkey-server)";
        let operator = vec!["operator text".to_string()];
        let coverage = coverage_summary(&selection, &tiers, false, Some(note), &operator);
        assert_eq!(coverage.notes, vec![note, "operator text",]);
    }

    // -- coredns.ref and resolution (org-zpr/zl-zipline#311) -------------------

    const PIN: &str = "39d49be4c019bbfd9bf535af171dbab0b3aa3d45";

    /// One line of 40 lowercase hex characters is accepted, with or without
    /// its trailing newline.
    #[test]
    fn read_coredns_ref_accepts_one_full_sha_line() {
        assert_eq!(read_coredns_ref(PIN).unwrap(), PIN);
        assert_eq!(read_coredns_ref(&format!("{PIN}\n")).unwrap(), PIN);
    }

    /// A short sha, a branch name, two lines, an empty file, uppercase hex
    /// and a CRLF ending are all errors naming the file.
    #[test]
    fn read_coredns_ref_rejects_everything_else_naming_the_file() {
        let two_lines = format!("{PIN}\n{PIN}\n");
        let crlf = format!("{PIN}\r\n");
        let upper = PIN.to_uppercase();
        for text in [
            "39d49be",
            "main",
            two_lines.as_str(),
            "",
            "\n",
            upper.as_str(),
            crlf.as_str(),
        ] {
            let error = read_coredns_ref(text)
                .expect_err(&format!("{text:?} must be rejected"))
                .to_string();
            assert!(error.contains("coredns.ref"), "{error}");
        }
    }

    /// A monorepo fixture (`zl-zpr`, carrying `coredns.ref` when `pin` is
    /// given) and a CoreDNS fixture (`zl-zpr-coredns`) side by side; returns
    /// the temp dir, the two paths and the CoreDNS commit.
    fn resolution_fixture(pin: Option<&str>) -> (tempfile::TempDir, PathBuf, PathBuf, String) {
        let tmp = tempfile::tempdir().unwrap();
        let init = |name: &str, files: &[(&str, String)]| {
            let dir = tmp.path().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            setup_git(&dir, &["init", "-q", "-b", "main"]);
            setup_git(&dir, &["config", "user.name", "zpr-dev tests"]);
            setup_git(&dir, &["config", "user.email", "tests@example.invalid"]);
            setup_git(&dir, &["config", "commit.gpgsign", "false"]);
            for (path, body) in files {
                std::fs::write(dir.join(path), body).unwrap();
            }
            setup_git(&dir, &["add", "-A"]);
            setup_git(&dir, &["commit", "-q", "-m", "seed"]);
            dir
        };
        let coredns = init("zl-zpr-coredns", &[("README.md", "coredns\n".to_string())]);
        let coredns_sha = setup_git(&coredns, &["rev-parse", "HEAD"]);
        let mut files = vec![("README.md", "zl-zpr\n".to_string())];
        if let Some(pin) = pin {
            files.push(("coredns.ref", pin.replace("{coredns}", &coredns_sha)));
        }
        let root = init("zl-zpr", &files);
        (tmp, root, coredns, coredns_sha)
    }

    /// Resolution names exactly this repository at `REF` and CoreDNS at the
    /// pin `coredns.ref` holds in that commit.
    #[test]
    fn resolve_names_the_monorepo_and_the_coredns_pin() {
        let (_tmp, root, coredns, coredns_sha) = resolution_fixture(Some("{coredns}\n"));
        let resolved = resolve(&root, "HEAD", &coredns).unwrap();
        let repos: Vec<&str> = resolved.iter().map(|r| r.repo.as_str()).collect();
        assert_eq!(repos, ["zl-zpr", "zl-zpr-coredns"]);
        assert_eq!(resolved[0].sha, setup_git(&root, &["rev-parse", "HEAD"]));
        assert_eq!(resolved[1].sha, coredns_sha);
        assert_eq!(resolved[1].source, coredns);
        assert_eq!(build_name(&resolved[0].sha), resolved[0].sha[..12]);
    }

    /// A commit without `coredns.ref` fails naming the file.
    #[test]
    fn resolve_without_coredns_ref_fails_naming_it() {
        let (_tmp, root, coredns, _) = resolution_fixture(None);
        let error = resolve(&root, "HEAD", &coredns).unwrap_err().to_string();
        assert!(error.contains("coredns.ref"), "{error}");
    }

    /// A pin the CoreDNS checkout does not have fails naming the sha and
    /// the remedy; zpr-dev never fetches.
    #[test]
    fn resolve_with_an_unknown_coredns_commit_fails_naming_it() {
        let (_tmp, root, coredns, _) = resolution_fixture(Some(PIN));
        let error = resolve(&root, "HEAD", &coredns).unwrap_err().to_string();
        assert!(error.contains(PIN), "{error}");
        assert!(error.contains("fetch"), "{error}");
    }

    /// The pin is defined as a commit sha: an annotated tag's object id is
    /// rejected even though it peels to a commit the checkout has, so the
    /// report never records an id that is not the commit built.
    #[test]
    fn resolve_rejects_a_coredns_ref_naming_a_tag_object() {
        let (_tmp, root, coredns, _) = resolution_fixture(None);
        setup_git(&coredns, &["tag", "-a", "-m", "pin", "v1"]);
        let tag = setup_git(&coredns, &["rev-parse", "v1"]);
        std::fs::write(root.join("coredns.ref"), format!("{tag}\n")).unwrap();
        setup_git(&root, &["add", "-A"]);
        setup_git(&root, &["commit", "-q", "-m", "pin a tag"]);
        let error = resolve(&root, "HEAD", &coredns).unwrap_err().to_string();
        assert!(error.contains(&tag), "{error}");
        assert!(error.contains("not a commit"), "{error}");
    }

    /// The `dist/` the build verifies is exactly the eleven binaries it
    /// always held: `verify_dist`'s expectation is the recipe table's
    /// staged names.
    #[test]
    fn dist_binary_list_is_unchanged() {
        let mut expected: Vec<&str> = recipes::RECIPES
            .iter()
            .flat_map(|recipe| recipe.staged.iter().map(|staged| staged.name))
            .collect();
        expected.sort_unstable();
        assert_eq!(
            expected,
            [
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
                "zpt"
            ]
        );
    }

    // -- binary versions and the tag message (zl-zipline#328) ------------------

    /// `digest_binaries` records the first stdout line of `--version` for a
    /// binary marked `version`, raw, and never runs one that is not marked.
    #[test]
    fn digest_binaries_records_the_version_line_of_marked_binaries_only() {
        let tmp = tempfile::tempdir().unwrap();
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        // Both are symlinks to the checked-in fixture, which leaves
        // `<name>.ran` behind when it is run.
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-version");
        for name in ["tool", "server"] {
            std::os::unix::fs::symlink(&fixture, dist.join(name)).unwrap();
        }
        let recipe = recipes::Recipe {
            repo: "zl-zpr",
            steps: &[],
            staged: &[
                recipes::Staged {
                    name: "tool",
                    source: "unused",
                    version: true,
                },
                recipes::Staged {
                    name: "server",
                    source: "unused",
                    version: false,
                },
            ],
            stamps: &[],
        };
        let worktrees = vec![(&recipe, tmp.path().join("wt"))];
        let binaries = digest_binaries(&dist, &worktrees).unwrap();
        assert_eq!(
            binaries[0].version.as_deref(),
            Some("tool 1.2.3 (v0.2.0-3-gabcdef12)")
        );
        assert_eq!(binaries[1].version, None);
        assert!(
            !dist.join("server.ran").exists(),
            "a binary not marked `version` was run"
        );
    }

    // -- toolchain stamps (zl-zipline#346) -------------------------------------

    /// A recipe whose one stamp, `where`, prints the directory it runs in.
    fn pwd_stamp_recipe(dir: &'static str) -> recipes::Recipe {
        recipes::Recipe {
            repo: "zl-zpr",
            steps: &[],
            staged: &[],
            stamps: Box::leak(Box::new([recipes::Stamp {
                name: "where",
                program: "pwd",
                args: &[],
                dir,
            }])),
        }
    }

    /// Each stamp runs in its directory inside the worktree, because that is
    /// where a toolchain pin (`rust-toolchain.toml`, `go.mod`) is resolved
    /// from. Before zl-zipline#346 the tools ran in the invoking directory,
    /// so a pinned worktree could be recorded with the wrong toolchain.
    #[test]
    fn toolchain_stamps_run_in_the_build_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let worktree = tmp.path().canonicalize().unwrap().join("wt");
        std::fs::create_dir_all(worktree.join("sub")).unwrap();
        let recipe = pwd_stamp_recipe("sub");
        let stamps = toolchain_stamps(&[(&recipe, worktree.clone())]);
        let expected = worktree.join("sub").display().to_string();
        assert_eq!(stamps["zl-zpr"]["where"], expected);
    }

    /// A stamp whose directory does not exist (a build that failed before
    /// generating it) is absent, not an error, and its repository has no
    /// entry at all.
    #[test]
    fn toolchain_stamps_omit_a_missing_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let recipe = pwd_stamp_recipe("never-built");
        let stamps = toolchain_stamps(&[(&recipe, tmp.path().to_path_buf())]);
        assert!(stamps.is_empty(), "{stamps:?}");
    }

    /// A version is skip-serialized when absent, so the report's shape is
    /// unchanged for binaries that do not stamp one.
    #[test]
    fn binary_version_is_omitted_from_the_report_when_absent() {
        let mut report = proven_report();
        report.resolved.binaries.truncate(2);
        let text = report_yaml(&report).unwrap();
        assert!(
            text.contains("version: zpc 0.21.0 (v0.2.0-33-g01234567)"),
            "{text}"
        );
        // The report's own `version: 1` is at the top level.
        assert_eq!(text.matches("\n    version: ").count(), 1, "{text}");
    }

    /// One passing tier with the given per-repository entries.
    fn passed_with(repos: &[&str]) -> Tier {
        Tier::from_outcome(&tiers::TierOutcome {
            passed: true,
            repos: repos
                .iter()
                .map(|repo| (repo.to_string(), "passed".to_string()))
                .collect(),
        })
    }

    /// Records `line` as the version of `tool` that built `repo`.
    fn set_toolchain(report: &mut BuildReport, repo: &str, tool: &str, line: &str) {
        report
            .resolved
            .toolchains
            .entry(repo.to_string())
            .or_default()
            .insert(tool.to_string(), line.to_string());
    }

    /// A report that proves a known-good commit: `--test all`, nothing
    /// skipped, every tier passed. Two binaries carry a version, two do not.
    fn proven_report() -> BuildReport {
        let resolved = vec![
            Resolved {
                repo: MONOREPO.to_string(),
                source: PathBuf::from("unused"),
                reference: "HEAD".to_string(),
                sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
            },
            Resolved {
                repo: COREDNS.to_string(),
                source: PathBuf::from("unused"),
                reference: "coredns.ref".to_string(),
                sha: "39d49be4c019bbfd9bf535af171dbab0b3aa3d45".to_string(),
            },
        ];
        let mut report = new_report("0123456789ab", "HEAD", &resolved);
        report.resolved.built_at = "2026-12-07T15:41:26Z".to_string();
        report.resolved.host = BTreeMap::from(
            [("os", "linux"), ("arch", "x86_64")]
                .map(|(key, value)| (key.to_string(), value.to_string())),
        );
        set_toolchain(
            &mut report,
            MONOREPO,
            "rustc",
            "rustc 1.98.1 (48a229cea 2026-09-01)",
        );
        set_toolchain(
            &mut report,
            MONOREPO,
            "cargo",
            "cargo 1.98.1 (797e8a9bc 2026-08-05)",
        );
        set_toolchain(
            &mut report,
            MONOREPO,
            "go",
            "go version go1.27.0 linux/amd64",
        );
        set_toolchain(
            &mut report,
            COREDNS,
            "go",
            "go version go1.27.0 linux/amd64",
        );
        let binary = |name: &str, version: Option<&str>| Binary {
            name: name.to_string(),
            sha256: "00".repeat(32),
            bytes: 1,
            from: MONOREPO.to_string(),
            version: version.map(str::to_string),
        };
        report.resolved.binaries = vec![
            binary("zplc", Some("zpc 0.21.0 (v0.2.0-33-g01234567)")),
            binary("zpdump", None),
            binary("ph-cli", Some("ph-cli 0.8.0 (v0.2.0-33-g01234567)")),
            binary("coredns", None),
        ];
        report.resolved.tests_requested = "all".to_string();
        report.resolved.tiers = BTreeMap::from([
            (
                "unit".to_string(),
                passed_with(&["zl-zpr", "zl-zpr-coredns"]),
            ),
            ("proof".to_string(), passed_with(&["libeval"])),
            (
                "netns".to_string(),
                passed_with(&["a-test.sh", "b-test.sh"]).with_privilege(tiers::Privilege::Userns),
            ),
            (
                "docker".to_string(),
                passed_with(&["stage", "deploy", "test", "teardown"]),
            ),
        ]);
        report
    }

    /// A proven run renders the whole tag message body: both shas, the
    /// command that proves it (with the sha, never the requested ref), one
    /// line per tier in run order, the versions of the binaries that have
    /// one, the binary set, and the notes.
    #[test]
    fn tag_message_renders_a_proven_run() {
        let mut report = proven_report();
        report.resolved.notes = vec!["docker tier watched by hand".to_string()];
        let expected = "\
zl-zpr:         0123456789abcdef0123456789abcdef01234567
coredns.ref:    39d49be4c019bbfd9bf535af171dbab0b3aa3d45 (zl-zpr-coredns)

Validated with `zpr-dev build 0123456789abcdef0123456789abcdef01234567 --test all` at 2026-12-07T15:41:26Z
(no tier skipped; rustc 1.98.1, go 1.27.0, linux x86_64):
  unit:   passed (zl-zpr, zl-zpr-coredns)
  proof:  passed (libeval)
  netns:  passed (2/2 scripts, privilege: userns)
  docker: passed (dns-demo: stage, deploy, test, teardown)

Binary versions:
  zplc    0.21.0 (v0.2.0-33-g01234567)
  ph-cli  0.8.0 (v0.2.0-33-g01234567)

Binary set: zplc, zpdump, ph-cli, coredns

Notes:
- docker tier watched by hand
";
        assert_eq!(tag_message(&report).as_deref(), Some(expected));
    }

    /// With no notes there is no `Notes:` block, and the message ends after
    /// the binary set.
    /// When the repositories were built with different Go versions, the
    /// toolchain line names each with its repository rather than picking
    /// one (zl-zipline#346).
    #[test]
    fn tag_message_names_each_go_version_when_they_differ() {
        let mut report = proven_report();
        set_toolchain(
            &mut report,
            COREDNS,
            "go",
            "go version go1.25.0 linux/amd64",
        );
        let message = tag_message(&report).unwrap();
        assert!(
            message.contains(
                "(no tier skipped; rustc 1.98.1, go 1.27.0 (zl-zpr), \
                 go 1.25.0 (zl-zpr-coredns), linux x86_64):"
            ),
            "{message}"
        );
    }

    #[test]
    fn tag_message_omits_an_empty_notes_block() {
        let message = tag_message(&proven_report()).unwrap();
        assert!(!message.contains("Notes:"), "{message}");
        assert!(
            message.ends_with("Binary set: zplc, zpdump, ph-cli, coredns\n"),
            "{message}"
        );
    }

    /// Any run that does not prove the commit gets no message: a failed
    /// tier, a probe-skipped tier, a failed build (no tier ran), and a run
    /// that did not select every tier.
    #[test]
    fn tag_message_refuses_an_unproven_run() {
        let mut failed_tier = proven_report();
        failed_tier
            .resolved
            .tiers
            .insert("netns".to_string(), failed());
        assert_eq!(tag_message(&failed_tier), None);

        let mut skipped_tier = proven_report();
        skipped_tier
            .resolved
            .tiers
            .insert("docker".to_string(), Tier::skipped("no docker"));
        skipped_tier
            .resolved
            .tests_skipped
            .insert("docker".to_string(), "no docker".to_string());
        assert_eq!(tag_message(&skipped_tier), None);

        let mut build_failed = proven_report();
        build_failed.resolved.tiers.clear();
        for tier in tiers::known() {
            build_failed
                .resolved
                .tests_skipped
                .insert(tier.to_string(), "not run: build failed".to_string());
        }
        assert_eq!(tag_message(&build_failed), None);

        let mut partial = proven_report();
        partial.resolved.tests_requested = "unit".to_string();
        partial.resolved.tiers.retain(|name, _| name == "unit");
        for tier in ["proof", "netns", "docker"] {
            partial
                .resolved
                .tests_skipped
                .insert(tier.to_string(), "not selected (--test unit)".to_string());
        }
        assert_eq!(tag_message(&partial), None);

        // A tier marked passed whose entries are not all `passed` would
        // make the message claim more than ran.
        let mut entry_not_passed = proven_report();
        entry_not_passed
            .resolved
            .tiers
            .get_mut("unit")
            .unwrap()
            .repos
            .insert(
                "zl-zpr-coredns".to_string(),
                "skipped: no tests".to_string(),
            );
        assert_eq!(tag_message(&entry_not_passed), None);
    }

    /// `--test` accepts spaces after the commas; the rendered command drops
    /// them, so it stays one shell argument when copied.
    #[test]
    fn tag_message_renders_the_test_value_as_one_argument() {
        let mut spaced = proven_report();
        spaced.resolved.tests_requested = "unit, netns, docker".to_string();
        let message = tag_message(&spaced).unwrap();
        assert!(
            message.contains("--test unit,netns,docker` at"),
            "{message}"
        );
        spaced.resolved.tests_requested = "unit,\tnetns ,docker".to_string();
        let message = tag_message(&spaced).unwrap();
        assert!(
            message.contains("--test unit,netns,docker` at"),
            "{message}"
        );
    }

    /// The `Message` texts a recorder saw, in order.
    fn messages(recorder: &Recorder) -> Vec<String> {
        recorder
            .events()
            .into_iter()
            .filter_map(|event| match event {
                Event::Message(_, text) => Some(text),
                _ => None,
            })
            .collect()
    }

    /// Calls `write_report` for a `--test <test>` run over `tier_results`
    /// and returns the dist directory and the messages it sent.
    fn write_fixture_report(
        test: &str,
        tier_results: BTreeMap<String, Tier>,
        build_failed: bool,
    ) -> (tempfile::TempDir, PathBuf, Vec<String>) {
        let tmp = tempfile::tempdir().unwrap();
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(&dist).unwrap();
        let resolved = proven_report_resolved();
        let selection = tiers::Selection::parse(Some(test)).unwrap();
        let recorder = Recorder::default();
        let mut in_ = inputs(&resolved, tmp.path(), &[], true, false, &selection);
        in_.listener = &recorder;
        write_report(
            &in_,
            &dist,
            &[],
            Vec::new(),
            tier_results,
            build_failed,
            None,
        )
        .unwrap();
        let said = messages(&recorder);
        (tmp, dist, said)
    }

    /// The resolution [`proven_report`] was made from.
    fn proven_report_resolved() -> Vec<Resolved> {
        proven_report()
            .repositories
            .into_iter()
            .map(|(repo, sha)| Resolved {
                repo,
                source: PathBuf::from("unused"),
                reference: "HEAD".to_string(),
                sha,
            })
            .collect()
    }

    /// `write_report` writes `dist/tag-message.txt` beside the report when
    /// the run proves the commit, and says where.
    #[test]
    fn write_report_writes_the_tag_message_for_a_proven_run() {
        let (_tmp, dist, said) = write_fixture_report("all", proven_report().resolved.tiers, false);
        let message = std::fs::read_to_string(dist.join(TAG_MESSAGE_FILE)).unwrap();
        assert!(message.starts_with("zl-zpr:  "), "{message}");
        // Nothing is left of the write-aside file.
        assert_eq!(std::fs::read_dir(&dist).unwrap().count(), 2);
        assert!(
            said.contains(&format!(
                "tag message: {}",
                dist.join(TAG_MESSAGE_FILE).display()
            )),
            "{said:?}"
        );
    }

    /// Otherwise there is no file, and one line says why: the first
    /// coverage note, or the build failure when that is the cause.
    #[test]
    fn write_report_explains_a_missing_tag_message() {
        let mut unit_only = proven_report().resolved.tiers;
        unit_only.retain(|name, _| name == "unit");
        let (_tmp, dist, said) = write_fixture_report("unit", unit_only, false);
        assert!(!dist.join(TAG_MESSAGE_FILE).exists());
        assert!(
            said.contains(
                &"no tag message: formal proofs did NOT run: not selected (--test unit)"
                    .to_string()
            ),
            "{said:?}"
        );

        // Every tier passed, but the build failed afterwards (the dist/ `ph`
        // guard): the report alone looks proven, the run is not.
        let (_tmp, dist, said) = write_fixture_report("all", proven_report().resolved.tiers, true);
        assert!(!dist.join(TAG_MESSAGE_FILE).exists());
        assert!(
            said.contains(&"no tag message: build failed".to_string()),
            "{said:?}"
        );
    }
}
