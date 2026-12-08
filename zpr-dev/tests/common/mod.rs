//! Fixture harness for the integration tests.
//!
//! Every fixture is self-contained in a `tempfile::TempDir`: a stand-in for
//! this repository whose `coredns.ref` pins the HEAD of a CoreDNS stand-in
//! beside it — the default `--coredns` layout. No network access and no
//! credentials are ever required.
//!
//! ```text
//! <tmp>/zl-zpr/            git repository with README.md and coredns.ref;
//!                          the binary runs with this as its working directory
//! <tmp>/zl-zpr-coredns/    git repository with README.md
//! <tmp>/home/              $HOME for the binary, so a run can never reach
//!                          the developer's own files
//! ```

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

/// Builds a command whose Git behavior is independent of the developer's
/// machine: no global or system configuration, a fixed identity, and no
/// credential prompts. Set per child process, so nothing mutates this
/// process's environment (`std::env::set_var` is unsound while tests run in
/// parallel).
fn sanitized(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "zpr-dev tests")
        .env("GIT_AUTHOR_EMAIL", "tests@example.invalid")
        .env("GIT_COMMITTER_NAME", "zpr-dev tests")
        .env("GIT_COMMITTER_EMAIL", "tests@example.invalid")
        .env("GIT_TERMINAL_PROMPT", "0");
    command
}

/// Runs `git` in `dir` and returns its trimmed stdout, panicking with git's
/// stderr on failure — a fixture that cannot set itself up is a test error.
pub fn git(dir: &Path, args: &[&str]) -> String {
    let output = sanitized("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("cannot run git in {}: {e}", dir.display()));

    assert!(
        output.status.success(),
        "git {} failed in {}: {}",
        args.join(" "),
        dir.display(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// Creates a git repository at `dir` holding `files` in one commit.
fn init_repo(dir: &Path, files: &[(&str, &str)]) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q", "-b", "main"]);
    for (path, body) in files {
        std::fs::write(dir.join(path), body).unwrap();
    }
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", "seed"]);
}

pub struct Fixture {
    /// Held only to keep the temporary directory alive for the test's duration.
    _tmp: TempDir,
    /// The stand-in for this repository; the binary's working directory.
    pub root: PathBuf,
    /// The CoreDNS stand-in, at `<root>/../zl-zpr-coredns`.
    pub coredns: PathBuf,
    /// `$HOME` for the binary.
    home: PathBuf,
}

impl Fixture {
    /// Assembles the fixture: the CoreDNS repository first, then this
    /// repository with a `coredns.ref` pinning CoreDNS's HEAD.
    pub fn new() -> Fixture {
        let tmp = tempfile::tempdir().expect("cannot create a temporary directory");
        let base = tmp.path().to_path_buf();
        let coredns = base.join("zl-zpr-coredns");
        init_repo(&coredns, &[("README.md", "coredns\n")]);
        let pin = format!("{}\n", git(&coredns, &["rev-parse", "HEAD"]));
        let root = base.join("zl-zpr");
        init_repo(&root, &[("README.md", "zl-zpr\n"), ("coredns.ref", &pin)]);
        let home = base.join("home");
        std::fs::create_dir_all(&home).unwrap();
        Fixture {
            _tmp: tmp,
            root,
            coredns,
            home,
        }
    }

    /// Commits `files` into this repository's stand-in, returning the new sha.
    pub fn commit(&self, files: &[(&str, Option<&str>)]) -> String {
        for (path, body) in files {
            match body {
                Some(body) => std::fs::write(self.root.join(path), body).unwrap(),
                None => std::fs::remove_file(self.root.join(path)).unwrap(),
            }
        }
        git(&self.root, &["add", "-A"]);
        git(&self.root, &["commit", "-q", "-m", "change"]);
        git(&self.root, &["rev-parse", "HEAD"])
    }

    /// Runs the compiled binary with this repository as its working directory.
    pub fn run(&self, args: &[&str]) -> Output {
        self.command()
            .args(args)
            .output()
            .expect("cannot run the zpr-dev binary")
    }

    /// [`Fixture::run`] with the tier probes faked through PATH (zipline#92):
    /// a directory of stub executables is prepended to this process's own
    /// PATH, so `unshare` fails (`unshare -nr true` exits 1 — no
    /// unprivileged user namespaces), while `docker` (both `info` and
    /// `compose version`), `valkey-server` and `python3` succeed. Real git
    /// and sh still resolve through the inherited tail. `VALKEY_SERVER_BIN`
    /// is removed so a developer's own override cannot leak into the probe.
    /// No real unshare or docker is ever invoked — the stubs shadow them.
    pub fn run_with_fake_probes(&self, args: &[&str]) -> Output {
        self.run_with_stubs(
            &[
                ("unshare", "#!/bin/sh\nexit 1\n"),
                ("docker", "#!/bin/sh\nexit 0\n"),
                ("valkey-server", "#!/bin/sh\nexit 0\n"),
                ("python3", "#!/bin/sh\nexit 0\n"),
            ],
            args,
        )
    }

    /// [`Fixture::run`] with `stubs` — `(name, script)` pairs — written as
    /// executables into a directory prepended to this process's own PATH,
    /// so they shadow the real programs of those names while real git and
    /// sh still resolve through the inherited tail. `VALKEY_SERVER_BIN` is
    /// removed so a developer's own override cannot leak into the probes.
    pub fn run_with_stubs(&self, stubs: &[(&str, &str)], args: &[&str]) -> Output {
        use std::os::unix::fs::PermissionsExt as _;
        let fake_bin = self.home.join("fake-bin");
        std::fs::create_dir_all(&fake_bin).unwrap();
        for (name, body) in stubs {
            let path = fake_bin.join(name);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let mut dirs = vec![fake_bin];
        dirs.extend(std::env::split_paths(&inherited));
        let path = std::env::join_paths(dirs).unwrap();
        self.command()
            .env("PATH", path)
            .env_remove("VALKEY_SERVER_BIN")
            .args(args)
            .output()
            .expect("cannot run the zpr-dev binary")
    }

    /// The binary, sanitized, in this repository, with the fixture's `$HOME`.
    fn command(&self) -> Command {
        let mut command = sanitized(env!("CARGO_BIN_EXE_zpr-dev"));
        command.current_dir(&self.root).env("HOME", &self.home);
        command
    }
}
