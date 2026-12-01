//! The workspace manifest (`workspace.yaml`) and the path resolution rules for
//! locating the workspace and the context checkout. `build` reads the manifest
//! to learn which repositories exist and their default branches (spec-003
//! §2.1).

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use serde::Deserialize;

/// Directory name of the context checkout inside the workspace.
pub const CONTEXT_DIR_NAME: &str = "zl-zpr-dev-context";

/// The manifest's file name inside the context checkout.
pub const MANIFEST_FILE: &str = "workspace.yaml";

/// The only manifest version this tool understands.
const SUPPORTED_VERSION: u32 = 1;

/// The parts of `workspace.yaml` that `build` reads. Unknown keys are ignored
/// on purpose — no `deny_unknown_fields` anywhere — so the manifest's other
/// sections (URLs, context file names, agent settings) parse without being
/// modelled here.
#[derive(Debug, Deserialize)]
pub struct Manifest {
    pub version: u32,
    #[serde(default)]
    pub repositories: Vec<Repo>,
}

/// One repository in the workspace.
#[derive(Debug, Deserialize)]
pub struct Repo {
    pub name: String,
    #[serde(default = "default_branch")]
    pub default_branch: String,
}

fn default_branch() -> String {
    "main".to_string()
}

/// Reads and validates the manifest at `path`.
pub fn load(path: &Path) -> Result<Manifest> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read manifest {}: {e}", path.display()))?;
    parse(&text)
}

/// Parses manifest text and applies the structural checks. Separate from
/// [`load`] so it is testable without touching the filesystem.
pub fn parse(text: &str) -> Result<Manifest> {
    let manifest: Manifest = serde_yaml_ng::from_str(text)?;

    if manifest.version != SUPPORTED_VERSION {
        bail!(
            "unsupported manifest version {} (expected {SUPPORTED_VERSION})",
            manifest.version
        );
    }
    if manifest.repositories.is_empty() {
        bail!("manifest lists no repositories");
    }

    let mut seen: Vec<&str> = Vec::new();
    for repo in &manifest.repositories {
        if repo.name.trim().is_empty() {
            bail!("manifest contains a repository with an empty name");
        }
        if seen.contains(&repo.name.as_str()) {
            bail!("duplicate repository name: {}", repo.name);
        }
        seen.push(&repo.name);
    }

    Ok(manifest)
}

impl Manifest {
    /// Looks up a repository by name, so callers — the build sets of spec-003
    /// in particular — never restate a URL or a default branch that this
    /// manifest already declares.
    pub fn repo(&self, name: &str) -> Option<&Repo> {
        self.repositories.iter().find(|repo| repo.name == name)
    }
}

/// Picks the workspace directory: explicit flag, then `$ZPR_WORKSPACE`, then
/// `<home>/src/zl_zpr`. Pure so it is testable without touching the environment.
pub fn resolve_workspace(flag: Option<&Path>, env: Option<&str>, home: &Path) -> PathBuf {
    match (flag, env) {
        (Some(path), _) => path.to_path_buf(),
        (None, Some(value)) => PathBuf::from(value),
        (None, None) => home.join("src").join("zl_zpr"),
    }
}

/// Picks the context checkout: explicit flag, else the conventional child of
/// the workspace.
pub fn resolve_context(flag: Option<&Path>, workspace: &Path) -> PathBuf {
    match flag {
        Some(path) => path.to_path_buf(),
        None => workspace.join(CONTEXT_DIR_NAME),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A manifest with a single three-line repository entry and nothing else.
    const MINIMAL: &str = "
version: 1
repositories:
  - name: zl-zpr-core
    url: git@github.com:org-zpr/zl-zpr-core.git
";

    #[test]
    fn minimal_repo_entry_gets_defaults() {
        let manifest = parse(MINIMAL).unwrap();
        assert_eq!(manifest.repositories[0].default_branch, "main");
    }

    #[test]
    fn unknown_top_level_key_is_ignored() {
        let text = format!("{MINIMAL}future_feature:\n  enabled: true\n");
        assert!(parse(&text).is_ok());
    }

    #[test]
    fn version_other_than_one_is_rejected() {
        let text = MINIMAL.replace("version: 1", "version: 2");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn empty_repositories_is_rejected() {
        assert!(parse("version: 1\nrepositories: []\n").is_err());
    }

    #[test]
    fn duplicate_repository_names_are_rejected() {
        let text = format!("{MINIMAL}  - name: zl-zpr-core\n    url: other\n");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn empty_repository_name_is_rejected() {
        let text = MINIMAL.replace("name: zl-zpr-core", "name: \"\"");
        assert!(parse(&text).is_err());
    }

    #[test]
    fn workspace_resolution_prefers_flag_then_env_then_home_default() {
        let home = Path::new("/home/dev");
        let flag = Path::new("/flag/ws");
        assert_eq!(
            resolve_workspace(Some(flag), Some("/env/ws"), home),
            PathBuf::from("/flag/ws")
        );
        assert_eq!(
            resolve_workspace(None, Some("/env/ws"), home),
            PathBuf::from("/env/ws")
        );
        assert_eq!(
            resolve_workspace(None, None, home),
            PathBuf::from("/home/dev/src/zl_zpr")
        );
    }

    #[test]
    fn context_resolution_prefers_flag_then_workspace_child() {
        let workspace = Path::new("/home/dev/src/zl_zpr");
        assert_eq!(
            resolve_context(Some(Path::new("/elsewhere/ctx")), workspace),
            PathBuf::from("/elsewhere/ctx")
        );
        assert_eq!(
            resolve_context(None, workspace),
            PathBuf::from("/home/dev/src/zl_zpr/zl-zpr-dev-context")
        );
    }

    /// The real manifest at the repository root must parse: eleven repositories, every fork
    /// pinned explicitly to `zipline`. In the zipline forks `main` is a
    /// read-only mirror of upstream, so a repository that fell back to the
    /// `main` serde default would check out the wrong branch — this asserts
    /// none of them do. `zl-zpr-coredns` is the one non-fork: it has no
    /// upstream mirror, so its working branch really is `main`.
    #[test]
    fn real_workspace_yaml_parses_with_eleven_repositories_on_zipline() {
        let manifest = parse(include_str!("../../workspace.yaml")).expect("real manifest parses");
        assert_eq!(manifest.repositories.len(), 11);
        for repo in &manifest.repositories {
            let expected = if repo.name == "zl-zpr-coredns" {
                "main"
            } else {
                "zipline"
            };
            assert_eq!(
                repo.default_branch, expected,
                "{} is not on {expected}",
                repo.name
            );
        }
    }
}
