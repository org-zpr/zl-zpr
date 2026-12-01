# Monorepo import tools

These tools folded the ten public `org-zpr/zl-zpr-<dir>` forks into
`org-zpr/zl-zpr`, keeping each fork's full `zipline` history under its own
directory. They are the record of how that history was rewritten. They ran
once and are never run again. `import-report.md` is the record of that run.
Paths below are relative to this directory, `docs/monorepo-import/`.

## Repositories and layout

`<dir>` is the repository name without `zl-zpr-`: `core common policy vsapi
compiler visaservice utils demo dev-tools dev-context`. The fork is
`org-zpr/zl-zpr-<dir>` and its upstream is `org-zpr/zpr-<dir>`. Each fork
becomes the top-level directory `<dir>/`. Dev-context is the exception: its
content goes to the repository root.

## What the rewrite does

For each fork, `git filter-repo` rewrites the `zipline` history at the
baseline sha:

- **Paths:** `--to-subdirectory-filter <dir>` (not for dev-context).
- **Tags:** only tags reachable from the baseline sha are imported, renamed
  `<dir>/<tag>` (for example `common/zl-v0.32.0`).
- **Commit messages:** a bare `#N` meant a PR or issue of the repository the
  commit was made in, or, in fork commits, an issue in the `org-zpr/zl-zipline`
  tracker. `rewrite_refs.py` qualifies it:
  - commit reachable from upstream `main`: `org-zpr/zpr-<dir>#N`;
  - fork-only commit, and the fork has an issue or PR numbered N:
    `org-zpr/zl-zpr-<dir>#N`;
  - fork-only commit otherwise: `org-zpr/zl-zipline#N`.

  `import.sh` lists each fork's issue and PR numbers with `gh api` before the
  rewrite (`work/<dir>.numbers`); an empty or failed list stops the import.
  Qualified references (`org-zpr/zl-zipline#237`, `core#147`), URL
  fragments, HTML entities and Rust attributes are left alone; see
  `test_rewrite_refs.py`.

The rewritten histories are then merged into one `main`: dev-context first,
then the other nine in alphabetical order, one
`git merge --allow-unrelated-histories` each, with the message
`Import org-zpr/zl-zpr-<dir> zipline at <sha>`. The last merge is the import
commit. It has no changes of its own.

## Files

| File | Purpose |
|---|---|
| `baseline.sh` | Fork list and `baseline.env` reader, shared by both scripts |
| `rewrite_refs.py` | `#N` rewrite, called from filter-repo's commit callback |
| `import.sh <baseline.env>` | Clone, rewrite and merge; writes `work/` and `out/` |
| `verify-trees.sh <baseline.env> <monorepo-path>` | Tree-equality acceptance check |
| `test_rewrite_refs.py`, `test_baseline.sh` | Unit tests |
| `import-report.md` | Evidence from the real import: tree check, tag counts, sample rewrites |

`baseline.env` has one line per fork, `<dir>=<40-hex zipline sha>`, for all
ten forks and nothing else.

## Order

1. Install `git-filter-repo` (for example `uv tool install git-filter-repo`)
   and check `git filter-repo --version`. `gh` must be logged in.
2. Run the tests: `python3 -I test_rewrite_refs.py` and `bash test_baseline.sh`.
3. Write `baseline.env` from the frozen forks' `zipline` heads.
4. From an empty scratch directory, run `bash <tools>/import.sh baseline.env`,
   where `<tools>` is this directory.
5. From the same directory, run `bash <tools>/verify-trees.sh baseline.env out`.
   It prints `OK <dir> <tree-id>` for every fork. The root of `out` must hold
   dev-context's root entries and the nine directories, and nothing else.
   Common's submodule gitlinks sit inside `common/` and compare equal, because
   filter-repo leaves them alone.
6. Tag the import commit `v0.1.0`, so `git describe --match 'v*'` has an anchor.
   Then push `main` and the tags.
