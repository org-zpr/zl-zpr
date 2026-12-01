"""Qualify bare `#N` references in commit messages during the monorepo import.

A squash-merge subject such as `Fix x (#148)` means PR 148 of the repository
the commit was made in. Inside the monorepo GitHub would link it to the
monorepo's own #148, so `import.sh` calls `rewrite_refs` from a
`git filter-repo --commit-callback` to name the original repository instead:

- commits reachable from upstream `main`: `org-zpr/zpr-<dir>#N`;
- commits made only in the fork: `org-zpr/zl-zpr-<dir>#N` if the fork has an
  issue or PR numbered N, otherwise `org-zpr/zl-zipline#N`. Fork commits also
  used bare numbers for the zl-zipline tracker, and those numbers run past the
  fork's own (policy's `(#74)` with only four PRs in the fork).
"""
import functools
import re

# A bare reference: `#` and digits, ending at a word boundary, and not glued
# to a preceding word character or to `/ # & . -`. That leaves qualified
# references (`zl-zipline#237`, `org/repo#5`), URL fragments, HTML entities
# (`&#123;`), Rust attributes (`#![...]`, `#[...]`) and Markdown anchor links
# (`[text](#123)`) untouched. `(#148)` on its own is still a reference.
BARE_REF = re.compile(rb"(?<![\w/#&.\-])(?<!\]\()#(\d+)\b")

# The private issue tracker that fork commits refer to with bare numbers.
TRACKER = "org-zpr/zl-zipline"


def rewrite_refs(message: bytes, dir: str, upstream: bool, numbers: frozenset) -> bytes:
    """Return `message` with every bare `#N` qualified with its repository.

    `dir` is the monorepo directory (the repository name without `zl-zpr-`).
    `upstream` says whether the commit is reachable from upstream `main`.
    `numbers` holds every issue and PR number of the fork `org-zpr/zl-zpr-<dir>`;
    it decides between the fork and the tracker for fork-only commits.
    """

    def qualify(match: re.Match) -> bytes:
        """Return the qualified form of one bare reference."""
        n = int(match.group(1))
        if upstream:
            repo = f"org-zpr/zpr-{dir}"
        elif n in numbers:
            repo = f"org-zpr/zl-zpr-{dir}"
        else:
            repo = TRACKER
        return f"{repo}#{n}".encode()

    return BARE_REF.sub(qualify, message)


@functools.cache
def _load_lines(path: str) -> frozenset:
    """Read the non-empty lines of `path` into a set of bytes (read once per path)."""
    with open(path, "rb") as f:
        return frozenset(line.strip() for line in f if line.strip())


def is_upstream(original_id: bytes, upstream_file: str) -> bool:
    """Tell whether the original commit `original_id` is listed in `upstream_file`.

    `upstream_file` holds the output of `git rev-list <upstream main>` taken
    before the rewrite, so it names original (pre-filter) shas.
    """
    return original_id in _load_lines(upstream_file)


@functools.cache
def fork_numbers(numbers_file: str) -> frozenset:
    """Return the fork's issue and PR numbers, read from one number per line.

    An empty file is an error: the fork has issues or PRs, so an empty list
    means the fetch failed, and guessing "tracker" for everything would be wrong.
    """
    numbers = frozenset(int(line) for line in _load_lines(numbers_file))
    if not numbers:
        raise ValueError(f"{numbers_file}: no issue or PR numbers")
    return numbers
