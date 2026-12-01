#!/usr/bin/env bash
# Fold the ten zl-zpr forks into one history (monorepo design sec. 5.2-5.4).
#
# Usage: import.sh <baseline.env>
#
# Run from an empty scratch directory. Creates there:
#   work/<dir>.orig      bare clone of the fork's zipline, plus upstream main
#                        in refs/upstream/main; left untouched for verify-trees.sh
#   work/<dir>.upstream  original shas reachable from upstream main
#   work/<dir>.numbers   every issue and PR number of the fork (needs `gh`)
#   work/<dir>           the rewritten history (git filter-repo)
#   out/                 the monorepo: branch main and the prefixed tags
# Nothing is pushed. Check the result with verify-trees.sh.
set -euo pipefail

TOOLS=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$TOOLS/baseline.sh"

# Body of filter-repo's commit callback. It runs inside git-filter-repo's own
# Python process; the values come from the environment set in rewrite_fork.
CALLBACK='
import os, sys
sys.path.insert(0, os.environ["IMPORT_TOOLS"])
from rewrite_refs import rewrite_refs, is_upstream, fork_numbers
commit.message = rewrite_refs(commit.message, os.environ["IMPORT_DIR"],
                              is_upstream(commit.original_id, os.environ["IMPORT_UPSTREAM"]),
                              fork_numbers(os.environ["IMPORT_NUMBERS"]))
'

# Write every issue and PR number of fork <dir> (the issues endpoint lists
# PRs too) to <file>, one per line. The commit callback reads it to decide
# whether a bare #N in a fork-only commit is the fork's own. A failed or empty
# fetch is an error, never a reason to send every reference to the tracker.
fetch_numbers() {
    local dir=$1 file=$2
    gh api --paginate "repos/org-zpr/zl-zpr-$dir/issues?state=all&per_page=100" \
        --jq '.[].number' > "$file" || die "$dir: fetching issue and PR numbers failed"
    [[ -s $file ]] || die "$dir: the fork has no issues or PRs; refusing to guess"
    if grep -qvxE '[0-9]+' "$file"; then
        die "$dir: unexpected line in $file"
    fi
}

# Clone fork <dir> at <sha> and rewrite its history: move it into <dir>/
# (except dev-context), prefix its tags with <dir>/, and qualify bare #N
# references in commit messages (rewrite_refs.py has the rule).
rewrite_fork() {
    local dir=$1 sha=$2
    local orig=work/$dir.orig clone=work/$dir upstream=$PWD/work/$dir.upstream
    local numbers=$PWD/work/$dir.numbers
    local args unreachable

    echo "== $dir: clone"
    # --single-branch also brings the tags reachable from zipline, and only those.
    git clone --quiet --bare --single-branch --branch zipline \
        "https://github.com/org-zpr/zl-zpr-$dir.git" "$orig"
    git -C "$orig" fetch --quiet --no-tags \
        "https://github.com/org-zpr/zpr-$dir.git" "+refs/heads/main:refs/upstream/main"
    git -C "$orig" cat-file -e "$sha^{commit}" 2>/dev/null || die "$dir: $sha not found"
    git -C "$orig" merge-base --is-ancestor "$sha" refs/heads/zipline \
        || die "$dir: $sha is not in zipline"
    git -C "$orig" rev-list refs/upstream/main > "$upstream"
    fetch_numbers "$dir" "$numbers"

    # The working clone is cut back to <sha>, keeps only the tags reachable
    # from it, and loses its remote so filter-repo rewrites zipline and those
    # tags only.
    git clone --quiet --no-local --single-branch --branch zipline "$orig" "$clone"
    git -C "$clone" reset --quiet --hard "$sha"
    unreachable=$(git -C "$clone" tag --no-merged "$sha")
    if [[ -n $unreachable ]]; then
        # shellcheck disable=SC2086 # tag names contain no whitespace
        git -C "$clone" tag --delete $unreachable > /dev/null
    fi
    git -C "$clone" remote remove origin

    echo "== $dir: rewrite"
    args=(--force --quiet --tag-rename ":$dir/" --commit-callback "$CALLBACK")
    [[ $dir == dev-context ]] || args+=(--to-subdirectory-filter "$dir")
    IMPORT_TOOLS=$TOOLS IMPORT_DIR=$dir IMPORT_UPSTREAM=$upstream IMPORT_NUMBERS=$numbers \
        git -C "$clone" filter-repo "${args[@]}"
}

# Bring the rewritten history of <dir> and its tags into out/. Dev-context
# becomes the start of main; every other fork is merged in as an unrelated
# history, after checking that its directory name is still free at the root.
merge_fork() {
    local dir=$1 sha=$2
    echo "== $dir: merge"
    git -C out fetch --quiet --no-tags "$PWD/work/$dir" \
        "+refs/heads/zipline:refs/import/$dir" "+refs/tags/*:refs/tags/*"
    if [[ $dir == dev-context ]]; then
        git -C out reset --quiet --hard "refs/import/$dir"
    else
        if git -C out cat-file -e "HEAD:$dir" 2>/dev/null; then
            die "$dir: already a root entry of out/"
        fi
        git -C out merge --quiet --no-ff --allow-unrelated-histories \
            -m "Import org-zpr/zl-zpr-$dir zipline at $sha" "refs/import/$dir"
    fi
    git -C out update-ref -d "refs/import/$dir"
}

# Rewrite every fork, then merge them: dev-context first, the rest alphabetically.
main() {
    local dir
    [[ $# -eq 1 ]] || die "usage: import.sh <baseline.env>"
    read_baseline "$1"
    [[ ! -e work && ! -e out ]] || die "work/ or out/ already exists; start from an empty directory"
    mkdir work
    for dir in "${DIRS[@]}"; do
        rewrite_fork "$dir" "${BASELINE[$dir]}"
    done
    git init --quiet -b main out
    merge_fork dev-context "${BASELINE[dev-context]}"
    for dir in $(printf '%s\n' "${DIRS[@]}" | grep -vx dev-context | LC_ALL=C sort); do
        merge_fork "$dir" "${BASELINE[$dir]}"
    done
    echo "done: out/ main at $(git -C out rev-parse HEAD); now run verify-trees.sh"
}

main "$@"
