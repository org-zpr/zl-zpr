#!/usr/bin/env bash
# Acceptance check for the import (monorepo design sec. 5.2 step 4): every
# fork's tree at its baseline sha is byte-identical to its place in the
# monorepo's HEAD.
#
# Usage: verify-trees.sh <baseline.env> <monorepo-path>
#
# Run from the directory import.sh ran in; the untouched originals are read
# from work/<dir>.orig. Prints `OK <dir> <tree-id>` per fork, or `MISMATCH`
# lines, and exits non-zero on any mismatch.
set -euo pipefail

TOOLS=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$TOOLS/baseline.sh"

# Compare the root of the monorepo with dev-context's root tree. The root
# must hold dev-context's entries, unchanged, plus the nine fork directories
# and nothing else.
check_root() {
    local out=$1 sha=$2 want got others
    want=$(git -C work/dev-context.orig ls-tree "$sha")
    others=$(printf '%s\n' "${DIRS[@]}" | grep -vx dev-context)
    got=$(git -C "$out" ls-tree HEAD | awk -F'\t' 'NR==FNR { skip[$0]; next } !($2 in skip)' \
        <(printf '%s\n' "$others") -)
    [[ $want == "$got" ]]
}

# Check each fork; report and count mismatches.
main() {
    local out dir sha want got failed=0
    [[ $# -eq 2 ]] || die "usage: verify-trees.sh <baseline.env> <monorepo-path>"
    read_baseline "$1"
    out=$2
    for dir in "${DIRS[@]}"; do
        sha=${BASELINE[$dir]}
        want=$(git -C "work/$dir.orig" rev-parse "$sha^{tree}")
        if [[ $dir == dev-context ]]; then
            if check_root "$out" "$sha"; then
                echo "OK $dir $want"
            else
                echo "MISMATCH $dir: root entries differ from $want"
                failed=$((failed + 1))
            fi
        else
            got=$(git -C "$out" rev-parse --verify --quiet "HEAD:$dir") || got=missing
            if [[ $want == "$got" ]]; then
                echo "OK $dir $want"
            else
                echo "MISMATCH $dir: want $want, got $got"
                failed=$((failed + 1))
            fi
        fi
    done
    [[ $failed -eq 0 ]] || die "$failed of ${#DIRS[@]} trees differ"
}

main "$@"
