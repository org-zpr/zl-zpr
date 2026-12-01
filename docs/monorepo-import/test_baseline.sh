#!/usr/bin/env bash
# Tests for read_baseline in baseline.sh. Run with: bash test_baseline.sh
set -euo pipefail

TOOLS=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "$TOOLS/baseline.sh"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
SHA=0123456789abcdef0123456789abcdef01234567

# Write a baseline.env with every repository, followed by any extra lines.
write_baseline() {
    { echo "# comment"; echo; for d in "${DIRS[@]}"; do echo "$d=$SHA"; done; printf '%s\n' "$@"; } > "$TMP/b.env"
}

# Expect read_baseline to reject the current file (it exits, so run it in a subshell).
expect_reject() {
    if (read_baseline "$TMP/b.env") 2> /dev/null; then
        echo "FAIL: accepted: $1"
        exit 1
    fi
}

write_baseline
read_baseline "$TMP/b.env"
[[ ${#BASELINE[@]} -eq 10 && ${BASELINE[dev-context]} == "$SHA" ]] || { echo "FAIL: valid file"; exit 1; }

write_baseline "core=$SHA";               expect_reject "duplicate key"
write_baseline "coredns=$SHA";            expect_reject "unknown key"
write_baseline "core=${SHA:0:12}";        expect_reject "short sha"
write_baseline "core = $SHA";             expect_reject "spaces"
write_baseline
grep -v '^utils=' "$TMP/b.env" > "$TMP/c" && mv "$TMP/c" "$TMP/b.env"
expect_reject "missing key"
rm "$TMP/b.env";                          expect_reject "missing file"
echo ok
