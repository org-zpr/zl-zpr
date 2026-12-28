#!/usr/bin/env bash
# Check the Verus proofs of vs. `--list-trusted` prints its assumptions instead.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
exec ../check-proofs.sh --bin vs "$@"
