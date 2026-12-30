#!/usr/bin/env bash
# Check the Verus proofs of the crate in the current directory. Each proven crate
# has a `verify.sh` that runs this; CI's `proof` job runs those.
# Arguments: the Cargo options that pick the crate's proven target, such as
# `--lib`; `--list-trusted` after them only prints the assumptions.
#
# 1. What the proofs take on trust is exactly what trusted.txt lists, so a new
#    assumption can't go unnoticed. After a change that was agreed, write the
#    list again: `verify.sh --list-trusted >trusted.txt`.
# 2. Every contract in the crate, and every example that must hold, is proven.
# 3. Every deliberately wrong example (`pdd_refute` in the sources) is rejected,
#    at the assertion marked `// must fail: <name>` and nowhere else. A wrong
#    example that verifies means the contracts, or the assumptions behind them,
#    allow an answer they must not.
#
# Linux x86-64 only. The first run downloads the pinned Verus release into
# $VERUS_CACHE (default ~/.cache/zpr-verus) and installs with rustup the Rust
# version that release runs on. Later runs use that copy without checking it
# again.
set -euo pipefail

# These change together, and with the `vstd` version in each crate's Cargo.toml: `vstd` is
# Verus's standard library, and must be the one this release was built with.
VERUS_VERSION=0.2026.11.29.f823b28
VERUS_SHA256=1cb9ec46bb68674a46697f1abb50b2471eda7bd91604cc5fca616821678acb16
VERUS_RUST=1.100.0

crate=$(basename "$PWD")
root=$(git rev-parse --show-toplevel)

# List the assumptions: each item that an attribute tells the verifier not to
# check, and each one that is an assumption by itself. One line per item, with
# its file, sorted. Only files with a `verus!` block count: the verifier checks
# nothing elsewhere. Reads the text of the sources, so the order of attributes
# and the first line of an item matter, but line numbers don't.
list_trusted() {
  grep -rlZ --include='*.rs' -e 'verus[[:space:]]*!' src | LC_ALL=C sort -z | xargs -0 awk '
    FNR == 1 { attrs = "" }
    { sub(/^[ \t]+/, "") }
    /^\/\// || /^$/ { next }
    /^#/ && !/ (fn|struct|enum|trait|impl|mod|const) / {
      if (/verifier|external/) attrs = attrs $0 " "
      next
    }
    attrs != "" || /verifier *(::|\()|external_body|assume|(^|[^A-Za-z0-9_])admit *(\(|\/|$)|axiom|uninterp/ {
      print FILENAME ": " attrs $0
    }
    { attrs = "" }
  ' | LC_ALL=C sort
}

if [ "${*: -1}" = --list-trusted ]; then
  list_trusted
  exit
fi
target=("$@")

# These are targets of their own, which nothing here checks.
# The output tells, not the exit status: that is an error if a folder is missing.
unchecked=$(grep -rlsE 'verus[[:space:]]*!' tests src/bin || true)
if [ -n "$unchecked" ]; then
  echo "error: nothing checks proofs and examples in tests or src/bin:" $unchecked >&2
  exit 1
fi

echo "Checking the list of assumptions"
if ! diff -u trusted.txt <(list_trusted); then
  echo "error: the assumptions differ from trusted.txt (- listed, + in the sources)" >&2
  exit 1
fi

mkdir -p "${VERUS_CACHE:-$HOME/.cache/zpr-verus}"
cache=$(cd "${VERUS_CACHE:-$HOME/.cache/zpr-verus}" && pwd)
verus_dir=$cache/$VERUS_VERSION
work=$(mktemp -d "$cache/work.XXXXXX")
trap 'rm -rf "$work"' EXIT
log=$work/log

# Download, check and unpack Verus. The rename comes last, so an interrupted
# run never leaves a folder that looks complete. If another run finished first,
# its copy stays.
install_verus() {
  local zip="$work/verus.zip"
  curl --fail --silent --show-error --location --retry 3 --output "$zip" \
    "https://github.com/verus-lang/verus/releases/download/release/$VERUS_VERSION/verus-$VERUS_VERSION-x86-linux.zip"
  echo "$VERUS_SHA256  $zip" | sha256sum --check --quiet
  unzip -q "$zip" -d "$work/verus"
  mv -T "$work/verus" "$verus_dir" || [ -d "$verus_dir" ]
}

# Run the verifier over the target, with its output in $log.
# --ignore-rust-version: Verus runs on its own Rust, which may be older than
# the workspace's rust-version. Without color, which CI switches on: the script
# reads this output.
run_verus() {
  CARGO_TERM_COLOR=never cargo-verus verus verify --locked --fwd-verus-args-to roots "${target[@]}" --ignore-rust-version "$@" >"$log" 2>&1
}

[ -d "$verus_dir" ] || install_verus
export PATH="$verus_dir/verus-x86-linux:$PATH"
export VERUS_Z3_PATH="$verus_dir/verus-x86-linux/z3"
rustup toolchain install "$VERUS_RUST" --profile minimal --no-self-update
export RUSTUP_TOOLCHAIN="$VERUS_RUST-x86_64-unknown-linux-gnu"
# Apart from the normal build, which another compiler makes.
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$root/target}/verus

# The build that ships and the test build, which holds the examples: they can
# differ by `cfg(test)` or `cfg(debug_assertions)`. Passing is not enough: nothing
# is verified if the crate is no longer set up for Verus. The target comes after
# all it depends on, so the last result is its own. Cargo doesn't repeat the
# result of a crate that didn't change, so the crate is always checked afresh.
for profile in release test; do
  echo "Checking the proofs ($profile build)"
  cargo clean --quiet --locked --package "$crate" --profile $profile
  if ! run_verus --profile $profile || ! grep 'results::' "$log" | tail -1 | grep -E ' [1-9][0-9]* verified, 0 errors'; then
    cat "$log"
    echo "error: the proofs of $crate do not hold" >&2
    exit 1
  fi
done

echo "Checking that the wrong examples are rejected"
# The names of the wrong examples, and those that mark an assertion.
wrong=$(grep -rhoE 'pdd_refute *= *"[^"]*"' src | cut -d'"' -f2 | sort)
marked=$(grep -rhoE '// must fail: .*' src | sed 's/.*: //' | sort)
if [ -z "$wrong" ] || [ "$wrong" != "$marked" ]; then
  echo "error: each wrong example needs one assertion marked '// must fail: <name>'" >&2
  diff <(echo "$wrong") <(echo "$marked") >&2 || true
  exit 1
fi
# One run checks them all: the verifier judges each function by itself.
cfgs=()
for name in $wrong; do
  cfgs+=(--cfg "pdd_refute=\"$name\"")
done
run_verus --profile test -- "${cfgs[@]}" || true
# The errors there must be, and those there are: what, and where as file:line:column.
# `runtime_assert` requires its argument to be true, so that is the error of an
# assertion that doesn't hold, reported where the assertion starts. Any other
# error, such as one of the compiler or one within the argument, says nothing
# about the example.
prefix="error: precondition not satisfied at $(git rev-parse --show-prefix)"
find src -name '*.rs' -exec awk -v prefix="$prefix" '
  /runtime_assert\(.*\/\/ must fail: / { print prefix FILENAME ":" FNR ":" index($0, "runtime_assert(") }
' {} + | sort >"$work/expected"
awk '/^error/ && !/^error: could not compile/ { what = $0; getline; print what " at " ($1 == "-->" ? $2 : "?") }' "$log" |
  sort -u >"$work/found"
if [ "$(wc -l <"$work/expected")" != "$(wc -l <<<"$wrong")" ]; then
  echo "error: each '// must fail:' mark must end a line that has its 'runtime_assert('" >&2
  exit 1
fi
if ! diff -u "$work/expected" "$work/found"; then
  cat "$log"
  echo "error: the wrong examples were not rejected as they should be (- missing, + unexpected)" >&2
  exit 1
fi
printf 'wrong example rejected: %s\n' $wrong
