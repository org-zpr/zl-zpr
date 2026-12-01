# Shared by import.sh and verify-trees.sh: the fork list and the baseline.env
# reader. Sourced, not run.

# The ten folded repositories, as monorepo directory names. Fork
# org-zpr/zl-zpr-<dir>, upstream org-zpr/zpr-<dir>. Dev-context goes to the
# monorepo root; the other nine become top-level directories.
DIRS=(core common policy vsapi compiler visaservice utils demo dev-tools dev-context)

# Print an error and exit.
die() {
    echo "error: $*" >&2
    exit 1
}

# Read <baseline.env> into the global associative array BASELINE (dir -> sha).
# Each line is `<dir>=<40-hex sha>`; blank lines and `#` comments are allowed.
# Every key in DIRS must appear exactly once and nothing else may appear.
read_baseline() {
    local file=$1 line dir sha
    declare -gA BASELINE=()
    [[ -f $file ]] || die "$file: no such file"
    while IFS= read -r line || [[ -n $line ]]; do
        [[ -z $line || $line == \#* ]] && continue
        [[ $line =~ ^([a-z-]+)=([0-9a-f]{40})$ ]] || die "$file: bad line: $line"
        dir=${BASH_REMATCH[1]}
        sha=${BASH_REMATCH[2]}
        [[ " ${DIRS[*]} " == *" $dir "* ]] || die "$file: unknown repository: $dir"
        [[ -z ${BASELINE[$dir]:-} ]] || die "$file: duplicate repository: $dir"
        BASELINE[$dir]=$sha
    done < "$file"
    for dir in "${DIRS[@]}"; do
        [[ -n ${BASELINE[$dir]:-} ]] || die "$file: missing repository: $dir"
    done
}
