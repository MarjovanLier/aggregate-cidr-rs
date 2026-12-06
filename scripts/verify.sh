#!/usr/bin/env bash
# Runs the whole check in one go: the test suite, then every Kani proof one at a time under
# scripts/kani.sh, capped at 8 GB and 300 s each, and prints each proof's unwind bound, time and
# peak memory. Exits non-zero if a test or a proof fails, or a proof hits a cap.
#
# Use: scripts/verify.sh    (needs cargo-kani 0.68 and jq; the fuzz targets run apart, see
#                            the README)
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT

echo "-- cargo test"
cargo test --quiet || exit 1

# The unwind bound of a proof: the `#[kani::unwind(N)]` just above `fn NAME(`, or the second
# argument of `line_proof!(NAME, N, ...)`; "none" for a proof without loops to bound.
unwind_of() {
    # Only lines inside a `mod proofs` count: some proofs share a name with the function
    # they check (`wildcard_v4`).
    awk -v name="$1" '
        FNR == 1 { in_proofs = 0 }
        /mod proofs/ { in_proofs = 1 }
        !in_proofs { next }
        /#\[kani::unwind\(/ { match($0, /[0-9]+/); bound = substr($0, RSTART, RLENGTH); seen = NR }
        $0 ~ "fn " name "\\(" { print (NR - seen <= 8 ? bound : "none"); found = 1; exit }
        /line_proof!\(/ { macro = ""; inside = 1 }
        inside { macro = macro $0 }
        inside && /\);/ {
            inside = 0
            gsub(/[ \t]/, "", macro); sub(/.*line_proof!\(/, "", macro)
            split(macro, part, ",")
            if (part[1] == name) { print part[2]; found = 1; exit }
        }
        END { if (!found) print "?" }
    ' src/lib.rs src/main.rs src/command.rs
}

if ! cargo kani list --format json -Z stubbing >/dev/null 2>&1; then
    echo "verify.sh: cargo kani list failed" >&2
    exit 1
fi
mv kani-list.json "$work/"

echo "-- Kani proofs, one at a time"
printf '%-50s %6s %8s %8s  %s\n' proof unwind seconds peak_MB result
failed=0
while read -r full; do
    name=${full##*::}
    KANI_MAX_MB=8192 KANI_MAX_SECONDS=300 scripts/kani.sh --harness "$full" --exact \
        >"$work/log" 2>&1
    rc=$?
    guard=$(grep 'kani.sh:' "$work/log" | tail -1)
    seconds=$(sed -E 's/.* ([0-9]+) s.*/\1/' <<<"$guard")
    peak=$(sed -E 's/.* ([0-9]+) MB.*/\1/' <<<"$guard")
    result=$(grep -o 'VERIFICATION:- [A-Z]*' "$work/log" | head -1 | sed 's/VERIFICATION:- //')
    if [ "$rc" -ne 0 ] || [ "$result" != SUCCESSFUL ]; then
        failed=$((failed + 1))
        result="${result:-STOPPED} ($guard)"
    fi
    printf '%-50s %6s %8s %8s  %s\n' "$full" "$(unwind_of "$name")" "$seconds" "$peak" "$result"
done < <(jq -r '.["standard-harnesses"] | to_entries[] | .value[]' "$work/kani-list.json")

if [ "$failed" -ne 0 ]; then
    echo "verify.sh: $failed proof(s) failed or hit a cap" >&2
    exit 1
fi
echo "verify.sh: all tests and proofs pass"
