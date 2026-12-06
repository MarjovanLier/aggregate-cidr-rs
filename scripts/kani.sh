#!/usr/bin/env bash
# Runs one Kani proof under a memory cap and a time cap. Kani 0.68.0 and CBMC 6.11.0 have no
# memory option, and macOS refuses `ulimit -v`, so this script watches the run and ends it when
# it passes a cap. Adapted from stringmanipulation-rs's scripts/prove.sh, with one change: it
# reads the physical footprint (`top` MEM), not RSS. RSS leaves out compressed and swapped
# pages; on 4 Dec 2026 two uncapped Kani runs on this Mac reached footprints of 94 GB and
# 35 GB, most of it compressed or swapped.
#
# Use: scripts/kani.sh --harness proofs::NAME --exact   (one harness per run)
#
# Caps: KANI_MAX_MB (default 8192) is the summed footprint of every process in the run;
# KANI_MAX_SECONDS (default 600) is the wall time. The heaviest proof peaked at 3.6 GB on
# 5 Dec 2026.
set -euo pipefail

MAX_MB=${KANI_MAX_MB:-8192}
MAX_SECONDS=${KANI_MAX_SECONDS:-600}

cd "$(dirname "$0")/.."
case " $* " in
*" -j"* | *" --jobs"*)
    echo "kani.sh: -j runs proofs at the same time; leave it out" >&2
    exit 2
    ;;
esac
if pgrep -x cbmc >/dev/null; then
    echo "kani.sh: a cbmc process is already running; never run two Kani runs at once" >&2
    exit 2
fi

# Job control gives the run its own process group, and one signal ends the group.
set -m
# The error-path proofs replace `error` with a stub, which Kani 0.68 still calls unstable.
env CARGO_BUILD_JOBS=2 cargo kani -Z stubbing "$@" &
run=$!
# KILL follows TERM because a stopped process does not act on TERM; the script must not
# return while a solver still runs.
trap 'kill -- -"$run" 2>/dev/null || true; sleep 2; kill -KILL -- -"$run" 2>/dev/null || true' EXIT

peak=0
SECONDS=0
while kill -0 "$run" 2>/dev/null; do
    # MEM is printed as 512K, 734M or 2G, sometimes with a trailing + or -.
    used=$(top -l 1 -stats pgrp,mem | awk -v group="$run" '
        $1 == group {
            n = $2 + 0
            if ($2 ~ /K/) n /= 1024
            if ($2 ~ /G/) n *= 1024
            sum += n
        }
        END { print int(sum) }')
    if ((used > peak)); then
        peak=$used
    fi
    if ((used > MAX_MB || SECONDS > MAX_SECONDS)); then
        echo "kani.sh: stopped at ${used} MB after ${SECONDS} s (caps: ${MAX_MB} MB, ${MAX_SECONDS} s)" >&2
        exit 1
    fi
    sleep 0.5
done

status=0
wait "$run" || status=$?
trap - EXIT
echo "kani.sh: peak footprint ${peak} MB in ${SECONDS} s"
exit "$status"
