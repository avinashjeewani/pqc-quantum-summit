#!/usr/bin/env bash
# Reproduce: sizes + 3 timed runs + summary. Assumes liboqs installed at bench/oqs-install.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export LD_LIBRARY_PATH="$HERE/oqs-install/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export OQS_INSTALL_PATH="$HERE/oqs-install"
RES="$HERE/../results"; mkdir -p "$RES"
PIN=""; command -v taskset >/dev/null && PIN="taskset -c ${BENCH_CPU:-1}"
python3 "$HERE/pqc_bench.py" sizes
rm -f "$RES/bench.csv"
for r in 1 2 3; do $PIN python3 "$HERE/pqc_bench.py" run --run "$r"; done
python3 "$HERE/pqc_bench.py" summary
