#!/usr/bin/env bash
# Benchmark the poster's post-quantum schemes on an STM32F4 Discovery board (Cortex-M4) using pqm4.
# Usage: m4/run_m4.sh <serial-port> [iterations]
#   e.g. m4/run_m4.sh /dev/cu.usbserial-0001 10
set -euo pipefail

UART="${1:?usage: m4/run_m4.sh <serial-port> [iterations]   (find the port with: ls /dev/cu.*)}"
ITER="${2:-10}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/../results"

cd "$HERE/pqm4"
# Fetch pqm4's own submodules (mupq, libopencm3) if the repo was not cloned with --recursive.
git submodule update --init --recursive

# Schemes on the poster. SLH-DSA-128s signing takes minutes per run on the M4, so it gets 1 iteration.
FAST=(ml-kem-512 ml-kem-768 ml-kem-1024 ml-dsa-44 ml-dsa-65 ml-dsa-87 fndsa_provisional-512 slh-dsa-sha2-128f)
SLOW=(slh-dsa-sha2-128s)

echo "== Sanity check (ML-KEM-768) =="
python3 test.py -p stm32f4discovery -u "$UART" ml-kem-768

echo "== Benchmarks: ${FAST[*]} (${ITER} iterations) =="
python3 benchmarks.py -p stm32f4discovery -u "$UART" -i "$ITER" "${FAST[@]}"

echo "== Benchmarks: ${SLOW[*]} (1 iteration) =="
python3 benchmarks.py -p stm32f4discovery -u "$UART" -i 1 "${SLOW[@]}"

python3 convert_benchmarks.py csv > "$OUT/m4_benchmarks.csv"
python3 convert_benchmarks.py md  > "$OUT/m4_benchmarks.md"
echo "Done: results/m4_benchmarks.csv and results/m4_benchmarks.md (cycle counts)"
