# PQC grid-edge micro-benchmark

Times post-quantum and classical primitives on a fixed 200-byte message (roughly the size of a GOOSE payload). Every number in `results/` is measured or queried at runtime. Nothing is hardcoded.

## Build (versions pinned to match)

```bash
cd bench && mkdir -p src && cd src
git clone --depth 1 --branch 0.16.0   https://github.com/open-quantum-safe/liboqs
git clone --depth 1 --branch 0.16.0.2 https://github.com/open-quantum-safe/liboqs-python
cmake -S liboqs -B liboqs/build -G Ninja -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release \
      -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_INSTALL_PREFIX=$PWD/../oqs-install
ninja -C liboqs/build install
pip install --break-system-packages ./liboqs-python cryptography
```

(If cmake or ninja is missing, run `pip install --break-system-packages cmake ninja`.) This build uses liboqs defaults, so `OQS_DIST_BUILD=1`: it is a portable binary that picks AVX2 code paths at runtime when the CPU has them.

## Run

```bash
bench/run_all.sh          # sizes.csv, 3 runs -> bench.csv, bench_summary.csv
BENCH_CPU=0 bench/run_all.sh   # choose which core to pin to (default core 1, via taskset)
```

The script sets `LD_LIBRARY_PATH` and `OQS_INSTALL_PATH` to `bench/oqs-install`, so liboqs-python finds the pinned build and does not try to download its own.

## Method

- Ops: `keygen` and `encaps`/`decaps` for KEMs; `keygen` and `sign`/`verify` for signatures and HMAC.
- 50 warmup calls, then 1000 timed calls per op using `time.perf_counter_ns`, with Python GC turned off during the timed loop. SLH-DSA-SHA2-128s `sign` uses 100 timed calls. The count is in the `iterations` column.
- Each row reports median, p95, p99 (nearest-rank), min, max and mean in µs, plus run index, 1-minute loadavg at the start and end of the op, CPU model and flags, core count, kernel, and the Python, liboqs, liboqs-python, cryptography and OpenSSL versions.
- 3 runs, each in a fresh process. `bench_summary.csv` gives the median of the 3 per-run medians and the max of the per-run p95/p99/max.
- Classical "KEM" mapping: `encaps` = ephemeral keygen + one DH (sender side), `decaps` = one DH (receiver side).
- Timings go through Python bindings (ctypes for liboqs, cffi/Rust for `cryptography`), so each call carries roughly 1 µs of overhead. That matters only for the sub-10 µs ops (HMAC, ML-KEM).
- Sizes come from `oqs` `details` and from serialized `cryptography` keys and signatures. Falcon-512's signature size is its maximum; the observed range is in `notes`. The ECDSA size is raw r||s, with the observed DER range in `notes`.

## Files

- `pqc_bench.py`: benchmark (`sizes`, `run --run N`, `summary`, `env` subcommands)
- `run_all.sh`: full pipeline
- `run_all.log`: console log of the last full run
