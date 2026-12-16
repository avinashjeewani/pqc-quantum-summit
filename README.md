# Signatures Don't Fit, Keys Do

**Placing post-quantum cryptography in IEC 61850, DNP3 and IEEE 2030.5 grid communications**

Avinash Jeewani, Arif I. Sarwat · Department of Electrical and Computer Engineering, Florida International University
Poster, Q2B26 × Chicago Quantum Summit, December 2026

## Summary

Grid protection traffic has to stay secure against future quantum attacks, but IEC 61850 GOOSE trip messages must arrive within a 3 ms budget inside a single Layer-2 Ethernet frame. This repository benchmarks NIST's post-quantum algorithms against classical baselines and tests them against real captured grid traffic.

| Result | Value |
|---|---|
| Real GOOSE frames analysed | 9,826 frames, 11 publishers |
| Frames that overflow 1,500 B with an ML-DSA-44 signature | **100%** |
| Frames that overflow with Falcon-512 | **0%** (the only post-quantum signature that fits) |
| ML-DSA-44 sign / verify, server CPU (median) | 53 µs / 20 µs |
| SLH-DSA-SHA2-128f sign, server CPU (median) | ≈26 ms |

The takeaway: per-frame authentication in current standards is already symmetric (HMAC/GMAC), which is quantum-resistant. Post-quantum migration belongs in the infrequent asymmetric steps: IEC 62351-9 group-key delivery, DNP3 update-key change, and IEEE 2030.5 TLS handshakes and certificates.

## Repository layout

```
bench/      Micro-benchmark of 15 PQC and classical primitives (liboqs 0.16, Python bindings)
m4/         Cortex-M4 benchmarks on an STM32F4 Discovery board (pqm4, as a submodule)
frames/     GOOSE / DNP3 frame-size, overflow and burst-rate analysis on public captures
results/    Summary CSVs behind every number on the poster
docs/       budgets.md: sourced timing budgets, protocol details and related work
```

Algorithm implementations are not written here: post-quantum schemes come from liboqs 0.16.0 (server benchmarks) and pqm4 (Cortex-M4, `m4/pqm4`), and classical schemes from OpenSSL via the Python `cryptography` package. This repository contains the benchmark harnesses, the frame analysis and the results.

Clone with submodules:

```bash
git clone --recursive https://github.com/avinashjeewani/pqc-quantum-summit
```

## Reproduce

**Benchmarks** (see `bench/README.md` for the pinned build):

```bash
# build liboqs 0.16.0 + liboqs-python 0.16.0.2 into bench/oqs-install, then:
bench/run_all.sh        # -> results/sizes.csv, bench.csv, bench_summary.csv
```

**Cortex-M4** (see `m4/README.md` for tools and wiring):

```bash
m4/run_m4.sh /dev/cu.usbserial-0001 10   # -> results/m4_benchmarks.csv, m4_benchmarks.md
```

**Frame analysis** (see `frames/README.md`):

1. Download the captures listed in `frames/scripts/sources.json` into `frames/data/<folder>/`, using the file paths given there.
2. Run:

```bash
pip install scapy dpkt
python3 -I frames/scripts/goose_parse.py     # per-frame table (results/frames_goose.csv)
python3 -I frames/scripts/goose_analyze.py   # sizes, overflow, burst rates
python3 -I frames/scripts/dnp3_analyze.py    # DNP3 sizes; appends DNP3 rows to frames_overflow.csv
```

Run `goose_analyze.py` before `dnp3_analyze.py`: it rewrites `frames_overflow.csv`, and the DNP3 step appends to it.

## Data

The packet captures are **not** redistributed here, because several sources state no license. They come from public repositories:

| Dataset | Source | License |
|---|---|---|
| QUT-ZSS-2023-GOOSE (primary) | https://github.com/CSCRC-SCREED/QUT-ZSS-2023-GOOSE | GPL-3.0 |
| IEC61850-Security-Analysis | https://github.com/prakhariitd/IEC61850-Security-Analysis | none stated |
| iec61850-dataset | https://github.com/Ahmadol92/iec61850-dataset | none stated |
| goose-IEC61850-scapy | https://github.com/mdehus/goose-IEC61850-scapy | GPL-2.0 |
| icsnpp-iec61850-goose | https://github.com/DINA-community/icsnpp-iec61850-goose | BSD-3-Clause |
| ICS-pcap (DNP3 folder) | https://github.com/automayt/ICS-pcap | none stated |

Per-frame outputs derived from these captures (`frames_goose.csv`, `frames_dnp3.csv`) are also left out; the scripts regenerate them.

## Limitations

- Timings come from a 2-core cloud x86 server (AVX2) through Python bindings. They are a best case; grid-edge devices are slower.
- Cortex-M4 figures on the poster are cited from [pqm4](https://github.com/mupq/pqm4), not measured here. Relay hardware was not measured.
- The primary GOOSE dataset comes from a software-simulated substation, not a live utility network.
- The 20-byte security-extension header added to each frame is an assumption; IEC 62351-6 is paywalled.
- Several timing budgets in `docs/budgets.md` come from secondary sources and are flagged for checking against the standards.
