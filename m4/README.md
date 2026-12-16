# Cortex-M4 benchmarks (STM32F4 Discovery)

Measures the post-quantum schemes from the poster on a real microcontroller, replacing the cited pqm4 numbers with our own measurements.

The algorithm implementations come from **[pqm4](https://github.com/mupq/pqm4)**, included here as a git submodule (`m4/pqm4`), pinned to commit `1e8dc49` (2026-12-07). pqm4 holds the C and assembly source for each scheme, optimized for the Cortex-M4, plus the harness that counts cycles on the board.

| Scheme on the poster | pqm4 name | Source |
|---|---|---|
| ML-KEM-512 / 768 / 1024 | `ml-kem-512`, `ml-kem-768`, `ml-kem-1024` | `pqm4/crypto_kem/` |
| ML-DSA-44 / 65 / 87 | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | `pqm4/crypto_sign/` |
| Falcon-512 (FN-DSA, draft FIPS 206) | `fndsa_provisional-512` | `pqm4/crypto_sign/` |
| SLH-DSA-SHA2-128f / 128s | `slh-dsa-sha2-128f`, `slh-dsa-sha2-128s` | `pqm4/mupq/crypto_sign/` |

Classical baselines (ECDSA, Ed25519) are not part of pqm4 and are not measured on the M4.

## Get everything in one step

```bash
git clone --recursive https://github.com/avinashjeewani/pqc-quantum-summit
```

`--recursive` also downloads pqm4 and its own submodules (`mupq`, `libopencm3`). If you already cloned without it, `m4/run_m4.sh` fetches them on first run.

## Tools (macOS)

```bash
brew install --cask gcc-arm-embedded   # arm-none-eabi-gcc
brew install stlink                     # st-flash
pip3 install -r m4/pqm4/requirements.txt
```

## Wiring

- Board: plug the **mini-USB** (ST-LINK) port into the computer; leave the ST-LINK jumpers in place.
- USB-to-serial adapter set to **3.3 V**: adapter **TX → PA3**, adapter **RX → PA2**, **GND → GND**. Leave the adapter's power pin unconnected.
- Find the adapter's port with `ls /dev/cu.*` (for example `/dev/cu.usbserial-0001`).

## Run

```bash
m4/run_m4.sh /dev/cu.usbserial-0001 10
```

This runs a sanity check, benchmarks the schemes above (10 iterations; SLH-DSA-128s gets 1 because each signature takes minutes), and writes `results/m4_benchmarks.csv` and `results/m4_benchmarks.md`. pqm4 reports **cycle counts**, measured at 24 MHz to avoid flash wait states; time = cycles ÷ clock frequency (e.g. ÷ 24 MHz as measured, or ÷ 168 MHz for the board's full speed, which is optimistic because of wait states).

## Licenses

pqm4 and the scheme implementations keep their own licenses (each scheme folder has its own; `libopencm3` is LGPL-3.0). They are linked as a submodule, not copied into this repository.
