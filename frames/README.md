# frames/ - GOOSE and DNP3 frame-size and rate analysis for PQC signatures

The question: do post-quantum signatures fit inside one IEC 61850 GOOSE frame or one DNP3 frame
on standard Ethernet, and how many signatures per second does a publisher need during an event burst?

**All data here is REAL captured traffic from testbeds, simulators or lab samples. None of it is
from a live utility network. No synthetic frames were generated** (step 6 fallback not needed).

## Reproduce

```
python3 -I frames/scripts/goose_parse.py     # -> results/frames_goose.csv (one row per GOOSE frame)
python3 -I frames/scripts/goose_analyze.py   # -> results/frames_sizes.csv, frames_overflow.csv (GOOSE rows),
                                             #    frames_rates.csv, frames_burst_gaps.csv, frames_burst_ladder.csv
python3 -I frames/scripts/dnp3_analyze.py    # -> results/frames_dnp3.csv, frames_dnp3_sizes.csv,
                                             #    appends DNP3 rows to frames_overflow.csv
```
Dependencies: scapy 2.8.0 and dpkt 1.9.8 via pip, plus tshark from apt (used only for cross-checks).
The capture manifest, with each file's role, URL and license, is in `frames/scripts/sources.json`.
Downloaded data lives in `frames/data/<source>/`. Treat it as untrusted. All parsing is bounds-checked
BER/Ethernet code run with `python -I`.

## Sources attempted

| # | Source | URL | Result | License |
|---|---|---|---|---|
| a | automayt/ICS-pcap | https://github.com/automayt/ICS-pcap | Repo has **no IEC 61850/GOOSE folder**. `git lfs pull` was refused (the anonymous git lane does not serve LFS). The **13 DNP3 pcaps were fetched** via `media.githubusercontent.com` and sha256-verified against their LFS pointers. 2 pairs are byte-identical duplicates (TestDataPart1/2 vs digitalbond copies), so 11 unique files. The 4SICS GeekLounge pcaps (25-209 MB) were skipped as too large. | none stated. README credits digitalbond, 4SICS/netresec, Wireshark SampleCaptures, and others |
| b1 | CSCRC-SCREED/QUT-ZSS-2023-GOOSE | https://github.com/CSCRC-SCREED/QUT-ZSS-2023-GOOSE | **Success, primary GOOSE source.** pcapng files are normal git blobs. Fetched the 11 *Benign-behaviour-only* primary captures: scenario 0 is fault-free, 101-110 are short-circuit faults with protection trips. "_Redundant" duplicates and attack scenarios were not fetched. 9,172 GOOSE frames plus SV. | GPL-3.0 (metadata.yml) |
| b2 | prakhariitd/IEC61850-Security-Analysis | https://github.com/prakhariitd/IEC61850-Security-Analysis | Success. wireshark3.pcap and wireshark4.pcap contain GOOSE (565 frames) from an SEL-451 relay and an RTDS GTNET card. The other pcaps had no GOOSE. | none stated |
| b3 | Ahmadol92/iec61850-dataset | https://github.com/Ahmadol92/iec61850-dataset | Success. Baseline_goose_traffic.pcap (65 frames) is an LFS object fetched via media.githubusercontent.com, sha256 verified. | none stated |
| b4 | mdehus/goose-IEC61850-scapy | https://github.com/mdehus/goose-IEC61850-scapy | Success. wireshark2.pcap has 16 GOOSE frames from SEL-351 and SEL-2411. | GPL-2.0 |
| b5 | DINA-community/icsnpp-iec61850-goose | https://github.com/DINA-community/icsnpp-iec61850-goose | Success. 8-frame test trace from a GE F650. | BSD-3-Clause |
| b6 | tjcruz-dei/ICS_PCAPS | https://github.com/tjcruz-dei/ICS_PCAPS | Checked. Contains Modbus/TCP only, as GitHub releases. Not used. | CC-BY-3.0 |
| b7 | ITI/ICS-Security-Tools, PowerDuck, Illinois ADSC 61850 | GitHub search | No GOOSE pcap repo found under those names. "PowerDuck" search hits were unrelated projects. Not pursued further. | - |
| b8 | EmreEkin/ICS-Pcaps (62 MB), masarray/ARIEC61850, CapsLoK/* | GitHub | Listing timed out or was stopped. Not needed once QUT-ZSS was obtained. | - |
| c | Zenodo UOWM DNP3 (record 7348493) | https://zenodo.org/api/records/7348493 | **Refused by egress proxy (HTTP 403 on CONNECT).** Not retried. | - |

GitHub REST API calls to these repos returned "not enabled for this session". Trees were listed
with blobless `git clone --filter=blob:none --no-checkout`, and individual blobs were pulled with `git cat-file`.

### Citations
- X. Wang et al., QUT-ZSS-2023-GOOSE dataset. Related paper: "Anomaly Detection for Insider Attacks From Untrusted Intelligent Electronic Devices in Substation Automation Systems", IEEE, https://ieeexplore.ieee.org/document/9676687
- M. Dehus et al., GOOSE attack demo, IEEE SmartGridComm 2012 workshop (per mdehus repo README).
- Ahmadol92/iec61850-dataset: supplementary material for "Risk-Observability Mismatch in an IEC 61850 Digital Substation: A Structured Cyber-Physical Assessment".
- automayt/ICS-pcap. DNP3 traces originate largely from Digital Bond sample captures.

## Method

**GOOSE** (`goose_parse.py`). Accepts EtherType 0x88B8, untagged or behind 802.1Q/QinQ tags. All QUT
frames carry one VLAN tag. The parser reads the 8-byte GOOSE header (APPID, Length, Reserved1/2) and walks
the BER `goosePdu` (tag 0x61) for gocbRef, datSet, goID, TAL, stNum, sqNum, confRev, numDatSetEntries, allData.
- `frame_len_nofcs` is the captured length. Every capture here excludes the FCS. This was verified: caplen == L2 header + GOOSE Length field in 100% of frames.
- `l2_payload` is the bytes after the EtherType (the GOOSE PDU). This is what the 1500-byte MTU limits.
- Note: tshark 4.x flags every QUT GOOSE frame as "malformed" (a BER boiler-plate check). The custom parser decoded all 9,826 GOOSE frames with zero BER errors, and field values (stNum/sqNum ladder, TAL) are self-consistent.

**Overflow** (`goose_analyze.py`). For each signature/MAC size S taken from `results/sizes.csv`
(families ML-DSA, Falcon, SLH-DSA, ECDSA, EdDSA, MAC; KEM/ECDH ciphertext rows skipped), the script computes:
- `frac_payload_gt_1500` = fraction with l2_payload + S + `SEC_EXT_HEADER_BYTES` > 1500 (primary metric)
- `frac_wire_gt_1518` = fraction with (frame incl. 4 B FCS) + S + ext > 1518
- `frac_wire_gt_max_for_tagging` = same, but limit 1522 for VLAN-tagged frames
- `frac_captured_len_gt_1500` = the task's literal "frame length + S + 20 > 1500" (slightly stricter)
- headroom = 1500 - ext - l2_payload for the smallest and largest observed frame

**DNP3** (`dnp3_analyze.py`). This covers TCP/UDP segments whose payload starts with 0x05 0x64. The signature
and extension are modeled as extra application octets, carried in additional DNP3 link frames with the IEEE 1815
link header, header CRC and per-16-octet block CRCs (max 250 user octets per link frame), in the same TCP segment,
and compared with the 1500-byte IP MTU. In practice TCP would segment instead of failing. The overflow shows when
one segment or one DNP3 link frame is no longer enough. DNP3-Malformed.pcap is reported separately and excluded
from the headline numbers.

**Rates and bursts**. Publisher = gocbRef @ src MAC, per file. Heartbeat = median inter-arrival gap between
frames with the same stNum. A burst starts at a stNum change and continues while the next gap is under
`BURST_GAP_FRACTION` (0.5) x heartbeat. Required signing rate is reported three ways:
- the minimum gap and the median first gap (instantaneous)
- the maximum frames in 10/100/1000 ms after a change
- for subscribers, the maximum frames in any 10/100 ms window across all publishers in a file (verification load)

## Assumptions (named constants in scripts)
- `SEC_EXT_HEADER_BYTES = 20`: overhead of an IEC 62351-6-style security extension excluding the signature value (TLV tags/lengths, key/algorithm id, timestamp). **This is an assumption, not a value from the standard.** IEC 62351-6:2020 was not consulted because it is paywalled. Change the constant and rerun to test sensitivity. It is small next to PQC sizes and does not change any overflow verdict, since the minimum headroom is about 1,000 bytes and ML-DSA-44 is 2,420 bytes.
- `FCS_BYTES = 4`, `ETH_MTU_PAYLOAD = 1500`, `ETH_MAX_FRAME_UNTAGGED = 1518`, `ETH_MAX_FRAME_TAGGED = 1522`: from IEEE 802.3/802.1Q.
- `BURST_GAP_FRACTION = 0.5`: burst-boundary heuristic.
- Fallback signature sizes (64/666/2420/3309/4627/7856/17088) are coded but **were not used**, because `results/sizes.csv` existed when the analysis ran.

## Caveats
- **Testbed and simulation traffic, not a live utility.** The QUT-ZSS data comes from a software simulation testbed (Simulink plant plus software IEDs). Its metadata.yml labels it "simulated/synthetic", although it is real captured Ethernet traffic. The SEL/GE/GTNET captures are small lab samples. Dataset sizes and retransmission ladders are vendor and configuration specific.
- Datasets are small: 3 to 4 entries per publisher, frames of 129 to 503 bytes. Process-bus GOOSE with large datasets, or with an existing IEC 62351-6 MAC, would have less headroom. This analysis cannot rule out that real GOOSE frames are larger.
- Burst gaps come from capture timestamps on a software testbed. Two QUT first-retransmission gaps are under 0.1 ms (1 µs and 14 µs), probably timestamp or scheduling artifacts. For that reason the median first gap (about 1.1-6 ms) is reported, and the absolute minimum is not used as the design rate.
- prakhariitd captures come from a security-analysis project and may contain test/attack traffic. They are labeled secondary.
- The DNP3 data is tiny: 129 segments, mostly Digital Bond samples. The model ignores DNP3-SAv5/6 and the existing TCP/IP options.
- Signature-overflow fractions are 0 or 1 for every algorithm. The observed GOOSE PDU spread (115-489 B, i.e. 374 B) is far smaller than the gap between Falcon (666 to 752 bytes) and ML-DSA-44 (2,420 bytes), so the verdict does not depend on which frames are sampled.
