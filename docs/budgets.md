# PQC vs. grid communication budgets: sourced values

Compiled 2026-11-09. Each row gives the value, the source, a URL and a confidence note.
Confidence key: **H** = primary source read directly. **M** = a secondary source that quotes the standard, or a primary source read only in part. **L** = vendor or blog source, or a value inferred. **VERIFY** = paywalled standard, so check the value against the standard text before the poster goes out.

---

## 1. IEC 61850-5 transfer time classes and message types

| Item | Value | Source | URL | Conf. |
|---|---|---|---|---|
| TT0 | > 1000 ms (files, events, logs) | Chelluri, Dolezilek et al. (SEL), "Understanding and Validating Ethernet Networks for Mission-Critical Protection…", Table II (quotes IEC 61850-5) | https://selinc.com/api/download/104201 | M, VERIFY |
| TT1 | 1000 ms (events, alarms) | same | same | M, VERIFY |
| TT2 | 500 ms (operator commands) | same | same | M, VERIFY |
| TT3 | 100 ms (slow automatic interactions) | same | same | M, VERIFY |
| TT4 | 20 ms (fast automatic interactions) | same; also Machuca et al., PAC World 2026 (TT4 ≤ 20 ms) | same; https://www.pacw.org/?p=10797 | M, VERIFY |
| TT5 | 10 ms (releases, status changes) | same | same | M, VERIFY |
| TT6 | **3 ms (trips, blockings)** | same | same | M, VERIFY |
| Type 1A (trip) GOOSE | **3 ms**, performance class P2/P3; the SEL paper says it must be met "99.9999 percent of the time" | SEL paper, Table I | same | M, VERIFY |
| Type 1B (other fast) GOOSE | 10–100 ms | SEL paper, Table I | same | M, VERIFY |
| Type 2 / 3 (MMS) | < 100 ms / < 500 ms | SEL paper, Table I | same | M, VERIFY |
| Type 4 (raw data, SV) | **4 ms** max delay (some papers say "< 4 ms" for 1A as well) | SEL paper, Table I; Altaher et al. arXiv:1512.07004 | same; https://arxiv.org/pdf/1512.07004 | M, VERIFY |
| Type 5 (file transfer) | > 1000 ms | SEL paper | same | M |
| Note on the RTT budget | KIT testbeds use **6 ms RTT** (2 × 3 ms) as the Type 1A/4 pass criterion and 40 ms for 1B | Gstür et al., ACM Sustainability Week '26; Gstür et al., RTS-ABAC | https://publikationen.bibliothek.kit.edu/1000194715/183997169 ; https://publikationen.bibliothek.kit.edu/1000191829/178012803 | M |

### Sampled Values timing (IEC 61850-9-2LE / IEC 61869-9)

| Profile | Samples/s | ASDU/frame | Frames/s | Inter-arrival | MAC input (B) | Source | Conf. |
|---|---|---|---|---|---|---|---|
| 9-2LE 80 spc @50 Hz | 4000 | 1 | 4000 | 250 µs | 120 | Hussain et al., arXiv:2608.22123, Table II/III | M |
| 9-2LE 80 spc @60 Hz / 61869-9 | 4800 | 1 | 4800 | ≈208 µs | 120 | same | M |
| **IEC 61869-9 protection** | 4800 | 2 | 2400 | **≈416.7 µs** | 215 | same | M, VERIFY |
| IEC 61869-9 quality | 14400 | 6 | 2400 | ≈416.7 µs | 589 | same | M, VERIFY |
| 9-2LE 256 spc @50 Hz | 12800 | 8 | 1600 | 625 µs | 775 | same | M |
| 9-2LE 256 spc @60 Hz | 15360 | 8 | 1920 | ≈520.8 µs | 775 | same | M |
| IEC 61869-9 DC | 96000 | 1 | 96000 | ≈10.4 µs | 120 | same | M, VERIFY |
| 61869-9 rates are fixed and do not depend on power frequency | 4800 or 14400 SPS | Rod Hughes Consulting wiki | https://ideology.atlassian.net/wiki/spaces/AP/pages/1458307074/IEC+61850-9-2LE+vs+IEC+61869-9 | L |

URL for the SV rows: https://arxiv.org/pdf/2608.22123
**Implication:** per-frame SV authentication has to finish within one inter-arrival period (about 208–417 µs for the protection profiles), not within the 4 ms Type 4 delay.

---

## 2. IEC 62351-6 GOOSE/SV authentication

| Item | Value / statement | Source | URL | Conf. |
|---|---|---|---|---|
| 2007 TS (ed.1) mechanism | Digital signatures. RSA-based **RSASSA-PSS** over a hash, carried in the GOOSE "Security" field | Elbez, Keller, Hagenmeyer (KIT) | https://publikationen.bibliothek.kit.edu/1000120400/79716470 | M |
| 2007 TS: encryption | Not recommended for "applications … requiring 3 ms response times, multicast configurations and low CPU overhead" (paper quoting the TS) | same | same | M, VERIFY |
| 2007 header use | "Reserved 1" holds the number of extension octets. "Reserved 2" holds a 16-bit CRC | same | same | M, VERIFY |
| **2020 ed. (IEC 62351-6:2020)** | Replaces TS 62351-6:2007. Covers "all protocols" of IEC 61850 (incl. 8-2 XMPP). Uses the MAC mechanism (HMAC, RFC 2104, and GMAC/GCM, SP 800-38D). Defines replay-protection state machines for GOOSE/SV. Adds AES-GCM for L2 GOOSE/SV. Keys come from **IEC 62351-9 GROUP-PULL** (GDOI) | iTeh preview of IEC 62351-6:2020; Brunner, PAC World 2022 | https://standards.iteh.ai/catalog/standards/iec/837bb351-4e70-4423-8712-1ffe6e11ac2b/iec-62351-6-2020 ; https://www.pacw.org/securing-iec-61850 | M |
| 2020 MAC algorithms | **HMAC-SHA256 and AES-GMAC** over a pre-shared group key | Hussain et al. arXiv:2608.22123; Hussain et al. IAS 2024 abstract ("IEC 62351-6:2020 suggests HMAC and GMAC") | https://arxiv.org/pdf/2608.22123 ; https://pure.kfupm.edu.sa/en/publications/falcon-based-quantum-attack-secure-digital-signature-scheme-for-i/ | M |
| MAC tag truncation lengths (e.g. HMAC-SHA256-80/128/256, AES-GMAC-64/128) | **Not verified.** IEC TR 61850-90-5 has "Table 9: Allowed values for MAC signature value calculations" and "Annex I: Guidance on HMAC and truncation" (table of contents seen only). The specific list could not be confirmed | IEC TR 61850-90-5 preview | https://cdn.standards.iteh.ai/samples/19401/86041c5b1acf4db7ad138ea75a24f3a8/IEC-TR-61850-90-5-2012.pdf | **UNVERIFIED** |
| Security extension field layout (2020) | Secondary description: Reserved1 (16 b), IV (96–128 b), Reserved2 (16 b), Key ID (8 b), MAC tag (128 b, AES-GMAC-128), as ASN.1/BER TLV appended to the PDU. The MAC covers the PDU from the EtherType to the end of the ASDU | EmergentMind topic summary (of arXiv:2511.18748); arXiv:2608.22123 | https://www.emergentmind.com/topics/iec-62351-compliant-message-authentication-code-mac-scheme | L, VERIFY |
| Group keying | Multicast GOOSE/SV uses one symmetric key shared by the publisher and all subscribers. "Asymmetric … does not work for multicast GOOSE and SV" (Brunner's wording). Keys are rotated **at least every 24 h** | Brunner, PAC World 2022; digitalsubstation.com | https://www.pacw.org/securing-iec-61850 ; https://digitalsubstation.com/article/goose-r-goose-r-sv-iec-61850-routable-secure-en | M |
| **RSA impracticality, measured** | RSA-1024 = 9.2 ms; RSASSA-PSS = 4.3 ms on the KIT platform (both > 3 ms). Only a Xeon reached 0.3 ms | Elbez et al. (KIT) | https://publikationen.bibliothek.kit.edu/1000120400/79716470 | M |
| RSA impracticality, measured | "None of the algorithms is fast enough … for time-critical operations such as protection coordination" (RSASSA-PSS/PKCS1-v1_5, Python) | Farooq, Hussain, Ustun, IEEE Access 7 (2019) 32343, doi:10.1109/ACCESS.2019.2902571 | https://pure.kfupm.edu.sa/en/publications/performance-evaluation-and-analysis-of-iec-62351-6-probabilistic-/ | M |
| Statement | IEC 62351-6 (2007) digital signatures carry "higher computational times," so MACs are proposed | Hussain, Farooq, Ustun, IEEE Access 7 (2019) 80980, doi:10.1109/ACCESS.2019.2923728 | https://doaj.org/article/19579d75cf37486aac47ec5bdca8b22a | M |
| Statement | "certain commands … must be delivered within 2 milliseconds, ruling out public-key cryptography". ECDSA verify ≈ 2500 µs vs HMAC ≈ 4 µs on a BeagleBoard-X15 | Tefek et al., arXiv:2308.04034 | https://arxiv.org/pdf/2308.04034 | M |
| Measured MAC cost (120 B SV) | HMAC-SHA256 9.78 µs; AES-GMAC 4.93 µs; Chaskey-12 0.53 µs | arXiv:2608.22123 | https://arxiv.org/pdf/2608.22123 | M |
| Upcoming | IEC 62351-16 (NWIP): MACsec for L2 GOOSE/SV, with MKA + GDOI key management; Ascon is under discussion | Seewald (Cisco), IEEE 802.1 presentation, Mar 2025 | https://grouper.ieee.org/groups/802/1/files/public/docs2025/x-seewald-iec62351-0325-v01.pdf | M |
| PQC in TC57 | "PQC transition for IEC 62351 has started, but further refinements are necessary". Signature-based context establishment (RSA/ECDSA) and DH are named as what must change. IEC 62351-90-4 covers migration | S. Fries (Siemens), ITU-T X.509 Day, 9 Sep 2025 | https://www.itu.int/en/ITU-T/Workshops-and-Seminars/2025/0509/Documents/Steffen%20Fries.pdf | M |

---

## 3. Ethernet frame limits, GOOSE fragmentation, R-GOOSE

| Item | Value | Source | URL | Conf. |
|---|---|---|---|---|
| Ethernet MTU (payload) | **1500 B** | Wireshark wiki "MTU" | https://wiki.wireshark.org/MTU | H (IEEE 802.3 itself not read) |
| Max frame, untagged | **1518 B** (14 B header + 1500 + 4 B FCS) | same | same | H |
| Max frame, 802.1Q tagged (GOOSE uses priority/VLAN tag) | **1522 B** | same | same | H |
| GOOSE/SV transport | Raw Ethernet L2, EtherType 0x88B8 (GOOSE) / 0x88BA (SV). No IP layer, so **no IP fragmentation** and no L2 fragmentation mechanism. One APDU must fit in one frame | Wikipedia GSE; HackerNoon 2026 | https://en.wikipedia.org/wiki/Generic_Substation_Events | M. The "no fragmentation" conclusion follows from the L2 mapping; no IEC sentence saying it was found (VERIFY in 61850-8-1) |
| Typical GOOSE size | 150–192 B measured on 4 commercial IEDs | Altaher et al., arXiv:1512.07004, Table 1 | https://arxiv.org/pdf/1512.07004 | M |
| Note | Altaher states a GOOSE max of "1822 bytes" for a tagged frame. This conflicts with 802.3 (1522 B), so don't use it | same | same | flagged |
| R-GOOSE / R-SV | IEC TR 61850-90-5 (2012). Carried in IEC 61850-8-1 Ed.2.1 / Ed.2 Amd.1. Runs over **UDP/IP multicast** (IGMPv3) with a session layer; the SPDU max is **65535 B**. HMAC (SHA-2) authentication with optional AES encryption. Keys via **GDOI** (RFC 3547) from a KDC | Adamiak (GE), NASPI 2016 slides; Machuca et al., PAC World 2026; 90-5 TOC | https://naspi.org/sites/default/files/2016-09/4-IEC_61850-90-5_R-GOOSE_with_security_and_LN_Mapping-Adamiak.pdf ; https://www.pacw.org/?p=10797 | M |
| R-GOOSE and fragmentation | Because R-GOOSE is UDP/IP, IP fragmentation is technically possible above the 1500 B MTU. No source found that says whether 90-5 forbids or discourages it | — | — | **UNVERIFIED** |
| UDP port | Port 102 is commonly cited. **Not verified** (the sources read give no port number) | — | — | **UNVERIFIED** |
| Size of PQC objects (bytes) | ML-KEM-768: ek 1184, ct 1088. ML-KEM-1024: ek 1568, ct 1568. ML-DSA-44: pk 1312, **sig 2420**. ML-DSA-65: sig 3309. ML-DSA-87: sig 4627. Falcon-512: pk 897, **sig ≤ 752 (padded 666)**. Falcon-1024: sig ≤ 1462 (padded 1280). SLH-DSA-128s: **7856**. SLH-DSA-128f: 17088 | liboqs algorithm docs (these match FIPS 203/204/205) | https://github.com/open-quantum-safe/liboqs/tree/main/docs/algorithms | H (the FIPS PDFs were blocked by the proxy; values match the FIPS parameter tables) |
| **Derived fit check** | 1500 B − ~190 B GOOSE ≈ 1310 B headroom (before the 62351-6 extension). **Falcon-512 (≤752) fits; Falcon-1024 (≤1462) does not fit with typical PDUs; ML-DSA-44 (2420) does not fit in one frame; SLH-DSA cannot fit.** | our arithmetic from the rows above | — | Derived |

---

## 4. DNP3 Secure Authentication (IEEE 1815-2012, SAv5 / IEC 62351-5)

| Item | Value | Source | URL | Conf. |
|---|---|---|---|---|
| Basis | SAv5 is "fundamentally based on IEC 62351-5" (§7.1) | IEEE 1815-2012 Ch. 7 text (ICSCSI library copy, "DNP3 Secure Authentication v5 2011-11-08") | https://icscsi.org/library/Documents/ICS_Protocols/DNP3%20Secure%20Authentication%20v5%202011-11-08.pdf | M (pre-publication copy) |
| **Symmetric: challenge-response** | MAC with session key; HMAC-SHA-1 (trunc. 8 or 10 B, 10 over TCP), **HMAC-SHA-256 (trunc. 8 or 16 B; 16 over TCP), the default** (§7.6.1.1.2); AES-GMAC optional (12 B tag) | same §7.4.1.1, 7.6.1.1, 7.6.2.1.1 | same | M |
| Symmetric: Aggressive Mode | MAC carried in the same ASDU as the critical request (§7.4.1.6) | same | same | M |
| **Symmetric: session key change** | Master wraps new session keys under the Update Key with AES-128 Key Wrap (mandatory) or AES-256 Key Wrap (§7.4.1.7.1, 7.6.1.2) | same | same | M |
| **Session key interval** | **Default 15 min**, settable up to 2 h. Don't exceed 30 min without a bigger MAC (§7.6.1.4.3). **Default count 1000 ASDUs** (§7.6.1.4.4) | same | same | M. Also confirmed by Cremers et al. (ESORICS 2017): "~15 minutes or ~1,000 critical messages" |
| Symmetric update key change | Methods <3> AES-128 KW + HMAC-SHA-1; **<4> AES-256 KW + HMAC-SHA-256 (default)**; <5> AES-256 KW + AES-GMAC (§7.6.1.4.9, Table 7-16) | same | same | M |
| **Asymmetric update key change (optional)** | Methods <67>: RSAES-OAEP-1024/SHA-1 + DSA/SHA-1; **<68>–<71>: RSAES-OAEP-2048/3072 + DSA/SHA-256** + HMAC-SHA-256 or AES-GMAC. User signs the new update key; outstation validates against an Authority-certified public key (Table 7-2) | same | same | M |
| Key lifetimes (expected ranges) | Session keys: "minutes up to weeks". **Update key: "months or years"**. Authority key: "years, if ever". User/outstation asymmetric keys: months–years (Tables 7-1, 7-2) | same | same | M |
| PQC relevance | Only the optional asymmetric update-key change (RSA/DSA) is quantum-vulnerable, and it runs rarely (months to years). Per-message authentication is HMAC, i.e. symmetric and quantum-tolerant with 256-bit keys | our analysis from the rows above | — | Derived |
| SAv6 | The DNP Users Group lists "Update to IEEE Std 1815", "DNP3 Security Layer (DNP3-SL)" and "Authorization Management Protocol (AMP)". **No SAv6 technical details verified** | dnp.org | https://www.dnp.org/trends-in-technologies-for-ot-cybersecurity | **UNVERIFIED** |

---

## 5. IEEE 2030.5 (SEP 2.0) / CSIP

| Item | Value | Source | URL | Conf. |
|---|---|---|---|---|
| TLS version | "TLS version 1.2 SHALL be used for all HTTPS transactions" (CSIP IG §5.2.1.1) | SunSpec/CSIP Implementation Guide v2.1, 2018-03-15 | https://sunspec.org/wp-content/uploads/2025/01/CSIPImplementationGuidev2.103-15-2018.pdf | H (CSIP; IEEE 2030.5-2018 itself not read, VERIFY clause 6.11) |
| Cipher suite | "IEEE 2030.5 specifies a single cipher suite …: **TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8** using the elliptic curve **secp256r1**." Aggregators must also support TLS_RSA_WITH_AES_256_CBC_SHA256 | same §5.2.1.1; Sandia SAND2019-1490 §3.1 | same; https://sunspec.org/wp-content/uploads/2019/10/RecommendationsforTrustandEncryptioninDERInteroperabilityStandardsSAND2019-1490.pdf | H |
| Certificate | X.509v3 device certificate chaining to SERCA → MCA → MICA. **ECC P-256 (secp256r1), SHA-256**. Device cert **notAfter = 99991231235959Z** (no practical expiry). LFDI = 160-bit and SFDI = 11 digits (incl. 1 check digit), both derived from the cert hash (Sandia SAND2019-2180C slide 6) | SunSpec Certificate Policy v1.0 (2019-02-13) §5.2.1; Jemena CSIP-AUS handbook §C1; Sandia SAND2019-1490 §4.1 ("indefinite lifetime") | https://sunspec.org/wp-content/uploads/2025/01/SunSpecCertificatePolicy-V1.0-2019-02-13-1.pdf | H |
| Transport | REST/HTTPS over TCP/IP. "can run on any physical and MAC layer that support[s] … TCP/IP" (Sandia). Polling model: CSIP-AUS uses **300 s** poll/post intervals by default and 60 s during commissioning | Sandia SAND2019-1490 §2.4; Jemena handbook §4 | https://www.jemena.com.au/siteassets/asset-folder/documents/electricity/embedded-generation/jen-oem-technical-guide_handbook_v1.0.1-final.pdf | H |
| Typical link types | Residential broadband/Wi-Fi via the inverter's Wi-Fi client, cellular (incl. utility private LTE, e.g. SDG&E pilot), AMI RF mesh (Itron/ConnectDER) | Archer blog; SDG&E OpFlex report 2024; Piggott et al. 2023 | https://archerint.com/ieee-2030-5-ibr-security/ ; https://webproda.cpuc.ca.gov/-/media/cpuc-website/divisions/energy-division/documents/rule21/smart-inverter-working-group/sdge_opflex_report_2024.pdf | M/L |

### Measured link performance (published)

| Link | Latency | Loss / BW | Source | URL | Conf. |
|---|---|---|---|---|---|
| LTE (PMU network, MV grid, 2016) | Median < 37 ms, > 90 % within 45 ms, mostly 20–50 ms; outliers of several hundred ms | Loss ≈ 0.001–0.012 %, up to ~1 % under congestion. 100 kbps uplink per router provisioned | Derviškadić et al., EPFL | https://core.ac.uk/download/158636833.pdf | H |
| 4G public (UK V2G) | One-way ≈ 300–600 ms (TCP), up to ~1.5 s (UDP); "in most cases … less than 500 ms" | UDP loss ≫ TCP (not quantified in text) | Zeinali et al., IEEE ICC Wkshp 2020 | https://e-space.mmu.ac.uk/636717/7/Zeinali%20AAM.pdf | M |
| Private LTE-A/"5G" edge (IEC 61850 test) | ICMP RTT ≈ 20 ms avg | UDP loss 0.22–0.28 %; TCP 0 % | Demidov et al., arXiv:2205.08502 | https://arxiv.org/abs/2205.08502 | M |
| LTE vs PLC field test (Germany) | App latency < 5 s apart from outliers. LTE 99.41 % ≤ 10 s; PLC 97.06 % ≤ 10 s | — | Früh et al., CIRED 2020 | https://www.ieh.uni-stuttgart.de/dokumente/publikationen/2020_09_Frueh_Field-Test-based-comparison-of-LTE-and-PLC.pdf | M |
| AMI RF mesh + cloud to inverter (end-to-end, IEEE 2030.5-like) | RTT mean ≈ 2.25–2.52 s; 99 % < 4.25 s; outliers up to 20 s. "AMI network bandwidth was too narrow for full IEEE 2030.5" | — | Piggott, Caruso, Nenadic, Energies 16(5) 2358, 2023 | https://mdpi.com/1996-1073/16/5/2358 | H |
| Wi-SUN FAN RF mesh (50 kbps 2FSK, mode 1b) | ~30 ms of airtime for a 512 B ping (1332 B on air) | ≈ 25 kbit/s expected (½ of 50 kbps PHY) | Silicon Labs AN1364 (deprecated) | https://www.silabs.com/documents/public/application-notes/an1364-wi-sun-network-performance-measurement-app.pdf | L |
| RF mesh per hop (estimate) | 10–50 ms/hop; 50–500 ms over 5–10 hops | — | Vividcomm blog, Apr 2026 (no data) | https://vividcomm.com/2026/04/24/understanding-latency-in-ami-2-0-networks/ | L |
| Wi-Fi (residential DER) | **No published measurement found** | — | — | — | **UNVERIFIED** |
| DER DTT over cellular comms budget | 40–80 ms (customer requirement, not a measurement) | — | Cisco white paper, Oct 2023 | https://www.cisco.com/c/en/us/products/collateral/networking/industrial-routers-gateways/catalyst-ir1100-rugged-series/dtt-over-cellular-der-sites-wp.pdf | L |
| DER TLS overhead (emulated) | Unencrypted 2.38 ms vs AES-GCM/ChaCha 4.05–4.43 ms mean (20 inverters) | — | Lai et al., Sandia/NREL, SAND2019-2180C | https://www.osti.gov/servlets/purl/1639229 | M |

---

## 6. PQC on embedded / ICS

### pqm4 (Cortex-M4, NUCLEO-L4R5ZI, **measured at 24 MHz** to avoid flash wait states; arm-none-eabi-gcc 11.3.1)
Source: `benchmarks.md` in mupq/pqm4 (master), downloaded 2026-11-09. https://github.com/mupq/pqm4/blob/master/benchmarks.md . Confidence H.

| Scheme (impl) | KeyGen cyc | Encaps/Sign cyc (avg) | Decaps/Verify cyc | Stack (B) KG/Op/Op2 | ms @24 MHz (enc/sign, dec/verify) | ms @168 MHz* |
|---|---|---|---|---|---|---|
| **ML-KEM-768 (m4fspeed)** | 642,096 | 658,754 | 707,827 | 5,396 / 6,468 / 6,452 | 27.4 / 29.5 | 3.9 / 4.2 |
| ML-KEM-768 (m4fstack) | 644,195 | 664,654 | 714,194 | 2,820 / 2,860 / 2,844 | 27.7 / 29.8 | 4.0 / 4.3 |
| ML-KEM-512 (m4fspeed) | 392,423 | 390,881 | 428,167 | 4,372 / 5,436 / 5,412 | 16.3 / 17.8 | 2.3 / 2.5 |
| ML-KEM-1024 (m4fspeed) | 1,018,976 | 1,031,565 | 1,094,008 | 6,436 / 7,500 / 7,484 | 43.0 / 45.6 | 6.1 / 6.5 |
| **ML-DSA-44 (m4f)** | 1,426,025 | **3,943,121** (min 1.81 M, **max 17.0 M**) | **1,421,623** | 38,296 / 44,816 / 8,912 | 164 (max 709) / 59.2 | 23.5 (max 101) / 8.5 |
| ML-DSA-44 (m4fstack) | 1,799,062 | 12,134,284 | 3,242,333 | 4,408 / 5,080 / 2,712 | 506 / 135 | 72 / 19.3 |
| ML-DSA-87 (m4f) | 4,275,859 | 7,947,380 | 4,193,104 | 97,688 / 107,892 / 12,060 | 331 / 175 | 47 / 25 |
| FN-DSA-512 provisional (m4f) | 67.7 M | 22,469,685 | **396,949** | 14,348 / 41,952 / 2,976 | 936 / **16.5** | 134 / **2.4** |
| SLH-DSA-SHA2-128f (clean) | 15.7 M | 368,575,228 | 21,923,628 | — | 15,357 / 914 | 2,194 / 131 |
| SLH-DSA-SHA2-128s (clean) | 1.0 G | 7,657,558,168 | 7,471,794 | — | 319,065 / 311 | 45,581 / 44 |

*ms @168 MHz = cycles ÷ 168 MHz. Treat it as an **optimistic lower bound**, because flash wait states add cycles above 24 MHz. pqm4 names Falcon "fndsa_provisional" (pre-FIPS 206). Signing time for ML-DSA is variable (rejection sampling): the avg/min/max spread is about 9×.

**Derived budget check (Cortex-M4 class IED/MU):** even at 168 MHz, ML-DSA-44 verify (~8.5 ms) and FN-DSA-512 verify (~2.4 ms) take about the whole 3 ms TT6 budget or more, and every PQ signature is far beyond the ~208–417 µs SV inter-arrival. ML-KEM-768 (~4 ms per op) is fine for key-establishment events (GDOI/62351-9, DNP3 update key, TLS), which happen minutes to years apart.

### Related work (PQC or signatures for grid protocols, 2019–2026)

1. **Hussain, Aftab, Zaery, Amrr, Konstantinou, Abido, "FALCON based Quantum Attack Secure Digital Signature Scheme for IEC 61850 GOOSE Messages," IEEE IAS 2024**, doi:10.1109/IAS55788.2024.11023830. Proposes per-message Falcon signatures (FDSS) on GOOSE and claims they are "viable for time-sensitive GOOSE". The abstract gives no numbers (full text not read). https://pure.kfupm.edu.sa/en/publications/falcon-based-quantum-attack-secure-digital-signature-scheme-for-i/
2. **Gstür, Ramadan, Hagenmeyer (KIT), "Quantum-Resistant Crypto-Agile Inline Authentication and Encryption Framework for IEC 61850 Digital Substations," ACM Sustainability Week Companion '26.** Bump-in-the-wire on Raspberry Pi 5 with ML-DSA-44/65/87 and ML-KEM. ML-DSA-44 RTT 6.0 ms; only **63 %** of Type 1A/4 packets met the 6 ms RTT; ML-DSA-65/87 met 0 %. Symmetric schemes ≈ 2.0–2.6 ms RTT. **No frame-size/MTU analysis.** https://publikationen.bibliothek.kit.edu/1000194715/183997169
3. **Hussain, Ahmad, Farooq, Tayyab, "A Lightweight and Post-Quantum Secure Framework for IEC 61869-9 Sampled Value Communication," arXiv:2608.22123 (2026).** Uses ML-KEM (liboqs) to replace the GDOI phase-1 trust stage and Chaskey-12 per frame. ML-KEM-768 KeyGen/Enc/Dec ≈ 68/72/76 µs (liboqs; the paper's host platform was not checked, but these are not MCU numbers). Per-frame cost met 7 of 8 SV profiles; 96 kHz failed. Avoids PQ signatures per frame. https://arxiv.org/pdf/2608.22123
4. **Nabasirye, Mihajloska Trpcheska, Yetkin, "A Security-Aware PQC Benchmarking Framework on Dual-Core Xtensa Silicon," IACR ePrint 2026/2384.** ESP32-S3 HIL framework framed against the ≤ 3 ms GOOSE trip window (core pinning, heap/PSRAM stall model). The abstract reports no measured numbers. https://eprint.iacr.org/2026/2384
5. **Marlin, Mishra, Zhang (QUT), "A Post-Quantum Testbed for EV and DER Communications through Grid-Connected HEMS," IEEE PES GM 2026.** VMs + OpenSSL/OQS modelling ISO 15118 / IEEE 2030.5 / IEC 61850 TLS. Handshake 35.1 ms (classical) vs 43.8 ms (X25519+ML-KEM-768) vs 44.1 ms (ECDSA+ML-DSA-65). Not on embedded hardware. https://index.mirasmart.com/PESGM2026/PDFfiles/PESGM2026-000802.pdf
6. **Shakib, Hafeez, Munir, "AmphiKey: A Dual-Mode Secure Authenticated Key Encapsulation Protocol for Smart Grid," arXiv:2509.01701 (2025).** ML-KEM-768 + X25519 hybrid with Raccoon signatures. Raspberry Pi 500 meter proxy: deniable mode 0.41 ms, authenticated 4.8 ms sign. Authenticated payload 12,644 B vs 1,152 B. https://arxiv.org/abs/2509.01701
7. **Gstür, Keppler, Ramadan, Elbez, Hagenmeyer (KIT), "RTS-ABAC" (2026).** Classical baseline for the same testbed: HMAC-SHA-512 RTT 2.28 ms (99.82 % < 6 ms); Ed25519 10.5 ms and RSA-2048 12.2 ms (0 % < 6 ms). Shows that even classical signatures miss Type 1A on a Pi 5. https://publikationen.bibliothek.kit.edu/1000191829/178012803
8. **Elbez, Keller, Hagenmeyer (KIT), GOOSE authentication under timing constraints (c. 2018–2020).** RSA-1024 9.2 ms, RSASSA-PSS 4.3 ms, i.e. over 3 ms; argues for HMAC-SHA256. https://publikationen.bibliothek.kit.edu/1000120400/79716470
9. **Farooq, Hussain, Ustun, IEEE Access 2019 (RSASSA-PSS for GOOSE)** and **Hussain, Farooq, Ustun, IEEE Access 2019 (MAC for GOOSE).** The classical evidence that drove IEC 62351-6:2020 toward MACs. https://pure.kfupm.edu.sa/en/publications/performance-evaluation-and-analysis-of-iec-62351-6-probabilistic-/ ; https://doaj.org/article/19579d75cf37486aac47ec5bdca8b22a
10. **Chhetri, Dhakal, Gautam, "Benchmarking ML-KEM and ML-DSA on ARM Cortex-M0+ (RP2040)," arXiv:2603.19340 (2026).** ML-KEM-512 full exchange 35.7 ms @125 MHz. ML-DSA sign CV 66–73.5 % (rejection sampling). About 2× slower than M4. Not grid-specific, but relevant to low-end DER/meter MCUs. https://arxiv.org/abs/2603.19340
11. (Context) **Lucaciu & Popescu, Applied Sciences 16(12) 5781 (2026), ESP32 PQC.** Reports ML-DSA-44, Falcon and SPHINCS+ on ESP32-WROOM. The paper reports values inconsistently, so **don't quote its numbers without checking**. https://www.preprints.org/manuscript/202605.1386/v1

---

## 7. US policy and guidance

| Item | Value | Source | URL | Conf. |
|---|---|---|---|---|
| NSM-10 (4 May 2022) | Goal: "mitigating as much of the quantum risk as is feasible by **2035**". Names "supervisory and control systems for critical infrastructure" as at risk. CISA to work with SRMAs and CI owners | NSM-10 text, govinfo DCPD-202200355 | https://www.govinfo.gov/content/pkg/DCPD-202200355/html/DCPD-202200355.htm | H |
| CNSA 2.0 algorithms | ML-KEM-1024, ML-DSA-87, LMS/XMSS (firmware signing), SHA-384/512, AES-256 | NSA CNSA 2.0 FAQ v2.1 (Dec 2024) via PostQuantum.com | https://postquantum.com/security-pqc/nsa-cnsa-2-0-faq-v2-1-update/ | M (verify on media.defense.gov) |
| CNSA 2.0 timeline (support-and-prefer / exclusive) | SW/FW signing 2025 / 2030. Browsers/servers/cloud 2025 / 2033. **Traditional networking equipment 2026 / 2030**. OS 2027 / 2033. **Niche (constrained devices) 2030 / 2033**. Custom/legacy: update or replace by 2033. **New NSS acquisitions CNSA 2.0 compliant from 1 Jan 2027** | same | same | M, VERIFY |
| NIST IR 8547 (final, **27 Oct 2026**) | All quantum-vulnerable public-key algorithms are **deprecated after 2030 and disallowed after 2035** at every strength (the final version tightened the draft for ≥128-bit). Recommends ML-KEM-768 as the default. HQC chosen as the backup KEM | CSA research note; PostQuantum.com | https://labs.cloudsecurityalliance.org/research/csa-research-note-nist-ir8547-pqc-transition-20261030-csa-st/ ; https://postquantum.com/security-pqc/nist-ir-8547-final/ | M (very recent, verify on csrc.nist.gov) |
| EO 14412 + OMB M-26-15 (24 Jun 2026) | Agency PQC migration plans due ~Oct 2026. Key establishment for priority systems by **31 Dec 2030**, signatures by **31 Dec 2031**, full migration 2035. TLS 1.3 support by 2 Jan 2030 | PostQuantum.com summary | https://postquantum.com/security-pqc/omb-m-26-15-pqc-migration/ | M/L, VERIFY |
| FIPS 206 (FN-DSA / Falcon) | **Not final.** Submitted for approval Aug 2025; still listed as "expected" in Oct 2026 | DigiCert blog; PostQuantum.com IR 8547 note | https://www.digicert.com/blog/quantum-ready-fndsa-nears-draft-approval-from-nist | M |
| **CISA "Post-Quantum Considerations for OT" (Oct 2024)** | PQC for OT "will be a significant and enduring challenge". Added crypto "may exceed current hardware capabilities in OT". OT may be among the last platforms to migrate. Owners "should request crypto-agile features in ICS equipment acquisitions". Strong segmentation. **No mention of DNP3 or IEC 61850; no OT deadline; latency not discussed** | CISA PDF | https://cisa.gov/sites/default/files/2024-10/Post-Quantum%20Considerations%20for%20Operational%20Technology%20%28508%29.pdf | H |
| CISA PQC product categories (Jan 2026) | 9 IT categories (cloud, browsers/servers, networking, OS, etc.). **OT/ICS essentially not covered** | Arqit blog | https://arqitgroup.com/resources/blog/cisas-pqc-product-categories-progress-gaps-and-the-hard-work-ahead | L, VERIFY on cisa.gov |
| DOE / energy | **No DOE CESER PQC guidance for grid OT found.** The *Quantum-GUARD Act of 2026* (Coons/Rounds, introduced ~Aug 2026) would have DOE CESER study quantum risk to the bulk electric system and create a PQC test sandbox. Status: introduced only | The Quantum Insider, 18 Aug 2026 | https://thequantuminsider.com/2026/08/18/bipartisan-bill-quantum-cybersecurity-risks-electric-grid/ | M |

---

## Gaps / what's novel for us

The prior work splits into two groups. The **classical** literature (Elbez; Farooq/Hussain/Ustun; Tefek; RTS-ABAC) already shows that *any* per-message public-key signature (RSA, ECDSA, Ed25519) misses the 3 ms Type 1A/TT6 budget on substation-class hardware. That finding is why IEC 62351-6:2020 moved GOOSE/SV to group HMAC/GMAC. The **PQC** literature is thin and inconsistent. One paper claims Falcon is "viable" for GOOSE without published numbers (Hussain IAS 2024). The KIT bump-in-the-wire uses a Raspberry Pi 5, not an MCU, and only 63 % of packets met the RTT bound with ML-DSA-44. The SV paper avoids PQ signatures altogether and puts ML-KEM only in key distribution. The ESP32 GOOSE framework has no results yet. The DER/2030.5 work is VM-based TLS handshakes.

**No paper we found puts the three budgets together for the standardized algorithms:**
1. time: TT classes for GOOSE, SV inter-arrival, DNP3 key-change cadence, 2030.5 polling;
2. size: the 1500/1518/1522-byte single-frame limit for L2 GOOSE/SV, versus ML-DSA-44 at 2420 B, Falcon-512 at ≤ 752 B and SLH-DSA at 7856 B;
3. compute: MCU-class pqm4 cycle counts.

Nor does any paper map each protocol's *asymmetric* operations (GDOI/62351-9 key fetch, DNP3 asymmetric update-key change, 2030.5 TLS handshake with ECDSA P-256 certs that never expire) to the place where PQC actually has to go. That map is our contribution. It would show that per-frame PQ signatures on GOOSE/SV are ruled out by size (ML-DSA, SLH-DSA) and/or time (all of them, on MCUs). It would also show that the quantum-vulnerable surface is the infrequent key-establishment/certificate path, where ML-KEM-768 at about 4 ms on M4 and multi-KB certificates fit easily, apart from the 2030.5 problems below.

Open questions specific to IEEE 2030.5:
- CSIP mandates a single suite (TLS 1.2, ECDHE-ECDSA-AES128-CCM8, P-256), but TLS 1.2 has no standard PQ key exchange.
- Device certificates with notAfter 9999 have no rotation path to PQ certificates.
- PQ-cert TLS flights of several KB over 25–50 kbps RF mesh or lossy cellular links have not been measured.

---

## Unverified / to check before publishing

- IEC 61850-5 TT0–TT6 and Type 1A/1B/4 values: taken from SEL secondary sources. Check them against IEC 61850-5:2013 Table/Clause 13 (paywalled).
- IEC 62351-6:2020: the exact MAC algorithm list and tag truncations (HMAC-SHA256-80/128/256, AES-GMAC-64/128?), the security-extension field layout, and the Reserved1/Reserved2 semantics in Ed.2. Check against the standard. The field layout comes only from a low-confidence summary.
- R-GOOSE: UDP port (102?), and whether 90-5 / 8-1 Ed.2.1 constrains IP fragmentation.
- No IEC 61850-8-1 text was found that explicitly says "GOOSE shall not be fragmented". The conclusion follows from the L2 mapping.
- DNP3 SAv5 values come from a 2011 pre-publication copy of IEEE 1815 Ch. 7. Confirm the clause numbers in IEEE 1815-2012. **SAv6 / DNP3-SL details not found.**
- No measured residential Wi-Fi latency for DER found. RF mesh per-hop numbers are estimates (blog/app note), not field data.
- CNSA 2.0 dates came through a secondary source (FAQ v2.1). NIST IR 8547 final and OMB M-26-15 are very recent; confirm on csrc.nist.gov and whitehouse.gov.
- Hussain IAS 2024 Falcon/GOOSE: timing numbers are not in the abstract; the full paper is needed.
- The pqm4 ms conversions at 168 MHz are optimistic (wait states). The FIPS 203/204/205 PDFs were not downloadable (proxy 403), so sizes come from liboqs docs.
