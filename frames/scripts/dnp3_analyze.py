"""DNP3 frame-size distribution and signature-overflow analysis.

Reads DNP3 captures listed in sources.json (key "dnp3"), finds TCP/UDP segments
whose payload starts with the DNP3 link-layer start bytes 0x05 0x64, and records
Ethernet frame length, IP total length, transport payload length and the number
of DNP3 link frames per segment.

Writes:
  results/frames_dnp3.csv          per-segment rows
  results/frames_dnp3_sizes.csv    distributions
  appends DNP3 rows to results/frames_overflow.csv (run goose_analyze.py first)

Run: python3 -I frames/scripts/dnp3_analyze.py
"""
import csv, json, math, os, socket
import dpkt
import numpy as np
import pandas as pd

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
DATA = os.path.join(ROOT, "frames", "data")
RES = os.path.join(ROOT, "results")
SCRIPTS = os.path.dirname(os.path.abspath(__file__))

import importlib.util
_spec = importlib.util.spec_from_file_location("ga", os.path.join(SCRIPTS, "goose_analyze.py"))
ga = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(ga)

# ---- Protocol constants (IEEE 1815 / IEEE 802.3) ----
IP_MTU = 1500                 # Ethernet MTU = max IP packet
DNP3_LINK_MAX_USER = 250      # max user-data octets per DNP3 link frame
DNP3_LINK_HDR = 10            # 8-octet header + 2-octet CRC
DNP3_BLOCK = 16               # user data carried in 16-octet blocks, each + 2-octet CRC
DNP3_CRC = 2
DNP3_TRANSPORT_HDR = 1        # transport header octet per link frame
SEC_EXT_HEADER_BYTES = ga.SEC_EXT_HEADER_BYTES  # same documented ASSUMPTION as GOOSE


def link_frame_bytes(user_octets):
    """Bytes on wire for one DNP3 link frame carrying `user_octets` user data."""
    return DNP3_LINK_HDR + user_octets + DNP3_CRC * math.ceil(user_octets / DNP3_BLOCK)


def dnp3_bytes_for_app(app_octets):
    """Link-layer bytes and frame count to carry `app_octets` of application data
    (each link frame carries 1 transport octet + up to 249 app octets)."""
    per = DNP3_LINK_MAX_USER - DNP3_TRANSPORT_HDR
    n = max(1, math.ceil(app_octets / per))
    total, left = 0, app_octets
    for _ in range(n):
        a = min(per, left); left -= a
        total += link_frame_bytes(a + DNP3_TRANSPORT_HDR)
    return total, n


def count_link_frames(p):
    """Walk DNP3 link frames in a transport payload; returns (n_frames, ok)."""
    i, n = 0, 0
    while i + 10 <= len(p):
        if p[i] != 0x05 or p[i + 1] != 0x64:
            return n, False
        ln = p[i + 2]  # counts ctrl+dst+src(5) + user data
        user = ln - 5
        if user < 0:
            return n, False
        i += link_frame_bytes(user); n += 1
    return n, i == len(p)


def main():
    with open(os.path.join(SCRIPTS, "sources.json")) as f:
        src = json.load(f)
    rows = []
    for ds in src["dnp3"]:
        for rel in ds["files"]:
            with open(os.path.join(DATA, rel), "rb") as fh:
                for n, (ts, buf) in enumerate(dpkt.pcap.UniversalReader(fh), 1):
                    try:
                        eth = dpkt.ethernet.Ethernet(buf)
                        ip = eth.data
                        if not isinstance(ip, dpkt.ip.IP):
                            continue
                        l4 = ip.data
                        if not isinstance(l4, (dpkt.tcp.TCP, dpkt.udp.UDP)):
                            continue
                        pl = bytes(l4.data)
                    except Exception:
                        continue
                    if len(pl) < 10 or pl[0] != 0x05 or pl[1] != 0x64:
                        continue
                    nlf, ok = count_link_frames(pl)
                    rows.append(dict(dataset=ds["dataset"], role=ds["role"], file=rel, frame_no=n,
                                     ts="%.6f" % ts, eth_frame_len=len(buf), ip_total_len=ip.len,
                                     l4="TCP" if isinstance(l4, dpkt.tcp.TCP) else "UDP",
                                     sport=l4.sport, dport=l4.dport, l4_payload_len=len(pl),
                                     ip_l4_hdr_bytes=ip.len - len(pl), dnp3_link_frames=nlf,
                                     dnp3_link_parse_ok=ok, synthetic=False))
    d = pd.DataFrame(rows)
    d.to_csv(os.path.join(RES, "frames_dnp3.csv"), index=False)

    srows = []
    for scope, sub in [("DNP3 lab captures (excl. malformed)", d[d.role == "dnp3"]),
                       ("DNP3-Malformed only", d[d.role == "dnp3_malformed"])]:
        for m in ["eth_frame_len", "ip_total_len", "l4_payload_len", "dnp3_link_frames"]:
            r = ga.dist(sub[m]); r.update(scope=scope, metric=m, synthetic=False); srows.append(r)
    sz = pd.DataFrame(srows)[["scope", "metric", "n", "min", "p05", "median", "mean", "p95", "max", "synthetic"]]
    sz.to_csv(os.path.join(RES, "frames_dnp3_sizes.csv"), index=False, float_format="%.1f")

    sizes, size_src = ga.load_sizes()
    sub = d[d.role == "dnp3"]
    orows = []
    for alg, S in sizes:
        app_add = S + SEC_EXT_HEADER_BYTES
        # Model: sig+ext appended to the application fragment and carried in additional
        # DNP3 link frames (each with header CRC and per-16-octet block CRCs) in the same
        # TCP segment. Conservative w.r.t. link-frame packing of the existing last frame.
        sig_link_bytes, sig_link_frames = dnp3_bytes_for_app(app_add)
        added = sig_link_bytes
        ip_new = sub.ip_total_len.to_numpy() + added
        orows.append(dict(protocol="DNP3", scope="DNP3 lab captures (excl. malformed)", algorithm=alg,
                          sig_bytes=S, sec_ext_header_bytes=SEC_EXT_HEADER_BYTES, n_frames=len(sub),
                          frac_payload_gt_1500=(ip_new > IP_MTU).mean(),
                          frac_wire_gt_1518=((sub.eth_frame_len.to_numpy() + ga.FCS_BYTES + added) > ga.ETH_MAX_FRAME_UNTAGGED).mean(),
                          frac_wire_gt_max_for_tagging=np.nan,
                          frac_captured_len_gt_1500=((sub.eth_frame_len.to_numpy() + app_add) > IP_MTU).mean(),
                          min_signed_payload=int(ip_new.min()), median_signed_payload=float(np.median(ip_new)),
                          max_signed_payload=int(ip_new.max()),
                          max_frames_needed_if_fragmented=int(math.ceil(ip_new.max() / IP_MTU)),
                          headroom_bytes_min_frame=int(IP_MTU - sub.ip_total_len.min()),
                          headroom_bytes_max_frame=int(IP_MTU - sub.ip_total_len.max()),
                          dnp3_extra_link_frames_for_sig=sig_link_frames,
                          dnp3_extra_link_bytes_for_sig=sig_link_bytes,
                          synthetic=False, size_source=size_src,
                          note="'payload' = IP packet length (vs 1500 IP MTU) after adding sig+ext as extra DNP3 link frames (with CRCs) in the same TCP segment; TCP would segment rather than fail"))
    ov = pd.read_csv(os.path.join(RES, "frames_overflow.csv"))
    ov = ov[ov.protocol != "DNP3"]
    ov = pd.concat([ov, pd.DataFrame(orows)], ignore_index=True)
    ov.to_csv(os.path.join(RES, "frames_overflow.csv"), index=False, float_format="%.4f")

    pd.set_option("display.width", 250); pd.set_option("display.max_columns", 30)
    print(sz.to_string(index=False))
    print(d.groupby(["file"]).size().to_string())
    print(pd.DataFrame(orows)[["algorithm", "sig_bytes", "n_frames", "frac_payload_gt_1500", "frac_wire_gt_1518",
                               "dnp3_extra_link_frames_for_sig", "dnp3_extra_link_bytes_for_sig", "max_signed_payload"]].to_string(index=False))


if __name__ == "__main__":
    main()
