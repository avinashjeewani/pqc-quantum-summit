"""Parse IEC 61850-8-1 GOOSE frames (EtherType 0x88B8, optionally 802.1Q-tagged)
from pcap/pcapng files listed in sources.json. Writes one row per frame to
results/frames_goose.csv.

Run with:  python3 -I frames/scripts/goose_parse.py
Input captures are untrusted: parsing is bounds-checked and errors are counted,
never eval'd.
"""
import csv, json, os, sys
import dpkt

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
DATA = os.path.join(ROOT, "frames", "data")
OUT = os.path.join(ROOT, "results", "frames_goose.csv")
SCRIPTS = os.path.dirname(os.path.abspath(__file__))

ETH_GOOSE = 0x88B8
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)


def ber_tlv(buf, i, end):
    """Return (tag, value_start, value_end) for a BER TLV at buf[i], bounds-checked."""
    if i + 2 > end:
        raise ValueError("short TLV")
    tag = buf[i]; i += 1
    if tag & 0x1F == 0x1F:  # multi-byte tag
        while True:
            if i >= end:
                raise ValueError("short tag")
            b = buf[i]; i += 1
            tag = (tag << 8) | b
            if not b & 0x80:
                break
    if i >= end:
        raise ValueError("short len")
    ln = buf[i]; i += 1
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or i + n > end:
            raise ValueError("bad long len")
        ln = int.from_bytes(buf[i:i + n], "big"); i += n
    if i + ln > end:
        raise ValueError("TLV overruns buffer")
    return tag, i, i + ln


def parse_goose(frame):
    """Return dict of GOOSE fields or None if not GOOSE."""
    if len(frame) < 14:
        return None
    off = 12
    etype = int.from_bytes(frame[off:off + 2], "big")
    vlan_tags = 0
    while etype in VLAN_TPIDS and off + 6 <= len(frame):
        off += 4
        vlan_tags += 1
        etype = int.from_bytes(frame[off:off + 2], "big")
    if etype != ETH_GOOSE:
        return None
    l2_hdr = off + 2  # bytes before GOOSE header (dst, src, [tags], ethertype)
    g = frame[l2_hdr:]
    if len(g) < 8:
        raise ValueError("short GOOSE header")
    appid = int.from_bytes(g[0:2], "big")
    goose_len_field = int.from_bytes(g[2:4], "big")  # includes the 8-byte header
    res1 = int.from_bytes(g[4:6], "big")
    res2 = int.from_bytes(g[6:8], "big")
    end = min(len(g), goose_len_field) if goose_len_field >= 8 else len(g)
    tag, vs, ve = ber_tlv(g, 8, end)
    if tag != 0x61:
        raise ValueError("APDU tag 0x%x != 0x61" % tag)
    rec = {
        "src_mac": frame[6:12].hex(":"), "dst_mac": frame[0:6].hex(":"),
        "vlan_tags": vlan_tags, "l2_header_bytes": l2_hdr,
        "appid": "0x%04x" % appid, "goose_length_field": goose_len_field,
        "reserved1": res1, "reserved2": res2,
        "apdu_tlv_bytes": ve - 8,  # full 0x61 TLV incl. tag/len
        "apdu_value_bytes": ve - vs,
        "trailing_bytes_after_apdu": len(g) - ve,
        "gocbRef": "", "datSet": "", "goID": "", "timeAllowedtoLive": "",
        "stNum": "", "sqNum": "", "confRev": "", "numDatSetEntries": "",
        "allData_bytes": "",
    }
    i = vs
    while i < ve:
        t, s, e = ber_tlv(g, i, ve)
        v = g[s:e]
        if t == 0x80: rec["gocbRef"] = v.decode("ascii", "replace")
        elif t == 0x81: rec["timeAllowedtoLive"] = int.from_bytes(v, "big")
        elif t == 0x82: rec["datSet"] = v.decode("ascii", "replace")
        elif t == 0x83: rec["goID"] = v.decode("ascii", "replace")
        elif t == 0x85: rec["stNum"] = int.from_bytes(v, "big")
        elif t == 0x86: rec["sqNum"] = int.from_bytes(v, "big")
        elif t == 0x88: rec["confRev"] = int.from_bytes(v, "big")
        elif t == 0x8A: rec["numDatSetEntries"] = int.from_bytes(v, "big")
        elif t == 0xAB: rec["allData_bytes"] = e - s
        i = e
    return rec


def main():
    with open(os.path.join(SCRIPTS, "sources.json")) as f:
        src = json.load(f)
    fields = ["dataset", "role", "file", "frame_no", "ts", "caplen", "wirelen"]
    rows, errs = [], {}
    for ds in src["goose"]:
        for rel in ds["files"]:
            path = os.path.join(DATA, rel)
            with open(path, "rb") as fh:
                rdr = dpkt.pcap.UniversalReader(fh)
                for n, (ts, buf) in enumerate(rdr, 1):
                    try:
                        r = parse_goose(bytes(buf))
                    except Exception as ex:  # malformed GOOSE: count and skip
                        errs[rel] = errs.get(rel, 0) + 1
                        continue
                    if r is None:
                        continue
                    base = {"dataset": ds["dataset"], "role": ds["role"], "file": rel,
                            "frame_no": n, "ts": "%.6f" % ts, "caplen": len(buf),
                            "wirelen": len(buf)}
                    base.update(r)
                    rows.append(base)
    fields += [k for k in rows[0].keys() if k not in fields]
    with open(OUT, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader(); w.writerows(rows)
    print("GOOSE frames parsed:", len(rows), "-> ", OUT)
    print("parse errors per file:", errs)


if __name__ == "__main__":
    main()
