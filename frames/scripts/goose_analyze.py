"""Analyze parsed GOOSE frames (results/frames_goose.csv):
  - frame-size distribution  -> results/frames_sizes.csv
  - MTU overflow per sig size -> results/frames_overflow.csv (GOOSE rows)
  - publisher rates / bursts  -> results/frames_rates.csv

Run: python3 -I frames/scripts/goose_analyze.py
Every statistic is computed from the parsed captures. The only fixed numbers are
the named constants below (protocol limits and documented assumptions) and the
fallback signature sizes, which are used only if results/sizes.csv is missing.
"""
import csv, math, os
import numpy as np
import pandas as pd

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
RES = os.path.join(ROOT, "results")

# ---- Protocol constants (standards values, not results) ----
ETH_MTU_PAYLOAD = 1500        # IEEE 802.3 max payload (bytes after EtherType)
ETH_MAX_FRAME_UNTAGGED = 1518 # dst+src+type+1500+FCS
ETH_MAX_FRAME_TAGGED = 1522   # with one 802.1Q tag
FCS_BYTES = 4                 # captures here exclude FCS (verified: caplen == L2 hdr + GOOSE Length)

# ---- ASSUMPTION ----
# Overhead of an IEC 62351-6-style security extension appended to the GOOSE PDU,
# excluding the signature/MAC value itself (e.g. TLV tags/lengths, key/algorithm id,
# timestamp). 20 bytes is an ASSUMPTION, not taken from the (paywalled) standard.
SEC_EXT_HEADER_BYTES = 20

# ---- Fallback signature sizes (used ONLY if results/sizes.csv is absent) ----
FALLBACK_SIZES = [
    ("Ed25519/ECDSA-raw", 64), ("Falcon-512 (max)", 666), ("ML-DSA-44", 2420),
    ("ML-DSA-65", 3309), ("ML-DSA-87", 4627), ("SLH-DSA-128s", 7856),
    ("SLH-DSA-128f", 17088),
]
# Families in sizes.csv that are signatures/MACs (KEM/ECDH ciphertexts are skipped).
AUTH_FAMILIES = {"ML-DSA", "Falcon", "SLH-DSA", "ECDSA", "EdDSA", "MAC"}

# Burst classification: an inter-arrival gap after a stNum change counts as part of
# the retransmission burst while it is < BURST_GAP_FRACTION * steady-state heartbeat.
BURST_GAP_FRACTION = 0.5
WINDOWS_S = [0.010, 0.100, 1.0]


def load_sizes():
    p = os.path.join(RES, "sizes.csv")
    if os.path.exists(p):
        df = pd.read_csv(p)
        df = df[df["family"].isin(AUTH_FAMILIES)]
        out = [(r.algorithm, int(r.ciphertext_or_signature_bytes)) for r in df.itertuples()]
        return sorted(out, key=lambda x: x[1]), "results/sizes.csv (rows with family in %s)" % sorted(AUTH_FAMILIES)
    return FALLBACK_SIZES, "FALLBACK hardcoded parameter list (results/sizes.csv absent)"


def dist(x):
    x = np.asarray(x, dtype=float)
    return dict(n=len(x), min=x.min(), p05=np.percentile(x, 5), median=np.median(x),
                mean=x.mean(), p95=np.percentile(x, 95), max=x.max())


def main():
    g = pd.read_csv(os.path.join(RES, "frames_goose.csv"))
    g["frame_len_nofcs"] = g["caplen"]
    g["frame_len_wire"] = g["caplen"] + FCS_BYTES
    g["l2_payload"] = g["caplen"] - g["l2_header_bytes"]  # GOOSE PDU: APPID..end
    g["publisher"] = g["gocbRef"].fillna("") + " @" + g["src_mac"]
    g["synthetic"] = False
    sizes, size_src = load_sizes()

    # ---------- size distribution ----------
    srows = []
    groups = [("ALL_REAL", g), ("PRIMARY(QUT-ZSS-2023)", g[g.role == "primary"])]
    groups += [(d, sub) for d, sub in g.groupby("dataset")]
    for name, sub in groups:
        for metric in ["frame_len_nofcs", "frame_len_wire", "l2_payload", "apdu_tlv_bytes"]:
            r = dist(sub[metric]); r.update(scope=name, metric=metric,
                                            n_publishers=sub.publisher.nunique(), synthetic=False)
            srows.append(r)
    for (d, pub), sub in g.groupby(["dataset", "publisher"]):
        r = dist(sub["frame_len_nofcs"]); r.update(scope="%s | %s" % (d, pub), metric="frame_len_nofcs",
                                                    n_publishers=1, synthetic=False)
        srows.append(r)
    sz = pd.DataFrame(srows)[["scope", "metric", "n", "n_publishers", "min", "p05", "median", "mean", "p95", "max", "synthetic"]]
    sz.to_csv(os.path.join(RES, "frames_sizes.csv"), index=False, float_format="%.1f")

    # ---------- overflow ----------
    orows = []
    for scope, sub in [("GOOSE ALL_REAL", g), ("GOOSE PRIMARY(QUT-ZSS-2023)", g[g.role == "primary"])]:
        n = len(sub)
        for alg, S in sizes:
            add = S + SEC_EXT_HEADER_BYTES
            pay = sub.l2_payload + add
            wire = sub.frame_len_wire + add
            lim_wire = np.where(sub.vlan_tags > 0, ETH_MAX_FRAME_TAGGED, ETH_MAX_FRAME_UNTAGGED)
            naive = sub.frame_len_nofcs + add
            orows.append(dict(
                protocol="GOOSE", scope=scope, algorithm=alg, sig_bytes=S,
                sec_ext_header_bytes=SEC_EXT_HEADER_BYTES, n_frames=n,
                frac_payload_gt_1500=(pay > ETH_MTU_PAYLOAD).mean(),
                frac_wire_gt_1518=(wire > ETH_MAX_FRAME_UNTAGGED).mean(),
                frac_wire_gt_max_for_tagging=(wire > lim_wire).mean(),
                frac_captured_len_gt_1500=(naive > ETH_MTU_PAYLOAD).mean(),
                min_signed_payload=int(pay.min()), median_signed_payload=float(pay.median()),
                max_signed_payload=int(pay.max()),
                max_frames_needed_if_fragmented=int(math.ceil(pay.max() / ETH_MTU_PAYLOAD)),
                headroom_bytes_min_frame=int(ETH_MTU_PAYLOAD - SEC_EXT_HEADER_BYTES - sub.l2_payload.min()),
                headroom_bytes_max_frame=int(ETH_MTU_PAYLOAD - SEC_EXT_HEADER_BYTES - sub.l2_payload.max()),
                synthetic=False, size_source=size_src))
    ov = pd.DataFrame(orows)
    # DNP3 rows are appended by dnp3_analyze.py; write GOOSE rows fresh here.
    ov.to_csv(os.path.join(RES, "frames_overflow.csv"), index=False, float_format="%.4f")

    # ---------- rates ----------
    rrows, ladder = [], []
    for (d, f, pub), sub in g.groupby(["dataset", "file", "publisher"]):
        sub = sub.sort_values("ts")
        ts = sub.ts.to_numpy(); st = sub.stNum.to_numpy(); sq = sub.sqNum.to_numpy()
        if len(ts) < 3:
            continue
        gaps = np.diff(ts)
        same = st[1:] == st[:-1]
        hb = float(np.median(gaps[same])) if same.any() else float("nan")
        ev_idx = [i for i in range(1, len(ts)) if st[i] != st[i - 1]]
        bursts = []
        for i in ev_idx:
            j = i
            while j + 1 < len(ts) and st[j + 1] == st[i] and (ts[j + 1] - ts[j]) < BURST_GAP_FRACTION * hb:
                j += 1
            nb = j - i + 1
            dur = ts[j] - ts[i]
            bg = np.diff(ts[i:j + 1])
            win = {w: int(np.sum((ts >= ts[i]) & (ts < ts[i] + w))) for w in WINDOWS_S}
            bursts.append(dict(n=nb, dur=dur, min_gap=bg.min() if len(bg) else np.nan,
                               mean_rate=(nb - 1) / dur if dur > 0 else np.nan, win=win,
                               gaps=bg))
        row = dict(dataset=d, file=f, publisher=pub, role=sub.role.iloc[0], n_frames=len(ts),
                   capture_span_s=ts[-1] - ts[0], n_stnum_changes=len(ev_idx),
                   heartbeat_median_s=hb, heartbeat_rate_hz=1 / hb if hb > 0 else np.nan,
                   overall_rate_hz=(len(ts) - 1) / (ts[-1] - ts[0]),
                   timeAllowedtoLive_ms=sub.timeAllowedtoLive.mode().iloc[0], synthetic=False)
        if bursts:
            row.update(
                burst_frames_median=float(np.median([b["n"] for b in bursts])),
                burst_frames_max=max(b["n"] for b in bursts),
                burst_duration_median_s=float(np.median([b["dur"] for b in bursts])),
                burst_min_gap_s=float(np.nanmin([b["min_gap"] for b in bursts])),
                burst_peak_inst_rate_hz=1 / float(np.nanmin([b["min_gap"] for b in bursts])),
                burst_mean_rate_hz_max=float(np.nanmax([b["mean_rate"] for b in bursts])),
                burst_first_gaps_ms_example=" ".join("%.1f" % (x * 1000) for x in bursts[0]["gaps"][:8]),
                **{"max_frames_in_%gms_after_change" % (w * 1000): max(b["win"][w] for b in bursts) for w in WINDOWS_S})
            row["required_sigs_per_s_peak"] = row["burst_peak_inst_rate_hz"]
            row["required_sigs_per_s_10ms_window"] = row["max_frames_in_10ms_after_change"] / 0.010
            row["required_sigs_per_s_100ms_window"] = row["max_frames_in_100ms_after_change"] / 0.100
            row["sign_latency_budget_ms_at_peak"] = row["burst_min_gap_s"] * 1000
        for k, b in enumerate(bursts):
            for pos, gp in enumerate(b["gaps"], 1):
                ladder.append(dict(dataset=d, file=f, publisher=pub, burst_idx=k, position=pos,
                                   gap_ms=gp * 1000, synthetic=False))
        if bursts:
            first = [b["gaps"][0] for b in bursts if len(b["gaps"])]
            row["burst_first_gap_median_ms"] = float(np.median(first)) * 1000
            row["required_sigs_per_s_first_gap_median"] = 1 / float(np.median(first))
        rrows.append(row)
    rt = pd.DataFrame(rrows)
    lad = pd.DataFrame(ladder)
    lad.to_csv(os.path.join(RES, "frames_burst_gaps.csv"), index=False, float_format="%.4f")
    ladsum = lad.groupby(["dataset", "position"]).gap_ms.agg(["count", "min", "median", "max"]).reset_index()
    ladsum.to_csv(os.path.join(RES, "frames_burst_ladder.csv"), index=False, float_format="%.3f")

    # Aggregate (subscriber-side verification load): all publishers in a file
    agg = []
    for (d, f), sub in g.groupby(["dataset", "file"]):
        ts = np.sort(sub.ts.to_numpy())
        r = dict(dataset=d, file=f, publisher="ALL publishers in file (subscriber verify load)",
                 role=sub.role.iloc[0], n_frames=len(ts), capture_span_s=ts[-1] - ts[0],
                 overall_rate_hz=(len(ts) - 1) / (ts[-1] - ts[0]) if ts[-1] > ts[0] else np.nan, synthetic=False)
        for w in WINDOWS_S:
            r["max_frames_in_any_%gms_window" % (w * 1000)] = int(np.max(np.searchsorted(ts, ts + w, side="left") - np.arange(len(ts))))
        r["required_verifs_per_s_10ms_window"] = r["max_frames_in_any_10ms_window"] / 0.010
        r["required_verifs_per_s_100ms_window"] = r["max_frames_in_any_100ms_window"] / 0.100
        agg.append(r)
    rt = pd.concat([rt, pd.DataFrame(agg)], ignore_index=True)
    rt.to_csv(os.path.join(RES, "frames_rates.csv"), index=False, float_format="%.4f")

    # ---------- console summary ----------
    pd.set_option("display.width", 250); pd.set_option("display.max_columns", 30); pd.set_option("display.max_colwidth", 60)
    print("size source:", size_src)
    print(sz[sz.metric.isin(["frame_len_nofcs", "l2_payload"]) & ~sz.scope.str.contains(r"\|")].to_string(index=False))
    print(ov[["scope", "algorithm", "sig_bytes", "frac_payload_gt_1500", "frac_wire_gt_1518", "frac_wire_gt_max_for_tagging",
              "frac_captured_len_gt_1500", "headroom_bytes_min_frame", "headroom_bytes_max_frame"]].to_string(index=False))
    cols = ["dataset", "file", "publisher", "n_frames", "n_stnum_changes", "heartbeat_median_s", "burst_frames_median",
            "burst_min_gap_s", "burst_first_gap_median_ms", "max_frames_in_10ms_after_change", "max_frames_in_100ms_after_change",
            "max_frames_in_1000ms_after_change"]
    print(rt[rt.n_stnum_changes > 0][cols].to_string(index=False))
    print(ladsum.to_string(index=False))
    aggc = [c for c in rt.columns if c.startswith("max_frames_in_any") or c.startswith("required_verifs")]
    print(rt[rt.publisher.str.startswith("ALL")][["file", "n_frames", "overall_rate_hz"] + aggc].to_string(index=False))


if __name__ == "__main__":
    main()
