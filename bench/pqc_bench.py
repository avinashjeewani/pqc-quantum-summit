#!/usr/bin/env python3
"""PQC vs classical micro-benchmark for grid-edge (GOOSE-like 200-byte payload).

Every number written to results/ is measured or queried at runtime; nothing is hardcoded.
Usage:  python3 pqc_bench.py sizes      -> results/sizes.csv
        python3 pqc_bench.py run --run N -> appends to results/bench.csv
        python3 pqc_bench.py summary    -> results/bench_summary.csv
"""
import argparse, csv, gc, hmac, hashlib, os, platform, statistics, sys, time
from pathlib import Path

import oqs
import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.backends.openssl import backend as ossl_backend

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
MSG_LEN = 200
WARMUP = 50
ITERS = 1000
SLOW_ITERS = 100  # SLH-DSA "s" (small) sign only, per protocol

KEMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
SIG_WANTED = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Falcon-512", "Falcon-padded-512",
              "SLH_DSA_PURE_SHA2_128S", "SLH_DSA_PURE_SHA2_128F"]


def family(name):
    for p, f in (("ML-KEM", "ML-KEM"), ("ML-DSA", "ML-DSA"), ("Falcon", "Falcon"), ("SLH", "SLH-DSA")):
        if name.startswith(p):
            return f
    return name


def env_info():
    cpu = "unknown"
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip(); break
    except OSError:
        pass
    flags = set()
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("flags"):
                flags = set(line.split(":", 1)[1].split()); break
    except OSError:
        pass
    return {
        "cpu_model": cpu,
        "cores": os.cpu_count(),
        "cpu_flags": " ".join(f for f in ("avx2", "avx512f", "aes", "bmi2", "sha_ni") if f in flags),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "liboqs": oqs.oqs_version(),
        "liboqs_python": oqs.oqs_python_version(),
        "cryptography": cryptography.__version__,
        "openssl": ossl_backend.openssl_version_text(),
        "affinity": ",".join(map(str, sorted(os.sched_getaffinity(0)))),
    }


# ---------------------------------------------------------------- op builders
# Each builder returns {op_name: (setup_fn_or_None, op_fn)} with op_fn taking no args.

def oqs_kem_ops(name):
    kem = oqs.KeyEncapsulation(name)
    pk = kem.generate_keypair()
    ct, ss = kem.encap_secret(pk)
    assert kem.decap_secret(ct) == ss
    kg = oqs.KeyEncapsulation(name)  # separate object so keygen doesn't clobber kem's sk
    return (kem, kg), {
        "keygen": kg.generate_keypair,
        "encaps": lambda: kem.encap_secret(pk),
        "decaps": lambda: kem.decap_secret(ct),
    }


def oqs_sig_ops(name, msg):
    sig = oqs.Signature(name)
    pk = sig.generate_keypair()
    s = sig.sign(msg)
    assert sig.verify(msg, s, pk)
    ver = oqs.Signature(name)
    kg = oqs.Signature(name)
    return (sig, ver, kg), {
        "keygen": kg.generate_keypair,
        "sign": lambda: sig.sign(msg),
        "verify": lambda: ver.verify(msg, s, pk),
    }


def x25519_ops():
    peer = x25519.X25519PrivateKey.generate()
    peer_pub = peer.public_key()
    eph = x25519.X25519PrivateKey.generate()
    eph_pub = eph.public_key()
    def encaps():  # ephemeral keygen + DH (sender side of a KEM-style exchange)
        e = x25519.X25519PrivateKey.generate()
        return e.public_key().public_bytes_raw(), e.exchange(peer_pub)
    return {
        "keygen": lambda: x25519.X25519PrivateKey.generate().public_key(),
        "encaps": encaps,
        "decaps": lambda: peer.exchange(eph_pub),  # receiver side: one DH
    }


def p256_ecdh_ops():
    curve = ec.SECP256R1()
    peer = ec.generate_private_key(curve)
    peer_pub = peer.public_key()
    eph = ec.generate_private_key(curve)
    eph_pub = eph.public_key()
    def encaps():
        e = ec.generate_private_key(curve)
        return (e.public_key().public_bytes(serialization.Encoding.X962,
                                            serialization.PublicFormat.UncompressedPoint),
                e.exchange(ec.ECDH(), peer_pub))
    return {
        "keygen": lambda: ec.generate_private_key(curve).public_key(),
        "encaps": encaps,
        "decaps": lambda: peer.exchange(ec.ECDH(), eph_pub),
    }


def ecdsa_ops(msg):
    curve = ec.SECP256R1()
    k = ec.generate_private_key(curve)
    pub = k.public_key()
    s = k.sign(msg, ec.ECDSA(hashes.SHA256()))
    pub.verify(s, msg, ec.ECDSA(hashes.SHA256()))
    return {
        "keygen": lambda: ec.generate_private_key(curve).public_key(),
        "sign": lambda: k.sign(msg, ec.ECDSA(hashes.SHA256())),
        "verify": lambda: pub.verify(s, msg, ec.ECDSA(hashes.SHA256())),
    }


def ed25519_ops(msg):
    k = ed25519.Ed25519PrivateKey.generate()
    pub = k.public_key()
    s = k.sign(msg)
    pub.verify(s, msg)
    return {
        "keygen": lambda: ed25519.Ed25519PrivateKey.generate().public_key(),
        "sign": lambda: k.sign(msg),
        "verify": lambda: pub.verify(s, msg),
    }


def hmac_ops(msg):
    key = os.urandom(hashlib.sha256().digest_size)
    tag = hmac.new(key, msg, hashlib.sha256).digest()
    return {
        "keygen": lambda: os.urandom(hashlib.sha256().digest_size),
        "sign": lambda: hmac.new(key, msg, hashlib.sha256).digest(),
        "verify": lambda: hmac.compare_digest(hmac.new(key, msg, hashlib.sha256).digest(), tag),
    }


def resolve_sigs():
    enabled = set(oqs.get_enabled_sig_mechanisms())
    out, missing = [], []
    for n in SIG_WANTED:
        (out if n in enabled else missing).append(n)
    return out, missing


def all_targets(msg):
    """Yield (algorithm, family, kind, ops_dict, keepalive)."""
    enabled_k = set(oqs.get_enabled_kem_mechanisms())
    for n in KEMS:
        if n in enabled_k:
            obj, ops = oqs_kem_ops(n)
            yield n, family(n), "kem", ops, obj
    yield "X25519", "ECDH", "kem", x25519_ops(), None
    yield "ECDH-P256", "ECDH", "kem", p256_ecdh_ops(), None
    sigs, _ = resolve_sigs()
    for n in sigs:
        obj, ops = oqs_sig_ops(n, msg)
        yield n, family(n), "sig", ops, obj
    yield "ECDSA-P256", "ECDSA", "sig", ecdsa_ops(msg), None
    yield "Ed25519", "EdDSA", "sig", ed25519_ops(msg), None
    yield "HMAC-SHA256", "MAC", "mac", hmac_ops(msg), None


# ---------------------------------------------------------------- timing

def pct(sorted_vals, q):
    # nearest-rank percentile
    import math
    k = max(1, math.ceil(q / 100.0 * len(sorted_vals)))
    return sorted_vals[k - 1]


def time_op(fn, iters, warmup):
    for _ in range(warmup):
        fn()
    samples = [0] * iters
    pc = time.perf_counter_ns
    gc_was = gc.isenabled(); gc.disable()
    try:
        for i in range(iters):
            t0 = pc(); fn(); samples[i] = pc() - t0
    finally:
        if gc_was: gc.enable()
    s = sorted(x / 1000.0 for x in samples)
    return {"median_us": statistics.median(s), "p95_us": pct(s, 95), "p99_us": pct(s, 99),
            "min_us": s[0], "max_us": s[-1], "mean_us": statistics.fmean(s)}


def iters_for(alg, op):
    if alg.startswith("SLH_DSA") and alg.upper().endswith("S") and op == "sign":
        return SLOW_ITERS
    return ITERS


BENCH_FIELDS = ["run", "algorithm", "family", "op", "iterations", "warmup", "median_us", "p95_us",
                "p99_us", "min_us", "max_us", "mean_us", "msg_bytes", "loadavg_1m_start",
                "loadavg_1m_end", "timestamp_utc", "cpu_model", "cores", "cpu_flags", "kernel",
                "python", "liboqs", "liboqs_python", "cryptography", "openssl", "affinity"]


def cmd_run(run_idx, only=None):
    msg = os.urandom(MSG_LEN)
    env = env_info()
    out = RES / "bench.csv"
    new = not out.exists()
    with open(out, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=BENCH_FIELDS)
        if new:
            w.writeheader()
        for alg, fam, kind, ops, keep in all_targets(msg):
            if only and alg not in only:
                continue
            for op, fn in ops.items():
                n = iters_for(alg, op)
                la0 = os.getloadavg()[0]
                r = time_op(fn, n, WARMUP)
                la1 = os.getloadavg()[0]
                row = {"run": run_idx, "algorithm": alg, "family": fam, "op": op, "iterations": n,
                       "warmup": WARMUP, "msg_bytes": MSG_LEN, "loadavg_1m_start": la0,
                       "loadavg_1m_end": la1,
                       "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       **{k: round(v, 3) for k, v in r.items()}, **env}
                w.writerow(row); f.flush()
                print(f"run{run_idx} {alg:28s} {op:7s} n={n:5d} med={r['median_us']:10.2f}us "
                      f"p99={r['p99_us']:10.2f}us", flush=True)


# ---------------------------------------------------------------- sizes

def cmd_sizes():
    rows = []
    for n in KEMS:
        if n not in oqs.get_enabled_kem_mechanisms():
            continue
        d = oqs.KeyEncapsulation(n).details
        rows.append([n, family(n), d["length_public_key"], d["length_secret_key"],
                     d["length_ciphertext"], d["claimed_nist_level"], "ciphertext; shared secret "
                     f"{d['length_shared_secret']} B"])
    # X25519
    k = x25519.X25519PrivateKey.generate()
    pk = k.public_key().public_bytes_raw()
    rows.append(["X25519", "ECDH", len(pk), len(k.private_bytes_raw()), len(pk), "n/a (not PQ)",
                 "ciphertext = ephemeral public key (raw)"])
    # P-256 ECDH
    k = ec.generate_private_key(ec.SECP256R1())
    pk = k.public_key().public_bytes(serialization.Encoding.X962,
                                     serialization.PublicFormat.UncompressedPoint)
    sk_len = (k.curve.key_size + 7) // 8
    rows.append(["ECDH-P256", "ECDH", len(pk), sk_len, len(pk), "n/a (not PQ)",
                 "uncompressed point; ciphertext = ephemeral public key; sk = raw scalar"])
    sigs, _ = resolve_sigs()
    for n in sigs:
        d = oqs.Signature(n).details
        s = oqs.Signature(n); s.generate_keypair()
        obs = [len(s.sign(os.urandom(MSG_LEN))) for _ in range(20 if "SLH" not in n else 2)]
        note = f"max sig length; observed over {len(obs)} sigs: min {min(obs)} max {max(obs)}"
        rows.append([n, family(n), d["length_public_key"], d["length_secret_key"],
                     d["length_signature"], d["claimed_nist_level"], note])
    # ECDSA P-256
    k = ec.generate_private_key(ec.SECP256R1())
    pk = k.public_key().public_bytes(serialization.Encoding.X962,
                                     serialization.PublicFormat.UncompressedPoint)
    sk_len = (k.curve.key_size + 7) // 8
    der = [len(k.sign(os.urandom(MSG_LEN), ec.ECDSA(hashes.SHA256()))) for _ in range(200)]
    rows.append(["ECDSA-P256", "ECDSA", len(pk), sk_len, 2 * sk_len, "n/a (not PQ)",
                 f"raw r||s; DER observed {min(der)}-{max(der)} B over {len(der)} sigs"])
    k = ed25519.Ed25519PrivateKey.generate()
    rows.append(["Ed25519", "EdDSA", len(k.public_key().public_bytes_raw()),
                 len(k.private_bytes_raw()), len(k.sign(b"x" * MSG_LEN)), "n/a (not PQ)",
                 "sk = 32-B seed (raw)"])
    key = os.urandom(hashlib.sha256().digest_size)
    tag = hmac.new(key, b"x" * MSG_LEN, hashlib.sha256).digest()
    rows.append(["HMAC-SHA256", "MAC", 0, len(key), len(tag), "n/a (symmetric)",
                 "shared symmetric key, no public key; tag length"])
    with open(RES / "sizes.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["algorithm", "family", "public_key_bytes", "secret_key_bytes",
                    "ciphertext_or_signature_bytes", "nist_level", "notes"])
        w.writerows(rows)
    for r in rows:
        print(r)


# ---------------------------------------------------------------- summary

def cmd_summary():
    rows = list(csv.DictReader(open(RES / "bench.csv")))
    groups = {}
    for r in rows:
        groups.setdefault((r["algorithm"], r["family"], r["op"]), []).append(r)
    out = []
    for (alg, fam, op), rs in groups.items():
        meds = [float(r["median_us"]) for r in rs]
        out.append({"algorithm": alg, "family": fam, "op": op, "runs": len(rs),
                    "iterations_per_run": ";".join(sorted({r["iterations"] for r in rs})),
                    "median_of_medians_us": round(statistics.median(meds), 3),
                    "min_run_median_us": round(min(meds), 3),
                    "max_run_median_us": round(max(meds), 3),
                    "max_p95_us": round(max(float(r["p95_us"]) for r in rs), 3),
                    "max_p99_us": round(max(float(r["p99_us"]) for r in rs), 3),
                    "max_max_us": round(max(float(r["max_us"]) for r in rs), 3)})
    with open(RES / "bench_summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader(); w.writerows(out)
    for o in out:
        print(f"{o['algorithm']:28s} {o['op']:7s} med={o['median_of_medians_us']:11.2f} "
              f"p99max={o['max_p99_us']:11.2f}  runs={o['runs']}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["sizes", "run", "summary", "env"])
    ap.add_argument("--run", type=int, default=1)
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    RES.mkdir(exist_ok=True)
    if a.cmd == "sizes": cmd_sizes()
    elif a.cmd == "run": cmd_run(a.run, a.only)
    elif a.cmd == "summary": cmd_summary()
    else: print(env_info())
