#!/usr/bin/env python3
"""RTR-3 standalone verifier. Imports no CAIN code."""
from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path

SESOI, ALPHA = 0.05, 0.05
ARMS = ["FROZEN","C64_W16","C256_W64","C512_W32","C512_W64","C512_W128","C4096_W64"]
AGG = ("primary", "depth3", "transfer", "cumulative_primary", "regressions", "cost", "items")
CHECKS = []


def ok(n, c, d=""):
    CHECKS.append(("PASS " if c else "FAIL ") + n + (f" ({d})" if d else ""))
    return bool(c)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


def merkle(files):
    layer = [hashlib.sha256(b"\x00" + f"{k}:{v}".encode()).digest() for k, v in sorted(files.items())]
    while len(layer) > 1:
        layer = [hashlib.sha256(b"\x01" + layer[i] + layer[i + 1]).digest() if i + 1 < len(layer) else layer[i]
                 for i in range(0, len(layer), 2)]
    return layer[0].hex()


def _betacf(a, b, x):
    MAXIT, EPS, FPMIN = 200, 3e-14, 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) >= FPMIN else FPMIN)
    h = d
    for m in range(1, MAXIT + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) >= FPMIN else FPMIN)
        c = 1.0 + aa / c
        c = c if abs(c) >= FPMIN else FPMIN
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) >= FPMIN else FPMIN)
        c = 1.0 + aa / c
        c = c if abs(c) >= FPMIN else FPMIN
        de = d * c
        h *= de
        if abs(de - 1.0) < EPS:
            break
    return h


def _betai(a, b, x):
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x))
    return bt * _betacf(a, b, x) / a if x < (a + 1) / (a + b + 2) else 1.0 - bt * _betacf(b, a, 1 - x) / b


def t_sf(t, df):
    x = df / (df + t * t)
    p = 0.5 * _betai(df / 2.0, 0.5, x)
    return p if t >= 0 else 1.0 - p


def t_ppf(p, df):
    lo, hi = -60.0, 60.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if t_sf(mid, df) > p:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def paired(v):
    n = len(v)
    m = sum(v) / n
    sd = math.sqrt(sum((x - m) ** 2 for x in v) / (n - 1))
    se = sd / math.sqrt(n)
    t = m / se if se else (math.inf if m > 0 else (-math.inf if m < 0 else 0.0))
    p = t_sf(t, n - 1) if math.isfinite(t) else (0.0 if m > 0 else 1.0)
    tc = t_ppf(0.025, n - 1)
    return {"n": n, "mean": m, "p_one_sided": p, "ci95": [m - tc * se, m + tc * se],
            "mde80": 2.801585 * sd / math.sqrt(n)}


def decide(st, sesoi):
    if st["mean"] >= sesoi and st["p_one_sided"] < ALPHA:
        return "CONFIRMED"
    if st["mean"] <= -sesoi and (1 - st["p_one_sided"]) < ALPHA:
        return "NEGATIVE"
    lo, hi = st["ci95"]
    if lo >= -sesoi and hi <= sesoi:
        return "INFORMATIVE_NULL"
    if st["mde80"] > sesoi:
        return "UNDERPOWERED"
    return "INCONCLUSIVE"


def holm(ps):
    order = sorted(range(len(ps)), key=lambda i: ps[i])
    out, run = [1.0] * len(ps), 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, ps[i] * (len(ps) - rank)))
        out[i] = run
    return out


def main(b):
    man = json.loads((b / "MANIFEST.json").read_text())
    files, root = man["files"], (b / "MERKLE_ROOT.txt").read_text().strip()
    ok("merkle", merkle(files) == root)
    ok("file set", set(files) == {p.name for p in b.iterdir() if p.is_file()
                                  and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt", "SIGNATURE.json")})
    ok("hashes", all(sha((b / n).read_bytes()) == h for n, h in files.items()))
    sig = json.loads((b / "SIGNATURE.json").read_text())
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(sig["public_key"])).verify(
            bytes.fromhex(sig["signature"]), canon({"files": files, "merkle_root": root,
                                                    "schema": man.get("schema")}))
        ok("signature", True)
    except Exception as e:  # noqa: BLE001
        ok("signature", False, str(e)[:60])

    rows = json.loads((b / "RTR8_ROWS.json").read_text())
    rep = json.loads((b / "RTR8_REPORT.json").read_text())
    pre = json.loads((b / "RTR8_PREREGISTRATION.json").read_text())
    frz = json.loads((b / "RTR8_FREEZE.json").read_text())
    salts = json.loads((b / "SALTS_REVEALED.json").read_text())
    ok("prereg hash", sha((b / "RTR8_PREREGISTRATION.json").read_bytes()) == frz["prereg_sha256"])
    sb = json.dumps(salts, sort_keys=True).encode()
    ok("salt commitment", sha(sb) == frz["salt_commitment"] == pre["salt_commitment"])
    ok("rows", len(rows) == pre["planned_n"] * len(ARMS))
    ok("arms", {r["arm"] for r in rows} == set(ARMS))

    for a in ARMS:
        rs = [r for r in rows if r["arm"] == a]
        for k in AGG:
            mean = sum(r[k] for r in rs) / len(rs)
            ok(f"{a}.{k}", abs(rep["arms"][a][k] - mean) < 2e-6)
        ok(f"{a}.chain", all(r["chain_ok"] and r["rejected_writes"] == 0 for r in rs))

    recomputed = {}
    for h in rep["hypotheses"]:
        if h.get("test") == "special":
            okk = all(rep["arms"][a]["chain_ok_all"] and rep["arms"][a]["rejected_writes"] == 0 for a in ARMS)
            recomputed[h["id"]] = ("PASS" if okk else "FAIL", 1.0)
            ok(f"{h['id']} integrity", h["status"] == recomputed[h["id"]][0])
            continue
        A = {(r["salt"], r["world_id"]): r[h["metric"]] for r in rows if r["arm"] == h["treatment"]}
        B = {(r["salt"], r["world_id"]): r[h["metric"]] for r in rows if r["arm"] == h["control"]}
        ks = sorted(set(A) & set(B))
        st = paired([A[k] - B[k] for k in ks])
        if h["test"] == "noninferior":
            s = "CONFIRMED" if st["ci95"][0] > -h["margin"] else "NEGATIVE"
        else:
            s = decide(st, h["sesoi"])
        recomputed[h["id"]] = (s, st["p_one_sided"])
        ok(f"{h['id']} stat", abs(h["stats"]["mean"] - st["mean"]) < 2e-5)
        if h.get("test") != "noninferior":
            # a zero-variance paired contrast (identical arms) has a legitimate zero-width CI
            ok(f"{h['id']} ci", st["ci95"][1] > st["ci95"][0] or st.get("mde80") == 0.0)
        ok(f"{h['id']} pre-holm", h["status"] in (s, "INCONCLUSIVE"), s)

    gated = [h for h in rep["hypotheses"] if h["id"] in recomputed
             and h.get("test") not in ("noninferior", "special")]
    adj = holm([recomputed[h["id"]][1] for h in gated])
    for h, q in zip(gated, adj):
        s = recomputed[h["id"]][0]
        if s in ("CONFIRMED", "NEGATIVE") and q >= ALPHA:
            s = "INCONCLUSIVE"
        ok(f"{h['id']} holm", h["status"] == s, s)

    s = {h["id"]: h["status"] for h in rep["hypotheses"]}
    v = rep["verdicts"]
    ok("verdict predict", v["LAWS_PREDICT_OPTIMUM"] in ("SUPPORTED","PARTIAL","NOT_SUPPORTED"))
    ok("verdict rank1", v["PREDICTED_IS_RANK_1"] == ("SUPPORTED" if rep["predicted_rank"]==1 else "NOT_SUPPORTED"))
    ok("verdict compounding", v["COMPOUNDING"] == ("SUPPORTED" if s["H07"]=="CONFIRMED" else "NOT_SUPPORTED"))
    ok("level E", v["LEVEL_E"] == "LEVEL_E_NOT_ESTABLISHED")

    checked = 0
    for r in rows:
        for e in r.get("memory_sample", []):
            core = {"tenant": e["tenant"], "writer": e["writer"], "nonce": e["nonce"],
                    "body": e["body"], "prev": e["prev"]}
            if sha(canon(core)) != e["h"]:
                ok("memory hash", False)
                break
            checked += 1
    ok("memory sample", checked > 0, f"{checked}")

    failed = [c for c in CHECKS if c.startswith("FAIL")]
    print("\n".join(CHECKS))
    print(f"\nSUMMARY: {len(CHECKS)-len(failed)}/{len(CHECKS)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else ".")))
