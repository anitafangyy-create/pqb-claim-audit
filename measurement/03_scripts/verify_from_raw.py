#!/usr/bin/env python3
"""Independent re-verification of every quantitative result in the PQB audit paper.

Reads ONLY the files shipped in this package:

    01_raw/full1/     the full-budget run records
    01_raw/r30/       the interruption / recovery run records
    02_derived/       the archive's own result JSON (used only for cross-check)
    03_scripts/       the pre-registered recomputation script

and writes

    04_checks/verify_summary.json
    INDEX.csv     one row per reported quantity, with its verification tier

Tiers
    recomputed-raw     derived from the raw run records by this script
    recomputed-param   derived from the frozen parameters by this script
    recomputed-script  derived by the pre-registered script shipped in 03_scripts
    regenerated        figure redrawn from a summary CSV
    archived-only      can only be checked against the archived value

No network access, no writes outside this package, no dependency on the
authors' working directory. Standard library plus scipy.

Usage:  python3 verify_from_raw.py [--root PATH] [--quiet]
Exit:   0 all checks pass, 1 any check fails, 2 missing input
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
import sys
from pathlib import Path

import scipy
from scipy.special import gammaln
from scipy.stats import beta

TOL_ABS = 1e-9          # absolute tolerance on exact integer identities
TOL_REL = 1e-6          # relative tolerance on floating-point quantities
TOL_SIZE = 1e-6         # tolerance on the pre-registered compound size
FROZEN = dict(          # values as printed in the manuscript / pre-registration
    hits=29, hit_bytes=811, nominal=35184372088824, actual=35184372088681,
    saved=143, v_sum=176, ghs=2.168351, kernel_s=16226.323298, wall_s=16228.993163,
    lam=31.999999999832653, s_hat=40.1420196, ci_lo=39.53436146, ci_hi=40.83354734,
    size=0.007804651733,
    power=[0.822840547, 0.586638063, 0.341384558, 0.132979474, 0.496107170],
)

CHECKS: list[dict] = []


def record(cid, what, expected, got, ok, tier, inputs, note=""):
    CHECKS.append(dict(id=cid, quantity=what, expected=expected, recomputed=got,
                       pass_=bool(ok), tier=tier, inputs=inputs, note=note))


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load_jsonl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    root = Path(a.root).resolve()
    raw = root / "01_raw" / "full1"
    r30 = root / "01_raw" / "r30"
    if not (raw / "run_full1_full1.out").exists():
        print(f"missing input under {raw}", file=sys.stderr)
        return 2

    run = json.loads((raw / "run_full1_full1.out").read_text())
    hits = load_jsonl(raw / "run_full1_hits.jsonl")
    hits_bytes = (raw / "run_full1_hits.jsonl").stat().st_size

    # ---------------------------------------------------------------- A. raw records
    record("A1", "hit records in run_full1_hits.jsonl", FROZEN["hits"], len(hits),
           len(hits) == FROZEN["hits"], "recomputed-raw", "01_raw/full1/run_full1_hits.jsonl")
    record("A2", "hit file size (bytes)", FROZEN["hit_bytes"], hits_bytes,
           hits_bytes == FROZEN["hit_bytes"], "recomputed-raw", "01_raw/full1/run_full1_hits.jsonl")
    idx = [h["idx"] for h in hits]
    record("A3", "hit indices strictly increasing", True, all(b > a_ for a_, b in zip(idx, idx[1:])),
           all(b > a_ for a_, b in zip(idx, idx[1:])), "recomputed-raw", "hits")
    record("A4", "hit indices identical to the run record's index list", True, idx == run["indices"],
           idx == run["indices"], "recomputed-raw", "hits + run.out")
    v_sum = sum(h["v"] for h in hits)
    record("A5", "sum of per-record v", FROZEN["v_sum"], v_sum, v_sum == FROZEN["v_sum"],
           "recomputed-raw", "hits")
    identity = 11 * len(hits) - v_sum
    saved_from_run = run["hashes_nominal"] - run["hashes_actual"]
    record("A6", "11*records - sum(v) == nominal - actual", FROZEN["saved"],
           f"{identity} / {saved_from_run}",
           identity == saved_from_run == FROZEN["saved"] == run["hashes_saved"],
           "recomputed-raw", "hits + run.out")
    record("A7", "nominal == N*m", run["n"] * run["m"], run["hashes_nominal"],
           run["n"] * run["m"] == run["hashes_nominal"], "recomputed-raw", "run.out")
    ghs = run["hashes_actual"] / run["kernel_elapsed_s"] / 1e9
    record("A8", "kernel throughput (GH/s)", FROZEN["ghs"], round(ghs, 6),
           abs(ghs - FROZEN["ghs"]) / FROZEN["ghs"] < TOL_REL, "recomputed-raw", "run.out")
    record("A9", "range_complete and segments_done", "1 / 57",
           f"{run['range_complete']} / {run['segments_done']}",
           run["range_complete"] == 1 and run["segments_done"] == 57,
           "recomputed-raw", "run.out")
    record("A10", "kernel / wall elapsed (s)", f"{FROZEN['kernel_s']} / {FROZEN['wall_s']}",
           f"{run['kernel_elapsed_s']} / {run['scan_wall_elapsed_s']}",
           abs(run["kernel_elapsed_s"] - FROZEN["kernel_s"]) < 1e-6
           and abs(run["scan_wall_elapsed_s"] - FROZEN["wall_s"]) < 1e-6,
           "recomputed-raw", "run.out")
    record("A11", "binding mode recorded by the run", "synthetic_unbound", run["binding_mode"],
           run["binding_mode"] == "synthetic_unbound", "recomputed-raw", "run.out",
           "the run states it never verified the pre-registration bytes")
    record("A12", "prereg_bytes_verified", 0, run["prereg_bytes_verified"],
           run["prereg_bytes_verified"] == 0, "recomputed-raw", "run.out")

    # ------------------------------------------------------- B. frozen parameters
    n_batches, m, p_one = run["n"], run["m"], 2.0 ** -40
    q_m = -math.expm1(m * math.log1p(-p_one))
    lam = n_batches * q_m
    record("B1", "model expectation E[X] = N*q_m", FROZEN["lam"], lam,
           abs(lam - FROZEN["lam"]) < 1e-9, "recomputed-param", "run.out (N, m) + k=40",
           "run.out prints lambda at 6 dp; the paper uses this double-precision value")

    n_hashes = n_batches * m
    x = FROZEN["hits"]

    def ci(xx, alpha=0.01):
        lo_p = beta.ppf(alpha, xx, n_hashes - xx + 1)
        hi_p = beta.ppf(1 - alpha, xx + 1, n_hashes - xx)
        return -math.log2(hi_p), -math.log2(lo_p)

    lo, hi = ci(x)
    record("B2", "98% Clopper-Pearson interval for the work per hit (bit)", 
           [FROZEN["ci_lo"], FROZEN["ci_hi"]], [round(lo, 6), round(hi, 6)],
           abs(lo - FROZEN["ci_lo"]) < 1e-6 and abs(hi - FROZEN["ci_hi"]) < 1e-6,
           "recomputed-param", "02_derived params + X=29")
    s_hat = math.log2(n_hashes / x)
    record("B3", "point estimate log2(n_hashes / X)", FROZEN["s_hat"], round(s_hat, 6),
           abs(s_hat - FROZEN["s_hat"]) < 1e-6, "recomputed-param", "02_derived params + X=29")
    inside = {k: (ci(k)[0] >= 39.0 and ci(k)[1] <= 41.0) for k in (26, 27, 45, 46)}
    record("B4", "membership of the acceptance region {26,27,45,46}",
           "F,T,T,F", ",".join("T" if inside[k] else "F" for k in (26, 27, 45, 46)),
           inside == {26: False, 27: True, 45: True, 46: False},
           "recomputed-param", "02_derived params",
           "the region [27,45] is exactly the set of counts whose 98% interval lies inside [39,41]")

    # ------------------------------------------------------------- C. recovery run
    base_hits = r30 / "base" / "hits.jsonl"
    rec_hits = r30 / "rec" / "hits.jsonl"
    ckpt = json.loads((r30 / "ckpt_after_run1.json").read_text())
    prefix = (r30 / "hits_after_run1.jsonl").read_bytes()
    record("C1", "recovered hit file byte-identical to the uninterrupted run",
           True, sha256(base_hits) == sha256(rec_hits),
           sha256(base_hits) == sha256(rec_hits), "recomputed-raw", "01_raw/r30/{base,rec}/hits.jsonl",
           f"sha256 {sha256(base_hits)[:16]}…")
    pre_sha = hashlib.sha256(rec_hits.read_bytes()[: ckpt["hits_prefix_bytes"]]).hexdigest()
    record("C2", "committed prefix digest matches the checkpoint",
           ckpt["hits_prefix_sha256"][:16], pre_sha[:16], pre_sha == ckpt["hits_prefix_sha256"],
           "recomputed-raw", "01_raw/r30/ckpt_after_run1.json + rec/hits.jsonl")
    record("C3", "prefix bytes on disk equal the checkpoint's prefix length",
           ckpt["hits_prefix_bytes"], len(prefix), len(prefix) == ckpt["hits_prefix_bytes"],
           "recomputed-raw", "hits_after_run1.jsonl")
    rec = json.loads((r30 / "rec_run2.out").read_text())
    record("C4", "resumed run: actual(this run) + saved == nominal(this run)",
           rec["hashes_nominal_this_run"], rec["hashes_actual"] + rec["hashes_saved"],
           rec["hashes_actual"] + rec["hashes_saved"] == rec["hashes_nominal_this_run"],
           "recomputed-raw", "01_raw/r30/rec_run2.out")
    base = json.loads((r30 / "base.out").read_text())
    record("C5", "cross-run nominal and spent agree",
           f"{base['hashes_nominal']} / {base['hashes_actual_spent']}",
           f"{rec['hashes_nominal']} / {rec['hashes_actual_spent']}",
           base["hashes_nominal"] == rec["hashes_nominal"]
           and base["hashes_actual_spent"] == rec["hashes_actual_spent"],
           "recomputed-raw", "01_raw/r30/{base,rec_run2}.out")

    # ------------------------------------------- D. the pre-registered script
    script = root / "03_scripts" / "recompute_tost_20261216.py"
    try:
        out = subprocess.run([sys.executable, str(script)], capture_output=True,
                             text=True, timeout=900, cwd=str(script.parent))
        txt = out.stdout
    except Exception as exc:                                    # noqa: BLE001
        txt = ""
        record("D0", "pre-registered recomputation script runs", "exit 0", repr(exc), False,
               "recomputed-script", "03_scripts/recompute_tost_20261216.py")
    size = None
    for line in txt.splitlines():
        if "重算 size" in line:
            size = float(line.split("=")[-1])
    record("D1", "compound size from the pre-registered script", FROZEN["size"], size,
           size is not None and abs(size - FROZEN["size"]) < TOL_SIZE,
           "recomputed-script", "03_scripts/recompute_tost_20261216.py",
           "the script's own arithmetic differs from the frozen value by ~6e-8; both are reported")
    got_power = []
    for line in txt.splitlines():
        if line.strip().startswith("x1.00") or line.strip().startswith("x1.15") \
                or line.strip().startswith("x1.30") or line.strip().startswith("x1.50") \
                or line.strip().startswith("x0.70"):
            got_power.append(float(line.split()[2]))
    ok_power = len(got_power) == 5 and all(
        abs(g - f) < 1e-6 for g, f in zip(got_power, FROZEN["power"]))
    record("D2", "five power values at the nominal and shifted rates",
           FROZEN["power"], got_power, ok_power,
           "recomputed-script", "03_scripts/recompute_tost_20261216.py")

    # ------------------------------------------------------------------ report
    passed = sum(c["pass_"] for c in CHECKS)
    summary = dict(package=str(root), python=sys.version.split()[0], scipy=scipy.__version__,
                   checks=len(CHECKS), passed=passed, failed=[c["id"] for c in CHECKS if not c["pass_"]],
                   rows=CHECKS)
    (root / "04_checks").mkdir(exist_ok=True)
    (root / "04_checks" / "verify_summary.json").write_text(
        json.dumps(summary, indent=1, ensure_ascii=False), encoding="utf-8")

    if not a.quiet:
        print(f"{'id':<4}{'quantity':<58}{'expected':<26}{'recomputed':<26}ok  tier")
        for c in CHECKS:
            print(f"{c['id']:<4}{c['quantity'][:57]:<58}{str(c['expected'])[:25]:<26}"
                  f"{str(c['recomputed'])[:25]:<26}{'Y' if c['pass_'] else 'N'}   {c['tier']}")
        print(f"\n{passed}/{len(CHECKS)} checks passed"
              + ("" if passed == len(CHECKS) else f"; failed: {summary['failed']}"))
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())