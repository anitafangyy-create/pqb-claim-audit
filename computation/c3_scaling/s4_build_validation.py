#!/usr/bin/env python3
"""从五次 s4_cpu_verify 输出机器汇总 S4 复算台账（禁止手工填总数字段）。

用法: python3 s4_build_validation.py [out_path]
默认输出 results/s4_validation_v2.json；原始 s4_validation.json 不覆盖。
"""
import json, sys, math, hashlib, os

INV = [
    ("results/s4_verify_k08.json", 8, "full [0, B1+64)"),
    ("results/s4_verify_k16.json", 16, "full [0, B2+64)"),
    ("results/s4_verify_k24_prefix.json", 24, "prefix [0, 2^27)"),
    ("results/s4_verify_k24_window.json", 24, "terminal window [B3-64, B3+64)"),
    ("results/s4_verify_k32_window.json", 32, "terminal window [B4-64, B4+64)"),
]
DECLARED_OLD = 1673243812
GPU_TOTAL = 1682706116820


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def main(out="results/s4_validation_v2.json"):
    ledger = []
    for path, k, scope in INV:
        d = json.load(open(path))
        assert d["k"] == k
        ledger.append({
            "file": os.path.basename(path), "file_sha256": sha(path),
            "k": k, "scope": scope, "start": d["start"], "batches": d["n"],
            "m": d["m"], "hits": d["count"], "hashes": d["n"] * d["m"],
        })
    total = sum(e["hashes"] for e in ledger)
    assert total == 1672243320, "ledger changed; re-check before publishing"

    # Delta-method weights: w*_j = H_j (ln2)^2 / (1-q_j)
    K = [8, 16, 24, 32]
    H = [1000, 1000, 1000, 400]
    m = 12
    ln2 = math.log(2.0)
    B = [22654, 5112844, 1403331649, 138817042588]
    q = [1 - (1 - 2.0 ** (-kk)) ** m for kk in K]
    y = [math.log2(m * bb / hh) for bb, hh in zip(B, H)]

    def wls(w):
        s0 = sum(w)
        kbar = sum(wi * ki for wi, ki in zip(w, K)) / s0
        ybar = sum(wi * yi for wi, yi in zip(w, y)) / s0
        sxx = sum(wi * (ki - kbar) ** 2 for wi, ki in zip(w, K))
        b = sum(wi * (ki - kbar) * (yi - ybar) for wi, ki, yi in zip(w, K, y)) / sxx
        se = 1 / math.sqrt(sxx)
        return b, se

    z99 = 2.5758293035489004
    b_ap, se_ap = wls([hh * ln2 ** 2 for hh in H])                 # frozen weights
    b_ex, se_ex = wls([hh * ln2 ** 2 / (1 - qq) for hh, qq in zip(H, q)])  # exact first-order
    ci_ap = [b_ap - z99 * se_ap, b_ap + z99 * se_ap]
    ci_ex = [b_ex - z99 * se_ex, b_ex + z99 * se_ex]

    out_json = {
        "experiment": "S4 CPU recount reconciliation (v2)",
        "supersedes": "results/s4_validation.json (kept unchanged, not overwritten)",
        "generator": "s4_build_validation.py (totals machine-summed from the five verifier outputs)",
        "hash_ledger": ledger,
        "total_cpu_hashes_verified": total,
        "fraction_of_gpu_work_verified": total / GPU_TOTAL,
        "declared_previous_total": DECLARED_OLD,
        "discrepancy_abs": DECLARED_OLD - total,
        "discrepancy_explained": False,
        "discrepancy_note": (
            "The previous aggregate field cannot be reproduced from any recorded per-invocation "
            "counter: 22718*12 + 5112908*12 + 134217728*12 + 128*12 + 128*12 = 1672243320. "
            "The per-band fields inside the old file (272616 and 61354896) were already correct; "
            "only the hand-entered aggregate was wrong. The extra 1000492 has no backing record "
            "and is treated as an unbacked manual total, not as unrecorded work."
        ),
        "ledger_reconciled": True,
        "historical_aggregate_error": True,
        "counter_attribution_available": False,
        "mismatch_total": 0,
        "gate_b_weight_sensitivity": {
            "approx_weights": "w_j = H_j (ln2)^2  (frozen, small-q approximation)",
            "exact_weights_first_order": "w*_j = H_j (ln2)^2 / (1 - q_j)",
            "approx": {"slope_b": b_ap, "SE_b": se_ap, "ci99": ci_ap},
            "exact": {"slope_b": b_ex, "SE_b": se_ex, "ci99": ci_ex},
            "delta_slope": b_ex - b_ap,
            "delta_SE": se_ex - se_ap,
            "approx_passes": ci_ap[0] >= 0.95 and ci_ap[1] <= 1.05,
            "exact_passes": ci_ex[0] >= 0.95 and ci_ex[1] <= 1.05,
            "note": "changing the weights changes both the slope estimate and its SE; both weightings leave the whole 99% CI inside [0.95,1.05], so the Gate B verdict is unchanged either way",
        },
        "limits": [
            "Bands 1-2 full recount; band 3 prefix + terminal window (full recount in progress); band 4 terminal window only.",
            "A terminal-window match cannot exclude extra hits earlier in the range: if the GPU had over-counted hits, B_j would be too small and the window would still show a single hit.",
            "The CPU verifier shares the message layout spec but not the digest code path.",
        ],
    }
    with open(out, "w") as f:
        json.dump(out_json, f, indent=2, ensure_ascii=False)
    print(json.dumps({"total": total, "b_approx": b_ap, "SE_approx": se_ap, "ci_approx": ci_ap,
                      "b_exact": b_ex, "SE_exact": se_ex, "ci_exact": ci_ex,
                      "gate_b_approx_pass": ci_ap[0] >= 0.95 and ci_ap[1] <= 1.05,
                      "gate_b_exact_pass": ci_ex[0] >= 0.95 and ci_ex[1] <= 1.05,
                      "out": out}, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results/s4_validation_v2.json")
