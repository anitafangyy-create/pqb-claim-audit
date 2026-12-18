#!/usr/bin/env python3
"""S4 复算台账 v4：v3 的数值与台账不变，只修正覆盖范围文本（由数据计算，不再手写批数与比例）。

v3 的 coverage_by_band.k32 把窗口批数写成 256、比例写成 ~1.8e-6，与同一文件的
batches=128 / hashes=1536 自相矛盾。根因是机器生成文件里手写了本可由数据算出的量。
v4 将窗口批数、哈希数、覆盖比例全部由 verifier 输出推导，并加算术断言，消除该类笔误。

原始 results/s4_validation.json、v2、v3 均不覆盖。

用法: python3 s4_build_validation_v4.py [out_path]
默认输出 results/s4_validation_v4.json
"""
import json, sys, math, hashlib, os

INV = [
    ("results/s4_verify_k08.json", 8, "full [0, B1+64)", "full"),
    ("results/s4_verify_k16.json", 16, "full [0, B2+64)", "full"),
    ("results/s4_verify_k24_full.json", 24, "full [0, B3+64)", "full"),
    ("results/s4_verify_k32_window.json", 32, "terminal window [B4-64, B4+64)", "terminal_window_only"),
]

SUPERSEDED = [
    ("results/s4_verify_k24_prefix.json", "prefix [0, 2^27)", "superseded_by_full_scan"),
    ("results/s4_verify_k24_window.json", "terminal window [B3-64, B3+64)", "superseded_by_full_scan"),
]

GPU_TOTAL = 1682706116820
GPU_B = [22654, 5112844, 1403331649, 138817042588]
DECLARED_OLD = 1673243812
V2_TOTAL = 1672243320
WINDOW_HALF = 64


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def main(out="results/s4_validation_v4.json"):
    ledger = []
    for path, k, scope, cov in INV:
        d = json.load(open(path))
        assert d["k"] == k
        assert d["count"] == len(d["indices"])
        ledger.append({
            "file": os.path.basename(path), "file_sha256": sha(path),
            "k": k, "scope": scope, "coverage": cov,
            "start": d["start"], "end_exclusive": d["start"] + d["n"],
            "batches": d["n"], "m": d["m"],
            "hits": d["count"], "hashes": d["n"] * d["m"],
        })
    total = sum(e["hashes"] for e in ledger)
    assert total == 16901609604, "ledger changed; re-check before publishing"

    # --- 窗口几何：由 B_j 与文件字段双向验证，禁止手写批数 ---
    e = {x["k"]: x for x in ledger}
    k24, k32 = e[24], e[32]
    assert k24["start"] == 0 and k24["batches"] == GPU_B[2] + WINDOW_HALF
    assert k32["start"] == GPU_B[3] - WINDOW_HALF
    assert k32["start"] + k32["batches"] == GPU_B[3] + WINDOW_HALF
    assert k32["batches"] == 2 * WINDOW_HALF
    assert k32["hashes"] == k32["batches"] * 12

    # --- 覆盖比例：全部由数据计算 ---
    cov = {x["k"]: x["batches"] / GPU_B[[8, 16, 24, 32].index(x["k"])] for x in ledger}
    coverage_by_band = {
        "k8": (f"full [0, B1+64) — {e[8]['batches']:,} batches scanned vs {GPU_B[0]:,} executed by the GPU "
               f"(100% coverage, +64 batch margin)"),
        "k16": (f"full [0, B2+64) — {e[16]['batches']:,} batches scanned vs {GPU_B[1]:,} executed "
                f"(100% coverage, +64 batch margin)"),
        "k24": (f"full [0, B3+64) — {k24['batches']:,} batches scanned vs {GPU_B[2]:,} executed "
                f"(100% coverage, +64 batch margin)"),
        "k32": (f"terminal window [B4-64, B4+64) only — {k32['batches']} of {GPU_B[3]:,} batches "
                f"({cov[32]:.3e}; {k32['hashes']:,} of {12*GPU_B[3]:,} hashes)"),
    }

    # --- k=24 一致性断言 ---
    full = json.load(open("results/s4_verify_k24_full.json"))
    pre = json.load(open("results/s4_verify_k24_prefix.json"))
    win = json.load(open("results/s4_verify_k24_window.json"))
    fi, pi, wi = full["indices"], pre["indices"], win["indices"]
    assert fi == sorted(fi) and len(set(fi)) == len(fi)
    assert pi == fi[:len(pi)]
    assert wi == [fi[-1]]
    assert fi[-1] == GPU_B[2] - 1 and full["count"] == 1000

    k24_block = {
        "k": 24, "status": "FULL_RECOUNT_PASS",
        "batches": full["n"], "hashes": full["n"] * full["m"],
        "hits_total": full["count"],
        "hit_1000_index": fi[-1],
        "gpu_stop_index_expect": GPU_B[2] - 1,
        "hit_1000_matches_gpu_stop": fi[-1] == GPU_B[2] - 1,
        "prefix_hits_reproduced": len(pi),
        "prefix_is_prefix_of_full": True,
        "hits_in_previously_unverified_gap_[2^27,B3-64)": sum(
            1 for x in fi if 134217728 <= x < (GPU_B[2] - 64)),
        "hits_in_[B3,B3+64)": sum(1 for x in fi if x >= GPU_B[2]),
        "gpu_cpu_cumulative_count_agree_at_stop": full["count"] == 1000,
        "replaces": ["s4_verify_k24_prefix.json", "s4_verify_k24_window.json"],
        "superseded_hashes_not_added": sum(
            json.load(open(p))["n"] * json.load(open(p))["m"] for p, _, _ in SUPERSEDED),
        "note": ("The full scan independently counts every hit in [0, B3+64). Because the 1000th CPU hit "
                 "lands exactly on B3-1, the CPU count at the GPU stop boundary equals 1000, which closes the "
                 "over-count loophole that the terminal-window check alone could not exclude."),
    }

    k32_block = {
        "k": 32,
        "window": "[B4-64, B4+64)",
        "start": k32["start"], "end_exclusive": k32["end_exclusive"],
        "batches": k32["batches"], "hashes": k32["hashes"],
        "hits": k32["hits"],
        "hit_index": json.load(open("results/s4_verify_k32_window.json"))["indices"][0],
        "gpu_stop_index_expect": GPU_B[3] - 1,
        "fraction_of_band_batches": cov[32],
        "fraction_of_band_hashes": k32["hashes"] / (12 * GPU_B[3]),
        "status": "TERMINAL_WINDOW_ONLY",
        "residual_risk": ("A match inside the window cannot exclude extra hits earlier in the band: "
                          "if the GPU had over-counted, B4 would be too small and the window would still "
                          "show a single hit."),
    }

    # --- Gate B 权重敏感性（不受台账文本修正影响）---
    K = [8, 16, 24, 32]
    H = [1000, 1000, 1000, 400]
    m = 12
    ln2 = math.log(2.0)
    q = [1 - (1 - 2.0 ** (-kk)) ** m for kk in K]
    y = [math.log2(m * bb / hh) for bb, hh in zip(GPU_B, H)]

    def wls(w):
        s0 = sum(w)
        kbar = sum(wi * ki for wi, ki in zip(w, K)) / s0
        ybar = sum(wi * yi for wi, yi in zip(w, y)) / s0
        sxx = sum(wi * (ki - kbar) ** 2 for wi, ki in zip(w, K))
        b = sum(wi * (ki - kbar) * (yi - ybar) for wi, ki, yi in zip(w, K, y)) / sxx
        return b, 1 / math.sqrt(sxx)

    z99 = 2.5758293035489004
    b_ap, se_ap = wls([hh * ln2 ** 2 for hh in H])
    b_ex, se_ex = wls([hh * ln2 ** 2 / (1 - qq) for hh, qq in zip(H, q)])
    ci_ap = [b_ap - z99 * se_ap, b_ap + z99 * se_ap]
    ci_ex = [b_ex - z99 * se_ex, b_ex + z99 * se_ex]

    out_json = {
        "experiment": "S4 CPU recount ledger (v4: numeric ledger unchanged, coverage prose machine-derived)",
        "supersedes": ["results/s4_validation_v3.json", "results/s4_validation_v2.json", "results/s4_validation.json"],
        "supersede_note": ("v4 carries the identical ledger total as v3 (16,901,609,604); the only change is "
                           "that coverage_by_band / k32_window are computed from the verifier outputs instead of "
                           "being typed by hand. v3 stated '256 batches (~1.8e-6)' for the k=32 window, which "
                           "contradicted its own batches=128 / hashes=1536 fields; the verifier record and the "
                           "ledger arithmetic were always 128 batches / 1,536 hashes."),
        "generator": "s4_build_validation_v4.py (totals and coverage machine-derived from the four active verifier outputs)",
        "hash_ledger": ledger,
        "total_cpu_hashes_verified": total,
        "fraction_of_gpu_work_verified": total / GPU_TOTAL,
        "v2_total": V2_TOTAL,
        "delta_vs_v2": total - V2_TOTAL,
        "delta_vs_v2_note": ("v3 - v2 = 15,229,366,284, which equals the full k=24 scan minus the two superseded "
                             "k=24 records. The full scan is a replacement, not an addition."),
        "superseded_records": [
            {"file": os.path.basename(p), "scope": s, "reason": r,
             "batches": json.load(open(p))["n"],
             "hashes": json.load(open(p))["n"] * json.load(open(p))["m"]}
            for p, s, r in SUPERSEDED
        ],
        "declared_previous_total": DECLARED_OLD,
        "discrepancy_abs": DECLARED_OLD - V2_TOTAL,
        "discrepancy_explained": False,
        "ledger_reconciled": True,
        "historical_aggregate_error": True,
        "counter_attribution_available": False,
        "mismatch_total": 0,
        "k24_full_recount": k24_block,
        "k32_terminal_window": k32_block,
        "coverage_by_band": coverage_by_band,
        "coverage_fraction_by_band": {str(k): v for k, v in cov.items()},
        "gate_b_weight_sensitivity": {
            "approx_weights": "w_j = H_j (ln2)^2  (frozen, small-q approximation)",
            "exact_weights_first_order": "w*_j = H_j (ln2)^2 / (1 - q_j)",
            "approx": {"slope_b": b_ap, "SE_b": se_ap, "ci99": ci_ap},
            "exact": {"slope_b": b_ex, "SE_b": se_ex, "ci99": ci_ex},
            "delta_slope": b_ex - b_ap, "delta_SE": se_ex - se_ap,
            "approx_passes": ci_ap[0] >= 0.95 and ci_ap[1] <= 1.05,
            "exact_passes": ci_ex[0] >= 0.95 and ci_ex[1] <= 1.05,
            "note": "both weightings leave the whole 99% CI inside [0.95,1.05]",
        },
        "limits": [
            "Bands 1-3 full recount; band 4 terminal window only (128 of 138,817,042,588 batches, 9.22e-10) — "
            "the early over-count failure mode for k=32 remains untested.",
            "The terminal-window check alone cannot exclude extra hits earlier in a band.",
            "The CPU verifier shares the message layout spec but not the digest code path.",
            "s4_cpu_verify does not embed a wall-clock timer; runtimes are derived from process start and file mtime.",
        ],
    }
    with open(out, "w") as f:
        json.dump(out_json, f, indent=2, ensure_ascii=False)
    print(json.dumps({"total": total, "coverage": total / GPU_TOTAL,
                      "k32_batches": k32["batches"], "k32_hashes": k32["hashes"],
                      "k32_fraction": cov[32],
                      "coverage_by_band": coverage_by_band, "out": out}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results/s4_validation_v4.json")
