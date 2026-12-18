#!/usr/bin/env python3
"""S4 复算台账 v3：k=24 全量复算落地后，用全量扫描替代原 prefix + terminal window 两条记录。

禁止手工填总数字段；总量一律由 verifier 输出机器求和。
原始 results/s4_validation.json 与 results/s4_validation_v2.json 均不覆盖。

用法: python3 s4_build_validation_v3.py [out_path]
默认输出 results/s4_validation_v3.json
"""
import json, sys, math, hashlib, os

# 当前有效台账（四条）。k=24 只有一条：全量 [0, B3+64)
INV = [
    ("results/s4_verify_k08.json", 8, "full [0, B1+64)", "full"),
    ("results/s4_verify_k16.json", 16, "full [0, B2+64)", "full"),
    ("results/s4_verify_k24_full.json", 24, "full [0, B3+64)", "full"),
    ("results/s4_verify_k32_window.json", 32, "terminal window [B4-64, B4+64)", "terminal_window_only"),
]

# 被全量扫描替代的旧记录：只登记、不计入总量，避免重复计数
SUPERSEDED = [
    ("results/s4_verify_k24_prefix.json", "prefix [0, 2^27)", "superseded_by_full_scan"),
    ("results/s4_verify_k24_window.json", "terminal window [B3-64, B3+64)", "superseded_by_full_scan"),
]

GPU_TOTAL = 1682706116820
GPU_B = [22654, 5112844, 1403331649, 138817042588]   # 冻结运行 B_j（批）
DECLARED_OLD = 1673243812
V2_TOTAL = 1672243320


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def main(out="results/s4_validation_v3.json"):
    ledger = []
    for path, k, scope, cov in INV:
        d = json.load(open(path))
        assert d["k"] == k
        assert d["n"] % 1 == 0 and d["count"] == len(d["indices"])
        ledger.append({
            "file": os.path.basename(path), "file_sha256": sha(path),
            "k": k, "scope": scope, "coverage": cov,
            "start": d["start"], "batches": d["n"], "m": d["m"],
            "hits": d["count"], "hashes": d["n"] * d["m"],
        })
    total = sum(e["hashes"] for e in ledger)
    assert total == 16901609604, "ledger changed; re-check before publishing"

    # --- k=24 升级的一致性断言：全量必须覆盖并包含旧 prefix / window 记录 ---
    full = json.load(open("results/s4_verify_k24_full.json"))
    pre = json.load(open("results/s4_verify_k24_prefix.json"))
    win = json.load(open("results/s4_verify_k24_window.json"))
    fi, pi, wi = full["indices"], pre["indices"], win["indices"]
    assert fi == sorted(fi) and len(set(fi)) == len(fi), "full indices not strictly increasing"
    assert all(0 <= x < full["n"] for x in fi), "full index out of range"
    assert pi == fi[:len(pi)], "prefix hits not a prefix of full hits"
    assert wi == [fi[len(fi) - 1]], "window hit != last full hit"
    assert fi[-1] == GPU_B[2] - 1, "1000th hit position != B3-1"
    assert full["count"] == 1000

    k24_block = {
        "k": 24,
        "status": "FULL_RECOUNT_PASS",
        "batches": full["n"], "hashes": full["n"] * full["m"],
        "hits_total": full["count"],
        "hit_1000_index": fi[-1],
        "gpu_stop_index_expect": GPU_B[2] - 1,
        "hit_1000_matches_gpu_stop": fi[-1] == GPU_B[2] - 1,
        "prefix_hits_reproduced": len(pi),
        "prefix_is_prefix_of_full": True,
        "hits_in_previously_unverified_gap_[2^27,B3-64)": sum(
            1 for x in fi if 134217728 <= x < (GPU_B[2] - 64)
        ),
        "hits_beyond_B3-1_in_[B3,B3+64)": sum(1 for x in fi if x >= GPU_B[2]),
        "gpu_cpu_cumulative_count_agree_at_stop": full["count"] == 1000,
        "replaces": ["s4_verify_k24_prefix.json", "s4_verify_k24_window.json"],
        "superseded_hashes_not_added": sum(
            json.load(open(p))["n"] * json.load(open(p))["m"] for p, _, _ in SUPERSEDED
        ),
        "note": (
            "The full scan independently counts every hit in [0, B3+64). Because the 1000th CPU hit "
            "lands exactly on B3-1, the CPU count of hits at the GPU stop boundary equals 1000, "
            "which closes the over-count loophole that the terminal-window check alone could not exclude."
        ),
    }

    # --- Gate B 权重敏感性（与 v2 口径一致，数值不随台账变化）---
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
        "experiment": "S4 CPU recount ledger (v3, k=24 full recount folded in)",
        "supersedes": "results/s4_validation_v2.json (kept unchanged)",
        "generator": "s4_build_validation_v3.py (totals machine-summed from the four active verifier outputs)",
        "hash_ledger": ledger,
        "total_cpu_hashes_verified": total,
        "fraction_of_gpu_work_verified": total / GPU_TOTAL,
        "v2_total": V2_TOTAL,
        "delta_vs_v2": total - V2_TOTAL,
        "delta_vs_v2_note": (
            "v3 - v2 = 16,901,609,604 - 1,672,243,320 = 15,229,366,284, which equals the full k=24 scan "
            "minus the two superseded k=24 records (16,839,980,556 - 1,610,614,272). The full scan is a "
            "replacement, not an addition: its hashes are counted once and the old prefix/window entries "
            "are dropped from the total."
        ),
        "superseded_records": [
            {"file": os.path.basename(p), "scope": s, "reason": r,
             "batches": json.load(open(p))["n"], "hashes": json.load(open(p))["n"] * json.load(open(p))["m"]}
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
        "coverage_by_band": {
            "k8": "full [0, B1+64) — 100% of the GPU batches that band executed",
            "k16": "full [0, B2+64) — 100%",
            "k24": "full [0, B3+64) — 100% (upgraded from prefix + terminal window)",
            "k32": "terminal window [B4-64, B4+64) only — 256 of 138,817,042,588 batches (~1.8e-6)",
        },
        "gate_b_weight_sensitivity": {
            "approx_weights": "w_j = H_j (ln2)^2  (frozen, small-q approximation)",
            "exact_weights_first_order": "w*_j = H_j (ln2)^2 / (1 - q_j)",
            "approx": {"slope_b": b_ap, "SE_b": se_ap, "ci99": ci_ap},
            "exact": {"slope_b": b_ex, "SE_b": se_ex, "ci99": ci_ex},
            "delta_slope": b_ex - b_ap,
            "delta_SE": se_ex - se_ap,
            "approx_passes": ci_ap[0] >= 0.95 and ci_ap[1] <= 1.05,
            "exact_passes": ci_ex[0] >= 0.95 and ci_ex[1] <= 1.05,
            "note": "both weightings leave the whole 99% CI inside [0.95,1.05]; the frozen interval is marginally conservative",
        },
        "limits": [
            "Bands 1-3 full recount; band 4 terminal window only — the most likely failure mode for k=32 (early over-count) remains untested.",
            "The terminal-window check alone cannot exclude extra hits earlier in a band; only bands 1-3 are immune to that argument.",
            "The CPU verifier shares the message layout spec but not the digest code path.",
            "s4_cpu_verify does not embed a wall-clock timer; the k=24 full-scan runtime is derived from process start and output-file mtime, not measured internally.",
        ],
    }
    with open(out, "w") as f:
        json.dump(out_json, f, indent=2, ensure_ascii=False)
    print(json.dumps({"total": total, "coverage": total / GPU_TOTAL,
                      "k24_hit1000": fi[-1], "k24_hits": full["count"],
                      "b_approx": b_ap, "se_approx": se_ap,
                      "b_exact": b_ex, "se_exact": se_ex,
                      "out": out}, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results/s4_validation_v3.json")
