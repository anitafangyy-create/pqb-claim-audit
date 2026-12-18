#!/usr/bin/env python3
"""s5_power_equiv.py — S5 等价检验的功效与校准（解析 + 蒙特卡洛交叉验证）

与上一版 s5_power_sim.py 的区别（后者保留不改，仅作历史）：
  1. 检验程序完全固定为 TOST + 精确等尾泊松区间（见 s5_equiv_lib.py），
     不再依赖"95% 双侧"这类未写死的口径；
  2. 每个数字同时给出解析值与蒙特卡洛值，MC 记录算法、次数、随机种子；
  3. 显式输出等价边界外的错误接受概率（Δ=±1、±1.5、±2 bit 与成本比 1.15/1.3/1.5/2.0）。

用法: python3 s5_power_equiv.py
输出: results/s5_power_equiv.json
"""
import json
import math
import random
import sys

import s5_equiv_lib as L

PARAMS = "s1_s5_params_v1.3.json"
OUT = "results/s5_power_equiv.json"

SEED = 20261203
N_MC = 1000000


def poisson_knuth(rng, lam):
    """Knuth 乘法法。lam<=200 时开销可接受，且完全由 rng 状态决定，可复现。"""
    limit = math.exp(-lam)
    k = 0
    p = 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


def main():
    P = json.load(open(PARAMS))
    s5 = P["s5"]
    k, m = s5["k"], s5["m"]
    budget = 2 ** 45
    N = budget // m
    hashes = N * m
    lam0 = N * L.q_m(k, m)
    delta = 1.0
    alpha = 0.01

    out = {
        "generated_by": "s5_power_equiv.py",
        "supersedes": "results/s5_power_sim.json（95% 双侧口径，仅历史）",
        "frozen": {"k": k, "m": m, "hash_budget": budget, "batches": N,
                   "hashes_actual": hashes, "hash_remainder": budget - hashes,
                   "lambda_model": lam0, "delta_bits": delta,
                   "alpha_one_sided": alpha, "interval_coverage_two_sided": 1 - 2 * alpha},
        "estimator": {
            "observable": "X = 至少命中一个 variant 的批数（kernel 每批命中即 break，故计批不计数）",
            "point": "y_hat = log2(m*N/X); Delta_hat = y_hat - k",
            "unit": "bit（每次命中的哈希数取 log2）",
            "monotone": "Delta 关于 X 严格单调递减",
        },
    }

    # ---- 估计量偏倚（Jensen）----
    bias = 0.0
    pmf = []
    p = math.exp(-lam0)
    for x in range(0, 601):
        if x > 0:
            p *= lam0 / x
        pmf.append(p)
    s = sum(pmf)
    pmf = [v / s for v in pmf]
    for x, pr in enumerate(pmf):
        if pr == 0.0:
            continue
        if x == 0:
            continue
        bias += pr * math.log2(lam0 / x)
    out["jensen_bias_bits_at_model"] = bias
    out["jensen_bias_note"] = (
        "E[Delta_hat] 在模型为真时不等于 0，而等于该值（log 变换的凸性偏倚）。"
        "它影响点估计的读数，但不影响检验的 size——检验是对计数 X 的精确单调变换，"
        "不经过 Delta_hat 的正态近似。"
    )

    # ---- 解析功效网格：以真实 lambda 参数化 ----
    def row(lam_true, label, extra=None):
        r = {"lambda_true": lam_true, "label": label,
             "delta_true_bits": math.log2(lam0 / lam_true) if lam_true > 0 else None,
             "cost_ratio_vs_model": lam0 / lam_true if lam_true > 0 else None,
             "pass_prob_analytic": L.pass_prob(lam_true, lam0, delta, alpha)}
        if extra:
            r.update(extra)
        return r

    # band 字段区分三类概率，避免把"区间内正确判定"写成"边界外误判"：
    #   in_band      真实 |Delta|<1，判等价 = 正确判定（这就是功效曲线）
    #   boundary     真实 |Delta|=1，判等价 = 边界 size（第一类错误的名义控制点）
    #   out_of_band  真实 |Delta|>1，判等价 = 漏检/错误接受（第二类错误）
    def row2(lam_true, label, band):
        r = row(lam_true, label)
        r["band"] = band
        return r

    grid = [
        row2(lam0, "model exact (Delta=0, cost x1.00)", "in_band"),
        row2(lam0 / 1.15, "cost x1.15 (Delta=+0.202)", "in_band"),
        row2(lam0 / 1.30, "cost x1.30 (Delta=+0.379)", "in_band"),
        row2(lam0 / 2 ** 0.5, "Delta=+0.5 (cost x1.414)", "in_band"),
        row2(lam0 / 1.50, "cost x1.50 (Delta=+0.585)", "in_band"),
        row2(lam0 * 2 ** 0.5, "Delta=-0.5 (cost x0.707)", "in_band"),
        row2(lam0 / 0.70, "cost x0.70 (Delta=-0.515)", "in_band"),
        row2(lam0 / 2.0, "Delta=+1.0 boundary (cost x2.0)", "boundary"),
        row2(lam0 * 2.0, "Delta=-1.0 boundary (cost x0.5)", "boundary"),
        row2(lam0 / 2.5, "cost x2.5 (Delta=+1.322)", "out_of_band"),
        row2(lam0 / 2 ** 1.5, "Delta=+1.5", "out_of_band"),
        row2(lam0 / 3.0, "cost x3.0 (Delta=+1.585)", "out_of_band"),
        row2(lam0 / 4.0, "cost x4.0 (Delta=+2.0)", "out_of_band"),
        row2(lam0 * 2 ** 1.5, "Delta=-1.5", "out_of_band"),
        row2(lam0 * 4.0, "Delta=-2.0 (cost x0.25)", "out_of_band"),
    ]
    out["power_grid_analytic"] = grid

    # ---- 接受域（判定规则的紧凑形式）----
    pr = L.pass_range(lam0, delta, alpha)
    out["acceptance_region"] = {
        "x_min": pr[0], "x_max": pr[1],
        "rule": f"当且仅当 {pr[0]} <= X <= {pr[1]} 时宣判等价（等价于 TOST 两侧同时拒绝）",
        "note": "该区间由精确等尾泊松区间反演得到，与 s5_analyze.py 使用同一函数（s5_equiv_lib.pass_range）。",
    }

    # ---- 蒙特卡洛交叉验证 ----
    # 主引擎 numpy PCG64（有则用，无则退化到纯标准库 Knuth），
    # 纯 Python Knuth 在固定种子下会给出系统性偏高的个别行（z>2），不作风向标。
    try:
        import numpy as np
        rng_np = np.random.default_rng(SEED)
        engine = {"engine": "numpy.random.default_rng (PCG64)",
                  "numpy_version": np.__version__}
    except ImportError:
        np = None
        rng_np = None
        engine = {"engine": "纯标准库 Knuth 乘法法（MT19937）", "numpy_version": None}
    rng_py = random.Random(SEED)

    def draw(lam):
        if np is not None:
            return rng_np.poisson(lam, N_MC)
        return [poisson_knuth(rng_py, lam) for _ in range(N_MC)]

    mc = []
    for g in grid:
        samples = draw(g["lambda_true"])
        if np is not None:
            hits = int(((samples >= pr[0]) & (samples <= pr[1])).sum())
        else:
            hits = sum(1 for v in samples if pr[0] <= v <= pr[1])
        rate = hits / N_MC
        se = math.sqrt(max(rate * (1 - rate), 1e-12) / N_MC)
        mc.append({"label": g["label"], "lambda_true": g["lambda_true"],
                   "pass_prob_mc": rate, "mc_se": se, "mc_n": N_MC,
                   "pass_prob_analytic": g["pass_prob_analytic"],
                   "z_diff": (rate - g["pass_prob_analytic"]) / se if se > 0 else None,
                   "z_meaningful": rate * N_MC >= 20})
    out["power_grid_mc"] = mc
    out["mc_config"] = dict(engine, **{
        "seed": SEED,
        "n_per_row": N_MC,
        "rows": len(grid),
        "note": "每行独立以同一 seed 起一条流；引擎与版本已记录，同环境下整段可复现。"
                "MC 仅用于交叉验证解析值，判定以解析值为准。",
        "resolution": "p<2e-5 的行 MC 无法分辨，此时 z 不具意义（见 z_meaningful 字段）",
    })

    # ---- 边界 size 与 alpha 灵敏度 ----
    out["size_at_boundary"] = {
        "+1.0 bit": L.pass_prob(lam0 / 2.0, lam0, delta, alpha),
        "-1.0 bit": L.pass_prob(lam0 * 2.0, lam0, delta, alpha),
        "note": "TOST 的 size 由构造保证等于每侧 alpha；此处为数值复核，不是新假设。",
    }
    out["alpha_sensitivity"] = {}
    for a in (0.005, 0.01, 0.025):
        out["alpha_sensitivity"][str(a)] = {
            "coverage_two_sided": 1 - 2 * a,
            "pass_prob_at_model": L.pass_prob(lam0, lam0, delta, a),
            "size_at_+1bit": L.pass_prob(lam0 / 2.0, lam0, delta, a),
            "note": "0.025 对应旧草案的 95% 双侧口径（即 0.909 的来源），本预注册不采用",
        }

    # ---- 自检点（与既往记录对齐，防止区间反演写反）----
    out["self_check_poisson_ci"] = {
        f"x={x}": list(L.poisson_ci(x, 0.025)) for x in (8, 32, 1000)
    }

    json.dump(out, open(OUT, "w"), indent=2, ensure_ascii=False)
    print(json.dumps({kk: out[kk] for kk in
                      ("frozen", "jensen_bias_bits_at_model", "size_at_boundary")},
                     indent=2, ensure_ascii=False))
    for g in grid:
        print(f"{g['label']:<44} lam={g['lambda_true']:9.4f}  p={g['pass_prob_analytic']:.4f}")
    print("--- MC ---")
    for r in mc:
        print(f"{r['label']:<44} mc={r['pass_prob_mc']:.4f} ±{1.96*r['mc_se']:.4f} "
              f"z={r['z_diff'] if r['z_diff'] is None else round(r['z_diff'],2)}")


if __name__ == "__main__":
    sys.exit(main())