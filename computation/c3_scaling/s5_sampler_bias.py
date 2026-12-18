#!/usr/bin/env python3
"""s5_sampler_bias.py — 两个 Binomial 采样器的一致性检验（多随机种子）

背景：单次 10^6 抽样的均值偏差（约 1.9 se）不足以判定采样器有系统性偏差。
本脚本用 S 个种子 × M 次抽样，同时抽 numpy.binomial 与几何间隔求和两个实现，
比较：池化均值 vs 理论 lambda、配对均值差、以及池化卡方。

判据（预先写死，不因结果调整）：
  |z_diff| < 3  → 两实现不可区分，不得声称任一有偏；
  |z_diff| >= 3 → 报告方向，并把该实现排除出 MC 主路径。

用法: python3 s5_sampler_bias.py
输出: results/s5_sampler_bias.json
"""
import json
import math
import sys

import numpy as np

import s5_equiv_lib as L

PARAMS = "s1_s5_params_v1.3.json"
OUT = "results/s5_sampler_bias.json"
M = 1_000_000
SEEDS = list(range(20261203, 20261223))   # 20 个连续种子
KMAX = 80


def geom_draw(rng, N, q, size):
    """精确 Binomial(N,q)：X = #{k : S_k <= N}，间隔 G_i ~ Geometric(q)。"""
    S = np.zeros(size, dtype=np.int64)
    X = np.zeros(size, dtype=np.int64)
    act = np.arange(size)
    while act.size:
        g = rng.geometric(q, act.size).astype(np.int64)
        S[act] += g
        ok = S[act] <= N
        X[act[ok]] += 1
        act = act[ok]
    return X


def main():
    P = json.load(open(PARAMS))
    k, m = P["s5"]["k"], P["s5"]["m"]
    N = (2 ** 45) // m
    q = L.q_m(k, m)
    lam = N * q

    rows = []
    cnt_np = np.zeros(KMAX + 1, dtype=np.int64)
    cnt_gm = np.zeros(KMAX + 1, dtype=np.int64)
    for sd in SEEDS:
        a = np.random.default_rng(sd).binomial(N, q, M)
        b = geom_draw(np.random.default_rng(sd), N, q, M)
        cnt_np += np.bincount(np.clip(a, 0, KMAX), minlength=KMAX + 1)
        cnt_gm += np.bincount(np.clip(b, 0, KMAX), minlength=KMAX + 1)
        rows.append({"seed": sd,
                     "mean_numpy": float(a.mean()), "mean_geom": float(b.mean()),
                     "var_numpy": float(a.var(ddof=1)), "var_geom": float(b.var(ddof=1)),
                     "diff": float(a.mean() - b.mean())})

    mn = np.array([r["mean_numpy"] for r in rows])
    mg = np.array([r["mean_geom"] for r in rows])
    d = mn - mg

    def ms(x):
        return float(x.mean()), float(x.std(ddof=1) / math.sqrt(len(x)))

    mn_m, mn_se = ms(mn)
    mg_m, mg_se = ms(mg)
    d_m, d_se = ms(d)

    def chi2(cnt):
        tot = cnt.sum()
        c = 0.0
        df = 0
        for x in range(0, KMAX + 1):
            e = math.exp(L.binomial_logpmf(x, N, q)) * tot
            if e < 20:
                continue
            c += (cnt[x] - e) ** 2 / e
            df += 1
        return {"chi2": c, "df": df - 1, "expected_total": float(tot)}

    z_diff = d_m / d_se if d_se > 0 else float("inf")
    verdict = ("两实现不可区分（|z|<3），不得声称任一实现有系统性偏差"
               if abs(z_diff) < 3 else
               f"检测到均值差 z={z_diff:.2f}，报告方向并排除有偏实现")
    out = {
        "generated_by": "s5_sampler_bias.py",
        "purpose": "用多种子重复实验判定：单次均值的偏离是采样器偏差还是随机波动",
        "config": {"n_batches": N, "q": q, "lambda": lam, "trials_per_seed": M,
                   "seeds": SEEDS, "numpy_version": np.__version__,
                   "total_draws_per_sampler": M * len(SEEDS)},
        "theory": {"mean": lam, "var": lam * (1 - q)},
        "rows": rows,
        "summary": {
            "numpy_mean": mn_m, "numpy_se": mn_se, "numpy_z_vs_lambda": (mn_m - lam) / mn_se,
            "geom_mean": mg_m, "geom_se": mg_se, "geom_z_vs_lambda": (mg_m - lam) / mg_se,
            "paired_diff_mean": d_m, "paired_diff_se": d_se, "paired_diff_z": z_diff,
        },
        "chi2_pooled": {"numpy": chi2(cnt_np), "geom": chi2(cnt_gm),
                        "note": "k=0..80，每格期望>=20 才计入；df 相同，两实现可直接比较"},
        "decision_rule": "|z_diff|<3 判为不可区分；>=3 则报告方向",
        "verdict": verdict,
        "role_of_this_file": (
            "本文件只回答「采样器有无系统性偏差」。它不改变解析功效、不改变接受域、"
            "也不构成对检验程序有效性的证明。"
        ),
    }
    json.dump(out, open(OUT, "w"), indent=2, ensure_ascii=False)
    print(json.dumps(out["summary"], indent=2, ensure_ascii=False))
    print(json.dumps(out["chi2_pooled"], indent=2, ensure_ascii=False))
    print("VERDICT:", verdict)
    return 0


if __name__ == "__main__":
    sys.exit(main())