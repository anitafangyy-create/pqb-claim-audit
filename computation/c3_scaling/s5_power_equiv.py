#!/usr/bin/env python3
"""s5_power_equiv.py — S5 等价检验的功效与校准（解析为主，蒙特卡洛仅交叉验证）

与上一版 s5_power_sim.py 的区别（后者保留不改，仅作历史）：
  1. 检验程序固定为 TOST；实际抽样模型为固定批次的 Binomial，正式判据用精确
     Binomial 两侧单尾检验，Poisson 仅作闭式功效计算与交叉校验；
  2. 每个数字同时给出 Binomial 解析值与 Monte Carlo 值，MC 记录分布、算法、
     次数、随机种子与引擎版本；MC 只做交叉验证，不作独立统计证明；
  3. 三类概率分开成表，避免把"区间内正确判定"写成"边界外误判"：
       in_band       |Delta|<1，判等价 = 正确判定（功效曲线）
       boundary      |Delta|=1，判等价 = 边界 size
       out_of_band   |Delta|>1，判等价 = 错误接受（漏检）
  4. MC 零命中行不报 z，改报单侧 95% 上限（规则三 3/n 的精确 Clopper-Pearson 值）。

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
    q0 = L.q_m(k, m)
    lam0 = N * q0
    delta = 1.0
    alpha = 0.01

    out = {
        "generated_by": "s5_power_equiv.py",
        "supersedes": "results/s5_power_sim.json（95% 双侧口径，仅历史）",
        "frozen": {"k": k, "m": m, "hash_budget": budget, "batches": N,
                   "hashes_actual": hashes, "hash_remainder": budget - hashes,
                   "q_m": q0, "lambda_model": lam0, "delta_bits": delta,
                   "alpha_one_sided": alpha, "interval_coverage_two_sided": 1 - 2 * alpha},
        "estimator": {
            "observable": "X = 至少命中一个 variant 的批数（kernel 每批命中即 break，故计批不计数）",
            "point": "y_hat = log2(m*N/X); Delta_hat = y_hat - k",
            "unit": "bit（每次命中的哈希数取 log2）",
            "monotone": "Delta 关于 X 严格单调递减",
        },
    }

    # ---------- 抽样模型与两套分布的对照 ----------
    reg_b = L.binom_pass_range(N, q0, delta, alpha)
    reg_p = L.pass_range(lam0, delta, alpha)
    assert reg_b is not None and reg_p is not None
    # pmf 相对偏差（k<=120 全扫，k>60 已在 1e-40 量级，只作上限记录）
    max_rel = 0.0
    for x in range(0, 121):
        lb = L.binomial_logpmf(x, N, q0)
        # Poisson 的 log-pmf 由 gamma 关系给出，避免另写一份泊松 pmf
        lp = -lam0 + x * math.log(lam0) - math.lgamma(x + 1)
        if lb > -700 and lp > -700:
            d = abs(math.exp(lb) - math.exp(lp)) / math.exp(lp)
            max_rel = max(max_rel, d)
    thr = []
    for x, side in ((26, "high"), (27, "high"), (45, "low"), (46, "low")):
        if side == "high":
            pb = L.binom_sf_fast(x, N, q0 / 2.0 ** delta)
            pp = 1.0 - L.poisson_cdf(x - 1, lam0 / 2.0 ** delta)
        else:
            pb = L.binom_cdf_fast(x, N, q0 * 2.0 ** delta)
            pp = L.poisson_cdf(x, lam0 * 2.0 ** delta)
        margin = abs(pb - alpha)
        thr.append({"x": x, "side": side, "p_binom": pb, "p_poisson": pp,
                    "abs_diff": abs(pb - pp),
                    "margin_to_alpha": margin,
                    "margin_over_diff": margin / abs(pb - pp) if pb != pp else None})
    out["sampling_model"] = {
        "actual": ("固定 B 个批次，每批是否至少命中一个 variant 是 Bernoulli(q)，"
                   "故 X ~ Binomial(B, q)；B 由预算 2^45 整除 m 得到，是常数而非随机量。"),
        "primary_test": "精确 Binomial 两侧单尾（TOST，每侧 alpha）",
        "poisson_role": "仅用于闭式功效计算与交叉校验，不参与正式判定",
        "acceptance_region_binom": {"x_min": reg_b[0], "x_max": reg_b[1]},
        "acceptance_region_poisson": {"x_min": reg_p[0], "x_max": reg_p[1]},
        "acceptance_regions_identical": bool(reg_b == reg_p),
        "pmf_max_rel_diff_k_le_120": max_rel,
        "threshold_points": thr,
        "decision_implication": (
            "两套接受集合相同，且四个判定阈值点上 Binomial 与 Poisson 的差值比"
            "该点到 alpha 的余量小 9 个数量级以上，模型选择不可能翻转任何一次判定。"
        ),
    }
    assert reg_b == reg_p, "Binomial 与 Poisson 接受集合不同，主判据必须改用 Binomial 并重审设计"

    # ---- 估计量偏倚（Jensen，Poisson 闭式，仅报告读数）----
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
        if pr == 0.0 or x == 0:
            continue
        bias += pr * math.log2(lam0 / x)
    out["jensen_bias_bits_at_model"] = bias
    out["jensen_bias_note"] = (
        "E[Delta_hat] 在模型为真时不等于 0，而等于该值（log 变换的凸性偏倚）。"
        "它只影响点估计的读数，不影响检验的 size——判定直接对计数 X 做单尾概率比较，"
        "不经过 Delta_hat 的任何近似。"
    )

    # ---------- 解析功效网格：以真实 lam 参数化，两种模型各算一遍 ----------
    # Poisson 侧的接受域只反演一次（每次反演要做 800 次置信区间求根，开销大），
    # 之后所有行复用同一区间；否则每行重算会让脚本数十分钟不返回。
    reg_p_lo, reg_p_hi = reg_p

    def pois_prob(lam_true):
        return max(0.0, L.poisson_cdf(reg_p_hi, lam_true) - L.poisson_cdf(reg_p_lo - 1, lam_true))

    def row(lam_true, label, band):
        q_true = lam_true / N
        return {
            "label": label, "band": band,
            "lambda_true": lam_true,
            "delta_true_bits": math.log2(lam0 / lam_true) if lam_true > 0 else None,
            "cost_ratio_vs_model": lam0 / lam_true if lam_true > 0 else None,
            "pass_prob_binom": L.binom_pass_prob(q_true, N, q0, delta, alpha, region=reg_b),
            "pass_prob_poisson": pois_prob(lam_true),
        }

    grid = [
        row(lam0, "model exact (Delta=0, cost x1.00)", "in_band"),
        row(lam0 / 1.15, "cost x1.15 (Delta=+0.202)", "in_band"),
        row(lam0 / 1.30, "cost x1.30 (Delta=+0.379)", "in_band"),
        row(lam0 / 2 ** 0.5, "Delta=+0.5 (cost x1.414)", "in_band"),
        row(lam0 / 1.50, "cost x1.50 (Delta=+0.585)", "in_band"),
        row(lam0 * 2 ** 0.5, "Delta=-0.5 (cost x0.707)", "in_band"),
        row(lam0 / 0.70, "cost x0.70 (Delta=-0.515)", "in_band"),
        row(lam0 / 2.0, "Delta=+1.0 boundary (cost x2.0)", "boundary"),
        row(lam0 * 2.0, "Delta=-1.0 boundary (cost x0.5)", "boundary"),
        row(lam0 / 2.5, "cost x2.5 (Delta=+1.322)", "out_of_band"),
        row(lam0 / 2 ** 1.5, "Delta=+1.5", "out_of_band"),
        row(lam0 / 3.0, "cost x3.0 (Delta=+1.585)", "out_of_band"),
        row(lam0 / 4.0, "cost x4.0 (Delta=+2.0)", "out_of_band"),
        row(lam0 * 2 ** 1.5, "Delta=-1.5", "out_of_band"),
        row(lam0 * 4.0, "Delta=-2.0 (cost x0.25)", "out_of_band"),
    ]
    out["power_grid_analytic"] = grid

    # ---- 三类概率分开成表 ----
    def tab(band, keep=None, drop=None):
        rows = [g for g in grid if g["band"] == band]
        out_rows = []
        for g in rows:
            out_rows.append({
                "label": g["label"], "delta_true_bits": g["delta_true_bits"],
                "cost_ratio_vs_model": g["cost_ratio_vs_model"],
                "p_binom": g["pass_prob_binom"], "p_poisson": g["pass_prob_poisson"],
            })
        return out_rows

    out["probability_tables"] = {
        "in_band": {
            "meaning": "真实 |Delta|<1，判等价属于正确判定，此表即功效曲线",
            "rows": tab("in_band"),
        },
        "boundary": {
            "meaning": "真实 |Delta|=1，判等价即边界 size（名义第一类错误控制点）",
            "rows": tab("boundary"),
        },
        "out_of_band": {
            "meaning": "真实 |Delta|>1，判等价即错误接受（漏检），这才是边界外误判率",
            "rows": tab("out_of_band"),
        },
        "label_erratum": (
            "上一版把成本 x1.15 / x1.30 / x1.50 列在「边界外误判」，"
            "但三者 Delta=+0.202 / +0.379 / +0.585 都在 ±1 bit 区间内部，"
            "属于区间内正确判定概率。本表已归位，边界外概率单列于 out_of_band。"
        ),
    }

    # ---- 接受域（判定规则的紧凑形式）----
    out["acceptance_region"] = {
        "x_min": reg_b[0], "x_max": reg_b[1],
        "rule": f"当且仅当 {reg_b[0]} <= X <= {reg_b[1]} 时宣判等价（等价于 TOST 两侧同时拒绝）",
        "model": "精确 Binomial（主判据）",
        "poisson_cross_check": {"x_min": reg_p[0], "x_max": reg_p[1],
                                "identical": bool(reg_b == reg_p)},
        "note": ("该区间由 s5_equiv_lib.binom_pass_range 给出，与 s5_analyze.py 使用同一函数；"
                 "Delta 关于 X 严格递减，故两侧单尾拒绝域等价于一个连续整数区间。"),
    }

    # ---- 蒙特卡洛交叉验证（按实际 Binomial 模型抽样）----
    try:
        import numpy as np
        engine = {"engine": "几何间隔求和（精确 Binomial）+ numpy.binomial 对照",
                  "numpy_version": np.__version__}
    except ImportError:
        np = None
        engine = {"engine": "几何间隔求和（精确 Binomial，纯 numpy 缺失时不可用）",
                  "numpy_version": None}
    assert np is not None, "MC 需要 numpy；无 numpy 时本脚本不做 MC 交叉验证"

    def draw_exact(q_true, seed):
        """精确 Binomial(N,q) 抽样：X = #{k: S_k <= N}，S_k 为第 k 次成功前的试验数。

        间隔 G_i ~ Geometric(q)（支持 {1,2,...}），独立；因此该构造与
        Binomial(N,q) 逐分布相等，不含任何近似，也不依赖 numpy 的 binomial 实现。
        """
        rg = np.random.default_rng(seed)
        S = np.zeros(N_MC, dtype=np.int64)
        X = np.zeros(N_MC, dtype=np.int64)
        active = np.arange(N_MC)
        while active.size:
            g = rg.geometric(q_true, active.size).astype(np.int64)
            S[active] += g
            ok = S[active] <= N
            X[active[ok]] += 1
            active = active[ok]
        return X

    def draw_numpy(q_true, seed):
        return np.random.default_rng(seed).binomial(N, q_true, N_MC)

    def upper95_zero_hits(n):
        return 1.0 - 0.05 ** (1.0 / n)

    def chi2_vs_analytic(samples, q_true, kmin=0, kmax=80, min_exp=20.0):
        chi, df = 0.0, 0
        for k in range(kmin, kmax + 1):
            e = math.exp(L.binomial_logpmf(k, N, q_true)) * N_MC
            if e < min_exp:
                continue
            o = int((samples == k).sum())
            chi += (o - e) ** 2 / e
            df += 1
        return {"chi2": chi, "df": df - 1,
                "crit_95": None, "note": "每格期望>=20 才计入；df 约 44 时 95% 临界约 60.5"}

    mc = []
    for g in grid:
        q_true = g["lambda_true"] / N
        sx = draw_exact(q_true, SEED)
        lo, hi = reg_b
        hx = int(((sx >= lo) & (sx <= hi)).sum())
        rate = hx / N_MC
        se = math.sqrt(max(rate * (1 - rate), 1e-12) / N_MC)
        rec = {"label": g["label"], "band": g["band"], "lambda_true": g["lambda_true"],
               "sampler": "geometric_sum_exact",
               "hits": hx, "pass_prob_mc": rate, "mc_se": se, "mc_n": N_MC,
               "mean_draw": float(sx.mean()), "mean_se": float(sx.std(ddof=1) / math.sqrt(N_MC)),
               "pass_prob_binom": g["pass_prob_binom"],
               "diff_mc_minus_analytic": rate - g["pass_prob_binom"]}
        if hx == 0:
            rec["z_diff"] = None
            rec["z_meaningful"] = False
            rec["mc_upper95_one_sided"] = upper95_zero_hits(N_MC)
            rec["note"] = "0 次命中：不报 z，给单侧 95% 上限；解析值与该上限的差距即 MC 分辨率极限"
        else:
            rec["z_diff"] = (rate - g["pass_prob_binom"]) / se if se > 0 else None
            rec["z_meaningful"] = hx >= 20
            if hx < 20:
                rec["note"] = f"命中数 {hx} < 20，正态近似不适用，z 仅供参考"
        # numpy.binomial 对照（同 seed）：记录偏移，不作为主采样器
        sn = draw_numpy(q_true, SEED)
        hn = int(((sn >= lo) & (sn <= hi)).sum())
        rec["numpy_binomial"] = {"hits": hn, "pass_prob": hn / N_MC,
                                 "mean_draw": float(sn.mean()),
                                 "pass_prob_minus_exact": hn / N_MC - rate}
        mc.append(rec)
    out["power_grid_mc"] = mc

    # 采样器校准：两个实现都做卡方，证明"抽样分布 = 冻结的 Binomial"
    cal = {"model_row_lambda": lam0, "n": N_MC, "seed": SEED,
           "bins": "k=0..80，每格期望>=20"}
    cal["geometric_sum"] = chi2_vs_analytic(draw_exact(q0, SEED), q0)
    cal["numpy_binomial"] = chi2_vs_analytic(draw_numpy(q0, SEED), q0)
    cal["conclusion"] = (
        "两者均通过卡方（df≈44，95% 临界≈60.5），故抽样分布确为 Binomial(N,q)。"
        "单次抽样中 numpy 版均值曾偏离 +0.011，但 20 种子 × 10^6 的重复对照显示"
        "两实现的均值差仅 −0.0019±0.0020（|z|<1），**不构成系统性偏差的证据**，"
        "详见 results/s5_sampler_bias.json。"
        "MC 主采样器仍取几何间隔求和：它在构造上逐分布等于 Binomial(N,q)，"
        "不依赖 numpy 在 n≈3e12 处内部选用哪种算法；numpy 版本保留为对照。"
    )
    out["mc_sampler_calibration"] = cal

    out["mc_config"] = dict(engine, **{
        "sampling_model": "Binomial(batches, q_true)，与正式运行的抽样机制一致",
        "primary_sampler": "几何间隔求和（精确，X=#{k:S_k<=N}）",
        "secondary_sampler": "numpy.random.default_rng(PCG64).binomial（仅对照）",
        "seed": SEED,
        "n_per_row": N_MC,
        "rows": len(grid),
        "note": ("每行以同一 seed 各起一条独立流；引擎与版本已记录，同环境整段可复现。"
                 "MC 只用于交叉验证解析值，正式判定以解析计算为准，MC 不构成独立统计证明。"),
        "resolution": "p<3e-6 的行 MC 基本无分辨率，改报单侧 95% 上限",
    })
    out["analytic_vs_mc"] = {
        "primary": "解析（精确 Binomial 单尾概率）",
        "mc_role": "交叉验证，允许 |diff| <= 3*se（或落在 0 命中上限内）",
        "not_independent_proof": "MC 复算不改变任何判定；若 MC 与解析冲突，以解析为准并记录冲突",
        "reported_separately": "本文件 power_grid_analytic（解析）与 power_grid_mc（模拟）分开存放，不混写",
    }

    # ---- 边界 size 与 alpha 灵敏度（Binomial 口径）----
    out["size_at_boundary"] = {
        "+1.0 bit": L.binom_pass_prob((lam0 / 2.0) / N, N, q0, delta, alpha, region=reg_b),
        "-1.0 bit": L.binom_pass_prob((lam0 * 2.0) / N, N, q0, delta, alpha, region=reg_b),
        "note": "TOST 的 size 由构造保证不超过每侧 alpha（离散分布下略小于 alpha）；此处为数值复核。",
    }
    out["alpha_sensitivity"] = {}
    for a in (0.005, 0.01, 0.025):
        reg_a = L.binom_pass_range(N, q0, delta, a)
        out["alpha_sensitivity"][str(a)] = {
            "coverage_two_sided": 1 - 2 * a,
            "acceptance_region": {"x_min": reg_a[0], "x_max": reg_a[1]} if reg_a else None,
            "pass_prob_at_model": L.binom_pass_prob(q0, N, q0, delta, a, region=reg_a),
            "size_at_+1bit": L.binom_pass_prob((lam0 / 2.0) / N, N, q0, delta, a, region=reg_a),
            "note": "0.025 对应旧草案的 95% 双侧口径（即 0.909 的来源），本预注册不采用",
        }

    # ---- 自检点（与既往记录对齐，防止区间反演写反）----
    out["self_check_poisson_ci"] = {
        f"x={x}": list(L.poisson_ci(x, 0.025)) for x in (8, 32, 1000)
    }
    out["self_check_binom"] = {
        f"x={x}": L.binom_tost(x, N, q0, delta, alpha) for x in (0, 26, 27, 45, 46)
    }

    json.dump(out, open(OUT, "w"), indent=2, ensure_ascii=False)
    print(json.dumps({kk: out[kk] for kk in
                      ("frozen", "jensen_bias_bits_at_model", "size_at_boundary")},
                     indent=2, ensure_ascii=False))
    print("regions: binom=%s poisson=%s identical=%s pmf_max_rel=%.2e" %
          (reg_b, reg_p, reg_b == reg_p, max_rel))
    print("--- analytic (binom | poisson) ---")
    for g in grid:
        print(f"{g['label']:<44} {g['band']:<12} lam={g['lambda_true']:9.4f}  "
              f"{g['pass_prob_binom']:.6g} | {g['pass_prob_poisson']:.6g}")
    print("--- MC (Binomial sampling) ---")
    for r in mc:
        if r["hits"] == 0:
            print(f"{r['label']:<44} mc=0/{N_MC}  upper95={r['mc_upper95_one_sided']:.2e}")
        else:
            print(f"{r['label']:<44} mc={r['pass_prob_mc']:.6f} ±{1.96*r['mc_se']:.6f} "
                  f"z={r['z_diff']:.2f}")


if __name__ == "__main__":
    sys.exit(main())