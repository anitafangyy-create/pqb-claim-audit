#!/usr/bin/env python3
"""S5 预注册阶段的样本量与判据分析（不执行 S5，不产生任何 S5 实验数据）。

输出 results/s5_power_sim.json

两个候选研究目标：
  (E) 等价检验：H0: |log2(lambda/lambda0)| >= delta，当精确 95% CI(lambda) 完全落在
      [lambda0/2^delta, lambda0*2^delta] 内判 PASS。必须同时报告"模型为真时的通过率"
      与"边界处的第一类错误"。
  (C) 相容性检验（沿用 S2b 先例）：预先声明中心接受区间，观测计数落在区间内即判"相容"，
      并报精确双侧 p 值。只能写"相容"，不能写"精度保证"。

偏倚分析用确定性方法：E[log2 X] 对 Poisson(lambda) 精确求和，不依赖蒙特卡洛。
"""
import json, math

K_S5 = 40
M = 12
Q = M / 2.0 ** K_S5
THR_V13 = 5.8972e9
THR_MEAS = 6.229e9
LAM = {43: 8.0, 44: 16.0, 45: 32.0, 46: 64.0}


def pois_pmf(k, lam):
    return math.exp(-lam + k * math.log(lam) - math.lgamma(k + 1))


def pois_cdf(k, lam):
    return sum(pois_pmf(i, lam) for i in range(k + 1))


def ci_exact(x, alpha=0.05):
    """Garwood 精确区间（两个尾概率关于 lambda 单调递减，向外括区后二分）。"""
    a = alpha / 2.0

    def solve(target, k):
        lo, hi = 0.0, 1.0
        while pois_cdf(k, hi) > target:
            hi *= 2.0
            if hi > 1e12:
                raise RuntimeError("ci_exact bracketing failed")
        for _ in range(80):
            mid = (lo + hi) / 2.0
            if pois_cdf(k, mid) > target:
                lo = mid
            else:
                hi = mid
        return (lo + hi) / 2.0

    lower = 0.0 if x == 0 else solve(1.0 - a, x - 1)
    upper = solve(a, x)
    return lower, upper


def p_equiv(lam_true, lam0, delta, xmax=600):
    """P(95% CI 完全落在 [lam0/2^delta, lam0*2^delta] | lam_true)。"""
    lo_t, hi_t = lam0 / 2.0 ** delta, lam0 * 2.0 ** delta
    tot = 0.0
    for x in range(xmax):
        p = pois_pmf(x, lam_true)
        if p < 1e-15:
            continue
        lo, hi = ci_exact(x)
        if lo >= lo_t and hi <= hi_t:
            tot += p
    return tot


def central_region(lam0, level=0.95):
    """lambda0 下覆盖率达到 level 的最短中心区间 [lo,hi]。"""
    pmf = [pois_pmf(x, lam0) for x in range(0, 600)]
    best = None
    for lo in range(0, 300):
        acc = 0.0
        for hi in range(lo, 400):
            acc += pmf[hi]
            if acc >= level:
                w = hi - lo
                if best is None or w < best[1] - best[0]:
                    best = (lo, hi, acc)
                break
    return best


def size_poisson(lo, hi, lam):
    return sum(pois_pmf(x, lam) for x in range(lo, hi + 1))


def wls(pts):
    s0 = sum(w for _, _, w in pts)
    kb = sum(w * k for k, _, w in pts) / s0
    yb = sum(w * y for _, y, w in pts) / s0
    sxx = sum(w * (k - kb) ** 2 for k, _, w in pts)
    b = sum(w * (k - kb) * (y - yb) for k, y, w in pts) / sxx
    return b, 1.0 / math.sqrt(sxx), sxx, kb


def main():
    ln2 = math.log(2.0)
    S4_K = [8, 16, 24, 32]
    S4_B = [22654, 5112844, 1403331649, 138817042588]
    S4_H = [1000, 1000, 1000, 400]

    out = {
        "experiment": "S5 sample-size and criteria analysis (pre-registration only)",
        "k": K_S5, "m": M, "q_per_batch": Q,
        "method_note": "功效数值由泊松精确区间反演求和得到，非蒙特卡洛，无 MC 误差",
    }

    bo = {}
    for bits, lam0 in LAM.items():
        n_hash = 2.0 ** bits
        n_batch = n_hash / M
        assert abs(n_batch * Q - lam0) < 1e-9
        lo, hi = ci_exact(int(lam0))
        bo[str(bits)] = {
            "hash_budget": int(n_hash), "batches": int(n_batch), "lambda0": lam0,
            "expected_sd_log2_cost": 1.0 / math.sqrt(lam0 * ln2 ** 2),
            "typ_ci95": [lo, hi],
            "typ_ratio": [lo / lam0, hi / lam0],
            "typ_log2_bounds": [math.log2(lo / lam0), math.log2(hi / lam0)],
            "runtime_s_at_5.8972ghs": n_hash / THR_V13,
            "runtime_s_at_6.229ghs": n_hash / THR_MEAS,
        }
    out["budget_options"] = bo

    delta_grid = [x / 100 for x in range(30, 171, 5)]
    eq = {}
    for bits in (43, 44, 45):
        lam0 = LAM[bits]
        rows = []
        for d in delta_grid:
            rows.append({
                "delta_bits": round(d, 2),
                "pass_prob_at_exact_model": p_equiv(lam0, lam0, d),
                "type_I_at_lower_boundary": p_equiv(lam0 / 2 ** d, lam0, d),
                "power_cost_x1.15": p_equiv(lam0 / 1.15, lam0, d),
                "power_cost_x1.3": p_equiv(lam0 / 1.3, lam0, d),
                "power_cost_x1.5": p_equiv(lam0 / 1.5, lam0, d),
                "power_cost_x2": p_equiv(lam0 / 2.0, lam0, d),
            })
        eq[str(bits)] = rows
    out["s5a_equivalence_grid"] = eq

    rec = {}
    for bits in (43, 44, 45):
        lam0 = LAM[bits]
        ok = [d for d in delta_grid if p_equiv(lam0, lam0, d) >= 0.90]
        rec[str(bits)] = {
            "min_delta_with_pass_prob_ge_0.90": (min(ok) if ok else None),
            "note": "该 delta 是模型为真时能以 90% 概率宣称等价的最紧裕度；更紧则即便模型正确也无法通过",
        }
    out["s5a_demonstrable_margin"] = rec

    comp = {}
    for bits in (43, 44):
        lam0 = LAM[bits]
        lo, hi, cov = central_region(lam0, 0.95)
        comp[str(bits)] = {
            "lambda0": lam0, "region": [lo, hi], "coverage_at_model": cov,
            "pass_prob_at_exact_model": cov,
            "power_cost_x1.3": size_poisson(lo, hi, lam0 / 1.3),
            "power_cost_x1.5": size_poisson(lo, hi, lam0 / 1.5),
            "power_cost_x2": size_poisson(lo, hi, lam0 / 2.0),
            "power_cost_x0.7": size_poisson(lo, hi, lam0 / 0.7),
            "note": "只能声称与模型相容，不能声称精度；须报精确双侧 p 值",
        }
    out["s5a_compatibility_option"] = comp

    bias = {}
    for bits in (43, 44, 45):
        lam = LAM[bits]
        e_log = sum(pois_pmf(x, lam) * math.log2(x) for x in range(1, 4000))
        med = next(x for x in range(0, 4000) if pois_cdf(x, lam) >= 0.5)
        bias[str(bits)] = {
            "lambda0": lam,
            "E_log2_X": e_log,
            "bias_bits": e_log - math.log2(lam),
            "median_X": med,
            "median_equals_lambda0": med == lam,
        }
    out["s5b_small_lambda_bias"] = bias

    slope = {}
    for bits in (43, 44, 45):
        lam5 = LAM[bits]
        pts = [(k, math.log2(M * B / H), H * ln2 ** 2) for k, B, H in zip(S4_K, S4_B, S4_H)]
        pts.append((K_S5, math.log2(M * (lam5 / Q)) - bias[str(bits)]["E_log2_X"], lam5 * ln2 ** 2))
        b, se, sxx, kb = wls(pts)
        w5 = lam5 * ln2 ** 2
        s0 = sum(w for _, _, w in pts)
        slope[str(bits)] = {
            "slope_of_expected_y": b,
            "bias_in_slope_vs_1": b - 1.0,
            "slope_se": se,
            "s5_weight_share": w5 / s0,
            "s5_leverage_share": w5 * (K_S5 - kb) ** 2 / sxx,
            "can_be_a_gate": False,
            "note": "S5 权重占 0.2%-0.9%、杠杆 1.8%-6.6%，且小 lambda 的 log 偏倚不可忽略；仅作描述性第五点，不改动 S4 Gate B",
        }
    out["s5b_descriptive_fit"] = slope

    with open("results/s5_power_sim.json", "w") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)

    print("预算 | lambda0 | 典型 95% CI (log2, bit) | 运行 @6.229GH/s")
    for bits in ("43", "44", "45", "46"):
        r = bo[bits]
        print(f"  2^{bits} | {r['lambda0']:>4.0f} | [{r['typ_log2_bounds'][0]:+.2f}, {r['typ_log2_bounds'][1]:+.2f}] "
              f"| {r['runtime_s_at_6.229ghs']/60:5.1f} min")
    print()
    print("可证明的最紧等价裕度（模型真时通过率 >= 0.90）")
    for bits, r in rec.items():
        print(f"  2^{bits}: delta = {r['min_delta_with_pass_prob_ge_0.90']}")
    print()
    print("相容性区间")
    for bits, r in comp.items():
        print(f"  2^{bits}: region={r['region']} cov={r['coverage_at_model']:.3f} "
              f"power@1.5x={r['power_cost_x1.5']:.3f} power@2x={r['power_cost_x2']:.3f}")
    print()
    print("小 lambda 偏倚 / 描述性五点拟合")
    for bits in ("43", "44", "45"):
        print(f"  2^{bits}: bias={bias[bits]['bias_bits']:+.4f} bit, "
              f"fit slope={slope[bits]['slope_of_expected_y']:.6f}, "
              f"leverage={slope[bits]['s5_leverage_share']:.4f}")


if __name__ == "__main__":
    main()
