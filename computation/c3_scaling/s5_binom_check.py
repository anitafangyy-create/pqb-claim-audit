#!/usr/bin/env python3
"""s5_binom_check.py — 抽样分布核查：精确 Binomial 与 Poisson 近似的对照

背景：正式运行固定 B 个批次，每批"至少命中一个 variant"是 Bernoulli(q)，
故 X ~ Binomial(B, q) 是精确分布，Poisson(λ=Bq) 只是近似。
本脚本回答两件事：
  1. 两套模型给出的等价接受集合是否相同；
  2. 若相同，差距离判定阈值有多远（决定能否安全地只报告一套）。

同时对若干 λ_true 比较两套模型下的通过概率，确认功效数字不因模型选择而变。

用法: python3 s5_binom_check.py
输出: results/s5_binom_vs_poisson.json
"""
import json
import math
import sys

import s5_equiv_lib as L

PARAMS = "s1_s5_params_v1.3.json"
OUT = "results/s5_binom_vs_poisson.json"
DELTA, ALPHA = 1.0, 0.01


def main():
    P = json.load(open(PARAMS))
    k, m = P["s5"]["k"], P["s5"]["m"]
    B = (2 ** 45) // m
    q0 = L.q_m(k, m)
    lam0 = B * q0

    out = {
        "question": "正式抽样分布是 Binomial 还是 Poisson 近似？两者接受集合是否相同？",
        "mechanism": {
            "batches_B": B, "q_single_batch": q0,
            "x_definition": "固定 B 个批次中，至少命中一个 variant 的批次数",
            "exact_distribution": "X ~ Binomial(B, q)",
            "poisson_model": f"X ~ Poisson(lam), lam = B*q = {lam0:.12f}",
            "why_poisson_was_used": "B 极大、q 极小，Poisson 是经典近似；但近似不等于精确，须核验",
        },
    }

    # ---- 1. pmf 相对偏差 ----
    worst = {"k": None, "rel": 0.0}
    rows = []
    for x in range(0, 121):
        pb = math.exp(L.binomial_logpmf(x, B, q0))
        pp = math.exp(-lam0 + x * math.log(lam0) - math.lgamma(x + 1))
        rel = abs(pb - pp) / pp if pp > 0 else 0.0
        rows.append({"k": x, "p_binom": pb, "p_poisson": pp, "rel_diff": rel})
        if rel > worst["rel"]:
            worst = {"k": x, "rel": rel}
    out["pmf_comparison"] = {
        "k_range": [0, 120],
        "max_rel_diff": worst["rel"], "max_at_k": worst["k"],
        "note": "相对偏差量级 ~1e-11，来自 O(lam^2/B) 的有限批次修正",
    }

    # ---- 2. 判定阈值处的尾概率（四个关键点）----
    crit = []
    checks = [
        ("P(X>=27 | q0/2)  < alpha  -> 上侧拒绝成立", "ge", 27, q0 / 2, True),
        ("P(X>=26 | q0/2) >= alpha  -> 上侧拒绝不成立", "ge", 26, q0 / 2, False),
        ("P(X<=45 | 2q0)  < alpha  -> 下侧拒绝成立", "le", 45, q0 * 2, True),
        ("P(X<=46 | 2q0) >= alpha  -> 下侧拒绝不成立", "le", 46, q0 * 2, False),
    ]
    for label, kind, x, q, want_pass in checks:
        lam = B * q
        if kind == "ge":
            pb = L.binomial_sf(x, B, q)
            pp = 1.0 - L.poisson_cdf(x - 1, lam)
        else:
            pb = L.binomial_cdf(x, B, q)
            pp = L.poisson_cdf(x, lam)
        crit.append({
            "test": label, "x": x, "lambda": lam,
            "p_binom": pb, "p_poisson": pp,
            "abs_diff": abs(pb - pp),
            "alpha": ALPHA,
            "distance_to_alpha": abs(pb - ALPHA),
            "margin_in_units_of_diff": (abs(pb - ALPHA) / abs(pb - pp)) if pb != pp else float("inf"),
            "decision_binom": (pb < ALPHA) == want_pass,
            "decision_poisson": (pp < ALPHA) == want_pass,
        })
    out["threshold_checks"] = crit

    # ---- 3. 接受集合 ----
    rb = L.binom_pass_range(B, q0, DELTA, ALPHA)
    rp = L.pass_range(lam0, DELTA, ALPHA)
    out["acceptance_sets"] = {
        "binomial": rb, "poisson": rp, "identical": rb == rp,
        "verdict": ("两套模型接受集合完全相同，可只报告一套" if rb == rp
                    else "两套模型接受集合不同，必须使用精确 Binomial 作为主判据"),
    }

    # ---- 4. 通过概率对照（Binomial vs Poisson）----
    pw = []
    for lab, lam_true in [("model Delta=0", lam0),
                          ("cost x1.5 (Delta=+0.585)", 32 / 1.5),
                          ("boundary Delta=+1 (cost x2)", 16.0),
                          ("out-of-band Delta=+1.5", 32 / 2 ** 1.5),
                          ("out-of-band Delta=+2 (cost x4)", 8.0),
                          ("boundary Delta=-1 (cost x0.5)", 64.0)]:
        qt = q0 * lam_true / lam0
        pb = L.binom_pass_prob(qt, B, q0, DELTA, ALPHA, region=rb)
        pp = L.pass_prob(lam_true, lam0, DELTA, ALPHA)
        pw.append({"label": lab, "lambda_true": lam_true,
                   "pass_binom": pb, "pass_poisson": pp, "abs_diff": abs(pb - pp)})
    out["power_comparison"] = pw

    # ---- 5. 结论 ----
    max_rel = out["pmf_comparison"]["max_rel_diff"]
    min_margin = min(c["margin_in_units_of_diff"] for c in crit)
    out["conclusion"] = {
        "exact_model": "Binomial(B, q)",
        "poisson_status": "近似，仅用于闭式表达与快速计算",
        "acceptance_identical": rb == rp,
        "max_pmf_rel_diff": max_rel,
        "min_threshold_margin_in_diff_units": min_margin,
        "can_decision_flip": not (rb == rp),
        "statement": (
            f"Binomial 与 Poisson 的 pmf 相对偏差最大 {max_rel:.2e}；"
            f"四个判定阈值点中，离 alpha 最近的余量是偏差的 {min_margin:.0f} 倍，"
            "因此模型选择不可能翻转任何判定。正式判据采用精确 Binomial，"
            "Poisson 仅作闭式对照与解析功效计算。"
            if rb == rp else
            "接受集合不一致，必须以精确 Binomial 为主判据。"
        ),
    }

    json.dump(out, open(OUT, "w"), indent=2, ensure_ascii=False)
    print(json.dumps(out["acceptance_sets"], indent=2, ensure_ascii=False))
    print("max pmf rel diff", f"{max_rel:.3e}", "at k =", worst["k"])
    for c in crit:
        print(f"  {c['test']:<46} binom={c['p_binom']:.6e} pois={c['p_poisson']:.6e} "
              f"margin/diff={c['margin_in_units_of_diff']:.3g}")
    for r in pw:
        print(f"  {r['label']:<34} binom={r['pass_binom']:.6g} pois={r['pass_poisson']:.6g}")
    return 0


if __name__ == "__main__":
    sys.exit(main())