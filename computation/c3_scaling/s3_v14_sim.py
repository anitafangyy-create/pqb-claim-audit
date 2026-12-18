#!/usr/bin/env python3
# s3_v14_sim.py — PQB C3 S3 v1.4 (R20-R22) 预注册前的功效/误判模拟
# 目的：在冻结判据之前，用预先指定的 Monte Carlo 证明
#   R20: 均值口径 ±20% 容差在真模型下的验收概率 ≈ 95%
#   R21: 三阶段离散 KS + Bonferroni(0.05/3) 的族错误率 ≈ 5%
#   R22: S3-B 每桶预算 2.25× 后，对"单桶 30% 偏移"的检出功效 ≥ 0.80
# 并给出四条判据"联合通过概率"（真模型下），供纸上写清 α 结构。
import json
import numpy as np

K = [16, 24, 32]
M = [6, 12, 4]
N_CHAIN = 100
N_BUCKET = 8
BASE_BUDGET_HASHES = 100 * (1 << 24)          # v1.2/v1.3 口径：每桶 100*2^24 哈希
SEED_R20 = 2026120201
SEED_R21 = 2026120202
SEED_R22 = 2026120203
SEED_JOINT = 2026120204

def q_m(k, m):
    return 1.0 - (1.0 - 2.0**-k)**m

Q = [q_m(K[i], M[i]) for i in range(3)]
P = [2.0**-K[i] for i in range(3)]

def variant_pmf(m, p):
    """批次已命中条件下，命中变体序号 V 的概率 P(V=j | hit) = p(1-p)^j / (1-(1-p)^m)"""
    j = np.arange(m)
    w = p * (1.0 - p)**j
    return w / w.sum()

def e_variant(m, p):
    v = variant_pmf(m, p)
    return float((np.arange(m) + 1) @ v)

E_T = [M[i] / Q[i] + e_variant(M[i], P[i]) for i in range(3)]
THEORY_TOTAL = float(sum(E_T))

def sim_costs(rng, n=N_CHAIN):
    """每链每阶段成本 = m*B + V + 1，B~Geom(q_m)，V~条件变体分布（与实际 kernel 口径一致）"""
    out = []
    for i in range(3):
        B = rng.geometric(Q[i], size=n).astype(np.float64)
        u = rng.random(n)
        cdf = np.cumsum(variant_pmf(M[i], P[i]))
        V = np.searchsorted(cdf, u, side="right")            # 0..m-1
        out.append(M[i] * B + V + 1)
    return out

def dks_vec(x, q):
    """向量化双侧离散 KS 统计量；x: (B, n)"""
    n = x.shape[1]
    s = np.sort(x, axis=1)
    Fth = 1.0 - (1.0 - q)**s
    Femp = (np.arange(1, n+1) / n)[None, :]
    d1 = np.abs(Femp - Fth)
    d2 = np.abs(np.concatenate([np.zeros((1, 1)), Femp[:, :-1]], axis=1) - Fth)
    return np.maximum(d1, d2).max(axis=1)

def main():
    res = {}

    # ---------------- R20：均值口径可加性 ----------------
    rng = np.random.default_rng(SEED_R20)
    R = 20000
    rel = np.zeros(R)
    for r in range(R):
        c = sim_costs(rng)
        tot = (c[0] + c[1] + c[2])
        rel[r] = (tot.mean() - THEORY_TOTAL) / THEORY_TOTAL
    tol_scan = [0.10, 0.15, 0.20, 0.25, 0.30]
    r20 = {"theory_total_hashes": THEORY_TOTAL,
           "per_stage_theory": E_T,
           "mc_reps": R, "seed": SEED_R20,
           "sd_of_mean_total_rel": float(rel.std()),
           "pass_prob_by_tolerance": {("%.0f%%" % (t*100)): float((np.abs(rel) <= t).mean()) for t in tol_scan},
           "chosen_tolerance": 0.20,
           "pass_prob_at_chosen": float((np.abs(rel) <= 0.20).mean())}
    # 对真实偏差的检出：阶段3 成本整体膨胀 delta（等价于真实命中率变低）
    def pass_prob_under_bias(delta, reps=5000):
        rr = np.random.default_rng(SEED_R20 + 7)
        cnt = 0
        for _ in range(reps):
            c = sim_costs(rr)
            c[2] = c[2] * (1.0 + delta)
            tot = (c[0] + c[1] + c[2]).mean()
            if abs(tot - THEORY_TOTAL) / THEORY_TOTAL <= 0.20:
                cnt += 1
        return cnt / reps
    r20["power_vs_stage3_inflation"] = {("%.0f%%" % (d*100)): pass_prob_under_bias(d) for d in (0.10, 0.20, 0.30)}
    res["R20"] = r20

    # ---------------- R21：三阶段离散 KS + Bonferroni ----------------
    rng = np.random.default_rng(SEED_R21)
    AN = 20000
    nullD = [dks_vec(rng.geometric(Q[i], size=(AN, N_CHAIN)).astype(np.float64), Q[i]) for i in range(3)]
    # 预注册阈值：单阶段 α=0.05/3 = 0.016667 的 D 分位
    dcrit = {("stage%d" % (i+1)): float(np.quantile(nullD[i], 1 - 0.05/3)) for i in range(3)}
    dcrit05 = {("stage%d" % (i+1)): float(np.quantile(nullD[i], 0.95)) for i in range(3)}
    EXP = 2000
    any_bonf = any_unc = 0
    rho_null = np.zeros(20000)
    xs = rng.random((20000, N_CHAIN)); ys = rng.random((20000, N_CHAIN))
    def rank(a):
        return np.argsort(np.argsort(a)).astype(float)
    for k_ in range(20000):
        rho_null[k_] = np.corrcoef(rank(xs[k_]), rank(ys[k_]))[0, 1]
    rho_crit = float(np.quantile(np.abs(rho_null), 1 - 0.05/3))
    for _ in range(EXP):
        B3 = [rng.geometric(Q[i], size=N_CHAIN).astype(np.float64) for i in range(3)]
        D = [float(dks_vec(B3[i][None, :], Q[i])[0]) for i in range(3)]
        p = [float((nullD[i] >= D[i]).mean()) for i in range(3)]
        if any(pi < 0.05/3 for pi in p): any_bonf += 1
        if any(pi < 0.05 for pi in p): any_unc += 1
    res["R21"] = {"nullD_reps": AN, "seed": SEED_R21, "experiments": EXP,
                  "D_crit_bonferroni": dcrit, "D_crit_uncorrected": dcrit05,
                  "fwer_bonferroni": any_bonf/EXP, "fwer_uncorrected": any_unc/EXP,
                  "fwer_nominal": 0.05, "alpha_per_stage": 0.05/3,
                  "spearman_abs_rho_crit_bonferroni": rho_crit}

    # ---------------- R22：S3-B 预算 2.25× ----------------
    rng = np.random.default_rng(SEED_R22)
    def s3b_power(factor, effect=1.30, reps=10000):
        E = 100.0 * factor
        thr = float(np.quantile(np.random.default_rng(SEED_R22).chisquare(7, 500000), 0.95))
        stat_null = np.zeros(reps); stat_alt = np.zeros(reps)
        for r in range(reps):
            o = rng.poisson(E, size=N_BUCKET).astype(float)
            est = o.mean(); stat_null[r] = ((o - est)**2/est).sum()
            oa = o.copy(); oa[0] = float(rng.poisson(effect*E))
            esta = oa.mean(); stat_alt[r] = ((oa - esta)**2/esta).sum()
        return {"budget_factor": factor, "expected_hits_per_bucket": E,
                "stat_null_mean": float(stat_null.mean()),
                "false_positive_rate": float((stat_null > thr).mean()),
                "power_single_bucket_30pct": float((stat_alt > thr).mean()),
                "threshold_chi2_df7_alpha05": thr}
    res["R22"] = {"mc_reps": 10000, "seed": SEED_R22,
                  "factor_1_00": s3b_power(1.00), "factor_2_25": s3b_power(2.25),
                  "hypothesis": "单桶 hits 上偏 30%（双侧检验，方向不预设，omnibus chi2 df=7）",
                  "multiplicity": "S3-B 为单一 omnibus 检验，8 桶之间不做多重比较；整体 S3 判定按 §联合通过概率 报告"}

    # ---------------- 四条判据联合通过概率（真模型，R20/R21 部分联合模拟） ----------------
    rng = np.random.default_rng(SEED_JOINT)
    J = 2000
    ok_all = 0
    for _ in range(J):
        c = sim_costs(rng)
        B3 = [rng.geometric(Q[i], size=N_CHAIN).astype(np.float64) for i in range(3)]
        # ① KS + Bonferroni（批次口径）
        D = [float(dks_vec(B3[i][None, :], Q[i])[0]) for i in range(3)]
        if any(D[i] > dcrit["stage%d" % (i+1)] for i in range(3)): continue
        # ② Spearman（秩相关，Bonferroni 临界 |rho|）
        def rankv(a): return np.argsort(np.argsort(a)).astype(float)
        rho = [np.corrcoef(rankv(B3[0]), rankv(B3[1]))[0,1],
               np.corrcoef(rankv(B3[0]), rankv(B3[2]))[0,1],
               np.corrcoef(rankv(B3[1]), rankv(B3[2]))[0,1]]
        if any(abs(r) > rho_crit for r in rho): continue
        # ③ 均值口径 ±20%
        tot = (c[0] + c[1] + c[2]).mean()
        if abs(tot - THEORY_TOTAL)/THEORY_TOTAL > 0.20: continue
        ok_all += 1
    p_joint_123 = ok_all / J
    res["joint"] = {"experiments": J, "seed": SEED_JOINT,
                    "pass_prob_criteria_1_2_3_joint": p_joint_123,
                    "pass_prob_criterion_4": 1.0 - res["R22"]["factor_2_25"]["false_positive_rate"],
                    "overall_pass_prob_true_model_estimate": p_joint_123 * (1.0 - res["R22"]["factor_2_25"]["false_positive_rate"]),
                    "note": "四条判据各自 α=0.05 层面的控制导致真模型下整轮 S3 通过概率显著低于 95%，须在论文中明确写明"}

    print(json.dumps(res, indent=1, ensure_ascii=False))

if __name__ == "__main__":
    main()
