#!/usr/bin/env python3
# s3_v14_analyze.py — PQB C3 S3 v1.4 冻结分析（R20 均值口径可加性 / R21 离散KS+Bonferroni / R22 扩样 χ²）
# 用法：python s3_v14_analyze.py [results/s3a_v14_raw.jsonl] [results/s3b_v14_raw.jsonl]
# 判定口径全部来自 s3_v14_prereg.json；本脚本只做计算，不含任何自适应选择。
import json, sys
import numpy as np

A_PATH = sys.argv[1] if len(sys.argv) > 1 else "results/s3a_v14_raw.jsonl"
B_PATH = sys.argv[2] if len(sys.argv) > 2 else "results/s3b_v14_raw.jsonl"

K = [16, 24, 32]; M = [6, 12, 4]
Q = [1.0 - (1.0 - 2.0**-K[i])**M[i] for i in range(3)]
P = [2.0**-K[i] for i in range(3)]
N = 100
SEED_KS = 2026120202
SEED_RHO = 2026120205
SEED_CHI = 2026120203
B_MC = 20000

def e_variant(m, p):
    j = np.arange(m); w = p*(1.0-p)**j
    return float(((j+1) @ (w/w.sum())))

E_T = [M[i]/Q[i] + e_variant(M[i], P[i]) for i in range(3)]
THEORY_TOTAL = float(sum(E_T))
SD_REL_MEAN = 0.09872362556521495          # 由 s3_v14_sim.json 冻结（20,000 次真模型模拟）
TOL_ADD = 0.20
D_CRIT = {"stage1": 0.15366371371215196, "stage2": 0.15099907990911818, "stage3": 0.15275187804381327}
RHO_CRIT = 0.23963616361636159
CHI_THR = 14.046505079464321

def dks_vec(x, q):
    n = x.shape[1]; s = np.sort(x, axis=1)
    Fth = 1.0 - (1.0-q)**s
    Femp = (np.arange(1, n+1)/n)[None, :]
    d1 = np.abs(Femp - Fth)
    d2 = np.abs(np.concatenate([np.zeros((1, 1)), Femp[:, :-1]], axis=1) - Fth)
    return np.maximum(d1, d2).max(axis=1)

def rank(a): return np.argsort(np.argsort(a)).astype(float)

def main():
    A = [json.loads(l) for l in open(A_PATH)]
    Bb = [json.loads(l) for l in open(B_PATH)]
    rng = np.random.default_rng(SEED_KS)
    b = [[r["stage%d_batches" % (i+1)] for r in A] for i in range(3)]
    tot = np.array([r["total_hashes"] for r in A], dtype=float)
    out = {"n_chains": len(A), "theory_total_hashes": THEORY_TOTAL, "theory_per_stage": E_T}

    # ① 边际离散 KS（批次口径）+ Bonferroni
    st = []
    for i in range(3):
        D = float(dks_vec(np.array(b[i], dtype=float)[None, :], Q[i])[0])
        null = dks_vec(rng.geometric(Q[i], size=(B_MC, N)).astype(np.float64), Q[i])
        p_raw = float((null >= D).mean())
        st.append({"stage": i+1, "k": K[i], "m": M[i], "q_m": Q[i],
                   "D": D, "D_crit_bonferroni": D_CRIT["stage%d" % (i+1)],
                   "p_raw_mc": p_raw, "p_bonferroni": min(3*p_raw, 1.0),
                   "reject_bonferroni": bool(min(3*p_raw, 1.0) <= 0.05),
                   "mean_batches_obs": float(np.mean(b[i])), "mean_batches_exp": 1.0/Q[i]})
    out["c1_marginal_ks"] = {"stages": st,
                            "criterion_pass": not any(s["reject_bonferroni"] for s in st),
                            "alpha_per_stage": 0.05/3, "mc_reps": B_MC, "seed": SEED_KS}

    # ② Spearman（批次口径，Bonferroni 临界值）
    rs = []
    prng = np.random.default_rng(SEED_RHO)
    for (i, j) in ((0, 1), (0, 2), (1, 2)):
        rx, ry = rank(b[i]), rank(b[j])
        rho = float(np.corrcoef(rx, ry)[0, 1])
        perms = np.array([np.corrcoef(rx, prng.permutation(ry))[0, 1] for _ in range(2000)])
        p_perm = float((np.abs(perms) >= abs(rho)).mean())
        rs.append({"pair": "stage%d-stage%d" % (i+1, j+1), "rho": rho, "abs_rho_crit_bonferroni": RHO_CRIT,
                   "p_perm_2000": p_perm, "exceeds_crit": bool(abs(rho) > RHO_CRIT)})
    out["c2_spearman"] = {"pairs": rs, "criterion_pass": not any(p["exceeds_crit"] for p in rs),
                          "alpha_per_pair": 0.05/3, "detection_floor_rho": 0.30}

    # ③ 可加性（均值口径，±20%）+ z
    mean_tot = float(tot.mean()); rel = (mean_tot - THEORY_TOTAL)/THEORY_TOTAL
    out["c3_additivity"] = {"statistic": "mean_total_hashes",
                            "observed_mean_total": mean_tot, "theory_total": THEORY_TOTAL,
                            "rel_dev": rel, "z": rel/SD_REL_MEAN, "tolerance": TOL_ADD,
                            "criterion_pass": bool(abs(rel) <= TOL_ADD),
                            "median_total_report_only": float(np.median(tot))}

    # ④ S3-B：omnibus χ²（Ê 由 8 桶计数均值估计，df=7）+ 效应量与 CI
    counts = np.array([r["hits"] for r in Bb], dtype=float)
    E_hat = float(counts.mean()); stat = float(((counts - E_hat)**2/E_hat).sum())
    ratios = counts/E_hat
    ci = [[float(r-1.96*np.sqrt(r)/E_hat), float(r+1.96*np.sqrt(r)/E_hat)] for r in counts]
    out["c4_s3b"] = {"counts": counts.tolist(), "E_hat": E_hat, "stat": stat, "df": 7,
                     "threshold_alpha05": CHI_THR, "criterion_pass": bool(stat < CHI_THR),
                     "ratio_O_over_Ehat": ratios.tolist(), "ratio_ci95_normal_approx": ci,
                     "max_ratio": float(ratios.max()), "min_ratio": float(ratios.min()),
                     "declared_detection_floor_rel": 0.30,
                     "power_at_floor_from_prereg": 0.8447}

    crit = {"c1": out["c1_marginal_ks"]["criterion_pass"], "c2": out["c2_spearman"]["criterion_pass"],
            "c3": out["c3_additivity"]["criterion_pass"], "c4": out["c4_s3b"]["criterion_pass"]}
    out["criteria"] = crit
    out["verdict"] = "S3_V14_PASS" if all(crit.values()) else "S3_V14_FAIL"
    out["verdict_scope"] = "仅适用于合成 predicate；不构成真实 PQB DER 谓词独立性的证据"
    print(json.dumps(out, indent=1, ensure_ascii=False))

if __name__ == "__main__":
    main()
