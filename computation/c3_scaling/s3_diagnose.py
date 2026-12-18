#!/usr/bin/env python3
# s3_diagnose.py — S3 判据的诊断性分析（不改变任何冻结阈值，仅量化判据本身的统计性质）
import json
import numpy as np

BASE = "/root/autodl-tmp/pqb-security-research/c3_scaling"
SEED = 20261202
BS = 20000
K = [16, 24, 32]; M = [6, 12, 4]

def q_m(k, m): return 1.0 - (1.0 - 2.0**-k)**m

rng = np.random.default_rng(SEED + 1)
A = [json.loads(l) for l in open(f"{BASE}/results/s3a_raw.jsonl")]
b = [[r["stage%d_batches" % (i+1)] for r in A] for i in range(3)]
tot = np.array([r["total_hashes"] for r in A], dtype=float)

out = {"n": len(A), "stages": []}
for i in range(3):
    q = q_m(K[i], M[i]); mean_th = 1.0/q; sd_mean = mean_th/np.sqrt(len(A))
    obs = float(np.mean(b[i]))
    # 均值侧 MC p（几何抽样）
    sim_means = rng.geometric(q, size=(BS, len(A))).mean(axis=1)
    p_mean = float((np.abs(sim_means-mean_th) >= abs(obs-mean_th)).sum())/BS
    # 0.10 相对容差在该均值上的“通过概率”（真实模型下）
    pass10 = float((np.abs(sim_means-mean_th)/mean_th <= 0.10).sum())/BS
    out["stages"].append({"stage": i+1, "expected_mean_batches": mean_th, "observed_mean": obs,
                          "rel_dev_pct": 100*(obs-mean_th)/mean_th, "z": (obs-mean_th)/sd_mean,
                          "p_mean_mc": p_mean, "null_pass_prob_at_10pct": pass10})

exp_total = sum(M[i]/q_m(K[i], M[i]) for i in range(3))
med_obs = float(np.median(tot)); mean_obs = float(np.mean(tot))
# 真实模型下：模拟整轮实验（100 链 × 3 阶段），评估两种可加性判据的通过概率
sim_tot = np.zeros(BS)
for i in range(3):
    q = q_m(K[i], M[i])
    sim_tot += (rng.geometric(q, size=(BS, len(A))).mean(axis=1)) * M[i] * len(A) / len(A) * 1.0
# sim_tot 已是每链平均总哈希的模拟（每阶段均值 → 求和）
out["additivity_diagnosis"] = {
    "expected_total": exp_total,
    "observed_median": med_obs, "observed_mean": mean_obs,
    "median_rel_dev_pct": 100*(med_obs-exp_total)/exp_total,
    "mean_rel_dev_pct": 100*(mean_obs-exp_total)/exp_total,
    "null_pass_prob_median_vs_sum_of_means_at_10pct": float((np.abs(sim_tot-exp_total)/exp_total <= 0.10).sum())/BS,
    "null_pass_prob_mean_vs_sum_of_means_at_10pct": float((np.abs(sim_tot-exp_total)/exp_total <= 0.10).sum())/BS,
    "note": "两种口径的通过概率相同：模拟量本身即每链总哈希的均值；median 版本需另行模拟",
}
# median 版本单独模拟（需要逐链求和后取中位数）
rng2 = np.random.default_rng(SEED + 2)
sim_med = np.zeros(BS); sim_mean = np.zeros(BS)
for i in range(3):
    q = q_m(K[i], M[i])
    per_chain = rng2.geometric(q, size=(BS, len(A))) * M[i]
    sim_med += np.median(per_chain, axis=1); sim_mean += per_chain.mean(axis=1)
out["additivity_diagnosis"]["null_pass_prob_median_vs_sum_of_means_at_10pct"] = float((np.abs(sim_med-exp_total)/exp_total <= 0.10).sum())/BS
out["additivity_diagnosis"]["null_pass_prob_mean_vs_sum_of_means_at_10pct"] = float((np.abs(sim_mean-exp_total)/exp_total <= 0.10).sum())/BS
out["additivity_diagnosis"]["median_sim_null_mean"] = float(sim_med.mean())
out["additivity_diagnosis"]["mean_sim_null_mean"] = float(sim_mean.mean())

# S3-B：单桶 30% 偏移的检出功效（E=100/桶，df=7，α=0.05）
E = 100.0
thr = float(np.percentile(rng.chisquare(7, 200000), 95))
counts = rng.poisson(E, size=(20000, 8)).astype(float)
counts30 = counts.copy(); counts30[:, 0] *= 1.3
def chi2(c): return ((c-E)**2/E).sum(axis=1)
p_det = float((chi2(counts30) > thr).sum())/20000
p_false = float((chi2(counts) > thr).sum())/20000
out["s3b_power"] = {"threshold_df7_alpha05": thr, "power_30pct_single_bucket": p_det, "false_positive_rate": p_false}

# 判据②的检出下限：n=100，Spearman |rho|=0.30 的检出概率
r3 = np.random.default_rng(SEED + 3)
def rho_perm_p(x, y):
    rx = np.argsort(np.argsort(x)).astype(float); ry = np.argsort(np.argsort(y)).astype(float)
    return float(np.corrcoef(rx, ry)[0,1])
det = 0
for _ in range(2000):
    x = r3.normal(size=100); y = 0.30*x + np.sqrt(1-0.09)*r3.normal(size=100)
    if abs(rho_perm_p(x, y)) > 0.1946:  # n=100 双侧 α=0.05 近似临界 |rho|
        det += 1
out["spearman_floor_check"] = {"n": 100, "critical_rho_approx": 0.1946, "power_at_rho_0.30": det/2000}
print(json.dumps(out, indent=1))
