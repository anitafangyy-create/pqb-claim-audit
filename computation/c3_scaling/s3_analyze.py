#!/usr/bin/env python3
# s3_analyze.py — PQB C3 S3-A / S3-B 统计判定（v1.2 §5 四条 + 边际离散 KS 精确/MC 校准）
import json, math, hashlib, subprocess
import numpy as np

BASE = "/root/autodl-tmp/pqb-security-research/c3_scaling"
SEED = 20261202
B_MC = 20000

def q_m(k, m):
    return 1.0 - (1.0 - 2.0**-k)**m

def dks_stat(samples, q):
    n = len(samples)
    x = np.sort(np.asarray(samples, dtype=float))
    Fth = 1.0 - (1.0 - q)**x
    Femp = np.arange(1, n+1)/n
    # 双侧离散 KS：样本点处与左极限处
    d1 = np.abs(Femp - Fth)
    d2 = np.abs(np.concatenate(([0.0], Femp[:-1])) - Fth)
    return float(max(d1.max(), d2.max()))

def dks_test(samples, q, rng):
    D = dks_stat(samples, q)
    n = len(samples)
    sim = rng.geometric(q, size=(B_MC, n))
    Ds = np.array([dks_stat(row, q) for row in sim])
    p = float((Ds >= D).sum())/B_MC
    return D, p, float(np.median(Ds)), float(np.percentile(Ds, 95))

def rankdata(a):
    a = np.asarray(a, dtype=float)
    order = a.argsort()
    ranks = np.empty(len(a), dtype=float)
    ranks[order] = np.arange(1, len(a)+1)
    # 处理并列（这里浮点/整数，几乎无并列；仍做平均秩）
    vals = a[order]
    i = 0
    while i < len(a):
        j = i
        while j+1 < len(a) and vals[j+1] == vals[i]:
            j += 1
        if j > i:
            ranks[order[i:j+1]] = (i+j+2)/2.0
        i = j+1
    return ranks

def spearman(x, y, rng, B=20000):
    rx, ry = rankdata(x), rankdata(y)
    rho = float(np.corrcoef(rx, ry)[0, 1])
    perms = np.array([np.corrcoef(rx, rng.permutation(ry))[0, 1] for _ in range(B)])
    p = float((np.abs(perms) >= abs(rho)).sum())/B
    return rho, p

def chi2_sf_mc(x, df, rng):
    sim = rng.chisquare(df, B_MC)
    return float((sim >= x).sum())/B_MC

def main():
    rng = np.random.default_rng(SEED)
    A = [json.loads(l) for l in open(f"{BASE}/results/s3a_raw.jsonl")]
    Bb = [json.loads(l) for l in open(f"{BASE}/results/s3b_raw.jsonl")]
    n = len(A)
    K = [16, 24, 32]; M = [6, 12, 4]
    bcols = [[r["stage%d_batches" % (i+1)] for r in A] for i in range(3)]
    hcols = [[r["stage%d_hashes" % (i+1)] for r in A] for i in range(3)]
    tot = [r["total_hashes"] for r in A]

    out = {"n_chains": n, "stages": []}
    for i in range(3):
        q = q_m(K[i], M[i]); D, p, Dmed, D95 = dks_test(bcols[i], q, rng)
        out["stages"].append({
            "stage": i+1, "k": K[i], "m": M[i], "q_m": q,
            "expected_batches_mean": 1.0/q, "observed_mean_batches": float(np.mean(bcols[i])),
            "observed_mean_hashes": float(np.mean(hcols[i])),
            "dks_D": D, "dks_p_mc": p, "dks_D_null_median": Dmed, "dks_D_null_95pct": D95,
            "reject_at_0.05": bool(p < 0.05),
        })

    pairs = [(0, 1), (0, 2), (1, 2)]
    sp = []
    for a_, b_ in pairs:
        rho, p = spearman(bcols[a_], bcols[b_], rng)
        sp.append({"pair": "stage%d-stage%d" % (a_+1, b_+1), "rho": rho, "p_perm": p,
                   "bonferroni_alpha": 0.05/3, "significant_after_bonferroni": bool(p < 0.05/3)})
    out["spearman"] = sp
    out["spearman_detection_floor_rho"] = 0.30

    exp_total = sum(M[i]/q_m(K[i], M[i]) for i in range(3))
    med = float(np.median(tot)); mean = float(np.mean(tot))
    out["additivity"] = {
        "expected_total_hashes": exp_total,
        "observed_median_total": med, "observed_mean_total": mean,
        "median_rel_error_pct": 100*(med-exp_total)/exp_total,
        "mean_rel_error_pct": 100*(mean-exp_total)/exp_total,
        "criterion_10pct": bool(abs(100*(med-exp_total)/exp_total) <= 10.0),
    }

    # S3-B
    nb = (100*(1<<24))//12
    E = nb*q_m(24, 12)
    obs = [r["hits"] for r in Bb]
    chi2 = float(sum((o-E)**2/E for o in obs))
    pchi = chi2_sf_mc(chi2, 7, rng)
    out["s3b"] = {"buckets": obs, "expected_per_bucket": E, "chi2_df7": chi2, "p_mc": pchi,
                  "reject_at_0.05": bool(pchi < 0.05),
                  "detection_floor_rel": 0.30,
                  "expected_hits_total": E*8, "observed_hits_total": sum(obs)}

    crit = {
        "c1_marginal_dks_all_not_rejected": all(not s["reject_at_0.05"] for s in out["stages"]),
        "c2_spearman_all_not_significant_bonferroni": all(not s["significant_after_bonferroni"] for s in sp),
        "c3_additivity_within_10pct": out["additivity"]["criterion_10pct"],
        "c4_s3b_chi2_not_rejected": not out["s3b"]["reject_at_0.05"],
    }
    out["criteria"] = crit
    out["verdict"] = "S3_PASS" if all(crit.values()) else "S3_FAIL_MODEL_NOT_VALID_AT_THIS_SCALE"
    print(json.dumps(out, indent=1, ensure_ascii=False))

if __name__ == "__main__":
    main()
