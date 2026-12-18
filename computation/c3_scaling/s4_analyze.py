#!/usr/bin/env python3
"""S4 分析脚本（冻结判据）：Gate A 整体卡方 + Gate B WLS 斜率 99% CI。

判据来源：s1_s5_params_v1.3.json 的 s4 段。
  Gate A: T = sum_j (B_j - E[B_j])^2 / Var(B_j), Var = H_j(1-q_j)/q_j^2, df=4,
          alpha=0.05, 阈值 9.487729；单一整体检验，无残余多重比较；单档标准化残差仅作描述性输出。
  Gate B: y_j = log2(m*B_j/H_j)；权重 w_j = H_j (ln2)^2（方差由模型给出，非残差估计）；
          SE_b = 1/sqrt(sum w_j (k_j-kbar_w)^2)；99% CI = b ± 2.575829 SE_b；
          接受条件：99% CI 整体落入 [0.95,1.05]。
  both_gates_required = True：两门分别判定，不得用一个通过抵消另一个失败。
"""
import json, math, sys

K = [8, 16, 24, 32]
M = 12
H = [1000, 1000, 1000, 400]
TARGET = ["fe", "feff", "feff1f", "feff1fdf"]
TAGS = ["PQBCS4B080", "PQBCS4B100", "PQBCS4B180", "PQBCS4B200"]
CHI2_95_DF4 = 9.487729
Z99 = 2.5758293035489004
TOL = 0.05
LN2 = math.log(2.0)


def main(raw_path):
    recs = []
    for line in open(raw_path):
        line = line.strip()
        if line:
            recs.append(json.loads(line))
    assert len(recs) == 4, "expected 4 band records"
    for r, k, h in zip(recs, K, H):
        assert r["k"] == k and r["m"] == M and r["H"] == h

    q = [1.0 - (1.0 - 2.0 ** (-k)) ** M for k in K]
    EB = [h / qq for h, qq in zip(H, q)]
    VB = [h * (1.0 - qq) / qq ** 2 for h, qq in zip(H, q)]

    bands = []
    T = 0.0
    for j in range(4):
        B = float(recs[j]["B"])
        z = (B - EB[j]) / math.sqrt(VB[j])
        T += z * z
        y = math.log2(M * B / H[j])
        bands.append({
            "k": K[j], "m": M, "H": H[j], "target": TARGET[j], "salt_tag": TAGS[j],
            "q_m": q[j], "E_B": EB[j], "sd_B": math.sqrt(VB[j]),
            "B": recs[j]["B"], "std_residual": z,
            "rel_dev_pct": (B / EB[j] - 1.0) * 100.0,
            "y": y, "expected_y": math.log2(M / q[j]),
            "hashes": recs[j]["hashes"], "wall_s": recs[j]["wall_s"],
        })

    gate_a_pass = T <= CHI2_95_DF4

    w = [h * LN2 ** 2 for h in H]
    s0 = sum(w)
    kbar = sum(wi * ki for wi, ki in zip(w, K)) / s0
    ybar = sum(wi * b["y"] for wi, b in zip(w, bands)) / s0
    sxx = sum(wi * (ki - kbar) ** 2 for wi, ki in zip(w, K))
    b = sum(wi * (ki - kbar) * (bi["y"] - ybar) for wi, ki, bi in zip(w, K, bands)) / sxx
    se = 1.0 / math.sqrt(sxx)
    hw = Z99 * se
    ci = [b - hw, b + hw]
    gate_b_pass = (ci[0] >= 1.0 - TOL) and (ci[1] <= 1.0 + TOL)

    total_hashes = sum(r["hashes"] for r in recs)
    out = {
        "analysis_script": "s4_analyze.py",
        "raw_file": raw_path,
        "gate_a": {
            "statistic": "T = sum_j (B_j-E[B_j])^2/Var(B_j), df=4",
            "T": T, "threshold": CHI2_95_DF4, "pass": gate_a_pass,
            "note": "single global test; per-band standardized residuals are descriptive only",
        },
        "gate_b": {
            "estimator": "y_j = log2(m*B_j/H_j)",
            "weights": "w_j = H_j (ln2)^2 (model variance, not residual-based)",
            "slope_b": b, "SE_b": se, "z99": Z99, "ci99": ci,
            "accept_window": [1.0 - TOL, 1.0 + TOL],
            "point_in_window": 1.0 - TOL < b < 1.0 + TOL,
            "pass": gate_b_pass,
            "note": "pass requires the whole 99% CI inside [0.95,1.05], not the point estimate alone",
        },
        "both_gates_required": True,
        "verdict": "PASS" if (gate_a_pass and gate_b_pass) else "FAIL",
        "bands": bands,
        "total_hashes": total_hashes,
        "total_wall_s": sum(r["wall_s"] for r in recs),
        "effective_ghs": total_hashes / sum(r["wall_s"] for r in recs) / 1e9,
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return out


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results/s4_bands_raw.jsonl")
