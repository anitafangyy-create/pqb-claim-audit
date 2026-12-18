#!/usr/bin/env python3
# s3_v14_fig.py — S3 v1.3/v1.4 对照图（A: 三阶段均值相对偏差 ±1σ；B: S3-B 8 桶 O/Ehat 与 95% CI）
import json, math
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

R = "results"
a13 = [json.loads(l) for l in open(f"{R}/s3a_raw.jsonl")]
a14 = [json.loads(l) for l in open(f"{R}/s3a_v14_raw.jsonl")]
an = json.load(open(f"{R}/s3_v14_analysis.json"))
b14 = [json.loads(l) for l in open(f"{R}/s3b_v14_raw.jsonl")]

TH = [65542.0, 16777228.0, 4294967298.5]

def mb(rows, s): return sum(r[f"stage{s}_batches"] for r in rows) / len(rows)

fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.5, 4.8))

labels = ["stage1 (k=16,m=6)", "stage2 (k=24,m=12)", "stage3 (k=32,m=4)"]
x = [1, 2, 3]
v13 = [(mb(a13, i+1) * (6, 12, 4)[i] / TH[i] - 1) * 100 for i in range(3)]
v14 = [(mb(a14, i+1) * (6, 12, 4)[i] / TH[i] - 1) * 100 for i in range(3)]
sd = [(1.0 / math.sqrt(100)) * 100 for _ in range(3)]
ax1.axhline(0, color="k", lw=1)
ax1.fill_between([0.5, 3.5], [-10, -10], [10, 10], color="grey", alpha=0.15, label="±1σ (n=100)")
ax1.plot(x, v13, "o--", color="#888", label="v1.3 (PQBC3A)")
ax1.plot(x, v14, "o-", color="#0b6efd", label="v1.4 (PQBC4A)")
for xi, v in zip(x, v13): ax1.annotate(f"{v:+.1f}%", (xi, v), textcoords="offset points", xytext=(6, -12), color="#555", fontsize=9)
for xi, v in zip(x, v14): ax1.annotate(f"{v:+.1f}%", (xi, v), textcoords="offset points", xytext=(6, 6), color="#0b6efd", fontsize=9)
ax1.set_xticks(x); ax1.set_xticklabels(labels, fontsize=9)
ax1.set_ylabel("mean cost vs theory (%)")
ax1.set_title("A. Per-stage additivity (two independent replicates)", fontsize=11)
ax1.legend(fontsize=8); ax1.grid(alpha=0.3)

E = an["c4_s3b"]["E_hat"]
o = [r["hits"] for r in b14]
ratios = [c / E for c in o]
lo = [c / E - 1.96 * math.sqrt(c) / E for c in o]
hi = [c / E + 1.96 * math.sqrt(c) / E for c in o]
ax2.axhline(1.0, color="k", lw=1)
ax2.errorbar(range(8), ratios, yerr=[ [r - l for r, l in zip(ratios, lo)], [h - r for r, h in zip(ratios, hi)] ],
             fmt="o", color="#c2410c", capsize=4, lw=1.2)
ax2.set_xticks(range(8)); ax2.set_xlabel("bucket = low 3 bits of stage-1 solution digest", fontsize=9)
ax2.set_ylabel("O / Ê (hits per bucket)")
ax2.set_title(f"B. S3-B homogeneity: χ²(df=7)={an['c4_s3b']['stat']:.2f}, threshold 14.05", fontsize=11)
ax2.set_ylim(0.75, 1.25); ax2.grid(alpha=0.3)

fig.suptitle("PQB C3 · S3 v1.4 (2026-12-02) — synthetic three-stage cost model", fontsize=12)
fig.tight_layout(rect=[0, 0, 1, 0.94])
fig.savefig("/root/autodl-tmp/pqb-security-research/figures/s3_v14_summary.png", dpi=160)
print("saved /root/autodl-tmp/pqb-security-research/figures/s3_v14_summary.png")
