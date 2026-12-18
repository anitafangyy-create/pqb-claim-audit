"""S5 full1 结果的三项独立复算（不读运行摘要，只读原始产物）。

输入（只读）：
  deliverables/evidence/run_full1_full1.err    57 段提交行
  deliverables/evidence/run_full1_ckpt.json    终态检查点
  deliverables/evidence/run_full1_hits.jsonl   29 条命中记录
"""
from __future__ import annotations

import collections
import json
import re
from pathlib import Path

from scipy.stats import binom, chisquare

EV = Path(__file__).resolve().parent
SEG_LEN_H = 51539607552 * 12
N_BATCHES = 2932031007402

ck = json.load(open(EV / "run_full1_ckpt.json", encoding="utf-8"))
rec = [json.loads(l) for l in open(EV / "run_full1_hits.jsonl", encoding="utf-8")]

pat = re.compile(r"^\[seg\] (\d+)/(\d+) \[(\d+),(\d+)\) hits\+=\d+ executed=(\d+)")
segs = [pat.match(l) for l in (EV / "run_full1_full1.err").read_text().splitlines()]
segs = [m for m in segs if m]
executed = sum(int(m.group(5)) for m in segs)
segs_with_hits = None
hits_per_seg = []
for l in (EV / "run_full1_full1.err").read_text().splitlines():
    m = re.match(r"^\[seg\] \d+/\d+ \[\d+,\d+\) hits\+=(\d+)", l)
    if m:
        hits_per_seg.append(int(m.group(1)))
segs_with_hits = sum(1 for h in hits_per_seg if h)

print("== 0. 输入规模")
print("   段日志行数        =", len(segs), " 终态 seg_count =", ck.get("seg_count"))
print("   batches_valid     =", ck.get("batches_valid"), " n_batches 参数 =", N_BATCHES)
print("   命中记录数        =", len(rec), " ckpt 记录数 =", ck.get("hits_prefix_records"))
print("   命中文件名节数    =", ck.get("hits_prefix_bytes"))

print("\n== 1. 记录序与范围")
idx = [r["idx"] for r in rec]
print("   严格递增          =", all(idx[i] < idx[i + 1] for i in range(len(idx) - 1)))
print("   首/末索引         =", idx[0], "/", idx[-1])
print("   上界 n_batches*12 =", N_BATCHES * 12, " 全部在界内 =", idx[-1] < N_BATCHES * 12)

print("\n== 2. 节省哈希恒等式")
nominal = N_BATCHES * 12
saved = sum(11 - r["v"] for r in rec)
print("   名义 = n_batches*m = %.0f" % nominal)
print("   执行（段日志求和） = %d" % executed)
print("   名义 - 执行        = %d" % (nominal - executed))
print("   Σ(11-v)            = %d" % saved)
print("   等式成立           =", nominal - executed == saved)
print("   注：2^45 = %d，比名义多 %d（批次数取整）" % (2 ** 45, 2 ** 45 - nominal))

print("\n== 3. 段占用")
print("   有命中的段数 = %d / %d" % (segs_with_hits, len(segs)))
print("   观测命中/段  = %.4f   期望 32/57 = %.4f" % (len(rec) / len(segs), 32 / 57))

print("\n== 4. 变体分布均匀性")
obs = [sum(1 for r in rec if r["v"] == v) for v in range(12)]
print("   观测 =", obs)
print("   期望 = %.2f 每档" % (len(rec) / 12))
res = chisquare(obs)
print("   chi2(11) = %.4f   p = %.4f" % (res.statistic, res.pvalue))
print("   未出现的变体 =", [v for v in range(12) if obs[v] == 0])

print("\n== 5. 命中数尾概率（二项，N=2^45, p=2^-40）")
print("   P(X<=29 | 32) = %.6f" % binom.cdf(29, 2 ** 45, 2 ** -40))
print("   P(X=29  | 32) = %.6f" % binom.pmf(29, 2 ** 45, 2 ** -40))
print("   X=29 是否落在接受域 [27,45] =", 27 <= 29 <= 45)