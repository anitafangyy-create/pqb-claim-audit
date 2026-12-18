#!/usr/bin/env python3
"""full1 结果独立复算（不依赖 s5_equiv_lib / 分析器的判据实现）。

用途：对 DCU 全量运行（2^45 预算、k=40、m=12）的产物做一次独立复算，明确划分
「CPU 复算覆盖到哪里」与「未覆盖到哪里」，避免把结论概括成"全量一致"。

覆盖：
  C-1 记录级：hits.jsonl 逐行解析，与 run JSON 的 indices / first_hit_variant 逐项比对；
  C-2 计数级：hits_total / hits_saved / hits_dropped / hashes_saved 的重建恒等式；
  C-3 区间级：covered_end、range_complete、n*m 与冻结预算的关系；
  C-4 统计级：用与受审库不同的实现（Poisson 极限尾部直和 + Binomial 尾部直和）
      复算两侧单尾 p 值，并只看它们与 alpha=0.01 的大小关系。
未覆盖：
  N-1 不重跑 GPU 内核、不重算任何一个候选的 SHA-256——内核产出的哈希值本身未被复算；
  N-2 不重算接受域 [x_min, x_max] 的构造（那是冻结工具的职责，另有一次检查）；
  N-3 不涉及正式绑定链（本次运行 binding_mode=synthetic_unbound）。
"""
import json
import math
import os
import sys

ALPHA = 0.01
DELTA_BITS = 1.0


def _logsumexp(vals):
    mx = max(vals)
    return mx + math.log(sum(math.exp(v - mx) for v in vals))


def pois_sf(k, lam, pad=200):
    """P(X>=k) 的 Poisson 尾部直和（不做 1-CDF 的减法，避免抵消）。"""
    def lpmf(j):
        return -lam + j * math.log(lam) - math.lgamma(j + 1)
    hi = int(lam + 20 * math.sqrt(lam)) + pad
    return math.exp(_logsumexp([lpmf(j) for j in range(k, hi)]))


def pois_cdf(k, lam):
    """P(X<=k) 的 Poisson 下尾直和。"""
    def lpmf(j):
        return -lam + j * math.log(lam) - math.lgamma(j + 1)
    return math.exp(_logsumexp([lpmf(j) for j in range(0, k + 1)]))


def binom_logpmf_series(n, q, jmax):
    """返回 [log P(X=j)]，j=0..jmax，用增量 log C(n,j) 递推。

    不能用 lgamma(n+1)-lgamma(j+1)-lgamma(n-j+1)：n≈2.9e12 时 lgamma 的量化为
    ~1e-3，相减后在尾部概率上造成 0.2%~0.5% 的相对误差（实测 p_high 偏成 0.00218402，
    而库的精确值 0.00218857）。递推式 logC(j)=logC(j-1)+log((n-j+1)/j) 从 j=0 起累加，
    每个因子都是 O(1) 量级的比，不产生大数相减。
    """
    out = []
    logc = 0.0          # log C(n,0)
    lq = math.log(q)
    l1q = math.log1p(-q)
    for j in range(0, jmax + 1):
        if j > 0:
            logc += math.log((n - j + 1) / j)
        out.append(logc + j * lq + (n - j) * l1q)
    return out


def binom_sf_direct(k, n, q, pad=200):
    """P(X>=k) 的 Binomial 尾部直和。"""
    lam = n * q
    hi = int(lam + 20 * math.sqrt(lam)) + pad
    lv = binom_logpmf_series(n, q, hi)
    return math.exp(_logsumexp(lv[k:hi + 1]))


def binom_cdf_direct(k, n, q):
    """P(X<=k) 的 Binomial 下尾直和；k 很小时开销可忽略。"""
    lv = binom_logpmf_series(n, q, k)
    return math.exp(_logsumexp(lv))


def main(argv):
    run_p, hits_p, ckpt_p = argv[1], argv[2], argv[3]
    run = json.load(open(run_p))
    ckpt = json.load(open(ckpt_p))
    recs = [json.loads(ln) for ln in open(hits_p) if ln.strip()]
    n, m = run["n"], run["m"]
    checks = []

    def ck(cond, name, detail=""):
        checks.append((bool(cond), name, detail))

    # C-1 记录级
    ck(len(recs) == run["hits_saved"], "hits.jsonl 行数 == hits_saved",
       "%d vs %d" % (len(recs), run["hits_saved"]))
    ck([r["idx"] for r in recs] == run["indices"], "hits.jsonl 的 idx 序列与 run.indices 逐项相同")
    ck([r["v"] for r in recs] == run["first_hit_variant"], "hits.jsonl 的 v 序列与 run.first_hit_variant 逐项相同")
    idx = [r["idx"] for r in recs]
    ck(all(idx[i] < idx[i + 1] for i in range(len(idx) - 1)), "idx 严格递增")
    ck(len(set(idx)) == len(idx), "idx 无重复")
    ck(all(0 <= i < n for i in idx), "idx 全部落在 [0, n)")
    ck(all(0 <= r["v"] < m for r in recs), "v 全部落在 [0, m)")

    # C-2 计数级
    saved = sum(m - 1 - r["v"] for r in recs)
    ck(saved == run["hashes_saved"], "Σ(m-1-v) == hashes_saved", "%d vs %d" % (saved, run["hashes_saved"]))
    ck(run["hits_total"] == run["hits_saved"] + run["hits_dropped"], "hits_total == saved + dropped")
    ck(run["hits_dropped"] == 0, "hits_dropped == 0（命中缓冲未截断）")
    ck(run["hits_total"] == len(recs), "hits_total == 落盘记录数")
    ck(run["hashes_actual"] + run["hashes_saved"] == run["hashes_nominal"], "actual + saved == nominal")
    ck(run["hashes_nominal"] == n * m, "nominal == n*m", "%d vs %d" % (run["hashes_nominal"], n * m))

    # C-3 区间级
    ck(run["covered_end"] == n, "covered_end == n（整段覆盖）")
    ck(run["range_complete"] == 1, "range_complete == 1")
    ck(run["range_scanned_batches"] == n, "range_scanned_batches == n")
    ck(run["segments_done"] == run["segments_planned"] == ckpt["segments_planned"],
       "segments_done == planned == ckpt.segments_planned")
    ck(ckpt["seg_count"] == ckpt["segments_planned"], "ckpt.seg_count == segments_planned")
    ck(ckpt["batches_valid"] == n, "ckpt.batches_valid == n")
    ck(ckpt["hits_prefix_records"] == len(recs), "ckpt.hits_prefix_records == 落盘记录数")
    ck(ckpt["hits_prefix_bytes"] == os.path.getsize(hits_p), "ckpt.hits_prefix_bytes == 文件字节数",
       "%d vs %d" % (ckpt["hits_prefix_bytes"], os.path.getsize(hits_p)))

    # C-4 统计级（独立实现）
    lam0 = n * run["q_m"]
    q0 = run["q_m"]
    q_hi = q0 / 2.0 ** DELTA_BITS        # Δ=+δ 假设下 λ=λ0/2^δ
    q_lo = q0 * 2.0 ** DELTA_BITS        # Δ=-δ 假设下 λ=λ0*2^δ
    x = run["hits_total"]
    p_high_exact = binom_sf_direct(x, n, q_hi)
    p_low_exact = binom_cdf_direct(x, n, q_lo)
    p_high_pois = pois_sf(x, lam0 / 2.0 ** DELTA_BITS)
    p_low_pois = pois_cdf(x, lam0 * 2.0 ** DELTA_BITS)
    ck(abs(p_high_pois - p_high_exact) < 1e-4, "两侧实现（Binomial 直和 / Poisson 极限）p_high 一致到 1e-4",
       "%.6g vs %.6g" % (p_high_exact, p_high_pois))
    ck(abs(p_low_pois - p_low_exact) < 1e-6, "两侧实现 p_low 一致到 1e-6",
       "%.6g vs %.6g" % (p_low_exact, p_low_pois))
    ck(p_high_exact < ALPHA and p_low_exact < ALPHA, "两尾都 < alpha=0.01（等价成立）",
       "p_high=%.6g p_low=%.6g" % (p_high_exact, p_low_exact))
    margin = min(ALPHA / p_high_exact, ALPHA / p_low_exact)
    ck(margin > 3.0, "判定不贴边：两尾离 alpha 的最短余量 > 3 倍", "余量 %.2f 倍" % margin)

    npass = sum(1 for c in checks if c[0])
    for ok, name, detail in checks:
        print("%s  %s%s" % ("PASS" if ok else "FAIL", name, ("  [%s]" % detail) if detail else ""))
    print("[recheck] checks=%d failed=%d" % (len(checks), len(checks) - npass))
    print("[recheck] lam0=%.12f  x=%d  p_high=%.6g  p_low=%.6g  margin=%.2fx"
          % (lam0, x, p_high_exact, p_low_exact, margin))
    return 0 if npass == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))