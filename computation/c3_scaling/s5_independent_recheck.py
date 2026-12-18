#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S5 独立复算器 —— 供审核方从零复现全部判定数字。

设计约束：
  * 不 import s5_equiv_lib / numpy / scipy，只用标准库；
  * 二项尾概率用 Decimal 高精度递推（P(k+1)=P(k)·(B-k)/(k+1)·p/q），
    与冻结实现采用的浮点直接求和是两条不同算法路径；
  * 每个数字都与 results/*.json 中的冻结值逐项比对，任何一项超差即返回非零退出码。

用法：
    python3 s5_independent_recheck.py                      # 只复算统计数字
    python3 s5_independent_recheck.py <zip>                # 复算 + 校验 zip 内 26 项与 SEAL
"""
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from decimal import Decimal, getcontext

getcontext().prec = 60

HERE = os.path.dirname(os.path.abspath(__file__))
PREREG = os.path.join(HERE, "results", "s5_prereg.json")
POWER = os.path.join(HERE, "results", "s5_power_equiv.json")
BINOM = os.path.join(HERE, "results", "s5_binom_vs_poisson.json")

PLACES = Decimal(10) ** -12


def pmf_table(n, p, kmax):
    """返回 [P(X=0), ..., P(X=kmax)]，Decimal，n 可为极大整数。"""
    p = Decimal(p)
    q = Decimal(1) - p
    # P(0) = q^n = exp(n·ln q)
    p0 = (Decimal(n) * q.ln()).exp()
    out = [p0]
    cur = p0
    for k in range(kmax):
        cur = cur * Decimal(n - k) / Decimal(k + 1) * p / q
        out.append(cur)
    return out


def tail_ge(n, p, x, kmax=None):
    """P(X>=x)"""
    kmax = kmax or n
    kmax = min(kmax, max(x + 400, 400))
    tbl = pmf_table(n, p, kmax)
    return sum(tbl[x:], Decimal(0))


def tail_le(n, p, x):
    """P(X<=x)"""
    tbl = pmf_table(n, p, x)
    return sum(tbl, Decimal(0))


def interval_prob(n, p, lo, hi):
    tbl = pmf_table(n, p, hi)
    return sum(tbl[lo:hi + 1], Decimal(0))


def solve_q_for_tail_ge(n, x, target):
    """解 P(X>=x | q) = target，返回 q（在 log q 上二分）。"""
    lo, hi = Decimal("1e-14"), Decimal("1e-8")
    for _ in range(90):
        mid = (lo * hi).sqrt() if lo > 0 else (lo + hi) / 2
        if tail_ge(n, mid, x) > target:   # 尾概率随 q 单调增，根在下方
            hi = mid
        else:
            lo = mid
    return (lo + hi) / 2


def solve_q_for_tail_le(n, x, target):
    lo, hi = Decimal("1e-14"), Decimal("1e-8")
    for _ in range(90):
        mid = (lo * hi).sqrt()
        if tail_le(n, mid, x) > target:   # 尾概率随 q 单调减，根在上方
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


class Report:
    def __init__(self):
        self.rows = []
        self.bad = 0

    def check(self, name, got, exp, rtol=1e-9, atol=0.0):
        g, e = float(got), float(exp)
        err = abs(g - e)
        tol = max(atol, rtol * abs(e))
        ok = err <= tol
        if not ok:
            self.bad += 1
        self.rows.append((name, g, e, err, ok))
        return ok

    def show(self):
        w = max(len(r[0]) for r in self.rows) + 2
        print("=" * 96)
        print("%-*s %-24s %-24s %-12s %s" % (w, "核查项", "独立复算", "冻结文件", "绝对差", "结果"))
        print("-" * 96)
        for name, g, e, err, ok in self.rows:
            print("%-*s %-24.15g %-24.15g %-12.2e %s"
                  % (w, name, g, e, err, "OK" if ok else "**FAIL**"))
        print("=" * 96)


def main():
    pre = json.load(open(PREREG, encoding="utf-8"))
    powj = json.load(open(POWER, encoding="utf-8"))
    binj = json.load(open(BINOM, encoding="utf-8"))

    fp = pre["frozen_params"]
    B = int(fp["batches"])
    q = Decimal(str(fp["q_m"]))
    alpha = Decimal(str(fp["alpha_one_sided"]))
    lo_x, hi_x = pre["acceptance_region"]["x_min"], pre["acceptance_region"]["x_max"]

    print("独立复算器（Decimal 递推，非冻结实现所用的浮点求和）")
    print("B = %d, q_m = %s, alpha = %s, 接受域 = [%d, %d]" % (B, q, alpha, lo_x, hi_x))
    print()

    R = Report()

    lam0 = Decimal(B) * q
    R.check("lambda0 = B*q_m", lam0, fp["lambda_model"], 1e-12)

    # 四个阈值点（单侧检验用的 q0/2 与 2q0）
    p_hi26 = tail_ge(B, q / 2, 26)
    p_hi27 = tail_ge(B, q / 2, 27)
    p_lo45 = tail_le(B, 2 * q, 45)
    p_lo46 = tail_le(B, 2 * q, 46)
    want = {(26, ">="): p_hi26, (27, ">="): p_hi27, (45, "<="): p_lo45, (46, "<="): p_lo46}
    import re as _re
    for tc in binj["threshold_checks"]:
        mo = _re.search(r"P\(X(>=|<=)(\d+)", tc["test"])
        key = (int(mo.group(2)), mo.group(1))
        R.check("P(X%s%d | %s)" % (key[1], key[0], "q0/2" if key[1] == ">=" else "2q0"),
                want[key], tc["p_binom"], 1e-9)

    # 接受域由穷举扫描独立得出，不读冻结值
    scan = [k for k in range(0, 130)
            if tail_ge(B, q / 2, k) < alpha and tail_le(B, 2 * q, k) < alpha]
    print("穷举扫描得到的接受域：[%d, %d]（期望 [%d, %d]）%s"
          % (scan[0], scan[-1], lo_x, hi_x, "OK" if (scan[0], scan[-1]) == (lo_x, hi_x) else "**FAIL**"))
    if (scan[0], scan[-1]) != (lo_x, hi_x):
        R.bad += 1
    print()

    # 模型为真时的通过率
    power = interval_prob(B, q, lo_x, hi_x)
    R.check("模型真时通过率", power, powj["power_grid_analytic"][0]["pass_prob_binom"], 1e-9)

    # 边界 size
    R.check("+1 bit 边界 size", interval_prob(B, q / 2, lo_x, hi_x), powj["size_at_boundary"]["+1.0 bit"], 1e-9)
    R.check("-1 bit 边界 size", interval_prob(B, 2 * q, lo_x, hi_x), powj["size_at_boundary"]["-1.0 bit"], 1e-9)

    # 三段概率表：区间内（真实 q = q0 / 倍数）
    for row in powj["probability_tables"]["in_band"]["rows"]:
        mult = row["cost_ratio_vs_model"]
        got = interval_prob(B, q / Decimal(str(mult)), lo_x, hi_x)
        R.check("区间内 ×%.4g" % mult, got, row["p_binom"], 1e-8)

    # 区间外
    for row in powj["probability_tables"]["out_of_band"]["rows"]:
        mult = row["cost_ratio_vs_model"]
        got = interval_prob(B, q / Decimal(str(mult)), lo_x, hi_x)
        R.check("区间外 ×%.4g" % mult, got, row["p_binom"], 1e-6, atol=1e-18)

    # Delta 读数偏倚 E[Delta_hat]（跳过 k=0）
    tbl = pmf_table(B, q, 90)
    import math
    bias = sum(float(tbl[k]) * math.log2(float(lam0) / k) for k in range(1, 91))
    R.check("E[Delta_hat] 偏倚(bit)", bias, pre["jensen_bias_bits_at_model"], 2e-3)

    # Delta 置信区间端点（Binomial 精确反演）
    ln2 = Decimal(2).ln()

    def delta_at(q_sol):
        return float((Decimal(lam0).ln() - (Decimal(B) * q_sol).ln()) / ln2)

    d26 = delta_at(solve_q_for_tail_ge(B, 26, alpha))
    d27 = delta_at(solve_q_for_tail_ge(B, 27, alpha))
    d45 = delta_at(solve_q_for_tail_le(B, 45, alpha))
    d46 = delta_at(solve_q_for_tail_le(B, 46, alpha))
    print("Delta 区间自洽性（应 >1 / <1 / >-1 / <-1）：")
    print("  X=26 上界 %.4f   X=27 上界 %.4f   X=45 下界 %.4f   X=46 下界 %.4f"
          % (d26, d27, d45, d46))
    ok_ci = d26 > 1 and d27 < 1 and d45 > -1 and d46 < -1
    print("  -> %s" % ("OK" if ok_ci else "**FAIL**"))
    if not ok_ci:
        R.bad += 1

    R.show()
    print("统计复算：%s（%d 项不符）" % ("PASS" if R.bad == 0 else "FAIL", R.bad))

    # 可选：zip 校验
    if len(sys.argv) > 1:
        zpath = sys.argv[1]
        print()
        print("=" * 96)
        print("zip 校验：%s" % zpath)
        tmp = tempfile.mkdtemp(prefix="s5_recheck_")
        with zipfile.ZipFile(zpath) as z:
            z.extractall(tmp)
        root = os.path.join(tmp, "c3_scaling")
        if not os.path.isdir(root):
            root = tmp
        r = subprocess.run(["shasum", "-a", "256", "-c", "results/s5_freeze_manifest.sha256"],
                           cwd=root, capture_output=True, text=True)
        okn = sum(1 for ln in r.stdout.splitlines() if ln.endswith(": OK"))
        badn = [ln for ln in r.stdout.splitlines() if not ln.endswith(": OK")]
        print("manifest 校验：%d 项 OK，%d 项异常" % (okn, len(badn)))
        for ln in badn:
            print("  ", ln)
        s = subprocess.run([sys.executable, "s5_seal_check.py"], cwd=root, capture_output=True, text=True)
        print("SEAL 校验：%s" % (s.stdout.strip().splitlines()[-1] if s.stdout.strip() else s.stderr.strip()))
        t = subprocess.run([sys.executable, "s5_analyze_selftest.py"], cwd=root, capture_output=True, text=True)
        print("自测：%s" % (t.stdout.strip().splitlines()[-1] if t.stdout.strip() else "无输出"))
        if okn != 26 or badn or s.returncode != 0 or t.returncode != 0:
            R.bad += 1

    return 0 if R.bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())