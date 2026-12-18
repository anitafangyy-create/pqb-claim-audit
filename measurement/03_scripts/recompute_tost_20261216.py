"""独立的 S5 统计设计复算（不读冻结脚本，只按 §4.3 的定义重算）。

用法： python3 recompute_tost_20261216.py
依赖： scipy（本机 1.14+ 可用）

复算内容：
  1. 接受域 [27,45] 是否为 alpha=0.01 的双侧 TOST 精确边界；
  2. 复合检验 size 是否等于两侧尾概率的最大值；
  3. 名义功效与四档偏离下的功效是否与冻结值一致。
"""
from scipy.stats import binom

N = 2 ** 45          # 冻结预算（哈希数）
P = 2 ** -40         # nbytes=5 的逐候选命中概率
ALPHA = 0.01

def p_hi(k, p):
    """P(X >= k)"""
    return binom.sf(k - 1, N, p)

def p_lo(k, p):
    """P(X <= k)"""
    return binom.cdf(k, N, p)

print("== 1. 接受域边界（每侧 alpha=0.01）")
for k in (26, 27):
    print("   P(X>=%2d | 工作/hit = 2^41) = %.9f  %s"
          % (k, p_hi(k, 2 ** -41), "拒绝 H0" if p_hi(k, 2 ** -41) <= ALPHA else "不拒绝"))
for k in (45, 46):
    print("   P(X<=%2d | 工作/hit = 2^39) = %.9f  %s"
          % (k, p_lo(k, 2 ** -39), "拒绝 H0" if p_lo(k, 2 ** -39) <= ALPHA else "不拒绝"))

print("\n== 2. 复合 size = max(两侧尾概率)")
size = max(p_hi(27, 2 ** -41), p_lo(45, 2 ** -39))
print("   重算 size = %.12f" % size)
print("   冻结 size = 0.007804651733")
print("   绝对差   = %.3e" % abs(size - 0.007804651733))

print("\n== 3. 功效（接受域内的真实覆盖概率）")
def power(mult):
    pp = P / mult           # 工作/hit 放大 mult 倍 <=> 命中概率缩小
    return p_lo(45, pp) - p_lo(26, pp)

frozen = {1.00: 0.822841, 1.15: 0.586638, 1.30: 0.341385, 1.50: 0.132979, 0.70: 0.496107}
for mult, fz in frozen.items():
    v = power(mult)
    print("   x%.2f  重算 %.9f   冻结 %.6f   差 %.2e   %s"
          % (mult, v, fz, abs(v - fz), "一致" if abs(v - fz) < 5e-7 else "不一致"))