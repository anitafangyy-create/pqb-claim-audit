#!/usr/bin/env python3
"""s5_equiv_lib.py — S5 等价检验的核心数学（纯标准库，单一真值来源）

被 s5_power_equiv.py（功效/校准）与 s5_analyze.py（正式判定）共同 import，
保证"校准用的检验"与"正式判定用的检验"逐位相同，不存在两份实现漂移。

定义（全部写死在预注册里）：
  X        = 固定预算扫描中"至少命中一个 variant 的批"的计数
  q_m      = 1-(1-2^-k)^m          每批命中概率
  lambda_0 = N * q_m               模型预测的期望命中数（冻结值）
  y_hat    = log2(m*N / X)         每次命中的哈希数，取 log2（与 S4 的 y_j 同口径）
  Delta    = y_hat - k             相对模型预测的位偏移；Delta>0 表示实际更贵

检验（TOST，双侧等价）：
  H0_low : Delta <= -delta   H0_high : Delta >= +delta
  拒绝 H0_low  需 Delta_lo > -delta，其中 Delta_lo = log2(lambda_0 / X_hi)
  拒绝 H0_high 需 Delta_hi < +delta，其中 Delta_hi = log2(lambda_0 / X_lo)
  (X_lo, X_hi) 为 X 在 lambda_0 下的精确等尾泊松区间，每尾 alpha。
  因为 Delta(x) 关于 x 严格单调递减，区间映射是精确的，不含正态近似。
  两侧都拒绝才判等价。
"""
import math

# ---------- 泊松分布 ----------


def _gser(a, x):
    """正则化下不完全 gamma P(a,x)，级数法（x < a+1）。"""
    gln = math.lgamma(a)
    ap = a
    s = 1.0 / a
    d = s
    for _ in range(1000):
        ap += 1.0
        d *= x / ap
        s += d
        if abs(d) < abs(s) * 1e-16:
            break
    return s * math.exp(-x + a * math.log(x) - gln)


def _gcf(a, x):
    """正则化上不完全 gamma Q(a,x)，连分式（x >= a+1，Lentz 法）。"""
    gln = math.lgamma(a)
    tiny = 1e-300
    b = x + 1.0 - a
    c = 1.0 / tiny
    d = 1.0 / b
    h = d
    for i in range(1, 1000):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        de = d * c
        h *= de
        if abs(de - 1.0) < 1e-16:
            break
    return math.exp(-x + a * math.log(x) - gln) * h


def poisson_cdf(k, lam):
    """P(X <= k) for X~Poisson(lam)，用 Q(k+1, lam) 实现，对大 lam 数值稳定。"""
    if k < 0:
        return 0.0
    a = k + 1.0
    x = float(lam)
    if x <= 0.0:
        return 1.0
    if x < a + 1.0:
        return 1.0 - _gser(a, x)
    return _gcf(a, x)


def poisson_ci(x, alpha):
    """X 的精确等尾区间 (lo, hi)：P(X>=x|lo)=alpha, P(X<=x|hi)=alpha。

    lo 解 P(X <= x-1 | lo) = 1-alpha（关于 lam 单调递增）
    hi 解 P(X <= x   | hi) = alpha  （关于 lam 单调递减）
    """
    if x == 0:
        lo = 0.0
    else:
        # cdf(x-1, lam) 关于 lam 单调递减；根满足 cdf=1-alpha
        a, b = 0.0, float(x) + 10.0 * math.sqrt(x) + 20.0
        while poisson_cdf(x - 1, b) > 1.0 - alpha:
            b *= 2.0
        for _ in range(200):
            mid = 0.5 * (a + b)
            if poisson_cdf(x - 1, mid) > 1.0 - alpha:
                a = mid
            else:
                b = mid
        lo = 0.5 * (a + b)
    if x == 0:
        hi = -math.log(alpha)  # P(X<=0|hi)=e^-hi=alpha
    else:
        a, b = 0.0, float(x) + 20.0 * math.sqrt(x) + 50.0
        while poisson_cdf(x, b) > alpha:
            b *= 2.0
        for _ in range(200):
            mid = 0.5 * (a + b)
            if poisson_cdf(x, mid) > alpha:
                a = mid
            else:
                b = mid
        hi = 0.5 * (a + b)
    return lo, hi


# ---------- 位偏移 ----------


def delta_of_x(x, lam0):
    """Delta(x) = log2(m*N/x) - k = log2(lam0/x)，因 (m*N)/2^k = lam0。"""
    if x <= 0:
        return float("inf")
    return math.log2(lam0 / x)


def q_m(k, m):
    return 1.0 - (1.0 - 2.0 ** (-k)) ** m


# ---------- 判定 ----------


def decide(x, lam0, delta, alpha):
    """返回完整判定记录。不做任何四舍五入后再比较。"""
    x_lo, x_hi = poisson_ci(x, alpha)
    d_hat = delta_of_x(x, lam0)
    d_lo = delta_of_x(x_hi, lam0)   # x 大 -> 便宜 -> Delta 小
    d_hi = delta_of_x(x_lo, lam0)
    rej_low = d_lo > -delta
    rej_high = d_hi < delta
    return {
        "x": x,
        "x_ci": [x_lo, x_hi],
        "delta_hat": d_hat,
        "delta_ci": [d_lo, d_hi],
        "reject_H0_low": rej_low,
        "reject_H0_high": rej_high,
        "equivalence_declared": bool(rej_low and rej_high),
    }


def pass_range(lam0, delta, alpha, xmax=800):
    """[已弃用于正式判定] 泊松近似下的通过集。保留用于 Binomial 对照。

    因 Delta_lo 与 Delta_hi 都随 x 单调递减，通过集必为连续整数区间，
    故只需扫一遍确定两端，之后功效/判定都退化为区间判定，避免重复反演。
    返回 None 表示通过集为空。
    """
    lo_ok = []
    for x in range(0, xmax + 1):
        x_lo, x_hi = poisson_ci(x, alpha)
        d_lo = delta_of_x(x_hi, lam0)
        d_hi = delta_of_x(x_lo, lam0)
        if d_lo > -delta and d_hi < delta:
            lo_ok.append(x)
    if not lo_ok:
        return None
    return (lo_ok[0], lo_ok[-1])


def pass_prob(lam_true, lam0, delta, alpha, xmax=800):
    """解析法通过率：P(X in pass_range | lam_true)。无任何近似。"""
    rng = pass_range(lam0, delta, alpha, xmax)
    if rng is None:
        return 0.0
    lo, hi = rng
    return max(0.0, poisson_cdf(hi, lam_true) - poisson_cdf(lo - 1, lam_true))

# ===================== 精确 Binomial（正式抽样模型） =====================
# 实际机制：固定 B 个批次，每批是否至少命中一个 variant 是 Bernoulli(q)，
# 故 X ~ Binomial(B, q) 是精确分布；Poisson 只是近似。
# 以下实现不依赖 n 的大小（用 log(n!/(n-k)!) 的逐步累加，避免 lgamma 大数相减）。


def binomial_logpmf(k, n, p):
    """log P(X=k), X~Binomial(n,p)。k 远小于 n 时数值稳定。"""
    if k < 0 or k > n:
        return float("-inf")
    s = 0.0
    for j in range(k):
        s += math.log1p(-j / n)
    return s + k * math.log(n * p) - math.lgamma(k + 1) + (n - k) * math.log1p(-p)


def binomial_cdf(k, n, p, kmax=None):
    """P(X<=k), X~Binomial(n,p)。用 log 域逐项累加，避免下溢。"""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    k = int(k)
    logs = [binomial_logpmf(i, n, p) for i in range(k + 1)]
    m = max(logs)
    return math.exp(m) * sum(math.exp(v - m) for v in logs)


def binomial_sf(k, n, p):
    """P(X>=k) = 1 - P(X<=k-1)。"""
    return 1.0 - binomial_cdf(k - 1, n, p)


def binom_pass_range(n, q0, delta, alpha, xmax=200):
    """Binomial 模型下的等价接受域。

    与 Poisson 版同构：拒绝 H0:Delta>=+delta 需 X_lo > lam0/2^delta，
    即 P(X>=x | q0/2^delta) < alpha；拒绝 H0:Delta<=-delta 需
    P(X<=x | q0*2^delta) < alpha。两式同时成立才算通过。
    """
    ok = []
    for x in range(0, xmax + 1):
        hi_ok = binomial_sf(x, n, q0 / 2.0 ** delta) < alpha
        lo_ok = binomial_cdf(x, n, q0 * 2.0 ** delta) < alpha
        if hi_ok and lo_ok:
            ok.append(x)
    if not ok:
        return None
    return (ok[0], ok[-1])


def binom_pass_prob(q_true, n, q0, delta, alpha, region=None, xmax=200):
    """Binomial 模型下的通过概率（精确，无近似）。"""
    if region is None:
        region = binom_pass_range(n, q0, delta, alpha, xmax)
    if region is None:
        return 0.0
    lo, hi = region
    return max(0.0, binomial_cdf(hi, n, q_true) - binomial_cdf(lo - 1, n, q_true))
