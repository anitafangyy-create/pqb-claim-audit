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
    """Binomial 模型下的等价接受域（正式判据的紧凑形式）。

    与 Poisson 版同构：拒绝 H0:Delta>=+delta 需上尾 P(X>=x|q0/2^delta) < alpha；
    拒绝 H0:Delta<=-delta 需下尾 P(X<=x|q0*2^delta) < alpha。两式同时成立才算通过。
    用递推+CDF 快速路径，与 binom_tost 逐位同源。
    """
    ok = []
    for x in range(0, xmax + 1):
        hi_ok = binom_sf_fast(x, n, q0 / 2.0 ** delta) < alpha
        lo_ok = binom_cdf_fast(x, n, q0 * 2.0 ** delta) < alpha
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
    return max(0.0, binom_cdf_fast(hi, n, q_true) - binom_cdf_fast(lo - 1, n, q_true))


# ---------- Binomial 的快速稳定路径（正式判定使用）----------
# 上面 binomial_logpmf 对每个 k 从 0 累加到 k，O(k^2)，用于独立对照；
# 正式路径改用递推 logpmf(k+1)-logpmf(k)=log(n-k)-log(k+1)+log p-log(1-p)，
# 每步 O(1)，全程无大数相减，随后在 log 域缩放求和得 CDF。
# 截断点 kmax 取 lam+10*sqrt(lam)+60，对 lam<=200 尾部概率 <1e-40，
# 归一化后对 k<=46 的影响远低于 1e-15。


def binom_logpmf_series(n, p, kmax):
    """返回 [log P(X=0),...,log P(X=kmax)]，用递推，避免 lgamma 大数相减。"""
    lp = math.log(p)
    lq = math.log1p(-p)
    out = [0.0] * (kmax + 1)
    out[0] = n * lq
    for k in range(kmax):
        out[k + 1] = out[k] + math.log(n - k) + lp - math.log(k + 1) - lq
    return out


def _kmax_for(n, p):
    lam = n * p
    return int(lam + 10.0 * math.sqrt(lam) + 60.0)


def binom_cumulative(n, p, kmax=None):
    """返回 (cum, kmax)，cum[k]=P(X<=k) 归一化到 [0,kmax]。"""
    if kmax is None:
        kmax = _kmax_for(n, p)
    l = binom_logpmf_series(n, p, kmax)
    mx = max(l)
    w = [math.exp(v - mx) for v in l]
    s = sum(w)
    cum = []
    acc = 0.0
    for v in w:
        acc += v
        cum.append(acc / s)
    return cum, kmax


def binom_cdf_fast(k, n, p, kmax=None):
    cum, km = binom_cumulative(n, p, kmax)
    if k < 0:
        return 0.0
    if k >= km:
        return 1.0
    return cum[int(k)]


def binom_sf_fast(k, n, p, kmax=None):
    """P(X>=k)。"""
    return 1.0 - binom_cdf_fast(k - 1, n, p, kmax)


def binom_tost(x, n, q0, delta, alpha):
    """正式判据：精确 Binomial 的两侧单尾检验。

    H0_high: Delta >= +delta （实际比模型贵）；在 Delta=+delta 处 lam=lam0/2^delta，
             该假设下 X 反而更小，故用上尾 P(X>=x | q0/2^delta)。
    H0_low : Delta <= -delta （实际比模型便宜）；在 Delta=-delta 处 lam=lam0*2^delta，
             该假设下 X 反而更大，故用下尾 P(X<=x | q0*2^delta)。
    两侧 p 都 < alpha 才拒绝两个原假设、宣判等价。
    """
    q_hi = q0 / 2.0 ** delta
    q_lo = q0 * 2.0 ** delta
    p_high = binom_sf_fast(x, n, q_hi)
    p_low = binom_cdf_fast(x, n, q_lo)
    return {
        "p_high_side": p_high,
        "p_low_side": p_low,
        "alpha": alpha,
        "reject_H0_high": p_high < alpha,
        "reject_H0_low": p_low < alpha,
        "equivalence_declared": bool(p_high < alpha and p_low < alpha),
    }


def binom_delta_ci(x, n, q0, alpha, iters=120):
    """Delta 的精确等尾区间（Binomial 反演），仅作报告读数。

    q_lo 解 P(X>=x | q_lo)=alpha（P(X>=x|q) 关于 q 递增，故根在左端附近）；
    q_hi 解 P(X<=x | q_hi)=alpha（P(X<=x|q) 关于 q 递减）。
    Delta = log2(lam0/(n q))，故区间为 [log2(lam0/(n q_hi)), log2(lam0/(n q_lo))]。
    返回 None 表示边界不可达（x=0 时下界为 -inf）。
    """

    def f_lo(q):   # 关于 q 递增
        return binom_sf_fast(x, n, q) - alpha

    def f_hi(q):   # 关于 q 递减
        return binom_cdf_fast(x, n, q) - alpha

    def bisect(f, increasing, lo, hi):
        for _ in range(iters):
            mid = 0.5 * (lo + hi)
            v = f(mid)
            if (v < 0) == increasing:
                lo = mid
            else:
                hi = mid
        return 0.5 * (lo + hi)

    q_lo_bound, q_hi_bound = None, None
    if x > 0:
        q_lo_bound = bisect(f_lo, True, q0 * 1e-9, q0 * 1e3)
    q_hi_bound = bisect(f_hi, False, q0 * 1e-9, q0 * 1e3)
    lam_lo = None if q_lo_bound is None else n * q_lo_bound
    lam_hi = n * q_hi_bound
    return {
        "lam_ci": [lam_lo, lam_hi],
        "delta_ci": [None if lam_hi <= 0 else math.log2(q0 * n / lam_hi),
                     None if lam_lo is None else math.log2(q0 * n / lam_lo)],
    }


# ===================== 冻结链（seal）校验 =====================
# 设计要点（避免循环哈希）：
#   manifest 列出被冻结文件的 sha256，manifest 自身与 SEAL 不在其中；
#   SEAL 记录 prereg 与 manifest 的 sha256 + 冻结序列号 + 冻结时间；
#   SEAL 不被任何文件记录，故链条有终点、无环。
# 哈希只能证明内容未变，不能证明生成时间；时间证据需另行留存。


def sha256_file(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
    return h.hexdigest()


def read_manifest(path):
    """解析 sha256sum 格式清单，返回 [(sha, relpath)]，忽略空行与 # 注释。"""
    out = []
    for line in open(path, encoding="utf-8"):
        s = line.rstrip("\n")
        if not s.strip() or s.lstrip().startswith("#"):
            continue
        sha, _, p = s.partition("  ")
        if not p:
            sha, _, p = s.partition(" ")
        out.append((sha.strip(), p.strip()))
    return out


def verify_seal(prereg_path, manifest_path, seal_path, check_files=True):
    """校验冻结链。返回 dict：ok / reasons / details。

    检查项：
      1. seal.prereg_sha256 == sha256(prereg)
      2. seal.manifest_sha256 == sha256(manifest)
      3. manifest 中每个文件的实际 sha256 与清单一致
      4. manifest 不含 manifest 自身或 SEAL（防循环）
    """
    import json
    import os
    reasons = []
    det = {}
    if not os.path.exists(seal_path):
        return {"ok": False, "reasons": [f"SEAL 缺失: {seal_path}"], "details": det}
    seal = json.load(open(seal_path))
    if not os.path.exists(prereg_path):
        return {"ok": False, "reasons": [f"prereg 缺失: {prereg_path}"], "details": det}
    if not os.path.exists(manifest_path):
        return {"ok": False, "reasons": [f"manifest 缺失: {manifest_path}"], "details": det}

    sp = sha256_file(prereg_path)
    sm = sha256_file(manifest_path)
    det["prereg_sha256_actual"] = sp
    det["prereg_sha256_sealed"] = seal.get("prereg_sha256")
    det["manifest_sha256_actual"] = sm
    det["manifest_sha256_sealed"] = seal.get("manifest_sha256")
    det["seal_sequence"] = seal.get("sequence")
    det["frozen_at_utc"] = seal.get("frozen_at_utc")
    if sp != seal.get("prereg_sha256"):
        reasons.append("prereg 哈希与 SEAL 不符（预注册在执行后被改动）")
    if sm != seal.get("manifest_sha256"):
        reasons.append("manifest 哈希与 SEAL 不符（清单在执行后被改动）")

    entries = read_manifest(manifest_path)
    det["manifest_entries"] = len(entries)
    base = os.path.dirname(os.path.abspath(manifest_path))
    # 清单相对 c3_scaling 根目录；manifest 位于 results/ 下
    root = os.path.dirname(base)
    for sha, p in entries:
        if p.endswith("s5_freeze_manifest.sha256") or p.endswith("s5_SEAL.json"):
            reasons.append(f"manifest 出现自引用条目: {p}")
        if not check_files:
            continue
        full = p if os.path.isabs(p) else os.path.join(root, p)
        if not os.path.exists(full):
            reasons.append(f"清单文件缺失: {p}")
            continue
        a = sha256_file(full)
        if a != sha:
            reasons.append(f"哈希不符: {p}")
    return {"ok": not reasons, "reasons": reasons, "details": det}
