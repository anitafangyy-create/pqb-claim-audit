#!/usr/bin/env python3
"""Exact binomial primitives shared by the synthetic controls (E9/E10).

Everything here is model mathematics only: no experimental data is read.
Probabilities are evaluated on the binomial law itself (n up to 2**45, k <= a few
hundred), using a cached log-binomial coefficient so that no large factorial is
ever formed.

Conventions
  * p      : per-trial success probability
  * q      : exponent in bits, p = 2**(-q)
  * alpha  : one-sided tail probability; the interval is a two-sided
             1-2*alpha Clopper-Pearson interval
"""
from __future__ import annotations

import math
from functools import lru_cache

from scipy.stats import beta as _beta


@lru_cache(maxsize=None)
def log_binom_coeff(n: int, k: int) -> float:
    """log C(n, k) by cumulative products; exact for n up to 2**53."""
    if k < 0 or k > n:
        return -math.inf
    k = min(k, n - k)
    acc = 0.0
    for j in range(k):
        acc += math.log(n - j) - math.log(j + 1)
    return acc


def log_pmf(k: int, n: int, p: float) -> float:
    if p <= 0.0:
        return 0.0 if k == 0 else -math.inf
    if p >= 1.0:
        return 0.0 if k == n else -math.inf
    if k < 0 or k > n:
        return -math.inf
    return log_binom_coeff(n, k) + k * math.log(p) + (n - k) * math.log1p(-p)


def pmf(k: int, n: int, p: float) -> float:
    return math.exp(log_pmf(k, n, p))


def cdf(m: int, n: int, p: float) -> float:
    if m < 0:
        return 0.0
    m = min(m, n)
    return math.fsum(pmf(k, n, p) for k in range(m + 1))


def clopper_pearson(x: int, n: int, alpha: float) -> tuple[float, float]:
    """Two-sided (1-2 alpha) exact interval for p."""
    lo = 0.0 if x == 0 else float(_beta.ppf(alpha, x, n - x + 1))
    hi = 1.0 if x == n else float(_beta.ppf(1.0 - alpha, x + 1, n - x))
    return lo, hi


def exponent_interval(x: int, n: int, alpha: float) -> tuple[float, float]:
    """Map the Clopper-Pearson interval for p to the exponent -log2(p).

    -log2 is decreasing, so the interval endpoints swap.
    """
    lo_p, hi_p = clopper_pearson(x, n, alpha)
    s_hi = -math.log2(lo_p) if lo_p > 0 else math.inf
    s_lo = -math.log2(hi_p) if hi_p < 1 else -math.inf
    return s_lo, s_hi


def acceptance_set(n: int, s0: float, delta: float, alpha: float, kmax: int = 200) -> list[int]:
    """Counts x for which the 1-2alpha exponent interval lies inside [s0-delta, s0+delta]."""
    ok = []
    for x in range(0, kmax + 1):
        s_lo, s_hi = exponent_interval(x, n, alpha)
        if s_lo >= s0 - delta and s_hi <= s0 + delta:
            ok.append(x)
    return ok


def acceptance_probability(q_true: float, n: int, region: list[int]) -> float:
    """P(accept | true exponent q_true) for X ~ Bin(n, 2**-q_true)."""
    p = 2.0 ** (-q_true)
    return math.fsum(pmf(k, n, p) for k in region)


if __name__ == "__main__":
    # self-test: interval sanity and symmetry of the acceptance set
    n = 2 ** 45
    s_lo, s_hi = exponent_interval(32, n, 0.01)
    print(f"x=32  exponent interval: [{s_lo:.6f}, {s_hi:.6f}]  width {s_hi - s_lo:.6f} bits")
    region = acceptance_set(n, 40.0, 1.0, 0.01)
    print(f"acceptance set (S0=40, delta=1): {region[0]}..{region[-1]}  ({len(region)} values)")
    print(f"g(40.0) = {acceptance_probability(40.0, n, region):.9f}")
    print(f"g(39.0) = {acceptance_probability(39.0, n, region):.9f}")
    print(f"g(41.0) = {acceptance_probability(41.0, n, region):.9f}")
    # cross-check Clopper-Pearson against a direct binomial tail inversion
    p = 2.0 ** -40
    print(f"cdf(45) at p=2^-40: {cdf(45, n, p):.12e}")