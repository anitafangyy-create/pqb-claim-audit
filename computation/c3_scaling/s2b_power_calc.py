#!/usr/bin/env python3
"""S2b v1.3 budget / power calculator (exact Poisson two-sided alpha = 0.01).

For each candidate hash budget H (a plain integer number of hash evaluations),
the run is NB = floor(H / m) complete batches plus a tail of H mod m hashes,
m = 12, k = 16. Expected batch hits:
    lambda0 = NB * q_12 + q_tail,  q_m = 1 - (1 - 2^-k)^m
Acceptance (v1.2 style, unchanged): two-sided exact Poisson test, alpha = 0.01.
This script reports, for each budget: expected hits, runtime at 5.8972 GH/s,
the implied pass band (as a relative deviation), and exact power against
relative deviations of +-0.5% .. +-5%.
"""
import json
import math

K = 16
M = 12
GH = 5.8972e9
ALPHA = 0.01


def qm(m, k):
    p = 2.0 ** (-k)
    return 1.0 - (1.0 - p) ** m


def pois_pmf(lam, x):
    return math.exp(-lam + x * math.log(lam) - math.lgamma(x + 1.0))


def crit(lam, alpha=ALPHA):
    """Smallest lo and largest hi such that two-sided exact test has level alpha."""
    lo, hi = 0, int(lam + 20 * math.sqrt(lam) + 20)
    # two-sided symmetric-in-mass rejection: find bounds by tail mass
    cdf = 0.0
    a = 0
    while cdf + pois_pmf(lam, a) <= alpha / 2.0:
        cdf += pois_pmf(lam, a)
        a += 1
    lo = a - 1 if a > 0 else 0
    b = hi
    tail = 0.0
    while tail + pois_pmf(lam, b) <= alpha / 2.0:
        tail += pois_pmf(lam, b)
        b -= 1
    hi = b + 1
    return max(lo, 0), hi


def power(lam_true, lo, hi):
    """P(X < lo or X > hi) under Poisson(lam_true)."""
    c = 0.0
    for x in range(0, lo):
        c += pois_pmf(lam_true, x)
    # upper tail
    s = 0.0
    for x in range(hi + 1, int(lam_true + 25 * math.sqrt(lam_true) + 40) + 1):
        s += pois_pmf(lam_true, x)
    return c + s


def main():
    budgets = {1 << 30: "2^30", 1 << 31: "2^31", 1 << 32: "2^32"}
    out = {"k": K, "m": M, "alpha": ALPHA, "throughput_ghs": GH / 1e9, "budgets": {}}
    q12 = qm(M, K)
    for H, name in budgets.items():
        nb, tail = divmod(H, M)
        q4 = qm(tail, K)
        lam = nb * q12 + q4
        lo, hi = crit(lam)
        band_lo = lo / lam - 1.0
        band_hi = hi / lam - 1.0
        pw = {}
        for e in (0.005, 0.010, 0.015, 0.020, 0.030, 0.050):
            pw["%+.1f%%" % (100 * e)] = round(power(lam * (1 + e), lo, hi), 4)
            pw["%.1f%%" % (-100 * e)] = round(power(lam * (1 - e), lo, hi), 4)
        out["budgets"][name] = dict(
            hash_budget=H,
            n_batches=nb,
            tail=tail,
            expected_hits_batch=round(lam, 3),
            sigma=round(math.sqrt(lam), 3),
            sigma_over_lambda_pct=round(100 / math.sqrt(lam), 3),
            runtime_s=round(H / GH, 3),
            crit_low=lo,
            crit_high=hi,
            pass_band_pct=[round(100 * band_lo, 3), round(100 * band_hi, 3)],
            power=pw,
        )
    with open("results/s2b_power_calc.json", "w") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
