#!/usr/bin/env python3
"""S2b v1.3 frozen analysis script (numpy, vectorised).

Usage: python3 s2b_v13_analyze.py <measured.json> <hash_budget> <k>

Reads hits_batch from the measured JSON, recomputes lambda0 from the exact batch
model, builds the pmf-ordering two-sided acceptance region at alpha=0.01, and
emits the verdict. The proposition tested is: the observed batch-hit count is
consistent with the null model. It is NOT a claim that the true hit rate lies
within any percentage of the theoretical value.
"""
import json
import math
import sys
import numpy as np

ALPHA = 0.01
M = 12


def q_m(k, m=M):
    p = 2.0 ** (-k)
    return 1.0 - (1.0 - p) ** m


def lambda0(hash_budget, k):
    nb, tail = divmod(hash_budget, M)
    return nb * q_m(k) + q_m(k, tail), nb, tail


def build(lam):
    hi_x = int(lam + 20 * math.sqrt(lam) + 200)
    x = np.arange(hi_x + 1, dtype=float)
    lg = np.array([math.lgamma(i + 1.0) for i in range(hi_x + 1)])
    p = np.exp(-lam + x * math.log(lam) - lg)
    sp = np.sort(p)
    cum = np.cumsum(sp)
    idx = np.searchsorted(sp, p, side="right") - 1
    pval = np.minimum(cum[idx], 1.0)
    return x, pval


def main():
    path, budget, k = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    obs = json.load(open(path))["hits_batch"]
    lam, nb, tail = lambda0(budget, k)
    x, pval = build(lam)
    accept = pval >= ALPHA
    lo = int(x[accept][0])
    hi = int(x[accept][-1])
    p = float(pval[obs])
    verdict = "PASS (consistent with null)" if p >= ALPHA else "FAIL (inconsistent with null)"
    out = dict(
        measured_file=path, hash_budget=budget, k=k, m=M,
        n_batches=nb, tail=tail, lambda0=round(lam, 3), observed=obs,
        relative_deviation_pct=round(100 * (obs / lam - 1), 3),
        acceptance_region=[lo, hi], p_two=round(p, 5), alpha=ALPHA,
        verdict=verdict,
        proposition="H0 consistency test: observed batch-hit count vs exact batch model",
        precision_claim_allowed="none; a PASS does not certify the true rate to any percentage",
    )
    json.dump(out, open(path.replace(".json", "_verdict.json"), "w"), indent=2, ensure_ascii=False)
    print(json.dumps(out, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
