#!/usr/bin/env python3
"""Model-only reference values for the D6 expectation (E9/E10).

Computes, from the model parameters alone and before any control run is
evaluated:

  * the acceptance set implied by the interval criterion;
  * the acceptance probability g(q) at the nominal exponent and at the two
    arm exponents used in D6, plus at the two one-bit null boundaries.

No control data is read here. The output is written to theory_reference.txt and
its values are copied into expected_outcomes.csv, which is hashed and frozen
before run_controls.py is executed.

Run: python3 theory_reference.py
"""
from __future__ import annotations

import math
from pathlib import Path

import stats_core as S

N = 2 ** 45
S0 = 40.0
DELTA = 1.0
ALPHA = 0.01
ARMS = {"A": 40.0, "B": 40.4}
NULL = {"lower_bound_39bit": 39.0, "upper_bound_41bit": 41.0}

HERE = Path(__file__).resolve().parent


def main() -> None:
    region = S.acceptance_set(N, S0, DELTA, ALPHA)
    lines = []
    add = lines.append
    add("Synthetic control design (model only; no data read)")
    add(f"  N = 2**45 = {N}, blocks = 32 x 2**40, nominal exponent S0 = {S0} bits")
    add(f"  tolerance delta = {DELTA} bit, alpha one-sided = {ALPHA}")
    add("")
    add(f"acceptance set implied by the 98% interval criterion: {region[0]}..{region[-1]} "
        f"({len(region)} counts)")
    add("  note: this coincides with the [27,45] region used in the PQB case study because the")
    add("        design mirrors it (expected hits 32, 1.0 bit tolerance, 1% one-sided alpha).")
    add("")
    add("acceptance probability g(q) = P(accept | true exponent q), exact binomial:")
    for label, q in list(ARMS.items()) + list(NULL.items()):
        g = S.acceptance_probability(q, N, region)
        add(f"  arm {label} / {label if label in NULL else ''} q = {q:>5.2f} bits : "
            f"g = {g:.9f}   (1-g = {1 - g:.9f})")
    add("")
    add("expected D6 state distribution (no defect injected; integrity checks are")
    add("deterministic functions of the generated files and therefore pass by construction):")
    for label, q in ARMS.items():
        g = S.acceptance_probability(q, N, region)
        add(f"  arm {label}: Verified within scope = {g:.6f}, Insufficient evidence = {1 - g:.6f}, "
            f"Conditional = 0, Inconsistent = 0")
    add("")
    add("cross-check of the binomial tail against a Poisson reference at the null boundary:")
    lam = N * 2.0 ** -39
    from scipy.stats import poisson
    add(f"  P(X<=45 | mean {lam:.1f}) binomial = {S.cdf(45, N, 2.0 ** -39):.12f}, "
        f"Poisson = {poisson.cdf(45, lam):.12f}")

    text = "\n".join(lines) + "\n"
    (HERE / "theory_reference.txt").write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()