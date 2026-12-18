#!/usr/bin/env python3
"""S4 power simulation used to freeze the v1.3 statistical design.

Run rule per band: keep running complete batches until H_j batch-hits accumulate.
B_j ~ negative binomial(H_j, q_j), q_j = 1-(1-2^-k_j)^m with m = 12.

Gate 1 (joint goodness of fit, one global test, no leftover multiplicity):
    T = sum_j (B_j - E[B_j])^2 / Var(B_j), Var = H_j(1-q_j)/q_j^2, df = 4
    agree with theory when T <= chi2_{0.95, df=4} = 9.487729.

Gate 2 (slope, 99% CI fully inside [0.95, 1.05]):
    weighted least squares slope b, weight w_j = 1/sigma_j^2 = H_j (ln2)^2
    (variance known from the model, not estimated from residuals)
    SE_b = 1/sqrt(sum w_j (k_j - kbar_w)^2), CI99 = b +- 2.575829 SE_b.

Scenarios: null model; global slope inflation e; single-band k=32 inflation r.
"""
import json
import math
import numpy as np

K = np.array([8.0, 16.0, 24.0, 32.0])
M = 12
LN2 = math.log(2.0)
CHI2_95_DF4 = 9.487729
Z99 = 2.5758293035489004
TOL = 0.05
REPS = 20000
SEED = 20261202


def qm(k, m=M):
    return 1.0 - (1.0 - 2.0 ** (-np.asarray(k, dtype=float))) ** m


def slope_gate(H, y):
    w = H * LN2 ** 2
    s0 = w.sum()
    kbar = (w * K).sum() / s0
    ybar = (w * y).sum(axis=1) / s0
    Sxx = (w * (K - kbar) ** 2).sum()
    b = (w * (K - kbar) * (y - ybar[:, None])).sum(axis=1) / Sxx
    se = 1.0 / math.sqrt(Sxx)
    hw = Z99 * se
    return b, se, hw, (np.abs(b - 1.0) <= TOL - hw)


def simulate(H, reps, scale=None, band_infl=None, rng=None):
    q_null = qm(K)                 # model prediction, always the null
    q_alt = q_null.copy()          # sampling probability, may be perturbed
    if scale is not None:
        q_alt = q_alt * 2.0 ** (-scale * K)
    if band_infl is not None:
        q_alt[band_infl[0]] *= band_infl[1]
    B = np.empty((reps, 4))
    for j in range(4):
        B[:, j] = rng.negative_binomial(H[j], q_alt[j], reps) + H[j]
    EB = H / q_null
    VarB = H * (1.0 - q_null) / q_null ** 2
    T = ((B - EB) ** 2 / VarB).sum(axis=1)
    pass_fit = T <= CHI2_95_DF4
    y = np.log2(M * B / H)
    b, se, hw, pass_slope = slope_gate(H, y)
    return dict(T=T, b=b, se=se, hw=hw, pass_fit=pass_fit, pass_slope=pass_slope)


def summarize(name, H, res):
    return dict(
        config=name,
        H_per_band=H.tolist(),
        fit_pass_rate=float(res["pass_fit"].mean()),
        slope_pass_rate=float(res["pass_slope"].mean()),
        both_pass_rate=float((res["pass_fit"] & res["pass_slope"]).mean()),
        slope_se=float(res["se"]),
        slope_ci99_halfwidth=float(res["hw"]),
        slope_mean=float(res["b"].mean()),
        slope_sd=float(res["b"].std(ddof=1)),
    )


def main():
    rng = np.random.default_rng(SEED)
    H_new = np.array([1000.0, 1000.0, 1000.0, 200.0])
    H_old = np.array([100.0, 100.0, 100.0, 100.0])
    H_mid = np.array([200.0, 200.0, 200.0, 100.0])

    out = {
        "design": dict(k_bands=K.tolist(), m=M, reps=REPS, seed=SEED,
                       fit_test="chi2 df=4 at alpha=0.05, single global test",
                       slope_test="WLS, model-derived variances, 99% CI inside [0.95,1.05]",
                       chi2_95_df4=CHI2_95_DF4, z99=Z99),
        "precision": {}, "power_null": {}, "power_alt_slope": {}, "power_alt_band": {},
    }

    configs = [("v1.2_100_100_100_100", H_old),
               ("v1.3_200_200_200_100", H_mid),
               ("v1.3_1000_1000_1000_200", H_new)]

    for nm, H in configs:
        w = H * LN2 ** 2
        s0 = w.sum()
        kbar = (w * K).sum() / s0
        Sxx = (w * (K - kbar) ** 2).sum()
        exp_hashes = float(sum(h * (M / qm(k)) for h, k in zip(H, K)))
        out["precision"][nm] = dict(
            slope_se=round(1 / math.sqrt(Sxx), 6),
            slope_ci99_halfwidth=round(Z99 / math.sqrt(Sxx), 6),
            per_band_rate_rel_se_pct=[round(100 / math.sqrt(h), 2) for h in H],
            expected_hashes=exp_hashes,
            est_runtime_s=round(exp_hashes / 5.8972e9, 1),
        )

    for nm, H in [("v1.2", H_old), ("v1.3", H_new)]:
        out["power_null"][nm] = summarize(nm, H, simulate(H, REPS, rng=rng))

    for nm, H in [("v1.2", H_old), ("v1.3", H_new)]:
        for e in (0.02, 0.03, 0.04, 0.05, 0.06, 0.10):
            r = simulate(H, REPS, scale=e, rng=rng)
            out["power_alt_slope"]["%s_e%.2f" % (nm, e)] = dict(
                fit_pass_rate=float(r["pass_fit"].mean()),
                slope_reject_rate=float(1 - r["pass_slope"].mean()),
                slope_mean=round(float(r["b"].mean()), 5),
                slope_sd=round(float(r["b"].std(ddof=1)), 5),
            )

    for nm, H in [("v1.2", H_old), ("v1.3", H_new)]:
        for rr in (0.90, 1.10, 1.20, 1.50):
            r = simulate(H, REPS, band_infl=(3, rr), rng=rng)
            out["power_alt_band"]["%s_k32_x%.2f" % (nm, rr)] = dict(
                fit_reject_rate=float(1 - r["pass_fit"].mean()),
                slope_reject_rate=float(1 - r["pass_slope"].mean()),
            )

    with open("results/s4_power_sim.json", "w") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    for k in ("precision", "power_null", "power_alt_slope", "power_alt_band"):
        print(k)
        print(json.dumps(out[k], indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
