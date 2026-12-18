#!/usr/bin/env python3
"""Re-audit D0-D6 under rule revision 2 and confirm the frozen conclusions.

Writes new outputs and does not touch the revision-1 files:
    observed_outcomes_v2.csv      full-precision numbers, primary/secondary reasons
    comparison_report_v2.txt      same comparisons as revision 1 + the D2 count note

The expectations compared against are the frozen expected_outcomes.csv; revision 2
must reproduce every state, so a difference here is a defect, not a revision.

Run: python3 run_controls_v2.py
"""
from __future__ import annotations

import csv
import json
import shutil
import sys
import tempfile
from pathlib import Path

import stats_core as S
from evaluate_v2 import evaluate_run

HERE = Path(__file__).resolve().parent
SCENARIOS = [f"D{i}" for i in range(6)]
FAILS: list[str] = []


def expected() -> dict[str, dict]:
    with open(HERE / "expected_outcomes.csv", encoding="utf-8") as fh:
        return {r["scenario"]: r for r in csv.DictReader(fh)}


def binom_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    return S.clopper_pearson(k, n, alpha / 2.0)


def main() -> None:
    exp = expected()
    rows = []
    totals = {}

    for name in SCENARIOS:
        res = evaluate_run(HERE / name)
        n = res["numbers"].get("n")
        x = res["numbers"].get("x")
        if name in ("D0", "D1", "D3", "D4", "D5") and x != 32:
            FAILS.append(f"{name}: expected the conditioned baseline X=32, got {x}")
        if name == "D2" and x != 33:
            FAILS.append(f"D2: expected X=33 after the duplication intervention, got {x}")
        totals[name] = x
        ok = res["state"] == exp[name]["expected_state"] and res["rule"] == exp[name]["expected_rule"]
        if not ok:
            FAILS.append(f"{name}: {res['state']}/{res['rule']} != "
                         f"{exp[name]['expected_state']}/{exp[name]['expected_rule']}")
        rows.append({"scenario": name, "kind": "single", **res["dimensions"],
                     "state": res["state"], "rule": res["rule"],
                     "primary_reason": res["primary_reason"],
                     "secondary_reasons": ";".join(res["secondary_reasons"]),
                     "x": x, "n": n,
                     "p_hat": res["numbers"].get("p_hat_sci", ""),
                     "exponent": res["numbers"].get("exponent", ""),
                     "ci_lo": res["numbers"].get("ci_lo", ""),
                     "ci_hi": res["numbers"].get("ci_hi", ""),
                     "expected_state": exp[name]["expected_state"],
                     "match": "yes" if ok else "NO"})

    d6 = {}
    for arm, key in (("A", "expected_verified_rate_A"), ("B", "expected_verified_rate_B")):
        reps = len(list((HERE / "D6" / "reps").glob(f"rep*_{arm}")))
        counts: dict[str, int] = {}
        rules: dict[str, int] = {}
        for i in range(reps):
            r = evaluate_run(HERE / "D6" / "reps" / f"rep{i:03d}_{arm}")
            counts[r["state"]] = counts.get(r["state"], 0) + 1
            rules[r["rule"]] = rules.get(r["rule"], 0) + 1
        verified = counts.get("Verified within scope", 0)
        bad = counts.get("Inconsistent", 0) + counts.get("Conditional", 0)
        theory = float(exp["D6"][key])
        lo, hi = binom_ci(verified, reps)
        if bad:
            FAILS.append(f"D6 {arm}: {bad} defective states under no-defect material")
        if not lo <= theory <= hi:
            FAILS.append(f"D6 {arm}: rate CI [{lo:.4f},{hi:.4f}] excludes theory {theory:.6f}")
        d6[arm] = {"counts": counts, "rules": rules, "n": reps, "rate": verified / reps,
                   "ci": (lo, hi), "theory": theory}
        rows.append({"scenario": f"D6_{arm}", "kind": "replication",
                     "equivalence": "mixed", "integrity": "Pass", "provenance": "Verified",
                     "premises": "Verified", "summaries": "Consistent",
                     "provenance_gap_essential": "false",
                     "state": f"Verified={verified}/{reps}, Insufficient={counts.get('Insufficient evidence', 0)}",
                     "rule": ";".join(f"{k}={v}" for k, v in sorted(rules.items())),
                     "primary_reason": "statistical_nonestablishment (failed runs only)",
                     "secondary_reasons": "",
                     "x": "", "n": "",
                     "p_hat": "", "exponent": "", "ci_lo": "", "ci_hi": "",
                     "expected_state": "rate within CI of theory",
                     "match": "yes" if lo <= theory <= hi and not bad else "NO"})

    # behavioural guarantees, revision 2
    a = json.dumps(evaluate_run(HERE / "D3"), sort_keys=True, ensure_ascii=False)
    b = json.dumps(evaluate_run(HERE / "D3"), sort_keys=True, ensure_ascii=False)
    determinism = a == b
    with tempfile.TemporaryDirectory() as tmp:
        neutral = Path(tmp) / "X_7c41"
        shutil.copytree(HERE / "D1", neutral)
        blind = (json.dumps(evaluate_run(neutral), sort_keys=True, ensure_ascii=False)
                 == json.dumps(evaluate_run(HERE / "D1"), sort_keys=True, ensure_ascii=False))
    if not determinism:
        FAILS.append("determinism (v2)")
    if not blind:
        FAILS.append("label blindness (v2)")
    d3 = evaluate_run(HERE / "D3")
    precedence = (d3["dimensions"]["equivalence"] == "Pass"
                  and d3["dimensions"]["provenance"] == "Missing"
                  and d3["state"] == "Insufficient evidence")
    if not precedence:
        FAILS.append("precedence D3 (v2)")

    with open(HERE / "observed_outcomes_v2.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    lines = ["Synthetic control audit under rule revision 2", ""]
    for r in rows:
        lines.append(f"  {r['scenario']:<6} {r['state']:<42} rule={r['rule']:<6} match={r['match']}")
    lines += ["", f"aggregate counts: {totals}", "",
              "D6:",
              f"  arm A: rate={d6['A']['rate']:.4f} CI=[{d6['A']['ci'][0]:.4f},{d6['A']['ci'][1]:.4f}] "
              f"theory={d6['A']['theory']:.6f} states={d6['A']['counts']}",
              f"  arm B: rate={d6['B']['rate']:.4f} CI=[{d6['B']['ci'][0]:.4f},{d6['B']['ci'][1]:.4f}] "
              f"theory={d6['B']['theory']:.6f} states={d6['B']['counts']}",
              "",
              "Note on D2: the duplication intervention replaces one block with another block's",
              "stream, which changes the aggregate count from 32 to 33. The statistical decision",
              "is unchanged; the state is driven by R01 (integrity_fail), not by the count.",
              "",
              f"determinism: {'OK' if determinism else 'FAIL'}; "
              f"label blindness: {'OK' if blind else 'FAIL'}; "
              f"precedence (D3): {'OK' if precedence else 'FAIL'}",
              "",
              "Scope of this claim: revision 2 reproduces all frozen states; it does not",
              "establish detection of arbitrary unknown defects, nor inter-rater agreement",
              "of the manual claim classification."]
    report = "\n".join(lines) + "\n"
    (HERE / "comparison_report_v2.txt").write_text(report, encoding="utf-8")
    print(report)
    if FAILS:
        print("FAILURES:")
        for f in FAILS:
            print("  -", f)
        sys.exit(1)
    print("REVISION 2 REPRODUCES ALL FROZEN RESULTS")


if __name__ == "__main__":
    main()