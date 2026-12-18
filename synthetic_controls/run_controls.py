#!/usr/bin/env python3
"""Audit the synthetic controls and compare with the pre-registered expectations (E9).

Steps
  1. audit D0-D5 with evaluate.evaluate_run (path only; no scenario label passed in);
  2. audit the D6 replications and aggregate the state distribution per arm;
  3. compare with expected_outcomes.csv, which was written before this script ran;
  4. run the three behavioural guarantees:
       (a) determinism      - same input audited twice gives identical JSON;
       (b) label blindness  - a copy of a scenario under a neutral name gives the same result,
                              and evaluate.py contains no scenario identifier;
       (c) precedence       - D3 reports equivalence=Pass together with provenance=Missing
                              and state=Insufficient evidence;
  5. write observed_outcomes.csv and comparison_report.txt; exit 1 on any mismatch.

Run: python3 run_controls.py
"""
from __future__ import annotations

import csv
import json
import shutil
import sys
import tempfile
from pathlib import Path

import stats_core as S
from evaluate import evaluate_run

HERE = Path(__file__).resolve().parent
DIMS = ("equivalence", "integrity", "provenance", "premises", "summaries")
SCENARIOS = [f"D{i}" for i in range(6)]
FAILS: list[str] = []


def load_expected() -> dict[str, dict]:
    with open(HERE / "expected_outcomes.csv", encoding="utf-8") as fh:
        return {r["scenario"]: r for r in csv.DictReader(fh)}


def audit_single(name: str) -> dict:
    return evaluate_run(HERE / name)


def aggregate_arm(arm: str, reps: int) -> dict:
    counts: dict[str, int] = {}
    rules: dict[str, int] = {}
    for i in range(reps):
        res = evaluate_run(HERE / "D6" / "reps" / f"rep{i:03d}_{arm}")
        counts[res["state"]] = counts.get(res["state"], 0) + 1
        rules[res["rule"]] = rules.get(res["rule"], 0) + 1
    return {"counts": counts, "rules": rules, "n": reps}


def binom_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Two-sided (1-alpha) Clopper-Pearson interval; S.clopper_pearson takes the tail."""
    return S.clopper_pearson(k, n, alpha / 2.0)


def main() -> None:
    expected = load_expected()
    rows = []

    # 1. single scenarios
    for name in SCENARIOS:
        res = audit_single(name)
        exp = expected[name]
        ok = (res["state"] == exp["expected_state"] and res["rule"] == exp["expected_rule"])
        if not ok:
            FAILS.append(f"{name}: observed {res['state']}/{res['rule']} "
                         f"!= expected {exp['expected_state']}/{exp['expected_rule']}")
        rows.append({"scenario": name, "kind": "single", **res["dimensions"],
                     "state": res["state"], "rule": res["rule"],
                     "reason_code": res["reason_code"],
                     "observed_equivalence_note": json.dumps(res["numbers"], ensure_ascii=False),
                     "expected_state": exp["expected_state"], "match": "yes" if ok else "NO"})

    # 2. D6 arms
    d6 = {}
    for arm, rate_key in (("A", "expected_verified_rate_A"), ("B", "expected_verified_rate_B")):
        reps = len(list((HERE / "D6" / "reps").glob(f"rep*_{arm}")))
        agg = aggregate_arm(arm, reps)
        d6[arm] = agg
        verified = agg["counts"].get("Verified within scope", 0)
        insuff = agg["counts"].get("Insufficient evidence", 0)
        contradictory = agg["counts"].get("Inconsistent", 0) + agg["counts"].get("Conditional", 0)
        theory = float(expected["D6"][rate_key])
        lo, hi = binom_ci(verified, agg["n"])
        inside = lo <= theory <= hi
        if contradictory:
            FAILS.append(f"D6 arm {arm}: {contradictory} runs returned Inconsistent/Conditional "
                         "although no defect was injected")
        if not inside:
            FAILS.append(f"D6 arm {arm}: observed rate {verified}/{agg['n']} "
                         f"CI [{lo:.4f},{hi:.4f}] excludes theory {theory:.6f}")
        rows.append({"scenario": f"D6_{arm}", "kind": "replication",
                     "equivalence": "mixed", "integrity": "Pass", "provenance": "Verified",
                     "premises": "Verified", "summaries": "Consistent",
                     "state": f"Verified={verified}/{agg['n']}, Insufficient={insuff}",
                     "rule": ";".join(f"{k}={v}" for k, v in sorted(agg["rules"].items())),
                     "reason_code": "", "observed_equivalence_note":
                         f"rate={verified / agg['n']:.4f} 95%CI=[{lo:.4f},{hi:.4f}] theory={theory:.6f}",
                     "expected_state": "rate within binomial CI of theory",
                     "match": "yes" if inside and not contradictory else "NO"})

    # 3. behavioural guarantees
    a = json.dumps(evaluate_run(HERE / "D3"), sort_keys=True, ensure_ascii=False)
    b = json.dumps(evaluate_run(HERE / "D3"), sort_keys=True, ensure_ascii=False)
    determinism = a == b
    if not determinism:
        FAILS.append("determinism: two audits of the same directory differ")

    with tempfile.TemporaryDirectory() as tmp:
        neutral = Path(tmp) / "X_7c41"
        shutil.copytree(HERE / "D1", neutral)
        ja = json.dumps(evaluate_run(neutral), sort_keys=True, ensure_ascii=False)
        jb = json.dumps(evaluate_run(HERE / "D1"), sort_keys=True, ensure_ascii=False)
        label_blind = ja == jb
    if not label_blind:
        FAILS.append("label blindness: renamed copy produced a different verdict")
    src = (HERE / "evaluate.py").read_text(encoding="utf-8")
    label_scan = [tok for tok in ("D0", "D1", "D2", "D3", "D4", "D5", "D6") if f'"{tok}' in src or f"'{tok}" in src]
    if label_scan:
        FAILS.append(f"label blindness: scenario tokens in evaluate.py: {label_scan}")

    d3 = audit_single("D3")
    precedence = (d3["dimensions"]["equivalence"] == "Pass"
                  and d3["dimensions"]["provenance"] == "Missing"
                  and d3["state"] == "Insufficient evidence")
    if not precedence:
        FAILS.append("precedence: D3 did not keep the provenance gap under a statistical pass")

    # 4. outputs
    with open(HERE / "observed_outcomes.csv", "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    lines = ["Synthetic control audit - observed vs pre-registered (E9)", ""]
    for r in rows:
        lines.append(f"  {r['scenario']:<6} {r['state']:<42} rule={r['rule']:<22} "
                     f"match={r['match']}")
    lines += [
        "",
        f"determinism (D3 audited twice, identical JSON)      : {'OK' if determinism else 'FAIL'}",
        f"label blindness (renamed copy, no scenario tokens)   : {'OK' if label_blind else 'FAIL'}",
        f"precedence (D3: equivalence=Pass + provenance=Missing): {'OK' if precedence else 'FAIL'}",
        "",
        "D6 detail:",
    ]
    for arm, agg in d6.items():
        lines.append(f"  arm {arm}: n={agg['n']} states={agg['counts']} rules={agg['rules']}")
    report = "\n".join(lines) + "\n"
    (HERE / "comparison_report.txt").write_text(report, encoding="utf-8")
    print(report)
    if FAILS:
        print("FAILURES:")
        for f in FAILS:
            print("  -", f)
        sys.exit(1)
    print("ALL CONTROLS BEHAVED AS PRE-REGISTERED")


if __name__ == "__main__":
    main()