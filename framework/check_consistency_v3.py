#!/usr/bin/env python3
"""Consistency check for rule revision 2 (E7), plus the revision-1 diff.

Checks
  1. totality        : all 3*3*3*2*2*2 = 216 combinations receive a state;
  2. agreement       : decide_v2.py reproduces decision_matrix_v2.csv (wildcards,
                       lowest priority first) for every combination;
  3. no fallback     : R99 never fires;
  4. invariants      : the four hard constraints, extended with
                       "essential-evidence gap is never Conditional";
  5. determinism     : two evaluations of one input agree byte for byte;
  6. claim matrix    : all 18 rows agree with their own dimension columns;
  7. revision diff   : on the 108 combinations that revision 1 could express
                       (provenance_gap_essential=False), report exactly which
                       combinations change state and confirm the change is only
                       the intended R07-over-R05/R06 move.

Run: python3 framework/check_consistency_v3.py
"""
from __future__ import annotations

import csv
import itertools
import json
import sys
from pathlib import Path

import decide as D1
import decide_v2 as D2

HERE = Path(__file__).resolve().parent
FAILS: list[str] = []
DIMS = ("equivalence", "integrity", "provenance", "premises", "summaries")


def load_rules(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    for r in rows:
        r["priority"] = int(r["priority"])
    return sorted(rows, key=lambda r: r["priority"])


def matches(row: dict, dims: dict) -> bool:
    for k in DIMS:
        if row[k] != "*" and row[k] != str(dims[k]):
            return False
    ess = row.get("provenance_gap_essential", "*")
    return ess == "*" or (ess == "true") == bool(dims["provenance_gap_essential"])


def state_from_csv(rules: list[dict], dims: dict) -> tuple[str, str]:
    for r in rules:
        if matches(r, dims):
            return r["final_state"], r["rule_id"]
    return "NO MATCH", "NONE"


def combos_all():
    return itertools.product(D2.EQUIVALENCE, D2.INTEGRITY, D2.PROVENANCE, D2.PREMISES,
                             D2.SUMMARIES, D2.ESSENTIAL_GAP)


def check_totality_agreement() -> None:
    rules = load_rules(HERE / "decision_matrix_v2.csv")
    n = 0
    seen: dict[str, int] = {}
    for combo in combos_all():
        dims = dict(zip(DIMS + ("provenance_gap_essential",), combo))
        out = D2.decide(dims)
        csv_state, csv_rule = state_from_csv(rules, dims)
        if (out["state"], out["rule"]) != (csv_state, csv_rule):
            FAILS.append(f"agreement: {dims} -> code ({out['state']},{out['rule']}) "
                         f"vs csv ({csv_state},{csv_rule})")
        seen[out["rule"]] = seen.get(out["rule"], 0) + 1
        n += 1
    print(f"[1] combinations enumerated        : {n}")
    print(f"[2] code/csv agreement             : "
          f"{'OK' if not any(f.startswith('agreement') for f in FAILS) else 'FAIL'}")
    if seen.get("R99"):
        FAILS.append(f"fallback R99 fired {seen['R99']} times")
    print(f"[3] fallback rule R99              : {seen.get('R99', 0)} hits")
    print("    rule coverage                  : " +
          ", ".join(f"{k}={v}" for k, v in sorted(seen.items())))


def check_invariants() -> None:
    bad = 0
    for combo in combos_all():
        dims = dict(zip(DIMS + ("provenance_gap_essential",), combo))
        st = D2.decide(dims)["state"]
        if dims["integrity"] == "Fail" and st != "Inconsistent":
            FAILS.append(f"inv1 {dims} -> {st}"); bad += 1
        if dims["provenance"] == "Missing" and st == "Verified within scope":
            FAILS.append(f"inv2 {dims} -> {st}"); bad += 1
        if (dims["equivalence"] == "NotEstablished" and dims["integrity"] == "Pass"
                and dims["provenance"] == "Verified" and dims["premises"] == "Verified"
                and dims["summaries"] == "Consistent" and st == "Inconsistent"):
            FAILS.append(f"inv3 {dims} -> {st}"); bad += 1
        if dims["premises"] == "Unverified" and st == "Verified within scope":
            FAILS.append(f"inv4 {dims} -> {st}"); bad += 1
        if (dims["provenance"] == "Partial" and dims["provenance_gap_essential"]
                and st == "Conditional"):
            FAILS.append(f"inv5 {dims} -> {st}"); bad += 1
    print(f"[4] five hard invariants           : {'OK' if bad == 0 else f'{bad} violations'}")


def check_determinism() -> None:
    dims = {"equivalence": "NotEstablished", "integrity": "Pass", "provenance": "Verified",
            "premises": "Unverified", "summaries": "Consistent",
            "provenance_gap_essential": False}
    a = json.dumps(D2.decide(dims), ensure_ascii=False, sort_keys=True)
    b = json.dumps(D2.decide(dict(dims)), ensure_ascii=False, sort_keys=True)
    if a != b:
        FAILS.append("determinism")
    print(f"[5] determinism                    : {'OK' if a == b else 'FAIL'}")


def check_claim_matrix() -> None:
    with open(HERE / "claim_audit_matrix_v3.csv", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    bad = 0
    states: dict[str, int] = {}
    for r in rows:
        dims = {k: r[k] for k in DIMS}
        dims["provenance_gap_essential"] = r["provenance_gap_essential"] == "true"
        out = D2.decide(dims)
        if r.get("claim_target") not in {"documentary","mathematical","empirical","implementation","provenance"}:
            FAILS.append(f"claim matrix v3: {r['claim_id']} has invalid claim_target "
                         f"{r.get('claim_target')!r}")
            bad += 1
        if out["state"] != r["final_state"] or out["primary_reason"] != r["reason_code"]:
            FAILS.append(f"claim matrix v3 drift: {r['claim_id']} declared "
                         f"({r['final_state']},{r['reason_code']}) implied "
                         f"({out['state']},{out['primary_reason']})")
            bad += 1
        states[r["final_state"]] = states.get(r["final_state"], 0) + 1
    print(f"[6] claim matrix v3 rows           : {len(rows)}, "
          f"{'consistent' if bad == 0 else f'{bad} inconsistent'}")
    print("    state distribution             : " +
          ", ".join(f"{k}={v}" for k, v in sorted(states.items())))


def check_revision_diff() -> None:
    changed = []
    for combo in itertools.product(D1.EQUIVALENCE, D1.INTEGRITY, D1.PROVENANCE,
                                   D1.PREMISES, D1.SUMMARIES):
        dims = dict(zip(DIMS, combo))
        v1 = D1.decide(dims)
        v2 = D2.decide({**dims, "provenance_gap_essential": False})
        if v1["state"] != v2["state"] or v1["rule"] != v2["rule"]:
            changed.append((dims, v1["state"], v1["rule"], v2["state"], v2["rule"]))
    # R07 now precedes both R05 and R06, so every combination where the statistical
    # judgement should dominate is expected to move from Conditional to Insufficient.
    expected = [c for c in changed
                if c[0]["equivalence"] == "NotEstablished"
                and c[0]["integrity"] == "Pass" and c[0]["provenance"] != "Missing"
                and c[0]["summaries"] == "Consistent"]
    print(f"[7] revision diff (108 combos)     : {len(changed)} changed, "
          f"{len(expected)} explained by R07 > R05/R06")
    for c in changed:
        note = "R07 > R05/R06" if c in expected else "UNEXPLAINED"
        print(f"    {c[0]} : {c[1]}/{c[2]} -> {c[3]}/{c[4]}   [{note}]")
        if note == "UNEXPLAINED":
            FAILS.append(f"revision diff: unexplained change {c}")
    if len(changed) != len(expected):
        FAILS.append("revision diff: some changes are not the intended reordering")


def main() -> int:
    check_totality_agreement()
    check_invariants()
    check_determinism()
    check_claim_matrix()
    check_revision_diff()
    if FAILS:
        print("\nFAILURES:")
        for f in FAILS:
            print("  -", f)
        return 1
    print("\nALL CHECKS PASSED (revision 2)")
    return 0


if __name__ == "__main__":
    sys.exit(main())