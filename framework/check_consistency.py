#!/usr/bin/env python3
"""Exhaustive consistency check for the audit decision rules (E7).

Checks
  1. totality      : all 3*3*3*2*2 = 108 dimension combinations receive a state;
  2. agreement     : decide.py reproduces the state implied by decision_matrix.csv
                     (expanded with wildcards, lowest priority first) for every combination;
  3. no fallback   : rule R09 ("unclassified") never fires;
  4. invariants    : the four hard constraints stated by the reviewer hold for all combinations
                     (Fail -> Inconsistent; Missing -> not Verified; NotEstablished alone ->
                     not Inconsistent; Unverified premise -> not Verified);
  5. determinism   : two evaluations of the same input stringify identically;
  6. claim matrix  : every row of claim_audit_matrix.csv has the state its own dimension
                     columns imply (catches hand-editing drift).

Run: python3 framework/check_consistency.py
Exit code 0 on success, 1 on any failure.
"""
from __future__ import annotations

import csv
import itertools
import json
import sys
from pathlib import Path

import decide as D

HERE = Path(__file__).resolve().parent
FAILS: list[str] = []


def load_rules() -> list[dict]:
    with open(HERE / "decision_matrix.csv", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    for r in rows:
        r["priority"] = int(r["priority"])
    return sorted(rows, key=lambda r: r["priority"])


def row_matches(row: dict, dims: dict) -> bool:
    for k in ("equivalence", "integrity", "provenance", "premises", "summaries"):
        if row[k] != "*" and row[k] != dims[k]:
            return False
    return True


def state_from_csv(rules: list[dict], dims: dict) -> tuple[str, str]:
    for r in rules:
        if row_matches(r, dims):
            return r["final_state"], r["rule_id"]
    return "NO MATCH", "NONE"


def check_all_combinations() -> None:
    rules = load_rules()
    combos = list(itertools.product(D.EQUIVALENCE, D.INTEGRITY, D.PROVENANCE,
                                   D.PREMISES, D.SUMMARIES))
    seen_rules: dict[str, int] = {}
    for combo in combos:
        dims = dict(zip(("equivalence", "integrity", "provenance", "premises", "summaries"), combo))
        out = D.decide(dims)
        csv_state, csv_rule = state_from_csv(rules, dims)
        if (out["state"], out["rule"]) != (csv_state, csv_rule):
            FAILS.append(f"agreement: {dims} -> code ({out['state']},{out['rule']}) "
                         f"vs csv ({csv_state},{csv_rule})")
        seen_rules[out["rule"]] = seen_rules.get(out["rule"], 0) + 1
    print(f"[1] combinations enumerated        : {len(combos)}")
    print(f"[2] code/csv agreement             : "
          f"{'OK' if not any(f.startswith('agreement') for f in FAILS) else 'FAIL'}")
    if seen_rules.get("R99"):
        FAILS.append(f"fallback R99 fired {seen_rules['R99']} times: rule table not total")
    print(f"[3] fallback rule R99              : {seen_rules.get("R99", 0)} hits")
    print("    rule coverage                  : " +
          ", ".join(f"{k}={v}" for k, v in sorted(seen_rules.items())))


def check_invariants() -> None:
    rules = load_rules()
    bad = 0
    for r in rules:
        if r["rule_id"].startswith("R99"):
            continue
    for combo in itertools.product(D.EQUIVALENCE, D.INTEGRITY, D.PROVENANCE,
                                   D.PREMISES, D.SUMMARIES):
        dims = dict(zip(("equivalence", "integrity", "provenance", "premises", "summaries"), combo))
        st = D.decide(dims)["state"]
        if dims["integrity"] == "Fail" and st != "Inconsistent":
            FAILS.append(f"invariant integrity_fail: {dims} -> {st}")
            bad += 1
        if dims["provenance"] == "Missing" and st == "Verified within scope":
            FAILS.append(f"invariant provenance_missing: {dims} -> {st}")
            bad += 1
        if (dims["equivalence"] == "NotEstablished" and dims["integrity"] == "Pass"
                and dims["provenance"] != "Missing" and dims["premises"] == "Verified"
                and dims["summaries"] == "Consistent" and st == "Inconsistent"):
            FAILS.append(f"invariant not_established_is_not_defect: {dims} -> {st}")
            bad += 1
        if dims["premises"] == "Unverified" and st == "Verified within scope":
            FAILS.append(f"invariant no_conditional_upgrade: {dims} -> {st}")
            bad += 1
    print(f"[4] four hard invariants           : {'OK' if bad == 0 else f'{bad} violations'}")


def check_determinism() -> None:
    dims = {"equivalence": "NotEstablished", "integrity": "Pass", "provenance": "Missing",
            "premises": "Unverified", "summaries": "Consistent"}
    a = json.dumps(D.decide(dims), ensure_ascii=False, sort_keys=True)
    b = json.dumps(D.decide(dict(dims)), ensure_ascii=False, sort_keys=True)
    if a != b:
        FAILS.append("determinism: two identical inputs produced different output")
    print(f"[5] determinism                    : {'OK' if a == b else 'FAIL'}")


def check_claim_matrix() -> None:
    path = HERE / "claim_audit_matrix.csv"
    with open(path, encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    bad = 0
    for r in rows:
        dims = {k: r[k] for k in ("equivalence", "integrity", "provenance", "premises", "summaries")}
        out = D.decide(dims)
        if out["state"] != r["final_state"] or out["reason_code"] != r["reason_code"]:
            FAILS.append(f"claim matrix drift: {r['claim_id']} declared "
                         f"({r['final_state']},{r['reason_code']}) implied "
                         f"({out['state']},{out['reason_code']})")
            bad += 1
    states: dict[str, int] = {}
    for r in rows:
        states[r["final_state"]] = states.get(r["final_state"], 0) + 1
    print(f"[6] claim matrix rows              : {len(rows)} rows, "
          f"{'consistent' if bad == 0 else f'{bad} inconsistent'}")
    print("    state distribution             : " +
          ", ".join(f"{k}={v}" for k, v in sorted(states.items())))


def main() -> int:
    check_all_combinations()
    check_invariants()
    check_determinism()
    check_claim_matrix()
    if FAILS:
        print("\nFAILURES:")
        for f in FAILS:
            print("  -", f)
        return 1
    print("\nALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())