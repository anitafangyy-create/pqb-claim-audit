#!/usr/bin/env python3
"""Reference implementation of the audit decision rules (IJIS revision, E7).

Single source of truth for the mapping

    (equivalence, integrity, provenance, premises, summaries) -> final state

used by
  * framework/check_consistency.py   (exhaustive enumeration of all combinations)
  * synthetic_controls/evaluate.py   (the D0-D6 control materials)

The ladder in DECISION_LADDER is the operational form of decision_matrix.csv.
Precedence is by ascending ``priority``; the first satisfied rule decides.

Design constraints fixed by the reviewer instructions:
  * missing evidence and contrary evidence are different outcomes
    (Missing -> Insufficient, Fail -> Inconsistent);
  * failure to establish equivalence is not a defect
    (NotEstablished -> Insufficient, never Inconsistent);
  * a conditional result is never upgraded to an unconditional one
    (Unverified premise -> Conditional, never Verified);
  * every outcome carries the rule identifier and the triggering reasons, so a
    judgement can be traced back to the rule and the evidence item.
"""
from __future__ import annotations

EQUIVALENCE = ("Pass", "NotEstablished", "NotApplicable")
INTEGRITY = ("Pass", "Fail", "Unknown")
PROVENANCE = ("Verified", "Partial", "Missing")
PREMISES = ("Verified", "Unverified")
SUMMARIES = ("Consistent", "Conflict")

STATES = ("Verified within scope", "Conditional", "Insufficient evidence", "Inconsistent")

# (priority, rule_id, condition, state, reason_code)
DECISION_LADDER = [
    (10, "R01", lambda d: d["integrity"] == "Fail",
     "Inconsistent", "integrity_fail"),
    (20, "R02", lambda d: d["summaries"] == "Conflict",
     "Inconsistent", "record_conflict"),
    (30, "R03", lambda d: d["provenance"] == "Missing",
     "Insufficient evidence", "provenance_missing"),
    (40, "R04", lambda d: d["integrity"] == "Unknown",
     "Insufficient evidence", "integrity_unknown"),
    (50, "R05", lambda d: d["premises"] == "Unverified",
     "Conditional", "premise_unverified"),
    (60, "R06", lambda d: d["provenance"] == "Partial",
     "Conditional", "provenance_partial"),
    (70, "R07", lambda d: d["equivalence"] == "NotEstablished",
     "Insufficient evidence", "statistical_nonestablishment"),
    (80, "R08", lambda d: d["equivalence"] == "Pass",
     "Verified within scope", "all_dimensions_clean"),
    (81, "R09", lambda d: d["equivalence"] == "NotApplicable",
     "Verified within scope", "all_dimensions_clean_nonstatistical"),
    (99, "R99", lambda d: True,
     "Insufficient evidence", "unclassified"),
]


def validate(dims: dict) -> None:
    for key, allowed in (("equivalence", EQUIVALENCE), ("integrity", INTEGRITY),
                         ("provenance", PROVENANCE), ("premises", PREMISES),
                         ("summaries", SUMMARIES)):
        if key not in dims:
            raise ValueError(f"missing dimension: {key}")
        if dims[key] not in allowed:
            raise ValueError(f"illegal value for {key}: {dims[key]!r} (allowed {allowed})")


def decide(dims: dict) -> dict:
    """Return {state, rule, reason_code, basis}.

    ``basis`` lists every rule that would have fired, in precedence order, so a
    reader can see that e.g. statistical non-establishment coexists with a
    provenance gap even though only the higher-precedence rule sets the state.
    """
    validate(dims)
    fired = [(p, rid, state, reason) for p, rid, cond, state, reason in DECISION_LADDER
             if cond(dims)]
    fired.sort(key=lambda t: t[0])
    _, rid, state, reason = fired[0]
    return {
        "state": state,
        "rule": rid,
        "reason_code": reason,
        "basis": [{"rule": r, "state": s, "reason_code": rc, "priority": p}
                  for p, r, s, rc in fired],
    }


def from_csv_row(row: dict) -> dict:
    """Build a dimension dict from a decision_matrix.csv row (wildcards allowed)."""
    return {k: row[k] for k in ("equivalence", "integrity", "provenance", "premises", "summaries")}


if __name__ == "__main__":
    import itertools
    import json

    for combo in itertools.product(EQUIVALENCE, INTEGRITY, PROVENANCE, PREMISES, SUMMARIES):
        dims = dict(zip(("equivalence", "integrity", "provenance", "premises", "summaries"), combo))
        out = decide(dims)
        print(dims, "->", out["state"], out["rule"], out["reason_code"])
    print(json.dumps(decide({"equivalence": "NotEstablished", "integrity": "Pass",
                             "provenance": "Missing", "premises": "Unverified",
                             "summaries": "Consistent"}), indent=2))