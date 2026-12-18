#!/usr/bin/env python3
"""Audit decision rules, revision 2 (rule priority revision).

Changes against revision 1 (decide.py, frozen):

  1. R07 (required equivalence not established) moves ahead of R05/R06, so a claim
     that asserts statistical equivalence cannot be reported as "conditional" when
     the observation itself failed to establish equivalence. Priority 50, between
     R04 (40) and R05 (60).
  2. New rule R03b: a *partial* provenance gap that removes evidence essential to
     the claim is Insufficient, not Conditional. Conditional is reserved for gaps
     that are not essential to the stated scope.
  3. Output gains primary_reason / secondary_reasons, so a higher-precedence rule
     no longer hides the other reasons that also fired.

Rule identifiers R01-R09, R99 are unchanged; only their order and the new R03b
differ. Revision 1 remains on disk untouched and remains the frozen record for
the first evaluation run.

Dimension tuple (revision 2):
    equivalence, integrity, provenance, premises, summaries, provenance_gap_essential
"""
from __future__ import annotations

EQUIVALENCE = ("Pass", "NotEstablished", "NotApplicable")
INTEGRITY = ("Pass", "Fail", "Unknown")
PROVENANCE = ("Verified", "Partial", "Missing")
PREMISES = ("Verified", "Unverified")
SUMMARIES = ("Consistent", "Conflict")
ESSENTIAL_GAP = (True, False)

STATES = ("Verified within scope", "Conditional", "Insufficient evidence", "Inconsistent")

DECISION_LADDER = [
    (10, "R01", lambda d: d["integrity"] == "Fail",
     "Inconsistent", "integrity_fail"),
    (20, "R02", lambda d: d["summaries"] == "Conflict",
     "Inconsistent", "record_conflict"),
    (30, "R03", lambda d: d["provenance"] == "Missing",
     "Insufficient evidence", "provenance_missing"),
    (40, "R04", lambda d: d["integrity"] == "Unknown",
     "Insufficient evidence", "integrity_unknown"),
    (45, "R03b", lambda d: d["provenance"] == "Partial" and d.get("provenance_gap_essential"),
     "Insufficient evidence", "essential_evidence_missing"),
    (50, "R07", lambda d: d["equivalence"] == "NotEstablished",
     "Insufficient evidence", "statistical_nonestablishment"),
    (60, "R05", lambda d: d["premises"] == "Unverified",
     "Conditional", "premise_unverified"),
    (70, "R06", lambda d: d["provenance"] == "Partial",
     "Conditional", "provenance_partial"),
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
    dims.setdefault("provenance_gap_essential", False)


def decide(dims: dict) -> dict:
    validate(dims)
    fired = [(p, rid, state, reason) for p, rid, cond, state, reason in DECISION_LADDER
             if cond(dims)]
    fired.sort(key=lambda t: t[0])
    _, rid, state, reason = fired[0]
    # R08/R09 ("everything clean") and R99 (fallback) are not deficiency reasons and
    # are therefore not listed as secondary reasons.
    secondary = [r for p, rid_, s_, r in fired[1:] if rid_ not in ("R08", "R09", "R99")]
    return {
        "state": state,
        "rule": rid,
        "primary_reason": reason,
        "secondary_reasons": secondary,
        # kept for compatibility with revision 1 consumers
        "reason_code": reason,
        "basis": [{"rule": r, "state": s, "reason_code": rc, "priority": p}
                  for p, r, s, rc in fired],
    }