#!/usr/bin/env python3
"""Recompute the FIPS 205 audit states from the claim matrix (Phase 4).

The states in FIPS205_claim_matrix.csv are not asserted by hand: this script reads
each row's five dimensions plus the essential-gap flag, applies decide_v2, and
fails if the declared state differs. Same discipline as the PQB claim matrix.

Run: python3 verify_case.py
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "framework"))
import decide_v2 as D  # noqa: E402

DIMS = ("equivalence", "integrity", "provenance", "premises", "summaries")


def main() -> int:
    with open(HERE / "FIPS205_claim_matrix.csv", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    fails, states = [], {}
    for r in rows:
        dims = {k: r[k] for k in DIMS}
        dims["provenance_gap_essential"] = r["provenance_gap_essential"] == "true"
        out = D.decide(dims)
        if out["state"] != r["final_state"] or out["primary_reason"] != r["reason_code"]:
            fails.append(f"{r['claim_id']}: declared ({r['final_state']},{r['reason_code']}) "
                         f"implied ({out['state']},{out['primary_reason']})")
        states[out["state"]] = states.get(out["state"], 0) + 1
        print(f"{r['claim_id']}: {out['state']:<24} {out['rule']:<5} {out['primary_reason']}")
    print()
    print("state distribution:", ", ".join(f"{k}={v}" for k, v in sorted(states.items())))
    if fails:
        print("FAILURES:")
        for f in fails:
            print("  -", f)
        return 1
    print(f"\n{len(rows)} claims, all states reproduced by the rule engine")
    return 0


if __name__ == "__main__":
    sys.exit(main())
