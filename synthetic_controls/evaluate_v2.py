#!/usr/bin/env python3
"""Evaluator, revision 2: same checks as evaluate.py, three changes.

  1. rule engine is decide_v2 (R07 ahead of R05/R06, new R03b essential-gap rule);
  2. numeric fields are not rounded to 9 decimals: p_hat is reported as a float
     and as a scientific-notation string, so a value such as 9.1e-13 can no longer
     be printed as 0.0 while the exponent is 40.0;
  3. provenance gaps are classified as essential or not (R03b vs R06), driven by
     an optional ``essential_gap.json`` next to the material; absence means the
     gap is treated as not essential, which is stated in the output.

Revision 1 (evaluate.py) is untouched and remains the frozen record of the
first evaluation run; its outputs are observed_outcomes.csv / comparison_report.txt.

Run standalone:  python3 evaluate_v2.py <run_dir>
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from evaluate import (_load_json, _load_records, check_equivalence, check_integrity,
                      check_premises, check_provenance, check_summaries)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "framework"))
import decide_v2 as D2  # noqa: E402

os.environ.setdefault("PYTHONHASHSEED", "0")


def _fmt(x: float) -> str:
    return f"{x:.9e}" if x else "0"


def evaluate_run(run_dir: Path) -> dict:
    run_dir = Path(run_dir)
    declared = _load_json(run_dir / "declared.json")
    if not isinstance(declared, dict):
        declared = {}
    recs = _load_records(run_dir / "records.jsonl")
    ledger = _load_json(run_dir / "ledger.json")

    integrity, integrity_notes = check_integrity(declared, recs, ledger)
    equivalence, numbers = check_equivalence(declared, recs)
    provenance, prov_notes = check_provenance(run_dir)
    premises, prem_notes = check_premises(declared, run_dir)
    summaries, sum_notes = check_summaries(run_dir)
    essential = bool((_load_json(run_dir / "essential_gap.json") or {}).get("essential", False))

    dims = {"equivalence": equivalence, "integrity": integrity, "provenance": provenance,
            "premises": premises, "summaries": summaries,
            "provenance_gap_essential": essential}
    verdict = D2.decide(dims)

    if numbers:
        numbers = {
            "x": numbers["x"], "n": numbers["n"],
            "p_hat": numbers["p_hat"],
            "p_hat_sci": f"{numbers['p_hat']:.6e}",
            "exponent": numbers["exponent"],
            "ci_lo": numbers["ci_lo"], "ci_hi": numbers["ci_hi"],
            "region": numbers["region"],
        }
    return {
        "claim_id": "SYN-C1",
        "dimensions": dims,
        "state": verdict["state"],
        "rule": verdict["rule"],
        "primary_reason": verdict["primary_reason"],
        "secondary_reasons": verdict["secondary_reasons"],
        "basis": verdict["basis"],
        "numbers": numbers,
        "checks": {"integrity": integrity_notes, "provenance": prov_notes,
                   "premises": prem_notes, "summaries": sum_notes},
    }


def main() -> None:
    if len(sys.argv) != 2:
        print(__doc__)
        raise SystemExit(2)
    print(json.dumps(evaluate_run(Path(sys.argv[1])), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()