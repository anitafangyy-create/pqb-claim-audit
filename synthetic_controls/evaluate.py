#!/usr/bin/env python3
"""Label-blind evaluator for the synthetic control materials (E9).

The evaluator receives a directory path and reads only file *contents*. It never
reads the directory name, a scenario identifier or any field that reveals which
defect (if any) was injected; the scenario label exists solely on the comparison
sheet produced by run_controls.py.

Dimensions produced (definitions in ../../framework/framework_definitions.md):

    equivalence : Pass | NotEstablished | NotApplicable
    integrity   : Pass | Fail | Unknown        (C-param, C-index, C-dup, C-ident)
    provenance  : Verified | Partial | Missing
    premises    : Verified | Unverified
    summaries   : Consistent | Conflict

Run standalone:  python3 evaluate.py <run_dir>
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import stats_core as S

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "framework"))
import decide as D  # noqa: E402

REQUIRED_PROVENANCE_KEYS = ("run_id", "generator", "seed", "artifacts")


def _load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _load_records(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            return []
    return out


def check_integrity(declared: dict, recs: list[dict], ledger) -> tuple[str, list[str]]:
    """Four sub-rules from decision_rules.md section 2."""
    if not recs:
        return "Unknown", ["C-none: no records"]
    fails: list[str] = []
    blocks = [r.get("block") for r in recs]
    trials = [r.get("trials") for r in recs]
    hits = [r.get("hits") for r in recs]

    # C-param: declared parameters must agree with the records
    if any(t is None for t in trials) or (declared or {}).get("trials_total") is None:
        fails.append("C-param: missing field")
    elif sum(trials) != declared["trials_total"]:
        fails.append(f"C-param: sum(trials)={sum(trials)} != declared={declared['trials_total']}")

    # C-index: contiguous block numbering and the declared block count
    if blocks != list(range(1, len(recs) + 1)):
        fails.append("C-index: block numbering not contiguous")
    if declared and declared.get("blocks") is not None and len(recs) != declared["blocks"]:
        fails.append(f"C-index: {len(recs)} blocks != declared {declared['blocks']}")

    # C-dup: no block may replay another block's stream
    streams = [r.get("stream_digest") for r in recs]
    if len(set(streams)) != len(streams) or any(s is None for s in streams):
        dup = len(streams) - len(set(streams))
        fails.append(f"C-dup: {dup} duplicated stream digests")

    # C-ident: ledger identity, if a ledger is supplied
    if isinstance(ledger, dict) and "admissible" in ledger:
        adm = ledger["admissible"]
        if len(adm) != len(recs):
            fails.append("C-ident: ledger length != record count")
        elif 11 * sum(hits) - sum(adm) != ledger.get("overhead"):
            fails.append("C-ident: 11*X - sum(admissible) != overhead")

    return ("Fail" if fails else "Pass"), fails


def check_equivalence(declared: dict, recs: list[dict]) -> tuple[str, dict]:
    if (declared or {}).get("statistical_component") is False:
        return "NotApplicable", {}
    n = sum(r["trials"] for r in recs)
    x = sum(r["hits"] for r in recs)
    if n == 0 or x == 0:
        return "NotEstablished", {"x": x, "n": n}
    alpha = declared["alpha_one_side"]
    s0 = declared["nominal_exponent"]
    delta = declared["tolerance_bits"]
    lo, hi = S.exponent_interval(x, n, alpha)
    ok = lo >= s0 - delta and hi <= s0 + delta
    return ("Pass" if ok else "NotEstablished"), {
        "x": x, "n": n, "p_hat": x / n, "exponent": -__import__("math").log2(x / n),
        "ci_lo": lo, "ci_hi": hi, "region": [s0 - delta, s0 + delta],
    }


def check_provenance(run_dir: Path) -> tuple[str, list[str]]:
    path = run_dir / "provenance.json"
    if not path.is_file():
        return "Missing", ["provenance.json absent"]
    prov = _load_json(path)
    if not isinstance(prov, dict):
        return "Partial", ["provenance.json unparseable"]
    missing = [k for k in REQUIRED_PROVENANCE_KEYS if k not in prov]
    if missing:
        return "Partial", [f"provenance missing keys: {missing}"]
    notes = []
    for art in prov["artifacts"]:
        p = run_dir / art["path"]
        if not p.is_file():
            notes.append(f"artifact absent: {art['path']}")
        elif hashlib.sha256(p.read_bytes()).hexdigest() != art["sha256"]:
            notes.append(f"digest mismatch: {art['path']}")
    return ("Verified" if not notes else "Partial"), notes


def check_premises(declared: dict, run_dir: Path) -> tuple[str, list[str]]:
    required = (declared or {}).get("required_premises") or []
    path = run_dir / "premises.json"
    if not required:
        return "Verified", ["no premises required"]
    if not path.is_file():
        return "Unverified", [f"premises.json absent; required={required}"]
    prem = _load_json(path) or {}
    bad = [r for r in required if (prem.get(r) or {}).get("status") != "verified"]
    return ("Verified" if not bad else "Unverified"), [f"unverified: {bad}"] if bad else []


def check_summaries(run_dir: Path) -> tuple[str, list[str]]:
    paths = sorted(run_dir.glob("summary_*.json"))
    if len(paths) < 2:
        return "Consistent", []
    vals = []
    for p in paths:
        doc = _load_json(p) or {}
        vals.append((doc.get("hits_total"), doc.get("trials_total")))
    if len(set(vals)) > 1:
        return "Conflict", [f"{len(paths)} summaries disagree: {sorted(set(vals))}"]
    return "Consistent", []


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

    dims = {"equivalence": equivalence, "integrity": integrity, "provenance": provenance,
            "premises": premises, "summaries": summaries}
    verdict = D.decide(dims)
    return {
        "claim_id": "SYN-C1",
        "dimensions": dims,
        "state": verdict["state"],
        "rule": verdict["rule"],
        "reason_code": verdict["reason_code"],
        "basis": verdict["basis"],
        "numbers": {k: (round(v, 9) if isinstance(v, float) else v) for k, v in numbers.items()},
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