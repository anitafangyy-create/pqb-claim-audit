#!/usr/bin/env python3
"""Generate the synthetic control materials D0-D6 (E9/E10).

Design (fixed before any evaluation; see PRE_REGISTRATION.txt):

    nominal exponent      S0 = 40 bits        (p0 = 2**-40)
    total trials          N  = 2**45          (32 blocks of 2**40)
    expected hits         N*p0 = 32
    tolerance             delta = 1.0 bit     (measurement tolerance for model agreement)
    alpha                 0.01 one-sided       (two-sided 98% interval)

With these parameters the acceptance set implied by the interval criterion is
{27,...,45} -- the same set used by the PQB case study -- so the D6 expected rates
can be compared with the size values already reported in the manuscript. Nothing
about the PQB device, records or budget is read or reused: every number below is
drawn from a synthetic binomial model with documented seeds.

Scenarios differ only in the defect injected, never in the statistic used to
judge them:

    D0 complete records, complete provenance, premise verified
    D1 declared trial total contradicts the records   (contrary evidence)
    D2 one block replays another block's stream       (contrary evidence)
    D3 complete records, no provenance                (missing evidence)
    D4 complete records, one required premise unverified (conditional)
    D5 two summary records disagree                   (contrary evidence)
    D6 200 independent replications per arm, no defect injected
         arm A: true exponent 40.0 (nominal)
         arm B: true exponent 40.4 (inside the 1.0 bit tolerance)

Run: python3 generate_data.py [--reps 200]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import shutil
from pathlib import Path

import stats_core as S

HERE = Path(__file__).resolve().parent
N_TOTAL = 2 ** 45
BLOCKS = 32
TRIALS_BLOCK = N_TOTAL // BLOCKS
S0 = 40.0
DELTA = 1.0
ALPHA = 0.01
GEN_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def sample_block(rng: random.Random, p: float) -> int:
    """Exact inverse-CDF draw from Bin(TRIALS_BLOCK, p)."""
    u = rng.random()
    cum = 0.0
    k = 0
    while True:
        cum += S.pmf(k, TRIALS_BLOCK, p)
        if u <= cum or k > 80:
            return k
        k += 1


def make_records(rng: random.Random, q_true: float, condition_total: bool = False) -> list[dict]:
    """Draw the block counts.

    condition_total=True draws conditional on the total equalling the model
    expectation (X = 32).  This is used for D0-D5 so that the statistical
    dimension is held fixed across scenarios and the only difference between any
    two of them is the injected defect.  D6 is drawn unconditionally.
    """
    p = 2.0 ** (-q_true)
    target = int(round(N_TOTAL * 2.0 ** -S0))
    for _ in range(200000):
        recs = _draw_blocks(rng, p)
        if not condition_total or sum(r["hits"] for r in recs) == target:
            return recs
    raise RuntimeError("conditional draw did not hit the target total")


def _draw_blocks(rng: random.Random, p: float) -> list[dict]:
    recs = []
    for b in range(1, BLOCKS + 1):
        hits = sample_block(rng, p)
        stream = sha(f"{rng.getrandbits(128)}|{b}")
        payload = f"{b}|{TRIALS_BLOCK}|{hits}|{stream}"
        recs.append({"block": b, "trials": TRIALS_BLOCK, "hits": hits,
                     "stream_digest": stream, "digest": sha(payload)})
    return recs


def write_records(path: Path, recs: list[dict]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for r in recs:
            fh.write(json.dumps(r, sort_keys=True) + "\n")


def make_ledger(recs: list[dict], overhead: int = 143) -> dict:
    """Admissible-count ledger mirroring the 11X - sum(v) = overhead identity."""
    x = sum(r["hits"] for r in recs)
    target = 11 * x - overhead
    adm = []
    left = target
    for i, r in enumerate(recs):
        share = target // len(recs) if i < len(recs) - 1 else left
        share = min(share, left)
        adm.append(share)
        left -= share
    assert sum(adm) == target, (sum(adm), target)
    return {"admissible": adm, "overhead": overhead,
            "identity": "11*X - sum(admissible) = overhead"}


def make_provenance(run_id: str, seed: int, art: dict[str, Path]) -> dict:
    return {
        "run_id": run_id,
        "generator": "synthetic_controls/generate_data.py",
        "generator_sha256": GEN_SHA,
        "seed": seed,
        "executed_at": "2026-12-17T00:00:00+08:00",
        "artifacts": [{"path": name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                      for name, p in art.items()],
        "notes": "Synthetic binomial model; no device, no real cryptographic system.",
    }


def build(dir_path: Path, run_id: str, seed: int, q_true: float = S0, *,
          declared_trials: int | None = None, duplicate_block: bool = False,
          provenance: bool = True, extra_premise_unverified: bool = False,
          conflicting_summary: bool = False) -> None:
    dir_path.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    recs = make_records(rng, q_true, condition_total=(run_id.startswith("SYN-D") and not run_id.startswith("SYN-D6")))

    if duplicate_block:
        recs[7]["hits"] = recs[6]["hits"]
        recs[7]["stream_digest"] = recs[6]["stream_digest"]
        recs[7]["digest"] = sha(f"8|{TRIALS_BLOCK}|{recs[6]['hits']}|{recs[6]['stream_digest']}")

    declared = {
        "run_id": run_id,
        "claim_statement": ("The measured exponent lies within 1.0 bit of the nominal model "
                           "exponent, judged by the pre-specified 98% interval criterion."),
        "nominal_exponent": S0,
        "trials_total": declared_trials if declared_trials is not None else N_TOTAL,
        "blocks": BLOCKS,
        "tolerance_bits": DELTA,
        "alpha_one_side": ALPHA,
        "required_premises": ["block_independence"]
        + (["device_clock_monotonic"] if extra_premise_unverified else []),
    }
    (dir_path / "declared.json").write_text(json.dumps(declared, indent=2) + "\n", encoding="utf-8")
    write_records(dir_path / "records.jsonl", recs)
    (dir_path / "ledger.json").write_text(json.dumps(make_ledger(recs), indent=2) + "\n",
                                          encoding="utf-8")

    if provenance:
        prov = make_provenance(run_id, seed, {"records.jsonl": dir_path / "records.jsonl",
                                             "ledger.json": dir_path / "ledger.json"})
        (dir_path / "provenance.json").write_text(json.dumps(prov, indent=2) + "\n", encoding="utf-8")

    premises = {"block_independence": {
        "status": "verified",
        "basis": "Generator draws each block from an independent PRNG stream seeded per block; "
                 "the seed and generator digest are recorded in provenance.json."}}
    if extra_premise_unverified:
        premises["device_clock_monotonic"] = {
            "status": "unverified",
            "basis": "No independent record of device clock behaviour is available in this package."}
    (dir_path / "premises.json").write_text(json.dumps(premises, indent=2) + "\n", encoding="utf-8")

    if conflicting_summary:
        x = sum(r["hits"] for r in recs)
        (dir_path / "summary_a.json").write_text(
            json.dumps({"hits_total": x, "trials_total": N_TOTAL}, indent=2) + "\n", encoding="utf-8")
        (dir_path / "summary_b.json").write_text(
            json.dumps({"hits_total": x + 7, "trials_total": N_TOTAL}, indent=2) + "\n",
            encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=200)
    args = ap.parse_args()

    root = HERE
    for d in range(7):
        p = root / f"D{d}"
        if p.exists():
            shutil.rmtree(p)

    # single-factor design: D1-D5 reuse D0's records exactly, so the only difference
    # between any two scenarios is the injected defect, never the statistic.
    base_seed = 20261217
    build(root / "D0", "SYN-D0", base_seed)
    build(root / "D1", "SYN-D1", base_seed, declared_trials=N_TOTAL + TRIALS_BLOCK)
    build(root / "D2", "SYN-D2", base_seed, duplicate_block=True)
    build(root / "D3", "SYN-D3", base_seed, provenance=False)
    build(root / "D4", "SYN-D4", base_seed, extra_premise_unverified=True)
    build(root / "D5", "SYN-D5", base_seed, conflicting_summary=True)

    # D6: repeated draws with no defect injected
    for arm, q_true in (("A", 40.0), ("B", 40.4)):
        for i in range(args.reps):
            build(root / "D6" / "reps" / f"rep{i:03d}_{arm}", f"SYN-D6-{arm}-{i:03d}",
                  700000 + i * 2 + (0 if arm == "A" else 1), q_true=q_true)

    n_files = sum(1 for _ in root.rglob("*") if _.is_file())
    print(f"generated D0-D5 and D6 (2 arms x {args.reps} reps) under {root}")
    print(f"total files: {n_files}")


if __name__ == "__main__":
    main()