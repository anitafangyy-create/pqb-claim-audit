# PQB claim audit — framework, records and verification scripts

Code and data behind a specification-driven audit of the post-quantum security claims made
for **PQB** (post-quantum Bitcoin), and behind the audit framework that produced it.

Companion to *A Specification-Driven Framework for Auditing Post-Quantum Security Claims:
Evidence and Limitations from a Bitcoin Case Study* (manuscript under review). The manuscript,
the compiled PDFs and the submission package are **not** part of this repository.

The point of the repository is narrow: every classification reported in the paper can be
**recomputed from the shipped records** rather than trusted. If a number in the paper is wrong,
a script here should disagree with it.

## Quick start

```bash
python3 -m pip install -r requirements.txt
bash verify_all.sh
```

`verify_all.sh` runs four independent suites and prints one summary line per suite:

| suite | what it establishes | expected |
|---|---|---|
| `measurement/04_checks/run_all_checks.sh` | every reported quantity recomputed from the raw run records | `23/23 checks passed` |
| `framework/check_consistency_v3.py` | the rule table is total, deterministic and agrees with its own enumeration | `216/216`, `ALL CHECKS PASSED` |
| `transferability/verify_case.py` | the second case's 13 claims classified by the same engine, unmodified | `13 claims, all states reproduced` |
| `synthetic_controls/evaluate_v2.py` | a control scenario re-classified from its material | a state JSON on stdout |

No network access, no writes outside the package. Python 3.12 with numpy, scipy and matplotlib.

## What is where

| path | contents | entry point |
|---|---|---|
| `framework/` | five-dimension evidence schema, priority-ordered rule table, the 18-claim matrix for the Bitcoin case, and the exhaustive consistency check (108 populated tuples, each evaluated once with the essential-gap flag set and once cleared = 216). Revisions 1 and 2 are kept beside revision 3 as the rule-revision trail. | `check_consistency_v3.py`, `decide_v2.py` |
| `measurement/` | the fixed-budget run records: hit files, terminal checkpoints, per-segment logs, interruption and recovery traces with their sampling series; the archive's own result JSON; the pre-registered recomputation script. | `04_checks/run_all_checks.sh` |
| `synthetic_controls/` | designed-failure programme with seven control scenarios (D0–D6): a normal-material baseline, five single-dimension interventions, and one repeated-sampling scenario with two arms of 200 repetitions each. Pre-registration digests and frozen expected outcomes are included. | `evaluate_v2.py <run_dir>` |
| `transferability/` | second case, at document level: 13 claims extracted from FIPS 205 and classified by the same rules, with a source register. | `verify_case.py` |
| `computation/` | specification-level arithmetic and probe experiments behind the case study: pin-multiplicity and budget accounting, sampler-bias and sensitivity analyses, a DER-constrained reference implementation, a secp256k1 multiplicity audit, attack-inspired recoverability probes, and one recorded remote baseline. | see `computation/README.md` |
| `audited-artifact/` | a pin (commit, tree and file hashes) for the audited repository, plus a script that fetches exactly that revision. The audited project is **not** redistributed here. | `fetch.sh` |

## Reproducing specific numbers

| paper quantity | script | where the value appears |
|---|---|---|
| 216 rule evaluations, coverage per rule | `framework/check_consistency_v3.py` | stdout, section `[1]`–`[6]` |
| X = 29 hits against E[X] = 32.0; Σv = 176; 11X − Σv = 143; accepted over [27, 45] | `measurement/03_scripts/verify_from_raw.py` | `measurement/04_checks/INDEX.csv` |
| L̂ = 40.142, 98% interval [39.534, 40.834] over (39, 41) | `measurement/03_scripts/recompute_tost_20261216.py` | same |
| size 0.00780465, peak power at the true rate | `measurement/03_scripts/recompute_tost_20261216.py` | same |
| five power values at the nominal and shifted rates | `measurement/03_scripts/verify_from_raw.py` (tier `recomputed-script`) | same |
| 288 = 6 · 12 · 4 pinning multiplicity; 2^47.198 in the specification's own accounting | `computation/c3_scaling/` | `results/`, `deliverables/` |
| D6 arms: 168/200 and 72/200 | `synthetic_controls/observed_outcomes_v2.csv`, regenerable with `run_controls_v2.py` | `comparison_report_v2.txt` |

Each quantity is tagged with the tier at which it can be checked — `recomputed-raw`,
`recomputed-param`, `recomputed-script`, `regenerated` or `archived-only` — because those are
not equivalent claims and the paper does not treat them as equivalent.

## Data protection

The raw records are released with exactly two fields masked, `device_uuid` and `device_arch`,
replaced by `REDACTED`. `measurement/REDACTION_LOG.md` records every substitution with before
and after digests. No other byte was changed, and that claim is not left to be trusted either:
the full check suite passes **23/23 on the masked copy**, which is what it would fail if anything
else had moved.

## What this repository cannot show

Stated here for the same reason the paper states it in the body rather than in a closing
paragraph:

- **No source for the audited binary.** The executable that produced the run records is archived
  as a build digest only; the audit cannot rebuild it.
- **Input uniqueness is not settled.** Whether the measured input population is the one the
  specification intends cannot be checked from inside the run.
- **Records are not re-executed.** The package recomputes quantities from stored records; it does
  not re-run a scan, and it has no device.
- **One coder.** Dimension assignment is researcher judgement. A protocol for a second,
  independent coding of a subset exists and is frozen, but no second coder has completed it, so
  no inter-rater figure is reported anywhere.
- **Designed defects only.** The synthetic controls show that the rules detect the failure modes
  they were built to contain. They say nothing about unknown ones.
- **Document-level transfer.** The FIPS 205 case exercises three of the four states and supports
  transferability at the level of documents, not of implementations.
- **One construction.** The case study is a single system, audited by the authors of the framework.

## Environment

Python 3.12.1; numpy 2.4.4, scipy 1.17.1, matplotlib 3.10.8 at the time of release. The
verification suites need only the standard library plus scipy; matplotlib is needed to regenerate
figures. Device-side code (`*.cu`, `recount_mt.c`) is included for reference and is not built by
any script here.

## Licence and citation

Code under MIT (`LICENSE`); data and documentation under CC BY 4.0 (`LICENSE-DATA`). Citation
metadata in `CITATION.cff`.