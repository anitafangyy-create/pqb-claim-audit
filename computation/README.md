# Specification-level computation and probe experiments

This directory contains the arithmetic and measurement work on the *specification*, as distinct
from `measurement/`, which holds the records of the fixed-budget search run. Everything here
runs without a device; the device-side code (`*.cu`, `recount_mt.c`) is included for reference
and is not built by any script.

| subdirectory | what it establishes | notes |
|---|---|---|
| `c3_scaling/` | the case study's arithmetic: pin-multiplicity accounting (6 · 12 · 4 = 288), the specification's own honest-grinder total of 2^47.198 with re-pinning included, budget and throughput relationships, sampler-bias checks, and the sensitivity of the reported quantities to their parameters | `s1_s5_params*.json` hold the frozen parameter sets; `results/` holds the recorded outputs; `_snapshots/` preserves state from before the binomial regeneration so the change is inspectable |
| `c3_scaling/v3_budget_audit/` | the audit of what the specification claims about its own budget, including how device identity was recorded | `build_device_pack_v2r4.py`, `device_identity_host.py` |
| `c3_scaling/v33_audit/` | end-to-end and crash probes: what survives an interrupted run, and what the record looks like afterwards | `crash.py`, `crash_probe.py`, `e2e_common.py` |
| `e1_der/` | a DER-constrained reference implementation and its boundary tests, used to check the claim about signature-encoding constraints against the implementation instead of relying on prose | `exact_probability.py`, `boundary_tests.py`, `core_der_port.c` |
| `e1_multiplicity/` | an independent secp256k1 reference and the multiplicity audit that reconciles the specification's stated search space with its own per-attempt structure | `secp256k1_ref.py`, `multiplicity_audit.py` |
| `e2_attacks/` | attack-inspired probes: recoverability of a committed value given partial leakage (`ab_recoverability/`), a deployment audit against real lock scripts (`deployment/`), and a GPU baseline gate scan with its verifier (`gpu_baseline/`) | these are probes, not attacks; none of them claims to break the construction |
| `remote_runs/` | one recorded remote baseline: the gate hits, the manifest and the diff against the local run | kept because the paper reports the comparison |

## Reproducing a specific number

Most of the reported arithmetic is reachable from the frozen parameters without a device:

```bash
cd computation/c3_scaling
python3 -c "import json; p=json.load(open('s1_s5_params.json')); print(p['m'], p['k'], p['N'])"
python3 s3_v14_sim.py --help      # multiplicity and budget simulation, no device
```

Definitions matter more than scripts here: `framework/framework_definitions.md` and
`framework/decision_rules.md` state what each dimension means and why the priority order is
as it is. A reader who disagrees with a classification should be able to point to a rule,
not to a number.

## What is not included

Figure-generation scripts for the manuscript are not included: they depend on the submission
package's layout, and the figures belong to the paper rather than to the data. The underlying
numbers are all present in `results/` and in `measurement/`.

## Environment

Python 3.12 with numpy and scipy. The CUDA and C sources need a toolchain that this repository
does not provide; they are evidence of what was run, not build targets.
