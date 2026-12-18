# Redaction applied to the computation records

Three records in this directory were written during the work and named the machine they ran on.
Before publication, the following were replaced with placeholders:

| what | replaced with | where |
|---|---|---|
| SSH account and host of the DCU platform instance | `<account>@<scnet-host>`, port and address omitted | `c3_scaling/results/S5 DCU（gfx936）平台移植与等价性验证 D1.md` |
| container identifier | `<container-id>` | same file |
| rented-GPU container endpoint (host and port) | `<remote-endpoint>` | `c3_scaling/results/S5 v2 源码审核应答（R2-3）.md`, `c3_scaling/results/S5 R2.2.1a CLI 修订与未完成验证项.md` |
| container hostname and endpoint in the run manifest | `<redacted-container-id>`, `<redacted-endpoint>` | `remote_runs/2026-12-02_gpu-baseline/manifest.json` |

Nothing else was altered in those files: the accelerator model, the software stack, the capacity
figures, the gate-scan counts and the cross-machine hashes are as recorded.

## What was deliberately *not* redacted

- Workspace paths such as `/root/autodl-tmp/...` in scripts. They identify a platform, not a
  person, and those scripts are covered by `c3_scaling/results/s5_code_hashes.json` — editing
  them would break the pre-registration hash chain that the paper relies on. A cosmetic path
  change is not worth invalidating a recorded digest.
- Platform names (AutoDL, SCNet). The paper acknowledges the compute provider; hiding it would
  make the record less checkable, not safer.

Also replaced, for the same reason and in the same pass:

| what | replaced with | where |
|---|---|---|
| platform account name in a default binary path | `/public/home/<account>/...` | `c3_scaling/v3_budget_audit/old_defect_probe.py` |
| container identifier carrying the account name | `<container-id>` | `c3_scaling/v3_budget_audit/build_device_pack_v2r4.py` |

Both files are outside the code-hash set recorded in `s5_code_hashes.json`, so these edits do not
touch the pre-registration chain. `s5_prereg_v3_draft.json` and its builder are left untouched:
the builder's digest is recorded inside the draft, and the draft's digest is recorded in two
result notes, so an edit there would break a chain to hide a container type name.
