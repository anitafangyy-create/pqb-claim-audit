# Pin for the audited artefact

The system under audit is **not redistributed in this repository**. It is a third-party
project with its own licence and its own history, and vendoring a copy would make this
repository's claim — "the record is what it is" — harder rather than easier to check.

What is pinned instead:

| field | value |
|---|---|
| repository | https://github.com/fireblocks-labs/pqb |
| commit | `e99da3d2ed5d7e248bfdadb6f935ca837214572d` |
| commit date | 2026-12-01 15:20:44 +0200 |
| commit subject | PQB: post-quantum Bitcoin spending without a fork |
| tree | `4b5170baa4e75089263ca5022de54da093c2c3d7` |
| `whitepaper/whitepaper.tex` blob | `ff2dbcbcbb7e85894617f8dcff3ea426f4f6e9cd` |

## How to obtain exactly this revision

```bash
bash audited-artifact/fetch.sh [target-directory]     # default: ./audited-artifact/pqb
```

The script fetches that single commit (shallow), checks out `FETCH_HEAD`, then verifies
`git rev-parse HEAD^{tree}` against the tree hash above and fails loudly if it differs.
A tag or branch that has moved is therefore not silently accepted.

## What the audit reads from it

Only the specification and the artefacts that carry the claims:

- `whitepaper/whitepaper.tex` — every claim locator in `framework/claim_audit_matrix_v3.csv`
  points here (section and sentence), including the honest-grinder accounting that totals
  2^47.198 with re-pinning included, and the multiplicities (6, 12, 4) whose product is 288;
- the release artefacts whose hashes are recorded in the specification's own text;
- the grinder and scan tooling only as far as needed to establish what the specification
  asserts about them.

## What it does not provide

- **The source of the historical build.** The binary that produced the run records in
  `measurement/` is archived as a build digest; its source is not in the upstream history.
  This is audited, not repaired: it appears in the claim matrix as an insufficient and an
  inconsistent claim, and in the paper as a limitation.
- **A rebuildable toolchain.** Prebuilt binaries are shipped upstream; building them from
  source is out of scope here, and nothing in this repository depends on running them.

## Why not a submodule

A submodule records a commit but hides the tree; the audit needs the tree to be checkable
against a hash that appears in the released record. An explicit pin plus a verifying fetch
script keeps the check visible in one file.
