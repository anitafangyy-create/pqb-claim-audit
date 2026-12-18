#!/usr/bin/env bash
# Run every verification suite in this repository and print a short result per suite.
# Usage:  bash verify_all.sh            (from the repository root, or anywhere)
#         PYTHON=/usr/bin/python3.12 bash verify_all.sh
# Exit status: 0 only if all four suites pass.
set -u
ROOT="$(cd "$(dirname "$0")" && pwd)"
PY="${PYTHON:-python3}"
TMP="${TMPDIR:-/tmp}"
fail=0

banner() { printf '\n=== %s\n' "$1"; }
report() {  # report <log> <label> <rc>
  local log="$1" label="$2" rc="$3"
  if [ "$rc" -eq 0 ]; then
    echo "  $label: PASS"
  else
    echo "  $label: FAIL (last lines of $log)"
    tail -5 "$log" | sed 's/^/    /'
    fail=1
  fi
}

banner "1/4  measurement — recompute every reported quantity from the raw records"
bash "$ROOT/measurement/04_checks/run_all_checks.sh" >"$TMP/pqb_measure.log" 2>&1
rc=$?
grep -E "checks passed|CHECKS (PASSED|FAILED)" "$TMP/pqb_measure.log" | tail -2 | sed 's/^/  /'
report "$TMP/pqb_measure.log" "measurement" "$rc"

banner "2/4  framework — rule-table consistency (216 evaluations)"
( cd "$ROOT/framework" && "$PY" check_consistency_v3.py ) >"$TMP/pqb_framework.log" 2>&1
rc=$?
grep -E "216/216|ALL CHECKS PASSED" "$TMP/pqb_framework.log" | tail -2 | sed 's/^/  /'
report "$TMP/pqb_framework.log" "framework" "$rc"

banner "3/4  transferability — FIPS 205 case, same rules unmodified"
( cd "$ROOT/transferability" && "$PY" verify_case.py ) >"$TMP/pqb_transfer.log" 2>&1
rc=$?
grep -E "claims, all states reproduced|state distribution" "$TMP/pqb_transfer.log" | tail -2 | sed 's/^/  /'
report "$TMP/pqb_transfer.log" "transferability" "$rc"

banner "4/4  synthetic controls — one scenario re-classified from its material"
( cd "$ROOT/synthetic_controls" && "$PY" evaluate_v2.py D0 ) >"$TMP/pqb_control.log" 2>&1
rc=$?
[ "$rc" -eq 0 ] && echo "  scenario D0 re-classified; JSON on stdout, log at $TMP/pqb_control.log"
report "$TMP/pqb_control.log" "synthetic_controls" "$rc"

printf '\n'
if [ "$fail" -eq 0 ]; then echo "ALL SUITES PASSED"; else echo "SOME SUITES FAILED"; fi
exit "$fail"