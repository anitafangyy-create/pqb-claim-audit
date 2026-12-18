#!/bin/bash
# Full check suite for the evidence package. Run from anywhere:
#   bash 04_checks/run_all_checks.sh
# Steps 1-2 need only this package; nothing is written outside it except in
# 04_checks/ and 03_scripts/ (figure outputs are compared, then removed).
set -u
cd "$(dirname "$0")/.." || exit 1
PKG=$PWD
PY=${PYTHON:-}
if [ -z "$PY" ]; then
  for cand in /usr/local/bin/python3.12 python3.12 python3; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import scipy, matplotlib' >/dev/null 2>&1; then PY=$cand; break; fi
  done
fi
if [ -z "$PY" ]; then echo "no interpreter with scipy+matplotlib found; set PYTHON="; exit 2; fi

echo "== package: $PKG"
echo "== python: $($PY -c 'import sys;print(sys.version.split()[0])')  scipy: $($PY -c 'import scipy;print(scipy.__version__)')"
echo
echo "== step 1/2  recompute every reported quantity from 01_raw"
$PY 03_scripts/verify_from_raw.py --root "$PKG"
rc=$?
echo
echo "== step 2/2  regenerate the figures from 02_derived and 01_raw"
cp 02_derived/data_fig*.csv 03_scripts/
(
  cd 03_scripts
  $PY make_figures_batch5.py >/dev/null 2>&1 || echo "figure script failed"
  $PY make_ga_batch5.py >/dev/null 2>&1 || echo "GA script failed"
  # step 3/3 uses the legacy drawing code for Figure S1 and the recovery timeline
  $PY make_figures_legacy_s1.py >/dev/null 2>&1 || echo "legacy figure script failed"
)
fail=0
while read -r want path; do
  stem=$(basename "$path")
  got=$(shasum -a 256 "03_scripts/$stem" 2>/dev/null | cut -d' ' -f1)
  if [ "$got" = "$want" ]; then
    echo "  PNG identical  $stem"
  else
    echo "  PNG DIFFERS    $stem"; fail=1
  fi
done < 04_checks/figure_digests.txt
for f in 03_scripts/fig*.pdf 03_scripts/ga_*.pdf; do
  [ -e "$f" ] || continue
  echo "  PDF regenerated $(basename "$f") ($(wc -c <"$f" | tr -d ' ') bytes; embeds a new creation date, so bytes differ by design)"
done
rm -f 03_scripts/fig*.pdf 03_scripts/fig*.png 03_scripts/fig*.svg 03_scripts/ga_*.pdf 03_scripts/ga_*.png 03_scripts/ga_*.svg 03_scripts/v47_*.png 03_scripts/data_fig*.csv
echo
if [ $rc -eq 0 ] && [ $fail -eq 0 ]; then
  echo "ALL CHECKS PASSED"
else
  echo "CHECKS FAILED (verify rc=$rc, figure fail=$fail)"
fi
exit $(( rc + fail ))
