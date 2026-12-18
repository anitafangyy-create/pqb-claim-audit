#!/usr/bin/env bash
# C-07：t_all.py 设备侧运行入口（DCU / gfx936）
#
# 用法（在 pod 上执行，工作副本不得改动源码）：
#   bash run_t_all_device.sh                 # 默认输出 /workspace/pqb/run/r31
#   OUTDIR=/workspace/pqb/run/r31_retry bash run_t_all_device.sh
#
# 本脚本只做四件事：记录环境、核对依赖、按固定环境变量跑 t_all、原样保存输出。
# 它不修改扫描器、不改检查点、不写共享卷（WORK 固定在 /tmp），缺失依赖时如实报告而不是跳过判据。
set -u

BIN=${S5_V3_BIN:-/workspace/pqb/c3_scaling/s5_budget_v3_dcu_c03}
V2=${S5_V2_BIN:-/workspace/s5_budget_v2r2_1_dcu}
AUD=${AUD:-/workspace/pqb/c3_scaling/v3_budget_audit}
WORK=${S5_WORK:-/tmp/s5v3_r31}
OUTDIR=${OUTDIR:-/workspace/pqb/run/r31}
LAUNCHER=${S5_LAUNCHER:-/workspace/pqb/c3_scaling/s5_launcher.py}
COLLECTOR=${S5_COLLECTOR:-/workspace/pqb/c3_scaling/s5_device_attrs.py}

mkdir -p "$OUTDIR" || { echo "FATAL cannot create $OUTDIR"; exit 2; }

echo "== 环境 ==" | tee "$OUTDIR/env.txt"
{
  echo "utc        : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "host       : $(hostname)"
  echo "pwd        : $(pwd)"
  echo "python     : $(python3 -V 2>&1)"
  echo "uname      : $(uname -a)"
  echo "BIN        : $BIN"
  echo "V2         : $V2"
  echo "AUD        : $AUD"
  echo "WORK       : $WORK"
  echo "LAUNCHER   : $LAUNCHER"
  echo "COLLECTOR  : $COLLECTOR"
} >> "$OUTDIR/env.txt" 2>&1
cat "$OUTDIR/env.txt"

echo "== 依赖核对 ==" | tee -a "$OUTDIR/env.txt"
miss=0
for f in "$BIN" "$AUD/t_all.py" "$AUD/s5_ref.py" "$AUD/fixtures.json" "$LAUNCHER" "$COLLECTOR"; do
  if [ -e "$f" ]; then echo "OK      $f" | tee -a "$OUTDIR/env.txt"; else echo "MISSING $f" | tee -a "$OUTDIR/env.txt"; miss=1; fi
done
if [ "$miss" -ne 0 ]; then
  echo "FATAL 必需依赖缺失，未运行测试套件（不构成任何 PASS 结论）" | tee -a "$OUTDIR/env.txt"
  exit 2
fi

# v2 缺失属环境依赖未满足：t_all 会把它记为 SKIP，既不算 PASS 也不算 v3 缺陷
if [ -x "$V2" ]; then echo "v2       : present" | tee -a "$OUTDIR/env.txt"; else echo "v2       : MISSING（t0 的两项与 t10 将计 SKIP）" | tee -a "$OUTDIR/env.txt"; fi

echo "== 摘要 ==" | tee "$OUTDIR/shas.txt"
{
  sha256sum "$BIN" 2>/dev/null
  [ -x "$V2" ] && sha256sum "$V2" 2>/dev/null
  sha256sum "$AUD/t_all.py" "$AUD/s5_ref.py" "$AUD/fixtures.json" "$LAUNCHER" "$COLLECTOR" 2>/dev/null
  wc -c "$BIN" 2>/dev/null
} >> "$OUTDIR/shas.txt" 2>&1
cat "$OUTDIR/shas.txt"

echo "== 运行 =="
start=$(date +%s)
S5_V3_BIN="$BIN" S5_V2_BIN="$V2" S5_WORK="$WORK" \
S5_LAUNCHER="$LAUNCHER" S5_COLLECTOR="$COLLECTOR" \
python3 "$AUD/t_all.py" > "$OUTDIR/t_all.out" 2>&1
rc=$?
end=$(date +%s)

echo "rc=$rc elapsed=$((end-start))s" | tee -a "$OUTDIR/env.txt"
tail -40 "$OUTDIR/t_all.out"
echo "rc=$rc elapsed=$((end-start))s" > "$OUTDIR/rc.txt"
echo "输出已保存：$OUTDIR/{env.txt,shas.txt,t_all.out,rc.txt}"
exit "$rc"