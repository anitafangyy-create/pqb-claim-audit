#!/usr/bin/env bash
# C-06 / L-13：已提交非空前缀恢复实测（真实冻结参数，6 段）
#
# 流程
#   1) base：一次跑完 6 段（连续运行，作为逐元素比较的基线）
#   2) rec run1：跑到第 2 段扫描中，用 SIGTERM 终止 → 形成"第 1 段已提交 + 第 2 段未提交"
#   3) rec run2：续跑到 6 段（恢复运行），期间由外部采样器以 250 ms 采样
#
# 边界（按授权，不变）
#   只用 SIGTERM，不用 SIGKILL（强杀属 L-11，未授权）；
#   只用 --synthetic-unbound 合成夹具语义，不写 results/，不碰冻结链；
#   不做 mount / chattr / 配额 / 故障注入。
#
# 用法：bash r29_l13_rescan_probe.sh <binary> <work_root>
# 退出：0 编排与基础断言通过；1 有失败
set -u

BIN=${1:?usage: r29_l13_rescan_probe.sh <binary> <work_root>}
W=${2:?work root}
BINDIR=$(cd "$(dirname "$BIN")" && pwd)
BINABS="$BINDIR/$(basename "$BIN")"
HERE=$(cd "$(dirname "$0")" && pwd)

SALT=50514243533542323830000000000000000000000000
TGT=feff1fdfa4
SEG=51539607552
NB=309237645312          # 6 * SEG
BIG="--k 40 --m 12 --nbytes 5 --target $TGT --salt $SALT --n-batches $NB --seg-len $SEG --wave 4294967296 --cap 4096"

P=0; F=0
ok(){ P=$((P+1)); echo "PASS $*"; }
bad(){ F=$((F+1)); echo "FAIL $*"; }
ck(){ if [ "$1" -eq 0 ]; then ok "$2"; else bad "$2"; fi; }

jget(){ python3 -c "import json,sys;d=json.load(open('$1'));print(d.get('$2',''))" 2>/dev/null; }

echo "== C-06 L-13 已提交非空前缀恢复  $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
echo "binary=$BINABS sha256=$(sha256sum "$BINABS" | cut -d' ' -f1)"
echo "seg_len=$SEG n_batches=$NB"
mkdir -p "$W"

# ---------------- 1. 基线：连续跑完 6 段 ----------------
D=$W/base
rm -rf "$D"; mkdir -p "$D"
echo "[1/3] base 连续运行开始 $(date -u +%H:%M:%SZ)"
( cd "$BINDIR" && "$BINABS" $BIG --ckpt "$D" --synthetic-unbound ) > "$W/base.out" 2> "$W/base.err"
rc=$?
echo "[1/3] base 结束 rc=$rc $(date -u +%H:%M:%SZ)"
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "base 连续运行 rc=0 (rc=$rc)"
ck $(grep -q '"range_complete":1' "$W/base.out" && echo 0 || echo 1) "base range_complete=1"
ck $([ "$(jget "$D/ckpt.json" seg_count)" = "6" ] && echo 0 || echo 1) "base seg_count=6"
grep '^\[seg\]' "$W/base.err" > "$W/base.seg" 2>/dev/null
ck $([ "$(wc -l < "$W/base.seg")" -eq 6 ] && echo 0 || echo 1) "base [seg] 行数=6"

# ---------------- 2. rec run1：跑到第 2 段中途后 SIGTERM ----------------
D=$W/rec
rm -rf "$D"; mkdir -p "$D"
echo "[2/3] rec run1 开始 $(date -u +%H:%M:%SZ)"
( cd "$BINDIR" && "$BINABS" $BIG --ckpt "$D" --synthetic-unbound ) > "$W/rec_run1.out" 2> "$W/rec_run1.err" &
P1=$!
HIT=0
for i in $(seq 1 900); do
  v=$(jget "$D/progress.json" seg_start)
  if [ "$v" = "$SEG" ]; then HIT=1; break; fi
  sleep 2
done
ck $([ "$HIT" -eq 1 ] && echo 0 || echo 1) "run1 观察到第 2 段进度事件 (progress.seg_start=$SEG)"
sleep 60      # 让第 2 段真的扫掉一部分，避免"刚进入就终止"导致进度为 0
KPID=$(pgrep -f "ckpt $D" | head -1)
if [ -z "$KPID" ]; then
  bad "run1 未取到扫描器进程号（无法终止）"
else
  kill -TERM "$KPID" 2>/dev/null
  wait $P1 2>/dev/null; rc=$?
  echo "[2/3] rec run1 结束 rc=$rc $(date -u +%H:%M:%SZ)"
  ck $([ "$rc" -eq 143 ] && echo 0 || echo 1) "run1 SIGTERM 后 rc=143 (rc=$rc)"
fi
ck $(grep -q '"ev":"terminated","sig":15' "$W/rec_run1.err" && echo 0 || echo 1) "run1 stderr 有 terminated/sig=15 记录"
ck $([ -f "$D/termination.log" ] && echo 0 || echo 1) "run1 termination.log 存在"
SC=$(jget "$D/ckpt.json" seg_count)
ck $([ "$SC" = "1" ] && echo 0 || echo 1) "run1 后已提交段数=1（已提交非空前缀）(seg_count=$SC)"
BV=$(jget "$D/ckpt.json" batches_valid)
ck $([ "$BV" = "$SEG" ] && echo 0 || echo 1) "run1 后 batches_valid=$SEG（恰 1 段）"
PH=$(jget "$D/ckpt.json" phase)
ck $([ "$PH" = "scanning" ] && echo 0 || echo 1) "run1 后检查点 phase=scanning（下次启动据此判重扫）(phase=$PH)"
ck $([ -f "$D/progress.json" ] && echo 0 || echo 1) "run1 留下未提交进度事件文件"
PS=$(jget "$D/progress.json" seg_start)
ck $([ "$PS" = "$SEG" ] && echo 0 || echo 1) "未提交进度指向第 2 段起点 (seg_start=$PS)"
PD=$(jget "$D/progress.json" batches_done)
echo "NOTE run1 第 2 段已扫批次=$PD"
grep '^\[seg\]' "$W/rec_run1.err" > "$W/rec_run1.seg" 2>/dev/null
echo "NOTE run1 [seg] 行数=$(wc -l < "$W/rec_run1.seg")"

# ---------------- 3. rec run2：恢复运行 + 外部采样 ----------------
echo "[3/3] rec run2 开始 $(date -u +%H:%M:%SZ)"
rm -f "$W/stop.flag"
python3 "$HERE/sample_ckpt.py" "$D" "$W/rec_samples.csv" 0.25 "$W/stop.flag" > "$W/sampler.log" 2>&1 &
SAM=$!
sleep 1
# G2c 的时间边界：恢复运行时旧 progress.json 必然已存在，不能用"采样时无 progress"判断
# 采样是否覆盖全程。改为记录"采样器启动时刻 T0"与"扫描器启动时刻 T1"，要求 T0 < T1。
T0=$(date +%s.%N)
echo "T0=$T0" > "$W/timer.txt"
( cd "$BINDIR" && "$BINABS" $BIG --ckpt "$D" --synthetic-unbound ) > "$W/rec_run2.out" 2> "$W/rec_run2.err" &
P2=$!
T1=$(date +%s.%N)
echo "T1=$T1" >> "$W/timer.txt"
wait $P2; rc=$?
touch "$W/stop.flag"
wait $SAM 2>/dev/null
echo "[3/3] rec run2 结束 rc=$rc $(date -u +%H:%M:%SZ)"
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "rec run2 恢复运行 rc=0 (rc=$rc)"
ck $(grep -q '"range_complete":1' "$W/rec_run2.out" && echo 0 || echo 1) "rec range_complete=1"
ck $([ "$(jget "$D/ckpt.json" seg_count)" = "6" ] && echo 0 || echo 1) "rec 最终 seg_count=6"
grep '^\[seg\]' "$W/rec_run2.err" > "$W/rec_run2.seg" 2>/dev/null
echo "NOTE rec run2 [seg] 行数=$(wc -l < "$W/rec_run2.seg")  采样行数=$(wc -l < "$W/rec_samples.csv")"

echo ""
echo "RESULT(编排): $P PASS / $F FAIL"
[ "$F" -eq 0 ] && exit 0 || exit 1