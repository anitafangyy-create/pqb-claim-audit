#!/usr/bin/env bash
# C-06 / L-13：已提交前缀"命中非空"时的中断恢复实测（真实冻结参数，6 段）
#
# 与 r29 的差别（r29 中断点在第 2 段内，已提交段命中为 0，未触发前缀校验路径）
#   1) 中断点后移到第 3 段扫描中 → 已提交 2 段，其中第 2 段含 1 条命中
#   2) run1 结束即快照 ckpt.json 为 ckpt_after_run1.json，判定"已提交前缀命中非空"
#   3) 恢复运行时 hits_prefix_bytes/records/sha256 非零，前缀校验分支真正被执行
#
# 边界（按授权，不变）
#   只用 SIGTERM，不用 SIGKILL；只用 --synthetic-unbound；不写 results/，不碰冻结链；
#   不做 mount / chattr / 配额 / 故障注入。
#
# 用法：bash r30_l13_prefix_nonempty_probe.sh <binary> <work_root>
#       SKIP_BASE=1 bash r30_... <binary> <work_root>   # base 已存在时跳过基线重跑
set -u

BIN=${1:?usage: r30_l13_prefix_nonempty_probe.sh <binary> <work_root>}
W=${2:?work root}
BINDIR=$(cd "$(dirname "$BIN")" && pwd)
BINABS="$BINDIR/$(basename "$BIN")"
HERE=$(cd "$(dirname "$0")" && pwd)

SALT=50514243533542323830000000000000000000000000
TGT=feff1fdfa4
SEG=51539607552
SEG3=103079215104         # 第 3 段起点 = 2*SEG
NB=309237645312           # 6 * SEG
BIG="--k 40 --m 12 --nbytes 5 --target $TGT --salt $SALT --n-batches $NB --seg-len $SEG --wave 4294967296 --cap 4096"

P=0; F=0
ok(){ P=$((P+1)); echo "PASS $*"; }
bad(){ F=$((F+1)); echo "FAIL $*"; }
ck(){ if [ "$1" -eq 0 ]; then ok "$2"; else bad "$2"; fi; }

jget(){ python3 -c "import json,sys;d=json.load(open('$1'));print(d.get('$2',''))" 2>/dev/null; }

echo "== C-06 L-13 已提交前缀命中非空的中断恢复  $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
echo "binary=$BINABS sha256=$(sha256sum "$BINABS" | cut -d' ' -f1)"
echo "seg_len=$SEG n_batches=$NB 中断点=第 3 段扫描中（已提交 2 段）"
mkdir -p "$W"

# ---------------- 1. 基线：连续跑完 6 段（可复用） ----------------
D=$W/base
if [ "${SKIP_BASE:-0}" = "1" ]; then
  echo "[1/3] base 复用既有连续运行（SKIP_BASE=1）"
else
  rm -rf "$D"; mkdir -p "$D"
  echo "[1/3] base 连续运行开始 $(date -u +%H:%M:%SZ)"
  ( cd "$BINDIR" && "$BINABS" $BIG --ckpt "$D" --synthetic-unbound ) > "$W/base.out" 2> "$W/base.err"
  echo "[1/3] base 结束 rc=$? $(date -u +%H:%M:%SZ)"
fi
ck $(grep -q '"range_complete":1' "$W/base.out" && echo 0 || echo 1) "base range_complete=1"
ck $([ "$(jget "$D/ckpt.json" seg_count)" = "6" ] && echo 0 || echo 1) "base seg_count=6"
grep '^\[seg\]' "$W/base.err" > "$W/base.seg" 2>/dev/null
ck $([ "$(wc -l < "$W/base.seg")" -eq 6 ] && echo 0 || echo 1) "base [seg] 行数=6"
BSEG1=$(sed -n '1p' "$W/base.seg" | sed -n 's/.*hits+=\([0-9]*\).*/\1/p')
BSEG2=$(sed -n '2p' "$W/base.seg" | sed -n 's/.*hits+=\([0-9]*\).*/\1/p')
echo "NOTE base 第 1 段新增命中=$BSEG1 第 2 段新增命中=$BSEG2（中断点选在第 3 段，依赖第 2 段非零）"

# ---------------- 2. rec run1：跑到第 3 段中途后 SIGTERM ----------------
D=$W/rec
rm -rf "$D"; mkdir -p "$D"
echo "[2/3] rec run1 开始 $(date -u +%H:%M:%SZ)"
( cd "$BINDIR" && "$BINABS" $BIG --ckpt "$D" --synthetic-unbound ) > "$W/rec_run1.out" 2> "$W/rec_run1.err" &
P1=$!
HIT=0
for i in $(seq 1 900); do
  v=$(jget "$D/progress.json" seg_start)
  if [ "$v" = "$SEG3" ]; then HIT=1; break; fi
  sleep 2
done
ck $([ "$HIT" -eq 1 ] && echo 0 || echo 1) "run1 观察到第 3 段进度事件 (progress.seg_start=$SEG3)"
sleep 60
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

# 关键：run1 结束态快照（run2 会改写 ckpt.json）
cp "$D/ckpt.json" "$W/ckpt_after_run1.json"
cp "$D/hits.jsonl" "$W/hits_after_run1.jsonl" 2>/dev/null
SC=$(jget "$W/ckpt_after_run1.json" seg_count)
ck $([ "$SC" = "2" ] && echo 0 || echo 1) "run1 后已提交段数=2 (seg_count=$SC)"
BV=$(jget "$W/ckpt_after_run1.json" batches_valid)
ck $([ "$BV" = "$SEG3" ] && echo 0 || echo 1) "run1 后 batches_valid=2 段 (batches_valid=$BV)"
PH=$(jget "$W/ckpt_after_run1.json" phase)
ck $([ "$PH" = "scanning" ] && echo 0 || echo 1) "run1 后检查点 phase=scanning (phase=$PH)"
HPR=$(jget "$W/ckpt_after_run1.json" hits_prefix_records)
HPB=$(jget "$W/ckpt_after_run1.json" hits_prefix_bytes)
ck $([ -n "${HPR:-}" ] && [ "${HPR}" != "0" ] && echo 0 || echo 1) "run1 后已提交前缀命中非空 (hits_prefix_records=$HPR)"
ck $([ -n "${HPB:-}" ] && [ "${HPB}" != "0" ] && echo 0 || echo 1) "run1 后已提交前缀命中字节非零 (hits_prefix_bytes=$HPB)"
HPS=$(jget "$W/ckpt_after_run1.json" hits_prefix_sha256)
HSS=$(sha256sum "$W/hits_after_run1.jsonl" 2>/dev/null | cut -d' ' -f1)
ck $([ -n "$HPS" ] && [ "$HPS" = "$HSS" ] && echo 0 || echo 1) "run1 前缀摘要与实际文件摘要一致 (ckpt=$HPS file=$HSS)"
PS=$(jget "$D/progress.json" seg_start)
ck $([ "$PS" = "$SEG3" ] && echo 0 || echo 1) "未提交进度指向第 3 段起点 (seg_start=$PS)"
PD=$(jget "$D/progress.json" batches_done)
echo "NOTE run1 第 3 段已扫批次=$PD"
grep '^\[seg\]' "$W/rec_run1.err" > "$W/rec_run1.seg" 2>/dev/null
echo "NOTE run1 [seg] 行数=$(wc -l < "$W/rec_run1.seg")"

# ---------------- 3. rec run2：恢复运行 + 外部采样 ----------------
echo "[3/3] rec run2 开始 $(date -u +%H:%M:%SZ)"
rm -f "$W/stop.flag"
python3 "$HERE/sample_ckpt.py" "$D" "$W/rec_samples.csv" 0.25 "$W/stop.flag" > "$W/sampler.log" 2>&1 &
SAM=$!
sleep 1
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