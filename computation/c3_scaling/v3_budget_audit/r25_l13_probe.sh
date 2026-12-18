#!/usr/bin/env bash
# r25_l13_probe.sh — L-13：用已知非空命中夹具比较"连续运行"与"段内强杀后恢复"的
# 完整 (nonce, variant) 集合、记录数、前缀记账与运行判据字段。
#
# 基准 = 已完成夹具（连续运行的结果）；对照 = 从零起跑、段内 SIGKILL、再恢复跑完。
# 两次运行参数完全一致（全部从夹具检查点派生）。
#
# 用法：bash r25_l13_probe.sh <二进制> <已完成夹具> <工作目录> [强杀前等待秒数=240]
set -u
BIN=${1:?}; FIX=${2:?}; W=${3:?}; WAIT=${4:-240}
FAIL=0
ck(){ if [ "$2" = "$3" ]; then printf 'PASS  %-58s %s\n' "$1" "$2"
      else printf 'FAIL  %-58s %s (expect %s)\n' "$1" "$2" "$3"; FAIL=$((FAIL+1)); fi; }
field(){ python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"; }
CK="$FIX/ckpt.json"
pj(){ python3 -c "import json,sys;print(json.load(open('$CK'))['params'][sys.argv[1]])" "$1"; }
K=$(pj k); M=$(pj m); NBY=$(pj nbytes); TGT=$(pj target_hex); SALT=$(pj salt_hex)
NB=$(pj n_batches); SEG=$(pj seg_len); WAVE=$(pj wave); CAP=$(pj cap)
ARGS="--k $K --m $M --nbytes $NBY --target $TGT --salt $SALT --n-batches $NB --seg-len $SEG --wave $WAVE --cap $CAP --synthetic-unbound"
mkdir -p "$W"; rm -rf "$W/b"

echo "=== 基准（连续运行）：$FIX"
ck "基准已完成" "$(field "$CK" seg_count)/$(field "$CK" segments_planned)" "6/6"
NHA=$(wc -l <"$FIX/hits.jsonl")
ck "基准命中非空" "$([ "${NHA:-0}" -gt 0 ] && echo yes || echo no)" yes
echo "基准命中数=$NHA"
sort "$FIX/hits.jsonl" >"$W/a.hits.sorted"

echo; echo "=== 对照 B：起跑 ${WAIT}s 后段内 SIGKILL"
# shellcheck disable=SC2086
"$BIN" $ARGS --ckpt "$W/b" >"$W/b.first.out" 2>"$W/b.first.err" &
PID=$!
sleep "$WAIT"
kill -9 "$PID" 2>/dev/null
wait "$PID" 2>/dev/null; KRC=$?
ck "强杀返回码为 SIGKILL(137)" "$KRC" 137
ck "目标进程已消失" "$(ps -p "$PID" >/dev/null 2>&1 && echo alive || echo gone)" gone
ck "强杀时该段尚未提交" "$(field "$W/b/ckpt.json" seg_count)" 0
ck "强杀时检查点 phase" "$(field "$W/b/ckpt.json" phase)" scanning
ck "强杀时未提交哈希数（仅已提交段计入 spent）" "$(field "$W/b/ckpt.json" hashes_spent)" 0
HSIZE=$([ -f "$W/b/hits.jsonl" ] && stat -c%s "$W/b/hits.jsonl" || echo 0)
ck "强杀时命中文件仍为空（第 1 段无命中，未提交命中不落盘）" "$HSIZE" 0
ck "强杀后留下未提交进度文件" "$([ -f "$W/b/progress.json" ] && echo yes || echo no)" yes
SEG1_START=$(field "$W/b/ckpt.json" phase_seg_start)
ck "强杀点仍在第 1 段内" "$SEG1_START" 0

echo; echo "=== 恢复：重扫中断段并跑完"
# shellcheck disable=SC2086
"$BIN" $ARGS --ckpt "$W/b" >"$W/b.out" 2>"$W/b.err"; RC=$?
ck "恢复 rc" "$RC" 0
ck "恢复后完成全部段" "$(field "$W/b/ckpt.json" seg_count)/$(field "$W/b/ckpt.json" segments_planned)" "6/6"
ck "恢复后 phase" "$(field "$W/b/ckpt.json" phase)" idle
ck "恢复后重扫整段" "$(field "$W/b.out" rescanned_batches)" "$SEG"
ck "恢复后预算下界标志" "$(field "$W/b/ckpt.json" spent_lower_bound)" 1

echo; echo "=== 集合与记账比较"
sort "$W/b/hits.jsonl" >"$W/b.hits.sorted"
ck "记录数一致" "$(wc -l <"$W/b/hits.jsonl")" "$NHA"
ck "完整 (idx,v) 集合逐行一致" "$(cmp -s "$W/a.hits.sorted" "$W/b.hits.sorted" && echo same || echo diff)" same
ck "命中文件逐字节一致" "$(sha256sum "$W/b/hits.jsonl" | cut -d' ' -f1)" "$(sha256sum "$FIX/hits.jsonl" | cut -d' ' -f1)"
ck "前缀记录数一致" "$(field "$W/b/ckpt.json" hits_prefix_records)" "$(field "$CK" hits_prefix_records)"
ck "前缀字节数一致" "$(field "$W/b/ckpt.json" hits_prefix_bytes)" "$(field "$CK" hits_prefix_bytes)"
ck "前缀摘要一致" "$(field "$W/b/ckpt.json" hits_prefix_sha256)" "$(field "$CK" hits_prefix_sha256)"
BASE_OUT=${5:-$FIX/../a.out}
ck "运行判据 indices / first_hit_variant 一致" \
   "$(python3 -c "
import json
a=json.load(open('$BASE_OUT')); b=json.load(open('$W/b.out'))
print('same' if a['indices']==b['indices'] and a['first_hit_variant']==b['first_hit_variant'] else 'diff')")" same
ck "实算哈希 + 命中提前退出节省 == 名义哈希" \
   "$(( $(field "$W/b.out" hashes_actual) + $(field "$W/b.out" hashes_saved) ))" "$(field "$W/b.out" hashes_nominal)"
ck "实算哈希数与基准一致" "$(field "$W/b.out" hashes_actual)" "$(field "$BASE_OUT" hashes_actual)"
ck "命中提前退出节省的哈希数与基准一致" "$(field "$W/b.out" hashes_saved)" "$(field "$BASE_OUT" hashes_saved)"

echo; echo "=== 汇总 FAIL=$FAIL"
[ "$FAIL" -eq 0 ] && echo "ALL PASS" || echo "HAS FAILURE"
exit $([ "$FAIL" -eq 0 ] && echo 0 || echo 1)