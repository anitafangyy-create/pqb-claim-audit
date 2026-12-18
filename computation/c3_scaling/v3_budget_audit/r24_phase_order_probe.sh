#!/usr/bin/env bash
# r24_phase_order_probe.sh — R-24 三阶段启动顺序的故障注入探针（设备侧运行，不发起完整扫描）
#
# 验证的问题（Q3 裁定）：
#   Phase 0 取锁（唯一前置写入）→ Phase 1 只读校验（所有拒绝在此）→ Phase 2 恢复性写入。
#   因此：(a) 组合故障"存在未提交尾部 + 修复日志损坏"必须整体拒绝且目录逐字节不变；
#         (b) 新目录的初始检查点必须在日志校验通过之后才落盘；
#         (c) 隔离结果必须立即持久化到检查点，不能只写 recovery.log。
#
# 用法：bash r24_phase_order_probe.sh <二进制路径> <临时根目录>
# 退出码：0 全部 PASS；1 有 FAIL。
set -u
BIN=${1:?usage: r24_phase_order_probe.sh <binary> <workroot>}
ROOT=${2:?}
SALT=50514243533542323830000000000000000000000000
FIX="$ROOT/t1"; D4="$ROOT/t4"; D5="$ROOT/t5"
FAIL=0
ck(){ # ck <描述> <实际> <期望>
  if [ "$2" = "$3" ]; then printf 'PASS  %s = %s\n' "$1" "$2"
  else printf 'FAIL  %s = %s (expect %s)\n' "$1" "$2" "$3"; FAIL=$((FAIL+1)); fi
}
runfix(){ "$BIN" --k 40 --m 12 --nbytes 5 --target feff1fdfa4 --salt "$SALT" \
  --n-batches 4294967296 --seg-len 4294967296 --wave 4294967296 --cap 4096 \
  --ckpt "$1" --synthetic-unbound >"$ROOT/last.out" 2>&1; echo $?; }
field(){ python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"; }
# 目录快照：递归列出全部普通文件（含以 . 开头的），每行 "sha256 相对路径"，可用于逐字节比对
snap(){ ( cd "$1" && find . -type f | LC_ALL=C sort | while read -r f; do printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "${f#./}"; done ); }

mkdir -p "$ROOT"
rm -rf "$FIX" "$D4" "$D5"
echo "=== T1 新目录：三阶段顺序 + 初始检查点后置"
RC=$(runfix "$FIX")
ck "T1 rc" "$RC" 0
ck "T1 phase0 已取锁" "$(grep -c '^\[phase0\] lock acquired' "$ROOT/last.out")" 1
ck "T1 phase1 校验" "$(grep -c '^\[phase1\] validation ok' "$ROOT/last.out")" 1
ck "T1 phase2 写入" "$(grep -c '^\[phase2\] recovery writes done' "$ROOT/last.out")" 1
ck "T1 检查点存在" "$([ -f "$FIX/ckpt.json" ] && echo yes || echo no)" yes

echo "=== T2 未提交尾部：隔离 + 检查点立即持久化"
printf '{"idx":1,"v":3}\n{"idx":2,"v":7}\n{"idx":3,"v":' >>"$FIX/hits.jsonl"
HITS_BEFORE=$(stat -c%s "$FIX/hits.jsonl")
RC=$(runfix "$FIX")
ck "T2 rc" "$RC" 0
ck "T2 判定为待隔离尾部" "$(grep -c 'tail_pending=1' "$ROOT/last.out")" 1
ck "T2 检查点 quarantine_events" "$(field "$FIX/ckpt.json" quarantine_events)" 1
ck "T2 检查点 ignored_uncommitted_records" "$(field "$FIX/ckpt.json" ignored_uncommitted_records)" 2
ck "T2 检查点 spent_lower_bound" "$(field "$FIX/ckpt.json" spent_lower_bound)" 1
ck "T2 命中文件截断到前缀" "$(stat -c%s "$FIX/hits.jsonl")" 0
ck "T2 隔离文件字节数=原尾部长度" "$(stat -c%s "$FIX"/quarantine/tail_*.jsonl)" "$HITS_BEFORE"
ck "T2 隔离文件名含尾部摘要前缀" "$(basename "$(ls "$FIX"/quarantine/tail_*.jsonl)")" \
   "tail_0_${HITS_BEFORE}_$(sha256sum "$FIX"/quarantine/tail_*.jsonl | cut -c1-12).jsonl"

echo "=== T3 组合故障：未提交尾部 + 修复日志损坏"
printf '{bad json\n' >"$FIX/recovery_repairs.log"
printf '{"idx":9,"v":1}\n' >>"$FIX/hits.jsonl"
snap "$FIX" >"$ROOT/t3.snap.before"
ck "T3 前置：该目录已有 .lock（Phase 0 本次不应再改动它）" "$([ -f "$FIX/.lock" ] && echo yes || echo no)" yes
ck "T3 前置：隔离目录已由 T2 建立" "$([ -d "$FIX/quarantine" ] && echo yes || echo no)" yes
RC=$(runfix "$FIX")
ck "T3 rc" "$RC" 4
ck "T3 标签" "$(grep -c '^REFUSED_REPAIR_LOG_CORRUPT' "$ROOT/last.out")" 1
ck "T3 未进入 phase2" "$(grep -c '^\[phase2\]' "$ROOT/last.out")" 0
# 全目录逐字节比对：不是"部分文件 OK"，而是快照字符串完全相等（含 .lock、含 quarantine/ 内文件）
snap "$FIX" >"$ROOT/t3.snap.after"
if diff -q "$ROOT/t3.snap.before" "$ROOT/t3.snap.after" >/dev/null; then T3_SAME=same; else T3_SAME=differ; fi
ck "T3 全目录快照完全一致（路径集合 + 每个文件摘要）" "$T3_SAME" same
ck "T3 快照内文件数（含 .lock 与隔离件）" "$(wc -l <"$ROOT/t3.snap.before")" "$(wc -l <"$ROOT/t3.snap.after")"

echo "=== T4 新目录 + 修复日志损坏：初始检查点不得落盘"
mkdir -p "$D4"; printf 'not json\n' >"$D4/recovery_repairs.log"
snap "$D4" >"$ROOT/t4.snap.before"
RC=$(runfix "$D4")
ck "T4 rc" "$RC" 4
ck "T4 标签" "$(grep -c '^REFUSED_REPAIR_LOG_CORRUPT' "$ROOT/last.out")" 1
ck "T4 未写初始检查点" "$([ -f "$D4/ckpt.json" ] && echo yes || echo no)" no
# Phase 0 明确允许的变化只有两项：目录本身、以及 .lock（O_CREAT）。除此之外必须是零新增。
snap "$D4" >"$ROOT/t4.snap.after"
ck "T4 新增文件只有 .lock（Phase 0 允许项）" \
   "$(comm -13 <(cut -d' ' -f3- "$ROOT/t4.snap.before" | LC_ALL=C sort) <(cut -d' ' -f3- "$ROOT/t4.snap.after" | LC_ALL=C sort) | tr '\n' ' ')" ".lock "
ck "T4 原有文件摘要未变" \
   "$(grep -c "$(cut -d' ' -f1 "$ROOT/t4.snap.before")" "$ROOT/t4.snap.after")" 1

echo "=== T5 恢复日志残缺但无待隔离尾部：拒绝自动继续"
cp -r "$FIX" "$D5"; rm -f "$D5/recovery_repairs.log"; : >"$D5/hits.jsonl"
printf '{"utc":"2026-12-14T00:00:00Z","event":"trunc' >>"$D5/recovery.log"
snap "$D5" >"$ROOT/t5.snap.before"
RC=$(runfix "$D5")
ck "T5 rc" "$RC" 4
ck "T5 标签" "$(grep -c '^REFUSED_RECOVERY_LOG_TORN' "$ROOT/last.out")" 1
snap "$D5" >"$ROOT/t5.snap.after"
if diff -q "$ROOT/t5.snap.before" "$ROOT/t5.snap.after" >/dev/null; then T5_SAME=same; else T5_SAME=differ; fi
ck "T5 全目录快照完全一致" "$T5_SAME" same

echo "=== 汇总：FAIL=$FAIL"
[ "$FAIL" -eq 0 ] && echo "ALL PASS" || echo "HAS FAILURE"
exit $([ "$FAIL" -eq 0 ] && echo 0 || echo 1)