#!/usr/bin/env bash
# r24_lifecycle_probe.sh — 生命周期探针（真实设备，小夹具；不发起正式预算运行）
#
# 夹具：2 wave/段，1 段（seg_len = 2 × 2^32），在这个 pod 上约 48 s 一段、约 24 s 一个 wave。
# 因此"首个 wave 未完成"与"首个 wave 已完成"两个中断点可以分别命中。
#
# 场景：
#   L-3a 参照：同参数不间断运行，作为可比对的基线。
#   L-3b 早杀（8 s，首个 wave 未完成）→ 恢复必须识别为段内中断、重扫该段、结果与参照一致。
#        此时没有任何进度文件，检查点只有 phase=scanning 标记。
#   L-3c 晚杀（30 s，首个 wave 已完成）→ 恢复必须先把陈旧 progress.json 归档再重扫，
#        归档文件保留在 quarantine/stale_progress_*。
#   L-8  并发写者：第二个进程 REFUSED_CONCURRENT，第一进程按原样完成。
#
# 注意（可观测性缺口，本探针不改代码，只登记）：被强杀进程已做的计算不进入任何计数器，
# 恢复后 hashes_actual 与参照相同，真实代价只由 spent_lower_bound=1 间接表达。
#
# 用法：bash r24_lifecycle_probe.sh <二进制> <工作根目录>
set -u
BIN=${1:?usage: r24_lifecycle_probe.sh <binary> <workroot>}
ROOT=${2:?}
SALT=50514243533542323830000000000000000000000000
SEG=8589934592
NB=8589934592
FAIL=0
ck(){ if [ "$2" = "$3" ]; then printf 'PASS  %s = %s\n' "$1" "$2"
      else printf 'FAIL  %s = %s (expect %s)\n' "$1" "$2" "$3"; FAIL=$((FAIL+1)); fi; }
args(){ printf '%s' "--k 40 --m 12 --nbytes 5 --target feff1fdfa4 --salt $SALT --n-batches $NB --seg-len $SEG --wave 4294967296 --cap 4096 --synthetic-unbound"; }
run(){ "$BIN" $(args) --ckpt "$1" >"$2" 2>"${2%.out}.err"; echo $?; }
field(){ python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"; }
prog(){ python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2" 2>/dev/null; }
mkdir -p "$ROOT"; rm -rf "$ROOT"/a "$ROOT"/b "$ROOT"/c "$ROOT"/d

echo "=== L-3a 参照：同参数不间断运行（基线）"
RC=$(run "$ROOT/a" "$ROOT/a.out"); ck "L-3a rc" "$RC" 0
ck "L-3a range_complete" "$(field "$ROOT/a.out" range_complete)" 1
ck "L-3a covered_end" "$(field "$ROOT/a.out" covered_end)" "$NB"
ck "L-3a 无重扫" "$(field "$ROOT/a.out" rescanned_batches)" 0
HA=$(field "$ROOT/a.out" hashes_actual)
HA_HITS=$(sha256sum "$ROOT/a/hits.jsonl" | cut -d' ' -f1)

echo "=== L-3b 早杀：首个 wave 未完成时 SIGKILL"
"$BIN" $(args) --ckpt "$ROOT/b" >"$ROOT/b.out" 2>"$ROOT/b.err" & PID=$!
sleep 8; kill -9 "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; KRC=$?
ck "L-3b 进程退出码 137" "$KRC" 137
ck "L-3b 检查点处于段内" "$(field "$ROOT/b/ckpt.json" phase)" "scanning"
ck "L-3b 该段未提交" "$(field "$ROOT/b/ckpt.json" seg_count)" 0
ck "L-3b 此刻无进度文件（尚无 wave 完成）" "$([ -f "$ROOT/b/progress.json" ] && echo yes || echo no)" no
RC=$(run "$ROOT/b" "$ROOT/b2.out"); ck "L-3b 恢复 rc" "$RC" 0
ck "L-3b 识别为段内中断" "$(grep -c 'previous run died inside segment' "$ROOT/b2.err")" 1
ck "L-3b 恢复后 range_complete" "$(field "$ROOT/b2.out" range_complete)" 1
ck "L-3b 重扫该段全部 batch" "$(field "$ROOT/b2.out" rescanned_batches)" "$SEG"
ck "L-3b 预算下界标志置位" "$(field "$ROOT/b/ckpt.json" spent_lower_bound)" 1
ck "L-3b 恢复实花 == 参照（被杀进程的工作无计数器）" "$(field "$ROOT/b2.out" hashes_actual)" "$HA"
ck "L-3b 命中文件与参照逐字节一致" "$(sha256sum "$ROOT/b/hits.jsonl" | cut -d' ' -f1)" "$HA_HITS"

echo "=== L-3c 晚杀：首个 wave 已完成时 SIGKILL"
"$BIN" $(args) --ckpt "$ROOT/c" >"$ROOT/c.out" 2>"$ROOT/c.err" & PID3=$!
sleep 30
PW=$(prog "$ROOT/c/progress.json" waves_done)
kill -9 "$PID3" 2>/dev/null; wait "$PID3" 2>/dev/null; KRC3=$?
ck "L-3c 进程退出码 137" "$KRC3" 137
ck "L-3c 强杀时进度事件已存在" "$([ -f "$ROOT/c/progress.json" ] && echo yes || echo no)" yes
ck "L-3c 进度事件记录了已完成 wave 数 ≥1" "$([ "${PW:-0}" -ge 1 ] && echo yes || echo no)" yes
ck "L-3c 检查点仍处于段内" "$(field "$ROOT/c/ckpt.json" phase)" "scanning"
RC=$(run "$ROOT/c" "$ROOT/c2.out"); ck "L-3c 恢复 rc" "$RC" 0
ck "L-3c 陈旧进度已归档" "$(ls "$ROOT/c"/quarantine/progress_stale_*.json >/dev/null 2>&1 && echo yes || echo no)" yes
ck "L-3c 归档件保留了已完成 wave 数" "$(prog "$(ls "$ROOT"/c/quarantine/progress_stale_*.json | head -1)" waves_done)" "$PW"
ck "L-3c 归档后进度文件不再残留" "$([ -f "$ROOT/c/progress.json" ] && echo yes || echo no)" no
ck "L-3c 恢复后 range_complete" "$(field "$ROOT/c2.out" range_complete)" 1
ck "L-3c 重扫该段全部 batch" "$(field "$ROOT/c2.out" rescanned_batches)" "$SEG"
ck "L-3c 命中文件与参照逐字节一致" "$(sha256sum "$ROOT/c/hits.jsonl" | cut -d' ' -f1)" "$HA_HITS"

echo "=== L-8 并发写者"
"$BIN" $(args) --ckpt "$ROOT/d" >"$ROOT/d.out" 2>"$ROOT/d.err" & PID2=$!
sleep 3
"$BIN" $(args) --ckpt "$ROOT/d" >"$ROOT/d2.out" 2>"$ROOT/d2.err"; CRC=$?
ck "L-8 第二个进程 rc" "$CRC" 4
ck "L-8 拒绝标签" "$(grep -c '^REFUSED_CONCURRENT' "$ROOT/d2.err")" 1
ck "L-8 第二进程未改动第一进程的检查点" "$(field "$ROOT/d/ckpt.json" phase)" "scanning"
wait "$PID2" 2>/dev/null
ck "L-8 第一进程完成后 range_complete" "$(field "$ROOT/d.out" range_complete)" 1

echo "=== 汇总：FAIL=$FAIL"
[ "$FAIL" -eq 0 ] && echo "ALL PASS" || echo "HAS FAILURE"
exit $([ "$FAIL" -eq 0 ] && echo 0 || echo 1)