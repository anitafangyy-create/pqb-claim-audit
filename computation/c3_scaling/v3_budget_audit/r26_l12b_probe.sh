#!/usr/bin/env bash
# L-12b A 档：设备侧非特权文件系统异常注入
#
# 边界（按用户裁定）：
#   - 只在隔离的临时测试目录内操作（默认 /workspace/pqb/run/r26l12b）
#   - 只用合成夹具（synthetic_unbound，不作为证据）
#   - 不使用 chattr / chmod 特权注入、不改挂载、不使用 loop / ro bind / 配额
#   - 每个用例从"完整可通过的夹具"出发，只改一个条件
#
# 用法：bash r26_l12b_probe.sh <binary> <fixture_dir(a)> <work_root>
set -u

BIN=${1:?usage: r26_l12b_probe.sh <binary> <fixture_dir> <work_root>}
FIX=${2:?fixture dir}
W=${3:?work root}
BINDIR=$(cd "$(dirname "$BIN")" && pwd)
BINABS="$BINDIR/$(basename "$BIN")"

SALT=50514243533542323830000000000000000000000000
TGT=feff1fdfa4
SMALL="--k 40 --m 12 --nbytes 5 --target $TGT --salt $SALT --n-batches 12 --seg-len 12 --wave 4 --cap 4096"
BIG="--k 40 --m 12 --nbytes 5 --target $TGT --salt $SALT --n-batches 309237645312 --seg-len 51539607552 --wave 4294967296 --cap 4096"

P=0; F=0
say(){ printf '%s\n' "$*"; }
ok(){ P=$((P+1)); say "PASS $*"; }
bad(){ F=$((F+1)); say "FAIL $*"; }
ck(){ if [ "$1" -eq 0 ]; then ok "$2"; else bad "$2"; fi; }

# 目录快照：路径集合 + 类型 + 普通文件内容摘要（不含 .lock，Phase 0 允许项）
snap(){
  local d=$1 out=$2
  ( cd "$d" 2>/dev/null && find . -mindepth 1 \( -type d -o -type f -o -type l \) \
      ! -name '.lock' -printf '%y %p\n' | LC_ALL=C sort ) > "$out.paths" 2>/dev/null
  ( cd "$d" 2>/dev/null && find . -type f ! -name '.lock' -print0 | LC_ALL=C sort -z \
      | xargs -0 -r sha256sum ) > "$out.sha" 2>/dev/null
  cat "$out.paths" "$out.sha" > "$out"
}

label(){ grep -o '^REFUSED_[A-Z_]*' "$1" 2>/dev/null | head -1; }
nlabel(){ grep -c '^REFUSED_' "$1" 2>/dev/null || true; }

runone(){   # runone <dir> <sm|big>
  local d=$1 mode=$2 a
  if [ "$mode" = big ]; then a="$BIG"; else a="$SMALL"; fi
  ( cd "$BINDIR" && "$BINABS" $a --ckpt "$d" --synthetic-unbound ) >"$d.out" 2>"$d.err"
  echo $?
}

say "== L-12b A档 probe  $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
say "binary=$BINABS  sha256=$(sha256sum "$BINABS" | cut -d' ' -f1)"
say "fixture=$FIX  hits=$(sha256sum "$FIX/hits.jsonl" | cut -d' ' -f1)  bytes=$(stat -c%s "$FIX/hits.jsonl")"
mkdir -p "$W"; rm -rf "$W"/*.out "$W"/*.err 2>/dev/null

# ---------------- B0 基线 ----------------
D=$W/b0; rm -rf "$D"; mkdir -p "$D"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "B0 基线小夹具退出码 0 (rc=$rc)"
ck $(grep -q '"range_complete":1' "$D.out" && echo 0 || echo 1) "B0 range_complete=1"
ck $([ -s "$D/ckpt.json" ] && echo 0 || echo 1) "B0 检查点已生成"
ck $([ "$(label "$D.err")" = "" ] && echo 0 || echo 1) "B0 无拒绝标签"

# ---------------- C1 ckpt.json 被目录占位 ----------------
D=$W/c1; rm -rf "$D"; mkdir -p "$D/ckpt.json"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C1 退出码 3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_CKPT_UNREADABLE" ] && echo 0 || echo 1) "C1 标签 REFUSED_CKPT_UNREADABLE ($(label "$D.err"))"
ck $([ "$(nlabel "$D.err")" -eq 1 ] && echo 0 || echo 1) "C1 只报一个拒绝标签"
ck $([ ! -e "$D/ckpt.json.tmp" ] && [ ! -e "$D/hits.jsonl" ] && echo 0 || echo 1) "C1 未写检查点/命中文件"
snap "$D" "$W/c1.s0"
# C1a 幂等：故障仍在，再次运行
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C1a 故障仍在再跑仍 rc=3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_CKPT_UNREADABLE" ] && echo 0 || echo 1) "C1a 同类标签幂等 (rc 与标签一致)"
snap "$D" "$W/c1.s1"
ck $(cmp -s "$W/c1.s0" "$W/c1.s1" && echo 0 || echo 1) "C1a 两次拒绝后目录快照一致"
# C1b 解除后
rmdir "$D/ckpt.json"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "C1b 解除占位后 rc=0 (rc=$rc)"
ck $(grep -q '"range_complete":1' "$D.out" && echo 0 || echo 1) "C1b 解除后跑完 range_complete=1"

# ---------------- C2 父路径被普通文件占位 ----------------
D=$W/c2; rm -rf "$D"; mkdir -p "$D"; : > "$D/blocker"
( cd "$BINDIR" && "$BINABS" $SMALL --ckpt "$D/blocker/sub" --synthetic-unbound ) >"$W/c2.out" 2>"$W/c2.err"
rc=$?
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C2 父路径为文件时 rc=3 (rc=$rc)"
ck $(grep -q "Not a directory" "$W/c2.err" && echo 0 || echo 1) "C2 错误文本含 Not a directory"
say "NOTE C2 无 REFUSED_ 标签（stderr 为自由文本）：$(label "$W/c2.err")=$( [ -z "$(label "$W/c2.err")" ] && echo NONE )"

# ---------------- C3 progress.json 是目录（归档对象类型未校验） ----------------
D=$W/c3; rm -rf "$D"; mkdir -p "$D/progress.json"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "C3 progress.json 为目录时 rc=0 (rc=$rc)"
q=$(find "$D/quarantine" -maxdepth 1 -mindepth 1 2>/dev/null | head -1)
ck $([ -n "$q" ] && [ -d "$q" ] && echo 0 || echo 1) "C3 归档件存在且**仍是目录**（归档未校验对象类型）"
ck $(grep -q '"range_complete":1' "$D.out" && echo 0 || echo 1) "C3 归档后照常完成"

# ---------------- C4 ckpt.json.tmp 被目录占位 ----------------
D=$W/c4; rm -rf "$D"; mkdir -p "$D/ckpt.json.tmp"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C4 rc=3 (rc=$rc)"
ck $(grep -q "write ckpt.tmp failed" "$D.err" && echo 0 || echo 1) "C4 错误文本含 write ckpt.tmp failed"
ck $([ ! -e "$D/ckpt.json" ] && echo 0 || echo 1) "C4 未产出正式检查点"
say "NOTE C4 无 REFUSED_ 标签：$(label "$D.err" | sed 's/^$/NONE/')"

# ---------------- C5 陈旧进度 + quarantine 被文件占位 ----------------
D=$W/c5; rm -rf "$D"; mkdir -p "$D"
printf '{"schema":"pqb-s5-progress/1","pid":999999,"seg_start":0,"seg_end":12,"batches_done":4,"waves_done":1,"phase":"scanning","note":"stale","updated_utc":"2026-12-15T00:00:00Z"}\n' > "$D/progress.json"
: > "$D/quarantine"
b=$(sha256sum "$D/progress.json" | cut -d' ' -f1)
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C5 陈旧进度+归档不可用 rc=3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_STALE_PROGRESS_ARCHIVE" ] && echo 0 || echo 1) "C5 标签 REFUSED_STALE_PROGRESS_ARCHIVE ($(label "$D.err"))"
ck $([ "$(sha256sum "$D/progress.json" | cut -d' ' -f1)" = "$b" ] && echo 0 || echo 1) "C5 拒绝后 progress.json 未被改动"

# ---------------- C5b 未提交尾部 + quarantine 被文件占位（命中不得截断） ----------------
D=$W/c5b; rm -rf "$D"; mkdir -p "$D"
cp "$FIX/ckpt.json" "$FIX/hits.jsonl" "$D/"
printf '{"idx":400000000000,"v":3}\n' >> "$D/hits.jsonl"
hb=$(stat -c%s "$D/hits.jsonl"); hh=$(sha256sum "$D/hits.jsonl" | cut -d' ' -f1)
: > "$D/quarantine"
rc=$(runone "$D" big)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C5b rc=3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_QUARANTINE_FAILED" ] && echo 0 || echo 1) "C5b 标签 REFUSED_QUARANTINE_FAILED ($(label "$D.err"))"
ck $([ "$(stat -c%s "$D/hits.jsonl")" = "$hb" ] && echo 0 || echo 1) "C5b 命中文件未被截断（$hb B）"
ck $([ "$(sha256sum "$D/hits.jsonl" | cut -d' ' -f1)" = "$hh" ] && echo 0 || echo 1) "C5b 命中文件摘要不变"
ck $(grep -q '"hits_prefix_records":3' "$D/ckpt.json" && echo 0 || echo 1) "C5b 检查点前缀记录仍为 3（未被改写）"

# ---------------- C6 对照：同一注入但 quarantine 正常 ----------------
D=$W/c6; rm -rf "$D"; mkdir -p "$D"
cp "$FIX/ckpt.json" "$FIX/hits.jsonl" "$D/"
printf '{"idx":400000000000,"v":3}\n' >> "$D/hits.jsonl"
rc=$(runone "$D" big)
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "C6 对照 rc=0 (rc=$rc)"
ck $([ "$(stat -c%s "$D/hits.jsonl")" -eq 80 ] && echo 0 || echo 1) "C6 命中截断回 80 B"
ck $([ "$(sha256sum "$D/hits.jsonl" | cut -d' ' -f1)" = "$(sha256sum "$FIX/hits.jsonl" | cut -d' ' -f1)" ] && echo 0 || echo 1) "C6 截断后摘要等于夹具原摘要"
ck $([ "$(find "$D/quarantine" -maxdepth 1 -type f | wc -l)" -eq 1 ] && echo 0 || echo 1) "C6 隔离件恰 1 个"
ck $(grep -q '"quarantine_events":1' "$D.out" && echo 0 || echo 1) "C6 quarantine_events=1"
ck $(grep -q '"ignored_uncommitted_records":1' "$D.out" && echo 0 || echo 1) "C6 ignored_uncommitted_records=1"

# ---------------- C7 hits.jsonl 被目录占位 ----------------
D=$W/c7; rm -rf "$D"; mkdir -p "$D"; cp "$FIX/ckpt.json" "$D/"; mkdir -p "$D/hits.jsonl"
rc=$(runone "$D" big)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C7 rc=3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_PREFIX_UNREADABLE" ] && echo 0 || echo 1) "C7 标签 REFUSED_PREFIX_UNREADABLE ($(label "$D.err"))"

# ---------------- C8 ulimit -f（文件大小上限） ----------------
D=$W/c8; rm -rf "$D"; mkdir -p "$D"
( cd "$BINDIR" && ulimit -f 1 && "$BINABS" $SMALL --ckpt "$D" --synthetic-unbound ) >"$W/c8.out" 2>"$W/c8.err"
rc=$?
LIMIT_BLOCKS=$( bash -c 'ulimit -f 1; ulimit -f' 2>/dev/null | tr -d ' ' )
say "NOTE C8 ulimit -f 1 生效单位块数=$LIMIT_BLOCKS（bash 以 1024 B 计块时即 1024 B 上限）"
ck $([ "$rc" -eq 153 ] && echo 0 || echo 1) "C8 被 SIGXFSZ 终止 rc=153 (rc=$rc)"
ck $([ -z "$(label "$W/c8.err")" ] && echo 0 || echo 1) "C8 无拒绝标签（结局乙：信号终止）"
ck $([ -f "$D/ckpt.json.tmp" ] && [ ! -e "$D/ckpt.json" ] && echo 0 || echo 1) "C8 残留半写 ckpt.json.tmp 且无正式检查点"
say "NOTE C8 残留 tmp 字节=$(stat -c%s "$D/ckpt.json.tmp" 2>/dev/null)"
# C8b 解除后
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "C8b 解除限制后 rc=0 (rc=$rc)"
ck $([ ! -e "$D/ckpt.json.tmp" ] && echo 0 || echo 1) "C8b 残留 tmp 已被正常写覆盖"
ck $(grep -q '"range_complete":1' "$D.out" && echo 0 || echo 1) "C8b 跑完 range_complete=1"

say ""
say "RESULT: $P PASS / $F FAIL"
[ "$F" -eq 0 ]