#!/usr/bin/env bash
# L-12b A 档回归（C-02/C-03/C-04/C-05 修复后）
#
# 与 r26_l12b_probe.sh 的关系：r26 保留为修复前的原件（其 C3/C4 断言描述的是缺陷行为），
# 本脚本为修复后的回归版本。断言随修复目标更新，并新增 C3b / C9 / C10。
# v2（C-03 收口）：新增 C7b / C03a / C03b，并把 C7 的标签集合扩到 HITS_NOT_REGULAR
#   （拒绝点前移到 Phase 1 类型判定，rc 仍为 3，另加"现场保留""未进入隔离"两条更强断言）。
#
# 边界（按用户裁定，不变）：只在隔离临时目录内操作；只用合成夹具（synthetic_unbound）；
# 不使用 chattr / chmod 特权注入、不改挂载、不使用 loop / ro bind / 配额。
#
# 关于 C8 的证据边界（必须如实）：ulimit -f 同时限制 stderr 重定向文件，因此本用例
# 不能证明信号记录已写入；记录的可用性由 C9（SIGTERM，无 fs 限额）证明。
#
# 用法：bash r27_c02c05_probe.sh <binary> <fixture_dir> <work_root>
set -u

BIN=${1:?usage: r27_c02c05_probe.sh <binary> <fixture> <work_root>}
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

snap(){
  local d=$1 out=$2
  ( cd "$d" 2>/dev/null && find . -mindepth 1 \( -type d -o -type f -o -type l \) \
      ! -name '.lock' ! -name 'termination.log' -printf '%y %p\n' | LC_ALL=C sort ) > "$out.paths" 2>/dev/null
  ( cd "$d" 2>/dev/null && find . -type f ! -name '.lock' ! -name 'termination.log' -print0 \
      | LC_ALL=C sort -z | xargs -0 -r sha256sum ) > "$out.sha" 2>/dev/null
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

say "== L-12b A档 回归（C-02/C-03/C-04/C-05 修复后）  $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
say "binary=$BINABS  sha256=$(sha256sum "$BINABS" | cut -d' ' -f1)"
say "fixture=$FIX  hits=$(sha256sum "$FIX/hits.jsonl" | cut -d' ' -f1)  bytes=$(stat -c%s "$FIX/hits.jsonl")"
say "fixture ckpt binary_sha256 字段=$(grep -o '"binary_sha256":"[^"]*"' "$FIX/ckpt.json" | head -1)"
mkdir -p "$W"; rm -rf "$W"/*.out "$W"/*.err 2>/dev/null

# ---------------- B0 基线 ----------------
D=$W/b0; rm -rf "$D"; mkdir -p "$D"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "B0 基线小夹具退出码 0 (rc=$rc)"
ck $(grep -q '"range_complete":1' "$D.out" && echo 0 || echo 1) "B0 range_complete=1"
ck $([ -s "$D/ckpt.json" ] && echo 0 || echo 1) "B0 检查点已生成"
ck $([ -z "$(label "$D.err")" ] && echo 0 || echo 1) "B0 无拒绝标签"
ck $([ -f "$D/termination.log" ] && echo 0 || echo 1) "B0 termination.log 已预创建（C-04）"

# ---------------- C1 ckpt.json 被目录占位 ----------------
D=$W/c1; rm -rf "$D"; mkdir -p "$D/ckpt.json"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C1 退出码 3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_CKPT_UNREADABLE" ] && echo 0 || echo 1) "C1 标签 REFUSED_CKPT_UNREADABLE ($(label "$D.err"))"
ck $([ "$(nlabel "$D.err")" -eq 1 ] && echo 0 || echo 1) "C1 只报一个拒绝标签"
ck $([ ! -e "$D/ckpt.json.tmp" ] && [ ! -e "$D/hits.jsonl" ] && echo 0 || echo 1) "C1 未写检查点/命中文件"
snap "$D" "$W/c1.s0"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C1a 故障仍在再跑仍 rc=3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_CKPT_UNREADABLE" ] && echo 0 || echo 1) "C1a 同类标签幂等"
snap "$D" "$W/c1.s1"
ck $(cmp -s "$W/c1.s0" "$W/c1.s1" && echo 0 || echo 1) "C1a 两次拒绝后目录快照一致"
rmdir "$D/ckpt.json"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "C1b 解除占位后 rc=0 (rc=$rc)"
ck $(grep -q '"range_complete":1' "$D.out" && echo 0 || echo 1) "C1b 解除后跑完 range_complete=1"

# ---------------- C2 父路径被普通文件占位（C-05：应有结构化标签） ----------------
D=$W/c2; rm -rf "$D"; mkdir -p "$D"; : > "$D/blocker"
( cd "$BINDIR" && "$BINABS" $SMALL --ckpt "$D/blocker/sub" --synthetic-unbound ) >"$W/c2.out" 2>"$W/c2.err"
rc=$?
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C2 父路径为文件时 rc=3 (rc=$rc)"
ck $([ "$(label "$W/c2.err")" = "REFUSED_CKPT_DIR_UNWRITABLE" ] && echo 0 || echo 1) "C2 标签 REFUSED_CKPT_DIR_UNWRITABLE ($(label "$W/c2.err"))"

# ---------------- C3 progress.json 是目录（C-03：必须拒绝，不得归档） ----------------
D=$W/c3; rm -rf "$D"; mkdir -p "$D/progress.json"
snap "$D" "$W/c3.s0"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C3 目录型 progress.json 被拒绝 rc=3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_STALE_PROGRESS_NOT_REGULAR" ] && echo 0 || echo 1) "C3 标签 REFUSED_STALE_PROGRESS_NOT_REGULAR ($(label "$D.err"))"
ck $([ -d "$D/progress.json" ] && echo 0 || echo 1) "C3 目录对象未被改名（现场保留）"
ck $([ -z "$(find "$D/quarantine" -name 'progress_stale_*' 2>/dev/null)" ] && echo 0 || echo 1) "C3 quarantine 下无伪造的 .json 归档件"
ck $([ ! -e "$D/ckpt.json" ] && echo 0 || echo 1) "C3 未产出检查点"
snap "$D" "$W/c3.s1"
ck $(cmp -s "$W/c3.s0" "$W/c3.s1" && echo 0 || echo 1) "C3 拒绝后目录快照一致（除 .lock / termination.log）"

# ---------------- C3b progress.json.tmp 是目录 ----------------
D=$W/c3b; rm -rf "$D"; mkdir -p "$D/progress.json.tmp"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C3b 目录型 progress.json.tmp 被拒绝 rc=3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_STALE_PROGRESS_NOT_REGULAR" ] && echo 0 || echo 1) "C3b 同标签 ($(label "$D.err"))"
ck $([ -d "$D/progress.json.tmp" ] && echo 0 || echo 1) "C3b 目录对象未被改名"

# ---------------- C4 ckpt.json.tmp 被目录占位（C-04：类型异常明确拒绝） ----------------
D=$W/c4; rm -rf "$D"; mkdir -p "$D/ckpt.json.tmp"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C4 rc=3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_CKPT_TMP_NOT_REGULAR" ] && echo 0 || echo 1) "C4 标签 REFUSED_CKPT_TMP_NOT_REGULAR ($(label "$D.err"))"
ck $([ ! -e "$D/ckpt.json" ] && echo 0 || echo 1) "C4 未产出正式检查点"
ck $([ -d "$D/ckpt.json.tmp" ] && echo 0 || echo 1) "C4 目录对象未被改名（现场保留）"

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
# 构造说明：本轮用"0 条已提交 + 1 条未提交"起点（结构等价于 r26 的 3+1），
# 因为换二进制后旧夹具的参数指纹不再匹配，重生成 6 段夹具需 36 分钟且与本用例目的无关。
# r26 的 3 条已提交版本已由 v46 批次完成字节级可重建性核验，本轮不重复。
D=$W/c5b; rm -rf "$D"; mkdir -p "$D"
rc0=$(runone "$D" sm)
ck $([ "$rc0" -eq 0 ] && echo 0 || echo 1) "C5b 前置：本二进制生成匹配检查点 (rc=$rc0)"
printf '{"idx":400000000000,"v":3}\n' >> "$D/hits.jsonl"
hb=$(stat -c%s "$D/hits.jsonl"); hh=$(sha256sum "$D/hits.jsonl" | cut -d' ' -f1)
: > "$D/quarantine"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C5b rc=3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_QUARANTINE_FAILED" ] && echo 0 || echo 1) "C5b 标签 REFUSED_QUARANTINE_FAILED ($(label "$D.err"))"
ck $([ "$(stat -c%s "$D/hits.jsonl")" = "$hb" ] && echo 0 || echo 1) "C5b 命中文件未被截断（$hb B）"
ck $([ "$(sha256sum "$D/hits.jsonl" | cut -d' ' -f1)" = "$hh" ] && echo 0 || echo 1) "C5b 命中文件摘要不变"
ck $(grep -q '"hits_prefix_records":0' "$D/ckpt.json" && echo 0 || echo 1) "C5b 检查点前缀记录仍为 0（未被改写）"

# ---------------- C6 对照：同一注入但 quarantine 正常 ----------------
D=$W/c6; rm -rf "$D"; mkdir -p "$D"
runone "$D" sm >/dev/null
printf '{"idx":400000000000,"v":3}\n' >> "$D/hits.jsonl"
hh6=$(sha256sum "$D/hits.jsonl" | cut -d' ' -f1)
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "C6 对照 rc=0 (rc=$rc)"
ck $([ "$(stat -c%s "$D/hits.jsonl")" -eq 0 ] && echo 0 || echo 1) "C6 命中截断回已提交前缀 0 B"
ck $([ "$(find "$D/quarantine" -maxdepth 1 -type f | wc -l)" -eq 1 ] && echo 0 || echo 1) "C6 隔离件恰 1 个"
ck $(grep -q '"quarantine_events":1' "$D.out" && echo 0 || echo 1) "C6 quarantine_events=1"
ck $(grep -q '"ignored_uncommitted_records":1' "$D.out" && echo 0 || echo 1) "C6 ignored_uncommitted_records=1"
q6=$(find "$D/quarantine" -maxdepth 1 -type f | head -1)
ck $([ -n "$q6" ] && [ "$(stat -c%s "$q6")" -eq 27 ] && echo 0 || echo 1) "C6 隔离件为 27 B 尾部"
ck $([ -n "$q6" ] && [ "$(cat "$D/hits.jsonl" "$q6" | sha256sum | cut -d' ' -f1)" = "$hh6" ] && echo 0 || echo 1) "C6 前缀+隔离件拼接 = 原件摘要（可重建）"

# ---------------- C7 hits.jsonl 被目录占位 ----------------
D=$W/c7; rm -rf "$D"; mkdir -p "$D"
runone "$D" sm >/dev/null
rm -f "$D/hits.jsonl"; mkdir -p "$D/hits.jsonl"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C7 rc=3 (rc=$rc)"
l7=$(label "$D.err")
ck $([ "$l7" = "REFUSED_PREFIX_UNREADABLE" ] || [ "$l7" = "REFUSED_QUARANTINE_FAILED" ] || [ "$l7" = "REFUSED_HITS_NOT_REGULAR" ] && echo 0 || echo 1) "C7 拒绝且标签属 {PREFIX_UNREADABLE, QUARANTINE_FAILED, HITS_NOT_REGULAR} ($l7)"
# C-03 收口后，目录型 hits.jsonl 在 Phase 1 就被类型判定拒绝，比原先在 Phase 2 隔离失败更早。
# 这不是放宽：rc=3 不变，并新增"现场保留""未进入隔离"两条更强断言。
ck $([ -d "$D/hits.jsonl" ] && echo 0 || echo 1) "C7 目录型 hits.jsonl 未被改动（现场保留）"
ck $([ ! -d "$D/quarantine" ] && echo 0 || echo 1) "C7 未进入隔离阶段（未创建 quarantine）"
say "NOTE C7 本轮为 0 提交前缀，Phase 1 的前缀校验被跳过；3 提交前缀下的 REFUSED_PREFIX_UNREADABLE 已由 r26 记录"

# ---------------- C8 ulimit -f（文件大小上限） ----------------
D=$W/c8; rm -rf "$D"; mkdir -p "$D"
( cd "$BINDIR" && ulimit -f 1 && "$BINABS" $SMALL --ckpt "$D" --synthetic-unbound ) >"$W/c8.out" 2>"$W/c8.err"
rc=$?
say "NOTE C8 ulimit -f 1（bash 以 1024 B 计块时上限 1024 B）；stderr 重定向文件同样受该限额，故本用例不证明记录已写入"
ck $([ "$rc" -eq 153 ] && echo 0 || echo 1) "C8 被 SIGXFSZ 终止 rc=153 (rc=$rc)"
ck $([ -f "$D/ckpt.json.tmp" ] && [ ! -e "$D/ckpt.json" ] && echo 0 || echo 1) "C8 残留半写 ckpt.json.tmp 且无正式检查点"
say "NOTE C8 残留 tmp 字节=$(stat -c%s "$D/ckpt.json.tmp" 2>/dev/null)"
ck $(grep -q '"ev":"terminated","sig":25' "$W/c8.err" && echo 0 || echo 1) "C8 stderr 留下 terminated/sig=25 记录（写入量未越 1024 B 上限时可用）"
# C8b 解除限额后：半写 tmp 被保留为 .stale_，不静默覆盖
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "C8b 解除限制后 rc=0 (rc=$rc)"
ck $([ -n "$(find "$D" -maxdepth 1 -name 'ckpt.json.tmp.stale_*')" ] && echo 0 || echo 1) "C8b 半写 tmp 被保留为 .stale_ 件（C-04）"
ck $(grep -q 'stale_tmp_preserved' "$D/stale_tmp.log" 2>/dev/null && echo 0 || echo 1) "C8b stale_tmp.log 记录 stale_tmp_preserved"
ck $(grep -q '"range_complete":1' "$D.out" && echo 0 || echo 1) "C8b 跑完 range_complete=1"

# ---------------- C9 SIGTERM 中途终止（记录可用性，无 fs 限额） ----------------
D=$W/c9; rm -rf "$D"; mkdir -p "$D"
( cd "$BINDIR" && setsid "$BINABS" $BIG --ckpt "$D" --synthetic-unbound ) >"$W/c9.out" 2>"$W/c9.err" &
BGPID=$!
for i in $(seq 1 120); do [ -f "$D/progress.json" ] && break; sleep 0.5; done
sleep 1
KPID=$(pgrep -f "ckpt $D" | head -1)
if [ -z "$KPID" ]; then
  bad "C9 未取到进程号（跳过终止）"
else
  kill -TERM "$KPID" 2>/dev/null
  wait $BGPID 2>/dev/null; rc=$?
  ck $([ "$rc" -eq 143 ] && echo 0 || echo 1) "C9 SIGTERM 后 rc=143 (rc=$rc)"
  ck $(grep -q '"ev":"terminated","sig":15' "$W/c9.err" && echo 0 || echo 1) "C9 stderr 留下 terminated/sig=15 记录"
  ck $(grep -q '"phase":"scan"' "$W/c9.err" && echo 0 || echo 1) "C9 记录中包含阶段 phase=scan"
  ck $(grep -q '"ev":"terminated","sig":15' "$D/termination.log" 2>/dev/null && echo 0 || echo 1) "C9 termination.log 同时留下记录"
fi

# ---------------- C11 组合故障：未提交尾部 + 修复日志损坏（C-02 判据） ----------------
D=$W/c11; rm -rf "$D"; mkdir -p "$D"
runone "$D" sm >/dev/null
printf '{"idx":400000000000,"v":3}\n' >> "$D/hits.jsonl"
printf '{"prefix":0,"tail":27,"sha":"deadbeefdeadbeef"}\n{"prefix":8\n' > "$D/recovery_repairs.log"
snap "$D" "$W/c11.s0"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 4 ] && echo 0 || echo 1) "C11 尾部+修复日志损坏 rc=4 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_REPAIR_LOG_CORRUPT" ] && echo 0 || echo 1) "C11 标签 REFUSED_REPAIR_LOG_CORRUPT ($(label "$D.err"))"
ck $(grep -q '本次不隔离、不修复' "$D.err" && echo 0 || echo 1) "C11 明示本次不隔离不修复"
ck $([ "$(stat -c%s "$D/hits.jsonl")" -eq 27 ] && echo 0 || echo 1) "C11 命中文件仍为 27 B（未截断）"
ck $([ ! -d "$D/quarantine" ] && echo 0 || echo 1) "C11 未创建 quarantine（未做隔离）"
snap "$D" "$W/c11.s1"
ck $(cmp -s "$W/c11.s0" "$W/c11.s1" && echo 0 || echo 1) "C11 拒绝后目录快照一致（除 .lock / termination.log）"

# ---------------- C10 半写 tmp 存在时的积极用例 ----------------
D=$W/c10; rm -rf "$D"; mkdir -p "$D"
head -c 1024 /dev/urandom > "$D/ckpt.json.tmp"
t0=$(sha256sum "$D/ckpt.json.tmp" | cut -d' ' -f1)
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 0 ] && echo 0 || echo 1) "C10 存在半写 tmp 时仍可完成 rc=0 (rc=$rc)"
st=$(find "$D" -maxdepth 1 -name 'ckpt.json.tmp.stale_*' | head -1)
ck $([ -n "$st" ] && echo 0 || echo 1) "C10 半写 tmp 已改名为 .stale_ 件"
ck $([ -n "$st" ] && [ "$(sha256sum "$st" | cut -d' ' -f1)" = "$t0" ] && echo 0 || echo 1) "C10 .stale_ 件字节与原 tmp 相同"
ck $(grep -q 'stale_tmp_preserved' "$D/stale_tmp.log" 2>/dev/null && echo 0 || echo 1) "C10 stale_tmp.log 有 stale_tmp_preserved 事件"
ck $(grep -q '"range_complete":1' "$D.out" && echo 0 || echo 1) "C10 range_complete=1"

say ""
say "== C-03 收口专项：非 ENOENT 的访问错误不得折叠为\"不存在\" =="

# ---------------- C7b 无检查点 + hits.jsonl 被目录占位（C-03 新增的 Phase 1 类型判定） ----------------
D=$W/c7b; rm -rf "$D"; mkdir -p "$D/hits.jsonl"
rc=$(runone "$D" sm)
ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C7b 无检查点+目录型 hits.jsonl rc=3 (rc=$rc)"
ck $([ "$(label "$D.err")" = "REFUSED_HITS_NOT_REGULAR" ] && echo 0 || echo 1) "C7b 标签 REFUSED_HITS_NOT_REGULAR ($(label "$D.err"))"
ck $([ -d "$D/hits.jsonl" ] && echo 0 || echo 1) "C7b hits.jsonl 目录未被改动"

# ---------------- C03a EACCES 实测：父目录无 x 位，降权到 nobody 运行 ----------------
# root 无视权限位，因此在 root 下无法产生 EACCES；必须真的降权，否则这条用例什么也证明不了。
D=$W/c03a; rm -rf "$D"; mkdir -p "$D/locked"; chmod 000 "$D/locked"
if command -v setpriv >/dev/null 2>&1; then
  ( cd "$BINDIR" && setpriv --reuid=65534 --regid=65534 --clear-groups "$BINABS" $SMALL \
      --ckpt "$D/locked/sub" --synthetic-unbound ) >"$W/c03a.out" 2>"$W/c03a.err"
  rc=$?
  ck $([ "$rc" -eq 3 ] && echo 0 || echo 1) "C03a EACCES（父目录无 x 位，nobody 运行）rc=3 (rc=$rc)"
  ck $([ "$(label "$W/c03a.err")" = "REFUSED_CKPT_DIR_UNWRITABLE" ] && echo 0 || echo 1) "C03a 标签 REFUSED_CKPT_DIR_UNWRITABLE ($(label "$W/c03a.err"))"
  ck $(grep -q 'Permission denied' "$W/c03a.err" && echo 0 || echo 1) "C03a 原因含 Permission denied（未折叠为不存在）"
  ck $([ ! -e "$D/locked/sub" ] && echo 0 || echo 1) "C03a 被拒路径下未创建任何对象"
else
  say "SKIP C03a 无 setpriv，EACCES 未实测（不得据此声称已覆盖）"
fi
chmod 755 "$D/locked" 2>/dev/null

# ---------------- C03b ENAMETOOLONG：路径超过内核上限 ----------------
D=$W/c03b; rm -rf "$D"; mkdir -p "$D"
LONGP="$D/$(head -c 5000 /dev/zero | tr '\0' 'a')"
( cd "$BINDIR" && "$BINABS" $SMALL --ckpt "$LONGP" --synthetic-unbound ) >"$W/c03b.out" 2>"$W/c03b.err"
rc=$?
ck $([ "$rc" -ne 0 ] && echo 0 || echo 1) "C03b 超长路径被拒绝 rc≠0 (rc=$rc)"
ck $(grep -q 'File name too long' "$W/c03b.err" && echo 0 || echo 1) "C03b 错误为 ENAMETOOLONG（未折叠为不存在）"
ck $([ -z "$(find "$D" -mindepth 1 -maxdepth 1 -type d 2>/dev/null)" ] && echo 0 || echo 1) "C03b 未创建任何子目录"

say ""
say "RESULT: $P PASS / $F FAIL"
[ "$F" -eq 0 ]