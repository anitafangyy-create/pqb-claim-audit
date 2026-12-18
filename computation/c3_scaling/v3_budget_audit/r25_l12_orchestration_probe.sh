#!/usr/bin/env bash
# r25_l12_orchestration_probe.sh — L-12 本机编排故障注入（不接触 DCU、不涉及断电/重建）
#
# 三组：
#   A 真实启动器 formal 路径：门控/摘要/参数覆盖/record 冲突 → 拒绝，且不得留下任何运行档案；
#   B 正式入口 s5_formal_run.sh（薄封装）+ 桩启动器：退出码与标签透传，参数注入被拒且不调用下游；
#   C 真实启动器 synthetic_fixture + 桩扫描器：子进程 0/4/6、不可执行 → 终态落盘（回收）与最终退出码。
#
# 桩只在一个真实契约内动作：扫描器退出码 0/6、启动器退出码 2/3/4/7。不模拟真实程序不会产生的状态。
# 设备文件操作（检查点目录读写在真实扫描器里的行为）不在本脚本范围，另在设备侧单列。
set -u
ROOT="<workspace>"
LAUNCHER="$ROOT/c3_scaling/s5_launcher.py"
ENTRY="$ROOT/deliverables/run/s5_formal_run.sh"
PREREG="$ROOT/deliverables/s5_prereg_v3_device_pack_draft_v2r4.json"
W=/tmp/l12r25
FAIL=0
ck(){ if [ "$2" = "$3" ]; then printf 'PASS  %-62s %s\n' "$1" "$2"
      else printf 'FAIL  %-62s %s (expect %s)\n' "$1" "$2" "$3"; FAIL=$((FAIL+1)); fi; }

rm -rf "$W"; mkdir -p "$W"
[ -f "$LAUNCHER" ] || { echo "missing launcher"; exit 1; }
[ -f "$ENTRY" ] || { echo "missing entry"; exit 1; }
[ -f "$PREREG" ] || { echo "missing prereg"; exit 1; }

# 桩扫描器
cat >"$W/stub_scanner.py" <<'PY'
#!/usr/bin/env python3
import os, sys, json
with open(os.environ["STUB_CALLS"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\n")
sys.exit(int(os.environ.get("STUB_RC", "0")))
PY
chmod +x "$W/stub_scanner.py"

# 桩启动器（组 B 用；只回显退出码与标签）
cat >"$W/stub_launcher.py" <<'PY'
#!/usr/bin/env python3
import os, sys
with open(os.environ["STUB_CALLS"], "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\n")
rc = int(os.environ.get("STUB_RC", "0"))
tag = os.environ.get("STUB_TAG", "")
if tag:
    sys.stderr.write("%s stub\n" % tag)
sys.exit(rc)
PY
chmod +x "$W/stub_launcher.py"

# 桩代码树（薄封装要求 code-dir 下存在这两个文件）
mkdir -p "$W/stubcode"
: >"$W/stubcode/s5_budget_v3.cu"
: >"$W/stubcode/s5_device_attrs.py"
cp "$W/stub_launcher.py" "$W/stubcode/s5_launcher.py"

echo "=== A 组：真实启动器 formal 路径（无设备；拒绝必须不留下运行档案）"
A(){ # A <名字> <期望rc> <期望标签> <参数...>
  local name=$1 erc=$2 etag=$3; shift 3
  local rec="$W/a_$name.json" ckpt="$W/a_$name"
  python3 "$LAUNCHER" "$@" --ckpt "$ckpt" --record "$rec" >"$W/a_$name.out" 2>"$W/a_$name.err"; local rc=$?
  ck "A/$name rc" "$rc" "$erc"
  ck "A/$name 标签" "$(grep -m1 -o 'REFUSED_[A-Z_]*' "$W/a_$name.err")" "$etag"
  ck "A/$name 未留下运行档案" "$([ -f "$rec" ] && echo exists || echo absent)" absent
  ck "A/$name 未建检查点目录" "$([ -e "$ckpt" ] && echo exists || echo absent)" absent
}
A param_override 2 REFUSED_PARAM_OVERRIDE --prereg "$PREREG" --binary "$W/stub_scanner.py" --k 40
A prereg_digest_wrong 3 REFUSED_PREREG_MISMATCH --prereg "$PREREG" --binary "$W/stub_scanner.py" \
  --expect-prereg-sha256 0000000000000000000000000000000000000000000000000000000000000000
A prereg_digest_missing 2 REFUSED_PREREG_DIGEST_REQUIRED --prereg "$PREREG" --binary "$W/stub_scanner.py"
A prereg_not_frozen 2 REFUSED_PREREG_NOT_FROZEN --prereg "$PREREG" --binary "$W/stub_scanner.py" \
  --expect-prereg-sha256 "$(shasum -a 256 "$PREREG" | cut -d' ' -f1)"

echo; echo "=== A5 record 已存在"
printf '{}' >"$W/a_exists.json"
python3 "$LAUNCHER" --synthetic-fixture --prereg "$PREREG" --binary "$W/stub_scanner.py" \
  --ckpt "$W/a_exists" --record "$W/a_exists.json" >"$W/a_exists.out" 2>"$W/a_exists.err"; rc=$?
ck "A5 rc" "$rc" 2
ck "A5 标签" "$(grep -m1 -o 'REFUSED_[A-Z_]*' "$W/a_exists.err")" REFUSED_RECORD_EXISTS
ck "A5 既有 record 未被覆写" "$(cat "$W/a_exists.json")" "{}"

echo; echo "=== B 组：正式入口薄封装 + 桩启动器（退出码与标签透传）"
B(){ # B <名字> <期望rc> <期望标签> <是否应调用桩> <额外入口参数...>
  local name=$1 erc=$2 etag=$3 called=$4; shift 4
  local rec="$W/b_$name.json" calls="$W/b_$name.calls"
  : >"$calls"
  STUB_CALLS="$calls" STUB_RC="$erc" STUB_TAG="$etag" \
    bash "$ENTRY" --code-dir "$W/stubcode" --prereg "$PREREG" --binary "$W/stub_scanner.py" \
    --ckpt "$W/b_$name" --device-attrs "$PREREG" --record "$rec" \
    --expect-prereg-sha256 "$(shasum -a 256 "$PREREG" | cut -d' ' -f1)" \
    --expect-binary-sha256 "$(shasum -a 256 "$W/stub_scanner.py" | cut -d' ' -f1)" \
    --expect-collector-sha256 "$(shasum -a 256 "$W/stub_scanner.py" | cut -d' ' -f1)" \
    "$@" >"$W/b_$name.out" 2>"$W/b_$name.err"
  local rc=$?
  ck "B/$name 入口退出码 == 启动器退出码" "$rc" "$erc"
  ck "B/$name 下游启动器被调用" "$([ -s "$calls" ] && echo yes || echo no)" "$called"
  if [ "$called" = yes ]; then
    ck "B/$name 标签透传" "$(grep -c "^$etag" "$W/b_$name.err")" 1
  else
    ck "B/$name 未产生启动器 stderr" "$(grep -c '^REFUSED_' "$W/b_$name.err")" 0
  fi
}
B rc2 2 REFUSED_PREREG_NOT_FROZEN yes
B rc3 3 REFUSED_BINARY_MISMATCH yes
B rc4 4 REFUSED_CHILD_FAILED yes
B rc7 7 PARTIAL_PAUSED yes
B rc0 0 "" yes

echo; echo "=== B 组：入口自身拒绝（不调用下游）"
: >"$W/b_inj.calls"
STUB_CALLS="$W/b_inj.calls" bash "$ENTRY" --code-dir "$W/stubcode" --prereg "$PREREG" \
  --binary "$W/stub_scanner.py" --ckpt "$W/b_inj" --device-attrs "$PREREG" --record "$W/b_inj.json" \
  --expect-prereg-sha256 00 --expect-binary-sha256 00 --expect-collector-sha256 00 --m 11 \
  >"$W/b_inj.out" 2>"$W/b_inj.err"; rc=$?
ck "B/param_inject rc" "$rc" 2
ck "B/param_inject 明确拒绝实验参数" "$(grep -c '不允许出现' "$W/b_inj.err")" 1
ck "B/param_inject 未调用下游" "$([ -s "$W/b_inj.calls" ] && echo yes || echo no)" no

bash "$ENTRY" --code-dir "$W/nonexistent" --prereg "$PREREG" --binary "$W/stub_scanner.py" \
  --ckpt "$W/b_nocd" --device-attrs "$PREREG" --record "$W/b_nocd.json" \
  --expect-prereg-sha256 00 --expect-binary-sha256 00 --expect-collector-sha256 00 \
  >"$W/b_nocd.out" 2>"$W/b_nocd.err"; rc=$?
ck "B/code_dir_missing rc" "$rc" 2
ck "B/code_dir_missing 说明代码目录" "$(grep -c '代码目录不存在' "$W/b_nocd.err")" 1

mkdir -p "$W/emptycode"
cp "$W/stub_launcher.py" "$W/emptycode/s5_launcher.py"
: >"$W/emptycode/s5_device_attrs.py"
bash "$ENTRY" --code-dir "$W/emptycode" --prereg "$PREREG" --binary "$W/stub_scanner.py" \
  --ckpt "$W/b_nosrc" --device-attrs "$PREREG" --record "$W/b_nosrc.json" \
  --expect-prereg-sha256 00 --expect-binary-sha256 00 --expect-collector-sha256 00 \
  >"$W/b_nosrc.out" 2>"$W/b_nosrc.err"; rc=$?
ck "B/source_missing rc" "$rc" 2
ck "B/source_missing 说明缺 s5_budget_v3.cu" "$(grep -c 's5_budget_v3.cu' "$W/b_nosrc.err")" 1

echo; echo "=== C 组：真实启动器 synthetic_fixture + 桩扫描器（终态回收与最终退出码）"
C(){ # C <名字> <扫描器期望rc> <期望启动器rc> <期望标签|-> <期望record status> <额外参数...>
  local name=$1 src=$2 erc=$3 etag=$4 est=$5; shift 5
  local rec="$W/c_$name.json" calls="$W/c_$name.calls"
  : >"$calls"
  STUB_CALLS="$calls" STUB_RC="$src" python3 "$LAUNCHER" --synthetic-fixture \
    --prereg "$PREREG" --binary "$W/stub_scanner.py" --ckpt "$W/c_$name" --record "$rec" \
    "$@" >"$W/c_$name.out" 2>"$W/c_$name.err"; local rc=$?
  ck "C/$name 启动器最终退出码" "$rc" "$erc"
  if [ "$etag" != "-" ]; then
    ck "C/$name 标签" "$(grep -m1 -o 'REFUSED_[A-Z_]*' "$W/c_$name.err")" "$etag"
  fi
  ck "C/$name 运行档案已落盘（回收）" "$([ -f "$rec" ] && echo yes || echo no)" yes
  ck "C/$name 档案终态 stage" "$(python3 -c "import json;print(json.load(open('$rec'))['record_stage'])" 2>/dev/null)" FINAL
  ck "C/$name 档案 status" "$(python3 -c "import json;print(json.load(open('$rec'))['status'])" 2>/dev/null)" "$est"
  ck "C/$name 档案 exit_code" "$(python3 -c "import json;print(json.load(open('$rec'))['exit_code'])" 2>/dev/null)" "$src"
  ck "C/$name 扫描器调用次数" "$(wc -l <"$calls" | tr -d ' ')" 1
}
C ok 0 0 - COMPLETED
C child4 4 4 REFUSED_CHILD_FAILED FAILED
C pause 6 7 - PARTIAL_PAUSED --max-segments 1
C childfail_nomax 6 4 REFUSED_CHILD_FAILED FAILED

echo; echo "=== C4 扫描器不可执行（OSError 路径）"
cp "$W/stub_scanner.py" "$W/stub_noexec.py"; chmod -x "$W/stub_noexec.py"
: >"$W/c_noexec.calls"
STUB_CALLS="$W/c_noexec.calls" STUB_RC=0 python3 "$LAUNCHER" --synthetic-fixture \
  --prereg "$PREREG" --binary "$W/stub_noexec.py" --ckpt "$W/c_noexec" --record "$W/c_noexec.json" \
  >"$W/c_noexec.out" 2>"$W/c_noexec.err"; rc=$?
ck "C/noexec 启动器最终退出码" "$rc" 4
ck "C/noexec 标签" "$(grep -m1 -o 'REFUSED_[A-Z_]*' "$W/c_noexec.err")" REFUSED_LAUNCH_FAILED
ck "C/noexec 档案已落盘" "$([ -f "$W/c_noexec.json" ] && echo yes || echo no)" yes
ck "C/noexec 档案 stage" "$(python3 -c "import json;print(json.load(open('$W/c_noexec.json'))['record_stage'])" 2>/dev/null)" FINAL
ck "C/noexec 档案 status" "$(python3 -c "import json;print(json.load(open('$W/c_noexec.json'))['status'])" 2>/dev/null)" LAUNCH_FAILED
ck "C/noexec 无 traceback" "$(grep -c 'Traceback' "$W/c_noexec.err")" 0

echo; echo "=== 汇总 FAIL=$FAIL"
[ "$FAIL" -eq 0 ] && echo "ALL PASS" || echo "HAS FAILURE"
exit $([ "$FAIL" -eq 0 ] && echo 0 || echo 1)