#!/usr/bin/env bash
# r25_l5_l7_probe.sh — L-5（torn 恢复日志 + 未提交尾部，含"再次启动不重复记账"）与
# L-7（逐项注入参数/设备身份/检查点结构/检查点语义/命中前缀）。
#
# 全部用例都从同一个"完整可通过"的非空命中夹具出发，每例只改一个条件。
# 期望标签与退出码取自 r25_discover.sh 在本机同一夹具上的实测结果（不是自适应）。
#
# 用法：bash r25_l5_l7_probe.sh <二进制> <完整夹具目录> <工作目录>
set -u
BIN=${1:?}; FIX=${2:?}; W=${3:?}
FAIL=0
OK="PASS"; NO="FAIL"

ck(){ if [ "$2" = "$3" ]; then printf '%s  %-58s %s\n' "$OK" "$1" "$2"
      else printf '%s  %-58s %s (expect %s)\n' "$NO" "$1" "$2" "$3"; FAIL=$((FAIL+1)); fi; }
field(){ python3 -c "import json,sys;print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"; }
snap(){ ( cd "$1" && find . -type f | LC_ALL=C sort | while read -r f; do printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "${f#./}"; done ); }
sha1f(){ sha256sum "$1" | cut -d' ' -f1; }

# 参数一律从夹具检查点派生，避免脚本里出现第二份参数真源
CK="$FIX/ckpt.json"
K=$(python3 -c "import json;print(json.load(open('$CK'))['params']['k'])")
pj(){ python3 -c "import json,sys;print(json.load(open('$CK'))['params'][sys.argv[1]])" "$1"; }
K=$(pj k); M=$(pj m); NBY=$(pj nbytes); TGT=$(pj target_hex); SALT=$(pj salt_hex)
NB=$(pj n_batches); SEG=$(pj seg_len); WAVE=$(pj wave); CAP=$(pj cap)
ARCH=$(pj device_arch); UUIDH=$(pj device_uuid)
ARGS="--k $K --m $M --nbytes $NBY --target $TGT --salt $SALT --n-batches $NB --seg-len $SEG --wave $WAVE --cap $CAP --synthetic-unbound"
mkdir -p "$W"

echo "=== 夹具：$FIX"
echo "params k=$K m=$M nbytes=$NBY n_batches=$NB seg_len=$SEG wave=$WAVE cap=$CAP"
ck "夹具已完成" "$(field "$CK" seg_count)/$(field "$CK" segments_planned)" "6/6"
ck "夹具 phase" "$(field "$CK" phase)" idle
NHA=$(wc -l <"$FIX/hits.jsonl")
ck "夹具命中非空" "$([ "${NHA:-0}" -gt 0 ] && echo yes || echo no)" yes
P_BYTES=$(field "$CK" hits_prefix_bytes); P_REC=$(field "$CK" hits_prefix_records); P_SHA=$(field "$CK" hits_prefix_sha256)
ck "夹具前缀记录数 == 命中记录数" "$P_REC" "$NHA"
echo "夹具命中数=$NHA 前缀字节=$P_BYTES"

# ============================ L-5 ============================
echo; echo "=== L-5 torn 恢复日志 + 未提交尾部同时存在"
rm -rf "$W/c5"; cp -a "$FIX" "$W/c5"
TORN='{"utc":"2026-12-14T09:00:00Z","event":"quari'
printf '%s' "$TORN" >>"$W/c5/recovery.log"
TORN_SHA=$(printf '%s' "$TORN" | sha256sum | cut -d' ' -f1)
printf '{"idx":1,"v":3}\n{"idx":2,"v":' >>"$W/c5/hits.jsonl"
TAIL_SHA=$(tail -c +$((P_BYTES+1)) "$W/c5/hits.jsonl" | sha256sum | cut -d' ' -f1)
CKPT_BEFORE=$(sha1f "$W/c5/ckpt.json")
"$BIN" $ARGS --ckpt "$W/c5" >"$W/c5.out" 2>"$W/c5.err"; RC=$?
ck "L-5 启动 rc" "$RC" 0
ck "L-5 尾部按字节隔离" "$(cat "$W"/c5/quarantine/tail_*.jsonl | sha256sum | cut -d' ' -f1)" "$TAIL_SHA"
ck "L-5 torn 残片按字节保全" "$(cat "$W"/c5/quarantine/tornlog_*.bin | sha256sum | cut -d' ' -f1)" "$TORN_SHA"
ck "L-5 修复日志登记该残片摘要" "$(grep -c "$TORN_SHA" "$W/c5/recovery_repairs.log")" 1
ck "L-5 隔离件字节数 == 注入尾部字节数" "$(stat -c%s "$W"/c5/quarantine/tail_*.jsonl)" "$(printf '{"idx":1,"v":3}\n{"idx":2,"v":' | wc -c)"
ck "L-5 命中文件截断回已提交前缀" "$(stat -c%s "$W/c5/hits.jsonl")" "$P_BYTES"
ck "L-5 截断后内容仍等于前缀摘要" "$(sha1f "$W/c5/hits.jsonl")" "$P_SHA"
ck "L-5 恢复日志末行完整且可解析" \
   "$(python3 -c "
import json
raw=open('$W/c5/recovery.log','rb').read()
assert raw.endswith(b'\n')
[json.loads(l) for l in raw.decode().splitlines()]
print('clean')")" clean
ck "L-5 recovery.log 恰一条隔离事件" "$(grep -c 'quarantine_tail' "$W/c5/recovery.log")" 1
ck "L-5 检查点 quarantine_events" "$(field "$W/c5/ckpt.json" quarantine_events)" 1
ck "L-5 检查点 ignored_uncommitted_records" "$(field "$W/c5/ckpt.json" ignored_uncommitted_records)" 1
ck "L-5 检查点已按恢复结果重写" "$([ "$(sha1f "$W/c5/ckpt.json")" = "$CKPT_BEFORE" ] && echo same || echo changed)" changed
ck "L-5 前缀记账未被尾部改写" "$(field "$W/c5/ckpt.json" hits_prefix_records)" "$P_REC"

echo; echo "=== L-5b 再次启动不得重复记账"
snap "$W/c5" >"$W/c5.s1"
"$BIN" $ARGS --ckpt "$W/c5" >"$W/c5b.out" 2>"$W/c5b.err"; RC=$?
ck "L-5b rc" "$RC" 0
snap "$W/c5" >"$W/c5.s2"
ck "L-5b 全目录快照完全一致" "$(cmp -s "$W/c5.s1" "$W/c5.s2" && echo same || echo diff)" same
ck "L-5b 隔离事件仍为一条" "$(grep -c 'quarantine_tail' "$W/c5/recovery.log")" 1
ck "L-5b 检查点 quarantine_events 未增" "$(field "$W/c5/ckpt.json" quarantine_events)" 1
ck "L-5b 隔离件未新增" "$(ls "$W"/c5/quarantine | wc -l)" 2

# ============================ L-7 ============================
echo; echo "=== L-7 逐项注入（每例只改一个条件）"
prep_noop(){ :; }
prep_trunc(){ truncate -s 100 ckpt.json; }
prep_selfsha(){ python3 - <<'PY'
raw=open("ckpt.json").read(); i=raw.rfind(',"self_sha256":"')
h=raw[i+16:i+80]; raw=raw[:i+16]+("0" if h[0]!="0" else "1")+h[1:]+raw[i+80:]
open("ckpt.json","w").write(raw)
PY
}
prep_delkey(){ python3 - <<'PY'
import json, hashlib
raw=open("ckpt.json").read(); i=raw.rfind(',"self_sha256":"'); body=raw[:i]+"}"
d=json.loads(body); d.pop("quarantine_events")
c=json.dumps(d,ensure_ascii=False,separators=(",",":")); h=hashlib.sha256(c.encode()).hexdigest()
open("ckpt.json","w").write(c[:-1]+',"self_sha256":"'+h+'"}\n')
PY
}
prep_lb2(){ python3 - <<'PY'
import json, hashlib
raw=open("ckpt.json").read(); i=raw.rfind(',"self_sha256":"'); body=raw[:i]+"}"
d=json.loads(body); d["spent_lower_bound"]=2
c=json.dumps(d,ensure_ascii=False,separators=(",",":")); h=hashlib.sha256(c.encode()).hexdigest()
open("ckpt.json","w").write(c[:-1]+',"self_sha256":"'+h+'"}\n')
PY
}
prep_phase(){ python3 - <<'PY'
import json, hashlib
raw=open("ckpt.json").read(); i=raw.rfind(',"self_sha256":"'); body=raw[:i]+"}"
d=json.loads(body); d["phase"]="scanning"; d["phase_seg_start"]=12345
c=json.dumps(d,ensure_ascii=False,separators=(",",":")); h=hashlib.sha256(c.encode()).hexdigest()
open("ckpt.json","w").write(c[:-1]+',"self_sha256":"'+h+'"}\n')
PY
}
prep_short(){ truncate -s $((P_BYTES-10)) hits.jsonl; }
prep_flip(){ python3 - <<'PY'
import re
ls=open("hits.jsonl").read().splitlines(True)
m=re.search(r'"idx":(\d)',ls[0]); d=int(m.group(1))
ls[0]=ls[0][:m.start(1)]+str((d+1)%10)+ls[0][m.start(1)+1:]
open("hits.jsonl","w").writelines(ls)
PY
}

neg(){ # neg <名字> <期望rc> <期望标签> <预备函数> [替换后的完整参数串]
  local name=$1 erc=$2 etag=$3 prep=$4; shift 4
  local a; if [ $# -gt 0 ]; then a="$*"; else a="$ARGS"; fi
  rm -rf "$W/n_$name"; cp -a "$FIX" "$W/n_$name"
  if ! ( cd "$W/n_$name" && "$prep" ); then
    printf 'FAIL  L-7 %-16s 预备命令失败\n' "$name"; FAIL=$((FAIL+1)); return 0
  fi
  snap "$W/n_$name" >"$W/n_$name.before"
  # shellcheck disable=SC2086
  "$BIN" $a --ckpt "$W/n_$name" >"$W/n_$name.out" 2>"$W/n_$name.err"; local rc=$?
  snap "$W/n_$name" >"$W/n_$name.after"
  ck "L-7 $name rc" "$rc" "$erc"
  ck "L-7 $name 标签" "$(grep -m1 '^REFUSED_' "$W/n_$name.err" | cut -d' ' -f1)" "$etag"
  ck "L-7 $name 只报一个拒绝标签" "$(grep -c '^REFUSED_' "$W/n_$name.err")" 1
  ck "L-7 $name 目录不变（Phase 0 允许项之外零变化）" \
     "$(cmp -s "$W/n_$name.before" "$W/n_$name.after" && echo same || echo diff)" same
  ck "L-7 $name 扫描子进程未启动（无段行、无新检查点写入）" \
     "$(grep -c '^\[seg\]' "$W/n_$name.err")" 0
}

neg p_m11 4 REFUSED_PARAM_MISMATCH prep_noop $(echo "$ARGS" | sed "s/--m $M/--m $((M-1))/")
neg p_nb  4 REFUSED_PARAM_MISMATCH prep_noop $(echo "$ARGS" | sed "s/--n-batches $NB/--n-batches $((NB/2))/")
neg d_arch 4 REFUSED_DEVICE_IDENTITY_MISMATCH prep_noop "$ARGS --expect-device-arch gfx000 --expect-device-uuid $UUIDH"
neg d_uuid 4 REFUSED_DEVICE_IDENTITY_MISMATCH prep_noop "$ARGS --expect-device-arch $ARCH --expect-device-uuid 11111111111111111111111111111111"
neg d_fmt  2 REFUSED_DEVICE_UUID_FORMAT prep_noop "$ARGS --expect-device-arch $ARCH --expect-device-uuid XYZ"
neg ck_trunc   4 REFUSED_CKPT_CORRUPT prep_trunc
neg ck_selfsha 4 REFUSED_CKPT_CORRUPT prep_selfsha
neg ck_key     4 REFUSED_CKPT_CORRUPT prep_delkey
neg ck_lb2     4 REFUSED_CKPT_CORRUPT prep_lb2
neg ck_phase   4 REFUSED_CKPT_CORRUPT prep_phase
neg hits_short 4 REFUSED_PREFIX_SHORT prep_short
neg hits_flip  4 REFUSED_PREFIX_MISMATCH prep_flip

echo; echo "=== 汇总 FAIL=$FAIL"
[ "$FAIL" -eq 0 ] && echo "ALL PASS" || echo "HAS FAILURE"
exit $([ "$FAIL" -eq 0 ] && echo 0 || echo 1)