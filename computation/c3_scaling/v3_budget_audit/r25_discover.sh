#!/usr/bin/env bash
# r25_discover.sh — 标签/退出码发现：每个例只改一个条件，记录真实 (rc, 标签)。
# 用法：bash r25_discover.sh <二进制> <完整夹具> <工作目录>
set -u
BIN=$1; FIX=$2; W=$3
SALT=50514243533542323830000000000000000000000000
TGT=feff1fdfa4
NB=309237645312; SEG=51539607552; WAVE=4294967296
ARCH='gfx936:sramecc+:xnack-'
UUIDH=30303134626138613634646532393231
rm -rf "$W"; mkdir -p "$W"
args_all(){ printf '%s' "--k 40 --m 12 --nbytes 5 --target $TGT --salt $SALT --n-batches $NB --seg-len $SEG --wave $WAVE --cap 4096 --synthetic-unbound"; }

prep_noop(){ :; }
prep_trunc(){ truncate -s 100 ckpt.json; }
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
prep_selfsha(){ python3 - <<'PY'
raw=open("ckpt.json").read(); i=raw.rfind(',"self_sha256":"')
h=raw[i+16:i+80]; raw=raw[:i+16]+("0" if h[0]!="0" else "1")+h[1:]+raw[i+80:]
open("ckpt.json","w").write(raw)
PY
}
prep_short(){ local pb; pb=$(python3 -c "import json;print(json.load(open('ckpt.json'))['hits_prefix_bytes'])"); truncate -s $((pb-10)) hits.jsonl; }
prep_flip(){ python3 - <<'PY'
import re
ls=open("hits.jsonl").read().splitlines(True)
m=re.search(r'"idx":(\d)',ls[0]); d=int(m.group(1))
ls[0]=ls[0][:m.start(1)]+str((d+1)%10)+ls[0][m.start(1)+1:]
open("hits.jsonl","w").writelines(ls)
PY
}

one(){ # one <名字> <预备函数> <参数串...>
  local name=$1 prep=$2; shift 2
  rm -rf "$W/d_$name"; cp -a "$FIX" "$W/d_$name"
  ( cd "$W/d_$name" && "$prep" ) || { echo "$name PREP_FAIL"; return 0; }
  ( cd "$W/d_$name" && find . -type f | LC_ALL=C sort | while read -r f; do printf '%s %s\n' "$(sha256sum "$f"|cut -d' ' -f1)" "${f#./}"; done ) >"$W/d_$name.before"
  "$BIN" "$@" --ckpt "$W/d_$name" >"$W/d_$name.out" 2>"$W/d_$name.err"; local rc=$?
  ( cd "$W/d_$name" && find . -type f | LC_ALL=C sort | while read -r f; do printf '%s %s\n' "$(sha256sum "$f"|cut -d' ' -f1)" "${f#./}"; done ) >"$W/d_$name.after"
  local tag; tag=$(grep -m1 '^REFUSED_' "$W/d_$name.err" | cut -d' ' -f1)
  local nref; nref=$(grep -c '^REFUSED_' "$W/d_$name.err")
  local diffn; diffn=$(diff "$W/d_$name.before" "$W/d_$name.after" | grep -c '^[<>]')
  printf '%-12s rc=%-2s tag=%-40s n_refused=%s dir_diff_lines=%s\n' "$name" "$rc" "${tag:--}" "$nref" "$diffn"
  [ "$diffn" -gt 0 ] && diff "$W/d_$name.before" "$W/d_$name.after" | sed 's/^/           /'
}

echo "=== 参数"
one p_m11  prep_noop $(args_all | sed 's/--m 12/--m 11/')
one p_nb   prep_noop $(args_all | sed "s/--n-batches $NB/--n-batches 25769803776/")
echo "=== 设备身份"
one d_arch prep_noop $(args_all) --expect-device-arch gfx000 --expect-device-uuid "$UUIDH"
one d_uuid prep_noop $(args_all) --expect-device-arch "$ARCH" --expect-device-uuid 11111111111111111111111111111111
one d_fmt  prep_noop $(args_all) --expect-device-arch "$ARCH" --expect-device-uuid XYZ
echo "=== 检查点结构"
one ck_trunc   prep_trunc
one ck_selfsha prep_selfsha
one ck_key     prep_delkey
echo "=== 检查点语义"
one ck_lb2   prep_lb2
one ck_phase prep_phase
echo "=== 命中前缀"
one hits_short prep_short
one hits_flip  prep_flip
echo "=== done"