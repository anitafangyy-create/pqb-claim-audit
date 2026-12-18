#!/bin/bash
# S5 kernel v2r2_1 测试（远程 GPU，RTX 4080 SUPER / sm_89）
set -u
cd /root/autodl-tmp/pqb-security-research/c3_scaling
B=./s5_budget_v2r2_1
V1=./s5_budget
SALT=50514243533542323830000000000000000000000000
echo "S5 kernel R2.2.1 测试输出   $(date -u +%Y-%m-%dT%H:%M:%SZ)   RTX 4080 SUPER / sm_89"
echo
echo "== 1. SHA-256 测试向量 =="
$B --selftest
echo "   hashlib 参考: $(python3 -c "import hashlib;print(hashlib.sha256(bytes(range(32))).hexdigest()+' / '+hashlib.sha256(bytes([2])+b'\x00'*8+bytes([0x50,0x51,0x42,0x43,0x53,0x35,0x42,0x32,0x38,0x30])+b'\x00'*12+b'\x00').hexdigest())")"
echo
echo "== 2. 语义探针 k=8 n=65536 cap=4096，第 1 次（probe_run_1）=="
$B 8 12 1 fe $SALT 65536 4294967296 4096 > results/s5_probe_v2r2_1_k8.json 2> results/s5_probe_v2r2_1_k8.log
python3 - <<'PY'
import json
d=json.load(open("results/s5_probe_v2r2_1_k8.json"))
print(json.dumps({k:d[k] for k in ("k","m","nbytes","start","n","hits_total","hits_saved","hits_dropped",
 "hashes_nominal","hashes_actual","hashes_saved","cap","waves","kernel_elapsed_s","scan_wall_elapsed_s",
 "ghs_kernel_actual")}, ensure_ascii=False))
PY
echo
echo "== 3. 同一探针第 2 次（probe_run_2）=="
$B 8 12 1 fe $SALT 65536 4294967296 4096 > /tmp/probe_b.json 2>/dev/null
python3 - <<'PY'
import json
a=json.load(open("results/s5_probe_v2r2_1_k8.json")); b=json.load(open("/tmp/probe_b.json"))
for tag,d in (("probe_run_1",a),("probe_run_2",b)):
    print(f"{tag}: kernel_elapsed_s={d['kernel_elapsed_s']:.6f} scan_wall_elapsed_s={d['scan_wall_elapsed_s']:.6f} "
          f"ghs_kernel_actual={d['ghs_kernel_actual']:.6f}")
print("两次 hits_total/hashes_actual/hashes_saved/索引相同:",
      (a["hits_total"],a["hashes_actual"],a["hashes_saved"],a["indices"],a["first_hit_variant"])==
      (b["hits_total"],b["hashes_actual"],b["hashes_saved"],b["indices"],b["first_hit_variant"]))
print("nominal", a["hashes_nominal"], "actual+saved", a["hashes_actual"]+a["hashes_saved"],
      "saved==Σ(11-v):", a["hashes_saved"]==sum(11-v for v in a["first_hit_variant"]))
PY
echo
echo "== 4. hashlib 逐条复核 first_hit_variant =="
python3 - <<'PY'
import json,hashlib
a=json.load(open("results/s5_probe_v2r2_1_k8.json"))
salt=bytes.fromhex("50514243533542323830000000000000000000000000")
bad=0
for idx,v in zip(a["indices"],a["first_hit_variant"]):
    base=bytes([2])+int(idx).to_bytes(8,"little")+salt
    for j in range(v+1):
        if hashlib.sha256(base+bytes([j])).digest()[:1]==b"\xfe" and j!=v: bad+=1
print("不一致条目:", bad, "| 索引严格递增:", all(x<y for x,y in zip(a["indices"],a["indices"][1:])))
PY
echo
echo "== 5. 截断（cap=8，单 wave / 4 wave）=="
$B 8 12 1 fe $SALT 65536 4294967296 8 > /tmp/c8a.json 2>/dev/null
$B 8 12 1 fe $SALT 65536 16384 8 > /tmp/c8b.json 2>/dev/null
python3 - <<'PY'
import json
for tag,p in (("单 wave cap=8","/tmp/c8a.json"),("4 wave cap=8","/tmp/c8b.json")):
    d=json.load(open(p)); print(f"{tag} : total {d['hits_total']} saved {d['hits_saved']} dropped {d['hits_dropped']} waves {d['waves']}")
PY
echo
echo "== 6. 参数检查（均应 exit=2）=="
t(){ desc="$1"; shift; out=$($B "$@" 2>&1 >/dev/null); echo "$desc -> exit=$? : $out"; }
t "wave=0        " 8 12 1 fe $SALT 65536 0
t "nbytes=9      " 8 12 9 fe $SALT 65536
t "m=300         " 8 300 1 fe $SALT 65536
t "尾随字符 12x   " 8 12 1 fe $SALT 12x
t "负数 -1       " 8 12 1 fe $SALT -1
t "前导空白 ' 12' " 8 12 1 fe $SALT " 12"
t "K-004 NBATCH=2000000000000000000" 40 12 5 feff1fdfa4 $SALT 2000000000000000000
echo
echo "== 6b. 参数个数（R2.2.1a，→ 非法 exit=2，合法 argc=9 正常解析）=="
$B 40 12 5 feff1fdfa4 $SALT 1000 256 4096 unexpected >/dev/null 2>/tmp/argc10.err; echo "argc=10（多余参数）-> exit=$? : $(cat /tmp/argc10.err | tail -1)"
$B 40 12 5 feff1fdfa4 $SALT 256 128 64 2>/dev/null | python3 -c "
import json,sys
d=json.load(sys.stdin)
print(f'argc=9（合法）-> exit=0 : wave={d[\"waves\"]} cap={d[\"cap\"]} n={d[\"n\"]} nominal={d[\"hashes_nominal\"]}')"
$B 40 12 5 feff1fdfa4 $SALT 1000 0 >/dev/null 2>&1; echo "argc=8（wave=0）-> exit=$?"
$B 40 12 5 feff1fdfa4 $SALT >/dev/null 2>&1; echo "argc=6（缺 n_batches）-> exit=$?"
echo
echo
echo "== 7. M=1 循环边界（K-004b：不得重复扫描、必须终止）=="
timeout 120 $B 8 1 1 fe $SALT 16777216 4294967296 4096 > /tmp/m1a.json 2>/dev/null; echo "M=1 单 wave n=2^24 exit=$?"
timeout 120 $B 8 1 1 fe $SALT 16777216 1048576 4096 > /tmp/m1b.json 2>/dev/null; echo "M=1 16 wave n=2^24 exit=$?"
$B 8 1 1 fe $SALT 65536 4294967296 4096 > /tmp/m1c.json 2>/dev/null
python3 - <<'PY'
import json,hashlib
salt=bytes.fromhex("50514243533542323830000000000000000000000000")
for tag,p in (("M=1 单 wave n=2^24","/tmp/m1a.json"),("M=1 16 wave n=2^24","/tmp/m1b.json"),("M=1 单 wave n=2^16","/tmp/m1c.json")):
    d=json.load(open(p))
    ref=sum(1 for i in range(d["n"]) if hashlib.sha256(bytes([2])+i.to_bytes(8,"little")+salt+bytes([0])).digest()[:1]==b"\xfe") if d["n"]<=65536 else None
    print(f"{tag}: n={d['n']} hits_total={d['hits_total']} saved={d['hits_saved']} dropped={d['hits_dropped']} "
          f"nominal={d['hashes_nominal']} actual={d['hashes_actual']} waves={d['waves']}"
          + (f" | hashlib 计数 {ref} 一致={ref==d['hits_total']}" if ref is not None else ""))
PY
echo
echo "== 8. k=40 n=2^30 计时与预期命中数 =="
$B 40 12 5 feff1fdfa4 $SALT 1073741824 4294967296 4096 > results/s5_timing_v2r2_1_k40.json 2>/dev/null
python3 - <<'PY'
import json
d=json.load(open("results/s5_timing_v2r2_1_k40.json"))
qm=1-(1-2.0**-40)**12
lam=d["n"]*qm
print(f"k={d['k']} m={d['m']} n={d['n']} hits={d['hits_total']} actual={d['hashes_actual']} saved={d['hashes_saved']}")
print(f"kernel_elapsed_s={d['kernel_elapsed_s']} scan_wall_elapsed_s={d['scan_wall_elapsed_s']} ghs_kernel_actual={d['ghs_kernel_actual']}")
print(f"q_m(exact)={qm:.17e} lambda=B*q_m={lam:.8f} P(X=0)={2.718281828459045**(-lam):.6f}")
PY
echo
echo "== 9. 计数开销：v1 与 v2r2_1 各 5 次交替（k=40 n=2^30）=="
rm -f /tmp/perf.tsv
for i in 1 2 3 4 5; do
  $V1 40 12 5 feff1fdfa4 $SALT 1073741824 > /tmp/v1_$i.json 2>/dev/null
  $B  40 12 5 feff1fdfa4 $SALT 1073741824 > /tmp/v2_$i.json 2>/dev/null
  python3 - "$i" <<'PY' >> /tmp/perf.tsv
import json,sys
i=sys.argv[1]
a=json.load(open(f"/tmp/v1_{i}.json")); b=json.load(open(f"/tmp/v2_{i}.json"))
print(f"{i}\t{a['wall_s']:.6f}\t{b['kernel_elapsed_s']:.6f}\t{b['scan_wall_elapsed_s']:.6f}")
PY
done
python3 - <<'PY'
import statistics as st
rows=[l.split() for l in open("/tmp/perf.tsv").read().strip().splitlines()]
v1=[float(r[1]) for r in rows]; v2=[float(r[2]) for r in rows]
def q(xs,p):
    xs=sorted(xs); k=(len(xs)-1)*p; f=int(k); c=min(f+1,len(xs)-1); return xs[f]+(xs[c]-xs[f])*(k-f)
def show(tag,xs):
    print(f"{tag}: raw={' '.join(f'{x:.4f}' for x in xs)} | mean={st.mean(xs):.4f} median={st.median(xs):.4f} "
          f"sd={st.stdev(xs):.4f} IQR={q(xs,.75)-q(xs,.25):.4f}")
show("v1      ", v1); show("v2r2_1  ", v2)
print(f"均值差: {st.mean(v2)-st.mean(v1):+.4f} s = {(st.mean(v2)/st.mean(v1)-1)*100:+.2f}%")
PY
echo
echo "== 10. 哈希 =="
sha256sum s5_budget_v2r2_1.cu s5_budget_v2r2_1