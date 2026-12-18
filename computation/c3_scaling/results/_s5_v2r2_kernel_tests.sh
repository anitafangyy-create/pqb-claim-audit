#!/bin/bash
# S5 kernel v2r2 测试（远程 GPU，RTX 4080 SUPER / sm_89）
set -u
cd /root/autodl-tmp/pqb-security-research/c3_scaling
B=./s5_budget_v2r2
SALT=50514243533542323830000000000000000000000000
echo "S5 kernel R2.2 测试输出   $(date -u +%Y-%m-%dT%H:%M:%SZ)   RTX 4080 SUPER / sm_89"
echo
echo "== 1. SHA-256 测试向量 =="
$B --selftest
echo "   hashlib 参考: $(python3 -c "import hashlib;print(hashlib.sha256(bytes(range(32))).hexdigest()+' / '+hashlib.sha256(bytes([2])+b'\x00'*8+bytes([0x50,0x51,0x42,0x43,0x53,0x35,0x42,0x32,0x38,0x30])+b'\x00'*12+b'\x00').hexdigest())")"
echo
echo "== 2. 语义探针 k=8 n=65536 cap=4096，第 1 次（probe_run_1）=="
$B 8 12 1 fe $SALT 65536 4294967296 4096 > results/s5_probe_v2r2_k8_a.json 2> results/s5_probe_v2r2_k8_a.log
python3 - <<'PY'
import json
d=json.load(open("results/s5_probe_v2r2_k8_a.json"))
print(json.dumps({k:d[k] for k in ("k","m","nbytes","start","n","hits_total","hits_saved","hits_dropped",
 "hashes_nominal","hashes_actual","hashes_saved","cap","waves","kernel_elapsed_s","scan_wall_elapsed_s",
 "ghs_kernel_actual")}, ensure_ascii=False))
PY
echo
echo "== 3. 同一探针第 2 次（probe_run_2，独立进程，用于区分计时）=="
$B 8 12 1 fe $SALT 65536 4294967296 4096 > results/s5_probe_v2r2_k8_b.json 2> results/s5_probe_v2r2_k8_b.log
python3 - <<'PY'
import json
a=json.load(open("results/s5_probe_v2r2_k8_a.json")); b=json.load(open("results/s5_probe_v2r2_k8_b.json"))
for tag,d in (("probe_run_1",a),("probe_run_2",b)):
    print(f"{tag}: kernel_elapsed_s={d['kernel_elapsed_s']:.6f} scan_wall_elapsed_s={d['scan_wall_elapsed_s']:.6f} "
          f"ghs_kernel_actual={d['ghs_kernel_actual']:.6f}")
print("两次 hits_total/hashes_actual/hashes_saved 相同:",
      (a["hits_total"],a["hashes_actual"],a["hashes_saved"])==(b["hits_total"],b["hashes_actual"],b["hashes_saved"]))
print("nominal", a["hashes_nominal"], "actual+saved", a["hashes_actual"]+a["hashes_saved"],
      "saved==Σ(11-v):", a["hashes_saved"]==sum(11-v for v in a["first_hit_variant"]))
PY
echo
echo "== 4. 计数一致性与 v1 索引对照 =="
python3 - <<'PY'
import json,hashlib
a=json.load(open("results/s5_probe_v2r2_k8_a.json"))
salt=bytes.fromhex("50514243533542323830000000000000000000000000")
bad=0
for idx,v in zip(a["indices"],a["first_hit_variant"]):
    base=bytes([2])+int(idx).to_bytes(8,"little")+salt
    for j in range(v+1):
        h=hashlib.sha256(base+bytes([j])).digest()[:1]
        if h==b"\xfe" and j!=v: bad+=1
print("hashlib 逐条复核 first_hit_variant 不一致:", bad)
print("start =", a["start"], "| n =", a["n"], "| 索引严格递增:", all(x<y for x,y in zip(a["indices"],a["indices"][1:])))
PY
echo
echo "== 5. 截断（cap=8，单 wave / 4 wave）=="
$B 8 12 1 fe $SALT 65536 4294967296 8 > /tmp/c8a.json 2>/dev/null
$B 8 12 1 fe $SALT 65536 16384 8 > /tmp/c8b.json 2>/dev/null
python3 - <<'PY'
import json
for tag,p in (("单 wave cap=8","/tmp/c8a.json"),("4 wave cap=8","/tmp/c8b.json")):
    d=json.load(open(p))
    print(f"{tag} : total {d['hits_total']} saved {d['hits_saved']} dropped {d['hits_dropped']} waves {d['waves']}")
PY
echo
echo "== 6. 参数检查（均应 exit=2）=="
t(){ desc="$1"; shift; out=$($B "$@" 2>&1 >/dev/null); echo "$desc -> exit=$? : $out"; }
t "wave=0       " 8 12 1 fe $SALT 65536 0
t "nbytes=9     " 8 12 9 fe $SALT 65536
t "m=300        " 8 300 1 fe $SALT 65536
t "尾随字符 12x  " 8 12 1 fe $SALT 12x
t "负数 -1      " 8 12 1 fe $SALT -1
t "前导空白 ' 12'" 8 12 1 fe $SALT " 12"
t "K-004 NBATCH=2000000000000000000" 40 12 5 feff1fdfa4 $SALT 2000000000000000000
echo
echo "== 7. 时钟字段语义（k=40 n=2^30）=="
$B 40 12 5 feff1fdfa4 $SALT 1073741824 4294967296 4096 > results/s5_timing_v2r2_k40.json 2>/dev/null
python3 - <<'PY'
import json
d=json.load(open("results/s5_timing_v2r2_k40.json"))
print(f"k={d['k']} m={d['m']} nbytes={d['nbytes']} n={d['n']} target={d['target_hex']} salt={d['salt_hex']}")
print(f"kernel_elapsed_s={d['kernel_elapsed_s']} scan_wall_elapsed_s={d['scan_wall_elapsed_s']} "
      f"ghs_kernel_actual={d['ghs_kernel_actual']} actual={d['hashes_actual']} nominal={d['hashes_nominal']}")
print("hashes_actual/nominal =", round(d['hashes_actual']/d['hashes_nominal'],9))
print("字段表:", sorted(d.keys()))
PY
echo
echo "== 8. 哈希 =="
sha256sum s5_budget_v2r2.cu s5_budget_v2r2