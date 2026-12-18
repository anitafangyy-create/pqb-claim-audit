#!/usr/bin/env python3
"""s5_analyze_v2_selftest.py — 对 s5_analyze_v2.py 的六段自检

不 import s5_analyze_v2（它是 CLI），全部通过子进程调用，测的是真实入口行为。
合成 run 用冻结 prereg 的参数（k=40, m=12, n=B），只改观测量，不碰任何冻结文件。
输出：results/S5 判定器 v2 自检输出.txt
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PREREG = os.path.join(HERE, "results/s5_prereg.json")
MANIFEST = os.path.join(HERE, "results/s5_freeze_manifest.sha256")
SEAL = os.path.join(HERE, "results/s5_SEAL.json")
TMP = tempfile.mkdtemp(prefix="s5v2_selftest_")

fails = []
lines = []


def log(s):
    lines.append(s)
    print(s)


def synth(x, variants=None, n_override=None):
    pre = json.load(open(PREREG))
    fp = pre["frozen_params"]
    M = fp["m"]
    n = n_override or fp["batches"]
    idx = [int((i + 1) * n // (x + 2)) for i in range(x)]
    vs = variants if variants is not None else [(i * 5) % M for i in range(x)]
    saved = sum(M - 1 - v for v in vs)
    nominal = n * M
    return {
        "k": fp["k"], "m": M, "nbytes": fp["nbytes"], "start": 0, "n": n,
        "hits_total": x, "hits_saved": x, "hits_dropped": 0,
        "hashes_nominal": nominal, "hashes_actual": nominal - saved, "hashes_saved": saved,
        "q_m": fp["q_m"], "lambda_model": x, "lambda_variant_level": x,
        "cap": 4096, "waves": 1, "wall_s": 5659.4,
        "target_hex": fp["target_hex"], "salt_hex": fp["salt_hex"],
        "indices": idx, "first_hit_variant": vs,
    }


def run(data, tag, extra=None, seal=SEAL):
    rp = os.path.join(TMP, f"run_{tag}.json")
    op = os.path.join(TMP, f"out_{tag}.json")
    json.dump(data, open(rp, "w"))
    cmd = [sys.executable, "s5_analyze_v2.py", rp, PREREG,
           "--out", op, "--seal", seal] + (extra or [])
    r = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True)
    rec = json.load(open(op)) if os.path.exists(op) else None
    return r.returncode, rec, r.stdout + r.stderr


# ---- A. 接受域边界：X=0/26/27/32/45/46 ----
expect = {0: False, 26: False, 27: True, 32: True, 45: True, 46: False}
log("A. 接受域边界（k=40, m=12, n=B）")
for x, want in expect.items():
    rc, rec, _ = run(synth(x), f"x{x}")
    got = rec and rec["decision"] == "EQUIVALENCE_DECLARED"
    ok = rc == 0 and got == want
    if not ok:
        fails.append(f"X={x} 期望 declared={want}，实际 rc={rc} decision={rec and rec.get('decision')}")
    log(f"   X={x:<3} rc={rc} decision={rec and rec['decision']:<24} "
        f"区域={rec and rec['primary_test_binomial']['acceptance_region']}  {'OK' if ok else 'FAIL'}")

# ---- B. 计数自洽：actual/saved 改动 1 ----
log("B. 计数自洽性（任一不符即应 exit=3）")
cases = []
d = synth(32); d["hashes_actual"] += 1; cases.append(("actual+1", d))
d = synth(32); d["hashes_actual"] -= 1; cases.append(("actual-1", d))
d = synth(32); d["hashes_saved"] += 1; cases.append(("saved+1", d))
d = synth(32); d["hashes_nominal"] += 12; cases.append(("nominal+12", d))
d = synth(32); d["first_hit_variant"][0] = (d["first_hit_variant"][0] + 1) % 12; cases.append(("variant 改动", d))
for tag, d in cases:
    rc, rec, _ = run(d, "cnt_" + tag.replace(" ", ""))
    ok = rc == 3 and rec["status"] == "REFUSED_INPUT_INVALID"
    if not ok:
        fails.append(f"计数用例 {tag} 未被拒绝（rc={rc}）")
    log(f"   {tag:<12} rc={rc} status={rec and rec['status']}  {'OK' if ok else 'FAIL'}")

# ---- C. 截断与结构 ----
log("C. 截断与结构（应 exit=3）")
d = synth(32); d["hits_dropped"] = 5; d["hits_total"] = 37; cases = [("dropped=5", d)]
d = synth(30); d["indices"] = list(range(30)); d["indices"][3], d["indices"][4] = d["indices"][4], d["indices"][3]
d["first_hit_variant"] = [0] * 30; d["hashes_saved"] = 30 * 11
d["hashes_actual"] = d["hashes_nominal"] - d["hashes_saved"]
cases.append(("indices 乱序", d))
d = synth(32); d["first_hit_variant"][0] = 12
d["hashes_saved"] = sum(11 - v for v in d["first_hit_variant"]); d["hashes_actual"] = d["hashes_nominal"] - d["hashes_saved"]
cases.append(("variant=12 越界", d))
for tag, d in cases:
    rc, rec, _ = run(d, "st_" + tag.replace("=", "").replace(" ", ""))
    ok = rc == 3
    if not ok:
        fails.append(f"结构用例 {tag} 未被拒绝（rc={rc}）")
    log(f"   {tag:<16} rc={rc} status={rec and rec['status']}  {'OK' if ok else 'FAIL'}")

# ---- D. 冻结链：分别篡改 prereg / manifest / SEAL 的绑定字段 ----
log("D. 冻结链攻击（均应 exit=4）")
d = synth(32)

bad_pre = os.path.join(TMP, "s5_prereg_bad.json")
open(bad_pre, "w").write(open(PREREG).read() + "\n")
rp = os.path.join(TMP, "run_pre.json"); json.dump(d, open(rp, "w"))
op = os.path.join(TMP, "out_pre.json")
r = subprocess.run([sys.executable, "s5_analyze_v2.py", rp, bad_pre, "--out", op, "--seal", SEAL],
                   cwd=HERE, capture_output=True, text=True)
rec = json.load(open(op))
ok = r.returncode == 4 and rec["status"] == "REFUSED_SEAL_MISMATCH"
if not ok: fails.append(f"篡改 prereg 未被拒绝（rc={r.returncode}）")
log(f"   prereg 追加一个换行      rc={r.returncode} {rec['status']}  {'OK' if ok else 'FAIL'}")

bad_man = os.path.join(TMP, "manifest_bad.sha256")
open(bad_man, "w").write(open(MANIFEST).read() + "0"*64 + "  x.py\n")
r = subprocess.run([sys.executable, "s5_analyze_v2.py", rp, PREREG, "--out", op,
                    "--manifest", bad_man, "--seal", SEAL], cwd=HERE, capture_output=True, text=True)
rec = json.load(open(op))
ok = r.returncode == 4
if not ok: fails.append(f"篡改 manifest 未被拒绝（rc={r.returncode}）")
log(f"   manifest 追加一条伪条目  rc={r.returncode} {rec['status']}  {'OK' if ok else 'FAIL'}")

s = json.load(open(SEAL)); s["prereg_sha256"] = "0"*64
bad_seal = os.path.join(TMP, "s5_SEAL_bad.json"); json.dump(s, open(bad_seal, "w"))
r = subprocess.run([sys.executable, "s5_analyze_v2.py", rp, PREREG, "--out", op, "--seal", bad_seal],
                   cwd=HERE, capture_output=True, text=True)
rec = json.load(open(op))
ok = r.returncode == 4
if not ok: fails.append(f"篡改 SEAL.prereg_sha256 未被拒绝（rc={r.returncode}）")
log(f"   SEAL.prereg_sha256 改零  rc={r.returncode} {rec['status']}  {'OK' if ok else 'FAIL'}")

s = json.load(open(SEAL)); s["sequence"] = s.get("sequence", 2) + 100
meta_seal = os.path.join(TMP, "s5_SEAL_meta.json"); json.dump(s, open(meta_seal, "w"))
r = subprocess.run([sys.executable, "s5_analyze_v2.py", rp, PREREG, "--out", op, "--seal", meta_seal],
                   cwd=HERE, capture_output=True, text=True)
rec = json.load(open(op))
log(f"   SEAL.sequence 改值        rc={r.returncode} {rec['status']}  -> 预期通过（见已知限制）")
if r.returncode != 0:
    fails.append("SEAL 元数据用例行为与文档不符（应通过，说明元数据不被自证）")

# ---- E. 保护路径 ----
log("E. 输出路径指向冻结材料（应 exit=3）")
rp = os.path.join(TMP, "run_prot.json")
json.dump(synth(32), open(rp, "w"))
r = subprocess.run([sys.executable, "s5_analyze_v2.py", rp, PREREG,
                    "--out", "results/s5_SEAL.json"], cwd=HERE, capture_output=True, text=True)
ok = r.returncode == 3 and "REFUSED" in r.stdout
if not ok:
    fails.append(f"保护路径未拒绝（rc={r.returncode}）")
log(f"   --out results/s5_SEAL.json rc={r.returncode}  {'OK' if ok else 'FAIL'}")

# ---- F. 真实 v2 输出能否被读（k=8 探针，字段级）----
log("F. 真实 v2 输出 schema 兼容（k=8 探针，字段级）")
probe = os.path.join(HERE, "results/s5_probe_v2_k8.json")
if os.path.exists(probe):
    sys.path.insert(0, HERE)
    import s5_analyze_v2 as A  # noqa: E402
    d = json.load(open(probe))
    pre = json.load(open(PREREG))
    fp = dict(pre["frozen_params"], k=8, nbytes=1, target_hex="fe", batches=65536,
              q_m=1 - (1 - 2.0 ** -8) ** 12)
    probs, meas = A.check_run_v2(d, fp, dry=False)
    ok = (not probs) and meas["x"] == 2992 and meas["hashes_actual"] == 770142
    if not ok:
        fails.append(f"真实 v2 输出 schema 检查失败：{probs}")
    log(f"   problems={probs} x={meas and meas['x']} actual={meas and meas['hashes_actual']}  {'OK' if ok else 'FAIL'}")
else:
    log("   SKIP：缺少 results/s5_probe_v2_k8.json")

shutil.rmtree(TMP, ignore_errors=True)
log("")
log("SELFTEST " + ("PASS" if not fails else "FAIL"))
for f in fails:
    log("  - " + f)
open(os.path.join(HERE, "results/S5 判定器 v2 自检输出.txt"), "w").write("\n".join(lines) + "\n")
sys.exit(0 if not fails else 1)