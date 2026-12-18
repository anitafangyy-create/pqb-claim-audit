#!/usr/bin/env python3
"""对旧候选（v3.0）复现本轮审核指出的缺陷，用来证明新增回归测试确实能"失败"。

用法：
  S5_OLD_BIN=/public/home/<account>/s5_v3_budget_20261210/s5_budget_v3_dcu \
  S5_WORK=/tmp/s5old_probe python3 old_defect_probe.py

判定：每个用例打印 DEFECT_REPRODUCED（旧候选确有该缺陷）或 NOT_REPRODUCED。
本脚本只作对照，不构成任何验收结论。
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OLD = os.environ.get("S5_OLD_BIN", "/public/home/<account>/s5_v3_budget_20261210/s5_budget_v3_dcu")
WORK = os.environ.get("S5_WORK", "/tmp/s5old_probe")

with open(os.path.join(HERE, "fixtures.json"), encoding="utf-8") as f:
    FIX = json.load(f)
K, M, NBYTES = FIX["k"], FIX["m"], FIX["nbytes"]
TARGET, SALT = FIX["target_hex"], FIX["salt_hex"]
NB, SEG, WAVE, CAP = FIX["n_batches"], FIX["seg_len"], FIX["wave"], FIX["cap"]

results = []


def fresh(name):
    d = os.path.join(WORK, name)
    if os.path.exists(d):
        shutil.rmtree(d)
    os.makedirs(d)
    return d


def run(args):
    return subprocess.run(args, capture_output=True, text=True)


def ckpt(d):
    with open(os.path.join(d, "ckpt.json"), encoding="utf-8") as f:
        return json.load(f)


def base(d, n=NB, seg=SEG, wave=WAVE, cap=CAP, target=TARGET):
    return [OLD, "--k", str(K), "--m", str(M), "--nbytes", str(NBYTES), "--target", target,
            "--salt", SALT, "--n-batches", str(n), "--seg-len", str(seg),
            "--wave", str(wave), "--cap", str(cap), "--ckpt", d]


def raw(d, n, seg, wave, cap, kk, nb, target, extra=()):
    return [OLD, "--k", str(kk), "--m", str(M), "--nbytes", str(nb), "--target", target,
            "--salt", SALT, "--n-batches", str(n), "--seg-len", str(seg), "--wave", str(wave),
            "--cap", str(cap), "--ckpt", d] + list(extra)


def report(name, defect, detail):
    results.append((name, defect))
    print("[%s] %s  %s" % (name, "DEFECT_REPRODUCED" if defect else "NOT_REPRODUCED", detail))


# A. CAP 重复累计 → 真实总数 5 < cap 6 却被拒
d = fresh("A")
r = run(base(d, cap=6))
report("A_cap_double_count", r.returncode == 5,
       "rc=%d (expected 0 on fixed build; 5 means committed hits were counted twice)" % r.returncode)

# B. 绑定不是强制 → 不给 --expect-binary-sha256 也照跑
d = fresh("B")
r = run(base(d))
o = {}
try:
    o = json.loads(r.stdout)
except Exception:
    pass
report("B_binding_optional", r.returncode == 0 and "binding_mode" not in o,
       "rc=%d, binding_mode in output=%s" % (r.returncode, "binding_mode" in o))

# C. planned_segments 溢出 → 段数 0
d = fresh("C")
huge = (1 << 64) - 1
# m 必须为 1：m=4 时 NBATCH*M 会先被更早的溢出检查挡住（那是另一条保护）
r = run([OLD, "--k", "8", "--m", "1", "--nbytes", "1", "--target", "00", "--salt", SALT,
         "--n-batches", str(huge), "--seg-len", "2", "--wave", "2", "--cap", "4096",
         "--ckpt", d, "--max-segments", "1"])
c = ckpt(d) if os.path.exists(os.path.join(d, "ckpt.json")) else {}
report("C_planned_overflow", c.get("segments_planned") == 0,
       "segments_planned=%r seg_count=%r (expected 9223372036854775808)" %
       (c.get("segments_planned"), c.get("seg_count")))

# D. 下界标志在再次启动后丢失
n, seg, kk, nb, target = 1 << 27, 1 << 26, 24, 3, "000000"
landed, args = False, None
for delay in (0.20, 0.30, 0.45, 0.60):
    d = fresh("D")
    args = raw(d, n, seg, seg, 4096, kk, nb, target)
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(delay)
    p.kill()
    p.wait()
    if ckpt(d)["phase"] == "scanning":
        landed = True
        break
r1 = run(args)
r2 = run(args)
o2 = {}
try:
    o2 = json.loads(r2.stdout)
except Exception:
    pass
report("D_lower_bound_lost", landed and o2.get("hashes_actual_spent_is_lower_bound") == 0,
       "landed=%s third_run_rc=%d lower_bound=%r (expected 1)" %
       (landed, r2.returncode, o2.get("hashes_actual_spent_is_lower_bound")))

# E. 首段中断的重扫统计被 run_start>0 漏掉
n = seg = 1 << 27
landed, args = False, None
for delay in (0.10, 0.15, 0.20, 0.25, 0.30):
    d = fresh("E")
    args = raw(d, n, seg, seg, 4096, kk, nb, target)
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(delay)
    p.kill()
    p.wait()
    c = ckpt(d)
    if c["phase"] == "scanning" and c["seg_count"] == 0:
        landed = True
        break
r = run(args)
o = {}
try:
    o = json.loads(r.stdout)
except Exception:
    pass
report("E_first_segment_rescan", landed and o.get("rescanned_batches") == 0,
       "landed=%s rescanned_batches=%r (expected %d)" % (landed, o.get("rescanned_batches"), seg))

print("\n[summary] reproduced=%d / %d" % (sum(1 for _, d in results if d), len(results)))
sys.exit(0)