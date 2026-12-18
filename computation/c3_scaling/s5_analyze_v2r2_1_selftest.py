#!/usr/bin/env python3
"""s5_analyze_v2r2_1_selftest.py — R2.2.1 判定器自检（A–O 十五段）

全部通过子进程调用真实 CLI，不 mock。合成 run 用冻结 prereg 的参数，只改观测量。
新增段：I（run.q_m 失配 / 废弃字段）、J（prereg 缺 q_m）、K（源码/库/审计日志保护）、
        L（超大整数不抛 traceback）。
输出：results/S5 判定器 v2r2_1 自检输出.txt
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ANALYZER = "s5_analyze_v2r2_1.py"
PREREG = os.path.join(HERE, "results/s5_prereg.json")
MANIFEST = os.path.join(HERE, "results/s5_freeze_manifest.sha256")
SEAL = os.path.join(HERE, "results/s5_SEAL.json")
TMP = tempfile.mkdtemp(prefix="s5v2r2_")
fails, lines = [], []


def log(s):
    lines.append(s)
    print(s)


def synth(x, variants=None):
    fp = json.load(open(PREREG))["frozen_params"]
    M, n = fp["m"], fp["batches"]
    idx = [int((i + 1) * n // (x + 2)) for i in range(x)]
    vs = variants if variants is not None else [(i * 5) % M for i in range(x)]
    saved = sum(M - 1 - v for v in vs)
    nom = n * M
    return {"k": fp["k"], "m": M, "nbytes": fp["nbytes"], "start": 0, "n": n,
            "hits_total": x, "hits_saved": x, "hits_dropped": 0,
            "hashes_nominal": nom, "hashes_actual": nom - saved, "hashes_saved": saved,
            "q_m": fp["q_m"], "lambda_model": x, "lambda_variant_level": x,
            "cap": 4096, "waves": 1,
            "kernel_elapsed_s": 5659.412, "scan_wall_elapsed_s": 5710.2,
            "ghs_kernel_actual": (nom - saved) / 5659.412 / 1e9,
            "target_hex": fp["target_hex"], "salt_hex": fp["salt_hex"],
            "indices": idx, "first_hit_variant": vs}


def run(data, tag, extra=None, prereg=PREREG, out_name=None, out=None, seal=SEAL, manifest=MANIFEST):
    rp = os.path.join(TMP, f"run_{tag}.json")
    op = out or os.path.join(TMP, f"out_{tag}.json")
    json.dump(data, open(rp, "w"))
    cmd = [sys.executable, ANALYZER, rp, prereg, "--out", op,
           "--seal", seal, "--manifest", manifest] + (extra or [])
    r = subprocess.run(cmd, cwd=HERE, capture_output=True, text=True)
    rec = json.load(open(op)) if os.path.exists(op) else None
    return r.returncode, rec, r.stdout + r.stderr


log("A. 接受域边界（k=40, m=12, n=B）")
for x, want in {0: False, 26: False, 27: True, 32: True, 45: True, 46: False}.items():
    rc, rec, _ = run(synth(x), f"x{x}")
    got = rec and rec["decision"] == "EQUIVALENCE_DECLARED"
    ok = rc == 0 and got == want
    if not ok:
        fails.append(f"X={x} 期望 declared={want}，实际 rc={rc}")
    log(f"   X={x:<3} rc={rc} {rec and rec['decision']:<24} {'OK' if ok else 'FAIL'}")

log("B. 计数自洽（任一不符 → exit=3）")
cases = []
d = synth(32); d["hashes_actual"] += 1; cases.append(("actual+1", d))
d = synth(32); d["hashes_saved"] += 1; cases.append(("saved+1", d))
d = synth(32); d["hashes_nominal"] += 12; cases.append(("nominal+12", d))
d = synth(32); d["first_hit_variant"][0] = (d["first_hit_variant"][0] + 1) % 12; cases.append(("variant 改动", d))
for tag, d in cases:
    rc, rec, _ = run(d, "cnt_" + tag.replace(" ", ""))
    ok = rc == 3
    if not ok:
        fails.append(f"计数用例 {tag} 未被拒绝（rc={rc}）")
    log(f"   {tag:<12} rc={rc} {rec and rec['status']} {'OK' if ok else 'FAIL'}")

log("C. 截断与结构（→ exit=3）")
d = synth(32); d["hits_dropped"] = 5; d["hits_total"] = 37; cases = [("dropped=5", d)]
d = synth(30); d["indices"][3], d["indices"][4] = d["indices"][4], d["indices"][3]
d["first_hit_variant"] = [0] * 30; d["hashes_saved"] = 330
d["hashes_actual"] = d["hashes_nominal"] - 330; cases.append(("indices 乱序", d))
d = synth(32); d["first_hit_variant"][0] = 12
d["hashes_saved"] = sum(11 - v for v in d["first_hit_variant"])
d["hashes_actual"] = d["hashes_nominal"] - d["hashes_saved"]; cases.append(("variant=12", d))
for tag, d in cases:
    rc, rec, _ = run(d, "st_" + tag.replace("=", "").replace(" ", ""))
    ok = rc == 3
    if not ok:
        fails.append(f"结构用例 {tag} 未被拒绝（rc={rc}）")
    log(f"   {tag:<12} rc={rc} {rec and rec['status']} {'OK' if ok else 'FAIL'}")

log("D. 冻结链（→ exit=4）")
d = synth(32)
bad_pre = os.path.join(TMP, "pre_bad.json")
open(bad_pre, "w").write(open(PREREG).read() + "\n")
rc, rec, _ = run(d, "d1", prereg=bad_pre)
ok = rc == 4
if not ok: fails.append(f"篡改 prereg 未拒绝（rc={rc}）")
log(f"   prereg 追加换行        rc={rc} {'OK' if ok else 'FAIL'}")
bad_man = os.path.join(TMP, "man_bad.sha256")
open(bad_man, "w").write(open(MANIFEST).read() + "0" * 64 + "  x.py\n")
rc, rec, _ = run(d, "d2", manifest=bad_man)
ok = rc == 4
if not ok: fails.append(f"篡改 manifest 未拒绝（rc={rc}）")
log(f"   manifest 追加伪条目    rc={rc} {'OK' if ok else 'FAIL'}")
s = json.load(open(SEAL)); s["prereg_sha256"] = "0" * 64
bs = os.path.join(TMP, "seal_bad.json"); json.dump(s, open(bs, "w"))
rc, rec, _ = run(d, "d3", seal=bs)
ok = rc == 4
if not ok: fails.append(f"篡改 SEAL 绑定字段未拒绝（rc={rc}）")
log(f"   SEAL.prereg_sha256 改零 rc={rc} {'OK' if ok else 'FAIL'}")
s = json.load(open(SEAL)); s["sequence"] = s.get("sequence", 2) + 100
ms = os.path.join(TMP, "seal_meta.json"); json.dump(s, open(ms, "w"))
rc, rec, _ = run(d, "d4", seal=ms)
log(f"   SEAL.sequence 改值      rc={rc} -> 预期通过（元数据不自证，需外部锚定）")

log("E. 输出路径保护：冻结材料与输入（→ exit=3）")
rc, _, out = run(synth(32), "e1", out="results/s5_SEAL_v3.json")
ok = rc == 3
if not ok: fails.append(f"保护名单未拦住（rc={rc}）")
log(f"   --out 序号3 SEAL 名     rc={rc} {'OK' if ok else 'FAIL'}")
rp = os.path.join(TMP, "run_e2.json"); json.dump(synth(32), open(rp, "w"))
r = subprocess.run([sys.executable, ANALYZER, rp, PREREG, "--out", rp],
                   cwd=HERE, capture_output=True, text=True)
ok = r.returncode == 3 and "相同" in r.stdout
if not ok: fails.append(f"输出=输入 未拦截（rc={r.returncode}）")
log(f"   --out 与 run 同一文件   rc={r.returncode} {'OK' if ok else 'FAIL'}")
r = subprocess.run([sys.executable, ANALYZER, rp, PREREG, "--out", PREREG],
                   cwd=HERE, capture_output=True, text=True)
ok = r.returncode == 3
if not ok: fails.append(f"输出=prereg 未拦截（rc={r.returncode}）")
log(f"   --out 与 prereg 同一文件 rc={r.returncode} {'OK' if ok else 'FAIL'}")

log("F. 真实 R2.2.1 探针 schema（k=8）")
probe = os.path.join(HERE, "results/s5_probe_v2r2_1_k8.json")
if os.path.exists(probe):
    sys.path.insert(0, HERE)
    import s5_analyze_v2r2_1 as A  # noqa: E402
    d = json.load(open(probe))
    fp = dict(json.load(open(PREREG))["frozen_params"], k=8, nbytes=1, target_hex="fe",
              batches=65536, q_m=1 - (1 - 2.0 ** -8) ** 12)
    probs = A.check_types(d, fp) + A.check_relations(d, fp, dry=False) + A.check_qm(fp, d)
    ok = (not probs) and d["hits_total"] == 2992 and d["hashes_actual"] == 770142
    if not ok: fails.append(f"探针 schema 失败：{probs}")
    log(f"   problems={probs} total={d['hits_total']} actual={d['hashes_actual']} {'OK' if ok else 'FAIL'}")
else:
    log("   SKIP：缺 results/s5_probe_v2r2_1_k8.json")

log("G. 类型与范围（A-002，→ exit=3）")
cases = []
d = synth(32); d["indices"] = {"a": 1}; cases.append(("indices 为对象", d))
d = synth(32); d["first_hit_variant"] = ["0"] * 32; cases.append(("variant 为字符串", d))
d = synth(32); d["hits_total"] = True; cases.append(("hits_total 为 bool", d))
d = synth(32); d["n"] = float(32); cases.append(("n 为浮点", d))
d = synth(32); del d["kernel_elapsed_s"]; cases.append(("缺 kernel_elapsed_s", d))
d = synth(32); d["kernel_elapsed_s"] = -1.0; cases.append(("时间为负", d))
d = synth(32); d["kernel_elapsed_s"] = 0.0; cases.append(("时间为零", d))
for tag, d in cases:
    rc, rec, _ = run(d, "g_" + tag.replace(" ", ""))
    ok = rc == 3 and rec and rec["status"] == "REFUSED_INPUT_INVALID"
    if not ok: fails.append(f"类型用例 {tag} 未被拒（rc={rc}）")
    log(f"   {tag:<18} rc={rc} {'OK' if ok else 'FAIL'}")

log("H. 起点与 q_m 一致性（A-003 / A-005）")
d = synth(32); d["start"] = 1
rc, rec, _ = run(d, "h1")
ok = rc == 3
if not ok: fails.append(f"start=1 未拒绝（rc={rc}）")
log(f"   start=1                rc={rc} {'OK' if ok else 'FAIL'}")
pre = json.load(open(PREREG)); pre["frozen_params"]["q_m"] *= 1.001
bq = os.path.join(TMP, "prereg_qm.json"); json.dump(pre, open(bq, "w"))
rc, rec, _ = run(synth(32), "h2", prereg=bq, extra=["--skip-seal"])
ok = rc == 3 and any("q_m" in x for x in rec["reasons"])
if not ok: fails.append(f"q_m 失配未拒绝（rc={rc}）")
log(f"   q_m×1.001（--skip-seal）rc={rc} {'OK' if ok else 'FAIL'}")

log("I. run 侧 q_m 与废弃字段（A-007 / K-005，→ exit=3）")
d = synth(32); d["q_m"] = float(d["q_m"]) * 1.5
rc, rec, _ = run(d, "i1")
ok = rc == 3 and any("run.q_m" in x for x in rec["reasons"])
if not ok: fails.append(f"run.q_m 失配未拒绝（rc={rc}）")
log(f"   run.q_m×1.5            rc={rc} {'OK' if ok else 'FAIL'}")
d = synth(32); d["wall_elapsed_s"] = d.pop("scan_wall_elapsed_s")
rc, rec, _ = run(d, "i2")
ok = rc == 3 and any("废弃字段" in x for x in rec["reasons"])
if not ok: fails.append(f"旧字段 wall_elapsed_s 未拒绝（rc={rc}）")
log(f"   旧字段 wall_elapsed_s  rc={rc} {'OK' if ok else 'FAIL'}")

log("J. prereg 缺 q_m（A-007，→ exit=3）")
pre = json.load(open(PREREG)); del pre["frozen_params"]["q_m"]
noq = os.path.join(TMP, "prereg_noqm.json"); json.dump(pre, open(noq, "w"))
rc, rec, _ = run(synth(32), "j1", prereg=noq, extra=["--skip-seal"])
ok = rc == 3 and any("缺少 q_m" in x for x in rec["reasons"])
if not ok: fails.append(f"缺 q_m 未拒绝（rc={rc}）")
log(f"   缺 q_m（--skip-seal）  rc={rc} {'OK' if ok else 'FAIL'}")

log("K. 源码 / 统计库 / 审计日志保护（A-006，→ exit=3）")
for tag, target in (("判定器源码", "s5_analyze_v2r2.py"),
                    ("统计库", "s5_equiv_lib.py"),
                    ("审计日志", "results/S5 预注册审计日志.md")):
    r = subprocess.run([sys.executable, ANALYZER, rp, PREREG, "--out", target],
                       cwd=HERE, capture_output=True, text=True)
    ok = r.returncode == 3
    if not ok: fails.append(f"--out 指向{tag}未拦截（rc={r.returncode}）")
    log(f"   --out {target:<34} rc={r.returncode} {'OK' if ok else 'FAIL'}")

log("L. 超大整数不抛 traceback（A-008，→ exit=3）")
d = synth(32); d["kernel_elapsed_s"] = 10 ** 400
rc, rec, _ = run(d, "l1")
ok = rc == 3 and rec and rec["status"] == "REFUSED_INPUT_INVALID"
if not ok: fails.append(f"超大整数未规范拒绝（rc={rc}）")
log(f"   kernel_elapsed_s=10^400 rc={rc} {'OK' if ok else 'FAIL'}")

log("M. run.q_m 必填（A-007b，→ exit=3）")
d = synth(32); del d["q_m"]
rc, rec, out = run(d, "m1")
ok = rc == 3 and rec and any("run.q_m" in x for x in rec["reasons"])
if not ok: fails.append(f"缺 run.q_m 未拒绝（rc={rc}）")
log(f"   缺 run.q_m             rc={rc} {'OK' if ok else 'FAIL'}")
d = synth(32); d["q_m"] = "1e-11"
rc, rec, out = run(d, "m2")
ok = rc == 3 and rec and any("run.q_m" in x for x in rec["reasons"])
if not ok: fails.append(f"run.q_m 为字符串未拒绝（rc={rc}）")
log(f"   run.q_m 为字符串      rc={rc} {'OK' if ok else 'FAIL'}")

for tag, val in (("q_m=0", 0.0), ("q_m<0", -1e-11)):
    pre = json.load(open(PREREG)); pre["frozen_params"]["q_m"] = val
    pq = os.path.join(TMP, f"prereg_{tag}.json"); json.dump(pre, open(pq, "w"))
    rc, rec, out = run(synth(32), "m_" + tag, prereg=pq, extra=["--skip-seal"])
    ok = rc == 3 and rec and any("必须为正" in x for x in rec["reasons"]) and "Traceback" not in out
    if not ok: fails.append(f"prereg {tag} 未被前置拒绝或抛异常（rc={rc}）")
    log(f"   prereg {tag:<6}        rc={rc} {'OK' if ok else 'FAIL'}")
pre = json.load(open(PREREG)); pre["frozen_params"]["q_m"] = 0.0
pq = os.path.join(TMP, "prereg_qm0_formal.json"); json.dump(pre, open(pq, "w"))
rc, rec, out = run(synth(32), "m_qm0_formal", prereg=pq)
# 正式模式下改过 prereg 会先被冻结链拦下（rc=4），这是正确顺序；只要求不抛 traceback
ok = rc == 4 and "Traceback" not in out and rec and rec["status"] == "REFUSED_SEAL_MISMATCH"
if not ok: fails.append(f"q_m=0 正式模式未按冻结链先拒（rc={rc}）")
log(f"   q_m=0（正式模式先撞冻结链）rc={rc} {'OK' if ok else 'FAIL'}")

log("N. manifest fail-closed（A-006b，→ exit=3）")
bad = os.path.join(TMP, "man_fmt.sha256")
open(bad, "w").write(open(MANIFEST).read() + "zzz  x.py\n")
rc, rec, out = run(synth(32), "n1", manifest=bad)
ok = rc == 3 and "格式不合法" in out
if not ok: fails.append(f"畸形 manifest 行未拒绝（rc={rc}）")
log(f"   畸形清单行            rc={rc} {'OK' if ok else 'FAIL'}")
rc, rec, out = run(synth(32), "n2", manifest=os.path.join(TMP, "no_such_manifest"))
ok = rc == 3 and "不可读" in out
if not ok: fails.append(f"manifest 缺失未拒绝（rc={rc}）")
log(f"   manifest 缺失          rc={rc} {'OK' if ok else 'FAIL'}")
empty = os.path.join(TMP, "man_empty.sha256"); open(empty, "w").write("")
rc, rec, out = run(synth(32), "n3", manifest=empty)
ok = rc == 3 and "为空" in out
if not ok: fails.append(f"空 manifest 未拒绝（rc={rc}）")
log(f"   manifest 为空          rc={rc} {'OK' if ok else 'FAIL'}")
# 反例：--skip-seal 模式下 manifest 不可用不应阻断（路径保护仍生效，但不因缺清单拒收）
rc, rec, out = run(synth(32), "n4", manifest=os.path.join(TMP, "no_such_manifest"), extra=["--skip-seal"])
ok = rc == 0 and rec and rec["decision"] == "NOT_A_RESULT_SEAL_SKIPPED"
if not ok: fails.append(f"--skip-seal 下缺 manifest 被误拒（rc={rc}）")
log(f"   --skip-seal 缺 manifest rc={rc} {'OK' if ok else 'FAIL'}")

log("O. 接受域不存在 → REFUSED_REGION_UNDEFINED（优先于 DRIFT / MODEL_DISAGREEMENT）")
big = 1 << 30
pre = json.load(open(PREREG))
pre["frozen_params"]["batches"] = big
pre["frozen_params"]["hashes_nominal"] = big * 12
pq = os.path.join(TMP, "prereg_small_lambda.json"); json.dump(pre, open(pq, "w"))
d = synth(0)
d.update({"n": big, "hashes_nominal": big * 12, "hashes_actual": big * 12, "hashes_saved": 0,
          "indices": [], "first_hit_variant": []})
for tag, extra in (("o1", ["--skip-seal"]), ("o2", [])):
    rc, rec, out = run(d, tag, prereg=pq, extra=extra)
    st = rec and rec["status"]
    ok = rc == (3 if extra else 4) and "Traceback" not in out
    if extra:
        ok = ok and st == "REFUSED_REGION_UNDEFINED"
    if not ok: fails.append(f"接受域缺失用例 {tag} 状态不对（rc={rc}, status={st}）")
    log(f"   {tag}（n=2^30, lambda=0.0117）rc={rc} status={st} {'OK' if ok else 'FAIL'}")

shutil.rmtree(TMP, ignore_errors=True)
log("")
log("SELFTEST " + ("PASS" if not fails else "FAIL"))
for f in fails:
    log("  - " + f)
open(os.path.join(HERE, "results/S5 判定器 v2r2_1 自检输出.txt"), "w").write("\n".join(lines) + "\n")
sys.exit(0 if not fails else 1)